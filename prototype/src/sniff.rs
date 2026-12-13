use std::net::IpAddr;
use std::time::Duration;

use rustls::quic::{Side, Suite, Version};
use rustls::server::RealityClientHelloProbe;
use serde::{Deserialize, Deserializer, de::Error as _};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::{Instant, timeout_at};

/// Bytes read per attempt while sniffing a TCP stream, and the initial buffer.
const SNIFF_CHUNK: usize = 4096;
/// The most a TCP sniff reads before it gives up on the protocol.
const SNIFF_LIMIT: usize = 16 * 1024;

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Sniffing {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, deserialize_with = "deserialize_dest_override")]
    dest_override: Vec<String>,
    /// As Xray: a bare entry is a substring match; `domain:`/`full:`/`regexp:`/
    /// `geosite:`/`dotless:` are supported like in routing rules.
    #[serde(
        default,
        alias = "excludedDomains",
        deserialize_with = "deserialize_domains_excluded"
    )]
    domains_excluded: crate::routing::Domains,
    #[serde(default, deserialize_with = "deserialize_ips_excluded")]
    ips_excluded: crate::routing::IpGroups,
    #[serde(default)]
    pub route_only: bool,
    #[serde(default)]
    metadata_only: bool,
}

#[derive(Default)]
pub struct Detected {
    pub protocol: &'static str,
    pub domain: Option<String>,
}

/// As Xray (infra/conf/xray.go): case-insensitive, `https`/`ssl` mean `tls`,
/// `fakedns+others` means `fakedns`, anything else is a config error.
fn deserialize_dest_override<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    Vec::<String>::deserialize(d)?
        .into_iter()
        .map(|protocol| match protocol.to_ascii_lowercase().as_str() {
            "http" => Ok("http".to_owned()),
            "tls" | "https" | "ssl" => Ok("tls".to_owned()),
            "quic" => Ok("quic".to_owned()),
            "fakedns" | "fakedns+others" => Ok("fakedns".to_owned()),
            _ => Err(D::Error::custom(format!("unknown protocol: {protocol}"))),
        })
        .collect()
}

fn deserialize_domains_excluded<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<crate::routing::Domains, D::Error> {
    let items = Vec::<String>::deserialize(d)?;
    crate::routing::Domains::compile(items, &mut crate::geodata::Geodata::default())
        .map_err(|err| D::Error::custom(format!("invalid domainsExcluded: {err:#}")))
}

fn deserialize_ips_excluded<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<crate::routing::IpGroups, D::Error> {
    let items = Vec::<String>::deserialize(d)?;
    crate::routing::IpGroups::compile(items, &mut crate::geodata::Geodata::default())
        .map_err(|err| D::Error::custom(format!("invalid ipsExcluded: {err:#}")))
}

impl Sniffing {
    pub fn wants_fakedns(&self) -> bool {
        self.enabled && self.dest_override.iter().any(|p| p == "fakedns")
    }

    /// The sniffed domain to route by. `target_ip` is the real destination IP:
    /// Xray never overrides it when it is listed in `ipsExcluded`.
    pub fn routing_domain<'a>(
        &self,
        result: &'a Detected,
        target_ip: Option<IpAddr>,
    ) -> Option<&'a str> {
        result.domain.as_deref().filter(|name| {
            self.dest_override
                .iter()
                .any(|protocol| protocol == result.protocol)
                && !self.domains_excluded.matches(name)
                && !target_ip.is_some_and(|ip| self.ips_excluded.matches(ip))
        })
    }

    pub async fn tcp(
        &self,
        reader: &mut (impl AsyncRead + Unpin),
    ) -> std::io::Result<(Vec<u8>, Detected)> {
        let mut prefix = Vec::new();
        if self.enabled && !self.metadata_only {
            let deadline = Instant::now() + Duration::from_millis(200);
            // Reads land in `prefix` itself; one allocation fits a usual first
            // flight (a ClientHello with a post-quantum share is ~1.5-2 KB).
            prefix.reserve_exact(SNIFF_CHUNK);
            while prefix.len() < SNIFF_LIMIT {
                let filled = prefix.len();
                let room = SNIFF_CHUNK.min(SNIFF_LIMIT - filled);
                prefix.resize(filled + room, 0);
                let read = timeout_at(deadline, reader.read(&mut prefix[filled..])).await;
                let count = match read {
                    Ok(Ok(count)) => count,
                    Ok(Err(error)) => return Err(error),
                    Err(_) => 0,
                };
                prefix.truncate(filled + count);
                if count == 0 {
                    break;
                }
                if let Some(result) = tcp_protocol(&prefix) {
                    return Ok((prefix, result));
                }
            }
        }
        Ok((prefix, Detected::default()))
    }

    pub(crate) fn udp_bittorrent(&self, packet: &[u8]) -> bool {
        self.enabled && !self.metadata_only && (utp(packet) || dht(packet) || udp_tracker(packet))
    }

    pub fn udp_quic(&self, packet: &[u8]) -> (Detected, Option<QuicProbe>) {
        if !self.enabled || self.metadata_only {
            return (Detected::default(), None);
        }
        let mut probe = QuicProbe::default();
        if let Some(result) = probe.push(packet) {
            let pending = result.domain.is_none().then_some(probe);
            return (result, pending);
        }
        (Detected::default(), None)
    }
}

fn tcp_protocol(bytes: &[u8]) -> Option<Detected> {
    if bytes.starts_with(b"\x13BitTorrent protocol") {
        return Some(Detected {
            protocol: "bittorrent",
            domain: None,
        });
    }
    if bytes.starts_with(&[22, 3]) {
        return match RealityClientHelloProbe::from_tls_records(bytes) {
            Ok(Some(hello)) => Some(Detected {
                protocol: "tls",
                domain: hello.server_name().and_then(normalize),
            }),
            Ok(None) => None,
            Err(_) => Some(Detected::default()),
        };
    }
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"PUT ",
        b"PATCH ",
        b"HEAD ",
        b"OPTIONS ",
        b"DELETE ",
        b"CONNECT ",
        b"TRACE ",
        b"PRI ",
    ];
    if METHODS.iter().any(|method| bytes.starts_with(method)) {
        let last_nl = bytes.iter().rposition(|&b| b == b'\n')?;
        // Go parses headers bytewise; a latin-1 header or a binary body must not
        // make the sniffer wait out its whole deadline.
        let text = String::from_utf8_lossy(&bytes[..last_nl]);
        let mut saw_end = false;
        let mut domain = None;
        for raw in text.split('\n').skip(1) {
            let line = raw.trim_end_matches('\r');
            if line.is_empty() {
                saw_end = true;
                break;
            }
            if let Some((key, value)) = line.split_once(':')
                && key.eq_ignore_ascii_case("host")
            {
                domain = normalize(value.trim().split(':').next().unwrap_or_default());
                // The Host header was found; nothing more to wait for.
                saw_end = true;
                break;
            }
        }
        if domain.is_none() && !saw_end {
            return None;
        }
        let first_line = text.split('\n').next().unwrap_or_default();
        let protocol = if is_http_bittorrent_tracker(first_line) {
            "bittorrent"
        } else {
            "http"
        };
        return Some(Detected { protocol, domain });
    }
    if b"\x13BitTorrent protocol".starts_with(bytes)
        || METHODS.iter().any(|method| method.starts_with(bytes))
        || [22, 3].starts_with(bytes)
    {
        return None;
    }
    Some(Detected::default())
}

fn normalize(domain: &str) -> Option<String> {
    let name = domain.trim_end_matches('.');
    (!name.is_empty()
        && name.len() <= 253
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-_".contains(&byte)))
    .then(|| name.to_ascii_lowercase())
}

/// Detects HTTP BitTorrent tracker requests (BEP-3 announce / scrape with `info_hash=`).
fn is_http_bittorrent_tracker(request_line: &str) -> bool {
    let Some(target) = request_line.split_ascii_whitespace().nth(1) else {
        return false;
    };
    let lower = target.to_ascii_lowercase();
    (lower.contains("info_hash=") && (lower.contains("peer_id=") || lower.contains("announce")))
        || (lower.contains("/scrape?") && lower.contains("info_hash="))
}

/// Detects BEP-15 UDP BitTorrent tracker connect packets (magic 0x0000041727101980, action 0).
fn udp_tracker(packet: &[u8]) -> bool {
    const MAGIC: [u8; 8] = [0x00, 0x00, 0x04, 0x17, 0x27, 0x10, 0x19, 0x80];
    packet.len() == 16 && packet[..8] == MAGIC && packet[8..12] == [0, 0, 0, 0]
}

fn utp(data: &[u8]) -> bool {
    if data.len() < 20 || data[0] != 0x41 || data[8..12] != [0, 0, 0, 0] || data[18..20] != [0, 0] {
        return false;
    }
    let mut extension = data[1];
    let mut rest = &data[20..];
    while extension != 0 {
        if rest.len() < 2 {
            return false;
        }
        let len = usize::from(rest[1]);
        let valid_len = match extension {
            1 => len >= 4 && len.is_multiple_of(4),
            2 => len == 8,
            _ => false,
        };
        if !valid_len {
            return false;
        }
        extension = rest[0];
        let Some(next) = rest.get(2 + len..) else {
            return false;
        };
        rest = next;
    }
    rest.is_empty()
}

fn dht(packet: &[u8]) -> bool {
    fn node_id(value: &[u8]) -> bool {
        let mut valid_id = false;
        bencode_fields(value, |key, mut field| {
            if key == b"id" {
                valid_id = bencode_string(&mut field).is_some_and(|id| id.len() == 20);
            }
        })
        .is_some()
            && valid_id
    }

    if packet.first() != Some(&b'd') {
        return false;
    }
    let (mut transaction, mut kind, mut method) = (None, None, None);
    let (mut arguments, mut response) = (None, None);
    if bencode_fields(packet, |key, mut value| match key {
        b"t" => transaction = bencode_string(&mut value),
        b"y" => kind = bencode_string(&mut value),
        b"q" => method = bencode_string(&mut value),
        b"a" => arguments = Some(value),
        b"r" => response = Some(value),
        _ => {}
    })
    .is_none()
        || !transaction.is_some_and(|id| !id.is_empty())
    {
        return false;
    }
    match kind {
        Some(b"q") => {
            matches!(
                method,
                Some(
                    b"ping"
                        | b"find_node"
                        | b"get_peers"
                        | b"announce_peer"
                        | b"get"
                        | b"put"
                        | b"sample_infohashes"
                )
            ) && arguments.is_some_and(node_id)
        }
        Some(b"r") => response.is_some_and(node_id),
        _ => false,
    }
}

fn bencode_fields<'a>(
    mut input: &'a [u8],
    mut field: impl FnMut(&'a [u8], &'a [u8]),
) -> Option<()> {
    if take(&mut input, 1)? != b"d" {
        return None;
    }
    while input.first() != Some(&b'e') {
        let key = bencode_string(&mut input)?;
        let value = input;
        skip_bencode_value(&mut input, 8)?;
        field(key, &value[..value.len() - input.len()]);
    }
    take(&mut input, 1)?;
    input.is_empty().then_some(())
}

fn bencode_string<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let digits = input.iter().position(|&byte| !byte.is_ascii_digit())?;
    if digits == 0 || input[digits] != b':' || (digits > 1 && input[0] == b'0') {
        return None;
    }
    let length = input[..digits].iter().try_fold(0usize, |value, &digit| {
        value
            .checked_mul(10)?
            .checked_add(usize::from(digit - b'0'))
    })?;
    take(input, digits + 1)?;
    take(input, length)
}

fn skip_bencode_value(input: &mut &[u8], depth: usize) -> Option<()> {
    match *input.first()? {
        b'0'..=b'9' => {
            bencode_string(input)?;
        }
        b'i' => {
            take(input, 1)?;
            let end = input.iter().position(|&byte| byte == b'e')?;
            std::str::from_utf8(take(input, end)?)
                .ok()?
                .parse::<i64>()
                .ok()?;
            take(input, 1)?;
        }
        kind @ (b'd' | b'l') if depth > 0 => {
            take(input, 1)?;
            while input.first() != Some(&b'e') {
                if kind == b'd' {
                    bencode_string(input)?;
                }
                skip_bencode_value(input, depth - 1)?;
            }
            take(input, 1)?;
        }
        _ => return None,
    }
    Some(())
}

fn take<'a>(input: &mut &'a [u8], count: usize) -> Option<&'a [u8]> {
    let (item, rest) = input.split_at_checked(count)?;
    *input = rest;
    Some(item)
}

fn prefixed<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let length = usize::from(take(input, 1)?[0]);
    take(input, length)
}

fn varint(input: &mut &[u8]) -> Option<usize> {
    let length = 1 << (input.first()? >> 6);
    let bytes = take(input, length)?;
    let number = bytes[1..]
        .iter()
        .fold(u64::from(bytes[0] & 0x3f), |n, byte| {
            (n << 8) | u64::from(*byte)
        });
    usize::try_from(number).ok()
}

#[derive(Default)]
pub struct QuicProbe {
    id: Vec<u8>,
    crypto: Vec<u8>,
    present: Vec<bool>,
}

impl QuicProbe {
    pub fn push(&mut self, datagram: &[u8]) -> Option<Detected> {
        let mut packets = datagram;
        let mut matched = false;
        while let Some((rest, id, plain)) = quic_initial(packets) {
            packets = rest;
            if self.id.is_empty() {
                self.id.extend_from_slice(id);
            }
            if self.id != id {
                break;
            }
            matched = true;
            self.merge(&plain);
        }
        if !matched {
            return None;
        }
        let contiguous = self.present.iter().take_while(|byte| **byte).count();
        let bytes = &self.crypto[..contiguous];
        let mut records = vec![22, 3, 3];
        records.extend((bytes.len() as u16).to_be_bytes());
        records.extend_from_slice(bytes);
        let domain = RealityClientHelloProbe::from_tls_records(&records)
            .ok()
            .flatten()
            .and_then(|hello| hello.server_name().and_then(normalize));
        Some(Detected {
            protocol: "quic",
            domain,
        })
    }

    fn merge(&mut self, mut plaintext: &[u8]) -> Option<()> {
        while !plaintext.is_empty() {
            match varint(&mut plaintext)? {
                0 | 1 => {}
                kind @ (2 | 3) => {
                    varint(&mut plaintext)?;
                    varint(&mut plaintext)?;
                    let ranges = varint(&mut plaintext)?;
                    varint(&mut plaintext)?;
                    for _ in 0..ranges {
                        varint(&mut plaintext)?;
                        varint(&mut plaintext)?;
                    }
                    if kind == 3 {
                        for _ in 0..3 {
                            varint(&mut plaintext)?;
                        }
                    }
                }
                6 => {
                    let offset = varint(&mut plaintext)?;
                    let length = varint(&mut plaintext)?;
                    let end = offset.checked_add(length).filter(|end| *end <= 16 * 1024)?;
                    let part = take(&mut plaintext, length)?;
                    if self.crypto.len() < end {
                        self.crypto.resize(end, 0);
                        self.present.resize(end, false);
                    }
                    self.crypto[offset..end].copy_from_slice(part);
                    self.present[offset..end].fill(true);
                }
                _ => break,
            }
        }
        Some(())
    }
}

fn quic_initial(datagram: &[u8]) -> Option<(&[u8], &[u8], Vec<u8>)> {
    let mut input = datagram;
    let first = take(&mut input, 1)?[0];
    let version = u32::from_be_bytes(take(&mut input, 4)?.try_into().ok()?);
    let version = match (version, first & 0xf0) {
        (1, 0xc0) => Version::V1,
        (0x6b3343cf, 0xd0) => Version::V2,
        _ => return None,
    };
    let dcid = prefixed(&mut input)?;
    if dcid.is_empty() || dcid.len() > 20 || prefixed(&mut input)?.len() > 20 {
        return None;
    }
    let token_len = varint(&mut input)?;
    take(&mut input, token_len)?;
    let packet_len = varint(&mut input)?;
    if packet_len < 4 {
        return None;
    }
    let pn_offset = datagram.len() - input.len();
    let suite = Suite::try_from(rustls_aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256).ok()?;
    let keys = suite.keys(dcid, Side::Server, version).remote;
    let mut number = input.get(..4)?.to_vec();
    let mut first = first;
    keys.header
        .decrypt_in_place(
            input.get(4..4 + keys.header.sample_len())?,
            &mut first,
            &mut number,
        )
        .ok()?;
    let number_len = usize::from(first & 3) + 1;
    let mut header = datagram.get(..pn_offset)?.to_vec();
    header[0] = first;
    header.extend_from_slice(&number[..number_len]);
    let packet_number = number[..number_len]
        .iter()
        .fold(0, |n, byte| (n << 8) | u64::from(*byte));
    let mut encrypted = input.get(number_len..packet_len)?.to_vec();
    let plaintext = keys
        .packet
        .decrypt_in_place(packet_number, &header, &mut encrypted, None)
        .ok()?;
    let mut rest = input.get(packet_len..)?;
    while rest.first() == Some(&0) {
        rest = &rest[1..];
    }
    Some((rest, dcid, plaintext.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sniffing(value: serde_json::Value) -> Sniffing {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn dest_override_is_normalized_like_xray() {
        let s = sniffing(serde_json::json!({
            "enabled": true, "destOverride": ["HTTP", "HTTPS", "Ssl", "fakedns+others"]
        }));
        let hit = |protocol| Detected {
            protocol,
            domain: Some("a.example".into()),
        };
        assert_eq!(s.routing_domain(&hit("tls"), None), Some("a.example"));
        assert_eq!(s.routing_domain(&hit("http"), None), Some("a.example"));
        assert!(s.wants_fakedns());
        assert!(
            serde_json::from_value::<Sniffing>(serde_json::json!({"destOverride": ["bogus"]}))
                .is_err()
        );
    }

    #[test]
    fn domains_excluded_uses_xray_substring_and_prefixes() {
        let s = sniffing(serde_json::json!({
            "enabled": true, "destOverride": ["tls"],
            "domainsExcluded": ["example.com", "full:exact.test", "regexp:^cdn[0-9]+\\.x$"]
        }));
        let hit = |name: &str| Detected {
            protocol: "tls",
            domain: Some(name.into()),
        };
        assert_eq!(s.routing_domain(&hit("myexample.com"), None), None);
        assert_eq!(s.routing_domain(&hit("exact.test"), None), None);
        assert_eq!(s.routing_domain(&hit("cdn7.x"), None), None);
        assert_eq!(s.routing_domain(&hit("other.org"), None), Some("other.org"));
        // Xray treats an unknown prefix as a plain substring of the whole string
        // (`Domain_Substr`), so the config loads and the entry never matches a host.
        let bogus = sniffing(serde_json::json!({
            "enabled": true, "destOverride": ["tls"], "domainsExcluded": ["bogus:x"]
        }));
        assert_eq!(
            bogus.routing_domain(&hit("other.org"), None),
            Some("other.org")
        );
    }

    #[test]
    fn ips_excluded_disables_override() {
        let s = sniffing(serde_json::json!({
            "enabled": true, "destOverride": ["tls"], "ipsExcluded": ["10.0.0.0/8"]
        }));
        let hit = Detected {
            protocol: "tls",
            domain: Some("a.example".into()),
        };
        assert_eq!(
            s.routing_domain(&hit, Some("10.1.1.1".parse().unwrap())),
            None
        );
        assert_eq!(
            s.routing_domain(&hit, Some("8.8.8.8".parse().unwrap())),
            Some("a.example")
        );
    }

    #[test]
    fn http_with_non_utf8_header_still_yields_host() {
        let mut request = b"GET / HTTP/1.1\r\nX-Bin: ".to_vec();
        request.extend_from_slice(&[0xff, 0xfe]);
        request.extend_from_slice(b"\r\nHost: Example.com:8080\r\n\r\n");
        let detected = tcp_protocol(&request).unwrap();
        assert_eq!(detected.protocol, "http");
        assert_eq!(detected.domain.as_deref(), Some("example.com"));
    }

    #[test]
    fn http_unparseable_host_does_not_wait_for_more_data() {
        let detected = tcp_protocol(b"GET / HTTP/1.1\r\nHost: [::1]:80\r\nX: y\r\n").unwrap();
        assert_eq!(detected.protocol, "http");
        assert_eq!(detected.domain, None);
    }

    use std::sync::Arc;

    #[test]
    fn recognizes_dht_without_matching_unrelated_bencoded_data() {
        let ping = b"d1:ad2:id20:01234567890123456789e1:q4:ping1:t2:aa1:y1:qe";
        let reply = b"d1:rd2:id20:01234567890123456789e1:t2:aa1:y1:re";
        assert!(dht(ping));
        assert!(dht(reply));
        assert!(!dht(&ping[..ping.len() - 1]));
        assert!(!dht(b"d1:ad2:id5:shorte1:q4:ping1:t2:aa1:y1:qe"));
        assert!(!dht(
            b"d1:ad2:id20:01234567890123456789e1:q4:test1:t2:aa1:y1:qe"
        ));
        assert!(!dht(
            b"d1:ad2:id999999999999999999999:1ae1:q4:ping1:t2:aa1:y1:qe"
        ));
    }

    #[tokio::test]
    async fn tcp_sniff_reassembles_split_reads_and_stops_at_the_limit() {
        let sniffer = sniffing(serde_json::json!({"enabled": true, "destOverride": ["http"]}));
        let request = b"GET / HTTP/1.1\r\nHost: split.example\r\n\r\nbody";
        let (mut writer, mut reader) = tokio::io::duplex(64);
        let feed = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            for part in request.chunks(5) {
                writer.write_all(part).await.unwrap();
                tokio::task::yield_now().await;
            }
            writer
        });
        let (prefix, detected) = sniffer.tcp(&mut reader).await.unwrap();
        assert_eq!(detected.domain.as_deref(), Some("split.example"));
        assert!(request.starts_with(&prefix) && !prefix.is_empty());
        drop(feed.await.unwrap());

        // An endless header: everything up to the limit is kept, in order, then
        // the sniff gives up.
        let mut endless = b"GET / HTTP/1.1\r\n".to_vec();
        while endless.len() < SNIFF_LIMIT + 5000 {
            endless.extend_from_slice(b"X-Pad: 0123456789abcdef\r\n");
        }
        let (mut writer, mut reader) = tokio::io::duplex(SNIFF_LIMIT * 2);
        {
            use tokio::io::AsyncWriteExt;
            writer.write_all(&endless).await.unwrap();
        }
        let (prefix, detected) = sniffer.tcp(&mut reader).await.unwrap();
        assert!(detected.domain.is_none());
        assert_eq!(prefix, endless[..SNIFF_LIMIT]);

        // EOF before anything recognisable returns what was read.
        let (writer, mut reader) = tokio::io::duplex(64);
        drop(writer);
        let (prefix, _) = sniffer.tcp(&mut reader).await.unwrap();
        assert!(prefix.is_empty());
    }

    #[test]
    fn detects_tls_sni_and_reassembles_quic_initials() {
        let config = Arc::new(
            rustls::ClientConfig::builder(Arc::new(rustls_aws_lc_rs::DEFAULT_PROVIDER))
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth()
                .unwrap(),
        );
        let mut wire = Vec::new();
        let _conn = config
            .connect("probe.example.com".try_into().unwrap())
            .build(&mut wire)
            .unwrap();
        assert_eq!(
            tcp_protocol(&wire).unwrap().domain.as_deref(),
            Some("probe.example.com")
        );
        let hello = RealityClientHelloProbe::from_tls_records(&wire)
            .unwrap()
            .unwrap();
        let bytes = hello.handshake();
        let offset = bytes.len() / 2;
        for version in [Version::V1, Version::V2] {
            let mut probe = QuicProbe::default();
            let tail = initial(version, 1, offset, &bytes[offset..]);
            let head = initial(version, 0, 0, &bytes[..offset]);
            assert!(probe.push(&tail).unwrap().domain.is_none());
            let result = probe.push(&head).unwrap();
            assert_eq!(result.domain.as_deref(), Some("probe.example.com"));
            assert_eq!(result.protocol, "quic");
        }
    }

    fn initial(version: Version, number: u8, offset: usize, fragment: &[u8]) -> Vec<u8> {
        let id = b"probe-id";
        let (first, version_id): (u8, u32) = match version {
            Version::V1 => (0xc0, 1),
            Version::V2 => (0xd0, 0x6b3343cf),
            _ => unreachable!(),
        };
        let varint = |number: usize| (0x4000 | u16::try_from(number).unwrap()).to_be_bytes();
        let mut header = vec![first];
        header.extend(version_id.to_be_bytes());
        header.push(id.len() as u8);
        header.extend(id);
        header.extend([0, 0]); // Empty SCID and token.
        let payload_size = 1200 - header.len() - 2 - 1 - 16;
        header.extend(varint(payload_size + 1 + 16));
        header.push(number);
        let mut data = vec![6];
        data.extend(varint(offset));
        data.extend(varint(fragment.len()));
        data.extend(fragment);
        data.resize(payload_size, 0);
        let suite =
            Suite::try_from(rustls_aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256).unwrap();
        let keys = suite.keys(id, Side::Client, version).local;
        let tag = keys
            .packet
            .encrypt_in_place(number.into(), &header, &mut data, None)
            .unwrap();
        data.extend(tag.as_ref());
        let (first, rest) = header.split_first_mut().unwrap();
        let pn = rest.last_mut().unwrap();
        keys.header
            .encrypt_in_place(
                &data[3..3 + keys.header.sample_len()],
                first,
                std::slice::from_mut(pn),
            )
            .unwrap();
        header.extend(data);
        header
    }

    fn decode_hex(hex: &str) -> Vec<u8> {
        let bytes: Vec<u8> = hex.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        let (chunks, rem) = bytes.as_chunks::<2>();
        assert!(rem.is_empty());
        chunks
            .iter()
            .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn xray_sniff_tls_headers() {
        let cases: &[(&[u8], &str)] = &[
            (
                &[
                    0x16, 0x03, 0x01, 0x00, 0xc8, 0x01, 0x00, 0x00, 0xc4, 0x03, 0x03, 0x1a, 0xac,
                    0xb2, 0xa8, 0xfe, 0xb4, 0x96, 0x04, 0x5b, 0xca, 0xf7, 0xc1, 0xf4, 0x2e, 0x53,
                    0x24, 0x6e, 0x34, 0x0c, 0x58, 0x36, 0x71, 0x97, 0x59, 0xe9, 0x41, 0x66, 0xe2,
                    0x43, 0xa0, 0x13, 0xb6, 0x00, 0x00, 0x20, 0x1a, 0x1a, 0xc0, 0x2b, 0xc0, 0x2f,
                    0xc0, 0x2c, 0xc0, 0x30, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0x14, 0xcc, 0x13, 0xc0,
                    0x13, 0xc0, 0x14, 0x00, 0x9c, 0x00, 0x9d, 0x00, 0x2f, 0x00, 0x35, 0x00, 0x0a,
                    0x01, 0x00, 0x00, 0x7b, 0xba, 0xba, 0x00, 0x00, 0xff, 0x01, 0x00, 0x01, 0x00,
                    0x00, 0x00, 0x00, 0x16, 0x00, 0x14, 0x00, 0x00, 0x11, 0x63, 0x2e, 0x73, 0x2d,
                    0x6d, 0x69, 0x63, 0x72, 0x6f, 0x73, 0x6f, 0x66, 0x74, 0x2e, 0x63, 0x6f, 0x6d,
                    0x00, 0x17, 0x00, 0x00, 0x00, 0x23, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x14, 0x00,
                    0x12, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01,
                    0x08, 0x06, 0x06, 0x01, 0x02, 0x01, 0x00, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x12, 0x00, 0x00, 0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c, 0x02,
                    0x68, 0x32, 0x08, 0x68, 0x74, 0x74, 0x70, 0x2f, 0x31, 0x2e, 0x31, 0x00, 0x0b,
                    0x00, 0x02, 0x01, 0x00, 0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0xaa, 0xaa, 0x00,
                    0x1d, 0x00, 0x17, 0x00, 0x18, 0xaa, 0xaa, 0x00, 0x01, 0x00,
                ],
                "c.s-microsoft.com",
            ),
            (
                &[
                    0x16, 0x03, 0x01, 0x00, 0xee, 0x01, 0x00, 0x00, 0xea, 0x03, 0x03, 0xe7, 0x91,
                    0x9e, 0x93, 0xca, 0x78, 0x1b, 0x3c, 0xe0, 0x65, 0x25, 0x58, 0xb5, 0x93, 0xe1,
                    0x0f, 0x85, 0xec, 0x9a, 0x66, 0x8e, 0x61, 0x82, 0x88, 0xc8, 0xfc, 0xae, 0x1e,
                    0xca, 0xd7, 0xa5, 0x63, 0x20, 0xbd, 0x1c, 0x00, 0x00, 0x8b, 0xee, 0x09, 0xe3,
                    0x47, 0x6a, 0x0e, 0x74, 0xb0, 0xbc, 0xa3, 0x02, 0xa7, 0x35, 0xe8, 0x85, 0x70,
                    0x7c, 0x7a, 0xf0, 0x00, 0xdf, 0x4a, 0xea, 0x87, 0x01, 0x14, 0x91, 0x00, 0x20,
                    0xea, 0xea, 0xc0, 0x2b, 0xc0, 0x2f, 0xc0, 0x2c, 0xc0, 0x30, 0xcc, 0xa9, 0xcc,
                    0xa8, 0xcc, 0x14, 0xcc, 0x13, 0xc0, 0x13, 0xc0, 0x14, 0x00, 0x9c, 0x00, 0x9d,
                    0x00, 0x2f, 0x00, 0x35, 0x00, 0x0a, 0x01, 0x00, 0x00, 0x81, 0x9a, 0x9a, 0x00,
                    0x00, 0xff, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x18, 0x00, 0x16, 0x00,
                    0x00, 0x13, 0x77, 0x77, 0x77, 0x30, 0x37, 0x2e, 0x63, 0x6c, 0x69, 0x63, 0x6b,
                    0x74, 0x61, 0x6c, 0x65, 0x2e, 0x6e, 0x65, 0x74, 0x00, 0x17, 0x00, 0x00, 0x00,
                    0x23, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x14, 0x00, 0x12, 0x04, 0x03, 0x08, 0x04,
                    0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01, 0x02,
                    0x01, 0x00, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x12, 0x00,
                    0x00, 0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c, 0x02, 0x68, 0x32, 0x08, 0x68, 0x74,
                    0x74, 0x70, 0x2f, 0x31, 0x2e, 0x31, 0x75, 0x50, 0x00, 0x00, 0x00, 0x0b, 0x00,
                    0x02, 0x01, 0x00, 0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x9a, 0x9a, 0x00, 0x1d,
                    0x00, 0x17, 0x00, 0x18, 0x8a, 0x8a, 0x00, 0x01, 0x00,
                ],
                "www07.clicktale.net",
            ),
            (
                &[
                    0x16, 0x03, 0x01, 0x00, 0xe6, 0x01, 0x00, 0x00, 0xe2, 0x03, 0x03, 0x81, 0x47,
                    0xc1, 0x66, 0xd5, 0x1b, 0xfa, 0x4b, 0xb5, 0xe0, 0x2a, 0xe1, 0xa7, 0x87, 0x13,
                    0x1d, 0x11, 0xaa, 0xc6, 0xce, 0xfc, 0x7f, 0xab, 0x94, 0xc8, 0x62, 0xad, 0xc8,
                    0xab, 0x0c, 0xdd, 0xcb, 0x20, 0x6f, 0x9d, 0x07, 0xf1, 0x95, 0x3e, 0x99, 0xd8,
                    0xf3, 0x6d, 0x97, 0xee, 0x19, 0x0b, 0x06, 0x1b, 0xf4, 0x84, 0x0b, 0xb6, 0x8f,
                    0xcc, 0xde, 0xe2, 0xd0, 0x2d, 0x6b, 0x0c, 0x1f, 0x52, 0x53, 0x13, 0x00, 0x08,
                    0x13, 0x02, 0x13, 0x03, 0x13, 0x01, 0x00, 0xff, 0x01, 0x00, 0x00, 0x91, 0x00,
                    0x00, 0x00, 0x0c, 0x00, 0x0a, 0x00, 0x00, 0x07, 0x64, 0x6f, 0x67, 0x66, 0x69,
                    0x73, 0x68, 0x00, 0x0b, 0x00, 0x04, 0x03, 0x00, 0x01, 0x02, 0x00, 0x0a, 0x00,
                    0x0c, 0x00, 0x0a, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x1e, 0x00, 0x19, 0x00, 0x18,
                    0x00, 0x23, 0x00, 0x00, 0x00, 0x16, 0x00, 0x00, 0x00, 0x17, 0x00, 0x00, 0x00,
                    0x0d, 0x00, 0x1e, 0x00, 0x1c, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x08, 0x07,
                    0x08, 0x08, 0x08, 0x09, 0x08, 0x0a, 0x08, 0x0b, 0x08, 0x04, 0x08, 0x05, 0x08,
                    0x06, 0x04, 0x01, 0x05, 0x01, 0x06, 0x01, 0x00, 0x2b, 0x00, 0x07, 0x06, 0x7f,
                    0x1c, 0x7f, 0x1b, 0x7f, 0x1a, 0x00, 0x2d, 0x00, 0x02, 0x01, 0x01, 0x00, 0x33,
                    0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20, 0x2f, 0x35, 0x0c, 0xb6, 0x90,
                    0x0a, 0xb7, 0xd5, 0xc4, 0x1b, 0x2f, 0x60, 0xaa, 0x56, 0x7b, 0x3f, 0x71, 0xc8,
                    0x01, 0x7e, 0x86, 0xd3, 0xb7, 0x0c, 0x29, 0x1a, 0x9e, 0x5b, 0x38, 0x3f, 0x01,
                    0x72,
                ],
                "dogfish",
            ),
            (
                &[
                    0x16, 0x03, 0x01, 0x01, 0x03, 0x01, 0x00, 0x00, 0xff, 0x03, 0x03, 0x3d, 0x89,
                    0x52, 0x9e, 0xee, 0xbe, 0x17, 0x63, 0x75, 0xef, 0x29, 0xbd, 0x14, 0x6a, 0x49,
                    0xe0, 0x2c, 0x37, 0x57, 0x71, 0x62, 0x82, 0x44, 0x94, 0x8f, 0x6e, 0x94, 0x08,
                    0x45, 0x7f, 0xdb, 0xc1, 0x00, 0x00, 0x3e, 0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f,
                    0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0xaa, 0xc0, 0x2b, 0xc0, 0x2f, 0x00, 0x9e, 0xc0,
                    0x24, 0xc0, 0x28, 0x00, 0x6b, 0xc0, 0x23, 0xc0, 0x27, 0x00, 0x67, 0xc0, 0x0a,
                    0xc0, 0x14, 0x00, 0x39, 0xc0, 0x09, 0xc0, 0x13, 0x00, 0x33, 0x00, 0x9d, 0x00,
                    0x9c, 0x13, 0x02, 0x13, 0x03, 0x13, 0x01, 0x00, 0x3d, 0x00, 0x3c, 0x00, 0x35,
                    0x00, 0x2f, 0x00, 0xff, 0x01, 0x00, 0x00, 0x98, 0x00, 0x00, 0x00, 0x10, 0x00,
                    0x0e, 0x00, 0x00, 0x0b, 0x31, 0x30, 0x2e, 0x34, 0x32, 0x2e, 0x30, 0x2e, 0x32,
                    0x34, 0x33, 0x00, 0x0b, 0x00, 0x04, 0x03, 0x00, 0x01, 0x02, 0x00, 0x0a, 0x00,
                    0x0a, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x19, 0x00, 0x18, 0x00, 0x23,
                    0x00, 0x00, 0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e, 0x04, 0x03, 0x05, 0x03, 0x06,
                    0x03, 0x08, 0x04, 0x08, 0x05, 0x08, 0x06, 0x04, 0x01, 0x05, 0x01, 0x06, 0x01,
                    0x02, 0x03, 0x02, 0x01, 0x02, 0x02, 0x04, 0x02, 0x05, 0x02, 0x06, 0x02, 0x00,
                    0x16, 0x00, 0x00, 0x00, 0x17, 0x00, 0x00, 0x00, 0x2b, 0x00, 0x09, 0x08, 0x7f,
                    0x14, 0x03, 0x03, 0x03, 0x02, 0x03, 0x01, 0x00, 0x2d, 0x00, 0x03, 0x02, 0x01,
                    0x00, 0x00, 0x28, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20, 0x13, 0x7c,
                    0x6e, 0x97, 0xc4, 0xfd, 0x09, 0x2e, 0x70, 0x2f, 0x73, 0x5a, 0x9b, 0x57, 0x4d,
                    0x5f, 0x2b, 0x73, 0x2c, 0xa5, 0x4a, 0x98, 0x40, 0x3d, 0x75, 0x6e, 0xb4, 0x76,
                    0xf9, 0x48, 0x8f, 0x36,
                ],
                "10.42.0.243",
            ),
        ];
        for (input, want) in cases {
            let det = tcp_protocol(input).unwrap();
            assert_eq!(det.protocol, "tls");
            assert_eq!(det.domain.as_deref(), Some(*want));
        }
    }

    #[test]
    fn xray_sniff_http_headers() {
        let valid1 = "GET /tutorials/other/top-20-mysql-best-practices/ HTTP/1.1\n\
Host: net.tutsplus.com\n\
User-Agent: Mozilla/5.0\n";
        let d1 = tcp_protocol(valid1.as_bytes()).unwrap();
        assert_eq!(
            (d1.protocol, d1.domain.as_deref()),
            ("http", Some("net.tutsplus.com"))
        );

        let valid2 = "POST /foo.php HTTP/1.1\nHost: localhost\nContent-Length: 43\n\n\
first_name=John&last_name=Doe&action=Submit";
        let d2 = tcp_protocol(valid2.as_bytes()).unwrap();
        assert_eq!(
            (d2.protocol, d2.domain.as_deref()),
            ("http", Some("localhost"))
        );

        let invalid_method = "X /foo.php HTTP/1.1\nHost: localhost\n\n";
        assert_eq!(
            tcp_protocol(invalid_method.as_bytes()).unwrap().protocol,
            ""
        );

        let host_in_body = "GET /foo.php HTTP/1.1\nContent-Length: 43\n\n\
Host: localhost\nfirst_name=John";
        let d4 = tcp_protocol(host_in_body.as_bytes()).unwrap();
        assert_eq!(d4.domain, None);

        let incomplete = b"GET /tutorials/other/top-20-mysql-best-practices/ HTTP/1.1";
        assert!(tcp_protocol(incomplete).is_none());
    }

    #[test]
    fn xray_sniff_utp_cases() {
        let utp_pkt = |pkt_type: u8, ext: u8, ts_diff: u32, payload: &[u8]| {
            let mut b = vec![0u8; 20];
            b[0] = (pkt_type << 4) | 1;
            b[1] = ext;
            b[2..4].copy_from_slice(&0x4a3fu16.to_be_bytes());
            b[4..8].copy_from_slice(&0x8c3a91d2u32.to_be_bytes());
            b[8..12].copy_from_slice(&ts_diff.to_be_bytes());
            b[12..16].copy_from_slice(&0x00100000u32.to_be_bytes());
            b[16..18].copy_from_slice(&0x71eeu16.to_be_bytes());
            b[18..20].copy_from_slice(&0u16.to_be_bytes());
            b.extend_from_slice(payload);
            b
        };
        let mut wrong_ver = utp_pkt(4, 0, 0, &[]);
        wrong_ver[0] = (4 << 4) | 2;
        let dns_colliding = [
            0x41, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, b'a',
            0x02, b'c', b'o', 0x00, 0x00, 0x01, 0x00, 0x01,
        ];

        assert!(utp(&utp_pkt(4, 0, 0, &[])));
        assert!(utp(&utp_pkt(4, 1, 0, &[0, 4, 0xff, 0x00, 0xff, 0x00])));
        assert!(utp(&utp_pkt(4, 2, 0, &[0, 8, 1, 2, 3, 4, 5, 6, 7, 8])));
        assert!(!utp(&utp_pkt(4, 2, 0, &[0, 4, 1, 2, 3, 4])));
        assert!(!utp(&utp_pkt(4, 0, 0x1234, &[])));
        assert!(!utp(&utp_pkt(4, 0, 0, b"x")));
        assert!(!utp(&dns_colliding));
        assert!(!utp(&utp_pkt(0, 0, 0x5678, b"xyz")));
        assert!(!utp(&utp_pkt(2, 0, 0x5678, &[])));
        assert!(!utp(&utp_pkt(1, 0, 0x5678, &[])));
        assert!(!utp(&wrong_ver));
        assert!(!utp(&utp_pkt(5, 0, 0, &[])));
        assert!(!utp(&utp_pkt(4, 2, 0, &[])));
        assert!(!utp(&utp_pkt(4, 1, 0, &[0, 8, 0xff])));
        assert!(!utp(&utp_pkt(4, 1, 0, &[0, 3, 0xff, 0x00, 0xff])));
        assert!(!utp(&utp_pkt(4, 0, 0, &[])[..19]));
    }

    #[test]
    fn xray_sniff_quic_vectors() {
        // TestSniffQUIC
        let q1 = decode_hex(
            "cd0000000108f1fb7bcc78aa5e7203a8f86400421531fe825b19541876db6c55c38890cd73149d26\
             7a084afee6087304095417a3033df6a81bbb71d8512e7a3e16df1e277cae5df3182cb214b8fe982b\
             a3fdffbaa9ffec474547d55945f0fddbeadfb0b5243890b2fa3da45169e2bd34ec04b2e29382f48\
             d612b28432a559757504d158e9e505407a77dd34f4b60b8d3b555ee85aacd6648686802f4de25e72\
             16b19e54c5f78e8a5963380c742d861306db4c16e4f7fc94957aa50b9578a0b61f1e406b2ad5f0cd\
             3cd271c4d99476409797b0c3cb3efec256118912d4b7e4fd79d9cb9016b6e5eaa4f5e57b637b2177\
             55daf8968a4092bed0ed5413f5d04904b3a61e4064f9211b2629e5b52a89c7b19f37a713e41e2774\
             3ea6dfa736dfa1bb0a4b2bc8c8dc632c6ce963493a20c550e6fdb2475213665e9a85cfc394da9ce\
             c0cf41f0c8abed3fc83be5245b2b5aa5e825d29349f721d30774ef5bf965b540f3d8d98febe20956\
             b1fc8fa047e10e7d2f921c9c6622389e02322e80621a1cf5264e245b7276966eb02932584e3f7038\
             bd36aa908766ad3fb98344025dec18670d6db43a1c5daac00937fce7b7c7d61ff4e6efd01a2bdee\
             0ee183108b926393df4f3d74bbcbb015f240e7e346b7d01c41111a401225ce3b095ab4623a583616\
             9bf9599eeca79d1d2e9b2202b5960a09211e978058d6fc0484eff3e91ce4649a5e3ba15b906d334\
             cf66e28d9ff575406e1ae1ac2febafd72870b6f5d58fc5fb949cb1f40feb7c1d9ce5e71b",
        );
        let d = QuicProbe::default().push(&q1).unwrap();
        assert_eq!(
            (d.protocol, d.domain.as_deref()),
            ("quic", Some("www.google.com"))
        );

        // TestSniffQUICComplex negative cases
        for hex in [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "23000000000000000000000000000000000000000000000000000000000000000000000000000000acb84a797d4044c9",
            "240106ec000000000000000e47505373ea4dcaef2f4b4c31acb84a797d4044c9eb58b8693dd70c27eb58b8693dd7dde2",
            "4500004a8e2d40003f1146392a2a2d03080808081eea00350036a8175ad4010000010000000000000675706461746504636f64650c76697375616c73747564696f03636f6d0000010001",
            "548439ba3a0cffd27dabe08ebf9e603dd4801781e133b1a0276d29a047c3b8856adcced0067c4b11a08985bf93c05863305bd4b43ee9168cd5fdae0c392ff74ae06ce13e8d97dabec81ee927a844fa840f781edf9deb22f3162bf77009b3f5800c5e45539ac104368e7df8ba",
            "53f4144825dab3ba251b83d0089e910210bec1a6507cca92ad9ff539cc21f6c75e3551ca44003d9a",
            "528dc5524c03e7517949422cc3f6ffbfff74b2ec30a87654a71a",
            "cb00000001081c8c6d5aeb53d54400000090709b8600000000000000000000000000000000",
            "cb00000001081c8c6d5aeb53d54400000090709b86",
        ] {
            assert!(
                QuicProbe::default().push(&decode_hex(hex)).is_none(),
                "expected None for negative packet len={}",
                hex.len() / 2
            );
        }

        // TestSniffQUICPacketNumberLength4
        let pn4 = decode_hex(
            "c60000000108fa6cc47e912693590000449e5ea65fc129945b27f59f0b18f737a53e44f322681ece\
             c36beeb943293db0ed751bd86413a840f9b9e9be718f3e2dba1100a8bab3a21e1541580ffd98e79a\
             a89fa723e8d3a46f7876504c82b9ef3a081b0f8cb551370d9801ee86da77f09eec5aa19b7bf580a8\
             0ded3c9c83378285177115fd30b350c2a596ae265b3b538a81c183c0cfd13eabecfbbeb38416a5b1\
             9259731b838842c0eb33e646b9bb1f672043e90de33c3442151ee8db7d9cd66238f769f4486432ac2\
             8785a5083c616539f8320321060f64f9a0dc6af718754d645892397ff32956c4c1c97d0d9e44cdfa8\
             d1a0ad90c3bbb7810b2196d638fd772a172a9510ea12ef12fe4050c5678851be26ec6ea6ab11824c\
             c86ce071d110f72816166c01622c0207e9d97f8867ec7c63149e974c5a81db9cb5e0061cff271353\
             8daa1c9ad1382ab7d883ecc85158dc76587793b258b4b0aded3f4c12b515a9183ee419b304cf748f\
             c321f15b3f80cc53da1b889d1ac06b996d35e8d01306885851ad253083f37d0d588c9f619da25f6e\
             b8360b846bc26913af616e2c3eabce9dbb61f7dc96b6dcb79e19905ac9ba8f3938d03f8a3647403d\
             c919f37bb585a0d67b7ce955547d15c82eed6d94b04dfa009eaf8b30448e1450043c48845acb4fef\
             cf29bdd55ec14e395d0e8cd8400ffdda5a58747c6e8a66d0dc5fb25f3615081b2b546e004079573e\
             99290f5daf72705ca495707468dd26d94c7f04d7e6f89d8148ecbab67c8c0062984e0ba025395273\
             70a2a157a58eab342ad671641812ed35b4a52ba07d244d9b5d64e29f012133d21fa4afa31645c21f\
             6d836ad937bb75f7177768b5f94bb77e95aaf9a85f8fb7e599d482724f694cf5d7d3f61bfca89279\
             4bdcb3de7a5f321db8120560bc32b8839c0a5994917c151cc6bd4c1614c5f117e637c19dab7cff28\
             c4848c3b328eb97e49cefded2d44a824f2705807770c2ef9dd07f0fe0198659ad062e1889e280e5f\
             3d1c52a92ef27d4565ebae9b9a18a803b70f38e5db237ed99583d8952c79492e35e1f1c41664f1f4\
             5566126a7ec44a90004b015b893aa805fcd772737fb8dbbe7af56b9eac288ef6cab7cbb6f7a3c0b2\
             9a43bc84b6280def0f7d727b3238cba3eda2e2d110de87ad0f10e25a60783cdb0c05116df5359b19\
             b40007812b898d03dc1d697690761856d785b83ac95778db69c3df7a8f0e092ee6ed2c9c189ebe40\
             734b02cee2d02599e931d4cc560d38a7ec355b9f339b932613ee18f8162e8d3cb81301bfc6d726b7\
             c26ec96d5edcaf0de171563482ed2f2de3001dbca2aee1029fdaece4340fd2d5ae8333819d5ece7c\
             9d3f77f99a81fccd1fbcc3ea585c1538e0363141e0fd20338a193695377987afacd0baf1f0dce11b\
             4bbf29965109bddb508e8a0974c08906d4ea340d51af376c3dda55bf97e3ba5d688533980e127046\
             79bb18d0ef4ddd5b3af1b7676528c4bf4a84c84d40892715c0a8808ad51d6ebcc6469da708d6953e\
             9ddcfbd19bae90e9b078f1b6641401b979304b0ef52b1441e1797ed366bb0519ca8bf9c6eba72518\
             647d0a1400ca66a20fdd8e3ff06ee52c199bd8f941b1722a0bbf8c15447452788ba81a68431f735d\
             99e8a80691ef64d1bf470350c8878aed3e2421223d0ba6a3d84928c8e6db0972263df9da49b8f5",
        );
        assert_eq!(
            QuicProbe::default().push(&pn4).unwrap().domain.as_deref(),
            Some("www.google.com")
        );

        // TestSniffQUICComplex Handshake[1]: packet 1 (incomplete), packet 1+2 ("dns.google")
        let h1_p1 = decode_hex(
            "cb00000001088ca3be26059ca269000044d088950f316207d551c91c88d791557c440a1918432253\
             6d2c900034358c1b3964f2d2935337b8d044d35bf62b4eea9ceaac64121aa634c7cd28630722d169\
             fa0f215b940d47d7996ca56f0d463dbf97a4a1b5818c5297a26fe58f5553dfb513ad589750a61682\
             f229996555c7121c8bf48b06b68ab06427b01af485d832f9894099a20d3baadcff7b1cf07e2c059d\
             3e7ba88d4ad35ef0ffea1fdc6ac3db271dfcca892a41ab25284936225c9bc593ce242b11b8abed4a\
             8df902987eef0c6d90669e3606f47dd6ad05f44ba3a0cd356854261bbb1e2d8f6b83cc57cfa57eda\
             3e5d7181b6ec418f6eeca81c259a33e4b0a913de720f2f8782764766ac9602a7f52a1082ec3da30d\
             befcf38c781a3e033810c4f2babf9b72adf7164159d98142181492e4468c0e10ab29013bf238e736\
             0e09767ca49d59a9eb18f06a372bad711fefa90295f8e0839b1080570648212b321e5bd6f614bf0d\
             3dc2817628b0c052a32820c16cb7f531c49244c48eb1429625246f9c164ae4ee1e83eaa8ff0eef1a\
             cf5a3d8ca88f1e4597db5ba5c0cb23d6100dd53da4f439ae64c4d3d43d1fbb5677f4fdc3bd2c2948\
             dfc7e0be1a33c842033da15529cfd3cae00da68343d835db867f746854804410ba68f0dd7711b0fe\
             55817b83f6ce1a12ad38acf2a3156f819f0dc68ea799c05583d9728f2856577811b260dba40d6c5e\
             82c9e558c5b8f3f4599caf05ea591118e0b80ad621e0a76e4926047593a896752cb168420cb1b02d\
             4211de5e5b7c891f319b5c0cf687e1d261a01f2acbade6bd73cd1ade0a02e240e9351384e1a6868c\
             21a4878f39f0fa94ee1e36c5a46449241a3fe0147ff50176787eca7f3a936c901aeef56770bff74f\
             eecb985e6670d20dfd8ed17952dca5a5292213345c61db09bb5bcf5bf74565f61f9dccab51a289c3\
             160ffe4a9b29cc76ea46778d9317a890efea2ad905f4219463a3baca3c02f5c3682634be7c2e86e3\
             66272a8263fec8e871644a79299d4aa74f1b1414b2f963cce6e059978faf813625af7869c1dec920\
             35478c0e46dc66d938d4131aca27a59b2103b8cefa8e08aeb44b53b205b932902aea8d519faaaa12\
             e354a6f532b4f716d7929e655dc2e98b494a99153854af5732a2659f2c21e4069896a1835ad05c5e\
             53781cab16599cf4af47c196deeff9115c80d13f93aeb28b08023e6a1d3cf7da2a4457a9e443176b\
             cdfef8f8de630c02bd0efdc5ddda56ad8f6b47edbda6353205e6e655f690092a48deb7f8a5254a7d\
             778e07216cd97dfefcf740c1acd2977ef0fa17f798ea9752bae46e3aa3ec9b13f4c95c20a7839b84\
             09000fa1f17e8dc46cc05c41bff696ee03c0371cae8638e8018ff4ebedd9f27d56443e534a72dd3d\
             18a64790b676ddd060376759fa4a12ffc17f4be83492126ec1dc0fcd4aefef73a0b9c443ec3532b9\
             a66b1a60daacf45e6557115edc0cc4d08758754a44beffedaa0d1265e50beed1a01752904ee3f7e7\
             06ed290b1a79071b142105b7c02e692ff318710e3ce9c3b9ec557cdecef173796417341ada414faa\
             06b52adf645db454b56468ccf0da50a942ebc09487797cb45a085ec1e2e06fcd1f5b72eac291955a\
             62e5aa379a374aea3a0dec3e4e0ba1dde350a94c72dbea7505922e26e99d62f751c2b301413a73fb\
             6b20a36052151473ebecd04d0a771ec326957bc28c2020fdf6f01d9abed69b3c3e73168b404a1748\
             b15310b167396da01c7d",
        );
        let h1_p2 = decode_hex(
            "c700000001088ca3be26059ca269000044d00a7e7a252620d0fdfb63c0c193d6a9fe6a36aa9ce1b2\
             9dfa5f11f2567850b88384a2cc682eca2e292749365b833e5f7540019cd4f3143ed078aec07990b0\
             d6ece18310403e73e1fe2975a8f9cb05796fa6196faaba3ee12a22b63a28a624cf4f7bedd44de000\
             dc5ea698c65664df995b7d5fade0aab1cf0ecc5afd5ecb8fb80deecae3a8c97c20171f00ac3b5dc9\
             a9027ca9c25571c72bb32070f6e3fb583560b0da6041b72e0a9601b8ad17d3c45e9dcc059f9f4758\
             e8c35a839a9f6f4c501cb64e32e886fc733bc51069fbe4406f04d908285974c387d5b3e5f0f67494\
             1d05993bf8bda0d5ffd8c4fb528e150ff4bf37e38bd9c6346816fe360d4a206da81e815c1f790518\
             4b6146b33427c6e38f1179981c18b82a3544442dd997c182d956037ae8f106eaf67ba133e7f15f15\
             50b257d431f01ba0472659c6a5c2e6ff5e4ce9e692f4ef9fb169a75df4eb13f0b20e1994f3f8687b\
             dca300c7e749af7b7a3b6597a6b950fe378a68c77766fdabe95248ed41d37805756b7ffa9cee0898\
             bd661f6657cbf1af9aa8c7e437d432ca854c95307e6a7dfb6504ee3f7852fb3c246d168a03810b6c\
             3d4e3d40bdee3def579effb66563f5bac98cfa1b071cd6f33e425e016bb3514a183b72cb3a393e9e\
             519ba60e2177c98f530835e3b6eab78cdcb8abdbc769bc07e10c8e38bea710d5de1bdb2fa8d0d9b1\
             9e8cc31d16725a696e55342c89b667497e3d7f90e48f8503d8ead2a32a1930c3b24a4a9dcf2d8ec7\
             81705dd97d7df6e26828712fe42114419d5b8346bd86c239bd02f34e55f71400cb10c1fac7d8efa1\
             a2ab258c17ace4288c8576ab92447b648fd15f4e038ec1c81a135e3bbb6f581a994c6a4902aeb1b5\
             588cb1b5b53c8540296d96b6d2eccd67bae9609233f36304b5186d4698b88bb3ce8b1191a62b9904\
             36cf10718fd5759cb2281ac122f49ccbef8a3206348c1a930e7fc4bb498a11d89374e1480c7b8725\
             b5f65e8c8d6f58da17f9134abce77eb9a6fcda514e7d3ab2e3610f86945f0dca519a3844da1b3a4b\
             0e03c80528a2f79be478d07ff26166e30294bf0e69bf07a5bbd6d879adf6d618a1ec836502340898\
             0bf67f0525a2fdee97fccc38fe104d4f58ed15e3671dfedf684856a27fbe286adba40ff0336def93\
             f0174e9e35d341f5de73190d330d72227db9a866b69418e17e8e19ec884c1ffe2f0ad6deec37c9d4\
             9d536d0242fab282b0cf86cc9b15341757e0d361bddcbe5cbb062b3148d7c3c62af5c5dd5922a499\
             20f351647030f62ed16929a404aa514fcbc38e67ba4f275e02a04c486b1a8e5b5efda197fd63e6f4\
             1fdeffa652c690dd6b00ca65df3688672ead9744f7d631e42e3b42f3ed1bff51b30f89211a7467cd\
             e65eab3659af7690cf307420a5823f31999d8f63c6c6ba0296ed4a46d5df6404f8db33e7252cc6bf\
             cf7f55fee1f1e3b0573b6c6615793ff0691b7cfd23c195f66eb333d7efb0cfb74cf159787f87ad01\
             fc131c6763bb1117bbfb8c2e8197ffba6b8c747565b1332bdbd6553b840939c2f98aa8eb1c549491\
             c640e012fc549852fa7a93f81e5db152c761fc7d01bce0325619965c09f6730a162e7be53af7d9ce\
             4b5ac0f4eb487361d2ac231d4ce92e5d9a084bc7b609ccf60056ecc82cd0c06a088cfbcf7d764b31\
             09331c42f989da82b05cfe4c134a6784e664fa67a89c0624e3cc73ccfdea3f292db28f7c7b1b109f\
             680f6b537f135c62f764",
        );
        let mut h1_concat = h1_p1.clone();
        h1_concat.extend_from_slice(&h1_p2);
        assert!(QuicProbe::default().push(&h1_p1).unwrap().domain.is_none());
        let d_h1 = QuicProbe::default().push(&h1_concat).unwrap();
        assert_eq!(
            (d_h1.protocol, d_h1.domain.as_deref()),
            ("quic", Some("dns.google"))
        );

        // Trailing zero padding between coalesced Initial packets
        let mut h1_padded = h1_p1;
        h1_padded.extend_from_slice(&[0u8; 32]);
        h1_padded.extend_from_slice(&h1_p2);
        let d_padded = QuicProbe::default().push(&h1_padded).unwrap();
        assert_eq!(d_padded.domain.as_deref(), Some("dns.google"));
    }
}
