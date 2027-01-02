use std::future::Future;
use std::mem::MaybeUninit;
use std::net::IpAddr;
use std::sync::OnceLock;
use std::task::Poll;
use std::time::Duration;

use rustls::quic::{DirectionalKeys, Side, Suite, Version};
use serde::{Deserialize, Deserializer, de::Error as _};
use tokio::io::{AsyncRead, AsyncReadExt};

/// Bytes read per attempt while sniffing a TCP stream, and the initial buffer.
const SNIFF_CHUNK: usize = 4096;
/// The most a TCP sniff reads before it gives up on the protocol.
const SNIFF_LIMIT: usize = 16 * 1024;
/// Maximum time spent waiting for pending bytes while sniffing a TCP stream.
const SNIFF_TIMEOUT: Duration = Duration::from_millis(200);

const OVERRIDE_HTTP: u8 = 1 << 0;
const OVERRIDE_TLS: u8 = 1 << 1;
const OVERRIDE_QUIC: u8 = 1 << 2;
const OVERRIDE_FAKEDNS: u8 = 1 << 3;
const OVERRIDE_SSH: u8 = 1 << 4;
const OVERRIDE_RDP: u8 = 1 << 5;
const OVERRIDE_DNS: u8 = 1 << 6;
const OVERRIDE_DTLS: u8 = 1 << 7;

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Sniffing {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, deserialize_with = "deserialize_dest_override")]
    dest_override: u8,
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
fn deserialize_dest_override<'de, D: Deserializer<'de>>(d: D) -> Result<u8, D::Error> {
    let mut mask = 0u8;
    for protocol in Vec::<String>::deserialize(d)? {
        let bit = if protocol.eq_ignore_ascii_case("http") {
            OVERRIDE_HTTP
        } else if protocol.eq_ignore_ascii_case("tls")
            || protocol.eq_ignore_ascii_case("https")
            || protocol.eq_ignore_ascii_case("ssl")
        {
            OVERRIDE_TLS
        } else if protocol.eq_ignore_ascii_case("quic") {
            OVERRIDE_QUIC
        } else if protocol.eq_ignore_ascii_case("fakedns")
            || protocol.eq_ignore_ascii_case("fakedns+others")
        {
            OVERRIDE_FAKEDNS
        } else if protocol.eq_ignore_ascii_case("ssh") {
            OVERRIDE_SSH
        } else if protocol.eq_ignore_ascii_case("rdp") {
            OVERRIDE_RDP
        } else if protocol.eq_ignore_ascii_case("dns") {
            OVERRIDE_DNS
        } else if protocol.eq_ignore_ascii_case("dtls") {
            OVERRIDE_DTLS
        } else {
            return Err(D::Error::custom(format!("unknown protocol: {protocol}")));
        };
        mask |= bit;
    }
    Ok(mask)
}

fn deserialize_domains_excluded<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<crate::routing::Domains, D::Error> {
    let items = Vec::<String>::deserialize(d)?;
    crate::routing::Domains::compile(items, &mut crate::geodata::Geodata::shared())
        .map_err(|err| D::Error::custom(format!("invalid domainsExcluded: {err:#}")))
}

fn deserialize_ips_excluded<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<crate::routing::IpGroups, D::Error> {
    let items = Vec::<String>::deserialize(d)?;
    crate::routing::IpGroups::compile(items, &mut crate::geodata::Geodata::shared())
        .map_err(|err| D::Error::custom(format!("invalid ipsExcluded: {err:#}")))
}

impl Sniffing {
    pub fn content_sniffing_enabled(&self) -> bool {
        self.enabled && !self.metadata_only
    }

    #[inline]
    pub fn wants_fakedns(&self) -> bool {
        self.enabled && (self.dest_override & OVERRIDE_FAKEDNS != 0)
    }

    /// The sniffed domain to route by. `target_ip` is the real destination IP:
    /// Xray never overrides it when it is listed in `ipsExcluded`.
    pub fn routing_domain<'a>(
        &self,
        result: &'a Detected,
        target_ip: Option<IpAddr>,
    ) -> Option<&'a str> {
        result.domain.as_deref().filter(|name| {
            // Only HTTP trackers have both a BitTorrent verdict and a Host.
            let bit = match result.protocol {
                "http" | "bittorrent" => OVERRIDE_HTTP,
                "tls" => OVERRIDE_TLS,
                "quic" => OVERRIDE_QUIC,
                "fakedns" => OVERRIDE_FAKEDNS,
                "ssh" => OVERRIDE_SSH,
                "rdp" => OVERRIDE_RDP,
                "dns" => OVERRIDE_DNS,
                "dtls" => OVERRIDE_DTLS,
                _ => 0,
            };
            (self.dest_override & bit != 0)
                && !self.domains_excluded.matches_normalized(name)
                && !target_ip.is_some_and(|ip| self.ips_excluded.matches(ip))
        })
    }

    pub async fn tcp(
        &self,
        reader: &mut (impl AsyncRead + Unpin),
    ) -> std::io::Result<(Vec<u8>, Detected)> {
        let mut prefix = Vec::new();
        if self.enabled && !self.metadata_only {
            // Lazily armed on the first `Poll::Pending` so already-buffered sockets
            // pay zero `Instant::now()` / timer-wheel registration overhead.
            let mut sleep = std::pin::pin!(None::<tokio::time::Sleep>);
            // Reads land in `prefix` spare capacity via `read_buf` (no 4 KB zero-fill);
            // one allocation fits a usual first flight (a ClientHello with a PQ share is ~1.5-2 KB).
            prefix.reserve_exact(SNIFF_CHUNK);
            while prefix.len() < SNIFF_LIMIT {
                let filled = prefix.len();
                let remaining = SNIFF_LIMIT - filled;
                if prefix.capacity() == filled {
                    prefix.reserve_exact(SNIFF_CHUNK.min(remaining));
                }
                let cap_rem = (prefix.capacity() - filled).min(remaining);
                let count = {
                    let mut limited = (&mut *reader).take(cap_rem as u64);
                    let mut read_fut = std::pin::pin!(limited.read_buf(&mut prefix));
                    std::future::poll_fn(|cx| match read_fut.as_mut().poll(cx) {
                        Poll::Ready(res) => Poll::Ready(res),
                        Poll::Pending => {
                            if sleep.is_none() {
                                sleep.as_mut().set(Some(tokio::time::sleep(SNIFF_TIMEOUT)));
                            }
                            match sleep.as_mut().as_pin_mut().unwrap().poll(cx) {
                                Poll::Ready(()) => Poll::Ready(Ok(0)),
                                Poll::Pending => Poll::Pending,
                            }
                        }
                    })
                    .await?
                };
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
        self.enabled
            && !self.metadata_only
            && (utp(packet)
                || dht(packet)
                || udp_tracker(packet)
                || packet.starts_with(b"BT-SEARCH * HTTP/1.1\r\n"))
    }

    pub fn udp_quic(&self, packet: &[u8]) -> (Detected, Option<QuicProbe>) {
        if !self.enabled || self.metadata_only || !is_quic_initial_header(packet) {
            return (Detected::default(), None);
        }
        let mut probe = QuicProbe::default();
        if let Some(result) = probe.push(packet) {
            let pending = result.domain.is_none().then_some(probe);
            return (result, pending);
        }
        (Detected::default(), None)
    }

    pub fn udp_dns(&self, packet: &[u8]) -> Option<Detected> {
        (self.enabled && !self.metadata_only && dns_query(packet)).then_some(Detected {
            protocol: "dns",
            domain: None,
        })
    }

    pub fn udp_dtls(&self, packet: &[u8]) -> Option<Detected> {
        (self.enabled && !self.metadata_only && dtls(packet)).then_some(Detected {
            protocol: "dtls",
            domain: None,
        })
    }

    pub fn udp_protocol(&self, packet: &[u8]) -> Option<Detected> {
        if !self.enabled || self.metadata_only {
            return None;
        }
        if dtls(packet) {
            return Some(Detected {
                protocol: "dtls",
                domain: None,
            });
        }
        if dns_query(packet) {
            return Some(Detected {
                protocol: "dns",
                domain: None,
            });
        }
        None
    }
}

const BT_HANDSHAKE_PREFIX: &[u8] = b"\x13BitTorrent protocol";
const SSH_PREFIXES: &[&[u8]] = &[b"SSH-2.0-", b"SSH-1.99-"];

enum ClientHelloSni<'a> {
    Complete(Option<&'a str>),
    Incomplete,
    Invalid,
}

/// Zero-allocation RFC 8446 / TLS 1.2+ ClientHello SNI scanner operating directly
/// on a TLS Handshake message slice (starting with msg_type `0x01` + 24-bit length).
fn scan_client_hello_sni(handshake: &[u8]) -> ClientHelloSni<'_> {
    if handshake.len() < 4 {
        return ClientHelloSni::Incomplete;
    }
    if handshake[0] != 0x01 {
        return ClientHelloSni::Invalid;
    }
    let hs_len =
        ((handshake[1] as usize) << 16) | ((handshake[2] as usize) << 8) | (handshake[3] as usize);
    if hs_len < 34 || hs_len > SNIFF_LIMIT {
        return ClientHelloSni::Invalid;
    }
    let total_len = hs_len + 4;
    if handshake.len() < total_len {
        return ClientHelloSni::Incomplete;
    }
    let body = &handshake[4..total_len];
    // legacy_version (2 bytes) + random (32 bytes)
    if body[0] != 3 || !(1..=4).contains(&body[1]) {
        return ClientHelloSni::Invalid;
    }
    let mut pos = 34usize;
    // legacy_session_id
    let Some(&sid_len) = body.get(pos) else {
        return ClientHelloSni::Invalid;
    };
    pos += 1 + usize::from(sid_len);
    if pos + 2 > body.len() {
        return ClientHelloSni::Invalid;
    }
    // cipher_suites
    let cs_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2 + cs_len;
    let Some(&comp_len) = body.get(pos) else {
        return ClientHelloSni::Invalid;
    };
    // legacy_compression_methods
    pos += 1 + usize::from(comp_len);
    if pos > body.len() {
        return ClientHelloSni::Invalid;
    }
    if pos == body.len() {
        return ClientHelloSni::Complete(None);
    }
    // extensions
    if pos + 2 > body.len() {
        return ClientHelloSni::Invalid;
    }
    let ext_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2;
    if pos + ext_len > body.len() {
        return ClientHelloSni::Invalid;
    }
    let exts = &body[pos..pos + ext_len];
    let mut epos = 0usize;
    while epos < exts.len() {
        if epos + 4 > exts.len() {
            return ClientHelloSni::Invalid;
        }
        let ext_type = u16::from_be_bytes([exts[epos], exts[epos + 1]]);
        let elen = usize::from(u16::from_be_bytes([exts[epos + 2], exts[epos + 3]]));
        epos += 4;
        if epos + elen > exts.len() {
            return ClientHelloSni::Invalid;
        }
        if ext_type == 0x0000 {
            let ext = &exts[epos..epos + elen];
            if ext.len() < 2 {
                return ClientHelloSni::Invalid;
            }
            let list_len = usize::from(u16::from_be_bytes([ext[0], ext[1]]));
            if 2 + list_len > ext.len() {
                return ClientHelloSni::Invalid;
            }
            let names = &ext[2..2 + list_len];
            let mut npos = 0usize;
            while npos < names.len() {
                if npos + 3 > names.len() {
                    return ClientHelloSni::Invalid;
                }
                let name_type = names[npos];
                let name_len = usize::from(u16::from_be_bytes([names[npos + 1], names[npos + 2]]));
                npos += 3;
                if npos + name_len > names.len() {
                    return ClientHelloSni::Invalid;
                }
                if name_type == 0 {
                    return match std::str::from_utf8(&names[npos..npos + name_len]) {
                        Ok(sni) => ClientHelloSni::Complete(Some(sni)),
                        Err(_) => ClientHelloSni::Invalid,
                    };
                }
                npos += name_len;
            }
            return ClientHelloSni::Complete(None);
        }
        epos += elen;
    }
    ClientHelloSni::Complete(None)
}

/// Scans a TLS record stream for a ClientHello SNI. Single-record ClientHellos
/// (the common case) are scanned in-place with zero heap allocations; fragmented
/// multi-record ClientHellos reassemble only the handshake bytes needed.
fn scan_tls_records_sni(bytes: &[u8]) -> Option<Detected> {
    if bytes.len() < 2 {
        return None;
    }
    if bytes[1] != 3 {
        return Some(Detected::default());
    }
    if bytes.len() >= 3 && !(1..=4).contains(&bytes[2]) {
        return Some(Detected::default());
    }
    if bytes.len() < 5 {
        return None;
    }
    let first_rec_len = usize::from(u16::from_be_bytes([bytes[3], bytes[4]]));
    if first_rec_len == 0 || first_rec_len > 16384 {
        return Some(Detected::default());
    }
    if first_rec_len >= 6 {
        if bytes.len() < 11 {
            return None;
        }
        if bytes[5] != 0x01 || bytes[9] != 3 || !(1..=4).contains(&bytes[10]) {
            return Some(Detected::default());
        }
        if 5 + first_rec_len > bytes.len() {
            return None;
        }
        let hs_len = ((bytes[6] as usize) << 16) | ((bytes[7] as usize) << 8) | (bytes[8] as usize);
        let total_hs = hs_len + 4;
        if total_hs <= first_rec_len {
            return match scan_client_hello_sni(&bytes[5..5 + first_rec_len]) {
                ClientHelloSni::Complete(sni) => Some(Detected {
                    protocol: "tls",
                    domain: sni.and_then(normalize),
                }),
                ClientHelloSni::Incomplete => None,
                ClientHelloSni::Invalid => Some(Detected::default()),
            };
        }
    }

    // Rare path: ClientHello is fragmented across multiple TLS Handshake records.
    let mut off = 0usize;
    let mut handshake = Vec::new();
    let mut expected_len: Option<usize> = None;
    while off < bytes.len() {
        if bytes.len() - off < 5 {
            return None;
        }
        let hdr = &bytes[off..off + 5];
        if hdr[0] != 22 || hdr[1] != 3 || !(1..=4).contains(&hdr[2]) {
            return Some(Detected::default());
        }
        let rec_len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
        if rec_len == 0 || rec_len > 16384 {
            return Some(Detected::default());
        }
        if bytes.len() - off - 5 < rec_len {
            return None;
        }
        off += 5;
        let payload = &bytes[off..off + rec_len];
        off += rec_len;
        if handshake.len() + payload.len() > SNIFF_LIMIT + 4 {
            return Some(Detected::default());
        }
        handshake.extend_from_slice(payload);
        if expected_len.is_none() && handshake.len() >= 4 {
            if handshake[0] != 0x01 {
                return Some(Detected::default());
            }
            let hs_len = ((handshake[1] as usize) << 16)
                | ((handshake[2] as usize) << 8)
                | (handshake[3] as usize);
            if hs_len < 34 || hs_len > SNIFF_LIMIT {
                return Some(Detected::default());
            }
            expected_len = Some(hs_len + 4);
        }
        if let Some(exp) = expected_len
            && handshake.len() >= exp
        {
            return match scan_client_hello_sni(&handshake[..exp]) {
                ClientHelloSni::Complete(sni) => Some(Detected {
                    protocol: "tls",
                    domain: sni.and_then(normalize),
                }),
                ClientHelloSni::Incomplete => None,
                ClientHelloSni::Invalid => Some(Detected::default()),
            };
        }
    }
    None
}

fn tcp_protocol(bytes: &[u8]) -> Option<Detected> {
    let &first = bytes.first()?;
    match first {
        22 => scan_tls_records_sni(bytes),
        0x13 => {
            if bytes.starts_with(BT_HANDSHAKE_PREFIX) {
                Some(Detected {
                    protocol: "bittorrent",
                    domain: None,
                })
            } else if BT_HANDSHAKE_PREFIX.starts_with(bytes) {
                None
            } else {
                Some(Detected::default())
            }
        }
        b'S' => {
            if SSH_PREFIXES.iter().any(|prefix| bytes.starts_with(prefix)) {
                Some(Detected {
                    protocol: "ssh",
                    domain: None,
                })
            } else if SSH_PREFIXES.iter().any(|prefix| prefix.starts_with(bytes)) {
                None
            } else {
                Some(Detected::default())
            }
        }
        0x03 => {
            if bytes.len() < 2 {
                return None;
            }
            if bytes[1] != 0x00 {
                return Some(Detected::default());
            }
            if bytes.len() < 6 {
                return None;
            }
            let tpkt_len = u16::from_be_bytes([bytes[2], bytes[3]]);
            if tpkt_len >= 11 && bytes[5] == 0xe0 {
                Some(Detected {
                    protocol: "rdp",
                    domain: None,
                })
            } else {
                Some(Detected::default())
            }
        }
        b'G' | b'P' | b'H' | b'O' | b'D' | b'C' | b'T' => {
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
                // Scan headers forward from byte 0, stopping immediately at the first
                // complete `Host:` header line or empty header terminator line (`\r\n`/`\n`).
                let first_nl = bytes.iter().position(|&b| b == b'\n')?;
                let first_line_bytes = bytes[..first_nl]
                    .strip_suffix(b"\r")
                    .unwrap_or(&bytes[..first_nl]);
                let mut pos = first_nl + 1;
                let mut saw_end = false;
                let mut domain = None;
                while let Some(rel_nl) = bytes[pos..].iter().position(|&b| b == b'\n') {
                    let raw = &bytes[pos..pos + rel_nl];
                    pos += rel_nl + 1;
                    let line = raw.strip_suffix(b"\r").unwrap_or(raw);
                    if line.is_empty() {
                        saw_end = true;
                        break;
                    }
                    if line.len() >= 5 && line[4] == b':' && line[..4].eq_ignore_ascii_case(b"host")
                    {
                        let trimmed = trim_ascii_bytes(&line[5..]);
                        let host_bytes = match trimmed.iter().position(|&b| b == b':') {
                            Some(i) => &trimmed[..i],
                            None => trimmed,
                        };
                        domain = std::str::from_utf8(host_bytes).ok().and_then(normalize);
                        // The Host header was found; nothing more to wait for.
                        saw_end = true;
                        break;
                    }
                }
                if domain.is_none() && !saw_end {
                    return None;
                }
                let protocol = if std::str::from_utf8(first_line_bytes)
                    .is_ok_and(is_http_bittorrent_tracker)
                {
                    "bittorrent"
                } else {
                    "http"
                };
                Some(Detected { protocol, domain })
            } else if METHODS.iter().any(|method| method.starts_with(bytes)) {
                None
            } else {
                Some(Detected::default())
            }
        }
        _ => Some(Detected::default()),
    }
}

#[inline]
fn trim_ascii_bytes(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn normalize(domain: &str) -> Option<String> {
    let name = domain.trim_end_matches('.');
    (!name.is_empty()
        && name.len() <= 253
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_')))
    .then(|| name.to_ascii_lowercase())
}

/// BEP 3 uses 20 raw octets for both identifiers, not 20 URL characters.
/// Reject malformed escapes instead of counting a literal '%' as data.
fn tracker_id(value: &str) -> bool {
    let mut bytes = value.bytes();
    for _ in 0..20 {
        match bytes.next() {
            Some(b'%') => {
                if !bytes.next().is_some_and(|b| b.is_ascii_hexdigit())
                    || !bytes.next().is_some_and(|b| b.is_ascii_hexdigit())
                {
                    return false;
                }
            }
            Some(b) if b.is_ascii_graphic() => (),
            _ => return false,
        }
    }
    bytes.next().is_none()
}

/// Only whole parameter names in the request target count, not values or headers.
fn is_http_bittorrent_tracker(request_line: &str) -> bool {
    let mut parts = request_line.split_ascii_whitespace();
    let (Some("GET"), Some(target)) = (parts.next(), parts.next()) else {
        return false;
    };
    let Some((raw_path, query)) = target.split_once('?') else {
        return false;
    };
    // Support both origin-form (`/announce?...`) and proxy absolute-URI (`http://host/announce?...`).
    let path = if raw_path
        .get(..7)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("http://"))
    {
        let rest = &raw_path[7..];
        match rest.find('/') {
            Some(i) => &rest[i..],
            None => "/",
        }
    } else {
        raw_path
    };
    if !path.starts_with('/') || target.contains('#') {
        return false;
    }
    let mut hash = false;
    let mut peer = false;
    for param in query.split('&') {
        let Some((name, value)) = param.split_once('=') else {
            continue;
        };
        let decoded = percent_encoding::percent_decode(name.as_bytes());
        hash |= decoded.clone().eq(b"info_hash".iter().copied()) && tracker_id(value);
        peer |= decoded.eq(b"peer_id".iter().copied()) && tracker_id(value);
    }
    hash && (peer
        || path
            .rsplit('/')
            .next()
            .is_some_and(|s| s.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("scrape"))))
}

/// Detects BEP-15 UDP BitTorrent tracker `connect` (action 0) and unambiguous
/// `announce` (action 1 with Azureus-style peer_id) packets.
fn udp_tracker(packet: &[u8]) -> bool {
    const MAGIC: [u8; 8] = [0x00, 0x00, 0x04, 0x17, 0x27, 0x10, 0x19, 0x80];
    if packet.len() >= 16 && packet[..8] == MAGIC && packet[8..12] == [0, 0, 0, 0] {
        return true;
    }
    // BEP-15 announce: 8-byte non-zero connection_id, action=1, 4-byte tx_id,
    // 20-byte info_hash, 20-byte peer_id (36..56), downloaded/left/uploaded (56..80),
    // event (80..84, 0..=3), ip (84..88), key (88..92), num_want (92..96), port (96..98).
    if packet.len() >= 98
        && packet[..8] != [0; 8]
        && packet[8..12] == [0, 0, 0, 1]
        && u32::from_be_bytes([packet[80], packet[81], packet[82], packet[83]]) <= 3
        && u16::from_be_bytes([packet[96], packet[97]]) != 0
    {
        let peer_id = &packet[36..56];
        // Azureus-style peer_id: `-XXdddd-` (e.g. `-qB4520-`, `-TR3000-`, `-UT355S-`).
        if peer_id[0] == b'-'
            && peer_id[7] == b'-'
            && peer_id[1..3].iter().all(u8::is_ascii_alphabetic)
            && peer_id[3..7].iter().all(u8::is_ascii_alphanumeric)
        {
            return true;
        }
    }
    false
}

fn utp(data: &[u8]) -> bool {
    let Some((header, mut rest)) = data.split_at_checked(20) else {
        return false;
    };
    let syn = match header[0] {
        0x41 => true,  // ST_SYN v1
        0x01 => false, // ST_DATA v1
        _ => return false,
    };
    if syn
        && (header[8..12] != [0, 0, 0, 0]
            || header[12..16] == [0, 0, 0, 0]
            || header[18..20] != [0, 0])
    {
        return false;
    }
    let mut extension = header[1];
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
    if !syn {
        return rest.starts_with(BT_HANDSHAKE_PREFIX);
    }
    // A TURN ChannelData frame on channel 0x41xx has the same first bytes
    // as a SYN. Its length occupies the uTP connection ID (possibly padded
    // to a 4-byte boundary per RFC 5766 §11.4).
    let id = u16::from_be_bytes([header[2], header[3]]);
    let turn_len = usize::from(id);
    rest.is_empty()
        && id != 0
        && turn_len != data.len() - 4
        && turn_len.next_multiple_of(4) != data.len() - 4
        && !dns_query(data)
}

/// Validates an RFC 1035 wire-format DNS name starting at `start`, returning
/// the byte offset immediately after the name in `data`. Zero allocations.
fn validate_dns_name(data: &[u8], start: usize) -> Option<usize> {
    let mut pos = start;
    let mut end_pos = None;
    let mut jumps = 0u8;
    let mut total_len = 0usize;
    loop {
        let &len_byte = data.get(pos)?;
        match len_byte & 0xC0 {
            0x00 => {
                if len_byte == 0 {
                    return Some(end_pos.unwrap_or(pos + 1));
                }
                let label_len = usize::from(len_byte);
                total_len += label_len + 1;
                if total_len > 255 || pos + 1 + label_len >= data.len() {
                    return None;
                }
                pos += 1 + label_len;
            }
            0xC0 => {
                let &lo = data.get(pos + 1)?;
                let ptr = (usize::from(len_byte & 0x3F) << 8) | usize::from(lo);
                // Compression pointers must reference an earlier offset in the packet
                // and cannot form a cycle.
                if ptr >= pos || ptr < 12 || jumps >= 16 {
                    return None;
                }
                if end_pos.is_none() {
                    end_pos = Some(pos + 2);
                }
                pos = ptr;
                jumps += 1;
            }
            _ => return None,
        }
    }
}

/// Zero-allocation RFC 1035 DNS query wire validator.
fn dns_query(data: &[u8]) -> bool {
    if data.len() < 12 {
        return false;
    }
    // QR == 0 (query), Z == 0, RCODE == 0, valid standard OPCODE.
    if data[2] & 0x80 != 0 || data[3] & 0x4f != 0 {
        return false;
    }
    let opcode = (data[2] >> 3) & 0x0f;
    if !matches!(opcode, 0 | 1 | 2 | 4 | 5) {
        return false;
    }
    let questions = usize::from(u16::from_be_bytes([data[4], data[5]]));
    let answers = usize::from(u16::from_be_bytes([data[6], data[7]]));
    let authorities = usize::from(u16::from_be_bytes([data[8], data[9]]));
    let additionals = usize::from(u16::from_be_bytes([data[10], data[11]]));
    let total_rrs = answers + authorities + additionals;
    if questions == 0 || 12 + questions * 5 + total_rrs * 11 > data.len() {
        return false;
    }

    let mut pos = 12;
    for _ in 0..questions {
        let Some(next) = validate_dns_name(data, pos) else {
            return false;
        };
        if next + 4 > data.len() {
            return false;
        }
        pos = next + 4;
    }
    for _ in 0..total_rrs {
        let Some(next) = validate_dns_name(data, pos) else {
            return false;
        };
        if next + 10 > data.len() {
            return false;
        }
        let rdlen = usize::from(u16::from_be_bytes([data[next + 8], data[next + 9]]));
        pos = next + 10;
        if pos + rdlen > data.len() {
            return false;
        }
        pos += rdlen;
    }
    pos == data.len()
}

fn dtls(packet: &[u8]) -> bool {
    packet.len() >= 13
        && packet[0] == 0x16
        && packet[1] == 0xfe
        && matches!(packet[2], 0xfc | 0xfd | 0xff)
}

fn dht(packet: &[u8]) -> bool {
    if packet.first() != Some(&b'd') {
        return false;
    }
    let (mut transaction, mut kind, mut method) = (None, None, None);
    let (mut arguments, mut response, mut error) = (None, None, None);
    let parsed = bencode_fields(packet, |key, mut value| {
        // Reject ambiguous envelopes, including duplicate message types.
        let previous = match key {
            b"t" => transaction.replace(bencode_string(&mut value)?),
            b"y" => kind.replace(bencode_string(&mut value)?),
            b"q" => method.replace(bencode_string(&mut value)?),
            b"a" => arguments.replace(value),
            b"r" => response.replace(value),
            b"e" => error.replace(value),
            _ => return Some(()),
        };
        previous.is_none().then_some(())
    });
    if parsed.is_none() || !transaction.is_some_and(|t| (1..=16).contains(&t.len())) {
        return false;
    }
    match (kind, method, arguments, response, error) {
        (Some(b"q"), Some(name), Some(args), None, None) => dht_query(name, args).is_some(),
        (Some(b"r"), None, None, Some(result), None) => {
            let mut id = false;
            bencode_fields(result, |key, mut value| {
                if key == b"id" {
                    if id || bencode_string(&mut value)?.len() != 20 {
                        return None;
                    }
                    id = true;
                }
                Some(())
            })
            .is_some()
                && id
        }
        (Some(b"e"), None, None, None, Some(list)) => {
            // KRPC error: [integer code, message]. The list was already
            // structurally validated inside the enclosing dictionary.
            let Some(mut items) = list.strip_prefix(b"l") else {
                return false;
            };
            bencode_int(&mut items).is_some() && bencode_string(&mut items).is_some()
        }
        _ => false,
    }
}

fn dht_query(name: &[u8], args: &[u8]) -> Option<()> {
    let (mut id, mut target, mut hash, mut token) = (false, false, false, false);
    let (mut port, mut implied) = (None, None);
    let (mut key, mut seq, mut sig, mut salt, mut cas, mut value) =
        (false, false, false, false, false, false);
    bencode_fields(args, |field, mut raw| {
        let (seen, valid) = match field {
            b"id" => (&mut id, bencode_string(&mut raw)?.len() == 20),
            b"target" => (&mut target, bencode_string(&mut raw)?.len() == 20),
            b"info_hash" => (&mut hash, bencode_string(&mut raw)?.len() == 20),
            b"token" => (&mut token, !bencode_string(&mut raw)?.is_empty()),
            b"k" => (&mut key, bencode_string(&mut raw)?.len() == 32),
            b"sig" => (&mut sig, bencode_string(&mut raw)?.len() == 64),
            b"salt" => (&mut salt, bencode_string(&mut raw)?.len() <= 64),
            b"seq" => (&mut seq, bencode_int(&mut raw)? >= 0),
            b"cas" => (&mut cas, bencode_int(&mut raw)? >= 0),
            b"v" => (&mut value, true),
            b"port" => {
                let p = u16::try_from(bencode_int(&mut raw)?).ok()?;
                return port.replace(p).is_none().then_some(());
            }
            b"implied_port" => {
                let flag = bencode_int(&mut raw)?;
                return (matches!(flag, 0 | 1) && implied.replace(flag).is_none()).then_some(());
            }
            _ => return Some(()),
        };
        (valid && !std::mem::replace(seen, true)).then_some(())
    })?;
    let valid = match name {
        b"ping" => true,
        b"find_node" | b"get" | b"sample_infohashes" => target,
        b"get_peers" => hash,
        b"announce_peer" => hash && token && port.is_some_and(|p| p != 0 || implied == Some(1)),
        b"put" => token && value && (!(key || seq || sig || salt || cas) || (key && seq && sig)),
        _ => false,
    };
    (id && valid).then_some(())
}

fn bencode_fields<'a>(
    mut input: &'a [u8],
    mut field: impl FnMut(&'a [u8], &'a [u8]) -> Option<()>,
) -> Option<()> {
    if take(&mut input, 1)? != b"d" {
        return None;
    }
    while input.first() != Some(&b'e') {
        let key = bencode_string(&mut input)?;
        let value = input;
        skip_bencode_value(&mut input, 8)?;
        field(key, &value[..value.len() - input.len()])?;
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

fn bencode_int(input: &mut &[u8]) -> Option<i64> {
    if take(input, 1)? != b"i" {
        return None;
    }
    let end = input.iter().position(|&b| b == b'e')?;
    let digits = take(input, end)?;
    if digits.starts_with(b"+")
        || digits.starts_with(b"-0")
        || (digits.len() > 1 && digits[0] == b'0')
    {
        return None;
    }
    take(input, 1)?;
    std::str::from_utf8(digits).ok()?.parse().ok()
}

fn skip_bencode_value(input: &mut &[u8], depth: usize) -> Option<()> {
    match *input.first()? {
        b'0'..=b'9' => {
            bencode_string(input)?;
        }
        b'i' => {
            bencode_int(input)?;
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

const QUIC_MAX_CRYPTO: usize = 16 * 1024;
const QUIC_BITSET_WORDS: usize = QUIC_MAX_CRYPTO / 64;
const QUIC_STACK_PLAIN_LEN: usize = 1600;

#[inline]
fn quic_initial_suite() -> Option<Suite> {
    static SUITE: OnceLock<Option<Suite>> = OnceLock::new();
    *SUITE.get_or_init(|| {
        Suite::try_from(rustls_aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256).ok()
    })
}

/// Fast 5-byte QUIC v1 / v2 Initial long-header check to reject non-QUIC UDP
/// packets before constructing `QuicProbe` or touching stack decryption buffers.
#[inline]
fn is_quic_initial_header(packet: &[u8]) -> bool {
    if packet.len() < 5 {
        return false;
    }
    let version = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
    matches!((version, packet[0] & 0xf0), (1, 0xc0) | (0x6b3343cf, 0xd0))
}

/// SAFETY: `len <= N` and the first `len` bytes of `buf` must have been initialized.
#[inline]
unsafe fn assume_init_prefix<const N: usize>(buf: &MaybeUninit<[u8; N]>, len: usize) -> &[u8] {
    debug_assert!(len <= N);
    unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), len) }
}

pub struct QuicProbe {
    id: [u8; 20],
    id_len: u8,
    cached_keys: Option<(Version, DirectionalKeys)>,
    /// Stores reassembled raw CRYPTO handshake bytes starting at offset 0.
    crypto: Vec<u8>,
    present: Option<Box<[u64; QUIC_BITSET_WORDS]>>,
    max_end: usize,
}

impl Default for QuicProbe {
    fn default() -> Self {
        Self {
            id: [0u8; 20],
            id_len: 0,
            cached_keys: None,
            crypto: Vec::new(),
            present: None,
            max_end: 0,
        }
    }
}

#[inline]
fn set_present_bits(bits: &mut [u64; QUIC_BITSET_WORDS], start: usize, end: usize) {
    if start >= end {
        return;
    }
    let first_word = start / 64;
    let last_word = (end - 1) / 64;
    let first_mask = !0u64 << (start % 64);
    let last_bit = end % 64;
    let last_mask = if last_bit == 0 {
        !0u64
    } else {
        (1u64 << last_bit) - 1
    };
    if first_word == last_word {
        bits[first_word] |= first_mask & last_mask;
    } else {
        bits[first_word] |= first_mask;
        for w in &mut bits[first_word + 1..last_word] {
            *w = !0u64;
        }
        bits[last_word] |= last_mask;
    }
}

#[inline]
fn contiguous_present(bits: &[u64; QUIC_BITSET_WORDS], max_end: usize) -> usize {
    let words = max_end.div_ceil(64);
    for (i, &w) in bits[..words].iter().enumerate() {
        if w != !0u64 {
            return (i * 64 + w.trailing_ones() as usize).min(max_end);
        }
    }
    max_end
}

impl QuicProbe {
    pub fn push(&mut self, datagram: &[u8]) -> Option<Detected> {
        if !is_quic_initial_header(datagram) {
            return None;
        }
        let mut packets = datagram;
        let mut matched = false;
        let mut plain_stack = MaybeUninit::<[u8; QUIC_STACK_PLAIN_LEN]>::uninit();
        let mut plain_heap = Vec::new();
        while let Some((rest, plain_len, used_heap)) =
            self.decrypt_initial(packets, &mut plain_stack, &mut plain_heap)
        {
            packets = rest;
            matched = true;
            let plain = if used_heap {
                &plain_heap[..plain_len]
            } else {
                // SAFETY: `decrypt_initial` initialized `payload.len() <= QUIC_STACK_PLAIN_LEN`
                // bytes in `plain_stack` and decrypted in-place returning `plain_len <= payload.len()`.
                unsafe { assume_init_prefix(&plain_stack, plain_len) }
            };
            // Fast path: single-packet contiguous offset==0 ClientHello with zero heap allocs.
            if self.max_end == 0
                && let Some(domain) = try_single_packet_sni(plain)
            {
                return Some(Detected {
                    protocol: "quic",
                    domain: Some(domain),
                });
            }
            self.merge(plain);
        }
        if !matched {
            return None;
        }
        let contiguous = self
            .present
            .as_deref()
            .map_or(0, |bits| contiguous_present(bits, self.max_end));
        let domain = if contiguous > 0 {
            match scan_client_hello_sni(&self.crypto[..contiguous]) {
                ClientHelloSni::Complete(sni) => sni.and_then(normalize),
                ClientHelloSni::Incomplete | ClientHelloSni::Invalid => None,
            }
        } else {
            None
        };
        Some(Detected {
            protocol: "quic",
            domain,
        })
    }

    fn decrypt_initial<'a>(
        &mut self,
        datagram: &'a [u8],
        plain_stack: &mut MaybeUninit<[u8; QUIC_STACK_PLAIN_LEN]>,
        plain_heap: &mut Vec<u8>,
    ) -> Option<(&'a [u8], usize, bool)> {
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
        if self.id_len != 0 && &self.id[..usize::from(self.id_len)] != dcid {
            return None;
        }
        let token_len = varint(&mut input)?;
        take(&mut input, token_len)?;
        let packet_len = varint(&mut input)?;
        if packet_len < 4 {
            return None;
        }
        let pn_offset = datagram.len() - input.len();
        let can_reuse = self.id_len != 0
            && self
                .cached_keys
                .as_ref()
                .is_some_and(|(v, _)| *v == version);
        let mut fresh_keys = None;
        let keys: &DirectionalKeys = if can_reuse {
            &self.cached_keys.as_ref().unwrap().1
        } else {
            let suite = quic_initial_suite()?;
            fresh_keys.insert(suite.keys(dcid, Side::Server, version).remote)
        };
        let mut number = [0u8; 4];
        number.copy_from_slice(input.get(..4)?);
        let mut first = first;
        keys.header
            .decrypt_in_place(
                input.get(4..4 + keys.header.sample_len())?,
                &mut first,
                &mut number,
            )
            .ok()?;
        let number_len = usize::from(first & 3) + 1;
        let header_len = pn_offset + number_len;
        let mut header_stack = [0u8; 128];
        let mut header_heap;
        let header: &[u8] = if header_len <= header_stack.len() {
            header_stack[..pn_offset].copy_from_slice(datagram.get(..pn_offset)?);
            header_stack[0] = first;
            header_stack[pn_offset..header_len].copy_from_slice(&number[..number_len]);
            &header_stack[..header_len]
        } else {
            header_heap = Vec::with_capacity(header_len);
            header_heap.extend_from_slice(datagram.get(..pn_offset)?);
            header_heap[0] = first;
            header_heap.extend_from_slice(&number[..number_len]);
            &header_heap
        };
        let packet_number = number[..number_len]
            .iter()
            .fold(0, |n, byte| (n << 8) | u64::from(*byte));
        let payload = input.get(number_len..packet_len)?;
        let (plain_len, used_heap) = if payload.len() <= QUIC_STACK_PLAIN_LEN {
            let ptr = plain_stack.as_mut_ptr().cast::<u8>();
            // SAFETY: `payload.len() <= QUIC_STACK_PLAIN_LEN`, `ptr` points to
            // `QUIC_STACK_PLAIN_LEN` writable bytes in `plain_stack`, and `payload`
            // cannot alias `plain_stack`; copying `payload.len()` bytes initializes
            // `0..payload.len()` before constructing the mutable slice.
            let buf = unsafe {
                std::ptr::copy_nonoverlapping(payload.as_ptr(), ptr, payload.len());
                std::slice::from_raw_parts_mut(ptr, payload.len())
            };
            let len = keys
                .packet
                .decrypt_in_place(packet_number, header, buf, None)
                .ok()?
                .len();
            (len, false)
        } else {
            plain_heap.clear();
            plain_heap.extend_from_slice(payload);
            let len = keys
                .packet
                .decrypt_in_place(packet_number, header, plain_heap, None)
                .ok()?
                .len();
            (len, true)
        };
        if self.id_len == 0 {
            self.id[..dcid.len()].copy_from_slice(dcid);
            self.id_len = dcid.len() as u8;
        }
        if let Some(derived) = fresh_keys {
            self.cached_keys = Some((version, derived));
        }
        let mut rest = input.get(packet_len..)?;
        while rest.first() == Some(&0) {
            rest = &rest[1..];
        }
        Some((rest, plain_len, used_heap))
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
                    let end = offset
                        .checked_add(length)
                        .filter(|end| *end <= QUIC_MAX_CRYPTO)?;
                    let part = take(&mut plaintext, length)?;
                    if self.crypto.len() < end {
                        self.crypto.resize(end, 0);
                    }
                    self.crypto[offset..end].copy_from_slice(part);
                    let present = self.present.get_or_insert_with(|| {
                        vec![0u64; QUIC_BITSET_WORDS]
                            .into_boxed_slice()
                            .try_into()
                            .expect("bitset length matches QUIC_BITSET_WORDS")
                    });
                    set_present_bits(present, offset, end);
                    if end > self.max_end {
                        self.max_end = end;
                    }
                }
                _ => break,
            }
        }
        Some(())
    }
}

/// Attempts to extract SNI directly from a single decrypted Initial packet whose
/// CRYPTO frame starts at `offset == 0` without allocating a reassembly buffer.
fn try_single_packet_sni(mut plaintext: &[u8]) -> Option<String> {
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
                let part = take(&mut plaintext, length)?;
                if offset == 0
                    && let ClientHelloSni::Complete(Some(sni)) = scan_client_hello_sni(part)
                {
                    return normalize(sni);
                }
                return None;
            }
            _ => break,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::server::RealityClientHelloProbe;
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
    fn tracker_checks_whole_query_names_and_keeps_http_host() {
        let http = sniffing(serde_json::json!({"enabled": true, "destOverride": ["http"]}));
        let excluded = sniffing(
            serde_json::json!({"enabled": true, "destOverride": ["http"], "domainsExcluded": ["tracker.test"]}),
        );
        for path in [
            "/ann?peer_id=-UT2210-012345678901&info_hash=%FF0123456789012345678",
            "/?info%5fhash=01234567890123456789&peer%5Fid=%00%25%2B01234567890123456",
            "/a/scrape.php?info_hash=01234567890123456789",
            "/scrape?info_hash=01234567890123456789&info_hash=abcdefghij0123456789",
        ] {
            let req = format!("GET {path} HTTP/1.1\r\nHost: TRACKER.test:80\r\n\r\n");
            let req = req.as_bytes();
            for i in 1..req.len() - 4 {
                assert!(tcp_protocol(&req[..i]).is_none());
            }
            let hit = tcp_protocol(req).unwrap();
            assert_eq!(hit.protocol, "bittorrent");
            assert_eq!(http.routing_domain(&hit, None), Some("tracker.test"));
            assert_eq!(excluded.routing_domain(&hit, None), None);
            assert_eq!(Sniffing::default().routing_domain(&hit, None), None);
        }
        let id = "01234567890123456789";
        for line in [
            format!("POST /announce?info_hash={id}&peer_id={id}"),
            format!("GET /announce?info_hash={id}"),
            format!("GET /?previous_info_hash={id}&peer_id={id}"),
            format!("GET /?info_hash={id}&no_peer_id={id}"),
            format!("GET /?q=info_hash={id}&peer_id={id}"),
            format!("GET /?info%zzhash={id}&peer_id={id}"),
            format!("GET /?info_hash={id}&peer_id="),
            format!("GET /scrape/page?info_hash={id}"),
            format!("GET /?info_hash={id}&q=/scrape?"),
            format!("GET /?info_hash={id}&peer_id=tablet"),
            format!("GET /?info_hash=short&peer_id={id}"),
            format!("GET /scrape?info_hash={id}x"),
            "GET /scrape?info_hash=0123456789012345678".into(),
            "GET /scrape?info_hash=01234567890123456%zz".into(),
            "GET /scrape?info_hash=0123456789012345678%".into(),
            "GET /status?info_hash=help&peer_id=tablet".into(),
            "GET http://tracker.example.com/announce?info_hash=x&peer_id=y".into(),
            "GET http://tracker.example.com/Scrape?info_hash=x".into(),
        ] {
            let req = format!("{line} HTTP/1.1\r\nX-Note: info_hash={id}&peer_id={id}\r\n\r\n");
            assert_eq!(
                tcp_protocol(req.as_bytes()).unwrap().protocol,
                "http",
                "{line}"
            );
        }
    }

    #[test]
    fn dht_validates_krpc_method_fields_and_datagram_boundaries() {
        let query = |method: &str, extra: &str| {
            let data = format!(
                "d1:ad2:id20:01234567890123456789{extra}e1:q{}:{method}1:t2:aa1:y1:qe",
                method.len()
            );
            dht(data.as_bytes())
        };
        let hash = "9:info_hash20:12345678901234567890";
        for name in ["find_node", "sample_infohashes", "get"] {
            assert!(query(name, "6:target20:12345678901234567890"));
            assert!(!query(name, "6:target4:abcd"));
            assert!(!query(name, ""));
        }
        assert!(query("get_peers", hash));
        assert!(!query("get_peers", ""));
        for (port, ok) in [
            ("4:porti6881e", true),
            ("12:implied_porti1e4:porti0e", true),
            ("4:porti0e", false),
            ("4:porti65536e", false),
            ("4:porti01e", false),
            ("12:implied_porti1e", false),
        ] {
            assert_eq!(
                query("announce_peer", &format!("{hash}{port}5:token1:x")),
                ok,
                "{port}"
            );
        }
        assert!(!query("announce_peer", &format!("{hash}4:porti80e")));
        assert!(query("put", "5:token1:t1:vd1:xi3ee"));
        let mutable = format!("1:k32:{}3:seqi1e5:token1:t1:v1:x", "a".repeat(32));
        assert!(!query("put", &mutable));
        assert!(query(
            "put",
            &format!("{mutable}3:sig64:{}", "b".repeat(64))
        ));
        assert!(!query("put", "5:token1:t"));
        assert!(!query("ping", "2:id20:01234567890123456789"));
        let error = b"d1:eli201e12:Server Errore1:t2:aa1:y1:ee";
        assert!(dht(error));
        for i in 0..error.len() {
            assert!(!dht(&error[..i]));
        }
        assert!(!dht(b"d1:eli201ee1:t2:aa1:y1:ee"));
        assert!(!dht(b"d1:eli201e1:xe1:t2:aa1:y1:eex"));
        assert!(!dht(b"d1:eli201e1:xe1:t2:aa1:y1:e1:y1:ee"));
        assert!(!dht(b"d1:eli201e1:xe1:t17:123456789012345671:y1:ee"));
    }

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

    fn utp_pkt(pkt_type: u8, ext: u8, ts_diff: u32, payload: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 20];
        b[0] = (pkt_type << 4) | 1;
        b[1] = ext;
        b[2..4].copy_from_slice(&0x4a3fu16.to_be_bytes());
        b[4..8].copy_from_slice(&0x8c3a91d2u32.to_be_bytes());
        b[8..12].copy_from_slice(&ts_diff.to_be_bytes());
        b[12..16].copy_from_slice(&0x00100000u32.to_be_bytes());
        b[16..18].copy_from_slice(&0x71eeu16.to_be_bytes());
        b.extend_from_slice(payload);
        b
    }

    #[test]
    fn utp_data_recognizes_peer_handshake_only_with_content_sniffing() {
        let s = sniffing(serde_json::json!({"enabled": true}));
        let mut data = utp_pkt(0, 0, 0x5678, b"\x13BitTorrent protocol");
        data[18..20].copy_from_slice(&42u16.to_be_bytes());
        assert!(s.udp_bittorrent(&data));
        assert!(!Sniffing::default().udp_bittorrent(&data));
        let metadata = sniffing(serde_json::json!({"enabled": true, "metadataOnly": true}));
        assert!(!metadata.udp_bittorrent(&data));
    }

    #[test]
    fn utp_data_recognizes_handshake_after_extensions() {
        let s = sniffing(serde_json::json!({"enabled": true}));
        let mut data = utp_pkt(0, 1, 0, &[2, 4, 1, 0, 0, 0]);
        data.extend([0, 8, 1, 2, 3, 4, 5, 6, 7, 8]);
        data.extend_from_slice(b"\x13BitTorrent protocol\x00\x00");
        assert!(s.udp_bittorrent(&data));
    }

    #[test]
    fn utp_data_requires_v1_and_handshake_at_payload_start() {
        let s = sniffing(serde_json::json!({"enabled": true}));
        assert!(!s.udp_bittorrent(b"ordinary UDP application message"));
        assert!(!s.udp_bittorrent(&utp_pkt(0, 0, 0, b"")));
        assert!(!s.udp_bittorrent(&utp_pkt(0, 0, 0, b"ordinary application payload")));
        assert!(!s.udp_bittorrent(&utp_pkt(0, 0, 0, b"\x13BitTorrent protoco")));
        assert!(!s.udp_bittorrent(&utp_pkt(0, 0, 0, b"x\x13BitTorrent protocol")));
        let mut data = utp_pkt(0, 0, 0, b"\x13BitTorrent protocol");
        for header in [0x02, 0x11, 0x21, 0x31, 0x41] {
            data[0] = header;
            assert!(!s.udp_bittorrent(&data), "type/version {header:#x}");
        }
    }

    #[test]
    fn utp_data_rejects_invalid_or_truncated_extensions() {
        let s = sniffing(serde_json::json!({"enabled": true}));
        for ext in [2, 3] {
            let mut data = utp_pkt(0, ext, 0, &[0, 4, 1, 2, 3, 4]);
            data.extend_from_slice(b"\x13BitTorrent protocol");
            assert!(!s.udp_bittorrent(&data));
        }
        let mut data = utp_pkt(0, 1, 0, &[1, 4, 1, 0, 0, 0, 0]);
        assert!(!s.udp_bittorrent(&data));
        data.push(24);
        data.extend_from_slice(b"\x13BitTorrent protocol");
        assert!(!s.udp_bittorrent(&data));
    }

    #[test]
    fn web_rtc_and_game_datagrams_are_not_bittorrent() {
        let sniff = sniffing(serde_json::json!({"enabled": true}));
        for packet in [
            // STUN binding request, TURN ChannelData, and RTP with a dynamic payload type.
            b"\x00\x01\x00\x00\x21\x12\xa4\x42abcdefghijkl".as_slice(),
            b"\x41\x00\x00\x10\x80\x60\0\x01\0\0\0\0\0\0\0\x01data",
            b"\x80\x60\0\x01\0\0\0\0\0\0\0\x01audio frame",
            b"\xff\xff\xff\xffTSource Engine Query\0",
            b"\xff\xff\xff\xffgetstatus\n",
            // RakNet unconnected ping starts with the same byte as uTP DATA.
            b"\x01\0\0\0\0\0\0\0\0\0\xff\xff\0\xfe\xfe\xfe\xfe\xfd\xfd\xfd\xfd\x12\x34\x56\x78abcdefgh",
        ] {
            assert!(!sniff.udp_bittorrent(packet), "{packet:?}");
        }
    }

    #[test]
    fn udp_discovery_tracker_and_non_torrent_collisions() {
        let sniff = sniffing(serde_json::json!({"enabled": true}));
        let meta = sniffing(serde_json::json!({"enabled": true, "metadataOnly": true}));
        let lsd = b"BT-SEARCH * HTTP/1.1\r\nPort: 6881\r\nInfohash: 0123456789abcdef0123456789abcdef01234567\r\n\r\n";
        let connect = b"\x00\x00\x04\x17\x27\x10\x19\x80\0\0\0\0abcdextension";
        for data in [lsd.as_slice(), connect, &connect[..16]] {
            assert!(sniff.udp_bittorrent(data));
            assert!(!meta.udp_bittorrent(data));
            assert!(!Sniffing::default().udp_bittorrent(data));
        }
        let mut turn = utp_pkt(4, 0, 0, &[]);
        turn[2..4].copy_from_slice(&16u16.to_be_bytes());
        let mut announce = *connect;
        announce[11] = 1;
        let dns = b"\x41\x00\x01\x00\x00\x01\0\0\0\0\0\0\x02io\0\0\x01\0\x01";
        assert!(dns_query(dns));
        for data in [
            turn.as_slice(),
            dns,
            &announce,
            &connect[..15],
            b"M-SEARCH * HTTP/1.1\r\n",
            b"BT-SEARCH * HTTP/1.1\r",
            b"\x00\x01\0\0\x21\x12\xa4\x42abcdefghijkl",
            &[0; 98],
        ] {
            assert!(!sniff.udp_bittorrent(data));
        }
    }

    #[test]
    #[ignore = "bounded fuzz input on stdin"]
    fn fuzz_bittorrent() {
        use std::io::Read;
        let mut data = Vec::new();
        std::io::stdin().take(65535).read_to_end(&mut data).unwrap();
        let sniff = sniffing(serde_json::json!({"enabled":true}));
        let _ = sniff.udp_bittorrent(&data);
        let _ = is_http_bittorrent_tracker(&String::from_utf8_lossy(&data));
    }

    #[test]
    fn xray_sniff_utp_cases() {
        let mut syn_with_ack = utp_pkt(4, 0, 0, &[]);
        syn_with_ack[19] = 1;
        assert!(!utp(&syn_with_ack));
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

        // Padded TURN ChannelData frames (RFC 5766 §11.4): 13..=16 byte payload padded to 16 bytes.
        for padded_len in 13u16..=16 {
            let mut turn = utp_pkt(4, 0, 0, &[]);
            turn[2..4].copy_from_slice(&padded_len.to_be_bytes());
            assert!(
                !utp(&turn),
                "TURN ChannelData len {padded_len} must not match uTP"
            );
        }
        // Generic 20-byte binary packet with zeroed wnd_size must not match uTP ST_SYN.
        let mut zero_wnd = utp_pkt(4, 0, 0, &[]);
        zero_wnd[12..16].copy_from_slice(&[0, 0, 0, 0]);
        assert!(!utp(&zero_wnd));
    }

    #[test]
    fn http_tracker_supports_absolute_uri_and_case_insensitive_scrape() {
        let id = "01234567890123456789";
        for line in [
            format!("GET http://tracker.example.com/announce?info_hash={id}&peer_id={id}"),
            format!("GET HTTP://tracker.example.com:8080/ann?info_hash={id}&peer_id={id}"),
            format!("GET http://tracker.example.com/Scrape?info_hash={id}"),
            format!("GET /SCRAPE.php?info_hash={id}"),
        ] {
            let req = format!("{line} HTTP/1.1\r\nHost: tracker.example.com\r\n\r\n");
            assert_eq!(
                tcp_protocol(req.as_bytes()).unwrap().protocol,
                "bittorrent",
                "{line}"
            );
        }
    }

    #[test]
    fn udp_tracker_detects_bep15_announce_without_false_positives() {
        let mut announce = vec![0u8; 98];
        announce[..8].copy_from_slice(&0x1122334455667788u64.to_be_bytes());
        announce[8..12].copy_from_slice(&1u32.to_be_bytes()); // action = announce
        announce[36..44].copy_from_slice(b"-qB4520-"); // Azureus-style peer_id
        announce[80..84].copy_from_slice(&2u32.to_be_bytes()); // event = started
        announce[96..98].copy_from_slice(&6881u16.to_be_bytes()); // port
        assert!(udp_tracker(&announce));

        // Without a BitTorrent peer_id, a 98-byte packet must not match.
        let mut non_bt = announce.clone();
        non_bt[36..44].copy_from_slice(b"not-a-bt");
        assert!(!udp_tracker(&non_bt));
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

    #[test]
    fn http_sniffer_terminates_on_empty_crlf() {
        // Empty \r\n ends headers even without a Host header; body after it must not be scanned.
        let req = b"GET / HTTP/1.1\r\nUser-Agent: test\r\n\r\nHost: body.example.com\r\n";
        let detected = tcp_protocol(req).expect("should finish on empty CRLF");
        assert_eq!(detected.protocol, "http");
        assert_eq!(detected.domain, None);
    }

    #[test]
    fn tls_sniffer_validates_client_hello_header() {
        // len < 11 -> need more data (None)
        assert!(tcp_protocol(&[22, 3, 1, 0, 20, 1, 0, 0, 16, 3]).is_none());

        // Invalid record version minor (0 or 5) -> non-TLS (Some(default))
        let bad_rec = tcp_protocol(&[22, 3, 0, 0, 20, 1, 0, 0, 16, 3, 3]).unwrap();
        assert_eq!(bad_rec.protocol, "");
        let bad_rec5 = tcp_protocol(&[22, 3, 5, 0, 20, 1, 0, 0, 16, 3, 3]).unwrap();
        assert_eq!(bad_rec5.protocol, "");

        // Invalid handshake type (!= 0x01) -> non-TLS
        let bad_hs = tcp_protocol(&[22, 3, 1, 0, 20, 2, 0, 0, 16, 3, 3]).unwrap();
        assert_eq!(bad_hs.protocol, "");

        // Invalid handshake version -> non-TLS
        let bad_ver = tcp_protocol(&[22, 3, 1, 0, 20, 1, 0, 0, 16, 3, 0]).unwrap();
        assert_eq!(bad_ver.protocol, "");

        // header_len > 16384 -> non-TLS
        let huge = tcp_protocol(&[22, 3, 1, 0x40, 0x01, 1, 0, 0, 16, 3, 3]).unwrap();
        assert_eq!(huge.protocol, "");

        // Incomplete ClientHello (5 + header_len > len) -> need more data (None)
        assert!(tcp_protocol(&[22, 3, 1, 0, 50, 1, 0, 0, 46, 3, 3, 0, 0]).is_none());
    }

    #[test]
    fn dest_override_accepts_ssh_rdp_dns_dtls() {
        let s = sniffing(serde_json::json!({
            "enabled": true,
            "destOverride": ["SSH", "rdp", "DNS", "dtls"]
        }));
        for proto in ["ssh", "rdp", "dns", "dtls"] {
            let hit = Detected {
                protocol: proto,
                domain: Some("a.example".into()),
            };
            assert_eq!(s.routing_domain(&hit, None), Some("a.example"));
        }
    }

    #[test]
    fn ssh_sniffer_detects_banners() {
        let d2 = tcp_protocol(b"SSH-2.0-OpenSSH_9.6\r\n").unwrap();
        assert_eq!(d2.protocol, "ssh");
        assert_eq!(d2.domain, None);

        let d199 = tcp_protocol(b"SSH-1.99-Cisco-1.25\r\n").unwrap();
        assert_eq!(d199.protocol, "ssh");
        assert_eq!(d199.domain, None);

        // Partial prefix -> need more bytes
        assert!(tcp_protocol(b"SSH-2.").is_none());

        // Negative cases
        assert_eq!(tcp_protocol(b"SSH-1.5-Old\r\n").unwrap().protocol, "");
        assert_eq!(tcp_protocol(b"NOT-SSH-2.0\r\n").unwrap().protocol, "");
    }

    #[test]
    fn rdp_sniffer_detects_tpkt_x224_cr() {
        // Valid TPKT (version 3, reserved 0, len 19) + X.224 Connection Request (0xe0 at byte 5)
        let rdp = [
            0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08,
            0x00, 0x03, 0x00, 0x00, 0x00,
        ];
        let d = tcp_protocol(&rdp).unwrap();
        assert_eq!(d.protocol, "rdp");
        assert_eq!(d.domain, None);

        // Partial header -> need more bytes
        assert!(tcp_protocol(&[0x03, 0x00, 0x00, 0x13]).is_none());

        // Negative: length < 11
        let short_len = [0x03, 0x00, 0x00, 0x0a, 0x05, 0xe0, 0x00, 0x00, 0x00, 0x00];
        assert_eq!(tcp_protocol(&short_len).unwrap().protocol, "");

        // Negative: byte 5 != 0xe0
        let wrong_pdu = [
            0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(tcp_protocol(&wrong_pdu).unwrap().protocol, "");
    }

    #[test]
    fn udp_dns_sniffer_detects_queries() {
        let s = sniffing(serde_json::json!({ "enabled": true }));
        // Standard DNS A query for example.com
        let dns = [
            0x12, 0x34, // ID
            0x01, 0x00, // Flags: standard query, RD=1
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, // ANCOUNT=0
            0x00, 0x00, // NSCOUNT=0
            0x00, 0x00, // ARCOUNT=0
            0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00,
            0x01, // QTYPE=A
            0x00, 0x01, // QCLASS=IN
        ];
        let d = s.udp_dns(&dns).unwrap();
        assert_eq!(d.protocol, "dns");
        assert_eq!(d.domain, None);
        assert_eq!(s.udp_protocol(&dns).unwrap().protocol, "dns");

        // Negative: too short
        assert!(s.udp_dns(&[0x12, 0x34, 0x01, 0x00]).is_none());

        // Negative: QR=1 (response, not query)
        let mut resp = dns;
        resp[2] |= 0x80;
        assert!(s.udp_dns(&resp).is_none());

        // Negative: garbage
        assert!(s.udp_dns(b"not a dns packet at all").is_none());
    }

    #[test]
    fn udp_dtls_sniffer_detects_handshake_records() {
        let s = sniffing(serde_json::json!({ "enabled": true }));
        for minor in [0xfc, 0xfd, 0xff] {
            let mut pkt = [0u8; 16];
            pkt[0] = 0x16;
            pkt[1] = 0xfe;
            pkt[2] = minor;
            let d = s.udp_dtls(&pkt).unwrap();
            assert_eq!(d.protocol, "dtls");
            assert_eq!(d.domain, None);
            assert_eq!(s.udp_protocol(&pkt).unwrap().protocol, "dtls");
        }

        // Negative: too short
        assert!(s.udp_dtls(&[0x16, 0xfe, 0xfd, 0x00]).is_none());

        // Negative: unsupported minor version
        let mut bad_ver = [0u8; 16];
        bad_ver[0] = 0x16;
        bad_ver[1] = 0xfe;
        bad_ver[2] = 0xfe;
        assert!(s.udp_dtls(&bad_ver).is_none());

        // Negative: non-handshake content type (0x17 = application data)
        let mut app_data = [0u8; 16];
        app_data[0] = 0x17;
        app_data[1] = 0xfe;
        app_data[2] = 0xfd;
        assert!(s.udp_dtls(&app_data).is_none());
    }

    #[test]
    fn dns_query_zero_alloc_validator_handles_compression_edns_and_malformed() {
        // Query with EDNS0 OPT additional record (root name 0x00, type 41, class 4096, ttl 0, rdlen 0)
        let with_opt = [
            0xab, 0xcd, 0x01, 0x20, // ID, RD=1 AD=1
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, // ANCOUNT=0
            0x00, 0x00, // NSCOUNT=0
            0x00, 0x01, // ARCOUNT=1
            0x03, b'w', b'w', b'w', 0x04, b't', b'e', b's', b't', 0x00, 0x00, 0x01, 0x00, 0x01,
            // OPT RR:
            0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert!(dns_query(&with_opt));

        // 2 questions where 2nd question uses a backward compression pointer to offset 16 ("test.")
        let compressed = [
            0x11, 0x22, 0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, b'w',
            b'w', b'w', 0x04, b't', b'e', b's', b't', 0x00, 0x00, 0x01, 0x00, 0x01, 0x03, b'a',
            b'p', b'i', 0xC0, 0x10, 0x00, 0x1C, 0x00, 0x01,
        ];
        assert!(dns_query(&compressed));

        // Self-referential compression pointer loop must be rejected.
        let loop_pkt = [
            0x11, 0x22, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C,
            0x00, 0x01, 0x00, 0x01,
        ];
        assert!(!dns_query(&loop_pkt));

        // Reserved label bits (0x40 / 0x80) must be rejected.
        let bad_label = [
            0x11, 0x22, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x41, b'a',
            0x00, 0x00, 0x01, 0x00, 0x01,
        ];
        assert!(!dns_query(&bad_label));

        // Trailing garbage bytes must be rejected.
        let mut trailing = with_opt.to_vec();
        trailing.push(0xFF);
        assert!(!dns_query(&trailing));

        // Truncated OPT RR must be rejected.
        assert!(!dns_query(&with_opt[..with_opt.len() - 1]));
    }

    #[test]
    fn quic_probe_single_packet_fast_path_skips_reassembly_buffer() {
        // Real single-packet QUIC Initial (www.google.com) fits in 1 packet with offset==0.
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
        let mut probe = QuicProbe::default();
        let det = probe.push(&q1).unwrap();
        assert_eq!(det.protocol, "quic");
        assert_eq!(det.domain.as_deref(), Some("www.google.com"));
        assert!(
            probe.crypto.is_empty(),
            "single-packet offset==0 ClientHello should not allocate reassembly buffer"
        );
        assert!(
            probe.present.is_none(),
            "single-packet offset==0 ClientHello should not allocate present bitset"
        );

        // Non-QUIC UDP packets must be rejected by the 5-byte header check without probing.
        let s = sniffing(serde_json::json!({"enabled": true, "destOverride": ["quic"]}));
        for non_quic in [
            b"".as_slice(),
            b"\xc0\x00\x00\x00",
            b"\x00\x00\x00\x00\x01\x08abcdefgh",
            b"\xe0\x00\x00\x00\x01\x08abcdefgh", // QUIC v1 Handshake (0xe0), not Initial
            b"\xc0\x6b\x33\x43\xcf\x08abcdefgh", // QUIC v2 version with v1 Initial bits
            b"\xd0\x00\x00\x00\x01\x08abcdefgh", // QUIC v1 version with v2 Initial bits
        ] {
            let (det, pending) = s.udp_quic(non_quic);
            assert!(det.protocol.is_empty());
            assert!(det.domain.is_none());
            assert!(pending.is_none());
        }
    }

    #[test]
    fn tls_sni_scanner_handles_fragmented_records_and_no_sni() {
        let config = Arc::new(
            rustls::ClientConfig::builder(Arc::new(rustls_aws_lc_rs::DEFAULT_PROVIDER))
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth()
                .unwrap(),
        );
        let mut wire = Vec::new();
        let _conn = config
            .connect("frag.example.org".try_into().unwrap())
            .build(&mut wire)
            .unwrap();
        let hello = RealityClientHelloProbe::from_tls_records(&wire)
            .unwrap()
            .unwrap();
        let hs = hello.handshake();

        // Split across 3 TLS records, starting with a tiny 3-byte first record (< 6 bytes).
        let mut frag = Vec::new();
        for chunk in [&hs[..3], &hs[3..40], &hs[40..]] {
            frag.extend_from_slice(&[22, 3, 1]);
            frag.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            frag.extend_from_slice(chunk);
        }
        assert!(tcp_protocol(&frag[..8]).is_none());
        assert!(tcp_protocol(&frag[..50]).is_none());
        let det = tcp_protocol(&frag).unwrap();
        assert_eq!(det.protocol, "tls");
        assert_eq!(det.domain.as_deref(), Some("frag.example.org"));

        // Minimal TLS 1.2 ClientHello with no extensions -> protocol "tls", domain None.
        let mut no_ext = vec![22, 3, 1, 0, 45, 1, 0, 0, 41, 3, 3];
        no_ext.extend_from_slice(&[0u8; 32]); // random
        no_ext.push(0); // session_id len
        no_ext.extend_from_slice(&[0, 2, 0x00, 0x2f]); // cipher_suites
        no_ext.extend_from_slice(&[1, 0]); // compression_methods
        let det_no_ext = tcp_protocol(&no_ext).unwrap();
        assert_eq!(det_no_ext.protocol, "tls");
        assert_eq!(det_no_ext.domain, None);
    }
}
