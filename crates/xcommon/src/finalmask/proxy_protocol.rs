//! `finalmask.tcp` mask `proxy-protocol` (HAProxy PROXY protocol v1/v2).
//!
//! Settings: `{"version": 1 | 2}`; absent, `null`, `{}` and `0` mean 2, any
//! other value is the error `PROXY protocol version must be 1 or 2`.
//!
//! Port of Xray's `transport/internet/finalmask/proxyprotocol`, which wraps
//! pires/go-proxyproto v0.16:
//!
//! - **client**: writes one PROXY header before the first payload byte
//!   (`HeaderProxyFromAddrs`). The source is the original inbound source
//!   address when the caller knows it (Xray's `Dialer.Source`), else the local
//!   address of the outbound socket; the destination is the socket's remote
//!   address. Both IPv4 (or IPv4-mapped IPv6) gives `TCP4` / `0x11`, anything
//!   else `TCP6` / `0x21` with IPv4 addresses mapped to `::ffff:a.b.c.d` (go's
//!   code does this too; it does not fall back to `UNKNOWN` for mixed
//!   families). Without addresses the header is `PROXY UNKNOWN` (v1) or
//!   `LOCAL`/`UNSPEC` with length 0 (v2). Never any TLVs.
//! - **server**: policy `REQUIRE`. The connection must open with a v1 or v2
//!   header or it is refused. `LOCAL`, `UNSPEC` and `UNKNOWN` headers are
//!   accepted and leave the socket's own peer address in force. A `PROXY`
//!   header with a TCP/UDP IPv4/IPv6 family yields [`TcpSession::peer_source`],
//!   which replaces the connection's remote address (as `proxyproto.Conn`'s
//!   `RemoteAddr` does). Unix-socket families are accepted and ignored. v2 TLVs
//!   are skipped but bounded: a whole v2 header over [`MAX_V2_HEADER`] (536)
//!   bytes is refused (go allows 4096 of TLVs); a v1 line is at most
//!   [`MAX_V1_HEADER`] (107) bytes including CRLF. The parser is incremental:
//!   the header may arrive in any fragmentation; the bytes after it are
//!   payload. Unlike go (whose v1 reader fails when the line is split over two
//!   reads) a split v1 line is fine here.
//!
//! # Position in the mask list
//!
//! In Go the list is reversed when masks are applied, so the **last** entry of
//! `tcp[]` sits directly on the socket and the others wrap it; Xray's
//! `freedom.proxyProtocol` shim appends this mask last "before the other
//! masks". The same here: the header is the first thing on the wire, raw,
//! ahead of every other preamble and not passed through any codec, and the
//! server reads it before everything else. That only works as the last entry,
//! so [`validate_order`] (and `TcpMasks::try_new`) refuse more than one
//! `proxy-protocol`, or one that is not the last entry (ignoring `filter`,
//! which never touches the stream). Go also accepts `[proxy-protocol,
//! sudoku]`, where the header is *encoded* by `sudoku`; this implementation
//! does not (the entry must be last). `fragment` entries are stripped by the
//! caller before this crate sees the list; such an entry placed after
//! `proxy-protocol` in the JSON is therefore not detected here.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use serde::Deserialize;

use super::tcp::TcpMask;
use super::{Error, Result};

/// Longest v1 line, CRLF included (PROXY protocol spec 2.1; go: 107).
pub const MAX_V1_HEADER: usize = 107;
/// Longest v2 header accepted from a peer: 16 fixed bytes + addresses + TLVs.
pub const MAX_V2_HEADER: usize = 536;

const SIG_V1: &[u8; 5] = b"PROXY";
const SIG_V2: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
const CMD_LOCAL: u8 = 0x20;
const CMD_PROXY: u8 = 0x21;
const NO_HEADER: &str = "proxy-protocol: connection does not start with a PROXY header";

/// `proxy-protocol` settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProxyProtocolConfig {
    /// 1 or 2.
    pub version: u8,
}

#[derive(Default, Deserialize)]
struct Settings {
    #[serde(default)]
    version: u32,
}

impl ProxyProtocolConfig {
    pub fn from_value(value: &serde_json::Value) -> Result<Self> {
        let s: Settings = super::settings("proxy-protocol", value)?;
        Self::from_version(s.version)
    }

    /// `0` means 2; anything but 1 and 2 is refused (Xray's `Build`).
    pub fn from_version(version: u32) -> Result<Self> {
        match version {
            0 | 2 => Ok(Self { version: 2 }),
            1 => Ok(Self { version: 1 }),
            _ => bail!("PROXY protocol version must be 1 or 2"),
        }
    }
}

/// Xray's `addProxyProtocolMask`: appends the mask for the legacy
/// `freedom.proxyProtocol` (only 1 or 2 count, like Go) unless one is already there. Last place =
/// directly on the socket.
pub fn add_legacy_mask(masks: &mut Vec<TcpMask>, version: u32) {
    if !(1..=2).contains(&version) || masks.iter().any(|m| matches!(m, TcpMask::ProxyProtocol(_))) {
        return;
    }
    if let Ok(cfg) = ProxyProtocolConfig::from_version(version) {
        masks.push(TcpMask::ProxyProtocol(cfg));
    }
}

/// Checks the position rule from the module docs.
pub fn validate_order(masks: &[TcpMask]) -> Result<()> {
    let proxies = masks
        .iter()
        .filter(|m| matches!(m, TcpMask::ProxyProtocol(_)))
        .count();
    ensure!(
        proxies <= 1,
        "proxy-protocol may appear only once in finalmask.tcp"
    );
    if proxies == 1 {
        let last = masks.iter().rfind(|m| !matches!(m, TcpMask::Filter(_)));
        ensure!(
            matches!(last, Some(TcpMask::ProxyProtocol(_))),
            "proxy-protocol must be the last entry of finalmask.tcp (the header goes on the wire first, unmasked)"
        );
    }
    Ok(())
}

fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

fn map6(ip: IpAddr) -> Ipv6Addr {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    }
}

/// A PROXY header for a TCP connection `src` -> `dst`, as go-proxyproto's
/// `HeaderProxyFromAddrs(version, src, dst).Format()`. `version` other than 1
/// is 2. With either address missing: `PROXY UNKNOWN` / v2 `LOCAL` `UNSPEC`.
pub fn encode_header(version: u8, src: Option<SocketAddr>, dst: Option<SocketAddr>) -> Vec<u8> {
    let Some((src, dst)) = src.zip(dst) else {
        return if version == 1 {
            b"PROXY UNKNOWN\r\n".to_vec()
        } else {
            let mut out = SIG_V2.to_vec();
            out.extend_from_slice(&[CMD_LOCAL, 0x00, 0, 0]);
            out
        };
    };
    let (sip, dip) = (unmap(src.ip()), unmap(dst.ip()));
    let v4 = match (sip, dip) {
        (IpAddr::V4(s), IpAddr::V4(d)) => Some((s, d)),
        _ => None,
    };
    if version == 1 {
        return match v4 {
            Some((s, d)) => format!("PROXY TCP4 {s} {d} {} {}\r\n", src.port(), dst.port()),
            None => format!(
                "PROXY TCP6 {} {} {} {}\r\n",
                map6(sip),
                map6(dip),
                src.port(),
                dst.port()
            ),
        }
        .into_bytes();
    }
    let mut out = SIG_V2.to_vec();
    out.push(CMD_PROXY);
    match v4 {
        Some((s, d)) => {
            out.extend_from_slice(&[0x11, 0, 12]);
            out.extend_from_slice(&s.octets());
            out.extend_from_slice(&d.octets());
        }
        None => {
            out.extend_from_slice(&[0x21, 0, 36]);
            out.extend_from_slice(&map6(sip).octets());
            out.extend_from_slice(&map6(dip).octets());
        }
    }
    out.extend_from_slice(&src.port().to_be_bytes());
    out.extend_from_slice(&dst.port().to_be_bytes());
    out
}

/// Incremental parser of the PROXY header a peer must open with.
#[derive(Clone, Debug, Default)]
pub struct HeaderParser {
    buf: Vec<u8>,
    done: bool,
    source: Option<SocketAddr>,
}

impl HeaderParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// The whole header has been read.
    pub fn is_done(&self) -> bool {
        self.done
    }

    /// The header's source address, when it is a `PROXY` header with an
    /// IPv4/IPv6 family; `None` before [`Self::is_done`] and for
    /// `LOCAL`/`UNSPEC`/`UNKNOWN`/Unix headers.
    pub fn source(&self) -> Option<SocketAddr> {
        self.source
    }

    /// Marks an already-read header as consumed. An outer reader that parsed
    /// the header before the stream wrapper must use this so the wrapper does
    /// not expect a second header.
    pub(crate) fn mark_parsed(&mut self, source: Option<SocketAddr>) {
        self.buf.clear();
        self.done = true;
        self.source = source;
    }

    /// Consumes the header from the front of `data` and returns the rest
    /// (payload). Everything is consumed while the header is incomplete. Once
    /// done, returns `data` untouched. After an error the parser must not be
    /// used again.
    pub fn feed<'a>(&mut self, mut data: &'a [u8]) -> Result<&'a [u8]> {
        while !self.done {
            let more = status(&self.buf)?;
            if more == 0 {
                self.source = parse(&self.buf)?;
                self.done = true;
                self.buf = Vec::new();
                break;
            }
            if data.is_empty() {
                break;
            }
            let n = more.min(data.len());
            self.buf.extend_from_slice(&data[..n]);
            data = &data[n..];
        }
        Ok(data)
    }
}

/// 0 when `buf` is a whole header, else the fewest bytes still needed
/// (never more than the header's remainder). Errors as early as possible.
fn status(buf: &[u8]) -> Result<usize> {
    match buf.first() {
        None => Ok(1),
        Some(b'P') => {
            let n = buf.len().min(SIG_V1.len());
            ensure!(buf[..n] == SIG_V1[..n], "{NO_HEADER}");
            if buf.len() < SIG_V1.len() {
                return Ok(SIG_V1.len() - buf.len());
            }
            if buf.last() == Some(&b'\n') {
                ensure!(
                    buf.len() >= 2 && buf[buf.len() - 2] == b'\r',
                    "proxy-protocol: v1 header must end with CRLF"
                );
                return Ok(0);
            }
            ensure!(
                buf.len() < MAX_V1_HEADER,
                "proxy-protocol: v1 header longer than {MAX_V1_HEADER} bytes"
            );
            Ok(1)
        }
        Some(0x0d) => {
            let n = buf.len().min(SIG_V2.len());
            ensure!(buf[..n] == SIG_V2[..n], "{NO_HEADER}");
            if buf.len() < SIG_V2.len() {
                return Ok(SIG_V2.len() - buf.len());
            }
            if buf.len() >= 13 {
                ensure!(
                    matches!(buf[12], CMD_LOCAL | CMD_PROXY),
                    "proxy-protocol: unsupported v2 version/command byte {:#04x}",
                    buf[12]
                );
            }
            if buf.len() >= 14 {
                ensure!(
                    matches!(buf[13], 0x00 | 0x11 | 0x12 | 0x21 | 0x22 | 0x31 | 0x32),
                    "proxy-protocol: unsupported v2 address family/protocol {:#04x}",
                    buf[13]
                );
                ensure!(
                    buf[13] != 0 || buf[12] == CMD_LOCAL,
                    "proxy-protocol: PROXY command with UNSPEC family"
                );
            }
            if buf.len() < 16 {
                return Ok(16 - buf.len());
            }
            let len = usize::from(u16::from_be_bytes([buf[14], buf[15]]));
            ensure!(
                16 + len <= MAX_V2_HEADER,
                "proxy-protocol: v2 header of {} bytes exceeds {MAX_V2_HEADER}",
                16 + len
            );
            let min = match buf[13] >> 4 {
                1 => 12,
                2 => 36,
                3 => 216,
                _ => 0,
            };
            ensure!(
                len >= min || buf[12] == CMD_LOCAL,
                "proxy-protocol: v2 length {len} too short for the address family"
            );
            Ok((16 + len).saturating_sub(buf.len()))
        }
        Some(_) => bail!("{NO_HEADER}"),
    }
}

/// The source address of a complete, already length-checked header.
fn parse(buf: &[u8]) -> Result<Option<SocketAddr>> {
    if buf[0] == b'P' {
        return parse_v1(buf);
    }
    if buf[12] == CMD_LOCAL {
        return Ok(None);
    }
    let body = &buf[16..];
    Ok(match buf[13] >> 4 {
        1 => Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(body[0], body[1], body[2], body[3])),
            u16::from_be_bytes([body[8], body[9]]),
        )),
        2 => {
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&body[..16]);
            Some(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(ip)),
                u16::from_be_bytes([body[32], body[33]]),
            ))
        }
        _ => None,
    })
}

fn parse_v1(line: &[u8]) -> Result<Option<SocketAddr>> {
    let bad = || Error::new("proxy-protocol: invalid v1 header");
    let text = std::str::from_utf8(&line[..line.len() - 2]).map_err(|_| bad())?;
    let tokens: Vec<&str> = text.split(' ').collect();
    ensure!(tokens[0] == "PROXY", "proxy-protocol: invalid v1 header");
    let v6 = match tokens.get(1).copied() {
        Some("TCP4") => false,
        Some("TCP6") => true,
        Some("UNKNOWN") => return Ok(None),
        _ => bail!("proxy-protocol: invalid v1 address family"),
    };
    ensure!(tokens.len() == 6, "proxy-protocol: invalid v1 header");
    let ip = |text: &str| -> Result<IpAddr> {
        let ip: IpAddr = text.parse().map_err(|_| bad())?;
        // TCP4 wants an IPv4 text, TCP6 an IPv6 text (including ::ffff:a.b.c.d).
        ensure!(ip.is_ipv6() == v6, "proxy-protocol: invalid v1 address");
        Ok(ip)
    };
    let port = |text: &str| -> Result<u16> {
        ensure!(
            !text.is_empty()
                && text.bytes().all(|b| b.is_ascii_digit())
                && (text.len() == 1 || !text.starts_with('0')),
            "proxy-protocol: invalid v1 port"
        );
        text.parse().map_err(|_| bad())
    };
    let (src, _dst) = (ip(tokens[2])?, ip(tokens[3])?);
    let (sport, _dport) = (port(tokens[4])?, port(tokens[5])?);
    Ok(Some(SocketAddr::new(src, sport)))
}

/// Per-connection PROXY state held by `TcpSession`.
#[derive(Debug)]
pub(crate) struct ProxyState {
    version: u8,
    is_server: bool,
    local: Option<SocketAddr>,
    remote: Option<SocketAddr>,
    source: Option<SocketAddr>,
    sent: bool,
    parser: HeaderParser,
    failed: bool,
}

impl ProxyState {
    pub(crate) fn new(cfg: ProxyProtocolConfig, is_server: bool) -> Self {
        Self {
            version: cfg.version,
            is_server,
            local: None,
            remote: None,
            source: None,
            sent: false,
            parser: HeaderParser::new(),
            failed: false,
        }
    }

    pub(crate) fn set_addrs(
        &mut self,
        local: SocketAddr,
        remote: SocketAddr,
        source: Option<SocketAddr>,
    ) {
        self.local = Some(local);
        self.remote = Some(remote);
        self.source = source;
    }

    /// The server side's header was consumed by an outer layer.
    pub(crate) fn mark_parsed(&mut self, source: Option<SocketAddr>) {
        self.parser.mark_parsed(source);
    }

    /// Client: the header, once.
    pub(crate) fn take_header(&mut self) -> Option<Vec<u8>> {
        if self.is_server || std::mem::replace(&mut self.sent, true) {
            return None;
        }
        Some(encode_header(
            self.version,
            self.source.or(self.local),
            self.remote,
        ))
    }

    /// Server: removes the header from the front of the stream.
    pub(crate) fn feed<'a>(&mut self, wire: &'a [u8]) -> Result<&'a [u8]> {
        if !self.is_server || self.parser.is_done() {
            return Ok(wire);
        }
        ensure!(!self.failed, "{NO_HEADER}");
        self.parser.feed(wire).inspect_err(|_| self.failed = true)
    }

    /// Server: still waiting for (the rest of) the header.
    pub(crate) fn pending(&self) -> bool {
        self.is_server && !self.parser.is_done() && !self.failed
    }

    pub(crate) fn peer_source(&self) -> Option<SocketAddr> {
        if self.is_server {
            self.parser.source()
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tcp::{TcpMasks, TcpSession};
    use super::super::test_crypto::CRYPTO;
    use super::*;

    fn sa(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn v2(cmd: u8, fam: u8, body: &[u8]) -> Vec<u8> {
        let mut out = SIG_V2.to_vec();
        out.extend_from_slice(&[cmd, fam]);
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    /// Feeds `wire` in `chunk`-byte pieces; the payload that came after the
    /// header and the parsed source.
    fn parse_chunks(wire: &[u8], chunk: usize) -> Result<(Vec<u8>, Option<SocketAddr>)> {
        let mut p = HeaderParser::new();
        let mut payload = Vec::new();
        for piece in wire.chunks(chunk) {
            payload.extend_from_slice(p.feed(piece)?);
        }
        assert!(p.is_done(), "header incomplete");
        Ok((payload, p.source()))
    }

    // Vectors: spec section 2.1 example (192.168.0.1:56324 -> 192.168.0.11:443)
    // and its v2 equivalent per section 2.2.
    const V1_TCP4: &[u8] = b"PROXY TCP4 192.168.0.1 192.168.0.11 56324 443\r\n";
    #[rustfmt::skip]
    const V2_TCP4: &[u8] = &[
        0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a,
        0x21, 0x11, 0x00, 0x0c,
        192, 168, 0, 1, 192, 168, 0, 11,
        0xdc, 0x04, 0x01, 0xbb,
    ];
    const V1_TCP6: &[u8] = b"PROXY TCP6 2001:db8::1 2001:db8::2 12345 443\r\n";
    #[rustfmt::skip]
    const V2_TCP6: &[u8] = &[
        0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a,
        0x21, 0x21, 0x00, 0x24,
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02,
        0x30, 0x39, 0x01, 0xbb,
    ];
    const V1_UNKNOWN: &[u8] = b"PROXY UNKNOWN\r\n";
    #[rustfmt::skip]
    const V2_LOCAL: &[u8] = &[
        0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a,
        0x20, 0x00, 0x00, 0x00,
    ];

    #[test]
    fn settings() {
        let v = |j: serde_json::Value| ProxyProtocolConfig::from_value(&j).map(|c| c.version);
        assert_eq!(v(serde_json::Value::Null), Ok(2));
        assert_eq!(v(serde_json::json!({})), Ok(2));
        assert_eq!(v(serde_json::json!({"version": 0})), Ok(2));
        assert_eq!(v(serde_json::json!({"version": 1})), Ok(1));
        assert_eq!(v(serde_json::json!({"version": 2})), Ok(2));
        for bad in [3, 4, 255, 4_294_967_295u64] {
            assert_eq!(
                v(serde_json::json!({ "version": bad }))
                    .unwrap_err()
                    .to_string(),
                "PROXY protocol version must be 1 or 2"
            );
        }
        assert!(v(serde_json::json!({"version": -1})).is_err());
        assert!(v(serde_json::json!({"version": "2"})).is_err());
        assert!(
            TcpMask::compile(
                &CRYPTO,
                "proxy-protocol",
                &serde_json::json!({"version": 9})
            )
            .is_err()
        );
    }

    #[test]
    fn client_vectors_are_byte_exact() {
        let (s4, d4) = (sa("192.168.0.1:56324"), sa("192.168.0.11:443"));
        let (s6, d6) = (sa("[2001:db8::1]:12345"), sa("[2001:db8::2]:443"));
        assert_eq!(encode_header(1, Some(s4), Some(d4)), V1_TCP4);
        assert_eq!(encode_header(2, Some(s4), Some(d4)), V2_TCP4);
        assert_eq!(encode_header(1, Some(s6), Some(d6)), V1_TCP6);
        assert_eq!(encode_header(2, Some(s6), Some(d6)), V2_TCP6);
        assert_eq!(encode_header(1, None, Some(d4)), V1_UNKNOWN);
        assert_eq!(encode_header(1, Some(s4), None), V1_UNKNOWN);
        assert_eq!(encode_header(2, None, None), V2_LOCAL);
        // go's HeaderProxyFromAddrs: a v4-mapped v6 address is v4 ...
        assert_eq!(
            encode_header(1, Some(sa("[::ffff:192.168.0.1]:56324")), Some(d4)),
            V1_TCP4
        );
        // ... and mixed families become TCP6 with the v4 side mapped.
        assert_eq!(
            encode_header(1, Some(sa("192.0.2.1:51512")), Some(sa("[2001:db8::1]:22"))),
            b"PROXY TCP6 ::ffff:192.0.2.1 2001:db8::1 51512 22\r\n"
        );
        assert_eq!(
            encode_header(1, Some(sa("[2001:db8::1]:51512")), Some(sa("192.0.2.1:22"))),
            b"PROXY TCP6 2001:db8::1 ::ffff:192.0.2.1 51512 22\r\n"
        );
        let mixed = encode_header(2, Some(sa("192.0.2.1:1")), Some(sa("[::1]:2")));
        assert_eq!(&mixed[12..16], [0x21, 0x21, 0, 36]);
        assert_eq!(
            &mixed[16..32],
            Ipv6Addr::from([0, 0, 0, 0, 0, 0xffff, 0xc000, 0x201]).octets()
        );
        // Any other version is 2, as in go.
        assert_eq!(encode_header(0, Some(s4), Some(d4)), V2_TCP4);
        // Longest v1 line fits the 107-byte limit.
        let long = encode_header(
            1,
            Some(sa("[ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe]:65535")),
            Some(sa("[ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffd]:65535")),
        );
        assert!(long.len() <= MAX_V1_HEADER, "{}", long.len());
    }

    #[test]
    fn server_parses_vectors_with_payload_at_any_fragmentation() {
        let cases: [(&[u8], Option<SocketAddr>); 9] = [
            (V1_TCP4, Some(sa("192.168.0.1:56324"))),
            (V2_TCP4, Some(sa("192.168.0.1:56324"))),
            (V1_TCP6, Some(sa("[2001:db8::1]:12345"))),
            (V2_TCP6, Some(sa("[2001:db8::1]:12345"))),
            (V1_UNKNOWN, None),
            (V2_LOCAL, None),
            (
                b"PROXY TCP6 ::ffff:192.0.2.1 ::ffff:192.0.2.2 1234 5678\r\n",
                Some(sa("[::ffff:192.0.2.1]:1234")),
            ),
            // v1 UNKNOWN may carry anything up to the CRLF.
            (b"PROXY UNKNOWN whatever 1 2 3\r\n", None),
            (
                b"PROXY TCP4 1.2.3.4 5.6.7.8 0 65535\r\n",
                Some(sa("1.2.3.4:0")),
            ),
        ];
        for (header, source) in cases {
            for tail in [&b""[..], b"GET / HTTP/1.1\r\n\r\n", b"\x00\x01"] {
                let wire = [header, tail].concat();
                for chunk in [1, 2, 3, 5, 16, 17, wire.len().max(1)] {
                    let (payload, got) = parse_chunks(&wire, chunk).unwrap_or_else(|e| {
                        panic!("{:?} chunk {chunk}: {e}", String::from_utf8_lossy(header))
                    });
                    assert_eq!(payload, tail, "chunk {chunk}");
                    assert_eq!(got, source, "{:?}", String::from_utf8_lossy(header));
                }
            }
        }
    }

    #[test]
    fn v2_tlvs_local_unix_and_udp_families() {
        // TLVs after the addresses are skipped.
        let mut body = V2_TCP4[16..].to_vec();
        body.extend_from_slice(&[0x04, 0x00, 0x03, 1, 2, 3, 0xee, 0x00, 0x00]);
        let wire = [v2(CMD_PROXY, 0x11, &body), b"payload".to_vec()].concat();
        let (payload, src) = parse_chunks(&wire, 4).unwrap();
        assert_eq!(
            (payload, src),
            (b"payload".to_vec(), Some(sa("192.168.0.1:56324")))
        );
        // LOCAL ignores addresses and any length, even a TCP family with a short body.
        for fam in [0x00, 0x11, 0x21] {
            for body in [&b""[..], &body[..]] {
                let wire = [v2(CMD_LOCAL, fam, body), b"x".to_vec()].concat();
                assert_eq!(parse_chunks(&wire, 3).unwrap(), (b"x".to_vec(), None));
            }
        }
        // A UDP family is read like TCP (go does), Unix is accepted and ignored.
        let wire = [v2(CMD_PROXY, 0x12, &V2_TCP4[16..]), b"x".to_vec()].concat();
        assert_eq!(
            parse_chunks(&wire, 4).unwrap().1,
            Some(sa("192.168.0.1:56324"))
        );
        for fam in [0x31, 0x32] {
            let wire = [v2(CMD_PROXY, fam, &[0u8; 216]), b"x".to_vec()].concat();
            assert_eq!(parse_chunks(&wire, 7).unwrap(), (b"x".to_vec(), None));
        }
        // Exactly the bound is fine, one more is not.
        let wire = v2(
            CMD_PROXY,
            0x11,
            &[&V2_TCP4[16..], &vec![0u8; 536 - 28][..]].concat(),
        );
        assert_eq!(wire.len(), MAX_V2_HEADER);
        assert!(parse_chunks(&wire, 9).is_ok());
        let wire = v2(
            CMD_PROXY,
            0x11,
            &[&V2_TCP4[16..], &vec![0u8; 536 - 27][..]].concat(),
        );
        assert!(parse_chunks(&wire, 9).is_err());
    }

    fn rejected(wire: &[u8]) -> String {
        for chunk in [1, 4, wire.len().max(1)] {
            let mut p = HeaderParser::new();
            let mut err = None;
            for piece in wire.chunks(chunk) {
                if let Err(e) = p.feed(piece) {
                    err = Some(e.to_string());
                    break;
                }
            }
            assert!(
                err.is_some() && !p.is_done(),
                "accepted {:?}",
                String::from_utf8_lossy(wire)
            );
            if chunk == 1 {
                return err.unwrap();
            }
        }
        unreachable!()
    }

    #[test]
    fn server_refuses_invalid_headers() {
        assert!(rejected(b"GET / HTTP/1.1\r\n").contains("does not start"));
        assert!(rejected(&[0x16, 0x03, 0x01]).contains("does not start"));
        assert!(rejected(b"PROXX TCP4 1.2.3.4 5.6.7.8 1 2\r\n").contains("does not start"));
        // Bad v2 signature (one byte off), anywhere in it.
        for i in 0..12 {
            let mut wire = V2_TCP4.to_vec();
            wire[i] ^= 0x40;
            rejected(&wire);
        }
        // Wrong version nibble / command.
        for cmd in [0x11, 0x01, 0x00, 0x22, 0x30, 0x2f, 0xff] {
            let mut wire = V2_TCP4.to_vec();
            wire[12] = cmd;
            assert!(rejected(&wire).contains("version/command"), "{cmd:#x}");
        }
        // Bad family; PROXY with UNSPEC.
        let mut wire = V2_TCP4.to_vec();
        wire[13] = 0x13;
        assert!(rejected(&wire).contains("family"));
        assert!(rejected(&v2(CMD_PROXY, 0x00, &[])).contains("UNSPEC"));
        // Length too short for the family; too long for the bound; even for LOCAL.
        assert!(rejected(&v2(CMD_PROXY, 0x11, &[0; 11])).contains("too short"));
        assert!(rejected(&v2(CMD_PROXY, 0x21, &[0; 35])).contains("too short"));
        assert!(rejected(&v2(CMD_PROXY, 0x31, &[0; 215])).contains("too short"));
        let mut wire = V2_TCP4[..14].to_vec();
        wire.extend_from_slice(&0xffffu16.to_be_bytes());
        assert!(rejected(&wire).contains("exceeds"));
        let mut wire = v2(CMD_LOCAL, 0x00, &[]);
        wire[14..16].copy_from_slice(&521u16.to_be_bytes());
        assert!(rejected(&wire).contains("exceeds"));
        // v1: LF without CR, no line end within 107 bytes, junk.
        assert!(rejected(b"PROXY TCP4 1.2.3.4 5.6.7.8 1 2\n").contains("CRLF"));
        assert!(rejected(b"PROXY UNKNOWN\n").contains("CRLF"));
        let mut long = b"PROXY UNKNOWN ".to_vec();
        long.resize(MAX_V1_HEADER, b'x');
        assert!(rejected(&long).contains("longer"));
        long.extend_from_slice(b"\r\n");
        rejected(&long);
        for line in [
            &b"PROXY\r\n"[..],
            b"PROXY \r\n",
            b"PROXY SOMETHING\r\n",
            b"PROXYTCP4 1.2.3.4 5.6.7.8 1 2\r\n",
            b"PROXY TCP4 1.2.3.4 5.6.7.8 1\r\n",
            b"PROXY TCP4 1.2.3.4 5.6.7.8 1 2 3\r\n",
            b"PROXY TCP4 1.2.3.4 5.6.7.8  2\r\n",
            b"PROXY TCP4 invalid invalid 1 2\r\n",
            b"PROXY TCP4 2001:db8::1 2001:db8::2 1 2\r\n",
            b"PROXY TCP6 1.2.3.4 5.6.7.8 1 2\r\n",
            b"PROXY TCP4 01.2.3.4 5.6.7.8 1 2\r\n",
            b"PROXY TCP4 1.2.3.4 5.6.7.8 080 443\r\n",
            b"PROXY TCP4 1.2.3.4 5.6.7.8 +80 443\r\n",
            b"PROXY TCP4 1.2.3.4 5.6.7.8 65536 443\r\n",
            b"PROXY TCP4 1.2.3.4 5.6.7.8 -1 443\r\n",
            b"PROXY TCP6 fe80::1%eth0 fe80::2 1 2\r\n",
            b"PROXY TCP4 1.2.3.4 5.6.7.8 1 2\r\r\n",
            b"proxy TCP4 1.2.3.4 5.6.7.8 1 2\r\n",
        ] {
            rejected(line);
        }
    }

    #[test]
    fn truncated_header_stays_pending() {
        for header in [V1_TCP4, V2_TCP4, V2_LOCAL, V1_UNKNOWN] {
            for cut in 0..header.len() {
                let mut p = HeaderParser::new();
                assert!(p.feed(&header[..cut]).unwrap().is_empty());
                assert!(!p.is_done(), "{cut}");
                assert_eq!(p.source(), None);
            }
        }
    }

    // ----- through TcpSession -----

    fn masks(list: serde_json::Value) -> TcpMasks {
        let list = list.as_array().unwrap();
        TcpMasks::try_new(
            &CRYPTO,
            list.iter()
                .map(|m| {
                    TcpMask::compile(&CRYPTO, m["type"].as_str().unwrap(), &m["settings"])
                        .unwrap()
                        .unwrap()
                })
                .collect(),
        )
        .unwrap()
    }

    fn proxy(version: u32) -> serde_json::Value {
        serde_json::json!({"type": "proxy-protocol", "settings": {"version": version}})
    }

    fn wire(from: &mut TcpSession, msg: &[u8]) -> Vec<u8> {
        let mut wire: Vec<u8> = from.take_preamble().into_iter().flat_map(|s| s.0).collect();
        wire.extend(from.encode(msg).unwrap());
        wire
    }

    fn deliver(to: &mut TcpSession, wire: &[u8], chunk: usize) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        for piece in wire.chunks(chunk) {
            to.decode(piece, &mut out)?;
        }
        Ok(out)
    }

    #[test]
    fn session_round_trip_and_wire_bytes() {
        let (local, remote) = (sa("192.168.0.1:56324"), sa("192.168.0.11:443"));
        for (version, expect) in [(1, V1_TCP4), (2, V2_TCP4)] {
            let m = masks(serde_json::json!([proxy(version)]));
            for chunk in [1, 3, 16, 4096] {
                let (mut client, mut server) = (m.session(false), m.session(true));
                client.set_addrs(local, remote, None);
                assert!(server.transforms_reads() && server.proxy_header_pending());
                assert_eq!(server.peer_source(), None);
                let w = wire(&mut client, b"hello");
                assert_eq!(&w[..expect.len()], expect);
                assert_eq!(&w[expect.len()..], b"hello");
                assert_eq!(deliver(&mut server, &w, chunk).unwrap(), b"hello");
                assert_eq!(server.peer_source(), Some(local));
                assert!(!server.proxy_header_pending());
                // The header goes out once, later writes are plain, and the
                // reverse direction carries no header at all.
                assert!(client.take_preamble().is_empty());
                assert_eq!(wire(&mut client, b"again"), b"again");
                assert_eq!(deliver(&mut server, b"again", chunk).unwrap(), b"again");
                assert_eq!(server.peer_source(), Some(local));
                assert!(server.take_preamble().is_empty());
                assert_eq!(wire(&mut server, b"pong"), b"pong");
                assert_eq!(deliver(&mut client, b"pong", chunk).unwrap(), b"pong");
                assert_eq!(client.peer_source(), None);
            }
        }
    }

    #[test]
    fn session_source_override_and_missing_addresses() {
        let m = masks(serde_json::json!([proxy(0)]));
        // Original inbound source wins over the local socket address; the
        // destination stays the socket's remote address.
        let (mut client, mut server) = (m.session(false), m.session(true));
        client.set_addrs(
            sa("10.0.0.5:40000"),
            sa("203.0.113.9:443"),
            Some(sa("[2001:db8::7]:12345")),
        );
        let w = wire(&mut client, b"x");
        assert_eq!(
            &w[..w.len() - 1],
            encode_header(
                2,
                Some(sa("[2001:db8::7]:12345")),
                Some(sa("203.0.113.9:443"))
            )
        );
        assert_eq!(deliver(&mut server, &w, 5).unwrap(), b"x");
        assert_eq!(server.peer_source(), Some(sa("[2001:db8::7]:12345")));
        // No addresses: LOCAL header, the server keeps the socket's peer.
        let (mut client, mut server) = (m.session(false), m.session(true));
        let w = wire(&mut client, b"x");
        assert_eq!(w, [V2_LOCAL, b"x"].concat());
        assert_eq!(deliver(&mut server, &w, 2).unwrap(), b"x");
        assert_eq!(server.peer_source(), None);
        assert!(!server.proxy_header_pending());
        // Addresses set after the header went out change nothing.
        let mut client = m.session(false);
        let _ = client.take_preamble();
        client.set_addrs(sa("1.1.1.1:1"), sa("2.2.2.2:2"), None);
        assert!(client.take_preamble().is_empty());
    }

    #[test]
    fn session_server_errors() {
        let m = masks(serde_json::json!([proxy(2)]));
        // Plain payload (no header) is refused, at once, and stays refused.
        let mut server = m.session(true);
        let mut out = Vec::new();
        assert!(server.decode(b"GET / HTTP/1.1\r\n", &mut out).is_err());
        assert!(server.decode(V2_TCP4, &mut out).is_err());
        assert!(out.is_empty());
        // A header cut short stays pending (the I/O layer treats EOF there as an error).
        let mut server = m.session(true);
        server.decode(&V2_TCP4[..20], &mut out).unwrap();
        assert!(server.proxy_header_pending() && out.is_empty());
        server.decode(&V2_TCP4[20..], &mut out).unwrap();
        assert!(!server.proxy_header_pending() && out.is_empty());
        // The client side never expects a header.
        let mut client = m.session(false);
        client.decode(b"data", &mut out).unwrap();
        assert_eq!(out, b"data");
    }

    #[test]
    fn stacks_with_other_masks() {
        let (local, remote) = (sa("192.168.0.1:56324"), sa("192.168.0.11:443"));
        let custom = serde_json::json!({"type": "header-custom", "settings": {
            "clients": [[{"type": "str", "packet": "CLIENT"}]]}});
        let noise = serde_json::json!({"type": "noise", "settings": {"noise": [
            {"type": "str", "packet": "NOISE"}]}});
        let sudoku = serde_json::json!({"type": "sudoku", "settings": {"password": "pw"}});
        let http = serde_json::json!({"type": "header/http", "settings": {"host": "h"}});
        let filter =
            serde_json::json!({"type": "filter", "settings": {"allowedSourceIPs": ["127.0.0.1"]}});
        for list in [
            serde_json::json!([custom, proxy(1)]),
            serde_json::json!([noise, custom, http, proxy(2)]),
            serde_json::json!([sudoku, proxy(2)]),
            serde_json::json!([noise, sudoku, proxy(1), filter]),
            serde_json::json!([filter, proxy(2)]),
        ] {
            let m = masks(list.clone());
            for chunk in [1, 5, 4096] {
                let (mut client, mut server) = (m.session(false), m.session(true));
                client.set_addrs(local, remote, None);
                let up: Vec<u8> = (0..300).map(|i| (i * 37 + 13) as u8).collect();
                let w = wire(&mut client, &up);
                // Raw header first, ahead of every other preamble and codec.
                let header = encode_header(
                    if w.starts_with(b"PROXY") { 1 } else { 2 },
                    Some(local),
                    Some(remote),
                );
                assert!(w.starts_with(&header), "{list}");
                assert_eq!(
                    deliver(&mut server, &w, chunk).unwrap(),
                    up,
                    "{list} {chunk}"
                );
                assert_eq!(server.peer_source(), Some(local));
                let down: Vec<u8> = (0..200).map(|i| (i * 53 + 7) as u8).collect();
                let w = wire(&mut server, &down);
                assert!(!w.starts_with(b"PROXY") && !w.starts_with(&SIG_V2[..4]));
                assert_eq!(
                    deliver(&mut client, &w, chunk).unwrap(),
                    down,
                    "{list} {chunk}"
                );
            }
        }
        // Header-custom's literal bytes follow the header on the wire.
        let m = masks(serde_json::json!([custom, proxy(1)]));
        let mut client = m.session(false);
        client.set_addrs(local, remote, None);
        assert_eq!(wire(&mut client, b"p"), [V1_TCP4, b"CLIENTp"].concat());
    }

    #[test]
    fn order_rules() {
        let compile = |kind: &str, s: serde_json::Value| {
            TcpMask::compile(&CRYPTO, kind, &s).unwrap().unwrap()
        };
        let pp = compile("proxy-protocol", serde_json::json!({}));
        let noise = compile(
            "noise",
            serde_json::json!({"noise": [{"type": "str", "packet": "x"}]}),
        );
        let filter = compile("filter", serde_json::json!({}));
        assert!(validate_order(&[]).is_ok());
        assert!(validate_order(std::slice::from_ref(&noise)).is_ok());
        assert!(validate_order(std::slice::from_ref(&pp)).is_ok());
        assert!(validate_order(&[noise.clone(), pp.clone()]).is_ok());
        assert!(validate_order(&[noise.clone(), pp.clone(), filter.clone()]).is_ok());
        assert!(validate_order(&[pp.clone(), noise.clone()]).is_err());
        assert!(validate_order(&[pp.clone(), filter.clone(), noise.clone()]).is_err());
        assert!(validate_order(&[pp.clone(), pp.clone()]).is_err());
        assert!(TcpMasks::try_new(&CRYPTO, vec![pp.clone(), noise.clone()]).is_err());
        assert!(TcpMasks::try_new(&CRYPTO, vec![noise.clone(), pp.clone()]).is_ok());
    }

    #[test]
    fn legacy_freedom_shim_appends_once() {
        let mut masks = vec![
            TcpMask::compile(
                &CRYPTO,
                "noise",
                &serde_json::json!({"noise": [{"type": "str", "packet": "x"}]}),
            )
            .unwrap()
            .unwrap(),
        ];
        add_legacy_mask(&mut masks, 0);
        assert_eq!(masks.len(), 1);
        add_legacy_mask(&mut masks, 3);
        assert_eq!(masks.len(), 1);
        add_legacy_mask(&mut masks, 1);
        assert!(matches!(
            masks[1],
            TcpMask::ProxyProtocol(ProxyProtocolConfig { version: 1 })
        ));
        add_legacy_mask(&mut masks, 2);
        assert_eq!(masks.len(), 2);
        assert!(validate_order(&masks).is_ok());
    }
}
