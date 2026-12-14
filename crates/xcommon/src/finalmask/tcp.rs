//! `finalmask.tcp[]` masks other than `fragment`, as a sans-IO session.
//!
//! On the wire one direction of a masked connection is
//! `[preamble][codecs(payload)...]`:
//!
//! - the preamble is what `noise` (both sides), `header-custom` (each side its
//!   own list) and `header/http` / `header/dns` (client only) write before the
//!   first payload byte, as `(bytes, delay-after)` segments;
//! - the codecs (`sudoku`, `realm`, `xmc`) transform every payload write, in
//!   mask order, and every read in reverse order.
//!
//! The reader removes the peer's preamble before decoding: by length for
//! `noise` and `header-custom`, up to the blank line for `header/http`, by
//! the 2-byte length for `header/dns`. So TCP `noise` must have a fixed
//! length (a `packet`, or `rand` with equal bounds).
//!
//! `fragment` is not here: it splits what a core finally writes to the
//! socket, which is I/O (crust's `tls-fragment` layer, xrust's
//! `finalmask::Fragment`). `filter` only answers [`TcpMasks::permits_peer`].
//!
//! Moved from xrust `prototype/src/finalmask/mod.rs`. Of these, only
//! `filter`, `sudoku` and (in its simpler, all-at-once form) `header-custom`
//! exist for TCP in Go Xray.

use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;

use super::proxy_protocol::{self, ProxyProtocolConfig, ProxyState};
use super::realm::{RealmConfig, RealmTcpState};
use super::sudoku::{SudokuConfig, SudokuTcpState};
use super::xmc::{XmcConfig, XmcTcpState};
use super::{
    byte_range, fill_random_bytes, parse_packet_bytes, CryptoRef, FilterMask, Range, Result,
};

/// Longest `header/http` request the server skips.
const MAX_HTTP_PREAMBLE: usize = 16 * 1024;

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NoiseSettings {
    #[serde(default)]
    noise: Vec<NoiseItemRaw>,
    /// UDP only; accepted and ignored on TCP, as xrust always did.
    #[serde(default, rename = "reset")]
    _reset: Range,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NoiseItemRaw {
    #[serde(default)]
    rand: Range,
    #[serde(default)]
    rand_range: Option<Range>,
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    packet: serde_json::Value,
    #[serde(default)]
    delay: Range,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HeaderCustomSettings {
    #[serde(default)]
    clients: Vec<Vec<CustomTcpItemRaw>>,
    #[serde(default)]
    servers: Vec<Vec<CustomTcpItemRaw>>,
    #[serde(default)]
    errors: Vec<Vec<CustomTcpItemRaw>>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CustomTcpItemRaw {
    #[serde(default)]
    delay: Range,
    #[serde(default)]
    rand: usize,
    #[serde(default)]
    rand_range: Option<Range>,
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    packet: serde_json::Value,
    /// Xray variable features that this single-round implementation lacks.
    #[serde(default)]
    capture: String,
    #[serde(default)]
    reuse: String,
    #[serde(default)]
    transform: serde_json::Value,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HeaderHttpSettings {
    #[serde(default)]
    host: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    method: String,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HeaderDnsSettings {
    #[serde(default)]
    domain: String,
}

/// One preamble item: fixed bytes, or `len` random bytes in a byte range.
#[derive(Clone, Debug)]
pub struct PreambleItem {
    pub static_bytes: Vec<u8>,
    pub rand_len: usize,
    pub rand_byte_min: u8,
    pub rand_byte_max: u8,
    pub delay: Range,
}

impl PreambleItem {
    fn len(&self) -> usize {
        if self.static_bytes.is_empty() {
            self.rand_len
        } else {
            self.static_bytes.len()
        }
    }

    fn segment(&self, c: CryptoRef) -> (Vec<u8>, Duration) {
        let bytes = if self.static_bytes.is_empty() {
            fill_random_bytes(c, self.rand_len, self.rand_byte_min, self.rand_byte_max)
        } else {
            self.static_bytes.clone()
        };
        (bytes, delay(c, self.delay))
    }
}

fn delay(c: CryptoRef, range: Range) -> Duration {
    if range.to > 0 {
        Duration::from_millis(range.random(c) as u64)
    } else {
        Duration::ZERO
    }
}

#[derive(Clone, Debug)]
pub enum TcpMask {
    Noise(Vec<PreambleItem>),
    HeaderCustom {
        clients: Vec<Vec<PreambleItem>>,
        servers: Vec<Vec<PreambleItem>>,
    },
    HeaderHttp {
        preamble: Vec<u8>,
    },
    HeaderDns {
        preamble: Vec<u8>,
    },
    Filter(FilterMask),
    Sudoku(SudokuConfig),
    Realm(RealmConfig),
    Xmc(XmcConfig),
    /// PROXY protocol header, written raw before everything else; must be
    /// the last entry (see [`proxy_protocol`]).
    ProxyProtocol(ProxyProtocolConfig),
}

fn build_dns_preamble(domain: &str) -> Vec<u8> {
    let dom = if domain.is_empty() {
        "www.example.com"
    } else {
        domain
    };
    let mut query = Vec::with_capacity(64);
    query.extend_from_slice(&[0x00, 0x00]); // length placeholder
    query.extend_from_slice(&[
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
    for label in dom.trim_end_matches('.').split('.') {
        if !label.is_empty() && label.len() <= 63 {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
    }
    query.push(0);
    query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // A IN
    let len = (query.len() - 2) as u16;
    query[..2].copy_from_slice(&len.to_be_bytes());
    query
}

impl TcpMask {
    /// The mask for `kind`; `None` when `kind` is not one of these (the
    /// caller handles `fragment` and refuses anything else).
    pub fn compile(c: CryptoRef, kind: &str, settings: &serde_json::Value) -> Result<Option<Self>> {
        use super::settings as parse;
        Ok(Some(match kind {
            "noise" => {
                let s: NoiseSettings = parse(kind, settings)?;
                let mut items = Vec::with_capacity(s.noise.len());
                for raw in s.noise {
                    let static_bytes = parse_packet_bytes(&raw.kind, &raw.packet)?;
                    ensure!(
                        static_bytes.is_empty() || raw.rand.to == 0,
                        "noise item cannot set both packet and rand"
                    );
                    ensure!(
                        !static_bytes.is_empty() || raw.rand.from == raw.rand.to,
                        "tcp noise needs a fixed length (rand {}-{}): the peer removes it by length",
                        raw.rand.from,
                        raw.rand.to
                    );
                    let (min, max) = byte_range(raw.rand_range, "noise")?;
                    items.push(PreambleItem {
                        static_bytes,
                        rand_len: raw.rand.from as usize,
                        rand_byte_min: min,
                        rand_byte_max: max,
                        delay: raw.delay,
                    });
                }
                Self::Noise(items)
            }
            "header-custom" => {
                let s: HeaderCustomSettings = parse(kind, settings)?;
                // Xray sends each sequence as its own round (reading the peer
                // in between) and supports errors/capture/reuse/transform;
                // this implementation flattens to one round, so anything else
                // would silently produce a different wire format.
                ensure!(
                    s.clients.len() <= 1 && s.servers.len() <= 1,
                    "header-custom: multi-round sequences are not supported"
                );
                ensure!(
                    s.errors.is_empty(),
                    "header-custom: errors sequences are not supported"
                );
                ensure!(
                    s.clients.iter().chain(&s.servers).flatten().all(|item| {
                        item.capture.is_empty() && item.reuse.is_empty() && item.transform.is_null()
                    }),
                    "header-custom: capture/reuse/transform are not supported"
                );
                let convert = |seqs: Vec<Vec<CustomTcpItemRaw>>| -> Result<Vec<Vec<PreambleItem>>> {
                    seqs.into_iter()
                        .map(|seq| {
                            seq.into_iter()
                                .map(|raw| {
                                    let (min, max) = byte_range(raw.rand_range, "header-custom")?;
                                    Ok(PreambleItem {
                                        static_bytes: parse_packet_bytes(&raw.kind, &raw.packet)?,
                                        rand_len: raw.rand,
                                        rand_byte_min: min,
                                        rand_byte_max: max,
                                        delay: raw.delay,
                                    })
                                })
                                .collect()
                        })
                        .collect()
                };
                Self::HeaderCustom {
                    clients: convert(s.clients)?,
                    servers: convert(s.servers)?,
                }
            }
            "header/http" => {
                let s: HeaderHttpSettings = parse(kind, settings)?;
                let or = |v: &str, d: &'static str| if v.is_empty() { d } else { v }.to_string();
                let (method, path, host) = (
                    or(&s.method, "GET"),
                    or(&s.path, "/"),
                    or(&s.host, "www.example.com"),
                );
                ensure!(
                    [&method, &path, &host]
                        .iter()
                        .all(|v| !v.bytes().any(|b| b == b'\r' || b == b'\n')),
                    "header/http fields must not contain line breaks"
                );
                Self::HeaderHttp {
                    preamble: format!(
                        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: keep-alive\r\n\r\n"
                    )
                    .into_bytes(),
                }
            }
            "header/dns" => {
                let s: HeaderDnsSettings = parse(kind, settings)?;
                Self::HeaderDns {
                    preamble: build_dns_preamble(&s.domain),
                }
            }
            "filter" => Self::Filter(FilterMask::from_value(settings)?),
            "sudoku" => Self::Sudoku(SudokuConfig::from_value(c, settings)?),
            "realm" => Self::Realm(RealmConfig::from_value(c, settings)?),
            "xmc" => Self::Xmc(XmcConfig::from_value(c, settings, true)?),
            "proxy-protocol" => Self::ProxyProtocol(ProxyProtocolConfig::from_value(settings)?),
            _ => return Ok(None),
        }))
    }
}

/// A compiled `finalmask.tcp` list without its `fragment` entries.
#[derive(Clone, Debug)]
pub struct TcpMasks {
    masks: Arc<[TcpMask]>,
    crypto: CryptoRef,
}

impl TcpMasks {
    pub fn new(c: CryptoRef, masks: Vec<TcpMask>) -> Self {
        Self {
            masks: masks.into(),
            crypto: c,
        }
    }

    /// Like [`Self::new`], refusing a `proxy-protocol` that is repeated or not
    /// the last entry (see [`proxy_protocol::validate_order`]).
    pub fn try_new(c: CryptoRef, masks: Vec<TcpMask>) -> Result<Self> {
        proxy_protocol::validate_order(&masks)?;
        Ok(Self::new(c, masks))
    }

    pub fn masks(&self) -> &[TcpMask] {
        &self.masks
    }

    pub fn is_empty(&self) -> bool {
        self.masks.is_empty()
    }

    /// Whether every `filter` lets `ip` in.
    pub fn permits_peer(&self, ip: IpAddr) -> bool {
        self.masks.iter().all(|m| match m {
            TcpMask::Filter(f) => f.permits(ip),
            _ => true,
        })
    }

    /// Whether a connection needs a [`TcpSession`] (anything but `filter`).
    pub fn needs_session(&self) -> bool {
        self.masks.iter().any(|m| !matches!(m, TcpMask::Filter(_)))
    }

    pub fn session(&self, is_server: bool) -> TcpSession {
        let mut codecs = Vec::new();
        let mut strip = VecDeque::new();
        let mut proxy = None;
        for mask in self.masks.iter() {
            match mask {
                TcpMask::ProxyProtocol(cfg) => proxy = Some(ProxyState::new(*cfg, is_server)),
                TcpMask::Sudoku(cfg) => codecs.push(Codec::Sudoku(cfg.new_tcp_state(is_server))),
                TcpMask::Realm(cfg) => {
                    codecs.push(Codec::Realm(RealmTcpState::new(cfg.clone(), is_server)));
                }
                TcpMask::Xmc(cfg) => {
                    // Compile already required a profile.
                    if let Ok(state) = XmcTcpState::new(cfg.clone(), is_server) {
                        codecs.push(Codec::Xmc(state));
                    }
                }
                TcpMask::Noise(items) => {
                    strip.push_back(Strip::Fixed(items.iter().map(PreambleItem::len).sum()));
                }
                TcpMask::HeaderCustom { clients, servers } => {
                    let peer = if is_server { clients } else { servers };
                    strip.push_back(Strip::Fixed(
                        peer.iter().flatten().map(PreambleItem::len).sum(),
                    ));
                }
                TcpMask::HeaderHttp { .. } if is_server => {
                    strip.push_back(Strip::Http(Vec::new()));
                }
                TcpMask::HeaderDns { .. } if is_server => {
                    strip.push_back(Strip::Dns(Vec::new()));
                }
                TcpMask::HeaderHttp { .. } | TcpMask::HeaderDns { .. } | TcpMask::Filter(_) => {}
            }
        }
        strip.retain(|s| !matches!(s, Strip::Fixed(0)));
        TcpSession {
            masks: self.clone(),
            is_server,
            preamble_sent: false,
            proxy,
            codecs,
            strip,
        }
    }
}

#[derive(Debug)]
enum Codec {
    Sudoku(SudokuTcpState),
    Realm(RealmTcpState),
    Xmc(XmcTcpState),
}

/// Removing one item of the peer's preamble.
#[derive(Debug)]
enum Strip {
    Fixed(usize),
    /// Bytes so far of an HTTP request head, up to its blank line.
    Http(Vec<u8>),
    /// The length prefix so far of a DNS-over-TCP message.
    Dns(Vec<u8>),
}

/// One connection's masks, one side.
#[derive(Debug)]
pub struct TcpSession {
    masks: TcpMasks,
    is_server: bool,
    preamble_sent: bool,
    proxy: Option<ProxyState>,
    codecs: Vec<Codec>,
    strip: VecDeque<Strip>,
}

impl TcpSession {
    /// Whether writes need [`Self::encode`] (otherwise they pass as they are).
    pub fn has_codecs(&self) -> bool {
        !self.codecs.is_empty()
    }

    /// Whether reads need [`Self::decode`].
    pub fn transforms_reads(&self) -> bool {
        !self.codecs.is_empty() || !self.strip.is_empty() || self.proxy_header_pending()
    }

    /// `proxy-protocol` client: the addresses of the outbound connection.
    /// Call before [`Self::take_preamble`]; ignored without that mask, on a
    /// server, or once the header is out. `local` and `remote` are the
    /// socket's own addresses; `source` is the original inbound source when
    /// known (Xray's `Dialer.Source`) and then replaces `local` as the
    /// header's source. Without this call the header says `UNKNOWN`/`LOCAL`.
    pub fn set_addrs(&mut self, local: SocketAddr, remote: SocketAddr, source: Option<SocketAddr>) {
        if let Some(proxy) = &mut self.proxy {
            proxy.set_addrs(local, remote, source);
        }
    }

    /// `proxy-protocol` server: the source address from the peer's header,
    /// which replaces the connection's remote address. `None` until the header
    /// is read, without the mask, or for `LOCAL`/`UNSPEC`/`UNKNOWN` headers
    /// (keep the socket's peer address then).
    pub fn peer_source(&self) -> Option<SocketAddr> {
        self.proxy.as_ref().and_then(ProxyState::peer_source)
    }

    /// `proxy-protocol` server: the header is not complete yet. EOF while this
    /// is true is a protocol error.
    pub fn proxy_header_pending(&self) -> bool {
        self.proxy.as_ref().is_some_and(ProxyState::pending)
    }

    /// The preamble as `(bytes, delay after)` segments; empty after the
    /// first call. Write it before the first encoded payload.
    pub fn take_preamble(&mut self) -> Vec<(Vec<u8>, Duration)> {
        if std::mem::replace(&mut self.preamble_sent, true) {
            return Vec::new();
        }
        let c = self.masks.crypto;
        let mut out = Vec::new();
        if let Some(header) = self.proxy.as_mut().and_then(ProxyState::take_header) {
            out.push((header, Duration::ZERO));
        }
        for mask in self.masks.masks.iter() {
            match mask {
                TcpMask::Noise(items) => out.extend(items.iter().map(|i| i.segment(c))),
                TcpMask::HeaderCustom { clients, servers } => {
                    let own = if self.is_server { servers } else { clients };
                    out.extend(own.iter().flatten().map(|i| i.segment(c)));
                }
                TcpMask::HeaderHttp { preamble } | TcpMask::HeaderDns { preamble }
                    if !self.is_server =>
                {
                    out.push((preamble.clone(), Duration::ZERO));
                }
                _ => {}
            }
        }
        out.retain(|(bytes, delay)| !bytes.is_empty() || !delay.is_zero());
        out
    }

    /// Encodes one payload write through the codecs, in mask order.
    pub fn encode(&mut self, buf: &[u8]) -> Result<Vec<u8>> {
        let mut data = buf.to_vec();
        for codec in &mut self.codecs {
            data = match codec {
                Codec::Sudoku(s) => s.encode_write(&data),
                Codec::Realm(r) => {
                    let mut out = r.take_outgoing_punch()?.unwrap_or_default();
                    out.extend_from_slice(&data);
                    out
                }
                Codec::Xmc(x) => x.encode_write(&data),
            };
        }
        Ok(data)
    }

    /// Decodes bytes read from the peer, appending payload to `out`.
    pub fn decode(&mut self, wire: &[u8], out: &mut Vec<u8>) -> Result<()> {
        let wire = match &mut self.proxy {
            Some(proxy) => proxy.feed(wire)?,
            None => wire,
        };
        let wire = self.strip_preamble(wire)?;
        if wire.is_empty() {
            return Ok(());
        }
        let mut cur = wire.to_vec();
        for codec in self.codecs.iter_mut().rev() {
            let mut next = Vec::with_capacity(cur.len());
            match codec {
                Codec::Sudoku(s) => s.decode_read(&cur, &mut next)?,
                Codec::Realm(r) => r.decode_read(&cur, &mut next)?,
                Codec::Xmc(x) => x.decode_read(&cur, &mut next)?,
            }
            cur = next;
            if cur.is_empty() {
                return Ok(());
            }
        }
        out.extend_from_slice(&cur);
        Ok(())
    }

    fn strip_preamble<'a>(&mut self, mut wire: &'a [u8]) -> Result<&'a [u8]> {
        while !wire.is_empty() {
            let Some(step) = self.strip.front_mut() else {
                break;
            };
            let done = match step {
                Strip::Fixed(left) => {
                    let n = (*left).min(wire.len());
                    *left -= n;
                    wire = &wire[n..];
                    *left == 0
                }
                Strip::Http(head) => {
                    let mut done = false;
                    while let Some((&b, rest)) = wire.split_first() {
                        head.push(b);
                        wire = rest;
                        if head.ends_with(b"\r\n\r\n") {
                            done = true;
                            break;
                        }
                    }
                    ensure!(
                        done || head.len() <= MAX_HTTP_PREAMBLE,
                        "header/http: request head over {MAX_HTTP_PREAMBLE} bytes"
                    );
                    done
                }
                Strip::Dns(prefix) => {
                    let n = (2 - prefix.len()).min(wire.len());
                    prefix.extend_from_slice(&wire[..n]);
                    wire = &wire[n..];
                    if prefix.len() == 2 {
                        let len = usize::from(u16::from_be_bytes([prefix[0], prefix[1]]));
                        ensure!(len >= 12, "header/dns: message of {len} bytes");
                        *step = Strip::Fixed(len);
                    }
                    false
                }
            };
            if done {
                self.strip.pop_front();
            }
        }
        Ok(wire)
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_crypto::CRYPTO;
    use super::*;

    fn masks(list: serde_json::Value) -> TcpMasks {
        let list = list.as_array().unwrap();
        TcpMasks::new(
            &CRYPTO,
            list.iter()
                .map(|m| {
                    TcpMask::compile(&CRYPTO, m["type"].as_str().unwrap(), &m["settings"])
                        .unwrap()
                        .unwrap()
                })
                .collect(),
        )
    }

    /// Writes `msg` from `from` to `to` in `chunk`-byte reads, preamble first.
    fn send(from: &mut TcpSession, to: &mut TcpSession, msg: &[u8], chunk: usize) -> Vec<u8> {
        let mut wire: Vec<u8> = from.take_preamble().into_iter().flat_map(|s| s.0).collect();
        wire.extend(from.encode(msg).unwrap());
        let mut out = Vec::new();
        for piece in wire.chunks(chunk) {
            to.decode(piece, &mut out).unwrap();
        }
        out
    }

    fn round_trip(list: serde_json::Value) {
        let m = masks(list);
        for chunk in [1, 3, 7, 4096] {
            let (mut client, mut server) = (m.session(false), m.session(true));
            let up: Vec<u8> = (0..700).map(|i| (i * 37 + 13) as u8).collect();
            let down: Vec<u8> = (0..900).map(|i| (i * 53 + 7) as u8).collect();
            assert_eq!(
                send(&mut client, &mut server, &up, chunk),
                up,
                "up, chunk {chunk}"
            );
            assert_eq!(
                send(&mut server, &mut client, &down, chunk),
                down,
                "down, chunk {chunk}"
            );
            assert_eq!(send(&mut client, &mut server, b"again", chunk), b"again");
        }
    }

    #[test]
    fn every_mask_round_trips_alone_and_stacked() {
        let noise = serde_json::json!({"type": "noise", "settings": {"noise": [
            {"type": "str", "packet": "NOISE"}, {"rand": "4-4", "delay": "1-2"}]}});
        let custom = serde_json::json!({"type": "header-custom", "settings": {
            "clients": [[{"type": "hex", "packet": "cafe"}, {"rand": 3}]],
            "servers": [[{"type": "str", "packet": "OK"}]]}});
        let http = serde_json::json!({"type": "header/http", "settings": {"host": "cdn.example"}});
        let dns = serde_json::json!({"type": "header/dns", "settings": {"domain": "a.example"}});
        let filter =
            serde_json::json!({"type": "filter", "settings": {"allowedSourceIPs": ["127.0.0.1"]}});
        let sudoku = serde_json::json!({"type": "sudoku", "settings": {"password": "pw", "paddingMin": 5, "paddingMax": 20}});
        let sudoku_tables = serde_json::json!({"type": "sudoku", "settings": {"password": "pw", "customTables": ["xpxvvpvv", "xxppvvvv"]}});
        let sudoku_ascii = serde_json::json!({"type": "sudoku", "settings": {"password": "pw", "ascii": "prefer_ascii"}});
        let realm = serde_json::json!({"type": "realm", "settings": {
            "url": "realm://tok@relay.example.com/room", "stunServers": ["stun.example.com:3478"]}});
        let xmc = serde_json::json!({"type": "xmc", "settings": {"password": "pw", "profiles": [{
            "username": "Steve_01", "uuid": "550e8400-e29b-41d4-a716-446655440000",
            "texturesValue": "dg==", "texturesSignature": "cw=="}]}});
        for one in [
            &noise,
            &custom,
            &http,
            &dns,
            &filter,
            &sudoku,
            &sudoku_tables,
            &sudoku_ascii,
            &realm,
            &xmc,
        ] {
            round_trip(serde_json::json!([one]));
        }
        round_trip(serde_json::json!([
            filter, noise, custom, http, dns, sudoku, realm, xmc
        ]));
        round_trip(serde_json::json!([
            xmc, realm, sudoku, dns, http, custom, noise
        ]));
    }

    #[test]
    fn header_custom_rejects_what_it_cannot_reproduce() {
        let compile =
            |settings: serde_json::Value| TcpMask::compile(&CRYPTO, "header-custom", &settings);
        let item = serde_json::json!({"type": "str", "packet": "C"});
        assert!(compile(serde_json::json!({"clients": [[item]]})).is_ok());
        assert!(compile(serde_json::json!({"clients": [[item], [item]]})).is_err());
        assert!(compile(serde_json::json!({"servers": [[item], [item]]})).is_err());
        assert!(compile(serde_json::json!({"errors": [[item]]})).is_err());
        assert!(compile(
            serde_json::json!({"clients": [[{"type": "str", "packet": "C", "capture": "x"}]]})
        )
        .is_err());
    }

    #[test]
    fn preamble_order_and_sides() {
        let m = masks(serde_json::json!([
            {"type": "noise", "settings": {"noise": [{"type": "str", "packet": "N"}]}},
            {"type": "header/http", "settings": {"host": "h", "path": "/p"}},
            {"type": "header-custom", "settings": {"clients": [[{"type": "str", "packet": "C"}]], "servers": [[{"type": "str", "packet": "S"}]]}}
        ]));
        let wire = |s: &mut TcpSession| -> Vec<u8> {
            s.take_preamble().into_iter().flat_map(|s| s.0).collect()
        };
        let mut client = m.session(false);
        assert_eq!(
            wire(&mut client),
            b"NGET /p HTTP/1.1\r\nHost: h\r\nConnection: keep-alive\r\n\r\nC"
        );
        assert!(client.take_preamble().is_empty());
        assert_eq!(wire(&mut m.session(true)), b"NS");
    }

    #[test]
    fn bad_configs_are_refused() {
        let bad = |kind: &str, s: serde_json::Value| TcpMask::compile(&CRYPTO, kind, &s).is_err();
        assert!(bad(
            "noise",
            serde_json::json!({"noise": [{"rand": "8-16"}]})
        ));
        assert!(bad(
            "noise",
            serde_json::json!({"noise": [{"rand": 4, "type": "str", "packet": "x"}]})
        ));
        assert!(bad("header/http", serde_json::json!({"host": "a\r\nX: y"})));
        assert!(bad("xmc", serde_json::json!({"password": "pw"})));
        assert!(bad("realm", serde_json::json!({"url": "http://x"})));
        assert!(
            TcpMask::compile(&CRYPTO, "fragment", &serde_json::Value::Null)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn oversized_http_head_is_refused() {
        let m = masks(serde_json::json!([{"type": "header/http", "settings": {}}]));
        let mut server = m.session(true);
        let mut out = Vec::new();
        assert!(server
            .decode(&vec![b'a'; MAX_HTTP_PREAMBLE + 1], &mut out)
            .is_err());
    }
}
