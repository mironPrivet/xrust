//! `finalmask.tcp[]` masks other than `fragment`, as a sans-IO session.
//!
//! On the wire one direction of a masked connection is
//! `[raw preamble][handshake][codecs(payload)...]`:
//!
//! - the raw preamble is what `noise` (both sides) and `header/http` /
//!   `header/dns` (client only) write before everything else, as
//!   `(bytes, delay-after)` segments; a `proxy-protocol` header precedes it;
//! - the handshake is `header-custom`, a multi-round exchange run by a
//!   sans-IO engine ([`TcpHeaderEngine`]) per mask: it writes, then reads the
//!   peer's items, and the payload may start only after it ended (see
//!   [`TcpSession::handshake_pending`]);
//! - the codecs (`sudoku`, `realm`, `xmc`) transform every payload write.
//!
//! Layer order is Go's (`finalmask.go`): the FIRST entry of the list is
//! innermost, next to the payload, the LAST next to the socket. Payload goes
//! through the entries in list order; what a `header-custom` at position k
//! writes (its handshake) goes through the codecs at positions > k only, so
//! `[header-custom, sudoku]` writes the header sudoku-encoded and
//! `[sudoku, header-custom]` writes it raw. On read the outer layers decode
//! first, then the engine consumes the decoded bytes. The outermost
//! unfinished engine runs first (as in Go, where the outer conn's handshake
//! has to finish before the inner one can write). `noise`, `header/http`,
//! `header/dns` and `proxy-protocol` are xrust-only and stay raw and first
//! whatever their position.
//!
//! The reader removes the peer's raw preamble before decoding: by length for
//! `noise`, up to the blank line for `header/http`, by the 2-byte length for
//! `header/dns`. So TCP `noise` must have a fixed length (a `packet`, or
//! `rand` with equal bounds).
//!
//! `fragment` is not here: it splits what a core finally writes to the
//! socket, which is I/O (crust's `tls-fragment` layer, xrust's
//! `finalmask::Fragment`). `filter` only answers [`TcpMasks::permits_peer`].
//!
//! Moved from xrust `prototype/src/finalmask/mod.rs`. Of these, only
//! `filter`, `sudoku` and `header-custom` exist for TCP in Go Xray.

use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;

use super::header_custom_tcp::{Step, TcpHeaderConfig, TcpHeaderEngine};
use super::proxy_protocol::{self, ProxyProtocolConfig, ProxyState};
use super::realm::{RealmConfig, RealmTcpState};
use super::sudoku::{SudokuConfig, SudokuTcpState};
use super::xmc::{XmcConfig, XmcTcpState};
use super::{
    byte_range, fill_random_bytes, parse_packet_bytes, CryptoRef, FilterMask, Range, Result,
};

/// Longest `header/http` request the server skips.
const MAX_HTTP_PREAMBLE: usize = 16 * 1024;
/// Longest raw `noise` preamble (all items together) a TCP mask may send or
/// strip. Bounds both config-time random allocation and per-connection state.
pub const MAX_TCP_NOISE_PREAMBLE: usize = 64 * 1024;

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
    /// Multi-round handshake (Go's TCP `header-custom`), run by a
    /// [`TcpSession`] as a sans-IO engine; see the module docs.
    HeaderCustom(TcpHeaderConfig),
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
                let mut preamble_bytes = 0usize;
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
                    let item_len = if static_bytes.is_empty() {
                        raw.rand.from as usize
                    } else {
                        static_bytes.len()
                    };
                    ensure!(
                        item_len <= MAX_TCP_NOISE_PREAMBLE,
                        "tcp noise item of {item_len} bytes exceeds maximum preamble of {MAX_TCP_NOISE_PREAMBLE} bytes"
                    );
                    preamble_bytes = preamble_bytes
                        .checked_add(item_len)
                        .filter(|total| *total <= MAX_TCP_NOISE_PREAMBLE)
                        .ok_or_else(|| {
                            super::Error::new(format!(
                                "tcp noise preamble exceeds maximum of {MAX_TCP_NOISE_PREAMBLE} bytes"
                            ))
                        })?;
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
            "header-custom" => Self::HeaderCustom(
                TcpHeaderConfig::from_value(settings)
                    .map_err(|e| super::Error::new(format!("header-custom: {e}")))?,
            ),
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
        let mut layers = Vec::new();
        let mut strip = VecDeque::new();
        let mut proxy = None;
        for (at, mask) in self.masks.iter().enumerate() {
            match mask {
                TcpMask::ProxyProtocol(cfg) => proxy = Some(ProxyState::new(*cfg, is_server)),
                TcpMask::Sudoku(cfg) => {
                    layers.push(Layer::Codec(Codec::Sudoku(cfg.new_tcp_state(is_server))));
                }
                TcpMask::Realm(cfg) => layers.push(Layer::Codec(Codec::Realm(RealmTcpState::new(
                    cfg.clone(),
                    is_server,
                )))),
                TcpMask::Xmc(cfg) => {
                    // Compile already required a profile.
                    if let Ok(state) = XmcTcpState::new(cfg.clone(), is_server) {
                        layers.push(Layer::Codec(Codec::Xmc(state)));
                    }
                }
                TcpMask::Noise(items) => {
                    strip.push_back(Strip::Fixed(items.iter().map(PreambleItem::len).sum()));
                }
                TcpMask::HeaderCustom(cfg) => {
                    // No sequences at all: nothing to run (Go would only
                    // pass the bytes through).
                    if !cfg.clients.is_empty() || !cfg.servers.is_empty() {
                        layers.push(Layer::Header(Box::new(HeaderLayer::new(at))));
                    }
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
        let codec_count = layers
            .iter()
            .filter(|l| matches!(l, Layer::Codec(_)))
            .count();
        let pending_headers = layers
            .iter()
            .filter(|l| matches!(l, Layer::Header(h) if !h.done))
            .count();
        TcpSession {
            masks: self.clone(),
            is_server,
            preamble_sent: false,
            proxy,
            layers,
            codec_count,
            pending_headers,
            strip,
            addrs: (None, None),
            started: false,
            failed: false,
            hs_out: Vec::new(),
            scratch_a: Vec::new(),
            scratch_b: Vec::new(),
        }
    }
}

fn encode_codec_into(codec: &mut Codec, data: &[u8], out: &mut Vec<u8>) -> Result<()> {
    match codec {
        Codec::Sudoku(s) => s.encode_write_into(data, out),
        Codec::Realm(r) => {
            if let Some(punch) = r.take_outgoing_punch()? {
                out.extend_from_slice(&punch);
            }
            out.extend_from_slice(data);
        }
        Codec::Xmc(x) => x.encode_write_into(data, out),
    }
    Ok(())
}

fn encode_codec(codec: &mut Codec, data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    encode_codec_into(codec, data, &mut out)?;
    Ok(out)
}

fn decode_codec(codec: &mut Codec, wire: &[u8], out: &mut Vec<u8>) -> Result<()> {
    match codec {
        Codec::Sudoku(s) => s.decode_read(wire, out),
        Codec::Realm(r) => r.decode_read(wire, out),
        Codec::Xmc(x) => x.decode_read(wire, out),
    }
}

#[derive(Debug)]
enum Codec {
    Sudoku(SudokuTcpState),
    Realm(RealmTcpState),
    Xmc(XmcTcpState),
}

/// One position of the mask list that sits on the payload path.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
enum Layer {
    Codec(Codec),
    Header(Box<HeaderLayer>),
}

/// `(bytes, delay after)`.
type Segment = (Vec<u8>, Duration);

/// The failure message of a `header-custom` handshake, as in Go.
const AUTH_FAILED: &str = "header auth failed";

/// A `header-custom` mask at one position: its engine (created at the first
/// need, when the addresses are known).
#[derive(Debug)]
struct HeaderLayer {
    /// Index of the mask in [`TcpMasks::masks`].
    mask: usize,
    engine: Option<TcpHeaderEngine>,
    done: bool,
}

impl HeaderLayer {
    fn new(mask: usize) -> Self {
        Self {
            mask,
            engine: None,
            done: false,
        }
    }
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
    /// Codecs and `header-custom` engines in mask order (index 0 is the
    /// innermost, next to the payload; the last is next to the socket).
    layers: Vec<Layer>,
    /// Cached number of `Layer::Codec` entries in `layers`.
    codec_count: usize,
    /// Cached number of unfinished `Layer::Header` entries in `layers`.
    pending_headers: usize,
    strip: VecDeque<Strip>,
    /// Local and remote socket address for the engines.
    addrs: (Option<SocketAddr>, Option<SocketAddr>),
    started: bool,
    failed: bool,
    /// Handshake writes already passed through the outer layers, not yet
    /// taken by the caller.
    hs_out: Vec<(Vec<u8>, Duration)>,
    /// Reusable ping-pong scratch buffers for multi-codec stacking.
    scratch_a: Vec<u8>,
    scratch_b: Vec<u8>,
}

impl TcpSession {
    /// Whether writes need [`Self::encode`] (otherwise they pass as they are).
    #[inline]
    pub fn has_codecs(&self) -> bool {
        self.codec_count > 0
    }

    /// Whether reads need [`Self::decode`]; true while a `header-custom`
    /// handshake is pending.
    #[inline]
    pub fn transforms_reads(&self) -> bool {
        self.codec_count > 0
            || !self.strip.is_empty()
            || self.proxy_header_pending()
            || self.handshake_pending()
    }

    /// A `header-custom` handshake is not finished (not started counts, and
    /// so do writes not yet taken by [`Self::take_handshake_writes`]): the
    /// caller must hold payload writes ([`Self::encode`] refuses them) and
    /// keep feeding reads to [`Self::decode`]. False without that mask and
    /// after a failure (see [`Self::handshake_failed`]).
    #[inline]
    pub fn handshake_pending(&self) -> bool {
        !self.failed && (!self.hs_out.is_empty() || self.pending_headers > 0)
    }

    /// The `header-custom` handshake failed (a mismatch, a failed item or a
    /// read that ended early). The connection must be dropped after the last
    /// [`Self::take_handshake_writes`] (a server's `errors[i]` sequence).
    pub fn handshake_failed(&self) -> bool {
        self.failed
    }

    /// `proxy-protocol` client: the addresses of the outbound connection.
    /// Call before [`Self::take_preamble`]; ignored without that mask, on a
    /// server, or once the header is out. `local` and `remote` are the
    /// socket's own addresses; `source` is the original inbound source when
    /// known (Xray's `Dialer.Source`) and then replaces `local` as the
    /// header's source. Without this call the header says `UNKNOWN`/`LOCAL`.
    ///
    /// With `header-custom` the same addresses feed its variables (`local` /
    /// `remote`, state key); the engines read them when they are created, at
    /// the first [`Self::take_preamble`] / [`Self::decode`] /
    /// [`Self::on_read_closed`], so call this before those.
    pub fn set_addrs(&mut self, local: SocketAddr, remote: SocketAddr, source: Option<SocketAddr>) {
        self.addrs = (Some(local), Some(remote));
        if let Some(proxy) = &mut self.proxy {
            proxy.set_addrs(local, remote, source);
        }
    }

    /// Tells the server side that its PROXY header was already read by an
    /// outer layer. The wrapper then skips the header instead of requiring a
    /// second one; `source` is the effective peer, or `None` for
    /// `LOCAL`/`UNKNOWN`.
    pub fn set_proxy_source(&mut self, source: Option<SocketAddr>) {
        if let Some(proxy) = &mut self.proxy {
            proxy.mark_parsed(source);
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

    /// What can be written now, as `(bytes, delay after)` segments; empty
    /// after the first call. Write it before any payload. It is, in order:
    /// the PROXY header, the raw `noise` / `header/http` / `header/dns`
    /// preambles in mask order, then what the `header-custom` engines write
    /// up to the first read (encoded by the masks closer to the socket;
    /// nothing when it starts with a read, as on a server whose list begins
    /// with `clients`). With `header-custom` call [`Self::set_addrs`] first and
    /// then keep going as described at [`Self::take_handshake_writes`].
    pub fn take_preamble(&mut self) -> Vec<(Vec<u8>, Duration)> {
        if std::mem::replace(&mut self.preamble_sent, true) {
            return Vec::new();
        }
        let c = self.masks.crypto;
        let mut out = Vec::new();
        if let Some(header) = self.proxy.as_mut().and_then(ProxyState::take_header) {
            out.push((header, Duration::ZERO));
        }
        self.start();
        for mask in self.masks.masks.iter() {
            match mask {
                TcpMask::Noise(items) => out.extend(items.iter().map(|i| i.segment(c))),
                TcpMask::HeaderHttp { preamble } | TcpMask::HeaderDns { preamble }
                    if !self.is_server =>
                {
                    out.push((preamble.clone(), Duration::ZERO));
                }
                _ => {}
            }
        }
        // The raw preambles are the first thing on the wire whatever their
        // position; the handshake (a Go mask) follows them.
        out.append(&mut self.hs_out);
        out.retain(|(bytes, delay)| !bytes.is_empty() || !delay.is_zero());
        out
    }

    /// The `header-custom` writes produced since the last call, as
    /// `(bytes, delay after)` segments, already encoded by the masks closer
    /// to the socket. The caller must call this after every [`Self::decode`]
    /// (also after one that returned `Err`: a server's `errors[i]` sequence is
    /// in it, then drop the connection) and after [`Self::on_read_closed`].
    ///
    /// If [`Self::take_preamble`] has not run yet, its segments come first
    /// (the raw preamble always precedes the handshake on the wire).
    pub fn take_handshake_writes(&mut self) -> Vec<(Vec<u8>, Duration)> {
        if !self.preamble_sent {
            return self.take_preamble();
        }
        std::mem::take(&mut self.hs_out)
    }

    /// The read side ended (EOF, timeout or I/O error) while a
    /// `header-custom` read was pending: the engine fails, a server queues
    /// `errors[i]` for [`Self::take_handshake_writes`]. No-op otherwise.
    pub fn on_read_closed(&mut self) {
        self.start();
        if self.failed {
            return;
        }
        let Some(idx) = self.active_header() else {
            return;
        };
        if let Layer::Header(h) = &mut self.layers[idx] {
            if let Some(engine) = h.engine.as_mut() {
                engine.read_failed();
            }
        }
        self.advance();
        self.failed = true;
    }

    /// Encodes one payload write through the codecs, in mask order. `Err`
    /// while a `header-custom` handshake is pending or after it failed: hold
    /// the payload until [`Self::handshake_pending`] is false.
    pub fn encode(&mut self, buf: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.encode_into(buf, &mut out)?;
        Ok(out)
    }

    /// Encodes one payload write through the codecs, in mask order, appending
    /// the encoded bytes to `out` so callers can reuse a buffer across writes.
    /// `Err` while a `header-custom` handshake is pending or after it failed.
    pub fn encode_into(&mut self, buf: &[u8], out: &mut Vec<u8>) -> Result<()> {
        ensure!(!self.failed, "{AUTH_FAILED}");
        ensure!(
            !self.handshake_pending(),
            "header-custom handshake is not finished"
        );
        let codec_count = self.codec_count;
        if codec_count == 0 {
            out.extend_from_slice(buf);
            return Ok(());
        }
        if codec_count == 1 {
            for layer in &mut self.layers {
                if let Layer::Codec(codec) = layer {
                    return encode_codec_into(codec, buf, out);
                }
            }
        }
        let mut scratch_a = std::mem::take(&mut self.scratch_a);
        let mut scratch_b = std::mem::take(&mut self.scratch_b);
        let mut have_cur = false;
        let mut seen = 0usize;
        let res = (|| -> Result<()> {
            for layer in &mut self.layers {
                if let Layer::Codec(codec) = layer {
                    seen += 1;
                    let input = if have_cur { &scratch_a[..] } else { buf };
                    if seen == codec_count {
                        encode_codec_into(codec, input, out)?;
                    } else {
                        scratch_b.clear();
                        encode_codec_into(codec, input, &mut scratch_b)?;
                        std::mem::swap(&mut scratch_a, &mut scratch_b);
                        have_cur = true;
                    }
                }
            }
            Ok(())
        })();
        scratch_a.clear();
        scratch_b.clear();
        self.scratch_a = scratch_a;
        self.scratch_b = scratch_b;
        res
    }

    /// Decodes bytes read from the peer, appending payload to `out`. While a
    /// `header-custom` handshake runs the bytes feed its engine (after the
    /// outer codecs decoded them); bytes after its end go on as payload.
    /// Call [`Self::take_handshake_writes`] afterwards. `Err("header auth
    /// failed")` when the handshake failed.
    pub fn decode(&mut self, wire: &[u8], out: &mut Vec<u8>) -> Result<()> {
        self.start();
        ensure!(!self.failed, "{AUTH_FAILED}");
        let wire = match &mut self.proxy {
            Some(proxy) => proxy.feed(wire)?,
            None => wire,
        };
        let wire = self.strip_preamble(wire)?;
        if wire.is_empty() {
            return Ok(());
        }
        // Fast path: 0 active layers copies directly to `out`; 1 active codec
        // layer decodes `wire` directly into `out` with zero intermediate `Vec`s.
        let active_count = self.codec_count + self.pending_headers;
        if active_count == 0 {
            out.extend_from_slice(wire);
            return Ok(());
        }
        if active_count == 1 && self.codec_count == 1 {
            for layer in &mut self.layers {
                if let Layer::Codec(codec) = layer {
                    return decode_codec(codec, wire, out);
                }
            }
        }

        // Multi-layer decode reusing `scratch_a` / `scratch_b` across calls.
        let mut scratch_a = std::mem::take(&mut self.scratch_a);
        let mut scratch_b = std::mem::take(&mut self.scratch_b);
        let mut have_cur = false;
        let res = (|| -> Result<()> {
            for idx in (0..self.layers.len()).rev() {
                match &mut self.layers[idx] {
                    Layer::Codec(codec) => {
                        let input = if have_cur { &scratch_a[..] } else { wire };
                        scratch_b.clear();
                        decode_codec(codec, input, &mut scratch_b)?;
                        if scratch_b.is_empty() {
                            return Ok(());
                        }
                        std::mem::swap(&mut scratch_a, &mut scratch_b);
                        have_cur = true;
                    }
                    Layer::Header(h) if h.done => continue,
                    Layer::Header(_) => {
                        let input = if have_cur { &scratch_a[..] } else { wire };
                        scratch_b.clear();
                        self.feed_header_into(idx, input, &mut scratch_b)?;
                        if scratch_b.is_empty() {
                            return Ok(());
                        }
                        std::mem::swap(&mut scratch_a, &mut scratch_b);
                        have_cur = true;
                    }
                }
            }
            out.extend_from_slice(if have_cur { &scratch_a[..] } else { wire });
            Ok(())
        })();
        scratch_a.clear();
        scratch_b.clear();
        self.scratch_a = scratch_a;
        self.scratch_b = scratch_b;
        res
    }

    /// Runs the engines once, at the first need.
    fn start(&mut self) {
        if !std::mem::replace(&mut self.started, true) {
            self.advance();
        }
    }

    /// The header layer whose engine runs now: the outermost unfinished one
    /// (Go's outer conn finishes its handshake before the inner one starts).
    fn active_header(&self) -> Option<usize> {
        self.layers
            .iter()
            .rposition(|l| matches!(l, Layer::Header(h) if !h.done))
    }

    fn ensure_engine(&mut self, idx: usize) {
        let (local, remote) = self.addrs;
        let (crypto, server) = (self.masks.crypto, self.is_server);
        let masks = Arc::clone(&self.masks.masks);
        if let Layer::Header(h) = &mut self.layers[idx] {
            if h.engine.is_none() {
                match masks.get(h.mask) {
                    Some(TcpMask::HeaderCustom(cfg)) => {
                        h.engine = Some(TcpHeaderEngine::new(cfg, server, local, remote, crypto));
                    }
                    _ => {
                        if !h.done {
                            h.done = true;
                            self.pending_headers = self.pending_headers.saturating_sub(1);
                        }
                    }
                }
            }
        }
    }

    /// Drives the active engine until it needs a read, finishes (then the
    /// next inner one starts) or fails; its writes go to `hs_out`.
    fn advance(&mut self) {
        while !self.failed {
            let Some(idx) = self.active_header() else {
                return;
            };
            self.ensure_engine(idx);
            let Layer::Header(h) = &mut self.layers[idx] else {
                return;
            };
            let Some(engine) = h.engine.as_mut() else {
                continue;
            };
            match engine.next() {
                Step::Write(chunks) => match self.route_out(idx, chunks) {
                    Ok(mut routed) => self.hs_out.append(&mut routed),
                    Err(_) => self.failed = true,
                },
                Step::NeedRead(_) => return,
                Step::Done => {
                    if !h.done {
                        h.done = true;
                        self.pending_headers = self.pending_headers.saturating_sub(1);
                    }
                }
                Step::Failed(_) => self.failed = true,
            }
        }
    }

    /// Passes what layer `from` wrote through the codecs closer to the socket.
    fn route_out(&mut self, from: usize, chunks: Vec<Segment>) -> Result<Vec<Segment>> {
        let mut out = Vec::with_capacity(chunks.len());
        for (mut bytes, delay) in chunks {
            if !bytes.is_empty() {
                for layer in &mut self.layers[from + 1..] {
                    if let Layer::Codec(codec) = layer {
                        bytes = encode_codec(codec, &bytes)?;
                    }
                }
            }
            out.push((bytes, delay));
        }
        Ok(out)
    }

    /// Feeds decoded bytes to the engine of layer `idx` (the active one);
    /// appends what is left after its handshake ended into `out`.
    fn feed_header_into(&mut self, idx: usize, data: &[u8], out: &mut Vec<u8>) -> Result<()> {
        let mut pos = 0;
        while pos < data.len() {
            self.ensure_engine(idx);
            let Layer::Header(h) = &mut self.layers[idx] else {
                break;
            };
            let Some(engine) = h.engine.as_mut().filter(|_| !h.done) else {
                break;
            };
            let used = engine.feed(&data[pos..]).unwrap_or(0);
            pos += used;
            self.advance();
            let finished = matches!(&self.layers[idx], Layer::Header(h) if h.done);
            if self.failed || (used == 0 && !finished) {
                self.failed = true;
                bail!("{AUTH_FAILED}");
            }
        }
        out.extend_from_slice(&data[pos..]);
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

    fn wire(segments: Vec<(Vec<u8>, Duration)>) -> Vec<u8> {
        segments.into_iter().flat_map(|s| s.0).collect()
    }

    /// Exchanges the preambles and runs the `header-custom` handshake of a
    /// fresh pair over in-memory buffers (reads in `chunk`-byte pieces) and
    /// asserts that both sides are done and no payload came out.
    fn handshake(client: &mut TcpSession, server: &mut TcpSession, chunk: usize) {
        let mut to_server = wire(client.take_preamble());
        let mut to_client = wire(server.take_preamble());
        let mut sink = Vec::new();
        for _ in 0..64 {
            if to_server.is_empty() && to_client.is_empty() {
                break;
            }
            for piece in std::mem::take(&mut to_server).chunks(chunk) {
                server.decode(piece, &mut sink).unwrap();
                to_client.extend(wire(server.take_handshake_writes()));
            }
            for piece in std::mem::take(&mut to_client).chunks(chunk) {
                client.decode(piece, &mut sink).unwrap();
                to_server.extend(wire(client.take_handshake_writes()));
            }
        }
        assert!(sink.is_empty(), "payload during handshake");
        assert!(
            !client.handshake_pending() && !server.handshake_pending(),
            "pending: client {} server {} (chunk {chunk})",
            client.handshake_pending(),
            server.handshake_pending()
        );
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
            handshake(&mut client, &mut server, chunk);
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
        for tail in [
            vec![&sudoku],
            vec![&realm],
            vec![&xmc],
            vec![&http, &dns],
            vec![&dns, &sudoku],
            vec![&sudoku, &realm],
            vec![&realm, &xmc],
        ] {
            let mut list = vec![&custom];
            list.extend(tail);
            round_trip(serde_json::json!(list));
        }
        round_trip(serde_json::json!([
            filter, noise, custom, http, dns, sudoku, realm, xmc
        ]));
        round_trip(serde_json::json!([
            xmc, realm, sudoku, dns, http, custom, noise
        ]));
    }

    #[test]
    fn header_custom_accepts_what_the_engine_supports() {
        let compile =
            |settings: serde_json::Value| TcpMask::compile(&CRYPTO, "header-custom", &settings);
        let item = serde_json::json!({"type": "str", "packet": "C"});
        assert!(compile(serde_json::json!({"clients": [[item]]})).is_ok());
        assert!(compile(serde_json::json!({"clients": [[item], [item]]})).is_ok());
        assert!(compile(serde_json::json!({"errors": [[item]]})).is_ok());
        assert!(compile(serde_json::json!({"clients": null, "servers": null})).is_ok());
        assert!(compile(serde_json::Value::Null).is_ok());
        assert!(compile(
            serde_json::json!({"clients": [[{"type": "str", "packet": "C", "capture": "x"}]]})
        )
        .is_ok());
        assert!(compile(serde_json::json!({"clients": 3})).is_err());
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
        // A server waits for the client's `C` before it writes `S`.
        assert_eq!(wire(&mut m.session(true)), b"N");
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
    fn tcp_noise_rand_and_total_preamble_are_bounded() {
        let compile_noise = |noise: serde_json::Value| {
            TcpMask::compile(&CRYPTO, "noise", &serde_json::json!({"noise": noise}))
        };
        for rand in [
            serde_json::json!(u32::MAX),
            serde_json::json!(MAX_TCP_NOISE_PREAMBLE + 1),
        ] {
            let error = compile_noise(serde_json::json!([{"rand": rand}]))
                .expect_err("oversized tcp noise rand must be rejected")
                .to_string();
            assert!(error.contains("exceeds"), "{error}");
        }
        // Exact per-item boundary compiles and produces that many bytes, no more.
        let max_mask = compile_noise(serde_json::json!([{"rand": MAX_TCP_NOISE_PREAMBLE}]))
            .unwrap()
            .unwrap();
        let mut session = TcpMasks::new(&CRYPTO, vec![max_mask]).session(false);
        assert_eq!(wire(session.take_preamble()).len(), MAX_TCP_NOISE_PREAMBLE);
        // The bound applies to the sum of items, not just each item.
        let half = MAX_TCP_NOISE_PREAMBLE / 2;
        let ok = compile_noise(serde_json::json!([{"rand": half}, {"rand": half}])).unwrap();
        let mut session = TcpMasks::new(&CRYPTO, vec![ok.unwrap()]).session(false);
        assert_eq!(wire(session.take_preamble()).len(), MAX_TCP_NOISE_PREAMBLE);
        let error = compile_noise(serde_json::json!([
            {"rand": half + 1}, {"rand": half}
        ]))
        .expect_err("items summing above the preamble budget must be rejected")
        .to_string();
        assert!(error.contains("preamble"), "{error}");
        // Static and random items share the same budget.
        let static_item = serde_json::json!({"type": "hex", "packet": "00".repeat(half + 1)});
        assert!(compile_noise(serde_json::json!([
            static_item, {"rand": half}
        ]))
        .is_err());
        assert!(compile_noise(serde_json::json!([{"type": "str", "packet": "N"}])).is_ok());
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

    fn sa(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    /// A fresh client/server pair with addresses set.
    fn pair(m: &TcpMasks) -> (TcpSession, TcpSession) {
        let (mut c, mut s) = (m.session(false), m.session(true));
        c.set_addrs(sa("10.0.0.1:40000"), sa("10.0.0.2:443"), None);
        s.set_addrs(sa("10.0.0.2:443"), sa("10.0.0.1:40000"), None);
        (c, s)
    }

    /// What a handshake pump saw: wire bytes each way, the first `decode`
    /// error per side, and the payload each side decoded.
    #[derive(Default, Debug)]
    struct Pumped {
        to_server: Vec<u8>,
        to_client: Vec<u8>,
        client_err: Option<String>,
        server_err: Option<String>,
        client_payload: Vec<u8>,
        server_payload: Vec<u8>,
    }

    /// Pumps preambles and handshake writes between the pair, feeding reads
    /// in `chunk`-byte pieces, until nothing moves. A side that failed stops.
    fn pump(c: &mut TcpSession, s: &mut TcpSession, chunk: usize) -> Pumped {
        let mut r = Pumped::default();
        let mut qs = wire(c.take_preamble());
        let mut qc = wire(s.take_preamble());
        // `take_preamble` may already have run (the caller's own call).
        r.to_server.extend(&qs);
        r.to_client.extend(&qc);
        for _ in 0..256 {
            if qs.is_empty() && qc.is_empty() {
                break;
            }
            for piece in std::mem::take(&mut qs).chunks(chunk) {
                if r.server_err.is_none() {
                    if let Err(e) = s.decode(piece, &mut r.server_payload) {
                        r.server_err = Some(e.to_string());
                    }
                }
                let w = wire(s.take_handshake_writes());
                r.to_client.extend(&w);
                qc.extend(w);
            }
            for piece in std::mem::take(&mut qc).chunks(chunk) {
                if r.client_err.is_none() {
                    if let Err(e) = c.decode(piece, &mut r.client_payload) {
                        r.client_err = Some(e.to_string());
                    }
                }
                let w = wire(c.take_handshake_writes());
                r.to_server.extend(&w);
                qs.extend(w);
            }
        }
        r
    }

    fn item(packet: &str) -> serde_json::Value {
        serde_json::json!({"type": "str", "packet": packet})
    }

    fn custom(settings: serde_json::Value) -> serde_json::Value {
        serde_json::json!({"type": "header-custom", "settings": settings})
    }

    #[test]
    fn single_round_header_custom_keeps_the_old_wire_bytes() {
        let m = masks(serde_json::json!([custom(serde_json::json!({
            "clients": [[{"type": "hex", "packet": "cafe"}, {"type": "str", "packet": "REQ"}]],
            "servers": [[item("OK")]]}))]));
        for chunk in [1, 2, 4096] {
            let (mut c, mut s) = pair(&m);
            assert!(c.handshake_pending() && s.handshake_pending());
            let r = pump(&mut c, &mut s, chunk);
            assert_eq!(r.to_server, b"\xca\xfeREQ");
            assert_eq!(r.to_client, b"OK");
            assert!(r.client_err.is_none() && r.server_err.is_none());
            assert!(!c.handshake_pending() && !s.handshake_pending());
            assert!(!c.handshake_failed() && !s.handshake_failed());
            // Payload is untouched afterwards.
            assert_eq!(c.encode(b"data").unwrap(), b"data");
            let mut out = Vec::new();
            s.decode(b"data", &mut out).unwrap();
            assert_eq!(out, b"data");
            assert!(!c.transforms_reads());
        }
    }

    #[test]
    fn client_writes_up_to_the_first_read_only() {
        let m = masks(serde_json::json!([custom(serde_json::json!({
            "clients": [[item("a")], [item("b")]], "servers": [[item("X")]]}))]));
        let (mut c, mut s) = pair(&m);
        assert_eq!(wire(c.take_preamble()), b"a");
        assert!(c.take_preamble().is_empty());
        assert!(s.take_preamble().is_empty());
        assert!(c.transforms_reads());
        // The server reads "a" and answers "X"; the client then sends "b".
        let mut sink = Vec::new();
        s.decode(b"a", &mut sink).unwrap();
        assert_eq!(wire(s.take_handshake_writes()), b"X");
        c.decode(b"X", &mut sink).unwrap();
        assert_eq!(wire(c.take_handshake_writes()), b"b");
        assert!(!c.handshake_pending() && s.handshake_pending());
        s.decode(b"b", &mut sink).unwrap();
        assert!(!s.handshake_pending() && sink.is_empty());
    }

    #[test]
    fn multi_round_capture_reuse_and_transform() {
        let m = masks(serde_json::json!([custom(serde_json::json!({
            "clients": [[{"rand": 4, "capture": "r"}],
                        [{"reuse": "r"},
                         {"transform": {"op": "be16", "args": [{"u64": 443}]}}]],
            "servers": [[{"reuse": "r"}], [item("done")]]}))]));
        for chunk in [1, 3, 4096] {
            let (mut c, mut s) = pair(&m);
            let r = pump(&mut c, &mut s, chunk);
            assert!(r.client_err.is_none() && r.server_err.is_none(), "{r:?}");
            assert!(!c.handshake_pending() && !s.handshake_pending());
            assert_eq!(r.to_server.len(), 4 + 4 + 2);
            assert_eq!(r.to_server[..4], r.to_server[4..8]);
            assert_eq!(r.to_server[8..], [0x01, 0xBB]);
            assert_eq!(r.to_client.len(), 4 + 4);
            assert_eq!(r.to_client[..4], r.to_server[..4]);
            assert_eq!(&r.to_client[4..], b"done");
            assert!(r.client_payload.is_empty() && r.server_payload.is_empty());
        }
    }

    #[test]
    fn mismatch_writes_errors_and_fails_decode() {
        let m = masks(serde_json::json!([custom(serde_json::json!({
            "clients": [[item("hello")], [item("again")]],
            "servers": [[item("ok")]],
            "errors": [[item("E0")], [item("E1")]]}))]));
        // A wrong first round: errors[0], then every decode fails.
        let (mut c, mut s) = pair(&m);
        let mut sink = Vec::new();
        let e = s.decode(b"hellX", &mut sink).unwrap_err();
        assert_eq!(e.to_string(), "header auth failed");
        assert_eq!(wire(s.take_handshake_writes()), b"E0");
        assert!(s.handshake_failed() && !s.handshake_pending());
        assert!(s.decode(b"x", &mut sink).is_err());
        assert!(s.encode(b"x").is_err());
        assert!(s.take_handshake_writes().is_empty());
        // A wrong second round picks errors[1].
        let (_, mut s) = pair(&m);
        s.decode(b"hello", &mut sink).unwrap();
        assert_eq!(wire(s.take_handshake_writes()), b"ok");
        assert!(s.decode(b"agaiX", &mut sink).is_err());
        assert_eq!(wire(s.take_handshake_writes()), b"E1");
        // The client side just fails when the server's answer is wrong.
        let _ = c.take_preamble();
        assert!(c.decode(b"no", &mut sink).is_err());
        assert!(c.handshake_failed() && c.take_handshake_writes().is_empty());
        assert!(sink.is_empty());
    }

    #[test]
    fn read_closed_mid_handshake_emits_errors() {
        let m = masks(serde_json::json!([custom(serde_json::json!({
            "clients": [[item("hello")]], "errors": [[item("E0")]]}))]));
        let (mut c, mut s) = pair(&m);
        let mut sink = Vec::new();
        s.decode(b"he", &mut sink).unwrap();
        s.on_read_closed();
        assert!(s.handshake_failed());
        assert_eq!(wire(s.take_handshake_writes()), b"E0");
        // A client that is done writing has no read pending: no-op.
        let _ = c.take_preamble();
        c.on_read_closed();
        assert!(!c.handshake_failed() && !c.handshake_pending());
        // A client waiting for the server: EOF just fails (no output).
        let m = masks(serde_json::json!([custom(serde_json::json!({
            "clients": [[item("hello")]], "servers": [[item("ok")]]}))]));
        let (mut c, _) = pair(&m);
        let _ = c.take_preamble();
        c.on_read_closed();
        assert!(c.handshake_failed() && c.take_handshake_writes().is_empty());
        // Without the mask it is a no-op.
        let plain = masks(serde_json::json!([item_mask()]));
        let mut p = plain.session(true);
        p.on_read_closed();
        assert!(!p.handshake_failed());
    }

    fn item_mask() -> serde_json::Value {
        serde_json::json!({"type": "noise", "settings": {"noise": [item("N")]}})
    }

    #[test]
    fn null_and_empty_lists_are_a_passthrough() {
        for settings in [
            serde_json::Value::Null,
            serde_json::json!({}),
            serde_json::json!({"clients": null, "servers": null, "errors": null}),
        ] {
            let m = masks(serde_json::json!([custom(settings)]));
            let (mut c, mut s) = pair(&m);
            assert!(!c.handshake_pending() && !s.handshake_pending());
            assert!(!c.transforms_reads());
            assert!(c.take_preamble().is_empty() && s.take_preamble().is_empty());
            let mut out = Vec::new();
            s.decode(b"payload", &mut out).unwrap();
            assert_eq!(out, b"payload");
        }
        // One side empty: only the client writes, the server only reads.
        let m = masks(serde_json::json!([custom(serde_json::json!({
            "clients": [[item("hi")]], "servers": null}))]));
        let (mut c, mut s) = pair(&m);
        let r = pump(&mut c, &mut s, 1);
        assert_eq!((&r.to_server[..], &r.to_client[..]), (&b"hi"[..], &b""[..]));
        assert!(!c.handshake_pending() && !s.handshake_pending());
    }

    fn sudoku_json() -> serde_json::Value {
        serde_json::json!({"type": "sudoku", "settings": {
            "password": "pw", "paddingMin": 0, "paddingMax": 0}})
    }

    /// An independent sudoku state of the list's sudoku mask.
    fn sudoku_state(m: &TcpMasks, server: bool) -> SudokuTcpState {
        m.masks()
            .iter()
            .find_map(|x| match x {
                TcpMask::Sudoku(cfg) => Some(cfg.new_tcp_state(server)),
                _ => None,
            })
            .unwrap()
    }

    fn sudoku_decode(state: &mut SudokuTcpState, bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        state.decode_read(bytes, &mut out).unwrap();
        out
    }

    #[test]
    fn stacking_header_custom_below_sudoku_encodes_the_header() {
        // Go: the first entry is innermost, so [header-custom, sudoku]
        // writes its handshake through sudoku.
        let hc = custom(serde_json::json!({
            "clients": [[item("REQ")]], "servers": [[item("OK")]]}));
        let m = masks(serde_json::json!([hc, sudoku_json()]));
        for chunk in [1, 5, 4096] {
            let (mut c, mut s) = pair(&m);
            let r = pump(&mut c, &mut s, chunk);
            assert!(r.client_err.is_none() && r.server_err.is_none(), "{r:?}");
            // No padding: 4 hint bytes per plaintext byte, none of them the text.
            assert_eq!(r.to_server.len(), 4 * 3);
            assert_eq!(r.to_client.len() % 4, 0);
            assert_ne!(&r.to_server[..3], b"REQ");
            let mut peer = sudoku_state(&m, true);
            assert_eq!(sudoku_decode(&mut peer, &r.to_server), b"REQ");
            let mut peer = sudoku_state(&m, false);
            assert_eq!(sudoku_decode(&mut peer, &r.to_client), b"OK");
            assert!(!c.handshake_pending() && !s.handshake_pending());
            // The payload continues the same sudoku stream (table index).
            let wire = c.encode(b"x").unwrap();
            let mut out = Vec::new();
            s.decode(&wire, &mut out).unwrap();
            assert_eq!(out, b"x");
        }
    }

    #[test]
    fn stacking_header_custom_above_sudoku_writes_the_header_raw() {
        let hc = custom(serde_json::json!({
            "clients": [[item("REQ")]], "servers": [[item("OK")]]}));
        let m = masks(serde_json::json!([sudoku_json(), hc]));
        let (mut c, mut s) = pair(&m);
        let r = pump(&mut c, &mut s, 2);
        assert!(r.client_err.is_none() && r.server_err.is_none(), "{r:?}");
        assert_eq!(r.to_server, b"REQ");
        assert_eq!(r.to_client, b"OK");
        let wire = c.encode(b"x").unwrap();
        assert_eq!(wire.len(), 4);
        let mut out = Vec::new();
        s.decode(&wire, &mut out).unwrap();
        assert_eq!(out, b"x");
    }

    #[test]
    fn handshake_bytes_that_are_not_sudoku_fail_when_sudoku_is_outer() {
        // [header-custom, sudoku]: the server decodes the wire as sudoku
        // first, so a raw header cannot satisfy it.
        let hc = custom(serde_json::json!({"clients": [[item("REQ")]]}));
        let m = masks(serde_json::json!([hc, sudoku_json()]));
        let (_, mut s) = pair(&m);
        let mut out = Vec::new();
        let raw = s.decode(b"REQ", &mut out);
        assert!(raw.is_err() || (s.handshake_pending() && out.is_empty()));
    }

    #[test]
    fn payload_is_held_until_the_handshake_is_done() {
        let m = masks(serde_json::json!([custom(serde_json::json!({
            "clients": [[item("hi")]], "servers": [[item("yo")]]}))]));
        let (mut c, mut s) = pair(&m);
        assert!(c.handshake_pending() && c.transforms_reads());
        assert!(c.encode(b"early").is_err());
        assert_eq!(wire(c.take_preamble()), b"hi");
        assert!(c.handshake_pending() && c.encode(b"early").is_err());
        let mut out = Vec::new();
        s.decode(b"hi", &mut out).unwrap();
        // Its answer is queued: still no payload before it is taken.
        assert!(s.handshake_pending() && s.encode(b"early").is_err());
        assert_eq!(wire(s.take_handshake_writes()), b"yo");
        // The server is done after its last write is taken.
        assert!(!s.handshake_pending());
        // Bytes after the handshake in the same read are payload.
        c.decode(b"yoPAYLOAD", &mut out).unwrap();
        assert_eq!(out, b"PAYLOAD");
        assert!(!c.handshake_pending() && !c.transforms_reads());
        assert_eq!(c.encode(b"late").unwrap(), b"late");
        assert!(c.take_handshake_writes().is_empty());
    }

    #[test]
    fn proxy_header_stays_first_and_raw() {
        let hc = custom(serde_json::json!({
            "clients": [[item("REQ")]], "servers": [[item("OK")]]}));
        let proxy = serde_json::json!({"type": "proxy-protocol", "settings": {"version": 1}});
        let m = masks(serde_json::json!([hc, sudoku_json(), proxy]));
        let (mut c, mut s) = pair(&m);
        let r = pump(&mut c, &mut s, 3);
        assert!(r.client_err.is_none() && r.server_err.is_none(), "{r:?}");
        assert!(r
            .to_server
            .starts_with(b"PROXY TCP4 10.0.0.1 10.0.0.2 40000 443\r\n"));
        let header_len = r.to_server.iter().position(|&b| b == b'\n').unwrap() + 1;
        // The handshake follows the header, sudoku-encoded.
        assert_eq!(r.to_server.len() - header_len, 12);
        let mut peer = sudoku_state(&m, true);
        assert_eq!(sudoku_decode(&mut peer, &r.to_server[header_len..]), b"REQ");
        assert_eq!(s.peer_source(), Some(sa("10.0.0.1:40000")));
        assert!(!c.handshake_pending() && !s.handshake_pending());
        assert!(!s.proxy_header_pending());
    }

    #[test]
    fn hostile_input_does_not_panic_or_grow_unbounded() {
        let m = masks(serde_json::json!([
            custom(serde_json::json!({
                "clients": [[{"rand": 8}], [item("again")]], "servers": [[item("ok")]],
                "errors": [[item("E")]]})),
            sudoku_json()
        ]));
        let mut seed = 0x1234_5678_9abc_def0_u64;
        for round in 0..64 {
            let (mut c, mut s) = pair(&m);
            let _ = c.take_preamble();
            let junk: Vec<u8> = (0..300)
                .map(|_| {
                    seed = seed
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    (seed >> 33) as u8
                })
                .collect();
            let mut out = Vec::new();
            for piece in junk.chunks(1 + round % 7) {
                let _ = s.decode(piece, &mut out);
                let _ = s.take_handshake_writes();
                let _ = c.decode(piece, &mut out);
                let _ = c.take_handshake_writes();
            }
            s.on_read_closed();
            c.on_read_closed();
        }
        // A server that is handed an endless payload stream keeps no state.
        let m = masks(serde_json::json!([custom(serde_json::json!({
            "clients": [[item("hi")]]}))]));
        let (_, mut s) = pair(&m);
        let mut out = Vec::new();
        s.decode(b"hi", &mut out).unwrap();
        s.decode(&vec![7; 100_000], &mut out).unwrap();
        assert_eq!(out.len(), 100_000);
    }

    #[test]
    fn encode_into_reuses_buffer_and_round_trips() {
        let realm = serde_json::json!({"type": "realm", "settings": {
            "url": "realm://tok@relay.example.com/room", "stunServers": ["stun.example.com:3478"]}});
        for list in [
            serde_json::json!([sudoku_json()]),
            serde_json::json!([sudoku_json(), realm]),
        ] {
            let m = masks(list);
            let (mut client, mut server) = (m.session(false), m.session(true));
            let mut buf = Vec::with_capacity(2048);
            let cap_before = buf.capacity();
            let mut decoded = Vec::new();
            for round in 0..4u8 {
                let payload = vec![round + 1; 64];
                buf.clear();
                client.encode_into(&payload, &mut buf).unwrap();
                assert_eq!(buf.capacity(), cap_before);
                decoded.clear();
                server.decode(&buf, &mut decoded).unwrap();
                assert_eq!(decoded, payload);
            }
        }
    }
}
