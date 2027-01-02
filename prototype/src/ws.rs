use std::collections::HashMap;
use std::io;
use std::mem::MaybeUninit;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use anyhow::Result;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::BytesMut;
use futures_util::{Sink, Stream};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::{Bytes, Error, Message, http};
use tokio_tungstenite::{WebSocketStream, accept_hdr_async_with_config};

#[derive(Deserialize)]
#[serde(try_from = "RawSettings")]
pub struct Settings {
    pub path: String,
    pub host: String,
    pub accept_proxy_protocol: bool,
    /// Seconds between WebSocket Ping frames sent by the server; 0 disables them.
    pub heartbeat_period: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawSettings {
    #[serde(default = "default_path")]
    path: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    headers: HashMap<String, String>,
    #[serde(default)]
    accept_proxy_protocol: bool,
    // Xray's server also pings every `heartbeatPeriod` seconds (hub.go).
    #[serde(default)]
    heartbeat_period: u32,
}

impl TryFrom<RawSettings> for Settings {
    type Error = String;

    fn try_from(raw: RawSettings) -> std::result::Result<Self, Self::Error> {
        let mut host = raw.host;
        for (name, value) in raw.headers {
            // Xray's server ignores every header except Host (they only shape
            // the client request), so a shared profile must still load.
            if !name.eq_ignore_ascii_case("host") {
                continue;
            }
            if !host.is_empty() && !host.eq_ignore_ascii_case(&value) {
                return Err("conflicting WebSocket host settings".into());
            }
            host = value;
        }
        Ok(Self {
            path: raw.path,
            host,
            accept_proxy_protocol: raw.accept_proxy_protocol,
            heartbeat_period: raw.heartbeat_period,
        })
    }
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            path: default_path(),
            host: String::new(),
            accept_proxy_protocol: false,
            heartbeat_period: 0,
        }
    }
}

fn default_path() -> String {
    "/".into()
}

pub struct Ws<S = TcpStream> {
    stream: WebSocketStream<S>,
    pending: Bytes,
    /// Reused for outgoing messages once the previous one has been written.
    outgoing: BytesMut,
    /// Message rejected with `WriteBufferFull` while the underlying write buffer flushes.
    pending_msg: Option<Message>,
    eof: bool,
    closing: bool,
    /// Ping timer (Xray `heartbeatPeriod`); driven from `poll_read`.
    heartbeat: Option<tokio::time::Interval>,
    ping_due: bool,
}

impl<S> Ws<S> {
    pub fn new(stream: WebSocketStream<S>) -> Self {
        Self {
            stream,
            pending: Bytes::new(),
            outgoing: BytesMut::new(),
            pending_msg: None,
            eof: false,
            closing: false,
            heartbeat: None,
            ping_due: false,
        }
    }

    /// Sends a Ping every `seconds` (0 = never). Must be called inside a Tokio runtime.
    pub fn with_heartbeat(mut self, seconds: u32) -> Self {
        if seconds > 0 {
            let period = std::time::Duration::from_secs(u64::from(seconds));
            let mut interval =
                tokio::time::interval_at(tokio::time::Instant::now() + period, period);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            self.heartbeat = Some(interval);
        }
        self
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Ws<S> {
    /// Flushes and submits any message previously returned in `WriteBufferFull`.
    fn poll_drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(msg) = self.pending_msg.take() {
            match Pin::new(&mut self.stream).poll_flush(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(err)) => return Poll::Ready(Err(io_error(err))),
                Poll::Pending => {
                    self.pending_msg = Some(msg);
                    return Poll::Pending;
                }
            }
            Pin::new(&mut self.stream)
                .start_send(msg)
                .map_err(io_error)?;
        }
        Poll::Ready(Ok(()))
    }

    /// Queues a due Ping; errors surface through the regular read/write paths.
    fn poll_heartbeat(&mut self, cx: &mut Context<'_>) {
        let Some(interval) = self.heartbeat.as_mut() else {
            return;
        };
        while interval.poll_tick(cx).is_ready() {
            self.ping_due = true;
        }
        if self.ping_due
            && self.pending_msg.is_none()
            && matches!(
                Pin::new(&mut self.stream).poll_ready(cx),
                Poll::Ready(Ok(()))
            )
        {
            if Pin::new(&mut self.stream)
                .start_send(Message::Ping(Bytes::new()))
                .is_ok()
            {
                self.ping_due = false;
            }
            let _ = Pin::new(&mut self.stream).poll_flush(cx);
        }
    }
}

/// Accepts a server WebSocket. The HTTP handshake (path, Host, early data in
/// `Sec-WebSocket-Protocol`, 404) goes through tungstenite; the data path is
/// [`ServerWs`].
pub async fn accept<S>(
    socket: S,
    settings: &Settings,
    trusted_forwarding_headers: &[String],
) -> Result<(ServerWs, Option<IpAddr>)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    accept_boxed(Box::new(socket), settings, trusted_forwarding_headers).await
}

pub(crate) async fn accept_boxed(
    socket: Box<dyn crate::backend::Tunnel>,
    settings: &Settings,
    trusted_forwarding_headers: &[String],
) -> Result<(ServerWs, Option<IpAddr>)> {
    let mut pending = Bytes::new();
    let mut forwarded_ip = None;
    let path = settings.path.split('?').next().unwrap_or("/");
    // Only the handshake runs through tungstenite: no frame buffers are needed
    // (the server handshake refuses bytes after the request, so nothing is
    // buffered when the socket is taken back).
    let config = WebSocketConfig::default()
        .read_buffer_size(0)
        .write_buffer_size(0)
        .max_write_buffer_size(4096)
        .max_message_size(Some(MAX_MESSAGE as usize))
        .max_frame_size(Some(MAX_FRAME as usize));
    let stream = accept_hdr_async_with_config(
        socket,
        |request: &Request, mut response: Response| {
            let host_matches = settings.host.is_empty()
                || request
                    .headers()
                    .get(http::header::HOST)
                    .is_some_and(|header| {
                        header
                            .to_str()
                            .ok()
                            .and_then(|host| host.parse::<http::uri::Authority>().ok())
                            .is_some_and(|host| host.host().eq_ignore_ascii_case(&settings.host))
                    });
            if request.uri().path() != path || !host_matches {
                return Err(http::Response::builder()
                    .status(http::StatusCode::NOT_FOUND)
                    .body(None)
                    .expect("fixed HTTP response"));
            }
            forwarded_ip = forwarded_client_ip(request.headers(), trusted_forwarding_headers);
            if let Some(protocol) = request.headers().get(http::header::SEC_WEBSOCKET_PROTOCOL) {
                if let Ok(text) = protocol.to_str() {
                    if let Ok(bytes) = URL_SAFE_NO_PAD.decode(
                        text.replace('+', "-")
                            .replace('/', "_")
                            .trim_end_matches('='),
                    ) {
                        if !bytes.is_empty() {
                            pending = bytes.into();
                            response
                                .headers_mut()
                                .insert(http::header::SEC_WEBSOCKET_PROTOCOL, protocol.clone());
                        }
                    }
                }
            }
            Ok(response)
        },
        Some(config),
    )
    .await?;
    let ws = ServerWs::from_boxed(stream.into_inner(), pending, settings.heartbeat_period);
    Ok((ws, forwarded_ip))
}

pub(crate) fn forwarded_client_ip(headers: &http::HeaderMap, trusted: &[String]) -> Option<IpAddr> {
    // Only the configured header names are ever read. Presence of an unrelated
    // allowlisted header must not make an untrusted X-Forwarded-For or
    // X-Real-IP believable. Names are matched the way HTTP header names are:
    // ASCII case-insensitively.
    let trusts = |name: &str| {
        trusted
            .iter()
            .any(|trusted| trusted.eq_ignore_ascii_case(name))
    };
    // When both are explicitly trusted, XFF keeps priority (client first, CDN
    // edge in X-Real-IP); an absent or invalid XFF may fall back to trusted
    // X-Real-IP, never to an unconfigured value.
    if trusts("x-forwarded-for")
        && let Some(ip) = headers
            .get("x-forwarded-for")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(',').next())
            .and_then(|value| value.trim().parse().ok())
    {
        return Some(ip);
    }
    if trusts("x-real-ip") {
        return headers
            .get("x-real-ip")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse().ok());
    }
    None
}

// ---------------------------------------------------------------------------
// Server data path. After the tungstenite handshake the raw socket is framed
// here: an idle connection holds no buffers (the read buffer comes from a
// per-thread pool and goes back as soon as the socket has nothing more), and a
// write sends header and payload with one vectored write, without copying.
//
// The checks are those of tungstenite on the server side: masked frames only,
// RSV bits zero, frame and message limits, control frames final and at most
// 125 bytes, Ping answered with Pong (only the newest unsent Pong is kept),
// Close echoed (1002 for codes a peer must not send), EOF without Close is an
// error. Text frames are read as data, like Xray does (NextReader).
// ---------------------------------------------------------------------------

/// Read buffer taken from the pool while a socket has data.
const READ_BUFFER: usize = 32 * 1024;
const READ_POOL_LIMIT: usize = 8;
/// Write spill buffer target capacity (one full frame: 4-byte header + WRITE_CHUNK = 64 KiB).
const WRITE_BUFFER: usize = WRITE_CHUNK + 4;
const WRITE_POOL_LIMIT: usize = 8;
/// Largest frame and message accepted from a client (as configured before for tungstenite).
const MAX_FRAME: u64 = 2 * 1024 * 1024;
const MAX_MESSAGE: u64 = 2 * 1024 * 1024;
/// Largest data frame written; the downlink copy uses the same chunk. With its
/// 4-byte header a frame is exactly 64 KiB, what TlsStream takes in one write,
/// so a frame never leaves a few bytes behind for a record of their own.
pub(crate) const WRITE_CHUNK: usize = 64 * 1024 - 4;
/// Control frames queued for writing (heartbeat Ping and Close); beyond it they are dropped.
const CONTROL_LIMIT: usize = 1024;
/// Free room in the caller's buffer worth another read for the same message.
const EAGER_MIN: usize = 4096;
/// Longest frame header: 2 + 8 (length) + 4 (mask).
const MAX_HEADER: usize = 14;

thread_local! {
    static READ_POOL: std::cell::RefCell<Vec<Vec<u8>>> =
        const { std::cell::RefCell::new(Vec::new()) };
    static WRITE_POOL: std::cell::RefCell<Vec<Vec<u8>>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

fn take_read_buffer() -> Vec<u8> {
    READ_POOL
        .with(|pool| pool.borrow_mut().pop())
        .unwrap_or_else(|| vec![0; READ_BUFFER])
}

fn release_read_buffer(buffer: &mut Vec<u8>) {
    let old = std::mem::take(buffer);
    if old.len() == READ_BUFFER {
        let _ = READ_POOL.try_with(|pool| {
            let mut pool = pool.borrow_mut();
            if pool.len() < READ_POOL_LIMIT {
                pool.push(old);
            }
        });
    }
}

fn take_write_buffer(min_cap: usize) -> Vec<u8> {
    let mut buf = WRITE_POOL
        .with(|pool| pool.borrow_mut().pop())
        .unwrap_or_else(|| Vec::with_capacity(min_cap.max(WRITE_BUFFER)));
    buf.clear();
    if buf.capacity() < min_cap {
        buf.reserve(min_cap);
    }
    buf
}

fn release_write_buffer(buffer: &mut Vec<u8>) {
    let mut old = std::mem::take(buffer);
    let cap = old.capacity();
    if cap > 0 && cap <= WRITE_BUFFER * 2 {
        old.clear();
        let _ = WRITE_POOL.try_with(|pool| {
            let mut pool = pool.borrow_mut();
            if pool.len() < WRITE_POOL_LIMIT {
                pool.push(old);
            }
        });
    }
}

/// XORs `buffer` with the client mask; `offset` is the position in the payload.
fn unmask(buffer: &mut [u8], mask: [u8; 4], offset: usize) {
    let mut rotated = [0u8; 8];
    for (i, byte) in rotated.iter_mut().enumerate() {
        *byte = mask[(offset + i) & 3];
    }
    let word = u64::from_ne_bytes(rotated);
    let mut chunks32 = buffer.chunks_exact_mut(32);
    for chunk in &mut chunks32 {
        let w0 = u64::from_ne_bytes(chunk[0..8].try_into().unwrap()) ^ word;
        let w1 = u64::from_ne_bytes(chunk[8..16].try_into().unwrap()) ^ word;
        let w2 = u64::from_ne_bytes(chunk[16..24].try_into().unwrap()) ^ word;
        let w3 = u64::from_ne_bytes(chunk[24..32].try_into().unwrap()) ^ word;
        chunk[0..8].copy_from_slice(&w0.to_ne_bytes());
        chunk[8..16].copy_from_slice(&w1.to_ne_bytes());
        chunk[16..24].copy_from_slice(&w2.to_ne_bytes());
        chunk[24..32].copy_from_slice(&w3.to_ne_bytes());
    }
    let mut chunks = chunks32.into_remainder().chunks_exact_mut(8);
    for chunk in &mut chunks {
        let value = u64::from_ne_bytes((&*chunk).try_into().expect("8-byte chunk")) ^ word;
        chunk.copy_from_slice(&value.to_ne_bytes());
    }
    for (byte, mask) in chunks.into_remainder().iter_mut().zip(rotated) {
        *byte ^= mask;
    }
}

/// Fused single-pass unmask from `src` directly into `dst`; `offset` is the
/// position of `src[0]` in the frame payload.
fn unmask_into(dst: &mut [u8], src: &[u8], mask: [u8; 4], offset: usize) {
    assert_eq!(dst.len(), src.len());
    let mut rotated = [0u8; 8];
    for (i, byte) in rotated.iter_mut().enumerate() {
        *byte = mask[(offset + i) & 3];
    }
    let word = u64::from_ne_bytes(rotated);
    let mut dst32 = dst.chunks_exact_mut(32);
    let mut src32 = src.chunks_exact(32);
    for (d, s) in (&mut dst32).zip(&mut src32) {
        let w0 = u64::from_ne_bytes(s[0..8].try_into().unwrap()) ^ word;
        let w1 = u64::from_ne_bytes(s[8..16].try_into().unwrap()) ^ word;
        let w2 = u64::from_ne_bytes(s[16..24].try_into().unwrap()) ^ word;
        let w3 = u64::from_ne_bytes(s[24..32].try_into().unwrap()) ^ word;
        d[0..8].copy_from_slice(&w0.to_ne_bytes());
        d[8..16].copy_from_slice(&w1.to_ne_bytes());
        d[16..24].copy_from_slice(&w2.to_ne_bytes());
        d[24..32].copy_from_slice(&w3.to_ne_bytes());
    }
    let mut dst8 = dst32.into_remainder().chunks_exact_mut(8);
    let mut src8 = src32.remainder().chunks_exact(8);
    for (d, s) in (&mut dst8).zip(&mut src8) {
        let value = u64::from_ne_bytes(s.try_into().unwrap()) ^ word;
        d.copy_from_slice(&value.to_ne_bytes());
    }
    for ((d, &s), m) in dst8
        .into_remainder()
        .iter_mut()
        .zip(src8.remainder())
        .zip(rotated)
    {
        *d = s ^ m;
    }
}

#[inline]
fn write_u64_uninit(dst: &mut [MaybeUninit<u8>], word: u64) {
    for (slot, byte) in dst.iter_mut().zip(word.to_ne_bytes()) {
        slot.write(byte);
    }
}

/// Fused single-pass unmask from `src` directly into uninitialized `dst`;
/// `offset` is the position of `src[0]` in the frame payload.
fn unmask_into_uninit(dst: &mut [MaybeUninit<u8>], src: &[u8], mask: [u8; 4], offset: usize) {
    assert_eq!(dst.len(), src.len());
    let mut rotated = [0u8; 8];
    for (i, byte) in rotated.iter_mut().enumerate() {
        *byte = mask[(offset + i) & 3];
    }
    let word = u64::from_ne_bytes(rotated);
    let mut dst32 = dst.chunks_exact_mut(32);
    let mut src32 = src.chunks_exact(32);
    for (d, s) in (&mut dst32).zip(&mut src32) {
        let w0 = u64::from_ne_bytes(s[0..8].try_into().unwrap()) ^ word;
        let w1 = u64::from_ne_bytes(s[8..16].try_into().unwrap()) ^ word;
        let w2 = u64::from_ne_bytes(s[16..24].try_into().unwrap()) ^ word;
        let w3 = u64::from_ne_bytes(s[24..32].try_into().unwrap()) ^ word;
        write_u64_uninit(&mut d[0..8], w0);
        write_u64_uninit(&mut d[8..16], w1);
        write_u64_uninit(&mut d[16..24], w2);
        write_u64_uninit(&mut d[24..32], w3);
    }
    let mut dst8 = dst32.into_remainder().chunks_exact_mut(8);
    let mut src8 = src32.remainder().chunks_exact(8);
    for (d, s) in (&mut dst8).zip(&mut src8) {
        let value = u64::from_ne_bytes(s.try_into().unwrap()) ^ word;
        write_u64_uninit(d, value);
    }
    for ((d, &s), m) in dst8
        .into_remainder()
        .iter_mut()
        .zip(src8.remainder())
        .zip(rotated)
    {
        d.write(s ^ m);
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum FrameKind {
    Data,
    Ping,
    Pong,
    Close,
}

/// The frame being read: what is left of its payload and where its mask stands.
#[derive(Clone, Copy)]
struct InFrame {
    kind: FrameKind,
    left: u64,
    mask: [u8; 4],
    offset: usize,
}

fn protocol_error(text: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, text)
}

/// Whether a peer may send this close code (tungstenite `CloseCode::is_allowed`).
fn close_code_allowed(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1013 | 3000..=4999)
}

/// Writes a data frame header for `size` payload bytes; returns its length.
fn data_header(header: &mut [u8; 10], size: usize) -> usize {
    header[0] = 0x82;
    if size < 126 {
        header[1] = size as u8;
        2
    } else if size <= usize::from(u16::MAX) {
        header[1] = 126;
        header[2..4].copy_from_slice(&(size as u16).to_be_bytes());
        4
    } else {
        header[1] = 127;
        header[2..10].copy_from_slice(&(size as u64).to_be_bytes());
        10
    }
}

/// Server side of a WebSocket connection after the handshake, as a byte stream.
pub struct ServerWs {
    inner: Box<dyn crate::backend::Tunnel>,
    /// Early data from `Sec-WebSocket-Protocol`.
    pending: Bytes,
    /// Pooled read buffer, empty while the socket has nothing to read.
    rbuf: Vec<u8>,
    rpos: usize,
    rend: usize,
    /// A partial frame header kept while the read buffer is back in the pool.
    stash: [u8; MAX_HEADER],
    stash_len: usize,
    frame: Option<InFrame>,
    /// Inside a fragmented data message.
    fragmented: bool,
    message_len: u64,
    /// Payload of the control frame being read.
    ctl: [u8; 125],
    ctl_len: usize,
    /// Newest unanswered Ping payload.
    pong: Option<Vec<u8>>,
    /// Control frames (heartbeat Ping, Close) waiting for a frame boundary.
    ctrl: Vec<u8>,
    ctrl_pos: usize,
    /// Bytes accepted from the caller but not yet on the socket (rare path).
    spill: Vec<u8>,
    spill_pos: usize,
    /// Payload bytes of a frame whose header is already on the wire.
    frame_left: usize,
    /// The writer is waiting on the socket: the reader must not register for
    /// write readiness then, or it would take the writer's wakeup.
    write_blocked: bool,
    /// The peer's Close was read; its echo is being sent before EOF.
    closing: bool,
    eof: bool,
    failed: bool,
    peer_closed: bool,
    close_sent: bool,
    heartbeat: Option<tokio::time::Interval>,
}

impl ServerWs {
    /// `pending` is early data; `heartbeat_period` seconds between Pings (0 = none).
    /// With a heartbeat it must be called inside a Tokio runtime.
    pub fn new<S>(inner: S, pending: Bytes, heartbeat_period: u32) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::from_boxed(Box::new(inner), pending, heartbeat_period)
    }

    pub(crate) fn from_boxed(
        inner: Box<dyn crate::backend::Tunnel>,
        pending: Bytes,
        heartbeat_period: u32,
    ) -> Self {
        let heartbeat = (heartbeat_period > 0).then(|| {
            let period = std::time::Duration::from_secs(u64::from(heartbeat_period));
            let mut interval =
                tokio::time::interval_at(tokio::time::Instant::now() + period, period);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval
        });
        Self {
            inner,
            pending,
            rbuf: Vec::new(),
            rpos: 0,
            rend: 0,
            stash: [0; MAX_HEADER],
            stash_len: 0,
            frame: None,
            fragmented: false,
            message_len: 0,
            ctl: [0; 125],
            ctl_len: 0,
            pong: None,
            ctrl: Vec::new(),
            ctrl_pos: 0,
            spill: Vec::new(),
            spill_pos: 0,
            frame_left: 0,
            write_blocked: false,
            closing: false,
            eof: false,
            failed: false,
            peer_closed: false,
            close_sent: false,
            heartbeat,
        }
    }

    fn queue_control(&mut self, opcode: u8, payload: &[u8]) {
        debug_assert!(payload.len() <= 125);
        if self.ctrl.len() - self.ctrl_pos + payload.len() + 2 > CONTROL_LIMIT {
            return;
        }
        self.ctrl.push(0x80 | opcode);
        self.ctrl.push(payload.len() as u8);
        self.ctrl.extend_from_slice(payload);
    }

    /// Bytes held for this connection besides the socket (for tests).
    #[cfg(test)]
    fn held_capacity(&self) -> usize {
        self.rbuf.capacity()
            + self.ctrl.capacity()
            + self.spill.capacity()
            + self.pong.as_ref().map_or(0, Vec::capacity)
    }

    /// Ensures `self.spill` holds a pooled buffer with at least `needed` spare bytes.
    fn ensure_spill_buffer(&mut self, needed: usize) {
        if self.spill.capacity() == 0 {
            self.spill = take_write_buffer(needed);
            self.spill_pos = 0;
        } else {
            self.spill.reserve(needed);
        }
    }

    /// Gives the read buffer back to the pool; a partial header moves to `stash`.
    fn park_read_buffer(&mut self) {
        let left = self.rend - self.rpos;
        if left > MAX_HEADER {
            return;
        }
        self.stash[..left].copy_from_slice(&self.rbuf[self.rpos..self.rend]);
        self.stash_len = left;
        release_read_buffer(&mut self.rbuf);
        self.rpos = 0;
        self.rend = 0;
    }

    /// Makes room at the end of the read buffer, taking one from the pool.
    fn prepare_read_buffer(&mut self) {
        if self.rbuf.is_empty() {
            self.rbuf = take_read_buffer();
            let stashed = self.stash_len;
            self.rbuf[..stashed].copy_from_slice(&self.stash[..stashed]);
            self.stash_len = 0;
            self.rpos = 0;
            self.rend = stashed;
        } else if self.rpos > 0 {
            self.rbuf.copy_within(self.rpos..self.rend, 0);
            self.rend -= self.rpos;
            self.rpos = 0;
        }
    }

    /// Parses a frame header at `rpos`; None when more bytes are needed.
    fn parse_header(&mut self) -> io::Result<Option<InFrame>> {
        let avail = &self.rbuf[self.rpos..self.rend];
        if avail.len() < 2 {
            return Ok(None);
        }
        let (b0, b1) = (avail[0], avail[1]);
        let (len, at) = match b1 & 0x7f {
            126 => {
                if avail.len() < 4 {
                    return Ok(None);
                }
                (u64::from(u16::from_be_bytes([avail[2], avail[3]])), 4)
            }
            127 => {
                if avail.len() < 10 {
                    return Ok(None);
                }
                (
                    u64::from_be_bytes(avail[2..10].try_into().expect("8 bytes")),
                    10,
                )
            }
            short => (u64::from(short), 2),
        };
        if len > MAX_FRAME {
            return Err(protocol_error("Frame too long"));
        }
        if b0 & 0x70 != 0 {
            return Err(protocol_error("Reserved bits are non-zero"));
        }
        if b1 & 0x80 == 0 {
            return Err(protocol_error("Received an unmasked frame from client"));
        }
        if avail.len() < at + 4 {
            return Ok(None);
        }
        let mask = avail[at..at + 4].try_into().expect("4 bytes");
        let fin = b0 & 0x80 != 0;
        let kind = match b0 & 0x0f {
            0 => {
                if !self.fragmented {
                    return Err(protocol_error("Continue frame but nothing to continue"));
                }
                FrameKind::Data
            }
            1 | 2 => {
                if self.fragmented {
                    return Err(protocol_error(
                        "While waiting for more fragments received a data frame",
                    ));
                }
                self.message_len = 0;
                FrameKind::Data
            }
            opcode @ 8..=10 => {
                if !fin {
                    return Err(protocol_error("Fragmented control frame"));
                }
                if len > 125 {
                    return Err(protocol_error("Control frame too big"));
                }
                match opcode {
                    8 => FrameKind::Close,
                    9 => FrameKind::Ping,
                    _ => FrameKind::Pong,
                }
            }
            _ => return Err(protocol_error("Unknown opcode")),
        };
        if kind == FrameKind::Data {
            self.message_len += len;
            if self.message_len > MAX_MESSAGE {
                return Err(protocol_error("Message too long"));
            }
            self.fragmented = !fin;
        } else {
            self.ctl_len = 0;
        }
        self.rpos += at + 4;
        Ok(Some(InFrame {
            kind,
            left: len,
            mask,
            offset: 0,
        }))
    }

    /// Handles a complete control frame (payload in `ctl`). True on Close.
    fn finish_control(&mut self, kind: FrameKind) -> io::Result<bool> {
        let payload = &self.ctl[..self.ctl_len];
        match kind {
            FrameKind::Ping => {
                // No Pong after a Close in either direction.
                if !self.close_sent && !self.peer_closed {
                    let pong = self.pong.get_or_insert_with(Vec::new);
                    pong.clear();
                    pong.extend_from_slice(payload);
                }
                Ok(false)
            }
            FrameKind::Pong | FrameKind::Data => Ok(false),
            FrameKind::Close => {
                let mut reply = [0u8; 125];
                let reply_len = match payload.len() {
                    0 => 0,
                    1 => return Err(protocol_error("Invalid close sequence")),
                    len => {
                        std::str::from_utf8(&payload[2..])
                            .map_err(|_| protocol_error("Invalid UTF-8 in close reason"))?;
                        if close_code_allowed(u16::from_be_bytes([payload[0], payload[1]])) {
                            reply[..len].copy_from_slice(payload);
                            len
                        } else {
                            const VIOLATION: &[u8] = b"Protocol violation";
                            reply[..2].copy_from_slice(&1002u16.to_be_bytes());
                            reply[2..2 + VIOLATION.len()].copy_from_slice(VIOLATION);
                            2 + VIOLATION.len()
                        }
                    }
                };
                if !self.close_sent {
                    self.pong = None;
                    self.queue_control(0x8, &reply[..reply_len]);
                    self.close_sent = true;
                }
                self.peer_closed = true;
                Ok(true)
            }
        }
    }
}

impl Drop for ServerWs {
    fn drop(&mut self) {
        release_read_buffer(&mut self.rbuf);
        release_write_buffer(&mut self.spill);
    }
}

impl ServerWs {
    /// Writes spilled bytes and, at a frame boundary, queued control frames.
    /// Ready(Ok) when nothing written by us is left (control frames may still
    /// wait while a data frame is incomplete).
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.spill_pos < self.spill.len() {
            let n = ready!(write_some(
                &mut self.inner,
                cx,
                &self.spill[self.spill_pos..]
            ))?;
            self.spill_pos += n;
        }
        if !self.spill.is_empty() || self.spill.capacity() > 0 {
            release_write_buffer(&mut self.spill);
            self.spill_pos = 0;
        }
        if self.frame_left > 0 {
            return Poll::Ready(Ok(()));
        }
        let mut wrote = false;
        if let Some(pong) = self.pong.take() {
            // A Pong is small: it goes out whole or waits whole.
            let mut frame = [0u8; 127];
            frame[0] = 0x8A;
            frame[1] = pong.len() as u8;
            frame[2..2 + pong.len()].copy_from_slice(&pong);
            let frame = &frame[..2 + pong.len()];
            match Pin::new(&mut self.inner).poll_write(cx, frame) {
                Poll::Ready(Ok(n)) if n == frame.len() => wrote = true,
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => {
                    self.ensure_spill_buffer(frame.len() - n);
                    self.spill.extend_from_slice(&frame[n..]);
                    return self.poll_drain(cx);
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => {
                    self.pong = Some(pong);
                    return Poll::Pending;
                }
            }
        }
        while self.ctrl_pos < self.ctrl.len() {
            let n = ready!(write_some(&mut self.inner, cx, &self.ctrl[self.ctrl_pos..]))?;
            self.ctrl_pos += n;
            wrote = true;
        }
        if !self.ctrl.is_empty() {
            self.ctrl = Vec::new();
            self.ctrl_pos = 0;
        }
        if wrote {
            ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
        }
        Poll::Ready(Ok(()))
    }

    /// Control replies from the read side, unless the writer waits on the socket.
    fn drain_from_reader(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.write_blocked {
            return Ok(());
        }
        match self.poll_drain(cx) {
            Poll::Ready(result) => result,
            Poll::Pending => Ok(()),
        }
    }

    /// After the peer's Close: the echo goes out before EOF is reported, unless
    /// the writer is waiting on the socket (it sends the echo then).
    fn poll_close_reply(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_blocked {
            ready!(self.poll_drain(cx))?;
            if self.frame_left == 0 {
                ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
            }
        }
        self.closing = false;
        self.eof = true;
        Poll::Ready(Ok(()))
    }

    fn poll_heartbeat(&mut self, cx: &mut Context<'_>) {
        let Some(interval) = self.heartbeat.as_mut() else {
            return;
        };
        let mut due = false;
        while interval.poll_tick(cx).is_ready() {
            due = true;
        }
        if due && !self.close_sent && !self.peer_closed {
            self.queue_control(0x9, &[]);
        }
    }

    fn poll_read_frames(
        &mut self,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let start = dst.filled().len();
        loop {
            if let Some(frame) = self.frame.as_mut() {
                if frame.left == 0 {
                    let kind = frame.kind;
                    self.frame = None;
                    if kind != FrameKind::Data {
                        let closed = self.finish_control(kind)?;
                        self.drain_from_reader(cx)?;
                        if closed {
                            release_read_buffer(&mut self.rbuf);
                            self.closing = true;
                            if dst.filled().len() > start {
                                // Hand the data over first; the echo follows on
                                // the next read (Pending would lose `dst`).
                                return Poll::Ready(Ok(()));
                            }
                            return self.poll_close_reply(cx);
                        }
                    }
                    continue;
                }
                let buffered = self.rend - self.rpos;
                if buffered > 0 {
                    let take = usize::try_from(frame.left)
                        .unwrap_or(usize::MAX)
                        .min(buffered);
                    if frame.kind == FrameKind::Data {
                        let take = take.min(dst.remaining());
                        if take == 0 {
                            return Poll::Ready(Ok(()));
                        }
                        let src = &self.rbuf[self.rpos..self.rpos + take];
                        // SAFETY: `unmask_into_uninit` writes an initialized byte into every
                        // slot of `out[..take]` and never writes uninitialized memory.
                        unsafe {
                            let out = &mut dst.unfilled_mut()[..take];
                            unmask_into_uninit(out, src, frame.mask, frame.offset);
                            dst.assume_init(take);
                        }
                        dst.advance(take);
                        frame.offset += take;
                        frame.left -= take as u64;
                        self.rpos += take;
                    } else {
                        let at = self.ctl_len;
                        unmask_into(
                            &mut self.ctl[at..at + take],
                            &self.rbuf[self.rpos..self.rpos + take],
                            frame.mask,
                            frame.offset,
                        );
                        self.ctl_len += take;
                        frame.offset += take;
                        frame.left -= take as u64;
                        self.rpos += take;
                    }
                    continue;
                }
                // Nothing buffered: a data frame that alone fills `dst` is read
                // straight into it.
                if frame.kind == FrameKind::Data
                    && dst.filled().len() == start
                    && frame.left >= dst.remaining() as u64
                {
                    if !self.rbuf.is_empty() {
                        release_read_buffer(&mut self.rbuf);
                        self.rpos = 0;
                        self.rend = 0;
                    }
                    let before = dst.filled().len();
                    ready!(Pin::new(&mut self.inner).poll_read(cx, dst))?;
                    let got = dst.filled().len() - before;
                    if got == 0 {
                        return Poll::Ready(Err(reset_error()));
                    }
                    unmask(&mut dst.filled_mut()[before..], frame.mask, frame.offset);
                    frame.offset += got;
                    frame.left -= got as u64;
                    return Poll::Ready(Ok(()));
                }
            } else if self.rend > self.rpos
                && let Some(frame) = self.parse_header()?
            {
                self.frame = Some(frame);
                continue;
            }
            let delivered = dst.filled().len() > start;
            if delivered {
                // Hand over what we have, unless the rest of the message is
                // coming: clients send messages in fragments (Xray's in 4 KiB
                // ones), and over TLS each one arrives as its own record.
                let more = self.fragmented || self.frame.is_some_and(|frame| frame.left > 0);
                if !more || dst.remaining() < EAGER_MIN {
                    return Poll::Ready(Ok(()));
                }
            }
            self.prepare_read_buffer();
            let mut rb = ReadBuf::new(&mut self.rbuf[self.rend..]);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let got = rb.filled().len();
                    if got == 0 {
                        if delivered {
                            // The next read reports it.
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(reset_error()));
                    }
                    self.rend += got;
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => {
                    self.park_read_buffer();
                    if delivered {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

fn write_some(
    inner: &mut Box<dyn crate::backend::Tunnel>,
    cx: &mut Context<'_>,
    bytes: &[u8],
) -> Poll<io::Result<usize>> {
    let n = ready!(Pin::new(inner).poll_write(cx, bytes))?;
    if n == 0 {
        return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
    }
    Poll::Ready(Ok(n))
}

fn reset_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "Connection reset without closing handshake",
    )
}

impl AsyncRead for ServerWs {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.failed {
            return Poll::Ready(Err(protocol_error("WebSocket stream failed")));
        }
        if this.closing {
            let poll = this.poll_close_reply(cx);
            if let Poll::Ready(Err(_)) = &poll {
                this.failed = true;
            }
            return poll;
        }
        if this.eof || dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !this.pending.is_empty() {
            let size = this.pending.len().min(dst.remaining());
            dst.put_slice(&this.pending.split_to(size));
            return Poll::Ready(Ok(()));
        }
        this.poll_heartbeat(cx);
        let start = dst.filled().len();
        let poll = match this.drain_from_reader(cx) {
            Ok(()) => this.poll_read_frames(cx, dst),
            Err(error) => Poll::Ready(Err(error)),
        };
        if let Poll::Ready(Err(error)) = poll {
            this.failed = true;
            release_read_buffer(&mut this.rbuf);
            if dst.filled().len() > start {
                // Data before the error is delivered; the next read fails.
                return Poll::Ready(Ok(()));
            }
            return Poll::Ready(Err(error));
        }
        poll
    }
}

impl ServerWs {
    fn poll_write_frame(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.poll_drain(cx))?;
        // A frame already started is finished even after a Close.
        if self.frame_left == 0 && (self.close_sent || self.peer_closed) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Sending after closing is not allowed",
            )));
        }
        if self.frame_left > 0 {
            let take = self.frame_left.min(bytes.len());
            let n = ready!(write_some(&mut self.inner, cx, &bytes[..take]))?;
            self.frame_left -= n;
            if self.frame_left == 0 && (!self.ctrl.is_empty() || self.pong.is_some()) {
                // The frame is complete: queued control frames may go now.
                if let Poll::Ready(Err(error)) = self.poll_drain(cx) {
                    return Poll::Ready(Err(error));
                }
            }
            return Poll::Ready(Ok(n));
        }
        let size = bytes.len().min(WRITE_CHUNK);
        let payload = &bytes[..size];
        let mut header = [0u8; 10];
        let header_len = data_header(&mut header, size);
        let header = &header[..header_len];
        if !self.inner.is_write_vectored() {
            // One write per frame: header and payload copied together into a pooled buffer.
            self.ensure_spill_buffer(header_len + size);
            self.spill.extend_from_slice(header);
            self.spill.extend_from_slice(payload);
            if let Poll::Ready(Err(error)) = self.poll_drain(cx) {
                return Poll::Ready(Err(error));
            }
            return Poll::Ready(Ok(size));
        }
        let slices = [io::IoSlice::new(header), io::IoSlice::new(payload)];
        let written = ready!(Pin::new(&mut self.inner).poll_write_vectored(cx, &slices))?;
        if written == 0 {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
        }
        if written < header_len {
            // Rare: the header went out only partly. Keep the rest of the frame.
            self.ensure_spill_buffer((header_len - written) + size);
            self.spill.extend_from_slice(&header[written..]);
            self.spill.extend_from_slice(payload);
            return Poll::Ready(Ok(size));
        }
        if written == header_len {
            // Only the header: the payload must follow before anything else.
            match Pin::new(&mut self.inner).poll_write(cx, payload) {
                Poll::Ready(Ok(n)) if n > 0 => {
                    self.frame_left = size - n;
                    return Poll::Ready(Ok(n));
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(_)) | Poll::Pending => {
                    self.ensure_spill_buffer(size);
                    self.spill.extend_from_slice(payload);
                    return Poll::Ready(Ok(size));
                }
            }
        }
        let accepted = written - header_len;
        self.frame_left = size - accepted;
        Poll::Ready(Ok(accepted))
    }

    fn poll_flush_frames(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_close_frames(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        if self.frame_left > 0 {
            return Poll::Ready(Err(io::Error::other("shutdown inside a WebSocket frame")));
        }
        if !self.close_sent {
            self.close_sent = true;
            self.pong = None;
            self.queue_control(0x8, &[]);
            ready!(self.poll_drain(cx))?;
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn note_blocked<T>(&mut self, poll: Poll<T>) -> Poll<T> {
        self.write_blocked = poll.is_pending();
        poll
    }
}

impl AsyncWrite for ServerWs {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = self.poll_write_frame(cx, bytes);
        self.note_blocked(poll)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let poll = self.poll_flush_frames(cx);
        self.note_blocked(poll)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let poll = self.poll_close_frames(cx);
        self.note_blocked(poll)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwarded_ip_requires_a_configured_header() {
        let mut headers = http::HeaderMap::new();
        headers.insert("x-forwarded-for", "2001:db8::3, 192.0.2.1".parse().unwrap());
        assert_eq!(forwarded_client_ip(&headers, &[]), None);
        assert_eq!(forwarded_client_ip(&headers, &["X-Proxy".into()]), None);
        assert_eq!(
            forwarded_client_ip(&headers, &["X-Forwarded-For".into()]),
            Some("2001:db8::3".parse().unwrap())
        );
    }

    #[test]
    fn x_real_ip_is_used_when_xff_is_absent() {
        let mut headers = http::HeaderMap::new();
        headers.insert("x-real-ip", "198.51.100.7".parse().unwrap());
        assert_eq!(
            forwarded_client_ip(&headers, &["X-Real-IP".into()]),
            Some("198.51.100.7".parse().unwrap())
        );
        assert_eq!(forwarded_client_ip(&headers, &[]), None);
        assert_eq!(forwarded_client_ip(&headers, &["X-Proxy".into()]), None);
    }

    #[test]
    fn trusted_headers_do_not_enable_fallbacks_outside_the_allowlist() {
        let mut headers = http::HeaderMap::new();
        headers.insert("x-forwarded-for", "203.0.113.9, 192.0.2.1".parse().unwrap());
        headers.insert("x-real-ip", "198.51.100.7".parse().unwrap());
        assert_eq!(
            forwarded_client_ip(&headers, &["X-Real-IP".into()]),
            Some("198.51.100.7".parse().unwrap()),
            "an untrusted XFF must not override a trusted X-Real-IP"
        );
        assert_eq!(
            forwarded_client_ip(&headers, &["x-forwarded-for".into()]),
            Some("203.0.113.9".parse().unwrap())
        );
        assert_eq!(
            forwarded_client_ip(&headers, &["X-Forwarded-For".into(), "x-real-ip".into()]),
            Some("203.0.113.9".parse().unwrap()),
            "when both headers are trusted, XFF keeps priority"
        );
        assert_eq!(
            forwarded_client_ip(&headers, &["X-Real-IP".into(), "X-Forwarded-For".into()]),
            Some("203.0.113.9".parse().unwrap())
        );
    }

    #[test]
    fn invalid_trusted_xff_never_falls_back_to_an_untrusted_real_ip() {
        let mut headers = http::HeaderMap::new();
        headers.insert("x-forwarded-for", "not-an-ip".parse().unwrap());
        headers.insert("x-real-ip", "198.51.100.7".parse().unwrap());
        assert_eq!(
            forwarded_client_ip(&headers, &["X-Forwarded-For".into()]),
            None
        );
        assert_eq!(
            forwarded_client_ip(&headers, &["X-Forwarded-For".into(), "X-Real-IP".into()]),
            Some("198.51.100.7".parse().unwrap()),
            "fallback is allowed only to another explicitly trusted header"
        );
    }

    #[test]
    fn xray_headers_host_sets_ws_host() {
        let settings: Settings = serde_json::from_value(serde_json::json!({
            "path": "/test",
            "headers": {"Host": "example.test"},
            "heartbeatPeriod": 30
        }))
        .unwrap();
        assert_eq!(settings.host, "example.test");
        assert_eq!(settings.path, "/test");
    }

    #[test]
    fn conflicting_ws_hosts_are_rejected() {
        let parsed = serde_json::from_value::<Settings>(serde_json::json!({
            "host": "one.test",
            "headers": {"Host": "two.test"}
        }));
        assert!(parsed.is_err());
    }

    #[test]
    fn non_host_ws_headers_are_ignored_by_the_server() {
        let settings: Settings = serde_json::from_value(serde_json::json!({
            "headers": {"User-Agent": "x", "X-Custom": "value"},
            "heartbeatPeriod": 15
        }))
        .unwrap();
        assert!(settings.host.is_empty());
        assert_eq!(settings.heartbeat_period, 15);
    }

    #[tokio::test(start_paused = true)]
    async fn heartbeat_pings_and_text_frames_are_data() {
        use futures_util::{SinkExt, StreamExt};
        use tokio::io::AsyncReadExt;
        use tokio_tungstenite::tungstenite::protocol::Role;
        let (a, b) = tokio::io::duplex(64 * 1024);
        let server = WebSocketStream::from_raw_socket(a, Role::Server, None).await;
        let mut client = WebSocketStream::from_raw_socket(b, Role::Client, None).await;
        let mut ws = Ws::new(server).with_heartbeat(5);
        client.send(Message::Text("hello".into())).await.unwrap();
        let mut buf = [0u8; 5];
        ws.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        // Nothing else arrives, so the read parks and the heartbeat fires.
        let reader = tokio::spawn(async move {
            let mut one = [0u8; 1];
            let _ = ws.read(&mut one).await;
        });
        let frame = tokio::time::timeout(std::time::Duration::from_secs(30), client.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(matches!(frame, Message::Ping(_)));
        reader.abort();
    }

    #[test]
    fn unmask_into_and_uninit_match_bytewise_across_lengths_and_offsets() {
        let mask = [0x13, 0x57, 0x9b, 0xdf];
        for offset in 0..8usize {
            for len in 0..=105usize {
                let src: Vec<u8> = (0..len)
                    .map(|i| ((i * 37 + offset * 11) & 0xff) as u8)
                    .collect();
                let expected: Vec<u8> = src
                    .iter()
                    .enumerate()
                    .map(|(i, &b)| b ^ mask[(offset + i) & 3])
                    .collect();

                let mut out_init = vec![0u8; len];
                unmask_into(&mut out_init, &src, mask, offset);
                assert_eq!(out_init, expected, "unmask_into offset={offset} len={len}");

                let mut out_uninit: Vec<MaybeUninit<u8>> = vec![MaybeUninit::uninit(); len];
                unmask_into_uninit(&mut out_uninit, &src, mask, offset);
                let out_bytes: Vec<u8> = out_uninit
                    .into_iter()
                    .map(|slot| unsafe { slot.assume_init() })
                    .collect();
                assert_eq!(
                    out_bytes, expected,
                    "unmask_into_uninit offset={offset} len={len}"
                );
            }
        }
    }

    #[tokio::test]
    async fn ws_write_buffer_full_preserves_message_without_data_loss() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_tungstenite::tungstenite::protocol::Role;

        let (a, b) = tokio::io::duplex(256);
        let client_cfg = WebSocketConfig::default()
            .write_buffer_size(128)
            .max_write_buffer_size(192);
        let client_raw = WebSocketStream::from_raw_socket(a, Role::Client, Some(client_cfg)).await;
        let server_raw = WebSocketStream::from_raw_socket(b, Role::Server, None).await;
        let mut client = Ws::new(client_raw);
        let mut server = Ws::new(server_raw);

        let payload: Vec<u8> = (0..4096usize).map(|i| (i * 13 + 7) as u8).collect();
        let expected = payload.clone();
        let writer = tokio::spawn(async move {
            for chunk in payload.chunks(64) {
                client.write_all(chunk).await.unwrap();
            }
            client.flush().await.unwrap();
            client.shutdown().await.unwrap();
            client
        });
        let mut got = Vec::new();
        server.read_to_end(&mut got).await.unwrap();
        let _client = writer.await.unwrap();
        assert_eq!(got, expected);
    }
}
fn io_error(error: Error) -> io::Error {
    match error {
        Error::Io(error) => error,
        error => io::Error::other(error),
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Ws<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.eof || buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.closing {
            ready!(Pin::new(&mut self.stream).poll_flush(cx)).map_err(io_error)?;
            self.eof = true;
            return Poll::Ready(Ok(()));
        }
        self.poll_heartbeat(cx);
        while self.pending.is_empty() {
            match ready!(Pin::new(&mut self.stream).poll_next(cx)) {
                Some(Ok(Message::Binary(bytes))) => self.pending = bytes,
                Some(Ok(Message::Close(_))) => {
                    self.closing = true;
                    ready!(Pin::new(&mut self.stream).poll_flush(cx)).map_err(io_error)?;
                    self.eof = true;
                    break;
                }
                None => {
                    self.eof = true;
                    break;
                }
                // Xray reads any data frame as a byte stream (connection.go NextReader).
                Some(Ok(Message::Text(text))) => self.pending = text.into(),
                Some(Err(error)) => return Poll::Ready(Err(io_error(error))),
                Some(Ok(_)) => {}
            }
        }
        let size = self.pending.len().min(buffer.remaining());
        buffer.put_slice(&self.pending.split_to(size));
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Ws<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match self.poll_drain_pending(cx) {
            Poll::Ready(res) => res?,
            Poll::Pending => {
                self.outgoing = BytesMut::new();
                return Poll::Pending;
            }
        }
        let stream = Pin::new(&mut self.stream);
        match stream.poll_ready(cx) {
            Poll::Ready(res) => res.map_err(io_error)?,
            Poll::Pending => {
                self.outgoing = BytesMut::new();
                return Poll::Pending;
            }
        }
        let size = bytes.len().min(64 * 1024);
        self.outgoing.extend_from_slice(&bytes[..size]);
        let payload = self.outgoing.split().freeze();
        match Pin::new(&mut self.stream).start_send(Message::Binary(payload)) {
            Ok(()) => Poll::Ready(Ok(size)),
            Err(Error::WriteBufferFull(msg)) => match Pin::new(&mut self.stream).poll_flush(cx) {
                Poll::Ready(Ok(())) => {
                    Pin::new(&mut self.stream)
                        .start_send(*msg)
                        .map_err(io_error)?;
                    Poll::Ready(Ok(size))
                }
                Poll::Ready(Err(err)) => Poll::Ready(Err(io_error(err))),
                Poll::Pending => {
                    self.pending_msg = Some(*msg);
                    self.outgoing = BytesMut::new();
                    Poll::Ready(Ok(size))
                }
            },
            Err(err) => Poll::Ready(Err(io_error(err))),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain_pending(cx))?;
        Pin::new(&mut self.stream).poll_flush(cx).map_err(io_error)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.closing && self.eof {
            self.pending_msg = None;
            return Poll::Ready(Ok(()));
        }
        ready!(self.poll_drain_pending(cx))?;
        Pin::new(&mut self.stream).poll_close(cx).map_err(io_error)
    }
}

#[cfg(test)]
mod server_tests {
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_tungstenite::tungstenite::protocol::Role;
    use tokio_tungstenite::tungstenite::protocol::frame::Frame;
    use tokio_tungstenite::tungstenite::protocol::frame::coding::{Data, OpCode};

    /// xorshift64*: deterministic randomness without extra dependencies.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }

        fn chance(&mut self, percent: usize) -> bool {
            self.below(100) < percent
        }
    }

    /// Scripted socket: reads come from `input` in random pieces (with spurious
    /// Pending), writes are accepted in random pieces into `output`.
    struct ScriptIo {
        input: Vec<u8>,
        at: usize,
        output: Vec<u8>,
        rng: Rng,
        vectored: bool,
        max_read: usize,
        max_write: usize,
    }

    impl ScriptIo {
        fn new(input: Vec<u8>, seed: u64) -> Self {
            Self {
                input,
                at: 0,
                output: Vec::new(),
                rng: Rng(seed | 1),
                vectored: true,
                max_read: 70_000,
                max_write: 70_000,
            }
        }
    }

    impl AsyncRead for ScriptIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = &mut *self;
            if this.rng.chance(20) {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let left = this.input.len() - this.at;
            let size = left
                .min(buf.remaining())
                .min(1 + this.rng.below(this.max_read));
            buf.put_slice(&this.input[this.at..this.at + size]);
            this.at += size;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for ScriptIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = &mut *self;
            if this.rng.chance(20) {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let size = bytes.len().min(1 + this.rng.below(this.max_write));
            this.output.extend_from_slice(&bytes[..size]);
            Poll::Ready(Ok(size))
        }

        fn poll_write_vectored(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            slices: &[io::IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            let joined: Vec<u8> = slices.iter().flat_map(|s| s.iter().copied()).collect();
            self.poll_write(cx, &joined)
        }

        fn is_write_vectored(&self) -> bool {
            self.vectored
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// One client frame on the wire.
    fn client_frame(fin: bool, opcode: u8, payload: &[u8], mask: [u8; 4]) -> Vec<u8> {
        let mut out = vec![(u8::from(fin) << 7) | opcode];
        let len = payload.len();
        if len < 126 {
            out.push(0x80 | len as u8);
        } else if len <= 65535 {
            out.push(0x80 | 126);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            out.push(0x80 | 127);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }
        out.extend_from_slice(&mask);
        out.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i & 3]));
        out
    }

    #[derive(Debug, PartialEq)]
    enum Outcome {
        Closed,
        Failed,
    }

    async fn read_ours(input: Vec<u8>, seed: u64) -> (Vec<u8>, Outcome) {
        let mut ws = ServerWs::new(ScriptIo::new(input, seed), Bytes::new(), 0);
        let mut data = Vec::new();
        let mut rng = Rng(seed ^ 0x9E37_79B9_7F4A_7C15);
        loop {
            let mut buf = vec![0u8; 1 + rng.below(100_000)];
            match ws.read(&mut buf).await {
                Ok(0) => return (data, Outcome::Closed),
                Ok(n) => data.extend_from_slice(&buf[..n]),
                Err(_) => return (data, Outcome::Failed),
            }
        }
    }

    async fn read_tungstenite(input: Vec<u8>, seed: u64) -> (Vec<u8>, Outcome) {
        let config = WebSocketConfig::default()
            .max_message_size(Some(MAX_MESSAGE as usize))
            .max_frame_size(Some(MAX_FRAME as usize));
        let mut ws = WebSocketStream::from_raw_socket(
            ScriptIo::new(input, seed),
            Role::Server,
            Some(config),
        )
        .await;
        let mut data = Vec::new();
        loop {
            match ws.next().await {
                Some(Ok(Message::Binary(bytes))) => data.extend_from_slice(&bytes),
                Some(Ok(Message::Text(text))) => data.extend_from_slice(text.as_bytes()),
                Some(Ok(Message::Close(_))) => return (data, Outcome::Closed),
                Some(Ok(_)) => {}
                Some(Err(_)) | None => return (data, Outcome::Failed),
            }
        }
    }

    /// A random client byte stream: mostly valid frames, sometimes broken ones.
    fn random_stream(rng: &mut Rng) -> Vec<u8> {
        let mut out = Vec::new();
        let mut fragmented = false;
        for _ in 0..rng.below(12) {
            let mask = (rng.next() as u32).to_ne_bytes();
            let size = match rng.below(10) {
                0 => 0,
                1..=5 => rng.below(200),
                6..=8 => rng.below(70_000),
                _ => rng.below(300_000),
            };
            // ASCII payload keeps Text frames valid UTF-8 for tungstenite.
            let payload: Vec<u8> = (0..size).map(|_| b'a' + rng.below(26) as u8).collect();
            match rng.below(14) {
                0 => {
                    let short = &payload[..payload.len().min(125)];
                    out.extend(client_frame(true, 0x9, short, mask));
                }
                1 => {
                    let short = &payload[..payload.len().min(125)];
                    out.extend(client_frame(true, 0xA, short, mask));
                }
                2 if rng.chance(30) => {
                    // A broken frame of some kind.
                    let mut frame = match rng.below(7) {
                        0 => client_frame(true, 0x9, &payload[..payload.len().min(200)], mask),
                        1 => client_frame(false, 0x9, b"x", mask),
                        2 => client_frame(true, 0x3 + rng.below(5) as u8, b"x", mask),
                        3 => client_frame(true, 0xB + rng.below(5) as u8, b"", mask),
                        4 => client_frame(true, 0x0, b"x", mask),
                        5 => client_frame(true, 0x8, b"\x03", mask),
                        _ => client_frame(true, 0x2, b"xy", mask),
                    };
                    if rng.chance(30) {
                        frame[0] |= 0x10 << rng.below(3);
                    }
                    if rng.chance(30) {
                        frame[1] &= 0x7f;
                    }
                    out.extend(frame);
                }
                3 if !fragmented => {
                    let mut close = Vec::new();
                    if rng.chance(70) {
                        let code = [1000u16, 1001, 1005, 1006, 999, 3000, 4999, 5000, 1015];
                        close.extend_from_slice(&code[rng.below(code.len())].to_be_bytes());
                        close.extend_from_slice(b"bye");
                    }
                    out.extend(client_frame(true, 0x8, &close, mask));
                }
                _ => {
                    let fin = rng.chance(60);
                    let opcode = if fragmented {
                        if rng.chance(95) { 0 } else { 2 }
                    } else if rng.chance(5) {
                        0
                    } else if rng.chance(20) {
                        1
                    } else {
                        2
                    };
                    out.extend(client_frame(fin, opcode, &payload, mask));
                    if opcode != 0 || fragmented {
                        fragmented = !fin;
                    }
                }
            }
        }
        if rng.chance(70) {
            if fragmented {
                out.extend(client_frame(true, 0x0, b"end", [4, 3, 2, 1]));
            }
            out.extend(client_frame(true, 0x8, b"", [1, 2, 3, 4]));
        }
        if rng.chance(10) {
            out.truncate(rng.below(out.len() + 1));
        }
        out
    }

    #[tokio::test]
    async fn random_frames_match_tungstenite() {
        let mut rng = Rng(0x5EED_1234_ABCD_0001);
        let (mut closed, mut failed, mut exact) = (0, 0, 0);
        for round in 0..400u64 {
            let input = random_stream(&mut rng);
            let (ours, our_outcome) = read_ours(input.clone(), round * 7 + 1).await;
            let (theirs, their_outcome) = read_tungstenite(input.clone(), round * 13 + 5).await;
            assert_eq!(our_outcome, their_outcome, "round {round}: {input:02x?}");
            // tungstenite hands over a message only when it is complete; we
            // stream fragments as they come (as Xray's NextReader does), so a
            // message cut short by an error may show up partly here.
            assert!(ours.starts_with(&theirs), "round {round}: data differs");
            if our_outcome == Outcome::Closed {
                closed += 1;
                exact += usize::from(ours == theirs);
            } else {
                failed += 1;
            }
        }
        assert!(
            closed > 50 && failed > 50,
            "closed {closed}, failed {failed}"
        );
        assert_eq!(exact, closed, "streams closed at message boundaries");
    }

    #[tokio::test]
    async fn fragmented_message_with_control_frames_inside() {
        let mut input = Vec::new();
        input.extend(client_frame(false, 0x1, b"hel", [1, 2, 3, 4]));
        input.extend(client_frame(true, 0x9, b"ping", [5, 6, 7, 8]));
        input.extend(client_frame(false, 0x0, b"lo ", [9, 9, 9, 9]));
        input.extend(client_frame(true, 0xA, b"", [0, 0, 0, 0]));
        input.extend(client_frame(true, 0x0, b"world", [1, 1, 2, 2]));
        input.extend(client_frame(true, 0x2, b"!", [3, 3, 3, 3]));
        input.extend(client_frame(true, 0x8, b"\x03\xe8", [4, 4, 4, 4]));
        for seed in 1..20 {
            let mut io = ScriptIo::new(input.clone(), seed);
            io.max_read = 3;
            let mut ws = ServerWs::new(io, Bytes::new(), 0);
            let mut data = Vec::new();
            ws.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, b"hello world!");
            // Pong for the Ping, then the Close echo.
            let mut expected = vec![0x8A, 4];
            expected.extend_from_slice(b"ping");
            expected.extend_from_slice(&[0x88, 2, 0x03, 0xe8]);
            assert_eq!(
                (&*ws.inner as &dyn std::any::Any)
                    .downcast_ref::<ScriptIo>()
                    .unwrap()
                    .output,
                expected
            );
        }
    }

    #[tokio::test]
    async fn a_fragmented_message_is_read_across_fragments() {
        // Xray sends 4 KiB fragments; over TLS each arrives as its own read.
        let (a, mut b) = tokio::io::duplex(1 << 20);
        let mut ws = ServerWs::new(a, Bytes::new(), 0);
        let mut sent = Vec::new();
        for i in 0..8u8 {
            let opcode = if i == 0 { 0x2 } else { 0x0 };
            let piece = vec![i; 4096];
            b.write_all(&client_frame(i == 7, opcode, &piece, [1, 2, 3, 4]))
                .await
                .unwrap();
            sent.extend(piece);
        }
        let mut buf = vec![0u8; 64 * 1024];
        let n = ws.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &sent[..]);
        // Nothing more: the next read waits, it does not fail.
        let parked = futures_util::poll!(std::pin::pin!(ws.read(&mut buf)));
        assert!(parked.is_pending());
        // A message that ends with the data is handed over at once.
        b.write_all(&client_frame(true, 0x2, b"x", [0; 4]))
            .await
            .unwrap();
        assert_eq!(ws.read(&mut buf).await.unwrap(), 1);
        // EOF right after delivered data surfaces on the next read.
        b.write_all(&client_frame(false, 0x2, b"yz", [0; 4]))
            .await
            .unwrap();
        drop(b);
        assert_eq!(ws.read(&mut buf).await.unwrap(), 2);
        assert!(ws.read(&mut buf).await.is_err());
    }

    #[tokio::test]
    async fn invalid_frames_are_rejected() {
        let mask = [7, 7, 7, 7];
        let mut too_long = vec![0x82, 0xFF];
        too_long.extend_from_slice(&(MAX_FRAME + 1).to_be_bytes());
        too_long.extend_from_slice(&mask);
        let mut message_too_long = Vec::new();
        message_too_long.extend(client_frame(false, 0x2, &vec![0; 1 << 20], mask));
        message_too_long.extend(client_frame(false, 0x0, &vec![0; 1 << 20], mask));
        message_too_long.extend(client_frame(true, 0x0, b"x", mask));
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("unmasked", vec![0x82, 0x01, 0x00]),
            ("rsv1", {
                let mut f = client_frame(true, 0x2, b"x", mask);
                f[0] |= 0x40;
                f
            }),
            ("frame too long", too_long),
            ("message too long", message_too_long),
            ("long control", client_frame(true, 0x9, &[0; 126], mask)),
            ("fragmented control", client_frame(false, 0xA, b"", mask)),
            ("stray continuation", client_frame(true, 0x0, b"x", mask)),
            ("reserved data opcode", client_frame(true, 0x3, b"x", mask)),
            (
                "reserved control opcode",
                client_frame(true, 0xB, b"", mask),
            ),
            ("data inside fragments", {
                let mut f = client_frame(false, 0x2, b"x", mask);
                f.extend(client_frame(true, 0x2, b"y", mask));
                f
            }),
            ("one-byte close", client_frame(true, 0x8, b"\x03", mask)),
            (
                "bad close reason",
                client_frame(true, 0x8, b"\x03\xe8\xff", mask),
            ),
            ("eof without close", client_frame(true, 0x2, b"abc", mask)),
            (
                "eof inside frame",
                client_frame(true, 0x2, b"abc", mask)[..5].to_vec(),
            ),
        ];
        for (name, input) in cases {
            let (_, outcome) = read_ours(input.clone(), 3).await;
            assert_eq!(outcome, Outcome::Failed, "{name}");
            let (_, outcome) = read_tungstenite(input, 3).await;
            assert_eq!(outcome, Outcome::Failed, "tungstenite: {name}");
        }
    }

    #[tokio::test]
    async fn close_codes_are_echoed_like_tungstenite() {
        for (code, echo) in [
            (1000u16, 1000u16),
            (4000, 4000),
            (1005, 1002),
            (1015, 1002),
            (999, 1002),
            (5000, 1002),
        ] {
            let mut payload = code.to_be_bytes().to_vec();
            payload.extend_from_slice(b"r");
            let input = client_frame(true, 0x8, &payload, [1, 2, 3, 4]);
            let mut ws = ServerWs::new(ScriptIo::new(input, 9), Bytes::new(), 0);
            assert_eq!(ws.read(&mut [0; 8]).await.unwrap(), 0);
            ws.shutdown().await.unwrap();
            let output = &(&*ws.inner as &dyn std::any::Any)
                .downcast_ref::<ScriptIo>()
                .unwrap()
                .output;
            assert_eq!(&output[..1], &[0x88]);
            assert_eq!(
                u16::from_be_bytes([output[2], output[3]]),
                echo,
                "code {code}"
            );
            // Writing after the close is refused.
            assert!(ws.write(b"x").await.is_err());
        }
    }

    #[tokio::test]
    async fn writes_parse_as_frames_with_controls_between() {
        let mut rng = Rng(77);
        for round in 0..60u64 {
            // Pings arrive while the server writes: Pongs must not split a frame.
            let mut input = Vec::new();
            for i in 0..rng.below(6) {
                input.extend(client_frame(true, 0x9, &[i as u8; 3], [1, 2, 3, 4]));
            }
            let mut io = ScriptIo::new(input, round + 11);
            io.vectored = round % 3 != 0;
            io.max_write = 1 + rng.below(100_000);
            let mut ws = ServerWs::new(io, Bytes::new(), 0);
            let mut sent = Vec::new();
            for _ in 0..rng.below(8) + 1 {
                let size = rng.below(150_000) + 1;
                let chunk: Vec<u8> = (0..size).map(|_| rng.next() as u8).collect();
                let mut at = 0;
                while at < chunk.len() {
                    at += ws.write(&chunk[at..]).await.unwrap();
                    // Interleave reads so control replies get queued mid-frame.
                    let mut one = [0u8; 1];
                    let read = futures_util::poll!(std::pin::pin!(ws.read(&mut one)));
                    assert!(!matches!(read, Poll::Ready(Ok(n)) if n > 0));
                }
                sent.extend(chunk);
            }
            ws.flush().await.unwrap();
            ws.shutdown().await.unwrap();
            let wire = std::mem::take(
                &mut (&mut *ws.inner as &mut dyn std::any::Any)
                    .downcast_mut::<ScriptIo>()
                    .unwrap()
                    .output,
            );
            let mut client =
                WebSocketStream::from_raw_socket(ScriptIo::new(wire, round), Role::Client, None)
                    .await;
            let mut got = Vec::new();
            loop {
                match client.next().await {
                    Some(Ok(Message::Binary(bytes))) => got.extend_from_slice(&bytes),
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(_))) => break,
                    other => panic!("round {round}: unexpected {other:?}"),
                }
            }
            assert!(got == sent, "round {round}");
        }
    }

    #[tokio::test]
    async fn roundtrip_with_tungstenite_client() {
        let (a, b) = tokio::io::duplex(256 * 1024);
        let mut server = ServerWs::new(a, Bytes::from_static(b"early"), 0);
        let mut client = WebSocketStream::from_raw_socket(b, Role::Client, None).await;
        let mut got = [0u8; 5];
        server.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"early");
        let sizes = [1usize, 125, 126, 65535, 65536, 70000, 200_000, 3];
        let mut expect = Vec::new();
        for (i, &n) in sizes.iter().enumerate() {
            expect.extend((0..n).map(|j| (i * 31 + j) as u8));
        }
        expect.extend_from_slice(b"abcd");
        let sender = async {
            for (i, &n) in sizes.iter().enumerate() {
                let data: Vec<u8> = (0..n).map(|j| (i * 31 + j) as u8).collect();
                client.send(Message::Binary(data.into())).await.unwrap();
                client
                    .send(Message::Ping(Bytes::from_static(b"p")))
                    .await
                    .unwrap();
            }
            let text = OpCode::Data(Data::Text);
            let more = OpCode::Data(Data::Continue);
            let first = Frame::message(Bytes::from_static(b"ab"), text, false);
            let last = Frame::message(Bytes::from_static(b"cd"), more, true);
            client.send(Message::Frame(first)).await.unwrap();
            client.send(Message::Frame(last)).await.unwrap();
        };
        let mut all = vec![0u8; expect.len()];
        let receiver = async {
            let mut at = 0;
            let mut step = 1;
            while at < all.len() {
                let end = (at + step).min(all.len());
                let n = server.read(&mut all[at..end]).await.unwrap();
                assert!(n > 0);
                at += n;
                step = step * 7 % 90_001 + 1;
            }
        };
        tokio::join!(sender, receiver);
        assert!(all == expect);
        let payload: Vec<u8> = (0..300_000).map(|j| j as u8).collect();
        let writer = async {
            server.write_all(&payload).await.unwrap();
            server.flush().await.unwrap();
            server
        };
        let reader = async {
            let (mut data, mut pongs) = (Vec::new(), 0);
            // Only the newest unsent Pong is kept, as in tungstenite.
            while data.len() < payload.len() || pongs == 0 {
                match client.next().await.unwrap().unwrap() {
                    Message::Binary(b) => data.extend_from_slice(&b),
                    Message::Pong(p) => {
                        assert_eq!(&p[..], b"p");
                        pongs += 1
                    }
                    other => panic!("unexpected {other:?}"),
                }
            }
            (data, client)
        };
        let (mut server, (data, mut client)) = tokio::join!(writer, reader);
        assert!(data == payload);
        client.send(Message::Close(None)).await.unwrap();
        let mut one = [0u8; 1];
        assert_eq!(server.read(&mut one).await.unwrap(), 0);
        server.shutdown().await.unwrap();
        match client.next().await {
            Some(Ok(Message::Close(_))) | None => {}
            other => panic!("expected close echo, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn server_close_reaches_tungstenite_client() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let mut server = ServerWs::new(a, Bytes::new(), 0);
        let mut client = WebSocketStream::from_raw_socket(b, Role::Client, None).await;
        server.write_all(b"bye").await.unwrap();
        server.shutdown().await.unwrap();
        assert_eq!(
            client.next().await.unwrap().unwrap(),
            Message::binary(&b"bye"[..])
        );
        assert!(matches!(
            client.next().await,
            Some(Ok(Message::Close(None)))
        ));
        // The client's Close reply ends the server's read side cleanly.
        client.flush().await.unwrap();
        assert_eq!(server.read(&mut [0; 4]).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn idle_connection_holds_no_buffers() {
        let (a, b) = tokio::io::duplex(256 * 1024);
        let mut server = ServerWs::new(a, Bytes::new(), 0);
        let mut client = WebSocketStream::from_raw_socket(b, Role::Client, None).await;
        client
            .send(Message::binary(vec![5u8; 100_000]))
            .await
            .unwrap();
        // Half a header arrives: it must survive the buffer going back to the pool.
        let mut raw = client.into_inner();
        let frame = client_frame(true, 0x2, b"tail", [1, 2, 3, 4]);
        raw.write_all(&frame[..3]).await.unwrap();
        let mut got = vec![0u8; 100_000];
        server.read_exact(&mut got).await.unwrap();
        assert!(got.iter().all(|&b| b == 5));
        let mut buf = [0u8; 16];
        let parked = futures_util::poll!(std::pin::pin!(server.read(&mut buf)));
        assert!(parked.is_pending());
        assert_eq!(server.held_capacity(), 0);
        raw.write_all(&frame[3..]).await.unwrap();
        let n = server.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"tail");
    }

    #[tokio::test(start_paused = true)]
    async fn heartbeat_pings_and_text_frames_are_data() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let mut ws = ServerWs::new(a, Bytes::new(), 5);
        let mut client = WebSocketStream::from_raw_socket(b, Role::Client, None).await;
        client.send(Message::Text("hello".into())).await.unwrap();
        let mut buf = [0u8; 5];
        ws.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        let reader = tokio::spawn(async move {
            let mut one = [0u8; 1];
            let _ = ws.read(&mut one).await;
            ws
        });
        for _ in 0..2 {
            let frame = tokio::time::timeout(std::time::Duration::from_secs(30), client.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert!(matches!(frame, Message::Ping(_)));
        }
        // A heartbeat that falls due during a long write waits for the frame end.
        client.send(Message::Close(None)).await.unwrap();
        let ws = reader.await.unwrap();
        assert!(ws.eof);
    }

    #[tokio::test(start_paused = true)]
    async fn heartbeat_waits_for_frame_boundary() {
        let (a, b) = tokio::io::duplex(1024);
        let mut ws = ServerWs::new(a, Bytes::new(), 1);
        let mut client = WebSocketStream::from_raw_socket(b, Role::Client, None).await;
        let payload = vec![9u8; 50_000];
        let write = async {
            let mut at = 0;
            while at < payload.len() {
                at += ws.write(&payload[at..]).await.unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                let mut one = [0u8; 1];
                let _ = futures_util::poll!(std::pin::pin!(ws.read(&mut one)));
            }
            ws.flush().await.unwrap();
        };
        let read = async {
            let (mut data, mut pings) = (Vec::new(), 0);
            while data.len() < payload.len() || pings == 0 {
                match client.next().await.unwrap().unwrap() {
                    Message::Binary(b) => data.extend_from_slice(&b),
                    Message::Ping(_) => pings += 1,
                    other => panic!("unexpected {other:?}"),
                }
            }
            data
        };
        let ((), data) = tokio::join!(write, read);
        assert!(data == payload);
    }

    #[tokio::test]
    async fn accept_runs_handshake_and_takes_early_data() {
        let settings: Settings = serde_json::from_value(serde_json::json!({
            "path": "/ws", "host": "example.test"
        }))
        .unwrap();
        let (a, b) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let (mut ws, _) = accept(a, &settings, &[]).await.unwrap();
            let mut got = vec![0u8; 8];
            ws.read_exact(&mut got).await.unwrap();
            ws.write_all(&got).await.unwrap();
            ws.flush().await.unwrap();
            ws
        });
        let mut request = "ws://localhost/ws".into_client_request().unwrap();
        request
            .headers_mut()
            .insert(http::header::HOST, "example.test".parse().unwrap());
        request.headers_mut().insert(
            http::header::SEC_WEBSOCKET_PROTOCOL,
            URL_SAFE_NO_PAD.encode(b"earl").parse().unwrap(),
        );
        let (mut client, _) = tokio_tungstenite::client_async(request, b).await.unwrap();
        client.send(Message::binary(&b"y-ok"[..])).await.unwrap();
        let echo = client.next().await.unwrap().unwrap();
        assert_eq!(echo, Message::binary(&b"early-ok"[..]));
        drop(server.await.unwrap());
    }

    #[tokio::test]
    async fn non_vectored_writes_reuse_pooled_spill_buffer_and_drop_returns_it() {
        // Clear any leftover buffers in this thread's WRITE_POOL.
        WRITE_POOL.with(|pool| pool.borrow_mut().clear());

        let mut io = ScriptIo::new(Vec::new(), 42);
        io.vectored = false;
        io.max_write = 100_000;
        let mut ws = ServerWs::new(io, Bytes::new(), 0);

        let payload = vec![0xABu8; 16 * 1024];
        ws.write_all(&payload).await.unwrap();
        ws.flush().await.unwrap();
        assert_eq!(ws.held_capacity(), 0);

        let first_ptr = WRITE_POOL.with(|pool| {
            let pool = pool.borrow();
            assert_eq!(pool.len(), 1);
            pool[0].as_ptr() as usize
        });

        // A second non-vectored write should pop and return the exact same buffer.
        ws.write_all(&payload).await.unwrap();
        ws.flush().await.unwrap();
        assert_eq!(ws.held_capacity(), 0);

        let second_ptr = WRITE_POOL.with(|pool| {
            let pool = pool.borrow();
            assert_eq!(pool.len(), 1);
            pool[0].as_ptr() as usize
        });
        assert_eq!(first_ptr, second_ptr);

        // Verify Drop returns an undrained spill buffer back to WRITE_POOL.
        WRITE_POOL.with(|pool| pool.borrow_mut().clear());
        ws.ensure_spill_buffer(128);
        ws.spill.extend_from_slice(b"partial");
        drop(ws);
        let pooled_after_drop = WRITE_POOL.with(|pool| pool.borrow().len());
        assert_eq!(pooled_after_drop, 1);
    }

    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
}
