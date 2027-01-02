use std::collections::HashMap;
use std::fmt::Write as _;
use std::io;
use std::mem::MaybeUninit;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use anyhow::Result;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD},
};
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
const READ_BUFFER: usize = 64 * 1024;
const READ_POOL_LIMIT: usize = 2;
/// Write buffer target capacity (one full 64 KiB frame: 4B+WRITE_CHUNK or 8B+CLIENT_WRITE_CHUNK).
const WRITE_BUFFER: usize = WRITE_CHUNK + 4;
const WRITE_POOL_LIMIT: usize = 2;
/// Largest frame and message accepted from a peer (as configured before for tungstenite).
const MAX_FRAME: u64 = 2 * 1024 * 1024;
const MAX_MESSAGE: u64 = 2 * 1024 * 1024;
/// Largest data frame written by the server; the downlink copy uses the same chunk.
/// With its 4-byte header a frame is exactly 64 KiB, what TlsStream takes in one write,
/// so a frame never leaves a few bytes behind for a record of their own.
pub(crate) const WRITE_CHUNK: usize = 64 * 1024 - 4;
/// Largest data frame written by the client. With its 8-byte masked header a frame
/// is exactly 64 KiB and the payload starts on an 8-byte aligned offset.
pub(crate) const CLIENT_WRITE_CHUNK: usize = 64 * 1024 - 8;
/// Control frames queued for writing (heartbeat Ping and Close); beyond it they are dropped.
const CONTROL_LIMIT: usize = 1024;
/// Free room in the caller's buffer worth another read for the same message.
const EAGER_MIN: usize = 4096;
/// Minimum remaining frame payload worth bypassing `rbuf` via `dst.take(...)`.
const DIRECT_READ_MIN: u64 = 16_384;
/// Longest frame header: 2 + 8 (length) + 4 (mask).
const MAX_HEADER: usize = 14;
/// Maximum HTTP/1.1 handshake response header size accepted by [`connect`].
const HANDSHAKE_HEADER_LIMIT: usize = 16 * 1024;
/// RFC 6455 §1.3 WebSocket GUID for `Sec-WebSocket-Accept`.
const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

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

#[inline]
fn rotated_mask(mask: [u8; 4], offset: usize) -> [u8; 8] {
    [
        mask[offset & 3],
        mask[(offset + 1) & 3],
        mask[(offset + 2) & 3],
        mask[(offset + 3) & 3],
        mask[offset & 3],
        mask[(offset + 1) & 3],
        mask[(offset + 2) & 3],
        mask[(offset + 3) & 3],
    ]
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn has_avx2() -> bool {
    use std::sync::atomic::{AtomicU8, Ordering};
    static AVX2: AtomicU8 = AtomicU8::new(0);
    match AVX2.load(Ordering::Relaxed) {
        2 => true,
        1 => false,
        _ => {
            let yes = std::is_x86_feature_detected!("avx2");
            AVX2.store(if yes { 2 } else { 1 }, Ordering::Relaxed);
            yes
        }
    }
}

#[inline]
fn unmask_scalar(buffer: &mut [u8], rotated: [u8; 8]) {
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

/// SAFETY: `dst` must be valid for writes of `len` bytes, `src` must be valid
/// for reads of `len` initialized bytes, and `dst` must not overlap `src`.
#[inline]
unsafe fn unmask_copy_scalar_raw(dst: *mut u8, src: *const u8, len: usize, rotated: [u8; 8]) {
    let word = u64::from_ne_bytes(rotated);
    let mut i = 0;
    unsafe {
        while i + 32 <= len {
            let w0 = std::ptr::read_unaligned(src.add(i).cast::<u64>()) ^ word;
            let w1 = std::ptr::read_unaligned(src.add(i + 8).cast::<u64>()) ^ word;
            let w2 = std::ptr::read_unaligned(src.add(i + 16).cast::<u64>()) ^ word;
            let w3 = std::ptr::read_unaligned(src.add(i + 24).cast::<u64>()) ^ word;
            std::ptr::write_unaligned(dst.add(i).cast::<u64>(), w0);
            std::ptr::write_unaligned(dst.add(i + 8).cast::<u64>(), w1);
            std::ptr::write_unaligned(dst.add(i + 16).cast::<u64>(), w2);
            std::ptr::write_unaligned(dst.add(i + 24).cast::<u64>(), w3);
            i += 32;
        }
        while i + 8 <= len {
            let w = std::ptr::read_unaligned(src.add(i).cast::<u64>()) ^ word;
            std::ptr::write_unaligned(dst.add(i).cast::<u64>(), w);
            i += 8;
        }
        let mut k = 0;
        while i < len {
            dst.add(i).write(*src.add(i) ^ rotated[k]);
            i += 1;
            k += 1;
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn unmask_avx2(buffer: &mut [u8], rotated: [u8; 8]) {
    use std::arch::x86_64::*;

    let len = buffer.len();
    let ptr = buffer.as_mut_ptr();
    let mask32 = i32::from_ne_bytes([rotated[0], rotated[1], rotated[2], rotated[3]]);
    let mut i = 0;
    unsafe {
        let vmask = _mm256_set1_epi32(mask32);
        while i + 128 <= len {
            let p0 = ptr.add(i).cast::<__m256i>();
            let p1 = ptr.add(i + 32).cast::<__m256i>();
            let p2 = ptr.add(i + 64).cast::<__m256i>();
            let p3 = ptr.add(i + 96).cast::<__m256i>();
            let v0 = _mm256_xor_si256(_mm256_loadu_si256(p0.cast_const()), vmask);
            let v1 = _mm256_xor_si256(_mm256_loadu_si256(p1.cast_const()), vmask);
            let v2 = _mm256_xor_si256(_mm256_loadu_si256(p2.cast_const()), vmask);
            let v3 = _mm256_xor_si256(_mm256_loadu_si256(p3.cast_const()), vmask);
            _mm256_storeu_si256(p0, v0);
            _mm256_storeu_si256(p1, v1);
            _mm256_storeu_si256(p2, v2);
            _mm256_storeu_si256(p3, v3);
            i += 128;
        }
        while i + 32 <= len {
            let p = ptr.add(i).cast::<__m256i>();
            let v = _mm256_xor_si256(_mm256_loadu_si256(p.cast_const()), vmask);
            _mm256_storeu_si256(p, v);
            i += 32;
        }
        if i + 16 <= len {
            let vmask128 = _mm256_castsi256_si128(vmask);
            let p = ptr.add(i).cast::<__m128i>();
            let v = _mm_xor_si128(_mm_loadu_si128(p.cast_const()), vmask128);
            _mm_storeu_si128(p, v);
            i += 16;
        }
    }
    if i < len {
        unmask_scalar(&mut buffer[i..], rotated);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
unsafe fn unmask_sse2(buffer: &mut [u8], rotated: [u8; 8]) {
    use std::arch::x86_64::*;

    let len = buffer.len();
    let ptr = buffer.as_mut_ptr();
    let mask32 = i32::from_ne_bytes([rotated[0], rotated[1], rotated[2], rotated[3]]);
    let mut i = 0;
    unsafe {
        let vmask = _mm_set1_epi32(mask32);
        while i + 64 <= len {
            let p0 = ptr.add(i).cast::<__m128i>();
            let p1 = ptr.add(i + 16).cast::<__m128i>();
            let p2 = ptr.add(i + 32).cast::<__m128i>();
            let p3 = ptr.add(i + 48).cast::<__m128i>();
            let v0 = _mm_xor_si128(_mm_loadu_si128(p0.cast_const()), vmask);
            let v1 = _mm_xor_si128(_mm_loadu_si128(p1.cast_const()), vmask);
            let v2 = _mm_xor_si128(_mm_loadu_si128(p2.cast_const()), vmask);
            let v3 = _mm_xor_si128(_mm_loadu_si128(p3.cast_const()), vmask);
            _mm_storeu_si128(p0, v0);
            _mm_storeu_si128(p1, v1);
            _mm_storeu_si128(p2, v2);
            _mm_storeu_si128(p3, v3);
            i += 64;
        }
        while i + 16 <= len {
            let p = ptr.add(i).cast::<__m128i>();
            let v = _mm_xor_si128(_mm_loadu_si128(p.cast_const()), vmask);
            _mm_storeu_si128(p, v);
            i += 16;
        }
    }
    if i < len {
        unmask_scalar(&mut buffer[i..], rotated);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn unmask_copy_avx2(dst: *mut u8, src: *const u8, len: usize, rotated: [u8; 8]) {
    use std::arch::x86_64::*;

    let mask32 = i32::from_ne_bytes([rotated[0], rotated[1], rotated[2], rotated[3]]);
    let mut i = 0;
    unsafe {
        let vmask = _mm256_set1_epi32(mask32);
        while i + 128 <= len {
            let v0 = _mm256_xor_si256(_mm256_loadu_si256(src.add(i).cast::<__m256i>()), vmask);
            let v1 = _mm256_xor_si256(_mm256_loadu_si256(src.add(i + 32).cast::<__m256i>()), vmask);
            let v2 = _mm256_xor_si256(_mm256_loadu_si256(src.add(i + 64).cast::<__m256i>()), vmask);
            let v3 = _mm256_xor_si256(_mm256_loadu_si256(src.add(i + 96).cast::<__m256i>()), vmask);
            _mm256_storeu_si256(dst.add(i).cast::<__m256i>(), v0);
            _mm256_storeu_si256(dst.add(i + 32).cast::<__m256i>(), v1);
            _mm256_storeu_si256(dst.add(i + 64).cast::<__m256i>(), v2);
            _mm256_storeu_si256(dst.add(i + 96).cast::<__m256i>(), v3);
            i += 128;
        }
        while i + 32 <= len {
            let v = _mm256_xor_si256(_mm256_loadu_si256(src.add(i).cast::<__m256i>()), vmask);
            _mm256_storeu_si256(dst.add(i).cast::<__m256i>(), v);
            i += 32;
        }
        if i + 16 <= len {
            let vmask128 = _mm256_castsi256_si128(vmask);
            let v = _mm_xor_si128(_mm_loadu_si128(src.add(i).cast::<__m128i>()), vmask128);
            _mm_storeu_si128(dst.add(i).cast::<__m128i>(), v);
            i += 16;
        }
        if i < len {
            unmask_copy_scalar_raw(dst.add(i), src.add(i), len - i, rotated);
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
unsafe fn unmask_copy_sse2(dst: *mut u8, src: *const u8, len: usize, rotated: [u8; 8]) {
    use std::arch::x86_64::*;

    let mask32 = i32::from_ne_bytes([rotated[0], rotated[1], rotated[2], rotated[3]]);
    let mut i = 0;
    unsafe {
        let vmask = _mm_set1_epi32(mask32);
        while i + 64 <= len {
            let v0 = _mm_xor_si128(_mm_loadu_si128(src.add(i).cast::<__m128i>()), vmask);
            let v1 = _mm_xor_si128(_mm_loadu_si128(src.add(i + 16).cast::<__m128i>()), vmask);
            let v2 = _mm_xor_si128(_mm_loadu_si128(src.add(i + 32).cast::<__m128i>()), vmask);
            let v3 = _mm_xor_si128(_mm_loadu_si128(src.add(i + 48).cast::<__m128i>()), vmask);
            _mm_storeu_si128(dst.add(i).cast::<__m128i>(), v0);
            _mm_storeu_si128(dst.add(i + 16).cast::<__m128i>(), v1);
            _mm_storeu_si128(dst.add(i + 32).cast::<__m128i>(), v2);
            _mm_storeu_si128(dst.add(i + 48).cast::<__m128i>(), v3);
            i += 64;
        }
        while i + 16 <= len {
            let v = _mm_xor_si128(_mm_loadu_si128(src.add(i).cast::<__m128i>()), vmask);
            _mm_storeu_si128(dst.add(i).cast::<__m128i>(), v);
            i += 16;
        }
        if i < len {
            unmask_copy_scalar_raw(dst.add(i), src.add(i), len - i, rotated);
        }
    }
}

#[cfg(target_arch = "aarch64")]
fn unmask_neon(buffer: &mut [u8], rotated: [u8; 8]) {
    use std::arch::aarch64::*;

    let len = buffer.len();
    let ptr = buffer.as_mut_ptr();
    let rot16 = [
        rotated[0], rotated[1], rotated[2], rotated[3], rotated[4], rotated[5], rotated[6],
        rotated[7], rotated[0], rotated[1], rotated[2], rotated[3], rotated[4], rotated[5],
        rotated[6], rotated[7],
    ];
    let mut i = 0;
    unsafe {
        let vmask = vld1q_u8(rot16.as_ptr());
        while i + 64 <= len {
            let p0 = ptr.add(i);
            let p1 = ptr.add(i + 16);
            let p2 = ptr.add(i + 32);
            let p3 = ptr.add(i + 48);
            let v0 = veorq_u8(vld1q_u8(p0.cast_const()), vmask);
            let v1 = veorq_u8(vld1q_u8(p1.cast_const()), vmask);
            let v2 = veorq_u8(vld1q_u8(p2.cast_const()), vmask);
            let v3 = veorq_u8(vld1q_u8(p3.cast_const()), vmask);
            vst1q_u8(p0, v0);
            vst1q_u8(p1, v1);
            vst1q_u8(p2, v2);
            vst1q_u8(p3, v3);
            i += 64;
        }
        while i + 16 <= len {
            let p = ptr.add(i);
            let v = veorq_u8(vld1q_u8(p.cast_const()), vmask);
            vst1q_u8(p, v);
            i += 16;
        }
    }
    if i < len {
        unmask_scalar(&mut buffer[i..], rotated);
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn unmask_copy_neon(dst: *mut u8, src: *const u8, len: usize, rotated: [u8; 8]) {
    use std::arch::aarch64::*;

    let rot16 = [
        rotated[0], rotated[1], rotated[2], rotated[3], rotated[4], rotated[5], rotated[6],
        rotated[7], rotated[0], rotated[1], rotated[2], rotated[3], rotated[4], rotated[5],
        rotated[6], rotated[7],
    ];
    let mut i = 0;
    unsafe {
        let vmask = vld1q_u8(rot16.as_ptr());
        while i + 64 <= len {
            let v0 = veorq_u8(vld1q_u8(src.add(i)), vmask);
            let v1 = veorq_u8(vld1q_u8(src.add(i + 16)), vmask);
            let v2 = veorq_u8(vld1q_u8(src.add(i + 32)), vmask);
            let v3 = veorq_u8(vld1q_u8(src.add(i + 48)), vmask);
            vst1q_u8(dst.add(i), v0);
            vst1q_u8(dst.add(i + 16), v1);
            vst1q_u8(dst.add(i + 32), v2);
            vst1q_u8(dst.add(i + 48), v3);
            i += 64;
        }
        while i + 16 <= len {
            let v = veorq_u8(vld1q_u8(src.add(i)), vmask);
            vst1q_u8(dst.add(i), v);
            i += 16;
        }
        if i < len {
            unmask_copy_scalar_raw(dst.add(i), src.add(i), len - i, rotated);
        }
    }
}

/// SAFETY: `dst` must be valid for writes of `len` bytes, `src` must be valid
/// for reads of `len` initialized bytes, and `dst` must not overlap `src`.
#[inline]
unsafe fn unmask_copy_raw(dst: *mut u8, src: *const u8, len: usize, mask: [u8; 4], offset: usize) {
    if len == 0 {
        return;
    }
    let rotated = rotated_mask(mask, offset);
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 32 && has_avx2() {
            unsafe { unmask_copy_avx2(dst, src, len, rotated) };
            return;
        }
        if len >= 16 {
            unsafe { unmask_copy_sse2(dst, src, len, rotated) };
            return;
        }
        unsafe { unmask_copy_scalar_raw(dst, src, len, rotated) };
    }
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            unsafe { unmask_copy_neon(dst, src, len, rotated) };
            return;
        }
        unsafe { unmask_copy_scalar_raw(dst, src, len, rotated) };
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        unsafe { unmask_copy_scalar_raw(dst, src, len, rotated) };
    }
}

/// XORs `buffer` with the client mask; `offset` is the position in the payload.
fn unmask(buffer: &mut [u8], mask: [u8; 4], offset: usize) {
    if buffer.is_empty() {
        return;
    }
    let rotated = rotated_mask(mask, offset);
    #[cfg(target_arch = "x86_64")]
    {
        if buffer.len() >= 32 && has_avx2() {
            unsafe { unmask_avx2(buffer, rotated) };
            return;
        }
        if buffer.len() >= 16 {
            unsafe { unmask_sse2(buffer, rotated) };
            return;
        }
        unmask_scalar(buffer, rotated);
    }
    #[cfg(target_arch = "aarch64")]
    {
        if buffer.len() >= 16 {
            unmask_neon(buffer, rotated);
            return;
        }
        unmask_scalar(buffer, rotated);
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        unmask_scalar(buffer, rotated);
    }
}

/// Fused single-pass unmask from `src` directly into `dst`; `offset` is the
/// position of `src[0]` in the frame payload.
fn unmask_into(dst: &mut [u8], src: &[u8], mask: [u8; 4], offset: usize) {
    assert_eq!(dst.len(), src.len());
    // SAFETY: `dst` and `src` have equal length and cannot overlap by Rust's aliasing rules.
    unsafe {
        unmask_copy_raw(dst.as_mut_ptr(), src.as_ptr(), dst.len(), mask, offset);
    }
}

/// Fused single-pass unmask from `src` directly into uninitialized `dst`;
/// `offset` is the position of `src[0]` in the frame payload.
fn unmask_into_uninit(dst: &mut [MaybeUninit<u8>], src: &[u8], mask: [u8; 4], offset: usize) {
    assert_eq!(dst.len(), src.len());
    // SAFETY: `dst` and `src` have equal length and cannot overlap; `unmask_copy_raw`
    // only writes initialized bytes into `dst` and never reads from it.
    unsafe {
        unmask_copy_raw(
            dst.as_mut_ptr().cast::<u8>(),
            src.as_ptr(),
            dst.len(),
            mask,
            offset,
        );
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
                // Nothing buffered: bypass `rbuf` and read large data frames
                // directly into `dst`, unmasking in place.
                if frame.kind == FrameKind::Data {
                    let delivered = dst.filled().len() > start;
                    if dst.remaining() == 0 || (delivered && dst.remaining() < EAGER_MIN) {
                        return Poll::Ready(Ok(()));
                    }
                    let rem = dst.remaining() as u64;
                    if frame.left >= rem || frame.left >= DIRECT_READ_MIN {
                        if !self.rbuf.is_empty() {
                            release_read_buffer(&mut self.rbuf);
                            self.rpos = 0;
                            self.rend = 0;
                        }
                        let before = dst.filled().len();
                        let got = if frame.left >= rem {
                            match Pin::new(&mut self.inner).poll_read(cx, dst) {
                                Poll::Ready(Ok(())) => dst.filled().len() - before,
                                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                                Poll::Pending => {
                                    if delivered {
                                        return Poll::Ready(Ok(()));
                                    }
                                    return Poll::Pending;
                                }
                            }
                        } else {
                            let limit = frame.left as usize;
                            let (got, init) = {
                                let mut limited = dst.take(limit);
                                match Pin::new(&mut self.inner).poll_read(cx, &mut limited) {
                                    Poll::Ready(Ok(())) => {
                                        (limited.filled().len(), limited.initialized().len())
                                    }
                                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                                    Poll::Pending => {
                                        if delivered {
                                            return Poll::Ready(Ok(()));
                                        }
                                        return Poll::Pending;
                                    }
                                }
                            };
                            // SAFETY: `limited` was created from `dst.take(limit)`, so the
                            // first `init` bytes of `dst.unfilled_mut()` are now initialized.
                            unsafe {
                                dst.assume_init(init);
                            }
                            dst.advance(got);
                            got
                        };
                        if got == 0 {
                            if delivered {
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(reset_error()));
                        }
                        unmask(
                            &mut dst.filled_mut()[before..before + got],
                            frame.mask,
                            frame.offset,
                        );
                        frame.offset += got;
                        frame.left -= got as u64;
                        if frame.left == 0 {
                            self.frame = None;
                            if self.fragmented && dst.remaining() >= EAGER_MIN {
                                continue;
                            }
                        }
                        return Poll::Ready(Ok(()));
                    }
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

fn write_some<W: AsyncWrite + Unpin>(
    inner: &mut W,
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

    fn poll_write_vectored_frame(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let mut has_data = false;
        for slice in bufs {
            if !slice.is_empty() {
                has_data = true;
                break;
            }
        }
        if !has_data {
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
            let mut out = [io::IoSlice::new(&[]); 16];
            let mut count = 0usize;
            let mut rem = self.frame_left;
            for slice in bufs {
                let bytes: &[u8] = slice;
                if bytes.is_empty() {
                    continue;
                }
                let take = bytes.len().min(rem);
                out[count] = io::IoSlice::new(&bytes[..take]);
                count += 1;
                rem -= take;
                if count == out.len() || rem == 0 {
                    break;
                }
            }
            let n = if count == 1 || !self.inner.is_write_vectored() {
                ready!(write_some(&mut self.inner, cx, &out[0]))?
            } else {
                let n = ready!(Pin::new(&mut self.inner).poll_write_vectored(cx, &out[..count]))?;
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                n
            };
            self.frame_left -= n;
            if self.frame_left == 0 && (!self.ctrl.is_empty() || self.pong.is_some()) {
                // The frame is complete: queued control frames may go now.
                if let Poll::Ready(Err(error)) = self.poll_drain(cx) {
                    return Poll::Ready(Err(error));
                }
            }
            return Poll::Ready(Ok(n));
        }
        let mut payload_slices: [&[u8]; 16] = [&[]; 16];
        let mut count = 0usize;
        let mut size = 0usize;
        for slice in bufs {
            let bytes: &[u8] = slice;
            if bytes.is_empty() {
                continue;
            }
            let take = bytes.len().min(WRITE_CHUNK - size);
            payload_slices[count] = &bytes[..take];
            count += 1;
            size += take;
            if count == payload_slices.len() || size == WRITE_CHUNK {
                break;
            }
        }
        let mut header = [0u8; 10];
        let header_len = data_header(&mut header, size);
        let header = &header[..header_len];
        if !self.inner.is_write_vectored() {
            self.ensure_spill_buffer(header_len + size);
            self.spill.extend_from_slice(header);
            for slice in &payload_slices[..count] {
                self.spill.extend_from_slice(slice);
            }
            if let Poll::Ready(Err(error)) = self.poll_drain(cx) {
                return Poll::Ready(Err(error));
            }
            return Poll::Ready(Ok(size));
        }
        let mut iov = [io::IoSlice::new(&[]); 17];
        iov[0] = io::IoSlice::new(header);
        for i in 0..count {
            iov[1 + i] = io::IoSlice::new(payload_slices[i]);
        }
        let written = ready!(Pin::new(&mut self.inner).poll_write_vectored(cx, &iov[..1 + count]))?;
        if written == 0 {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
        }
        if written < header_len {
            // Rare: the header went out only partly. Keep the rest of the frame.
            self.ensure_spill_buffer((header_len - written) + size);
            self.spill.extend_from_slice(&header[written..]);
            for slice in &payload_slices[..count] {
                self.spill.extend_from_slice(slice);
            }
            return Poll::Ready(Ok(size));
        }
        if written == header_len {
            // Only the header: the payload must follow before anything else.
            let res = if count == 1 {
                Pin::new(&mut self.inner).poll_write(cx, payload_slices[0])
            } else {
                Pin::new(&mut self.inner).poll_write_vectored(cx, &iov[1..1 + count])
            };
            match res {
                Poll::Ready(Ok(n)) if n > 0 => {
                    self.frame_left = size - n;
                    return Poll::Ready(Ok(n));
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(_)) | Poll::Pending => {
                    self.ensure_spill_buffer(size);
                    for slice in &payload_slices[..count] {
                        self.spill.extend_from_slice(slice);
                    }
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

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let poll = self.poll_write_vectored_frame(cx, bufs);
        self.note_blocked(poll)
    }

    fn is_write_vectored(&self) -> bool {
        true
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

// ---------------------------------------------------------------------------
// Client data path and RFC 6455 HTTP/1.1 Upgrade handshake.
//
// Outgoing frames are masked in a single fused copy+mask pass into a pooled
// 64 KiB write buffer (from WRITE_POOL) and drained with a cursor (zero
// memmove, zero BytesMut churn). Incoming server frames are unmasked and read
// directly into the caller's ReadBuf when large enough, returning the pooled
// read buffer immediately on Pending/Drop.
// ---------------------------------------------------------------------------

const MASK_RNG_BUF: usize = 4096;

struct MaskRng {
    buf: [u8; MASK_RNG_BUF],
    pos: usize,
}

impl MaskRng {
    const fn new() -> Self {
        Self {
            buf: [0u8; MASK_RNG_BUF],
            pos: MASK_RNG_BUF,
        }
    }

    #[inline]
    fn next_mask(&mut self) -> io::Result<[u8; 4]> {
        if self.pos + 4 > self.buf.len() {
            aws_lc_rs::rand::fill(&mut self.buf)
                .map_err(|_| io::Error::other("WebSocket mask CSPRNG failed"))?;
            self.pos = 0;
        }
        let mask = [
            self.buf[self.pos],
            self.buf[self.pos + 1],
            self.buf[self.pos + 2],
            self.buf[self.pos + 3],
        ];
        self.pos += 4;
        Ok(mask)
    }
}

thread_local! {
    static MASK_RNG: std::cell::RefCell<MaskRng> =
        const { std::cell::RefCell::new(MaskRng::new()) };
}

#[inline]
fn next_client_mask() -> io::Result<[u8; 4]> {
    MASK_RNG.with(|rng| rng.borrow_mut().next_mask())
}

/// Writes a masked client binary frame header for `size <= CLIENT_WRITE_CHUNK`.
#[inline]
fn client_data_header(header: &mut [u8; 8], size: usize, mask: [u8; 4]) -> usize {
    debug_assert!(size <= usize::from(u16::MAX));
    header[0] = 0x82;
    if size < 126 {
        header[1] = 0x80 | size as u8;
        header[2..6].copy_from_slice(&mask);
        6
    } else {
        header[1] = 0x80 | 126;
        header[2..4].copy_from_slice(&(size as u16).to_be_bytes());
        header[4..8].copy_from_slice(&mask);
        8
    }
}

/// Writes a masked client control frame (`payload.len() <= 125`) into `out`.
#[inline]
fn write_masked_control(out: &mut [u8; 131], opcode: u8, payload: &[u8], mask: [u8; 4]) -> usize {
    debug_assert!(payload.len() <= 125);
    out[0] = 0x80 | opcode;
    out[1] = 0x80 | payload.len() as u8;
    out[2..6].copy_from_slice(&mask);
    if !payload.is_empty() {
        unmask_into(&mut out[6..6 + payload.len()], payload, mask, 0);
    }
    6 + payload.len()
}

fn compute_accept_key(key: &str) -> String {
    let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(key.as_bytes());
    ctx.update(WS_GUID);
    let digest = ctx.finish();
    BASE64_STANDARD.encode(digest.as_ref())
}

async fn read_handshake_head(stream: &mut (impl AsyncRead + Unpin)) -> Result<(String, Vec<u8>)> {
    use tokio::io::AsyncReadExt;

    let mut data = Vec::with_capacity(1024);
    let mut scan_from = 0usize;
    loop {
        if let Some(rel) = data[scan_from..]
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
        {
            let end = scan_from + rel + 4;
            let rest = data.split_off(end);
            let head = match String::from_utf8(data) {
                Ok(text) => text,
                Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
            };
            return Ok((head, rest));
        }
        anyhow::ensure!(
            data.len() < HANDSHAKE_HEADER_LIMIT,
            "WebSocket handshake response header too large"
        );
        let prev_len = data.len();
        anyhow::ensure!(
            stream.read_buf(&mut data).await? != 0,
            "WebSocket connection closed during handshake"
        );
        scan_from = prev_len.saturating_sub(3);
    }
}

/// Runs an RFC 6455 HTTP/1.1 Upgrade client handshake over `io` and returns a
/// zero-copy [`ClientWs`], preserving any pipelined trailing server bytes.
pub async fn connect<S>(
    mut io: S,
    path: &str,
    host: &str,
    headers: &[(&str, &str)],
    default_user_agent: &str,
    heartbeat_period: u32,
) -> Result<ClientWs<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;

    anyhow::ensure!(
        !path.is_empty() && path.starts_with('/') && !path.bytes().any(|b| b <= 0x20 || b == 0x7f),
        "invalid WebSocket path: {path:?}"
    );

    let mut host_val = host;
    let mut ua_val = default_user_agent;
    let mut upgrade_val = "websocket";
    let mut connection_val = "Upgrade";
    let mut version_val = "13";
    let mut custom_key: Option<&str> = None;
    let mut extras: Vec<(&str, &str)> = Vec::new();

    for &(name, value) in headers {
        anyhow::ensure!(
            !name.contains(['\r', '\n']) && !value.contains(['\r', '\n']),
            "invalid CR/LF in WebSocket header"
        );
        http::header::HeaderName::from_bytes(name.as_bytes())
            .map_err(|e| anyhow::anyhow!("invalid WebSocket header name {name:?}: {e}"))?;
        http::header::HeaderValue::from_str(value)
            .map_err(|e| anyhow::anyhow!("invalid WebSocket header value for {name:?}: {e}"))?;

        if name.eq_ignore_ascii_case("host") {
            host_val = value;
        } else if name.eq_ignore_ascii_case("user-agent") {
            ua_val = value;
        } else if name.eq_ignore_ascii_case("upgrade") {
            upgrade_val = value;
        } else if name.eq_ignore_ascii_case("connection") {
            connection_val = value;
        } else if name.eq_ignore_ascii_case("sec-websocket-version") {
            version_val = value;
        } else if name.eq_ignore_ascii_case("sec-websocket-key") {
            custom_key = Some(value);
        } else if let Some(slot) = extras
            .iter_mut()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
        {
            *slot = (name, value);
        } else {
            extras.push((name, value));
        }
    }

    anyhow::ensure!(
        !host_val.is_empty() && !host_val.contains(['\r', '\n']),
        "invalid WebSocket Host header"
    );
    http::header::HeaderValue::from_str(host_val)
        .map_err(|e| anyhow::anyhow!("invalid WebSocket Host header: {e}"))?;
    anyhow::ensure!(
        !ua_val.contains(['\r', '\n']),
        "invalid WebSocket User-Agent header"
    );
    http::header::HeaderValue::from_str(ua_val)
        .map_err(|e| anyhow::anyhow!("invalid WebSocket User-Agent header: {e}"))?;

    let mut key_buf = [0u8; 24];
    let key: &str = if let Some(k) = custom_key {
        k
    } else {
        let mut nonce = [0u8; 16];
        aws_lc_rs::rand::fill(&mut nonce)
            .map_err(|_| anyhow::anyhow!("WebSocket handshake CSPRNG failed"))?;
        let key_len = BASE64_STANDARD
            .encode_slice(nonce, &mut key_buf)
            .expect("24 bytes holds 16-byte base64");
        std::str::from_utf8(&key_buf[..key_len]).expect("base64 is ASCII")
    };
    let expected_accept = compute_accept_key(key);

    let extra_len: usize = extras.iter().map(|(n, v)| n.len() + v.len() + 4).sum();
    let mut request = String::with_capacity(
        192 + path.len() + host_val.len() + ua_val.len() + key.len() + extra_len,
    );
    let _ = write!(
        request,
        "GET {path} HTTP/1.1\r\n\
         Host: {host_val}\r\n\
         Upgrade: {upgrade_val}\r\n\
         Connection: {connection_val}\r\n\
         Sec-WebSocket-Key: {key}\r\n\
         Sec-WebSocket-Version: {version_val}\r\n\
         User-Agent: {ua_val}\r\n"
    );
    for (name, value) in extras {
        let _ = write!(request, "{name}: {value}\r\n");
    }
    request.push_str("\r\n");

    io.write_all(request.as_bytes()).await?;
    io.flush().await?;

    let (head, rest) = read_handshake_head(&mut io).await?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut status_parts = status_line.splitn(3, ' ');
    let version = status_parts.next().unwrap_or_default();
    let status = status_parts.next().unwrap_or_default();
    anyhow::ensure!(
        version == "HTTP/1.1" && status == "101",
        "WebSocket handshake refused: {status_line}"
    );

    let mut has_connection = false;
    let mut has_upgrade = false;
    let mut accept_header: Option<&str> = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let (name, value) = (name.trim(), value.trim());
        if name.eq_ignore_ascii_case("connection") {
            if value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
            {
                has_connection = true;
            }
        } else if name.eq_ignore_ascii_case("upgrade") {
            if value.eq_ignore_ascii_case("websocket") {
                has_upgrade = true;
            }
        } else if name.eq_ignore_ascii_case("sec-websocket-accept") {
            if let Some(prev) = accept_header {
                anyhow::ensure!(
                    prev == value,
                    "conflicting Sec-WebSocket-Accept headers in handshake response"
                );
            } else {
                accept_header = Some(value);
            }
        }
    }

    anyhow::ensure!(
        has_connection,
        "WebSocket handshake missing Connection: Upgrade header"
    );
    anyhow::ensure!(
        has_upgrade,
        "WebSocket handshake missing Upgrade: websocket header"
    );
    anyhow::ensure!(
        accept_header == Some(expected_accept.as_str()),
        "WebSocket handshake invalid Sec-WebSocket-Accept"
    );

    Ok(ClientWs::new(io, rest, heartbeat_period))
}

/// Incoming server frame (always unmasked per RFC 6455 §5.1).
#[derive(Clone, Copy)]
struct ClientInFrame {
    kind: FrameKind,
    left: u64,
}

/// Client side of a WebSocket connection after the handshake, as a byte stream.
pub struct ClientWs<S> {
    inner: S,
    /// Pooled read buffer, empty while the socket has nothing to read.
    rbuf: Vec<u8>,
    rpos: usize,
    rend: usize,
    /// Partial frame header kept while `rbuf` is parked in `READ_POOL`.
    stash: [u8; MAX_HEADER],
    stash_len: usize,
    frame: Option<ClientInFrame>,
    /// Inside a fragmented data message.
    fragmented: bool,
    message_len: u64,
    /// Payload of the control frame being read.
    ctl: [u8; 125],
    ctl_len: usize,
    /// Newest unanswered Ping payload (masked when written).
    pong: Option<Vec<u8>>,
    /// Pre-masked control frames (heartbeat Ping, Close) waiting to flush.
    ctrl: Vec<u8>,
    ctrl_pos: usize,
    /// Pooled 64 KiB write buffer holding one complete masked frame being drained.
    wbuf: Vec<u8>,
    wpos: usize,
    /// The writer is waiting on the socket: the reader must not register for
    /// write readiness then, or it would steal the writer's wakeup.
    write_blocked: bool,
    /// The server's Close was read; our masked Close echo is being sent before EOF.
    closing: bool,
    eof: bool,
    failed: bool,
    peer_closed: bool,
    close_sent: bool,
    heartbeat: Option<tokio::time::Interval>,
}

impl<S> ClientWs<S> {
    /// Creates a client WebSocket stream over `inner` with any pipelined `rest`
    /// bytes received immediately after the HTTP 101 response headers.
    /// With `heartbeat_period > 0`, must be called inside a Tokio runtime.
    pub fn new(inner: S, rest: Vec<u8>, heartbeat_period: u32) -> Self {
        let heartbeat = (heartbeat_period > 0).then(|| {
            let period = std::time::Duration::from_secs(u64::from(heartbeat_period));
            let mut interval =
                tokio::time::interval_at(tokio::time::Instant::now() + period, period);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval
        });
        let (rbuf, rend) = if rest.is_empty() {
            (Vec::new(), 0)
        } else if rest.len() <= READ_BUFFER {
            let mut buf = take_read_buffer();
            let len = rest.len();
            buf[..len].copy_from_slice(&rest);
            (buf, len)
        } else {
            let len = rest.len();
            (rest, len)
        };
        Self {
            inner,
            rbuf,
            rpos: 0,
            rend,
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
            wbuf: Vec::new(),
            wpos: 0,
            write_blocked: false,
            closing: false,
            eof: false,
            failed: false,
            peer_closed: false,
            close_sent: false,
            heartbeat,
        }
    }

    fn queue_control(&mut self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        debug_assert!(payload.len() <= 125);
        let frame_len = 6 + payload.len();
        if self.ctrl.len() - self.ctrl_pos + frame_len > CONTROL_LIMIT {
            return Ok(());
        }
        let mask = next_client_mask()?;
        let mut frame = [0u8; 131];
        let len = write_masked_control(&mut frame, opcode, payload, mask);
        self.ctrl.extend_from_slice(&frame[..len]);
        Ok(())
    }

    /// Bytes held for this connection besides the socket (for tests).
    #[cfg(test)]
    fn held_capacity(&self) -> usize {
        self.rbuf.capacity()
            + self.ctrl.capacity()
            + self.wbuf.capacity()
            + self.pong.as_ref().map_or(0, Vec::capacity)
    }

    fn ensure_write_buffer(&mut self, needed: usize) {
        if self.wbuf.capacity() == 0 {
            self.wbuf = take_write_buffer(needed);
            self.wpos = 0;
        } else {
            self.wbuf.reserve(needed);
        }
    }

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

    /// Parses an unmasked server frame header at `rpos`; None when more bytes are needed.
    fn parse_header(&mut self) -> io::Result<Option<ClientInFrame>> {
        let avail = &self.rbuf[self.rpos..self.rend];
        if avail.len() < 2 {
            return Ok(None);
        }
        let (b0, b1) = (avail[0], avail[1]);
        if b0 & 0x70 != 0 {
            return Err(protocol_error("Reserved bits are non-zero"));
        }
        if b1 & 0x80 != 0 {
            return Err(protocol_error("Received a masked frame from server"));
        }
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
        self.rpos += at;
        Ok(Some(ClientInFrame { kind, left: len }))
    }

    /// Handles a complete control frame (payload in `ctl`). True on Close.
    fn finish_control(&mut self, kind: FrameKind) -> io::Result<bool> {
        let payload = &self.ctl[..self.ctl_len];
        match kind {
            FrameKind::Ping => {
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
                    self.queue_control(0x8, &reply[..reply_len])?;
                    self.close_sent = true;
                }
                self.peer_closed = true;
                Ok(true)
            }
        }
    }
}

impl<S> Drop for ClientWs<S> {
    fn drop(&mut self) {
        release_read_buffer(&mut self.rbuf);
        release_write_buffer(&mut self.wbuf);
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> ClientWs<S> {
    /// Drains the current buffered frame and any queued control frames.
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.wpos < self.wbuf.len() {
            let n = ready!(write_some(&mut self.inner, cx, &self.wbuf[self.wpos..]))?;
            self.wpos += n;
        }
        if !self.wbuf.is_empty() || self.wbuf.capacity() > 0 {
            release_write_buffer(&mut self.wbuf);
            self.wpos = 0;
        }
        let mut wrote = false;
        if let Some(pong) = self.pong.take() {
            let mask = next_client_mask()?;
            let mut frame = [0u8; 131];
            let len = write_masked_control(&mut frame, 0xA, &pong, mask);
            let frame = &frame[..len];
            match Pin::new(&mut self.inner).poll_write(cx, frame) {
                Poll::Ready(Ok(n)) if n == frame.len() => wrote = true,
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => {
                    self.ensure_write_buffer(frame.len() - n);
                    self.wbuf.extend_from_slice(&frame[n..]);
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

    fn drain_from_reader(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.write_blocked {
            return Ok(());
        }
        match self.poll_drain(cx) {
            Poll::Ready(result) => result,
            Poll::Pending => Ok(()),
        }
    }

    fn poll_close_reply(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_blocked {
            ready!(self.poll_drain(cx))?;
            ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
        }
        self.closing = false;
        self.eof = true;
        Poll::Ready(Ok(()))
    }

    fn poll_heartbeat(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        let Some(interval) = self.heartbeat.as_mut() else {
            return Ok(());
        };
        let mut due = false;
        while interval.poll_tick(cx).is_ready() {
            due = true;
        }
        if due && !self.close_sent && !self.peer_closed {
            self.queue_control(0x9, &[])?;
        }
        Ok(())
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
                            self.rpos = 0;
                            self.rend = 0;
                            self.closing = true;
                            if dst.filled().len() > start {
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
                        dst.put_slice(&self.rbuf[self.rpos..self.rpos + take]);
                        frame.left -= take as u64;
                        self.rpos += take;
                    } else {
                        let at = self.ctl_len;
                        self.ctl[at..at + take]
                            .copy_from_slice(&self.rbuf[self.rpos..self.rpos + take]);
                        self.ctl_len += take;
                        frame.left -= take as u64;
                        self.rpos += take;
                    }
                    continue;
                }
                // Nothing buffered: zero-copy direct read straight into `dst`.
                if frame.kind == FrameKind::Data {
                    let delivered = dst.filled().len() > start;
                    if dst.remaining() == 0 || (delivered && dst.remaining() < EAGER_MIN) {
                        return Poll::Ready(Ok(()));
                    }
                    let rem = dst.remaining() as u64;
                    if frame.left >= rem || frame.left >= DIRECT_READ_MIN {
                        if !self.rbuf.is_empty() {
                            release_read_buffer(&mut self.rbuf);
                            self.rpos = 0;
                            self.rend = 0;
                        }
                        let before = dst.filled().len();
                        let got = if frame.left >= rem {
                            match Pin::new(&mut self.inner).poll_read(cx, dst) {
                                Poll::Ready(Ok(())) => dst.filled().len() - before,
                                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                                Poll::Pending => {
                                    if delivered {
                                        return Poll::Ready(Ok(()));
                                    }
                                    return Poll::Pending;
                                }
                            }
                        } else {
                            let limit = frame.left as usize;
                            let (got, init) = {
                                let mut limited = dst.take(limit);
                                match Pin::new(&mut self.inner).poll_read(cx, &mut limited) {
                                    Poll::Ready(Ok(())) => {
                                        (limited.filled().len(), limited.initialized().len())
                                    }
                                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                                    Poll::Pending => {
                                        if delivered {
                                            return Poll::Ready(Ok(()));
                                        }
                                        return Poll::Pending;
                                    }
                                }
                            };
                            // SAFETY: `limited` was created from `dst.take(limit)`, so the
                            // first `init` bytes of `dst.unfilled_mut()` are now initialized.
                            unsafe {
                                dst.assume_init(init);
                            }
                            dst.advance(got);
                            got
                        };
                        if got == 0 {
                            if delivered {
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(reset_error()));
                        }
                        frame.left -= got as u64;
                        if frame.left == 0 {
                            self.frame = None;
                            if self.fragmented && dst.remaining() >= EAGER_MIN {
                                continue;
                            }
                        }
                        return Poll::Ready(Ok(()));
                    }
                }
            } else if self.rend > self.rpos
                && let Some(frame) = self.parse_header()?
            {
                self.frame = Some(frame);
                continue;
            }
            let delivered = dst.filled().len() > start;
            if delivered {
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

    fn poll_write_frame(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.poll_drain(cx))?;
        if self.close_sent || self.peer_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Sending after closing is not allowed",
            )));
        }
        let size = bytes.len().min(CLIENT_WRITE_CHUNK);
        let payload = &bytes[..size];
        let mask = next_client_mask()?;
        let mut header = [0u8; 8];
        let header_len = client_data_header(&mut header, size, mask);

        self.ensure_write_buffer(header_len + size);
        self.wbuf.extend_from_slice(&header[..header_len]);
        // SAFETY: `ensure_write_buffer(header_len + size)` guarantees at least
        // `size` spare bytes after `header_len`; `unmask_into_uninit` initializes
        // every byte in `spare[..size]` before `set_len`.
        unsafe {
            let spare = &mut self.wbuf.spare_capacity_mut()[..size];
            unmask_into_uninit(spare, payload, mask, 0);
            let new_len = self.wbuf.len() + size;
            self.wbuf.set_len(new_len);
        }

        match self.poll_drain(cx) {
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(size)),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        }
    }

    fn poll_write_vectored_frame(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let mut payload_slices: [&[u8]; 16] = [&[]; 16];
        let mut count = 0usize;
        let mut size = 0usize;
        for slice in bufs {
            let bytes: &[u8] = slice;
            if bytes.is_empty() {
                continue;
            }
            let take = bytes.len().min(CLIENT_WRITE_CHUNK - size);
            payload_slices[count] = &bytes[..take];
            count += 1;
            size += take;
            if count == payload_slices.len() || size == CLIENT_WRITE_CHUNK {
                break;
            }
        }
        if size == 0 {
            return Poll::Ready(Ok(0));
        }
        ready!(self.poll_drain(cx))?;
        if self.close_sent || self.peer_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Sending after closing is not allowed",
            )));
        }
        let mask = next_client_mask()?;
        let mut header = [0u8; 8];
        let header_len = client_data_header(&mut header, size, mask);

        self.ensure_write_buffer(header_len + size);
        self.wbuf.extend_from_slice(&header[..header_len]);
        let mut offset = 0usize;
        // SAFETY: `ensure_write_buffer(header_len + size)` guarantees at least
        // `size` spare bytes after `header_len`; each slice initializes its
        // disjoint subrange before `set_len`.
        unsafe {
            let spare = &mut self.wbuf.spare_capacity_mut()[..size];
            for slice in &payload_slices[..count] {
                let end = offset + slice.len();
                unmask_into_uninit(&mut spare[offset..end], slice, mask, offset);
                offset = end;
            }
            let new_len = self.wbuf.len() + size;
            self.wbuf.set_len(new_len);
        }
        debug_assert_eq!(offset, size);

        match self.poll_drain(cx) {
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(size)),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        }
    }

    fn poll_flush_frames(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_close_frames(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        if !self.close_sent {
            self.close_sent = true;
            self.pong = None;
            self.queue_control(0x8, &[])?;
            ready!(self.poll_drain(cx))?;
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn note_blocked<T>(&mut self, poll: Poll<T>) -> Poll<T> {
        self.write_blocked = poll.is_pending();
        poll
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for ClientWs<S> {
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
        let start = dst.filled().len();
        let poll = match this
            .poll_heartbeat(cx)
            .and_then(|()| this.drain_from_reader(cx))
        {
            Ok(()) => this.poll_read_frames(cx, dst),
            Err(error) => Poll::Ready(Err(error)),
        };
        if let Poll::Ready(Err(error)) = poll {
            this.failed = true;
            release_read_buffer(&mut this.rbuf);
            this.rpos = 0;
            this.rend = 0;
            if dst.filled().len() > start {
                return Poll::Ready(Ok(()));
            }
            return Poll::Ready(Err(error));
        }
        poll
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for ClientWs<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = self.poll_write_frame(cx, bytes);
        self.note_blocked(poll)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let poll = self.poll_write_vectored_frame(cx, bufs);
        self.note_blocked(poll)
    }

    fn is_write_vectored(&self) -> bool {
        true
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
            for len in 0..=300usize {
                let src: Vec<u8> = (0..len)
                    .map(|i| ((i * 37 + offset * 11) & 0xff) as u8)
                    .collect();
                let expected: Vec<u8> = src
                    .iter()
                    .enumerate()
                    .map(|(i, &b)| b ^ mask[(offset + i) & 3])
                    .collect();

                let mut in_place = src.clone();
                unmask(&mut in_place, mask, offset);
                assert_eq!(in_place, expected, "unmask offset={offset} len={len}");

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

    #[tokio::test]
    async fn server_direct_read_fast_path_handles_partial_delivery_and_limited_take() {
        // Case 1: frame arrives in two chunks (first chunk delivers header + 8 KiB via rbuf,
        // remaining 24 KiB is >= DIRECT_READ_MIN and < dst.remaining(), exercising dst.take).
        let (a, mut b) = tokio::io::duplex(256 * 1024);
        let mut ws = ServerWs::new(a, Bytes::new(), 0);
        let payload: Vec<u8> = (0..32_768usize).map(|i| (i * 19 + 3) as u8).collect();
        let mask = [0x21, 0x43, 0x65, 0x87];
        let frame = client_frame(true, 0x2, &payload, mask);
        // Header is 8 bytes (len=32768 => 2+2+4). Send header + 8192 payload first.
        b.write_all(&frame[..8 + 8192]).await.unwrap();
        let mut dst = vec![0u8; 64 * 1024];
        // First read gets the first 8192 bytes, then hits Pending on direct read and
        // MUST deliver the already-decoded 8192 bytes instead of returning Pending.
        let n1 = ws.read(&mut dst).await.unwrap();
        assert_eq!(n1, 8192);
        assert_eq!(&dst[..n1], &payload[..8192]);
        assert_eq!(ws.held_capacity(), 0);

        // Send the remaining 24576 bytes + another small frame.
        let tail_payload = b"after-direct";
        let tail_frame = client_frame(true, 0x2, tail_payload, [0xaa, 0xbb, 0xcc, 0xdd]);
        b.write_all(&frame[8 + 8192..]).await.unwrap();
        b.write_all(&tail_frame).await.unwrap();

        let n2 = ws.read(&mut dst).await.unwrap();
        assert_eq!(n2, 24_576);
        assert_eq!(&dst[..n2], &payload[8192..]);
        let n3 = ws.read(&mut dst).await.unwrap();
        assert_eq!(&dst[..n3], tail_payload);

        // Case 2: EOF after partial delivery inside direct-read path delivers data first,
        // then returns UnexpectedEof on the next read.
        let big: Vec<u8> = (0..40_000usize).map(|i| (i * 7) as u8).collect();
        let big_frame = client_frame(true, 0x2, &big, [1, 2, 3, 4]);
        b.write_all(&big_frame[..8 + 4096]).await.unwrap();
        drop(b);
        let n4 = ws.read(&mut dst).await.unwrap();
        assert_eq!(n4, 4096);
        assert_eq!(&dst[..n4], &big[..4096]);
        let err = ws.read(&mut dst).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn server_write_vectored_coalesces_slices_and_handles_backpressure() {
        for (vectored, max_write) in [(true, 512), (false, 512), (true, 4)] {
            let mut io = ScriptIo::new(Vec::new(), 101 + u64::from(vectored) + max_write as u64);
            io.vectored = vectored;
            io.max_write = max_write;
            let mut ws = ServerWs::new(io, Bytes::new(), 0);
            assert!(ws.is_write_vectored());
            assert_eq!(
                ws.write_vectored(&[io::IoSlice::new(b""), io::IoSlice::new(b"")])
                    .await
                    .unwrap(),
                0
            );

            // Build 20 slices (with empty slices interspersed), exceeding 16-slice cap
            // and spanning more than WRITE_CHUNK (smaller when max_write == 4).
            let mut parts: Vec<Vec<u8>> = Vec::new();
            let mut expected = Vec::new();
            for i in 0..20usize {
                if i % 5 == 2 {
                    parts.push(Vec::new());
                } else {
                    let len = if max_write <= 4 {
                        40 + i * 7
                    } else {
                        4500 + i * 113
                    };
                    let chunk: Vec<u8> = (0..len).map(|j| ((i * 29 + j) & 0xff) as u8).collect();
                    expected.extend_from_slice(&chunk);
                    parts.push(chunk);
                }
            }

            let mut slice_idx = 0usize;
            let mut slice_off = 0usize;
            while slice_idx < parts.len() {
                while slice_idx < parts.len() && slice_off == parts[slice_idx].len() {
                    slice_idx += 1;
                    slice_off = 0;
                }
                if slice_idx == parts.len() {
                    break;
                }
                let mut iovs = Vec::new();
                for (k, p) in parts[slice_idx..].iter().enumerate() {
                    let start = if k == 0 { slice_off } else { 0 };
                    iovs.push(io::IoSlice::new(&p[start..]));
                }
                let mut wrote = ws.write_vectored(&iovs).await.unwrap();
                assert!(wrote > 0);
                while wrote > 0 {
                    let avail = parts[slice_idx].len() - slice_off;
                    if wrote < avail {
                        slice_off += wrote;
                        wrote = 0;
                    } else {
                        wrote -= avail;
                        slice_idx += 1;
                        slice_off = 0;
                    }
                }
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
                WebSocketStream::from_raw_socket(ScriptIo::new(wire, 7), Role::Client, None).await;
            let mut got = Vec::new();
            loop {
                match client.next().await {
                    Some(Ok(Message::Binary(b))) => got.extend_from_slice(&b),
                    Some(Ok(Message::Close(_))) => break,
                    other => panic!("unexpected {other:?}"),
                }
            }
            assert_eq!(got, expected);
        }

        // Verify coalescing: 10 small slices produce a single binary frame on the wire.
        let (a, mut b) = tokio::io::duplex(64 * 1024);
        let mut ws = ServerWs::new(a, Bytes::new(), 0);
        let slices = [
            io::IoSlice::new(b""),
            io::IoSlice::new(b"ab"),
            io::IoSlice::new(b"cd"),
            io::IoSlice::new(b""),
            io::IoSlice::new(b"efgh"),
        ];
        let n = ws.write_vectored(&slices).await.unwrap();
        assert_eq!(n, 8);
        ws.flush().await.unwrap();
        let mut wire = [0u8; 10];
        b.read_exact(&mut wire).await.unwrap();
        assert_eq!(
            &wire,
            &[0x82, 8, b'a', b'b', b'c', b'd', b'e', b'f', b'g', b'h']
        );
    }

    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
}

#[cfg(test)]
mod client_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Builds an unmasked server frame on the wire.
    fn server_frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![(u8::from(fin) << 7) | opcode];
        let len = payload.len();
        if len < 126 {
            out.push(len as u8);
        } else if len <= 65535 {
            out.push(126);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            out.push(127);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }
        out.extend_from_slice(payload);
        out
    }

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

    struct ScriptIo {
        input: Vec<u8>,
        at: usize,
        output: Vec<u8>,
        rng: Rng,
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

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn client_server_handshake_and_bidirectional_roundtrip() {
        let (a, b) = tokio::io::duplex(256 * 1024);
        let settings = Settings {
            path: "/ws".into(),
            host: "ws.example".into(),
            ..Default::default()
        };
        let server_task = tokio::spawn(async move { accept(a, &settings, &[]).await.unwrap().0 });
        let client_task = tokio::spawn(async move {
            connect(
                b,
                "/ws?token=abc",
                "ws.example",
                &[("X-Custom", "val")],
                "TestUA/1.0",
                0,
            )
            .await
            .unwrap()
        });
        let (server, client) = tokio::join!(server_task, client_task);
        let (mut server, mut client) = (server.unwrap(), client.unwrap());

        assert_eq!(client.held_capacity(), 0);
        assert_eq!(server.held_capacity(), 0);

        let sizes = [
            1usize,
            125,
            126,
            1024,
            16_384,
            CLIENT_WRITE_CHUNK,
            CLIENT_WRITE_CHUNK + 1,
            70_000,
            220_000,
        ];
        let mut up_expected = Vec::new();
        for (i, &n) in sizes.iter().enumerate() {
            up_expected.extend((0..n).map(|j| ((i * 41 + j) & 0xff) as u8));
        }
        let down_expected: Vec<u8> = (0..300_000usize)
            .map(|j| ((j * 17 + 5) & 0xff) as u8)
            .collect();

        let up_send = up_expected.clone();
        let down_send = down_expected.clone();
        let down_expected_c = down_expected.clone();
        let c_fut = async move {
            let mut at = 0;
            for &n in &sizes {
                client.write_all(&up_send[at..at + n]).await.unwrap();
                at += n;
            }
            client.flush().await.unwrap();
            let mut down_got = vec![0u8; down_expected_c.len()];
            client.read_exact(&mut down_got).await.unwrap();
            assert_eq!(down_got, down_expected_c);
            client.shutdown().await.unwrap();
            let mut eof = [0u8; 1];
            assert_eq!(client.read(&mut eof).await.unwrap(), 0);
            assert_eq!(client.held_capacity(), 0);
        };
        let s_fut = async move {
            let mut up_got = vec![0u8; up_expected.len()];
            server.read_exact(&mut up_got).await.unwrap();
            assert_eq!(up_got, up_expected);
            server.write_all(&down_send).await.unwrap();
            server.flush().await.unwrap();
            let mut eof = [0u8; 1];
            assert_eq!(server.read(&mut eof).await.unwrap(), 0);
            server.shutdown().await.unwrap();
            assert_eq!(server.held_capacity(), 0);
        };
        tokio::join!(c_fut, s_fut);
    }

    #[tokio::test]
    async fn client_handshake_preserves_pipelined_server_bytes_and_overrides_headers() {
        let (mut server_io, client_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let (head, _) = read_handshake_head(&mut server_io).await.unwrap();
            assert!(head.starts_with("GET /chat?x=1 HTTP/1.1\r\n"));
            let mut key = String::new();
            let mut hosts = Vec::new();
            let mut uas = Vec::new();
            let mut customs = Vec::new();
            for line in head.split("\r\n").skip(1) {
                if let Some((n, v)) = line.split_once(':') {
                    let (n, v) = (n.trim(), v.trim());
                    if n.eq_ignore_ascii_case("sec-websocket-key") {
                        key = v.to_owned();
                    } else if n.eq_ignore_ascii_case("host") {
                        hosts.push(v.to_owned());
                    } else if n.eq_ignore_ascii_case("user-agent") {
                        uas.push(v.to_owned());
                    } else if n.eq_ignore_ascii_case("x-test") {
                        customs.push(v.to_owned());
                    }
                }
            }
            assert_eq!(hosts, vec!["override.test"]);
            assert_eq!(uas, vec!["CustomUA/2.0"]);
            assert_eq!(customs, vec!["second"]);

            let accept = compute_accept_key(&key);
            let mut response = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Connection: keep-alive, Upgrade\r\n\
                 Upgrade: WebSocket\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\r\n"
            )
            .into_bytes();
            // Pipeline two frames immediately after \r\n\r\n in the same write!
            response.extend(server_frame(true, 0x2, b"pipelined-"));
            response.extend(server_frame(true, 0x1, b"payload"));
            response.extend(server_frame(true, 0x8, b"\x03\xe8"));
            server_io.write_all(&response).await.unwrap();
            server_io.flush().await.unwrap();
            // Verify client echoes a masked Close frame.
            let mut close_echo = [0u8; 8];
            server_io.read_exact(&mut close_echo).await.unwrap();
            assert_eq!(close_echo[0], 0x88);
            assert_eq!(close_echo[1], 0x82);
            let mask = [close_echo[2], close_echo[3], close_echo[4], close_echo[5]];
            let code = u16::from_be_bytes([close_echo[6] ^ mask[0], close_echo[7] ^ mask[1]]);
            assert_eq!(code, 1000);
        });

        let mut client = connect(
            client_io,
            "/chat?x=1",
            "default.test",
            &[
                ("host", "override.test"),
                ("User-Agent", "CustomUA/2.0"),
                ("X-Test", "first"),
                ("x-test", "second"),
            ],
            "DefaultUA/1.0",
            0,
        )
        .await
        .unwrap();

        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"pipelined-payload");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn client_handshake_rejects_bad_responses_and_header_injection() {
        // CR/LF injection in path, host, headers.
        let (a, _b) = tokio::io::duplex(1024);
        assert!(
            connect(a, "/ok\r\nEvil: 1", "h.test", &[], "UA", 0)
                .await
                .is_err()
        );
        let (a, _b) = tokio::io::duplex(1024);
        assert!(
            connect(a, "/ok", "h.test\r\nEvil: 1", &[], "UA", 0)
                .await
                .is_err()
        );
        let (a, _b) = tokio::io::duplex(1024);
        assert!(
            connect(a, "/ok", "h.test", &[("X-A", "v\r\nInject: 1")], "UA", 0)
                .await
                .is_err()
        );
        let (a, _b) = tokio::io::duplex(1024);
        assert!(
            connect(a, "/ok", "h.test", &[("Bad Header", "v")], "UA", 0)
                .await
                .is_err()
        );

        let bad_responses = [
            "HTTP/1.1 200 OK\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: bad\r\n\r\n",
            "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: bad\r\n\r\n",
            "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: wrong==\r\n\r\n",
        ];
        for resp in bad_responses {
            let (mut s, c) = tokio::io::duplex(4096);
            let resp_bytes = resp.as_bytes().to_vec();
            tokio::spawn(async move {
                let _ = read_handshake_head(&mut s).await;
                let _ = s.write_all(&resp_bytes).await;
            });
            assert!(
                connect(c, "/ws", "h.test", &[], "UA", 0).await.is_err(),
                "expected error for response: {resp:?}"
            );
        }
    }

    #[tokio::test]
    async fn client_fragmented_frames_ping_pong_close_and_protocol_checks() {
        let mut input = Vec::new();
        input.extend(server_frame(false, 0x1, b"hel"));
        input.extend(server_frame(true, 0x9, b"ping!"));
        input.extend(server_frame(false, 0x0, b"lo "));
        input.extend(server_frame(true, 0xA, b"ignored"));
        input.extend(server_frame(true, 0x0, b"world"));
        input.extend(server_frame(true, 0x2, b"!"));
        input.extend(server_frame(true, 0x8, b"\x03\xe8"));

        for seed in 1..15 {
            let mut io = ScriptIo::new(input.clone(), seed);
            io.max_read = 4;
            let mut ws = ClientWs::new(io, Vec::new(), 0);
            let mut data = Vec::new();
            ws.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, b"hello world!");

            // Verify the client's output has a MASKED Pong ("ping!") followed by a MASKED Close (1000).
            let out = &ws.inner.output;
            assert_eq!(out[0], 0x8A);
            assert_eq!(out[1], 0x80 | 5);
            let mut pong = out[6..11].to_vec();
            unmask(&mut pong, out[2..6].try_into().unwrap(), 0);
            assert_eq!(pong, b"ping!");

            let close = &out[11..];
            assert_eq!(close.len(), 8);
            assert_eq!(close[0], 0x88);
            assert_eq!(close[1], 0x80 | 2);
            let mut code_bytes = close[6..8].to_vec();
            unmask(&mut code_bytes, close[2..6].try_into().unwrap(), 0);
            assert_eq!(u16::from_be_bytes([code_bytes[0], code_bytes[1]]), 1000);
        }

        // Masked frame from server must be rejected per RFC 6455 §5.1.
        let masked_from_server = vec![0x82, 0x81, 1, 2, 3, 4, b'x' ^ 1];
        let mut ws = ClientWs::new(ScriptIo::new(masked_from_server, 1), Vec::new(), 0);
        let mut buf = [0u8; 16];
        assert!(ws.read(&mut buf).await.is_err());

        // RSV bit set must be rejected.
        let mut rsv = server_frame(true, 0x2, b"x");
        rsv[0] |= 0x40;
        let mut ws = ClientWs::new(ScriptIo::new(rsv, 2), Vec::new(), 0);
        assert!(ws.read(&mut buf).await.is_err());

        // EOF without Close must return UnexpectedEof.
        let no_close = server_frame(true, 0x2, b"abc");
        let mut ws = ClientWs::new(ScriptIo::new(no_close, 3), Vec::new(), 0);
        let mut got = [0u8; 3];
        ws.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"abc");
        let err = ws.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn client_scripted_partial_io_and_backpressure_matches_server_ws() {
        let mut rng = Rng(0xC11E_0701);
        for round in 0..40u64 {
            // Interleave server Pings while client writes under heavy partial-write backpressure.
            let mut input = Vec::new();
            for i in 0..rng.below(5) {
                input.extend(server_frame(true, 0x9, &[i as u8; 4]));
            }
            let mut io = ScriptIo::new(input, round + 31);
            io.max_write = 1 + rng.below(2048);
            let mut client = ClientWs::new(io, Vec::new(), 0);
            let mut sent = Vec::new();
            for _ in 0..rng.below(6) + 1 {
                let size = rng.below(90_000) + 1;
                let chunk: Vec<u8> = (0..size).map(|_| rng.next() as u8).collect();
                let mut at = 0;
                while at < chunk.len() {
                    at += client.write(&chunk[at..]).await.unwrap();
                    let mut one = [0u8; 1];
                    let read = futures_util::poll!(std::pin::pin!(client.read(&mut one)));
                    assert!(!matches!(read, Poll::Ready(Ok(n)) if n > 0));
                }
                sent.extend(chunk);
            }
            client.flush().await.unwrap();
            client.shutdown().await.unwrap();
            assert_eq!(client.held_capacity(), 0);

            // Feed the raw client wire output into ServerWs to verify RFC 6455 masking & framing.
            let wire = std::mem::take(&mut client.inner.output);
            let mut server = ServerWs::new(ScriptIo::new(wire, round + 99), Bytes::new(), 0);
            let mut got = Vec::new();
            server.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, sent, "round {round}");
        }
    }

    #[tokio::test]
    async fn client_write_vectored_coalesces_and_advances_mask_offset() {
        // 1. Small slices coalesce into a single masked binary frame.
        let (a, mut b) = tokio::io::duplex(64 * 1024);
        let mut client = ClientWs::new(a, Vec::new(), 0);
        assert!(client.is_write_vectored());
        assert_eq!(
            client
                .write_vectored(&[io::IoSlice::new(b""), io::IoSlice::new(b"")])
                .await
                .unwrap(),
            0
        );
        let slices = [
            io::IoSlice::new(b""),
            io::IoSlice::new(b"1"),
            io::IoSlice::new(b"23"),
            io::IoSlice::new(b"456"),
            io::IoSlice::new(b""),
            io::IoSlice::new(b"7890"),
        ];
        let n = client.write_vectored(&slices).await.unwrap();
        assert_eq!(n, 10);
        client.flush().await.unwrap();
        assert_eq!(client.held_capacity(), 0);

        let mut raw = [0u8; 16];
        b.read_exact(&mut raw).await.unwrap();
        assert_eq!(raw[0], 0x82);
        assert_eq!(raw[1], 0x80 | 10);
        let mut payload = raw[6..16].to_vec();
        unmask(&mut payload, raw[2..6].try_into().unwrap(), 0);
        assert_eq!(payload, b"1234567890");

        // 2. 20 odd-sized slices exceeding both 16-slice limit and CLIENT_WRITE_CHUNK.
        let mut io = ScriptIo::new(Vec::new(), 555);
        io.max_write = 1300;
        let mut client = ClientWs::new(io, Vec::new(), 0);
        let mut parts: Vec<Vec<u8>> = Vec::new();
        let mut expected = Vec::new();
        for i in 0..20usize {
            if i % 6 == 1 {
                parts.push(Vec::new());
            } else {
                let len = 4321 + i * 97;
                let chunk: Vec<u8> = (0..len).map(|j| ((i * 53 + j) & 0xff) as u8).collect();
                expected.extend_from_slice(&chunk);
                parts.push(chunk);
            }
        }
        let mut slice_idx = 0usize;
        let mut slice_off = 0usize;
        while slice_idx < parts.len() {
            while slice_idx < parts.len() && slice_off == parts[slice_idx].len() {
                slice_idx += 1;
                slice_off = 0;
            }
            if slice_idx == parts.len() {
                break;
            }
            let mut iovs = Vec::new();
            for (k, p) in parts[slice_idx..].iter().enumerate() {
                let start = if k == 0 { slice_off } else { 0 };
                iovs.push(io::IoSlice::new(&p[start..]));
            }
            let mut wrote = client.write_vectored(&iovs).await.unwrap();
            assert!(wrote > 0);
            while wrote > 0 {
                let avail = parts[slice_idx].len() - slice_off;
                if wrote < avail {
                    slice_off += wrote;
                    wrote = 0;
                } else {
                    wrote -= avail;
                    slice_idx += 1;
                    slice_off = 0;
                }
            }
        }
        client.flush().await.unwrap();
        client.shutdown().await.unwrap();
        assert_eq!(client.held_capacity(), 0);

        let wire = std::mem::take(&mut client.inner.output);
        let mut server = ServerWs::new(ScriptIo::new(wire, 777), Bytes::new(), 0);
        let mut got = Vec::new();
        server.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, expected);
    }

    #[tokio::test(start_paused = true)]
    async fn client_heartbeat_sends_masked_pings() {
        let (a, mut b) = tokio::io::duplex(64 * 1024);
        let mut client = ClientWs::new(a, Vec::new(), 5);
        b.write_all(&server_frame(true, 0x2, b"hi")).await.unwrap();
        let mut buf = [0u8; 2];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hi");

        let reader = tokio::spawn(async move {
            let mut one = [0u8; 1];
            let _ = client.read(&mut one).await;
            client
        });

        for _ in 0..2 {
            let mut ping = [0u8; 6];
            tokio::time::timeout(std::time::Duration::from_secs(30), b.read_exact(&mut ping))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(ping[0], 0x89);
            assert_eq!(ping[1], 0x80); // Masked, 0-byte payload.
        }
        b.write_all(&server_frame(true, 0x8, b"")).await.unwrap();
        let client = reader.await.unwrap();
        assert!(client.eof);
    }

    #[tokio::test]
    async fn client_idle_connection_holds_no_buffers() {
        let (a, mut b) = tokio::io::duplex(256 * 1024);
        let mut client = ClientWs::new(a, Vec::new(), 0);

        // Large payload exercises direct read path, then partial header arrives and parks.
        b.write_all(&server_frame(true, 0x2, &vec![0x5Au8; 100_000]))
            .await
            .unwrap();
        let next = server_frame(true, 0x2, b"tail");
        b.write_all(&next[..1]).await.unwrap();

        let mut got = vec![0u8; 100_000];
        client.read_exact(&mut got).await.unwrap();
        assert!(got.iter().all(|&x| x == 0x5A));

        // Write a frame and flush to ensure wbuf is also returned to WRITE_POOL.
        client.write_all(b"ping-data").await.unwrap();
        client.flush().await.unwrap();

        let mut buf = [0u8; 16];
        let parked = futures_util::poll!(std::pin::pin!(client.read(&mut buf)));
        assert!(parked.is_pending());
        assert_eq!(client.held_capacity(), 0);

        b.write_all(&next[1..]).await.unwrap();
        let n = client.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"tail");
    }
}
