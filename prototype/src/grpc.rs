use std::{
    future::Future,
    io,
    net::IpAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Duration,
};

use anyhow::{Result, ensure};
use bytes::{Buf, Bytes, BytesMut};
use h2::{RecvStream, SendStream};
use http::{HeaderMap, HeaderValue, Method, Request, Response};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::bdp;

/// Receive window of a stream until the estimator finds the path needs more.
const WINDOW: u32 = bdp::H2_BASE_WINDOW;
/// Payload per Hunk: 5 (gRPC header) + 1 (tag) + 3 (len varint) + 32,741 = 32,750 B,
/// so with the two 9 B HTTP/2 DATA headers of a 16 KiB max frame it totals 32 KiB.
/// Fewer, larger messages mean fewer DATA frames and wakeups; Xray takes messages up
/// to 4 MiB.
pub const HUNK_DATA: usize = 32 * 1024 - 27;
/// Data per entry of a `MultiHunk`: 1 (tag) + 2 (len varint) + 16,367 = 16 KiB - 14.
const MULTI_CHUNK: usize = 16 * 1024 - 17;
/// Maximum payload packed into one `MultiHunk` frame: 4 chunks + framing stay under 64 KiB.
const MULTI_HUNK_DATA: usize = 4 * MULTI_CHUNK;
/// h2 queues this much of a stream's DATA beyond what has been written. At 16 KiB a
/// tunnel waited for the connection task after every message.
pub(crate) const SEND_BUFFER: usize = 128 * 1024;
/// Ping-pong slab reservation for `GrpcWrite::outgoing` (`>= 2 * MULTI_HUNK_DATA`
/// + framing), allowing `BytesMut::reserve` to reclaim the slab in-place once the
/// previous chunk has been flushed by `h2`.
const OUTGOING_SLAB: usize = 128 * 1024;
const MAX_MESSAGE: usize = 1024 * 1024;
const IDLE: Duration = Duration::from_secs(120);
const DEFAULT_HEALTH_CHECK_TIMEOUT_SECS: u64 = 20;
const MIN_INITIAL_WINDOW: u32 = 65_535;
const MAX_HTTP2_WINDOW: u32 = i32::MAX as u32;
/// Tunnels one connection may hold at once; the limit is per connection so that one
/// peer (or scanner) cannot starve the others.
const STREAM_SLOTS: usize = 1024;

/// Formats a host/authority string for HTTP/2 URI construction (bracketing bare IPv6 literals).
pub fn format_authority(authority: &str) -> String {
    if authority.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{authority}]")
    } else {
        authority.to_owned()
    }
}

enum ExpectedAuthority {
    Any,
    Invalid,
    Match(http::uri::Authority),
}

impl ExpectedAuthority {
    fn parse(expected: &str) -> Self {
        if expected.is_empty() {
            Self::Any
        } else {
            match format_authority(expected).parse::<http::uri::Authority>() {
                Ok(authority) => Self::Match(authority),
                Err(_) => Self::Invalid,
            }
        }
    }

    fn matches(&self, request: &Request<RecvStream>) -> bool {
        let want = match self {
            Self::Any => return true,
            Self::Invalid => return false,
            Self::Match(authority) => authority,
        };
        let host_matches = |got: &http::uri::Authority| {
            got.host().eq_ignore_ascii_case(want.host())
                && want
                    .port_u16()
                    .is_none_or(|port| got.port_u16() == Some(port))
        };
        if let Some(got) = request.uri().authority() {
            return host_matches(got);
        }
        request
            .headers()
            .get(http::header::HOST)
            .and_then(|value| value.to_str().ok())
            .and_then(|host| host.parse::<http::uri::Authority>().ok())
            .is_some_and(|got| host_matches(&got))
    }
}

/// grpc-go accepts `application/grpc` followed by nothing, `+subtype` or `;params`.
fn is_grpc_content_type(value: &str) -> bool {
    value
        .strip_prefix("application/grpc")
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('+') || rest.starts_with(';'))
}

/// The two method paths of a service name, as Xray derives them.
pub fn paths(service_name: &str) -> (String, String) {
    // Go's url.PathEscape.
    let escape = |text: &str| {
        let mut out = String::new();
        for byte in text.bytes() {
            if byte.is_ascii_alphanumeric() || b"-_.~$&+=:@".contains(&byte) {
                out.push(char::from(byte));
            } else {
                out.push_str(&format!("%{byte:02X}"));
            }
        }
        out
    };
    let Some(custom) = service_name.strip_prefix('/') else {
        let service = escape(service_name);
        return (format!("/{service}/Tun"), format!("/{service}/TunMulti"));
    };
    // "/a/b/Name|Multi" names the whole path.
    let (service, methods) = custom.rsplit_once('/').unwrap_or(("", custom));
    let service = service.split('/').map(escape).collect::<Vec<_>>().join("/");
    let mut methods = methods.split('|');
    let single = methods.next().unwrap_or_default();
    let multi = methods.next().unwrap_or(single);
    (
        format!("/{service}/{}", escape(single)),
        format!("/{service}/{}", escape(multi)),
    )
}

#[derive(Clone, Debug, Default, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    #[serde(default)]
    pub service_name: String,
    #[serde(default, rename = "multiMode")]
    pub multi_mode: bool,
    #[serde(default, rename = "authority")]
    pub authority: String,
    #[serde(default, rename = "idle_timeout", alias = "idleTimeout")]
    pub idle_timeout: i32,
    #[serde(default, rename = "health_check_timeout", alias = "healthCheckTimeout")]
    pub health_check_timeout: i32,
    #[serde(
        default,
        rename = "permit_without_stream",
        alias = "permitWithoutStream"
    )]
    pub permit_without_stream: bool,
    #[serde(default, rename = "initial_windows_size", alias = "initialWindowsSize")]
    pub initial_windows_size: i32,
    #[serde(default, rename = "user_agent", alias = "userAgent")]
    pub user_agent: String,
}

impl Settings {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.service_name.len() <= 128,
            "gRPC serviceName is too long"
        );
        if !self.authority.is_empty() {
            ensure!(
                format_authority(&self.authority)
                    .parse::<http::uri::Authority>()
                    .is_ok(),
                "invalid gRPC authority"
            );
        }
        if !self.user_agent.is_empty() {
            ensure!(
                HeaderValue::from_str(&self.user_agent).is_ok(),
                "invalid gRPC user_agent"
            );
        }
        Ok(())
    }

    /// Server-side keepalive parameters (`idle_timeout` / `health_check_timeout`).
    /// Matches grpc-go server keepalive: probes idle connections even with zero active streams.
    pub fn server_keepalive(&self) -> Option<bdp::Keepalive> {
        (self.idle_timeout > 0).then(|| bdp::Keepalive {
            idle: Duration::from_secs(self.idle_timeout as u64),
            timeout: Duration::from_secs(if self.health_check_timeout > 0 {
                self.health_check_timeout as u64
            } else {
                DEFAULT_HEALTH_CHECK_TIMEOUT_SECS
            }),
            permit_without_stream: true,
        })
    }

    /// Client-side keepalive parameters (`idle_timeout` / `health_check_timeout` /
    /// `permit_without_stream`).
    pub fn client_keepalive(&self) -> Option<bdp::Keepalive> {
        (self.idle_timeout > 0).then(|| bdp::Keepalive {
            idle: Duration::from_secs(self.idle_timeout as u64),
            timeout: Duration::from_secs(if self.health_check_timeout > 0 {
                self.health_check_timeout as u64
            } else {
                DEFAULT_HEALTH_CHECK_TIMEOUT_SECS
            }),
            permit_without_stream: self.permit_without_stream,
        })
    }

    /// Explicit HTTP/2 initial receive window size when configured (> 0).
    pub fn initial_window_size(&self) -> Option<u32> {
        (self.initial_windows_size > 0)
            .then(|| (self.initial_windows_size as u32).clamp(MIN_INITIAL_WINDOW, MAX_HTTP2_WINDOW))
    }
}

#[cfg(test)]
pub fn server_builder() -> h2::server::Builder {
    server_builder_with_window(WINDOW)
}

fn server_builder_with_window(window: u32) -> h2::server::Builder {
    // No stream limit, as in grpc-go: a client holds one connection for every flow.
    // The windows start here and follow the bandwidth-delay product (see `bdp`).
    let mut builder = h2::server::Builder::new();
    builder
        .initial_window_size(window)
        // Wider than one stream, so a stalled flow cannot starve the others.
        .initial_connection_window_size(crate::transport::H2_CONNECTION_WINDOW.max(window))
        .max_frame_size(64 * 1024)
        .max_send_buffer_size(SEND_BUFFER)
        .max_header_list_size(16 * 1024);
    builder
}

pub async fn serve<F, R>(
    stream: Box<dyn crate::backend::Tunnel>,
    settings: &Settings,
    trusted: &[String],
    handle: F,
) -> Result<()>
where
    F: Fn(Stream, Option<IpAddr>) -> R,
    R: Future<Output = Result<()>> + Send + 'static,
{
    serve_with_keepalive(
        stream,
        settings,
        trusted,
        settings.server_keepalive(),
        handle,
    )
    .await
}

async fn serve_with_keepalive<F, R>(
    stream: Box<dyn crate::backend::Tunnel>,
    settings: &Settings,
    trusted: &[String],
    keepalive: Option<bdp::Keepalive>,
    handle: F,
) -> Result<()>
where
    F: Fn(Stream, Option<IpAddr>) -> R,
    R: Future<Output = Result<()>> + Send + 'static,
{
    let initial_window = settings.initial_window_size();
    let base_window = initial_window.unwrap_or(WINDOW);
    let adaptive = initial_window.is_none();
    let mut connection = timeout(
        crate::CONNECT_TIMEOUT,
        server_builder_with_window(base_window).handshake(stream),
    )
    .await??;
    let mut tunnels = JoinSet::new();
    let slots = Arc::new(Semaphore::new(STREAM_SLOTS));
    let received = Arc::new(bdp::Received::default());
    // Streams take up a new window as they read (`bdp::StreamWindow`); the receiver
    // only keeps the estimator running.
    let (grown, _window) = watch::channel(base_window);
    // Aborted with the connection: it is dropped when this function returns.
    let mut estimator = JoinSet::new();
    if let Some(ping_pong) = connection.ping_pong() {
        estimator.spawn(bdp::run(
            ping_pong,
            received.clone(),
            base_window,
            bdp::STREAM_WINDOW_LIMIT,
            grown,
            keepalive,
            adaptive,
        ));
    }
    let (single, multi) = paths(&settings.service_name);
    let expected_authority = ExpectedAuthority::parse(&settings.authority);
    let idle_close = keepalive.map_or(IDLE, |ka| IDLE.max(ka.idle.saturating_add(ka.timeout)));
    loop {
        let request = tokio::select! {
            request = connection.accept() => request,
            _ = estimator.join_next(), if !estimator.is_empty() => {
                if keepalive.is_some() {
                    return Ok(());
                }
                continue;
            }
            _ = tunnels.join_next(), if !tunnels.is_empty() => continue,
            _ = tokio::time::sleep(idle_close), if tunnels.is_empty() => return Ok(()),
        };
        let Some(request) = request else {
            return Ok(());
        };
        let (request, mut response): (Request<RecvStream>, _) = request?;
        let valid_type = request
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .is_some_and(is_grpc_content_type);
        if request.method() != Method::POST || !valid_type {
            let _ = response.send_response(Response::builder().status(415).body(())?, true);
            continue;
        }
        let path = request.uri().path();
        if (path != single && path != multi) || !expected_authority.matches(&request) {
            let _ = response.send_response(
                Response::builder()
                    .header("content-type", "application/grpc")
                    .header("grpc-status", "12")
                    .body(())?,
                true,
            );
            continue;
        }
        let stream_multi = settings.multi_mode && path == multi;
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            let _ = response.send_response(
                Response::builder()
                    .header("content-type", "application/grpc")
                    .header("grpc-status", "8")
                    .body(())?,
                true,
            );
            continue;
        };
        let Ok(send) = response.send_response(
            Response::builder()
                .header("content-type", "application/grpc")
                .body(())?,
            false,
        ) else {
            continue;
        };
        let forwarded = crate::ws::forwarded_client_ip(request.headers(), trusted);
        let tunnel = Stream::server(request.into_body(), send, received.clone(), stream_multi);
        let run = handle(tunnel, forwarded);
        // `map` holds one copy of `run`; an async block holding the slot kept two
        // (the captured future and the one being awaited), doubling the task.
        tunnels.spawn(futures_util::FutureExt::map(run, move |_| drop(slot)));
    }
}

enum RecvSource {
    Response(h2::client::ResponseFuture),
    Body(RecvStream),
    Done,
}

enum DecodeState {
    FrameHead {
        buf: [u8; 5],
        pos: usize,
    },
    FieldTag {
        msg_left: usize,
        varint: u64,
        shift: u32,
    },
    FieldLen {
        msg_left: usize,
        field_num: u64,
        varint: u64,
        shift: u32,
    },
    SkipVarint {
        msg_left: usize,
    },
    SkipBytes {
        left: usize,
        msg_left: usize,
    },
    Payload {
        left: usize,
        msg_left: usize,
    },
}

/// Read half of a [`Stream`], operating independently from [`GrpcWrite`].
pub struct GrpcRead {
    recv: RecvSource,
    pending_read: Bytes,
    decode: DecodeState,
    arrived: Arc<bdp::Received>,
    window: bdp::StreamWindow,
    /// An error met while filling a read that already had data; the next read gets it.
    error: Option<io::Error>,
    _stream_guard: Arc<bdp::StreamGuard>,
}

/// Write half of a [`Stream`], operating independently from [`GrpcRead`].
pub struct GrpcWrite {
    send: SendStream<Bytes>,
    pending_write: Bytes,
    outgoing: BytesMut,
    is_server: bool,
    multi_mode: bool,
    shutdown_sent: bool,
    _stream_guard: Arc<bdp::StreamGuard>,
}

/// Direct `AsyncRead + AsyncWrite` wrapper over an HTTP/2 gRPC `Tun`/`TunMulti` stream
/// without an intermediate `DuplexStream` pipe.
pub struct Stream {
    read: GrpcRead,
    write: GrpcWrite,
}

impl Stream {
    pub fn server(
        mut recv: RecvStream,
        send: SendStream<Bytes>,
        arrived: Arc<bdp::Received>,
        multi_mode: bool,
    ) -> Self {
        let guard = arrived.track_stream();
        let window = bdp::StreamWindow::open(recv.flow_control(), &arrived);
        Self {
            read: GrpcRead {
                recv: RecvSource::Body(recv),
                pending_read: Bytes::new(),
                decode: DecodeState::FrameHead {
                    buf: [0; 5],
                    pos: 0,
                },
                arrived,
                window,
                error: None,
                _stream_guard: guard.clone(),
            },
            write: GrpcWrite {
                send,
                pending_write: Bytes::new(),
                outgoing: BytesMut::new(),
                is_server: true,
                multi_mode,
                shutdown_sent: false,
                _stream_guard: guard,
            },
        }
    }

    pub fn client(
        response: h2::client::ResponseFuture,
        send: SendStream<Bytes>,
        arrived: Arc<bdp::Received>,
        multi_mode: bool,
    ) -> Self {
        let guard = arrived.track_stream();
        Self {
            read: GrpcRead {
                recv: RecvSource::Response(response),
                pending_read: Bytes::new(),
                decode: DecodeState::FrameHead {
                    buf: [0; 5],
                    pos: 0,
                },
                arrived,
                window: bdp::StreamWindow::default(),
                error: None,
                _stream_guard: guard.clone(),
            },
            write: GrpcWrite {
                send,
                pending_write: Bytes::new(),
                outgoing: BytesMut::new(),
                is_server: false,
                multi_mode,
                shutdown_sent: false,
                _stream_guard: guard,
            },
        }
    }

    pub fn into_split(self) -> (GrpcRead, GrpcWrite) {
        (self.read, self.write)
    }
}

impl GrpcRead {
    fn poll_next_chunk(
        &mut self,
        cx: &mut Context<'_>,
        pending_release: &mut usize,
    ) -> Poll<io::Result<bool>> {
        loop {
            match &mut self.recv {
                RecvSource::Response(fut) => {
                    let response = ready!(Pin::new(fut).poll(cx)).map_err(io::Error::other)?;
                    if response.status() != http::StatusCode::OK {
                        self.recv = RecvSource::Done;
                        return Poll::Ready(Err(io::Error::other(format!(
                            "gRPC call refused: {}",
                            response.status()
                        ))));
                    }
                    if let Some(status) = response
                        .headers()
                        .get("grpc-status")
                        .and_then(|value| value.to_str().ok())
                        && status != "0"
                    {
                        self.recv = RecvSource::Done;
                        return Poll::Ready(Err(io::Error::other(format!(
                            "gRPC call failed with status {status}"
                        ))));
                    }
                    let mut body = response.into_body();
                    self.window = bdp::StreamWindow::open(body.flow_control(), &self.arrived);
                    self.recv = RecvSource::Body(body);
                }
                RecvSource::Body(stream) => match ready!(stream.poll_data(cx)) {
                    Some(Ok(chunk)) => {
                        if chunk.is_empty() {
                            continue;
                        }
                        self.arrived.add(chunk.len());
                        self.pending_read = chunk;
                        return Poll::Ready(Ok(true));
                    }
                    Some(Err(err)) => {
                        let bytes = std::mem::take(pending_release);
                        if bytes != 0 {
                            let _ = self.window.release(
                                stream.flow_control(),
                                bytes,
                                self.arrived.window(),
                            );
                        }
                        self.recv = RecvSource::Done;
                        return Poll::Ready(Err(io::Error::other(err)));
                    }
                    None => {
                        let bytes = std::mem::take(pending_release);
                        let release = if bytes != 0 {
                            self.window
                                .release(stream.flow_control(), bytes, self.arrived.window())
                                .map_err(io::Error::other)
                        } else {
                            Ok(())
                        };
                        self.recv = RecvSource::Done;
                        release?;
                        return Poll::Ready(Ok(false));
                    }
                },
                RecvSource::Done => return Poll::Ready(Ok(false)),
            }
        }
    }

    fn release_read_capacity(&mut self, bytes: usize) -> io::Result<()> {
        if bytes != 0
            && let RecvSource::Body(stream) = &mut self.recv
        {
            self.window
                .release(stream.flow_control(), bytes, self.arrived.window())
                .map_err(io::Error::other)?;
        }
        Ok(())
    }
}

#[inline]
fn ensure_outgoing_slab(outgoing: &mut BytesMut, needed: usize) {
    if outgoing.capacity() < needed {
        outgoing.reserve(OUTGOING_SLAB.max(needed));
    }
}

/// Fast path for 1..=3 byte protobuf length varints (covers all valid message
/// payloads up to `MAX_MESSAGE = 1 MiB < 2^21`). Returns `(value, bytes_consumed)`.
#[inline(always)]
fn decode_varint_3(s: &[u8; 3]) -> Option<(usize, usize)> {
    let b0 = s[0];
    if b0 < 0x80 {
        return Some((usize::from(b0), 1));
    }
    let b1 = s[1];
    if b1 < 0x80 {
        return Some((usize::from(b0 & 0x7f) | (usize::from(b1) << 7), 2));
    }
    let b2 = s[2];
    if b2 < 0x80 {
        return Some((
            usize::from(b0 & 0x7f) | (usize::from(b1 & 0x7f) << 7) | (usize::from(b2) << 14),
            3,
        ));
    }
    None
}

impl GrpcWrite {
    fn poll_acquire_capacity(
        &mut self,
        cx: &mut Context<'_>,
        probe_len: usize,
    ) -> Poll<io::Result<usize>> {
        let mut cap = self.send.capacity();
        if cap < probe_len {
            self.send.reserve_capacity(probe_len);
            cap = self.send.capacity();
        }
        if cap != 0 {
            return Poll::Ready(Ok(cap));
        }
        match self.send.poll_capacity(cx) {
            Poll::Ready(Some(Ok(n))) => Poll::Ready(Ok(n)),
            Poll::Ready(Some(Err(err))) => Poll::Ready(Err(io::Error::other(err))),
            Poll::Ready(None) => Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe))),
            Poll::Pending => {
                if self.outgoing.capacity() != 0 {
                    self.outgoing = BytesMut::new();
                }
                Poll::Pending
            }
        }
    }

    fn send_outgoing(&mut self, cap: usize) -> io::Result<()> {
        let mut frame = self.outgoing.split().freeze();
        if cap >= frame.len() {
            self.send
                .send_data(frame, false)
                .map_err(io::Error::other)?;
        } else {
            if cap != 0 {
                let first = frame.split_to(cap);
                self.send
                    .send_data(first, false)
                    .map_err(io::Error::other)?;
            }
            self.pending_write = frame;
        }
        Ok(())
    }

    fn poll_flush_pending_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.pending_write.is_empty() {
            let mut cap = self.send.capacity();
            if cap < self.pending_write.len() {
                self.send.reserve_capacity(self.pending_write.len());
                cap = self.send.capacity();
            }
            if cap == 0 {
                cap = match self.send.poll_capacity(cx) {
                    Poll::Ready(Some(Ok(n))) => n,
                    Poll::Ready(Some(Err(err))) => return Poll::Ready(Err(io::Error::other(err))),
                    Poll::Ready(None) => {
                        return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
                    }
                    Poll::Pending => {
                        if self.outgoing.capacity() != 0 {
                            self.outgoing = BytesMut::new();
                        }
                        return Poll::Pending;
                    }
                };
            }
            if cap != 0 {
                let chunk = self
                    .pending_write
                    .split_to(cap.min(self.pending_write.len()));
                self.send
                    .send_data(chunk, false)
                    .map_err(io::Error::other)?;
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for GrpcRead {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some(error) = self.error.take() {
            return Poll::Ready(Err(error));
        }
        let initial_filled = dst.filled().len();
        let mut total_consumed = 0usize;
        let outcome = loop {
            if self.pending_read.is_empty() {
                if dst.filled().len() > initial_filled {
                    // Keep filling from DATA frames that have already arrived, so the
                    // target gets one large write instead of one per frame. An error
                    // waits for the next read.
                    match self.poll_next_chunk(cx, &mut total_consumed) {
                        Poll::Ready(Ok(true)) => {}
                        Poll::Ready(Ok(false)) | Poll::Pending => break Poll::Ready(Ok(())),
                        Poll::Ready(Err(error)) => {
                            self.error = Some(error);
                            break Poll::Ready(Ok(()));
                        }
                    }
                }
                let more = if !self.pending_read.is_empty() {
                    true
                } else {
                    match self.poll_next_chunk(cx, &mut total_consumed) {
                        Poll::Ready(Ok(more)) => more,
                        Poll::Ready(Err(error)) => break Poll::Ready(Err(error)),
                        Poll::Pending => break Poll::Pending,
                    }
                };
                if !more {
                    break if matches!(self.decode, DecodeState::FrameHead { pos: 0, .. }) {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof)))
                    };
                }
            }

            let this = &mut *self;
            let res: io::Result<bool> = (|| {
                let pending_read = &mut this.pending_read;
                let decode = &mut this.decode;
                while !pending_read.is_empty() {
                    match decode {
                        DecodeState::FrameHead { buf, pos } => {
                            // Contiguous fast path: decode the 5-byte gRPC prefix +
                            // field-1 tag (0x0a) + 1..=3 byte length varint directly
                            // without per-byte state-machine transitions.
                            if *pos == 0 && pending_read.len() >= 9 {
                                let s: &[u8; 9] = pending_read[..9].try_into().unwrap();
                                if s[0] == 0 && s[5] == 0x0a {
                                    let msg_len =
                                        u32::from_be_bytes([s[1], s[2], s[3], s[4]]) as usize;
                                    if (2..=MAX_MESSAGE).contains(&msg_len)
                                        && let Some((payload_len, varint_len)) =
                                            decode_varint_3(&[s[6], s[7], s[8]])
                                        && let Some(msg_left) = msg_len.checked_sub(1 + varint_len)
                                        && payload_len > 0
                                        && payload_len <= msg_left
                                    {
                                        let consumed = 6 + varint_len;
                                        pending_read.advance(consumed);
                                        total_consumed += consumed;
                                        let take = dst
                                            .remaining()
                                            .min(payload_len)
                                            .min(pending_read.len());
                                        if take > 0 {
                                            dst.put_slice(&pending_read[..take]);
                                            pending_read.advance(take);
                                            total_consumed += take;
                                        }
                                        let left = payload_len - take;
                                        let msg_left = msg_left - take;
                                        if left > 0 {
                                            *decode = DecodeState::Payload { left, msg_left };
                                        } else if msg_left > 0 {
                                            *decode = DecodeState::FieldTag {
                                                msg_left,
                                                varint: 0,
                                                shift: 0,
                                            };
                                        }
                                        if dst.remaining() == 0 {
                                            return Ok(true);
                                        }
                                        continue;
                                    }
                                }
                            }
                            let need = 5 - *pos;
                            let take = need.min(pending_read.len());
                            buf[*pos..*pos + take].copy_from_slice(&pending_read[..take]);
                            pending_read.advance(take);
                            total_consumed += take;
                            *pos += take;
                            if *pos == 5 {
                                if buf[0] != 0 {
                                    return Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "compressed gRPC frame",
                                    ));
                                }
                                let size =
                                    u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
                                if size > MAX_MESSAGE {
                                    return Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "oversized gRPC frame",
                                    ));
                                }
                                *decode = if size == 0 {
                                    DecodeState::FrameHead {
                                        buf: [0; 5],
                                        pos: 0,
                                    }
                                } else {
                                    DecodeState::FieldTag {
                                        msg_left: size,
                                        varint: 0,
                                        shift: 0,
                                    }
                                };
                            }
                        }
                        DecodeState::FieldTag {
                            msg_left,
                            varint,
                            shift,
                        } => {
                            if *msg_left == 0 {
                                *decode = DecodeState::FrameHead {
                                    buf: [0; 5],
                                    pos: 0,
                                };
                                continue;
                            }
                            // Contiguous fast path for subsequent repeated field-1
                            // entries inside a `MultiHunk` frame.
                            if *shift == 0 && *msg_left >= 2 && pending_read.len() >= 4 {
                                let s: &[u8; 4] = pending_read[..4].try_into().unwrap();
                                if s[0] == 0x0a
                                    && let Some((payload_len, varint_len)) =
                                        decode_varint_3(&[s[1], s[2], s[3]])
                                    && let Some(new_msg_left) =
                                        (*msg_left).checked_sub(1 + varint_len)
                                    && payload_len > 0
                                    && payload_len <= new_msg_left
                                {
                                    let consumed = 1 + varint_len;
                                    pending_read.advance(consumed);
                                    total_consumed += consumed;
                                    let take =
                                        dst.remaining().min(payload_len).min(pending_read.len());
                                    if take > 0 {
                                        dst.put_slice(&pending_read[..take]);
                                        pending_read.advance(take);
                                        total_consumed += take;
                                    }
                                    let left = payload_len - take;
                                    let rem_msg = new_msg_left - take;
                                    if left > 0 {
                                        *decode = DecodeState::Payload {
                                            left,
                                            msg_left: rem_msg,
                                        };
                                    } else if rem_msg == 0 {
                                        *decode = DecodeState::FrameHead {
                                            buf: [0; 5],
                                            pos: 0,
                                        };
                                    } else {
                                        *msg_left = rem_msg;
                                    }
                                    if dst.remaining() == 0 {
                                        return Ok(true);
                                    }
                                    continue;
                                }
                            }
                            let b = pending_read[0];
                            pending_read.advance(1);
                            total_consumed += 1;
                            *msg_left -= 1;
                            *varint |= u64::from(b & 0x7f) << *shift;
                            if (b & 0x80) == 0 {
                                let wire_type = (*varint & 7) as u8;
                                let field_num = *varint >> 3;
                                let left = *msg_left;
                                match wire_type {
                                    0 => *decode = DecodeState::SkipVarint { msg_left: left },
                                    1 => {
                                        if left < 8 {
                                            return Err(io::Error::from(
                                                io::ErrorKind::UnexpectedEof,
                                            ));
                                        }
                                        *decode = DecodeState::SkipBytes {
                                            left: 8,
                                            msg_left: left,
                                        };
                                    }
                                    2 => {
                                        *decode = DecodeState::FieldLen {
                                            msg_left: left,
                                            field_num,
                                            varint: 0,
                                            shift: 0,
                                        };
                                    }
                                    5 => {
                                        if left < 4 {
                                            return Err(io::Error::from(
                                                io::ErrorKind::UnexpectedEof,
                                            ));
                                        }
                                        *decode = DecodeState::SkipBytes {
                                            left: 4,
                                            msg_left: left,
                                        };
                                    }
                                    _ => {
                                        return Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            "invalid protobuf wire type",
                                        ));
                                    }
                                }
                            } else {
                                *shift += 7;
                                if *shift >= 64 {
                                    return Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "protobuf varint overflow",
                                    ));
                                }
                            }
                        }
                        DecodeState::FieldLen {
                            msg_left,
                            field_num,
                            varint,
                            shift,
                        } => {
                            if *msg_left == 0 {
                                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                            }
                            let b = pending_read[0];
                            pending_read.advance(1);
                            total_consumed += 1;
                            *msg_left -= 1;
                            *varint |= u64::from(b & 0x7f) << *shift;
                            if (b & 0x80) == 0 {
                                let len = usize::try_from(*varint).map_err(|_| {
                                    io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "protobuf length overflow",
                                    )
                                })?;
                                let left = *msg_left;
                                if len > left {
                                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                                }
                                if len == 0 {
                                    *decode = if left == 0 {
                                        DecodeState::FrameHead {
                                            buf: [0; 5],
                                            pos: 0,
                                        }
                                    } else {
                                        DecodeState::FieldTag {
                                            msg_left: left,
                                            varint: 0,
                                            shift: 0,
                                        }
                                    };
                                } else if *field_num == 1 {
                                    *decode = DecodeState::Payload {
                                        left: len,
                                        msg_left: left,
                                    };
                                } else {
                                    *decode = DecodeState::SkipBytes {
                                        left: len,
                                        msg_left: left,
                                    };
                                }
                            } else {
                                *shift += 7;
                                if *shift >= 64 {
                                    return Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "protobuf varint overflow",
                                    ));
                                }
                            }
                        }
                        DecodeState::SkipVarint { msg_left } => {
                            if *msg_left == 0 {
                                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                            }
                            let b = pending_read[0];
                            pending_read.advance(1);
                            total_consumed += 1;
                            *msg_left -= 1;
                            if (b & 0x80) == 0 {
                                let left = *msg_left;
                                *decode = if left == 0 {
                                    DecodeState::FrameHead {
                                        buf: [0; 5],
                                        pos: 0,
                                    }
                                } else {
                                    DecodeState::FieldTag {
                                        msg_left: left,
                                        varint: 0,
                                        shift: 0,
                                    }
                                };
                            }
                        }
                        DecodeState::SkipBytes { left, msg_left } => {
                            let take = (*left).min(pending_read.len());
                            pending_read.advance(take);
                            total_consumed += take;
                            *left -= take;
                            *msg_left -= take;
                            if *left == 0 {
                                let msg_left = *msg_left;
                                *decode = if msg_left == 0 {
                                    DecodeState::FrameHead {
                                        buf: [0; 5],
                                        pos: 0,
                                    }
                                } else {
                                    DecodeState::FieldTag {
                                        msg_left,
                                        varint: 0,
                                        shift: 0,
                                    }
                                };
                            }
                        }
                        DecodeState::Payload { left, msg_left } => {
                            if dst.remaining() == 0 {
                                return Ok(true);
                            }
                            let take = dst.remaining().min(*left).min(pending_read.len());
                            dst.put_slice(&pending_read[..take]);
                            pending_read.advance(take);
                            total_consumed += take;
                            *left -= take;
                            *msg_left -= take;
                            if *left == 0 {
                                let msg_left = *msg_left;
                                *decode = if msg_left == 0 {
                                    DecodeState::FrameHead {
                                        buf: [0; 5],
                                        pos: 0,
                                    }
                                } else {
                                    DecodeState::FieldTag {
                                        msg_left,
                                        varint: 0,
                                        shift: 0,
                                    }
                                };
                            }
                        }
                    }
                }
                Ok(false)
            })();
            match res {
                Ok(stop) => {
                    if stop || dst.remaining() == 0 {
                        break Poll::Ready(Ok(()));
                    }
                }
                Err(error) => break Poll::Ready(Err(error)),
            }
        };
        if let Err(err) = self.release_read_capacity(total_consumed) {
            return Poll::Ready(Err(err));
        }
        outcome
    }
}

impl AsyncWrite for GrpcWrite {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        src: &[u8],
    ) -> Poll<io::Result<usize>> {
        if src.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.poll_flush_pending_send(cx))?;
        if self.multi_mode && src.len() > MULTI_CHUNK {
            let max_payload = src.len().min(MULTI_HUNK_DATA);
            let chunk_count = max_payload.div_ceil(MULTI_CHUNK);
            let overhead = 5 + chunk_count * 3;
            let cap = ready!(self.poll_acquire_capacity(cx, overhead + max_payload))?;
            let payload_len = if cap >= 64 {
                max_payload.min(cap - overhead).max(1)
            } else {
                max_payload.min(MULTI_CHUNK)
            };
            self.outgoing.clear();
            let mut chunks = [&[][..]; 4];
            let mut count = 0;
            for chunk in src[..payload_len].chunks(MULTI_CHUNK) {
                chunks[count] = chunk;
                count += 1;
            }
            ensure_outgoing_slab(&mut self.outgoing, 5 + payload_len + count * 3);
            put_multi_hunk(&mut self.outgoing, &chunks[..count]);
            self.send_outgoing(cap)?;
            return Poll::Ready(Ok(payload_len));
        }
        let max_payload = src.len().min(HUNK_DATA);
        let probe_len = 5 + 1 + prost::length_delimiter_len(max_payload) + max_payload;
        let cap = ready!(self.poll_acquire_capacity(cx, probe_len))?;
        // 5 (gRPC header) + 1 (tag) + up to 3 (length varint).
        let payload_len = if cap >= 64 {
            max_payload.min(cap - 9).max(1)
        } else {
            max_payload
        };
        self.outgoing.clear();
        ensure_outgoing_slab(&mut self.outgoing, 9 + payload_len);
        put_hunk(&mut self.outgoing, &src[..payload_len]);
        self.send_outgoing(cap)?;
        Poll::Ready(Ok(payload_len))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if !self.multi_mode {
            let mut max_payload = 0usize;
            for buf in bufs {
                max_payload = max_payload.saturating_add(buf.len()).min(HUNK_DATA);
                if max_payload == HUNK_DATA {
                    break;
                }
            }
            if max_payload == 0 {
                return Poll::Ready(Ok(0));
            }
            ready!(self.poll_flush_pending_send(cx))?;
            let probe_len = 5 + 1 + prost::length_delimiter_len(max_payload) + max_payload;
            let cap = ready!(self.poll_acquire_capacity(cx, probe_len))?;
            // 5 (gRPC header) + 1 (tag) + up to 3 (length varint).
            let payload_len = if cap >= 64 {
                max_payload.min(cap - 9).max(1)
            } else {
                max_payload
            };
            self.outgoing.clear();
            ensure_outgoing_slab(&mut self.outgoing, 9 + payload_len);
            put_hunk_vectored(&mut self.outgoing, bufs, payload_len);
            self.send_outgoing(cap)?;
            return Poll::Ready(Ok(payload_len));
        }
        let mut total = 0usize;
        let mut est_chunks = 0usize;
        for buf in bufs {
            if buf.is_empty() {
                continue;
            }
            let remaining = MULTI_HUNK_DATA.saturating_sub(total);
            if remaining == 0 {
                break;
            }
            let take = buf.len().min(remaining);
            total += take;
            est_chunks += take.div_ceil(MULTI_CHUNK);
        }
        if total == 0 {
            return Poll::Ready(Ok(0));
        }
        ready!(self.poll_flush_pending_send(cx))?;
        let probe_len = (5 + total + est_chunks * 3).min(MAX_MESSAGE);
        let cap = ready!(self.poll_acquire_capacity(cx, probe_len))?;
        let frame_cap = if cap >= 64 {
            cap.min(MAX_MESSAGE)
        } else {
            5 + 3 + MULTI_CHUNK
        };
        let mut frame_bytes = 5usize;
        let mut payload_written = 0usize;
        // At most MULTI_HUNK_DATA / MULTI_CHUNK entries, plus one cut short by
        // each of up to as many slices; a slice cut by `frame_cap` ends the loop.
        let mut chunks: [&[u8]; 8] = [&[]; 8];
        let mut count = 0;
        'outer: for buf in bufs {
            let mut slice: &[u8] = buf;
            while !slice.is_empty() && payload_written < MULTI_HUNK_DATA {
                let remaining_payload = MULTI_HUNK_DATA - payload_written;
                let mut take = slice.len().min(MULTI_CHUNK).min(remaining_payload);
                let field_overhead = 1 + prost::length_delimiter_len(take);
                if count != 0 && frame_bytes + field_overhead + take > frame_cap {
                    if frame_cap <= frame_bytes + 3 {
                        break 'outer;
                    }
                    take = take.min(frame_cap - frame_bytes - 3);
                    if take == 0 {
                        break 'outer;
                    }
                }
                let actual_overhead = 1 + prost::length_delimiter_len(take);
                if count == chunks.len() {
                    break 'outer;
                }
                chunks[count] = &slice[..take];
                count += 1;
                frame_bytes += actual_overhead + take;
                payload_written += take;
                slice = &slice[take..];
                if frame_bytes >= frame_cap {
                    break 'outer;
                }
            }
        }
        self.outgoing.clear();
        ensure_outgoing_slab(&mut self.outgoing, frame_bytes);
        put_multi_hunk(&mut self.outgoing, &chunks[..count]);
        self.send_outgoing(cap)?;
        Poll::Ready(Ok(payload_written))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush_pending_send(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_flush_pending_send(cx))?;
        if !self.shutdown_sent {
            self.shutdown_sent = true;
            if self.is_server {
                let mut trailers = HeaderMap::new();
                trailers.insert("grpc-status", HeaderValue::from_static("0"));
                let _ = self.send.send_trailers(trailers);
            } else {
                let _ = self.send.send_data(Bytes::new(), true);
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.read).poll_read(cx, dst)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        src: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.write).poll_write(cx, src)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.write).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.write.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.write).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.write).poll_shutdown(cx)
    }
}

/// gRPC prefix and `Hunk { data = 1 }`, written into a reused buffer. A single
/// repeated bytes field is wire-identical, so this also serves TunMulti.
pub(crate) fn put_hunk(frame: &mut BytesMut, data: &[u8]) {
    let length = 1 + prost::length_delimiter_len(data.len()) + data.len();
    let len_be = (length as u32).to_be_bytes();
    frame.reserve(5 + length);
    frame.extend_from_slice(&[0, len_be[0], len_be[1], len_be[2], len_be[3], 0x0a]);
    // The reservation above leaves room, so encoding cannot fail.
    let _ = prost::encode_length_delimiter(data.len(), frame);
    frame.extend_from_slice(data);
}

/// gRPC prefix and `Hunk { data = 1 }`, coalescing `payload_len` bytes across `bufs`
/// into a single field-1 bytes entry.
fn put_hunk_vectored(frame: &mut BytesMut, bufs: &[io::IoSlice<'_>], payload_len: usize) {
    let length = 1 + prost::length_delimiter_len(payload_len) + payload_len;
    let len_be = (length as u32).to_be_bytes();
    frame.reserve(5 + length);
    frame.extend_from_slice(&[0, len_be[0], len_be[1], len_be[2], len_be[3], 0x0a]);
    let _ = prost::encode_length_delimiter(payload_len, frame);
    let mut left = payload_len;
    for buf in bufs {
        if left == 0 {
            break;
        }
        let slice: &[u8] = buf;
        if slice.is_empty() {
            continue;
        }
        let take = slice.len().min(left);
        frame.extend_from_slice(&slice[..take]);
        left -= take;
    }
    debug_assert_eq!(left, 0);
}

/// gRPC prefix and `MultiHunk { repeated bytes data = 1 }`, packing multiple non-empty
/// chunks into a single gRPC message frame.
pub(crate) fn put_multi_hunk(frame: &mut BytesMut, chunks: &[&[u8]]) {
    let length: usize = chunks
        .iter()
        .filter(|chunk| !chunk.is_empty())
        .map(|chunk| 1 + prost::length_delimiter_len(chunk.len()) + chunk.len())
        .sum();
    frame.reserve(5 + length);
    frame.extend_from_slice(&[0]);
    frame.extend_from_slice(&(length as u32).to_be_bytes());
    for chunk in chunks.iter().filter(|chunk| !chunk.is_empty()) {
        frame.extend_from_slice(&[0x0a]);
        let _ = prost::encode_length_delimiter(chunk.len(), frame);
        frame.extend_from_slice(chunk);
    }
}

#[cfg(test)]
mod frame_tests {
    use prost::Message;

    use super::*;

    #[derive(Message)]
    struct Hunk {
        #[prost(bytes = "bytes", tag = "1")]
        data: Bytes,
    }

    #[test]
    fn a_hunk_is_encoded_as_protobuf_would() {
        for size in [1, 127, 128, HUNK_DATA] {
            let data = vec![7; size];
            let mut frame = BytesMut::new();
            put_hunk(&mut frame, &data);
            let hunk = Hunk {
                data: Bytes::from(data),
            };
            let mut expected = vec![0];
            expected.extend((hunk.encoded_len() as u32).to_be_bytes());
            hunk.encode(&mut expected).unwrap();
            assert_eq!(frame.as_ref(), expected);
        }
    }

    // A full message and the heads of the two DATA frames it takes at the
    // smallest max frame size come to 32 KiB.
    #[test]
    fn a_full_hunk_fits_two_http2_frames() {
        let hunk = Hunk {
            data: Bytes::from(vec![0; HUNK_DATA]),
        };
        assert_eq!(2 * 9 + 5 + hunk.encoded_len(), 32 * 1024);
        let entry = Hunk {
            data: Bytes::from(vec![0; MULTI_CHUNK]),
        };
        assert!(9 + 5 + entry.encoded_len() <= 16_384);
    }

    #[derive(Message)]
    struct MultiHunkMsg {
        #[prost(bytes = "bytes", repeated, tag = "1")]
        data: Vec<Bytes>,
    }

    #[test]
    fn multi_hunk_matches_protobuf_repeated_bytes() {
        let parts: &[&[u8]] = &[b"alpha", b"", &[9u8; 300], b"omega"];
        let mut frame = BytesMut::new();
        put_multi_hunk(&mut frame, parts);
        let msg = MultiHunkMsg {
            data: parts
                .iter()
                .filter(|p| !p.is_empty())
                .map(|p| Bytes::copy_from_slice(p))
                .collect(),
        };
        let mut expected = vec![0];
        expected.extend((msg.encoded_len() as u32).to_be_bytes());
        msg.encode(&mut expected).unwrap();
        assert_eq!(frame.as_ref(), expected);
    }

    #[test]
    fn put_hunk_vectored_matches_put_hunk() {
        let a = b"header:";
        let b = &[][..];
        let c = vec![0x5bu8; 300];
        let d = b":tail";
        let slices = [
            io::IoSlice::new(a),
            io::IoSlice::new(b),
            io::IoSlice::new(&c),
            io::IoSlice::new(d),
        ];
        let joined: Vec<u8> = [a.as_slice(), &c, d.as_slice()].concat();
        for take in [1, a.len(), a.len() + 10, joined.len()] {
            let mut expected = BytesMut::new();
            put_hunk(&mut expected, &joined[..take]);
            let mut actual = BytesMut::new();
            put_hunk_vectored(&mut actual, &slices, take);
            assert_eq!(actual.as_ref(), expected.as_ref(), "take={take}");
        }
    }

    #[test]
    fn outgoing_slab_reuses_allocation_across_ping_pong_writes() {
        let mut outgoing = BytesMut::new();
        ensure_outgoing_slab(&mut outgoing, HUNK_DATA + 9);
        assert!(outgoing.capacity() >= OUTGOING_SLAB);
        let base_ptr = outgoing.as_ptr() as usize;

        put_hunk(&mut outgoing, &[1u8; HUNK_DATA]);
        let chunk0 = outgoing.split().freeze();
        // Second half fits without reallocating even while chunk0 is live.
        let cap_before = outgoing.capacity();
        assert!(cap_before >= HUNK_DATA + 9);
        ensure_outgoing_slab(&mut outgoing, HUNK_DATA + 9);
        assert_eq!(outgoing.capacity(), cap_before);
        put_hunk(&mut outgoing, &[2u8; HUNK_DATA]);
        let chunk1 = outgoing.split().freeze();

        // Once both frozen chunks are dropped, reclaiming rewinds to `base_ptr`.
        drop(chunk0);
        drop(chunk1);
        ensure_outgoing_slab(&mut outgoing, OUTGOING_SLAB);
        assert_eq!(outgoing.as_ptr() as usize, base_ptr);
    }

    #[test]
    fn decode_varint_3_handles_1_2_and_3_byte_lengths() {
        for &val in &[0usize, 1, 127, 128, 16_383, 16_384, HUNK_DATA, MAX_MESSAGE] {
            let mut buf = [0u8; 4];
            let mut slice = &mut buf[..];
            prost::encode_length_delimiter(val, &mut slice).unwrap();
            let expected_len = prost::length_delimiter_len(val);
            assert_eq!(
                decode_varint_3(&[buf[0], buf[1], buf[2]]),
                Some((val, expected_len)),
                "val={val}"
            );
        }
        // 4-byte varint returns None so caller falls back to general state machine.
        assert_eq!(decode_varint_3(&[0x80, 0x80, 0x80]), None);
    }
}

#[cfg(test)]
mod path_tests {
    use super::*;

    #[test]
    fn path_escape_matches_go_for_comma_and_semicolon() {
        // Go's url.PathEscape escapes ',' and ';' in a segment.
        assert_eq!(paths("a,b;c").0, "/a%2Cb%3Bc/Tun");
        assert_eq!(paths("a$&+=:@b").0, "/a$&+=:@b/Tun");
    }

    #[test]
    fn content_type_accepts_grpc_subtypes_and_params() {
        assert!(is_grpc_content_type("application/grpc"));
        assert!(is_grpc_content_type("application/grpc+proto"));
        assert!(is_grpc_content_type("application/grpc;charset=utf-8"));
        assert!(!is_grpc_content_type("application/grpcx"));
        assert!(!is_grpc_content_type("application/json"));
    }

    #[test]
    fn stream_slots_are_per_connection() {
        let first = Arc::new(Semaphore::new(STREAM_SLOTS));
        let second = Arc::new(Semaphore::new(STREAM_SLOTS));
        let held: Vec<_> = (0..STREAM_SLOTS)
            .map(|_| first.clone().try_acquire_owned().unwrap())
            .collect();
        assert!(first.clone().try_acquire_owned().is_err());
        assert!(second.clone().try_acquire_owned().is_ok());
        drop(held);
    }

    #[test]
    fn service_names_map_to_xray_paths() {
        let paths = super::paths;
        assert_eq!(paths("tun"), ("/tun/Tun".into(), "/tun/TunMulti".into()));
        assert_eq!(paths(""), ("//Tun".into(), "//TunMulti".into()));
        assert_eq!(paths("a b/c").0, "/a%20b%2Fc/Tun");
        assert_eq!(
            paths("/x/y/One|Two"),
            ("/x/y/One".into(), "/x/y/Two".into())
        );
    }
}

#[cfg(test)]
mod tests {
    use prost::Message;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream as Pipe};

    use super::*;

    #[derive(Message)]
    struct MultiHunk {
        #[prost(bytes = "bytes", repeated, tag = "1")]
        data: Vec<Bytes>,
    }

    async fn write_frame(peer: &mut Pipe, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
        let mut frame = (payload.len() as u32).to_be_bytes()[1..].to_vec();
        frame.extend([kind, flags]);
        frame.extend(stream.to_be_bytes());
        frame.extend(payload);
        peer.write_all(&frame).await.unwrap();
    }

    async fn read_frame(peer: &mut Pipe) -> (u8, u8, u32, Vec<u8>) {
        let mut head = [0; 9];
        peer.read_exact(&mut head).await.unwrap();
        let size = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
        let mut payload = vec![0; size];
        peer.read_exact(&mut payload).await.unwrap();
        let stream = u32::from_be_bytes(head[5..].try_into().unwrap());
        (head[3], head[4], stream, payload)
    }

    #[tokio::test]
    async fn grpc_stream_roundtrips_multi_hunk_in_tiny_pieces_and_large_writes() {
        let (client_io, server_io) = tokio::io::duplex(1 << 18);
        let server_task = tokio::spawn(async move {
            let settings = Settings {
                service_name: "svc".into(),
                ..Settings::default()
            };
            serve(
                Box::new(server_io),
                &settings,
                &[],
                |mut tunnel, _| async move {
                    let mut got = [0u8; 10];
                    tunnel.read_exact(&mut got).await?;
                    assert_eq!(&got, b"helloearth");
                    let reply = vec![42u8; HUNK_DATA + 123];
                    tunnel.write_all(&reply).await?;
                    tunnel.shutdown().await?;
                    Ok(())
                },
            )
            .await
        });

        let (sender, arrived) = crate::transport::connect_grpc(client_io, None, None)
            .await
            .unwrap();
        let mut sender = sender.ready().await.unwrap();
        let request = Request::post("http://h/svc/TunMulti")
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(())
            .unwrap();
        let (response, mut h2_send) = sender.send_request(request, false).unwrap();

        let multi = MultiHunk {
            data: vec![
                Bytes::from_static(b"hello"),
                Bytes::new(),
                Bytes::from_static(b"earth"),
            ],
        };
        let mut wire = vec![0u8];
        wire.extend((multi.encoded_len() as u32).to_be_bytes());
        multi.encode(&mut wire).unwrap();
        // Trickle 1 byte per H2 DATA chunk to exercise incremental gRPC + protobuf state machine.
        for b in wire {
            h2_send
                .send_data(Bytes::copy_from_slice(&[b]), false)
                .unwrap();
        }
        h2_send.send_data(Bytes::new(), true).unwrap();

        let mut stream = Stream::client(response, h2_send, arrived, true);
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        assert_eq!(received.len(), HUNK_DATA + 123);
        assert!(received.iter().all(|&b| b == 42));
        server_task.abort();
    }

    // The window may have to grow while the peer has not acknowledged the previous
    // SETTINGS. That must wait, not end the connection and every tunnel on it.
    #[tokio::test]
    async fn a_window_growing_before_the_settings_ack_keeps_the_connection() {
        const DATA: u8 = 0;
        const HEADERS: u8 = 1;
        const SETTINGS: u8 = 4;
        const PING: u8 = 6;
        const WINDOW_UPDATE: u8 = 8;
        let (mut peer, server) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn(async move {
            let settings = Settings {
                service_name: "s".into(),
                ..Settings::default()
            };
            serve(
                Box::new(server),
                &settings,
                &[],
                |mut tunnel, _| async move {
                    tokio::io::copy(&mut tunnel, &mut tokio::io::sink()).await?;
                    Ok(())
                },
            )
            .await
        });
        peer.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .await
            .unwrap();
        write_frame(&mut peer, SETTINGS, 0, 0, &[]).await;
        let mut headers = Vec::new();
        for (name, value) in [
            (":method", "POST"),
            (":scheme", "http"),
            (":path", "/s/Tun"),
            (":authority", "h"),
            ("content-type", "application/grpc"),
        ] {
            headers.extend([0, name.len() as u8]);
            headers.extend(name.bytes());
            headers.push(value.len() as u8);
            headers.extend(value.bytes());
        }
        write_frame(&mut peer, HEADERS, 4, 1, &headers).await;
        let mut message = BytesMut::new();
        put_hunk(&mut message, &[7; 8000]);
        // Enough within one ping for the estimator to grow the 1 MiB window.
        let (mut left, mut credit, mut ping) = (message.repeat(120), 65_535usize, None);
        while !left.is_empty() || ping.is_none() {
            while credit > 0 && !left.is_empty() {
                let size = left.len().min(credit).min(16_384);
                write_frame(&mut peer, DATA, 0, 1, &left[..size]).await;
                left.drain(..size);
                credit -= size;
            }
            if left.is_empty() && ping.is_some() {
                break;
            }
            // The server's SETTINGS is deliberately never acknowledged.
            let (kind, flags, stream, payload) = read_frame(&mut peer).await;
            if kind == WINDOW_UPDATE && stream == 1 {
                credit += u32::from_be_bytes(payload.try_into().unwrap()) as usize;
            } else if kind == PING && flags == 0 {
                ping = Some(payload);
            }
        }
        write_frame(&mut peer, PING, 1, 0, &ping.unwrap()).await;
        // A live connection still answers a ping of ours.
        write_frame(&mut peer, PING, 0, 0, b"alive???").await;
        let answered = timeout(Duration::from_secs(5), async {
            loop {
                let mut head = [0; 9];
                if peer.read_exact(&mut head).await.is_err() {
                    return false;
                }
                let size = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
                let mut payload = vec![0; size];
                if peer.read_exact(&mut payload).await.is_err() {
                    return false;
                }
                if head[3] == PING && head[4] == 1 && payload == b"alive???" {
                    return true;
                }
            }
        })
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        if server.is_finished() {
            panic!("the connection ended: {:?}", server.await.unwrap().err());
        }
        assert!(answered);
    }

    // Hunks that have already arrived fill one read; a reset after them is reported
    // by the next read, after the data.
    #[tokio::test]
    async fn a_read_takes_every_hunk_that_has_arrived() {
        let (client_io, server_io) = tokio::io::duplex(1 << 20);
        let (got, result) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let mut conn = server_builder().handshake(server_io).await.unwrap();
            let (req, mut respond) = conn.accept().await.unwrap().unwrap();
            let send = respond.send_response(Response::new(()), false).unwrap();
            let driver = tokio::spawn(async move { while conn.accept().await.is_some() {} });
            let mut stream = Stream::server(
                req.into_body(),
                send,
                Arc::new(bdp::Received::default()),
                false,
            );
            // Let every frame arrive first.
            tokio::time::sleep(Duration::from_millis(200)).await;
            let mut buffer = vec![0; 64 * 1024];
            let first = stream.read(&mut buffer).await.unwrap();
            let data = buffer[..first].to_vec();
            let second = stream.read(&mut buffer).await.map(|n| n);
            let _ = got.send((data, second.map_err(|e| e.kind())));
            driver.abort();
        });
        let (sender, conn) = h2::client::Builder::new()
            .handshake::<_, Bytes>(client_io)
            .await
            .unwrap();
        let driver = tokio::spawn(conn);
        let request = Request::post("http://h/s/Tun")
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let mut sender = sender.ready().await.unwrap();
        let (_response, mut send) = sender.send_request(request, false).unwrap();
        let mut expected = Vec::new();
        for part in 0..5u8 {
            let data = vec![part; 8000];
            let mut message = BytesMut::new();
            put_hunk(&mut message, &data);
            send.send_data(message.freeze(), false).unwrap();
            expected.extend(data);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        send.send_reset(h2::Reason::CANCEL);
        let (data, second) = timeout(Duration::from_secs(5), result)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(data, expected, "one read takes all five hunks");
        assert!(
            second.is_err(),
            "the reset comes after the data: {second:?}"
        );
        driver.abort();
        server.abort();
    }

    #[tokio::test]
    async fn into_split_relays_bidirectionally_without_locking() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let server_task = tokio::spawn(async move {
            let mut conn = server_builder().handshake(server_io).await.unwrap();
            let (req, mut respond) = conn.accept().await.unwrap().unwrap();
            let send = respond
                .send_response(
                    Response::builder()
                        .header("content-type", "application/grpc")
                        .body(())
                        .unwrap(),
                    false,
                )
                .unwrap();
            let stream = Stream::server(
                req.into_body(),
                send,
                Arc::new(bdp::Received::default()),
                false,
            );
            let (mut r, mut w) = stream.into_split();
            let driver = tokio::spawn(async move { while conn.accept().await.is_some() {} });
            let mut buf = [0u8; 32];
            let n = r.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"ping-from-client");
            w.write_all(b"pong-from-server").await.unwrap();
            w.shutdown().await.unwrap();
            let mut eof = [0u8; 4];
            assert_eq!(r.read(&mut eof).await.unwrap(), 0);
            drop((r, w));
            let _ = driver.await;
        });

        let (sender, conn) = h2::client::Builder::new()
            .handshake::<_, Bytes>(client_io)
            .await
            .unwrap();
        let driver = tokio::spawn(conn);
        let req = Request::builder()
            .method(Method::POST)
            .uri("http://h/s/Tun")
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let (resp, send) = sender
            .ready()
            .await
            .unwrap()
            .send_request(req, false)
            .unwrap();
        let stream = Stream::client(resp, send, Arc::new(bdp::Received::default()), false);
        let (mut r, mut w) = stream.into_split();
        w.write_all(b"ping-from-client").await.unwrap();
        w.shutdown().await.unwrap();
        let mut got = Vec::new();
        r.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"pong-from-server");
        drop((r, w));
        driver.abort();
        server_task.await.unwrap();
    }

    #[test]
    fn xray_grpc_service_name_and_stream_paths() {
        let cases = [
            ("hello", "/hello/Tun", "/hello/TunMulti"),
            (
                "hello/world!",
                "/hello%2Fworld%21/Tun",
                "/hello%2Fworld%21/TunMulti",
            ),
            (
                "/my/sample/path/a|b",
                "/my/sample/path/a",
                "/my/sample/path/b",
            ),
            (
                "/hello /world!/a|b",
                "/hello%20/world%21/a",
                "/hello%20/world%21/b",
            ),
            ("/foo", "//foo", "//foo"),
            (
                "/my/sample/path/tun_service|multi_service",
                "/my/sample/path/tun_service",
                "/my/sample/path/multi_service",
            ),
            (
                "/my/sample/path/tun_service",
                "/my/sample/path/tun_service",
                "/my/sample/path/tun_service",
            ),
            (
                "/m y/sa !mple/pa\\th/tun\\_serv!ice",
                "/m%20y/sa%20%21mple/pa%5Cth/tun%5C_serv%21ice",
                "/m%20y/sa%20%21mple/pa%5Cth/tun%5C_serv%21ice",
            ),
            (
                "/m y/sa !mple/pa\\th/mu%lti\\_serv!ice",
                "/m%20y/sa%20%21mple/pa%5Cth/mu%25lti%5C_serv%21ice",
                "/m%20y/sa%20%21mple/pa%5Cth/mu%25lti%5C_serv%21ice",
            ),
        ];
        for (service_name, want_tun, want_multi) in cases {
            let (tun, multi) = paths(service_name);
            assert_eq!(tun, want_tun, "tun for {service_name:?}");
            assert_eq!(multi, want_multi, "multi for {service_name:?}");
        }
    }

    #[test]
    fn settings_parse_and_validate_all_options() {
        let snake: Settings = serde_json::from_value(serde_json::json!({
            "serviceName": "mySvc",
            "multiMode": true,
            "authority": "api.example.test:8443",
            "idle_timeout": 30,
            "health_check_timeout": 10,
            "permit_without_stream": true,
            "initial_windows_size": 262144,
            "user_agent": "custom-ua/2.0"
        }))
        .unwrap();
        snake.validate().unwrap();
        assert!(snake.multi_mode);
        assert_eq!(snake.authority, "api.example.test:8443");
        assert_eq!(
            snake.server_keepalive(),
            Some(bdp::Keepalive {
                idle: Duration::from_secs(30),
                timeout: Duration::from_secs(10),
                permit_without_stream: true,
            })
        );
        assert_eq!(
            snake.client_keepalive(),
            Some(bdp::Keepalive {
                idle: Duration::from_secs(30),
                timeout: Duration::from_secs(10),
                permit_without_stream: true,
            })
        );
        assert_eq!(snake.initial_window_size(), Some(262_144));

        // CamelCase aliases and default health_check_timeout (20s) + min window clamp.
        let camel: Settings = serde_json::from_value(serde_json::json!({
            "serviceName": "s",
            "idleTimeout": 15,
            "healthCheckTimeout": 0,
            "permitWithoutStream": false,
            "initialWindowsSize": 1024,
            "userAgent": "ua"
        }))
        .unwrap();
        camel.validate().unwrap();
        assert_eq!(
            camel.client_keepalive(),
            Some(bdp::Keepalive {
                idle: Duration::from_secs(15),
                timeout: Duration::from_secs(20),
                permit_without_stream: false,
            })
        );
        assert_eq!(camel.initial_window_size(), Some(MIN_INITIAL_WINDOW));

        // Disabled when <= 0.
        let off: Settings = serde_json::from_value(serde_json::json!({
            "idle_timeout": -1,
            "initial_windows_size": -1
        }))
        .unwrap();
        off.validate().unwrap();
        assert_eq!(off.server_keepalive(), None);
        assert_eq!(off.client_keepalive(), None);
        assert_eq!(off.initial_window_size(), None);

        // IPv6 authority formatting and validation.
        assert_eq!(format_authority("::1"), "[::1]");
        assert_eq!(format_authority("example.test"), "example.test");
        let ipv6: Settings = serde_json::from_value(serde_json::json!({
            "authority": "::1"
        }))
        .unwrap();
        ipv6.validate().unwrap();

        // Invalid fields are rejected.
        let bad_auth: Settings = serde_json::from_value(serde_json::json!({
            "authority": "bad host/path"
        }))
        .unwrap();
        assert!(bad_auth.validate().is_err());

        let bad_ua: Settings = serde_json::from_value(serde_json::json!({
            "user_agent": "bad\r\nheader"
        }))
        .unwrap();
        assert!(bad_ua.validate().is_err());
    }

    fn decode_grpc_frames(mut raw: &[u8]) -> Vec<MultiHunk> {
        let mut frames = Vec::new();
        while !raw.is_empty() {
            assert_eq!(raw[0], 0, "expected uncompressed gRPC frame");
            let len = u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]) as usize;
            let msg = MultiHunk::decode(&raw[5..5 + len]).unwrap();
            frames.push(msg);
            raw = &raw[5 + len..];
        }
        frames
    }

    #[tokio::test]
    async fn multi_mode_emits_multi_hunk_frames_and_roundtrips_bidirectionally() {
        let (client_io, server_io) = tokio::io::duplex(1 << 19);
        let server_task = tokio::spawn(async move {
            let settings = Settings {
                service_name: "svc".into(),
                multi_mode: true,
                ..Settings::default()
            };
            serve(
                Box::new(server_io),
                &settings,
                &[],
                |mut tunnel, _| async move {
                    assert!(tunnel.is_write_vectored());
                    let mut head = [0u8; 9];
                    tunnel.read_exact(&mut head).await?;
                    assert_eq!(&head, b"alphabeta");
                    let mut big = vec![0u8; HUNK_DATA * 2 + 500];
                    tunnel.read_exact(&mut big).await?;
                    assert!(big.iter().all(|&b| b == 0x5a));

                    let slices = [
                        io::IoSlice::new(b"reply-"),
                        io::IoSlice::new(b""),
                        io::IoSlice::new(b"multi"),
                    ];
                    let n = tunnel.write_vectored(&slices).await?;
                    assert_eq!(n, 11);
                    let reply_big = vec![0x3c; HUNK_DATA * 2 + 321];
                    tunnel.write_all(&reply_big).await?;
                    tunnel.shutdown().await?;
                    Ok(())
                },
            )
            .await
        });

        let (sender, arrived) = crate::transport::connect_grpc(client_io, None, None)
            .await
            .unwrap();
        let (_, multi_path) = paths("svc");
        let mut stream = crate::transport::grpc_tunnel(
            sender,
            arrived,
            "http",
            "example.test",
            &multi_path,
            "grpc-go/1.76.0",
            true,
        )
        .await
        .unwrap();
        assert!(stream.is_write_vectored());

        let slices = [
            io::IoSlice::new(b"alpha"),
            io::IoSlice::new(b""),
            io::IoSlice::new(b"beta"),
        ];
        let written = stream.write_vectored(&slices).await.unwrap();
        assert_eq!(written, 9);
        let big = vec![0x5a; HUNK_DATA * 2 + 500];
        stream.write_all(&big).await.unwrap();
        stream.shutdown().await.unwrap();

        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.unwrap();
        assert_eq!(&reply[..11], b"reply-multi");
        assert_eq!(reply.len(), 11 + HUNK_DATA * 2 + 321);
        assert!(reply[11..].iter().all(|&b| b == 0x3c));
        server_task.abort();
    }

    #[tokio::test]
    async fn server_multi_mode_uses_multi_hunk_only_on_tun_multi_and_hunk_on_tun() {
        let (client_io, server_io) = tokio::io::duplex(1 << 19);
        let payload = vec![0x77u8; HUNK_DATA * 2 + 200];
        let expected_payload = payload.clone();
        let server_task = tokio::spawn(async move {
            let settings = Settings {
                service_name: "svc".into(),
                multi_mode: true,
                ..Settings::default()
            };
            serve(Box::new(server_io), &settings, &[], move |mut tunnel, _| {
                let payload = payload.clone();
                async move {
                    tunnel.write_all(&payload).await?;
                    tunnel.shutdown().await?;
                    Ok(())
                }
            })
            .await
        });

        let (sender, _arrived) = crate::transport::connect_grpc(client_io, None, None)
            .await
            .unwrap();

        // 1. /svc/Tun MUST emit only single-field Hunk messages (1 data entry per frame).
        let (single_path, multi_path) = paths("svc");
        let req = Request::post(format!("http://h{single_path}"))
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let (resp, _send) = sender
            .clone()
            .ready()
            .await
            .unwrap()
            .send_request(req, true)
            .unwrap();
        let mut body = resp.await.unwrap().into_body();
        let mut raw_single = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            body.flow_control().release_capacity(chunk.len()).unwrap();
            raw_single.extend_from_slice(&chunk);
        }
        let single_frames = decode_grpc_frames(&raw_single);
        assert!(single_frames.len() >= 3);
        assert!(single_frames.iter().all(|f| f.data.len() == 1));
        let single_data: Vec<u8> = single_frames
            .into_iter()
            .flat_map(|f| f.data)
            .flat_map(|b| b.to_vec())
            .collect();
        assert_eq!(single_data, expected_payload);

        // 2. /svc/TunMulti with server multiMode=true packs chunks into a MultiHunk frame.
        let req = Request::post(format!("http://h{multi_path}"))
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let (resp, _send) = sender
            .ready()
            .await
            .unwrap()
            .send_request(req, true)
            .unwrap();
        let mut body = resp.await.unwrap().into_body();
        let mut raw_multi = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            body.flow_control().release_capacity(chunk.len()).unwrap();
            raw_multi.extend_from_slice(&chunk);
        }
        let multi_frames = decode_grpc_frames(&raw_multi);
        assert!(
            multi_frames.iter().any(|f| f.data.len() > 1),
            "expected at least one MultiHunk frame with multiple data entries, got {} frames",
            multi_frames.len()
        );
        let multi_data: Vec<u8> = multi_frames
            .into_iter()
            .flat_map(|f| f.data)
            .flat_map(|b| b.to_vec())
            .collect();
        assert_eq!(multi_data, expected_payload);
        server_task.abort();
    }

    #[tokio::test]
    async fn single_mode_write_vectored_coalesces_into_one_hunk_frame() {
        let (client_io, server_io) = tokio::io::duplex(1 << 18);
        let server_task = tokio::spawn(async move {
            let settings = Settings {
                service_name: "svc".into(),
                multi_mode: false,
                ..Settings::default()
            };
            serve(
                Box::new(server_io),
                &settings,
                &[],
                |mut tunnel, _| async move {
                    assert!(tunnel.is_write_vectored());
                    let slices = [
                        io::IoSlice::new(b"hdr-"),
                        io::IoSlice::new(b""),
                        io::IoSlice::new(b"payload-body"),
                    ];
                    let n = tunnel.write_vectored(&slices).await?;
                    assert_eq!(n, 16);
                    tunnel.shutdown().await?;
                    Ok(())
                },
            )
            .await
        });

        let (sender, _arrived) = crate::transport::connect_grpc(client_io, None, None)
            .await
            .unwrap();
        let (single_path, _) = paths("svc");
        let req = Request::post(format!("http://h{single_path}"))
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let (resp, _send) = sender
            .ready()
            .await
            .unwrap()
            .send_request(req, true)
            .unwrap();
        let mut body = resp.await.unwrap().into_body();
        let mut raw = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            body.flow_control().release_capacity(chunk.len()).unwrap();
            raw.extend_from_slice(&chunk);
        }
        let frames = decode_grpc_frames(&raw);
        assert_eq!(frames.len(), 1, "expected one coalesced Hunk frame");
        assert_eq!(frames[0].data.len(), 1, "single-mode Hunk has one field");
        assert_eq!(frames[0].data[0].as_ref(), b"hdr-payload-body");
        server_task.abort();
    }

    #[tokio::test]
    async fn custom_authority_is_sent_by_client_and_enforced_by_server() {
        // Part 1: Host-only authority ("custom.auth.test") accepts host match (case-insensitive,
        // with or without port) and rejects mismatched authority with grpc-status 12.
        let (client_io, server_io) = tokio::io::duplex(1 << 17);
        let server_task = tokio::spawn(async move {
            let settings = Settings {
                service_name: "svc".into(),
                authority: "custom.auth.test".into(),
                ..Settings::default()
            };
            serve(
                Box::new(server_io),
                &settings,
                &[],
                |mut tunnel, _| async move {
                    tunnel.write_all(b"ok-auth").await?;
                    tunnel.shutdown().await?;
                    Ok(())
                },
            )
            .await
        });

        let (sender, arrived) = crate::transport::connect_grpc(client_io, None, None)
            .await
            .unwrap();
        let (single_path, _) = paths("svc");

        for good_auth in ["custom.auth.test", "CUSTOM.AUTH.TEST:443"] {
            let mut stream = crate::transport::grpc_tunnel(
                sender.clone(),
                arrived.clone(),
                "https",
                good_auth,
                &single_path,
                "custom-ua/1.0",
                false,
            )
            .await
            .unwrap();
            let mut got = Vec::new();
            stream.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, b"ok-auth", "authority {good_auth} should succeed");
        }

        let mut bad_stream = crate::transport::grpc_tunnel(
            sender.clone(),
            arrived.clone(),
            "https",
            "wrong.auth.test",
            &single_path,
            "custom-ua/1.0",
            false,
        )
        .await
        .unwrap();
        let mut buf = Vec::new();
        let err = bad_stream.read_to_end(&mut buf).await.unwrap_err();
        assert!(
            err.to_string().contains("status 12"),
            "expected gRPC status 12 error, got: {err}"
        );
        server_task.abort();

        // Part 2: Host+port authority ("pinned.test:8443") enforces port too.
        let (client_io, server_io) = tokio::io::duplex(1 << 17);
        let server_task = tokio::spawn(async move {
            let settings = Settings {
                service_name: "svc".into(),
                authority: "pinned.test:8443".into(),
                ..Settings::default()
            };
            serve(
                Box::new(server_io),
                &settings,
                &[],
                |mut tunnel, _| async move {
                    tunnel.write_all(b"port-ok").await?;
                    tunnel.shutdown().await?;
                    Ok(())
                },
            )
            .await
        });
        let (sender, arrived) = crate::transport::connect_grpc(client_io, None, None)
            .await
            .unwrap();
        let mut ok_stream = crate::transport::grpc_tunnel(
            sender.clone(),
            arrived.clone(),
            "https",
            "pinned.test:8443",
            &single_path,
            "grpc-go/1.76.0",
            false,
        )
        .await
        .unwrap();
        let mut got = Vec::new();
        ok_stream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"port-ok");

        let mut wrong_port = crate::transport::grpc_tunnel(
            sender,
            arrived,
            "https",
            "pinned.test:443",
            &single_path,
            "grpc-go/1.76.0",
            false,
        )
        .await
        .unwrap();
        assert!(wrong_port.read_to_end(&mut Vec::new()).await.is_err());
        server_task.abort();
    }

    #[tokio::test]
    async fn server_keepalive_pings_keeps_healthy_peer_and_closes_dead_peer() {
        const SETTINGS: u8 = 4;
        const PING: u8 = 6;
        let keepalive = Some(bdp::Keepalive {
            idle: Duration::from_millis(30),
            timeout: Duration::from_millis(60),
            permit_without_stream: true,
        });

        let (mut peer, server_io) = tokio::io::duplex(1 << 16);
        let server_task = tokio::spawn(async move {
            let settings = Settings {
                service_name: "svc".into(),
                ..Settings::default()
            };
            serve_with_keepalive(
                Box::new(server_io),
                &settings,
                &[],
                keepalive,
                |_, _| async { Ok(()) },
            )
            .await
        });

        // Complete H2 client preface and empty SETTINGS.
        peer.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .await
            .unwrap();
        write_frame(&mut peer, SETTINGS, 0, 0, &[]).await;

        // Answer 2 server keepalive PINGs: connection must stay alive.
        let mut pongs_sent = 0;
        timeout(Duration::from_secs(2), async {
            while pongs_sent < 2 {
                let (kind, flags, _stream, payload) = read_frame(&mut peer).await;
                if kind == SETTINGS && flags == 0 {
                    write_frame(&mut peer, SETTINGS, 1, 0, &[]).await;
                } else if kind == PING && flags == 0 {
                    write_frame(&mut peer, PING, 1, 0, &payload).await;
                    pongs_sent += 1;
                }
            }
        })
        .await
        .expect("server did not send 2 keepalive pings");
        assert!(
            !server_task.is_finished(),
            "healthy peer must stay connected"
        );

        // Now receive the 3rd PING and deliberately do NOT reply with PONG.
        timeout(Duration::from_secs(2), async {
            loop {
                let (kind, flags, _, _) = read_frame(&mut peer).await;
                if kind == PING && flags == 0 {
                    break;
                }
            }
        })
        .await
        .expect("server did not send 3rd keepalive ping");

        // Server must close the unresponsive connection after health_check_timeout.
        let result = timeout(Duration::from_secs(2), server_task)
            .await
            .expect("server did not close dead connection after health_check_timeout")
            .unwrap();
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn initial_windows_size_is_advertised_on_server_and_client() {
        const SETTINGS: u8 = 4;
        fn parse_initial_window(payload: &[u8]) -> Option<u32> {
            payload.as_chunks::<6>().0.iter().find_map(|entry| {
                let id = u16::from_be_bytes([entry[0], entry[1]]);
                (id == 4).then(|| u32::from_be_bytes([entry[2], entry[3], entry[4], entry[5]]))
            })
        }

        // Server advertises configured initial_windows_size.
        let (mut peer, server_io) = tokio::io::duplex(1 << 16);
        let server_task = tokio::spawn(async move {
            let settings = Settings {
                service_name: "svc".into(),
                initial_windows_size: 196_608,
                ..Settings::default()
            };
            serve(Box::new(server_io), &settings, &[], |_, _| async { Ok(()) }).await
        });
        peer.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .await
            .unwrap();
        write_frame(&mut peer, SETTINGS, 0, 0, &[]).await;
        let server_win = timeout(Duration::from_secs(2), async {
            loop {
                let (kind, flags, _, payload) = read_frame(&mut peer).await;
                if kind == SETTINGS && flags == 0 {
                    break parse_initial_window(&payload);
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(server_win, Some(196_608));
        server_task.abort();

        // Client advertises configured initial_windows_size.
        let (client_io, mut raw_server) = tokio::io::duplex(1 << 16);
        let server_side = tokio::spawn(async move {
            let mut preface = [0u8; 24];
            raw_server.read_exact(&mut preface).await.unwrap();
            write_frame(&mut raw_server, SETTINGS, 0, 0, &[]).await;
            loop {
                let (kind, flags, _, payload) = read_frame(&mut raw_server).await;
                if kind == SETTINGS && flags == 0 {
                    write_frame(&mut raw_server, SETTINGS, 1, 0, &[]).await;
                    return parse_initial_window(&payload);
                }
            }
        });
        let (_sender, _arrived) = crate::transport::connect_grpc(client_io, None, Some(131_072))
            .await
            .unwrap();
        let client_win = timeout(Duration::from_secs(2), server_side)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(client_win, Some(131_072));
    }

    #[tokio::test]
    async fn unread_grpc_uploads_do_not_stop_the_others() {
        use std::future::poll_fn;
        let (client, server) = tokio::io::duplex(1 << 20);
        let server = tokio::spawn(async move {
            let mut connection = server_builder()
                .handshake::<_, Bytes>(server)
                .await
                .unwrap();
            let mut unread = Vec::new();
            while let Some(request) = connection.accept().await {
                unread.push(request);
            }
        });
        let (client, connection) = h2::client::Builder::new()
            .max_send_buffer_size(32 << 20)
            .handshake::<_, Bytes>(client)
            .await
            .unwrap();
        let driver = tokio::spawn(connection);
        let mut held = Vec::new();
        for stream in 0..40 {
            let mut client = client.clone().ready().await.unwrap();
            let request = http::Request::post("http://example.test/svc/Tun")
                .body(())
                .unwrap();
            let (response, mut send) = client.send_request(request, false).unwrap();
            let mut left = WINDOW as usize;
            while left > 0 {
                send.reserve_capacity(left);
                let capacity =
                    timeout(Duration::from_secs(2), poll_fn(|cx| send.poll_capacity(cx)))
                        .await
                        .unwrap_or_else(|_| {
                            panic!("stream {stream} stalled behind unread gRPC uploads")
                        });
                let size = capacity.unwrap().unwrap().min(left);
                send.send_data(vec![0; size].into(), false).unwrap();
                left -= size;
            }
            held.push((response, send));
        }
        driver.abort();
        server.abort();
    }

    #[tokio::test]
    async fn contiguous_fast_path_matches_split_decode_and_handles_edge_cases() {
        async fn decode_wire(wire: &[u8], chunk_size: usize) -> io::Result<Vec<u8>> {
            let (client_io, server_io) = tokio::io::duplex(1 << 20);
            let wire = wire.to_vec();
            let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
            let client = tokio::spawn(async move {
                let (sender, conn) = h2::client::Builder::new()
                    .max_send_buffer_size(1 << 20)
                    .handshake::<_, Bytes>(client_io)
                    .await
                    .unwrap();
                let driver = tokio::spawn(conn);
                let req = Request::post("http://h/s/TunMulti")
                    .header("content-type", "application/grpc")
                    .body(())
                    .unwrap();
                let (_resp, mut send) = sender
                    .ready()
                    .await
                    .unwrap()
                    .send_request(req, false)
                    .unwrap();
                for piece in wire.chunks(chunk_size) {
                    let mut rest = Bytes::copy_from_slice(piece);
                    while !rest.is_empty() {
                        send.reserve_capacity(rest.len());
                        while send.capacity() == 0 {
                            let _ = std::future::poll_fn(|cx| send.poll_capacity(cx)).await;
                        }
                        let n = send.capacity().min(rest.len());
                        if send.send_data(rest.split_to(n), false).is_err() {
                            driver.abort();
                            return;
                        }
                    }
                }
                let _ = send.send_data(Bytes::new(), true);
                let _ = done_rx.await;
                driver.abort();
            });

            let mut conn = server_builder().handshake(server_io).await.unwrap();
            let (req, mut respond) = conn.accept().await.unwrap().unwrap();
            let send = respond.send_response(Response::new(()), false).unwrap();
            let driver = tokio::spawn(async move { while conn.accept().await.is_some() {} });
            let mut stream = Stream::server(
                req.into_body(),
                send,
                Arc::new(bdp::Received::default()),
                true,
            );
            let mut out = Vec::new();
            let res = stream.read_to_end(&mut out).await;
            drop(done_tx);
            driver.abort();
            let _ = client.await;
            res.map(|_| out)
        }

        // Build a mixed stream covering:
        // - 1-byte varint (< 128), 2-byte varint (128..16383), 3-byte varint (HUNK_DATA)
        // - empty gRPC frame (len 0)
        // - empty field-1 entry inside MultiHunk
        // - unknown varint field (field 2, wire type 0) + unknown bytes field (field 3, wire type 2) before field 1
        // - MultiHunk with 3 non-empty chunks
        let build_sample = |big_len: usize| -> (BytesMut, Vec<u8>) {
            let mut wire = BytesMut::new();
            let mut expected = Vec::new();

            // 1-byte varint hunk
            put_hunk(&mut wire, b"short!");
            expected.extend_from_slice(b"short!");

            // Empty gRPC frame (msg_len = 0)
            wire.extend_from_slice(&[0, 0, 0, 0, 0]);

            // 2-byte varint hunk (300 bytes)
            let med = vec![0x33u8; 300];
            put_hunk(&mut wire, &med);
            expected.extend_from_slice(&med);

            // Optional 3-byte varint hunk (HUNK_DATA bytes)
            if big_len > 0 {
                let big = vec![0x7au8; big_len];
                put_hunk(&mut wire, &big);
                expected.extend_from_slice(&big);
            }

            // MultiHunk with empty entry + 3 non-empty entries
            let multi = MultiHunk {
                data: vec![
                    Bytes::from_static(b"part-one"),
                    Bytes::new(),
                    Bytes::from(vec![0xabu8; 250]),
                    Bytes::from_static(b"part-three"),
                ],
            };
            wire.extend_from_slice(&[0]);
            wire.extend_from_slice(&(multi.encoded_len() as u32).to_be_bytes());
            multi.encode(&mut wire).unwrap();
            expected.extend_from_slice(b"part-one");
            expected.extend_from_slice(&vec![0xabu8; 250]);
            expected.extend_from_slice(b"part-three");

            // Unknown fields (field 2 varint = 150, field 3 bytes = b"skip") before field 1 = b"after-unknown"
            let unknown_msg: Vec<u8> = [
                &[0x10, 0x96, 0x01][..],                   // field 2, wire 0, varint 150
                &[0x1a, 0x04, b's', b'k', b'i', b'p'][..], // field 3, wire 2, len 4
                &[0x0a, 13][..],                           // field 1, wire 2, len 13
                b"after-unknown",
            ]
            .concat();
            wire.extend_from_slice(&[0]);
            wire.extend_from_slice(&(unknown_msg.len() as u32).to_be_bytes());
            wire.extend_from_slice(&unknown_msg);
            expected.extend_from_slice(b"after-unknown");

            (wire, expected)
        };

        // Full HUNK_DATA sample: contiguous chunk vs header-splitting boundaries
        let (wire, expected) = build_sample(HUNK_DATA);
        for chunk_size in [wire.len(), 64 * 1024, 9, 7, 3] {
            let decoded = decode_wire(&wire, chunk_size).await.unwrap();
            assert_eq!(decoded, expected, "mismatch for chunk_size={chunk_size}");
        }

        // Byte-by-byte trickle equivalence against contiguous decode
        let (compact_wire, compact_expected) = build_sample(0);
        assert_eq!(
            decode_wire(&compact_wire, compact_wire.len())
                .await
                .unwrap(),
            compact_expected
        );
        assert_eq!(
            decode_wire(&compact_wire, 1).await.unwrap(),
            compact_expected
        );

        // Compressed gRPC frame must still be rejected as InvalidData even when >= 9 bytes.
        let compressed = [1u8, 0, 0, 0, 4, 0x0a, 2, b'h', b'i'];
        let err = decode_wire(&compressed, compressed.len())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
