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
const WINDOW: u32 = 1 << 20;
const CHUNK: usize = 16 * 1024;
/// Payload per Hunk: 5 (gRPC header) + 1 (tag) + 2 (len varint) + 16,367 = 16,375 B,
/// so with the 9 B HTTP/2 DATA header it totals 16,384 B and fits one TLS 1.3 record.
const HUNK_DATA: usize = CHUNK - 17;
const MAX_MESSAGE: usize = 1024 * 1024;
const IDLE: Duration = Duration::from_secs(120);
static STREAM_SLOTS: Semaphore = Semaphore::const_new(1024);

/// The two method paths of a service name, as Xray derives them.
pub fn paths(service_name: &str) -> (String, String) {
    // Go's url.PathEscape.
    let escape = |text: &str| {
        let mut out = String::new();
        for byte in text.bytes() {
            if byte.is_ascii_alphanumeric() || b"-_.~$&+,;=:@".contains(&byte) {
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

#[derive(Default, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    #[serde(default)]
    service_name: String,
    #[serde(default, rename = "multiMode")]
    _multi_mode: bool,
    #[serde(default, rename = "authority")]
    _authority: String,
    #[serde(default, rename = "idle_timeout", alias = "idleTimeout")]
    _idle_timeout: i32,
    #[serde(default, rename = "health_check_timeout", alias = "healthCheckTimeout")]
    _health_check_timeout: i32,
    #[serde(
        default,
        rename = "permit_without_stream",
        alias = "permitWithoutStream"
    )]
    _permit_without_stream: bool,
    #[serde(
        default,
        rename = "initial_windows_size",
        alias = "initialWindowsSize"
    )]
    _initial_windows_size: i32,
    #[serde(default, rename = "user_agent", alias = "userAgent")]
    _user_agent: String,
}

impl Settings {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.service_name.len() <= 128,
            "gRPC serviceName is too long"
        );
        Ok(())
    }
}

pub fn server_builder() -> h2::server::Builder {
    // No stream limit, as in grpc-go: a client holds one connection for every flow.
    // The windows start here and follow the bandwidth-delay product (see `bdp`).
    let mut builder = h2::server::Builder::new();
    builder
        .initial_window_size(WINDOW)
        // Wider than one stream, so a stalled flow cannot starve the others.
        .initial_connection_window_size(4 * WINDOW)
        .max_send_buffer_size(64 * 1024)
        .max_header_list_size(16 * 1024);
    builder
}

pub async fn serve<S, F, R>(
    stream: S,
    settings: &Settings,
    trusted_proxy: bool,
    handle: F,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    F: Fn(Stream, Option<IpAddr>) -> R,
    R: Future<Output = Result<()>> + Send + 'static,
{
    let mut connection =
        timeout(crate::CONNECT_TIMEOUT, server_builder().handshake(stream)).await??;
    let mut tunnels = JoinSet::new();
    let received = Arc::new(bdp::Received::default());
    let (grown, mut window) = watch::channel(WINDOW);
    // Aborted with the connection: it is dropped when this function returns.
    let mut estimator = JoinSet::new();
    if let Some(ping_pong) = connection.ping_pong() {
        estimator.spawn(bdp::run(ping_pong, received.clone(), WINDOW, grown, None));
    }
    let mut growing = true;
    // A window that waits for the peer to acknowledge the previous SETTINGS.
    let mut unsent = None;
    let (single, multi) = paths(&settings.service_name);
    loop {
        // h2 allows one SETTINGS in flight; the only error here is that one still is.
        if unsent.is_some_and(|size| connection.set_initial_window_size(size).is_ok()) {
            unsent = None;
        }
        let request = tokio::select! {
            request = connection.accept() => request,
            changed = window.changed(), if growing => {
                if changed.is_ok() {
                    let size = *window.borrow_and_update();
                    // h2 returns stream and connection capacity together, so the connection
                    // needs room beyond one stalled stream.
                    connection.set_target_window_size(size + 3 * WINDOW);
                    unsent = Some(size);
                } else {
                    growing = false;
                }
                continue;
            }
            _ = tokio::time::sleep(bdp::SETTINGS_RETRY), if unsent.is_some() => continue,
            _ = tunnels.join_next(), if !tunnels.is_empty() => continue,
            _ = tokio::time::sleep(IDLE), if tunnels.is_empty() => return Ok(()),
        };
        let Some(request) = request else {
            return Ok(());
        };
        let (request, mut response): (Request<RecvStream>, _) = request?;
        let valid_type = request
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| {
                value == "application/grpc" || value.starts_with("application/grpc+")
            });
        if request.method() != Method::POST || !valid_type {
            let _ = response.send_response(Response::builder().status(415).body(())?, true);
            continue;
        }
        let path = request.uri().path();
        if path != single && path != multi {
            let _ = response.send_response(
                Response::builder()
                    .header("content-type", "application/grpc")
                    .header("grpc-status", "12")
                    .body(())?,
                true,
            );
            continue;
        }
        let Ok(slot) = STREAM_SLOTS.try_acquire() else {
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
        let forwarded = if trusted_proxy {
            request
                .headers()
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse().ok())
        } else {
            None
        };
        let tunnel = Stream::server(request.into_body(), send, received.clone());
        let run = handle(tunnel, forwarded);
        tunnels.spawn(async move {
            let _slot = slot;
            let _ = run.await;
        });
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
}

/// Write half of a [`Stream`], operating independently from [`GrpcRead`].
pub struct GrpcWrite {
    send: SendStream<Bytes>,
    pending_write: Bytes,
    outgoing: BytesMut,
    is_server: bool,
    shutdown_sent: bool,
}

/// Direct `AsyncRead + AsyncWrite` wrapper over an HTTP/2 gRPC `Tun`/`TunMulti` stream
/// without an intermediate `DuplexStream` pipe.
pub struct Stream {
    read: GrpcRead,
    write: GrpcWrite,
}

impl Stream {
    pub fn server(recv: RecvStream, send: SendStream<Bytes>, arrived: Arc<bdp::Received>) -> Self {
        Self {
            read: GrpcRead {
                recv: RecvSource::Body(recv),
                pending_read: Bytes::new(),
                decode: DecodeState::FrameHead {
                    buf: [0; 5],
                    pos: 0,
                },
                arrived,
            },
            write: GrpcWrite {
                send,
                pending_write: Bytes::new(),
                outgoing: BytesMut::new(),
                is_server: true,
                shutdown_sent: false,
            },
        }
    }

    pub fn client(
        response: h2::client::ResponseFuture,
        send: SendStream<Bytes>,
        arrived: Arc<bdp::Received>,
    ) -> Self {
        Self {
            read: GrpcRead {
                recv: RecvSource::Response(response),
                pending_read: Bytes::new(),
                decode: DecodeState::FrameHead {
                    buf: [0; 5],
                    pos: 0,
                },
                arrived,
            },
            write: GrpcWrite {
                send,
                pending_write: Bytes::new(),
                outgoing: BytesMut::new(),
                is_server: false,
                shutdown_sent: false,
            },
        }
    }

    pub fn into_split(self) -> (GrpcRead, GrpcWrite) {
        (self.read, self.write)
    }
}

impl GrpcRead {
    fn poll_next_chunk(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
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
                    self.recv = RecvSource::Body(response.into_body());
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
                        self.recv = RecvSource::Done;
                        return Poll::Ready(Err(io::Error::other(err)));
                    }
                    None => {
                        self.recv = RecvSource::Done;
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
            stream
                .flow_control()
                .release_capacity(bytes)
                .map_err(io::Error::other)?;
        }
        Ok(())
    }
}

impl GrpcWrite {
    fn poll_flush_pending_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.pending_write.is_empty() {
            self.send.reserve_capacity(self.pending_write.len());
            let cap = if self.send.capacity() != 0 {
                self.send.capacity()
            } else {
                match ready!(self.send.poll_capacity(cx)) {
                    Some(Ok(n)) => n,
                    Some(Err(err)) => return Poll::Ready(Err(io::Error::other(err))),
                    None => return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe))),
                }
            };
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
        let initial_filled = dst.filled().len();
        loop {
            if self.pending_read.is_empty() {
                if dst.filled().len() > initial_filled {
                    return Poll::Ready(Ok(()));
                }
                let more = match self.poll_next_chunk(cx)? {
                    Poll::Ready(more) => more,
                    Poll::Pending => {
                        self.pending_read = Bytes::new();
                        return Poll::Pending;
                    }
                };
                if !more {
                    return if matches!(self.decode, DecodeState::FrameHead { pos: 0, .. }) {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof)))
                    };
                }
            }

            let mut consumed = 0usize;
            let this = &mut *self;
            let res: io::Result<bool> = (|| {
                let pending_read = &mut this.pending_read;
                let decode = &mut this.decode;
                while !pending_read.is_empty() {
                    match decode {
                        DecodeState::FrameHead { buf, pos } => {
                            let need = 5 - *pos;
                            let take = need.min(pending_read.len());
                            buf[*pos..*pos + take].copy_from_slice(&pending_read[..take]);
                            pending_read.advance(take);
                            consumed += take;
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
                            let b = pending_read[0];
                            pending_read.advance(1);
                            consumed += 1;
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
                            consumed += 1;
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
                            consumed += 1;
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
                            consumed += take;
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
                            consumed += take;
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
            self.release_read_capacity(consumed)?;
            if res? || dst.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
        }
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
        let max_payload = src.len().min(HUNK_DATA);
        let cap = if self.send.capacity() != 0 {
            self.send.capacity()
        } else {
            let probe_len = 5 + 1 + prost::length_delimiter_len(max_payload) + max_payload;
            self.send.reserve_capacity(probe_len);
            match ready!(self.send.poll_capacity(cx)) {
                Some(Ok(n)) => n,
                Some(Err(err)) => return Poll::Ready(Err(io::Error::other(err))),
                None => return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe))),
            }
        };
        let payload_len = if cap >= 64 {
            max_payload.min(cap - 8).max(1)
        } else {
            max_payload
        };
        self.outgoing.clear();
        self.outgoing.reserve(8 + payload_len);
        put_hunk(&mut self.outgoing, &src[..payload_len]);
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
        Poll::Ready(Ok(payload_len))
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
    frame.reserve(5 + length);
    frame.extend_from_slice(&[0]);
    frame.extend_from_slice(&(length as u32).to_be_bytes());
    frame.extend_from_slice(&[0x0a]);
    // The reservation above leaves room, so encoding cannot fail.
    let _ = prost::encode_length_delimiter(data.len(), frame);
    frame.extend_from_slice(data);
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

    // One tunnel read plus HTTP/2 framing (9 bytes) fits inside one 16 KiB TLS 1.3 record.
    #[test]
    fn a_full_hunk_fits_one_http2_frame() {
        let hunk = Hunk {
            data: Bytes::from(vec![0; HUNK_DATA]),
        };
        assert!(9 + 5 + hunk.encoded_len() <= 16_384);
    }
}

#[cfg(test)]
mod path_tests {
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
            serve(server_io, &settings, false, |mut tunnel, _| async move {
                let mut got = [0u8; 10];
                tunnel.read_exact(&mut got).await?;
                assert_eq!(&got, b"helloearth");
                let reply = vec![42u8; HUNK_DATA + 123];
                tunnel.write_all(&reply).await?;
                tunnel.shutdown().await?;
                Ok(())
            })
            .await
        });

        let (sender, arrived) = crate::transport::connect_grpc(client_io, None)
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

        let mut stream = Stream::client(response, h2_send, arrived);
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
            serve(server, &settings, false, |mut tunnel, _| async move {
                tokio::io::copy(&mut tunnel, &mut tokio::io::sink()).await?;
                Ok(())
            })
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
            let stream = Stream::server(req.into_body(), send, Arc::new(bdp::Received::default()));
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
        let stream = Stream::client(resp, send, Arc::new(bdp::Received::default()));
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
}
