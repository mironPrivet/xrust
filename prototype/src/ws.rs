use std::collections::HashMap;
use std::io;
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
    /// Queues a due Ping; errors surface through the regular read/write paths.
    fn poll_heartbeat(&mut self, cx: &mut Context<'_>) {
        let Some(interval) = self.heartbeat.as_mut() else {
            return;
        };
        while interval.poll_tick(cx).is_ready() {
            self.ping_due = true;
        }
        if self.ping_due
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

pub async fn accept<S>(
    socket: S,
    settings: &Settings,
    trusted_forwarding_headers: &[String],
) -> Result<(Ws<S>, Option<IpAddr>)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut pending = Bytes::new();
    let mut forwarded_ip = None;
    let path = settings.path.split('?').next().unwrap_or("/");
    let config = WebSocketConfig::default()
        .read_buffer_size(64 * 1024)
        .write_buffer_size(0)
        .max_write_buffer_size(128 * 1024 + 4096)
        .max_message_size(Some(2 * 1024 * 1024))
        .max_frame_size(Some(2 * 1024 * 1024));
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
    let mut ws = Ws::new(stream).with_heartbeat(settings.heartbeat_period);
    ws.pending = pending;
    Ok((ws, forwarded_ip))
}

pub(crate) fn forwarded_client_ip(headers: &http::HeaderMap, trusted: &[String]) -> Option<IpAddr> {
    if trusted.is_empty()
        || !trusted
            .iter()
            .any(|name| headers.contains_key(name.as_str()))
    {
        return None;
    }
    // Xray prefers X-Real-IP when it is present; X-Forwarded-For stays the
    // fallback. This core keeps XFF first so the existing local nginx setup
    // (which puts the client first and the CDN edge in X-Real-IP) does not
    // regress; X-Real-IP is used when XFF is absent or unparseable.
    if let Some(ip) = headers
        .get("x-forwarded-for")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(',').next())
        .and_then(|value| value.trim().parse().ok())
    {
        return Some(ip);
    }
    headers
        .get("x-real-ip")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse().ok())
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
    fn xff_stays_first_when_both_headers_exist() {
        let mut headers = http::HeaderMap::new();
        headers.insert("x-forwarded-for", "203.0.113.9, 192.0.2.1".parse().unwrap());
        headers.insert("x-real-ip", "198.51.100.7".parse().unwrap());
        assert_eq!(
            forwarded_client_ip(&headers, &["X-Real-IP".into()]),
            Some("203.0.113.9".parse().unwrap())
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
                Some(Ok(Message::Text(text))) => {
                    self.pending = Bytes::copy_from_slice(text.as_bytes())
                }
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
        Pin::new(&mut self.stream)
            .start_send(Message::Binary(payload))
            .map_err(io_error)?;
        Poll::Ready(Ok(size))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx).map_err(io_error)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.closing && self.eof {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.stream).poll_close(cx).map_err(io_error)
    }
}
