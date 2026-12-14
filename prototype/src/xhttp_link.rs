//! The HTTP connection under an XHTTP outbound: which version Xray would speak,
//! and one way to send a request and move its bodies over each.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{Result, anyhow, ensure};
use bytes::{Buf, Bytes};
use futures_util::FutureExt;
use h2::client::SendRequest;
use h2::{RecvStream, SendStream};
use http::header::{CONNECTION, CONTENT_LENGTH, COOKIE, HOST, TRANSFER_ENCODING};
use http::{HeaderValue, Request, StatusCode, Uri};
use http_body::{Body, Frame, SizeHint};
use hyper::body::Incoming;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use tokio::sync::{OnceCell, mpsc};

use crate::backend::Tunnel;
use crate::bdp::{Received, StreamGuard};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Version {
    H1,
    H2,
    H3,
}

/// Xray's `decideHTTPVersion`, except without TLS (`alpn` is `None`): Xray then
/// speaks HTTP/1.1, this core h2c unless the outbound asks for HTTP/1.1.
pub fn version(reality: bool, alpn: Option<&[String]>) -> Version {
    match alpn {
        _ if reality => Version::H2,
        None => Version::H2,
        Some([only]) if only == "http/1.1" => Version::H1,
        Some([only]) if only == "h3" => Version::H3,
        Some(_) => Version::H2,
    }
}

type Boxed<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// Opens a new connection to the server, security layer included.
pub type Dial = Arc<dyn Fn() -> Boxed<Result<Box<dyn Tunnel>>> + Send + Sync>;

/// HTTP/1.1 connections that finished an upload and can carry another.
pub type Idle = Arc<Mutex<Vec<http1::SendRequest<Outgoing>>>>;

/// As many as one tunnel has uploads outstanding.
pub const H1_IN_FLIGHT: usize = 8;

/// Streams a connection is taken to allow until the server says, as in Go's
/// HTTP/2 transport.
pub const H2_INITIAL_STREAMS: usize = 100;

/// The HTTP/2 connections behind one pooled link. Xray runs XHTTP on Go's
/// transport, which dials another connection once the server's stream limit is
/// reached instead of queueing the request; so does this.
pub struct Connections {
    dial: Dial,
    keep_alive: Option<Duration>,
    budget: Arc<crate::bdp::WindowBudget>,
    open: Mutex<Vec<Arc<Connection>>>,
}

#[derive(Default)]
struct Connection {
    /// Empty while dialling; streams that picked this connection wait on it.
    h2: OnceCell<(SendRequest<Bytes>, Arc<Received>)>,
    /// Streams open or about to be. Changed only under `Connections::open`.
    streams: AtomicUsize,
}

impl Connection {
    fn limit(&self) -> usize {
        self.h2.get().map_or(H2_INITIAL_STREAMS, |(sender, _)| {
            sender.current_max_send_streams()
        })
    }

    /// False once the connection has failed or the server has sent GOAWAY.
    fn alive(&self) -> bool {
        self.h2.get().is_none_or(|(sender, _)| {
            !matches!(sender.clone().ready().now_or_never(), Some(Err(_)))
        })
    }
}

/// One stream's place on a connection, held until both its halves are dropped.
pub struct Slot {
    all: Arc<Connections>,
    on: Arc<Connection>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut open = self.all.open.lock().unwrap();
        if self.on.streams.fetch_sub(1, Relaxed) != 1 {
            return;
        }
        // One idle connection stays as a spare; closing it too would redial
        // each time the load crosses a connection's limit.
        let spare = open
            .iter()
            .any(|other| !Arc::ptr_eq(other, &self.on) && other.streams.load(Relaxed) == 0);
        if spare || !self.on.h2.initialized() {
            // Dropping its last sender closes the connection.
            open.retain(|other| !Arc::ptr_eq(other, &self.on));
        }
    }
}

impl Connections {
    async fn connect(&self) -> Result<(SendRequest<Bytes>, Arc<Received>)> {
        crate::transport::connect_h2_with_budget(
            (self.dial)().await?,
            self.keep_alive,
            self.budget.clone(),
        )
        .await
    }

    /// Takes a place on the first connection with one free, adding a connection
    /// where all are full. Counted at once, so a burst cannot overbook.
    fn reserve(self: &Arc<Self>) -> Slot {
        let mut open = self.open.lock().unwrap();
        open.retain(|connection| connection.alive());
        let free = open
            .iter()
            .find(|connection| connection.streams.load(Relaxed) < connection.limit());
        let on = match free {
            Some(connection) => connection.clone(),
            None => {
                let connection = Arc::<Connection>::default();
                open.push(connection.clone());
                connection
            }
        };
        on.streams.fetch_add(1, Relaxed);
        Slot {
            all: self.clone(),
            on,
        }
    }

    /// A sender with room for one more stream, which the slot accounts for.
    async fn stream(self: &Arc<Self>) -> Result<(SendRequest<Bytes>, Arc<Received>, Slot)> {
        let slot = self.reserve();
        match slot.on.h2.get_or_try_init(|| self.connect()).await {
            Ok((sender, received)) => Ok((sender.clone(), received.clone(), slot)),
            Err(error) => {
                self.open
                    .lock()
                    .unwrap()
                    .retain(|connection| !Arc::ptr_eq(connection, &slot.on));
                Err(error)
            }
        }
    }
}

#[derive(Clone)]
pub enum Link {
    H2(Arc<Connections>),
    /// Every request takes a connection, as Go's transport does for Xray.
    H1 {
        dial: Dial,
        idle: Idle,
    },
    H3 {
        sender: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
        connection: quinn::Connection,
        endpoint: Option<crate::quic::RebindableEndpoint>,
    },
}

/// The response, once its headers say the request was taken.
pub type Answer = Boxed<Result<Download>>;

/// An HTTP/1.1 request body.
pub enum Outgoing {
    Full(Option<Bytes>),
    Stream(mpsc::Receiver<Bytes>),
}

impl Body for Outgoing {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        match self.get_mut() {
            Self::Full(data) => Poll::Ready(data.take().map(|data| Ok(Frame::data(data)))),
            Self::Stream(queue) => queue
                .poll_recv(cx)
                .map(|data| data.map(|data| Ok(Frame::data(data)))),
        }
    }

    fn is_end_stream(&self) -> bool {
        matches!(self, Self::Full(None))
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Full(data) => SizeHint::with_exact(data.as_ref().map_or(0, Bytes::len) as u64),
            Self::Stream(_) => SizeHint::default(),
        }
    }
}

/// The sending half of a request body.
pub enum Upload {
    H2(
        SendStream<Bytes>,
        #[expect(dead_code, reason = "held while the stream lives")] Arc<Slot>,
    ),
    H1(mpsc::Sender<Bytes>),
    H3(h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>),
}

fn broken() -> anyhow::Error {
    io::Error::from(io::ErrorKind::BrokenPipe).into()
}

impl Upload {
    pub async fn send(&mut self, mut data: Bytes) -> Result<()> {
        match self {
            Self::H2(stream, _) => {
                while !data.is_empty() {
                    stream.reserve_capacity(data.len());
                    while stream.capacity() == 0 {
                        std::future::poll_fn(|cx| stream.poll_capacity(cx))
                            .await
                            .ok_or_else(broken)??;
                    }
                    let size = stream.capacity().min(data.len());
                    stream.send_data(data.split_to(size), false)?;
                }
                Ok(())
            }
            Self::H1(queue) => queue.send(data).await.map_err(|_| broken()),
            Self::H3(stream) => Ok(stream.send_data(data).await?),
        }
    }

    pub async fn finish(self) -> Result<()> {
        match self {
            Self::H2(mut stream, _) => stream.send_data(Bytes::new(), true)?,
            Self::H3(mut stream) => stream.finish().await?,
            // Dropping the queue ends the body.
            Self::H1(_) => {}
        }
        Ok(())
    }
}

/// A response body.
pub enum Download {
    H2(
        RecvStream,
        Arc<Received>,
        #[expect(dead_code, reason = "held while the stream lives")] Arc<Slot>,
        #[expect(dead_code, reason = "counts this stream in the window budget")] Arc<StreamGuard>,
        crate::bdp::StreamWindow,
    ),
    H1(Incoming),
    H3(h3::client::RequestStream<h3_quinn::RecvStream, Bytes>),
    /// Already read to its end.
    Done,
}

impl Download {
    /// The next bytes; `consumed` tells the peer once they have gone on.
    pub async fn next(&mut self) -> Result<Option<Bytes>> {
        match self {
            Self::H2(body, received, ..) => {
                let data = body.data().await.transpose()?;
                if let Some(data) = &data {
                    received.add(data.len());
                }
                Ok(data)
            }
            Self::H1(body) => {
                while let Some(frame) =
                    std::future::poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx)).await
                {
                    if let Ok(data) = frame?.into_data() {
                        return Ok(Some(data));
                    }
                }
                Ok(None)
            }
            Self::H3(body) => Ok(body
                .recv_data()
                .await?
                .map(|mut data| data.copy_to_bytes(data.remaining()))),
            Self::Done => Ok(None),
        }
    }

    pub fn consumed(&mut self, length: usize) -> Result<()> {
        if let Self::H2(body, received, _, _, window) = self {
            window.release(body.flow_control(), length, received.window())?;
        }
        Ok(())
    }

    pub async fn drain(mut self) -> Result<()> {
        while let Some(data) = self.next().await? {
            self.consumed(data.len())?;
        }
        Ok(())
    }
}

fn accepted(status: StatusCode) -> Result<()> {
    ensure!(status == StatusCode::OK, "XHTTP request refused: {status}");
    Ok(())
}

/// The request as it is written on an HTTP/1.1 connection.
fn origin_form(request: Request<()>, body: Outgoing) -> Result<Request<Outgoing>> {
    let (mut parts, ()) = request.into_parts();
    let uri = std::mem::take(&mut parts.uri);
    let host = uri
        .authority()
        .ok_or_else(|| anyhow!("request without a host"))?;
    parts
        .headers
        .insert(HOST, HeaderValue::from_str(host.as_str())?);
    parts.uri = Uri::try_from(uri.path_and_query().map_or("/", |path| path.as_str()))?;
    // One Cookie header, as Go writes it.
    let cookies: Vec<&[u8]> = parts
        .headers
        .get_all(COOKIE)
        .iter()
        .map(|v| v.as_bytes())
        .collect();
    if cookies.len() > 1 {
        let joined = HeaderValue::from_bytes(&cookies.join(&b"; "[..]))?;
        parts.headers.insert(COOKIE, joined);
    }
    parts.version = http::Version::HTTP_11;
    // Said outright: hyper would leave a GET's body out, and the server reads one.
    match &body {
        Outgoing::Full(Some(data)) => {
            parts.headers.insert(CONTENT_LENGTH, data.len().into());
        }
        Outgoing::Stream(_) => {
            parts
                .headers
                .insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        }
        Outgoing::Full(None) => {}
    }
    Ok(Request::from_parts(parts, body))
}

async fn h1_connect(dial: &Dial) -> Result<http1::SendRequest<Outgoing>> {
    let (sender, connection) = http1::handshake(TokioIo::new(dial().await?)).await?;
    tokio::spawn(async move {
        if let Err(error) = connection.await {
            crate::log::debug(
                "transport/internet/splithttp",
                &format!("outbound HTTP/1.1 connection closed: {error}"),
            );
        }
    });
    Ok(sender)
}

async fn h2_open(
    connections: &Arc<Connections>,
    request: Request<()>,
    end: bool,
) -> Result<(Answer, Upload)> {
    let (sender, received, slot) = connections.stream().await?;
    let slot = Arc::new(slot);
    let mut sender = sender.ready().await?;
    let (response, stream) = sender.send_request(request, end)?;
    let guard = received.track_stream();
    let upload = Upload::H2(stream, slot.clone());
    let answer = Box::pin(async move {
        let response = response.await?;
        accepted(response.status())?;
        let mut body = response.into_body();
        let window = crate::bdp::StreamWindow::open(body.flow_control(), &received);
        Ok(Download::H2(body, received, slot, guard, window))
    });
    Ok((answer, upload))
}

impl Link {
    /// Dials the first HTTP/2 connection; `dial` also opens any further ones.
    pub async fn h2(dial: Dial, keep_alive: Option<Duration>) -> Result<Self> {
        Self::h2_with_budget(dial, keep_alive, crate::bdp::WindowBudget::global()).await
    }

    pub(crate) async fn h2_with_budget(
        dial: Dial,
        keep_alive: Option<Duration>,
        budget: Arc<crate::bdp::WindowBudget>,
    ) -> Result<Self> {
        let connections = Connections {
            dial,
            keep_alive,
            budget,
            open: Mutex::default(),
        };
        let first = Connection::default();
        let connected = connections.connect().await?;
        let _ = first.h2.set(connected);
        connections.open.lock().unwrap().push(Arc::new(first));
        Ok(Self::H2(Arc::new(connections)))
    }

    /// A request answered while its body, if it has one, is still being written.
    pub async fn open(&self, request: Request<()>, body: bool) -> Result<(Answer, Option<Upload>)> {
        match self {
            Self::H2(connections) => {
                let (answer, upload) = h2_open(connections, request, !body).await?;
                Ok((answer, body.then_some(upload)))
            }
            Self::H1 { dial, .. } => {
                let mut sender = h1_connect(dial).await?;
                let (upload, outgoing) = if body {
                    let (sink, queue) = mpsc::channel(1);
                    (Some(Upload::H1(sink)), Outgoing::Stream(queue))
                } else {
                    (None, Outgoing::Full(None))
                };
                let mut request = origin_form(request, outgoing)?;
                // The connection carries this request and nothing after it.
                request
                    .headers_mut()
                    .insert(CONNECTION, HeaderValue::from_static("close"));
                let response = sender.send_request(request);
                let answer = Box::pin(async move {
                    let response = response.await?;
                    accepted(response.status())?;
                    drop(sender);
                    Ok(Download::H1(response.into_body()))
                });
                Ok((answer, upload))
            }
            Self::H3 { sender, .. } => {
                let stream = sender.clone().send_request(request).await?;
                let (mut send, mut receive) = stream.split();
                let upload = if body {
                    Some(Upload::H3(send))
                } else {
                    send.finish().await?;
                    None
                };
                let answer = Box::pin(async move {
                    let response = receive.recv_response().await?;
                    accepted(response.status())?;
                    Ok(Download::H3(receive))
                });
                Ok((answer, upload))
            }
        }
    }

    /// A request whose body is known; `data` empty sends none.
    pub async fn post(&self, request: Request<()>, data: Bytes) -> Result<Answer> {
        match self {
            Self::H2(connections) => {
                let empty = data.is_empty();
                let (answer, mut upload) = h2_open(connections, request, empty).await?;
                if !empty {
                    upload.send(data).await?;
                    upload.finish().await?;
                }
                Ok(answer)
            }
            Self::H1 { dial, idle } => {
                let body = Outgoing::Full((!data.is_empty()).then_some(data));
                let request = origin_form(request, body)?;
                let (dial, idle) = (dial.clone(), idle.clone());
                Ok(Box::pin(h1_post(dial, idle, request)))
            }
            Self::H3 { .. } => {
                let (answer, upload) = self.open(request, !data.is_empty()).await?;
                if let Some(mut upload) = upload {
                    upload.send(data).await?;
                    upload.finish().await?;
                }
                Ok(answer)
            }
        }
    }
}

async fn h1_post(dial: Dial, idle: Idle, mut request: Request<Outgoing>) -> Result<Download> {
    loop {
        let waiting = idle.lock().unwrap().pop();
        let reused = waiting.is_some();
        let mut sender = match waiting {
            Some(sender) => sender,
            None => h1_connect(&dial).await?,
        };
        if sender.ready().await.is_err() {
            ensure!(reused, "XHTTP upload connection closed");
            continue;
        }
        let response = match sender.try_send_request(request).await {
            Ok(response) => response,
            // An idle connection the server had closed: nothing was sent on it.
            Err(mut error) => match error.take_message() {
                Some(unsent) if reused => {
                    request = unsent;
                    continue;
                }
                _ => return Err(error.into_error().into()),
            },
        };
        accepted(response.status())?;
        Download::H1(response.into_body()).drain().await?;
        let mut idle = idle.lock().unwrap();
        if idle.len() < H1_IN_FLIGHT && !sender.is_closed() {
            idle.push(sender);
        }
        return Ok(Download::Done);
    }
}

/// Runs HTTP/3 on a QUIC connection already made, retaining a rebindable
/// endpoint handle for QUIC connection migration on network changes.
pub async fn h3_with_endpoint(
    connection: quinn::Connection,
    endpoint: Option<crate::quic::RebindableEndpoint>,
) -> Result<Link> {
    let (mut driver, sender) = h3::client::builder()
        .send_grease(false)
        .build(h3_quinn::Connection::new(connection.clone()))
        .await?;
    tokio::spawn(async move {
        let error = driver.wait_idle().await;
        if !error.is_h3_no_error() {
            crate::log::debug(
                "transport/internet/splithttp",
                &format!("outbound HTTP/3 connection closed: {error}"),
            );
        }
    });
    Ok(Link::H3 {
        sender,
        connection,
        endpoint,
    })
}

impl Link {
    /// A pooled connection that can still take a request.
    pub async fn ready(self) -> Option<Self> {
        match self {
            Self::H2(ref connections) => {
                let mut open = connections.open.lock().unwrap();
                open.retain(|connection| connection.alive());
                let left = !open.is_empty();
                drop(open);
                left.then_some(self)
            }
            Self::H3 { ref connection, .. } => connection.close_reason().is_none().then_some(self),
            Self::H1 { .. } => Some(self),
        }
    }

    /// Attempts live QUIC socket rebind on HTTP/3 links. Returns `true` if the
    /// link migrated successfully and may stay pooled; returns `false` (closing
    /// any QUIC connection immediately) when the link should be evicted.
    pub fn on_network_changed(&self) -> bool {
        match self {
            Self::H3 {
                connection,
                endpoint,
                ..
            } => {
                if connection.close_reason().is_none()
                    && let Some(ep) = endpoint
                    && ep.rebind().is_ok()
                {
                    return true;
                }
                connection.close(0u32.into(), b"network changed");
                false
            }
            Self::H2(_) | Self::H1 { .. } => false,
        }
    }

    /// Forcefully closes an underlying QUIC connection if present.
    pub fn close_now(&self) {
        if let Self::H3 { connection, .. } = self {
            connection.close(0u32.into(), b"reset");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_follows_xray() {
        let alpn = |list: &[&str]| list.iter().map(|&p| p.to_owned()).collect::<Vec<_>>();
        assert_eq!(version(true, Some(&alpn(&["http/1.1"]))), Version::H2);
        assert_eq!(version(false, None), Version::H2, "h2c without TLS");
        assert_eq!(version(false, Some(&alpn(&[]))), Version::H2);
        assert_eq!(version(false, Some(&alpn(&["http/1.1"]))), Version::H1);
        assert_eq!(version(false, Some(&alpn(&["h3"]))), Version::H3);
        assert_eq!(version(false, Some(&alpn(&["h2"]))), Version::H2);
        assert_eq!(version(false, Some(&alpn(&["h3", "h2"]))), Version::H2);
    }

    #[test]
    fn http1_requests_carry_a_host_and_one_cookie() {
        let request = Request::get("https://a.test:8443/p/s?x=1")
            .header("cookie", "a=1")
            .header("cookie", "b=2")
            .body(())
            .unwrap();
        let sent = origin_form(request, Outgoing::Full(None)).unwrap();
        assert_eq!(sent.uri(), "/p/s?x=1");
        assert_eq!(sent.headers()["host"], "a.test:8443");
        assert_eq!(sent.headers().get_all("cookie").iter().count(), 1);
        assert_eq!(sent.headers()["cookie"], "a=1; b=2");
    }
}
