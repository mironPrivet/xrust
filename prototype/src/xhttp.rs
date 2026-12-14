//! XHTTP server: stream-one, stream-up and packet-up over HTTP/1.1, HTTP/2 and
//! HTTP/3, following Xray's `splithttp`.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{
    AtomicBool, AtomicUsize,
    Ordering::{Acquire, Relaxed, Release},
};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use anyhow::Result;
use bytes::{Buf, Bytes, BytesMut};
use h2::{RecvStream, SendStream, server::SendResponse};
use http::header::{CACHE_CONTROL, CONTENT_TYPE, HOST, ORIGIN, REFERER};
use http::request::Parts;
use http::uri::Authority;
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode};
use http_body::{Body, Frame};
use hyper::body::Incoming;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::{timeout, timeout_at};

use crate::bdp;
use crate::xhttp_config::{Config, Place};

const CHUNK: usize = 64 * 1024;
const IDLE: Duration = Duration::from_secs(120);
/// A session without a download request is forgotten after this.
const SESSION_TTL: Duration = Duration::from_secs(30);
const MAX_SESSIONS: usize = 8192;
/// Hard cap on total unconsumed `packet-up` bytes buffered across all sessions.
const MAX_BUFFERED_BYTES: usize = 64 * 1024 * 1024;
/// Hard cap on unconsumed `packet-up` bytes buffered for a single session.
const MAX_SESSION_BUFFERED_BYTES: usize = 8 * 1024 * 1024;
/// Maximum time allowed to read a single `packet-up` POST body.
const PACKET_READ_TIMEOUT: Duration = Duration::from_secs(30);
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const H2_WINDOW: u32 = bdp::H2_BASE_WINDOW;

pub struct Settings {
    config: Config,
    /// Shared by every connection: packet uploads may arrive on any of them.
    sessions: Mutex<HashMap<String, Arc<Session>>>,
    reaper_running: AtomicBool,
    slots: Arc<Semaphore>,
    buffered_bytes: Arc<AtomicUsize>,
}

impl Settings {
    fn new(config: Config) -> Self {
        Self {
            config,
            sessions: Mutex::default(),
            reaper_running: AtomicBool::new(false),
            slots: Arc::new(Semaphore::new(4096)),
            buffered_bytes: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self::new(Config::parse(serde_json::json!({})).expect("default XHTTP settings"))
    }
}

impl<'de> serde::Deserialize<'de> for Settings {
    fn deserialize<D: serde::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(input)?;
        Config::parse(value)
            .map(Self::new)
            .map_err(|error| serde::de::Error::custom(format!("{error:#}")))
    }
}

/// A packet-up buffer's reservation against the session and global budgets.
/// While a POST is still being read, `len` is the reserved amount (at least
/// the bytes collected so far) and `bytes` is empty; once complete, `bytes`
/// holds the packet and `len` is its exact length. Dropping it, including on
/// timeout or cancellation, releases whatever is still reserved.
struct BudgetedBytes {
    bytes: Bytes,
    len: usize,
    global: Arc<AtomicUsize>,
    session: Arc<AtomicUsize>,
}

/// Woken whenever queued packet bytes are released, for uploads waiting on the budget.
static BUDGET_FREED: tokio::sync::Notify = tokio::sync::Notify::const_new();

impl BudgetedBytes {
    fn reservation(session: &Session) -> Self {
        Self {
            bytes: Bytes::new(),
            len: 0,
            global: session.global_buffered_bytes.clone(),
            session: session.buffered_bytes.clone(),
        }
    }

    fn release_excess(&mut self, actual: usize) {
        debug_assert!(self.len >= actual);
        let excess = self.len.saturating_sub(actual);
        self.len = actual;
        if excess > 0 {
            self.session.fetch_sub(excess, Relaxed);
            self.global.fetch_sub(excess, Relaxed);
            BUDGET_FREED.notify_waiters();
        }
    }
}

/// Reserves `amount` additional bytes for an in-progress packet before that
/// memory is retained. Waits for queued bytes to drain until `deadline`.
/// Returns false on timeout without changing the reservation; callers drop or
/// shrink it on every other error path.
async fn reserve_budget(
    reservation: &mut BudgetedBytes,
    amount: usize,
    session_limit: usize,
    deadline: tokio::time::Instant,
) -> bool {
    if amount == 0 {
        return true;
    }
    loop {
        // Registered before the check, so a release in between is not missed.
        let freed = BUDGET_FREED.notified();
        let mut freed = std::pin::pin!(freed);
        freed.as_mut().enable();
        if try_reserve_budget(&reservation.session, amount, session_limit) {
            if try_reserve_budget(&reservation.global, amount, MAX_BUFFERED_BYTES) {
                reservation.len += amount;
                return true;
            }
            reservation.session.fetch_sub(amount, Relaxed);
        }
        if tokio::time::timeout_at(deadline, freed).await.is_err() {
            return false;
        }
    }
}

impl Drop for BudgetedBytes {
    fn drop(&mut self) {
        if self.len > 0 {
            self.session.fetch_sub(self.len, Relaxed);
            self.global.fetch_sub(self.len, Relaxed);
            BUDGET_FREED.notify_waiters();
        }
    }
}

/// Per-session cap: what a full reorder window of maximal packets needs, never below
/// the old fixed cap; the process-wide cap still bounds the sum.
fn session_buffer_limit(config: &Config) -> usize {
    config
        .max_buffered
        .saturating_mul(config.max_post)
        .clamp(MAX_SESSION_BUFFERED_BYTES, MAX_BUFFERED_BYTES)
}

fn try_reserve_budget(counter: &AtomicUsize, amount: usize, limit: usize) -> bool {
    if amount == 0 {
        return true;
    }
    counter
        .try_update(Relaxed, Relaxed, |current| {
            current.checked_add(amount).filter(|&next| next <= limit)
        })
        .is_ok()
}

enum Packet {
    Data(u64, BudgetedBytes),
    /// The body of a stream-up request.
    Stream(Upload),
}

struct Session {
    packets: mpsc::Sender<Packet>,
    /// Taken by the download request.
    queue: Mutex<Option<mpsc::Receiver<Packet>>>,
    has_stream: AtomicBool,
    created_at: tokio::time::Instant,
    buffered_bytes: Arc<AtomicUsize>,
    global_buffered_bytes: Arc<AtomicUsize>,
}

impl Settings {
    fn session(self: &Arc<Self>, id: &str) -> Option<Arc<Session>> {
        let mut sessions = self.sessions.lock().unwrap();
        if let Some(session) = sessions.get(id) {
            return Some(session.clone());
        }
        if sessions.len() >= MAX_SESSIONS || id.len() > 128 {
            return None;
        }
        let (packets, queue) = mpsc::channel(self.config.max_buffered);
        let session = Arc::new(Session {
            packets,
            queue: Mutex::new(Some(queue)),
            has_stream: AtomicBool::new(false),
            created_at: tokio::time::Instant::now(),
            buffered_bytes: Arc::new(AtomicUsize::new(0)),
            global_buffered_bytes: self.buffered_bytes.clone(),
        });
        sessions.insert(id.to_owned(), session.clone());
        drop(sessions);
        self.ensure_reaper();
        Some(session)
    }

    fn ensure_reaper(self: &Arc<Self>) {
        if self
            .reaper_running
            .compare_exchange(false, true, Acquire, Relaxed)
            .is_err()
        {
            return;
        }
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(5));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let Some(settings) = weak.upgrade() else {
                    break;
                };
                let now = tokio::time::Instant::now();
                let mut sessions = settings.sessions.lock().unwrap();
                sessions.retain(|_, session| {
                    !(now.duration_since(session.created_at) >= SESSION_TTL
                        && session.queue.lock().unwrap().take().is_some())
                });
                if sessions.is_empty() {
                    settings.reaper_running.store(false, Release);
                    break;
                }
            }
        });
    }

    fn forget(&self, id: &str, session: &Arc<Session>) {
        let mut sessions = self.sessions.lock().unwrap();
        if sessions
            .get(id)
            .is_some_and(|old| Arc::ptr_eq(old, session))
        {
            sessions.remove(id);
        }
    }
}

/// Removes a session when its download ends.
struct Forget {
    settings: Arc<Settings>,
    id: String,
    session: Arc<Session>,
}

impl Drop for Forget {
    fn drop(&mut self) {
        self.settings.forget(&self.id, &self.session);
    }
}

/// What a request asks for.
enum Action {
    Refuse(StatusCode),
    Preflight,
    Packet(Arc<Session>, u64),
    StreamUp(Arc<Session>, bool),
    /// stream-one without a session, otherwise the download half of one.
    Download(Option<(String, Arc<Session>)>),
}

fn action(settings: &Arc<Settings>, request: &Parts) -> Action {
    use Action::*;
    let config = &settings.config;
    if !config.host.is_empty() {
        let host = request.uri.authority().cloned().or_else(|| {
            request
                .headers
                .get(HOST)?
                .to_str()
                .ok()?
                .parse::<Authority>()
                .ok()
        });
        if !host.is_some_and(|host| host.host().eq_ignore_ascii_case(&config.host)) {
            return Refuse(StatusCode::NOT_FOUND);
        }
    }
    if !request.uri.path().starts_with(&config.path) {
        return Refuse(StatusCode::NOT_FOUND);
    }
    if request.method == Method::OPTIONS
        && request
            .headers
            .contains_key("access-control-request-method")
    {
        return Preflight;
    }
    if !config.padding_valid(&request.uri, &request.headers) {
        return Refuse(StatusCode::BAD_REQUEST);
    }
    let (id, seq) = config.metadata(&request.uri, &request.headers);
    if id.is_empty() {
        if !config.stream_one {
            return Refuse(StatusCode::BAD_REQUEST);
        }
        return Download(None);
    }
    let Some(session) = settings.session(&id) else {
        return Refuse(StatusCode::SERVICE_UNAVAILABLE);
    };
    let uplink = request.method != Method::GET || !seq.is_empty();
    if !uplink {
        return Download(Some((id.into_owned(), session)));
    }
    if seq.is_empty() {
        if !config.stream_up {
            return Refuse(StatusCode::BAD_REQUEST);
        }
        // Clients that send padding in Referer, or obfuscated, expect keepalive bytes.
        let keepalive = request.headers.contains_key(REFERER) || config.padding_obfs;
        return StreamUp(session, keepalive);
    }
    if !config.packet_up {
        return Refuse(StatusCode::BAD_REQUEST);
    }
    match seq.parse() {
        Ok(seq) => Packet(session, seq),
        Err(_) => Refuse(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

/// Headers every response carries.
fn base_headers(config: &Config, request: &Parts, status: StatusCode) -> http::response::Builder {
    let origin = request.headers.get(ORIGIN).cloned();
    let mut response = Response::builder().status(status).header(
        "access-control-allow-origin",
        origin.unwrap_or_else(|| HeaderValue::from_static("*")),
    );
    if [
        config.session_place,
        config.seq_place,
        config.padding_place,
        config.data_place,
    ]
    .contains(&Place::Cookie)
    {
        response = response.header("access-control-allow-credentials", "true");
    }
    if request.method == Method::OPTIONS {
        let asked = |name: &str| {
            request
                .headers
                .get(name)
                .cloned()
                .unwrap_or_else(|| HeaderValue::from_static("*"))
        };
        response = response
            .header(
                "access-control-allow-methods",
                asked("access-control-request-method"),
            )
            .header(
                "access-control-allow-headers",
                asked("access-control-request-headers"),
            );
    }
    if let Some((name, value)) = config.response_padding_header() {
        response = response.header(name, value);
    }
    response
}

/// Keeps proxies from buffering or caching a streamed response.
fn unbuffered(response: http::response::Builder) -> http::response::Builder {
    response
        .header(CACHE_CONTROL, "no-store")
        .header("x-accel-buffering", "no")
}

fn download_headers(config: &Config, response: http::response::Builder) -> http::response::Builder {
    let response = unbuffered(response);
    if config.no_sse_header {
        response
    } else {
        response.header(CONTENT_TYPE, "text/event-stream")
    }
}

/// A request body.
enum Reader {
    H2(
        RecvStream,
        Arc<bdp::Received>,
        #[expect(dead_code, reason = "counts this stream in the window budget")]
        Arc<bdp::StreamGuard>,
        bdp::StreamWindow,
    ),
    H1(Incoming),
    H3(h3::server::RequestStream<h3_quinn::RecvStream, Bytes>),
}

impl Reader {
    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<Bytes>>> {
        match self {
            Self::H2(body, received, _, window) => match ready!(body.poll_data(cx)) {
                Some(Ok(data)) => {
                    received.add(data.len());
                    // The caller holds one such chunk at a time.
                    let _ = window.release(body.flow_control(), data.len(), received.window());
                    Poll::Ready(Some(Ok(data)))
                }
                Some(Err(error)) => Poll::Ready(Some(Err(io::Error::other(error)))),
                None => Poll::Ready(None),
            },
            Self::H1(body) => loop {
                match ready!(Pin::new(&mut *body).poll_frame(cx)) {
                    Some(Ok(frame)) => match frame.into_data() {
                        Ok(data) => return Poll::Ready(Some(Ok(data))),
                        Err(_) => continue,
                    },
                    Some(Err(error)) => return Poll::Ready(Some(Err(io::Error::other(error)))),
                    None => return Poll::Ready(None),
                }
            },
            Self::H3(body) => Poll::Ready(match ready!(body.poll_recv_data(cx)) {
                Ok(Some(mut data)) => Some(Ok(data.copy_to_bytes(data.remaining()))),
                Ok(None) => None,
                Err(error) => Some(Err(io::Error::other(error))),
            }),
        }
    }
}

/// A stream-up body; its request is answered until this is dropped.
struct Upload {
    body: Reader,
    _done: oneshot::Sender<()>,
}

/// Reassembles packet uploads in sequence order, or follows a stream-up body.
struct Queue {
    packets: mpsc::Receiver<Packet>,
    early: BTreeMap<u64, BudgetedBytes>,
    next: u64,
    limit: usize,
    stream: Option<Upload>,
}

impl Queue {
    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<Bytes>>> {
        loop {
            if let Some(stream) = &mut self.stream {
                return stream.body.poll_data(cx);
            }
            if let Some(budgeted) = self.early.remove(&self.next) {
                self.next += 1;
                let data = budgeted.bytes.clone();
                drop(budgeted);
                if data.is_empty() {
                    continue;
                }
                return Poll::Ready(Some(Ok(data)));
            }
            if self.early.len() > self.limit {
                return Poll::Ready(Some(Err(io::Error::other("packet queue is too large"))));
            }
            match ready!(self.packets.poll_recv(cx)) {
                Some(Packet::Data(seq, data)) => {
                    if seq >= self.next {
                        self.early.insert(seq, data);
                    }
                }
                Some(Packet::Stream(upload)) => self.stream = Some(upload),
                None => return Poll::Ready(None),
            }
        }
    }
}

enum Source {
    Body(Reader),
    Queue(Box<Queue>),
}

enum Sink {
    H2(SendStream<Bytes>),
    /// An HTTP/1.1 or HTTP/3 response body, and word that it was dropped.
    Pipe(DuplexStream, oneshot::Receiver<()>),
}

/// One tunnel, whatever requests carry its two directions.
pub struct Stream {
    source: Source,
    sink: Sink,
    pending: Bytes,
    /// Reused for outgoing DATA payloads once h2 has written the previous one.
    outgoing: BytesMut,
    /// A write waits for capacity, and owns h2's one wakeup slot of the stream.
    writing: bool,
    closed: bool,
    /// How the upload ended, met while filling a read that already had data; the
    /// next read reports it.
    ended: Option<io::Result<()>>,
}

impl Stream {
    fn new(source: Source, sink: Sink) -> Self {
        Self {
            source,
            sink,
            pending: Bytes::new(),
            outgoing: BytesMut::new(),
            writing: false,
            closed: false,
            ended: None,
        }
    }

    fn poll_source(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<Bytes>>> {
        match &mut self.source {
            Source::Body(body) => body.poll_data(cx),
            Source::Queue(queue) => queue.poll_data(cx),
        }
    }

    /// Whether the client has abandoned the response.
    fn poll_gone(&mut self, cx: &mut Context<'_>) -> bool {
        match &mut self.sink {
            Sink::H2(send) => !self.writing && !self.closed && send.poll_reset(cx).is_ready(),
            Sink::Pipe(_, gone) => Pin::new(gone).poll(cx).is_ready(),
        }
    }

    fn finish(&mut self) {
        if !self.closed {
            self.closed = true;
            if let Sink::H2(send) = &mut self.sink {
                let _ = send.send_data(Bytes::new(), true);
            }
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // Once the response is over the session is over, as in Xray: a packet-up
        // upload has no end of its own, so waiting for one only holds the tunnel,
        // its target connection and the queued packets until the idle reaper.
        if self.closed && self.pending.is_empty() && matches!(self.source, Source::Queue(_)) {
            return Poll::Ready(Ok(()));
        }
        if self.pending.is_empty() {
            if let Some(ended) = &mut self.ended {
                // EOF stays; an error is reported once, then reads see EOF.
                return Poll::Ready(std::mem::replace(ended, Ok(())));
            }
        }
        while self.pending.is_empty() {
            match self.poll_source(cx) {
                Poll::Ready(Some(data)) => self.pending = data?,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                // Nothing else ends an upload queue whose client has left.
                Poll::Pending if matches!(self.source, Source::Queue(_)) && self.poll_gone(cx) => {
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        loop {
            let length = self.pending.len().min(buffer.remaining());
            buffer.put_slice(&self.pending[..length]);
            self.pending.advance(length);
            // Fill the rest from chunks that have already arrived, so the target
            // gets one large write instead of one per DATA frame.
            if buffer.remaining() == 0 {
                break;
            }
            match self.poll_source(cx) {
                Poll::Ready(Some(Ok(data))) => self.pending = data,
                Poll::Ready(Some(Err(error))) => {
                    self.ended = Some(Err(error));
                    break;
                }
                Poll::Ready(None) => {
                    self.ended = Some(Ok(()));
                    break;
                }
                Poll::Pending => break,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buffer.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let stream = &mut *self;
        let send = match &mut stream.sink {
            Sink::Pipe(pipe, _) => return Pin::new(pipe).poll_write(cx, buffer),
            Sink::H2(send) => send,
        };
        let requested = buffer.len().min(CHUNK);
        send.reserve_capacity(requested);
        while send.capacity() == 0 {
            stream.writing = true;
            match send.poll_capacity(cx) {
                Poll::Ready(Some(Ok(_))) => {}
                Poll::Ready(Some(Err(error))) => return Poll::Ready(Err(io::Error::other(error))),
                Poll::Ready(None) => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
                Poll::Pending => {
                    stream.outgoing = BytesMut::new();
                    return Poll::Pending;
                }
            }
        }
        stream.writing = false;
        let length = send.capacity().min(requested);
        stream.outgoing.extend_from_slice(&buffer[..length]);
        send.send_data(stream.outgoing.split().freeze(), false)
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(length))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.sink {
            // The HTTP/2 connection drives queued frames independently of this stream.
            Sink::H2(_) => Poll::Ready(Ok(())),
            Sink::Pipe(pipe, _) => Pin::new(pipe).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if let Sink::Pipe(pipe, _) = &mut this.sink {
            this.closed = true;
            return Pin::new(pipe).poll_shutdown(cx);
        }
        self.finish();
        Poll::Ready(Ok(()))
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.finish();
    }
}

fn download_source(
    settings: &Arc<Settings>,
    body: Reader,
    session: Option<(String, Arc<Session>)>,
) -> Option<(Source, Option<Forget>)> {
    let Some((id, session)) = session else {
        return Some((Source::Body(body), None));
    };
    let packets = session.queue.lock().unwrap().take()?;
    let queue = Queue {
        packets,
        early: BTreeMap::new(),
        next: 0,
        limit: settings.config.max_buffered,
        stream: None,
    };
    let forget = Forget {
        settings: settings.clone(),
        id,
        session,
    };
    Some((Source::Queue(Box::new(queue)), Some(forget)))
}

/// Takes one packet upload; the status to answer with.
async fn receive_packet(
    config: &Config,
    headers: &HeaderMap,
    declared: Option<u64>,
    body: Reader,
    session: &Session,
    seq: u64,
) -> Result<(StatusCode, bool)> {
    // Xray answers 400 to a bad header payload or an unreadable body.
    let Ok(mut data) = config.header_payload(headers) else {
        return Ok((StatusCode::BAD_REQUEST, false));
    };
    let wants_body = matches!(config.data_place, Place::Auto | Place::Body);
    let before = data.len();
    if before > config.max_post {
        return Ok((StatusCode::PAYLOAD_TOO_LARGE, false));
    }
    if wants_body {
        if declared.is_some_and(|length| length > config.max_post as u64) {
            return Ok((StatusCode::PAYLOAD_TOO_LARGE, false));
        }
        if let Some(length) = declared
            && before
                .checked_add(length as usize)
                .is_none_or(|total| total > config.max_post)
        {
            return Ok((StatusCode::PAYLOAD_TOO_LARGE, false));
        }
    }

    // Account for header-borne bytes and (when known) the declared body
    // before keeping the body in memory. Unknown-length bodies reserve one
    // bounded read chunk ahead and are reconciled to their actual length at
    // EOF. Any early return drops this reservation.
    let session_limit = session_buffer_limit(config);
    let deadline = tokio::time::Instant::now() + PACKET_READ_TIMEOUT;
    let mut reserved = BudgetedBytes::reservation(session);
    if !reserve_budget(&mut reserved, before, session_limit, deadline).await {
        return Ok((StatusCode::TOO_MANY_REQUESTS, false));
    }
    if wants_body {
        if let Some(length) = declared {
            let total = before + length as usize;
            let extra = total.saturating_sub(reserved.len);
            if !reserve_budget(&mut reserved, extra, session_limit, deadline).await {
                return Ok((StatusCode::TOO_MANY_REQUESTS, false));
            }
            // One allocation of the declared size: growth by doubling leaves up to
            // twice the packet resident for as long as it waits in the queue.
            data.reserve_exact(length as usize);
        }
        let mut body = body;
        loop {
            if declared.is_none() {
                // Make room for the next bounded read chunk before asking the
                // transport for it, so blocked uploads hold no unaccounted body.
                let target = data.len().saturating_add(CHUNK).min(config.max_post);
                if target > reserved.len {
                    let extra = target - reserved.len;
                    if !reserve_budget(&mut reserved, extra, session_limit, deadline).await {
                        return Ok((StatusCode::TOO_MANY_REQUESTS, false));
                    }
                }
            }
            let next = timeout_at(deadline, std::future::poll_fn(|cx| body.poll_data(cx))).await;
            let chunk = match next {
                Err(_) => return Ok((StatusCode::REQUEST_TIMEOUT, false)),
                Ok(None) => break,
                Ok(Some(Err(_))) => return Ok((StatusCode::BAD_REQUEST, false)),
                Ok(Some(Ok(chunk))) => chunk,
            };
            let Some(new_len) = data
                .len()
                .checked_add(chunk.len())
                .filter(|length| *length <= config.max_post)
            else {
                return Ok((StatusCode::PAYLOAD_TOO_LARGE, false));
            };
            if new_len > reserved.len {
                // A transport delivered a chunk larger than the reserved
                // read-ahead window. Account for the difference before
                // copying it into the packet buffer.
                let extra = new_len - reserved.len;
                if !reserve_budget(&mut reserved, extra, session_limit, deadline).await {
                    return Ok((StatusCode::TOO_MANY_REQUESTS, false));
                }
            }
            data.extend_from_slice(&chunk);
        }
    }
    let len = data.len();
    if len > config.max_post {
        return Ok((StatusCode::PAYLOAD_TOO_LARGE, false));
    }
    let empty_body = len == before;
    reserved.release_excess(len);
    debug_assert_eq!(reserved.len, len);
    reserved.bytes = data.into();
    // Xray holds up to scMaxBufferedPosts packets per session and blocks the POST
    // when the queue is full; wait for the tunnel to drain instead of failing it.
    if session.has_stream.load(Relaxed)
        || session
            .packets
            .send(Packet::Data(seq, reserved))
            .await
            .is_err()
    {
        return Ok((StatusCode::INTERNAL_SERVER_ERROR, false));
    }
    Ok((StatusCode::OK, empty_body))
}

/// Gives a stream-up body to the session; resolves when the tunnel drops it.
async fn offer_stream(body: Reader, session: &Session) -> Option<oneshot::Receiver<()>> {
    if session.has_stream.swap(true, Relaxed) {
        return None;
    }
    let (done, finished) = oneshot::channel();
    let upload = Upload { body, _done: done };
    session.packets.send(Packet::Stream(upload)).await.ok()?;
    Some(finished)
}

/// Waits for the tunnel to let go of a stream-up body, sending padding as asked.
async fn keep_answering<F, R>(
    config: &Config,
    mut finished: oneshot::Receiver<()>,
    keepalive: bool,
    mut send: F,
) where
    F: FnMut(Bytes) -> R,
    R: Future<Output = bool>,
{
    loop {
        let pause = Duration::from_secs(config.stream_up_secs.random() as u64);
        tokio::select! {
            _ = &mut finished => return,
            () = tokio::time::sleep(pause), if keepalive && !pause.is_zero() => {
                if !send(vec![b'X'; config.padding.random()].into()).await {
                    return;
                }
            }
        }
    }
}

pub fn server_builder() -> h2::server::Builder {
    // Starts at the small base window (64 KiB) so many unread uploads stay bounded;
    // `serve_h2` grows it adaptively via BDP within the process-wide window budget.
    let mut builder = h2::server::Builder::new();
    builder
        .initial_window_size(H2_WINDOW)
        .initial_connection_window_size(crate::transport::H2_CONNECTION_WINDOW)
        // Go's default; a client holding one connection puts every flow on it.
        .max_concurrent_streams(250)
        .max_header_list_size(16 * 1024)
        .max_frame_size(64 * 1024)
        // A 64 KiB DATA frame per write; 128 KiB cost memory for no gain.
        .max_send_buffer_size(64 * 1024);
    builder
}

/// A connection whose first bytes were read to tell the protocol.
pub struct Prefixed<S> {
    prefix: Bytes,
    inner: S,
}

impl<S> Prefixed<S> {
    pub fn new(prefix: impl Into<Bytes>, inner: S) -> Self {
        Self {
            prefix: prefix.into(),
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let length = self.prefix.len().min(buffer.remaining());
            buffer.put_slice(&self.prefix[..length]);
            self.prefix.advance(length);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buffer)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        slices: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, slices)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Serves one connection. `trusted` names the headers that make
/// X-Forwarded-For believable, and each tunnel is told the client it names.
pub async fn serve<S, F, R>(
    mut stream: S,
    settings: &Arc<Settings>,
    trusted: &[String],
    handle: F,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Fn(Stream, Option<IpAddr>) -> R + Clone + Send + Sync + 'static,
    R: Future<Output = Result<()>> + Send + 'static,
{
    // Cleartext inbounds speak both protocols, as Go's server does.
    let mut prefix = Vec::new();
    timeout(crate::CONNECT_TIMEOUT, async {
        while prefix.len() < PREFACE.len() && PREFACE.starts_with(&prefix) {
            if stream.read_buf(&mut prefix).await? == 0 {
                break;
            }
        }
        Ok::<_, io::Error>(())
    })
    .await??;
    if prefix.is_empty() {
        return Ok(());
    }
    let h2 = prefix.starts_with(PREFACE);
    let stream = Prefixed {
        prefix: prefix.into(),
        inner: stream,
    };
    if h2 {
        serve_h2(stream, settings, trusted, handle).await
    } else {
        serve_h1(stream, settings, trusted, handle).await
    }
}

async fn serve_h2<S, F, R>(
    stream: S,
    settings: &Arc<Settings>,
    trusted: &[String],
    handle: F,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Fn(Stream, Option<IpAddr>) -> R + Clone + Send + Sync + 'static,
    R: Future<Output = Result<()>> + Send + 'static,
{
    let mut builder = server_builder();
    builder.max_header_list_size(header_limit(&settings.config) as u32);
    let mut connection = timeout(crate::CONNECT_TIMEOUT, builder.handshake(stream)).await??;
    let mut requests = JoinSet::new();
    let received = Arc::new(bdp::Received::default());
    // Streams take up a new window as they read (`bdp::StreamWindow`).
    let (grown, _window) = watch::channel(H2_WINDOW);
    let mut estimator = JoinSet::new();
    if let Some(ping_pong) = connection.ping_pong() {
        estimator.spawn(bdp::run(
            ping_pong,
            received.clone(),
            H2_WINDOW,
            bdp::STREAM_WINDOW_LIMIT,
            grown,
            None,
            true,
        ));
    }
    loop {
        let request = tokio::select! {
            request = connection.accept() => request,
            _ = requests.join_next(), if !requests.is_empty() => continue,
            _ = tokio::time::sleep(IDLE), if requests.is_empty() => return Ok(()),
        };
        let Some(request) = request else { break };
        let (request, reply) = request?;
        let (parts, body) = request.into_parts();
        let forwarded = crate::ws::forwarded_client_ip(&parts.headers, trusted);
        let action = action(settings, &parts);
        let (settings, handle) = (settings.clone(), handle.clone());
        let received = received.clone();
        let guard = received.track_stream();
        let mut body = body;
        let window = bdp::StreamWindow::open(body.flow_control(), &received);
        requests.spawn(async move {
            let tunnel = |stream| handle(stream, forwarded);
            // A peer can cancel a single stream while the HTTP/2 connection stays open.
            if let Err(error) = h2_request(
                settings,
                parts,
                Reader::H2(body, received, guard, window),
                reply,
                action,
                tunnel,
            )
            .await
            {
                crate::log::emit(
                    crate::log::session_level(&error),
                    "transport/internet/splithttp",
                    &format!("request failed: {error:#}"),
                );
            }
        });
    }
    Ok(())
}

async fn h2_request<R: Future<Output = Result<()>>>(
    settings: Arc<Settings>,
    parts: Parts,
    body: Reader,
    mut reply: SendResponse<Bytes>,
    action: Action,
    tunnel: impl FnOnce(Stream) -> R,
) -> Result<()> {
    let config = &settings.config;
    let status = |status| base_headers(config, &parts, status);
    let mut refuse = |code| {
        // Xray answers a foreign host or path with a bare 404, before any header.
        let builder = if code == StatusCode::NOT_FOUND {
            Response::builder().status(code)
        } else {
            status(code)
        };
        reply
            .send_response(builder.body(())?, true)
            .map(drop)
            .map_err(anyhow::Error::from)
    };
    match action {
        Action::Refuse(code) => refuse(code),
        Action::Preflight => refuse(StatusCode::OK),
        Action::Packet(session, seq) => {
            let declared = parts
                .headers
                .get(http::header::CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok()?.parse().ok());
            // Boxed, as the other cold branch below: the task of every download
            // would otherwise be as large as the largest branch.
            let (code, uncached) = Box::pin(receive_packet(
                config,
                &parts.headers,
                declared,
                body,
                &session,
                seq,
            ))
            .await?;
            let mut response = status(code);
            if uncached {
                response = response.header(CACHE_CONTROL, "no-store");
            }
            reply.send_response(response.body(())?, true)?;
            Ok(())
        }
        Action::StreamUp(session, keepalive) => {
            let Some(finished) = Box::pin(offer_stream(body, &session)).await else {
                return refuse(StatusCode::CONFLICT);
            };
            let response = unbuffered(status(StatusCode::OK)).body(())?;
            let mut send = reply.send_response(response, false)?;
            Box::pin(keep_answering(config, finished, keepalive, |padding| {
                std::future::ready(send.send_data(padding, false).is_ok())
            }))
            .await;
            let _ = send.send_data(Bytes::new(), true);
            Ok(())
        }
        Action::Download(session) => {
            let Ok(_slot) = settings.slots.clone().try_acquire_owned() else {
                return refuse(StatusCode::SERVICE_UNAVAILABLE);
            };
            let Some((source, _forget)) = download_source(&settings, body, session) else {
                return refuse(StatusCode::CONFLICT);
            };
            let response = download_headers(config, status(StatusCode::OK)).body(())?;
            let send = reply.send_response(response, false)?;
            if let Err(error) = tunnel(Stream::new(source, Sink::H2(send))).await {
                crate::log::emit(
                    crate::log::session_level(&error),
                    "transport/internet/splithttp",
                    &format!("session rejected or closed: {error:#}"),
                );
            }
            Ok(())
        }
    }
}

fn header_limit(config: &Config) -> usize {
    // Go allows a little over the configured bytes.
    config.max_header.saturating_add(4096).max(16 * 1024)
}

/// A response body fed through a pipe.
struct Reply {
    pipe: Option<DuplexStream>,
    buffer: BytesMut,
    _dropped: Option<oneshot::Sender<()>>,
}

impl Reply {
    fn empty() -> Self {
        Self {
            pipe: None,
            buffer: BytesMut::new(),
            _dropped: None,
        }
    }
}

impl Body for Reply {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        let this = &mut *self;
        let Some(pipe) = &mut this.pipe else {
            return Poll::Ready(None);
        };
        this.buffer.reserve(CHUNK);
        let mut window = ReadBuf::uninit(this.buffer.spare_capacity_mut());
        ready!(Pin::new(pipe).poll_read(cx, &mut window))?;
        let filled = window.filled().len();
        if filled == 0 {
            this.pipe = None;
            return Poll::Ready(None);
        }
        // SAFETY: poll_read initialised that many bytes of the spare capacity.
        unsafe { this.buffer.set_len(this.buffer.len() + filled) };
        Poll::Ready(Some(Ok(Frame::data(this.buffer.split().freeze()))))
    }

    fn is_end_stream(&self) -> bool {
        self.pipe.is_none()
    }
}

async fn serve_h1<S, F, R>(
    stream: S,
    settings: &Arc<Settings>,
    trusted: &[String],
    handle: F,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Fn(Stream, Option<IpAddr>) -> R + Clone + Send + Sync + 'static,
    R: Future<Output = Result<()>> + Send + 'static,
{
    let service = hyper::service::service_fn(|request: http::Request<Incoming>| {
        let (parts, body) = request.into_parts();
        let forwarded = crate::ws::forwarded_client_ip(&parts.headers, trusted);
        let action = action(settings, &parts);
        let (settings, handle) = (settings.clone(), handle.clone());
        async move {
            let tunnel = move |stream| handle(stream, forwarded);
            let declared = body.size_hint().exact();
            let body = Reader::H1(body);
            piped_request(settings, parts, declared, body, action, tunnel).await
        }
    });
    hyper::server::conn::http1::Builder::new()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(IDLE)
        .max_buf_size(header_limit(&settings.config))
        .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
        .await?;
    Ok(())
}

/// Answers a request whose response body the caller sends on: HTTP/1.1 and 3.
async fn piped_request<F, R>(
    settings: Arc<Settings>,
    parts: Parts,
    declared: Option<u64>,
    body: Reader,
    action: Action,
    tunnel: F,
) -> Result<Response<Reply>>
where
    F: FnOnce(Stream) -> R,
    R: Future<Output = Result<()>> + Send + 'static,
{
    let config = &settings.config;
    let status = |status| base_headers(config, &parts, status);
    let refuse = |code| {
        let builder = if code == StatusCode::NOT_FOUND {
            Response::builder().status(code)
        } else {
            status(code)
        };
        Ok(builder.body(Reply::empty())?)
    };
    // A response body and the pipe that fills it.
    let streamed = || {
        let (near, far) = tokio::io::duplex(2 * CHUNK);
        let (dropped, gone) = oneshot::channel();
        let reply = Reply {
            pipe: Some(far),
            buffer: BytesMut::new(),
            _dropped: Some(dropped),
        };
        (near, gone, reply)
    };
    match action {
        Action::Refuse(code) => refuse(code),
        Action::Preflight => refuse(StatusCode::OK),
        Action::Packet(session, seq) => {
            let (code, uncached) =
                receive_packet(config, &parts.headers, declared, body, &session, seq).await?;
            let mut response = status(code);
            if uncached {
                response = response.header(CACHE_CONTROL, "no-store");
            }
            Ok(response.body(Reply::empty())?)
        }
        Action::StreamUp(session, keepalive) => {
            let Some(finished) = offer_stream(body, &session).await else {
                return refuse(StatusCode::CONFLICT);
            };
            let response = unbuffered(status(StatusCode::OK));
            let (mut pipe, mut gone, reply) = streamed();
            let settings = settings.clone();
            tokio::spawn(async move {
                let (send, mut padding) = mpsc::channel::<Bytes>(1);
                let write = async {
                    while let Some(bytes) = padding.recv().await {
                        if pipe.write_all(&bytes).await.is_err() {
                            return;
                        }
                    }
                };
                let wait = keep_answering(&settings.config, finished, keepalive, |bytes| {
                    let send = send.clone();
                    async move { send.send(bytes).await.is_ok() }
                });
                tokio::select! {
                    () = wait => {}
                    () = write => {}
                    _ = &mut gone => {}
                }
            });
            Ok(response.body(reply)?)
        }
        Action::Download(session) => {
            let Ok(slot) = settings.slots.clone().try_acquire_owned() else {
                return refuse(StatusCode::SERVICE_UNAVAILABLE);
            };
            let Some((source, forget)) = download_source(&settings, body, session) else {
                return refuse(StatusCode::CONFLICT);
            };
            let response = download_headers(config, status(StatusCode::OK));
            let (pipe, gone, reply) = streamed();
            let run = tunnel(Stream::new(source, Sink::Pipe(pipe, gone)));
            tokio::spawn(async move {
                let _held = (slot, forget);
                if let Err(error) = run.await {
                    crate::log::emit(
                        crate::log::session_level(&error),
                        "transport/internet/splithttp",
                        &format!("session rejected or closed: {error:#}"),
                    );
                }
            });
            Ok(response.body(reply)?)
        }
    }
}

/// How often a silent HTTP/3 response is probed.
const PROBE: Duration = Duration::from_secs(15);

type H3Send = h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;

/// Serves one QUIC connection.
pub async fn serve_h3<F, R>(
    connection: quinn::Connection,
    settings: &Arc<Settings>,
    trusted: &[String],
    handle: F,
) -> Result<()>
where
    F: Fn(Stream, Option<IpAddr>) -> R + Clone + Send + Sync + 'static,
    R: Future<Output = Result<()>> + Send + 'static,
{
    let mut http: h3::server::Connection<h3_quinn::Connection, Bytes> = h3::server::builder()
        .send_grease(false)
        .max_field_section_size(header_limit(&settings.config) as u64)
        .build(h3_quinn::Connection::new(connection))
        .await?;
    let mut requests = JoinSet::new();
    loop {
        let resolver = tokio::select! {
            _ = requests.join_next(), if !requests.is_empty() => continue,
            accepted = http.accept() => match accepted {
                Ok(Some(resolver)) => resolver,
                Ok(None) => return Ok(()),
                Err(error) if error.is_h3_no_error() => return Ok(()),
                Err(error) => return Err(error.into()),
            }
        };
        let (settings, trusted, handle) = (settings.clone(), trusted.to_vec(), handle.clone());
        requests.spawn(async move {
            let served = async {
                let (request, stream) = resolver.resolve_request().await?;
                let (parts, ()) = request.into_parts();
                let forwarded = crate::ws::forwarded_client_ip(&parts.headers, &trusted);
                let action = action(&settings, &parts);
                let declared = parts
                    .headers
                    .get(http::header::CONTENT_LENGTH)
                    .and_then(|value| value.to_str().ok()?.parse().ok());
                let (mut send, receive) = stream.split();
                let tunnel = move |stream| handle(stream, forwarded);
                let body = Reader::H3(receive);
                let response =
                    piped_request(settings, parts, declared, body, action, tunnel).await?;
                let (head, reply) = response.into_parts();
                send.send_response(Response::from_parts(head, ())).await?;
                h3_body(send, reply).await
            };
            let served: Result<()> = served.await;
            if let Err(error) = served {
                crate::log::emit(
                    crate::log::session_level(&error),
                    "transport/internet/splithttp",
                    &format!("request failed: {error:#}"),
                );
            }
        });
    }
}

async fn h3_body(mut send: H3Send, mut reply: Reply) -> Result<()> {
    loop {
        let frame = std::future::poll_fn(|cx| Pin::new(&mut reply).poll_frame(cx));
        match timeout(PROBE, frame).await {
            Ok(Some(frame)) => {
                if let Ok(data) = frame?.into_data() {
                    send.send_data(data).await?;
                }
            }
            Ok(None) => break,
            // h3 does not report a cancelled request until something is written, and
            // a tunnel whose client left must not wait for its origin to speak.
            Err(_) => send.send_data(Bytes::new()).await?,
        }
    }
    send.finish().await?;
    Ok(())
}

#[cfg(test)]
mod window_tests {
    use std::future::poll_fn;

    use super::*;

    /// Bytes an HTTP/2 client may upload before the server application reads anything.
    pub(crate) async fn upload_credit(builder: h2::server::Builder) -> usize {
        let (client, server) = tokio::io::duplex(8 << 20);
        let server = tokio::spawn(async move {
            let mut connection = builder.handshake::<_, Bytes>(server).await.unwrap();
            let mut held = Vec::new();
            while let Some(request) = connection.accept().await {
                held.push(request);
            }
        });
        let (client, connection) = h2::client::Builder::new()
            .max_send_buffer_size(32 << 20)
            .handshake::<_, Bytes>(client)
            .await
            .unwrap();
        let driver = tokio::spawn(connection);
        let mut client = client.ready().await.unwrap();
        // Let the server's SETTINGS and WINDOW_UPDATE arrive first.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let request = http::Request::post("http://example.test/x")
            .body(())
            .unwrap();
        let (_response, mut send) = client.send_request(request, false).unwrap();
        send.reserve_capacity(32 << 20);
        let mut credit = 0;
        while let Ok(Some(Ok(size))) = timeout(
            Duration::from_millis(100),
            poll_fn(|cx| send.poll_capacity(cx)),
        )
        .await
        {
            credit = size;
        }
        driver.abort();
        server.abort();
        credit
    }

    /// SETTINGS_MAX_CONCURRENT_STREAMS as the client sees it.
    async fn stream_limit(builder: h2::server::Builder) -> usize {
        let (client, server) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn(async move {
            let mut connection = builder.handshake::<_, Bytes>(server).await.unwrap();
            while connection.accept().await.is_some() {}
        });
        let (_client, mut connection) = h2::client::handshake::<_>(client).await.unwrap();
        let _ = timeout(Duration::from_millis(100), &mut connection).await;
        let limit = connection.max_concurrent_send_streams();
        server.abort();
        limit
    }

    // An upload whose target reads nothing keeps its stream's window; the connection
    // must have room left for the other streams.
    #[tokio::test]
    async fn unread_uploads_do_not_stop_the_others() {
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
        // The last of these must still be able to send.
        for stream in 0..40 {
            let mut client = client.clone().ready().await.unwrap();
            let request = http::Request::post("http://example.test/x")
                .body(())
                .unwrap();
            let (response, mut send) = client.send_request(request, false).unwrap();
            let mut left = H2_WINDOW as usize;
            while left > 0 {
                send.reserve_capacity(left);
                let capacity =
                    timeout(Duration::from_secs(2), poll_fn(|cx| send.poll_capacity(cx)))
                        .await
                        .unwrap_or_else(|_| {
                            panic!("stream {stream} stalled behind unread uploads")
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

    // A client holding one connection (XMUX, gRPC) puts every flow on it.
    #[tokio::test]
    async fn stream_limits_match_the_go_servers() {
        assert_eq!(stream_limit(server_builder()).await, 250);
        assert!(stream_limit(crate::grpc::server_builder()).await >= u32::MAX as usize);
    }

    // Both XHTTP and gRPC servers start with the bounded base window and grow
    // adaptively via BDP within the process-wide window budget.
    #[tokio::test]
    async fn xhttp_upload_window_covers_h2_refresh_lag() {
        assert_eq!(upload_credit(server_builder()).await, H2_WINDOW as usize);
    }

    #[tokio::test]
    async fn grpc_upload_window_is_bounded() {
        assert_eq!(
            upload_credit(crate::grpc::server_builder()).await,
            bdp::H2_BASE_WINDOW as usize
        );
    }

    #[tokio::test]
    async fn xhttp_server_unread_uploads_stay_within_memory_budget() {
        let credit = upload_credit(server_builder()).await;
        assert!(
            credit <= 128 << 10,
            "initial XHTTP server stream window is {credit} bytes (expected <= 128 KiB)"
        );
    }

    #[tokio::test]
    async fn grpc_server_unread_uploads_stay_within_memory_budget() {
        let credit = upload_credit(crate::grpc::server_builder()).await;
        assert!(
            credit <= 128 << 10,
            "initial gRPC server stream window is {credit} bytes (expected <= 128 KiB)"
        );
    }

    // A packet-up upload has no end of its own: the session ends with its response,
    // as in Xray, instead of waiting for the idle reaper with its target connection.
    #[tokio::test]
    async fn a_finished_response_ends_a_packet_upload() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (packets, queue) = mpsc::channel(4);
        let queue = Queue {
            packets: queue,
            early: BTreeMap::new(),
            next: 0,
            limit: 4,
            stream: None,
        };
        let (pipe, _far) = tokio::io::duplex(1024);
        let (_dropped, gone) = oneshot::channel();
        let mut stream = Stream::new(Source::Queue(Box::new(queue)), Sink::Pipe(pipe, gone));
        let mut byte = [0u8; 1];
        // The sender stays alive, as the session's does: nothing ends the read.
        assert!(
            timeout(Duration::from_millis(50), stream.read(&mut byte))
                .await
                .is_err()
        );
        stream.shutdown().await.unwrap();
        let read = timeout(Duration::from_secs(1), stream.read(&mut byte)).await;
        assert_eq!(read.unwrap().unwrap(), 0);
        drop(packets);
    }

    // Packets that have already arrived fill one read; the end of the upload is
    // reported by the next read, after the data.
    #[tokio::test]
    async fn a_read_takes_every_packet_that_has_arrived() {
        use tokio::io::AsyncReadExt;
        let (packets, queue) = mpsc::channel(8);
        let queue = Queue {
            packets: queue,
            early: BTreeMap::new(),
            next: 0,
            limit: 8,
            stream: None,
        };
        let global = Arc::new(AtomicUsize::new(0));
        let session = Arc::new(AtomicUsize::new(0));
        for seq in 0..3u64 {
            let data = BudgetedBytes {
                bytes: Bytes::from(vec![seq as u8; 1000]),
                len: 0,
                global: global.clone(),
                session: session.clone(),
            };
            packets.send(Packet::Data(seq, data)).await.unwrap();
        }
        drop(packets);
        let (pipe, _far) = tokio::io::duplex(1024);
        let (_dropped, gone) = oneshot::channel();
        let mut stream = Stream::new(Source::Queue(Box::new(queue)), Sink::Pipe(pipe, gone));
        let mut buffer = [0u8; 2500];
        assert_eq!(stream.read(&mut buffer).await.unwrap(), 2500);
        assert!(buffer[..1000].iter().all(|&b| b == 0));
        assert!(buffer[1000..2000].iter().all(|&b| b == 1));
        assert!(buffer[2000..].iter().all(|&b| b == 2));
        assert_eq!(stream.read(&mut buffer).await.unwrap(), 500);
        assert_eq!(stream.read(&mut buffer).await.unwrap(), 0);
        assert_eq!(stream.read(&mut buffer).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn upload_reservations_are_accounted_before_reading_and_released_on_drop() {
        let (packets, _queue) = mpsc::channel(1);
        let session = Session {
            packets,
            queue: Mutex::new(None),
            has_stream: AtomicBool::new(false),
            created_at: tokio::time::Instant::now(),
            buffered_bytes: Arc::new(AtomicUsize::new(0)),
            global_buffered_bytes: Arc::new(AtomicUsize::new(0)),
        };
        let deadline = tokio::time::Instant::now() + Duration::from_millis(100);
        let mut reserved = BudgetedBytes::reservation(&session);
        assert!(reserve_budget(&mut reserved, 100, 10_000, deadline).await);
        assert!(reserve_budget(&mut reserved, 150, 10_000, deadline).await);
        assert_eq!(reserved.len, 250);
        assert_eq!(session.buffered_bytes.load(Relaxed), 250);
        assert_eq!(session.global_buffered_bytes.load(Relaxed), 250);
        reserved.release_excess(120);
        assert_eq!(session.buffered_bytes.load(Relaxed), 120);
        assert_eq!(session.global_buffered_bytes.load(Relaxed), 120);
        drop(reserved);
        assert_eq!(session.buffered_bytes.load(Relaxed), 0);
        assert_eq!(session.global_buffered_bytes.load(Relaxed), 0);

        // A full global budget refuses new reservations without charging the
        // session counter; callers cannot retain an unaccounted read buffer.
        session
            .global_buffered_bytes
            .store(MAX_BUFFERED_BYTES, Relaxed);
        let mut blocked = BudgetedBytes::reservation(&session);
        assert!(
            !reserve_budget(
                &mut blocked,
                1,
                MAX_SESSION_BUFFERED_BYTES,
                tokio::time::Instant::now() + Duration::from_millis(20),
            )
            .await
        );
        assert_eq!(blocked.len, 0);
        assert_eq!(session.buffered_bytes.load(Relaxed), 0);
        drop(blocked);
        assert_eq!(
            session.global_buffered_bytes.load(Relaxed),
            MAX_BUFFERED_BYTES
        );
    }

    #[test]
    fn session_budget_covers_a_full_reorder_window() {
        let config = Config::parse(serde_json::json!({"mode": "packet-up"})).unwrap();
        // Default 30 posts of 1 MB: more than the old fixed 8 MiB, under the global cap.
        assert_eq!(session_buffer_limit(&config), 30 * 1_000_000);
        assert!(session_buffer_limit(&config) <= MAX_BUFFERED_BYTES);
        let counter = AtomicUsize::new(0);
        assert!(try_reserve_budget(
            &counter,
            20_000_000,
            session_buffer_limit(&config)
        ));
        assert!(!try_reserve_budget(
            &counter,
            20_000_000,
            session_buffer_limit(&config)
        ));
    }
}
