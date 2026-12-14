use std::collections::HashMap;
use std::future::Future;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex as StdMutex};
use std::time::Duration;

use anyhow::{Context as _, Result, bail, ensure};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, SimplexStream, WriteHalf};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::timeout;
use uuid::Uuid;

use crate::backend::{Backend, Flow, Tunnel};
use crate::config::Inbound;
use crate::routing::Target;
use crate::sniff::Detected;
use crate::state::{Traffic, User};
use crate::udp::{self, ContextInfo, Packet};
use crate::vless::{put_target, read_target_allow_zero_port, vision_first};

const NEW: u8 = 1;
const KEEP: u8 = 2;
const END: u8 = 3;
const HEARTBEAT: u8 = 4;
const DATA: u8 = 1;
const ERROR: u8 = 2;
const TCP: u8 = 1;
const UDP: u8 = 2;
const MAX_SESSIONS: usize = 1024;
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const CLIENT_MAX_CHUNK: usize = 8192;
const CLIENT_MAX_CONNECTIONS: usize = 1024;
const CLIENT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

pub struct Context {
    pub inbound: Arc<Inbound>,
    pub backend: Arc<Backend>,
    pub traffic: Arc<Traffic>,
    pub user: User,
    pub id: Uuid,
    pub peer: SocketAddr,
    pub listener: SocketAddr,
}

impl Context {
    fn flow(&self) -> Flow<'_> {
        Flow {
            inbound: &self.inbound.tag,
            email: &self.user.email,
            id: self.id,
            route: u16::from_be_bytes([self.id.as_bytes()[6], self.id.as_bytes()[7]]),
            peer: self.peer,
            listener: self.listener,
        }
    }
}

struct Frame {
    id: u16,
    status: u8,
    options: u8,
    network: Option<u8>,
    target: Option<Target>,
    payload: Option<Vec<u8>>,
}

impl Frame {
    async fn read(reader: &mut (impl AsyncRead + Unpin)) -> Result<Option<Self>> {
        let high = match reader.read_u8().await {
            Ok(byte) => byte,
            Err(error) if error.kind() == ErrorKind::UnexpectedEof => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let length = usize::from(u16::from_be_bytes([high, reader.read_u8().await?]));
        ensure!((4..=512).contains(&length), "invalid Mux metadata length");
        let mut storage = [0; 512];
        reader.read_exact(&mut storage[..length]).await?;
        let mut metadata = &storage[..length];
        let id = metadata.read_u16().await?;
        let status = metadata.read_u8().await?;
        // Go does not reject unknown option bits.
        let options = metadata.read_u8().await? & (DATA | ERROR);
        let (network, target) = match status {
            NEW => {
                let network = metadata.read_u8().await?;
                ensure!(matches!(network, TCP | UDP), "invalid Mux network");
                let target = read_target_allow_zero_port(&mut metadata).await?;
                // The tail (XUDP global ID, source/local, padding) is ignored,
                // as in Go. Each connection has its own UDP state.
                (Some(network), Some(target))
            }
            KEEP if metadata.first() == Some(&UDP) => {
                metadata = &metadata[1..];
                let target = read_target_allow_zero_port(&mut metadata).await?;
                (Some(UDP), Some(target))
            }
            KEEP | END | HEARTBEAT => (None, None),
            _ => bail!("invalid Mux status"),
        };
        let payload = if options & DATA != 0 {
            let length = usize::from(reader.read_u16().await?);
            let mut bytes = vec![0; length];
            reader.read_exact(&mut bytes).await?;
            Some(bytes)
        } else {
            None
        };
        Ok(Some(Self {
            id,
            status,
            options,
            network,
            target,
            payload,
        }))
    }
}

fn response(id: u16, target: Option<&Target>, payload: Option<&[u8]>, failed: bool) -> Vec<u8> {
    let mut frame = Vec::with_capacity(32 + payload.map_or(0, <[u8]>::len));
    put_response(&mut frame, id, target, payload, failed);
    frame
}

/// Appends a server frame (a KEEP with data, or an END) to `out`.
fn put_response(
    out: &mut Vec<u8>,
    id: u16,
    target: Option<&Target>,
    payload: Option<&[u8]>,
    failed: bool,
) {
    let start = out.len();
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&id.to_be_bytes());
    if payload.is_some() {
        out.extend_from_slice(&[KEEP, DATA]);
    } else {
        out.extend_from_slice(&[END, if failed { ERROR } else { 0 }]);
    }
    if let Some(target) = target {
        out.push(UDP);
        put_target(out, target);
    }
    let metadata_len = (out.len() - start - 2) as u16;
    out[start..start + 2].copy_from_slice(&metadata_len.to_be_bytes());
    if let Some(data) = payload {
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
    }
}

/// What the server's sub-streams queue for the client.
pub(crate) enum Reply {
    /// An encoded frame.
    Frame(Vec<u8>),
    /// A UDP reply of sub-stream `id`, encoded by the writer straight into its batch.
    Udp(u16, Packet),
}

impl Reply {
    fn encoded(&self) -> Option<&[u8]> {
        match self {
            Self::Frame(frame) => Some(frame),
            Self::Udp(..) => None,
        }
    }

    fn append(self, out: &mut Vec<u8>) {
        match self {
            Self::Frame(frame) => out.extend_from_slice(&frame),
            Self::Udp(id, packet) => {
                put_response(out, id, Some(&packet.target), Some(&packet.data), false)
            }
        }
    }
}

/// A batch stops growing at this size (the frames already in it go out whole).
const BATCH_LIMIT: usize = 32 * 1024;
/// A batch buffer that grew beyond this is not kept for the next write.
const BATCH_KEEP: usize = 64 * 1024;
/// Read buffer of a server Mux connection.
const READ_BUFFER: usize = 8 * 1024;
/// The reader sends a datagram of a direct UDP route itself while no more
/// than this many frames of its size wait in the read buffer.
const INLINE_FRAMES: usize = 4;

/// Writes `first` and whatever is already queued behind it (up to
/// [`BATCH_LIMIT`]) with one write and one flush. Frame order and boundaries
/// are unchanged. A lone pre-encoded frame is written without copying.
pub(crate) async fn write_queued<T, W>(
    writer: &mut W,
    first: T,
    queue: &mut mpsc::Receiver<T>,
    batch: &mut Vec<u8>,
    encoded: impl Fn(&T) -> Option<&[u8]>,
    mut append: impl FnMut(T, &mut Vec<u8>),
) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    let next = queue.try_recv().ok();
    if next.is_none()
        && let Some(frame) = encoded(&first)
    {
        writer.write_all(frame).await?;
        return writer.flush().await;
    }
    batch.clear();
    append(first, batch);
    if let Some(next) = next {
        append(next, batch);
        while batch.len() < BATCH_LIMIT {
            let Ok(next) = queue.try_recv() else { break };
            append(next, batch);
        }
    }
    let result = writer.write_all(batch).await;
    batch.clear();
    if batch.capacity() > BATCH_KEEP {
        *batch = Vec::new();
    }
    result?;
    writer.flush().await
}

/// [`write_queued`] for a queue of encoded frames.
pub(crate) async fn write_frames<W>(
    writer: &mut W,
    first: Vec<u8>,
    queue: &mut mpsc::Receiver<Vec<u8>>,
    batch: &mut Vec<u8>,
) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    write_queued(
        writer,
        first,
        queue,
        batch,
        |frame| Some(frame.as_slice()),
        |frame, out| out.extend_from_slice(&frame),
    )
    .await
}

enum Input {
    Tcp(WriteHalf<SimplexStream>),
    Udp {
        packets: mpsc::Sender<Packet>,
        target: Target,
        direct: Arc<udp::Direct>,
    },
}

impl Input {
    /// `inline`: the datagram may go out from the reader itself (nothing
    /// else is waiting to be read).
    async fn send(&mut self, target: Option<Target>, data: Vec<u8>, inline: bool) -> Result<()> {
        match self {
            Self::Tcp(stream) => {
                ensure!(target.is_none(), "UDP target on a TCP Mux stream");
                timeout(WRITE_TIMEOUT, stream.write_all(&data)).await??;
            }
            Self::Udp {
                packets,
                target: default,
                direct,
            } => {
                ensure!(data.len() <= 65_507, "oversized UDP packet");
                // A datagram to the sub-stream's direct route goes out from
                // here, without waking its task.
                if inline && direct.try_send(target.as_ref().unwrap_or(default), &data) {
                    return Ok(());
                }
                let packet = Packet {
                    target: target.unwrap_or_else(|| default.clone()),
                    data,
                };
                // Counted before it is queued, so that the shortcut waits
                // until the relay has dealt with it.
                direct.queue();
                let sent = timeout(WRITE_TIMEOUT, packets.send(packet)).await;
                if !matches!(sent, Ok(Ok(()))) {
                    direct.unqueue();
                }
                sent??;
            }
        }
        Ok(())
    }
}

struct Session {
    input: Option<Input>,
    worker: AbortHandle,
}

async fn tcp(
    id: u16,
    mut input: impl AsyncRead + Unpin,
    context: &Context,
    target: &Target,
    replies: &mpsc::Sender<Reply>,
) -> Result<()> {
    let backend = &context.backend;
    let sniffing = &context.inbound.sniffing;
    let flow = context.flow();
    let traffic = context.traffic.clone();
    let origin = if matches!(backend.as_ref(), Backend::Native(_)) && sniffing.enabled {
        crate::open_sniffed_tcp(&mut input, backend, target, sniffing, flow, traffic).await?
    } else {
        crate::open_metered_tcp(
            backend,
            target,
            sniffing,
            flow,
            traffic,
            &Detected::default(),
        )
        .await?
    };
    let idle = origin.meter().policy().conn_idle_timeout();
    let (mut read, mut write) = tokio::io::split(origin);
    let progress = crate::half_close::Progress::default();
    let upload = async {
        let mut reader = progress.reader(&mut input);
        crate::half_close::copy(&mut reader, &mut write).await?;
        write.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    let download = async {
        let mut data = [0; 8192];
        loop {
            let size = read.read(&mut data).await?;
            if size == 0 {
                return Ok(());
            }
            progress.add(size);
            replies
                .send(Reply::Frame(response(id, None, Some(&data[..size]), false)))
                .await?;
        }
    };
    let relay = crate::half_close::join(upload, download, progress.clone());
    crate::half_close::until_idle(relay, progress.clone(), idle).await
}

async fn udp(
    id: u16,
    packets: mpsc::Receiver<Packet>,
    context: &Context,
    replies: &mpsc::Sender<Reply>,
    direct: &udp::Direct,
) -> Result<()> {
    let info = ContextInfo {
        backend: &context.backend,
        traffic: context.traffic.clone(),
        flow: context.flow(),
        sniffing: &context.inbound.sniffing,
    };
    // Replies go straight into the connection's writer queue.
    let replies = udp::Replies::Mux(replies.clone(), id);
    udp::relay_packets_with(packets, replies, &info, Some(direct)).await
}

fn start(
    workers: &mut JoinSet<u16>,
    context: &Arc<Context>,
    replies: &mpsc::Sender<Reply>,
    id: u16,
    network: u8,
    target: Target,
) -> Session {
    let context = context.clone();
    let replies = replies.clone();
    let (input, worker) = if network == TCP {
        let (read, write) = tokio::io::simplex(16 * 1024);
        let worker = workers.spawn(async move {
            let result = tcp(id, read, &context, &target, &replies).await;
            let _ = replies
                .send(Reply::Frame(response(id, None, None, result.is_err())))
                .await;
            id
        });
        (Input::Tcp(write), worker)
    } else {
        let (sender, receiver) = mpsc::channel(16);
        let direct = Arc::new(udp::Direct::default());
        let shortcut = direct.clone();
        let worker = workers.spawn(async move {
            let result = udp(id, receiver, &context, &replies, &shortcut).await;
            let _ = replies
                .send(Reply::Frame(response(id, None, None, result.is_err())))
                .await;
            id
        });
        (
            Input::Udp {
                packets: sender,
                target,
                direct,
            },
            worker,
        )
    };
    Session {
        input: Some(input),
        worker,
    }
}

async fn dispatch<R: AsyncRead + Unpin>(
    mut reader: tokio::io::BufReader<R>,
    replies: mpsc::Sender<Reply>,
    context: Arc<Context>,
) -> Result<()> {
    let mut sessions = HashMap::<u16, Session>::new();
    let mut workers = JoinSet::new();
    // Xray holds a Mux user online until the carrier closes, not only while a
    // sub-stream runs. Counted from the first sub-stream.
    let mut online = None;
    let mux_idle = context.traffic.policy.conn_idle_timeout();
    let idle = tokio::time::sleep(mux_idle);
    tokio::pin!(idle);
    // The idle deadline moves as a plain value; the timer is re-armed only
    // when it fires early.
    let mut last;
    loop {
        last = tokio::time::Instant::now();
        let Frame {
            id,
            status,
            options,
            network,
            mut target,
            payload,
        } = {
            let read = Frame::read(&mut reader);
            tokio::pin!(read);
            loop {
                tokio::select! {
                    frame = &mut read => match frame? {
                        Some(frame) => break frame,
                        None => return Ok(()),
                    },
                    finished = workers.join_next_with_id(), if !workers.is_empty() => {
                        match finished {
                            Some(Ok((task, id))) => {
                                if sessions.get(&id).is_some_and(|entry| entry.worker.id() == task) {
                                    sessions.remove(&id);
                                }
                            }
                            // A panicked worker must not hold its slot forever.
                            Some(Err(error)) if !error.is_cancelled() => {
                                let task = error.id();
                                sessions.retain(|_, entry| entry.worker.id() != task);
                            }
                            _ => {}
                        }
                        last = tokio::time::Instant::now();
                    }
                    _ = &mut idle, if workers.is_empty() => {
                        if last.elapsed() >= mux_idle {
                            return Ok(());
                        }
                        idle.as_mut().reset(last + mux_idle);
                    }
                }
            }
        };
        if status == HEARTBEAT {
            continue;
        }
        if status == END {
            if options & ERROR != 0 {
                if let Some(session) = sessions.remove(&id) {
                    session.worker.abort();
                }
            } else if let Some(session) = sessions.get_mut(&id) {
                // Clean half-close: shut down the upload sink so the worker sees EOF
                // and can finish flushing any remaining response bytes back to the client.
                if let Some(Input::Tcp(mut stream)) = session.input.take() {
                    let _ = stream.shutdown().await;
                }
            }
            continue;
        }
        if status == NEW {
            if let Some(old) = sessions.remove(&id) {
                old.worker.abort();
                replies
                    .send(Reply::Frame(response(id, None, None, true)))
                    .await?;
                continue;
            }
            if sessions.len() >= MAX_SESSIONS {
                replies
                    .send(Reply::Frame(response(id, None, None, true)))
                    .await?;
                continue;
            }
            if online.is_none() {
                online = context
                    .traffic
                    .track_online(context.flow().email, context.flow().peer.ip());
            }
            let session = start(
                &mut workers,
                &context,
                &replies,
                id,
                network.context("missing Mux network")?,
                target.take().context("missing Mux destination")?,
            );
            sessions.insert(id, session);
        }
        if let Some(data) = payload {
            match sessions.get_mut(&id) {
                // Unknown session: Go answers with a clean END.
                None => {
                    replies
                        .send(Reply::Frame(response(id, None, None, false)))
                        .await?;
                    continue;
                }
                // Input already closed by the client's END: data is dropped.
                Some(Session { input: None, .. }) => continue,
                Some(Session {
                    input: Some(input), ..
                }) => {
                    // With a backlog already read, the sub-stream's task
                    // sends, so that reading goes on in parallel; without
                    // one, the reader sends itself and saves a task wakeup.
                    let inline = reader.buffer().len() <= INLINE_FRAMES * (data.len() + 16);
                    if input.send(target, data, inline).await.is_ok() {
                        continue;
                    }
                }
            }
            if let Some(session) = sessions.remove(&id) {
                session.worker.abort();
            }
            replies
                .send(Reply::Frame(response(id, None, None, true)))
                .await?;
        }
    }
}

pub async fn relay(
    reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    context: Context,
    mut vision: Option<Uuid>,
) -> Result<()> {
    let (replies, mut output) = mpsc::channel::<Reply>(32);
    let write = async {
        let mut batch = Vec::new();
        while let Some(reply) = output.recv().await {
            if let Some(id) = vision.take() {
                let mut frame = Vec::new();
                reply.append(&mut frame);
                vision_first(&mut writer, id, &frame).await?;
            } else {
                write_queued(
                    &mut writer,
                    reply,
                    &mut output,
                    &mut batch,
                    Reply::encoded,
                    Reply::append,
                )
                .await?;
            }
        }
        Ok::<_, anyhow::Error>(())
    };
    // Frames are read a few bytes at a time; a small buffer saves a pass
    // through the transport (WebSocket, TLS, split lock) for each of them.
    let reader = tokio::io::BufReader::with_capacity(READ_BUFFER, reader);
    tokio::select! {
        result = dispatch(reader, replies, Arc::new(context)) => result,
        result = write => result,
    }
}

// ============================================================================
// Client-side Mux.Cool v2 / XUDP outbound
// ============================================================================

static XUDP_BASE_KEY: LazyLock<[u8; 32]> = LazyLock::new(|| {
    let mut key = [0u8; 32];
    aws_lc_rs::rand::fill(&mut key).expect("random xudp base key");
    key
});

/// Computes the 8-byte XUDP GlobalID for a client source using blake3 keyed hash,
/// matching Xray's `common/xudp.GetGlobalID`.
pub fn xudp_global_id(source: &str) -> [u8; 8] {
    let hash = blake3::keyed_hash(&XUDP_BASE_KEY, source.as_bytes());
    let mut id = [0u8; 8];
    id.copy_from_slice(&hash.as_bytes()[..8]);
    id
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Udp443Policy {
    Reject,
    Allow,
    Skip,
}

impl Udp443Policy {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "" | "reject" => Ok(Self::Reject),
            "allow" => Ok(Self::Allow),
            "skip" => Ok(Self::Skip),
            other => bail!("unknown xudpProxyUDP443: {other}"),
        }
    }
}

#[derive(Clone, Debug)]
pub struct MuxConfig {
    pub tcp_concurrency: Option<usize>,
    pub xudp_concurrency: Option<usize>,
    pub udp443: Udp443Policy,
}

impl MuxConfig {
    pub fn compile(
        enabled: bool,
        concurrency: i32,
        xudp_concurrency: i32,
        xudp_proxy_udp443: &str,
    ) -> Result<Option<Self>> {
        let udp443 = Udp443Policy::parse(xudp_proxy_udp443)?;
        if !enabled {
            return Ok(None);
        }
        let tcp_concurrency = if concurrency < 0 {
            None
        } else if concurrency == 0 {
            Some(8)
        } else {
            Some(concurrency as usize)
        };
        let xudp_concurrency = if xudp_concurrency < 0 {
            None
        } else if xudp_concurrency == 0 {
            Some(16)
        } else {
            Some(xudp_concurrency as usize)
        };
        Ok(Some(Self {
            tcp_concurrency,
            xudp_concurrency,
            udp443,
        }))
    }
}

fn encode_new_tcp(id: u16, target: &Target, payload: Option<&[u8]>) -> Vec<u8> {
    let mut frame = Vec::with_capacity(32 + payload.map_or(0, <[u8]>::len));
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&id.to_be_bytes());
    frame.push(NEW);
    frame.push(if payload.is_some() { DATA } else { 0 });
    frame.push(TCP);
    put_target(&mut frame, target);
    let meta_len = (frame.len() - 2) as u16;
    frame[..2].copy_from_slice(&meta_len.to_be_bytes());
    if let Some(data) = payload {
        frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
        frame.extend_from_slice(data);
    }
    frame
}

fn encode_new_udp(
    id: u16,
    target: &Target,
    global_id: &[u8; 8],
    payload: Option<&[u8]>,
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(40 + payload.map_or(0, <[u8]>::len));
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&id.to_be_bytes());
    frame.push(NEW);
    frame.push(if payload.is_some() { DATA } else { 0 });
    frame.push(UDP);
    put_target(&mut frame, target);
    frame.extend_from_slice(global_id);
    let meta_len = (frame.len() - 2) as u16;
    frame[..2].copy_from_slice(&meta_len.to_be_bytes());
    if let Some(data) = payload {
        frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
        frame.extend_from_slice(data);
    }
    frame
}

fn encode_keep_tcp(id: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(8 + payload.len());
    frame.extend_from_slice(&4u16.to_be_bytes());
    frame.extend_from_slice(&id.to_be_bytes());
    frame.push(KEEP);
    frame.push(DATA);
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn encode_keep_udp(id: u16, target: &Target, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(32 + payload.len());
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&id.to_be_bytes());
    frame.push(KEEP);
    frame.push(DATA);
    frame.push(UDP);
    put_target(&mut frame, target);
    let meta_len = (frame.len() - 2) as u16;
    frame[..2].copy_from_slice(&meta_len.to_be_bytes());
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn encode_end(id: u16, error: bool) -> Vec<u8> {
    let mut frame = Vec::with_capacity(6);
    frame.extend_from_slice(&4u16.to_be_bytes());
    frame.extend_from_slice(&id.to_be_bytes());
    frame.push(END);
    frame.push(if error { ERROR } else { 0 });
    frame
}

enum ClientSession {
    Tcp(mpsc::Sender<Vec<u8>>),
    Udp {
        tx: mpsc::Sender<Packet>,
        default_target: Target,
    },
}

struct MuxWorker {
    tx: mpsc::Sender<Vec<u8>>,
    sessions: Arc<StdMutex<HashMap<u16, ClientSession>>>,
    next_id: AtomicU16,
    active: Arc<AtomicUsize>,
    total: AtomicUsize,
    closed: Arc<AtomicBool>,
    max_concurrency: usize,
    max_connections: usize,
}

impl MuxWorker {
    fn spawn(stream: Box<dyn Tunnel>, max_concurrency: usize, max_connections: usize) -> Arc<Self> {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);
        let sessions = Arc::new(StdMutex::new(HashMap::<u16, ClientSession>::new()));
        let active = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicBool::new(false));

        let worker = Arc::new(Self {
            tx,
            sessions: sessions.clone(),
            next_id: AtomicU16::new(1),
            active: active.clone(),
            total: AtomicUsize::new(0),
            closed: closed.clone(),
            max_concurrency,
            max_connections,
        });

        // Reader task: demux incoming frames from server to per-session channels.
        {
            let sessions = sessions.clone();
            let active = active.clone();
            let closed = closed.clone();
            tokio::spawn(async move {
                loop {
                    let frame = match Frame::read(&mut reader).await {
                        Ok(Some(f)) => f,
                        Ok(None) | Err(_) => break,
                    };
                    match frame.status {
                        HEARTBEAT => continue,
                        END => {
                            let mut map = sessions.lock().unwrap();
                            if map.remove(&frame.id).is_some() {
                                active.store(map.len(), Ordering::Relaxed);
                            }
                        }
                        KEEP | NEW => {
                            let Some(data) = frame.payload else {
                                continue;
                            };
                            enum Dispatch {
                                Tcp(mpsc::Sender<Vec<u8>>),
                                Udp(mpsc::Sender<Packet>, Target),
                            }
                            let dispatch = {
                                let map = sessions.lock().unwrap();
                                match map.get(&frame.id) {
                                    Some(ClientSession::Tcp(tx)) => Some(Dispatch::Tcp(tx.clone())),
                                    Some(ClientSession::Udp { tx, default_target }) => {
                                        let target =
                                            frame.target.unwrap_or_else(|| default_target.clone());
                                        Some(Dispatch::Udp(tx.clone(), target))
                                    }
                                    None => None,
                                }
                            };
                            let send_failed = match dispatch {
                                Some(Dispatch::Tcp(tx)) => tx.send(data).await.is_err(),
                                Some(Dispatch::Udp(tx, target)) => {
                                    tx.send(Packet { target, data }).await.is_err()
                                }
                                None => false,
                            };
                            if send_failed {
                                let mut map = sessions.lock().unwrap();
                                if map.remove(&frame.id).is_some() {
                                    active.store(map.len(), Ordering::Relaxed);
                                }
                            }
                        }
                        _ => {}
                    }
                }
                closed.store(true, Ordering::Release);
                let mut map = sessions.lock().unwrap();
                map.clear();
                active.store(0, Ordering::Relaxed);
            });
        }

        // Writer task: serialize outgoing frames to the server stream and close on idle.
        {
            let sessions = sessions;
            let active = active;
            let closed = closed;
            tokio::spawn(async move {
                let mut batch = Vec::new();
                let idle = tokio::time::sleep(CLIENT_IDLE_TIMEOUT);
                tokio::pin!(idle);
                loop {
                    tokio::select! {
                        frame = rx.recv() => {
                            let Some(frame) = frame else {
                                break;
                            };
                            if write_frames(&mut writer, frame, &mut rx, &mut batch)
                                .await
                                .is_err()
                            {
                                break;
                            }
                            idle.as_mut().reset(tokio::time::Instant::now() + CLIENT_IDLE_TIMEOUT);
                        }
                        _ = &mut idle => {
                            // Mark closed under the sessions lock so a concurrent
                            // allocate_session cannot slip a session in and lose it.
                            let empty = {
                                let map = sessions.lock().unwrap();
                                let empty = map.is_empty();
                                if empty {
                                    closed.store(true, Ordering::Release);
                                }
                                empty
                            };
                            if empty {
                                break;
                            }
                            idle.as_mut().reset(tokio::time::Instant::now() + CLIENT_IDLE_TIMEOUT);
                        }
                    }
                }
                let _ = writer.shutdown().await;
                closed.store(true, Ordering::Release);
                let mut map = sessions.lock().unwrap();
                map.clear();
                active.store(0, Ordering::Relaxed);
            });
        }

        worker
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.tx.is_closed()
    }

    fn is_full(&self) -> bool {
        self.is_closed()
            || self.active.load(Ordering::Relaxed) >= self.max_concurrency
            || self.total.load(Ordering::Relaxed) >= self.max_connections
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        let mut map = self.sessions.lock().unwrap();
        map.clear();
        self.active.store(0, Ordering::Relaxed);
    }

    fn allocate_session(&self, session: ClientSession) -> Option<u16> {
        if self.is_closed() {
            return None;
        }
        let mut map = self.sessions.lock().unwrap();
        if self.is_closed() || map.len() >= self.max_concurrency {
            return None;
        }
        let total = self.total.load(Ordering::Relaxed);
        if total >= self.max_connections {
            return None;
        }
        for _ in 0..=u16::MAX {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            if id == 0 || map.contains_key(&id) {
                continue;
            }
            map.insert(id, session);
            self.active.store(map.len(), Ordering::Relaxed);
            self.total.fetch_add(1, Ordering::Relaxed);
            return Some(id);
        }
        None
    }

    fn remove_session(&self, id: u16) {
        let mut map = self.sessions.lock().unwrap();
        if map.remove(&id).is_some() {
            self.active.store(map.len(), Ordering::Relaxed);
        }
    }

    async fn open_tcp(self: &Arc<Self>, target: &Target) -> Result<Box<dyn Tunnel>> {
        let (rx_tx, mut rx_rx) = mpsc::channel::<Vec<u8>>(32);
        let id = self
            .allocate_session(ClientSession::Tcp(rx_tx))
            .context("mux worker full or closed")?;

        let new_frame = encode_new_tcp(id, target, None);
        if self.tx.send(new_frame).await.is_err() {
            self.remove_session(id);
            bail!("mux worker closed while sending NEW");
        }

        let (client_side, server_side) = tokio::io::duplex(64 * 1024);
        let (mut up_read, mut down_write) = tokio::io::split(server_side);
        let worker = self.clone();
        let tx = self.tx.clone();

        tokio::spawn(async move {
            let tx_up = tx.clone();
            let upload = async move {
                let mut buf = vec![0u8; CLIENT_MAX_CHUNK];
                let mut clean_eof = false;
                loop {
                    match up_read.read(&mut buf).await {
                        Ok(0) => {
                            clean_eof = true;
                            break;
                        }
                        Ok(n) => {
                            if tx_up.send(encode_keep_tcp(id, &buf[..n])).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let _ = tx_up.send(encode_end(id, !clean_eof)).await;
            };

            let download = async move {
                while let Some(chunk) = rx_rx.recv().await {
                    if down_write.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
                let _ = down_write.shutdown().await;
            };

            tokio::join!(upload, download);
            worker.remove_session(id);
        });

        Ok(Box::new(client_side))
    }

    async fn open_udp(
        self: &Arc<Self>,
        target: &Target,
        global_id: [u8; 8],
    ) -> Result<(MuxUdpSender, MuxUdpReceiver)> {
        let (rx_tx, rx_rx) = mpsc::channel::<Packet>(32);
        let id = self
            .allocate_session(ClientSession::Udp {
                tx: rx_tx,
                default_target: target.clone(),
            })
            .context("mux worker full or closed")?;

        let sender = MuxUdpSender {
            worker: self.clone(),
            id,
            global_id,
            first: true,
        };
        let receiver = MuxUdpReceiver { rx: rx_rx };
        Ok((sender, receiver))
    }
}

pub struct MuxUdpSender {
    worker: Arc<MuxWorker>,
    id: u16,
    global_id: [u8; 8],
    first: bool,
}

impl MuxUdpSender {
    pub async fn send(&mut self, target: &Target, payload: &[u8]) -> Result<()> {
        ensure!(payload.len() <= 65_507, "oversized UDP packet");
        let frame = if self.first {
            self.first = false;
            encode_new_udp(self.id, target, &self.global_id, Some(payload))
        } else {
            encode_keep_udp(self.id, target, payload)
        };
        self.worker
            .tx
            .send(frame)
            .await
            .map_err(|_| anyhow::anyhow!("mux worker closed"))
    }
}

impl Drop for MuxUdpSender {
    fn drop(&mut self) {
        self.worker.remove_session(self.id);
        if !self.first {
            let _ = self.worker.tx.try_send(encode_end(self.id, false));
        }
    }
}

pub struct MuxUdpReceiver {
    rx: mpsc::Receiver<Packet>,
}

impl MuxUdpReceiver {
    pub(crate) async fn recv(&mut self) -> Option<Packet> {
        self.rx.recv().await
    }
}

#[derive(Clone)]
pub struct MuxPool {
    max_concurrency: usize,
    max_connections: usize,
    generation: Arc<std::sync::atomic::AtomicU64>,
    workers: Arc<AsyncMutex<Vec<Arc<MuxWorker>>>>,
}

impl MuxPool {
    pub fn new(max_concurrency: usize) -> Self {
        Self {
            max_concurrency: max_concurrency.max(1),
            max_connections: CLIENT_MAX_CONNECTIONS,
            generation: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            workers: Arc::new(AsyncMutex::new(Vec::new())),
        }
    }

    pub fn reset_connections(&self) {
        self.generation
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if let Ok(mut workers) = self.workers.try_lock() {
            for w in workers.drain(..) {
                w.close();
            }
        }
    }

    async fn pick_or_dial<F, Fut>(&self, dial: &F) -> Result<Arc<MuxWorker>>
    where
        F: Fn() -> Fut,
        Fut: Future<Output = Result<Box<dyn Tunnel>>>,
    {
        for _ in 0..2 {
            let current_gen = self.generation.load(std::sync::atomic::Ordering::Relaxed);
            {
                let mut workers = self.workers.lock().await;
                workers.retain(|w| !w.is_closed());
                if let Some(worker) = workers.iter().find(|w| !w.is_full()) {
                    return Ok(worker.clone());
                }
            }
            // Dial outside the lock so concurrent sessions are not blocked on network I/O.
            let stream = dial().await?;
            let worker = MuxWorker::spawn(stream, self.max_concurrency, self.max_connections);
            if self.generation.load(std::sync::atomic::Ordering::Relaxed) != current_gen {
                // Network changed while dialing; discard the stale connection and redial.
                worker.close();
                continue;
            }
            let mut workers = self.workers.lock().await;
            workers.retain(|w| !w.is_closed());
            workers.push(worker.clone());
            return Ok(worker);
        }
        bail!("mux connection invalidated by concurrent network change")
    }

    pub async fn open_tcp<F, Fut>(&self, target: &Target, dial: F) -> Result<Box<dyn Tunnel>>
    where
        F: Fn() -> Fut,
        Fut: Future<Output = Result<Box<dyn Tunnel>>>,
    {
        for attempt in 0..2 {
            let worker = self.pick_or_dial(&dial).await?;
            match worker.open_tcp(target).await {
                Ok(stream) => return Ok(stream),
                Err(_) if attempt == 0 => {
                    worker.close();
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        bail!("failed to open mux TCP session")
    }

    pub async fn open_udp<F, Fut>(
        &self,
        target: &Target,
        global_id: [u8; 8],
        dial: F,
    ) -> Result<(MuxUdpSender, MuxUdpReceiver)>
    where
        F: Fn() -> Fut,
        Fut: Future<Output = Result<Box<dyn Tunnel>>>,
    {
        for attempt in 0..2 {
            let worker = self.pick_or_dial(&dial).await?;
            match worker.open_udp(target, global_id).await {
                Ok(pair) => return Ok(pair),
                Err(_) if attempt == 0 => {
                    worker.close();
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        bail!("failed to open mux UDP session")
    }
}

#[derive(Clone)]
pub struct MuxClient {
    tcp_pool: Option<MuxPool>,
    xudp_pool: Option<MuxPool>,
    udp443: Udp443Policy,
}

impl MuxClient {
    pub fn new(config: MuxConfig) -> Self {
        Self {
            tcp_pool: config.tcp_concurrency.map(MuxPool::new),
            xudp_pool: config.xudp_concurrency.map(MuxPool::new),
            udp443: config.udp443,
        }
    }

    pub fn tcp_enabled(&self) -> bool {
        self.tcp_pool.is_some()
    }

    pub fn xudp_enabled(&self) -> bool {
        self.xudp_pool.is_some()
    }

    pub fn udp443(&self) -> Udp443Policy {
        self.udp443
    }

    pub fn reset_connections(&self) {
        if let Some(pool) = &self.tcp_pool {
            pool.reset_connections();
        }
        if let Some(pool) = &self.xudp_pool {
            pool.reset_connections();
        }
    }

    pub async fn open_tcp<F, Fut>(&self, target: &Target, dial: F) -> Result<Box<dyn Tunnel>>
    where
        F: Fn() -> Fut,
        Fut: Future<Output = Result<Box<dyn Tunnel>>>,
    {
        let pool = self
            .tcp_pool
            .as_ref()
            .context("TCP mux is disabled on this outbound")?;
        pool.open_tcp(target, dial).await
    }

    pub async fn open_udp<F, Fut>(
        &self,
        target: &Target,
        global_id: [u8; 8],
        dial: F,
    ) -> Result<(MuxUdpSender, MuxUdpReceiver)>
    where
        F: Fn() -> Fut,
        Fut: Future<Output = Result<Box<dyn Tunnel>>>,
    {
        let pool = self
            .xudp_pool
            .as_ref()
            .context("XUDP mux is disabled on this outbound")?;
        pool.open_udp(target, global_id, dial).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Records each write and flush.
    #[derive(Default)]
    struct Recorder {
        writes: Vec<Vec<u8>>,
        flushes: usize,
    }

    impl AsyncWrite for Recorder {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            data: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.writes.push(data.to_vec());
            std::task::Poll::Ready(Ok(data.len()))
        }
        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            self.flushes += 1;
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    fn udp_target() -> Target {
        Target {
            host: crate::routing::Host::Ip(std::net::Ipv4Addr::new(9, 9, 9, 9).into()),
            port: 53,
        }
    }

    #[tokio::test]
    async fn queued_replies_go_out_in_one_write_in_order() {
        let (tx, mut rx) = mpsc::channel::<Reply>(64);
        let packet = |n: u8| Packet {
            target: udp_target(),
            data: vec![n; 100],
        };
        tx.send(Reply::Udp(2, packet(2))).await.unwrap();
        tx.send(Reply::Frame(response(3, None, None, true)))
            .await
            .unwrap();
        tx.send(Reply::Udp(4, packet(4))).await.unwrap();
        let mut expected = response(1, Some(&udp_target()), Some(&[1; 100]), false);
        expected.extend(response(2, Some(&udp_target()), Some(&[2; 100]), false));
        expected.extend(response(3, None, None, true));
        expected.extend(response(4, Some(&udp_target()), Some(&[4; 100]), false));
        let mut out = Recorder::default();
        let mut batch = Vec::new();
        let encoded = Reply::encoded;
        write_queued(
            &mut out,
            Reply::Udp(1, packet(1)),
            &mut rx,
            &mut batch,
            encoded,
            Reply::append,
        )
        .await
        .unwrap();
        assert_eq!(out.writes, vec![expected]);
        assert_eq!(out.flushes, 1);
        // A lone encoded frame is written as it is.
        let frame = response(5, None, None, false);
        write_queued(
            &mut out,
            Reply::Frame(frame.clone()),
            &mut rx,
            &mut batch,
            encoded,
            Reply::append,
        )
        .await
        .unwrap();
        assert_eq!(out.writes[1], frame);
        assert_eq!(out.flushes, 2);
    }

    #[tokio::test]
    async fn batches_stop_at_the_limit_and_large_buffers_are_dropped() {
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);
        let frames: Vec<Vec<u8>> = (0..40u8).map(|n| vec![n; 20_000]).collect();
        for frame in &frames[1..] {
            tx.send(frame.clone()).await.unwrap();
        }
        let mut out = Recorder::default();
        let mut batch = Vec::new();
        let mut first = Some(frames[0].clone());
        while let Some(frame) = first.take().or_else(|| rx.try_recv().ok()) {
            write_frames(&mut out, frame, &mut rx, &mut batch)
                .await
                .unwrap();
            assert!(batch.capacity() <= BATCH_KEEP);
        }
        // Each write holds whole frames and stops once it passed the limit.
        assert!(out.writes.len() < frames.len());
        for write in &out.writes {
            assert_eq!(write.len() % 20_000, 0);
            assert!(write.len() < BATCH_LIMIT + 20_000);
        }
        assert_eq!(out.writes.concat(), frames.concat());
    }

    #[test]
    fn put_response_appends_like_response() {
        let mut out = vec![7, 7];
        put_response(&mut out, 9, Some(&udp_target()), Some(b"x"), false);
        assert_eq!(&out[..2], &[7, 7]);
        assert_eq!(
            &out[2..],
            &response(9, Some(&udp_target()), Some(b"x"), false)[..]
        );
    }

    fn frame_wire(
        id: u16,
        status: u8,
        options: u8,
        body: &[u8],
        payload: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut wire = Vec::new();
        let meta_len = (4 + body.len()) as u16;
        wire.extend_from_slice(&meta_len.to_be_bytes());
        wire.extend_from_slice(&id.to_be_bytes());
        wire.push(status);
        wire.push(options);
        wire.extend_from_slice(body);
        if let Some(data) = payload {
            wire.extend_from_slice(&(data.len() as u16).to_be_bytes());
            wire.extend_from_slice(data);
        }
        wire
    }

    #[tokio::test]
    async fn xray_mux_frame_decode_new_keep_end_heartbeat() {
        let target = Target {
            host: crate::routing::Host::Name("example.test".into()),
            port: 443,
        };
        let mut new_tcp_body = vec![TCP];
        put_target(&mut new_tcp_body, &target);

        let mut new_xudp_body = vec![UDP];
        put_target(&mut new_xudp_body, &target);
        new_xudp_body.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);

        let mut keep_udp_body = vec![UDP];
        put_target(
            &mut keep_udp_body,
            &Target::socket("1.1.1.1:53".parse().unwrap()),
        );

        let mut stream = Vec::new();
        stream.extend(frame_wire(7, NEW, DATA, &new_tcp_body, Some(b"hello")));
        stream.extend(frame_wire(8, NEW, 0, &new_xudp_body, None));
        stream.extend(frame_wire(8, KEEP, DATA, &keep_udp_body, Some(b"dgram")));
        stream.extend(frame_wire(9, HEARTBEAT, 0, &[], None));
        stream.extend(frame_wire(7, END, ERROR, &[], None));

        let mut cursor = stream.as_slice();
        let f1 = Frame::read(&mut cursor).await.unwrap().unwrap();
        assert_eq!((f1.id, f1.status, f1.network), (7, NEW, Some(TCP)));
        assert_eq!(f1.target.unwrap(), target);
        assert_eq!(f1.payload.as_deref(), Some(b"hello".as_slice()));

        let f2 = Frame::read(&mut cursor).await.unwrap().unwrap();
        assert_eq!((f2.id, f2.status, f2.network), (8, NEW, Some(UDP)));
        assert!(f2.payload.is_none());

        let f3 = Frame::read(&mut cursor).await.unwrap().unwrap();
        assert_eq!((f3.id, f3.status, f3.network), (8, KEEP, Some(UDP)));
        assert_eq!(f3.target.unwrap().port, 53);
        assert_eq!(f3.payload.as_deref(), Some(b"dgram".as_slice()));

        let f4 = Frame::read(&mut cursor).await.unwrap().unwrap();
        assert_eq!((f4.id, f4.status), (9, HEARTBEAT));
        let f5 = Frame::read(&mut cursor).await.unwrap().unwrap();
        assert_eq!((f5.id, f5.status), (7, END));
        assert!(Frame::read(&mut cursor).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn xray_mux_frame_rejects_invalid_headers() {
        let mut tcp_body = vec![TCP];
        put_target(
            &mut tcp_body,
            &Target::socket("127.0.0.1:80".parse().unwrap()),
        );

        let cases = [
            // Metadata length < 4
            vec![0, 3, 0, 1, HEARTBEAT],
            // Metadata length > 512
            vec![2, 1, 0, 1, HEARTBEAT, 0],
            // Invalid status
            frame_wire(1, 99, 0, &[], None),
            // Invalid network byte on NEW
            frame_wire(1, NEW, 0, &[9, 0, 80, 1, 127, 0, 0, 1], None),
        ];
        let _ = tcp_body;
        for wire in cases {
            let mut cursor = wire.as_slice();
            assert!(Frame::read(&mut cursor).await.is_err());
        }
    }

    // Go ignores unknown option bits, trailing NEW metadata and non-UDP KEEP tails.
    #[tokio::test]
    async fn xray_mux_frame_tolerates_extra_metadata_like_go() {
        let mut tcp_extra = vec![TCP];
        put_target(
            &mut tcp_extra,
            &Target::socket("127.0.0.1:80".parse().unwrap()),
        );
        tcp_extra.extend_from_slice(&[0; 8]);
        let mut stream = Vec::new();
        stream.extend(frame_wire(1, NEW, 0, &tcp_extra, None));
        stream.extend(frame_wire(1, HEARTBEAT, 0x04, &[], None));
        stream.extend(frame_wire(1, KEEP, DATA, &[9, 9, 9], Some(b"x")));
        // Port 0 is allowed in Mux frames.
        stream.extend(frame_wire(2, NEW, 0, &[UDP, 0, 0, 1, 1, 1, 1, 1], None));
        let mut cursor = stream.as_slice();
        let f = Frame::read(&mut cursor).await.unwrap().unwrap();
        assert_eq!(f.network, Some(TCP));
        let f = Frame::read(&mut cursor).await.unwrap().unwrap();
        assert_eq!(f.options, 0);
        let f = Frame::read(&mut cursor).await.unwrap().unwrap();
        assert_eq!((f.status, f.target.is_none()), (KEEP, true));
        assert_eq!(f.payload.as_deref(), Some(&b"x"[..]));
        let f = Frame::read(&mut cursor).await.unwrap().unwrap();
        assert_eq!(f.target.unwrap().port, 0);
    }

    #[test]
    fn mux_config_defaults_and_policies() {
        assert!(MuxConfig::compile(false, 0, 0, "").unwrap().is_none());

        let def = MuxConfig::compile(true, 0, 0, "").unwrap().unwrap();
        assert_eq!(def.tcp_concurrency, Some(8));
        assert_eq!(def.xudp_concurrency, Some(16));
        assert_eq!(def.udp443, Udp443Policy::Reject);

        let no_tcp = MuxConfig::compile(true, -1, 4, "allow").unwrap().unwrap();
        assert_eq!(no_tcp.tcp_concurrency, None);
        assert_eq!(no_tcp.xudp_concurrency, Some(4));
        assert_eq!(no_tcp.udp443, Udp443Policy::Allow);

        let skip = MuxConfig::compile(true, 2, -1, "skip").unwrap().unwrap();
        assert_eq!(skip.tcp_concurrency, Some(2));
        assert_eq!(skip.xudp_concurrency, None);
        assert_eq!(skip.udp443, Udp443Policy::Skip);

        assert!(MuxConfig::compile(true, 8, 16, "bogus").is_err());
    }

    #[test]
    fn xudp_global_id_is_stable_per_source() {
        let a1 = xudp_global_id("udp:127.0.0.1:12345");
        let a2 = xudp_global_id("udp:127.0.0.1:12345");
        let b = xudp_global_id("udp:127.0.0.1:54321");
        assert_eq!(a1, a2);
        assert_ne!(a1, b);
    }

    fn test_mux_context(allow_addr: SocketAddr) -> Context {
        let outbounds: Vec<crate::egress::Outbound> = serde_json::from_value(serde_json::json!([
            {"tag": "direct", "protocol": "freedom"}
        ]))
        .unwrap();
        let router = crate::routing::Router::new(
            crate::routing::RoutingConfig::default(),
            outbounds,
            Some(vec![allow_addr]),
            None,
        )
        .unwrap();
        let inbound = Arc::new(crate::config::Inbound {
            tag: "test-in".into(),
            addresses: vec!["127.0.0.1:0".parse().unwrap()],
            unix: None,
            fallbacks: Vec::new(),
            fragment: None,
            transport: crate::config::Transport::Raw,
            users: Arc::new(crate::state::Users::default()),
            socket_options: crate::config::SocketOptions::default(),
            sniffing: crate::sniff::Sniffing::default(),
            decryption: None,
        });
        let traffic = Arc::new(Traffic::default());
        Context {
            inbound,
            backend: Arc::new(Backend::Native(router)),
            traffic,
            user: User::new("mux-test".into(), "").unwrap(),
            id: Uuid::new_v4(),
            peer: "127.0.0.1:40000".parse().unwrap(),
            listener: "127.0.0.1:443".parse().unwrap(),
        }
    }

    #[tokio::test]
    async fn client_mux_tcp_multiplexes_and_half_closes_with_server_mux() {
        // Start a loopback TCP echo-after-EOF server to verify clean half-close.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let _ = sock.read_to_end(&mut buf).await;
                    let _ = sock.write_all(&buf).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        let dials = Arc::new(AtomicUsize::new(0));
        let client = MuxClient::new(MuxConfig::compile(true, 4, 8, "reject").unwrap().unwrap());

        let dials_clone = dials.clone();
        let dial = move || {
            let dials = dials_clone.clone();
            async move {
                dials.fetch_add(1, Ordering::SeqCst);
                let (client_end, server_end) = tokio::io::duplex(64 * 1024);
                let (sr, sw) = tokio::io::split(server_end);
                let ctx = test_mux_context(echo_addr);
                tokio::spawn(async move {
                    let _ = relay(sr, sw, ctx, None).await;
                });
                Ok(Box::new(client_end) as Box<dyn Tunnel>)
            }
        };

        // Open 3 concurrent TCP streams over the single mux connection.
        let target = Target::socket(echo_addr);
        let mut s1 = client.open_tcp(&target, &dial).await.unwrap();
        let mut s2 = client.open_tcp(&target, &dial).await.unwrap();
        let mut s3 = client.open_tcp(&target, &dial).await.unwrap();
        assert_eq!(
            dials.load(Ordering::SeqCst),
            1,
            "all 3 streams share 1 mux worker"
        );

        s1.write_all(b"stream-one").await.unwrap();
        s1.shutdown().await.unwrap();
        s2.write_all(b"stream-two").await.unwrap();
        s2.shutdown().await.unwrap();
        s3.write_all(b"stream-three").await.unwrap();
        s3.shutdown().await.unwrap();

        let (mut r1, mut r2, mut r3) = (Vec::new(), Vec::new(), Vec::new());
        s1.read_to_end(&mut r1).await.unwrap();
        s2.read_to_end(&mut r2).await.unwrap();
        s3.read_to_end(&mut r3).await.unwrap();
        assert_eq!(r1, b"stream-one");
        assert_eq!(r2, b"stream-two");
        assert_eq!(r3, b"stream-three");
    }

    #[tokio::test]
    async fn client_mux_enforces_concurrency_and_reconnects_on_close() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let dials = Arc::new(AtomicUsize::new(0));
        let client = MuxClient::new(MuxConfig::compile(true, 2, 2, "reject").unwrap().unwrap());
        let dials_clone = dials.clone();
        let dial = move || {
            let dials = dials_clone.clone();
            async move {
                dials.fetch_add(1, Ordering::SeqCst);
                let (client_end, server_end) = tokio::io::duplex(64 * 1024);
                let (sr, sw) = tokio::io::split(server_end);
                let ctx = test_mux_context(echo_addr);
                tokio::spawn(async move {
                    let _ = relay(sr, sw, ctx, None).await;
                });
                Ok(Box::new(client_end) as Box<dyn Tunnel>)
            }
        };

        let target = Target::socket(echo_addr);
        let _s1 = client.open_tcp(&target, &dial).await.unwrap();
        let _s2 = client.open_tcp(&target, &dial).await.unwrap();
        assert_eq!(dials.load(Ordering::SeqCst), 1);

        // Third concurrent stream exceeds max_concurrency=2, must dial a 2nd worker.
        let _s3 = client.open_tcp(&target, &dial).await.unwrap();
        assert_eq!(dials.load(Ordering::SeqCst), 2);

        // Reset connections simulates mux session drop; next open_tcp must reconnect.
        client.reset_connections();
        let mut s4 = client.open_tcp(&target, &dial).await.unwrap();
        assert_eq!(dials.load(Ordering::SeqCst), 3);
        s4.write_all(b"after-reset").await.unwrap();
        let mut buf = [0u8; 11];
        s4.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"after-reset");
    }

    #[tokio::test]
    async fn client_xudp_mux_relays_udp_with_server_mux() {
        let udp_server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp_server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = udp_server.recv_from(&mut buf).await {
                let _ = udp_server.send_to(&buf[..n], peer).await;
            }
        });

        let dials = Arc::new(AtomicUsize::new(0));
        let client = MuxClient::new(MuxConfig::compile(true, -1, 4, "allow").unwrap().unwrap());
        assert!(!client.tcp_enabled());
        assert!(client.xudp_enabled());
        assert_eq!(client.udp443(), Udp443Policy::Allow);

        let dials_clone = dials.clone();
        let dial = move || {
            let dials = dials_clone.clone();
            async move {
                dials.fetch_add(1, Ordering::SeqCst);
                let (client_end, server_end) = tokio::io::duplex(64 * 1024);
                let (sr, sw) = tokio::io::split(server_end);
                let ctx = test_mux_context(udp_addr);
                tokio::spawn(async move {
                    let _ = relay(sr, sw, ctx, None).await;
                });
                Ok(Box::new(client_end) as Box<dyn Tunnel>)
            }
        };

        let target = Target::socket(udp_addr);
        let gid = xudp_global_id("udp:127.0.0.1:50000");
        let (mut tx1, mut rx1) = client.open_udp(&target, gid, &dial).await.unwrap();
        let (mut tx2, mut rx2) = client.open_udp(&target, gid, &dial).await.unwrap();
        assert_eq!(
            dials.load(Ordering::SeqCst),
            1,
            "both XUDP sessions share 1 mux worker"
        );

        tx1.send(&target, b"ping-1").await.unwrap();
        tx2.send(&target, b"ping-2").await.unwrap();
        tx1.send(&target, b"ping-1b").await.unwrap();

        let p1 = timeout(Duration::from_secs(2), rx1.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(p1.data, b"ping-1");
        let p1b = timeout(Duration::from_secs(2), rx1.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(p1b.data, b"ping-1b");
        let p2 = timeout(Duration::from_secs(2), rx2.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(p2.data, b"ping-2");
    }

    /// Datagrams of a sub-stream reach the destination in order, whether the
    /// connection's reader sends them itself or the sub-stream's task does
    /// (first packets while the route opens, bursts, packets after a pause).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn server_mux_udp_keeps_datagram_order_across_the_shortcut() {
        let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sink_addr = sink.local_addr().unwrap();
        let (client_end, server_end) = tokio::io::duplex(256 * 1024);
        let (sr, sw) = tokio::io::split(server_end);
        let ctx = test_mux_context(sink_addr);
        tokio::spawn(async move {
            let _ = relay(sr, sw, ctx, None).await;
        });
        let (mut client_read, mut client_write) = tokio::io::split(client_end);
        tokio::spawn(async move {
            let mut sink = [0; 4096];
            while client_read.read(&mut sink).await.unwrap_or(0) != 0 {}
        });
        let target = Target::socket(sink_addr);
        let gid = xudp_global_id("udp:127.0.0.1:50001");
        const COUNT: u32 = 3000;
        let mut wire = Vec::new();
        let mut sent = 0u32;
        let frame = |wire: &mut Vec<u8>, n: u32| {
            let data = n.to_be_bytes();
            wire.extend(if n == 0 {
                encode_new_udp(5, &target, &gid, Some(&data))
            } else {
                encode_keep_udp(5, &target, &data)
            });
        };
        // A burst, then single frames with pauses, then a burst again.
        for round in 0..3 {
            let burst = if round == 1 { 1 } else { COUNT / 3 };
            let singles = if round == 1 { COUNT / 3 } else { 0 };
            for _ in 0..burst {
                frame(&mut wire, sent);
                sent += 1;
            }
            client_write.write_all(&wire).await.unwrap();
            wire.clear();
            for _ in 0..singles.saturating_sub(1) {
                frame(&mut wire, sent);
                sent += 1;
                client_write.write_all(&wire).await.unwrap();
                wire.clear();
                if sent % 7 == 0 {
                    tokio::task::yield_now().await;
                }
            }
        }
        let mut next = 0u32;
        let mut buf = [0u8; 64];
        // Loopback may drop under a burst, but never reorders: what arrives
        // must ascend.
        while let Ok(Ok(size)) = timeout(Duration::from_millis(500), sink.recv(&mut buf)).await {
            assert_eq!(size, 4);
            let n = u32::from_be_bytes(buf[..4].try_into().unwrap());
            assert!(n >= next, "datagram {n} after {}", next - 1);
            next = n + 1;
        }
        assert_eq!(next, sent, "the last datagram arrives");
    }
}
