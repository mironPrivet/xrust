use std::collections::HashMap;
use std::future::Future;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex as StdMutex, Weak};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{Context as _, Result, bail, ensure};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::timeout;
use tokio_util::sync::{CancellationToken, PollSender};
use uuid::Uuid;

use crate::backend::{Backend, Flow, Tunnel};
use crate::config::Inbound;
use crate::routing::Target;
use crate::sniff::Detected;
use crate::state::{Traffic, User};
use crate::udp::{self, ContextInfo, Packet};
use crate::vless::{parse_target_allow_zero_port, put_target, vision_first};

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
const READ_SLAB_CAPACITY: usize = 128 * 1024;
const READ_MIN_SPARE: usize = 32 * 1024;
const CLIENT_WRITE_SLAB_CAP: usize = 64 * 1024;
const VECTORED_SLOTS: usize = 16;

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
    pub(crate) fn flow(&self) -> Flow<'_> {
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
    payload: Option<Bytes>,
}

/// Streaming Mux.Cool framer backed by a 128 KiB `BytesMut` slab.
///
/// Replaces per-field `BufReader` reads and `[0u8; 512]` stack zero-fills with
/// bulk `read_buf` ingestion and a synchronous zero-copy fast path for 8-byte
/// TCP `KEEP` frames.
struct FrameReader {
    buf: BytesMut,
}

impl FrameReader {
    fn new() -> Self {
        Self {
            buf: BytesMut::with_capacity(READ_SLAB_CAPACITY),
        }
    }

    fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    fn try_parse(&mut self) -> Result<Option<Frame>> {
        if self.buf.len() < 2 {
            return Ok(None);
        }
        let meta_len = u16::from_be_bytes([self.buf[0], self.buf[1]]) as usize;
        ensure!((4..=512).contains(&meta_len), "invalid Mux metadata length");

        // Fast path for the dominant 8-byte TCP KEEP+DATA frame and 6-byte
        // control frames (KEEP/END/HEARTBEAT without payload).
        if meta_len == 4 {
            if self.buf.len() < 6 {
                return Ok(None);
            }
            let status = self.buf[4];
            // Go does not reject unknown option bits.
            let options = self.buf[5] & (DATA | ERROR);
            if status == KEEP && (options & DATA) != 0 {
                if self.buf.len() < 8 {
                    return Ok(None);
                }
                let payload_len = u16::from_be_bytes([self.buf[6], self.buf[7]]) as usize;
                if self.buf.len() < 8 + payload_len {
                    return Ok(None);
                }
                let id = u16::from_be_bytes([self.buf[2], self.buf[3]]);
                self.buf.advance(8);
                let payload = if payload_len == 0 {
                    Some(Bytes::new())
                } else {
                    Some(self.buf.split_to(payload_len).freeze())
                };
                return Ok(Some(Frame {
                    id,
                    status: KEEP,
                    options,
                    network: None,
                    target: None,
                    payload,
                }));
            }
            if matches!(status, KEEP | END | HEARTBEAT) && (options & DATA) == 0 {
                let id = u16::from_be_bytes([self.buf[2], self.buf[3]]);
                self.buf.advance(6);
                return Ok(Some(Frame {
                    id,
                    status,
                    options,
                    network: None,
                    target: None,
                    payload: None,
                }));
            }
        }

        let header_end = 2 + meta_len;
        if self.buf.len() < header_end {
            return Ok(None);
        }
        let meta = &self.buf[2..header_end];
        let id = u16::from_be_bytes([meta[0], meta[1]]);
        let status = meta[2];
        // Go does not reject unknown option bits.
        let options = meta[3] & (DATA | ERROR);
        ensure!(
            matches!(status, NEW | KEEP | END | HEARTBEAT),
            "invalid Mux status"
        );
        if status == NEW {
            ensure!(meta.len() > 4, "truncated Mux NEW metadata");
            ensure!(matches!(meta[4], TCP | UDP), "invalid Mux network");
        }

        let payload_len = if options & DATA != 0 {
            if self.buf.len() < header_end + 2 {
                return Ok(None);
            }
            let len = u16::from_be_bytes([self.buf[header_end], self.buf[header_end + 1]]) as usize;
            if self.buf.len() < header_end + 2 + len {
                return Ok(None);
            }
            Some(len)
        } else {
            None
        };

        let rest = &self.buf[6..header_end];
        let (network, target) = match status {
            NEW => {
                let network = rest[0];
                let (target, _) = parse_target_allow_zero_port(&rest[1..])?;
                // The tail (XUDP global ID, source/local, padding) is ignored,
                // as in Go. Each connection has its own UDP state.
                (Some(network), Some(target))
            }
            KEEP if rest.first() == Some(&UDP) => {
                let (target, _) = parse_target_allow_zero_port(&rest[1..])?;
                (Some(UDP), Some(target))
            }
            KEEP | END | HEARTBEAT => (None, None),
            _ => unreachable!(),
        };

        let payload = if let Some(len) = payload_len {
            self.buf.advance(header_end + 2);
            if len == 0 {
                Some(Bytes::new())
            } else {
                Some(self.buf.split_to(len).freeze())
            }
        } else {
            self.buf.advance(header_end);
            None
        };

        Ok(Some(Frame {
            id,
            status,
            options,
            network,
            target,
            payload,
        }))
    }

    async fn read_frame<R: AsyncRead + Unpin>(&mut self, reader: &mut R) -> Result<Option<Frame>> {
        loop {
            if let Some(frame) = self.try_parse()? {
                return Ok(Some(frame));
            }
            let spare = self.buf.capacity() - self.buf.len();
            if spare < READ_MIN_SPARE {
                let additional = READ_SLAB_CAPACITY.saturating_sub(self.buf.len());
                self.buf.reserve(additional.max(READ_MIN_SPARE));
            }
            let n = reader.read_buf(&mut self.buf).await?;
            if n == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                return Err(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "early eof reading Mux frame",
                )
                .into());
            }
        }
    }
}

/// Direct `AsyncRead` adapter over an `mpsc::Receiver<Bytes>` channel.
///
/// Coalesces already-queued chunks via `try_recv()` while `dst.remaining() > 0`
/// and skips empty chunks so 0-byte frames never cause spurious EOF.
struct ChannelReader {
    rx: mpsc::Receiver<Bytes>,
    buf: Bytes,
    eof: bool,
}

impl ChannelReader {
    fn new(rx: mpsc::Receiver<Bytes>) -> Self {
        Self {
            rx,
            buf: Bytes::new(),
            eof: false,
        }
    }
}

impl AsyncRead for ChannelReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        dst: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let mut read_any = false;
        if !this.buf.is_empty() {
            let n = this.buf.len().min(dst.remaining());
            dst.put_slice(&this.buf.split_to(n));
            read_any = true;
        }

        if !read_any {
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            loop {
                match this.rx.poll_recv(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Some(mut chunk)) => {
                        if chunk.is_empty() {
                            continue;
                        }
                        let n = chunk.len().min(dst.remaining());
                        dst.put_slice(&chunk.split_to(n));
                        if !chunk.is_empty() {
                            this.buf = chunk;
                        }
                        break;
                    }
                    Poll::Ready(None) => {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                }
            }
        }

        while dst.remaining() > 0 && this.buf.is_empty() && !this.eof {
            match this.rx.try_recv() {
                Ok(mut chunk) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    let n = chunk.len().min(dst.remaining());
                    dst.put_slice(&chunk.split_to(n));
                    if !chunk.is_empty() {
                        this.buf = chunk;
                    }
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    this.eof = true;
                    break;
                }
            }
        }

        Poll::Ready(Ok(()))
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
    /// A pre-framed zero-copy chunk (sliced from a `BytesMut` slab).
    Bytes(Bytes),
    /// A UDP reply of sub-stream `id`, encoded by the writer straight into its batch.
    Udp(u16, Packet),
}

impl Reply {
    fn encoded(&self) -> Option<&[u8]> {
        match self {
            Self::Frame(frame) => Some(frame),
            Self::Bytes(frame) => Some(frame.as_ref()),
            Self::Udp(..) => None,
        }
    }

    fn append(self, out: &mut Vec<u8>) {
        match self {
            Self::Frame(frame) => out.extend_from_slice(&frame),
            Self::Bytes(frame) => out.extend_from_slice(&frame),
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
/// The reader sends a datagram of a direct UDP route itself while no more
/// than this many frames of its size wait in the read buffer.
const INLINE_FRAMES: usize = 4;

/// Writes all pre-encoded slices in `items` via `poll_write_vectored` using a
/// bounded `[IoSlice; VECTORED_SLOTS]` stack array, handling partial writes
/// across slice boundaries and empty slices without intermediate copies.
async fn write_all_vectored_items<T, W>(
    writer: &mut W,
    items: &[Option<T>],
    encoded: &impl Fn(&T) -> Option<&[u8]>,
) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    let mut idx = 0usize;
    let mut offset = 0usize;
    while idx < items.len() {
        while idx < items.len() {
            let len = items[idx].as_ref().and_then(encoded).map_or(0, <[u8]>::len);
            if offset < len {
                break;
            }
            idx += 1;
            offset = 0;
        }
        if idx >= items.len() {
            break;
        }
        let n = std::future::poll_fn(|cx| {
            let mut io_slices = [std::io::IoSlice::new(&[]); VECTORED_SLOTS];
            let mut count = 0usize;
            let first = items[idx].as_ref().and_then(encoded).unwrap();
            io_slices[0] = std::io::IoSlice::new(&first[offset..]);
            count += 1;
            for item in &items[idx + 1..] {
                if count >= VECTORED_SLOTS {
                    break;
                }
                if let Some(slice) = item.as_ref().and_then(encoded)
                    && !slice.is_empty()
                {
                    io_slices[count] = std::io::IoSlice::new(slice);
                    count += 1;
                }
            }
            Pin::new(&mut *writer).poll_write_vectored(cx, &io_slices[..count])
        })
        .await?;
        if n == 0 {
            return Err(std::io::Error::new(
                ErrorKind::WriteZero,
                "failed to write whole vectored buffer",
            ));
        }
        let mut remaining = n;
        while remaining > 0 && idx < items.len() {
            let len = items[idx].as_ref().and_then(encoded).map_or(0, <[u8]>::len);
            let avail = len - offset;
            if remaining < avail {
                offset += remaining;
                remaining = 0;
            } else {
                remaining -= avail;
                idx += 1;
                offset = 0;
            }
        }
    }
    Ok(())
}

/// Writes `first` and whatever is already queued behind it (up to
/// [`BATCH_LIMIT`]) with one write and one flush. Frame order and boundaries
/// are unchanged. A lone pre-encoded frame is written without copying, and
/// vectored writers send multiple pre-encoded frames directly via
/// `poll_write_vectored` without an intermediate `batch` copy.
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

    let first_len = if writer.is_write_vectored() {
        encoded(&first).map(<[u8]>::len)
    } else {
        None
    };
    if let Some(mut total_bytes) = first_len {
        let mut items: [Option<T>; VECTORED_SLOTS] = std::array::from_fn(|_| None);
        let mut count = 0usize;
        items[count] = Some(first);
        count += 1;

        let mut pending_unencoded: Option<T> = None;
        if let Some(second) = next {
            if let Some(len) = encoded(&second).map(<[u8]>::len) {
                total_bytes += len;
                items[count] = Some(second);
                count += 1;
                while count < VECTORED_SLOTS && total_bytes < BATCH_LIMIT {
                    let Ok(item) = queue.try_recv() else { break };
                    if let Some(len) = encoded(&item).map(<[u8]>::len) {
                        total_bytes += len;
                        items[count] = Some(item);
                        count += 1;
                    } else {
                        pending_unencoded = Some(item);
                        break;
                    }
                }
            } else {
                pending_unencoded = Some(second);
            }
        }

        write_all_vectored_items(writer, &items[..count], &encoded).await?;

        if let Some(item) = pending_unencoded {
            batch.clear();
            append(item, batch);
            while batch.len() < BATCH_LIMIT {
                let Ok(item) = queue.try_recv() else { break };
                append(item, batch);
            }
            let result = writer.write_all(batch).await;
            batch.clear();
            if batch.capacity() > BATCH_KEEP {
                *batch = Vec::new();
            }
            result?;
        }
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
pub(crate) async fn write_frames<W, F>(
    writer: &mut W,
    first: F,
    queue: &mut mpsc::Receiver<F>,
    batch: &mut Vec<u8>,
) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin + ?Sized,
    F: AsRef<[u8]>,
{
    write_queued(
        writer,
        first,
        queue,
        batch,
        |frame: &F| Some(frame.as_ref()),
        |frame, out| out.extend_from_slice(frame.as_ref()),
    )
    .await
}

enum Input {
    Tcp(mpsc::Sender<Bytes>),
    Udp {
        packets: mpsc::Sender<Packet>,
        target: Target,
        direct: Arc<udp::Direct>,
    },
}

impl Input {
    /// `inline`: the datagram may go out from the reader itself (nothing
    /// else is waiting to be read).
    async fn send(&mut self, target: Option<Target>, data: Bytes, inline: bool) -> Result<()> {
        match self {
            Self::Tcp(tx) => {
                ensure!(target.is_none(), "UDP target on a TCP Mux stream");
                if data.is_empty() {
                    return Ok(());
                }
                match tx.try_send(data) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(data)) => {
                        timeout(WRITE_TIMEOUT, tx.send(data)).await??;
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        bail!("TCP Mux session closed");
                    }
                }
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
                match packets.try_send(packet) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(packet)) => {
                        let sent = timeout(WRITE_TIMEOUT, packets.send(packet)).await;
                        if !matches!(sent, Ok(Ok(()))) {
                            direct.unqueue();
                        }
                        sent??;
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        direct.unqueue();
                        bail!("UDP Mux session closed");
                    }
                }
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
        const SLAB_CAP: usize = 64 * 1024;
        const CHUNK_MAX: usize = 16 * 1024;
        const HEADER_LEN: usize = 8;
        let id_bytes = id.to_be_bytes();
        let mut slab = BytesMut::with_capacity(SLAB_CAP);
        loop {
            if slab.capacity() < HEADER_LEN + CHUNK_MAX {
                slab.reserve(SLAB_CAP);
            }
            slab.put_slice(&[0, 4, id_bytes[0], id_bytes[1], KEEP, DATA, 0, 0]);
            let size = read.read_buf(&mut (&mut slab).limit(CHUNK_MAX)).await?;
            if size == 0 {
                return Ok(());
            }
            progress.add(size);
            slab[6..8].copy_from_slice(&(size as u16).to_be_bytes());
            let frame = slab.split_to(HEADER_LEN + size).freeze();
            replies.send(Reply::Bytes(frame)).await?;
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
        let (tx, rx) = mpsc::channel::<Bytes>(64);
        let read = ChannelReader::new(rx);
        let worker = workers.spawn(async move {
            let result = tcp(id, read, &context, &target, &replies).await;
            let _ = replies
                .send(Reply::Frame(response(id, None, None, result.is_err())))
                .await;
            id
        });
        (Input::Tcp(tx), worker)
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
    mut reader: R,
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
    // when it fires early, and `last` is refreshed only while no sub-stream
    // workers are active.
    let mut last = tokio::time::Instant::now();
    let mut framer = FrameReader::new();
    loop {
        if workers.is_empty() {
            last = tokio::time::Instant::now();
        }
        let Frame {
            id,
            status,
            options,
            network,
            mut target,
            payload,
        } = {
            let read = framer.read_frame(&mut reader);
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
                        if workers.is_empty() {
                            last = tokio::time::Instant::now();
                        }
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
                // Clean half-close: dropping the upload channel signals EOF to the
                // worker so it can finish flushing any remaining response bytes.
                session.input.take();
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
                    let inline = framer.buffered_len() <= INLINE_FRAMES * (data.len() + 16);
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
    pub tcp_max_reuse: usize,
    pub xudp_max_reuse: usize,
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
            tcp_max_reuse: CLIENT_MAX_CONNECTIONS,
            xudp_max_reuse: CLIENT_MAX_CONNECTIONS,
            udp443,
        }))
    }

    /// Compiles VLESS `settings.multiplex` configuration.
    /// Rejects negative values for `maxInnerConns`, `xudpMaxInnerConns`,
    /// `maxReuseTimes`, and `xudpMaxReuseTimes`.
    pub fn compile_multiplex(
        enabled: bool,
        max_inner_conns: i32,
        xudp_max_inner_conns: i32,
        xudp_proxy_udp443: &str,
        max_reuse_times: i32,
        xudp_max_reuse_times: i32,
    ) -> Result<Option<Self>> {
        ensure!(
            max_inner_conns >= 0,
            "multiplex maxInnerConns must not be negative: {max_inner_conns}"
        );
        ensure!(
            xudp_max_inner_conns >= 0,
            "multiplex xudpMaxInnerConns must not be negative: {xudp_max_inner_conns}"
        );
        ensure!(
            max_reuse_times >= 0,
            "multiplex maxReuseTimes must not be negative: {max_reuse_times}"
        );
        ensure!(
            xudp_max_reuse_times >= 0,
            "multiplex xudpMaxReuseTimes must not be negative: {xudp_max_reuse_times}"
        );
        let udp443 = Udp443Policy::parse(xudp_proxy_udp443)?;
        if !enabled {
            return Ok(None);
        }
        let tcp_concurrency = if max_inner_conns == 0 {
            Some(8)
        } else {
            Some(max_inner_conns as usize)
        };
        let xudp_concurrency = if xudp_max_inner_conns == 0 {
            Some(16)
        } else {
            Some(xudp_max_inner_conns as usize)
        };
        let tcp_max_reuse = if max_reuse_times == 0 {
            CLIENT_MAX_CONNECTIONS
        } else {
            max_reuse_times as usize
        };
        let xudp_max_reuse = if xudp_max_reuse_times == 0 {
            CLIENT_MAX_CONNECTIONS
        } else {
            xudp_max_reuse_times as usize
        };
        Ok(Some(Self {
            tcp_concurrency,
            xudp_concurrency,
            tcp_max_reuse,
            xudp_max_reuse,
            udp443,
        }))
    }
}

fn encode_new_tcp(id: u16, target: &Target, payload: Option<&[u8]>) -> Bytes {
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
    Bytes::from(frame)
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

fn encode_keep_tcp_slab(slab: &mut BytesMut, id: u16, payload: &[u8]) -> Bytes {
    let frame_len = 8 + payload.len();
    if slab.capacity() < frame_len {
        slab.reserve(frame_len.max(CLIENT_WRITE_SLAB_CAP));
    }
    let id_bytes = id.to_be_bytes();
    let len_bytes = (payload.len() as u16).to_be_bytes();
    slab.put_slice(&[
        0,
        4,
        id_bytes[0],
        id_bytes[1],
        KEEP,
        DATA,
        len_bytes[0],
        len_bytes[1],
    ]);
    slab.put_slice(payload);
    slab.split_to(frame_len).freeze()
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

fn encode_end(id: u16, error: bool) -> Bytes {
    let id_bytes = id.to_be_bytes();
    Bytes::copy_from_slice(&[
        0,
        4,
        id_bytes[0],
        id_bytes[1],
        END,
        if error { ERROR } else { 0 },
    ])
}

fn encode_end_slab(slab: &mut BytesMut, id: u16, error: bool) -> Bytes {
    let id_bytes = id.to_be_bytes();
    let bytes = [
        0,
        4,
        id_bytes[0],
        id_bytes[1],
        END,
        if error { ERROR } else { 0 },
    ];
    if slab.capacity() >= bytes.len() {
        slab.put_slice(&bytes);
        slab.split_to(bytes.len()).freeze()
    } else {
        Bytes::copy_from_slice(&bytes)
    }
}

struct UdpSessionEntry {
    tx: mpsc::Sender<Packet>,
    default_target: Target,
    closed: Arc<AtomicBool>,
}

impl Drop for UdpSessionEntry {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
    }
}

enum ClientSession {
    Tcp(Arc<mpsc::Sender<Bytes>>),
    Udp(Arc<UdpSessionEntry>),
}

enum CachedSession {
    Tcp(Weak<mpsc::Sender<Bytes>>),
    Udp(Weak<UdpSessionEntry>),
}

/// Self-contained async permit reservation helper for `AsyncWrite` over
/// `tokio::sync::mpsc::Sender`, backed by `tokio_util::sync::PollSender` so
/// backpressure reuses internal permit state without boxing `reserve_owned` on
/// every stall.
struct ReserveSender<T: Send + 'static> {
    inner: PollSender<T>,
}

impl<T: Send + 'static> ReserveSender<T> {
    fn new(tx: mpsc::Sender<T>) -> Self {
        Self {
            inner: PollSender::new(tx),
        }
    }

    fn poll_send(
        &mut self,
        cx: &mut TaskContext<'_>,
        encode: impl FnOnce() -> T,
    ) -> Poll<std::result::Result<(), ()>> {
        match self.inner.poll_reserve(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => match self.inner.send_item(encode()) {
                Ok(()) => Poll::Ready(Ok(())),
                Err(_) => Poll::Ready(Err(())),
            },
            Poll::Ready(Err(_)) => Poll::Ready(Err(())),
        }
    }

    fn cancel_pending(&mut self) {
        self.inner.abort_send();
    }

    fn try_send_best_effort(&mut self, value: T) {
        self.cancel_pending();
        if let Some(tx) = self.inner.get_ref()
            && let Err(mpsc::error::TrySendError::Full(value)) = tx.try_send(value)
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            let tx = tx.clone();
            handle.spawn(async move {
                let _ = tx.send(value).await;
            });
        }
    }
}

struct MuxTcpStream {
    worker: Arc<MuxWorker>,
    id: u16,
    reader: ChannelReader,
    sender: ReserveSender<Bytes>,
    write_slab: BytesMut,
    end_sent: bool,
}

impl AsyncRead for MuxTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for MuxTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if this.end_sent {
            return Poll::Ready(Err(std::io::Error::new(
                ErrorKind::BrokenPipe,
                "mux stream shut down",
            )));
        }
        if this.worker.is_closed() {
            this.sender.cancel_pending();
            return Poll::Ready(Err(std::io::Error::new(
                ErrorKind::BrokenPipe,
                "mux worker closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(CLIENT_MAX_CHUNK);
        let id = this.id;
        let slab = &mut this.write_slab;
        match this
            .sender
            .poll_send(cx, || encode_keep_tcp_slab(slab, id, &buf[..n]))
        {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(n)),
            Poll::Ready(Err(())) => Poll::Ready(Err(std::io::Error::new(
                ErrorKind::BrokenPipe,
                "mux worker closed",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        if !self.end_sent && self.worker.is_closed() {
            return Poll::Ready(Err(std::io::Error::new(
                ErrorKind::BrokenPipe,
                "mux worker closed",
            )));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.end_sent {
            return Poll::Ready(Ok(()));
        }
        if this.worker.is_closed() {
            this.sender.cancel_pending();
            this.write_slab = BytesMut::new();
            this.end_sent = true;
            return Poll::Ready(Ok(()));
        }
        let id = this.id;
        let slab = &mut this.write_slab;
        match this
            .sender
            .poll_send(cx, || encode_end_slab(slab, id, false))
        {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) | Poll::Ready(Err(())) => {
                this.end_sent = true;
                this.write_slab = BytesMut::new();
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl Drop for MuxTcpStream {
    fn drop(&mut self) {
        self.worker.remove_session(self.id);
        if !self.end_sent {
            self.end_sent = true;
            if !self.worker.is_closed() {
                self.sender.try_send_best_effort(encode_end_slab(
                    &mut self.write_slab,
                    self.id,
                    false,
                ));
            } else {
                self.sender.cancel_pending();
            }
        } else {
            self.sender.cancel_pending();
        }
    }
}

struct MuxWorker {
    tx: mpsc::Sender<Bytes>,
    sessions: Arc<StdMutex<HashMap<u16, ClientSession>>>,
    next_id: AtomicU16,
    active: Arc<AtomicUsize>,
    total: AtomicUsize,
    closed: Arc<AtomicBool>,
    cancel: CancellationToken,
    max_concurrency: usize,
    max_connections: usize,
}

impl MuxWorker {
    fn spawn(stream: Box<dyn Tunnel>, max_concurrency: usize, max_connections: usize) -> Arc<Self> {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (tx, mut rx) = mpsc::channel::<Bytes>(64);
        let sessions = Arc::new(StdMutex::new(HashMap::<u16, ClientSession>::new()));
        let active = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicBool::new(false));
        let cancel = CancellationToken::new();
        let activity = Arc::new(AtomicBool::new(false));

        let worker = Arc::new(Self {
            tx,
            sessions: sessions.clone(),
            next_id: AtomicU16::new(1),
            active: active.clone(),
            total: AtomicUsize::new(0),
            closed: closed.clone(),
            cancel: cancel.clone(),
            max_concurrency,
            max_connections,
        });

        // Reader task: demux incoming frames from server to per-session channels.
        {
            let sessions = sessions.clone();
            let active = active.clone();
            let closed = closed.clone();
            let cancel = cancel.clone();
            let activity = activity.clone();
            tokio::spawn(async move {
                let mut framer = FrameReader::new();
                let mut last_session: Option<(u16, CachedSession)> = None;
                loop {
                    let frame = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => break,
                        res = framer.read_frame(&mut reader) => match res {
                            Ok(Some(f)) => f,
                            Ok(None) | Err(_) => break,
                        },
                    };
                    activity.store(true, Ordering::Relaxed);
                    match frame.status {
                        HEARTBEAT => continue,
                        END => {
                            if last_session.as_ref().is_some_and(|(id, _)| *id == frame.id) {
                                last_session = None;
                            }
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
                                Tcp(Arc<mpsc::Sender<Bytes>>),
                                Udp(Arc<UdpSessionEntry>),
                            }
                            let mut dispatch = match &last_session {
                                Some((id, CachedSession::Tcp(weak))) if *id == frame.id => {
                                    weak.upgrade().map(Dispatch::Tcp)
                                }
                                Some((id, CachedSession::Udp(weak))) if *id == frame.id => {
                                    weak.upgrade().map(Dispatch::Udp)
                                }
                                _ => None,
                            };
                            if dispatch.is_none() {
                                let map = sessions.lock().unwrap();
                                match map.get(&frame.id) {
                                    Some(ClientSession::Tcp(tx)) => {
                                        last_session = Some((
                                            frame.id,
                                            CachedSession::Tcp(Arc::downgrade(tx)),
                                        ));
                                        dispatch = Some(Dispatch::Tcp(tx.clone()));
                                    }
                                    Some(ClientSession::Udp(entry)) => {
                                        last_session = Some((
                                            frame.id,
                                            CachedSession::Udp(Arc::downgrade(entry)),
                                        ));
                                        dispatch = Some(Dispatch::Udp(entry.clone()));
                                    }
                                    None => {
                                        if last_session
                                            .as_ref()
                                            .is_some_and(|(id, _)| *id == frame.id)
                                        {
                                            last_session = None;
                                        }
                                    }
                                }
                            }
                            let send_failed = match dispatch {
                                Some(Dispatch::Tcp(tx)) => tokio::select! {
                                    biased;
                                    _ = cancel.cancelled() => break,
                                    res = tx.send(data) => res.is_err(),
                                },
                                Some(Dispatch::Udp(entry)) => {
                                    let target = frame
                                        .target
                                        .unwrap_or_else(|| entry.default_target.clone());
                                    match entry.tx.try_send(Packet { target, data }) {
                                        Ok(()) => false,
                                        // Slow UDP consumers must never HOL-block the Mux carrier.
                                        Err(mpsc::error::TrySendError::Full(_)) => false,
                                        Err(mpsc::error::TrySendError::Closed(_)) => true,
                                    }
                                }
                                None => false,
                            };
                            if send_failed {
                                if last_session.as_ref().is_some_and(|(id, _)| *id == frame.id) {
                                    last_session = None;
                                }
                                let mut map = sessions.lock().unwrap();
                                if map.remove(&frame.id).is_some() {
                                    active.store(map.len(), Ordering::Relaxed);
                                }
                            }
                        }
                        _ => {}
                    }
                }
                drop(last_session);
                closed.store(true, Ordering::Release);
                cancel.cancel();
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
                        biased;
                        _ = cancel.cancelled() => break,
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
                            activity.store(true, Ordering::Relaxed);
                        }
                        _ = &mut idle => {
                            if activity.swap(false, Ordering::Relaxed) {
                                idle.as_mut().reset(tokio::time::Instant::now() + CLIENT_IDLE_TIMEOUT);
                                continue;
                            }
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
                if !cancel.is_cancelled() {
                    let _ = writer.shutdown().await;
                }
                closed.store(true, Ordering::Release);
                cancel.cancel();
                let mut map = sessions.lock().unwrap();
                map.clear();
                active.store(0, Ordering::Relaxed);
            });
        }

        worker
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.cancel.is_cancelled() || self.tx.is_closed()
    }

    fn is_full(&self) -> bool {
        self.is_closed()
            || self.active.load(Ordering::Relaxed) >= self.max_concurrency
            || self.total.load(Ordering::Relaxed) >= self.max_connections
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.cancel.cancel();
        let mut map = self.sessions.lock().unwrap();
        map.clear();
        self.active.store(0, Ordering::Relaxed);
    }

    fn allocate_session(&self, session: ClientSession) -> std::result::Result<u16, OpenError> {
        if self.is_closed() {
            return Err(OpenError::Closed(anyhow::anyhow!("mux worker closed")));
        }
        let mut map = self.sessions.lock().unwrap();
        if self.is_closed() {
            return Err(OpenError::Closed(anyhow::anyhow!("mux worker closed")));
        }
        if map.len() >= self.max_concurrency {
            return Err(OpenError::Full);
        }
        let total = self.total.load(Ordering::Relaxed);
        if total >= self.max_connections {
            return Err(OpenError::Full);
        }
        for _ in 0..=u16::MAX {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            if id == 0 || map.contains_key(&id) {
                continue;
            }
            map.insert(id, session);
            self.active.store(map.len(), Ordering::Relaxed);
            self.total.fetch_add(1, Ordering::Relaxed);
            return Ok(id);
        }
        Err(OpenError::Full)
    }

    fn remove_session(&self, id: u16) {
        let mut map = self.sessions.lock().unwrap();
        if map.remove(&id).is_some() {
            self.active.store(map.len(), Ordering::Relaxed);
        }
    }

    async fn open_tcp(
        self: &Arc<Self>,
        target: &Target,
    ) -> std::result::Result<Box<dyn Tunnel>, OpenError> {
        let (rx_tx, rx_rx) = mpsc::channel::<Bytes>(32);
        let id = self.allocate_session(ClientSession::Tcp(Arc::new(rx_tx)))?;

        let new_frame = encode_new_tcp(id, target, None);
        if self.tx.send(new_frame).await.is_err() {
            self.remove_session(id);
            return Err(OpenError::Closed(anyhow::anyhow!(
                "mux worker closed while sending NEW"
            )));
        }

        Ok(Box::new(MuxTcpStream {
            worker: self.clone(),
            id,
            reader: ChannelReader::new(rx_rx),
            sender: ReserveSender::new(self.tx.clone()),
            write_slab: BytesMut::new(),
            end_sent: false,
        }))
    }

    async fn open_udp(
        self: &Arc<Self>,
        target: &Target,
        global_id: [u8; 8],
    ) -> std::result::Result<(MuxUdpSender, MuxUdpReceiver), OpenError> {
        let (rx_tx, rx_rx) = mpsc::channel::<Packet>(32);
        let session_closed = Arc::new(AtomicBool::new(false));
        let id = self.allocate_session(ClientSession::Udp(Arc::new(UdpSessionEntry {
            tx: rx_tx,
            default_target: target.clone(),
            closed: session_closed.clone(),
        })))?;

        let sender = MuxUdpSender {
            inner: Arc::new(MuxUdpInner {
                worker: self.clone(),
                id,
                global_id,
                first: AtomicBool::new(true),
                closed: session_closed,
            }),
        };
        let receiver = MuxUdpReceiver { rx: rx_rx };
        Ok((sender, receiver))
    }
}

#[derive(Debug)]
enum OpenError {
    Full,
    Closed(anyhow::Error),
}

impl From<OpenError> for anyhow::Error {
    fn from(err: OpenError) -> Self {
        match err {
            OpenError::Full => anyhow::anyhow!("mux worker full"),
            OpenError::Closed(e) => e,
        }
    }
}

struct MuxUdpInner {
    worker: Arc<MuxWorker>,
    id: u16,
    global_id: [u8; 8],
    first: AtomicBool,
    closed: Arc<AtomicBool>,
}

impl Drop for MuxUdpInner {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        self.worker.remove_session(self.id);
        if !self.first.load(Ordering::Acquire) {
            let _ = self.worker.tx.try_send(encode_end(self.id, false));
        }
    }
}

#[derive(Clone)]
pub struct MuxUdpSender {
    inner: Arc<MuxUdpInner>,
}

impl MuxUdpSender {
    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Relaxed) || self.inner.worker.is_closed()
    }

    pub async fn send(&self, target: &Target, payload: &[u8]) -> Result<()> {
        ensure!(payload.len() <= 65_507, "oversized UDP packet");
        if self.is_closed() {
            bail!("mux worker closed");
        }
        let frame = Bytes::from(if self.inner.first.swap(false, Ordering::AcqRel) {
            encode_new_udp(self.inner.id, target, &self.inner.global_id, Some(payload))
        } else {
            encode_keep_udp(self.inner.id, target, payload)
        });
        self.inner
            .worker
            .tx
            .send(frame)
            .await
            .map_err(|_| anyhow::anyhow!("mux worker closed"))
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
        Self::with_max_connections(max_concurrency, CLIENT_MAX_CONNECTIONS)
    }

    pub fn with_max_connections(max_concurrency: usize, max_connections: usize) -> Self {
        Self {
            max_concurrency: max_concurrency.max(1),
            max_connections: max_connections.max(1),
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
        for attempt in 0..4 {
            let worker = self.pick_or_dial(&dial).await?;
            match worker.open_tcp(target).await {
                Ok(stream) => return Ok(stream),
                Err(OpenError::Full) if attempt < 3 => {
                    // Another concurrent caller took the last slot on this healthy
                    // worker; never close it (that would kill live sessions).
                    continue;
                }
                Err(OpenError::Closed(_)) if attempt < 3 => {
                    worker.close();
                    continue;
                }
                Err(e) => return Err(e.into()),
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
        for attempt in 0..4 {
            let worker = self.pick_or_dial(&dial).await?;
            match worker.open_udp(target, global_id).await {
                Ok(pair) => return Ok(pair),
                Err(OpenError::Full) if attempt < 3 => {
                    // Another concurrent caller took the last slot on this healthy
                    // worker; never close it (that would kill live sessions).
                    continue;
                }
                Err(OpenError::Closed(_)) if attempt < 3 => {
                    worker.close();
                    continue;
                }
                Err(e) => return Err(e.into()),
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
            tcp_pool: config
                .tcp_concurrency
                .map(|c| MuxPool::with_max_connections(c, config.tcp_max_reuse)),
            xudp_pool: config
                .xudp_concurrency
                .map(|c| MuxPool::with_max_connections(c, config.xudp_max_reuse)),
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
pub(crate) mod tests {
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
            data: Bytes::from(vec![n; 100]),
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
        let mut framer = FrameReader::new();
        let f1 = framer.read_frame(&mut cursor).await.unwrap().unwrap();
        assert_eq!((f1.id, f1.status, f1.network), (7, NEW, Some(TCP)));
        assert_eq!(f1.target.unwrap(), target);
        assert_eq!(f1.payload.as_deref(), Some(b"hello".as_slice()));

        let f2 = framer.read_frame(&mut cursor).await.unwrap().unwrap();
        assert_eq!((f2.id, f2.status, f2.network), (8, NEW, Some(UDP)));
        assert!(f2.payload.is_none());

        let f3 = framer.read_frame(&mut cursor).await.unwrap().unwrap();
        assert_eq!((f3.id, f3.status, f3.network), (8, KEEP, Some(UDP)));
        assert_eq!(f3.target.unwrap().port, 53);
        assert_eq!(f3.payload.as_deref(), Some(b"dgram".as_slice()));

        let f4 = framer.read_frame(&mut cursor).await.unwrap().unwrap();
        assert_eq!((f4.id, f4.status), (9, HEARTBEAT));
        let f5 = framer.read_frame(&mut cursor).await.unwrap().unwrap();
        assert_eq!((f5.id, f5.status), (7, END));
        assert!(framer.read_frame(&mut cursor).await.unwrap().is_none());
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
            let mut framer = FrameReader::new();
            assert!(framer.read_frame(&mut cursor).await.is_err());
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
        let mut framer = FrameReader::new();
        let f = framer.read_frame(&mut cursor).await.unwrap().unwrap();
        assert_eq!(f.network, Some(TCP));
        let f = framer.read_frame(&mut cursor).await.unwrap().unwrap();
        assert_eq!(f.options, 0);
        let f = framer.read_frame(&mut cursor).await.unwrap().unwrap();
        assert_eq!((f.status, f.target.is_none()), (KEEP, true));
        assert_eq!(f.payload.as_deref(), Some(&b"x"[..]));
        let f = framer.read_frame(&mut cursor).await.unwrap().unwrap();
        assert_eq!(f.target.unwrap().port, 0);
    }

    #[tokio::test]
    async fn frame_reader_handles_byte_by_byte_streaming_and_fast_path_keep() {
        struct StepReader<'a> {
            data: &'a [u8],
            pos: usize,
            step: usize,
        }

        impl AsyncRead for StepReader<'_> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                if self.pos >= self.data.len() {
                    return Poll::Ready(Ok(()));
                }
                let end = (self.pos + self.step.min(buf.remaining())).min(self.data.len());
                buf.put_slice(&self.data[self.pos..end]);
                self.pos = end;
                Poll::Ready(Ok(()))
            }
        }

        let mut slab = BytesMut::new();
        let mut wire = Vec::new();
        wire.extend_from_slice(&encode_keep_tcp_slab(&mut slab, 42, b"fast-keep-payload"));
        wire.extend_from_slice(&encode_keep_tcp_slab(&mut slab, 42, b""));
        wire.extend_from_slice(&encode_end_slab(&mut slab, 42, false));

        for step in [1usize, 3, 7, 1024] {
            let mut reader = StepReader {
                data: &wire,
                pos: 0,
                step,
            };
            let mut framer = FrameReader::new();

            let f1 = framer.read_frame(&mut reader).await.unwrap().unwrap();
            assert_eq!((f1.id, f1.status, f1.options), (42, KEEP, DATA));
            assert_eq!(f1.payload.as_deref(), Some(b"fast-keep-payload".as_slice()));

            let f2 = framer.read_frame(&mut reader).await.unwrap().unwrap();
            assert_eq!((f2.id, f2.status, f2.options), (42, KEEP, DATA));
            assert_eq!(f2.payload.as_deref(), Some(&b""[..]));

            let f3 = framer.read_frame(&mut reader).await.unwrap().unwrap();
            assert_eq!((f3.id, f3.status, f3.options), (42, END, 0));
            assert!(f3.payload.is_none());

            assert!(framer.read_frame(&mut reader).await.unwrap().is_none());
        }

        // Truncated payload must return UnexpectedEof.
        let truncated = &wire[..12];
        let mut cursor = truncated;
        let mut framer = FrameReader::new();
        assert!(framer.read_frame(&mut cursor).await.is_err());
    }

    #[tokio::test]
    async fn channel_reader_skips_empty_chunks_and_coalesces_queued_bytes() {
        let (tx, rx) = mpsc::channel::<Bytes>(8);
        tx.send(Bytes::new()).await.unwrap();
        tx.send(Bytes::from_static(b"abc")).await.unwrap();
        tx.send(Bytes::new()).await.unwrap();
        tx.send(Bytes::from_static(b"defgh")).await.unwrap();
        drop(tx);

        let mut reader = ChannelReader::new(rx);
        let mut buf = [0u8; 6];
        let n = reader.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"abcdef");

        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"gh");
    }

    #[tokio::test]
    async fn write_queued_uses_vectored_writes_with_partial_write_handling() {
        struct PartialVectored {
            written: Vec<u8>,
            vectored_calls: usize,
            flushes: usize,
            max_per_call: usize,
        }

        impl AsyncWrite for PartialVectored {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                let n = buf.len().min(self.max_per_call);
                self.written.extend_from_slice(&buf[..n]);
                Poll::Ready(Ok(n))
            }

            fn poll_write_vectored(
                mut self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                bufs: &[std::io::IoSlice<'_>],
            ) -> Poll<std::io::Result<usize>> {
                self.vectored_calls += 1;
                let mut left = self.max_per_call;
                let mut total = 0;
                for slice in bufs {
                    if left == 0 {
                        break;
                    }
                    let take = slice.len().min(left);
                    self.written.extend_from_slice(&slice[..take]);
                    left -= take;
                    total += take;
                }
                Poll::Ready(Ok(total))
            }

            fn is_write_vectored(&self) -> bool {
                true
            }

            fn poll_flush(
                mut self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
            ) -> Poll<std::io::Result<()>> {
                self.flushes += 1;
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let (tx, mut rx) = mpsc::channel::<Bytes>(16);
        let parts = [
            Bytes::from_static(b"first-"),
            Bytes::new(),
            Bytes::from_static(b"second-"),
            Bytes::from_static(b"third!"),
        ];
        for p in &parts[1..] {
            tx.send(p.clone()).await.unwrap();
        }
        let mut sink = PartialVectored {
            written: Vec::new(),
            vectored_calls: 0,
            flushes: 0,
            max_per_call: 5,
        };
        let mut batch = Vec::new();
        write_frames(&mut sink, parts[0].clone(), &mut rx, &mut batch)
            .await
            .unwrap();
        assert_eq!(sink.written, b"first-second-third!");
        assert!(sink.vectored_calls >= 4);
        assert_eq!(sink.flushes, 1);
        assert_eq!(batch.capacity(), 0, "vectored path must not touch batch");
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

    pub(crate) fn test_mux_context(allow_addr: SocketAddr) -> Context {
        test_mux_context_addrs(vec![allow_addr])
    }

    pub(crate) fn test_mux_context_addrs(allow_addrs: Vec<SocketAddr>) -> Context {
        let outbounds: Vec<crate::egress::Outbound> = serde_json::from_value(serde_json::json!([
            {"tag": "direct", "protocol": "freedom"}
        ]))
        .unwrap();
        let router = crate::routing::Router::new(
            crate::routing::RoutingConfig::default(),
            outbounds,
            Some(allow_addrs),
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
            smux: None,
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
        let (tx1, mut rx1) = client.open_udp(&target, gid, &dial).await.unwrap();
        let (tx2, mut rx2) = client.open_udp(&target, gid, &dial).await.unwrap();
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
        assert_eq!(&p1.data[..], b"ping-1");
        let p1b = timeout(Duration::from_secs(2), rx1.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&p1b.data[..], b"ping-1b");
        let p2 = timeout(Duration::from_secs(2), rx2.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&p2.data[..], b"ping-2");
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

    /// Issue #2: Multiple UDP destinations multiplexed over a single XUDP
    /// subsession preserve their respective source addresses on replies.
    #[tokio::test]
    async fn mux_udp_multiple_destinations_share_single_subsession_and_preserve_source() {
        let udp_a = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = udp_a.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = udp_a.recv_from(&mut buf).await {
                let _ = udp_a.send_to(&buf[..n], peer).await;
            }
        });

        let udp_b = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_b = udp_b.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = udp_b.recv_from(&mut buf).await {
                let _ = udp_b.send_to(&buf[..n], peer).await;
            }
        });

        let client = MuxClient::new(MuxConfig::compile(true, -1, 4, "allow").unwrap().unwrap());
        let dial = move || async move {
            let (client_end, server_end) = tokio::io::duplex(64 * 1024);
            let (sr, sw) = tokio::io::split(server_end);
            let ctx = test_mux_context_addrs(vec![addr_a, addr_b]);
            tokio::spawn(async move {
                let _ = relay(sr, sw, ctx, None).await;
            });
            Ok(Box::new(client_end) as Box<dyn Tunnel>)
        };

        let target_a = Target::socket(addr_a);
        let target_b = Target::socket(addr_b);
        let gid = xudp_global_id("udp:127.0.0.1:50002");
        let (tx_a, mut rx) = client.open_udp(&target_a, gid, &dial).await.unwrap();
        let tx_b = tx_a.clone();

        tx_a.send(&target_a, b"hello-a").await.unwrap();
        tx_b.send(&target_b, b"hello-b").await.unwrap();

        let mut got = HashMap::new();
        for _ in 0..2 {
            let pkt = timeout(Duration::from_secs(2), rx.recv())
                .await
                .unwrap()
                .unwrap();
            got.insert(pkt.target, pkt.data);
        }
        assert_eq!(
            got.get(&target_a).map(Bytes::as_ref),
            Some(b"hello-a".as_slice())
        );
        assert_eq!(
            got.get(&target_b).map(Bytes::as_ref),
            Some(b"hello-b".as_slice())
        );
    }

    /// Issue #3: MuxUdpSender::send must return an error after the underlying
    /// worker/session is closed (e.g. via reset_connections) so UDP flows recover.
    #[tokio::test]
    async fn mux_udp_sender_returns_error_after_reset_connections() {
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = udp.recv_from(&mut buf).await {
                let _ = udp.send_to(&buf[..n], peer).await;
            }
        });

        let client = MuxClient::new(MuxConfig::compile(true, -1, 4, "allow").unwrap().unwrap());
        let dial = move || async move {
            let (client_end, server_end) = tokio::io::duplex(64 * 1024);
            let (sr, sw) = tokio::io::split(server_end);
            let ctx = test_mux_context(udp_addr);
            tokio::spawn(async move {
                let _ = relay(sr, sw, ctx, None).await;
            });
            Ok(Box::new(client_end) as Box<dyn Tunnel>)
        };

        let target = Target::socket(udp_addr);
        let gid = xudp_global_id("udp:127.0.0.1:50003");
        let (tx, mut rx) = client.open_udp(&target, gid, &dial).await.unwrap();
        tx.send(&target, b"before-reset").await.unwrap();
        let pkt = timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&pkt.data[..], b"before-reset");

        client.reset_connections();
        assert!(tx.is_closed(), "sender must observe worker close");
        assert!(
            tx.send(&target, b"after-reset").await.is_err(),
            "send must fail after reset_connections so UDP flow can reopen"
        );
    }

    /// Issue #18: Racing on a full healthy worker must not close it or kill
    /// existing live sessions on that worker.
    #[tokio::test]
    async fn mux_pool_full_worker_race_does_not_close_live_sessions() {
        let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let pool = MuxPool::new(1);
        let dial = move || async move {
            let (client_end, server_end) = tokio::io::duplex(64 * 1024);
            let (sr, sw) = tokio::io::split(server_end);
            let ctx = test_mux_context(echo_addr);
            tokio::spawn(async move {
                let _ = relay(sr, sw, ctx, None).await;
            });
            Ok(Box::new(client_end) as Box<dyn Tunnel>)
        };

        let target = Target::socket(echo_addr);
        // Open session 1 on worker 1 (fills max_concurrency = 1).
        let mut s1 = pool.open_tcp(&target, &dial).await.unwrap();
        // Directly simulate the race where a second caller hits the full worker 1.
        let worker1 = {
            let workers = pool.workers.lock().await;
            workers[0].clone()
        };
        assert!(matches!(
            worker1.open_tcp(&target).await,
            Err(OpenError::Full)
        ));
        assert!(!worker1.is_closed(), "full worker must NOT be closed");

        // Opening session 2 through the pool dials worker 2 without harming s1.
        let mut s2 = pool.open_tcp(&target, &dial).await.unwrap();

        // Both s1 (on worker 1) and s2 (on worker 2) remain alive and functional.
        s1.write_all(b"alive-1").await.unwrap();
        let mut buf1 = [0u8; 7];
        timeout(Duration::from_secs(2), s1.read_exact(&mut buf1))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf1, b"alive-1");

        s2.write_all(b"alive-2").await.unwrap();
        let mut buf2 = [0u8; 7];
        timeout(Duration::from_secs(2), s2.read_exact(&mut buf2))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf2, b"alive-2");
    }

    #[tokio::test]
    async fn mux_tcp_stream_backpressure_and_large_transfer() {
        let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    let _ = sock.shutdown().await;
                });
            }
        });

        let client = MuxClient::new(MuxConfig::compile(true, 4, 4, "reject").unwrap().unwrap());
        let dial = move || async move {
            // Small carrier duplex forces backpressure on MuxTcpStream::poll_write.
            let (client_end, server_end) = tokio::io::duplex(4 * 1024);
            let (sr, sw) = tokio::io::split(server_end);
            let ctx = test_mux_context(echo_addr);
            tokio::spawn(async move {
                let _ = relay(sr, sw, ctx, None).await;
            });
            Ok(Box::new(client_end) as Box<dyn Tunnel>)
        };

        let stream = client
            .open_tcp(&Target::socket(echo_addr), &dial)
            .await
            .unwrap();
        let (mut r, mut w) = tokio::io::split(stream);
        let payload: Vec<u8> = (0..(700 * 1024)).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();
        let expected_len = expected.len();

        let upload = async move {
            w.write_all(&payload).await.unwrap();
            w.shutdown().await.unwrap();
        };
        let download = async move {
            let mut got = Vec::with_capacity(expected_len);
            r.read_to_end(&mut got).await.unwrap();
            got
        };

        let (_, got) = timeout(Duration::from_secs(10), async {
            tokio::join!(upload, download)
        })
        .await
        .unwrap();
        assert_eq!(got, expected);
    }

    #[tokio::test]
    async fn mux_udp_slow_consumer_does_not_hol_block_carrier() {
        let (client_end, mut server_end) = tokio::io::duplex(64 * 1024);
        let worker = MuxWorker::spawn(Box::new(client_end), 4, 16);
        let target = udp_target();

        let (tx1, _rx1) = worker.open_udp(&target, [1; 8]).await.unwrap();
        let (tx2, mut rx2) = worker.open_udp(&target, [2; 8]).await.unwrap();
        assert!(!tx1.is_closed());
        assert!(!tx2.is_closed());

        let mut wire = Vec::new();
        for _ in 0..80 {
            put_response(
                &mut wire,
                tx1.inner.id,
                Some(&target),
                Some(b"flood"),
                false,
            );
        }
        put_response(&mut wire, tx2.inner.id, Some(&target), Some(b"live"), false);
        put_response(&mut wire, tx1.inner.id, None, None, false);
        server_end.write_all(&wire).await.unwrap();

        let pkt = timeout(Duration::from_secs(2), rx2.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&pkt.data[..], b"live");

        timeout(Duration::from_secs(2), async {
            while !tx1.is_closed() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(!tx2.is_closed());
        assert!(tx1.send(&target, b"after-end").await.is_err());
        drop(_rx1);
    }

    #[tokio::test]
    async fn mux_tcp_stream_drop_releases_slot_immediately() {
        let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let dials = Arc::new(AtomicUsize::new(0));
        let pool = MuxPool::new(1);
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
        let s1 = pool.open_tcp(&target, &dial).await.unwrap();
        assert_eq!(dials.load(Ordering::SeqCst), 1);
        drop(s1);

        let mut s2 = pool.open_tcp(&target, &dial).await.unwrap();
        assert_eq!(
            dials.load(Ordering::SeqCst),
            1,
            "dropping MuxTcpStream must free its concurrency slot immediately"
        );
        s2.write_all(b"reused").await.unwrap();
        let mut buf = [0u8; 6];
        timeout(Duration::from_secs(2), s2.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"reused");
    }

    #[tokio::test]
    async fn mux_worker_close_terminates_carrier_tasks_immediately() {
        let (client_end, mut server_end) = tokio::io::duplex(4096);
        let worker = MuxWorker::spawn(Box::new(client_end), 4, 16);
        assert!(!worker.is_closed());

        worker.close();
        assert!(worker.is_closed());

        // Both reader and writer tasks must exit promptly, dropping the client
        // end of the duplex so the server side observes EOF immediately.
        let mut buf = [0u8; 16];
        let n = timeout(Duration::from_secs(1), server_end.read(&mut buf))
            .await
            .expect("carrier must close promptly after MuxWorker::close()")
            .unwrap();
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn mux_repeated_connect_abort_reconnect_and_xudp_rebind_returns_to_baseline() {
        let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = tcp_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let udp_server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp_server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = udp_server.recv_from(&mut buf).await {
                let _ = udp_server.send_to(&buf[..n], peer).await;
            }
        });

        let shared_traffic = Arc::new(Traffic::default());
        let client = MuxClient::new(MuxConfig::compile(true, 4, 4, "allow").unwrap().unwrap());
        let server_tasks = Arc::new(AsyncMutex::new(Vec::<tokio::task::JoinHandle<()>>::new()));

        let dial = {
            let shared_traffic = shared_traffic.clone();
            let server_tasks = server_tasks.clone();
            move || {
                let shared_traffic = shared_traffic.clone();
                let server_tasks = server_tasks.clone();
                async move {
                    let (client_end, server_end) = tokio::io::duplex(64 * 1024);
                    let (sr, sw) = tokio::io::split(server_end);
                    let mut ctx = test_mux_context_addrs(vec![tcp_addr, udp_addr]);
                    ctx.traffic = shared_traffic;
                    ctx.peer = "198.51.100.55:40000".parse().unwrap();
                    let handle = tokio::spawn(async move {
                        let _ = relay(sr, sw, ctx, None).await;
                    });
                    server_tasks.lock().await.push(handle);
                    Ok(Box::new(client_end) as Box<dyn Tunnel>)
                }
            }
        };

        let tcp_target = Target::socket(tcp_addr);
        let udp_target = Target::socket(udp_addr);

        for cycle in 0..8u32 {
            // 1. Connect TCP + XUDP and exchange traffic.
            let mut tcp_s = client.open_tcp(&tcp_target, &dial).await.unwrap();
            let payload = format!("tcp-cycle-{cycle}");
            tcp_s.write_all(payload.as_bytes()).await.unwrap();
            let mut reply = vec![0u8; payload.len()];
            timeout(Duration::from_secs(2), tcp_s.read_exact(&mut reply))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(reply, payload.as_bytes());

            let gid = xudp_global_id(&format!("udp:198.51.100.55:{}", 50_000 + cycle));
            let (udp_tx, mut udp_rx) = client.open_udp(&udp_target, gid, &dial).await.unwrap();
            let udp_payload = format!("udp-cycle-{cycle}");
            udp_tx
                .send(&udp_target, udp_payload.as_bytes())
                .await
                .unwrap();
            let pkt = timeout(Duration::from_secs(2), udp_rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(pkt.data, udp_payload.as_bytes());

            // 2. Abort an in-flight task holding both TCP and XUDP handles.
            let aborted = tokio::spawn(async move {
                let _t = tcp_s;
                let _u = (udp_tx, udp_rx);
                std::future::pending::<()>().await;
            });
            tokio::task::yield_now().await;
            aborted.abort();
            let _ = aborted.await;

            // 3. Force reconnect / XUDP rebind on every cycle.
            client.reset_connections();

            let rebind_gid = xudp_global_id(&format!("udp:198.51.100.55:{}", 60_000 + cycle));
            let (rebind_tx, mut rebind_rx) = client
                .open_udp(&udp_target, rebind_gid, &dial)
                .await
                .unwrap();
            rebind_tx.send(&udp_target, b"rebound").await.unwrap();
            let pkt = timeout(Duration::from_secs(2), rebind_rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&pkt.data[..], b"rebound");
            drop(rebind_tx);
            drop(rebind_rx);
        }

        // Final reset and post-cycle baseline assertions.
        client.reset_connections();
        if let Some(pool) = &client.tcp_pool {
            let workers = pool.workers.lock().await;
            assert!(workers.is_empty(), "tcp_pool workers must be empty");
        }
        if let Some(pool) = &client.xudp_pool {
            let workers = pool.workers.lock().await;
            assert!(workers.is_empty(), "xudp_pool workers must be empty");
        }

        // Wait for all server relay tasks to exit and verify online presence returned to zero.
        let handles: Vec<_> = server_tasks.lock().await.drain(..).collect();
        for h in handles {
            let _ = timeout(Duration::from_secs(2), h).await;
        }
        assert!(
            shared_traffic.online().is_empty(),
            "server online map must return to zero after mux cycles"
        );
    }
}
