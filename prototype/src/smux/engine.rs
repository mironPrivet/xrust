// SPDX-License-Identifier: MPL-2.0
//! One reader and FIFO writer per carrier. A full inbox can briefly delay the reader.
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use anyhow::{Result, bail, ensure};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures_util::{StreamExt, future::BoxFuture, stream::FuturesUnordered};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Semaphore, mpsc};
use tokio::time::timeout;
use tokio_util::sync::{CancellationToken, PollSender};
use uuid::Uuid;

use super::brutal::BrutalConfig;
use super::wire::{DATA, FIN, Frames, HALF_CLOSE, OPEN, PAD_RECORDS, padded};
use crate::mux;

pub(super) const LIMIT: usize = 64;
const TABLE_CAP: usize = 128; // power of 2, >= 2 * LIMIT (max load factor 50%)
const TABLE_MASK: usize = TABLE_CAP - 1;
const EMPTY_SLOT: u8 = 0;
const WINDOW: usize = 256 * 1024;
const CHUNK: usize = 16 * 1024;
const WRITE_SLAB_CAP: usize = 64 * 1024;
const MAX_IOV: usize = 16;
const CREDIT_TIMEOUT: Duration = Duration::from_millis(125);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

type Chunk = Bytes;

#[inline]
fn encode_into_slab(slab: &mut BytesMut, cmd: u8, id: u32, payload: &[u8]) -> Bytes {
    let needed = 8 + payload.len();
    if slab.capacity() < needed {
        slab.reserve(needed.max(WRITE_SLAB_CAP));
    }
    slab.put_u8(1);
    slab.put_u8(cmd);
    slab.put_u16_le(payload.len() as u16);
    slab.put_u32_le(id);
    slab.extend_from_slice(payload);
    slab.split().freeze()
}

#[inline]
fn encode_control(cmd: u8, id: u32) -> Bytes {
    let mut hdr = [0u8; 8];
    hdr[0] = 1;
    hdr[1] = cmd;
    hdr[4..8].copy_from_slice(&id.to_le_bytes());
    Bytes::copy_from_slice(&hdr)
}

enum OverflowItem {
    Data(Bytes),
    Fin,
    HalfClose,
}

struct Inbox {
    sender: Option<mpsc::Sender<Chunk>>,
    window: Arc<Semaphore>,
    fin: CancellationToken,
    peer_half_closed: Arc<AtomicBool>,
    abort: CancellationToken,
    overflow: Option<mpsc::Sender<OverflowItem>>,
    /// True while an overflow worker owns ordering or the stream is closed/aborted/removed.
    bypass_blocked: Arc<AtomicBool>,
}

/// Compact open-addressed `u32 -> Inbox` map bounded by `LIMIT == 64`.
/// Uses 128-byte slot indices + dense `Vec<(u32, Inbox)>` with backward-shift
/// deletion, avoiding SipHash and large sparse allocations.
struct StreamTable {
    slots: [u8; TABLE_CAP],
    entries: Vec<(u32, Inbox)>,
}

impl Default for StreamTable {
    fn default() -> Self {
        Self {
            slots: [EMPTY_SLOT; TABLE_CAP],
            entries: Vec::new(),
        }
    }
}

impl StreamTable {
    #[inline]
    fn hash(id: u32) -> usize {
        (id.wrapping_mul(0x9E37_79B1) >> 25) as usize
    }

    #[inline]
    fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    fn find_slot(&self, id: u32) -> Option<usize> {
        let mut pos = Self::hash(id);
        loop {
            let raw = self.slots[pos];
            if raw == EMPTY_SLOT {
                return None;
            }
            if self.entries[(raw - 1) as usize].0 == id {
                return Some(pos);
            }
            pos = (pos + 1) & TABLE_MASK;
        }
    }

    #[inline]
    fn contains_key(&self, id: u32) -> bool {
        self.find_slot(id).is_some()
    }

    #[inline]
    fn get_mut(&mut self, id: u32) -> Option<&mut Inbox> {
        let pos = self.find_slot(id)?;
        let idx = (self.slots[pos] - 1) as usize;
        Some(&mut self.entries[idx].1)
    }

    fn insert(&mut self, id: u32, inbox: Inbox) {
        debug_assert!(self.entries.len() < LIMIT);
        debug_assert!(!self.contains_key(id));
        let idx = self.entries.len();
        self.entries.push((id, inbox));
        let mut pos = Self::hash(id);
        while self.slots[pos] != EMPTY_SLOT {
            pos = (pos + 1) & TABLE_MASK;
        }
        self.slots[pos] = (idx + 1) as u8;
    }

    fn remove(&mut self, id: u32) -> Option<Inbox> {
        let pos = self.find_slot(id)?;
        let idx = (self.slots[pos] - 1) as usize;

        // Backward-shift deletion preserves probe chains without tombstones.
        let mut hole = pos;
        let mut cur = (hole + 1) & TABLE_MASK;
        while self.slots[cur] != EMPTY_SLOT {
            let cur_idx = (self.slots[cur] - 1) as usize;
            let ideal = Self::hash(self.entries[cur_idx].0);
            if (hole.wrapping_sub(ideal) & TABLE_MASK) < (cur.wrapping_sub(ideal) & TABLE_MASK) {
                self.slots[hole] = self.slots[cur];
                hole = cur;
            }
            cur = (cur + 1) & TABLE_MASK;
        }
        self.slots[hole] = EMPTY_SLOT;

        let (_, removed) = self.entries.swap_remove(idx);
        if idx < self.entries.len() {
            let moved_id = self.entries[idx].0;
            let old_tag = (self.entries.len() + 1) as u8;
            let mut p = Self::hash(moved_id);
            while self.slots[p] != old_tag {
                p = (p + 1) & TABLE_MASK;
            }
            self.slots[p] = (idx + 1) as u8;
        }
        Some(removed)
    }

    fn clear(&mut self) {
        for (_, inbox) in self.entries.drain(..) {
            inbox.bypass_blocked.store(true, Ordering::Release);
        }
        self.slots.fill(EMPTY_SLOT);
    }
}

struct DeliverCache {
    id: u32,
    sender: mpsc::Sender<Chunk>,
    window: Arc<Semaphore>,
    bypass_blocked: Arc<AtomicBool>,
}

pub(super) struct Session {
    streams: Mutex<StreamTable>,
    output: mpsc::Sender<Bytes>,
    pub(super) closed: CancellationToken,
    active: AtomicBool,
    logical_half_close: bool,
}

struct StreamState {
    session: Arc<Session>,
    id: u32,
    close: Mutex<Option<mpsc::OwnedPermit<Bytes>>>,
    finished: AtomicBool,
}

impl StreamState {
    fn finish(&self) {
        if !self.finished.swap(true, Ordering::AcqRel)
            && let Some(slot) = self.close.lock().unwrap().take()
        {
            slot.send(encode_control(FIN, self.id));
        }
    }

    #[inline]
    fn is_finished(&self) -> bool {
        self.finished.load(Ordering::Acquire)
    }
}

impl Drop for StreamState {
    fn drop(&mut self) {
        self.finish();
        self.session.remove_stream(self.id);
    }
}

pub(super) struct StreamReadHalf {
    state: Arc<StreamState>,
    input: mpsc::Receiver<Chunk>,
    window: Arc<Semaphore>,
    current: Option<Chunk>,
    status: Option<Pin<Box<tokio::time::Sleep>>>,
    fin: CancellationToken,
    peer_half_closed: Arc<AtomicBool>,
}

impl Drop for StreamReadHalf {
    fn drop(&mut self) {
        self.window.close();
    }
}

pub(super) struct StreamWriteHalf {
    state: Arc<StreamState>,
    output: PollSender<Bytes>,
    slab: BytesMut,
    write_closed: bool,
    fin: CancellationToken,
    abort: CancellationToken,
}

pub(super) struct Stream {
    read: StreamReadHalf,
    write: StreamWriteHalf,
}

impl Stream {
    pub(super) fn into_split(self) -> (StreamReadHalf, StreamWriteHalf) {
        (self.read, self.write)
    }
}

impl AsyncRead for StreamReadHalf {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let mut released = 0usize;

        // A peer may not send status until the application writes. Never
        // wait for it in open(), or let the status leak into the payload.
        if let Some(deadline) = &mut self.status {
            if deadline.as_mut().poll(cx).is_ready() {
                self.window.close();
                self.state.finish();
                return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
            }
            let Some(mut bytes) = ready!(self.input.poll_recv(cx)) else {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            };
            // Nonempty by deliver(). Decline errors without reading, allocating
            // or logging any untrusted length-prefixed diagnostics.
            if bytes[0] != 0 {
                self.window.close();
                self.state.finish();
                return Poll::Ready(Err(io::Error::other("SMUX stream rejected")));
            }
            self.status = None;
            bytes.advance(1);
            released += 1;
            if !bytes.is_empty() {
                self.current = Some(bytes);
            }
        }

        let initial_filled = buf.filled().len();

        if let Some(chunk) = &mut self.current {
            let n = chunk.len().min(buf.remaining());
            buf.put_slice(&chunk[..n]);
            chunk.advance(n);
            released += n;
            if chunk.is_empty() {
                self.current = None;
            }
        }

        if buf.filled().len() == initial_filled && buf.remaining() > 0 {
            match self.input.poll_recv(cx) {
                Poll::Pending => {
                    if released > 0 {
                        self.window.add_permits(released);
                    }
                    return Poll::Pending;
                }
                Poll::Ready(Some(mut chunk)) => {
                    let n = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk[..n]);
                    chunk.advance(n);
                    released += n;
                    if !chunk.is_empty() {
                        self.current = Some(chunk);
                    }
                }
                Poll::Ready(None) => {
                    if released > 0 {
                        self.window.add_permits(released);
                    }
                    if !self.fin.is_cancelled() && !self.peer_half_closed.load(Ordering::Acquire) {
                        return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }

        while buf.remaining() > 0 && self.current.is_none() {
            match self.input.try_recv() {
                Ok(mut chunk) => {
                    let n = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk[..n]);
                    chunk.advance(n);
                    released += n;
                    if !chunk.is_empty() {
                        self.current = Some(chunk);
                    }
                }
                Err(_) => break,
            }
        }

        if released > 0 {
            self.window.add_permits(released);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for StreamWriteHalf {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_closed
            || self.state.is_finished()
            || self.fin.is_cancelled()
            || self.abort.is_cancelled()
            || self.state.session.closed.is_cancelled()
        {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(self.output.poll_reserve(cx)).map_err(|_| io::ErrorKind::BrokenPipe)?;
        let n = buf.len().min(CHUNK);
        let id = self.state.id;
        let frame = encode_into_slab(&mut self.slab, DATA, id, &buf[..n]);
        self.output
            .send_item(frame)
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.state.session.logical_half_close {
            if !self.write_closed {
                if self.state.is_finished()
                    || self.fin.is_cancelled()
                    || self.abort.is_cancelled()
                    || self.state.session.closed.is_cancelled()
                {
                    self.write_closed = true;
                    return Poll::Ready(Ok(()));
                }
                if ready!(self.output.poll_reserve(cx)).is_ok() {
                    let id = self.state.id;
                    let frame = encode_into_slab(&mut self.slab, HALF_CLOSE, id, &[]);
                    let _ = self.output.send_item(frame);
                }
                self.write_closed = true;
            }
            return Poll::Ready(Ok(()));
        }
        self.write_closed = true;
        self.state.finish();
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.read).poll_read(cx, buf)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.write).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.write).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.write).poll_shutdown(cx)
    }
}

// Erase the recursive server -> backend -> SMUX client future at the
// per-stream boundary. Children are owned by the reader, never detached.
fn handle<'a>(
    stream: Stream,
    context: &'a mux::Context,
    first: &'a Semaphore,
    brutal: Option<BrutalConfig>,
    fd: Option<super::CarrierSocket>,
    brutal_done: &'a AtomicBool,
    carrier_close: &'a CancellationToken,
) -> BoxFuture<'a, ()> {
    Box::pin(async move {
        let abort = stream.write.abort.clone();
        let fin = stream.read.fin.clone();
        tokio::select! {
            _ = super::serve_stream_io(
                stream,
                Some(fin.clone()),
                context,
                first,
                brutal,
                fd,
                brutal_done,
                carrier_close,
            ) => (),
            _ = abort.cancelled() => (),
            // Let a request immediately followed by FIN drain to its backend.
            _ = async { fin.cancelled().await; tokio::time::sleep(WRITE_TIMEOUT).await } => (),
        }
    })
}

impl Session {
    pub(super) fn new() -> (Arc<Self>, mpsc::Receiver<Bytes>) {
        Self::new_with_options(false)
    }

    pub(super) fn new_with_options(logical_half_close: bool) -> (Arc<Self>, mpsc::Receiver<Bytes>) {
        let (output, queue) = mpsc::channel(256);
        (
            Arc::new(Self {
                streams: Mutex::default(),
                output,
                closed: CancellationToken::new(),
                active: AtomicBool::new(false),
                logical_half_close,
            }),
            queue,
        )
    }

    #[inline]
    fn mark_active(&self) {
        if !self.active.load(Ordering::Relaxed) {
            self.active.store(true, Ordering::Relaxed);
        }
    }

    fn remove_stream(&self, id: u32) {
        if let Some(inbox) = self.streams.lock().unwrap().remove(id) {
            inbox.bypass_blocked.store(true, Ordering::Release);
        }
    }

    // Reserve room for FIN before admission. Even a dropped stream always puts
    // its close behind all accepted writes, without spawning a cleanup task.
    pub(super) fn admit(self: &Arc<Self>, id: u32) -> Result<Option<Stream>> {
        let mut streams = self.streams.lock().unwrap();
        if streams.contains_key(id) {
            return Ok(None);
        }
        ensure!(
            streams.len() < LIMIT && !self.closed.is_cancelled(),
            "SMUX carrier full or closed"
        );
        let close = self
            .output
            .clone()
            .try_reserve_owned()
            .map_err(|_| anyhow::anyhow!("SMUX writer busy"))?;
        let (sender, input) = mpsc::channel(128);
        let window = Arc::new(Semaphore::new(WINDOW));
        let fin = CancellationToken::new();
        let peer_half_closed = Arc::new(AtomicBool::new(false));
        let abort = CancellationToken::new();
        streams.insert(
            id,
            Inbox {
                sender: Some(sender),
                window: Arc::clone(&window),
                fin: fin.clone(),
                peer_half_closed: peer_half_closed.clone(),
                abort: abort.clone(),
                overflow: None,
                bypass_blocked: Arc::new(AtomicBool::new(false)),
            },
        );
        let state = Arc::new(StreamState {
            session: self.clone(),
            id,
            close: Mutex::new(Some(close)),
            finished: AtomicBool::new(false),
        });
        Ok(Some(Stream {
            read: StreamReadHalf {
                state: Arc::clone(&state),
                input,
                window,
                current: None,
                status: None,
                fin: fin.clone(),
                peer_half_closed,
            },
            write: StreamWriteHalf {
                state,
                output: PollSender::new(self.output.clone()),
                slab: BytesMut::new(),
                write_closed: false,
                fin,
                abort,
            },
        }))
    }

    pub(super) fn count(&self) -> usize {
        self.streams.lock().unwrap().len()
    }

    pub(super) fn open(self: &Arc<Self>, id: u32, request: &[u8]) -> Result<Stream> {
        let mut stream = self.open_raw(id, request)?;
        stream.read.status = Some(Box::pin(tokio::time::sleep(super::HANDSHAKE)));
        Ok(stream)
    }

    pub(super) fn open_raw(self: &Arc<Self>, id: u32, request: &[u8]) -> Result<Stream> {
        let stream = self
            .admit(id)?
            .ok_or_else(|| anyhow::anyhow!("duplicate SMUX id"))?;
        let mut frames = BytesMut::with_capacity(16 + request.len());
        frames.put_u8(1);
        frames.put_u8(OPEN);
        frames.put_u16_le(0);
        frames.put_u32_le(id);
        frames.put_u8(1);
        frames.put_u8(DATA);
        frames.put_u16_le(request.len() as u16);
        frames.put_u32_le(id);
        frames.extend_from_slice(request);
        self.output
            .try_send(frames.freeze())
            .map_err(|_| anyhow::anyhow!("SMUX writer busy"))?;
        Ok(stream)
    }

    fn spawn_overflow_grace(
        self: &Arc<Self>,
        id: u32,
        sender: mpsc::Sender<Chunk>,
        window: Arc<Semaphore>,
        mut ov_rx: mpsc::Receiver<OverflowItem>,
    ) {
        let session = self.clone();
        tokio::spawn(async move {
            while let Some(item) = ov_rx.recv().await {
                match item {
                    OverflowItem::Data(data) => {
                        let enqueue = async {
                            let credit = window.acquire_many(data.len() as u32).await.ok()?;
                            let permit = sender.reserve().await.ok()?;
                            credit.forget();
                            permit.send(data);
                            Some(())
                        };
                        if !matches!(timeout(CREDIT_TIMEOUT, enqueue).await, Ok(Some(()))) {
                            if let Some(stream) = session
                                .streams
                                .lock()
                                .unwrap()
                                .get_mut(id)
                                .filter(|s| Arc::ptr_eq(&s.window, &window))
                            {
                                stream.abort.cancel();
                                stream.sender = None;
                                stream.overflow = None;
                                stream.bypass_blocked.store(true, Ordering::Release);
                            }
                            return;
                        }
                    }
                    OverflowItem::Fin => {
                        if let Some(stream) = session
                            .streams
                            .lock()
                            .unwrap()
                            .get_mut(id)
                            .filter(|s| Arc::ptr_eq(&s.window, &window))
                        {
                            stream.fin.cancel();
                            stream.sender = None;
                            stream.overflow = None;
                            stream.bypass_blocked.store(true, Ordering::Release);
                        }
                        return;
                    }
                    OverflowItem::HalfClose => {
                        if let Some(stream) = session
                            .streams
                            .lock()
                            .unwrap()
                            .get_mut(id)
                            .filter(|s| Arc::ptr_eq(&s.window, &window))
                        {
                            stream.peer_half_closed.store(true, Ordering::Release);
                            stream.sender = None;
                            stream.overflow = None;
                            stream.bypass_blocked.store(true, Ordering::Release);
                        }
                        return;
                    }
                }
                let mut streams = session.streams.lock().unwrap();
                if ov_rx.is_empty() {
                    if let Some(stream) = streams
                        .get_mut(id)
                        .filter(|s| Arc::ptr_eq(&s.window, &window))
                    {
                        stream.overflow = None;
                        if stream.sender.is_some() {
                            stream.bypass_blocked.store(false, Ordering::Release);
                        }
                    }
                    return;
                }
            }
        });
    }

    async fn deliver(
        self: &Arc<Self>,
        id: u32,
        cmd: u8,
        data: Bytes,
        cache: &mut Option<DeliverCache>,
    ) {
        if cmd == DATA {
            if data.is_empty() {
                return;
            }
            // Fast path: consecutive DATA frames for the same active stream bypass
            // `streams.lock()` and table lookup whenever no overflow worker is active.
            if let Some(cached) = cache.as_ref()
                && cached.id == id
                && !cached.bypass_blocked.load(Ordering::Acquire)
                && let Ok(permit) = cached.sender.try_reserve()
                && let Ok(credit) = cached.window.try_acquire_many(data.len() as u32)
            {
                credit.forget();
                permit.send(data);
                return;
            }
        } else if cmd != FIN && cmd != HALF_CLOSE {
            return;
        } else if cache.as_ref().is_some_and(|c| c.id == id) {
            *cache = None;
        }

        let mut item = match cmd {
            FIN => OverflowItem::Fin,
            HALF_CLOSE => OverflowItem::HalfClose,
            _ => OverflowItem::Data(data),
        };
        let mut retries = 4;
        let (sender, window, data) = loop {
            {
                let mut streams = self.streams.lock().unwrap();
                let single = streams.len() == 1;
                let Some(stream) = streams.get_mut(id) else {
                    if cache.as_ref().is_some_and(|c| c.id == id) {
                        *cache = None;
                    }
                    return;
                };
                let Some(sender) = &stream.sender else {
                    if cache.as_ref().is_some_and(|c| c.id == id) {
                        *cache = None;
                    }
                    return;
                };
                if let Some(tx) = &stream.overflow {
                    // The worker clears its queue under this same lock. Never retry
                    // on a stale sender after the worker decided the queue was empty.
                    match tx.try_send(item) {
                        Ok(()) => return,
                        Err(mpsc::error::TrySendError::Full(pending)) if retries > 0 => {
                            item = pending;
                            retries -= 1;
                        }
                        Err(_) => {
                            stream.abort.cancel();
                            stream.sender = None;
                            stream.overflow = None;
                            stream.bypass_blocked.store(true, Ordering::Release);
                            if cache.as_ref().is_some_and(|c| c.id == id) {
                                *cache = None;
                            }
                            return;
                        }
                    }
                } else {
                    let data = match item {
                        OverflowItem::Fin => {
                            stream.fin.cancel();
                            stream.sender = None;
                            stream.bypass_blocked.store(true, Ordering::Release);
                            return;
                        }
                        OverflowItem::HalfClose => {
                            stream.peer_half_closed.store(true, Ordering::Release);
                            stream.sender = None;
                            stream.bypass_blocked.store(true, Ordering::Release);
                            return;
                        }
                        OverflowItem::Data(data) => data,
                    };
                    if let Ok(permit) = sender.try_reserve()
                        && let Ok(credit) = stream.window.try_acquire_many(data.len() as u32)
                    {
                        credit.forget();
                        permit.send(data);
                        *cache = Some(DeliverCache {
                            id,
                            sender: sender.clone(),
                            window: stream.window.clone(),
                            bypass_blocked: stream.bypass_blocked.clone(),
                        });
                        return;
                    }
                    // No siblings can be starved: apply TCP backpressure instead
                    // of aborting a healthy bulk transfer after four scheduler yields.
                    if single {
                        break (sender.clone(), stream.window.clone(), data);
                    }
                    let (tx, rx) = mpsc::channel(1);
                    let _ = tx.try_send(OverflowItem::Data(data));
                    stream.bypass_blocked.store(true, Ordering::Release);
                    stream.overflow = Some(tx);
                    if cache.as_ref().is_some_and(|c| c.id == id) {
                        *cache = None;
                    }
                    self.spawn_overflow_grace(id, sender.clone(), stream.window.clone(), rx);
                    return;
                }
            }
            tokio::task::yield_now().await;
        };
        let enqueue = async {
            let credit = window.acquire_many(data.len() as u32).await.ok()?;
            let permit = sender.reserve().await.ok()?;
            credit.forget();
            permit.send(data);
            Some(())
        };
        if !matches!(timeout(CREDIT_TIMEOUT, enqueue).await, Ok(Some(())))
            && let Some(stream) = self.streams.lock().unwrap().get_mut(id)
            && Arc::ptr_eq(&stream.window, &window)
        {
            stream.abort.cancel();
            stream.sender = None;
            stream.bypass_blocked.store(true, Ordering::Release);
            if cache.as_ref().is_some_and(|c| c.id == id) {
                *cache = None;
            }
        }
    }

    async fn read(
        self: &Arc<Self>,
        mut frames: Frames<impl AsyncRead + Unpin>,
        server: Option<&mux::Context>,
        brutal: Option<BrutalConfig>,
        fd: Option<super::CarrierSocket>,
    ) -> Result<()> {
        let first = Semaphore::new(1);
        let brutal_done = AtomicBool::new(false);
        let mut children = FuturesUnordered::<BoxFuture<'_, ()>>::new();
        let mut cache: Option<DeliverCache> = None;
        loop {
            // Keep both the partial read and credit wait pinned while polling
            // the handlers that can release credit.
            let mut next = std::pin::pin!(async {
                let (cmd, id, data) = frames.next_bytes().await?;
                self.mark_active();
                if cmd == HALF_CLOSE {
                    ensure!(
                        self.logical_half_close,
                        "smux half-close frame received without negotiation"
                    );
                    ensure!(id != 0 && data.is_empty(), "invalid SMUX half-close frame");
                }
                if cmd != OPEN {
                    self.deliver(id, cmd, data, &mut cache).await;
                }
                Ok::<_, anyhow::Error>((cmd, id))
            });
            let (cmd, id) = loop {
                tokio::select! {
                    result = &mut next => break result?,
                    _ = children.next(), if !children.is_empty() => (),
                }
            };
            if cmd != OPEN {
                continue;
            }
            ensure!(
                (id % 2 == 1) == server.is_some(),
                "wrong SMUX opener parity"
            );
            if let Some(context) = server {
                match self.admit(id) {
                    Ok(Some(stream)) => {
                        children.push(handle(
                            stream,
                            context,
                            &first,
                            brutal,
                            fd.clone(),
                            &brutal_done,
                            &self.closed,
                        ));
                        continue;
                    }
                    Ok(None) => continue,
                    Err(_) => (),
                }
            }
            if self.output.try_send(encode_control(FIN, id)).is_err() {
                bail!("SMUX control queue full");
            }
        }
    }

    pub(super) async fn run(
        self: &Arc<Self>,
        reader: impl AsyncRead + Unpin,
        writer: impl AsyncWrite + Unpin,
        queue: mpsc::Receiver<Bytes>,
        padding: bool,
        server: Option<&mux::Context>,
        vision: Option<Uuid>,
    ) -> Result<()> {
        self.run_with_brutal(reader, writer, queue, padding, server, vision, None, None)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn run_with_brutal(
        self: &Arc<Self>,
        reader: impl AsyncRead + Unpin,
        mut writer: impl AsyncWrite + Unpin,
        mut queue: mpsc::Receiver<Bytes>,
        padding: bool,
        server: Option<&mux::Context>,
        mut vision: Option<Uuid>,
        brutal: Option<BrutalConfig>,
        fd: Option<super::CarrierSocket>,
    ) -> Result<()> {
        let write = async {
            const MAX_BATCH: usize = 64 * 1024;
            let mut left = if padding { PAD_RECORDS } else { 0 };
            let mut frames: Vec<Bytes> = Vec::with_capacity(MAX_IOV);
            let write_timer = tokio::time::sleep(WRITE_TIMEOUT);
            tokio::pin!(write_timer);
            while let Some(first) = queue.recv().await {
                let first = if left > 0 {
                    left -= 1;
                    Bytes::from(padded(&first)?)
                } else {
                    first
                };
                if let Some(id) = vision.take() {
                    timeout(
                        WRITE_TIMEOUT,
                        crate::vless::vision_first(&mut writer, id, &first),
                    )
                    .await??;
                    self.mark_active();
                    continue;
                }
                frames.clear();
                let mut total_bytes = first.len();
                frames.push(first);
                while frames.len() < MAX_IOV && total_bytes < MAX_BATCH {
                    match queue.try_recv() {
                        Ok(more) => {
                            let more = if left > 0 {
                                left -= 1;
                                Bytes::from(padded(&more)?)
                            } else {
                                more
                            };
                            total_bytes += more.len();
                            frames.push(more);
                        }
                        Err(_) => break,
                    }
                }
                write_batch_vectored(&mut writer, &mut frames, write_timer.as_mut()).await?;
                frames.clear();
                self.mark_active();
            }
            Ok(())
        };
        let idle = server.map_or(Duration::from_secs(300), |ctx| {
            ctx.traffic.policy.conn_idle_timeout()
        });
        // Avoid per-frame `clock_gettime`: readers/writers flip `self.active`
        // (single relaxed store per poll window) and this timer samples it.
        let idle_watch = async {
            let poll_step = (idle / 8)
                .clamp(Duration::from_millis(50), Duration::from_secs(5))
                .min(idle);
            let mut last_active = tokio::time::Instant::now();
            let sleep = tokio::time::sleep(poll_step);
            tokio::pin!(sleep);
            loop {
                (&mut sleep).await;
                let now = tokio::time::Instant::now();
                if self.active.swap(false, Ordering::Relaxed) {
                    last_active = now;
                    sleep.as_mut().reset(now + poll_step);
                } else {
                    let deadline = last_active + idle;
                    if now >= deadline {
                        return;
                    }
                    sleep.as_mut().reset(deadline);
                }
            }
        };
        let result = tokio::select! {
            _ = idle_watch => Ok(()),
            result = self.read(Frames::new(reader, padding), server, brutal, fd) => result,
            result = write => result,
            _ = self.closed.cancelled() => Ok(()),
        };
        self.closed.cancel();
        self.streams.lock().unwrap().clear();
        result
    }
}

async fn write_batch_vectored<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frames: &mut [Bytes],
    mut timer: Pin<&mut tokio::time::Sleep>,
) -> io::Result<()> {
    let mut start = 0usize;
    let mut flushing = false;
    let mut timer_armed = false;
    let vectored = writer.is_write_vectored();

    std::future::poll_fn(|cx| {
        loop {
            if !flushing {
                while start < frames.len() && frames[start].is_empty() {
                    start += 1;
                }
                if start == frames.len() {
                    flushing = true;
                    continue;
                }
                let remaining = frames.len() - start;
                let poll_res = if remaining == 1 || !vectored {
                    Pin::new(&mut *writer).poll_write(cx, &frames[start])
                } else {
                    let mut slices = [io::IoSlice::new(&[]); MAX_IOV];
                    let count = remaining.min(MAX_IOV);
                    for (slot, frame) in slices[..count]
                        .iter_mut()
                        .zip(&frames[start..start + count])
                    {
                        *slot = io::IoSlice::new(frame);
                    }
                    Pin::new(&mut *writer).poll_write_vectored(cx, &slices[..count])
                };
                match poll_res {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                    }
                    Poll::Ready(Ok(mut n)) => {
                        while n > 0 && start < frames.len() {
                            let take = n.min(frames[start].len());
                            frames[start].advance(take);
                            n -= take;
                            if frames[start].is_empty() {
                                start += 1;
                            }
                        }
                        continue;
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => {
                        if !timer_armed {
                            timer
                                .as_mut()
                                .reset(tokio::time::Instant::now() + WRITE_TIMEOUT);
                            timer_armed = true;
                        }
                        if timer.as_mut().poll(cx).is_ready() {
                            return Poll::Ready(Err(io::Error::from(io::ErrorKind::TimedOut)));
                        }
                        return Poll::Pending;
                    }
                }
            } else {
                match Pin::new(&mut *writer).poll_flush(cx) {
                    Poll::Ready(Ok(())) => return Poll::Ready(Ok(())),
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => {
                        if !timer_armed {
                            timer
                                .as_mut()
                                .reset(tokio::time::Instant::now() + WRITE_TIMEOUT);
                            timer_armed = true;
                        }
                        if timer.as_mut().poll(cx).is_ready() {
                            return Poll::Ready(Err(io::Error::from(io::ErrorKind::TimedOut)));
                        }
                        return Poll::Pending;
                    }
                }
            }
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    struct MockBatchWriter {
        vectored: bool,
        max_write: usize,
        vectored_calls: usize,
        write_calls: usize,
        flushes: usize,
        out: Vec<u8>,
    }

    impl AsyncWrite for MockBatchWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.write_calls += 1;
            let n = buf.len().min(self.max_write);
            self.out.extend_from_slice(&buf[..n]);
            Poll::Ready(Ok(n))
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bufs: &[io::IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            self.vectored_calls += 1;
            let mut rem = self.max_write;
            let mut written = 0;
            for slice in bufs {
                if rem == 0 {
                    break;
                }
                let take = slice.len().min(rem);
                self.out.extend_from_slice(&slice[..take]);
                rem -= take;
                written += take;
            }
            Poll::Ready(Ok(written))
        }

        fn is_write_vectored(&self) -> bool {
            self.vectored
        }

        fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.flushes += 1;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn write_batch_vectored_handles_partial_writes_and_fallback() {
        let timer = tokio::time::sleep(WRITE_TIMEOUT);
        tokio::pin!(timer);

        // 1. Vectored writer with partial writes across slice boundaries.
        let mut vw = MockBatchWriter {
            vectored: true,
            max_write: 5,
            vectored_calls: 0,
            write_calls: 0,
            flushes: 0,
            out: Vec::new(),
        };
        let mut frames = vec![
            Bytes::from_static(b"hello "),
            Bytes::from_static(b"smux "),
            Bytes::from_static(b"vectored!"),
        ];
        write_batch_vectored(&mut vw, &mut frames, timer.as_mut())
            .await
            .unwrap();
        assert_eq!(vw.out, b"hello smux vectored!");
        assert!(vw.vectored_calls > 0);
        assert_eq!(vw.flushes, 1);

        // 2. Non-vectored writer falls back to poll_write cleanly.
        let mut sw = MockBatchWriter {
            vectored: false,
            max_write: 4,
            vectored_calls: 0,
            write_calls: 0,
            flushes: 0,
            out: Vec::new(),
        };
        let mut frames = vec![
            Bytes::from_static(b"fall"),
            Bytes::from_static(b"back "),
            Bytes::from_static(b"path"),
        ];
        write_batch_vectored(&mut sw, &mut frames, timer.as_mut())
            .await
            .unwrap();
        assert_eq!(sw.out, b"fallback path");
        assert_eq!(sw.vectored_calls, 0);
        assert!(sw.write_calls >= 3);
        assert_eq!(sw.flushes, 1);
    }

    #[tokio::test]
    async fn stream_read_half_drains_multiple_chunks_and_restores_window() {
        let (session, _queue) = Session::new();
        let mut stream = session.admit(3).unwrap().unwrap();
        let window = Arc::clone(&stream.read.window);
        let mut cache = None;

        session
            .deliver(3, DATA, Bytes::from_static(b"aa"), &mut cache)
            .await;
        session
            .deliver(3, DATA, Bytes::from_static(b"bbb"), &mut cache)
            .await;
        session
            .deliver(3, DATA, Bytes::from_static(b"cccc"), &mut cache)
            .await;
        assert_eq!(window.available_permits(), WINDOW - 9);

        // Single read() should coalesce all 3 ready chunks and restore full credit.
        let mut buf = [0u8; 32];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"aabbbcccc");
        assert_eq!(window.available_permits(), WINDOW);
    }

    fn dummy_inbox() -> Inbox {
        let (tx, _rx) = mpsc::channel(1);
        Inbox {
            sender: Some(tx),
            window: Arc::new(Semaphore::new(WINDOW)),
            fin: CancellationToken::new(),
            peer_half_closed: Arc::new(AtomicBool::new(false)),
            abort: CancellationToken::new(),
            overflow: None,
            bypass_blocked: Arc::new(AtomicBool::new(false)),
        }
    }

    #[test]
    fn stream_table_insert_lookup_remove_with_collisions() {
        let mut table = StreamTable::default();
        // Insert LIMIT entries including colliding/arbitrary u32 IDs.
        let mut ids = Vec::with_capacity(LIMIT);
        for i in 0..LIMIT {
            // Mix odd IDs and forced same-bucket collisions (step by 1 << 25).
            let id = if i < 16 {
                (i as u32).wrapping_mul(1 << 25).wrapping_add(3)
            } else {
                (i as u32) * 2 + 1
            };
            ids.push(id);
            table.insert(id, dummy_inbox());
        }
        assert_eq!(table.len(), LIMIT);
        for &id in &ids {
            assert!(table.contains_key(id));
            assert!(table.get_mut(id).is_some());
        }
        // Remove every other entry, verifying remaining entries stay reachable.
        for (idx, &id) in ids.iter().enumerate() {
            if idx % 2 == 0 {
                assert!(table.remove(id).is_some());
                assert!(!table.contains_key(id));
            }
        }
        assert_eq!(table.len(), LIMIT / 2);
        for (idx, &id) in ids.iter().enumerate() {
            if idx % 2 == 1 {
                assert!(table.contains_key(id), "missing id {id}");
                assert!(table.get_mut(id).is_some());
            }
        }
        table.clear();
        assert_eq!(table.len(), 0);
        for &id in &ids {
            assert!(!table.contains_key(id));
        }
    }
}
