use std::cell::RefCell;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;

pub const IDLE_AFTER_FIN: Duration = Duration::from_secs(120);
/// Xray's idle limit for a connection it has handed to `splice`.
const SPLICED_IDLE: Duration = Duration::from_secs(24 * 3600);

#[derive(Clone, Default)]
pub struct Progress(Arc<Shared>);

#[derive(Default)]
struct Shared {
    bytes: AtomicU64,
    spliced: AtomicBool,
}

impl Progress {
    pub fn reader<R>(&self, inner: R) -> ProgressReader<R> {
        ProgressReader {
            inner,
            progress: self.clone(),
        }
    }
    pub fn add(&self, bytes: usize) {
        if bytes != 0 {
            self.0.bytes.fetch_add(bytes as u64, Ordering::Relaxed);
        }
    }
    /// Marks the connection as spliced, which relaxes [`until_idle`].
    pub fn spliced(&self) {
        self.0.spliced.store(true, Ordering::Relaxed);
    }
    /// Clears the spliced mark when splice fell back to buffered copying, so
    /// [`until_idle`] enforces the regular idle limit again.
    pub fn unspliced(&self) {
        self.0.spliced.store(false, Ordering::Relaxed);
    }
    fn load(&self) -> u64 {
        self.0.bytes.load(Ordering::Relaxed)
    }
}

pub struct ProgressReader<R> {
    inner: R,
    progress: Progress,
}

impl<R: AsyncRead + Unpin> AsyncRead for ProgressReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(context, buffer);
        if let Poll::Ready(Ok(())) = &result {
            self.progress
                .add(buffer.filled().len().saturating_sub(before));
        }
        result
    }
}
/// Large enough that one write covers several TLS records now that Nagle is off.
pub const COPY_BUFFER: usize = 32 * 1024;
/// Bounded per-worker-thread cache of reusable copy buffers
/// to eliminate hot-path `malloc`/`free` churn while keeping idle flows at 0 B.
const COPY_POOL_LIMIT: usize = 8;
const LARGE_COPY_POOL_LIMIT: usize = 4;
const LARGE_COPY_MAX: usize = 64 * 1024;

thread_local! {
    static COPY_BUF_POOL: RefCell<Vec<BytesMut>> = const { RefCell::new(Vec::new()) };
    static LARGE_COPY_BUF_POOL: RefCell<Vec<BytesMut>> = const { RefCell::new(Vec::new()) };
}

fn take_copy_buf(cap: usize) -> BytesMut {
    if cap <= COPY_BUFFER {
        let reused = COPY_BUF_POOL.with(|pool| pool.borrow_mut().pop());
        if let Some(mut buf) = reused {
            buf.clear();
            return buf;
        }
        return BytesMut::with_capacity(COPY_BUFFER);
    }
    if cap <= LARGE_COPY_MAX {
        let reused = LARGE_COPY_BUF_POOL.with(|pool| pool.borrow_mut().pop());
        if let Some(mut buf) = reused {
            buf.clear();
            return buf;
        }
        return BytesMut::with_capacity(LARGE_COPY_MAX);
    }
    BytesMut::with_capacity(cap)
}

fn release_copy_buf(slot: &mut Option<BytesMut>) {
    if let Some(mut buf) = slot.take() {
        let cap = buf.capacity();
        if cap == COPY_BUFFER {
            buf.clear();
            let _ = COPY_BUF_POOL.try_with(|pool| {
                let mut pool = pool.borrow_mut();
                if pool.len() < COPY_POOL_LIMIT {
                    pool.push(buf);
                }
            });
        } else if cap == LARGE_COPY_MAX {
            buf.clear();
            let _ = LARGE_COPY_BUF_POOL.try_with(|pool| {
                let mut pool = pool.borrow_mut();
                if pool.len() < LARGE_COPY_POOL_LIMIT {
                    pool.push(buf);
                }
            });
        }
    }
}

pub async fn copy<R, W>(reader: &mut R, writer: &mut W) -> io::Result<u64>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    copy_with_capacity(reader, writer, COPY_BUFFER).await
}

pub async fn copy_with_capacity<R, W>(
    reader: &mut R,
    writer: &mut W,
    capacity: usize,
) -> io::Result<u64>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    Copy {
        reader,
        writer,
        buf: None,
        capacity: capacity.max(1),
        pos: 0,
        total: 0,
        read_done: false,
        need_flush: false,
    }
    .await
}

struct Copy<'a, R: ?Sized, W: ?Sized> {
    reader: &'a mut R,
    writer: &'a mut W,
    buf: Option<BytesMut>,
    capacity: usize,
    pos: usize,
    total: u64,
    read_done: bool,
    need_flush: bool,
}

impl<R: ?Sized, W: ?Sized> Drop for Copy<'_, R, W> {
    fn drop(&mut self) {
        release_copy_buf(&mut self.buf);
    }
}

impl<R, W> Future for Copy<'_, R, W>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    type Output = io::Result<u64>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        loop {
            if let Some(buf) = this.buf.as_mut() {
                while this.pos < buf.len() {
                    let n = ready!(Pin::new(&mut *this.writer).poll_write(cx, &buf[this.pos..]))?;
                    if n == 0 {
                        return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                    }
                    this.pos += n;
                    this.total += n as u64;
                    this.need_flush = true;
                }
                buf.clear();
                this.pos = 0;
            }
            if this.read_done {
                if this.need_flush {
                    ready!(Pin::new(&mut *this.writer).poll_flush(cx))?;
                    this.need_flush = false;
                }
                release_copy_buf(&mut this.buf);
                return Poll::Ready(Ok(this.total));
            }
            let cap = this.capacity;
            let buf = this.buf.get_or_insert_with(|| take_copy_buf(cap));
            if buf.capacity() < cap {
                buf.reserve(cap);
            }
            let spare = buf.spare_capacity_mut();
            let to_read = spare.len().min(cap);
            let mut read_buf = ReadBuf::uninit(&mut spare[..to_read]);
            match Pin::new(&mut *this.reader).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => {
                    let filled = read_buf.filled().len();
                    if filled == 0 {
                        this.read_done = true;
                        release_copy_buf(&mut this.buf);
                    } else {
                        // SAFETY: `poll_read` initialized `filled` bytes at the start of
                        // `spare[..to_read]` and `buf` was empty before the read.
                        unsafe {
                            buf.set_len(filled);
                        }
                        this.pos = 0;
                    }
                }
                Poll::Ready(Err(err)) => {
                    release_copy_buf(&mut this.buf);
                    return Poll::Ready(Err(err));
                }
                Poll::Pending => {
                    // Release idle copy buffer back to the thread-local pool whenever no data is waiting.
                    release_copy_buf(&mut this.buf);
                    this.pos = 0;
                    if this.need_flush {
                        ready!(Pin::new(&mut *this.writer).poll_flush(cx))?;
                        this.need_flush = false;
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

pub async fn join<E, U, D>(uplink: U, downlink: D, progress: Progress) -> Result<(), E>
where
    E: From<io::Error>,
    U: Future<Output = Result<(), E>>,
    D: Future<Output = Result<(), E>>,
{
    join_with_timeouts(uplink, downlink, progress, IDLE_AFTER_FIN, IDLE_AFTER_FIN).await
}

pub async fn join_with_timeouts<E, U, D>(
    uplink: U,
    downlink: D,
    progress: Progress,
    downlink_only_timeout: Duration,
    uplink_only_timeout: Duration,
) -> Result<(), E>
where
    E: From<io::Error>,
    U: Future<Output = Result<(), E>>,
    D: Future<Output = Result<(), E>>,
{
    tokio::pin!(uplink);
    tokio::pin!(downlink);
    tokio::select! {
        result = &mut uplink => { result?; wait_for_remaining(downlink.as_mut(), progress, downlink_only_timeout).await }
        result = &mut downlink => { result?; wait_for_remaining(uplink.as_mut(), progress, uplink_only_timeout).await }
    }
}

/// Ends `relay` once `progress` has not moved for `idle_limit` (Xray's `connIdle`),
/// so that a peer which vanished without closing cannot hold its session open.
pub async fn until_idle<E, F>(relay: F, progress: Progress, idle_limit: Duration) -> Result<(), E>
where
    E: From<io::Error>,
    F: Future<Output = Result<(), E>>,
{
    tokio::pin!(relay);
    let mut observed = progress.load();
    let mut quiet = Duration::ZERO;
    loop {
        tokio::select! {
            result = &mut relay => return result,
            _ = tokio::time::sleep(idle_limit) => {}
        }
        let current = progress.load();
        if current != observed {
            observed = current;
            quiet = Duration::ZERO;
            continue;
        }
        quiet += idle_limit;
        if progress.0.spliced.load(Ordering::Relaxed) && quiet < SPLICED_IDLE {
            continue;
        }
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("TCP relay was idle for {} seconds", quiet.as_secs()),
        )
        .into());
    }
}

async fn wait_for_remaining<E, F>(
    mut remaining: Pin<&mut F>,
    progress: Progress,
    idle_limit: Duration,
) -> Result<(), E>
where
    E: From<io::Error>,
    F: Future<Output = Result<(), E>>,
{
    let mut observed = progress.load();
    let mut deadline = Instant::now() + idle_limit;
    loop {
        tokio::select! {
            result = &mut remaining => return result,
            _ = tokio::time::sleep_until(deadline) => {
                let current = progress.load();
                if current != observed {
                    observed = current;
                    deadline = Instant::now() + idle_limit;
                } else {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!(
                            "remaining TCP direction was idle for {} seconds after FIN",
                            idle_limit.as_secs()
                        ),
                    ).into());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::oneshot;
    #[tokio::test(start_paused = true)]
    async fn a_finished_half_waits_for_the_configured_idle_window() {
        let progress = Progress::default();
        let (_sender, receiver) = oneshot::channel::<()>();
        let joined = join::<io::Error, _, _>(
            async { Ok(()) },
            async { receiver.await.map_err(io::Error::other) },
            progress,
        );
        tokio::pin!(joined);
        tokio::time::advance(IDLE_AFTER_FIN - Duration::from_secs(1)).await;
        assert!(
            tokio::time::timeout(Duration::ZERO, &mut joined)
                .await
                .is_err()
        );
        tokio::time::advance(Duration::from_secs(2)).await;
        assert_eq!(
            joined.await.expect_err("idle half must time out").kind(),
            io::ErrorKind::TimedOut
        );
    }
    #[tokio::test(start_paused = true)]
    async fn a_silent_relay_ends_after_the_idle_limit_and_a_busy_one_does_not() {
        let limit = Duration::from_secs(300);
        let silent = until_idle::<io::Error, _>(std::future::pending(), Progress::default(), limit);
        let started = Instant::now();
        assert_eq!(
            silent.await.expect_err("silent relay must end").kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(started.elapsed(), limit);

        let progress = Progress::default();
        let busy = progress.clone();
        let relay = async move {
            for _ in 0..4 {
                tokio::time::sleep(Duration::from_secs(299)).await;
                busy.add(1);
            }
            Ok::<(), io::Error>(())
        };
        until_idle(relay, progress, limit)
            .await
            .expect("busy relay retained");

        let progress = Progress::default();
        progress.spliced();
        let started = Instant::now();
        until_idle::<io::Error, _>(std::future::pending(), progress, limit)
            .await
            .expect_err("even a spliced relay ends");
        assert_eq!(started.elapsed(), SPLICED_IDLE);
    }

    #[tokio::test(start_paused = true)]
    async fn unspliced_restores_the_regular_idle_limit() {
        let limit = Duration::from_secs(300);
        let progress = Progress::default();
        progress.spliced();
        progress.unspliced();
        let started = Instant::now();
        until_idle::<io::Error, _>(std::future::pending(), progress, limit)
            .await
            .expect_err("buffered relay ends at the idle limit");
        assert_eq!(started.elapsed(), limit);
    }

    #[tokio::test(start_paused = true)]
    async fn progress_resets_the_post_fin_idle_window() {
        let progress = Progress::default();
        let task_progress = progress.clone();
        let remaining = async move {
            tokio::time::sleep(Duration::from_secs(119)).await;
            task_progress.add(1);
            tokio::time::sleep(Duration::from_secs(119)).await;
            Ok::<(), io::Error>(())
        };
        join(async { Ok::<(), io::Error>(()) }, remaining, progress)
            .await
            .expect("active half retained");
    }
    struct Largest(usize);

    impl tokio::io::AsyncWrite for Largest {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0 = self.0.max(data.len());
            Poll::Ready(Ok(data.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn relay_copy_moves_large_chunks() {
        let data = vec![7_u8; 4 * COPY_BUFFER];
        let mut source = data.as_slice();
        let mut sink = Largest(0);
        assert_eq!(
            copy(&mut source, &mut sink).await.unwrap(),
            data.len() as u64
        );
        assert_eq!(sink.0, COPY_BUFFER);
    }

    // A TLS writer may accept bytes and hold them until flushed.
    #[tokio::test]
    async fn relay_copy_flushes_before_waiting_for_more() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut client, mut source) = tokio::io::duplex(1024);
        let (sink, mut peer) = tokio::io::duplex(1024);
        let relay = tokio::spawn(async move {
            let mut sink = tokio::io::BufWriter::new(sink);
            copy(&mut source, &mut sink).await
        });
        client.write_all(b"hello").await.unwrap();
        let mut got = [0; 5];
        tokio::time::timeout(Duration::from_secs(1), peer.read_exact(&mut got))
            .await
            .expect("bytes held back while the source is idle")
            .unwrap();
        assert_eq!(&got, b"hello");
        relay.abort();
    }

    #[tokio::test]
    async fn the_second_fin_completes_without_waiting() {
        join::<io::Error, _, _>(async { Ok(()) }, async { Ok(()) }, Progress::default())
            .await
            .expect("both halves completed");
    }
}
