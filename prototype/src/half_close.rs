use std::cell::RefCell;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;

pub const IDLE_AFTER_FIN: Duration = Duration::from_secs(120);
/// Xray's idle limit for a connection it has handed to `splice`.
const SPLICED_IDLE: Duration = Duration::from_secs(24 * 3600);

#[derive(Clone, Default)]
pub struct Progress(Arc<Shared>);

struct Shared {
    activity: crate::udp::Activity,
    spliced: AtomicBool,
}

impl Default for Shared {
    fn default() -> Self {
        Self {
            activity: crate::udp::Activity::new(),
            spliced: AtomicBool::new(false),
        }
    }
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
            self.0.activity.touch();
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
    fn last_progress(&self) -> Instant {
        self.0.activity.deadline(Duration::ZERO)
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
const COPY_POOL_LIMIT: usize = 3;
const LARGE_COPY_POOL_LIMIT: usize = 2;
const LARGE_COPY_MAX: usize = 64 * 1024;
const SCRATCH_BUF_MAX_CAP: usize = 96 * 1024;
/// Size of a buffer from [`take_buffer`].
pub const RELAY_BUFFER_LEN: usize = 64 * 1024;

thread_local! {
    static COPY_BUF_POOL: RefCell<Vec<BytesMut>> = const { RefCell::new(Vec::new()) };
    static LARGE_COPY_BUF_POOL: RefCell<Vec<BytesMut>> = const { RefCell::new(Vec::new()) };
    /// Initialised buffers of [`RELAY_BUFFER_LEN`], kept so as not to zero them per read.
    static PLAIN_BUF_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
    /// Empty scratch buffers with capacity `RELAY_BUFFER_LEN..=SCRATCH_BUF_MAX_CAP`,
    /// reused without zero-filling on idle pauses.
    static SCRATCH_BUF_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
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

/// A [`RELAY_BUFFER_LEN`]-byte buffer for a caller that reads into a plain
/// slice; return it with [`give_buffer`] whenever it would sit idle.
pub fn take_buffer() -> Vec<u8> {
    PLAIN_BUF_POOL
        .with(|pool| pool.borrow_mut().pop())
        .unwrap_or_else(|| vec![0; RELAY_BUFFER_LEN])
}

/// Returns a buffer from [`take_buffer`] to its pool.
pub fn give_buffer(buffer: Vec<u8>) {
    if buffer.len() == RELAY_BUFFER_LEN {
        let _ = PLAIN_BUF_POOL.try_with(|pool| {
            let mut pool = pool.borrow_mut();
            if pool.len() < LARGE_COPY_POOL_LIMIT {
                pool.push(buffer);
            }
        });
    }
}

/// An empty scratch buffer with at least [`RELAY_BUFFER_LEN`] capacity for a
/// caller that appends encoded bytes; return it with [`give_scratch_buf`]
/// whenever it would sit idle.
pub fn take_scratch_buf() -> Vec<u8> {
    SCRATCH_BUF_POOL
        .with(|pool| pool.borrow_mut().pop())
        .map(|mut buf| {
            buf.clear();
            buf
        })
        .unwrap_or_else(|| Vec::with_capacity(RELAY_BUFFER_LEN))
}

/// Returns a scratch buffer from [`take_scratch_buf`] to its pool without zeroing it.
pub fn give_scratch_buf(mut buffer: Vec<u8>) {
    let cap = buffer.capacity();
    if (RELAY_BUFFER_LEN..=SCRATCH_BUF_MAX_CAP).contains(&cap) {
        buffer.clear();
        let _ = SCRATCH_BUF_POOL.try_with(|pool| {
            let mut pool = pool.borrow_mut();
            if pool.len() < LARGE_COPY_POOL_LIMIT {
                pool.push(buffer);
            }
        });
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
    copy_with_capacity_progress(reader, writer, capacity, None).await
}

pub async fn copy_progress<R, W>(
    reader: &mut R,
    writer: &mut W,
    progress: Progress,
) -> io::Result<u64>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    copy_with_capacity_progress(reader, writer, COPY_BUFFER, Some(progress)).await
}

pub async fn copy_with_capacity_progress<R, W>(
    reader: &mut R,
    writer: &mut W,
    capacity: usize,
    progress: Option<Progress>,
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
        progress,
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
    progress: Option<Progress>,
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
        let mut burst: usize = 0;
        let result = 'outer: loop {
            if let Some(buf) = this.buf.as_mut() {
                while this.pos < buf.len() {
                    match Pin::new(&mut *this.writer).poll_write(cx, &buf[this.pos..]) {
                        Poll::Ready(Ok(0)) => {
                            break 'outer Poll::Ready(Err(io::Error::from(
                                io::ErrorKind::WriteZero,
                            )));
                        }
                        Poll::Ready(Ok(n)) => {
                            this.pos += n;
                            this.total += n as u64;
                            this.need_flush = true;
                        }
                        Poll::Ready(Err(err)) => break 'outer Poll::Ready(Err(err)),
                        Poll::Pending => break 'outer Poll::Pending,
                    }
                }
                buf.clear();
                this.pos = 0;
            }
            if this.read_done {
                if this.need_flush {
                    match Pin::new(&mut *this.writer).poll_flush(cx) {
                        Poll::Ready(Ok(())) => this.need_flush = false,
                        Poll::Ready(Err(err)) => break 'outer Poll::Ready(Err(err)),
                        Poll::Pending => break 'outer Poll::Pending,
                    }
                }
                release_copy_buf(&mut this.buf);
                break 'outer Poll::Ready(Ok(this.total));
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
                        burst = burst.saturating_add(filled);
                    }
                }
                Poll::Ready(Err(err)) => {
                    release_copy_buf(&mut this.buf);
                    break 'outer Poll::Ready(Err(err));
                }
                Poll::Pending => {
                    // Release idle copy buffer back to the thread-local pool whenever no data is waiting.
                    release_copy_buf(&mut this.buf);
                    this.pos = 0;
                    if this.need_flush {
                        match Pin::new(&mut *this.writer).poll_flush(cx) {
                            Poll::Ready(Ok(())) => this.need_flush = false,
                            Poll::Ready(Err(err)) => break 'outer Poll::Ready(Err(err)),
                            Poll::Pending => break 'outer Poll::Pending,
                        }
                    }
                    break 'outer Poll::Pending;
                }
            }
        };
        if burst != 0
            && let Some(progress) = &this.progress
        {
            progress.add(burst);
        }
        result
    }
}

pub fn join<E, U, D>(uplink: U, downlink: D, progress: Progress) -> JoinWithTimeouts<U, D>
where
    E: From<io::Error>,
    U: Future<Output = Result<(), E>>,
    D: Future<Output = Result<(), E>>,
{
    join_with_timeouts(uplink, downlink, progress, IDLE_AFTER_FIN, IDLE_AFTER_FIN)
}

/// Runs both halves of a relay; once one finishes, the other may go on only
/// while it keeps making progress within its timeout.
///
/// A plain future rather than an `async fn`: an `async fn` keeps a second copy of
/// each half once it pins them (rust#62958), and these halves hold whole relays.
pub fn join_with_timeouts<E, U, D>(
    uplink: U,
    downlink: D,
    progress: Progress,
    downlink_only_timeout: Duration,
    uplink_only_timeout: Duration,
) -> JoinWithTimeouts<U, D>
where
    E: From<io::Error>,
    U: Future<Output = Result<(), E>>,
    D: Future<Output = Result<(), E>>,
{
    JoinWithTimeouts {
        uplink,
        downlink,
        timer: None,
        progress,
        downlink_only_timeout,
        uplink_only_timeout,
        state: JoinState::Both,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JoinState {
    Both,
    /// The uplink has finished; the downlink remains.
    Downlink,
    /// The downlink has finished; the uplink remains.
    Uplink,
}

pin_project_lite::pin_project! {
    pub struct JoinWithTimeouts<U, D> {
        #[pin]
        uplink: U,
        #[pin]
        downlink: D,
        #[pin]
        timer: Option<tokio::time::Sleep>,
        progress: Progress,
        downlink_only_timeout: Duration,
        uplink_only_timeout: Duration,
        state: JoinState,
    }
}

impl<E, U, D> Future for JoinWithTimeouts<U, D>
where
    E: From<io::Error>,
    U: Future<Output = Result<(), E>>,
    D: Future<Output = Result<(), E>>,
{
    type Output = Result<(), E>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();
        if *this.state == JoinState::Both {
            let limit = if let Poll::Ready(result) = this.uplink.as_mut().poll(cx) {
                result?;
                *this.state = JoinState::Downlink;
                *this.downlink_only_timeout
            } else if let Poll::Ready(result) = this.downlink.as_mut().poll(cx) {
                result?;
                *this.state = JoinState::Uplink;
                *this.uplink_only_timeout
            } else {
                return Poll::Pending;
            };
            // Pre-FIN traffic must not shorten the remaining half's first window.
            this.timer.as_mut().set(Some(tokio::time::sleep(limit)));
        }
        let (remaining, limit) = match *this.state {
            JoinState::Downlink => (this.downlink.poll(cx), *this.downlink_only_timeout),
            _ => (this.uplink.poll(cx), *this.uplink_only_timeout),
        };
        if let Poll::Ready(result) = remaining {
            return Poll::Ready(result);
        }
        let mut timer = this.timer.as_pin_mut().expect("armed once a half finished");
        while timer.as_mut().poll(cx).is_ready() {
            let deadline = this.progress.last_progress() + limit;
            if deadline <= Instant::now() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "remaining TCP direction was idle for {} seconds after FIN",
                        limit.as_secs()
                    ),
                )
                .into()));
            }
            timer.as_mut().reset(deadline);
        }
        Poll::Pending
    }
}

/// Ends `relay` once `progress` has not moved for `idle_limit` (Xray's `connIdle`),
/// so that a peer which vanished without closing cannot hold its session open.
///
/// A plain future for the same reason as [`join_with_timeouts`].
pub fn until_idle<E, F>(relay: F, progress: Progress, idle_limit: Duration) -> UntilIdle<F>
where
    E: From<io::Error>,
    F: Future<Output = Result<(), E>>,
{
    UntilIdle {
        relay,
        timer: None,
        progress,
        idle_limit,
        started: None,
    }
}

pin_project_lite::pin_project! {
    pub struct UntilIdle<F> {
        #[pin]
        relay: F,
        #[pin]
        timer: Option<tokio::time::Sleep>,
        progress: Progress,
        idle_limit: Duration,
        started: Option<Instant>,
    }
}

impl<E, F> Future for UntilIdle<F>
where
    E: From<io::Error>,
    F: Future<Output = Result<(), E>>,
{
    type Output = Result<(), E>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();
        if let Poll::Ready(result) = this.relay.poll(cx) {
            return Poll::Ready(result);
        }
        let limit = *this.idle_limit;
        if this.timer.is_none() {
            // Progress may already have tracked reads during sniffing.
            let start = Instant::now();
            *this.started = Some(start);
            this.timer
                .as_mut()
                .set(Some(tokio::time::sleep_until(start + limit)));
        }
        let mut timer = this.timer.as_pin_mut().expect("armed above");
        while timer.as_mut().poll(cx).is_ready() {
            let start = this.started.expect("armed above");
            let last = start.max(this.progress.last_progress());
            let now = Instant::now();
            let quiet = now.duration_since(last);
            let deadline = if quiet < limit {
                last + limit
            } else if quiet < SPLICED_IDLE && this.progress.0.spliced.load(Ordering::Relaxed) {
                // Keep checking for splice fallback without overshooting the long limit.
                let end = last + SPLICED_IDLE;
                if limit.is_zero() {
                    end
                } else {
                    end.min(now + limit)
                }
            } else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("TCP relay was idle for {} seconds", quiet.as_secs()),
                )
                .into()));
            };
            timer.as_mut().reset(deadline);
        }
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::oneshot;

    async fn one_byte_then_idle(progress: &Progress, delay: Duration) -> io::Result<()> {
        tokio::time::sleep(delay).await;
        progress.add(1);
        std::future::pending().await
    }

    #[tokio::test(start_paused = true)]
    async fn relay_idle_runs_from_the_last_byte_not_the_timer_tick() {
        let limit = Duration::from_secs(301);
        let delay = Duration::from_secs(1);
        for (spliced, idle) in [(false, limit), (true, SPLICED_IDLE)] {
            let progress = Progress::default();
            if spliced {
                progress.spliced();
            }
            let started = Instant::now();
            let relay = one_byte_then_idle(&progress, delay);
            let error = until_idle(relay, progress.clone(), limit)
                .await
                .expect_err("idle relay must time out");
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert_eq!(started.elapsed(), delay + idle);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn post_fin_idle_runs_from_the_later_of_fin_and_the_last_byte() {
        let fin = Duration::from_secs(20);
        let limit = Duration::from_secs(10);
        for delay in [Duration::from_secs(1), Duration::from_secs(21)] {
            let progress = Progress::default();
            let up = async {
                tokio::time::sleep(fin).await;
                Ok(())
            };
            let down = one_byte_then_idle(&progress, delay);
            let started = Instant::now();
            let error = join_with_timeouts(up, down, progress.clone(), limit, IDLE_AFTER_FIN)
                .await
                .expect_err("idle downlink must time out");
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert_eq!(started.elapsed(), fin.max(delay) + limit);
        }
    }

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
        progress.add(1);
        tokio::time::advance(limit).await; // Sniffing predates the relay's idle window.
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

    #[tokio::test(start_paused = true)]
    async fn a_remaining_uplink_gets_its_own_timeout() {
        let progress = Progress::default();
        let started = Instant::now();
        let error = join_with_timeouts::<io::Error, _, _>(
            std::future::pending(),
            async { Ok(()) },
            progress,
            Duration::from_secs(100),
            Duration::from_secs(7),
        )
        .await
        .expect_err("silent uplink must time out");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(started.elapsed(), Duration::from_secs(7));
    }

    #[tokio::test]
    async fn a_failed_half_ends_the_join_at_once() {
        let result = join::<io::Error, _, _>(
            async { Err(io::Error::other("boom")) },
            std::future::pending(),
            Progress::default(),
        )
        .await;
        assert_eq!(result.unwrap_err().to_string(), "boom");
    }

    /// Each half is stored once, not once as an argument and again pinned.
    #[test]
    fn joined_halves_are_not_stored_twice() {
        async fn half(byte: u8) -> io::Result<()> {
            let buffer = [byte; 4096];
            tokio::task::yield_now().await;
            std::hint::black_box(&buffer);
            Ok(())
        }
        let (up, down) = (half(1), half(2));
        let halves = std::mem::size_of_val(&up) + std::mem::size_of_val(&down);
        let joined = join(up, down, Progress::default());
        assert!(std::mem::size_of_val(&joined) < halves + 1024);
        let idle = until_idle(joined, Progress::default(), IDLE_AFTER_FIN);
        assert!(std::mem::size_of_val(&idle) < halves + 2048);
    }

    #[tokio::test]
    async fn the_second_fin_completes_without_waiting() {
        join::<io::Error, _, _>(async { Ok(()) }, async { Ok(()) }, Progress::default())
            .await
            .expect("both halves completed");
    }

    #[test]
    fn scratch_buf_pool_reuses_empty_capacity_without_zeroing() {
        let mut buf = take_scratch_buf();
        assert_eq!(buf.len(), 0);
        assert!(buf.capacity() >= RELAY_BUFFER_LEN);
        buf.extend_from_slice(b"hello");
        let ptr = buf.as_ptr() as usize;
        give_scratch_buf(buf);
        let reused = take_scratch_buf();
        assert_eq!(reused.len(), 0);
        assert_eq!(reused.as_ptr() as usize, ptr);
        give_scratch_buf(reused);
    }
}
