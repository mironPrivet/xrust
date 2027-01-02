#[cfg(any(target_os = "linux", target_os = "android"))]
mod imp {
    use std::cell::RefCell;
    use std::io::{self, ErrorKind};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    use std::sync::{Arc, Mutex, OnceLock};

    use tokio::io::{AsyncWriteExt, Interest};
    use tokio::net::TcpStream;

    const LOCAL_PIPE_LIMIT: usize = 4;
    const LOCAL_BIG_PIPE_LIMIT: usize = 2;
    const POOL_SHARDS: usize = 8;
    const GLOBAL_PIPE_CAP: usize = 512;
    /// Go's maxSpliceSize: the most one splice asks for, and the capacity of a busy pipe.
    const CHUNK: usize = 1 << 20;
    /// Capacity of every other pipe; the kernel's per-user quota holds about a thousand.
    const SMALL: usize = 64 * 1024;
    /// A pipe that has carried this much is worth a large buffer.
    const GROW_AFTER: usize = 4 << 20;
    /// Large pipes at once: half of the default quota of an unprivileged user.
    const BIG_PIPES: usize = 32;
    static BIG: AtomicUsize = AtomicUsize::new(0);
    static SHARD_POOLS: [Mutex<Vec<Pipe>>; POOL_SHARDS] = [
        Mutex::new(Vec::new()),
        Mutex::new(Vec::new()),
        Mutex::new(Vec::new()),
        Mutex::new(Vec::new()),
        Mutex::new(Vec::new()),
        Mutex::new(Vec::new()),
        Mutex::new(Vec::new()),
        Mutex::new(Vec::new()),
    ];
    static NEXT_THREAD_SHARD: AtomicUsize = AtomicUsize::new(0);
    static OPEN: AtomicUsize = AtomicUsize::new(0);

    thread_local! {
        static LOCAL_PIPES: RefCell<Vec<Pipe>> = const { RefCell::new(Vec::new()) };
        static LOCAL_BIG_PIPES: RefCell<Vec<Pipe>> = const { RefCell::new(Vec::new()) };
        static THREAD_SHARD: usize = NEXT_THREAD_SHARD.fetch_add(1, Relaxed) & (POOL_SHARDS - 1);
    }

    fn default_pipe_is_small() -> bool {
        static IS_4K_PAGE: OnceLock<bool> = OnceLock::new();
        *IS_4K_PAGE.get_or_init(|| {
            // Linux default pipe capacity is 16 * PAGE_SIZE; on 4 KiB-page kernels that is already SMALL (64 KiB).
            unsafe { libc::sysconf(libc::_SC_PAGESIZE) == 4096 }
        })
    }

    fn global_shard_limit() -> usize {
        let total = (max_open_pipes() / 4).min(GLOBAL_PIPE_CAP);
        total.div_ceil(POOL_SHARDS)
    }

    fn pipe_budget(soft_fd_limit: usize) -> usize {
        // Each pipe uses two descriptors; reserve at least 64 and at least 75%
        // of the process limit for sockets, listeners, logs and other files.
        (soft_fd_limit / 8)
            .min(soft_fd_limit.saturating_sub(64) / 2)
            .min(4096)
    }

    fn max_open_pipes() -> usize {
        static LIMIT: OnceLock<usize> = OnceLock::new();
        *LIMIT.get_or_init(|| {
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } == 0 {
                pipe_budget(usize::try_from(limit.rlim_cur).unwrap_or(usize::MAX))
            } else {
                0
            }
        })
    }

    struct PipeSlot<'a>(&'a AtomicUsize);

    impl<'a> PipeSlot<'a> {
        fn acquire(open: &'a AtomicUsize, limit: usize) -> io::Result<Self> {
            let mut count = open.load(Relaxed);
            loop {
                if count >= limit {
                    return Err(ErrorKind::WouldBlock.into());
                }
                match open.compare_exchange_weak(count, count + 1, Relaxed, Relaxed) {
                    Ok(_) => return Ok(Self(open)),
                    Err(current) => count = current,
                }
            }
        }
    }

    impl Drop for PipeSlot<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Relaxed);
        }
    }

    pub fn enabled() -> bool {
        static ENABLED: OnceLock<bool> = OnceLock::new();
        *ENABLED.get_or_init(|| requested(std::env::var_os("XRUST_SPLICE").as_deref()))
    }

    /// Xray splices on Linux by default; XRUST_SPLICE=0 switches it off.
    fn requested(value: Option<&std::ffi::OsStr>) -> bool {
        value.is_none_or(|value| value != "0")
    }

    struct Pipe {
        read: OwnedFd,
        write: OwnedFd,
        // Fields drop in declaration order: release the slot after both FDs close.
        _slot: PipeSlot<'static>,
        big: Option<PipeSlot<'static>>,
    }

    impl Pipe {
        /// False when the kernel refuses; the pipe keeps its capacity then.
        fn resize(&self, size: usize) -> bool {
            let fd = self.write.as_raw_fd();
            unsafe { libc::fcntl(fd, libc::F_SETPIPE_SZ, size as libc::c_int) >= 0 }
        }

        fn grow(&mut self) {
            if self.big.is_none()
                && let Ok(slot) = PipeSlot::acquire(&BIG, BIG_PIPES)
                && self.resize(CHUNK)
            {
                self.big = Some(slot);
            }
        }

        /// Gives a large buffer back; false when it could not be released.
        fn shrink(&mut self) -> bool {
            if self.big.is_some() && self.resize(SMALL) {
                self.big = None;
            }
            self.big.is_none()
        }
    }

    struct Lease {
        pipe: Option<Pipe>,
        pending: usize,
    }

    impl Lease {
        fn acquire(prefer_big: bool) -> io::Result<Self> {
            let local_big = if prefer_big {
                LOCAL_BIG_PIPES
                    .try_with(|pool| pool.borrow_mut().pop())
                    .ok()
                    .flatten()
            } else {
                None
            };
            let reused = local_big
                .or_else(|| {
                    LOCAL_PIPES
                        .try_with(|pool| pool.borrow_mut().pop())
                        .ok()
                        .flatten()
                })
                .or_else(|| {
                    let shard = THREAD_SHARD.try_with(|&s| s).unwrap_or(0);
                    SHARD_POOLS[shard].lock().unwrap().pop()
                });
            let mut pipe = match reused {
                Some(pipe) => pipe,
                None => {
                    let slot = PipeSlot::acquire(&OPEN, max_open_pipes())?;
                    let mut fds = [0; 2];
                    // pipe2 initializes two owned descriptors on success.
                    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) }
                        == -1
                    {
                        return Err(io::Error::last_os_error());
                    }
                    // Skip redundant F_SETPIPE_SZ on 4 KiB-page Linux kernels where default pipe size is already 64 KiB.
                    if !default_pipe_is_small() {
                        unsafe { libc::fcntl(fds[1], libc::F_SETPIPE_SZ, SMALL as libc::c_int) };
                    }
                    unsafe {
                        Pipe {
                            read: OwnedFd::from_raw_fd(fds[0]),
                            write: OwnedFd::from_raw_fd(fds[1]),
                            _slot: slot,
                            big: None,
                        }
                    }
                }
            };
            if prefer_big && pipe.big.is_none() {
                pipe.grow();
            }
            Ok(Self {
                pipe: Some(pipe),
                pending: 0,
            })
        }

        fn grow(&mut self) {
            if let Some(pipe) = self.pipe.as_mut() {
                pipe.grow();
            }
        }

        fn shrink(&mut self) {
            if let Some(pipe) = self.pipe.as_mut() {
                pipe.shrink();
            }
        }

        fn pipe(&self) -> &Pipe {
            self.pipe.as_ref().expect("active splice pipe")
        }

        fn drain(&mut self) -> io::Result<Vec<u8>> {
            let mut bytes = vec![0; self.pending];
            let fd = self.pipe().read.as_raw_fd();
            let mut offset = 0;
            while offset < bytes.len() {
                let buffer = &mut bytes[offset..];
                // The lease owns the descriptor and exclusively tracks buffered bytes.
                let size =
                    retry(|| unsafe { libc::read(fd, buffer.as_mut_ptr().cast(), buffer.len()) })?;
                if size == 0 {
                    return Err(ErrorKind::UnexpectedEof.into());
                }
                offset += size;
                self.pending -= size;
            }
            Ok(bytes)
        }
    }

    impl Drop for Lease {
        fn drop(&mut self) {
            // Cancellation can leave payload in the pipe. Close that pipe to keep
            // data from different connections isolated.
            if self.pending != 0 {
                return;
            }
            let Some(mut pipe) = self.pipe.take() else {
                return;
            };
            if pipe.big.is_some() && BIG.load(Relaxed) < BIG_PIPES {
                let returned = LOCAL_BIG_PIPES.try_with(|pool| {
                    let mut pool = pool.borrow_mut();
                    if pool.len() < LOCAL_BIG_PIPE_LIMIT {
                        pool.push(pipe);
                        None
                    } else {
                        Some(pipe)
                    }
                });
                match returned {
                    Ok(None) => return,
                    Ok(Some(p)) => pipe = p,
                    Err(_) => return,
                }
            }
            if !pipe.shrink() {
                return;
            }
            let returned = LOCAL_PIPES.try_with(|pool| {
                let mut pool = pool.borrow_mut();
                if pool.len() < LOCAL_PIPE_LIMIT {
                    pool.push(pipe);
                    None
                } else {
                    Some(pipe)
                }
            });
            if let Ok(Some(pipe)) = returned {
                let cap = global_shard_limit();
                if cap > 0 {
                    let shard = THREAD_SHARD.try_with(|&s| s).unwrap_or(0);
                    let mut pool = SHARD_POOLS[shard].lock().unwrap();
                    if pool.len() < cap {
                        pool.push(pipe);
                    }
                }
            }
        }
    }

    fn retry(mut call: impl FnMut() -> isize) -> io::Result<usize> {
        loop {
            let result = call();
            if result >= 0 {
                return Ok(result as usize);
            }
            let error = io::Error::last_os_error();
            if error.kind() != ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }

    fn move_bytes(input: RawFd, output: RawFd, size: usize) -> io::Result<usize> {
        // Both descriptors are owned by the caller throughout this syscall.
        retry(|| unsafe {
            libc::splice(
                input,
                std::ptr::null_mut(),
                output,
                std::ptr::null_mut(),
                size,
                libc::SPLICE_F_NONBLOCK,
            )
        })
    }

    fn unsupported(error: &io::Error) -> bool {
        matches!(
            error.raw_os_error(),
            Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP | libc::EPERM)
        )
    }

    pub enum Transfer {
        Complete,
        Buffered(Vec<u8>),
    }

    pub async fn copy(
        input: &TcpStream,
        output: &TcpStream,
        written: impl FnMut(usize),
    ) -> io::Result<Transfer> {
        copy_shaped(input, output, None, written).await
    }

    pub async fn copy_shaped(
        input: &TcpStream,
        output: &TcpStream,
        shaper: Option<(&crate::state::Meter, bool)>,
        mut written: impl FnMut(usize),
    ) -> io::Result<Transfer> {
        let mut carried = 0usize;
        let mut want_big = false;
        let input_fd = input.as_raw_fd();
        let output_fd = output.as_raw_fd();
        loop {
            input.readable().await?;
            let initial_chunk = shaper
                .and_then(|(meter, uplink)| meter.shape_chunk_limit(uplink))
                .map_or(CHUNK, |limit| limit.min(CHUNK));
            if initial_chunk <= SMALL {
                carried = 0;
                want_big = false;
            }
            let mut lease = match Lease::acquire(want_big && initial_chunk > SMALL) {
                Ok(lease) => lease,
                Err(_) => return Ok(Transfer::Buffered(Vec::new())),
            };
            let pipe_in = lease.pipe().write.as_raw_fd();
            let pipe_out = lease.pipe().read.as_raw_fd();
            let mut burst = 0usize;
            loop {
                let chunk = shaper
                    .and_then(|(meter, uplink)| meter.shape_chunk_limit(uplink))
                    .map_or(CHUNK, |limit| limit.min(CHUNK));
                if chunk <= SMALL {
                    carried = 0;
                    want_big = false;
                    lease.shrink();
                }
                let n = input.try_io(Interest::READABLE, || move_bytes(input_fd, pipe_in, chunk));
                lease.pending = match n {
                    Ok(0) => {
                        if burst != 0 {
                            written(burst);
                        }
                        return Ok(Transfer::Complete);
                    }
                    Ok(size) => size,
                    Err(error) if error.kind() == ErrorKind::WouldBlock => {
                        if burst != 0 {
                            written(burst);
                        }
                        drop(lease);
                        break;
                    }
                    Err(error) if unsupported(&error) => {
                        if burst != 0 {
                            written(burst);
                        }
                        return Ok(Transfer::Buffered(Vec::new()));
                    }
                    Err(error) => {
                        if burst != 0 {
                            written(burst);
                        }
                        return Err(error);
                    }
                };
                let moved = lease.pending;
                while lease.pending != 0 {
                    let n = match output.try_io(Interest::WRITABLE, || {
                        move_bytes(pipe_out, output_fd, lease.pending)
                    }) {
                        Err(error) if error.kind() == ErrorKind::WouldBlock => {
                            if burst != 0 {
                                written(burst);
                                burst = 0;
                            }
                            output
                                .async_io(Interest::WRITABLE, || {
                                    move_bytes(pipe_out, output_fd, lease.pending)
                                })
                                .await
                        }
                        other => other,
                    };
                    let size = match n {
                        Ok(0) => {
                            if burst != 0 {
                                written(burst);
                            }
                            return Err(ErrorKind::WriteZero.into());
                        }
                        Ok(size) => size,
                        Err(error) if unsupported(&error) => {
                            if burst != 0 {
                                written(burst);
                            }
                            return Ok(Transfer::Buffered(lease.drain()?));
                        }
                        Err(error) => {
                            if burst != 0 {
                                written(burst);
                            }
                            return Err(error);
                        }
                    };
                    lease.pending -= size;
                    burst += size;
                    if chunk > SMALL {
                        carried = carried.saturating_add(size);
                        if carried >= GROW_AFTER {
                            carried = 0;
                            want_big = true;
                            lease.grow();
                        }
                    }
                }
                if burst >= CHUNK {
                    written(burst);
                    burst = 0;
                }
                if let Some((meter, uplink)) = shaper {
                    let wait = meter.reserve_shape(moved, uplink);
                    if !wait.is_zero() {
                        if burst != 0 {
                            written(burst);
                        }
                        drop(lease);
                        tokio::time::sleep(wait).await;
                        break;
                    }
                }
            }
        }
    }

    /// Registers a descriptor shared by both directions of a relay: the last
    /// one to take it gets that very descriptor, whoever comes first a new one.
    /// A flow that never splices so holds one spare descriptor per socket, and
    /// one that does ends up with the two it needs.
    pub fn register_shared(socket: Arc<std::net::TcpStream>) -> io::Result<TcpStream> {
        match Arc::try_unwrap(socket) {
            Ok(socket) => TcpStream::from_std(socket),
            Err(shared) => TcpStream::from_std(shared.try_clone()?),
        }
    }

    /// A second descriptor for `socket`, not yet registered with the reactor:
    /// a flow that never splices then pays one `dup` and one `close`, not the
    /// registration (two `epoll_ctl` and its bookkeeping). The descriptor shares
    /// the socket's non-blocking mode, as `TcpStream::from_std` requires.
    pub fn dup_socket(socket: &TcpStream) -> io::Result<std::net::TcpStream> {
        use std::os::fd::AsFd;
        Ok(std::net::TcpStream::from(
            socket.as_fd().try_clone_to_owned()?,
        ))
    }

    pub async fn copy_tcp(
        a: &mut TcpStream,
        b: &mut TcpStream,
        idle: std::time::Duration,
    ) -> io::Result<()> {
        copy_tcp_with_half_close(a, b, idle, crate::half_close::IDLE_AFTER_FIN).await
    }

    pub async fn copy_tcp_with_half_close(
        a: &mut TcpStream,
        b: &mut TcpStream,
        idle: std::time::Duration,
        half_close_timeout: std::time::Duration,
    ) -> io::Result<()> {
        if crate::io_uring_copy::enabled() {
            let _ = Box::pin(crate::io_uring_copy::copy_tcp_with_half_close(
                a,
                b,
                idle,
                half_close_timeout,
            ))
            .await?;
            return Ok(());
        }
        copy_tcp_splice_only(a, b, idle, half_close_timeout).await
    }

    pub async fn copy_tcp_splice_only(
        a: &mut TcpStream,
        b: &mut TcpStream,
        idle: std::time::Duration,
        half_close_timeout: std::time::Duration,
    ) -> io::Result<()> {
        use tokio::net::tcp::{ReadHalf, WriteHalf};
        let progress = crate::half_close::Progress::default();
        async fn relay(
            mut read: ReadHalf<'_>,
            mut write: WriteHalf<'_>,
            progress: crate::half_close::Progress,
        ) -> io::Result<()> {
            if let Transfer::Buffered(tail) =
                copy(read.as_ref(), write.as_ref(), |n| progress.add(n)).await?
            {
                write.write_all(&tail).await?;
                crate::half_close::copy_progress(&mut read, &mut write, progress).await?;
            }
            write.shutdown().await
        }
        let (a_read, a_write) = a.split();
        let (b_read, b_write) = b.split();
        let up = relay(a_read, b_write, progress.clone());
        let down = relay(b_read, a_write, progress.clone());
        crate::half_close::until_idle(
            crate::half_close::join_with_timeouts(
                up,
                down,
                progress.clone(),
                half_close_timeout,
                half_close_timeout,
            ),
            progress,
            idle,
        )
        .await
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn splice_is_on_unless_switched_off() {
            assert!(requested(None));
            assert!(requested(Some("1".as_ref())));
            assert!(!requested(Some("0".as_ref())));
        }
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        // 1 MiB pipes (Go's) cost a tenth of the syscalls, but the kernel gives a user without
        // CAP_SYS_RESOURCE room for only 64 of them; pipes created past that hold 8 KiB.
        // So only a pipe that carries bulk data grows, and idle big pipes are cached in a small
        // thread-local pool before shrinking back to SMALL.
        #[test]
        fn only_a_busy_pipe_grows_to_the_go_size() -> io::Result<()> {
            LOCAL_BIG_PIPES.with(|pool| pool.borrow_mut().clear());
            let capacity = |lease: &Lease| unsafe {
                libc::fcntl(lease.pipe().write.as_raw_fd(), libc::F_GETPIPE_SZ)
            };
            let mut lease = Lease::acquire(false)?;
            assert_eq!(capacity(&lease), 64 * 1024);
            lease.grow();
            assert_eq!(capacity(&lease), 1 << 20);
            let big_fd = lease.pipe().write.as_raw_fd();
            drop(lease);
            // Re-acquiring with prefer_big reuses the parked 1 MiB pipe without shrinking.
            let mut reused = Lease::acquire(true)?;
            assert_eq!(reused.pipe().write.as_raw_fd(), big_fd);
            assert_eq!(capacity(&reused), 1 << 20);
            reused.shrink();
            assert_eq!(capacity(&reused), 64 * 1024);
            Ok(())
        }

        #[tokio::test]
        async fn idle_copy_shaped_releases_lease_and_reuses_pipe_across_flows() -> io::Result<()> {
            LOCAL_PIPES.with(|pool| pool.borrow_mut().clear());
            LOCAL_BIG_PIPES.with(|pool| pool.borrow_mut().clear());

            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let address = listener.local_addr()?;

            let (mut client1, (input1, _)) =
                tokio::try_join!(TcpStream::connect(address), listener.accept())?;
            let (mut output1, (mut origin1, _)) =
                tokio::try_join!(TcpStream::connect(address), listener.accept())?;
            let relay1 = tokio::spawn(async move {
                let mut total = 0usize;
                let res = copy_shaped(&input1, &output1, None, |n| total += n).await?;
                assert!(matches!(res, Transfer::Complete));
                output1.shutdown().await?;
                Ok::<_, io::Error>(total)
            });

            // While flow 1 is idle before receiving any data, it must not hold a pipe lease
            // (a spurious initial epoll readability wake-up may acquire and immediately return one).
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
            assert!(LOCAL_PIPES.with(|pool| pool.borrow().len()) <= 1);

            // Send one burst and verify flow 1 returns its lease to LOCAL_PIPES once idle again.
            client1.write_all(b"hello").await?;
            let mut buf = [0u8; 5];
            origin1.read_exact(&mut buf).await?;
            assert_eq!(&buf, b"hello");
            for _ in 0..8 {
                if LOCAL_PIPES.with(|pool| pool.borrow().len()) >= 1 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            assert_eq!(
                LOCAL_PIPES.with(|pool| pool.borrow().len()),
                1,
                "idle splice flow must release its pipe lease on WouldBlock"
            );
            let pipe_fd_after_flow1 =
                LOCAL_PIPES.with(|pool| pool.borrow().last().unwrap().write.as_raw_fd());

            // Flow 2 runs while flow 1 is still open and idle, reusing the released pipe.
            let (mut client2, (input2, _)) =
                tokio::try_join!(TcpStream::connect(address), listener.accept())?;
            let (mut output2, (mut origin2, _)) =
                tokio::try_join!(TcpStream::connect(address), listener.accept())?;
            let relay2 = tokio::spawn(async move {
                let mut total = 0usize;
                let res = copy_shaped(&input2, &output2, None, |n| total += n).await?;
                assert!(matches!(res, Transfer::Complete));
                output2.shutdown().await?;
                Ok::<_, io::Error>(total)
            });
            client2.write_all(b"world").await?;
            origin2.read_exact(&mut buf).await?;
            assert_eq!(&buf, b"world");
            for _ in 0..8 {
                if LOCAL_PIPES.with(|pool| pool.borrow().len()) >= 1 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            assert_eq!(LOCAL_PIPES.with(|pool| pool.borrow().len()), 1);
            assert_eq!(
                LOCAL_PIPES.with(|pool| pool.borrow().last().unwrap().write.as_raw_fd()),
                pipe_fd_after_flow1,
                "second flow should reuse the released pipe instead of allocating another"
            );

            // Flow 1 resumes cleanly after releasing its lease.
            client1.write_all(b"!").await?;
            let mut one = [0u8; 1];
            origin1.read_exact(&mut one).await?;
            assert_eq!(&one, b"!");

            client1.shutdown().await?;
            client2.shutdown().await?;
            assert_eq!(relay1.await.unwrap()?, 6);
            assert_eq!(relay2.await.unwrap()?, 5);
            Ok(())
        }

        /// One spare descriptor serves both directions: the first to splice
        /// gets a copy, the last that very descriptor, and both reach the socket.
        #[tokio::test]
        async fn a_shared_descriptor_is_registered_only_when_taken() -> io::Result<()> {
            use std::os::fd::AsRawFd;
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let address = listener.local_addr()?;
            let (mut peer, (socket, _)) =
                tokio::try_join!(TcpStream::connect(address), listener.accept())?;
            let spare = Arc::new(dup_socket(&socket)?);
            let spare_fd = spare.as_raw_fd();
            let (first, last) = (Arc::clone(&spare), spare);
            let first = register_shared(first)?;
            assert_ne!(first.as_raw_fd(), spare_fd, "still shared: a copy");
            let mut last = register_shared(last)?;
            assert_eq!(last.as_raw_fd(), spare_fd, "the last owner: no copy");
            last.write_all(b"via the spare").await?;
            let mut got = [0; 13];
            peer.read_exact(&mut got).await?;
            assert_eq!(&got, b"via the spare");
            peer.write_all(b"back").await?;
            let mut back = [0; 4];
            first.readable().await?;
            assert_eq!(first.try_read(&mut back)?, 4);
            assert_eq!(&back, b"back");
            Ok(())
        }

        #[test]
        fn pipe_budget_reserves_descriptors_and_returns_slots() {
            assert_eq!(pipe_budget(64), 0);
            assert_eq!(pipe_budget(128), 16);
            let open = AtomicUsize::new(0);
            let a = PipeSlot::acquire(&open, 2).unwrap();
            let _b = PipeSlot::acquire(&open, 2).unwrap();
            assert_eq!(
                PipeSlot::acquire(&open, 2).err().unwrap().kind(),
                ErrorKind::WouldBlock
            );
            drop(a);
            assert!(PipeSlot::acquire(&open, 2).is_ok());
        }

        #[tokio::test]
        async fn copies_and_counts_all_bytes_in_one_direction() -> io::Result<()> {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let address = listener.local_addr()?;
            let (client, input) = tokio::try_join!(TcpStream::connect(address), listener.accept())?;
            let (output, origin) =
                tokio::try_join!(TcpStream::connect(address), listener.accept())?;
            let (mut client, (input, _), mut output, (mut origin, _)) =
                (client, input, output, origin);
            let payload: Vec<_> = (0..1_048_576).map(|index| (index % 251) as u8).collect();
            let send = async {
                client.write_all(&payload).await?;
                client.shutdown().await
            };
            let receive = async {
                let mut received = Vec::new();
                origin.read_to_end(&mut received).await?;
                assert_eq!(received, payload);
                Ok(())
            };
            let relay = async {
                let mut total = 0;
                let result = copy(&input, &output, |size| total += size).await?;
                assert!(matches!(result, Transfer::Complete));
                assert_eq!(total, payload.len());
                output.shutdown().await
            };
            tokio::try_join!(send, receive, relay)?;
            Ok(())
        }

        #[tokio::test]
        async fn shaped_splice_enforces_rate_limit_and_shares_bucket() -> io::Result<()> {
            use std::collections::HashMap;
            use std::net::{IpAddr, Ipv4Addr};
            use std::sync::Arc;
            use std::time::Instant;

            use crate::shaper::SpeedLimit;
            use crate::state::{LevelPolicy, Meter, Traffic};

            let traffic = Arc::new(Traffic::default());
            let mut default_policy = LevelPolicy::default();
            // 8 Mbit/s = 1_000_000 B/s, 32 KiB burst
            default_policy.speed_limit = SpeedLimit {
                uplink_bps: 1_000_000,
                downlink_bps: 1_000_000,
                burst_bytes: 32 * 1024,
            };
            traffic
                .shaper
                .apply_policy(&default_policy, &HashMap::new());

            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let address = listener.local_addr()?;

            let streams = 4usize;
            let per_stream = 256 * 1024usize;
            let total_bytes = streams * per_stream;
            let start = Instant::now();

            let mut tasks = Vec::new();
            for _ in 0..streams {
                let traffic = Arc::clone(&traffic);
                let (mut client, (input, _)) =
                    tokio::try_join!(TcpStream::connect(address), listener.accept())?;
                let (mut output, (mut origin, _)) =
                    tokio::try_join!(TcpStream::connect(address), listener.accept())?;
                let meter = Meter::new(
                    traffic,
                    "in",
                    Some("out"),
                    "alice",
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                );

                tasks.push(tokio::spawn(async move {
                    let payload = vec![0x5a_u8; per_stream];
                    let send = async {
                        client.write_all(&payload).await?;
                        client.shutdown().await
                    };
                    let receive = async {
                        let mut got = 0usize;
                        let mut buf = vec![0u8; 32 * 1024];
                        loop {
                            let n = origin.read(&mut buf).await?;
                            if n == 0 {
                                break;
                            }
                            got += n;
                        }
                        assert_eq!(got, per_stream);
                        Ok::<_, io::Error>(())
                    };
                    let relay = async {
                        let mut counted = 0usize;
                        let res =
                            copy_shaped(&input, &output, Some((&meter, false)), |n| counted += n)
                                .await?;
                        assert!(matches!(res, Transfer::Complete));
                        assert_eq!(counted, per_stream);
                        output.shutdown().await
                    };
                    tokio::try_join!(send, receive, relay)?;
                    Ok::<_, io::Error>(())
                }));
            }

            for task in tasks {
                task.await.unwrap()?;
            }
            let elapsed = start.elapsed().as_secs_f64();
            let actual_bps = total_bytes as f64 / elapsed;
            // 1 MiB at 1 MB/s with 32 KiB burst -> ~1.016s; allow generous CI margin [0.75, 1.35] MB/s.
            assert!(
                (750_000.0..=1_350_000.0).contains(&actual_bps),
                "expected ~1_000_000 B/s across {streams} spliced streams, got {actual_bps:.0} B/s in {elapsed:.3}s"
            );
            Ok(())
        }

        #[tokio::test]
        async fn shaped_splice_applies_hot_reload_on_open_connection() -> io::Result<()> {
            use std::collections::HashMap;
            use std::net::{IpAddr, Ipv4Addr};
            use std::sync::Arc;
            use std::time::Instant;

            use crate::shaper::SpeedLimit;
            use crate::state::{LevelPolicy, Meter, Traffic};

            let traffic = Arc::new(Traffic::default());
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let address = listener.local_addr()?;
            let (mut client, (input, _)) =
                tokio::try_join!(TcpStream::connect(address), listener.accept())?;
            let (mut output, (mut origin, _)) =
                tokio::try_join!(TcpStream::connect(address), listener.accept())?;
            let meter = Meter::new(
                Arc::clone(&traffic),
                "in",
                Some("out"),
                "bob",
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            );

            let relay = tokio::spawn(async move {
                let res = copy_shaped(&input, &output, Some((&meter, true)), |_| {}).await?;
                assert!(matches!(res, Transfer::Complete));
                output.shutdown().await
            });

            // Phase 1: unlimited -> 256 KiB should fly through quickly.
            let chunk = vec![0x33_u8; 256 * 1024];
            let t0 = Instant::now();
            let mut rx = vec![0u8; chunk.len()];
            tokio::try_join!(client.write_all(&chunk), origin.read_exact(&mut rx))?;
            assert!(
                t0.elapsed().as_secs_f64() < 0.5,
                "unshaped splice took too long: {:?}",
                t0.elapsed()
            );

            // Phase 2: hot-reload enables 4 Mbit/s (500_000 B/s, 16 KiB burst) on the open connection.
            let mut limited = LevelPolicy::default();
            limited.speed_limit = SpeedLimit {
                uplink_bps: 500_000,
                downlink_bps: 500_000,
                burst_bytes: 16 * 1024,
            };
            traffic.shaper.apply_policy(&limited, &HashMap::new());

            let chunk2 = vec![0x44_u8; 512 * 1024];
            let mut rx2 = vec![0u8; chunk2.len()];
            let t1 = Instant::now();
            tokio::try_join!(client.write_all(&chunk2), origin.read_exact(&mut rx2))?;
            let d1 = t1.elapsed().as_secs_f64();
            assert!(
                d1 >= 0.70,
                "hot-reloaded limit did not throttle open splice connection: {d1:.3}s for 512 KiB at 500 KB/s"
            );

            // Phase 3: hot-reload removes limit -> 512 KiB should complete quickly again.
            traffic
                .shaper
                .apply_policy(&LevelPolicy::default(), &HashMap::new());
            let t2 = Instant::now();
            tokio::try_join!(client.write_all(&chunk2), origin.read_exact(&mut rx2))?;
            let d2 = t2.elapsed().as_secs_f64();
            assert!(
                d2 < 0.5,
                "removing limit via hot-reload did not unthrottle open splice connection: {d2:.3}s"
            );

            client.shutdown().await?;
            relay.await.unwrap()?;
            Ok(())
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use imp::{
    Transfer, copy_shaped, copy_tcp, copy_tcp_splice_only, copy_tcp_with_half_close, dup_socket,
    enabled, register_shared,
};

#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod imp {
    use std::io;

    use tokio::net::TcpStream;

    pub fn enabled() -> bool {
        false
    }

    pub enum Transfer {
        Complete,
        Buffered(Vec<u8>),
    }

    pub async fn copy(
        _input: &TcpStream,
        _output: &TcpStream,
        _written: impl FnMut(usize),
    ) -> io::Result<Transfer> {
        Ok(Transfer::Buffered(Vec::new()))
    }

    pub async fn copy_shaped(
        _input: &TcpStream,
        _output: &TcpStream,
        _shaper: Option<(&crate::state::Meter, bool)>,
        _written: impl FnMut(usize),
    ) -> io::Result<Transfer> {
        Ok(Transfer::Buffered(Vec::new()))
    }

    pub fn register_shared(socket: std::sync::Arc<std::net::TcpStream>) -> io::Result<TcpStream> {
        TcpStream::from_std(socket.try_clone()?)
    }

    pub fn dup_socket(_socket: &TcpStream) -> io::Result<std::net::TcpStream> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "splice socket clone requires Linux or Android",
        ))
    }

    pub async fn copy_tcp(
        a: &mut TcpStream,
        b: &mut TcpStream,
        idle: std::time::Duration,
    ) -> io::Result<()> {
        copy_tcp_with_half_close(a, b, idle, crate::half_close::IDLE_AFTER_FIN).await
    }

    pub async fn copy_tcp_with_half_close(
        a: &mut TcpStream,
        b: &mut TcpStream,
        idle: std::time::Duration,
        half_close_timeout: std::time::Duration,
    ) -> io::Result<()> {
        if crate::io_uring_copy::enabled() {
            let _ = Box::pin(crate::io_uring_copy::copy_tcp_with_half_close(
                a,
                b,
                idle,
                half_close_timeout,
            ))
            .await?;
            return Ok(());
        }
        copy_tcp_splice_only(a, b, idle, half_close_timeout).await
    }

    pub async fn copy_tcp_splice_only(
        a: &mut TcpStream,
        b: &mut TcpStream,
        idle: std::time::Duration,
        half_close_timeout: std::time::Duration,
    ) -> io::Result<()> {
        use tokio::io::AsyncWriteExt;
        let (mut a_read, mut a_write) = a.split();
        let (mut b_read, mut b_write) = b.split();
        let progress = crate::half_close::Progress::default();
        let up_progress = progress.clone();
        let up = async {
            crate::half_close::copy_progress(&mut a_read, &mut b_write, up_progress).await?;
            let _ = b_write.shutdown().await;
            Ok::<_, io::Error>(())
        };
        let down_progress = progress.clone();
        let down = async {
            crate::half_close::copy_progress(&mut b_read, &mut a_write, down_progress).await?;
            let _ = a_write.shutdown().await;
            Ok::<_, io::Error>(())
        };
        crate::half_close::until_idle(
            crate::half_close::join_with_timeouts(
                up,
                down,
                progress.clone(),
                half_close_timeout,
                half_close_timeout,
            ),
            progress,
            idle,
        )
        .await
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub use imp::{
    Transfer, copy_shaped, copy_tcp, copy_tcp_splice_only, copy_tcp_with_half_close, dup_socket,
    enabled, register_shared,
};
