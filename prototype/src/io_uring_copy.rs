//! Experimental Linux `io_uring` zero-copy / registered-buffer TCP relay.
//!
//! Disabled by default (`XRUST_IO_URING=1` to opt in). Complements `crate::splice`
//! with a raw `libc::syscall(SYS_io_uring_*)` implementation on Linux (zero extra
//! crate dependencies) and automatic runtime fallback to `splice(2)` or
//! `tokio::io::copy` when the kernel does not support `io_uring` or refuses it
//! (e.g. `ENOSYS`, `EPERM` under seccomp/containers, or non-Linux targets).

use std::fmt;
use std::io;
use std::sync::OnceLock;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// Minimum supported SQ/CQ ring entries.
pub const MIN_RING_ENTRIES: u32 = 2;
/// Maximum supported SQ/CQ ring entries.
pub const MAX_RING_ENTRIES: u32 = 4096;
/// Default SQ/CQ ring entries.
pub const DEFAULT_RING_ENTRIES: u32 = 64;
/// Minimum per-buffer size (4 KiB).
pub const MIN_BUF_SIZE: usize = 4 * 1024;
/// Maximum per-buffer size (1 MiB).
pub const MAX_BUF_SIZE: usize = 1024 * 1024;
/// Default per-buffer size (64 KiB).
pub const DEFAULT_BUF_SIZE: usize = 64 * 1024;
/// Maximum number of fixed registered buffers per ring.
pub const MAX_REGISTERED_BUFFERS: usize = 64;
/// Default number of fixed registered buffers per ring.
pub const DEFAULT_REGISTERED_BUFFERS: usize = 1;

fn default_true() -> bool {
    true
}

/// Configuration for the experimental `io_uring` relay path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IoUringConfig {
    /// Master toggle. Disabled by default; enable via `XRUST_IO_URING=1`.
    pub enabled: bool,
    /// Number of submission queue entries (must be a power of two in `2..=4096`).
    pub ring_entries: u32,
    /// Request `IORING_SETUP_SQPOLL` kernel polling thread (falls back if `EPERM`).
    pub sqpoll: bool,
    /// Size in bytes of each transfer buffer (`4 KiB..=1 MiB`).
    pub buf_size: usize,
    /// Number of fixed buffers registered with `IORING_REGISTER_BUFFERS` (`0..=64`).
    /// `0` disables buffer registration and uses regular `IORING_OP_READ`/`WRITE`.
    pub registered_buffers: usize,
    /// Use `IORING_OP_SEND_ZC` (zero-copy send) on Linux 6.0+ with automatic
    /// fallback to `IORING_OP_WRITE_FIXED`/`IORING_OP_WRITE` when unsupported.
    #[serde(default = "default_true")]
    pub send_zc: bool,
}

impl Default for IoUringConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ring_entries: DEFAULT_RING_ENTRIES,
            sqpoll: false,
            buf_size: DEFAULT_BUF_SIZE,
            registered_buffers: DEFAULT_REGISTERED_BUFFERS,
            send_zc: true,
        }
    }
}

/// Validation error for [`IoUringConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    RingEntriesNotPowerOfTwo(u32),
    RingEntriesOutOfRange(u32),
    BufSizeOutOfRange(usize),
    TooManyRegisteredBuffers(usize),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RingEntriesNotPowerOfTwo(n) => {
                write!(f, "io_uring ring_entries ({n}) must be a power of two")
            }
            Self::RingEntriesOutOfRange(n) => write!(
                f,
                "io_uring ring_entries ({n}) must be in {MIN_RING_ENTRIES}..={MAX_RING_ENTRIES}"
            ),
            Self::BufSizeOutOfRange(n) => write!(
                f,
                "io_uring buf_size ({n}) must be in {MIN_BUF_SIZE}..={MAX_BUF_SIZE}"
            ),
            Self::TooManyRegisteredBuffers(n) => write!(
                f,
                "io_uring registered_buffers ({n}) exceeds maximum {MAX_REGISTERED_BUFFERS}"
            ),
        }
    }
}

impl std::error::Error for ConfigError {}

impl IoUringConfig {
    /// Builds configuration from process environment variables:
    /// - `XRUST_IO_URING` (`1`/`true`/`yes`/`on`, default disabled)
    /// - `XRUST_IO_URING_ENTRIES`
    /// - `XRUST_IO_URING_SQPOLL`
    /// - `XRUST_IO_URING_BUF_SIZE`
    /// - `XRUST_IO_URING_REGISTERED_BUFFERS`
    pub fn from_env() -> Self {
        Self::from_env_with(|key| std::env::var(key).ok())
    }

    /// Pure, testable variant of [`Self::from_env`] accepting a custom lookup function.
    pub fn from_env_with<F>(lookup: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut cfg = Self::default();
        if let Some(val) = lookup("XRUST_IO_URING") {
            cfg.enabled = parse_bool_flag(&val);
        }
        if let Some(val) = lookup("XRUST_IO_URING_ENTRIES")
            && let Ok(n) = val.trim().parse::<u32>()
        {
            cfg.ring_entries = n;
        }
        if let Some(val) = lookup("XRUST_IO_URING_SQPOLL") {
            cfg.sqpoll = parse_bool_flag(&val);
        }
        if let Some(val) = lookup("XRUST_IO_URING_BUF_SIZE")
            && let Ok(n) = val.trim().parse::<usize>()
        {
            cfg.buf_size = n;
        }
        if let Some(val) = lookup("XRUST_IO_URING_REGISTERED_BUFFERS")
            && let Ok(n) = val.trim().parse::<usize>()
        {
            cfg.registered_buffers = n;
        }
        if let Some(val) = lookup("XRUST_IO_URING_SEND_ZC") {
            cfg.send_zc = parse_bool_flag(&val);
        }
        cfg
    }

    /// Validates all ring and buffer parameters.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !(MIN_RING_ENTRIES..=MAX_RING_ENTRIES).contains(&self.ring_entries) {
            return Err(ConfigError::RingEntriesOutOfRange(self.ring_entries));
        }
        if !self.ring_entries.is_power_of_two() {
            return Err(ConfigError::RingEntriesNotPowerOfTwo(self.ring_entries));
        }
        if !(MIN_BUF_SIZE..=MAX_BUF_SIZE).contains(&self.buf_size) {
            return Err(ConfigError::BufSizeOutOfRange(self.buf_size));
        }
        if self.registered_buffers > MAX_REGISTERED_BUFFERS {
            return Err(ConfigError::TooManyRegisteredBuffers(
                self.registered_buffers,
            ));
        }
        Ok(())
    }

    /// Returns a clamped, valid copy of this configuration.
    pub fn sanitized(&self) -> Self {
        let clamped_entries = self
            .ring_entries
            .clamp(MIN_RING_ENTRIES, MAX_RING_ENTRIES)
            .checked_next_power_of_two()
            .unwrap_or(MAX_RING_ENTRIES)
            .min(MAX_RING_ENTRIES);
        Self {
            enabled: self.enabled,
            ring_entries: clamped_entries,
            sqpoll: self.sqpoll,
            buf_size: self.buf_size.clamp(MIN_BUF_SIZE, MAX_BUF_SIZE),
            registered_buffers: self.registered_buffers.min(MAX_REGISTERED_BUFFERS),
            send_zc: self.send_zc,
        }
    }
}

fn parse_bool_flag(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Result of probing the running kernel for `io_uring` support.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeResult {
    pub supported: bool,
    pub features: u32,
    pub sq_entries: u32,
    pub cq_entries: u32,
}

/// Outcome of a one-way `io_uring` transfer attempt.
#[derive(Debug, PartialEq, Eq)]
pub enum Transfer {
    /// Stream reached clean EOF and all bytes were written.
    Complete,
    /// `io_uring` became unavailable mid-transfer; caller must flush these bytes
    /// and continue with a fallback path.
    Buffered(Vec<u8>),
    /// `io_uring` could not be started; caller should fall back to `splice` or `tokio::io::copy`.
    Fallback,
}

/// Which data-plane backend actually handled a [`copy_tcp`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    IoUring,
    Splice,
    TokioCopy,
}

static GLOBAL_CONFIG: OnceLock<IoUringConfig> = OnceLock::new();

/// Installs the process-wide [`IoUringConfig`] from parsed configuration at startup.
///
/// If `XRUST_IO_URING` is explicitly enabled in the environment, environment
/// settings take precedence. Returns `true` if this call initialized the config.
pub fn configure_global(config: IoUringConfig) -> bool {
    let env_cfg = IoUringConfig::from_env();
    let merged = if env_cfg.enabled {
        env_cfg.sanitized()
    } else {
        config.sanitized()
    };
    GLOBAL_CONFIG.set(merged).is_ok()
}

/// Returns the cached process-wide [`IoUringConfig`] (configured at startup or
/// parsed from environment variables).
pub fn global_config() -> &'static IoUringConfig {
    GLOBAL_CONFIG.get_or_init(|| IoUringConfig::from_env().sanitized())
}

/// Returns `true` if `XRUST_IO_URING` is explicitly enabled in the environment.
pub fn requested() -> bool {
    global_config().enabled
}

/// Returns `true` if the running kernel supports `io_uring_setup` (cached).
pub fn kernel_supported() -> bool {
    static SUPPORTED: OnceLock<bool> = OnceLock::new();
    *SUPPORTED.get_or_init(|| probe_kernel_support().is_ok_and(|p| p.supported))
}

/// Returns `true` when `XRUST_IO_URING` is enabled AND the kernel supports `io_uring`.
pub fn enabled() -> bool {
    requested() && kernel_supported()
}

/// Probes kernel `io_uring` availability via `io_uring_setup(2)`.
pub fn probe_kernel_support() -> io::Result<ProbeResult> {
    imp::probe_kernel_support()
}

/// Copies bytes one-way from `input` to `output` using `io_uring` when available.
pub async fn copy(
    input: &TcpStream,
    output: &TcpStream,
    config: &IoUringConfig,
    written: impl FnMut(usize),
) -> io::Result<Transfer> {
    copy_shaped(input, output, config, None, written).await
}

/// Copies bytes one-way from `input` to `output` using `io_uring` with optional
/// traffic shaping, mirroring [`crate::splice::copy_shaped`].
pub async fn copy_shaped(
    input: &TcpStream,
    output: &TcpStream,
    config: &IoUringConfig,
    shaper: Option<(&crate::state::Meter, bool)>,
    written: impl FnMut(usize),
) -> io::Result<Transfer> {
    if !config.enabled || !kernel_supported() {
        return Ok(Transfer::Fallback);
    }
    imp::copy_shaped(input, output, config, shaper, written).await
}

/// Bidirectional TCP relay using the process-wide `IoUringConfig`, automatically
/// falling back to `crate::splice::copy_tcp_splice_only` or `crate::half_close::copy`.
pub async fn copy_tcp(a: &mut TcpStream, b: &mut TcpStream, idle: Duration) -> io::Result<Backend> {
    copy_tcp_with_half_close(a, b, idle, crate::half_close::IDLE_AFTER_FIN).await
}

/// Bidirectional TCP relay using the process-wide `IoUringConfig` and explicit
/// half-close timeout.
pub async fn copy_tcp_with_half_close(
    a: &mut TcpStream,
    b: &mut TcpStream,
    idle: Duration,
    half_close_timeout: Duration,
) -> io::Result<Backend> {
    copy_tcp_with_config_and_half_close(a, b, idle, half_close_timeout, global_config()).await
}

/// Bidirectional TCP relay with an explicit [`IoUringConfig`].
pub async fn copy_tcp_with_config(
    a: &mut TcpStream,
    b: &mut TcpStream,
    idle: Duration,
    config: &IoUringConfig,
) -> io::Result<Backend> {
    copy_tcp_with_config_and_half_close(a, b, idle, crate::half_close::IDLE_AFTER_FIN, config).await
}

/// Bidirectional TCP relay with explicit [`IoUringConfig`] and half-close timeout.
pub async fn copy_tcp_with_config_and_half_close(
    a: &mut TcpStream,
    b: &mut TcpStream,
    idle: Duration,
    half_close_timeout: Duration,
    config: &IoUringConfig,
) -> io::Result<Backend> {
    if config.enabled && kernel_supported() {
        let cfg = config.sanitized();
        if imp::try_copy_tcp(a, b, idle, half_close_timeout, &cfg).await? {
            return Ok(Backend::IoUring);
        }
    }
    if crate::splice::enabled() {
        crate::splice::copy_tcp_splice_only(a, b, idle, half_close_timeout).await?;
        return Ok(Backend::Splice);
    }
    copy_tcp_tokio(a, b, idle, half_close_timeout).await?;
    Ok(Backend::TokioCopy)
}

async fn copy_tcp_tokio(
    a: &mut TcpStream,
    b: &mut TcpStream,
    idle: Duration,
    half_close_timeout: Duration,
) -> io::Result<()> {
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

/// Generic bidirectional fallback relay for arbitrary `AsyncRead + AsyncWrite`
/// streams (including `tokio::io::DuplexStream`).
pub async fn copy_bidirectional_fallback<A, B>(a: &mut A, b: &mut B) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    tokio::io::copy_bidirectional(a, b).await
}

#[cfg(target_os = "linux")]
mod imp {
    use std::cell::RefCell;
    use std::io::{self, ErrorKind};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::ptr;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    use tokio::io::unix::AsyncFd;
    use tokio::io::{AsyncWriteExt, Interest};
    use tokio::net::TcpStream;

    use super::{IoUringConfig, ProbeResult, Transfer};

    // Linux io_uring ABI constants (from <linux/io_uring.h>).
    const IORING_SETUP_SQPOLL: u32 = 1 << 1;
    const IORING_FEAT_SINGLE_MMAP: u32 = 1 << 0;
    const IORING_ENTER_SQ_WAKEUP: u32 = 1 << 1;
    const IORING_SQ_NEED_WAKEUP: u32 = 1 << 0;

    const IORING_REGISTER_BUFFERS: libc::c_uint = 0;
    const IORING_UNREGISTER_BUFFERS: libc::c_uint = 1;

    const IORING_OFF_SQ_RING: libc::off_t = 0;
    const IORING_OFF_CQ_RING: libc::off_t = 0x8000_0000;
    const IORING_OFF_SQES: libc::off_t = 0x1000_0000;

    const IORING_OP_READ_FIXED: u8 = 4;
    const IORING_OP_WRITE_FIXED: u8 = 5;
    const IORING_OP_ASYNC_CANCEL: u8 = 14;
    const IORING_OP_READ: u8 = 22;
    const IORING_OP_WRITE: u8 = 23;
    const IORING_OP_SEND_ZC: u8 = 53;

    const IORING_CQE_F_MORE: u32 = 1 << 1;
    const IORING_CQE_F_NOTIF: u32 = 1 << 3;
    const IORING_RECVSEND_FIXED_BUF: u16 = 1 << 2;

    /// Minimum write size (bytes) before using `IORING_OP_SEND_ZC`; smaller
    /// writes use `WRITE_FIXED`/`WRITE` to avoid extra notification CQE overhead.
    const SEND_ZC_MIN_BYTES: usize = 4096;

    /// Process-wide sticky disable if the running kernel rejects `IORING_OP_SEND_ZC`.
    static SEND_ZC_UNSUPPORTED: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct IoSqringOffsets {
        head: u32,
        tail: u32,
        ring_mask: u32,
        ring_entries: u32,
        flags: u32,
        dropped: u32,
        array: u32,
        resv1: u32,
        user_addr: u64,
    }

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct IoCqringOffsets {
        head: u32,
        tail: u32,
        ring_mask: u32,
        ring_entries: u32,
        overflow: u32,
        cqes: u32,
        flags: u32,
        resv1: u32,
        user_addr: u64,
    }

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct IoUringParams {
        sq_entries: u32,
        cq_entries: u32,
        flags: u32,
        sq_thread_cpu: u32,
        sq_thread_idle: u32,
        features: u32,
        wq_fd: u32,
        resv: [u32; 3],
        sq_off: IoSqringOffsets,
        cq_off: IoCqringOffsets,
    }

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct IoUringSqe {
        opcode: u8,
        flags: u8,
        ioprio: u16,
        fd: i32,
        off: u64,
        addr: u64,
        len: u32,
        op_flags: u32,
        user_data: u64,
        buf_index: u16,
        personality: u16,
        splice_fd_in: i32,
        addr3: u64,
        __pad2: u64,
    }

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct IoUringCqe {
        user_data: u64,
        res: i32,
        flags: u32,
    }

    fn sys_io_uring_setup(entries: u32, params: &mut IoUringParams) -> io::Result<OwnedFd> {
        let ret = unsafe {
            libc::syscall(
                libc::SYS_io_uring_setup,
                entries as libc::c_uint,
                params as *mut IoUringParams,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: kernel returned a valid new file descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(ret as RawFd) })
    }

    fn sys_io_uring_enter(
        ring_fd: RawFd,
        to_submit: u32,
        min_complete: u32,
        flags: u32,
    ) -> io::Result<usize> {
        loop {
            let ret = unsafe {
                libc::syscall(
                    libc::SYS_io_uring_enter,
                    ring_fd,
                    to_submit,
                    min_complete,
                    flags,
                    ptr::null::<libc::sigset_t>(),
                    0usize,
                )
            };
            if ret >= 0 {
                return Ok(ret as usize);
            }
            let err = io::Error::last_os_error();
            if err.kind() != ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }

    fn sys_io_uring_register(
        ring_fd: RawFd,
        opcode: libc::c_uint,
        arg: *const libc::c_void,
        nr_args: libc::c_uint,
    ) -> io::Result<()> {
        let ret =
            unsafe { libc::syscall(libc::SYS_io_uring_register, ring_fd, opcode, arg, nr_args) };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn unsupported(error: &io::Error) -> bool {
        matches!(
            error.raw_os_error(),
            Some(
                libc::ENOSYS
                    | libc::EPERM
                    | libc::EACCES
                    | libc::EINVAL
                    | libc::EOPNOTSUPP
                    | libc::ENOMEM
            )
        )
    }

    pub fn probe_kernel_support() -> io::Result<ProbeResult> {
        let mut params = IoUringParams::default();
        match sys_io_uring_setup(2, &mut params) {
            Ok(_fd) => Ok(ProbeResult {
                supported: true,
                features: params.features,
                sq_entries: params.sq_entries,
                cq_entries: params.cq_entries,
            }),
            Err(err) if unsupported(&err) => Ok(ProbeResult {
                supported: false,
                features: 0,
                sq_entries: 0,
                cq_entries: 0,
            }),
            Err(err) => Err(err),
        }
    }

    struct MmapRegion {
        ptr: *mut u8,
        len: usize,
    }

    // SAFETY: Each `IoUring` instance is owned by a single task at a time.
    unsafe impl Send for MmapRegion {}

    impl MmapRegion {
        fn map(fd: RawFd, len: usize, offset: libc::off_t) -> io::Result<Self> {
            let ptr = unsafe {
                libc::mmap(
                    ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED | libc::MAP_POPULATE,
                    fd,
                    offset,
                )
            };
            if ptr == libc::MAP_FAILED {
                return Err(io::Error::last_os_error());
            }
            Ok(Self {
                ptr: ptr.cast(),
                len,
            })
        }
    }

    impl Drop for MmapRegion {
        fn drop(&mut self) {
            if !self.ptr.is_null() && self.len > 0 {
                unsafe {
                    libc::munmap(self.ptr.cast(), self.len);
                }
            }
        }
    }

    /// Minimal, zero-dependency Linux `io_uring` instance with optional fixed
    /// buffer registration.
    ///
    /// **Drop order invariant**: `Drop::drop` runs `IORING_UNREGISTER_BUFFERS`
    /// while `fd` and `buffers` are still alive, then fields drop in
    /// declaration order (`fd` closed -> mmap regions unmapped -> `buffers`
    /// freed), ensuring the kernel never accesses freed user memory.
    struct Ring {
        fd: OwnedFd,
        sq_ring: MmapRegion,
        cq_ring: Option<MmapRegion>,
        sqes: MmapRegion,
        sq_off: IoSqringOffsets,
        cq_off: IoCqringOffsets,
        sq_entries: u32,
        sqpoll: bool,
        req_entries: u32,
        req_sqpoll: bool,
        req_buf_size: usize,
        req_registered: bool,
        req_send_zc: bool,
        buffers: Vec<Box<[u8]>>,
        registered: bool,
        send_zc: bool,
        tainted: bool,
        in_flight: Option<u64>,
        next_user_data: u64,
    }

    /// Bounded per-worker-thread ring pool (no cross-core mutex contention).
    const RING_POOL_LIMIT: usize = 8;

    thread_local! {
        static RING_POOL: RefCell<Vec<Ring>> = const { RefCell::new(Vec::new()) };
    }

    struct RingLease(Option<Ring>);

    impl RingLease {
        fn acquire(config: &IoUringConfig) -> io::Result<Self> {
            let cfg = config.sanitized();
            let req_registered = cfg.registered_buffers > 0;
            let reused = RING_POOL.with(|pool| {
                let mut pool = pool.borrow_mut();
                pool.iter()
                    .position(|r| {
                        r.req_entries == cfg.ring_entries
                            && r.req_sqpoll == cfg.sqpoll
                            && r.req_buf_size == cfg.buf_size
                            && r.req_registered == req_registered
                            && r.req_send_zc == cfg.send_zc
                    })
                    .map(|idx| pool.swap_remove(idx))
            });
            let ring = match reused {
                Some(r) => r,
                None => Ring::new(&cfg)?,
            };
            Ok(Self(Some(ring)))
        }

        fn as_mut(&mut self) -> &mut Ring {
            self.0.as_mut().expect("active io_uring lease")
        }
    }

    impl Drop for RingLease {
        fn drop(&mut self) {
            if let Some(mut ring) = self.0.take() {
                if ring.in_flight.is_some() {
                    ring.cancel_in_flight();
                }
                if !ring.tainted {
                    let _ = RING_POOL.try_with(|pool| {
                        let mut pool = pool.borrow_mut();
                        if pool.len() < RING_POOL_LIMIT {
                            pool.push(ring);
                        }
                    });
                }
            }
        }
    }

    impl Ring {
        fn new(config: &IoUringConfig) -> io::Result<Self> {
            let cfg = config.sanitized();
            let mut params = IoUringParams::default();
            let mut sqpoll = cfg.sqpoll;
            if sqpoll {
                params.flags = IORING_SETUP_SQPOLL;
                params.sq_thread_idle = 1000;
            }
            let fd = match sys_io_uring_setup(cfg.ring_entries, &mut params) {
                Ok(fd) => fd,
                Err(err) if sqpoll && unsupported(&err) => {
                    // Unprivileged containers often reject SQPOLL; retry without it.
                    sqpoll = false;
                    params = IoUringParams::default();
                    sys_io_uring_setup(cfg.ring_entries, &mut params)?
                }
                Err(err) => return Err(err),
            };

            let sq_ring_size =
                params.sq_off.array as usize + (params.sq_entries as usize) * size_of::<u32>();
            let cq_ring_size = params.cq_off.cqes as usize
                + (params.cq_entries as usize) * size_of::<IoUringCqe>();
            let single_mmap = (params.features & IORING_FEAT_SINGLE_MMAP) != 0;
            let sq_map_len = if single_mmap {
                sq_ring_size.max(cq_ring_size)
            } else {
                sq_ring_size
            };

            let sq_ring = MmapRegion::map(fd.as_raw_fd(), sq_map_len, IORING_OFF_SQ_RING)?;
            let cq_ring = if single_mmap {
                None
            } else {
                Some(MmapRegion::map(
                    fd.as_raw_fd(),
                    cq_ring_size,
                    IORING_OFF_CQ_RING,
                )?)
            };
            let sqes_len = (params.sq_entries as usize) * size_of::<IoUringSqe>();
            let sqes = MmapRegion::map(fd.as_raw_fd(), sqes_len, IORING_OFF_SQES)?;

            // Each ring only uses buffer index 0 in copy_shaped; avoid pinning unused fixed buffers.
            let buf_count = 1usize;
            let mut buffers: Vec<Box<[u8]>> = (0..buf_count)
                .map(|_| vec![0u8; cfg.buf_size].into_boxed_slice())
                .collect();
            let mut registered = false;
            if cfg.registered_buffers > 0 {
                let iovecs: Vec<libc::iovec> = buffers
                    .iter_mut()
                    .map(|b| libc::iovec {
                        iov_base: b.as_mut_ptr().cast(),
                        iov_len: b.len(),
                    })
                    .collect();
                if sys_io_uring_register(
                    fd.as_raw_fd(),
                    IORING_REGISTER_BUFFERS,
                    iovecs.as_ptr().cast(),
                    iovecs.len() as libc::c_uint,
                )
                .is_ok()
                {
                    registered = true;
                }
            }

            Ok(Self {
                fd,
                sq_ring,
                cq_ring,
                sqes,
                sq_off: params.sq_off,
                cq_off: params.cq_off,
                sq_entries: params.sq_entries,
                sqpoll,
                req_entries: cfg.ring_entries,
                req_sqpoll: cfg.sqpoll,
                req_buf_size: cfg.buf_size,
                req_registered: cfg.registered_buffers > 0,
                req_send_zc: cfg.send_zc,
                buffers,
                registered,
                send_zc: cfg.send_zc && !SEND_ZC_UNSUPPORTED.load(Ordering::Relaxed),
                tainted: false,
                in_flight: None,
                next_user_data: 1,
            })
        }

        fn cq_base(&self) -> *mut u8 {
            self.cq_ring
                .as_ref()
                .map_or(self.sq_ring.ptr, |region| region.ptr)
        }

        fn buffer_slice(&self, idx: usize, len: usize) -> &[u8] {
            &self.buffers[idx][..len]
        }

        fn submit_sqe(&mut self, sqe: IoUringSqe) -> io::Result<()> {
            if self.tainted {
                return Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP));
            }
            unsafe {
                let sq_head =
                    &*(self.sq_ring.ptr.add(self.sq_off.head as usize) as *const AtomicU32);
                let sq_tail =
                    &*(self.sq_ring.ptr.add(self.sq_off.tail as usize) as *const AtomicU32);
                let sq_mask = *(self.sq_ring.ptr.add(self.sq_off.ring_mask as usize) as *const u32);
                let sq_array = self.sq_ring.ptr.add(self.sq_off.array as usize) as *mut u32;

                let head = sq_head.load(Ordering::Acquire);
                let tail = sq_tail.load(Ordering::Relaxed);
                if tail.wrapping_sub(head) >= self.sq_entries {
                    return Err(ErrorKind::WouldBlock.into());
                }

                let index = tail & sq_mask;
                let sqe_slot = (self.sqes.ptr as *mut IoUringSqe).add(index as usize);
                ptr::write(sqe_slot, sqe);
                ptr::write(sq_array.add(index as usize), index);
                sq_tail.store(tail.wrapping_add(1), Ordering::Release);

                // Never pass `min_complete > 0` or `IORING_ENTER_GETEVENTS`: CQE reaping
                // is driven asynchronously via `AsyncFd::readable()` so Tokio worker
                // threads never block inside `io_uring_enter`.
                let mut enter_flags = 0u32;
                let mut to_submit = 1u32;
                if self.sqpoll {
                    let sq_flags =
                        &*(self.sq_ring.ptr.add(self.sq_off.flags as usize) as *const AtomicU32);
                    if (sq_flags.load(Ordering::Acquire) & IORING_SQ_NEED_WAKEUP) != 0 {
                        enter_flags |= IORING_ENTER_SQ_WAKEUP;
                    } else {
                        to_submit = 0;
                    }
                }
                if to_submit > 0 || enter_flags != 0 {
                    if let Err(err) =
                        sys_io_uring_enter(self.fd.as_raw_fd(), to_submit, 0, enter_flags)
                    {
                        self.tainted = true;
                        return Err(err);
                    }
                }
            }
            self.in_flight = Some(sqe.user_data);
            Ok(())
        }

        fn try_reap(&mut self, expected_user_data: u64) -> io::Result<Option<(i32, u32)>> {
            unsafe {
                let cq_base = self.cq_base();
                let cq_head = &*(cq_base.add(self.cq_off.head as usize) as *const AtomicU32);
                let cq_tail = &*(cq_base.add(self.cq_off.tail as usize) as *const AtomicU32);
                let cq_mask = *(cq_base.add(self.cq_off.ring_mask as usize) as *const u32);
                let cqes = cq_base.add(self.cq_off.cqes as usize) as *const IoUringCqe;

                let c_head = cq_head.load(Ordering::Relaxed);
                if c_head == cq_tail.load(Ordering::Acquire) {
                    return Ok(None);
                }
                let cqe = ptr::read(cqes.add((c_head & cq_mask) as usize));
                cq_head.store(c_head.wrapping_add(1), Ordering::Release);
                if cqe.user_data != expected_user_data {
                    self.tainted = true;
                    return Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP));
                }
                // If `IORING_CQE_F_MORE` is set (e.g. `IORING_OP_SEND_ZC` awaiting
                // its `IORING_CQE_F_NOTIF` buffer-release CQE), keep `in_flight`
                // armed until the final notification CQE is reaped.
                if (cqe.flags & IORING_CQE_F_MORE) == 0 {
                    self.in_flight = None;
                }
                Ok(Some((cqe.res, cqe.flags)))
            }
        }

        fn cancel_in_flight(&mut self) {
            let Some(target) = self.in_flight.take() else {
                return;
            };
            self.tainted = true;
            let cancel_ud = self.next_user_data;
            self.next_user_data = self.next_user_data.wrapping_add(1);
            let sqe = IoUringSqe {
                opcode: IORING_OP_ASYNC_CANCEL,
                addr: target,
                user_data: cancel_ud,
                ..Default::default()
            };
            unsafe {
                let sq_head =
                    &*(self.sq_ring.ptr.add(self.sq_off.head as usize) as *const AtomicU32);
                let sq_tail =
                    &*(self.sq_ring.ptr.add(self.sq_off.tail as usize) as *const AtomicU32);
                let sq_mask = *(self.sq_ring.ptr.add(self.sq_off.ring_mask as usize) as *const u32);
                let sq_array = self.sq_ring.ptr.add(self.sq_off.array as usize) as *mut u32;
                let head = sq_head.load(Ordering::Acquire);
                let tail = sq_tail.load(Ordering::Relaxed);
                if tail.wrapping_sub(head) < self.sq_entries {
                    let index = tail & sq_mask;
                    let sqe_slot = (self.sqes.ptr as *mut IoUringSqe).add(index as usize);
                    ptr::write(sqe_slot, sqe);
                    ptr::write(sq_array.add(index as usize), index);
                    sq_tail.store(tail.wrapping_add(1), Ordering::Release);
                    let _ = sys_io_uring_enter(self.fd.as_raw_fd(), 1, 0, 0);
                }
            }
        }

        async fn await_cqe(
            &mut self,
            async_fd: &AsyncFd<RawFd>,
            user_data: u64,
        ) -> io::Result<(i32, u32)> {
            loop {
                if let Some(cqe) = self.try_reap(user_data)? {
                    return Ok(cqe);
                }
                let mut guard = async_fd.readable().await?;
                if let Some(cqe) = self.try_reap(user_data)? {
                    return Ok(cqe);
                }
                guard.clear_ready();
            }
        }

        async fn submit_and_await(
            &mut self,
            async_fd: &AsyncFd<RawFd>,
            sqe: IoUringSqe,
        ) -> io::Result<i32> {
            let user_data = sqe.user_data;
            self.submit_sqe(sqe)?;
            let (res, _flags) = self.await_cqe(async_fd, user_data).await?;
            Ok(res)
        }

        async fn read_once_async(
            &mut self,
            async_fd: &AsyncFd<RawFd>,
            fd: RawFd,
            buf_idx: usize,
            max_len: usize,
        ) -> io::Result<usize> {
            let len = max_len.min(self.buffers[buf_idx].len());
            if len == 0 {
                return Ok(0);
            }
            let addr = self.buffers[buf_idx].as_mut_ptr() as u64;
            let registered = self.registered;
            loop {
                let user_data = self.next_user_data;
                self.next_user_data = self.next_user_data.wrapping_add(1);
                let sqe = IoUringSqe {
                    opcode: if registered {
                        IORING_OP_READ_FIXED
                    } else {
                        IORING_OP_READ
                    },
                    fd,
                    off: u64::MAX, // current stream offset (-1)
                    addr,
                    len: len as u32,
                    user_data,
                    buf_index: if registered { buf_idx as u16 } else { 0 },
                    ..Default::default()
                };
                let res = self.submit_and_await(async_fd, sqe).await?;
                if res < 0 {
                    let err = io::Error::from_raw_os_error(-res);
                    if err.kind() == ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                return Ok(res as usize);
            }
        }

        async fn write_once_async(
            &mut self,
            async_fd: &AsyncFd<RawFd>,
            fd: RawFd,
            buf_idx: usize,
            offset: usize,
            len: usize,
        ) -> io::Result<usize> {
            let clamped = len.min(self.buffers[buf_idx].len().saturating_sub(offset));
            if clamped == 0 {
                return Ok(0);
            }
            let addr = unsafe { self.buffers[buf_idx].as_ptr().add(offset) } as u64;
            let registered = self.registered;
            loop {
                let use_zc = self.send_zc
                    && clamped >= SEND_ZC_MIN_BYTES
                    && !SEND_ZC_UNSUPPORTED.load(Ordering::Relaxed);
                let user_data = self.next_user_data;
                self.next_user_data = self.next_user_data.wrapping_add(1);
                if use_zc {
                    let sqe = IoUringSqe {
                        opcode: IORING_OP_SEND_ZC,
                        ioprio: if registered {
                            IORING_RECVSEND_FIXED_BUF
                        } else {
                            0
                        },
                        fd,
                        addr,
                        len: clamped as u32,
                        op_flags: libc::MSG_NOSIGNAL as u32,
                        user_data,
                        buf_index: if registered { buf_idx as u16 } else { 0 },
                        ..Default::default()
                    };
                    self.submit_sqe(sqe)?;
                    let (res, flags) = self.await_cqe(async_fd, user_data).await?;
                    // Wait for the kernel buffer-release notification CQE before
                    // returning so the caller never mutates a buffer still in DMA.
                    if (flags & IORING_CQE_F_MORE) != 0 {
                        loop {
                            let (_notif_res, notif_flags) =
                                self.await_cqe(async_fd, user_data).await?;
                            if (notif_flags & IORING_CQE_F_NOTIF) != 0
                                || (notif_flags & IORING_CQE_F_MORE) == 0
                            {
                                break;
                            }
                        }
                    }
                    if res < 0 {
                        let err = io::Error::from_raw_os_error(-res);
                        if err.kind() == ErrorKind::Interrupted {
                            continue;
                        }
                        if matches!(
                            err.raw_os_error(),
                            Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS)
                        ) {
                            self.send_zc = false;
                            SEND_ZC_UNSUPPORTED.store(true, Ordering::Relaxed);
                            continue;
                        }
                        return Err(err);
                    }
                    return Ok(res as usize);
                }
                let sqe = IoUringSqe {
                    opcode: if registered {
                        IORING_OP_WRITE_FIXED
                    } else {
                        IORING_OP_WRITE
                    },
                    fd,
                    off: u64::MAX,
                    addr,
                    len: clamped as u32,
                    user_data,
                    buf_index: if registered { buf_idx as u16 } else { 0 },
                    ..Default::default()
                };
                let res = self.submit_and_await(async_fd, sqe).await?;
                if res < 0 {
                    let err = io::Error::from_raw_os_error(-res);
                    if err.kind() == ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                return Ok(res as usize);
            }
        }
    }

    impl Drop for Ring {
        fn drop(&mut self) {
            self.cancel_in_flight();
            if self.registered {
                let _ = sys_io_uring_register(
                    self.fd.as_raw_fd(),
                    IORING_UNREGISTER_BUFFERS,
                    ptr::null(),
                    0,
                );
            }
        }
    }

    async fn copy_shaped_with_ring(
        input: &TcpStream,
        output: &TcpStream,
        mut ring_lease: RingLease,
        shaper: Option<(&crate::state::Meter, bool)>,
        mut written: impl FnMut(usize),
    ) -> io::Result<Transfer> {
        let ring = ring_lease.as_mut();
        // Register the ring fd with the current Tokio reactor only for the lifetime
        // of this copy call; `async_fd` drops (deregistering from epoll) before
        // `ring_lease` drops, keeping pooled rings runtime-agnostic.
        let async_fd = AsyncFd::with_interest(ring.fd.as_raw_fd(), Interest::READABLE)?;
        let buf_cap = ring.buffers[0].len();
        loop {
            let chunk = shaper
                .and_then(|(meter, uplink)| meter.shape_chunk_limit(uplink))
                .map_or(buf_cap, |limit| limit.min(buf_cap).max(1));

            let read_n = loop {
                match ring
                    .read_once_async(&async_fd, input.as_raw_fd(), 0, chunk)
                    .await
                {
                    Ok(0) => return Ok(Transfer::Complete),
                    Ok(n) => break n,
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {
                        input.readable().await?;
                    }
                    Err(err) if unsupported(&err) => return Ok(Transfer::Fallback),
                    Err(err) => return Err(err),
                }
            };

            let mut offset = 0usize;
            let mut burst = 0usize;
            while offset < read_n {
                let remaining = read_n - offset;
                let n = match ring
                    .write_once_async(&async_fd, output.as_raw_fd(), 0, offset, remaining)
                    .await
                {
                    Ok(0) => {
                        if burst != 0 {
                            written(burst);
                        }
                        return Err(ErrorKind::WriteZero.into());
                    }
                    Ok(n) => n,
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {
                        output.writable().await?;
                        continue;
                    }
                    Err(err) if unsupported(&err) => {
                        if burst != 0 {
                            written(burst);
                        }
                        return Ok(Transfer::Buffered(
                            ring.buffer_slice(0, read_n)[offset..].to_vec(),
                        ));
                    }
                    Err(err) => {
                        if burst != 0 {
                            written(burst);
                        }
                        return Err(err);
                    }
                };
                offset += n;
                burst += n;
            }
            if burst != 0 {
                written(burst);
            }

            if let Some((meter, uplink)) = shaper {
                let wait = meter.reserve_shape(read_n, uplink);
                if !wait.is_zero() {
                    tokio::time::sleep(wait).await;
                }
            }
        }
    }

    pub async fn copy_shaped(
        input: &TcpStream,
        output: &TcpStream,
        config: &IoUringConfig,
        shaper: Option<(&crate::state::Meter, bool)>,
        written: impl FnMut(usize),
    ) -> io::Result<Transfer> {
        let ring = match RingLease::acquire(config) {
            Ok(ring) => ring,
            Err(err) if unsupported(&err) => return Ok(Transfer::Fallback),
            Err(err) => return Err(err),
        };
        copy_shaped_with_ring(input, output, ring, shaper, written).await
    }

    pub async fn try_copy_tcp(
        a: &mut TcpStream,
        b: &mut TcpStream,
        idle: Duration,
        half_close_timeout: Duration,
        config: &IoUringConfig,
    ) -> io::Result<bool> {
        use tokio::net::tcp::{ReadHalf, WriteHalf};

        // Acquire the two pooled rings directly without an extra probe Ring::new.
        let up_ring = match RingLease::acquire(config) {
            Ok(ring) => ring,
            Err(err) if unsupported(&err) => return Ok(false),
            Err(err) => return Err(err),
        };
        let down_ring = match RingLease::acquire(config) {
            Ok(ring) => ring,
            Err(err) if unsupported(&err) => return Ok(false),
            Err(err) => return Err(err),
        };

        let progress = crate::half_close::Progress::default();
        async fn relay(
            mut read: ReadHalf<'_>,
            mut write: WriteHalf<'_>,
            ring: RingLease,
            progress: crate::half_close::Progress,
        ) -> io::Result<()> {
            match copy_shaped_with_ring(read.as_ref(), write.as_ref(), ring, None, |n| {
                progress.add(n)
            })
            .await?
            {
                Transfer::Complete => {}
                Transfer::Buffered(tail) => {
                    write.write_all(&tail).await?;
                    crate::half_close::copy_progress(&mut read, &mut write, progress).await?;
                }
                Transfer::Fallback => {
                    crate::half_close::copy_progress(&mut read, &mut write, progress).await?;
                }
            }
            write.shutdown().await
        }

        let (a_read, a_write) = a.split();
        let (b_read, b_write) = b.split();
        let up = relay(a_read, b_write, up_ring, progress.clone());
        let down = relay(b_read, a_write, down_ring, progress.clone());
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
        .await?;
        Ok(true)
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use std::io;
    use std::time::Duration;

    use tokio::net::TcpStream;

    use super::{IoUringConfig, ProbeResult, Transfer};

    pub fn probe_kernel_support() -> io::Result<ProbeResult> {
        Ok(ProbeResult {
            supported: false,
            features: 0,
            sq_entries: 0,
            cq_entries: 0,
        })
    }

    pub async fn copy_shaped(
        _input: &TcpStream,
        _output: &TcpStream,
        _config: &IoUringConfig,
        _shaper: Option<(&crate::state::Meter, bool)>,
        _written: impl FnMut(usize),
    ) -> io::Result<Transfer> {
        Ok(Transfer::Fallback)
    }

    pub async fn try_copy_tcp(
        _a: &mut TcpStream,
        _b: &mut TcpStream,
        _idle: Duration,
        _half_close_timeout: Duration,
        _config: &IoUringConfig,
    ) -> io::Result<bool> {
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    #[test]
    fn default_config_is_disabled_and_valid() {
        let cfg = IoUringConfig::default();
        assert!(!cfg.enabled);
        assert_eq!(cfg.ring_entries, DEFAULT_RING_ENTRIES);
        assert!(!cfg.sqpoll);
        assert_eq!(cfg.buf_size, DEFAULT_BUF_SIZE);
        assert_eq!(cfg.registered_buffers, DEFAULT_REGISTERED_BUFFERS);
        assert!(cfg.send_zc);
        assert_eq!(cfg.validate(), Ok(()));
    }

    #[test]
    fn config_serde_roundtrip() {
        let cfg = IoUringConfig {
            enabled: true,
            ring_entries: 128,
            sqpoll: true,
            buf_size: 128 * 1024,
            registered_buffers: 8,
            send_zc: false,
        };
        let json = serde_json::to_string(&cfg).unwrap();
        let decoded: IoUringConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, cfg);
        // Omitting send_zc defaults to true.
        let minimal: IoUringConfig = serde_json::from_str(r#"{"enabled":true}"#).unwrap();
        assert!(minimal.send_zc);
    }

    #[test]
    fn env_toggle_and_tuning_parsing() {
        let empty = IoUringConfig::from_env_with(|_| None);
        assert!(!empty.enabled);

        let mut env = HashMap::new();
        env.insert("XRUST_IO_URING", "1");
        env.insert("XRUST_IO_URING_ENTRIES", "256");
        env.insert("XRUST_IO_URING_SQPOLL", "true");
        env.insert("XRUST_IO_URING_BUF_SIZE", "131072");
        env.insert("XRUST_IO_URING_REGISTERED_BUFFERS", "4");
        env.insert("XRUST_IO_URING_SEND_ZC", "false");

        let parsed = IoUringConfig::from_env_with(|k| env.get(k).map(|v| (*v).to_string()));
        assert!(parsed.enabled);
        assert_eq!(parsed.ring_entries, 256);
        assert!(parsed.sqpoll);
        assert_eq!(parsed.buf_size, 131_072);
        assert_eq!(parsed.registered_buffers, 4);
        assert!(!parsed.send_zc);
        assert_eq!(parsed.validate(), Ok(()));

        for truthy in ["1", "true", "TRUE", "yes", "on"] {
            let c = IoUringConfig::from_env_with(|k| {
                (k == "XRUST_IO_URING").then(|| truthy.to_string())
            });
            assert!(c.enabled, "expected {truthy:?} to enable io_uring");
        }
        for falsy in ["0", "false", "no", "off", "", "invalid"] {
            let c = IoUringConfig::from_env_with(|k| {
                (k == "XRUST_IO_URING").then(|| falsy.to_string())
            });
            assert!(!c.enabled, "expected {falsy:?} to keep io_uring disabled");
        }
    }

    #[test]
    fn ring_parameter_validation_and_sanitization() {
        let bad_pow2 = IoUringConfig {
            ring_entries: 48,
            ..Default::default()
        };
        assert_eq!(
            bad_pow2.validate(),
            Err(ConfigError::RingEntriesNotPowerOfTwo(48))
        );
        assert_eq!(bad_pow2.sanitized().ring_entries, 64);

        let too_small = IoUringConfig {
            ring_entries: 1,
            ..Default::default()
        };
        assert_eq!(
            too_small.validate(),
            Err(ConfigError::RingEntriesOutOfRange(1))
        );
        assert_eq!(too_small.sanitized().ring_entries, MIN_RING_ENTRIES);

        let too_large = IoUringConfig {
            ring_entries: 16_384,
            ..Default::default()
        };
        assert_eq!(
            too_large.validate(),
            Err(ConfigError::RingEntriesOutOfRange(16_384))
        );
        assert_eq!(too_large.sanitized().ring_entries, MAX_RING_ENTRIES);

        let bad_buf = IoUringConfig {
            buf_size: 512,
            ..Default::default()
        };
        assert_eq!(bad_buf.validate(), Err(ConfigError::BufSizeOutOfRange(512)));
        assert_eq!(bad_buf.sanitized().buf_size, MIN_BUF_SIZE);

        let too_many_bufs = IoUringConfig {
            registered_buffers: MAX_REGISTERED_BUFFERS + 1,
            ..Default::default()
        };
        assert_eq!(
            too_many_bufs.validate(),
            Err(ConfigError::TooManyRegisteredBuffers(
                MAX_REGISTERED_BUFFERS + 1
            ))
        );
        assert_eq!(
            too_many_bufs.sanitized().registered_buffers,
            MAX_REGISTERED_BUFFERS
        );
    }

    #[test]
    fn kernel_probe_completes_without_error() {
        let probe = probe_kernel_support().expect("probe should handle unsupported kernels");
        #[cfg(not(target_os = "linux"))]
        assert!(!probe.supported);
        if probe.supported {
            assert!(probe.sq_entries >= 2);
            assert!(probe.cq_entries >= probe.sq_entries);
        }
    }

    #[tokio::test]
    async fn fallback_relay_over_duplex_streams() -> io::Result<()> {
        let (client_a, mut relay_a) = tokio::io::duplex(8 * 1024);
        let (mut relay_b, client_b) = tokio::io::duplex(8 * 1024);

        let up_payload: Vec<u8> = (0..65_536).map(|i| (i % 251) as u8).collect();
        let down_payload: Vec<u8> = (0..49_152).map(|i| ((i * 7) % 241) as u8).collect();

        let relay =
            tokio::spawn(
                async move { copy_bidirectional_fallback(&mut relay_a, &mut relay_b).await },
            );

        let up_expected = up_payload.clone();
        let down_expected = down_payload.clone();
        let a_side = tokio::spawn(async move {
            let (mut r, mut w) = tokio::io::split(client_a);
            let write_fut = async move {
                w.write_all(&up_payload).await?;
                w.shutdown().await
            };
            let read_fut = async move {
                let mut got = Vec::new();
                r.read_to_end(&mut got).await?;
                Ok::<_, io::Error>(got)
            };
            let ((), got) = tokio::try_join!(write_fut, read_fut)?;
            assert_eq!(got, down_expected);
            Ok::<_, io::Error>(())
        });
        let b_side = tokio::spawn(async move {
            let (mut r, mut w) = tokio::io::split(client_b);
            let write_fut = async move {
                w.write_all(&down_payload).await?;
                w.shutdown().await
            };
            let read_fut = async move {
                let mut got = Vec::new();
                r.read_to_end(&mut got).await?;
                Ok::<_, io::Error>(got)
            };
            let ((), got) = tokio::try_join!(write_fut, read_fut)?;
            assert_eq!(got, up_expected);
            Ok::<_, io::Error>(())
        });

        let (tx, rx) = relay.await.unwrap()?;
        a_side.await.unwrap()?;
        b_side.await.unwrap()?;
        assert_eq!(tx, 65_536);
        assert_eq!(rx, 49_152);
        Ok(())
    }

    #[tokio::test]
    async fn tcp_relay_respects_disabled_config_and_transfers_bidirectionally() -> io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;

        let (mut client, (mut relay_a, _)) =
            tokio::try_join!(TcpStream::connect(addr), listener.accept())?;
        let (mut relay_b, (mut origin, _)) =
            tokio::try_join!(TcpStream::connect(addr), listener.accept())?;

        let up_payload: Vec<u8> = (0..131_072).map(|i| (i % 199) as u8).collect();
        let down_payload: Vec<u8> = (0..98_304).map(|i| ((i * 3) % 197) as u8).collect();

        let cfg = IoUringConfig {
            enabled: false,
            ..Default::default()
        };
        let relay = tokio::spawn(async move {
            copy_tcp_with_config(&mut relay_a, &mut relay_b, Duration::from_secs(5), &cfg).await
        });

        let up_expected = up_payload.clone();
        let down_expected = down_payload.clone();
        let c_task = tokio::spawn(async move {
            client.write_all(&up_payload).await?;
            client.shutdown().await?;
            let mut got = Vec::new();
            client.read_to_end(&mut got).await?;
            assert_eq!(got, down_expected);
            Ok::<_, io::Error>(())
        });
        let o_task = tokio::spawn(async move {
            origin.write_all(&down_payload).await?;
            origin.shutdown().await?;
            let mut got = Vec::new();
            origin.read_to_end(&mut got).await?;
            assert_eq!(got, up_expected);
            Ok::<_, io::Error>(())
        });

        let backend = relay.await.unwrap()?;
        c_task.await.unwrap()?;
        o_task.await.unwrap()?;
        assert_ne!(backend, Backend::IoUring);
        Ok(())
    }

    #[tokio::test]
    async fn tcp_relay_is_cancellation_safe_when_dropped_mid_flight() -> io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;

        let (_client, (mut relay_a, _)) =
            tokio::try_join!(TcpStream::connect(addr), listener.accept())?;
        let (mut relay_b, (_origin, _)) =
            tokio::try_join!(TcpStream::connect(addr), listener.accept())?;

        let cfg = IoUringConfig {
            enabled: true,
            ..Default::default()
        };
        let handle = tokio::spawn(async move {
            copy_tcp_with_config(&mut relay_a, &mut relay_b, Duration::from_secs(30), &cfg).await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        handle.abort();
        let res = handle.await;
        assert!(res.is_err() && res.unwrap_err().is_cancelled());
        Ok(())
    }
}
