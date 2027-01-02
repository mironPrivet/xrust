//! Process, Android `package_name`, and UID socket lookup and routing matcher.
//!
//! On Linux/Android, resolves a socket's `(local, remote)` tuple via
//! `/proc/net/{tcp,tcp6,udp,udp6}`, maps the socket inode to `/proc/<pid>` for
//! `comm`/`exe`/`cmdline`, and resolves Android UIDs via
//! `/data/system/packages.list`. On non-Linux platforms, lookup safely returns
//! `None` while all parsers and [`ProcessMatcher`] remain available.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

use anyhow::Result;
use regex::RegexSet;
use serde::{Deserialize, Serialize};

/// Metadata about the local process owning a network connection.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessInfo {
    #[serde(default)]
    pub process_name: Option<String>,
    #[serde(default)]
    pub process_path: Option<String>,
    #[serde(default)]
    pub uid: Option<u32>,
    #[serde(default)]
    pub package_name: Option<String>,
}

impl ProcessInfo {
    pub fn is_empty(&self) -> bool {
        self.process_name.is_none()
            && self.process_path.is_none()
            && self.uid.is_none()
            && self.package_name.is_none()
    }
}

/// Transport protocol for socket-to-process lookup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocketProtocol {
    Tcp,
    Udp,
}

/// Parsed entry from `/proc/net/{tcp,tcp6,udp,udp6}`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcNetEntry {
    pub local_addr: SocketAddr,
    pub remote_addr: SocketAddr,
    pub uid: u32,
    pub inode: u64,
}

/// Looks up the owning local process for a socket on the current platform.
///
/// Returns `None` if the socket cannot be matched or on unsupported platforms.
#[cfg(target_os = "linux")]
pub fn lookup_process(
    proto: SocketProtocol,
    local: SocketAddr,
    remote: Option<SocketAddr>,
) -> Option<ProcessInfo> {
    let local = SocketAddr::new(local.ip().to_canonical(), local.port());
    let remote = remote.map(|r| SocketAddr::new(r.ip().to_canonical(), r.port()));

    // Fast path: Linux NETLINK_SOCK_DIAG O(1) kernel socket lookup when 4-tuple is known.
    let entry = netlink_lookup_socket(proto, local, remote).or_else(|| {
        let (path, ipv6) = match (proto, local.is_ipv6()) {
            (SocketProtocol::Tcp, false) => ("/proc/net/tcp", false),
            (SocketProtocol::Tcp, true) => ("/proc/net/tcp6", true),
            (SocketProtocol::Udp, false) => ("/proc/net/udp", false),
            (SocketProtocol::Udp, true) => ("/proc/net/udp6", true),
        };

        std::fs::read_to_string(path)
            .ok()
            .and_then(|content| find_proc_net_entry(&content, ipv6, local, remote))
            // Dual-stack IPv4 connections may appear in tcp6/udp6 as ::ffff:a.b.c.d.
            .or_else(|| {
                if !ipv6 {
                    let fallback_path = match proto {
                        SocketProtocol::Tcp => "/proc/net/tcp6",
                        SocketProtocol::Udp => "/proc/net/udp6",
                    };
                    std::fs::read_to_string(fallback_path)
                        .ok()
                        .and_then(|content| find_proc_net_entry(&content, true, local, remote))
                } else {
                    None
                }
            })
    })?;

    if entry.inode != 0
        && let Some(cached) = lookup_cached_inode(entry.inode, entry.uid)
    {
        return Some((*cached).clone());
    }

    let mut info = ProcessInfo {
        uid: Some(entry.uid),
        ..Default::default()
    };

    let mut extra_inodes = Vec::new();
    if entry.inode != 0
        && let Some((pid, discovered)) = find_pid_by_socket_inode(entry.inode, Some(entry.uid))
    {
        extra_inodes = discovered;
        let (proc_name, proc_path) = lookup_cached_pid(pid, entry.uid);
        info.process_name = proc_name;
        info.process_path = proc_path;
        if info.process_name.is_none()
            && let Some(path) = info.process_path.as_deref()
        {
            info.process_name = Path::new(path)
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_owned);
        }
    }

    info.package_name = lookup_cached_package(entry.uid);

    if entry.inode != 0 {
        store_cached_inodes(
            entry.inode,
            &extra_inodes,
            std::sync::Arc::new(info.clone()),
        );
    }

    Some(info)
}

/// Async helper that runs [`lookup_process`] off Tokio's async worker threads.
pub async fn lookup_process_async(
    proto: SocketProtocol,
    local: SocketAddr,
    remote: Option<SocketAddr>,
) -> Option<ProcessInfo> {
    #[cfg(target_os = "linux")]
    {
        tokio::task::spawn_blocking(move || lookup_process(proto, local, remote))
            .await
            .ok()
            .flatten()
    }
    #[cfg(not(target_os = "linux"))]
    {
        lookup_process(proto, local, remote)
    }
}

#[cfg(target_os = "linux")]
mod netlink_diag {
    use super::{ProcNetEntry, SocketProtocol};
    use std::cell::RefCell;
    use std::net::{IpAddr, SocketAddr};
    use std::os::fd::RawFd;

    const NETLINK_SOCK_DIAG: libc::c_int = 4;
    const SOCK_DIAG_BY_FAMILY: u16 = 20;
    const NLM_F_REQUEST: u16 = 0x01;
    const NLMSG_ERROR: u16 = 2;
    const MAX_RECV_ITERS: usize = 8;
    const MAX_SEND_EINTR_RETRIES: usize = 4;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct NlMsgHdr {
        nlmsg_len: u32,
        nlmsg_type: u16,
        nlmsg_flags: u16,
        nlmsg_seq: u32,
        nlmsg_pid: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct InetDiagSockId {
        idiag_sport: u16,
        idiag_dport: u16,
        idiag_src: [u8; 16],
        idiag_dst: [u8; 16],
        idiag_if: u32,
        idiag_cookie: [u32; 2],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct InetDiagReqV2 {
        sdiag_family: u8,
        sdiag_protocol: u8,
        idiag_ext: u8,
        pad: u8,
        idiag_states: u32,
        id: InetDiagSockId,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct InetDiagMsg {
        idiag_family: u8,
        idiag_state: u8,
        idiag_timer: u8,
        idiag_retrans: u8,
        id: InetDiagSockId,
        idiag_expires: u32,
        idiag_rqueue: u32,
        idiag_wqueue: u32,
        idiag_uid: u32,
        idiag_inode: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct DiagRequest {
        nlh: NlMsgHdr,
        req: InetDiagReqV2,
    }

    struct DiagSocket {
        fd: RawFd,
        seq: u32,
    }

    impl DiagSocket {
        fn open() -> Option<Self> {
            // SAFETY: standard Linux netlink socket creation with CLOEXEC.
            let fd = unsafe {
                libc::socket(
                    libc::AF_NETLINK,
                    libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                    NETLINK_SOCK_DIAG,
                )
            };
            if fd < 0 {
                return None;
            }
            let tv = libc::timeval {
                tv_sec: 0,
                tv_usec: 100_000, // 100ms recv timeout guard
            };
            // SAFETY: setting SO_RCVTIMEO on our newly opened socket fd.
            unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    (&tv as *const libc::timeval).cast(),
                    std::mem::size_of::<libc::timeval>() as libc::socklen_t,
                );
            }
            Some(Self { fd, seq: 1 })
        }

        /// Queries the kernel for an exact socket 4-tuple.
        ///
        /// Returns:
        /// - `Ok(Some((uid, inode)))` when the socket is found (socket synchronized).
        /// - `Ok(None)` on a clean `NLMSG_ERROR` with matching `nlmsg_seq` and `-ENOENT`
        ///   (socket not found, stream still synchronized).
        /// - `Err(())` on I/O error, timeout, unexpected sequence, or loop exhaustion
        ///   (caller MUST close and discard this `DiagSocket` to avoid permanent desync).
        fn query_exact(
            &mut self,
            proto: SocketProtocol,
            family: u8,
            src_ip: [u8; 16],
            src_port: u16,
            dst_ip: [u8; 16],
            dst_port: u16,
        ) -> Result<Option<(u32, u64)>, ()> {
            let seq = self.seq;
            self.seq = self.seq.wrapping_add(1).max(1);
            let msg = DiagRequest {
                nlh: NlMsgHdr {
                    nlmsg_len: std::mem::size_of::<DiagRequest>() as u32,
                    nlmsg_type: SOCK_DIAG_BY_FAMILY,
                    nlmsg_flags: NLM_F_REQUEST,
                    nlmsg_seq: seq,
                    nlmsg_pid: 0,
                },
                req: InetDiagReqV2 {
                    sdiag_family: family,
                    sdiag_protocol: match proto {
                        SocketProtocol::Tcp => libc::IPPROTO_TCP as u8,
                        SocketProtocol::Udp => libc::IPPROTO_UDP as u8,
                    },
                    idiag_ext: 0,
                    pad: 0,
                    idiag_states: !0u32,
                    id: InetDiagSockId {
                        idiag_sport: src_port.to_be(),
                        idiag_dport: dst_port.to_be(),
                        idiag_src: src_ip,
                        idiag_dst: dst_ip,
                        idiag_if: 0,
                        idiag_cookie: [u32::MAX, u32::MAX],
                    },
                },
            };

            let mut kernel_addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            kernel_addr.nl_family = libc::AF_NETLINK as u16;
            let mut sent = -1isize;
            for _ in 0..MAX_SEND_EINTR_RETRIES {
                // SAFETY: sending well-formed repr(C) netlink request to kernel pid 0.
                sent = unsafe {
                    libc::sendto(
                        self.fd,
                        (&msg as *const DiagRequest).cast(),
                        std::mem::size_of::<DiagRequest>(),
                        0,
                        (&kernel_addr as *const libc::sockaddr_nl).cast(),
                        std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                    )
                };
                if sent >= 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR)
                {
                    break;
                }
            }
            if sent != std::mem::size_of::<DiagRequest>() as isize {
                return Err(());
            }

            let mut buf = [0u8; 512];
            let hdr_len = std::mem::size_of::<NlMsgHdr>();
            let min_len = hdr_len + std::mem::size_of::<InetDiagMsg>();
            let err_min_len = hdr_len + std::mem::size_of::<libc::c_int>();

            for _ in 0..MAX_RECV_ITERS {
                // SAFETY: receiving netlink reply into stack buffer.
                let n = unsafe { libc::recv(self.fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
                if n < 0 {
                    if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    // Timeout (EAGAIN/EWOULDBLOCK) or I/O error: socket state is unknown.
                    return Err(());
                }
                let n = n as usize;
                if n < hdr_len {
                    return Err(());
                }
                // SAFETY: `n >= size_of::<NlMsgHdr>()`, read_unaligned handles any alignment.
                let nlh = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<NlMsgHdr>()) };
                if nlh.nlmsg_seq != seq {
                    // Drain stale delayed replies whose sequence is behind `seq` (wrap-safe).
                    let behind = seq.wrapping_sub(nlh.nlmsg_seq);
                    if behind > 0 && behind < (u32::MAX / 2) {
                        continue;
                    }
                    // Future or unexpected sequence number -> desynced.
                    return Err(());
                }
                if nlh.nlmsg_type == NLMSG_ERROR {
                    if n >= err_min_len {
                        // SAFETY: `n >= hdr_len + size_of::<libc::c_int>()`.
                        let err = unsafe {
                            std::ptr::read_unaligned(
                                buf.as_ptr().add(hdr_len).cast::<libc::c_int>(),
                            )
                        };
                        if err == -libc::ENOENT {
                            // Clean negative reply: socket not found, stream still synchronized.
                            return Ok(None);
                        }
                    }
                    return Err(());
                }
                if nlh.nlmsg_type == SOCK_DIAG_BY_FAMILY
                    && (nlh.nlmsg_len as usize) >= min_len
                    && n >= min_len
                {
                    // SAFETY: `n >= size_of::<NlMsgHdr>() + size_of::<InetDiagMsg>()`.
                    let diag = unsafe {
                        std::ptr::read_unaligned(buf.as_ptr().add(hdr_len).cast::<InetDiagMsg>())
                    };
                    return Ok(Some((diag.idiag_uid, u64::from(diag.idiag_inode))));
                }
                return Err(());
            }
            // Exhausted recv bound without observing our sequence -> reset socket.
            Err(())
        }
    }

    impl Drop for DiagSocket {
        fn drop(&mut self) {
            // SAFETY: closing owned netlink fd.
            unsafe {
                libc::close(self.fd);
            }
        }
    }

    thread_local! {
        static TL_DIAG: RefCell<Option<Option<DiagSocket>>> = const { RefCell::new(None) };
    }

    pub(super) fn lookup(
        proto: SocketProtocol,
        local: SocketAddr,
        remote: Option<SocketAddr>,
    ) -> Option<ProcNetEntry> {
        let rem = remote?;
        TL_DIAG.with(|cell| {
            let mut slot = cell.borrow_mut();
            let res = {
                let sock = slot.get_or_insert_with(DiagSocket::open).as_mut()?;
                match (local.ip(), rem.ip()) {
                    (IpAddr::V4(l4), IpAddr::V4(r4)) => {
                        let mut src = [0u8; 16];
                        let mut dst = [0u8; 16];
                        src[..4].copy_from_slice(&l4.octets());
                        dst[..4].copy_from_slice(&r4.octets());
                        match sock.query_exact(
                            proto,
                            libc::AF_INET as u8,
                            src,
                            local.port(),
                            dst,
                            rem.port(),
                        ) {
                            Ok(Some(found)) => Ok(Some(found)),
                            Ok(None) => {
                                // Dual-stack IPv6 socket holding an IPv4-mapped connection.
                                let l6 = l4.to_ipv6_mapped().octets();
                                let r6 = r4.to_ipv6_mapped().octets();
                                sock.query_exact(
                                    proto,
                                    libc::AF_INET6 as u8,
                                    l6,
                                    local.port(),
                                    r6,
                                    rem.port(),
                                )
                            }
                            Err(()) => Err(()),
                        }
                    }
                    (IpAddr::V6(l6), IpAddr::V6(r6)) => sock.query_exact(
                        proto,
                        libc::AF_INET6 as u8,
                        l6.octets(),
                        local.port(),
                        r6.octets(),
                        rem.port(),
                    ),
                    (IpAddr::V4(l4), IpAddr::V6(r6)) => sock.query_exact(
                        proto,
                        libc::AF_INET6 as u8,
                        l4.to_ipv6_mapped().octets(),
                        local.port(),
                        r6.octets(),
                        rem.port(),
                    ),
                    (IpAddr::V6(l6), IpAddr::V4(r4)) => sock.query_exact(
                        proto,
                        libc::AF_INET6 as u8,
                        l6.octets(),
                        local.port(),
                        r4.to_ipv6_mapped().octets(),
                        rem.port(),
                    ),
                }
            };
            match res {
                Ok(Some((uid, inode))) => Some(ProcNetEntry {
                    local_addr: local,
                    remote_addr: rem,
                    uid,
                    inode,
                }),
                Ok(None) => None,
                Err(()) => {
                    // Desynced or errored netlink socket: close and clear so next lookup reopens.
                    *slot = None;
                    None
                }
            }
        })
    }
}

#[cfg(target_os = "linux")]
fn netlink_lookup_socket(
    proto: SocketProtocol,
    local: SocketAddr,
    remote: Option<SocketAddr>,
) -> Option<ProcNetEntry> {
    netlink_diag::lookup(proto, local, remote)
}

#[cfg(target_os = "linux")]
const INODE_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(2);
#[cfg(target_os = "linux")]
const INODE_CACHE_MAX: usize = 4096;
#[cfg(target_os = "linux")]
const PID_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(5);
#[cfg(target_os = "linux")]
const PID_CACHE_MAX: usize = 2048;
#[cfg(target_os = "linux")]
const MAX_CACHED_PID_PROBES: usize = 64;
#[cfg(target_os = "linux")]
const MAX_OPPORTUNISTIC_INODES: usize = 64;

#[cfg(target_os = "linux")]
fn inode_cache()
-> &'static std::sync::RwLock<HashMap<u64, (std::time::Instant, std::sync::Arc<ProcessInfo>)>> {
    static CACHE: std::sync::OnceLock<
        std::sync::RwLock<HashMap<u64, (std::time::Instant, std::sync::Arc<ProcessInfo>)>>,
    > = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::RwLock::new(HashMap::new()))
}

#[cfg(target_os = "linux")]
fn lookup_cached_inode(inode: u64, uid: u32) -> Option<std::sync::Arc<ProcessInfo>> {
    let guard = inode_cache().read().ok()?;
    let (ts, info) = guard.get(&inode)?;
    (ts.elapsed() < INODE_CACHE_TTL && info.uid == Some(uid)).then(|| std::sync::Arc::clone(info))
}

#[cfg(target_os = "linux")]
fn store_cached_inodes(
    primary_inode: u64,
    extra_inodes: &[u64],
    info: std::sync::Arc<ProcessInfo>,
) {
    if let Ok(mut guard) = inode_cache().write() {
        let now = std::time::Instant::now();
        let needed = 1usize.saturating_add(extra_inodes.len());
        if guard.len().saturating_add(needed) > INODE_CACHE_MAX {
            guard.retain(|_, (ts, _)| now.saturating_duration_since(*ts) < INODE_CACHE_TTL);
            if guard.len().saturating_add(needed) > INODE_CACHE_MAX {
                guard.clear();
            }
        }
        for &inode in extra_inodes {
            if guard.len().saturating_add(1) >= INODE_CACHE_MAX {
                break;
            }
            if inode != 0 && inode != primary_inode {
                guard.insert(inode, (now, std::sync::Arc::clone(&info)));
            }
        }
        if primary_inode != 0 {
            guard.insert(primary_inode, (now, info));
        }
    }
}

#[cfg(target_os = "linux")]
type PidMeta = (Option<String>, Option<String>);

#[cfg(target_os = "linux")]
struct PidCacheEntry {
    updated_at: std::time::Instant,
    uid: u32,
    meta: PidMeta,
}

#[cfg(target_os = "linux")]
fn pid_cache() -> &'static std::sync::RwLock<HashMap<u32, PidCacheEntry>> {
    static CACHE: std::sync::OnceLock<std::sync::RwLock<HashMap<u32, PidCacheEntry>>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::RwLock::new(HashMap::new()))
}

#[cfg(target_os = "linux")]
fn lookup_cached_pid(pid: u32, uid: u32) -> PidMeta {
    if let Ok(guard) = pid_cache().read()
        && let Some(entry) = guard.get(&pid)
        && entry.uid == uid
        && entry.updated_at.elapsed() < PID_CACHE_TTL
    {
        return entry.meta.clone();
    }
    let name = read_proc_comm(pid);
    let path = read_proc_exe(pid).or_else(|| read_proc_cmdline_argv0(pid));
    let meta = (name, path);
    if let Ok(mut guard) = pid_cache().write() {
        let now = std::time::Instant::now();
        if guard.len() >= PID_CACHE_MAX {
            guard.retain(|_, e| now.saturating_duration_since(e.updated_at) < PID_CACHE_TTL);
            if guard.len() >= PID_CACHE_MAX {
                guard.clear();
            }
        }
        guard.insert(
            pid,
            PidCacheEntry {
                updated_at: now,
                uid,
                meta: meta.clone(),
            },
        );
    }
    meta
}

#[cfg(target_os = "linux")]
fn recent_cached_pids(uid: Option<u32>) -> Vec<u32> {
    let Ok(guard) = pid_cache().read() else {
        return Vec::new();
    };
    if guard.is_empty() {
        return Vec::new();
    }
    let now = std::time::Instant::now();
    let mut candidates: Vec<(std::time::Instant, u32)> = guard
        .iter()
        .filter_map(|(&pid, entry)| {
            if now.saturating_duration_since(entry.updated_at) >= PID_CACHE_TTL {
                return None;
            }
            if let Some(expected_uid) = uid
                && entry.uid != expected_uid
            {
                return None;
            }
            Some((entry.updated_at, pid))
        })
        .collect();
    if candidates.len() > MAX_CACHED_PID_PROBES {
        candidates.select_nth_unstable_by(MAX_CACHED_PID_PROBES, |a, b| b.0.cmp(&a.0));
        candidates.truncate(MAX_CACHED_PID_PROBES);
    }
    candidates.sort_unstable_by(|a, b| b.0.cmp(&a.0));
    candidates.into_iter().map(|(_, pid)| pid).collect()
}

#[cfg(target_os = "linux")]
struct PackagesCache {
    checked_at: Option<std::time::Instant>,
    mtime: Option<std::time::SystemTime>,
    exists: bool,
    packages: HashMap<u32, String>,
}

#[cfg(target_os = "linux")]
fn lookup_cached_package(uid: u32) -> Option<String> {
    use std::sync::{OnceLock, RwLock};
    use std::time::{Duration, Instant};
    const PATH: &str = "/data/system/packages.list";
    const NEG_TTL: Duration = Duration::from_secs(60);
    const STAT_TTL: Duration = Duration::from_secs(5);
    static CACHE: OnceLock<RwLock<PackagesCache>> = OnceLock::new();

    let lock = CACHE.get_or_init(|| {
        RwLock::new(PackagesCache {
            checked_at: None,
            mtime: None,
            exists: false,
            packages: HashMap::new(),
        })
    });

    let now = Instant::now();
    if let Ok(guard) = lock.read()
        && let Some(checked) = guard.checked_at
    {
        let age = now.saturating_duration_since(checked);
        if !guard.exists && age < NEG_TTL {
            return None;
        }
        if guard.exists && age < STAT_TTL {
            return lookup_package_for_uid(&guard.packages, uid);
        }
    }

    let Ok(meta) = std::fs::metadata(PATH) else {
        if let Ok(mut guard) = lock.write() {
            guard.checked_at = Some(now);
            guard.exists = false;
            guard.mtime = None;
            guard.packages.clear();
        }
        return None;
    };
    let mtime = meta.modified().ok();

    if let Ok(guard) = lock.read()
        && guard.exists
        && mtime.is_some()
        && guard.mtime == mtime
    {
        let result = lookup_package_for_uid(&guard.packages, uid);
        drop(guard);
        if let Ok(mut guard) = lock.write() {
            guard.checked_at = Some(now);
        }
        return result;
    }

    let Ok(content) = std::fs::read_to_string(PATH) else {
        if let Ok(mut guard) = lock.write() {
            guard.checked_at = Some(now);
            guard.exists = false;
            guard.mtime = None;
            guard.packages.clear();
        }
        return None;
    };
    let packages = parse_packages_list(&content);
    let result = lookup_package_for_uid(&packages, uid);
    if let Ok(mut guard) = lock.write() {
        guard.checked_at = Some(now);
        guard.exists = true;
        guard.mtime = mtime;
        guard.packages = packages;
    }
    result
}

#[cfg(not(target_os = "linux"))]
pub fn lookup_process(
    _proto: SocketProtocol,
    _local: SocketAddr,
    _remote: Option<SocketAddr>,
) -> Option<ProcessInfo> {
    None
}

#[cfg(any(target_os = "linux", test))]
#[inline]
fn parse_ascii_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut val = 0u64;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(val)
}

#[cfg(any(target_os = "linux", test))]
#[inline]
fn parse_ascii_u32(bytes: &[u8]) -> Option<u32> {
    u32::try_from(parse_ascii_u64(bytes)?).ok()
}

/// Parses a Linux `/proc/<pid>/fd/<n>` symlink target of the form `socket:[<inode>]`.
#[cfg(any(target_os = "linux", test))]
#[inline]
fn parse_socket_inode_link(bytes: &[u8]) -> Option<u64> {
    let rest = bytes.strip_prefix(b"socket:[")?.strip_suffix(b"]")?;
    parse_ascii_u64(rest)
}

/// Formats `pid` as a NUL-terminated decimal string into `buf`, returning its byte length
/// excluding the trailing NUL.
#[cfg(any(target_os = "linux", test))]
#[inline]
fn format_pid_cstr(pid: u32, buf: &mut [u8; 32]) -> usize {
    let mut tmp = [0u8; 10];
    let mut n = pid;
    let mut i = 0;
    loop {
        tmp[i] = b'0' + (n % 10) as u8;
        i += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    for j in 0..i {
        buf[j] = tmp[i - 1 - j];
    }
    buf[i] = 0;
    i
}

#[cfg(target_os = "linux")]
struct OwnedRawFd(libc::c_int);

#[cfg(target_os = "linux")]
impl OwnedRawFd {
    #[inline]
    fn fd(&self) -> libc::c_int {
        self.0
    }

    #[inline]
    fn into_raw(self) -> libc::c_int {
        let fd = self.0;
        std::mem::forget(self);
        fd
    }
}

#[cfg(target_os = "linux")]
impl Drop for OwnedRawFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: closing owned file descriptor.
            unsafe {
                libc::close(self.0);
            }
        }
    }
}

#[cfg(target_os = "linux")]
struct OwnedDir {
    dir: *mut libc::DIR,
    fd: libc::c_int,
}

#[cfg(target_os = "linux")]
impl OwnedDir {
    /// Takes ownership of `fd`. On success, `closedir` closes `fd` on drop.
    /// On failure, `fd` is closed immediately and `None` is returned.
    fn from_owned_fd(fd: OwnedRawFd) -> Option<Self> {
        let raw = fd.into_raw();
        if raw < 0 {
            return None;
        }
        // SAFETY: `raw` is an open directory fd; ownership transfers to `fdopendir` on success.
        let dir = unsafe { libc::fdopendir(raw) };
        if dir.is_null() {
            // SAFETY: `fdopendir` failed, so ownership did not transfer; close `raw`.
            unsafe {
                libc::close(raw);
            }
            None
        } else {
            Some(Self { dir, fd: raw })
        }
    }

    #[inline]
    fn fd(&self) -> libc::c_int {
        self.fd
    }
}

#[cfg(target_os = "linux")]
impl Drop for OwnedDir {
    fn drop(&mut self) {
        // SAFETY: `self.dir` is a valid non-null `DIR*` from `fdopendir`; `closedir` also closes `self.fd`.
        unsafe {
            libc::closedir(self.dir);
        }
    }
}

#[cfg(target_os = "linux")]
#[inline]
fn stat_matches_uid(
    proc_fd: libc::c_int,
    name_cstr: *const libc::c_char,
    expected_uid: u32,
) -> bool {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `proc_fd` is open `/proc`, `name_cstr` is a NUL-terminated entry name.
    let rc = unsafe { libc::fstatat(proc_fd, name_cstr, &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    rc == 0 && st.st_uid == expected_uid as libc::uid_t
}

/// Scans `/proc/<pid>/fd` (relative to `proc_fd`) for `socket:[target_inode]` using
/// `openat` + `fdopendir` + `readdir` + `readlinkat` into a stack buffer (0 heap allocs/FD).
///
/// If `uid_filter` is `Some(u)`, checks `fstatat` on `/proc/<pid>` first and skips the PID
/// when `st_uid != u`. On match, `discovered_inodes` contains up to `MAX_OPPORTUNISTIC_INODES`
/// other socket inodes observed in this PID's fd table.
#[cfg(target_os = "linux")]
fn scan_pid_fds(
    proc_fd: libc::c_int,
    pid: u32,
    uid_filter: Option<u32>,
    target_inode: u64,
    discovered_inodes: &mut Vec<u64>,
) -> bool {
    let mut path_buf = [0u8; 32];
    let pid_len = format_pid_cstr(pid, &mut path_buf);

    if let Some(expected_uid) = uid_filter
        && !stat_matches_uid(
            proc_fd,
            path_buf.as_ptr().cast::<libc::c_char>(),
            expected_uid,
        )
    {
        return false;
    }

    // Build "<pid>/fd\0" on the stack (max 10 + 4 = 14 bytes <= 32).
    path_buf[pid_len..pid_len + 4].copy_from_slice(b"/fd\0");
    // SAFETY: `proc_fd` is open `/proc`, `path_buf` is NUL-terminated `"<pid>/fd\0"`.
    let raw_fd = unsafe {
        libc::openat(
            proc_fd,
            path_buf.as_ptr().cast::<libc::c_char>(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        return false;
    }
    let Some(fd_dir) = OwnedDir::from_owned_fd(OwnedRawFd(raw_fd)) else {
        return false;
    };

    discovered_inodes.clear();
    let mut link_buf = [0u8; 64];
    loop {
        // SAFETY: `fd_dir.dir` is a valid exclusively owned `DIR*`.
        let ent = unsafe { libc::readdir(fd_dir.dir) };
        if ent.is_null() {
            break;
        }
        // SAFETY: `ent` is non-null; `d_name` is a NUL-terminated C string.
        let d_name_ptr = unsafe { (*ent).d_name.as_ptr() };
        let first_byte = unsafe { *(d_name_ptr.cast::<u8>()) };
        if !first_byte.is_ascii_digit() {
            continue;
        }
        // SAFETY: `fd_dir.fd()` is open `<pid>/fd`, `d_name_ptr` is NUL-terminated, `link_buf` is 64 B.
        let n = unsafe {
            libc::readlinkat(
                fd_dir.fd(),
                d_name_ptr,
                link_buf.as_mut_ptr().cast::<libc::c_char>(),
                link_buf.len(),
            )
        };
        if n <= 0 {
            continue;
        }
        let Some(inode) = parse_socket_inode_link(&link_buf[..n as usize]) else {
            continue;
        };
        if inode == target_inode {
            return true;
        }
        if inode != 0 && discovered_inodes.len() < MAX_OPPORTUNISTIC_INODES {
            discovered_inodes.push(inode);
        }
    }
    false
}

#[cfg(target_os = "linux")]
fn find_pid_by_socket_inode(inode: u64, uid: Option<u32>) -> Option<(u32, Vec<u64>)> {
    // SAFETY: static NUL-terminated path with standard directory flags.
    let raw_proc_fd = unsafe {
        libc::open(
            b"/proc\0".as_ptr().cast::<libc::c_char>(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw_proc_fd < 0 {
        return None;
    }
    let proc_fd = OwnedRawFd(raw_proc_fd);
    let mut discovered = Vec::new();

    // Fast path: probe recently matched PIDs from `pid_cache` before scanning `/proc`.
    let probed_pids = recent_cached_pids(uid);
    for &pid in &probed_pids {
        if scan_pid_fds(proc_fd.fd(), pid, uid, inode, &mut discovered) {
            return Some((pid, discovered));
        }
    }

    let proc_dir = OwnedDir::from_owned_fd(proc_fd)?;
    loop {
        // SAFETY: `proc_dir.dir` is a valid exclusively owned `DIR*`.
        let ent = unsafe { libc::readdir(proc_dir.dir) };
        if ent.is_null() {
            break;
        }
        // SAFETY: `ent` is non-null; `d_name` is a NUL-terminated C string.
        let d_name_ptr = unsafe { (*ent).d_name.as_ptr() };
        let first_byte = unsafe { *(d_name_ptr.cast::<u8>()) };
        if !first_byte.is_ascii_digit() {
            continue;
        }
        // SAFETY: `d_name_ptr` is NUL-terminated within `dirent::d_name`.
        let name_bytes = unsafe { std::ffi::CStr::from_ptr(d_name_ptr).to_bytes() };
        let Some(pid) = parse_ascii_u32(name_bytes) else {
            continue;
        };
        if probed_pids.contains(&pid) {
            continue;
        }
        if let Some(expected_uid) = uid
            && !stat_matches_uid(proc_dir.fd(), d_name_ptr, expected_uid)
        {
            continue;
        }
        // UID already verified via fstatat above; skip redundant stat inside scan_pid_fds.
        if scan_pid_fds(proc_dir.fd(), pid, None, inode, &mut discovered) {
            return Some((pid, discovered));
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn read_proc_comm(pid: u32) -> Option<String> {
    let raw = std::fs::read_to_string(format!("/proc/{pid}/comm")).ok()?;
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

#[cfg(target_os = "linux")]
fn read_proc_exe(pid: u32) -> Option<String> {
    let link = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    link.to_str().map(str::to_owned)
}

#[cfg(target_os = "linux")]
fn read_proc_cmdline_argv0(pid: u32) -> Option<String> {
    let bytes = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let argv0 = bytes.split(|&b| b == 0).next()?;
    let s = std::str::from_utf8(argv0).ok()?.trim();
    (!s.is_empty()).then(|| s.to_owned())
}

/// Parses a single data line from `/proc/net/{tcp,tcp6,udp,udp6}`.
pub fn parse_proc_net_line(line: &str, ipv6: bool) -> Option<ProcNetEntry> {
    let mut cols = line.split_whitespace();
    let slot = cols.next()?;
    if !slot.ends_with(':') {
        return None;
    }
    let local_tok = cols.next()?;
    let remote_tok = cols.next()?;
    let uid_tok = cols.nth(4)?;
    let inode_tok = cols.nth(1)?;
    let local_addr = parse_proc_net_addr(local_tok, ipv6)?;
    let remote_addr = parse_proc_net_addr(remote_tok, ipv6)?;
    let uid = uid_tok.parse::<u32>().ok()?;
    let inode = inode_tok.parse::<u64>().ok()?;
    Some(ProcNetEntry {
        local_addr,
        remote_addr,
        uid,
        inode,
    })
}

fn parse_proc_net_addr(token: &str, ipv6: bool) -> Option<SocketAddr> {
    let (ip_hex, port_hex) = token.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if !ipv6 {
        if ip_hex.len() != 8 {
            return None;
        }
        let raw = u32::from_str_radix(ip_hex, 16).ok()?;
        // `/proc/net/tcp` prints IPv4 addresses as a host-endian 32-bit hex word.
        let octets = raw.to_ne_bytes();
        let ip = Ipv4Addr::from(octets);
        Some(SocketAddr::new(IpAddr::V4(ip), port))
    } else {
        if ip_hex.len() != 32 {
            return None;
        }
        let mut octets = [0u8; 16];
        for i in 0..4 {
            let word = u32::from_str_radix(&ip_hex[i * 8..(i + 1) * 8], 16).ok()?;
            octets[i * 4..(i + 1) * 4].copy_from_slice(&word.to_ne_bytes());
        }
        let ip = Ipv6Addr::from(octets).to_canonical();
        Some(SocketAddr::new(ip, port))
    }
}

#[inline]
fn format_hex_port(port: u16) -> [u8; 5] {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    [
        b':',
        HEX[((port >> 12) & 0xF) as usize],
        HEX[((port >> 8) & 0xF) as usize],
        HEX[((port >> 4) & 0xF) as usize],
        HEX[(port & 0xF) as usize],
    ]
}

/// Finds the best matching entry in `/proc/net/{tcp,tcp6,udp,udp6}` content.
///
/// Prefers an exact `(local, remote)` match; for unconnected UDP sockets (or
/// when `remote` is `None`), falls back to matching `local` (or `0.0.0.0:<port>`
/// / `[::]:<port>`).
pub fn find_proc_net_entry(
    content: &str,
    ipv6: bool,
    local: SocketAddr,
    remote: Option<SocketAddr>,
) -> Option<ProcNetEntry> {
    let local = SocketAddr::new(local.ip().to_canonical(), local.port());
    let remote = remote.map(|r| SocketAddr::new(r.ip().to_canonical(), r.port()));
    let port_suffix = format_hex_port(local.port());
    let expected_local_len = if ipv6 { 37 } else { 13 }; // 32 + 5 or 8 + 5
    let mut fallback: Option<ProcNetEntry> = None;

    for line in content.lines().skip(1) {
        // Pre-filter by local `:XXXX` hex port before parsing IPs/uid/inode.
        let mut cols = line.split_whitespace();
        let Some(_slot) = cols.next() else {
            continue;
        };
        let Some(local_tok) = cols.next() else {
            continue;
        };
        if local_tok.len() != expected_local_len
            || !local_tok.as_bytes()[expected_local_len - 5..].eq_ignore_ascii_case(&port_suffix)
        {
            continue;
        }
        let Some(entry) = parse_proc_net_line(line, ipv6) else {
            continue;
        };
        if entry.local_addr == local {
            if let Some(rem) = remote {
                if entry.remote_addr == rem {
                    return Some(entry);
                }
                if entry.remote_addr.port() == 0 && entry.remote_addr.ip().is_unspecified() {
                    fallback = Some(entry);
                }
            } else {
                return Some(entry);
            }
        } else if entry.local_addr.port() == local.port()
            && entry.local_addr.ip().is_unspecified()
            && fallback.is_none()
        {
            fallback = Some(entry);
        }
    }
    fallback
}

/// Parses Android `/data/system/packages.list` into a `uid -> package_name` map.
///
/// Each line has the format:
/// `<package_name> <uid> <debuggable> <data_dir> <seinfo> ...`
pub fn parse_packages_list(content: &str) -> HashMap<u32, String> {
    let mut map = HashMap::new();
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let (Some(pkg), Some(uid_str)) = (parts.next(), parts.next()) else {
            continue;
        };
        if let Ok(uid) = uid_str.parse::<u32>() {
            map.entry(uid).or_insert_with(|| pkg.to_owned());
        }
    }
    map
}

/// Resolves an Android UID to a package name, normalizing multi-user UIDs
/// (`uid % 100_000`) when an exact match is not present.
pub fn lookup_package_for_uid(packages: &HashMap<u32, String>, uid: u32) -> Option<String> {
    const PER_USER_RANGE: u32 = 100_000;
    packages
        .get(&uid)
        .or_else(|| packages.get(&(uid % PER_USER_RANGE)))
        .cloned()
}

/// Serializable routing rule configuration for process/package/UID matching.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessMatchConfig {
    #[serde(default)]
    pub process_name: Vec<String>,
    #[serde(default)]
    pub package_name: Vec<String>,
    #[serde(default)]
    pub uid: Vec<u32>,
}

/// Compiled matcher for routing rules filtering on `process_name`,
/// `package_name`, and/or `uid`.
#[derive(Clone, Debug, Default)]
pub struct ProcessMatcher {
    process_names: HashSet<String>,
    process_regexes: Option<RegexSet>,
    package_names: HashSet<String>,
    package_regexes: Option<RegexSet>,
    uids: HashSet<u32>,
}

impl ProcessMatcher {
    /// Compiles a matcher from raw `process_name`, `package_name`, and `uid`
    /// lists. Entries prefixed with `regexp:` are compiled as regular
    /// expressions.
    pub fn compile(
        process_names: Vec<String>,
        package_names: Vec<String>,
        uids: Vec<u32>,
    ) -> Result<Self> {
        let (proc_exact, proc_re) = split_exact_and_regex(process_names, true)?;
        let (pkg_exact, pkg_re) = split_exact_and_regex(package_names, false)?;
        let uids: HashSet<u32> = uids.into_iter().collect();
        Ok(Self {
            process_names: proc_exact,
            process_regexes: proc_re,
            package_names: pkg_exact,
            package_regexes: pkg_re,
            uids,
        })
    }

    pub fn from_config(config: ProcessMatchConfig) -> Result<Self> {
        Self::compile(config.process_name, config.package_name, config.uid)
    }

    pub fn is_empty(&self) -> bool {
        self.process_names.is_empty()
            && self.process_regexes.is_none()
            && self.package_names.is_empty()
            && self.package_regexes.is_none()
            && self.uids.is_empty()
    }

    /// Returns `true` if `info` satisfies every configured criterion in this
    /// matcher (logical AND across non-empty fields, logical OR within each
    /// field).
    pub fn matches(&self, info: &ProcessInfo) -> bool {
        if !self.process_names.is_empty() || self.process_regexes.is_some() {
            let mut matched = false;
            if let Some(name) = info.process_name.as_deref()
                && self.matches_process_str(name)
            {
                matched = true;
            }
            if !matched && let Some(path) = info.process_path.as_deref() {
                if self.matches_process_str(path) {
                    matched = true;
                } else if let Some(base) = Path::new(path).file_name().and_then(|n| n.to_str())
                    && self.matches_process_str(base)
                {
                    matched = true;
                }
            }
            if !matched {
                return false;
            }
        }

        if !self.package_names.is_empty() || self.package_regexes.is_some() {
            let Some(pkg) = info.package_name.as_deref() else {
                return false;
            };
            let matched = self.package_names.contains(pkg)
                || self
                    .package_regexes
                    .as_ref()
                    .is_some_and(|re| re.is_match(pkg));
            if !matched {
                return false;
            }
        }

        if !self.uids.is_empty() {
            let Some(uid) = info.uid else {
                return false;
            };
            if !self.uids.contains(&uid) {
                return false;
            }
        }

        true
    }

    #[inline]
    fn matches_process_str(&self, value: &str) -> bool {
        if !self.process_names.is_empty() {
            let hit = if !value.bytes().any(|b| b.is_ascii_uppercase()) {
                self.process_names.contains(value)
            } else if value.len() <= 256 {
                let mut stack = [0u8; 256];
                let lower = &mut stack[..value.len()];
                lower.copy_from_slice(value.as_bytes());
                lower.make_ascii_lowercase();
                // ASCII case folding preserves UTF-8 validity.
                let s = std::str::from_utf8(lower).unwrap();
                self.process_names.contains(s)
            } else {
                self.process_names.contains(&value.to_ascii_lowercase())
            };
            if hit {
                return true;
            }
        }
        self.process_regexes
            .as_ref()
            .is_some_and(|re| re.is_match(value))
    }
}

fn split_exact_and_regex(
    items: Vec<String>,
    lowercase_exact: bool,
) -> Result<(HashSet<String>, Option<RegexSet>)> {
    let mut exact = HashSet::new();
    let mut patterns = Vec::new();
    for item in items.into_iter().filter(|s| !s.is_empty()) {
        if let Some(pat) = item.strip_prefix("regexp:") {
            patterns.push(pat.to_owned());
        } else if lowercase_exact {
            exact.insert(item.to_ascii_lowercase());
        } else {
            exact.insert(item);
        }
    }
    let regexes = (!patterns.is_empty())
        .then(|| RegexSet::new(&patterns))
        .transpose()?;
    Ok((exact, regexes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_tcp_v4_lines() {
        // On little-endian hosts, 127.0.0.1 is 0100007F; 1.1.1.1 is 01010101.
        let local_hex = format!("{:08X}", u32::from_ne_bytes([127, 0, 0, 1]));
        let remote_hex = format!("{:08X}", u32::from_ne_bytes([1, 1, 1, 1]));
        let content = format!(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
               0: {local_hex}:D431 {remote_hex}:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 54321 1 00000000\n"
        );
        let entry = find_proc_net_entry(
            &content,
            false,
            "127.0.0.1:54321".parse().unwrap(),
            Some("1.1.1.1:443".parse().unwrap()),
        )
        .unwrap();
        assert_eq!(entry.local_addr, "127.0.0.1:54321".parse().unwrap());
        assert_eq!(entry.remote_addr, "1.1.1.1:443".parse().unwrap());
        assert_eq!(entry.uid, 1000);
        assert_eq!(entry.inode, 54321);
    }

    #[test]
    fn parses_proc_net_tcp6_lines() {
        // ::1 in four 32-bit host-endian words.
        let ip6: Ipv6Addr = "::1".parse().unwrap();
        let oct = ip6.octets();
        let mut hex = String::new();
        for i in 0..4 {
            let w =
                u32::from_ne_bytes([oct[i * 4], oct[i * 4 + 1], oct[i * 4 + 2], oct[i * 4 + 3]]);
            hex.push_str(&format!("{w:08X}"));
        }
        let line = format!(
            "   0: {hex}:1F90 {hex}:0050 01 00000000:00000000 00:00000000 00000000 10123        0 98765"
        );
        let entry = parse_proc_net_line(&line, true).unwrap();
        assert_eq!(entry.local_addr, "[::1]:8080".parse().unwrap());
        assert_eq!(entry.remote_addr, "[::1]:80".parse().unwrap());
        assert_eq!(entry.uid, 10123);
        assert_eq!(entry.inode, 98765);
    }

    #[test]
    fn parses_android_packages_list_and_multiuser_uid() {
        let content = "\
com.android.chrome 10123 0 /data/user/0/com.android.chrome default:targetSdkVersion=34 none 0 1
org.telegram.messenger 10145 0 /data/user/0/org.telegram.messenger default none 0 1
";
        let map = parse_packages_list(content);
        assert_eq!(
            lookup_package_for_uid(&map, 10123).as_deref(),
            Some("com.android.chrome")
        );
        // Work profile / secondary user UID (user 10 -> 10 * 100_000 + 10145).
        assert_eq!(
            lookup_package_for_uid(&map, 1_010_145).as_deref(),
            Some("org.telegram.messenger")
        );
        assert_eq!(lookup_package_for_uid(&map, 99999), None);
    }

    #[test]
    fn process_matcher_matches_name_path_package_uid_and_regex() {
        let matcher = ProcessMatcher::compile(
            vec!["curl".into(), "regexp:^python3\\.[0-9]+$".into()],
            vec!["com.android.chrome".into()],
            vec![10123],
        )
        .unwrap();

        let exact_ok = ProcessInfo {
            process_name: Some("CURL".into()),
            process_path: Some("/usr/bin/curl".into()),
            uid: Some(10123),
            package_name: Some("com.android.chrome".into()),
        };
        assert!(matcher.matches(&exact_ok));

        let regex_via_path = ProcessInfo {
            process_name: None,
            process_path: Some("/usr/bin/python3.12".into()),
            uid: Some(10123),
            package_name: Some("com.android.chrome".into()),
        };
        assert!(matcher.matches(&regex_via_path));

        // Wrong UID fails AND check.
        let wrong_uid = ProcessInfo {
            uid: Some(1000),
            ..exact_ok.clone()
        };
        assert!(!matcher.matches(&wrong_uid));

        // Missing package fails AND check.
        let missing_pkg = ProcessInfo {
            package_name: None,
            ..exact_ok
        };
        assert!(!matcher.matches(&missing_pkg));

        // Empty matcher matches everything.
        let empty = ProcessMatcher::default();
        assert!(empty.is_empty());
        assert!(empty.matches(&ProcessInfo::default()));

        // Regex-only matcher (empty process_names) works without lowercase table.
        let re_only =
            ProcessMatcher::compile(vec!["regexp:^MyApp-[0-9]+$".into()], vec![], vec![]).unwrap();
        assert!(re_only.matches(&ProcessInfo {
            process_name: Some("MyApp-42".into()),
            ..Default::default()
        }));
        assert!(!re_only.matches(&ProcessInfo {
            process_name: Some("myapp-42".into()),
            ..Default::default()
        }));
    }

    #[test]
    fn find_proc_net_entry_prefilters_ports_and_handles_fallback() {
        let local_hex = format!("{:08X}", u32::from_ne_bytes([10, 0, 0, 2]));
        let any_hex = format!("{:08X}", u32::from_ne_bytes([0, 0, 0, 0]));
        let remote_hex = format!("{:08X}", u32::from_ne_bytes([8, 8, 8, 8]));
        let content = format!(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
               0: {local_hex}:0050 {remote_hex}:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 11111\n\
               1: {any_hex}:1f90 {any_hex}:0000 07 00000000:00000000 00:00000000 00000000  1001        0 22222\n\
               2: {local_hex}:1F90 {remote_hex}:0035 01 00000000:00000000 00:00000000 00000000  1002        0 33333\n"
        );
        // Exact match wins over wildcard fallback even when wildcard appears earlier.
        let exact = find_proc_net_entry(
            &content,
            false,
            "10.0.0.2:8080".parse().unwrap(),
            Some("8.8.8.8:53".parse().unwrap()),
        )
        .unwrap();
        assert_eq!(exact.uid, 1002);
        assert_eq!(exact.inode, 33333);

        // Unmatched remote falls back to wildcard listener on matching lowercase hex port.
        let fb = find_proc_net_entry(
            &content,
            false,
            "10.0.0.9:8080".parse().unwrap(),
            Some("1.1.1.1:53".parse().unwrap()),
        )
        .unwrap();
        assert_eq!(fb.uid, 1001);
        assert_eq!(fb.inode, 22222);

        // Non-matching port returns None.
        assert!(
            find_proc_net_entry(&content, false, "10.0.0.2:9999".parse().unwrap(), None).is_none()
        );
    }

    #[test]
    fn parse_socket_inode_link_and_pid_cstr() {
        assert_eq!(parse_socket_inode_link(b"socket:[0]"), Some(0));
        assert_eq!(parse_socket_inode_link(b"socket:[54321]"), Some(54321));
        assert_eq!(
            parse_socket_inode_link(b"socket:[18446744073709551615]"),
            Some(u64::MAX)
        );
        assert_eq!(parse_socket_inode_link(b"socket:[]"), None);
        assert_eq!(parse_socket_inode_link(b"socket:[123a]"), None);
        assert_eq!(parse_socket_inode_link(b"socket:[123"), None);
        assert_eq!(parse_socket_inode_link(b"pipe:[12345]"), None);
        assert_eq!(parse_socket_inode_link(b"/dev/null"), None);

        assert_eq!(parse_ascii_u32(b"0"), Some(0));
        assert_eq!(parse_ascii_u32(b"4294967295"), Some(u32::MAX));
        assert_eq!(parse_ascii_u32(b"4294967296"), None);
        assert_eq!(parse_ascii_u32(b""), None);
        assert_eq!(parse_ascii_u32(b"self"), None);

        let mut buf = [0u8; 32];
        let len = format_pid_cstr(0, &mut buf);
        assert_eq!(&buf[..len], b"0");
        assert_eq!(buf[len], 0);

        let len = format_pid_cstr(12345, &mut buf);
        assert_eq!(&buf[..len], b"12345");
        assert_eq!(buf[len], 0);

        let len = format_pid_cstr(u32::MAX, &mut buf);
        assert_eq!(&buf[..len], b"4294967295");
        assert_eq!(buf[len], 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn inode_cache_shares_arc_across_primary_and_extra_inodes() {
        let primary = u64::MAX - 10_001;
        let extra = [u64::MAX - 10_002, u64::MAX - 10_003];
        let info = std::sync::Arc::new(ProcessInfo {
            process_name: Some("curl".into()),
            process_path: Some("/usr/bin/curl".into()),
            uid: Some(4242),
            package_name: Some("com.example.app".into()),
        });
        store_cached_inodes(primary, &extra, std::sync::Arc::clone(&info));

        let hit_primary = lookup_cached_inode(primary, 4242).expect("primary hit");
        let hit_extra0 = lookup_cached_inode(extra[0], 4242).expect("extra[0] hit");
        let hit_extra1 = lookup_cached_inode(extra[1], 4242).expect("extra[1] hit");
        assert!(std::sync::Arc::ptr_eq(&info, &hit_primary));
        assert!(std::sync::Arc::ptr_eq(&info, &hit_extra0));
        assert!(std::sync::Arc::ptr_eq(&info, &hit_extra1));
        // UID mismatch must miss.
        assert!(lookup_cached_inode(primary, 9999).is_none());
    }
}
