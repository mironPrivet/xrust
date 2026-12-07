//! OS network / route / local-IP change monitor for instant Fast Rebind.
//!
//! - Linux / Android: listens on a non-blocking `AF_NETLINK` (`NETLINK_ROUTE`)
//!   socket for `RTM_NEWADDR`, `RTM_DELADDR`, `RTM_NEWROUTE`, `RTM_DELROUTE`,
//!   `RTM_NEWLINK`, and `RTM_DELLINK` events via Tokio's `AsyncFd`, without
//!   modifying any host network configuration.
//! - Windows / macOS / other OS: compiles cleanly with platform hook stubs
//!   while manual `on_network_changed()` triggers work identically everywhere.
//! - OS bursts are coalesced/debounced (default 75 ms trailing-edge, 150 ms
//!   max-wait cap) so a single Wi-Fi <-> LTE handover fires one rebind.
//!   Manual calls via `embed::on_network_changed()` bypass debounce (0 ms).

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;

/// Default trailing-edge debounce window for coalescing OS netlink bursts.
pub const DEFAULT_DEBOUNCE: Duration = Duration::from_millis(75);
/// Maximum time a continuous stream of OS events can delay firing a rebind.
pub const DEFAULT_MAX_DEBOUNCE: Duration = Duration::from_millis(150);

/// High-level reason for a network change notification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeKind {
    Link,
    Address,
    Route,
    Overflow,
    Manual,
}

/// Spawns the platform network-change monitor as a cancellable Tokio task.
///
/// The task exits cleanly as soon as `shutdown` becomes `true` or its sender
/// is dropped. `on_change` is invoked at most once per debounced burst.
pub fn spawn(
    debounce: Duration,
    shutdown: watch::Receiver<bool>,
    on_change: Arc<dyn Fn(ChangeKind) + Send + Sync>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        run_platform_monitor(debounce, shutdown, on_change).await;
    })
}

/// Spawns the monitor with [`DEFAULT_DEBOUNCE`].
pub fn spawn_default(
    shutdown: watch::Receiver<bool>,
    on_change: Arc<dyn Fn(ChangeKind) + Send + Sync>,
) -> tokio::task::JoinHandle<()> {
    spawn(DEFAULT_DEBOUNCE, shutdown, on_change)
}

/// Coalesces rapid bursts of events from `events_rx` into a single callback
/// invocation after `debounce` of quiet time (or `max_wait` under sustained
/// bursts), exiting cleanly when `shutdown` fires or `events_rx` closes.
pub(crate) async fn run_debouncer(
    mut events_rx: tokio::sync::mpsc::Receiver<ChangeKind>,
    debounce: Duration,
    max_wait: Duration,
    mut shutdown: watch::Receiver<bool>,
    on_change: Arc<dyn Fn(ChangeKind) + Send + Sync>,
) {
    let mut pending: Option<ChangeKind> = None;
    let mut first_pending: Option<tokio::time::Instant> = None;
    let timer = tokio::time::sleep(Duration::from_secs(86400));
    tokio::pin!(timer);

    loop {
        if *shutdown.borrow() {
            return;
        }
        tokio::select! {
            biased;
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    return;
                }
            }
            maybe = events_rx.recv() => {
                let Some(kind) = maybe else {
                    if let Some(kind) = pending.take() {
                        on_change(kind);
                    }
                    return;
                };
                if debounce.is_zero() {
                    on_change(kind);
                    continue;
                }
                let now = tokio::time::Instant::now();
                if pending.is_none() {
                    first_pending = Some(now);
                }
                pending = Some(kind);
                let max_deadline = first_pending.unwrap_or(now) + max_wait.max(debounce);
                let next_deadline = (now + debounce).min(max_deadline);
                timer.as_mut().reset(next_deadline);
            }
            _ = &mut timer, if pending.is_some() => {
                if let Some(kind) = pending.take() {
                    first_pending = None;
                    on_change(kind);
                }
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod platform {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::io::unix::AsyncFd;
    use tokio::sync::{mpsc, watch};

    use super::{ChangeKind, DEFAULT_MAX_DEBOUNCE, run_debouncer};

    // Netlink route multicast groups (from <linux/rtnetlink.h>).
    const RTMGRP_LINK: u32 = 1;
    const RTMGRP_IPV4_IFADDR: u32 = 0x10;
    const RTMGRP_IPV4_ROUTE: u32 = 0x40;
    const RTMGRP_IPV6_IFADDR: u32 = 0x100;
    const RTMGRP_IPV6_ROUTE: u32 = 0x400;

    // Relevant rtnetlink message types (from <linux/rtnetlink.h>).
    const RTM_NEWLINK: u16 = 16;
    const RTM_DELLINK: u16 = 17;
    const RTM_NEWADDR: u16 = 20;
    const RTM_DELADDR: u16 = 21;
    const RTM_NEWROUTE: u16 = 24;
    const RTM_DELROUTE: u16 = 25;

    /// Parses one or more netlink messages from `buf` and returns the most
    /// specific network-change kind found, or `None` if no relevant RTM_*
    /// message is present.
    pub(crate) fn parse_netlink_messages(buf: &[u8]) -> Option<ChangeKind> {
        let hdr_len = std::mem::size_of::<libc::nlmsghdr>();
        let mut offset = 0usize;
        let mut found: Option<ChangeKind> = None;

        while offset + hdr_len <= buf.len() {
            // SAFETY: bounds checked above; `read_unaligned` handles arbitrary alignment.
            let hdr = unsafe {
                std::ptr::read_unaligned(buf.as_ptr().add(offset) as *const libc::nlmsghdr)
            };
            let msg_len = hdr.nlmsg_len as usize;
            if msg_len < hdr_len || offset.saturating_add(msg_len) > buf.len() {
                break;
            }
            match hdr.nlmsg_type {
                RTM_NEWADDR | RTM_DELADDR => found = Some(ChangeKind::Address),
                RTM_NEWROUTE | RTM_DELROUTE => {
                    if found != Some(ChangeKind::Address) {
                        found = Some(ChangeKind::Route);
                    }
                }
                RTM_NEWLINK | RTM_DELLINK => {
                    if found.is_none() {
                        found = Some(ChangeKind::Link);
                    }
                }
                _ => {}
            }
            // NLMSG_ALIGN(len) = (len + 3) & !3
            let aligned = (msg_len + 3) & !3;
            if aligned == 0 {
                break;
            }
            offset = offset.saturating_add(aligned);
        }
        found
    }

    fn open_netlink_socket() -> io::Result<OwnedFd> {
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a newly created valid file descriptor owned by us.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };

        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        addr.nl_pid = 0;
        addr.nl_groups = RTMGRP_LINK
            | RTMGRP_IPV4_IFADDR
            | RTMGRP_IPV4_ROUTE
            | RTMGRP_IPV6_IFADDR
            | RTMGRP_IPV6_ROUTE;

        let rc = unsafe {
            libc::bind(
                owned.as_raw_fd(),
                (&addr as *const libc::sockaddr_nl).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(owned)
    }

    pub(super) async fn run_platform_monitor(
        debounce: Duration,
        mut shutdown: watch::Receiver<bool>,
        on_change: Arc<dyn Fn(ChangeKind) + Send + Sync>,
    ) {
        let owned = match open_netlink_socket() {
            Ok(fd) => fd,
            Err(err) => {
                eprintln!("net_monitor: failed to open NETLINK_ROUTE socket: {err}");
                let _ = shutdown.wait_for(|&v| v).await;
                return;
            }
        };
        // SAFETY: `owned` is a valid non-blocking netlink fd exclusively owned by this `AsyncFd`.
        let async_fd = match unsafe { AsyncFd::register(owned) } {
            Ok(fd) => fd,
            Err(err) => {
                eprintln!("net_monitor: failed to register netlink fd with Tokio: {err}");
                let _ = shutdown.wait_for(|&v| v).await;
                return;
            }
        };

        let (tx, rx) = mpsc::channel::<ChangeKind>(32);
        let max_wait = DEFAULT_MAX_DEBOUNCE.max(debounce);
        let debouncer_shutdown = shutdown.clone();
        let debouncer = tokio::spawn(run_debouncer(
            rx,
            debounce,
            max_wait,
            debouncer_shutdown,
            on_change,
        ));

        let mut buf = vec![0u8; 8192];
        loop {
            if *shutdown.borrow() {
                break;
            }
            let mut guard = tokio::select! {
                biased;
                res = shutdown.changed() => {
                    if res.is_err() || *shutdown.borrow() {
                        break;
                    }
                    continue;
                }
                ready = async_fd.readable() => match ready {
                    Ok(g) => g,
                    Err(_) => break,
                }
            };

            let n = unsafe {
                libc::recv(
                    async_fd.as_raw_fd(),
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if n > 0 {
                if let Some(kind) = parse_netlink_messages(&buf[..n as usize]) {
                    let _ = tx.try_send(kind);
                }
            } else if n < 0 {
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::EAGAIN) => {
                        guard.clear_ready();
                    }
                    Some(libc::EINTR) => {}
                    Some(libc::ENOBUFS) => {
                        let _ = tx.try_send(ChangeKind::Overflow);
                    }
                    _ => break,
                }
            } else {
                break;
            }
        }

        drop(tx);
        let _ = debouncer.await;
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::sync::watch;

    use super::ChangeKind;

    // Platform stub for Windows (IP Helper `NotifyIpInterfaceChange` / `NotifyRouteChange2`).
    // Manual `embed::on_network_changed()` works immediately on all platforms.
    pub(super) async fn run_platform_monitor(
        _debounce: Duration,
        mut shutdown: watch::Receiver<bool>,
        _on_change: Arc<dyn Fn(ChangeKind) + Send + Sync>,
    ) {
        let _ = shutdown.wait_for(|&v| v).await;
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::sync::watch;

    use super::ChangeKind;

    // Platform stub for macOS (`SCDynamicStore` / `nw_path_monitor`).
    // Manual `embed::on_network_changed()` works immediately on all platforms.
    pub(super) async fn run_platform_monitor(
        _debounce: Duration,
        mut shutdown: watch::Receiver<bool>,
        _on_change: Arc<dyn Fn(ChangeKind) + Send + Sync>,
    ) {
        let _ = shutdown.wait_for(|&v| v).await;
    }
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "windows",
    target_os = "macos"
)))]
mod platform {
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::sync::watch;

    use super::ChangeKind;

    pub(super) async fn run_platform_monitor(
        _debounce: Duration,
        mut shutdown: watch::Receiver<bool>,
        _on_change: Arc<dyn Fn(ChangeKind) + Send + Sync>,
    ) {
        let _ = shutdown.wait_for(|&v| v).await;
    }
}

use platform::run_platform_monitor;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn debouncer_coalesces_burst_into_single_callback() {
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_cb = calls.clone();

        let task = tokio::spawn(run_debouncer(
            rx,
            Duration::from_millis(60),
            Duration::from_millis(150),
            shutdown_rx,
            Arc::new(move |_| {
                calls_cb.fetch_add(1, Ordering::SeqCst);
            }),
        ));

        // Emit a rapid burst of 5 events over 20 ms.
        for kind in [
            ChangeKind::Link,
            ChangeKind::Address,
            ChangeKind::Route,
            ChangeKind::Address,
            ChangeKind::Route,
        ] {
            tx.send(kind).await.unwrap();
            tokio::time::sleep(Duration::from_millis(4)).await;
        }

        // Wait for the debounce window to elapse.
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "rapid burst must coalesce into exactly 1 rebind callback"
        );

        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("debouncer must exit promptly on shutdown")
            .unwrap();
    }

    #[tokio::test]
    async fn debouncer_zero_delay_fires_immediately() {
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_cb = calls.clone();

        let task = tokio::spawn(run_debouncer(
            rx,
            Duration::ZERO,
            Duration::ZERO,
            shutdown_rx,
            Arc::new(move |_| {
                calls_cb.fetch_add(1, Ordering::SeqCst);
            }),
        ));

        let start = tokio::time::Instant::now();
        tx.send(ChangeKind::Manual).await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(start.elapsed() < Duration::from_millis(100));

        let _ = shutdown_tx.send(true);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn monitor_starts_and_cancels_cleanly() {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = spawn_default(shutdown_rx, Arc::new(|_| {}));

        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!handle.is_finished(), "monitor task should stay active");

        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .expect("netlink monitor must cancel cleanly without leaking")
            .unwrap();
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn parses_rtnetlink_headers() {
        fn make_msg(msg_type: u16, payload_len: usize) -> Vec<u8> {
            let hdr_len = std::mem::size_of::<libc::nlmsghdr>();
            let total = hdr_len + payload_len;
            let aligned = (total + 3) & !3;
            let mut buf = vec![0u8; aligned];
            let hdr = libc::nlmsghdr {
                nlmsg_len: total as u32,
                nlmsg_type: msg_type,
                nlmsg_flags: 0,
                nlmsg_seq: 1,
                nlmsg_pid: 0,
            };
            unsafe {
                std::ptr::write_unaligned(buf.as_mut_ptr() as *mut libc::nlmsghdr, hdr);
            }
            buf
        }

        // Ignore non-RTM messages (e.g. NLMSG_NOOP = 1).
        assert_eq!(platform::parse_netlink_messages(&make_msg(1, 4)), None);
        // Recognize link/route/addr events.
        assert_eq!(
            platform::parse_netlink_messages(&make_msg(16, 4)),
            Some(ChangeKind::Link)
        );
        assert_eq!(
            platform::parse_netlink_messages(&make_msg(24, 4)),
            Some(ChangeKind::Route)
        );
        assert_eq!(
            platform::parse_netlink_messages(&make_msg(20, 4)),
            Some(ChangeKind::Address)
        );

        // Multi-message batch: Link + Address -> Address wins.
        let mut batch = make_msg(16, 2);
        batch.extend_from_slice(&make_msg(21, 6));
        assert_eq!(
            platform::parse_netlink_messages(&batch),
            Some(ChangeKind::Address)
        );
    }
}
