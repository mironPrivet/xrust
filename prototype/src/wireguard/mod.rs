//! Go Xray-core compatible WireGuard outbound and inbound (`"protocol": "wireguard"`).
//!
//! Always runs with a pure-Rust userspace TCP/UDP IPv4/IPv6 stack (`smoltcp`) so it works
//! without root or `CAP_NET_ADMIN` on Linux, macOS, Windows, Android, iOS, and Docker.

pub mod noise;
pub mod stack;

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use bytes::{Bytes, BytesMut};
use ipnet::IpNet;
use serde::Deserialize;
use smoltcp::iface::{SocketHandle, SocketSet};
use tokio::net::UdpSocket;
use tokio::sync::{Notify, OnceCell, mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::timeout;
use uuid::Uuid;

use crate::address::{Strategy, bind_udp};
use crate::backend::{Backend, Flow};
use crate::routing::{Host, Router, Target};
use crate::sniff::{Detected, Sniffing};
use crate::state::{Meter, Metered, Traffic};
use crate::udp::{self, ContextInfo, Packet};
use crate::{CONNECT_TIMEOUT, canonical_address};

use self::noise::{
    AEAD_TAG_LEN, COOKIE_REPLY_LEN, HANDSHAKE_INIT_LEN, HANDSHAKE_RESP_LEN, HandshakeReplay,
    MSG_COOKIE_REPLY, MSG_HANDSHAKE_INIT, MSG_HANDSHAKE_RESP, MSG_TRANSPORT_DATA, PeerCrypto,
    TRANSPORT_HEADER_LEN, parse_handshake_initiation, public_from_private,
};
#[cfg(test)]
use self::stack::new_tcp_socket;
use self::stack::{
    ChannelDevice, DirtyBridgeQueue, TCP_RX_SLAB_CAP, TcpBridge, TcpSocketPool, WgTcpStream,
    build_interface, build_udp_packet_into_at, has_ipv6_ext_header, packet_dst_ip, packet_src_ip,
    parse_tcp_syn, parse_tcp_tuple, parse_udp_packet_ref, smol_instant, to_smol_endpoint,
};

const WG_TX_TAILROOM: usize = 16 + AEAD_TAG_LEN;

const WG_UDP_SOCKET_BUF: usize = 8 << 20; // Best-effort 8 MiB SO_RCVBUF / SO_SNDBUF.

fn tune_wg_udp_socket(socket: &UdpSocket) {
    let sock = socket2::SockRef::from(socket);
    let _ = sock.set_recv_buffer_size(WG_UDP_SOCKET_BUF);
    let _ = sock.set_send_buffer_size(WG_UDP_SOCKET_BUF);
}

/// Fast-path nonblocking UDP send (`try_send_to`), falling back to async `send_to`
/// only when the kernel send buffer is momentarily full (`WouldBlock`).
async fn send_udp_fast(socket: &UdpSocket, buf: &[u8], target: SocketAddr) {
    match socket.try_send_to(buf, target) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
            let _ = socket.send_to(buf, target).await;
        }
        Err(_) => {}
    }
}

#[cfg(target_os = "linux")]
mod udp_batch {
    use super::{SocketAddr, SocketAddrV6, UdpSocket, send_udp_fast};
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::os::fd::AsRawFd;

    pub(super) const WG_BATCH_SIZE: usize = 32;

    fn sockaddr_to_std(
        storage: &libc::sockaddr_storage,
        len: libc::socklen_t,
    ) -> Option<SocketAddr> {
        match i32::from(storage.ss_family) {
            libc::AF_INET if (len as usize) >= std::mem::size_of::<libc::sockaddr_in>() => {
                // SAFETY: `ss_family == AF_INET` and kernel filled at least `sockaddr_in` bytes.
                let sin = unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
                let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
                let port = u16::from_be(sin.sin_port);
                Some(SocketAddr::new(IpAddr::V4(ip), port))
            }
            libc::AF_INET6 if (len as usize) >= std::mem::size_of::<libc::sockaddr_in6>() => {
                // SAFETY: `ss_family == AF_INET6` and kernel filled at least `sockaddr_in6` bytes.
                let sin6 = unsafe { &*(storage as *const _ as *const libc::sockaddr_in6) };
                let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                let port = u16::from_be(sin6.sin6_port);
                Some(SocketAddr::V6(SocketAddrV6::new(
                    ip,
                    port,
                    sin6.sin6_flowinfo,
                    sin6.sin6_scope_id,
                )))
            }
            _ => None,
        }
    }

    fn std_to_sockaddr(addr: SocketAddr, storage: &mut libc::sockaddr_storage) -> libc::socklen_t {
        unsafe {
            match addr {
                SocketAddr::V4(v4) => {
                    let sin = libc::sockaddr_in {
                        sin_family: libc::AF_INET as libc::sa_family_t,
                        sin_port: v4.port().to_be(),
                        sin_addr: libc::in_addr {
                            s_addr: u32::from_ne_bytes(v4.ip().octets()),
                        },
                        sin_zero: [0; 8],
                    };
                    std::ptr::write(
                        (storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in>(),
                        sin,
                    );
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
                }
                SocketAddr::V6(v6) => {
                    let sin6 = libc::sockaddr_in6 {
                        sin6_family: libc::AF_INET6 as libc::sa_family_t,
                        sin6_port: v6.port().to_be(),
                        sin6_flowinfo: v6.flowinfo(),
                        sin6_addr: libc::in6_addr {
                            s6_addr: v6.ip().octets(),
                        },
                        sin6_scope_id: v6.scope_id(),
                    };
                    std::ptr::write(
                        (storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>(),
                        sin6,
                    );
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t
                }
            }
        }
    }

    /// Heap-allocated buffer owned via raw pointer (instead of `Box<[T]>`) so
    /// moving the batch struct or writing slots never retags/invalidates raw
    /// pointers cached inside `mmsghdr`.
    struct RawBuf<T> {
        ptr: std::ptr::NonNull<T>,
        len: usize,
    }

    unsafe impl<T: Send> Send for RawBuf<T> {}

    impl<T> RawBuf<T> {
        fn from_boxed_slice(boxed: Box<[T]>) -> Self {
            let len = boxed.len();
            let raw = Box::into_raw(boxed) as *mut T;
            // SAFETY: `Box::into_raw` is always non-null.
            let ptr = unsafe { std::ptr::NonNull::new_unchecked(raw) };
            Self { ptr, len }
        }

        #[inline]
        fn as_ptr(&self) -> *const T {
            self.ptr.as_ptr()
        }

        #[inline]
        fn as_mut_ptr(&mut self) -> *mut T {
            self.ptr.as_ptr()
        }
    }

    impl<T> Drop for RawBuf<T> {
        fn drop(&mut self) {
            let slice = std::ptr::slice_from_raw_parts_mut(self.ptr.as_ptr(), self.len);
            // SAFETY: `slice` came from `Box::into_raw` with the same `len`.
            unsafe {
                drop(Box::from_raw(slice));
            }
        }
    }

    pub(super) struct UdpRxBatch {
        pub(super) slot_len: usize,
        pub(super) bufs: Vec<Vec<u8>>,
        pub(super) lens: [usize; WG_BATCH_SIZE],
        pub(super) addrs: [Option<SocketAddr>; WG_BATCH_SIZE],
        // Drop order: `msgs` -> `iovs` -> `sockaddrs`.
        msgs: Box<[libc::mmsghdr]>,
        iovs: RawBuf<libc::iovec>,
        sockaddrs: RawBuf<libc::sockaddr_storage>,
        dirty_slots: usize,
    }

    // SAFETY: `UdpRxBatch` uniquely owns all heap-pinned backing buffers
    // (`bufs[i]`, `sockaddrs`, `iovs`, `msgs`); raw pointers inside `iovs`/`msgs`
    // remain valid across moves of `UdpRxBatch` and are only dereferenced inside
    // `&mut self` calls.
    unsafe impl Send for UdpRxBatch {}

    impl UdpRxBatch {
        pub(super) fn new(mtu: usize) -> Self {
            let slot_len = mtu.saturating_add(256).clamp(2048, 65_536);
            let mut bufs: Vec<Vec<u8>> = (0..WG_BATCH_SIZE).map(|_| vec![0u8; slot_len]).collect();
            let mut sockaddrs = RawBuf::from_boxed_slice(
                vec![unsafe { std::mem::zeroed::<libc::sockaddr_storage>() }; WG_BATCH_SIZE]
                    .into_boxed_slice(),
            );
            let mut iovs = RawBuf::from_boxed_slice(
                vec![unsafe { std::mem::zeroed::<libc::iovec>() }; WG_BATCH_SIZE]
                    .into_boxed_slice(),
            );
            let mut msgs: Box<[libc::mmsghdr]> =
                vec![unsafe { std::mem::zeroed() }; WG_BATCH_SIZE].into_boxed_slice();
            let namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            let sockaddrs_ptr = sockaddrs.as_mut_ptr();
            let iovs_ptr = iovs.as_mut_ptr();
            for i in 0..WG_BATCH_SIZE {
                unsafe {
                    let iov = iovs_ptr.add(i);
                    iov.write(libc::iovec {
                        iov_base: bufs[i].as_mut_ptr().cast(),
                        iov_len: bufs[i].len(),
                    });
                    let mut hdr: libc::msghdr = std::mem::zeroed();
                    hdr.msg_name = sockaddrs_ptr.add(i).cast();
                    hdr.msg_namelen = namelen;
                    hdr.msg_iov = iov;
                    hdr.msg_iovlen = 1 as _;
                    msgs[i] = libc::mmsghdr {
                        msg_hdr: hdr,
                        msg_len: 0,
                    };
                }
            }
            Self {
                slot_len,
                bufs,
                lens: [0; WG_BATCH_SIZE],
                addrs: [None; WG_BATCH_SIZE],
                msgs,
                iovs,
                sockaddrs,
                dirty_slots: 0,
            }
        }

        /// Swaps out slot `i`'s buffer for zero-copy handoff to `ChannelDevice`,
        /// updating the pre-wired `iovec` pointer to the replacement buffer.
        pub(super) fn take_buf(&mut self, i: usize, replacement: Vec<u8>) -> Vec<u8> {
            let old = std::mem::replace(&mut self.bufs[i], replacement);
            // SAFETY: `i < WG_BATCH_SIZE == self.iovs.len`.
            unsafe {
                let iov = &mut *self.iovs.as_mut_ptr().add(i);
                iov.iov_base = self.bufs[i].as_mut_ptr().cast();
                iov.iov_len = self.bufs[i].len();
            }
            old
        }

        pub(super) fn try_recv(&mut self, socket: &UdpSocket) -> io::Result<usize> {
            let fd = socket.as_raw_fd();
            let namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            for i in 0..self.dirty_slots {
                self.msgs[i].msg_hdr.msg_namelen = namelen;
                self.msgs[i].msg_hdr.msg_flags = 0;
                self.msgs[i].msg_len = 0;
            }
            self.dirty_slots = 0;
            let res = socket.try_io(tokio::io::Interest::READABLE, || {
                let rc = unsafe {
                    libc::recvmmsg(
                        fd,
                        self.msgs.as_mut_ptr(),
                        WG_BATCH_SIZE as libc::c_uint,
                        libc::MSG_DONTWAIT as _,
                        std::ptr::null_mut(),
                    )
                };
                if rc < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(rc as usize)
                }
            });
            let n = match res {
                Ok(n) => n.min(WG_BATCH_SIZE),
                Err(err) => {
                    if err.kind() != io::ErrorKind::WouldBlock {
                        self.dirty_slots = WG_BATCH_SIZE;
                    }
                    return Err(err);
                }
            };
            self.dirty_slots = n;
            let sockaddrs_ptr = self.sockaddrs.as_ptr();
            for i in 0..n {
                self.lens[i] = (self.msgs[i].msg_len as usize).min(self.bufs[i].len());
                // SAFETY: `i < n <= WG_BATCH_SIZE`; kernel wrote `msg_namelen` bytes to slot `i`.
                self.addrs[i] = sockaddr_to_std(
                    unsafe { &*sockaddrs_ptr.add(i) },
                    self.msgs[i].msg_hdr.msg_namelen,
                );
            }
            Ok(n)
        }
    }

    pub(super) struct UdpTxBatch {
        bufs: Vec<Vec<u8>>,
        lens: [usize; WG_BATCH_SIZE],
        targets: [SocketAddr; WG_BATCH_SIZE],
        // Drop order: `msgs` -> `iovs` -> `sockaddrs`.
        msgs: Box<[libc::mmsghdr]>,
        iovs: RawBuf<libc::iovec>,
        sockaddrs: RawBuf<libc::sockaddr_storage>,
        len: usize,
    }

    // SAFETY: `UdpTxBatch` uniquely owns all heap-pinned backing buffers
    // (`bufs[i]`, `sockaddrs`, `iovs`, `msgs`); raw pointers inside `iovs`/`msgs`
    // remain valid across moves and across `socket.writable().await` inside `flush`.
    unsafe impl Send for UdpTxBatch {}

    impl UdpTxBatch {
        pub(super) fn new(mtu: usize) -> Self {
            let cap = mtu.saturating_add(64);
            let dummy = SocketAddr::from(([0, 0, 0, 0], 0));
            let bufs: Vec<Vec<u8>> = (0..WG_BATCH_SIZE)
                .map(|_| Vec::with_capacity(cap))
                .collect();
            let mut sockaddrs = RawBuf::from_boxed_slice(
                vec![unsafe { std::mem::zeroed::<libc::sockaddr_storage>() }; WG_BATCH_SIZE]
                    .into_boxed_slice(),
            );
            let mut iovs = RawBuf::from_boxed_slice(
                vec![unsafe { std::mem::zeroed::<libc::iovec>() }; WG_BATCH_SIZE]
                    .into_boxed_slice(),
            );
            let mut msgs: Box<[libc::mmsghdr]> =
                vec![unsafe { std::mem::zeroed() }; WG_BATCH_SIZE].into_boxed_slice();
            let sockaddrs_ptr = sockaddrs.as_mut_ptr();
            let iovs_ptr = iovs.as_mut_ptr();
            for i in 0..WG_BATCH_SIZE {
                unsafe {
                    let mut hdr: libc::msghdr = std::mem::zeroed();
                    hdr.msg_name = sockaddrs_ptr.add(i).cast();
                    hdr.msg_iov = iovs_ptr.add(i);
                    hdr.msg_iovlen = 1 as _;
                    msgs[i] = libc::mmsghdr {
                        msg_hdr: hdr,
                        msg_len: 0,
                    };
                }
            }
            Self {
                bufs,
                lens: [0; WG_BATCH_SIZE],
                targets: [dummy; WG_BATCH_SIZE],
                msgs,
                iovs,
                sockaddrs,
                len: 0,
            }
        }

        pub(super) fn next_slot(&mut self) -> &mut Vec<u8> {
            &mut self.bufs[self.len]
        }

        pub(super) fn commit_slot_len(&mut self, wire_len: usize, target: SocketAddr) {
            self.lens[self.len] = wire_len;
            self.targets[self.len] = target;
            self.len += 1;
        }

        pub(super) fn push_swap(
            &mut self,
            buf: Vec<u8>,
            wire_len: usize,
            target: SocketAddr,
        ) -> Vec<u8> {
            let old = std::mem::replace(&mut self.bufs[self.len], buf);
            self.lens[self.len] = wire_len;
            self.targets[self.len] = target;
            self.len += 1;
            old
        }

        pub(super) fn is_full(&self) -> bool {
            self.len >= WG_BATCH_SIZE
        }

        pub(super) async fn flush(&mut self, socket: &UdpSocket) {
            let total = self.len;
            if total == 0 {
                return;
            }
            self.len = 0;
            if total == 1 {
                send_udp_fast(socket, &self.bufs[0][..self.lens[0]], self.targets[0]).await;
                return;
            }
            let fd = socket.as_raw_fd();
            let sockaddrs_ptr = self.sockaddrs.as_mut_ptr();
            let iovs_ptr = self.iovs.as_mut_ptr();
            for i in 0..total {
                // SAFETY: `i < total <= WG_BATCH_SIZE`; slots are exclusively owned by `&mut self`.
                let namelen =
                    std_to_sockaddr(self.targets[i], unsafe { &mut *sockaddrs_ptr.add(i) });
                unsafe {
                    let iov = &mut *iovs_ptr.add(i);
                    iov.iov_base = self.bufs[i].as_ptr() as *mut libc::c_void;
                    iov.iov_len = self.lens[i];
                }
                self.msgs[i].msg_hdr.msg_namelen = namelen;
                self.msgs[i].msg_len = 0;
            }
            let mut offset = 0usize;
            while offset < total {
                let remaining = total - offset;
                let res = socket.try_io(tokio::io::Interest::WRITABLE, || {
                    let rc = unsafe {
                        libc::sendmmsg(
                            fd,
                            self.msgs[offset..].as_mut_ptr(),
                            remaining as libc::c_uint,
                            libc::MSG_DONTWAIT as _,
                        )
                    };
                    if rc < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(rc as usize)
                    }
                });
                match res {
                    Ok(sent) if sent > 0 => {
                        offset += sent;
                    }
                    Ok(_) => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        if socket.writable().await.is_err() {
                            break;
                        }
                    }
                    Err(_) => {
                        // Skip only the single failing packet so remaining packets for
                        // other healthy peers in the batch are not silently dropped.
                        offset += 1;
                    }
                }
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod udp_batch {
    use super::{SocketAddr, UdpSocket, send_udp_fast};

    pub(super) struct UdpTxBatch {
        buf: Vec<u8>,
        len: usize,
        pending_target: Option<SocketAddr>,
    }

    impl UdpTxBatch {
        pub(super) fn new(mtu: usize) -> Self {
            Self {
                buf: Vec::with_capacity(mtu.saturating_add(64)),
                len: 0,
                pending_target: None,
            }
        }

        pub(super) fn next_slot(&mut self) -> &mut Vec<u8> {
            &mut self.buf
        }

        pub(super) fn commit_slot_len(&mut self, wire_len: usize, target: SocketAddr) {
            self.len = wire_len;
            self.pending_target = Some(target);
        }

        pub(super) fn push_swap(
            &mut self,
            buf: Vec<u8>,
            wire_len: usize,
            target: SocketAddr,
        ) -> Vec<u8> {
            let old = std::mem::replace(&mut self.buf, buf);
            self.len = wire_len;
            self.pending_target = Some(target);
            old
        }

        pub(super) fn is_full(&self) -> bool {
            self.pending_target.is_some()
        }

        pub(super) async fn flush(&mut self, socket: &UdpSocket) {
            if let Some(target) = self.pending_target.take() {
                send_udp_fast(socket, &self.buf[..self.len], target).await;
                self.len = 0;
            }
        }
    }
}

const DEFAULT_MTU: usize = 1420;
const TCP_DIAL_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_QUEUED_PACKETS_PER_PEER: usize = 256;
const UDP_SESSION_IDLE: Duration = Duration::from_secs(120);
/// Upper bounds on per-peer / total userspace flows an inbound peer can create.
const MAX_TCP_PER_PEER: usize = 1024;
const MAX_TCP_TOTAL: usize = 4096;
const MAX_UDP_PER_PEER: usize = 1024;
const MAX_UDP_TOTAL: usize = 4096;
/// A parked inbound TCP flow must complete the in-tunnel handshake within this time.
const PENDING_SYN_TIMEOUT: Duration = Duration::from_secs(10);
/// Global handshake-initiation budget (token bucket) so unauthenticated floods cannot
/// monopolise the actor thread with X25519 work.
const HANDSHAKE_RATE_PER_SEC: f64 = 250.0;
const HANDSHAKE_BURST: f64 = 250.0;

/// Token bucket limiting how many handshake initiations are processed per second.
pub(crate) struct HandshakeLimiter {
    tokens: f64,
    last: Instant,
}

impl HandshakeLimiter {
    pub(crate) fn new(now: Instant) -> Self {
        Self {
            tokens: HANDSHAKE_BURST,
            last: now,
        }
    }

    pub(crate) fn allow(&mut self, now: Instant) -> bool {
        let dt = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + dt * HANDSHAKE_RATE_PER_SEC).min(HANDSHAKE_BURST);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Handshake state shared by every listener actor of one inbound. Transport
/// sessions stay in each actor's `PeerCrypto`, while an initiation accepted
/// on one port cannot be replayed or flood handshakes on another port.
struct InboundHandshakeState {
    peers: Vec<Arc<Mutex<HandshakeReplay>>>,
    limiter: Mutex<HandshakeLimiter>,
}

impl InboundHandshakeState {
    fn new(peer_count: usize, now: Instant) -> Self {
        Self {
            peers: (0..peer_count)
                .map(|_| Arc::new(Mutex::new(HandshakeReplay::default())))
                .collect(),
            limiter: Mutex::new(HandshakeLimiter::new(now)),
        }
    }

    fn allow_limiter(&self, now: Instant) -> bool {
        self.limiter
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .allow(now)
    }
}

/// Removes `index_to_peer` entries whose index is no longer owned by the peer's crypto state
/// (replaced pending handshakes, dropped/expired sessions).
pub(crate) fn prune_indexes(
    index_to_peer: &mut HashMap<u32, usize>,
    owns: impl Fn(usize, u32) -> bool,
) {
    index_to_peer.retain(|idx, peer| owns(*peer, *idx));
}

/// Parses a WireGuard 32-byte key in base64 (standard or URL-safe, with or without `=`)
/// or 64-char hex, matching Xray-core's `infra/conf/wireguard.go:ParseWireGuardKey`.
pub fn parse_key(raw: &str) -> Result<[u8; 32]> {
    let s = raw.trim();
    ensure!(!s.is_empty(), "WireGuard key must not be empty");
    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
                .context("invalid hex WireGuard key")?;
        }
        return Ok(out);
    }
    let stripped = s.trim_end_matches('=');
    let decoded = if stripped.contains('+') || stripped.contains('/') {
        STANDARD_NO_PAD
            .decode(stripped)
            .context("invalid standard base64 WireGuard key")?
    } else {
        URL_SAFE_NO_PAD
            .decode(stripped)
            .or_else(|_| STANDARD_NO_PAD.decode(stripped))
            .context("invalid base64 WireGuard key")?
    };
    ensure!(
        decoded.len() == 32,
        "WireGuard key must be 32 bytes, got {}",
        decoded.len()
    );
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Ok(out)
}

fn parse_tunnel_address(raw: &str) -> Result<IpAddr> {
    let s = raw.trim();
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(ip);
    }
    if let Ok(net) = s.parse::<IpNet>() {
        return Ok(net.addr());
    }
    bail!("invalid WireGuard tunnel address: {raw:?}")
}

fn parse_allowed_ip(raw: &str) -> Result<IpNet> {
    let s = raw.trim();
    if let Ok(net) = s.parse::<IpNet>() {
        return Ok(net.trunc());
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(IpNet::from(ip));
    }
    bail!("invalid WireGuard allowedIP: {raw:?}")
}

/// Multi-peer AllowedIPs longest-prefix routing table.
#[derive(Clone, Debug, Default)]
pub struct AllowedIpsTable {
    exact_v4: HashMap<u32, usize>,
    exact_v6: HashMap<u128, usize>,
    v4: Vec<(ipnet::Ipv4Net, usize)>,
    v6: Vec<(ipnet::Ipv6Net, usize)>,
}

impl AllowedIpsTable {
    pub fn insert(&mut self, net: IpNet, peer_idx: usize) {
        // Kept sorted by descending prefix length (first match = longest prefix).
        // Inserting an existing network replaces its owner (last insert wins, like wireguard-go).
        fn put<N: Copy + PartialEq>(
            list: &mut Vec<(N, usize)>,
            net: N,
            prefix: impl Fn(&N) -> u8,
            peer_idx: usize,
        ) {
            if let Some(entry) = list.iter_mut().find(|(n, _)| *n == net) {
                entry.1 = peer_idx;
                return;
            }
            let at = list.partition_point(|(n, _)| prefix(n) >= prefix(&net));
            list.insert(at, (net, peer_idx));
        }
        match net {
            IpNet::V4(v4) => {
                let v4 = v4.trunc();
                if v4.prefix_len() == 32 {
                    // /32 is the longest possible IPv4 prefix; HashMap::insert
                    // overwrites on duplicate (last insert wins).
                    self.exact_v4.insert(u32::from(v4.addr()), peer_idx);
                } else {
                    put(&mut self.v4, v4, |n| n.prefix_len(), peer_idx);
                }
            }
            IpNet::V6(v6) => {
                let v6 = v6.trunc();
                if v6.prefix_len() == 128 {
                    // /128 is the longest possible IPv6 prefix; HashMap::insert
                    // overwrites on duplicate (last insert wins).
                    self.exact_v6.insert(u128::from(v6.addr()), peer_idx);
                } else {
                    put(&mut self.v6, v6, |n| n.prefix_len(), peer_idx);
                }
            }
        }
    }

    /// Longest-prefix match for `ip`.
    pub fn lookup(&self, ip: IpAddr) -> Option<usize> {
        match ip {
            IpAddr::V4(v4) => {
                if !self.exact_v4.is_empty() {
                    if let Some(&idx) = self.exact_v4.get(&u32::from(v4)) {
                        return Some(idx);
                    }
                }
                self.v4
                    .iter()
                    .find(|(net, _)| net.contains(&v4))
                    .map(|(_, idx)| *idx)
            }
            IpAddr::V6(v6) => {
                if !self.exact_v6.is_empty() {
                    if let Some(&idx) = self.exact_v6.get(&u128::from(v6)) {
                        return Some(idx);
                    }
                }
                self.v6
                    .iter()
                    .find(|(net, _)| net.contains(&v6))
                    .map(|(_, idx)| *idx)
            }
        }
    }

    /// Cryptokey routing check: returns true if `ip` is allowed for `peer_idx`.
    pub fn allowed_for_peer(&self, peer_idx: usize, ip: IpAddr) -> bool {
        self.lookup(ip) == Some(peer_idx)
    }
}

// ---------------------------------------------------------------------------
// Go Xray JSON Schema (infra/conf/wireguard.go)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawPeer {
    public_key: String,
    #[serde(default)]
    pre_shared_key: String,
    #[serde(default)]
    endpoint: String,
    #[serde(default)]
    keep_alive: u32,
    #[serde(default, rename = "allowedIPs")]
    allowed_ips: Option<Vec<String>>,
    #[serde(default)]
    _level: u32,
    #[serde(default)]
    email: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RawSettings {
    secret_key: String,
    #[serde(default)]
    address: Option<Vec<String>>,
    #[serde(default)]
    peers: Vec<RawPeer>,
    #[serde(default)]
    mtu: i32,
    #[serde(default)]
    reserved: Vec<u8>,
    #[serde(default)]
    _workers: Option<usize>,
    #[serde(default)]
    domain_strategy: String,
    #[serde(default)]
    _no_kernel_tun: bool,
    #[serde(default)]
    _kernel_mode: bool,
    #[serde(default, rename = "remoteDNS")]
    _remote_dns: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct PeerConfig {
    pub public_key: [u8; 32],
    pub preshared_key: [u8; 32],
    pub endpoint: Option<String>,
    pub keepalive: Option<Duration>,
    pub allowed_ips: Vec<IpNet>,
    pub email: String,
}

#[derive(Clone, Debug)]
pub struct DeviceConfig {
    pub secret_key: [u8; 32],
    pub public_key: [u8; 32],
    pub addresses: Vec<IpAddr>,
    pub peers: Vec<PeerConfig>,
    pub mtu: usize,
    pub reserved: [u8; 3],
    pub domain_strategy: Strategy,
}

impl DeviceConfig {
    pub fn parse(settings: serde_json::Value, is_client: bool) -> Result<Self> {
        let raw: RawSettings =
            serde_json::from_value(settings).context("invalid WireGuard settings")?;
        let secret_key = parse_key(&raw.secret_key).context("invalid WireGuard secretKey")?;
        let public_key = public_from_private(&secret_key)?;

        let addresses = match raw.address {
            Some(list) if !list.is_empty() => list
                .iter()
                .map(|s| parse_tunnel_address(s))
                .collect::<Result<Vec<_>>>()?,
            _ => vec![
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                IpAddr::V6("fd59:7153:2388:b5fd::1".parse().unwrap()),
            ],
        };

        ensure!(
            raw.reserved.is_empty() || raw.reserved.len() == 3,
            "WireGuard reserved must be empty or 3 bytes"
        );
        let mut reserved = [0u8; 3];
        if raw.reserved.len() == 3 {
            reserved.copy_from_slice(&raw.reserved);
        }

        let mtu = if raw.mtu <= 0 {
            DEFAULT_MTU
        } else {
            (raw.mtu as usize).clamp(576, 65_500)
        };

        let domain_strategy = if raw.domain_strategy.is_empty() {
            Strategy::parse("ForceIP")?
        } else {
            Strategy::parse(&raw.domain_strategy)?
        };

        if is_client {
            ensure!(
                !raw.peers.is_empty(),
                "WireGuard outbound requires at least one peer"
            );
        }

        let mut peers = Vec::with_capacity(raw.peers.len());
        for p in raw.peers {
            let peer_pub = parse_key(&p.public_key).context("invalid peer publicKey")?;
            let psk = if p.pre_shared_key.is_empty() {
                [0u8; 32]
            } else {
                parse_key(&p.pre_shared_key).context("invalid peer preSharedKey")?
            };
            let endpoint = if p.endpoint.trim().is_empty() {
                if is_client {
                    bail!("WireGuard outbound peer requires endpoint");
                }
                None
            } else {
                Some(p.endpoint.trim().to_owned())
            };
            // Go: only a missing (null) `allowedIPs` defaults to all; `[]` stays empty
            // (the peer is allowed to route nothing).
            let allowed_ips = match p.allowed_ips {
                Some(list) => list
                    .iter()
                    .map(|s| parse_allowed_ip(s))
                    .collect::<Result<Vec<_>>>()?,
                None => vec![
                    "0.0.0.0/0".parse::<IpNet>().unwrap(),
                    "::/0".parse::<IpNet>().unwrap(),
                ],
            };
            let keepalive =
                (p.keep_alive > 0).then(|| Duration::from_secs(u64::from(p.keep_alive)));
            peers.push(PeerConfig {
                public_key: peer_pub,
                preshared_key: psk,
                endpoint,
                keepalive,
                allowed_ips,
                email: p.email,
            });
        }

        Ok(Self {
            secret_key,
            public_key,
            addresses,
            peers,
            mtu,
            reserved,
            domain_strategy,
        })
    }

    fn local_v4(&self) -> Option<Ipv4Addr> {
        self.addresses.iter().find_map(|ip| match ip {
            IpAddr::V4(v4) => Some(*v4),
            IpAddr::V6(_) => None,
        })
    }

    fn local_v6(&self) -> Option<Ipv6Addr> {
        self.addresses.iter().find_map(|ip| match ip {
            IpAddr::V4(_) => None,
            IpAddr::V6(v6) => Some(*v6),
        })
    }

    fn build_allowed_ips(&self) -> AllowedIpsTable {
        let mut table = AllowedIpsTable::default();
        for (idx, peer) in self.peers.iter().enumerate() {
            for &net in &peer.allowed_ips {
                table.insert(net, idx);
            }
        }
        table
    }
}

// ---------------------------------------------------------------------------
// Outbound (`Egress::WireGuard`)
// ---------------------------------------------------------------------------

enum OutboundCmd {
    DialTcp {
        dst: SocketAddr,
        reply: oneshot::Sender<Result<WgTcpStream>>,
    },
    OpenUdp {
        is_v6: bool,
        reply: oneshot::Sender<Result<(u16, mpsc::Receiver<(SocketAddr, Vec<u8>)>)>>,
    },
    SendUdp {
        local_port: u16,
        dst: SocketAddr,
        payload: Vec<u8>,
    },
    CloseUdp {
        local_port: u16,
    },
    Rebind,
}

struct OutboundHandle {
    cmd_tx: mpsc::Sender<OutboundCmd>,
    wake: Arc<Notify>,
    /// Read by tests only (see `local_addr` / `rebind_count` below).
    #[allow(dead_code)]
    local_addr: Arc<std::sync::Mutex<Option<SocketAddr>>>,
    #[allow(dead_code)]
    rebind_count: Arc<std::sync::atomic::AtomicU64>,
    _abort: AbortOnDrop,
}

struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Clone)]
pub struct Outbound {
    config: Arc<DeviceConfig>,
    runtime: Arc<OnceCell<OutboundHandle>>,
}

#[derive(Clone)]
pub struct UdpSender {
    local_port: u16,
    cmd_tx: mpsc::Sender<OutboundCmd>,
    wake: Arc<Notify>,
    default_dst: SocketAddr,
}

impl UdpSender {
    pub async fn send(&self, payload: &[u8]) -> Result<()> {
        self.send_to(self.default_dst, payload).await
    }

    pub async fn send_to(&self, dst: SocketAddr, payload: &[u8]) -> Result<()> {
        self.cmd_tx
            .send(OutboundCmd::SendUdp {
                local_port: self.local_port,
                dst,
                payload: payload.to_vec(),
            })
            .await
            .map_err(|_| anyhow::anyhow!("WireGuard outbound closed"))?;
        self.wake.notify_one();
        Ok(())
    }
}

impl Drop for UdpSender {
    fn drop(&mut self) {
        let _ = self.cmd_tx.try_send(OutboundCmd::CloseUdp {
            local_port: self.local_port,
        });
        self.wake.notify_one();
    }
}

impl Outbound {
    pub fn parse(settings: serde_json::Value) -> Result<Self> {
        let config = DeviceConfig::parse(settings, true)?;
        Ok(Self {
            config: Arc::new(config),
            runtime: Arc::new(OnceCell::new()),
        })
    }

    /// Rebinds the WireGuard outbound UDP socket and immediately sends a
    /// keepalive + fresh handshake initiation to every configured peer so
    /// traffic resumes in milliseconds after a network change.
    pub fn rebind(&self) {
        if let Some(handle) = self.runtime.get() {
            let _ = handle.cmd_tx.try_send(OutboundCmd::Rebind);
            handle.wake.notify_one();
        }
    }

    /// Alias for [`Self::rebind`] called during global connection reset.
    pub fn reset_connections(&self) {
        self.rebind();
    }

    #[cfg(test)]
    pub(crate) fn local_addr(&self) -> Option<SocketAddr> {
        *self.runtime.get()?.local_addr.lock().unwrap()
    }

    #[cfg(test)]
    pub(crate) fn rebind_count(&self) -> u64 {
        self.runtime.get().map_or(0, |h| {
            h.rebind_count.load(std::sync::atomic::Ordering::Relaxed)
        })
    }

    async fn resolve_target(&self, router: &Router, target: &Target) -> Result<SocketAddr> {
        let addrs = match &target.host {
            Host::Ip(ip) => vec![SocketAddr::new(*ip, target.port)],
            Host::Name(_) => router
                .resolve_as(target, self.config.domain_strategy)
                .await
                .with_context(|| format!("WireGuard DNS resolve failed for {:?}", target.host))?,
        };
        ensure!(
            !addrs.is_empty(),
            "no IP address resolved for {:?}",
            target.host
        );
        let has_v4 = self.config.local_v4().is_some();
        let has_v6 = self.config.local_v6().is_some();
        // Prefer an address whose family matches a configured local tunnel address.
        if let Some(&addr) = addrs
            .iter()
            .find(|a| (a.is_ipv4() && has_v4) || (a.is_ipv6() && has_v6))
        {
            return Ok(addr);
        }
        Ok(addrs[0])
    }

    async fn ensure_started(&self, router: &Router) -> Result<&OutboundHandle> {
        self.runtime
            .get_or_try_init(|| async {
                let mut resolved_endpoints: Vec<SocketAddr> =
                    Vec::with_capacity(self.config.peers.len());
                for peer in &self.config.peers {
                    let ep = peer
                        .endpoint
                        .as_deref()
                        .context("WireGuard outbound peer missing endpoint")?;
                    let addr = resolve_endpoint(router, ep).await?;
                    resolved_endpoints.push(addr);
                }

                // Bind dual-stack or matching family UDP socket.
                let any_v6 = resolved_endpoints.iter().any(|a| a.is_ipv6());
                if any_v6 {
                    // A dual-stack `[::]` socket must address IPv4 peers as v4-mapped.
                    for a in &mut resolved_endpoints {
                        if let SocketAddr::V4(v4) = *a {
                            *a = SocketAddr::V6(SocketAddrV6::new(
                                v4.ip().to_ipv6_mapped(),
                                v4.port(),
                                0,
                                0,
                            ));
                        }
                    }
                }
                let bind_addr = if any_v6 {
                    SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
                } else {
                    SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
                };
                let socket = bind_udp(bind_addr)
                    .await
                    .context("bind WireGuard outbound UDP socket")?;
                tune_wg_udp_socket(&socket);
                let local_addr = Arc::new(std::sync::Mutex::new(socket.local_addr().ok()));
                let rebind_count = Arc::new(std::sync::atomic::AtomicU64::new(0));

                let (cmd_tx, cmd_rx) = mpsc::channel(256);
                let wake = Arc::new(Notify::new());
                let cfg = self.config.clone();
                let wake_actor = wake.clone();
                let local_addr_actor = local_addr.clone();
                let rebind_count_actor = rebind_count.clone();
                let task = tokio::spawn(async move {
                    if let Err(err) = run_outbound_actor(
                        cfg,
                        resolved_endpoints,
                        bind_addr,
                        socket,
                        local_addr_actor,
                        rebind_count_actor,
                        cmd_rx,
                        wake_actor,
                    )
                    .await
                    {
                        crate::log::error(
                            "proxy/wireguard/outbound",
                            &format!("actor stopped: {err:#}"),
                        );
                    }
                });
                Ok(OutboundHandle {
                    cmd_tx,
                    wake,
                    local_addr,
                    rebind_count,
                    _abort: AbortOnDrop(task.abort_handle()),
                })
            })
            .await
    }

    pub async fn open_tcp(&self, router: &Router, target: &Target) -> Result<WgTcpStream> {
        let dst = self.resolve_target(router, target).await?;
        let handle = self.ensure_started(router).await?;
        let (tx, rx) = oneshot::channel();
        handle
            .cmd_tx
            .send(OutboundCmd::DialTcp { dst, reply: tx })
            .await
            .map_err(|_| anyhow::anyhow!("WireGuard outbound closed"))?;
        handle.wake.notify_one();
        timeout(TCP_DIAL_TIMEOUT, rx)
            .await
            .context("WireGuard TCP connect timed out")?
            .context("WireGuard outbound closed during connect")?
    }

    pub async fn open_udp(
        &self,
        router: &Router,
        target: &Target,
    ) -> Result<(UdpSender, mpsc::Receiver<(SocketAddr, Vec<u8>)>)> {
        let dst = self.resolve_target(router, target).await?;
        let handle = self.ensure_started(router).await?;
        let (tx, rx) = oneshot::channel();
        handle
            .cmd_tx
            .send(OutboundCmd::OpenUdp {
                is_v6: dst.is_ipv6(),
                reply: tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("WireGuard outbound closed"))?;
        handle.wake.notify_one();
        let (local_port, pkt_rx) = rx.await.context("WireGuard outbound closed")??;
        let sender = UdpSender {
            local_port,
            cmd_tx: handle.cmd_tx.clone(),
            wake: handle.wake.clone(),
            default_dst: dst,
        };
        Ok((sender, pkt_rx))
    }
}

async fn resolve_endpoint(router: &Router, endpoint: &str) -> Result<SocketAddr> {
    if let Ok(addr) = endpoint.parse::<SocketAddr>() {
        return Ok(addr);
    }
    let (host, port_str) = if let Some(rest) = endpoint.strip_prefix('[') {
        rest.split_once("]:")
            .with_context(|| format!("invalid IPv6 endpoint {endpoint:?}"))?
    } else {
        endpoint
            .rsplit_once(':')
            .with_context(|| format!("invalid endpoint {endpoint:?}"))?
    };
    let port: u16 = port_str
        .parse()
        .with_context(|| format!("invalid port in endpoint {endpoint:?}"))?;
    let target = Target {
        host: Host::Name(host.to_owned()),
        port,
    };
    let addrs = router.resolve(&target, false, false).await?;
    addrs
        .into_iter()
        .next()
        .with_context(|| format!("could not resolve WireGuard endpoint {endpoint:?}"))
}

struct OutboundPeer {
    crypto: PeerCrypto,
    endpoint: SocketAddr,
    /// Queued `(buf_with_16b_headroom, ip_len)` packets awaiting handshake completion.
    tx_queue: VecDeque<(Vec<u8>, usize)>,
}

#[allow(clippy::too_many_arguments)]
async fn run_outbound_actor(
    config: Arc<DeviceConfig>,
    endpoints: Vec<SocketAddr>,
    bind_addr: SocketAddr,
    mut socket: UdpSocket,
    local_addr_slot: Arc<std::sync::Mutex<Option<SocketAddr>>>,
    rebind_count: Arc<std::sync::atomic::AtomicU64>,
    mut cmd_rx: mpsc::Receiver<OutboundCmd>,
    wake: Arc<Notify>,
) -> Result<()> {
    let epoch = Instant::now();
    let mut device =
        ChannelDevice::with_tx_padding(config.mtu, TRANSPORT_HEADER_LEN, WG_TX_TAILROOM);
    let mut iface = build_interface(
        &mut device,
        &config.addresses,
        false,
        smol_instant(epoch, epoch),
    );
    let mut sockets = SocketSet::new(vec![]);
    let mut tcp_pool = TcpSocketPool::new();
    let dirty_queue = Arc::new(DirtyBridgeQueue::new(wake.clone()));
    let mut tcp_bridges: HashMap<SocketHandle, ((SocketAddr, SocketAddr), TcpBridge)> =
        HashMap::new();
    let mut tcp_tuples: HashMap<(SocketAddr, SocketAddr), SocketHandle> = HashMap::new();
    let mut local_dirty: Vec<SocketHandle> = Vec::with_capacity(64);
    let mut dirty_work: Vec<SocketHandle> = Vec::with_capacity(64);
    let mut app_dirty_scratch: Vec<SocketHandle> = Vec::with_capacity(64);
    let mut udp_ports: HashMap<u16, mpsc::Sender<(SocketAddr, Vec<u8>)>> = HashMap::new();
    let mut next_ephemeral: u16 = 40_000;

    let allowed = config.build_allowed_ips();
    let mut peers: Vec<OutboundPeer> = Vec::with_capacity(config.peers.len());
    let mut index_to_peer: HashMap<u32, usize> = HashMap::new();
    for (p, ep) in config.peers.iter().zip(endpoints.into_iter()) {
        let mut crypto = PeerCrypto::new(
            config.secret_key,
            p.public_key,
            p.preshared_key,
            config.reserved,
            p.keepalive,
        )?;
        crypto.set_mtu(config.mtu);
        peers.push(OutboundPeer {
            crypto,
            endpoint: ep,
            tx_queue: VecDeque::new(),
        });
    }

    #[cfg(not(target_os = "linux"))]
    let mut recv_buf = vec![0u8; 65_536];
    #[cfg(target_os = "linux")]
    let mut rx_batch = udp_batch::UdpRxBatch::new(config.mtu);
    let mut tx_batch = udp_batch::UdpTxBatch::new(config.mtu);
    let mut seal_buf = Vec::with_capacity(config.mtu + 64);
    let mut tcp_rx_slab = BytesMut::with_capacity(TCP_RX_SLAB_CAP);
    let mut next_keepalive_check = epoch + Duration::from_secs(1);
    let mut tcp_dirty = false;
    let mut tcp_timer_due = false;
    let sleep = tokio::time::sleep(Duration::from_millis(250));
    tokio::pin!(sleep);

    // Helper closure to allocate a free ephemeral port.
    let alloc_port = |next: &mut u16, udp_ports: &HashMap<u16, _>| -> Option<u16> {
        for _ in 0..20_001 {
            let p = *next;
            *next = if *next >= 60_000 { 40_000 } else { *next + 1 };
            if !udp_ports.contains_key(&p) {
                return Some(p);
            }
        }
        None
    };

    loop {
        let now_tokio = tokio::time::Instant::now();
        let now = now_tokio.into_std();
        let smol_now = smol_instant(epoch, now);

        if dirty_queue.has_pending() {
            tcp_dirty = true;
        }

        // 1. Poll smoltcp and pump only dirty TCP bridges when TCP state is dirty.
        if tcp_dirty {
            if !device.rx_queue.is_empty() || tcp_timer_due {
                iface.poll(smol_now, &mut device, &mut sockets);
                tcp_timer_due = false;
            }
            dirty_queue.drain_into(&mut app_dirty_scratch);
            for h in app_dirty_scratch.drain(..) {
                if let Some((_, bridge)) = tcp_bridges.get_mut(&h) {
                    bridge.clear_app_queued();
                    if !bridge.local_queued {
                        bridge.local_queued = true;
                        local_dirty.push(h);
                    }
                }
            }
            std::mem::swap(&mut dirty_work, &mut local_dirty);
            let mut any_progressed = false;
            for h in dirty_work.drain(..) {
                let outcome = match tcp_bridges.get_mut(&h) {
                    Some((_, bridge)) => {
                        bridge.local_queued = false;
                        bridge.pump_at(&mut sockets, &mut tcp_rx_slab, now)
                    }
                    None => continue,
                };
                any_progressed |= outcome.progressed;
                if outcome.closed {
                    if let Some((rx_tuple, _)) = tcp_bridges.remove(&h) {
                        if tcp_tuples.get(&rx_tuple) == Some(&h) {
                            tcp_tuples.remove(&rx_tuple);
                        }
                    }
                    tcp_pool.remove_and_recycle(&mut sockets, h);
                }
            }
            if any_progressed || !device.rx_queue.is_empty() {
                iface.poll(smol_now, &mut device, &mut sockets);
            }

            // 2. Drain outbound IP packets from smoltcp -> encrypt in-place -> UDP send.
            while let Some((pkt_buf, ip_len)) = device.pop_tx_with_len() {
                let ip_slice = &pkt_buf[TRANSPORT_HEADER_LEN..TRANSPORT_HEADER_LEN + ip_len];
                if let Some(dst_ip) = packet_dst_ip(ip_slice) {
                    if let Some(peer_idx) = allowed.lookup(dst_ip) {
                        if let Some(recycled) = send_or_queue_to_peer(
                            &mut peers[peer_idx],
                            peer_idx,
                            pkt_buf,
                            ip_len,
                            &mut index_to_peer,
                            &socket,
                            now,
                            &mut tx_batch,
                        )
                        .await
                        {
                            device.recycle(recycled);
                        }
                        continue;
                    }
                }
                device.recycle(pkt_buf);
            }
            tx_batch.flush(&socket).await;
            tcp_dirty = !device.rx_queue.is_empty() || !local_dirty.is_empty();
        }

        // 3. Periodic keepalive, rekey, and timer-closed TCP bridge check.
        if now >= next_keepalive_check {
            next_keepalive_check = now + Duration::from_secs(1);
            // Drop handles of dead flows whose CloseUdp command was lost (full channel).
            udp_ports.retain(|_, tx| !tx.is_closed());
            for (&h, (_, bridge)) in &mut tcp_bridges {
                let state = sockets.get::<smoltcp::socket::tcp::Socket>(h).state();
                if state == smoltcp::socket::tcp::State::Closed
                    || bridge.app_closed
                    || bridge.connect_tx.is_some()
                {
                    if !bridge.local_queued {
                        bridge.local_queued = true;
                        local_dirty.push(h);
                    }
                    tcp_dirty = true;
                }
            }
            for (peer_idx, peer) in peers.iter_mut().enumerate() {
                peer.crypto.expire_sessions(now);
                // Give up after REKEY_ATTEMPT_TIME: stale queued packets are discarded
                // and a fresh attempt starts with the next outgoing packet.
                if peer.crypto.attempt_expired(now) {
                    while let Some((buf, _)) = peer.tx_queue.pop_front() {
                        device.recycle(buf);
                    }
                }
                if !peer.tx_queue.is_empty() && peer.crypto.needs_handshake(now) {
                    if let Ok((init_pkt, idx)) = peer.crypto.initiate_handshake() {
                        index_to_peer.insert(idx, peer_idx);
                        send_udp_fast(&socket, &init_pkt, peer.endpoint).await;
                    }
                } else if peer.crypto.rekey_wanted(now) && peer.crypto.needs_handshake(now) {
                    if let Ok((init_pkt, idx)) = peer.crypto.initiate_handshake() {
                        index_to_peer.insert(idx, peer_idx);
                        send_udp_fast(&socket, &init_pkt, peer.endpoint).await;
                    }
                } else if peer.crypto.maybe_keepalive_into(now, &mut seal_buf) {
                    send_udp_fast(&socket, &seal_buf, peer.endpoint).await;
                }
            }
            prune_indexes(&mut index_to_peer, |p, i| peers[p].crypto.owns_index(i));
        }

        // 4. Compute next wakeup deadline.
        let has_tcp = !tcp_bridges.is_empty() || !device.rx_queue.is_empty();
        let poll_wait = if tcp_dirty {
            Duration::ZERO
        } else if has_tcp {
            iface
                .poll_delay(smol_now, &sockets)
                .map(|d| Duration::from_micros(d.total_micros()))
                .unwrap_or(Duration::from_millis(250))
                .min(Duration::from_millis(250))
        } else {
            Duration::from_millis(250)
        };
        let sleep_dur = poll_wait.min(next_keepalive_check.saturating_duration_since(now));
        sleep.as_mut().reset(now_tokio + sleep_dur);

        #[cfg(target_os = "linux")]
        tokio::select! {
            biased;
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else {
                    return Ok(());
                };
                let cmd_now = Instant::now();
                if handle_outbound_cmd(
                    cmd,
                    &config,
                    &mut iface,
                    &mut sockets,
                    &mut tcp_pool,
                    &dirty_queue,
                    &mut tcp_bridges,
                    &mut tcp_tuples,
                    &mut local_dirty,
                    &mut udp_ports,
                    &mut next_ephemeral,
                    &alloc_port,
                    &allowed,
                    &mut peers,
                    &mut index_to_peer,
                    bind_addr,
                    &mut socket,
                    &local_addr_slot,
                    &rebind_count,
                    &mut seal_buf,
                    &mut tx_batch,
                    cmd_now,
                ).await {
                    tcp_dirty = true;
                    tcp_timer_due = true;
                }
                while let Ok(cmd) = cmd_rx.try_recv() {
                    if handle_outbound_cmd(
                        cmd,
                        &config,
                        &mut iface,
                        &mut sockets,
                        &mut tcp_pool,
                        &dirty_queue,
                        &mut tcp_bridges,
                        &mut tcp_tuples,
                        &mut local_dirty,
                        &mut udp_ports,
                        &mut next_ephemeral,
                        &alloc_port,
                        &allowed,
                        &mut peers,
                        &mut index_to_peer,
                        bind_addr,
                        &mut socket,
                        &local_addr_slot,
                        &rebind_count,
                        &mut seal_buf,
                        &mut tx_batch,
                        cmd_now,
                    ).await {
                        tcp_dirty = true;
                        tcp_timer_due = true;
                    }
                }
                tx_batch.flush(&socket).await;
            }
            res = socket.readable() => {
                if res.is_ok() {
                    let rx_now = Instant::now();
                    for _ in 0..2 {
                        let Ok(count) = rx_batch.try_recv(&socket) else {
                            break;
                        };
                        for i in 0..count {
                            if let Some(from) = rx_batch.addrs[i] {
                                let n = rx_batch.lens[i];
                                if let Some(ip_len) = handle_outbound_wire_packet(
                                    &mut rx_batch.bufs[i][..n],
                                    from,
                                    &mut peers,
                                    &mut index_to_peer,
                                    &allowed,
                                    &mut device,
                                    &mut tcp_bridges,
                                    &tcp_tuples,
                                    &mut local_dirty,
                                    &mut udp_ports,
                                    &socket,
                                    rx_now,
                                    &mut tx_batch,
                                ).await {
                                    let replacement = device.take_rx_buf_initialized(rx_batch.slot_len);
                                    let owned = rx_batch.take_buf(i, replacement);
                                    device.push_rx_range(
                                        owned,
                                        TRANSPORT_HEADER_LEN,
                                        TRANSPORT_HEADER_LEN + ip_len,
                                    );
                                    tcp_dirty = true;
                                }
                            }
                        }
                        if count < udp_batch::WG_BATCH_SIZE {
                            break;
                        }
                    }
                    tx_batch.flush(&socket).await;
                }
            }
            _ = wake.notified() => {
                tcp_dirty = true;
            }
            _ = &mut sleep => {
                if has_tcp {
                    tcp_dirty = true;
                    tcp_timer_due = true;
                }
            }
        }

        #[cfg(not(target_os = "linux"))]
        tokio::select! {
            biased;
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else {
                    return Ok(());
                };
                let cmd_now = Instant::now();
                if handle_outbound_cmd(
                    cmd,
                    &config,
                    &mut iface,
                    &mut sockets,
                    &mut tcp_pool,
                    &dirty_queue,
                    &mut tcp_bridges,
                    &mut tcp_tuples,
                    &mut local_dirty,
                    &mut udp_ports,
                    &mut next_ephemeral,
                    &alloc_port,
                    &allowed,
                    &mut peers,
                    &mut index_to_peer,
                    bind_addr,
                    &mut socket,
                    &local_addr_slot,
                    &rebind_count,
                    &mut seal_buf,
                    &mut tx_batch,
                    cmd_now,
                ).await {
                    tcp_dirty = true;
                    tcp_timer_due = true;
                }
                // Drain any other queued commands without waiting.
                while let Ok(cmd) = cmd_rx.try_recv() {
                    if handle_outbound_cmd(
                        cmd,
                        &config,
                        &mut iface,
                        &mut sockets,
                        &mut tcp_pool,
                        &dirty_queue,
                        &mut tcp_bridges,
                        &mut tcp_tuples,
                        &mut local_dirty,
                        &mut udp_ports,
                        &mut next_ephemeral,
                        &alloc_port,
                        &allowed,
                        &mut peers,
                        &mut index_to_peer,
                        bind_addr,
                        &mut socket,
                        &local_addr_slot,
                        &rebind_count,
                        &mut seal_buf,
                        &mut tx_batch,
                        cmd_now,
                    ).await {
                        tcp_dirty = true;
                        tcp_timer_due = true;
                    }
                }
                tx_batch.flush(&socket).await;
            }
            res = socket.recv_from(&mut recv_buf) => {
                if let Ok((n, from)) = res {
                    let rx_now = Instant::now();
                    if let Some(ip_len) = handle_outbound_wire_packet(
                        &mut recv_buf[..n],
                        from,
                        &mut peers,
                        &mut index_to_peer,
                        &allowed,
                        &mut device,
                        &mut tcp_bridges,
                        &tcp_tuples,
                        &mut local_dirty,
                        &mut udp_ports,
                        &socket,
                        rx_now,
                        &mut tx_batch,
                    ).await {
                        let replacement = device.take_rx_buf_initialized(recv_buf.len());
                        let owned = std::mem::replace(&mut recv_buf, replacement);
                        device.push_rx_range(
                            owned,
                            TRANSPORT_HEADER_LEN,
                            TRANSPORT_HEADER_LEN + ip_len,
                        );
                        tcp_dirty = true;
                    }
                    // Drain any additional immediately readable UDP packets.
                    for _ in 0..64 {
                        match socket.try_recv_from(&mut recv_buf) {
                            Ok((n, from)) => {
                                if let Some(ip_len) = handle_outbound_wire_packet(
                                    &mut recv_buf[..n],
                                    from,
                                    &mut peers,
                                    &mut index_to_peer,
                                    &allowed,
                                    &mut device,
                                    &mut tcp_bridges,
                                    &tcp_tuples,
                                    &mut local_dirty,
                                    &mut udp_ports,
                                    &socket,
                                    rx_now,
                                    &mut tx_batch,
                                ).await {
                                    let replacement = device.take_rx_buf_initialized(recv_buf.len());
                                    let owned = std::mem::replace(&mut recv_buf, replacement);
                                    device.push_rx_range(
                                        owned,
                                        TRANSPORT_HEADER_LEN,
                                        TRANSPORT_HEADER_LEN + ip_len,
                                    );
                                    tcp_dirty = true;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    tx_batch.flush(&socket).await;
                }
            }
            _ = wake.notified() => {
                tcp_dirty = true;
            }
            _ = &mut sleep => {
                if has_tcp {
                    tcp_dirty = true;
                    tcp_timer_due = true;
                }
            }
        }
    }
}

/// Returns `true` when `smoltcp` TCP state was mutated (e.g. new `DialTcp` SYN).
#[allow(clippy::too_many_arguments)]
async fn handle_outbound_cmd(
    cmd: OutboundCmd,
    config: &DeviceConfig,
    iface: &mut smoltcp::iface::Interface,
    sockets: &mut SocketSet<'static>,
    tcp_pool: &mut TcpSocketPool,
    dirty_queue: &Arc<DirtyBridgeQueue>,
    tcp_bridges: &mut HashMap<SocketHandle, ((SocketAddr, SocketAddr), TcpBridge)>,
    tcp_tuples: &mut HashMap<(SocketAddr, SocketAddr), SocketHandle>,
    local_dirty: &mut Vec<SocketHandle>,
    udp_ports: &mut HashMap<u16, mpsc::Sender<(SocketAddr, Vec<u8>)>>,
    next_ephemeral: &mut u16,
    alloc_port: &impl Fn(&mut u16, &HashMap<u16, mpsc::Sender<(SocketAddr, Vec<u8>)>>) -> Option<u16>,
    allowed: &AllowedIpsTable,
    peers: &mut [OutboundPeer],
    index_to_peer: &mut HashMap<u32, usize>,
    bind_addr: SocketAddr,
    socket: &mut UdpSocket,
    local_addr_slot: &Arc<std::sync::Mutex<Option<SocketAddr>>>,
    rebind_count: &Arc<std::sync::atomic::AtomicU64>,
    seal_buf: &mut Vec<u8>,
    tx_batch: &mut udp_batch::UdpTxBatch,
    now: Instant,
) -> bool {
    match cmd {
        OutboundCmd::DialTcp { dst, reply } => {
            let local_ip = match dst.ip() {
                IpAddr::V4(_) => config.local_v4().map(IpAddr::V4),
                IpAddr::V6(_) => config.local_v6().map(IpAddr::V6),
            };
            let Some(local_ip) = local_ip else {
                let _ = reply.send(Err(anyhow::anyhow!(
                    "WireGuard outbound has no local address matching target family {dst}"
                )));
                return false;
            };
            let Some(local_port) = alloc_port(next_ephemeral, udp_ports) else {
                let _ = reply.send(Err(anyhow::anyhow!(
                    "WireGuard outbound has no free local port"
                )));
                return false;
            };
            let local_ep = SocketAddr::new(local_ip, local_port);
            let mut tcp_sock = tcp_pool.take();
            let cx = iface.context();
            if let Err(err) =
                tcp_sock.connect(cx, to_smol_endpoint(dst), to_smol_endpoint(local_ep))
            {
                tcp_pool.recycle(tcp_sock);
                let _ = reply.send(Err(anyhow::anyhow!("smoltcp connect failed: {err:?}")));
                return false;
            }
            let handle = sockets.add(tcp_sock);
            let (conn_tx, conn_rx) = oneshot::channel();
            let (stream, mut bridge) =
                WgTcpStream::pair_for_bridge(handle, dirty_queue.clone(), Some(conn_tx));
            bridge.local_queued = true;
            local_dirty.push(handle);
            let rx_tuple = (dst, local_ep);
            tcp_tuples.insert(rx_tuple, handle);
            tcp_bridges.insert(handle, (rx_tuple, bridge));
            // Spawn a tiny waiter so the actor never blocks waiting for the TCP handshake.
            tokio::spawn(async move {
                let mut reply = reply;
                let mut conn_rx = conn_rx;
                // If the dialer gave up (timeout), drop the stream so the bridge is torn down
                // instead of retransmitting SYNs for a dead request.
                let outcome = tokio::select! {
                    _ = reply.closed() => None,
                    r = &mut conn_rx => Some(r),
                };
                match outcome {
                    None => drop(stream),
                    Some(Ok(Ok(()))) => {
                        let _ = reply.send(Ok(stream));
                    }
                    Some(Ok(Err(e))) => {
                        let _ = reply.send(Err(e));
                    }
                    Some(Err(_)) => {
                        let _ = reply.send(Err(anyhow::anyhow!("WireGuard TCP dial cancelled")));
                    }
                }
            });
            true
        }
        OutboundCmd::OpenUdp { is_v6, reply } => {
            let has_addr = if is_v6 {
                config.local_v6().is_some()
            } else {
                config.local_v4().is_some()
            };
            if !has_addr {
                let _ = reply.send(Err(anyhow::anyhow!(
                    "WireGuard outbound has no local address for UDP target family"
                )));
                return false;
            }
            let Some(local_port) = alloc_port(next_ephemeral, udp_ports) else {
                let _ = reply.send(Err(anyhow::anyhow!(
                    "WireGuard outbound has no free local port"
                )));
                return false;
            };
            let (tx, rx) = mpsc::channel(64);
            udp_ports.insert(local_port, tx);
            let _ = reply.send(Ok((local_port, rx)));
            false
        }
        OutboundCmd::SendUdp {
            local_port,
            dst,
            payload,
        } => {
            let local_ip = match dst.ip() {
                IpAddr::V4(_) => config.local_v4().map(IpAddr::V4),
                IpAddr::V6(_) => config.local_v6().map(IpAddr::V6),
            };
            if let Some(local_ip) = local_ip {
                if let Some(peer_idx) = allowed.lookup(dst.ip()) {
                    let peer = &mut peers[peer_idx];
                    if peer.crypto.has_active_session_at(now) {
                        let slot = tx_batch.next_slot();
                        if let Some(ip_len) = build_udp_packet_into_at(
                            SocketAddr::new(local_ip, local_port),
                            dst,
                            &payload,
                            slot,
                            TRANSPORT_HEADER_LEN,
                        ) {
                            if let Ok(wire_len) =
                                peer.crypto.seal_transport_in_place(slot, ip_len, now)
                            {
                                tx_batch.commit_slot_len(wire_len, peer.endpoint);
                                if tx_batch.is_full() {
                                    tx_batch.flush(socket).await;
                                }
                            }
                        }
                    } else {
                        let mut buf =
                            Vec::with_capacity(TRANSPORT_HEADER_LEN + config.mtu + WG_TX_TAILROOM);
                        if let Some(ip_len) = build_udp_packet_into_at(
                            SocketAddr::new(local_ip, local_port),
                            dst,
                            &payload,
                            &mut buf,
                            TRANSPORT_HEADER_LEN,
                        ) {
                            let _ = send_or_queue_to_peer(
                                peer,
                                peer_idx,
                                buf,
                                ip_len,
                                index_to_peer,
                                socket,
                                now,
                                tx_batch,
                            )
                            .await;
                        }
                    }
                }
            }
            false
        }
        OutboundCmd::CloseUdp { local_port } => {
            udp_ports.remove(&local_port);
            false
        }
        OutboundCmd::Rebind => {
            tx_batch.flush(socket).await;
            match bind_udp(bind_addr).await {
                Ok(new_socket) => {
                    tune_wg_udp_socket(&new_socket);
                    *local_addr_slot.lock().unwrap() = new_socket.local_addr().ok();
                    *socket = new_socket;
                    rebind_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                Err(err) => {
                    crate::log::warn(
                        "proxy/wireguard/outbound",
                        &format!("UDP rebind failed: {err:#}"),
                    );
                }
            }
            let rebind_now = Instant::now();
            for (peer_idx, peer) in peers.iter_mut().enumerate() {
                if peer.crypto.has_active_session_at(rebind_now)
                    && peer
                        .crypto
                        .seal_transport_into(&[], rebind_now, seal_buf)
                        .is_ok()
                {
                    send_udp_fast(socket, seal_buf, peer.endpoint).await;
                }
                peer.crypto.reset_attempt();
                if let Ok((init_pkt, idx)) = peer.crypto.initiate_handshake() {
                    index_to_peer.insert(idx, peer_idx);
                    send_udp_fast(socket, &init_pkt, peer.endpoint).await;
                }
            }
            false
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_or_queue_to_peer(
    peer: &mut OutboundPeer,
    peer_idx: usize,
    mut pkt_buf: Vec<u8>,
    ip_len: usize,
    index_to_peer: &mut HashMap<u32, usize>,
    socket: &UdpSocket,
    now: Instant,
    tx_batch: &mut udp_batch::UdpTxBatch,
) -> Option<Vec<u8>> {
    if peer.crypto.has_active_session_at(now) {
        if let Ok(wire_len) = peer
            .crypto
            .seal_transport_in_place(&mut pkt_buf, ip_len, now)
        {
            let old = tx_batch.push_swap(pkt_buf, wire_len, peer.endpoint);
            if tx_batch.is_full() {
                tx_batch.flush(socket).await;
            }
            return Some(old);
        }
        return Some(pkt_buf);
    }
    if peer.crypto.attempt_expired(now) {
        // The previous attempt gave up: drop stale packets, start over for this one.
        peer.tx_queue.clear();
        peer.crypto.reset_attempt();
    }
    let evicted = if peer.tx_queue.len() >= MAX_QUEUED_PACKETS_PER_PEER {
        peer.tx_queue.pop_front().map(|(b, _)| b)
    } else {
        None
    };
    peer.tx_queue.push_back((pkt_buf, ip_len));
    if peer.crypto.needs_handshake(now) {
        if let Ok((init_pkt, idx)) = peer.crypto.initiate_handshake() {
            index_to_peer.insert(idx, peer_idx);
            send_udp_fast(socket, &init_pkt, peer.endpoint).await;
        }
    }
    evicted
}

/// Processes a single incoming WireGuard UDP datagram for the outbound actor.
/// Returns `Some(ip_len)` when the caller should hand off `raw`'s backing buffer
/// zero-copy to `ChannelDevice` at `[TRANSPORT_HEADER_LEN..TRANSPORT_HEADER_LEN + ip_len]`.
#[allow(clippy::too_many_arguments)]
async fn handle_outbound_wire_packet(
    raw: &mut [u8],
    from: SocketAddr,
    peers: &mut [OutboundPeer],
    index_to_peer: &mut HashMap<u32, usize>,
    allowed: &AllowedIpsTable,
    device: &mut ChannelDevice,
    tcp_bridges: &mut HashMap<SocketHandle, ((SocketAddr, SocketAddr), TcpBridge)>,
    tcp_tuples: &HashMap<(SocketAddr, SocketAddr), SocketHandle>,
    local_dirty: &mut Vec<SocketHandle>,
    udp_ports: &mut HashMap<u16, mpsc::Sender<(SocketAddr, Vec<u8>)>>,
    socket: &UdpSocket,
    now: Instant,
    tx_batch: &mut udp_batch::UdpTxBatch,
) -> Option<usize> {
    if raw.len() < 8 {
        return None;
    }
    match raw[0] {
        MSG_HANDSHAKE_RESP if raw.len() == HANDSHAKE_RESP_LEN => {
            let receiver_idx = u32::from_le_bytes(raw[8..12].try_into().unwrap());
            let Some(&peer_idx) = index_to_peer.get(&receiver_idx) else {
                return None;
            };
            let peer = &mut peers[peer_idx];
            if let Ok((_local_idx, keepalive)) = peer.crypto.consume_handshake_response(raw) {
                peer.endpoint = from;
                // Send confirmation keepalive (or queued packets).
                if peer.tx_queue.is_empty() {
                    send_udp_fast(socket, &keepalive, peer.endpoint).await;
                } else {
                    while let Some((mut pkt, ip_len)) = peer.tx_queue.pop_front() {
                        if let Ok(wire_len) =
                            peer.crypto.seal_transport_in_place(&mut pkt, ip_len, now)
                        {
                            let old = tx_batch.push_swap(pkt, wire_len, peer.endpoint);
                            device.recycle(old);
                            if tx_batch.is_full() {
                                tx_batch.flush(socket).await;
                            }
                        } else {
                            device.recycle(pkt);
                        }
                    }
                }
            }
            None
        }
        MSG_COOKIE_REPLY if raw.len() == COOKIE_REPLY_LEN => {
            let receiver_idx = u32::from_le_bytes(raw[4..8].try_into().unwrap());
            if let Some(&peer_idx) = index_to_peer.get(&receiver_idx) {
                let _ = peers[peer_idx].crypto.consume_cookie_reply(raw);
            }
            None
        }
        MSG_TRANSPORT_DATA => {
            let receiver_idx = u32::from_le_bytes(raw[4..8].try_into().unwrap());
            let Some(&peer_idx) = index_to_peer.get(&receiver_idx) else {
                return None;
            };
            let peer = &mut peers[peer_idx];
            let Ok(maybe_pkt) = peer.crypto.open_transport_in_place(raw, now) else {
                return None;
            };
            peer.endpoint = from;
            let ip_pkt = maybe_pkt?;
            // Cryptokey routing verification
            let src_ip = packet_src_ip(ip_pkt)?;
            if !allowed.allowed_for_peer(peer_idx, src_ip) {
                return None;
            }
            // Route UDP replies directly to our UDP port table; everything else goes to smoltcp.
            if let Some((src, dst, payload)) = parse_udp_packet_ref(ip_pkt) {
                if let Some(tx) = udp_ports.get(&dst.port()) {
                    if let Ok(permit) = tx.try_reserve() {
                        permit.send((src, payload.to_vec()));
                    }
                    return None;
                }
            }
            if let Some(tuple) = parse_tcp_tuple(ip_pkt) {
                if let Some(&h) = tcp_tuples.get(&tuple) {
                    if let Some((_, bridge)) = tcp_bridges.get_mut(&h) {
                        if !bridge.local_queued {
                            bridge.local_queued = true;
                            local_dirty.push(h);
                        }
                    }
                }
            } else if has_ipv6_ext_header(ip_pkt) {
                for (&h, (_, bridge)) in tcp_bridges.iter_mut() {
                    if !bridge.local_queued {
                        bridge.local_queued = true;
                        local_dirty.push(h);
                    }
                }
            }
            Some(ip_pkt.len())
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Inbound (`Inbound::WireGuard`)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RawInboundProfile {
    #[serde(default)]
    tag: String,
    #[serde(default)]
    port: crate::config::PortSpec,
    #[serde(default)]
    listen: Option<String>,
    settings: serde_json::Value,
    #[serde(default, rename = "streamSettings")]
    stream_settings: crate::config::InboundStreamSettings,
    sniffing: Option<Sniffing>,
}

pub struct Inbound {
    pub tag: String,
    /// Every listener, in ascending port order.
    pub addresses: Vec<SocketAddr>,
    pub config: Arc<DeviceConfig>,
    socket_options: crate::config::SocketOptions,
    pub sniffing: Sniffing,
}

impl Inbound {
    pub fn parse(value: serde_json::Value) -> Result<Self> {
        let profile: RawInboundProfile =
            serde_json::from_value(value).context("invalid WireGuard inbound")?;
        ensure!(!profile.port.is_empty(), "WireGuard inbound without a port");
        let config = DeviceConfig::parse(profile.settings, false)?;
        let listen_ip =
            crate::config::listen_ip(profile.listen.as_deref(), IpAddr::V4(Ipv4Addr::UNSPECIFIED))?;
        let addresses = profile
            .port
            .ports()
            .iter()
            .map(|port| SocketAddr::new(listen_ip, *port))
            .collect();
        let socket_options = profile.stream_settings.sockopt;
        socket_options.warn_unimplemented_inbound("WireGuard inbound");
        Ok(Self {
            tag: profile.tag,
            addresses,
            config: Arc::new(config),
            socket_options,
            sniffing: profile.sniffing.unwrap_or_default(),
        })
    }

    #[allow(dead_code)]
    pub fn start(
        self,
        services: &mut JoinSet<Result<()>>,
        backend: Arc<Backend>,
        traffic: Arc<Traffic>,
    ) -> Result<()> {
        let (tx, rx) = tokio::sync::watch::channel(false);
        for handle in self.start_handles(backend, traffic, rx)? {
            let tx = tx.clone();
            services.spawn(async move {
                let _keep_tx = tx;
                handle.await?
            });
        }
        Ok(())
    }

    pub fn start_handles(
        self,
        backend: Arc<Backend>,
        traffic: Arc<Traffic>,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Result<Vec<tokio::task::JoinHandle<Result<()>>>> {
        let sockets = self
            .addresses
            .iter()
            .map(|&a| self.bind_udp(a))
            .collect::<Result<Vec<_>>>()?;
        Ok(Arc::new(self).start_bound(sockets, backend, traffic, shutdown))
    }

    pub(crate) fn bind_udp(&self, address: SocketAddr) -> Result<UdpSocket> {
        bind_inbound_udp(address, &self.socket_options)
    }

    pub(crate) fn start_bound(
        self: &Arc<Self>,
        sockets: Vec<UdpSocket>,
        backend: Arc<Backend>,
        traffic: Arc<Traffic>,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Vec<tokio::task::JoinHandle<Result<()>>> {
        let handshake = Arc::new(InboundHandshakeState::new(
            self.config.peers.len(),
            Instant::now(),
        ));
        let inbound = self;
        let mut handles = Vec::new();
        for socket in sockets {
            let inbound = inbound.clone();
            let backend = backend.clone();
            let traffic = traffic.clone();
            let shutdown = shutdown.clone();
            let handshake = handshake.clone();
            handles.push(tokio::spawn(async move {
                let local_addr = socket.local_addr()?;
                crate::log::info(
                    "proxy/wireguard/inbound",
                    &format!(
                        "listening udp on {local_addr} [{}]",
                        crate::state::display_tag(&inbound.tag)
                    ),
                );
                run_inbound_actor(inbound, socket, backend, traffic, shutdown, handshake).await
            }));
        }
        handles
    }
}

fn bind_inbound_udp(
    address: SocketAddr,
    options: &crate::config::SocketOptions,
) -> Result<UdpSocket> {
    let mut addr = address;
    let ipv4_wildcard = addr.is_ipv4() && addr.ip().is_unspecified();
    if ipv4_wildcard {
        addr = SocketAddr::from((Ipv6Addr::UNSPECIFIED, addr.port()));
    }
    let sock = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    if addr.is_ipv6() {
        sock.set_only_v6(!ipv4_wildcard && options.v6only)?;
    }
    let _ = sock.set_recv_buffer_size(WG_UDP_SOCKET_BUF);
    let _ = sock.set_send_buffer_size(WG_UDP_SOCKET_BUF);
    crate::address::apply_udp_socket_options(&sock, options)?;
    let _ = crate::udp_offload::configure_udp_socket(
        &sock,
        &crate::udp_offload::UdpOffloadConfig::gso_only(),
    );
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    Ok(UdpSocket::from_std(sock.into())?)
}

/// Bookkeeping of inbound userspace TCP flows: tuple/handle maps, per-peer counts and
/// streams parked until the in-tunnel 3-way handshake completes.
#[derive(Default)]
struct TcpFlows {
    tuples: HashMap<(SocketAddr, SocketAddr), smoltcp::iface::SocketHandle>,
    owners: HashMap<smoltcp::iface::SocketHandle, ((SocketAddr, SocketAddr), usize)>,
    per_peer: HashMap<usize, usize>,
    pending: HashMap<(SocketAddr, SocketAddr), PendingFlow>,
}

struct PendingFlow {
    stream: WgTcpStream,
    since: Instant,
    peer_idx: usize,
}

impl TcpFlows {
    fn can_admit(&self, peer_idx: usize) -> bool {
        self.tuples.len() < MAX_TCP_TOTAL
            && self.per_peer.get(&peer_idx).copied().unwrap_or(0) < MAX_TCP_PER_PEER
    }

    fn insert(
        &mut self,
        key: (SocketAddr, SocketAddr),
        handle: smoltcp::iface::SocketHandle,
        peer_idx: usize,
    ) {
        self.tuples.insert(key, handle);
        self.owners.insert(handle, (key, peer_idx));
        *self.per_peer.entry(peer_idx).or_insert(0) += 1;
    }

    /// O(1) removal when a bridge finished.
    fn remove(&mut self, handle: smoltcp::iface::SocketHandle) {
        if let Some((key, peer_idx)) = self.owners.remove(&handle) {
            if self.tuples.get(&key) == Some(&handle) {
                self.tuples.remove(&key);
            }
            self.pending.remove(&key);
            if let Some(n) = self.per_peer.get_mut(&peer_idx) {
                *n = n.saturating_sub(1);
            }
        }
    }
}

struct InboundPeer {
    crypto: PeerCrypto,
    endpoint: Option<SocketAddr>,
    email: String,
}

pub(crate) struct InboundUdpReply {
    pub(crate) peer_idx: usize,
    pub(crate) src: SocketAddr,
    pub(crate) dst: SocketAddr,
    pub(crate) data: Bytes,
}

struct InboundUdpSession {
    tx: mpsc::Sender<Packet>,
    last_active: Instant,
    abort: tokio::task::AbortHandle,
}

impl Drop for InboundUdpSession {
    fn drop(&mut self) {
        self.abort.abort();
    }
}

async fn run_inbound_actor(
    inbound: Arc<Inbound>,
    socket: UdpSocket,
    backend: Arc<Backend>,
    traffic: Arc<Traffic>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    handshake: Arc<InboundHandshakeState>,
) -> Result<()> {
    let listener_addr = canonical_address(socket.local_addr()?);
    let epoch = Instant::now();
    let mut device =
        ChannelDevice::with_tx_padding(inbound.config.mtu, TRANSPORT_HEADER_LEN, WG_TX_TAILROOM);
    let mut iface = build_interface(
        &mut device,
        &inbound.config.addresses,
        true, // Accept TCP connections to ANY destination IP!
        smol_instant(epoch, epoch),
    );
    let mut sockets = SocketSet::new(vec![]);
    let mut tcp_pool = TcpSocketPool::new();
    let wake = Arc::new(Notify::new());
    let dirty_queue = Arc::new(DirtyBridgeQueue::new(wake.clone()));
    let mut tcp_bridges: HashMap<SocketHandle, TcpBridge> = HashMap::new();
    let mut local_dirty: Vec<SocketHandle> = Vec::with_capacity(64);
    let mut dirty_work: Vec<SocketHandle> = Vec::with_capacity(64);
    let mut app_dirty_scratch: Vec<SocketHandle> = Vec::with_capacity(64);
    let mut flows = TcpFlows::default();

    let allowed = inbound.config.build_allowed_ips();
    let mut peers: Vec<InboundPeer> = Vec::with_capacity(inbound.config.peers.len());
    let mut pub_to_peer: HashMap<[u8; 32], usize> = HashMap::new();
    let mut index_to_peer: HashMap<u32, usize> = HashMap::new();

    for (idx, p) in inbound.config.peers.iter().enumerate() {
        let mut crypto = PeerCrypto::new(
            inbound.config.secret_key,
            p.public_key,
            p.preshared_key,
            inbound.config.reserved,
            p.keepalive,
        )?;
        crypto.set_mtu(inbound.config.mtu);
        crypto.set_shared_handshake_replay(handshake.peers[idx].clone());
        pub_to_peer.insert(p.public_key, idx);
        peers.push(InboundPeer {
            crypto,
            endpoint: None,
            email: p.email.clone(),
        });
    }

    let (udp_reply_tx, mut udp_reply_rx) = mpsc::channel::<InboundUdpReply>(256);
    let mut udp_sessions: HashMap<(usize, SocketAddr), InboundUdpSession> = HashMap::new();
    let mut per_peer_udp: Vec<usize> = vec![0; peers.len()];
    let mut pending_keys: Vec<(SocketAddr, SocketAddr)> = Vec::new();

    #[cfg(not(target_os = "linux"))]
    let mut recv_buf = vec![0u8; 65_536];
    #[cfg(target_os = "linux")]
    let mut rx_batch = udp_batch::UdpRxBatch::new(inbound.config.mtu);
    let mut tx_batch = udp_batch::UdpTxBatch::new(inbound.config.mtu);
    let mut seal_buf = Vec::with_capacity(inbound.config.mtu + 64);
    let mut tcp_rx_slab = BytesMut::with_capacity(TCP_RX_SLAB_CAP);
    let mut next_maintenance = epoch + Duration::from_secs(1);
    let mut tcp_dirty = false;
    let mut tcp_timer_due = false;
    let sleep = tokio::time::sleep(Duration::from_millis(250));
    tokio::pin!(sleep);

    loop {
        let now_tokio = tokio::time::Instant::now();
        let now = now_tokio.into_std();
        let smol_now = smol_instant(epoch, now);

        if dirty_queue.has_pending() {
            tcp_dirty = true;
        }

        // 1. Poll smoltcp and pump only dirty TCP bridges when TCP state is dirty.
        if tcp_dirty {
            if !device.rx_queue.is_empty() || tcp_timer_due {
                iface.poll(smol_now, &mut device, &mut sockets);
                tcp_timer_due = false;
            }
            dirty_queue.drain_into(&mut app_dirty_scratch);
            for h in app_dirty_scratch.drain(..) {
                if let Some(bridge) = tcp_bridges.get_mut(&h) {
                    bridge.clear_app_queued();
                    if !bridge.local_queued {
                        bridge.local_queued = true;
                        local_dirty.push(h);
                    }
                }
            }
            std::mem::swap(&mut dirty_work, &mut local_dirty);
            let mut any_progressed = false;
            for h in dirty_work.drain(..) {
                let outcome = match tcp_bridges.get_mut(&h) {
                    Some(bridge) => {
                        bridge.local_queued = false;
                        bridge.pump_at(&mut sockets, &mut tcp_rx_slab, now)
                    }
                    None => continue,
                };
                any_progressed |= outcome.progressed;
                if outcome.closed {
                    tcp_bridges.remove(&h);
                    flows.remove(h);
                    tcp_pool.remove_and_recycle(&mut sockets, h);
                }
            }

            // 1b. Start upstream dials for flows whose in-tunnel handshake completed, abort stale ones.
            let aborted_stale = spawn_established_flows(
                &mut flows,
                &mut pending_keys,
                &mut sockets,
                &mut tcp_bridges,
                &mut local_dirty,
                listener_addr,
                &inbound,
                &backend,
                &traffic,
                &peers,
                now,
            );
            if any_progressed || aborted_stale || !device.rx_queue.is_empty() {
                iface.poll(smol_now, &mut device, &mut sockets);
            }

            // 2. Drain outbound IP packets from smoltcp -> encrypt in-place -> send to peer.
            while let Some((mut pkt_buf, ip_len)) = device.pop_tx_with_len() {
                let ip_slice = &pkt_buf[TRANSPORT_HEADER_LEN..TRANSPORT_HEADER_LEN + ip_len];
                if let Some(dst_ip) = packet_dst_ip(ip_slice) {
                    if let Some(peer_idx) = allowed.lookup(dst_ip) {
                        let peer = &mut peers[peer_idx];
                        if let Some(ep) = peer.endpoint {
                            if let Ok(wire_len) =
                                peer.crypto
                                    .seal_transport_in_place(&mut pkt_buf, ip_len, now)
                            {
                                let old = tx_batch.push_swap(pkt_buf, wire_len, ep);
                                device.recycle(old);
                                if tx_batch.is_full() {
                                    tx_batch.flush(&socket).await;
                                }
                                continue;
                            }
                        }
                    }
                }
                device.recycle(pkt_buf);
            }
            tx_batch.flush(&socket).await;
            tcp_dirty = !device.rx_queue.is_empty() || !local_dirty.is_empty();
        }

        // 3. Periodic maintenance (keepalives, idle UDP session cleanup, timer-closed TCP reap).
        if now >= next_maintenance {
            next_maintenance = now + Duration::from_secs(1);
            for (&h, bridge) in &mut tcp_bridges {
                let state = sockets.get::<smoltcp::socket::tcp::Socket>(h).state();
                if state == smoltcp::socket::tcp::State::Closed || bridge.app_closed {
                    if !bridge.local_queued {
                        bridge.local_queued = true;
                        local_dirty.push(h);
                    }
                    tcp_dirty = true;
                }
            }
            if !flows.pending.is_empty() {
                tcp_dirty = true;
            }
            for peer in &mut peers {
                peer.crypto.expire_sessions(now);
                if let Some(ep) = peer.endpoint {
                    if peer.crypto.maybe_keepalive_into(now, &mut seal_buf) {
                        send_udp_fast(&socket, &seal_buf, ep).await;
                    }
                }
            }
            prune_indexes(&mut index_to_peer, |p, i| peers[p].crypto.owns_index(i));
            udp_sessions.retain(|&(peer_idx, _), s| {
                let keep = !s.tx.is_closed()
                    && now.saturating_duration_since(s.last_active) < UDP_SESSION_IDLE;
                if !keep {
                    per_peer_udp[peer_idx] = per_peer_udp[peer_idx].saturating_sub(1);
                }
                keep
            });
        }

        let has_tcp =
            !tcp_bridges.is_empty() || !flows.pending.is_empty() || !device.rx_queue.is_empty();
        let poll_wait = if tcp_dirty {
            Duration::ZERO
        } else if has_tcp {
            iface
                .poll_delay(smol_now, &sockets)
                .map(|d| Duration::from_micros(d.total_micros()))
                .unwrap_or(Duration::from_millis(250))
                .min(Duration::from_millis(250))
        } else {
            Duration::from_millis(250)
        };
        let sleep_dur = poll_wait.min(next_maintenance.saturating_duration_since(now));
        sleep.as_mut().reset(now_tokio + sleep_dur);

        #[cfg(target_os = "linux")]
        tokio::select! {
            biased;
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
            }
            Some(reply) = udp_reply_rx.recv() => {
                let tx_now = Instant::now();
                send_inbound_udp_reply(reply, &mut peers, &socket, tx_now, &mut tx_batch).await;
                while let Ok(reply) = udp_reply_rx.try_recv() {
                    send_inbound_udp_reply(reply, &mut peers, &socket, tx_now, &mut tx_batch).await;
                }
                tx_batch.flush(&socket).await;
            }
            res = socket.readable() => {
                if res.is_ok() {
                    let rx_now = Instant::now();
                    for _ in 0..2 {
                        let Ok(count) = rx_batch.try_recv(&socket) else {
                            break;
                        };
                        for i in 0..count {
                            if let Some(from) = rx_batch.addrs[i] {
                                let n = rx_batch.lens[i];
                                if let Some((ip_len, syn_inserted)) = handle_inbound_wire_packet(
                                    &mut rx_batch.bufs[i][..n],
                                    from,
                                    listener_addr,
                                    &inbound,
                                    &backend,
                                    &traffic,
                                    &mut peers,
                                    &pub_to_peer,
                                    &mut index_to_peer,
                                    &allowed,
                                    &mut sockets,
                                    &mut tcp_pool,
                                    &dirty_queue,
                                    &mut tcp_bridges,
                                    &mut local_dirty,
                                    &mut flows,
                                    &mut udp_sessions,
                                    &mut per_peer_udp,
                                    &udp_reply_tx,
                                    &socket,
                                    rx_now,
                                    &handshake,
                                ).await {
                                    let replacement = device.take_rx_buf_initialized(rx_batch.slot_len);
                                    let owned = rx_batch.take_buf(i, replacement);
                                    device.push_rx_range(
                                        owned,
                                        TRANSPORT_HEADER_LEN,
                                        TRANSPORT_HEADER_LEN + ip_len,
                                    );
                                    tcp_dirty = true;
                                    if syn_inserted {
                                        // Poll immediately only when a new SYN listening socket was
                                        // inserted so it transitions to SynReceived before any
                                        // concurrent SYN to the same dst arrives.
                                        iface.poll(smol_instant(epoch, rx_now), &mut device, &mut sockets);
                                    }
                                }
                            }
                        }
                        if count < udp_batch::WG_BATCH_SIZE {
                            break;
                        }
                    }
                }
            }
            _ = wake.notified() => {
                tcp_dirty = true;
            }
            _ = &mut sleep => {
                if has_tcp {
                    tcp_dirty = true;
                    tcp_timer_due = true;
                }
            }
        }

        #[cfg(not(target_os = "linux"))]
        tokio::select! {
            biased;
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
            }
            Some(reply) = udp_reply_rx.recv() => {
                let tx_now = Instant::now();
                send_inbound_udp_reply(reply, &mut peers, &socket, tx_now, &mut tx_batch).await;
                while let Ok(reply) = udp_reply_rx.try_recv() {
                    send_inbound_udp_reply(reply, &mut peers, &socket, tx_now, &mut tx_batch).await;
                }
                tx_batch.flush(&socket).await;
            }
            res = socket.recv_from(&mut recv_buf) => {
                let rx_now = Instant::now();
                let mut next = Some(res);
                // Drain up to 64 additional immediately readable datagrams per wakeup.
                for _ in 0..65 {
                    let r = match next.take() {
                        Some(r) => r,
                        None => socket.try_recv_from(&mut recv_buf),
                    };
                    let Ok((n, from)) = r else { break };
                    if let Some((ip_len, syn_inserted)) = handle_inbound_wire_packet(
                        &mut recv_buf[..n],
                        from,
                        listener_addr,
                        &inbound,
                        &backend,
                        &traffic,
                        &mut peers,
                        &pub_to_peer,
                        &mut index_to_peer,
                        &allowed,
                        &mut sockets,
                        &mut tcp_pool,
                        &dirty_queue,
                        &mut tcp_bridges,
                        &mut local_dirty,
                        &mut flows,
                        &mut udp_sessions,
                        &mut per_peer_udp,
                        &udp_reply_tx,
                        &socket,
                        rx_now,
                        &handshake,
                    ).await {
                        let replacement = device.take_rx_buf_initialized(recv_buf.len());
                        let owned = std::mem::replace(&mut recv_buf, replacement);
                        device.push_rx_range(
                            owned,
                            TRANSPORT_HEADER_LEN,
                            TRANSPORT_HEADER_LEN + ip_len,
                        );
                        tcp_dirty = true;
                        if syn_inserted {
                            iface.poll(smol_instant(epoch, rx_now), &mut device, &mut sockets);
                        }
                    }
                }
            }
            _ = wake.notified() => {
                tcp_dirty = true;
            }
            _ = &mut sleep => {
                if has_tcp {
                    tcp_dirty = true;
                    tcp_timer_due = true;
                }
            }
        }
    }
}

async fn send_inbound_udp_reply(
    reply: InboundUdpReply,
    peers: &mut [InboundPeer],
    socket: &UdpSocket,
    now: Instant,
    tx_batch: &mut udp_batch::UdpTxBatch,
) {
    let Some(peer) = peers.get_mut(reply.peer_idx) else {
        return;
    };
    let Some(ep) = peer.endpoint else {
        return;
    };
    let slot = tx_batch.next_slot();
    if let Some(ip_len) = build_udp_packet_into_at(
        reply.src,
        reply.dst,
        &reply.data,
        slot,
        TRANSPORT_HEADER_LEN,
    ) {
        if let Ok(wire_len) = peer.crypto.seal_transport_in_place(slot, ip_len, now) {
            tx_batch.commit_slot_len(wire_len, ep);
            if tx_batch.is_full() {
                tx_batch.flush(socket).await;
            }
        }
    }
}

/// Processes one incoming WireGuard UDP datagram for the inbound actor.
/// Returns `Some((ip_len, syn_inserted))` when the caller should hand off `raw`'s
/// backing buffer zero-copy to `ChannelDevice` at `[TRANSPORT_HEADER_LEN..TRANSPORT_HEADER_LEN + ip_len]`.
#[allow(clippy::too_many_arguments)]
async fn handle_inbound_wire_packet(
    raw: &mut [u8],
    from: SocketAddr,
    listener_addr: SocketAddr,
    inbound: &Arc<Inbound>,
    backend: &Arc<Backend>,
    traffic: &Arc<Traffic>,
    peers: &mut [InboundPeer],
    pub_to_peer: &HashMap<[u8; 32], usize>,
    index_to_peer: &mut HashMap<u32, usize>,
    allowed: &AllowedIpsTable,
    sockets: &mut SocketSet<'static>,
    tcp_pool: &mut TcpSocketPool,
    dirty_queue: &Arc<DirtyBridgeQueue>,
    tcp_bridges: &mut HashMap<SocketHandle, TcpBridge>,
    local_dirty: &mut Vec<SocketHandle>,
    flows: &mut TcpFlows,
    udp_sessions: &mut HashMap<(usize, SocketAddr), InboundUdpSession>,
    per_peer_udp: &mut [usize],
    udp_reply_tx: &mpsc::Sender<InboundUdpReply>,
    socket: &UdpSocket,
    now: Instant,
    handshake: &InboundHandshakeState,
) -> Option<(usize, bool)> {
    if raw.len() < 8 {
        return None;
    }
    match raw[0] {
        MSG_HANDSHAKE_INIT if raw.len() == HANDSHAKE_INIT_LEN => {
            // Unauthenticated packets reach an X25519 here: bound the rate
            // across every port of this inbound, not once per actor.
            if !handshake.allow_limiter(now) {
                return None;
            }
            let Ok(parsed) = parse_handshake_initiation(
                &inbound.config.secret_key,
                &inbound.config.public_key,
                raw,
            ) else {
                return None;
            };
            let Some(&peer_idx) = pub_to_peer.get(&parsed.peer_pub) else {
                return None;
            };
            let peer = &mut peers[peer_idx];
            if let Ok((resp, local_idx)) = peer.crypto.accept_initiation(parsed) {
                peer.endpoint = Some(from);
                index_to_peer.insert(local_idx, peer_idx);
                send_udp_fast(socket, &resp, from).await;
            }
            None
        }
        MSG_TRANSPORT_DATA => {
            let receiver_idx = u32::from_le_bytes(raw[4..8].try_into().unwrap());
            let Some(&peer_idx) = index_to_peer.get(&receiver_idx) else {
                return None;
            };
            let peer = &mut peers[peer_idx];
            let Ok(maybe_pkt) = peer.crypto.open_transport_in_place(raw, now) else {
                return None;
            };
            peer.endpoint = Some(from);
            let ip_pkt = maybe_pkt?;
            let src_ip = packet_src_ip(ip_pkt)?;
            if !allowed.allowed_for_peer(peer_idx, src_ip) {
                return None;
            }

            // 1. UDP packet: dispatch into xrust's native UDP relay.
            if let Some((src, dst, payload)) = parse_udp_packet_ref(ip_pkt) {
                let key = (peer_idx, src);
                // A session whose relay task ended is a black hole: recreate it.
                if udp_sessions.get(&key).is_some_and(|s| s.tx.is_closed()) {
                    if udp_sessions.remove(&key).is_some() {
                        per_peer_udp[peer_idx] = per_peer_udp[peer_idx].saturating_sub(1);
                    }
                }
                if !udp_sessions.contains_key(&key)
                    && (udp_sessions.len() >= MAX_UDP_TOTAL
                        || per_peer_udp[peer_idx] >= MAX_UDP_PER_PEER)
                {
                    return None;
                }
                let session = udp_sessions.entry(key).or_insert_with(|| {
                    per_peer_udp[peer_idx] += 1;
                    let email = peer.email.clone();
                    let (pkt_tx, pkt_rx) = mpsc::channel::<Packet>(64);
                    let inbound = inbound.clone();
                    let backend = backend.clone();
                    let traffic = traffic.clone();
                    let replies = udp::Replies::WireGuard(udp_reply_tx.clone(), peer_idx, src);
                    let task = tokio::spawn(async move {
                        let flow = Flow {
                            inbound: &inbound.tag,
                            email: &email,
                            id: Uuid::nil(),
                            route: 0,
                            peer: canonical_address(src),
                            listener: listener_addr,
                        };
                        let ctx = ContextInfo {
                            backend: &backend,
                            traffic,
                            flow,
                            sniffing: &inbound.sniffing,
                        };
                        let _ = udp::relay_packets(pkt_rx, replies, &ctx).await;
                    });
                    InboundUdpSession {
                        tx: pkt_tx,
                        last_active: now,
                        abort: task.abort_handle(),
                    }
                });
                session.last_active = now;
                if let Ok(permit) = session.tx.try_reserve() {
                    permit.send(Packet {
                        target: Target {
                            host: Host::Ip(dst.ip()),
                            port: dst.port(),
                        },
                        data: Bytes::copy_from_slice(payload),
                    });
                }
                return None;
            }

            // 2. TCP SYN: create a listening smoltcp socket on `dst` and feed the SYN.
            let mut syn_inserted = false;
            if let Some((src, dst)) = parse_tcp_syn(ip_pkt) {
                if let Some(&h) = flows.tuples.get(&(src, dst)) {
                    if let Some(bridge) = tcp_bridges.get_mut(&h) {
                        if !bridge.local_queued {
                            bridge.local_queued = true;
                            local_dirty.push(h);
                        }
                    }
                } else {
                    if !flows.can_admit(peer_idx) {
                        // Per-peer / global flow limit reached: drop the SYN.
                        return None;
                    }
                    let mut tcp_sock = tcp_pool.take();
                    if tcp_sock.listen(to_smol_endpoint(dst)).is_ok() {
                        let handle = sockets.add(tcp_sock);
                        flows.insert((src, dst), handle, peer_idx);
                        let (stream, mut bridge) =
                            WgTcpStream::pair_for_bridge(handle, dirty_queue.clone(), None);
                        bridge.local_queued = true;
                        local_dirty.push(handle);
                        tcp_bridges.insert(handle, bridge);
                        // The upstream dial starts only after the in-tunnel handshake
                        // completed (see `spawn_established_flows`).
                        flows.pending.insert(
                            (src, dst),
                            PendingFlow {
                                stream,
                                since: now,
                                peer_idx,
                            },
                        );
                        syn_inserted = true;
                    } else {
                        tcp_pool.recycle(tcp_sock);
                    }
                }
            } else if let Some(tuple) = parse_tcp_tuple(ip_pkt) {
                if let Some(&h) = flows.tuples.get(&tuple) {
                    if let Some(bridge) = tcp_bridges.get_mut(&h) {
                        if !bridge.local_queued {
                            bridge.local_queued = true;
                            local_dirty.push(h);
                        }
                    }
                }
            } else if has_ipv6_ext_header(ip_pkt) {
                for (&h, bridge) in tcp_bridges.iter_mut() {
                    if !bridge.local_queued {
                        bridge.local_queued = true;
                        local_dirty.push(h);
                    }
                }
            }

            Some((ip_pkt.len(), syn_inserted))
        }
        _ => None,
    }
}

/// Starts the upstream dial for every parked flow whose TCP handshake finished, and aborts
/// flows that never left `Listen`/`SynReceived` within `PENDING_SYN_TIMEOUT`.
/// Returns `true` if any stale socket was aborted.
#[allow(clippy::too_many_arguments)]
fn spawn_established_flows(
    flows: &mut TcpFlows,
    keys: &mut Vec<(SocketAddr, SocketAddr)>,
    sockets: &mut SocketSet<'static>,
    tcp_bridges: &mut HashMap<SocketHandle, TcpBridge>,
    local_dirty: &mut Vec<SocketHandle>,
    listener_addr: SocketAddr,
    inbound: &Arc<Inbound>,
    backend: &Arc<Backend>,
    traffic: &Arc<Traffic>,
    peers: &[InboundPeer],
    now: Instant,
) -> bool {
    use smoltcp::socket::tcp::{Socket, State};
    if flows.pending.is_empty() {
        return false;
    }
    let mut aborted = false;
    keys.clear();
    keys.extend(flows.pending.keys().copied());
    for &key in keys.iter() {
        let Some(handle) = flows.tuples.get(&key).copied() else {
            flows.pending.remove(&key);
            continue;
        };
        let sock = sockets.get_mut::<Socket>(handle);
        match sock.state() {
            State::Established | State::CloseWait => {
                let Some(flow) = flows.pending.remove(&key) else {
                    continue;
                };
                let (src, dst) = key;
                let email = peers
                    .get(flow.peer_idx)
                    .map(|p| p.email.clone())
                    .unwrap_or_default();
                let inbound = inbound.clone();
                let backend = backend.clone();
                let traffic = traffic.clone();
                let wg_counters = traffic.metrics.inbound_counters(&inbound.tag, "wireguard");
                let stream = flow.stream;
                tokio::spawn(async move {
                    let _active = traffic.metrics.track_connection(&wg_counters);
                    let tag = inbound.tag.clone();
                    if let Err(err) = serve_inbound_tcp(
                        stream,
                        src,
                        dst,
                        listener_addr,
                        inbound,
                        email,
                        backend,
                        traffic,
                    )
                    .await
                    {
                        crate::inbound_pipeline::log_inbound_event(
                            &tag,
                            "wireguard",
                            Some(src),
                            "tcp",
                            crate::log::Level::Debug,
                            &format!("dst={dst} closed: {err:#}"),
                        );
                    }
                });
            }
            State::Closed | State::TimeWait => {
                flows.pending.remove(&key);
            }
            _ => {
                if flows
                    .pending
                    .get(&key)
                    .is_some_and(|f| now.saturating_duration_since(f.since) > PENDING_SYN_TIMEOUT)
                {
                    sock.abort();
                    flows.pending.remove(&key);
                    if let Some(bridge) = tcp_bridges.get_mut(&handle) {
                        if !bridge.local_queued {
                            bridge.local_queued = true;
                            local_dirty.push(handle);
                        }
                    }
                    aborted = true;
                }
            }
        }
    }
    aborted
}

#[allow(clippy::too_many_arguments)]
async fn serve_inbound_tcp(
    stream: WgTcpStream,
    src: SocketAddr,
    dst: SocketAddr,
    listener: SocketAddr,
    inbound: Arc<Inbound>,
    email: String,
    backend: Arc<Backend>,
    traffic: Arc<Traffic>,
) -> Result<()> {
    let target = Target {
        host: Host::Ip(dst.ip()),
        port: dst.port(),
    };
    let flow = Flow {
        inbound: &inbound.tag,
        email: &email,
        id: Uuid::nil(),
        route: 0,
        peer: canonical_address(src),
        listener,
    };
    let detected = Detected::default();
    let (remote, outbound_tag) = timeout(
        CONNECT_TIMEOUT,
        backend.open_tcp(flow, &target, &inbound.sniffing, &detected),
    )
    .await
    .context("WireGuard inbound upstream dial timed out")??;
    let meter = Meter::new(
        traffic,
        &inbound.tag,
        outbound_tag.as_deref(),
        &email,
        src.ip(),
    );
    use tokio::io::AsyncWriteExt as _;
    let idle = meter.policy().conn_idle_timeout();
    let progress = crate::half_close::Progress::default();
    let (read, mut write) = stream.into_split();
    let (source, mut destination) = Metered::new(remote, meter).into_split();
    let (mut read, mut source) = (progress.reader(read), progress.reader(source));
    let uplink = async {
        crate::half_close::copy(&mut read, &mut destination).await?;
        destination.shutdown().await
    };
    let downlink = async {
        crate::half_close::copy(&mut source, &mut write).await?;
        write.shutdown().await
    };
    let relay = crate::half_close::join(uplink, downlink, progress.clone());
    let _: std::io::Result<()> = crate::half_close::until_idle(relay, progress, idle).await;
    Ok(())
}

#[cfg(test)]
mod tests;
