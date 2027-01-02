//! Linux UDP GSO (`UDP_SEGMENT`) and GRO (`UDP_GRO`) socket offload helpers.
//!
//! Provides runtime capability probing, socket configuration, and batched
//! `sendmsg(2)` / `recvmsg(2)` helpers on Linux, with automatic graceful
//! fallback to standard single-datagram UDP I/O on non-Linux targets (e.g.
//! macOS) or kernels/NICs that do not support UDP offload.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::OnceLock;

/// Default GSO segment size in bytes (safe QUIC / WireGuard payload size).
pub const DEFAULT_GSO_SEGMENT_SIZE: u16 = 1200;
/// Linux kernel `UDP_MAX_SEGMENTS` upper bound per GSO `sendmsg(2)` call.
pub const MAX_GSO_SEGMENTS: usize = 64;
/// Default batch size for `recvmmsg(2)` / `sendmmsg(2)` batched UDP I/O.
pub const DEFAULT_BATCH_SIZE: usize = 32;

const UNSPECIFIED_ADDR: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));

/// Runtime UDP offload capabilities supported by the host kernel.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UdpOffloadCapabilities {
    /// Kernel supports `UDP_SEGMENT` (Generic Segmentation Offload).
    pub gso: bool,
    /// Kernel supports `UDP_GRO` (Generic Receive Offload).
    pub gro: bool,
}

/// Configuration for UDP GSO/GRO socket offload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpOffloadConfig {
    /// Attempt to enable `UDP_SEGMENT` (GSO) on outbound sends.
    pub gso: bool,
    /// Attempt to enable `UDP_GRO` (GRO) on inbound receives.
    ///
    /// Only enable `gro` when the reader parses `UDP_GRO` cmsg metadata (such
    /// as [`recv_gro_batch`] or `quinn-udp`), because plain `recv_from` would
    /// otherwise observe coalesced multi-datagram buffers.
    pub gro: bool,
    /// Default segment size in bytes for `UDP_SEGMENT` (`0` disables default
    /// socket-level segmentation, allowing per-message cmsg GSO).
    pub gso_segment_size: u16,
}

impl Default for UdpOffloadConfig {
    fn default() -> Self {
        Self {
            gso: true,
            gro: true,
            gso_segment_size: DEFAULT_GSO_SEGMENT_SIZE,
        }
    }
}

impl UdpOffloadConfig {
    /// Enables per-message GSO only (`gso_segment_size: 0`, so callers opt in
    /// per datagram via `UDP_SEGMENT` cmsg rather than setting a socket-wide
    /// default that would chop single packets larger than 1200 bytes; safe for
    /// sockets whose receive loop uses standard `recv_from` without `UDP_GRO`
    /// cmsg parsing, or where the transport layer manages `UDP_GRO` itself).
    pub const fn gso_only() -> Self {
        Self {
            gso: true,
            gro: false,
            gso_segment_size: 0,
        }
    }

    /// Disables both GSO and GRO.
    pub const fn disabled() -> Self {
        Self {
            gso: false,
            gro: false,
            gso_segment_size: 0,
        }
    }
}

/// Result of a batched GRO receive call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecvGroBatch {
    /// Total bytes written into the caller's receive buffer.
    pub bytes: usize,
    /// Coalesced segment size reported by `UDP_GRO` cmsg, or `0` if the kernel
    /// delivered a single uncoalesced datagram.
    pub segment_size: u16,
    /// Source address of the received datagram(s).
    pub peer: SocketAddr,
}

impl RecvGroBatch {
    /// Iterates over individual datagram slices within `buf[..self.bytes]`.
    pub fn segments<'a>(&self, buf: &'a [u8]) -> impl Iterator<Item = &'a [u8]> {
        let total = self.bytes.min(buf.len());
        let data = &buf[..total];
        let step = if self.segment_size == 0 || (self.segment_size as usize) >= total {
            total.max(1)
        } else {
            self.segment_size as usize
        };
        data.chunks(step)
    }
}

/// Probes the running kernel for UDP GSO and GRO support (uncached).
pub fn probe_capabilities() -> UdpOffloadCapabilities {
    imp::probe_capabilities()
}

/// Returns cached host kernel UDP GSO/GRO capabilities.
pub fn capabilities() -> UdpOffloadCapabilities {
    static CAPS: OnceLock<UdpOffloadCapabilities> = OnceLock::new();
    *CAPS.get_or_init(probe_capabilities)
}

/// Configures UDP GSO/GRO options on `socket` according to `config`,
/// gracefully ignoring unsupported options and returning the capabilities that
/// were actually enabled on the socket.
pub fn configure_udp_socket(
    socket: &socket2::Socket,
    config: &UdpOffloadConfig,
) -> UdpOffloadCapabilities {
    imp::configure_udp_socket(socket, config)
}

/// Sends `payload` to `dst`, using Linux `UDP_SEGMENT` (GSO) when supported
/// and `payload.len() > segment_size`, with automatic fallback to chunked
/// `send_to` calls on non-Linux or unsupported kernels/NICs.
///
/// Returns the total number of payload bytes sent.
pub fn send_gso_batch(
    socket: &UdpSocket,
    dst: SocketAddr,
    payload: &[u8],
    segment_size: u16,
) -> io::Result<usize> {
    if payload.is_empty() {
        return Ok(0);
    }
    imp::send_gso_batch(socket, dst, payload, segment_size)
}

/// Receives one or more coalesced UDP datagrams using `recvmsg(2)` with
/// `UDP_GRO` cmsg parsing on Linux, or `recv_from` on non-Linux targets.
pub fn recv_gro_batch(socket: &UdpSocket, buf: &mut [u8]) -> io::Result<RecvGroBatch> {
    imp::recv_gro_batch(socket, buf)
}

/// Reusable buffer pool for batched non-blocking UDP receives (`recvmmsg(2)` on
/// Linux, looped `try_recv_from` / `try_recv` fallback elsewhere).
pub struct RecvBatch {
    inner: imp::RecvBatchInner,
}

// SAFETY: On Linux, raw pointers inside `inner` (`_iovs`/`msgs`) only point
// into owned heap `Box<[_]>` buffers that are never reallocated and are only
// accessed through `&mut self`.
#[cfg(target_os = "linux")]
unsafe impl Send for RecvBatch {}
#[cfg(target_os = "linux")]
unsafe impl Sync for RecvBatch {}

impl RecvBatch {
    /// Creates a new reusable receive batch holding up to `batch_size` packet
    /// slots of `slot_size` bytes each (both clamped to at least `1`).
    pub fn new(batch_size: usize, slot_size: usize) -> Self {
        Self {
            inner: imp::RecvBatchInner::new(batch_size.max(1), slot_size.max(1)),
        }
    }

    /// Number of packets received in the most recent batch.
    #[inline]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` if the most recent batch contained zero packets.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Maximum number of packets this batch can receive per call.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.inner.capacity()
    }

    /// Returns the payload slice and peer address for packet `index` in the
    /// most recent batch.
    #[inline]
    pub fn packet(&self, index: usize) -> (&[u8], SocketAddr) {
        self.inner.packet(index)
    }

    /// Returns the payload slice for packet `index` in the most recent batch.
    #[inline]
    pub fn payload(&self, index: usize) -> &[u8] {
        self.inner.payload(index)
    }

    /// Attempts a non-blocking batched receive of datagrams and peer addresses.
    ///
    /// Returns the number of received packets (`1..=self.capacity()`), or
    /// `Err(WouldBlock)` if no datagrams are currently available.
    pub fn try_recv_from(&mut self, socket: &tokio::net::UdpSocket) -> io::Result<usize> {
        self.inner.try_recv_from(socket)
    }

    /// Attempts a non-blocking batched receive of datagrams from a connected
    /// UDP socket (skipping peer address extraction).
    ///
    /// Returns the number of received packets (`1..=self.capacity()`), or
    /// `Err(WouldBlock)` if no datagrams are currently available.
    pub fn try_recv(&mut self, socket: &tokio::net::UdpSocket) -> io::Result<usize> {
        self.inner.try_recv(socket)
    }

    /// Asynchronously receives a batch of datagrams and their source addresses.
    pub async fn recv_from(&mut self, socket: &tokio::net::UdpSocket) -> io::Result<usize> {
        loop {
            socket.readable().await?;
            match self.try_recv_from(socket) {
                Ok(n) => return Ok(n),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                Err(err) => return Err(err),
            }
        }
    }

    /// Asynchronously receives a batch of datagrams from a connected UDP socket.
    pub async fn recv(&mut self, socket: &tokio::net::UdpSocket) -> io::Result<usize> {
        loop {
            socket.readable().await?;
            match self.try_recv(socket) {
                Ok(n) => return Ok(n),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                Err(err) => return Err(err),
            }
        }
    }
}

/// Reusable descriptor pool for batched non-blocking UDP sends (`sendmmsg(2)`
/// on Linux, looped `try_send_to` / `try_send` fallback elsewhere).
pub struct SendBatch {
    inner: imp::SendBatchInner,
}

// SAFETY: On Linux, raw pointers inside `inner` (`msgs`/`iovs`) only reference
// owned heap `Box<[_]>` buffers (or caller packet slices for the duration of a
// single `&mut self` syscall) and are only accessed through `&mut self`.
#[cfg(target_os = "linux")]
unsafe impl Send for SendBatch {}
#[cfg(target_os = "linux")]
unsafe impl Sync for SendBatch {}

impl SendBatch {
    /// Creates a new reusable send batch capable of submitting up to
    /// `batch_size` datagrams per syscall (clamped to at least `1`).
    pub fn new(batch_size: usize) -> Self {
        Self {
            inner: imp::SendBatchInner::new(batch_size.max(1)),
        }
    }

    /// Maximum number of packets this batch can submit per syscall.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.inner.capacity()
    }

    /// Attempts a non-blocking batched send of up to `self.capacity()`
    /// datagrams to their respective destination addresses.
    ///
    /// Returns the number of datagrams sent (`1..=min(packets.len(), self.capacity())`),
    /// `Ok(0)` if `packets` is empty, or `Err(WouldBlock)` if the socket is not
    /// currently writable.
    pub fn try_send_to(
        &mut self,
        socket: &tokio::net::UdpSocket,
        packets: &[(&[u8], SocketAddr)],
    ) -> io::Result<usize> {
        self.inner.try_send_to(socket, packets)
    }

    /// Attempts a non-blocking batched send of up to `self.capacity()`
    /// datagrams on a connected UDP socket.
    ///
    /// Returns the number of datagrams sent (`1..=min(packets.len(), self.capacity())`),
    /// `Ok(0)` if `packets` is empty, or `Err(WouldBlock)` if the socket is not
    /// currently writable.
    pub fn try_send(
        &mut self,
        socket: &tokio::net::UdpSocket,
        packets: &[&[u8]],
    ) -> io::Result<usize> {
        self.inner.try_send(socket, packets)
    }

    /// Asynchronously sends all `packets` to their respective destination
    /// addresses in batched chunks, returning total payload bytes sent.
    pub async fn send_all_to(
        &mut self,
        socket: &tokio::net::UdpSocket,
        packets: &[(&[u8], SocketAddr)],
    ) -> io::Result<usize> {
        let mut offset = 0usize;
        let mut total_bytes = 0usize;
        while offset < packets.len() {
            match self.try_send_to(socket, &packets[offset..]) {
                Ok(0) => {
                    socket.writable().await?;
                }
                Ok(sent) => {
                    for (payload, _) in &packets[offset..offset + sent] {
                        total_bytes += payload.len();
                    }
                    offset += sent;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    socket.writable().await?;
                }
                Err(err) => return Err(err),
            }
        }
        Ok(total_bytes)
    }

    /// Asynchronously sends all `packets` on a connected UDP socket in batched
    /// chunks, returning total payload bytes sent.
    pub async fn send_all(
        &mut self,
        socket: &tokio::net::UdpSocket,
        packets: &[&[u8]],
    ) -> io::Result<usize> {
        let mut offset = 0usize;
        let mut total_bytes = 0usize;
        while offset < packets.len() {
            match self.try_send(socket, &packets[offset..]) {
                Ok(0) => {
                    socket.writable().await?;
                }
                Ok(sent) => {
                    for payload in &packets[offset..offset + sent] {
                        total_bytes += payload.len();
                    }
                    offset += sent;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    socket.writable().await?;
                }
                Err(err) => return Err(err),
            }
        }
        Ok(total_bytes)
    }
}

fn send_chunked_fallback(
    socket: &UdpSocket,
    dst: SocketAddr,
    payload: &[u8],
    segment_size: u16,
) -> io::Result<usize> {
    if segment_size == 0 || payload.len() <= segment_size as usize {
        return socket.send_to(payload, dst);
    }
    let mut sent = 0usize;
    for chunk in payload.chunks(segment_size as usize) {
        sent += socket.send_to(chunk, dst)?;
    }
    Ok(sent)
}

#[cfg(target_os = "linux")]
mod imp {
    use std::io;
    use std::mem::{self, MaybeUninit};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
    use std::os::fd::{AsRawFd, RawFd};
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::{
        DEFAULT_GSO_SEGMENT_SIZE, MAX_GSO_SEGMENTS, RecvGroBatch, UNSPECIFIED_ADDR,
        UdpOffloadCapabilities, UdpOffloadConfig, send_chunked_fallback,
    };

    // Linux <linux/udp.h> constants.
    const SOL_UDP: libc::c_int = libc::IPPROTO_UDP;
    const UDP_SEGMENT: libc::c_int = 103;
    const UDP_GRO: libc::c_int = 104;

    static GSO_DISABLED: AtomicBool = AtomicBool::new(false);

    #[repr(C)]
    union CmsgBuf<const N: usize> {
        _align: libc::cmsghdr,
        bytes: [u8; N],
    }

    fn set_udp_sockopt<T>(fd: RawFd, optname: libc::c_int, val: &T) -> io::Result<()> {
        let ret = unsafe {
            libc::setsockopt(
                fd,
                SOL_UDP,
                optname,
                (val as *const T).cast::<libc::c_void>(),
                mem::size_of::<T>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub fn probe_capabilities() -> UdpOffloadCapabilities {
        let Ok(sock) = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        ) else {
            return UdpOffloadCapabilities::default();
        };
        let fd = sock.as_raw_fd();
        let gso =
            set_udp_sockopt(fd, UDP_SEGMENT, &(DEFAULT_GSO_SEGMENT_SIZE as libc::c_int)).is_ok();
        let gro = set_udp_sockopt(fd, UDP_GRO, &1i32).is_ok();
        UdpOffloadCapabilities { gso, gro }
    }

    pub fn configure_udp_socket(
        socket: &socket2::Socket,
        config: &UdpOffloadConfig,
    ) -> UdpOffloadCapabilities {
        let caps = super::capabilities();
        let fd = socket.as_raw_fd();
        let mut applied = UdpOffloadCapabilities::default();

        if config.gso && caps.gso && config.gso_segment_size > 0 {
            let seg = config.gso_segment_size as libc::c_int;
            if set_udp_sockopt(fd, UDP_SEGMENT, &seg).is_ok() {
                applied.gso = true;
            }
        }
        if config.gro && caps.gro {
            if set_udp_sockopt(fd, UDP_GRO, &1i32).is_ok() {
                applied.gro = true;
            }
        }
        applied
    }

    fn is_gso_unsupported_err(err: &io::Error) -> bool {
        matches!(
            err.raw_os_error(),
            Some(libc::EIO | libc::EINVAL | libc::ENOPROTOOPT | libc::EOPNOTSUPP)
        )
    }

    pub fn send_gso_batch(
        socket: &UdpSocket,
        dst: SocketAddr,
        payload: &[u8],
        segment_size: u16,
    ) -> io::Result<usize> {
        if segment_size == 0
            || payload.len() <= segment_size as usize
            || !super::capabilities().gso
            || GSO_DISABLED.load(Ordering::Relaxed)
        {
            return send_chunked_fallback(socket, dst, payload, segment_size);
        }

        let max_batch = (segment_size as usize).saturating_mul(MAX_GSO_SEGMENTS);
        let mut total_sent = 0usize;
        for batch in payload.chunks(max_batch) {
            if batch.len() <= segment_size as usize {
                total_sent += socket.send_to(batch, dst)?;
                continue;
            }
            if GSO_DISABLED.load(Ordering::Relaxed) {
                total_sent += send_chunked_fallback(socket, dst, batch, segment_size)?;
                continue;
            }
            match sendmsg_gso(socket.as_raw_fd(), dst, batch, segment_size) {
                Ok(n) => total_sent += n,
                Err(err) if is_gso_unsupported_err(&err) => {
                    if matches!(
                        err.raw_os_error(),
                        Some(libc::ENOPROTOOPT | libc::EOPNOTSUPP | libc::EIO)
                    ) {
                        GSO_DISABLED.store(true, Ordering::Relaxed);
                    }
                    total_sent += send_chunked_fallback(socket, dst, batch, segment_size)?;
                }
                Err(err) => return Err(err),
            }
        }
        Ok(total_sent)
    }

    fn sendmsg_gso(
        fd: RawFd,
        dst: SocketAddr,
        payload: &[u8],
        segment_size: u16,
    ) -> io::Result<usize> {
        let mut storage: libc::sockaddr_storage = unsafe { mem::zeroed() };
        let addr_len = socket_addr_to_storage(dst, &mut storage);

        let mut iov = libc::iovec {
            iov_base: payload.as_ptr() as *mut libc::c_void,
            iov_len: payload.len(),
        };

        let cmsg_space = unsafe { libc::CMSG_SPACE(mem::size_of::<u16>() as u32) } as usize;
        if cmsg_space > 64 {
            return Err(io::Error::from_raw_os_error(libc::ENOPROTOOPT));
        }
        let mut cmsg_buf = CmsgBuf::<64> { bytes: [0u8; 64] };

        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_name = (&mut storage as *mut libc::sockaddr_storage).cast();
        msg.msg_namelen = addr_len;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = unsafe { cmsg_buf.bytes.as_mut_ptr() }.cast();
        msg.msg_controllen = cmsg_space as _;

        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            if !cmsg.is_null() {
                (*cmsg).cmsg_level = SOL_UDP;
                (*cmsg).cmsg_type = UDP_SEGMENT;
                (*cmsg).cmsg_len = libc::CMSG_LEN(mem::size_of::<u16>() as u32) as _;
                ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<u16>(), segment_size);
            }
        }

        loop {
            let ret = unsafe { libc::sendmsg(fd, &msg, 0) };
            if ret >= 0 {
                return Ok(ret as usize);
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }

    pub fn recv_gro_batch(socket: &UdpSocket, buf: &mut [u8]) -> io::Result<RecvGroBatch> {
        let mut storage: libc::sockaddr_storage = unsafe { mem::zeroed() };
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut cmsg_buf = CmsgBuf::<128> { bytes: [0u8; 128] };

        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_name = (&mut storage as *mut libc::sockaddr_storage).cast();
        msg.msg_namelen = mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = unsafe { cmsg_buf.bytes.as_mut_ptr() }.cast();
        msg.msg_controllen = 128 as _;

        let bytes = loop {
            let ret = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut msg, 0) };
            if ret >= 0 {
                break ret as usize;
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        };

        let mut segment_size = 0u16;
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == SOL_UDP && (*cmsg).cmsg_type == UDP_GRO {
                    segment_size = ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<u16>());
                    break;
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
        }

        let peer = storage_to_socket_addr(&storage)?;
        Ok(RecvGroBatch {
            bytes,
            segment_size,
            peer,
        })
    }

    fn socket_addr_to_storage(
        addr: SocketAddr,
        storage: &mut libc::sockaddr_storage,
    ) -> libc::socklen_t {
        match addr {
            SocketAddr::V4(v4) => {
                let sa = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: v4.port().to_be(),
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes(v4.ip().octets()),
                    },
                    sin_zero: [0; 8],
                };
                unsafe {
                    ptr::write((storage as *mut libc::sockaddr_storage).cast(), sa);
                }
                mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
            }
            SocketAddr::V6(v6) => {
                let sa = libc::sockaddr_in6 {
                    sin6_family: libc::AF_INET6 as libc::sa_family_t,
                    sin6_port: v6.port().to_be(),
                    sin6_flowinfo: v6.flowinfo(),
                    sin6_addr: libc::in6_addr {
                        s6_addr: v6.ip().octets(),
                    },
                    sin6_scope_id: v6.scope_id(),
                };
                unsafe {
                    ptr::write((storage as *mut libc::sockaddr_storage).cast(), sa);
                }
                mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t
            }
        }
    }

    fn storage_to_socket_addr(storage: &libc::sockaddr_storage) -> io::Result<SocketAddr> {
        match storage.ss_family as libc::c_int {
            libc::AF_INET => {
                let mut sa: MaybeUninit<libc::sockaddr_in> = MaybeUninit::uninit();
                let sa = unsafe {
                    ptr::copy_nonoverlapping(
                        (storage as *const libc::sockaddr_storage).cast::<u8>(),
                        sa.as_mut_ptr().cast::<u8>(),
                        mem::size_of::<libc::sockaddr_in>(),
                    );
                    sa.assume_init()
                };
                let ip = Ipv4Addr::from(sa.sin_addr.s_addr.to_ne_bytes());
                let port = u16::from_be(sa.sin_port);
                Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)))
            }
            libc::AF_INET6 => {
                let mut sa: MaybeUninit<libc::sockaddr_in6> = MaybeUninit::uninit();
                let sa = unsafe {
                    ptr::copy_nonoverlapping(
                        (storage as *const libc::sockaddr_storage).cast::<u8>(),
                        sa.as_mut_ptr().cast::<u8>(),
                        mem::size_of::<libc::sockaddr_in6>(),
                    );
                    sa.assume_init()
                };
                let ip = Ipv6Addr::from(sa.sin6_addr.s6_addr);
                let port = u16::from_be(sa.sin6_port);
                Ok(SocketAddr::V6(SocketAddrV6::new(
                    ip,
                    port,
                    sa.sin6_flowinfo,
                    sa.sin6_scope_id,
                )))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported socket address family in recvmsg",
            )),
        }
    }

    pub(super) struct RecvBatchInner {
        msgs: Box<[libc::mmsghdr]>,
        _iovs: Box<[libc::iovec]>,
        storages: Box<[libc::sockaddr_storage]>,
        buf: Box<[u8]>,
        addrs: Box<[SocketAddr]>,
        slot_size: usize,
        capacity: usize,
        count: usize,
        dirty_count: usize,
        connected_mode: bool,
    }

    impl RecvBatchInner {
        pub(super) fn new(batch_size: usize, slot_size: usize) -> Self {
            let capacity = batch_size.clamp(1, libc::c_uint::MAX as usize);
            let slot_size = slot_size.max(1);
            let total_bytes = capacity
                .checked_mul(slot_size)
                .expect("RecvBatch buffer size overflow");

            let mut buf = vec![0u8; total_bytes].into_boxed_slice();
            let mut storages: Box<[libc::sockaddr_storage]> = (0..capacity)
                .map(|_| unsafe { mem::zeroed() })
                .collect::<Vec<_>>()
                .into_boxed_slice();
            let mut iovs: Box<[libc::iovec]> = (0..capacity)
                .map(|_| unsafe { mem::zeroed() })
                .collect::<Vec<_>>()
                .into_boxed_slice();
            let mut msgs: Box<[libc::mmsghdr]> = (0..capacity)
                .map(|_| unsafe { mem::zeroed() })
                .collect::<Vec<_>>()
                .into_boxed_slice();
            let addrs = vec![UNSPECIFIED_ADDR; capacity].into_boxed_slice();

            let storage_len = mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            for i in 0..capacity {
                iovs[i].iov_base = unsafe { buf.as_mut_ptr().add(i * slot_size) }.cast();
                iovs[i].iov_len = slot_size;

                let hdr = &mut msgs[i].msg_hdr;
                hdr.msg_name = unsafe { storages.as_mut_ptr().add(i) }.cast();
                hdr.msg_namelen = storage_len;
                hdr.msg_iov = unsafe { iovs.as_mut_ptr().add(i) };
                hdr.msg_iovlen = 1 as _;
                hdr.msg_control = ptr::null_mut();
                hdr.msg_controllen = 0 as _;
                hdr.msg_flags = 0;
                msgs[i].msg_len = 0;
            }

            Self {
                msgs,
                _iovs: iovs,
                storages,
                buf,
                addrs,
                slot_size,
                capacity,
                count: 0,
                dirty_count: 0,
                connected_mode: false,
            }
        }

        #[inline]
        pub(super) fn len(&self) -> usize {
            self.count
        }

        #[inline]
        pub(super) fn capacity(&self) -> usize {
            self.capacity
        }

        #[inline]
        pub(super) fn payload(&self, index: usize) -> &[u8] {
            assert!(
                index < self.count,
                "packet index {index} out of bounds for batch len {}",
                self.count
            );
            let start = index * self.slot_size;
            let len = (self.msgs[index].msg_len as usize).min(self.slot_size);
            &self.buf[start..start + len]
        }

        #[inline]
        pub(super) fn packet(&self, index: usize) -> (&[u8], SocketAddr) {
            (self.payload(index), self.addrs[index])
        }

        pub(super) fn try_recv_from(
            &mut self,
            socket: &tokio::net::UdpSocket,
        ) -> io::Result<usize> {
            let storage_len = mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            if self.connected_mode {
                for i in 0..self.capacity {
                    let hdr = &mut self.msgs[i].msg_hdr;
                    hdr.msg_name = unsafe { self.storages.as_mut_ptr().add(i) }.cast();
                    hdr.msg_namelen = storage_len;
                    hdr.msg_flags = 0;
                    self.msgs[i].msg_len = 0;
                }
                self.connected_mode = false;
                self.dirty_count = 0;
            } else if self.dirty_count > 0 {
                for i in 0..self.dirty_count {
                    let hdr = &mut self.msgs[i].msg_hdr;
                    hdr.msg_namelen = storage_len;
                    hdr.msg_flags = 0;
                    self.msgs[i].msg_len = 0;
                }
                self.dirty_count = 0;
            }
            self.count = 0;

            let n = self.recvmmsg_raw(socket)?;
            self.dirty_count = n;
            for i in 0..n {
                self.addrs[i] = storage_to_socket_addr(&self.storages[i])?;
            }
            self.count = n;
            Ok(n)
        }

        pub(super) fn try_recv(&mut self, socket: &tokio::net::UdpSocket) -> io::Result<usize> {
            if !self.connected_mode {
                for i in 0..self.capacity {
                    let hdr = &mut self.msgs[i].msg_hdr;
                    hdr.msg_name = ptr::null_mut();
                    hdr.msg_namelen = 0;
                    hdr.msg_flags = 0;
                    self.msgs[i].msg_len = 0;
                }
                self.connected_mode = true;
                self.dirty_count = 0;
            } else if self.dirty_count > 0 {
                for i in 0..self.dirty_count {
                    self.msgs[i].msg_hdr.msg_flags = 0;
                    self.msgs[i].msg_len = 0;
                }
                self.dirty_count = 0;
            }
            self.count = 0;

            let n = self.recvmmsg_raw(socket)?;
            self.dirty_count = n;
            self.count = n;
            Ok(n)
        }

        fn recvmmsg_raw(&mut self, socket: &tokio::net::UdpSocket) -> io::Result<usize> {
            let fd = socket.as_raw_fd();
            let cap = self.capacity as libc::c_uint;
            let msgs_ptr = self.msgs.as_mut_ptr();
            socket.try_io(tokio::io::Interest::READABLE, || {
                loop {
                    let ret = unsafe {
                        libc::recvmmsg(fd, msgs_ptr, cap, libc::MSG_DONTWAIT as _, ptr::null_mut())
                    };
                    if ret > 0 {
                        return Ok(ret as usize);
                    }
                    if ret == 0 {
                        return Err(io::Error::from(io::ErrorKind::WouldBlock));
                    }
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
            })
        }
    }

    pub(super) struct SendBatchInner {
        msgs: Box<[libc::mmsghdr]>,
        iovs: Box<[libc::iovec]>,
        storages: Box<[libc::sockaddr_storage]>,
        capacity: usize,
    }

    impl SendBatchInner {
        pub(super) fn new(batch_size: usize) -> Self {
            let capacity = batch_size.clamp(1, libc::c_uint::MAX as usize);
            let mut storages: Box<[libc::sockaddr_storage]> = (0..capacity)
                .map(|_| unsafe { mem::zeroed() })
                .collect::<Vec<_>>()
                .into_boxed_slice();
            let mut iovs: Box<[libc::iovec]> = (0..capacity)
                .map(|_| unsafe { mem::zeroed() })
                .collect::<Vec<_>>()
                .into_boxed_slice();
            let mut msgs: Box<[libc::mmsghdr]> = (0..capacity)
                .map(|_| unsafe { mem::zeroed() })
                .collect::<Vec<_>>()
                .into_boxed_slice();

            for i in 0..capacity {
                let hdr = &mut msgs[i].msg_hdr;
                hdr.msg_name = unsafe { storages.as_mut_ptr().add(i) }.cast();
                hdr.msg_namelen = 0;
                hdr.msg_iov = unsafe { iovs.as_mut_ptr().add(i) };
                hdr.msg_iovlen = 1 as _;
                hdr.msg_control = ptr::null_mut();
                hdr.msg_controllen = 0 as _;
                hdr.msg_flags = 0;
                msgs[i].msg_len = 0;
            }

            Self {
                msgs,
                iovs,
                storages,
                capacity,
            }
        }

        #[inline]
        pub(super) fn capacity(&self) -> usize {
            self.capacity
        }

        pub(super) fn try_send_to(
            &mut self,
            socket: &tokio::net::UdpSocket,
            packets: &[(&[u8], SocketAddr)],
        ) -> io::Result<usize> {
            let n = packets.len().min(self.capacity);
            if n == 0 {
                return Ok(0);
            }

            for (i, &(payload, dst)) in packets.iter().take(n).enumerate() {
                self.iovs[i].iov_base = payload.as_ptr() as *mut libc::c_void;
                self.iovs[i].iov_len = payload.len();
                let addr_len = socket_addr_to_storage(dst, &mut self.storages[i]);
                let hdr = &mut self.msgs[i].msg_hdr;
                hdr.msg_name = (&mut self.storages[i] as *mut libc::sockaddr_storage).cast();
                hdr.msg_namelen = addr_len;
                hdr.msg_flags = 0;
                self.msgs[i].msg_len = 0;
            }

            self.sendmmsg_raw(socket, n)
        }

        pub(super) fn try_send(
            &mut self,
            socket: &tokio::net::UdpSocket,
            packets: &[&[u8]],
        ) -> io::Result<usize> {
            let n = packets.len().min(self.capacity);
            if n == 0 {
                return Ok(0);
            }

            for (i, &payload) in packets.iter().take(n).enumerate() {
                self.iovs[i].iov_base = payload.as_ptr() as *mut libc::c_void;
                self.iovs[i].iov_len = payload.len();
                let hdr = &mut self.msgs[i].msg_hdr;
                hdr.msg_name = ptr::null_mut();
                hdr.msg_namelen = 0;
                hdr.msg_flags = 0;
                self.msgs[i].msg_len = 0;
            }

            self.sendmmsg_raw(socket, n)
        }

        fn sendmmsg_raw(
            &mut self,
            socket: &tokio::net::UdpSocket,
            count: usize,
        ) -> io::Result<usize> {
            let fd = socket.as_raw_fd();
            let vlen = count as libc::c_uint;
            let msgs_ptr = self.msgs.as_mut_ptr();
            socket.try_io(tokio::io::Interest::WRITABLE, || {
                loop {
                    let ret =
                        unsafe { libc::sendmmsg(fd, msgs_ptr, vlen, libc::MSG_DONTWAIT as _) };
                    if ret > 0 {
                        return Ok(ret as usize);
                    }
                    if ret == 0 {
                        return Err(io::Error::from(io::ErrorKind::WouldBlock));
                    }
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
            })
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use std::io;
    use std::net::{SocketAddr, UdpSocket};

    use super::{
        RecvGroBatch, UNSPECIFIED_ADDR, UdpOffloadCapabilities, UdpOffloadConfig,
        send_chunked_fallback,
    };

    pub fn probe_capabilities() -> UdpOffloadCapabilities {
        UdpOffloadCapabilities::default()
    }

    pub fn configure_udp_socket(
        _socket: &socket2::Socket,
        _config: &UdpOffloadConfig,
    ) -> UdpOffloadCapabilities {
        UdpOffloadCapabilities::default()
    }

    pub fn send_gso_batch(
        socket: &UdpSocket,
        dst: SocketAddr,
        payload: &[u8],
        segment_size: u16,
    ) -> io::Result<usize> {
        send_chunked_fallback(socket, dst, payload, segment_size)
    }

    pub fn recv_gro_batch(socket: &UdpSocket, buf: &mut [u8]) -> io::Result<RecvGroBatch> {
        let (bytes, peer) = socket.recv_from(buf)?;
        Ok(RecvGroBatch {
            bytes,
            segment_size: 0,
            peer,
        })
    }

    pub(super) struct RecvBatchInner {
        buf: Box<[u8]>,
        lens: Box<[usize]>,
        addrs: Box<[SocketAddr]>,
        slot_size: usize,
        capacity: usize,
        count: usize,
    }

    impl RecvBatchInner {
        pub(super) fn new(batch_size: usize, slot_size: usize) -> Self {
            let capacity = batch_size.max(1);
            let slot_size = slot_size.max(1);
            let total_bytes = capacity
                .checked_mul(slot_size)
                .expect("RecvBatch buffer size overflow");
            Self {
                buf: vec![0u8; total_bytes].into_boxed_slice(),
                lens: vec![0usize; capacity].into_boxed_slice(),
                addrs: vec![UNSPECIFIED_ADDR; capacity].into_boxed_slice(),
                slot_size,
                capacity,
                count: 0,
            }
        }

        #[inline]
        pub(super) fn len(&self) -> usize {
            self.count
        }

        #[inline]
        pub(super) fn capacity(&self) -> usize {
            self.capacity
        }

        #[inline]
        pub(super) fn payload(&self, index: usize) -> &[u8] {
            assert!(
                index < self.count,
                "packet index {index} out of bounds for batch len {}",
                self.count
            );
            let start = index * self.slot_size;
            let len = self.lens[index];
            &self.buf[start..start + len]
        }

        #[inline]
        pub(super) fn packet(&self, index: usize) -> (&[u8], SocketAddr) {
            (self.payload(index), self.addrs[index])
        }

        pub(super) fn try_recv_from(
            &mut self,
            socket: &tokio::net::UdpSocket,
        ) -> io::Result<usize> {
            self.count = 0;
            for i in 0..self.capacity {
                let start = i * self.slot_size;
                let slot = &mut self.buf[start..start + self.slot_size];
                match socket.try_recv_from(slot) {
                    Ok((len, addr)) => {
                        self.lens[i] = len;
                        self.addrs[i] = addr;
                        self.count = i + 1;
                    }
                    Err(err) => {
                        if self.count > 0 {
                            return Ok(self.count);
                        }
                        return Err(err);
                    }
                }
            }
            Ok(self.count)
        }

        pub(super) fn try_recv(&mut self, socket: &tokio::net::UdpSocket) -> io::Result<usize> {
            self.count = 0;
            for i in 0..self.capacity {
                let start = i * self.slot_size;
                let slot = &mut self.buf[start..start + self.slot_size];
                match socket.try_recv(slot) {
                    Ok(len) => {
                        self.lens[i] = len;
                        self.count = i + 1;
                    }
                    Err(err) => {
                        if self.count > 0 {
                            return Ok(self.count);
                        }
                        return Err(err);
                    }
                }
            }
            Ok(self.count)
        }
    }

    pub(super) struct SendBatchInner {
        capacity: usize,
    }

    impl SendBatchInner {
        pub(super) fn new(batch_size: usize) -> Self {
            Self {
                capacity: batch_size.max(1),
            }
        }

        #[inline]
        pub(super) fn capacity(&self) -> usize {
            self.capacity
        }

        pub(super) fn try_send_to(
            &mut self,
            socket: &tokio::net::UdpSocket,
            packets: &[(&[u8], SocketAddr)],
        ) -> io::Result<usize> {
            let n = packets.len().min(self.capacity);
            if n == 0 {
                return Ok(0);
            }
            let mut sent = 0usize;
            for &(payload, dst) in &packets[..n] {
                match socket.try_send_to(payload, dst) {
                    Ok(_) => sent += 1,
                    Err(err) => {
                        if sent > 0 {
                            return Ok(sent);
                        }
                        return Err(err);
                    }
                }
            }
            Ok(sent)
        }

        pub(super) fn try_send(
            &mut self,
            socket: &tokio::net::UdpSocket,
            packets: &[&[u8]],
        ) -> io::Result<usize> {
            let n = packets.len().min(self.capacity);
            if n == 0 {
                return Ok(0);
            }
            let mut sent = 0usize;
            for &payload in &packets[..n] {
                match socket.try_send(payload) {
                    Ok(_) => sent += 1,
                    Err(err) => {
                        if sent > 0 {
                            return Ok(sent);
                        }
                        return Err(err);
                    }
                }
            }
            Ok(sent)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{SocketAddr, UdpSocket};

    use super::*;

    #[test]
    fn probe_and_configure_are_safe_on_all_platforms() {
        let caps = probe_capabilities();
        #[cfg(not(target_os = "linux"))]
        {
            assert!(!caps.gso);
            assert!(!caps.gro);
        }
        let sock = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .unwrap();
        let gso_only = UdpOffloadConfig::gso_only();
        assert!(gso_only.gso);
        assert!(!gso_only.gro);
        assert_eq!(gso_only.gso_segment_size, 0);
        let applied = configure_udp_socket(&sock, &gso_only);
        assert!(!applied.gro);
        assert!(!applied.gso);
    }

    #[test]
    fn gro_batch_segments_iterator_splits_correctly() {
        let peer: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let buf = [1u8, 2, 3, 4, 5, 6, 7];

        let uncoalesced = RecvGroBatch {
            bytes: 7,
            segment_size: 0,
            peer,
        };
        let parts: Vec<&[u8]> = uncoalesced.segments(&buf).collect();
        assert_eq!(parts, vec![&buf[..]]);

        let coalesced = RecvGroBatch {
            bytes: 7,
            segment_size: 3,
            peer,
        };
        let parts: Vec<&[u8]> = coalesced.segments(&buf).collect();
        assert_eq!(parts, vec![&buf[0..3], &buf[3..6], &buf[6..7]]);
    }

    #[test]
    fn send_gso_batch_and_recv_gro_batch_roundtrip_loopback() -> io::Result<()> {
        let rx = UdpSocket::bind("127.0.0.1:0")?;
        let tx = UdpSocket::bind("127.0.0.1:0")?;
        let rx_addr = rx.local_addr()?;

        let payload: Vec<u8> = (0..2500).map(|i| (i % 251) as u8).collect();
        let sent = send_gso_batch(&tx, rx_addr, &payload, 1000)?;
        assert_eq!(sent, payload.len());

        let mut received = Vec::new();
        let mut buf = [0u8; 4096];
        while received.len() < payload.len() {
            let batch = recv_gro_batch(&rx, &mut buf)?;
            for seg in batch.segments(&buf) {
                received.extend_from_slice(seg);
            }
        }
        assert_eq!(received, payload);
        Ok(())
    }

    #[test]
    fn batch_types_are_send_sync_and_clamp_minimums() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<RecvBatch>();
        assert_send_sync::<SendBatch>();

        let recv = RecvBatch::new(0, 0);
        assert_eq!(recv.capacity(), 1);
        assert_eq!(recv.len(), 0);
        assert!(recv.is_empty());

        let send = SendBatch::new(0);
        assert_eq!(send.capacity(), 1);
    }

    #[tokio::test]
    async fn try_recv_from_and_try_recv_return_would_block_when_empty() -> io::Result<()> {
        let rx = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let tx = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let mut batch = RecvBatch::new(DEFAULT_BATCH_SIZE, 2048);

        let err = batch.try_recv_from(&rx).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert!(batch.is_empty());

        rx.connect(tx.local_addr()?).await?;
        let err = batch.try_recv(&rx).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert!(batch.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn recv_batch_and_send_batch_unconnected_burst_roundtrip() -> io::Result<()> {
        let rx = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let tx = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let rx_addr = rx.local_addr()?;
        let tx_addr = tx.local_addr()?;

        let packet_count = DEFAULT_BATCH_SIZE + 16;
        let payloads: Vec<Vec<u8>> = (0..packet_count)
            .map(|i| {
                let len = 16 + (i * 7) % 128;
                let mut p = vec![(i as u8).wrapping_mul(31); len];
                p[0] = (i & 0xff) as u8;
                p[1] = ((i >> 8) & 0xff) as u8;
                p
            })
            .collect();
        let expected_bytes: usize = payloads.iter().map(Vec::len).sum();
        let send_items: Vec<(&[u8], SocketAddr)> =
            payloads.iter().map(|p| (p.as_slice(), rx_addr)).collect();

        let mut send_batch = SendBatch::new(DEFAULT_BATCH_SIZE);
        assert_eq!(send_batch.send_all_to(&tx, &[]).await?, 0);
        let sent_bytes = send_batch.send_all_to(&tx, &send_items).await?;
        assert_eq!(sent_bytes, expected_bytes);

        let mut recv_batch = RecvBatch::new(DEFAULT_BATCH_SIZE, 2048);
        let mut received: Vec<Vec<u8>> = Vec::with_capacity(packet_count);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while received.len() < packet_count {
                let n = recv_batch.recv_from(&rx).await?;
                assert!(n >= 1 && n <= recv_batch.capacity());
                assert_eq!(recv_batch.len(), n);
                assert!(!recv_batch.is_empty());
                for i in 0..n {
                    let (data, peer) = recv_batch.packet(i);
                    assert_eq!(peer, tx_addr);
                    assert_eq!(data, recv_batch.payload(i));
                    received.push(data.to_vec());
                }
            }
            Ok::<(), io::Error>(())
        })
        .await
        .expect("timed out waiting for unconnected UDP burst")?;

        assert_eq!(received, payloads);
        Ok(())
    }

    #[tokio::test]
    async fn recv_batch_and_send_batch_connected_burst_roundtrip() -> io::Result<()> {
        let rx = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let tx = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let rx_addr = rx.local_addr()?;
        let tx_addr = tx.local_addr()?;
        tx.connect(rx_addr).await?;
        rx.connect(tx_addr).await?;

        let packet_count = DEFAULT_BATCH_SIZE + 16;
        let payloads: Vec<Vec<u8>> = (0..packet_count)
            .map(|i| {
                let len = 8 + (i * 11) % 200;
                let mut p = vec![(i as u8).wrapping_mul(17); len];
                p[0] = (i & 0xff) as u8;
                p
            })
            .collect();
        let expected_bytes: usize = payloads.iter().map(Vec::len).sum();
        let send_items: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();

        let mut send_batch = SendBatch::new(DEFAULT_BATCH_SIZE);
        assert_eq!(send_batch.send_all(&tx, &[]).await?, 0);
        let sent_bytes = send_batch.send_all(&tx, &send_items).await?;
        assert_eq!(sent_bytes, expected_bytes);

        let mut recv_batch = RecvBatch::new(DEFAULT_BATCH_SIZE, 2048);
        let mut received: Vec<Vec<u8>> = Vec::with_capacity(packet_count);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while received.len() < packet_count {
                let n = recv_batch.recv(&rx).await?;
                assert!(n >= 1 && n <= recv_batch.capacity());
                assert_eq!(recv_batch.len(), n);
                for i in 0..n {
                    received.push(recv_batch.payload(i).to_vec());
                }
            }
            Ok::<(), io::Error>(())
        })
        .await
        .expect("timed out waiting for connected UDP burst")?;

        assert_eq!(received, payloads);

        // Verify mode switching on the same RecvBatch/SendBatch instances.
        let extra = b"mode-switch-check";
        let rx2 = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let tx2 = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let rx2_addr = rx2.local_addr()?;
        let tx2_addr = tx2.local_addr()?;
        let sent = send_batch
            .send_all_to(&tx2, &[(extra.as_slice(), rx2_addr)])
            .await?;
        assert_eq!(sent, extra.len());
        let n = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            recv_batch.recv_from(&rx2),
        )
        .await
        .expect("timed out waiting for mode-switch datagram")?;
        assert_eq!(n, 1);
        assert_eq!(recv_batch.packet(0), (extra.as_slice(), tx2_addr));
        Ok(())
    }
}
