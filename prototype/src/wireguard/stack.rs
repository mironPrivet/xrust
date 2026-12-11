//! Userspace TCP/UDP IPv4/IPv6 network stack for WireGuard using `smoltcp`.
//!
//! Works completely in userspace without root or `CAP_NET_ADMIN`.

use std::collections::VecDeque;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use bytes::{Buf, Bytes};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address, Ipv6Address};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc, oneshot};

pub const TCP_SOCKET_BUF: usize = 256 * 1024;
pub const TCP_CHANNEL_CAP: usize = 64;
/// How long a dropped stream may keep draining unsent data before the socket is reset.
const CLOSE_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Whether a closing bridge should keep the socket alive to deliver unsent data
/// (graceful FIN) instead of aborting with RST.
pub(crate) fn close_should_drain(
    state: TcpState,
    pending_write: bool,
    send_queue: usize,
    deadline_live: bool,
) -> bool {
    deadline_live
        && matches!(
            state,
            TcpState::Established
                | TcpState::CloseWait
                | TcpState::FinWait1
                | TcpState::Closing
                | TcpState::LastAck
        )
        && (pending_write || send_queue > 0)
}

/// Converts a `std::time::Instant` relative to `epoch` into a `smoltcp::time::Instant`.
pub fn smol_instant(epoch: Instant, now: Instant) -> SmolInstant {
    let micros = now.saturating_duration_since(epoch).as_micros();
    SmolInstant::from_micros(micros.min(i64::MAX as u128) as i64)
}

pub fn to_smol_ip(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(v4) => IpAddress::Ipv4(Ipv4Address::from(v4)),
        IpAddr::V6(v6) => IpAddress::Ipv6(Ipv6Address::from(v6)),
    }
}

pub fn to_smol_endpoint(addr: SocketAddr) -> IpEndpoint {
    IpEndpoint::new(to_smol_ip(addr.ip()), addr.port())
}

/// Channel-backed L3 (`Medium::Ip`) device for `smoltcp`.
pub struct ChannelDevice {
    mtu: usize,
    pub rx_queue: VecDeque<Vec<u8>>,
    pub tx_queue: VecDeque<Vec<u8>>,
}

impl ChannelDevice {
    pub fn new(mtu: usize) -> Self {
        Self {
            mtu: mtu.max(576),
            rx_queue: VecDeque::with_capacity(64),
            tx_queue: VecDeque::with_capacity(64),
        }
    }

    pub fn push_rx(&mut self, pkt: Vec<u8>) {
        self.rx_queue.push_back(pkt);
    }

    pub fn pop_tx(&mut self) -> Option<Vec<u8>> {
        self.tx_queue.pop_front()
    }
}

pub struct ChannelRxToken(Vec<u8>);

impl RxToken for ChannelRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

pub struct ChannelTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl<'a> TxToken for ChannelTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let result = f(&mut buf);
        self.0.push_back(buf);
        result
    }
}

impl Device for ChannelDevice {
    type RxToken<'a> = ChannelRxToken;
    type TxToken<'a> = ChannelTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((ChannelRxToken(pkt), ChannelTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(ChannelTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.checksum = ChecksumCapabilities::default();
        caps
    }
}

/// Creates a `smoltcp` L3 `Interface` configured with `local_addrs` and default routes.
/// When `any_ip` is true (inbound server mode), the interface accepts packets destined to any IP.
pub fn build_interface(
    device: &mut ChannelDevice,
    local_addrs: &[IpAddr],
    any_ip: bool,
    now: SmolInstant,
) -> Interface {
    let mut config = Config::new(HardwareAddress::Ip);
    // Seeds TCP ISNs / ephemeral ports: use the CSPRNG, not the clock.
    let mut seed = [0u8; 8];
    config.random_seed = match aws_lc_rs::rand::fill(&mut seed) {
        Ok(()) => u64::from_le_bytes(seed),
        Err(_) => std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x5747_5852),
    };
    let mut iface = Interface::new(config, device, now);
    iface.set_any_ip(any_ip);
    iface.update_ip_addrs(|addrs| {
        for &ip in local_addrs {
            let cidr = match ip {
                IpAddr::V4(v4) => IpCidr::new(IpAddress::Ipv4(v4), 32),
                IpAddr::V6(v6) => IpCidr::new(IpAddress::Ipv6(v6), 128),
            };
            let _ = addrs.push(cidr);
        }
    });
    // Default routes so smoltcp transmits packets to any remote IPv4/IPv6 destination.
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1));
    let _ = iface
        .routes_mut()
        .add_default_ipv6_route(Ipv6Address::new(0, 0, 0, 0, 0, 0, 0, 1));
    iface
}

pub enum WriteOp {
    Data(Bytes),
    Shutdown,
    Close,
}

type PermitFuture = Pin<
    Box<dyn Future<Output = Result<mpsc::OwnedPermit<WriteOp>, mpsc::error::SendError<()>>> + Send>,
>;

/// Async TCP stream bridged to a `smoltcp::socket::tcp::Socket` owned by the WG actor.
pub struct WgTcpStream {
    rx: mpsc::Receiver<Bytes>,
    read_buf: Bytes,
    tx: mpsc::Sender<WriteOp>,
    pending_permit: Option<PermitFuture>,
    wake: Arc<Notify>,
    shutdown_sent: bool,
}

impl WgTcpStream {
    pub fn pair(wake: Arc<Notify>) -> (Self, mpsc::Sender<Bytes>, mpsc::Receiver<WriteOp>) {
        let (to_app_tx, to_app_rx) = mpsc::channel(TCP_CHANNEL_CAP);
        let (from_app_tx, from_app_rx) = mpsc::channel(TCP_CHANNEL_CAP);
        let stream = Self {
            rx: to_app_rx,
            read_buf: Bytes::new(),
            tx: from_app_tx,
            pending_permit: None,
            wake,
            shutdown_sent: false,
        };
        (stream, to_app_tx, from_app_rx)
    }

    fn poll_send_op(&mut self, cx: &mut Context<'_>, op: WriteOp) -> Poll<std::io::Result<()>> {
        if let Some(fut) = self.pending_permit.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Ready(Ok(permit)) => {
                    self.pending_permit = None;
                    permit.send(op);
                    self.wake.notify_one();
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(_)) => {
                    self.pending_permit = None;
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "WireGuard TCP stream closed",
                    )));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        match self.tx.try_send(op) {
            Ok(()) => {
                self.wake.notify_one();
                Poll::Ready(Ok(()))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "WireGuard TCP stream closed",
            ))),
            Err(mpsc::error::TrySendError::Full(op)) => {
                let mut fut: PermitFuture = Box::pin(self.tx.clone().reserve_owned());
                match fut.as_mut().poll(cx) {
                    Poll::Ready(Ok(permit)) => {
                        permit.send(op);
                        self.wake.notify_one();
                        Poll::Ready(Ok(()))
                    }
                    Poll::Ready(Err(_)) => Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "WireGuard TCP stream closed",
                    ))),
                    Poll::Pending => {
                        self.pending_permit = Some(fut);
                        Poll::Pending
                    }
                }
            }
        }
    }
}

impl Drop for WgTcpStream {
    fn drop(&mut self) {
        let _ = self.tx.try_send(WriteOp::Close);
        self.wake.notify_one();
    }
}

impl AsyncRead for WgTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.read_buf.is_empty() {
            let n = self.read_buf.len().min(buf.remaining());
            buf.put_slice(&self.read_buf[..n]);
            self.read_buf.advance(n);
            return Poll::Ready(Ok(()));
        }
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    self.read_buf = chunk.slice(n..);
                }
                self.wake.notify_one();
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for WgTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Cap chunk size so a single write does not monopolize the channel.
        let n = buf.len().min(32 * 1024);
        let data = Bytes::copy_from_slice(&buf[..n]);
        match self.poll_send_op(cx, WriteOp::Data(data)) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(n)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.wake.notify_one();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if self.shutdown_sent {
            return Poll::Ready(Ok(()));
        }
        match self.poll_send_op(cx, WriteOp::Shutdown) {
            Poll::Ready(Ok(())) => {
                self.shutdown_sent = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(_)) => {
                self.shutdown_sent = true;
                Poll::Ready(Ok(()))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Actor-side bridge state for a single `smoltcp` TCP socket.
pub struct TcpBridge {
    pub handle: SocketHandle,
    pub to_app: Option<mpsc::Sender<Bytes>>,
    pub from_app: mpsc::Receiver<WriteOp>,
    pub pending_write: Bytes,
    pub app_shutdown: bool,
    pub app_closed: bool,
    pub connect_tx: Option<oneshot::Sender<anyhow::Result<()>>>,
    close_deadline: Option<Instant>,
}

impl TcpBridge {
    pub fn new(
        handle: SocketHandle,
        to_app: mpsc::Sender<Bytes>,
        from_app: mpsc::Receiver<WriteOp>,
        connect_tx: Option<oneshot::Sender<anyhow::Result<()>>>,
    ) -> Self {
        Self {
            handle,
            to_app: Some(to_app),
            from_app,
            pending_write: Bytes::new(),
            app_shutdown: false,
            app_closed: false,
            connect_tx,
            close_deadline: None,
        }
    }

    /// Pumps data between `WgTcpStream` channels and the `smoltcp` TCP socket.
    /// Returns `true` if the socket is finished and should be removed from `SocketSet`.
    pub fn pump(&mut self, sockets: &mut SocketSet<'_>) -> bool {
        let sock = sockets.get_mut::<tcp::Socket>(self.handle);
        let state = sock.state();

        // Notify pending outbound dialer on connect or failure.
        if let Some(tx) = self.connect_tx.take() {
            match state {
                TcpState::Established | TcpState::CloseWait => {
                    let _ = tx.send(Ok(()));
                }
                TcpState::Closed | TcpState::TimeWait => {
                    let _ = tx.send(Err(anyhow::anyhow!("WireGuard TCP connection refused")));
                    return true;
                }
                _ => {
                    self.connect_tx = Some(tx);
                }
            }
        }

        // 1. Drain writes from app -> smoltcp.
        while !self.app_closed {
            if !self.pending_write.is_empty() {
                if sock.can_send() {
                    match sock.send_slice(&self.pending_write) {
                        Ok(0) => break,
                        Ok(n) => {
                            self.pending_write.advance(n);
                            continue;
                        }
                        Err(_) => {
                            self.app_closed = true;
                            break;
                        }
                    }
                } else {
                    break;
                }
            }
            match self.from_app.try_recv() {
                Ok(WriteOp::Data(bytes)) => {
                    self.pending_write = bytes;
                }
                Ok(WriteOp::Shutdown) => {
                    self.app_shutdown = true;
                    break;
                }
                Ok(WriteOp::Close) | Err(mpsc::error::TryRecvError::Disconnected) => {
                    self.app_closed = true;
                    break;
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
            }
        }

        if self.app_closed {
            let now = Instant::now();
            let deadline = *self.close_deadline.get_or_insert(now + CLOSE_DRAIN_TIMEOUT);
            // Flush what the app already handed over before it closed.
            while !self.pending_write.is_empty() && sock.can_send() {
                match sock.send_slice(&self.pending_write) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => self.pending_write.advance(n),
                }
            }
            if close_should_drain(
                sock.state(),
                !self.pending_write.is_empty(),
                sock.send_queue(),
                now < deadline,
            ) {
                // Graceful close: keep delivering the tail, then FIN; no RST truncation.
                if self.pending_write.is_empty() && sock.may_send() {
                    sock.close();
                }
                self.to_app = None;
                return false;
            }
            if sock.state() != TcpState::Closed {
                sock.abort();
            }
            self.to_app = None;
            return true;
        }

        if self.app_shutdown && self.pending_write.is_empty() && sock.may_send() {
            sock.close();
        }

        // 2. Drain reads from smoltcp -> app.
        if let Some(to_app) = &self.to_app {
            while sock.can_recv() {
                let Ok(permit) = to_app.try_reserve() else {
                    break;
                };
                let mut chunk = Vec::new();
                let res = sock.recv(|data| {
                    let take = data.len().min(32 * 1024);
                    chunk.extend_from_slice(&data[..take]);
                    (take, ())
                });
                if res.is_err() || chunk.is_empty() {
                    break;
                }
                permit.send(Bytes::from(chunk));
            }
            // If peer closed its write side (after handshake) and no more data is buffered, signal EOF to app.
            if matches!(
                sock.state(),
                TcpState::CloseWait
                    | TcpState::LastAck
                    | TcpState::Closing
                    | TcpState::TimeWait
                    | TcpState::Closed
            ) && !sock.can_recv()
            {
                self.to_app = None;
            }
        }

        // Reclaim closed sockets once the app has been notified.
        if sock.state() == TcpState::Closed {
            self.to_app = None;
            return true;
        }
        false
    }
}

/// Creates a new `smoltcp` TCP socket with our standard buffer sizes and idle timeouts.
pub fn new_tcp_socket() -> tcp::Socket<'static> {
    let rx = tcp::SocketBuffer::new(vec![0u8; TCP_SOCKET_BUF]);
    let tx = tcp::SocketBuffer::new(vec![0u8; TCP_SOCKET_BUF]);
    let mut sock = tcp::Socket::new(rx, tx);
    sock.set_nagle_enabled(false);
    sock.set_ack_delay(None);
    sock.set_timeout(Some(smoltcp::time::Duration::from_secs(60)));
    sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
    sock
}

// ---------------------------------------------------------------------------
// Minimal IPv4/IPv6 + TCP-SYN / UDP packet inspection & UDP construction
// ---------------------------------------------------------------------------

pub struct ParsedIp<'a> {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: u8,
    pub payload: &'a [u8],
}

pub fn parse_ip_packet(pkt: &[u8]) -> Option<ParsedIp<'_>> {
    let ver = pkt.first()? >> 4;
    match ver {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = usize::from(pkt[0] & 0x0f) * 4;
            let total_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
            if ihl < 20 || total_len < ihl || total_len > pkt.len() {
                return None;
            }
            let src = IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]));
            let dst = IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));
            Some(ParsedIp {
                src,
                dst,
                proto: pkt[9],
                payload: &pkt[ihl..total_len],
            })
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
            if 40 + payload_len > pkt.len() {
                return None;
            }
            let src_bytes: [u8; 16] = pkt[8..24].try_into().ok()?;
            let dst_bytes: [u8; 16] = pkt[24..40].try_into().ok()?;
            Some(ParsedIp {
                src: IpAddr::V6(Ipv6Addr::from(src_bytes)),
                dst: IpAddr::V6(Ipv6Addr::from(dst_bytes)),
                proto: pkt[6],
                payload: &pkt[40..40 + payload_len],
            })
        }
        _ => None,
    }
}

pub fn packet_dst_ip(pkt: &[u8]) -> Option<IpAddr> {
    parse_ip_packet(pkt).map(|p| p.dst)
}

pub fn packet_src_ip(pkt: &[u8]) -> Option<IpAddr> {
    parse_ip_packet(pkt).map(|p| p.src)
}

/// IPv4 packet with MF set or a non-zero fragment offset (not reassembled here).
fn is_ipv4_fragment(pkt: &[u8]) -> bool {
    pkt.len() >= 8 && pkt[0] >> 4 == 4 && (u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3fff) != 0
}

/// If `pkt` is an IPv4/IPv6 TCP SYN packet (SYN=1, ACK=0) with a valid header and
/// checksum, returns `Some((src, dst))`. Corrupt SYNs would otherwise leave a stuck
/// listening socket behind (smoltcp drops them on checksum failure).
pub fn parse_tcp_syn(pkt: &[u8]) -> Option<(SocketAddr, SocketAddr)> {
    let ip = parse_ip_packet(pkt)?;
    if ip.proto != 6 || ip.payload.len() < 20 || is_ipv4_fragment(pkt) {
        return None;
    }
    let tcp = smoltcp::wire::TcpPacket::new_checked(ip.payload).ok()?;
    if !tcp.verify_checksum(&to_smol_ip(ip.src), &to_smol_ip(ip.dst)) {
        return None;
    }
    let flags = ip.payload[13];
    // SYN (0x02) set, ACK (0x10) clear
    if (flags & 0x12) != 0x02 {
        return None;
    }
    let src_port = u16::from_be_bytes([ip.payload[0], ip.payload[1]]);
    let dst_port = u16::from_be_bytes([ip.payload[2], ip.payload[3]]);
    Some((
        SocketAddr::new(ip.src, src_port),
        SocketAddr::new(ip.dst, dst_port),
    ))
}

/// If `pkt` is an IPv4/IPv6 UDP packet, returns `Some((src, dst, udp_payload))`.
pub fn parse_udp_packet(pkt: &[u8]) -> Option<(SocketAddr, SocketAddr, Vec<u8>)> {
    let ip = parse_ip_packet(pkt)?;
    if ip.proto != 17 || ip.payload.len() < 8 || is_ipv4_fragment(pkt) {
        return None;
    }
    let src_port = u16::from_be_bytes([ip.payload[0], ip.payload[1]]);
    let dst_port = u16::from_be_bytes([ip.payload[2], ip.payload[3]]);
    let udp_len = usize::from(u16::from_be_bytes([ip.payload[4], ip.payload[5]]));
    if udp_len < 8 || udp_len > ip.payload.len() {
        return None;
    }
    Some((
        SocketAddr::new(ip.src, src_port),
        SocketAddr::new(ip.dst, dst_port),
        ip.payload[8..udp_len].to_vec(),
    ))
}

fn checksum_sum(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let Some(&b) = chunks.remainder().first() {
        sum += u32::from(b) << 8;
    }
    sum
}

fn finish_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Builds a complete IPv4+UDP or IPv6+UDP packet with valid checksums.
pub fn build_udp_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
    let udp_len = 8usize.checked_add(payload.len())?;
    if udp_len > u16::MAX as usize {
        return None;
    }
    match (src.ip(), dst.ip()) {
        (IpAddr::V4(src_v4), IpAddr::V4(dst_v4)) => {
            let total_len = 20usize.checked_add(udp_len)?;
            if total_len > u16::MAX as usize {
                return None;
            }
            let mut pkt = vec![0u8; total_len];
            // IPv4 header
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            pkt[6] = 0x40; // Don't Fragment
            pkt[8] = 64; // TTL
            pkt[9] = 17; // UDP
            pkt[12..16].copy_from_slice(&src_v4.octets());
            pkt[16..20].copy_from_slice(&dst_v4.octets());
            let ip_cksum = finish_checksum(checksum_sum(&pkt[..20]));
            pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

            // UDP header
            pkt[20..22].copy_from_slice(&src.port().to_be_bytes());
            pkt[22..24].copy_from_slice(&dst.port().to_be_bytes());
            pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
            pkt[28..].copy_from_slice(payload);

            // UDP checksum with IPv4 pseudo-header
            let mut sum = checksum_sum(&src_v4.octets());
            sum += checksum_sum(&dst_v4.octets());
            sum += 17u32;
            sum += udp_len as u32;
            sum += checksum_sum(&pkt[20..]);
            let mut udp_cksum = finish_checksum(sum);
            if udp_cksum == 0 {
                udp_cksum = 0xffff;
            }
            pkt[26..28].copy_from_slice(&udp_cksum.to_be_bytes());
            Some(pkt)
        }
        (IpAddr::V6(src_v6), IpAddr::V6(dst_v6)) => {
            let total_len = 40usize.checked_add(udp_len)?;
            let mut pkt = vec![0u8; total_len];
            // IPv6 header
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
            pkt[6] = 17; // Next Header = UDP
            pkt[7] = 64; // Hop Limit
            pkt[8..24].copy_from_slice(&src_v6.octets());
            pkt[24..40].copy_from_slice(&dst_v6.octets());

            // UDP header
            pkt[40..42].copy_from_slice(&src.port().to_be_bytes());
            pkt[42..44].copy_from_slice(&dst.port().to_be_bytes());
            pkt[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
            pkt[48..].copy_from_slice(payload);

            // UDP checksum with IPv6 pseudo-header
            let mut sum = checksum_sum(&src_v6.octets());
            sum += checksum_sum(&dst_v6.octets());
            sum += udp_len as u32;
            sum += 17u32;
            sum += checksum_sum(&pkt[40..]);
            let mut udp_cksum = finish_checksum(sum);
            if udp_cksum == 0 {
                udp_cksum = 0xffff;
            }
            pkt[46..48].copy_from_slice(&udp_cksum.to_be_bytes());
            Some(pkt)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_tcp_socket_sets_timeout_and_keep_alive() {
        let sock = new_tcp_socket();
        assert_eq!(sock.timeout(), Some(smoltcp::time::Duration::from_secs(60)));
        assert_eq!(
            sock.keep_alive(),
            Some(smoltcp::time::Duration::from_secs(30))
        );
    }
}
