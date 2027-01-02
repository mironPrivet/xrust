//! Userspace TCP/UDP IPv4/IPv6 network stack for WireGuard using `smoltcp`.
//!
//! Works completely in userspace without root or `CAP_NET_ADMIN`.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Instant;

use bytes::{Buf, Bytes, BytesMut};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address, Ipv6Address};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio_util::sync::PollSender;

pub const TCP_SOCKET_BUF: usize = 256 * 1024;
pub const TCP_CHANNEL_CAP: usize = 64;
pub const TCP_RX_SLAB_CAP: usize = 128 * 1024;
pub const TCP_SOCKET_POOL_CAP: usize = 64;
const TCP_RX_CHUNK_MAX: usize = 32 * 1024;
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
    tx_headroom: usize,
    tx_tailroom: usize,
    pub rx_queue: VecDeque<(Vec<u8>, usize, usize)>,
    pub tx_queue: VecDeque<(Vec<u8>, usize)>,
    rx_free: Vec<Vec<u8>>,
    tx_free: Vec<Vec<u8>>,
}

const CHANNEL_POOL_CAP: usize = 128;
const CHANNEL_POOL_MAX_BUF: usize = 65_536;

impl ChannelDevice {
    pub fn new(mtu: usize) -> Self {
        Self::with_tx_padding(mtu, 0, 0)
    }

    /// Creates a `ChannelDevice` whose TX buffers reserve `tx_headroom` bytes before
    /// the L3 IP packet and `tx_tailroom` bytes of spare capacity after it, enabling
    /// in-place WireGuard transport encapsulation without copies.
    pub fn with_tx_padding(mtu: usize, tx_headroom: usize, tx_tailroom: usize) -> Self {
        Self {
            mtu: mtu.max(576),
            tx_headroom,
            tx_tailroom,
            rx_queue: VecDeque::with_capacity(64),
            tx_queue: VecDeque::with_capacity(64),
            rx_free: Vec::with_capacity(CHANNEL_POOL_CAP),
            tx_free: Vec::with_capacity(CHANNEL_POOL_CAP),
        }
    }

    pub fn push_rx(&mut self, pkt: Vec<u8>) {
        let end = pkt.len();
        self.rx_queue.push_back((pkt, 0, end));
    }

    /// Pushes an RX packet buffer whose L3 IP header begins at `offset` bytes
    /// (avoiding O(N) `drain(..offset)` shifts for framed devices like macOS/iOS `utun`).
    pub fn push_rx_with_offset(&mut self, pkt: Vec<u8>, offset: usize) {
        let end = pkt.len();
        self.rx_queue.push_back((pkt, offset, end));
    }

    /// Pushes an RX packet buffer whose L3 IP packet spans `start..end` without
    /// truncating `pkt`, preserving its initialized length for zero-fill recycling.
    pub fn push_rx_range(&mut self, pkt: Vec<u8>, start: usize, end: usize) {
        self.rx_queue.push_back((pkt, start, end));
    }

    #[allow(dead_code)]
    pub fn push_rx_slice(&mut self, pkt: &[u8]) {
        let mut buf = self
            .rx_free
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(pkt.len()));
        buf.clear();
        buf.extend_from_slice(pkt);
        let end = buf.len();
        self.rx_queue.push_back((buf, 0, end));
    }

    /// Pops a previously consumed RX buffer from the RX recycling pool, if available.
    pub fn take_rx_buf(&mut self) -> Option<Vec<u8>> {
        self.rx_free.pop()
    }

    /// Pops a recycled RX buffer of exact initialized length `len`, allocating or
    /// resizing only when the pool is cold or a buffer had a different length.
    pub fn take_rx_buf_initialized(&mut self, len: usize) -> Vec<u8> {
        if let Some(mut buf) = self.rx_free.pop() {
            if buf.len() != len {
                buf.resize(len, 0);
            }
            buf
        } else {
            vec![0u8; len]
        }
    }

    #[allow(dead_code)]
    pub fn pop_tx(&mut self) -> Option<Vec<u8>> {
        let (mut buf, ip_len) = self.tx_queue.pop_front()?;
        buf.truncate(self.tx_headroom + ip_len);
        Some(buf)
    }

    /// Pops a TX buffer together with the L3 IP packet length (`&buf[tx_headroom..tx_headroom + ip_len]`)
    /// without truncating `buf`, preserving its initialized high-water length for reuse.
    pub fn pop_tx_with_len(&mut self) -> Option<(Vec<u8>, usize)> {
        self.tx_queue.pop_front()
    }

    /// Returns a TX buffer to the TX recycling pool so `ChannelTxToken::consume`
    /// can reuse its initialized allocation without zero-filling.
    pub fn recycle(&mut self, buf: Vec<u8>) {
        if self.tx_free.len() < CHANNEL_POOL_CAP && buf.capacity() <= CHANNEL_POOL_MAX_BUF {
            self.tx_free.push(buf);
        }
    }
}

pub struct ChannelRxToken<'a> {
    buf: Option<Vec<u8>>,
    start: usize,
    end: usize,
    rx_free: &'a mut Vec<Vec<u8>>,
}

impl<'a> ChannelRxToken<'a> {
    fn recycle_buf(&mut self) {
        if let Some(buf) = self.buf.take() {
            if self.rx_free.len() < CHANNEL_POOL_CAP && buf.capacity() <= CHANNEL_POOL_MAX_BUF {
                self.rx_free.push(buf);
            }
        }
    }
}

impl<'a> Drop for ChannelRxToken<'a> {
    fn drop(&mut self) {
        self.recycle_buf();
    }
}

impl<'a> RxToken for ChannelRxToken<'a> {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        let start = self.start;
        let end = self.end;
        let result = {
            let slice = self.buf.as_deref().unwrap_or(&[]);
            let end = end.min(slice.len());
            let start = start.min(end);
            f(&slice[start..end])
        };
        self.recycle_buf();
        result
    }
}

pub struct ChannelTxToken<'a> {
    tx_queue: &'a mut VecDeque<(Vec<u8>, usize)>,
    tx_free: &'a mut Vec<Vec<u8>>,
    tx_headroom: usize,
    tx_tailroom: usize,
}

impl<'a> TxToken for ChannelTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let headroom = self.tx_headroom;
        let end = headroom + len;
        let needed_cap = end + self.tx_tailroom;
        let mut buf = self
            .tx_free
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(needed_cap));
        if buf.capacity() < needed_cap {
            buf.reserve(needed_cap - buf.len());
        }
        if buf.len() < end {
            buf.resize(end, 0);
        }
        let result = f(&mut buf[headroom..end]);
        self.tx_queue.push_back((buf, len));
        result
    }
}

impl Device for ChannelDevice {
    type RxToken<'a> = ChannelRxToken<'a>;
    type TxToken<'a> = ChannelTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let (pkt, start, end) = self.rx_queue.pop_front()?;
        Some((
            ChannelRxToken {
                buf: Some(pkt),
                start,
                end,
                rx_free: &mut self.rx_free,
            },
            ChannelTxToken {
                tx_queue: &mut self.tx_queue,
                tx_free: &mut self.tx_free,
                tx_headroom: self.tx_headroom,
                tx_tailroom: self.tx_tailroom,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(ChannelTxToken {
            tx_queue: &mut self.tx_queue,
            tx_free: &mut self.tx_free,
            tx_headroom: self.tx_headroom,
            tx_tailroom: self.tx_tailroom,
        })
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

/// Shared per-actor queue of `SocketHandle`s woken by Tokio stream tasks
/// (`WgTcpReadHalf`, `WgTcpWriteHalf`, `CloseGuard`), allowing O(dirty) bridge pumping
/// instead of scanning all active TCP bridges on every wake.
pub struct DirtyBridgeQueue {
    wake: Arc<Notify>,
    queue: Mutex<Vec<SocketHandle>>,
    has_pending: AtomicBool,
}

impl DirtyBridgeQueue {
    pub fn new(wake: Arc<Notify>) -> Self {
        Self {
            wake,
            queue: Mutex::new(Vec::with_capacity(64)),
            has_pending: AtomicBool::new(false),
        }
    }

    /// Fast lock-free check whether any Tokio stream task has enqueued a dirty bridge handle.
    pub fn has_pending(&self) -> bool {
        self.has_pending.load(Ordering::Acquire)
    }

    /// Drains all dirty handles enqueued by stream tasks into `out`.
    pub fn drain_into(&self, out: &mut Vec<SocketHandle>) {
        if !self.has_pending.load(Ordering::Acquire) {
            return;
        }
        let mut q = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        out.append(&mut q);
        self.has_pending.store(false, Ordering::Release);
    }

    fn push(&self, handle: SocketHandle) {
        {
            let mut q = self.queue.lock().unwrap_or_else(|e| e.into_inner());
            q.push(handle);
            self.has_pending.store(true, Ordering::Release);
        }
        self.wake.notify_one();
    }
}

#[derive(Clone)]
enum BridgeWake {
    NotifyOnly(Arc<Notify>),
    Dirty {
        handle: SocketHandle,
        queued: Arc<AtomicBool>,
        dirty: Arc<DirtyBridgeQueue>,
    },
}

impl BridgeWake {
    #[inline]
    fn notify(&self) {
        match self {
            Self::NotifyOnly(wake) => wake.notify_one(),
            Self::Dirty {
                handle,
                queued,
                dirty,
            } => {
                if !queued.swap(true, Ordering::SeqCst) {
                    dirty.push(*handle);
                }
            }
        }
    }
}

struct CloseGuard {
    tx: mpsc::Sender<WriteOp>,
    wake: BridgeWake,
}

impl Drop for CloseGuard {
    fn drop(&mut self) {
        let _ = self.tx.try_send(WriteOp::Close);
        self.wake.notify();
    }
}

/// Owned read half of a [`WgTcpStream`] (lock-free, no `BiLock`).
pub struct WgTcpReadHalf {
    rx: mpsc::Receiver<Bytes>,
    read_buf: Bytes,
    wake: BridgeWake,
    rx_stalled: Arc<AtomicBool>,
    _close: Arc<CloseGuard>,
}

/// Owned write half of a [`WgTcpStream`] (lock-free, no `BiLock`).
pub struct WgTcpWriteHalf {
    tx: mpsc::Sender<WriteOp>,
    poll_sender: Option<PollSender<WriteOp>>,
    acquiring: bool,
    write_slab: BytesMut,
    wake: BridgeWake,
    shutdown_sent: bool,
    close: Arc<CloseGuard>,
}

fn copy_into_slab(slab: &mut BytesMut, data: &[u8]) -> Bytes {
    if slab.capacity() < data.len() {
        slab.reserve(TCP_RX_SLAB_CAP.max(data.len()));
    }
    slab.extend_from_slice(data);
    slab.split().freeze()
}

impl Drop for WgTcpWriteHalf {
    fn drop(&mut self) {
        // If the read half is still alive and the caller dropped the write half
        // without calling shutdown(), send a half-close FIN instead of aborting reads.
        // Once the last half drops, `CloseGuard::drop` sends `WriteOp::Close`.
        if !self.shutdown_sent && Arc::strong_count(&self.close) > 1 {
            let _ = self.tx.try_send(WriteOp::Shutdown);
            self.wake.notify();
        }
    }
}

impl AsyncRead for WgTcpReadHalf {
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
                if self.rx_stalled.load(Ordering::SeqCst)
                    && self.rx_stalled.swap(false, Ordering::AcqRel)
                {
                    self.wake.notify();
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for WgTcpWriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        // Cap chunk size so a single write does not monopolize the channel.
        let n = buf.len().min(32 * 1024);
        // Fast path: reserve channel capacity BEFORE copying into `write_slab`
        // so backpressure never allocates chunks or initializes `PollSender`.
        if !this.acquiring {
            match this.tx.try_reserve() {
                Ok(permit) => {
                    let chunk = copy_into_slab(&mut this.write_slab, &buf[..n]);
                    permit.send(WriteOp::Data(chunk));
                    this.wake.notify();
                    return Poll::Ready(Ok(n));
                }
                Err(mpsc::error::TrySendError::Closed(())) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "WireGuard TCP stream closed",
                    )));
                }
                Err(mpsc::error::TrySendError::Full(())) => {
                    this.acquiring = true;
                }
            }
        }
        let tx = &this.tx;
        let ps = this
            .poll_sender
            .get_or_insert_with(|| PollSender::new(tx.clone()));
        match ps.poll_reserve(cx) {
            Poll::Ready(Ok(())) => {
                this.acquiring = false;
                let chunk = copy_into_slab(&mut this.write_slab, &buf[..n]);
                if ps.send_item(WriteOp::Data(chunk)).is_err() {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "WireGuard TCP stream closed",
                    )));
                }
                this.wake.notify();
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(_)) => {
                this.acquiring = false;
                Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "WireGuard TCP stream closed",
                )))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.wake.notify();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.shutdown_sent {
            return Poll::Ready(Ok(()));
        }
        if !this.acquiring {
            match this.tx.try_reserve() {
                Ok(permit) => {
                    permit.send(WriteOp::Shutdown);
                    this.wake.notify();
                    this.shutdown_sent = true;
                    return Poll::Ready(Ok(()));
                }
                Err(mpsc::error::TrySendError::Closed(())) => {
                    this.shutdown_sent = true;
                    return Poll::Ready(Ok(()));
                }
                Err(mpsc::error::TrySendError::Full(())) => {
                    this.acquiring = true;
                }
            }
        }
        let tx = &this.tx;
        let ps = this
            .poll_sender
            .get_or_insert_with(|| PollSender::new(tx.clone()));
        match ps.poll_reserve(cx) {
            Poll::Ready(Ok(())) => {
                this.acquiring = false;
                let _ = ps.send_item(WriteOp::Shutdown);
                this.wake.notify();
                this.shutdown_sent = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(_)) => {
                this.acquiring = false;
                this.shutdown_sent = true;
                Poll::Ready(Ok(()))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Async TCP stream bridged to a `smoltcp::socket::tcp::Socket` owned by the WG actor.
pub struct WgTcpStream {
    read: WgTcpReadHalf,
    write: WgTcpWriteHalf,
}

impl WgTcpStream {
    #[allow(dead_code)]
    pub fn pair(wake: Arc<Notify>) -> (Self, mpsc::Sender<Bytes>, mpsc::Receiver<WriteOp>) {
        let (stream, to_app, from_app, _rx_stalled) = Self::pair_bridged(wake);
        (stream, to_app, from_app)
    }

    pub fn pair_bridged(
        wake: Arc<Notify>,
    ) -> (
        Self,
        mpsc::Sender<Bytes>,
        mpsc::Receiver<WriteOp>,
        Arc<AtomicBool>,
    ) {
        Self::pair_inner(BridgeWake::NotifyOnly(wake))
    }

    /// Creates a [`WgTcpStream`] paired with a [`TcpBridge`] wired to `dirty` for O(dirty) waking.
    pub fn pair_for_bridge(
        handle: SocketHandle,
        dirty: Arc<DirtyBridgeQueue>,
        connect_tx: Option<oneshot::Sender<anyhow::Result<()>>>,
    ) -> (Self, TcpBridge) {
        let app_queued = Arc::new(AtomicBool::new(false));
        let wake = BridgeWake::Dirty {
            handle,
            queued: app_queued.clone(),
            dirty,
        };
        let (stream, to_app, from_app, rx_stalled) = Self::pair_inner(wake);
        let bridge = TcpBridge {
            handle,
            to_app: Some(to_app),
            from_app,
            pending_write: Bytes::new(),
            app_shutdown: false,
            app_closed: false,
            connect_tx,
            rx_stalled,
            close_deadline: None,
            app_queued: Some(app_queued),
            local_queued: false,
        };
        (stream, bridge)
    }

    fn pair_inner(
        wake: BridgeWake,
    ) -> (
        Self,
        mpsc::Sender<Bytes>,
        mpsc::Receiver<WriteOp>,
        Arc<AtomicBool>,
    ) {
        let (to_app_tx, to_app_rx) = mpsc::channel(TCP_CHANNEL_CAP);
        let (from_app_tx, from_app_rx) = mpsc::channel(TCP_CHANNEL_CAP);
        let rx_stalled = Arc::new(AtomicBool::new(false));
        let close = Arc::new(CloseGuard {
            tx: from_app_tx.clone(),
            wake: wake.clone(),
        });
        let read = WgTcpReadHalf {
            rx: to_app_rx,
            read_buf: Bytes::new(),
            wake: wake.clone(),
            rx_stalled: rx_stalled.clone(),
            _close: close.clone(),
        };
        let write = WgTcpWriteHalf {
            tx: from_app_tx,
            poll_sender: None,
            acquiring: false,
            write_slab: BytesMut::new(),
            wake,
            shutdown_sent: false,
            close,
        };
        (Self { read, write }, to_app_tx, from_app_rx, rx_stalled)
    }

    /// Splits this stream into independent owned read and write halves without `BiLock`.
    pub fn into_split(self) -> (WgTcpReadHalf, WgTcpWriteHalf) {
        (self.read, self.write)
    }
}

impl AsyncRead for WgTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.read).poll_read(cx, buf)
    }
}

impl AsyncWrite for WgTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.write).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.write).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.write).poll_shutdown(cx)
    }
}

/// Result of pumping a [`TcpBridge`] once.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PumpOutcome {
    /// True if the socket is finished and should be removed from `SocketSet`.
    pub closed: bool,
    /// True if the bridge mutated `smoltcp` socket state (sent data, received data,
    /// initiated FIN/RST) so another `iface.poll` may emit packets.
    pub progressed: bool,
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
    rx_stalled: Arc<AtomicBool>,
    close_deadline: Option<Instant>,
    app_queued: Option<Arc<AtomicBool>>,
    pub local_queued: bool,
}

impl TcpBridge {
    #[allow(dead_code)]
    pub fn new(
        handle: SocketHandle,
        to_app: mpsc::Sender<Bytes>,
        from_app: mpsc::Receiver<WriteOp>,
        connect_tx: Option<oneshot::Sender<anyhow::Result<()>>>,
    ) -> Self {
        Self::new_with_stall(
            handle,
            to_app,
            from_app,
            connect_tx,
            Arc::new(AtomicBool::new(false)),
        )
    }

    pub fn new_with_stall(
        handle: SocketHandle,
        to_app: mpsc::Sender<Bytes>,
        from_app: mpsc::Receiver<WriteOp>,
        connect_tx: Option<oneshot::Sender<anyhow::Result<()>>>,
        rx_stalled: Arc<AtomicBool>,
    ) -> Self {
        Self {
            handle,
            to_app: Some(to_app),
            from_app,
            pending_write: Bytes::new(),
            app_shutdown: false,
            app_closed: false,
            connect_tx,
            rx_stalled,
            close_deadline: None,
            app_queued: None,
            local_queued: false,
        }
    }

    /// Clears the cross-thread queued flag BEFORE pumping so concurrent app writes
    /// either become visible to the upcoming `pump_at()` or re-enqueue this handle.
    #[inline]
    pub fn clear_app_queued(&self) {
        if let Some(q) = &self.app_queued {
            q.store(false, Ordering::SeqCst);
        }
    }

    /// Pumps data between `WgTcpStream` channels and the `smoltcp` TCP socket,
    /// carving RX chunks from the actor's reusable `rx_slab`.
    #[allow(dead_code)]
    pub fn pump(&mut self, sockets: &mut SocketSet<'_>, rx_slab: &mut BytesMut) -> PumpOutcome {
        self.pump_at(sockets, rx_slab, Instant::now())
    }

    /// Same as [`Self::pump`], reusing a caller-supplied batch `now` timestamp.
    pub fn pump_at(
        &mut self,
        sockets: &mut SocketSet<'_>,
        rx_slab: &mut BytesMut,
        now: Instant,
    ) -> PumpOutcome {
        let sock = sockets.get_mut::<tcp::Socket>(self.handle);
        let state = sock.state();
        let mut progressed = false;

        // Notify pending outbound dialer on connect or failure.
        if let Some(tx) = self.connect_tx.take() {
            match state {
                TcpState::Established | TcpState::CloseWait => {
                    let _ = tx.send(Ok(()));
                }
                TcpState::Closed | TcpState::TimeWait => {
                    let _ = tx.send(Err(anyhow::anyhow!("WireGuard TCP connection refused")));
                    return PumpOutcome {
                        closed: true,
                        progressed: false,
                    };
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
                            progressed = true;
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
            let deadline = *self.close_deadline.get_or_insert(now + CLOSE_DRAIN_TIMEOUT);
            // Flush what the app already handed over before it closed.
            while !self.pending_write.is_empty() && sock.can_send() {
                match sock.send_slice(&self.pending_write) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        self.pending_write.advance(n);
                        progressed = true;
                    }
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
                    progressed = true;
                }
                self.to_app = None;
                return PumpOutcome {
                    closed: false,
                    progressed,
                };
            }
            if sock.state() != TcpState::Closed {
                sock.abort();
                progressed = true;
            }
            self.to_app = None;
            return PumpOutcome {
                closed: true,
                progressed,
            };
        }

        if self.app_shutdown && self.pending_write.is_empty() && sock.may_send() {
            sock.close();
            progressed = true;
        }

        // 2. Drain reads from smoltcp -> app.
        if let Some(to_app) = &self.to_app {
            let mut drop_to_app = false;
            while sock.can_recv() {
                let permit = match to_app.try_reserve() {
                    Ok(p) => p,
                    Err(mpsc::error::TrySendError::Full(())) => {
                        // Signal the reader to wake us once it frees a channel slot.
                        self.rx_stalled.store(true, Ordering::SeqCst);
                        // Re-check to close the race where the reader drained a slot just
                        // before our store and saw `rx_stalled == false`.
                        match to_app.try_reserve() {
                            Ok(p) => {
                                self.rx_stalled.store(false, Ordering::Relaxed);
                                p
                            }
                            Err(mpsc::error::TrySendError::Full(())) => break,
                            Err(mpsc::error::TrySendError::Closed(())) => {
                                self.rx_stalled.store(false, Ordering::Relaxed);
                                drop_to_app = true;
                                break;
                            }
                        }
                    }
                    Err(mpsc::error::TrySendError::Closed(())) => {
                        drop_to_app = true;
                        break;
                    }
                };
                rx_slab.clear();
                if rx_slab.capacity() < TCP_RX_CHUNK_MAX {
                    rx_slab.reserve(TCP_RX_SLAB_CAP);
                }
                let res = sock.recv(|data| {
                    let take = data.len().min(TCP_RX_CHUNK_MAX);
                    rx_slab.extend_from_slice(&data[..take]);
                    (take, ())
                });
                if res.is_err() || rx_slab.is_empty() {
                    rx_slab.clear();
                    break;
                }
                permit.send(rx_slab.split().freeze());
                progressed = true;
            }
            if drop_to_app {
                self.to_app = None;
            } else if matches!(
                sock.state(),
                TcpState::CloseWait
                    | TcpState::LastAck
                    | TcpState::Closing
                    | TcpState::TimeWait
                    | TcpState::Closed
            ) && !sock.can_recv()
            {
                // If peer closed its write side (after handshake) and no more data is buffered, signal EOF to app.
                self.to_app = None;
            }
        }

        // Reclaim closed sockets once the app has been notified.
        if sock.state() == TcpState::Closed {
            self.to_app = None;
            return PumpOutcome {
                closed: true,
                progressed,
            };
        }
        PumpOutcome {
            closed: false,
            progressed,
        }
    }
}

fn configure_tcp_socket(sock: &mut tcp::Socket<'static>) {
    sock.set_nagle_enabled(false);
    sock.set_ack_delay(None);
    sock.set_timeout(Some(smoltcp::time::Duration::from_secs(60)));
    sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
}

/// Creates a new `smoltcp` TCP socket with our standard buffer sizes and idle timeouts.
pub fn new_tcp_socket() -> tcp::Socket<'static> {
    let rx = tcp::SocketBuffer::new(vec![0u8; TCP_SOCKET_BUF]);
    let tx = tcp::SocketBuffer::new(vec![0u8; TCP_SOCKET_BUF]);
    let mut sock = tcp::Socket::new(rx, tx);
    configure_tcp_socket(&mut sock);
    sock
}

/// Per-actor pool of closed `smoltcp` TCP sockets (each retaining its 2 × 256 KiB ring buffers)
/// to avoid per-connection 512 KiB `mmap`/`munmap` + TLB shootdowns in WireGuard and TUN.
pub struct TcpSocketPool {
    free: Vec<tcp::Socket<'static>>,
}

impl Default for TcpSocketPool {
    fn default() -> Self {
        Self::new()
    }
}

impl TcpSocketPool {
    pub fn new() -> Self {
        Self {
            free: Vec::with_capacity(TCP_SOCKET_POOL_CAP),
        }
    }

    /// Pops a closed, freshly configured `smoltcp` TCP socket ready for `listen()` or `connect()`,
    /// allocating a new one only when the pool is empty.
    pub fn take(&mut self) -> tcp::Socket<'static> {
        if let Some(mut sock) = self.free.pop() {
            configure_tcp_socket(&mut sock);
            sock
        } else {
            new_tcp_socket()
        }
    }

    /// Returns a TCP socket to the pool after ensuring it is in `TcpState::Closed`.
    /// Note: `smoltcp::socket::tcp::Socket::{listen, connect}` unconditionally call internal
    /// `Socket::reset()`, clearing `rx_buffer`, `tx_buffer`, `assembler`, `rtte`, `timer`,
    /// `tuple`, `listen_endpoint`, and sequence numbers before reuse.
    pub fn recycle(&mut self, mut sock: tcp::Socket<'static>) {
        if self.free.len() >= TCP_SOCKET_POOL_CAP {
            return;
        }
        if sock.state() != TcpState::Closed {
            sock.abort();
        }
        self.free.push(sock);
    }

    /// Removes `handle` from `sockets` and returns the underlying TCP socket to this pool.
    pub fn remove_and_recycle(&mut self, sockets: &mut SocketSet<'static>, handle: SocketHandle) {
        if let smoltcp::socket::Socket::Tcp(sock) = sockets.remove(handle) {
            self.recycle(sock);
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.free.len()
    }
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

/// Fast IPv4/IPv6 TCP 4-tuple `(src, dst)` extractor for O(dirty) bridge dispatch.
/// Returns `None` for non-TCP packets or fragmented IPv4 packets.
pub fn parse_tcp_tuple(pkt: &[u8]) -> Option<(SocketAddr, SocketAddr)> {
    let ip = parse_ip_packet(pkt)?;
    if ip.proto != 6 || ip.payload.len() < 20 || is_ipv4_fragment(pkt) {
        return None;
    }
    let src_port = u16::from_be_bytes([ip.payload[0], ip.payload[1]]);
    let dst_port = u16::from_be_bytes([ip.payload[2], ip.payload[3]]);
    Some((
        SocketAddr::new(ip.src, src_port),
        SocketAddr::new(ip.dst, dst_port),
    ))
}

/// True when `pkt` is an IPv6 packet whose Next Header is an extension header
/// (Hop-by-Hop, Routing, Fragment, or Destination Options) that could precede TCP.
pub fn has_ipv6_ext_header(pkt: &[u8]) -> bool {
    pkt.len() >= 40 && (pkt[0] >> 4) == 6 && matches!(pkt[6], 0 | 43 | 44 | 60)
}

/// If `pkt` is an IPv4/IPv6 TCP SYN packet (SYN=1, ACK=0) with a valid header and
/// checksum, returns `Some((src, dst))`. Corrupt SYNs would otherwise leave a stuck
/// listening socket behind (smoltcp drops them on checksum failure).
pub fn parse_tcp_syn(pkt: &[u8]) -> Option<(SocketAddr, SocketAddr)> {
    let ip = parse_ip_packet(pkt)?;
    if ip.proto != 6 || ip.payload.len() < 20 || is_ipv4_fragment(pkt) {
        return None;
    }
    // Check SYN (0x02) set, ACK (0x10) clear BEFORE verifying the TCP checksum
    // so non-SYN packets (~99.9% of TCP traffic) skip software checksum verification.
    if (ip.payload[13] & 0x12) != 0x02 {
        return None;
    }
    let tcp = smoltcp::wire::TcpPacket::new_checked(ip.payload).ok()?;
    if !tcp.verify_checksum(&to_smol_ip(ip.src), &to_smol_ip(ip.dst)) {
        return None;
    }
    let src_port = u16::from_be_bytes([ip.payload[0], ip.payload[1]]);
    let dst_port = u16::from_be_bytes([ip.payload[2], ip.payload[3]]);
    Some((
        SocketAddr::new(ip.src, src_port),
        SocketAddr::new(ip.dst, dst_port),
    ))
}

/// Zero-copy IPv4/IPv6 UDP packet parser borrowing the payload slice from `pkt`.
pub fn parse_udp_packet_ref(pkt: &[u8]) -> Option<(SocketAddr, SocketAddr, &[u8])> {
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
        &ip.payload[8..udp_len],
    ))
}

/// If `pkt` is an IPv4/IPv6 UDP packet, returns `Some((src, dst, udp_payload))`.
pub fn parse_udp_packet(pkt: &[u8]) -> Option<(SocketAddr, SocketAddr, Vec<u8>)> {
    let (src, dst, payload) = parse_udp_packet_ref(pkt)?;
    Some((src, dst, payload.to_vec()))
}

#[inline(always)]
fn adc64(a: u64, b: u64) -> u64 {
    let (sum, carry) = a.overflowing_add(b);
    sum.wrapping_add(u64::from(carry))
}

/// RFC 1071 1's-complement partial sum using 4x `u64` carry-folding lanes (32 B/iter)
/// in native byte order (endian-invariant per RFC 1071 §2(B)), folded once to a big-endian
/// 16-bit partial sum in `0..=0xffff`.
fn checksum_sum(data: &[u8]) -> u32 {
    let mut s0 = 0u64;
    let mut s1 = 0u64;
    let mut s2 = 0u64;
    let mut s3 = 0u64;

    let mut chunks32 = data.chunks_exact(32);
    for c in &mut chunks32 {
        let w0 = u64::from_ne_bytes(c[0..8].try_into().unwrap());
        let w1 = u64::from_ne_bytes(c[8..16].try_into().unwrap());
        let w2 = u64::from_ne_bytes(c[16..24].try_into().unwrap());
        let w3 = u64::from_ne_bytes(c[24..32].try_into().unwrap());
        s0 = adc64(s0, w0);
        s1 = adc64(s1, w1);
        s2 = adc64(s2, w2);
        s3 = adc64(s3, w3);
    }
    let mut sum = adc64(adc64(s0, s1), adc64(s2, s3));

    let mut chunks8 = chunks32.remainder().chunks_exact(8);
    for c in &mut chunks8 {
        let w = u64::from_ne_bytes(c.try_into().unwrap());
        sum = adc64(sum, w);
    }

    let mut chunks2 = chunks8.remainder().chunks_exact(2);
    for c in &mut chunks2 {
        let w = u64::from(u16::from_ne_bytes([c[0], c[1]]));
        sum = adc64(sum, w);
    }

    if let Some(&b) = chunks2.remainder().first() {
        let w = u64::from(u16::from_ne_bytes([b, 0]));
        sum = adc64(sum, w);
    }

    let lo = sum as u32;
    let hi = (sum >> 32) as u32;
    let (s32, c32) = lo.overflowing_add(hi);
    let s32 = s32.wrapping_add(u32::from(c32));
    let mut s16 = (s32 & 0xffff) + (s32 >> 16);
    s16 = (s16 & 0xffff) + (s16 >> 16);
    u32::from(u16::from_be(s16 as u16))
}

fn finish_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Builds a complete IPv4+UDP or IPv6+UDP packet with valid checksums into `out`
/// starting at byte offset `headroom`, returning `Some(ip_len)` on success.
/// Leaves `out[..headroom]` untouched and ensures `out.len() >= headroom + ip_len`
/// without truncating `out`.
pub fn build_udp_packet_into_at(
    src: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
    out: &mut Vec<u8>,
    headroom: usize,
) -> Option<usize> {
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
            let mut hdr = [0u8; 28];
            // IPv4 header
            hdr[0] = 0x45;
            hdr[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            hdr[6] = 0x40; // Don't Fragment
            hdr[8] = 64; // TTL
            hdr[9] = 17; // UDP
            hdr[12..16].copy_from_slice(&src_v4.octets());
            hdr[16..20].copy_from_slice(&dst_v4.octets());
            let ip_cksum = finish_checksum(checksum_sum(&hdr[..20]));
            hdr[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

            // UDP header
            hdr[20..22].copy_from_slice(&src.port().to_be_bytes());
            hdr[22..24].copy_from_slice(&dst.port().to_be_bytes());
            hdr[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());

            let end = headroom + total_len;
            if out.len() < end {
                out.resize(end, 0);
            }
            out[headroom..headroom + 28].copy_from_slice(&hdr);
            out[headroom + 28..end].copy_from_slice(payload);

            // UDP checksum with IPv4 pseudo-header
            let mut sum = checksum_sum(&src_v4.octets());
            sum += checksum_sum(&dst_v4.octets());
            sum += 17u32;
            sum += udp_len as u32;
            sum += checksum_sum(&out[headroom + 20..end]);
            let mut udp_cksum = finish_checksum(sum);
            if udp_cksum == 0 {
                udp_cksum = 0xffff;
            }
            out[headroom + 26..headroom + 28].copy_from_slice(&udp_cksum.to_be_bytes());
            Some(total_len)
        }
        (IpAddr::V6(src_v6), IpAddr::V6(dst_v6)) => {
            let total_len = 40usize.checked_add(udp_len)?;
            let mut hdr = [0u8; 48];
            // IPv6 header
            hdr[0] = 0x60;
            hdr[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
            hdr[6] = 17; // Next Header = UDP
            hdr[7] = 64; // Hop Limit
            hdr[8..24].copy_from_slice(&src_v6.octets());
            hdr[24..40].copy_from_slice(&dst_v6.octets());

            // UDP header
            hdr[40..42].copy_from_slice(&src.port().to_be_bytes());
            hdr[42..44].copy_from_slice(&dst.port().to_be_bytes());
            hdr[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());

            let end = headroom + total_len;
            if out.len() < end {
                out.resize(end, 0);
            }
            out[headroom..headroom + 48].copy_from_slice(&hdr);
            out[headroom + 48..end].copy_from_slice(payload);

            // UDP checksum with IPv6 pseudo-header
            let mut sum = checksum_sum(&src_v6.octets());
            sum += checksum_sum(&dst_v6.octets());
            sum += udp_len as u32;
            sum += 17u32;
            sum += checksum_sum(&out[headroom + 40..end]);
            let mut udp_cksum = finish_checksum(sum);
            if udp_cksum == 0 {
                udp_cksum = 0xffff;
            }
            out[headroom + 46..headroom + 48].copy_from_slice(&udp_cksum.to_be_bytes());
            Some(total_len)
        }
        _ => None,
    }
}

/// Builds a complete IPv4+UDP or IPv6+UDP packet with valid checksums into `out`,
/// reusing its allocation. Returns `true` on success.
pub fn build_udp_packet_into(
    src: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> bool {
    if let Some(len) = build_udp_packet_into_at(src, dst, payload, out, 0) {
        out.truncate(len);
        true
    } else {
        false
    }
}

/// Builds a complete IPv4+UDP or IPv6+UDP packet with valid checksums.
pub fn build_udp_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
    let mut pkt = Vec::new();
    if build_udp_packet_into(src, dst, payload, &mut pkt) {
        Some(pkt)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn new_tcp_socket_sets_timeout_and_keep_alive() {
        let sock = new_tcp_socket();
        assert_eq!(sock.timeout(), Some(smoltcp::time::Duration::from_secs(60)));
        assert_eq!(
            sock.keep_alive(),
            Some(smoltcp::time::Duration::from_secs(30))
        );
    }

    #[test]
    fn channel_device_recycles_rx_and_tx_and_respects_offset() {
        let mut dev = ChannelDevice::new(1500);
        let mut framed = vec![0x00, 0x00, 0x00, 0x02];
        framed.extend_from_slice(b"hello-ip");
        let cap = framed.capacity();
        dev.push_rx_with_offset(framed, 4);

        let (rx, tx) = dev.receive(SmolInstant::from_millis(0)).unwrap();
        rx.consume(|slice| {
            assert_eq!(slice, b"hello-ip");
        });
        tx.consume(5, |buf| buf.copy_from_slice(b"reply"));

        // Consumed RX buffer was returned to rx_free with preserved capacity.
        let reused = dev.take_rx_buf().expect("rx buffer recycled to rx_free");
        assert!(reused.capacity() >= cap);

        // Popped TX buffer returns to tx_free on recycle().
        let sent = dev.pop_tx().unwrap();
        assert_eq!(sent.as_slice(), b"reply");
        dev.recycle(sent);
        assert_eq!(dev.tx_free.len(), 1);
    }

    #[test]
    fn build_udp_packet_into_and_parse_ref_v4_and_v6() {
        let mut buf = Vec::new();
        let src4: SocketAddr = "10.0.0.2:12345".parse().unwrap();
        let dst4: SocketAddr = "10.0.0.1:53".parse().unwrap();
        assert!(build_udp_packet_into(src4, dst4, b"dns-v4", &mut buf));
        let (s, d, p) = parse_udp_packet_ref(&buf).unwrap();
        assert_eq!((s, d, p), (src4, dst4, &b"dns-v4"[..]));

        let src6: SocketAddr = "[fd00::2]:23456".parse().unwrap();
        let dst6: SocketAddr = "[fd00::1]:443".parse().unwrap();
        assert!(build_udp_packet_into(src6, dst6, b"quic-v6", &mut buf));
        let (s, d, p) = parse_udp_packet_ref(&buf).unwrap();
        assert_eq!((s, d, p), (src6, dst6, &b"quic-v6"[..]));
    }

    #[test]
    fn parse_tcp_syn_fast_rejects_non_syn_without_checksum() {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[32] = 5 << 4;
        pkt[33] = 0x10; // ACK (not SYN)
        assert!(parse_tcp_syn(&pkt).is_none());
        pkt[33] = 0x12; // SYN+ACK (not bare SYN)
        assert!(parse_tcp_syn(&pkt).is_none());
    }

    #[tokio::test]
    async fn wg_tcp_stream_into_split_backpressure_and_rx_stalled_gating() {
        let wake = Arc::new(Notify::new());
        let (stream, to_app, mut from_app, rx_stalled) = WgTcpStream::pair_bridged(wake.clone());
        let (mut read, mut write) = stream.into_split();

        // Fill `from_app` channel to capacity; next write must return Pending cleanly
        // (reserve-before-copy) and complete once drained.
        for i in 0..TCP_CHANNEL_CAP {
            write.write_all(&[i as u8]).await.unwrap();
        }
        let write_fut = write.write_all(b"after-backpressure");
        tokio::pin!(write_fut);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), &mut write_fut)
                .await
                .is_err(),
            "write must wait when channel is full"
        );
        // Drain one item so the pending reserve wakes and completes.
        assert!(matches!(from_app.recv().await, Some(WriteOp::Data(_))));
        write_fut.await.unwrap();
        for _ in 1..TCP_CHANNEL_CAP {
            assert!(matches!(from_app.recv().await, Some(WriteOp::Data(_))));
        }
        match from_app.recv().await {
            Some(WriteOp::Data(b)) => assert_eq!(&b[..], b"after-backpressure"),
            _ => panic!("expected Data after backpressure"),
        }

        // Shutdown sends WriteOp::Shutdown without closing reads.
        write.shutdown().await.unwrap();
        assert!(matches!(from_app.recv().await, Some(WriteOp::Shutdown)));
        drop(write);

        // rx_stalled gating: reading while rx_stalled==true clears flag and wakes actor.
        to_app.send(Bytes::from_static(b"hello")).await.unwrap();
        rx_stalled.store(true, Ordering::SeqCst);
        let mut out = [0u8; 5];
        read.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"hello");
        assert!(!rx_stalled.load(Ordering::SeqCst));
        // Notify was triggered once; awaiting notified() completes immediately.
        tokio::time::timeout(std::time::Duration::from_millis(50), wake.notified())
            .await
            .expect("reader must wake actor when rx_stalled was true");

        // Dropping the last half triggers WriteOp::Close.
        drop(read);
        assert!(matches!(from_app.recv().await, Some(WriteOp::Close)));
    }

    #[tokio::test]
    async fn tcp_bridge_pump_reuses_rx_slab_across_chunks() {
        let epoch = Instant::now();
        let mut dev_a = ChannelDevice::new(1500);
        let mut dev_b = ChannelDevice::new(1500);
        let ip_a: IpAddr = "10.0.0.1".parse().unwrap();
        let ip_b: IpAddr = "10.0.0.2".parse().unwrap();
        let mut iface_a = build_interface(&mut dev_a, &[ip_a], false, smol_instant(epoch, epoch));
        let mut iface_b = build_interface(&mut dev_b, &[ip_b], false, smol_instant(epoch, epoch));
        let mut sockets_a = SocketSet::new(Vec::new());
        let mut sockets_b = SocketSet::new(Vec::new());

        let mut server = new_tcp_socket();
        server
            .listen(to_smol_endpoint(SocketAddr::new(ip_b, 8080)))
            .unwrap();
        let server_h = sockets_b.add(server);

        let mut client = new_tcp_socket();
        client
            .connect(
                iface_a.context(),
                to_smol_endpoint(SocketAddr::new(ip_b, 8080)),
                to_smol_endpoint(SocketAddr::new(ip_a, 40000)),
            )
            .unwrap();
        let client_h = sockets_a.add(client);

        let wake = Arc::new(Notify::new());
        let (mut stream, to_app, from_app, rx_stalled) = WgTcpStream::pair_bridged(wake);
        let mut bridge = TcpBridge::new_with_stall(server_h, to_app, from_app, None, rx_stalled);
        let mut rx_slab = BytesMut::with_capacity(TCP_RX_SLAB_CAP);

        let payload = vec![0x5au8; 80 * 1024];
        let mut sent = 0usize;
        let mut received = Vec::new();
        for step in 0..200 {
            let now = smol_instant(epoch, epoch + std::time::Duration::from_millis(step));
            iface_a.poll(now, &mut dev_a, &mut sockets_a);
            while let Some(p) = dev_a.pop_tx() {
                dev_b.push_rx(p);
            }
            iface_b.poll(now, &mut dev_b, &mut sockets_b);
            while let Some(p) = dev_b.pop_tx() {
                dev_a.push_rx(p);
            }
            let c = sockets_a.get_mut::<tcp::Socket>(client_h);
            if sent < payload.len() && c.can_send() {
                sent += c.send_slice(&payload[sent..]).unwrap();
            }
            let _ = bridge.pump(&mut sockets_b, &mut rx_slab);
            let mut tmp = [0u8; 8192];
            while let Ok(Ok(n)) =
                tokio::time::timeout(std::time::Duration::from_millis(1), stream.read(&mut tmp))
                    .await
            {
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&tmp[..n]);
            }
            if received.len() == payload.len() {
                break;
            }
        }
        assert_eq!(received, payload);
        assert!(rx_slab.is_empty());
    }

    #[test]
    fn checksum_sum_unrolled_matches_scalar_reference() {
        fn scalar_checksum_sum(data: &[u8]) -> u32 {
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

        // Deterministic xorshift64 pseudo-random buffer large enough for all alignments 0..8
        // and lengths 0..=256.
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut prng_buf = vec![0u8; 256 + 16];
        for b in &mut prng_buf {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = state as u8;
        }

        // Test every length 0..=256 across all 8 byte alignments (0..8).
        for align in 0..8 {
            for len in 0..=256 {
                let slice = &prng_buf[align..align + len];
                let got = finish_checksum(checksum_sum(slice));
                let expected = finish_checksum(scalar_checksum_sum(slice));
                assert_eq!(got, expected, "prng mismatch at align={align}, len={len}");
            }
        }

        // All-0xFF overflow stress cases across lengths 0..=256, all alignments, and large sizes.
        let ff_buf = vec![0xffu8; 65_535 + 8];
        for align in 0..8 {
            for len in 0..=256 {
                let slice = &ff_buf[align..align + len];
                let got = finish_checksum(checksum_sum(slice));
                let expected = finish_checksum(scalar_checksum_sum(slice));
                assert_eq!(
                    got, expected,
                    "all-0xFF mismatch at align={align}, len={len}"
                );
            }
        }
        for len in [511usize, 512, 1420, 1500, 4095, 4096, 65_534, 65_535] {
            let slice = &ff_buf[..len];
            assert_eq!(
                finish_checksum(checksum_sum(slice)),
                finish_checksum(scalar_checksum_sum(slice)),
                "large all-0xFF mismatch at len={len}"
            );
        }

        // All-0x00 and alternating 0xFF/0x00 patterns across lengths 0..=256.
        let zero_buf = vec![0u8; 256 + 8];
        let alt_a: Vec<u8> = (0..264)
            .map(|i| if i % 2 == 0 { 0xff } else { 0x00 })
            .collect();
        let alt_b: Vec<u8> = (0..264)
            .map(|i| if i % 2 == 0 { 0x00 } else { 0xff })
            .collect();
        for buf in [&zero_buf, &alt_a, &alt_b] {
            for align in 0..8 {
                for len in 0..=256 {
                    let slice = &buf[align..align + len];
                    assert_eq!(
                        finish_checksum(checksum_sum(slice)),
                        finish_checksum(scalar_checksum_sum(slice)),
                        "pattern mismatch at align={align}, len={len}"
                    );
                }
            }
        }

        // Multi-part pseudo-header + payload composition (like UDP checksum calculation).
        let pseudo_src = [10u8, 0, 0, 2];
        let pseudo_dst = [198u8, 51, 100, 1];
        for len in [0usize, 1, 7, 31, 32, 33, 63, 64, 65, 127, 128, 255, 256] {
            let payload = &prng_buf[3..3 + len];
            let got = finish_checksum(
                checksum_sum(&pseudo_src)
                    + checksum_sum(&pseudo_dst)
                    + 17u32
                    + len as u32
                    + checksum_sum(payload),
            );
            let expected = finish_checksum(
                scalar_checksum_sum(&pseudo_src)
                    + scalar_checksum_sum(&pseudo_dst)
                    + 17u32
                    + len as u32
                    + scalar_checksum_sum(payload),
            );
            assert_eq!(got, expected, "multi-part mismatch at len={len}");
        }
    }

    #[test]
    fn tcp_socket_pool_reuses_closed_sockets_cleanly() {
        let mut pool = TcpSocketPool::new();
        assert_eq!(pool.len(), 0);

        let epoch = Instant::now();
        let mut dev_a = ChannelDevice::new(1500);
        let mut dev_b = ChannelDevice::new(1500);
        let ip_a: IpAddr = "10.0.0.1".parse().unwrap();
        let ip_b: IpAddr = "10.0.0.2".parse().unwrap();
        let mut iface_a = build_interface(&mut dev_a, &[ip_a], false, smol_instant(epoch, epoch));
        let mut iface_b = build_interface(&mut dev_b, &[ip_b], false, smol_instant(epoch, epoch));
        let mut sockets_a = SocketSet::new(Vec::new());
        let mut sockets_b = SocketSet::new(Vec::new());

        // Cycle 1: establish connection, send data, abort, recycle both sockets into pool.
        let mut srv = pool.take();
        srv.listen(to_smol_endpoint(SocketAddr::new(ip_b, 9000)))
            .unwrap();
        let srv_h = sockets_b.add(srv);

        let mut cli = pool.take();
        cli.connect(
            iface_a.context(),
            to_smol_endpoint(SocketAddr::new(ip_b, 9000)),
            to_smol_endpoint(SocketAddr::new(ip_a, 41000)),
        )
        .unwrap();
        let cli_h = sockets_a.add(cli);

        for step in 0..20 {
            let now = smol_instant(epoch, epoch + std::time::Duration::from_millis(step));
            iface_a.poll(now, &mut dev_a, &mut sockets_a);
            while let Some(p) = dev_a.pop_tx() {
                dev_b.push_rx(p);
            }
            iface_b.poll(now, &mut dev_b, &mut sockets_b);
            while let Some(p) = dev_b.pop_tx() {
                dev_a.push_rx(p);
            }
        }
        sockets_a
            .get_mut::<tcp::Socket>(cli_h)
            .send_slice(b"first-connection-bytes")
            .unwrap();
        for step in 20..30 {
            let now = smol_instant(epoch, epoch + std::time::Duration::from_millis(step));
            iface_a.poll(now, &mut dev_a, &mut sockets_a);
            while let Some(p) = dev_a.pop_tx() {
                dev_b.push_rx(p);
            }
            iface_b.poll(now, &mut dev_b, &mut sockets_b);
            while let Some(p) = dev_b.pop_tx() {
                dev_a.push_rx(p);
            }
        }
        assert!(sockets_b.get::<tcp::Socket>(srv_h).recv_queue() > 0);

        pool.remove_and_recycle(&mut sockets_a, cli_h);
        pool.remove_and_recycle(&mut sockets_b, srv_h);
        assert_eq!(pool.len(), 2);

        // Cycle 2: pop recycled sockets, verify options + clean state + fresh data transfer.
        let mut srv2 = pool.take();
        let mut cli2 = pool.take();
        assert_eq!(pool.len(), 0);
        assert_eq!(srv2.state(), TcpState::Closed);
        assert_eq!(cli2.state(), TcpState::Closed);
        assert!(!srv2.nagle_enabled());
        assert_eq!(srv2.ack_delay(), None);
        assert_eq!(srv2.timeout(), Some(smoltcp::time::Duration::from_secs(60)));
        assert_eq!(
            srv2.keep_alive(),
            Some(smoltcp::time::Duration::from_secs(30))
        );

        srv2.listen(to_smol_endpoint(SocketAddr::new(ip_b, 9001)))
            .unwrap();
        assert_eq!(srv2.recv_queue(), 0);
        assert_eq!(srv2.send_queue(), 0);
        let srv2_h = sockets_b.add(srv2);

        cli2.connect(
            iface_a.context(),
            to_smol_endpoint(SocketAddr::new(ip_b, 9001)),
            to_smol_endpoint(SocketAddr::new(ip_a, 41001)),
        )
        .unwrap();
        assert_eq!(cli2.recv_queue(), 0);
        assert_eq!(cli2.send_queue(), 0);
        let cli2_h = sockets_a.add(cli2);

        let mut received = Vec::new();
        let mut sent = false;
        for step in 30..80 {
            let now = smol_instant(epoch, epoch + std::time::Duration::from_millis(step));
            iface_a.poll(now, &mut dev_a, &mut sockets_a);
            while let Some(p) = dev_a.pop_tx() {
                dev_b.push_rx(p);
            }
            iface_b.poll(now, &mut dev_b, &mut sockets_b);
            while let Some(p) = dev_b.pop_tx() {
                dev_a.push_rx(p);
            }
            let c = sockets_a.get_mut::<tcp::Socket>(cli2_h);
            if !sent && c.may_send() {
                c.send_slice(b"second-clean-payload").unwrap();
                sent = true;
            }
            let s = sockets_b.get_mut::<tcp::Socket>(srv2_h);
            if s.can_recv() {
                let _ = s.recv(|d| {
                    received.extend_from_slice(d);
                    (d.len(), ())
                });
            }
        }
        assert_eq!(received.as_slice(), b"second-clean-payload");
    }

    #[test]
    fn channel_device_tx_padding_and_rx_range() {
        let mut dev = ChannelDevice::with_tx_padding(1420, 16, 32);
        let mut wire = vec![0xaa; 64];
        wire[16..24].copy_from_slice(b"ip-frame");
        dev.push_rx_range(wire, 16, 24);

        let (rx, tx) = dev.receive(SmolInstant::from_millis(0)).unwrap();
        rx.consume(|slice| assert_eq!(slice, b"ip-frame"));
        tx.consume(6, |buf| buf.copy_from_slice(b"txdata"));

        // RX buffer kept its 64-byte initialized length on recycle.
        let reused_rx = dev.take_rx_buf_initialized(64);
        assert_eq!(reused_rx.len(), 64);

        // TX buffer holds IP payload at offset 16..22 and has >= 16 + 6 + 32 capacity.
        let (tx_buf, ip_len) = dev.pop_tx_with_len().unwrap();
        assert_eq!(ip_len, 6);
        assert_eq!(&tx_buf[16..22], b"txdata");
        assert!(tx_buf.capacity() >= 16 + 6 + 32);
        dev.recycle(tx_buf);
        assert_eq!(dev.tx_free.len(), 1);
    }

    #[tokio::test]
    async fn dirty_bridge_queue_deduplicates_and_drains_handles() {
        let wake = Arc::new(Notify::new());
        let dirty = Arc::new(DirtyBridgeQueue::new(wake.clone()));
        let mut sockets = SocketSet::new(Vec::new());
        let h1 = sockets.add(new_tcp_socket());
        let h2 = sockets.add(new_tcp_socket());

        let (mut s1, b1) = WgTcpStream::pair_for_bridge(h1, dirty.clone(), None);
        let (_s2, _b2) = WgTcpStream::pair_for_bridge(h2, dirty.clone(), None);

        // Multiple writes on s1 enqueue h1 only once until cleared.
        s1.write_all(b"aaa").await.unwrap();
        s1.write_all(b"bbb").await.unwrap();
        assert!(dirty.has_pending());
        let mut out = Vec::new();
        dirty.drain_into(&mut out);
        assert_eq!(out, vec![h1]);
        assert!(!dirty.has_pending());

        // After clearing app_queued, a new write enqueues h1 again.
        b1.clear_app_queued();
        s1.write_all(b"ccc").await.unwrap();
        out.clear();
        dirty.drain_into(&mut out);
        assert_eq!(out, vec![h1]);
    }
}
