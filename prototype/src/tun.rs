//! Native Rust `tun` inbound: L3 packet I/O over Linux `/dev/net/tun` or a
//! caller-supplied `tun_fd` (Android `VpnService` / iOS `NEPacketTunnelProvider`),
//! with an in-process `smoltcp` IPv4/IPv6 TCP/UDP stack, FakeDNS, and sniffing.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use serde::Deserialize;
use smoltcp::iface::SocketSet;
use tokio::io::AsyncWriteExt;
use tokio::sync::{Notify, mpsc};
use tokio::time::{Instant, timeout};
use uuid::Uuid;

use crate::backend::{Backend, Flow};
use crate::routing::{Host, StringList, Target};
use crate::sniff::Sniffing;
use crate::state::{Meter, Metered, Traffic};
use crate::udp::{self, ContextInfo, Packet};
use crate::wireguard::stack::{
    ChannelDevice, TcpBridge, WgTcpStream, build_interface, build_udp_packet, new_tcp_socket,
    parse_tcp_syn, parse_udp_packet, smol_instant, to_smol_endpoint,
};
use crate::{CONNECT_TIMEOUT, canonical_address};

const DEFAULT_TUN_NAME: &str = "xrust0";
const DEFAULT_MTU: u16 = 1500;
const MIN_MTU: u16 = 576;
const DEFAULT_UDP_IDLE_SECS: u64 = 120;
const DEFAULT_MAX_TCP_SESSIONS: usize = 4096;
const DEFAULT_MAX_UDP_SESSIONS: usize = 4096;
const MAX_READ_BATCH: usize = 64;
const MAX_PENDING_TX: usize = 1024;
const PACKET_POOL_LIMIT: usize = 256;
const PENDING_SYN_TIMEOUT: Duration = Duration::from_secs(10);

pub struct Inbound {
    pub tag: String,
    pub name: String,
    pub mtu: u16,
    pub tun_fd: Option<i32>,
    pub addresses: Vec<IpNet>,
    pub packet_info: bool,
    pub udp_timeout: Duration,
    pub max_tcp_sessions: usize,
    pub max_udp_sessions: usize,
    pub sniffing: Sniffing,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Profile {
    #[serde(default)]
    tag: String,
    #[serde(default)]
    settings: Option<Settings>,
    sniffing: Option<Sniffing>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Settings {
    #[serde(default)]
    name: String,
    #[serde(default)]
    mtu: u16,
    #[serde(default)]
    tun_fd: Option<i32>,
    // Xray (`gateway`) names the interface addresses; xrust used `address` first.
    #[serde(default, alias = "gateway")]
    address: StringList,
    #[serde(default)]
    auto_route: bool,
    // Xray TUN fields xrust does not implement; accepted only to be reported loudly.
    #[serde(default)]
    dns: StringList,
    #[serde(default)]
    auto_system_routing_table: StringList,
    #[serde(default)]
    auto_system_dns_to_gateway: bool,
    #[serde(default)]
    auto_system_wfp_block_leak: StringList,
    #[serde(default)]
    auto_outbounds_interface: Option<String>,
    #[serde(default)]
    desc: Option<String>,
    #[serde(default)]
    packet_info: Option<bool>,
    #[serde(default)]
    udp_timeout: u64,
    #[serde(default)]
    max_tcp_sessions: usize,
    #[serde(default)]
    max_udp_sessions: usize,
    #[serde(default)]
    user_level: u32,
}

impl Inbound {
    pub fn parse(value: serde_json::Value) -> Result<Self> {
        let profile: Profile =
            serde_json::from_value(value).context("invalid tun inbound configuration")?;
        let settings = profile.settings.unwrap_or_default();
        let _ = settings.user_level;

        if settings.auto_route {
            // Not fatal: such configs have always started, with routes set by the host.
            crate::log::emit(
                crate::log::Level::Warning,
                "tun inbound autoRoute is ignored; configure routes externally",
            );
        }

        // Xray refuses to start a TUN whose system DNS would bypass it; do the same
        // rather than bring up an interface that silently leaks DNS.
        ensure!(
            !settings.auto_system_dns_to_gateway,
            "tun autoSystemDnsToGateway is not supported by xrust"
        );
        if !settings.auto_system_routing_table.0.is_empty()
            || !settings.dns.0.is_empty()
            || !settings.auto_system_wfp_block_leak.0.is_empty()
            || settings.auto_outbounds_interface.is_some()
        {
            crate::log::emit(
                crate::log::Level::Warning,
                "tun inbound dns/autoSystemRoutingTable/autoOutboundsInterface/autoSystemWfpBlockLeak are ignored; configure routes and DNS externally",
            );
        }
        let _ = settings.desc;

        let name = if settings.name.trim().is_empty() {
            DEFAULT_TUN_NAME.to_owned()
        } else {
            settings.name.trim().to_owned()
        };
        ensure!(
            name.len() <= 15 && !name.contains('\0'),
            "invalid tun interface name: {name:?}"
        );

        let mtu = if settings.mtu == 0 {
            DEFAULT_MTU
        } else {
            settings.mtu
        };
        ensure!(mtu >= MIN_MTU, "tun mtu must be at least {MIN_MTU}");

        let tun_fd = match settings.tun_fd {
            Some(fd) if fd >= 0 => Some(fd),
            Some(-1) | None => None,
            Some(other) => bail!("invalid tunFd: {other}"),
        };

        let mut addresses = Vec::new();
        for raw in settings.address.0 {
            let net: IpNet = raw
                .parse()
                .with_context(|| format!("invalid tun address CIDR: {raw:?}"))?;
            addresses.push(net);
        }

        let default_pi = cfg!(any(target_os = "macos", target_os = "ios")) && tun_fd.is_some();
        let packet_info = settings.packet_info.unwrap_or(default_pi);
        // Without `tunFd` the device is created by xrust with IFF_NO_PI, so a 4-byte
        // packet-info header would corrupt every packet.
        ensure!(
            !packet_info || tun_fd.is_some(),
            "tun packetInfo requires tunFd (the device xrust creates has no packet-info header)"
        );
        // SIOCSIFADDR keeps only one IPv4 address; refuse instead of silently dropping.
        ensure!(
            tun_fd.is_some() || addresses.iter().filter(|a| a.addr().is_ipv4()).count() <= 1,
            "tun supports at most one IPv4 address when xrust creates the device"
        );

        let udp_timeout = Duration::from_secs(if settings.udp_timeout == 0 {
            DEFAULT_UDP_IDLE_SECS
        } else {
            settings.udp_timeout
        });
        let max_tcp_sessions = if settings.max_tcp_sessions == 0 {
            DEFAULT_MAX_TCP_SESSIONS
        } else {
            settings.max_tcp_sessions
        };
        let max_udp_sessions = if settings.max_udp_sessions == 0 {
            DEFAULT_MAX_UDP_SESSIONS
        } else {
            settings.max_udp_sessions
        };

        Ok(Self {
            tag: profile.tag,
            name,
            mtu,
            tun_fd,
            addresses,
            packet_info,
            udp_timeout,
            max_tcp_sessions,
            max_udp_sessions,
            sniffing: profile.sniffing.unwrap_or_default(),
        })
    }

    /// Reload identity. The tuple type is fixed by `reload.rs`, so every setting that
    /// needs a restart is folded into the first component (equality is all that matters).
    pub(crate) fn bind_key(&self) -> (String, u16, Option<i32>) {
        let addresses: Vec<String> = self.addresses.iter().map(ToString::to_string).collect();
        let fingerprint = format!(
            "{}|{}|{}|{}|{}|{}",
            self.name,
            addresses.join(","),
            self.packet_info,
            self.udp_timeout.as_secs(),
            self.max_tcp_sessions,
            self.max_udp_sessions,
        );
        (fingerprint, self.mtu, self.tun_fd)
    }

    pub fn start_handle(
        self,
        backend: Arc<Backend>,
        traffic: Arc<Traffic>,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Result<tokio::task::JoinHandle<Result<()>>> {
        #[cfg(unix)]
        {
            let fd = unix::open_tun_fd(&self)?;
            let inbound = Arc::new(self);
            Ok(tokio::spawn(unix::serve_tun(
                fd, inbound, backend, traffic, shutdown,
            )))
        }
        #[cfg(not(unix))]
        {
            let _ = (backend, traffic, shutdown);
            bail!("native TUN inbound is not yet supported on this OS")
        }
    }
}

/// Bounded reusable buffer pool for L3 packets to avoid per-packet heap churn.
struct PacketPool {
    buf_cap: usize,
    free: Vec<Vec<u8>>,
}

impl PacketPool {
    fn new(mtu: usize) -> Self {
        let buf_cap = mtu.saturating_add(64).max(2048);
        Self {
            buf_cap,
            free: Vec::with_capacity(64),
        }
    }

    fn take(&mut self) -> Vec<u8> {
        match self.free.pop() {
            Some(mut buf) => {
                buf.clear();
                buf
            }
            None => Vec::with_capacity(self.buf_cap),
        }
    }

    fn recycle(&mut self, mut buf: Vec<u8>) {
        if self.free.len() < PACKET_POOL_LIMIT && buf.capacity() <= self.buf_cap * 2 {
            buf.clear();
            self.free.push(buf);
        }
    }
}

struct TunUdpSession {
    tx: mpsc::Sender<Packet>,
    last_active: Instant,
    abort: tokio::task::AbortHandle,
}

impl Drop for TunUdpSession {
    fn drop(&mut self) {
        self.abort.abort();
    }
}

struct TunUdpReply {
    src: SocketAddr,
    dst: SocketAddr,
    data: Vec<u8>,
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use tokio::io::Interest;
    use tokio::io::unix::AsyncFd;

    pub(super) fn open_tun_fd(inbound: &Inbound) -> Result<OwnedFd> {
        if let Some(raw_fd) = inbound.tun_fd {
            ensure!(raw_fd >= 0, "invalid tunFd: {raw_fd}");
            set_nonblocking(raw_fd).context("set O_NONBLOCK on provided tunFd")?;
            // SAFETY: caller transferred ownership of `tunFd` (e.g. Android VpnService.detachFd()).
            return Ok(unsafe { OwnedFd::from_raw_fd(raw_fd) });
        }

        #[cfg(target_os = "linux")]
        {
            linux::create_tun(inbound)
        }
        #[cfg(not(target_os = "linux"))]
        {
            bail!(
                "creating a TUN device by name ({}) requires Linux; on this OS pass an existing `tunFd`",
                inbound.name
            )
        }
    }

    fn set_nonblocking(fd: i32) -> io::Result<()> {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if (flags & libc::O_NONBLOCK) == 0 {
            let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    fn read_packet_nonblock(fd: i32, buf: &mut Vec<u8>, max_len: usize) -> io::Result<usize> {
        buf.resize(max_len, 0);
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), max_len) };
        if n < 0 {
            buf.clear();
            return Err(io::Error::last_os_error());
        }
        buf.truncate(n as usize);
        Ok(n as usize)
    }

    fn write_packet_nonblock(fd: i32, data: &[u8]) -> io::Result<usize> {
        let n = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(n as usize)
    }

    fn strip_pi(buf: &mut Vec<u8>, packet_info: bool) -> bool {
        if !packet_info {
            return !buf.is_empty();
        }
        if buf.len() <= 4 {
            return false;
        }
        buf.drain(..4);
        true
    }

    fn prepend_pi(pkt: &[u8]) -> Option<Vec<u8>> {
        let ver = pkt.first()? >> 4;
        let af: u32 = match ver {
            4 => libc::AF_INET as u32,
            6 => libc::AF_INET6 as u32,
            _ => return None,
        };
        let mut out = Vec::with_capacity(4 + pkt.len());
        out.extend_from_slice(&af.to_be_bytes());
        out.extend_from_slice(pkt);
        Some(out)
    }

    pub(super) async fn serve_tun(
        fd: OwnedFd,
        inbound: Arc<Inbound>,
        backend: Arc<Backend>,
        traffic: Arc<Traffic>,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Result<()> {
        // SAFETY: `fd` is an `OwnedFd` moved into `AsyncFd`, so it stays open and valid for the lifetime of `async_fd`.
        let async_fd =
            unsafe { AsyncFd::register_with_interest(fd, Interest::READABLE | Interest::WRITABLE) }
                .context("register TUN fd with tokio reactor")?;
        let raw_fd = async_fd.as_raw_fd();
        let mtu = usize::from(inbound.mtu);
        let max_frame = mtu + if inbound.packet_info { 4 } else { 0 } + 64;

        let local_ips: Vec<IpAddr> = if inbound.addresses.is_empty() {
            vec![
                IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
                IpAddr::V6(Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1)),
            ]
        } else {
            inbound.addresses.iter().map(IpNet::addr).collect()
        };
        let listener_addr = SocketAddr::new(
            local_ips
                .first()
                .copied()
                .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            0,
        );

        let epoch = std::time::Instant::now();
        let mut device = ChannelDevice::new(mtu);
        let mut iface = build_interface(
            &mut device,
            &local_ips,
            true,
            smol_instant(epoch, std::time::Instant::now()),
        );
        let mut sockets = SocketSet::new(Vec::new());
        let mut tcp_bridges: Vec<((SocketAddr, SocketAddr), TcpBridge)> = Vec::new();
        let mut active_tcp_tuples: HashMap<(SocketAddr, SocketAddr), smoltcp::iface::SocketHandle> =
            HashMap::new();
        let mut pending_streams: HashMap<(SocketAddr, SocketAddr), (WgTcpStream, Instant)> =
            HashMap::new();
        let wake = Arc::new(Notify::new());

        let mut udp_sessions: HashMap<SocketAddr, TunUdpSession> = HashMap::new();
        let (udp_reply_tx, mut udp_reply_rx) = mpsc::channel::<TunUdpReply>(512);
        let mut pending_tx: VecDeque<Vec<u8>> = VecDeque::with_capacity(128);
        let mut pool = PacketPool::new(max_frame);
        let mut next_maintenance = Instant::now() + Duration::from_secs(2);
        let counters = traffic.metrics.inbound_counters(&inbound.tag, "tun");

        let mut shutdown = crate::inbound_pipeline::ShutdownToken::new(shutdown);

        crate::inbound_pipeline::log_inbound_event(
            &inbound.tag,
            "tun",
            None,
            "tun",
            crate::log::Level::Info,
            &format!(
                "ready (name={}, mtu={}, fd_mode={})",
                inbound.name,
                inbound.mtu,
                inbound.tun_fd.is_some()
            ),
        );

        loop {
            // 1. Pump active TCP bridges (app <-> smoltcp) and reclaim closed sockets.
            let mut idx = 0;
            while idx < tcp_bridges.len() {
                if tcp_bridges[idx].1.pump(&mut sockets) {
                    let (tuple, removed) = tcp_bridges.swap_remove(idx);
                    sockets.remove(removed.handle);
                    active_tcp_tuples.remove(&tuple);
                    pending_streams.remove(&tuple);
                } else {
                    idx += 1;
                }
            }
            spawn_established(
                &mut pending_streams,
                &active_tcp_tuples,
                &mut sockets,
                listener_addr,
                &inbound,
                &backend,
                &traffic,
                &counters,
            );

            // 2. Poll smoltcp and move generated IP packets into pending_tx.
            iface.poll(
                smol_instant(epoch, std::time::Instant::now()),
                &mut device,
                &mut sockets,
            );
            while let Some(pkt) = device.pop_tx() {
                if pending_tx.len() < MAX_PENDING_TX {
                    if inbound.packet_info {
                        if let Some(framed) = prepend_pi(&pkt) {
                            pending_tx.push_back(framed);
                        }
                    } else {
                        pending_tx.push_back(pkt);
                    }
                }
            }

            // 3. Flush pending_tx to TUN fd non-blockingly.
            let mut tx_blocked = false;
            while let Some(front) = pending_tx.front() {
                match write_packet_nonblock(raw_fd, front) {
                    Ok(_) => {
                        if let Some(sent) = pending_tx.pop_front() {
                            pool.recycle(sent);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        tx_blocked = true;
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        if let Some(dropped) = pending_tx.pop_front() {
                            pool.recycle(dropped);
                        }
                    }
                }
            }

            // 4. Periodic idle UDP session cleanup.
            let now = Instant::now();
            if now >= next_maintenance {
                next_maintenance = now + Duration::from_secs(2);
                let idle_limit = inbound.udp_timeout;
                udp_sessions
                    .retain(|_, s| now.saturating_duration_since(s.last_active) < idle_limit);
            }

            let poll_wait = iface
                .poll_delay(smol_instant(epoch, std::time::Instant::now()), &sockets)
                .map(|d| Duration::from_micros(d.total_micros()))
                .unwrap_or(Duration::from_millis(250))
                .min(Duration::from_millis(250));
            let sleep_dur =
                poll_wait.min(next_maintenance.saturating_duration_since(Instant::now()));

            tokio::select! {
                biased;
                _ = shutdown.cancelled() => return Ok(()),
                Ok(mut guard) = async_fd.writable(), if tx_blocked => {
                    guard.clear_ready();
                }
                Some(reply) = udp_reply_rx.recv() => {
                    enqueue_udp_reply(reply, inbound.packet_info, &mut pending_tx);
                    while let Ok(reply) = udp_reply_rx.try_recv() {
                        enqueue_udp_reply(reply, inbound.packet_info, &mut pending_tx);
                    }
                }
                Ok(mut guard) = async_fd.readable() => {
                    let mut got_any = false;
                    for _ in 0..MAX_READ_BATCH {
                        let mut pkt = pool.take();
                        match read_packet_nonblock(raw_fd, &mut pkt, max_frame) {
                            Ok(0) => {
                                // An empty datagram (socketpair/SOCK_DGRAM fds) is not EOF;
                                // a real TUN device never returns 0. Ignore it.
                                pool.recycle(pkt);
                                continue;
                            }
                            Ok(_) => {
                                got_any = true;
                                if !strip_pi(&mut pkt, inbound.packet_info) {
                                    pool.recycle(pkt);
                                    continue;
                                }
                                handle_tun_packet(
                                    pkt,
                                    listener_addr,
                                    &inbound,
                                    &backend,
                                    &traffic,
                                    &counters,
                                    &mut device,
                                    &mut iface,
                                    &mut sockets,
                                    &mut tcp_bridges,
                                    &mut active_tcp_tuples,
                                    &mut pending_streams,
                                    &wake,
                                    &mut udp_sessions,
                                    &udp_reply_tx,
                                    &mut pool,
                                    epoch,
                                );
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                pool.recycle(pkt);
                                guard.clear_ready();
                                break;
                            }
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                                pool.recycle(pkt);
                                continue;
                            }
                            Err(e) => {
                                pool.recycle(pkt);
                                if matches!(e.raw_os_error(), Some(libc::EBADF | libc::ENODEV | libc::EIO)) {
                                    return Ok(());
                                }
                                guard.clear_ready();
                                break;
                            }
                        }
                    }
                    if got_any {
                        iface.poll(
                            smol_instant(epoch, std::time::Instant::now()),
                            &mut device,
                            &mut sockets,
                        );
                    }
                }
                _ = wake.notified() => {}
                _ = tokio::time::sleep(sleep_dur) => {}
            }
        }
    }

    /// Starts the upstream dial for every parked connection whose handshake completed,
    /// and aborts SYNs that never progressed past `Listen` (e.g. bad checksum).
    #[allow(clippy::too_many_arguments)]
    fn spawn_established(
        pending: &mut HashMap<(SocketAddr, SocketAddr), (WgTcpStream, Instant)>,
        tuples: &HashMap<(SocketAddr, SocketAddr), smoltcp::iface::SocketHandle>,
        sockets: &mut SocketSet<'static>,
        listener_addr: SocketAddr,
        inbound: &Arc<Inbound>,
        backend: &Arc<Backend>,
        traffic: &Arc<Traffic>,
        counters: &Arc<crate::metrics::InboundCounters>,
    ) {
        use smoltcp::socket::tcp::{Socket, State};
        if pending.is_empty() {
            return;
        }
        let keys: Vec<_> = pending.keys().copied().collect();
        for key in keys {
            let Some(handle) = tuples.get(&key).copied() else {
                pending.remove(&key);
                continue;
            };
            let sock = sockets.get_mut::<Socket>(handle);
            match sock.state() {
                State::Established | State::CloseWait => {
                    let Some((stream, _)) = pending.remove(&key) else {
                        continue;
                    };
                    let (src, dst) = key;
                    let (inbound, backend, traffic, counters) = (
                        inbound.clone(),
                        backend.clone(),
                        traffic.clone(),
                        counters.clone(),
                    );
                    tokio::spawn(async move {
                        let _active = traffic.metrics.track_connection(&counters);
                        if let Err(err) = serve_tun_tcp(
                            stream,
                            src,
                            dst,
                            listener_addr,
                            inbound.clone(),
                            backend,
                            traffic,
                        )
                        .await
                        {
                            crate::inbound_pipeline::log_inbound_event(
                                &inbound.tag,
                                "tun",
                                Some(src),
                                "tcp",
                                crate::log::Level::Debug,
                                &format!("dst={dst} closed: {err:#}"),
                            );
                        }
                    });
                }
                State::Listen => {
                    // The SYN was never accepted by smoltcp: free the slot.
                    if pending
                        .get(&key)
                        .is_some_and(|(_, since)| since.elapsed() > PENDING_SYN_TIMEOUT)
                    {
                        sock.abort();
                        pending.remove(&key);
                    }
                }
                _ => {}
            }
        }
    }

    /// IPv4 with MF set or a non-zero fragment offset, or an IPv6 Fragment header.
    pub(super) fn is_ip_fragment(pkt: &[u8]) -> bool {
        match pkt.first().map(|b| b >> 4) {
            Some(4) => pkt.len() >= 8 && (u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3fff) != 0,
            Some(6) => pkt.len() >= 7 && pkt[6] == 44,
            _ => false,
        }
    }

    fn enqueue_udp_reply(
        reply: TunUdpReply,
        packet_info: bool,
        pending_tx: &mut VecDeque<Vec<u8>>,
    ) {
        if pending_tx.len() >= MAX_PENDING_TX {
            return;
        }
        if let Some(ip_pkt) = build_udp_packet(reply.src, reply.dst, &reply.data) {
            if packet_info {
                if let Some(framed) = prepend_pi(&ip_pkt) {
                    pending_tx.push_back(framed);
                }
            } else {
                pending_tx.push_back(ip_pkt);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_tun_packet(
        pkt: Vec<u8>,
        listener_addr: SocketAddr,
        inbound: &Arc<Inbound>,
        backend: &Arc<Backend>,
        traffic: &Arc<Traffic>,
        counters: &Arc<crate::metrics::InboundCounters>,
        device: &mut ChannelDevice,
        iface: &mut smoltcp::iface::Interface,
        sockets: &mut SocketSet<'static>,
        tcp_bridges: &mut Vec<((SocketAddr, SocketAddr), TcpBridge)>,
        active_tcp_tuples: &mut HashMap<(SocketAddr, SocketAddr), smoltcp::iface::SocketHandle>,
        pending_streams: &mut HashMap<(SocketAddr, SocketAddr), (WgTcpStream, Instant)>,
        wake: &Arc<Notify>,
        udp_sessions: &mut HashMap<SocketAddr, TunUdpSession>,
        udp_reply_tx: &mpsc::Sender<TunUdpReply>,
        pool: &mut PacketPool,
        epoch: std::time::Instant,
    ) {
        // IP fragments carry no L4 header (except the first) and are not reassembled:
        // never let them be parsed as UDP/SYN.
        if is_ip_fragment(&pkt) {
            pool.recycle(pkt);
            return;
        }
        // 1. UDP datagram -> dispatch into xrust native UDP relay (supports FakeDNS & QUIC sniffing).
        if let Some((src, dst, payload)) = parse_udp_packet(&pkt) {
            pool.recycle(pkt);
            let now = Instant::now();
            if !udp_sessions.contains_key(&src) && udp_sessions.len() >= inbound.max_udp_sessions {
                // Evict the oldest idle session if table is full.
                if let Some(oldest_key) = udp_sessions
                    .iter()
                    .min_by_key(|(_, s)| s.last_active)
                    .map(|(k, _)| *k)
                {
                    udp_sessions.remove(&oldest_key);
                }
            }
            let session = udp_sessions.entry(src).or_insert_with(|| {
                let (pkt_tx, pkt_rx) = mpsc::channel::<Packet>(64);
                let (rep_tx, mut rep_rx) = mpsc::channel::<Packet>(64);
                let inbound = inbound.clone();
                let backend = backend.clone();
                let traffic = traffic.clone();
                let counters = counters.clone();
                let udp_reply_tx = udp_reply_tx.clone();
                let task = tokio::spawn(async move {
                    let _active = traffic.metrics.track_connection(&counters);
                    let flow = Flow {
                        inbound: &inbound.tag,
                        email: "",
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
                    let forward_replies = async move {
                        while let Some(pkt) = rep_rx.recv().await {
                            if let Host::Ip(reply_ip) = pkt.target.host {
                                let _ = udp_reply_tx
                                    .send(TunUdpReply {
                                        src: SocketAddr::new(reply_ip, pkt.target.port),
                                        dst: src,
                                        data: pkt.data,
                                    })
                                    .await;
                            }
                        }
                    };
                    tokio::select! {
                        _ = udp::relay_packets(pkt_rx, rep_tx, &ctx) => {}
                        _ = forward_replies => {}
                    }
                });
                TunUdpSession {
                    tx: pkt_tx,
                    last_active: now,
                    abort: task.abort_handle(),
                }
            });
            session.last_active = now;
            let _ = session.tx.try_send(Packet {
                target: Target {
                    host: Host::Ip(dst.ip()),
                    port: dst.port(),
                },
                data: payload,
            });
            return;
        }

        // 2. TCP SYN -> create listening smoltcp socket on `dst` and feed SYN immediately.
        if let Some((src, dst)) = parse_tcp_syn(&pkt) {
            if !active_tcp_tuples.contains_key(&(src, dst)) {
                if active_tcp_tuples.len() >= inbound.max_tcp_sessions {
                    pool.recycle(pkt);
                    return;
                }
                let mut tcp_sock = new_tcp_socket();
                if tcp_sock.listen(to_smol_endpoint(dst)).is_ok() {
                    let handle = sockets.add(tcp_sock);
                    active_tcp_tuples.insert((src, dst), handle);
                    let (stream, to_app, from_app) = WgTcpStream::pair(wake.clone());
                    tcp_bridges.push(((src, dst), TcpBridge::new(handle, to_app, from_app, None)));
                    // The upstream dial starts only once the 3-way handshake completed
                    // (see `spawn_established`), like Xray; until then the stream is parked
                    // here, which also keeps the bridge's channels alive.
                    pending_streams.insert((src, dst), (stream, Instant::now()));
                }
            }
            device.push_rx(pkt);
            // Poll immediately so a SYN transitions the new listening socket to SynReceived
            // before any concurrent SYN to the same dst arrives.
            iface.poll(
                smol_instant(epoch, std::time::Instant::now()),
                device,
                sockets,
            );
            return;
        }

        // 3. Any other IP packet (TCP data/ACK/FIN/RST, ICMP, etc.) -> feed into smoltcp.
        device.push_rx(pkt);
    }

    async fn serve_tun_tcp(
        mut stream: WgTcpStream,
        src: SocketAddr,
        dst: SocketAddr,
        listener: SocketAddr,
        inbound: Arc<Inbound>,
        backend: Arc<Backend>,
        traffic: Arc<Traffic>,
    ) -> Result<()> {
        let target = Target {
            host: Host::Ip(dst.ip()),
            port: dst.port(),
        };
        let (prefix, detected) = inbound
            .sniffing
            .tcp(&mut stream)
            .await
            .context("TUN TCP sniff read failed")?;
        let flow = Flow {
            inbound: &inbound.tag,
            email: "",
            id: Uuid::nil(),
            route: 0,
            peer: canonical_address(src),
            listener,
        };
        let (mut remote, outbound_tag) = timeout(
            CONNECT_TIMEOUT,
            backend.open_tcp(flow, &target, &inbound.sniffing, &detected),
        )
        .await
        .context("TUN upstream dial timed out")??;

        let meter = Meter::new(traffic, &inbound.tag, outbound_tag.as_deref(), "", src.ip());
        let idle = meter.policy().conn_idle_timeout();
        if !prefix.is_empty() {
            meter.add(prefix.len(), true);
            remote
                .write_all(&prefix)
                .await
                .context("write sniffed prefix to TUN upstream")?;
        }
        let progress = crate::half_close::Progress::default();
        let (read, mut write) = tokio::io::split(Metered::new(&mut stream, meter));
        let (source, mut destination) = tokio::io::split(&mut remote);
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
        let _: io::Result<()> = crate::half_close::until_idle(relay, progress, idle).await;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    mod linux {
        use super::*;
        use std::ffi::CString;
        use std::mem;
        use std::os::fd::FromRawFd;

        const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
        const IFF_TUN: libc::c_short = 0x0001;
        const IFF_NO_PI: libc::c_short = 0x1000;

        #[repr(C)]
        struct IfReqFlags {
            ifr_name: [libc::c_char; libc::IFNAMSIZ],
            ifr_flags: libc::c_short,
            _pad: [u8; 22],
        }

        #[repr(C)]
        struct IfReqMtu {
            ifr_name: [libc::c_char; libc::IFNAMSIZ],
            ifr_mtu: libc::c_int,
            _pad: [u8; 20],
        }

        #[repr(C)]
        struct IfReqAddr {
            ifr_name: [libc::c_char; libc::IFNAMSIZ],
            ifr_addr: libc::sockaddr_in,
            _pad: [u8; 8],
        }

        #[repr(C)]
        struct In6IfReq {
            ifr6_addr: libc::in6_addr,
            ifr6_prefixlen: u32,
            ifr6_ifindex: libc::c_int,
        }

        fn make_ifname(name: &str) -> [libc::c_char; libc::IFNAMSIZ] {
            let mut arr = [0 as libc::c_char; libc::IFNAMSIZ];
            for (dst, &b) in arr.iter_mut().zip(name.as_bytes().iter()) {
                *dst = b as libc::c_char;
            }
            arr
        }

        pub(super) fn create_tun(inbound: &Inbound) -> Result<OwnedFd> {
            let path = CString::new("/dev/net/tun").unwrap();
            let raw_fd = unsafe {
                libc::open(
                    path.as_ptr(),
                    libc::O_RDWR | libc::O_CLOEXEC | libc::O_NONBLOCK,
                )
            };
            if raw_fd < 0 {
                return Err(io::Error::last_os_error()).context("open /dev/net/tun");
            }
            let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

            let mut ifr = IfReqFlags {
                ifr_name: make_ifname(&inbound.name),
                ifr_flags: IFF_TUN | IFF_NO_PI,
                _pad: [0; 22],
            };
            let rc = unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF as _, &mut ifr) };
            if rc < 0 {
                return Err(io::Error::last_os_error())
                    .with_context(|| format!("TUNSETIFF for {:?}", inbound.name));
            }

            // Read back the actual kernel-assigned interface name.
            let actual_name = {
                let bytes: Vec<u8> = ifr
                    .ifr_name
                    .iter()
                    .take_while(|&&c| c != 0)
                    .map(|&c| c as u8)
                    .collect();
                String::from_utf8_lossy(&bytes).into_owned()
            };

            configure_interface(&actual_name, inbound.mtu, &inbound.addresses)?;
            Ok(fd)
        }

        fn configure_interface(name: &str, mtu: u16, addresses: &[IpNet]) -> Result<()> {
            let sock_fd =
                unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
            if sock_fd < 0 {
                return Err(io::Error::last_os_error()).context("create AF_INET ioctl socket");
            }
            let sock = unsafe { OwnedFd::from_raw_fd(sock_fd) };
            let ifname = make_ifname(name);

            // 1. Set MTU.
            let mut mtu_req = IfReqMtu {
                ifr_name: ifname,
                ifr_mtu: libc::c_int::from(mtu),
                _pad: [0; 20],
            };
            if unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFMTU as _, &mut mtu_req) } < 0 {
                return Err(io::Error::last_os_error())
                    .with_context(|| format!("SIOCSIFMTU({mtu}) on {name}"));
            }

            // 2. Assign IPv4 / IPv6 addresses.
            for net in addresses {
                match net {
                    IpNet::V4(v4) => {
                        let mut addr_req = IfReqAddr {
                            ifr_name: ifname,
                            ifr_addr: sockaddr_v4(v4.addr()),
                            _pad: [0; 8],
                        };
                        if unsafe {
                            libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFADDR as _, &mut addr_req)
                        } < 0
                        {
                            return Err(io::Error::last_os_error())
                                .with_context(|| format!("SIOCSIFADDR({v4}) on {name}"));
                        }
                        let mut mask_req = IfReqAddr {
                            ifr_name: ifname,
                            ifr_addr: sockaddr_v4(v4.netmask()),
                            _pad: [0; 8],
                        };
                        if unsafe {
                            libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFNETMASK as _, &mut mask_req)
                        } < 0
                        {
                            return Err(io::Error::last_os_error())
                                .with_context(|| format!("SIOCSIFNETMASK({v4}) on {name}"));
                        }
                    }
                    IpNet::V6(v6) => {
                        let c_name = CString::new(name)?;
                        let ifindex = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
                        ensure!(ifindex != 0, "if_nametoindex failed for {name}");
                        let sock6_fd = unsafe {
                            libc::socket(libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0)
                        };
                        if sock6_fd < 0 {
                            return Err(io::Error::last_os_error())
                                .context("create AF_INET6 ioctl socket");
                        }
                        let sock6 = unsafe { OwnedFd::from_raw_fd(sock6_fd) };
                        let req6 = In6IfReq {
                            ifr6_addr: libc::in6_addr {
                                s6_addr: v6.addr().octets(),
                            },
                            ifr6_prefixlen: u32::from(v6.prefix_len()),
                            ifr6_ifindex: ifindex as libc::c_int,
                        };
                        if unsafe { libc::ioctl(sock6.as_raw_fd(), libc::SIOCSIFADDR as _, &req6) }
                            < 0
                        {
                            let err = io::Error::last_os_error();
                            if err.raw_os_error() != Some(libc::EEXIST) {
                                return Err(err)
                                    .with_context(|| format!("SIOCSIFADDR({v6}) on {name}"));
                            }
                        }
                    }
                }
            }

            // 3. Bring interface UP.
            let mut flags_req = IfReqFlags {
                ifr_name: ifname,
                ifr_flags: 0,
                _pad: [0; 22],
            };
            if unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCGIFFLAGS as _, &mut flags_req) } < 0
            {
                return Err(io::Error::last_os_error())
                    .with_context(|| format!("SIOCGIFFLAGS on {name}"));
            }
            flags_req.ifr_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
            if unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFFLAGS as _, &mut flags_req) } < 0
            {
                return Err(io::Error::last_os_error())
                    .with_context(|| format!("SIOCSIFFLAGS(UP) on {name}"));
            }
            Ok(())
        }

        fn sockaddr_v4(ip: Ipv4Addr) -> libc::sockaddr_in {
            let mut sa: libc::sockaddr_in = unsafe { mem::zeroed() };
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(ip.octets()),
            };
            sa
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    fn make_socketpair() -> (OwnedFd, OwnedFd) {
        let mut fds = [0i32; 2];
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
                fds.as_mut_ptr(),
            )
        };
        assert_eq!(rc, 0, "socketpair failed");
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    #[test]
    fn tun_config_parsing_defaults_and_validation() {
        let parsed = Inbound::parse(serde_json::json!({
            "tag": "tun-in",
            "protocol": "tun",
            "settings": {
                "name": "xrust9",
                "mtu": 1420,
                "tunFd": 42,
                "address": ["198.18.0.1/30", "fdfe:dcba:9876::1/126"],
                "udpTimeout": 60,
                "maxTcpSessions": 512,
                "maxUdpSessions": 256
            },
            "sniffing": {
                "enabled": true,
                "destOverride": ["http", "tls", "quic", "fakedns"]
            }
        }))
        .unwrap();
        assert_eq!(parsed.tag, "tun-in");
        assert_eq!(parsed.name, "xrust9");
        assert_eq!(parsed.mtu, 1420);
        assert_eq!(parsed.tun_fd, Some(42));
        assert_eq!(parsed.addresses.len(), 2);
        assert_eq!(parsed.udp_timeout, Duration::from_secs(60));
        assert_eq!(parsed.max_tcp_sessions, 512);
        assert_eq!(parsed.max_udp_sessions, 256);
        assert!(parsed.sniffing.enabled);
        assert!(parsed.sniffing.wants_fakedns());

        // Rejects too-small MTU.
        assert!(
            Inbound::parse(serde_json::json!({
                "tag": "bad-mtu",
                "protocol": "tun",
                "settings": { "mtu": 100 }
            }))
            .is_err()
        );
    }

    #[tokio::test]
    async fn tun_fd_ipv4_and_ipv6_tcp_and_udp_roundtrip() -> Result<()> {
        // 1. Start local IPv4 and IPv6 TCP & UDP echo servers.
        let tcp4 = TcpListener::bind("127.0.0.1:0").await?;
        let tcp4_addr = tcp4.local_addr()?;
        let tcp4_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp4.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let udp4 = UdpSocket::bind("127.0.0.1:0").await?;
        let udp4_addr = udp4.local_addr()?;
        let udp4_task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((n, from)) = udp4.recv_from(&mut buf).await {
                let _ = udp4.send_to(&buf[..n], from).await;
            }
        });

        // 2. Build a minimal config with freedom outbound and a mock tunFd.
        let (peer_fd, tun_fd) = make_socketpair();
        let tun_raw = tun_fd.as_raw_fd();
        std::mem::forget(tun_fd); // Ownership transferred to tun::Inbound.

        let cfg = crate::config::load_json(
            &serde_json::json!({
                "dns": {
                    "hosts": {
                        "example.test": "127.0.0.1"
                    },
                    "servers": ["localhost"]
                },
                "inbounds": [{
                    "tag": "tun-test",
                    "protocol": "tun",
                    "settings": {
                        "mtu": 1500,
                        "tunFd": tun_raw,
                        "address": ["198.18.0.1/30", "fdfe:dcba:9876::1/126"]
                    },
                    "sniffing": {
                        "enabled": true,
                        "destOverride": ["http", "tls", "quic", "fakedns"]
                    }
                }],
                "outbounds": [{
                    "tag": "direct",
                    "protocol": "freedom",
                    "settings": {
                        "domainStrategy": "UseIPv4"
                    }
                }]
            })
            .to_string(),
        )
        .await?;

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let tun_inbound = cfg.tun.into_iter().next().unwrap();
        let tun_handle =
            tun_inbound.start_handle(cfg.backend.clone(), cfg.state.stats.clone(), shutdown_rx)?;

        // 3. Test IPv4 UDP roundtrip over peer_fd.
        let client_v4: SocketAddr = "198.18.0.2:41234".parse()?;
        let udp_pkt = build_udp_packet(client_v4, udp4_addr, b"hello-tun-udp4").unwrap();
        let n = unsafe { libc::write(peer_fd.as_raw_fd(), udp_pkt.as_ptr().cast(), udp_pkt.len()) };
        assert_eq!(n as usize, udp_pkt.len());

        let async_peer = unsafe { tokio::io::unix::AsyncFd::register(peer_fd) }?;
        let reply = timeout(Duration::from_secs(3), async {
            let mut buf = vec![0u8; 2048];
            loop {
                let mut guard = async_peer.readable().await?;
                let rc = unsafe {
                    libc::read(async_peer.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len())
                };
                if rc > 0 {
                    buf.truncate(rc as usize);
                    return Ok::<Vec<u8>, std::io::Error>(buf);
                }
                guard.clear_ready();
            }
        })
        .await??;
        let (r_src, r_dst, r_payload) = parse_udp_packet(&reply).expect("valid UDP reply");
        assert_eq!(r_src, udp4_addr);
        assert_eq!(r_dst, client_v4);
        assert_eq!(r_payload, b"hello-tun-udp4");

        // 4. Test IPv4 TCP roundtrip using a client-side smoltcp stack over async_peer.
        let epoch = std::time::Instant::now();
        let mut dev = ChannelDevice::new(1500);
        let mut iface = build_interface(
            &mut dev,
            &[IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2))],
            false,
            smol_instant(epoch, std::time::Instant::now()),
        );
        let mut sockets = SocketSet::new(Vec::new());
        let mut sock = new_tcp_socket();
        sock.connect(
            iface.context(),
            to_smol_endpoint(tcp4_addr),
            to_smol_endpoint("198.18.0.2:42345".parse()?),
        )
        .unwrap();
        let handle = sockets.add(sock);

        let payload = b"GET /tun-check HTTP/1.1\r\nHost: example.test\r\n\r\n";
        let mut sent = false;
        let mut received = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        while received.len() < payload.len() && Instant::now() < deadline {
            iface.poll(
                smol_instant(epoch, std::time::Instant::now()),
                &mut dev,
                &mut sockets,
            );
            while let Some(pkt) = dev.pop_tx() {
                let _ =
                    unsafe { libc::write(async_peer.as_raw_fd(), pkt.as_ptr().cast(), pkt.len()) };
            }
            {
                let s = sockets.get_mut::<smoltcp::socket::tcp::Socket>(handle);
                if !sent && s.may_send() {
                    s.send_slice(payload).unwrap();
                    sent = true;
                }
                if s.can_recv() {
                    let _ = s.recv(|data| {
                        received.extend_from_slice(data);
                        (data.len(), ())
                    });
                }
            }
            // Read any reply packets from TUN.
            let mut buf = vec![0u8; 2048];
            let rc =
                unsafe { libc::read(async_peer.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if rc > 0 {
                buf.truncate(rc as usize);
                dev.push_rx(buf);
            } else {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
        assert_eq!(received.as_slice(), payload);

        let _ = shutdown_tx.send(true);
        let _ = timeout(Duration::from_secs(2), tun_handle).await;
        tcp4_task.abort();
        udp4_task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn tun_fd_fakedns_reverse_lookup_routes_to_real_target() -> Result<()> {
        // Start a local TCP echo server.
        let tcp = TcpListener::bind("127.0.0.1:0").await?;
        let tcp_port = tcp.local_addr()?.port();
        let tcp_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let (peer_fd, tun_fd) = make_socketpair();
        let tun_raw = tun_fd.as_raw_fd();
        std::mem::forget(tun_fd);

        // Configure FakeDNS + static host mapping `fake-echo.test -> 127.0.0.1`
        // so that connecting to the allocated FakeDNS IP resolves back to
        // `fake-echo.test` and dials `127.0.0.1:{tcp_port}`!
        let cfg = crate::config::load_json(
            &serde_json::json!({
                "fakedns": [{
                    "ipPool": "198.18.0.0/16",
                    "poolSize": 256
                }],
                "dns": {
                    "hosts": {
                        "fake-echo.test": "127.0.0.1"
                    },
                    "servers": ["localhost"]
                },
                "inbounds": [{
                    "tag": "tun-fakedns",
                    "protocol": "tun",
                    "settings": {
                        "mtu": 1500,
                        "tunFd": tun_raw
                    },
                    "sniffing": {
                        "enabled": true,
                        "destOverride": ["fakedns"]
                    }
                }],
                "outbounds": [{
                    "tag": "direct",
                    "protocol": "freedom",
                    "settings": {
                        "domainStrategy": "UseIPv4"
                    }
                }]
            })
            .to_string(),
        )
        .await?;

        let fake_ip = match cfg.backend.as_ref() {
            Backend::Native(router) => router.fakedns().expect("fakedns pool configured").resolve(
                "fake-echo.test",
                true,
                false,
            )[0],
            Backend::Go(_) => unreachable!(),
        };

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let tun_inbound = cfg.tun.into_iter().next().unwrap();
        let tun_handle =
            tun_inbound.start_handle(cfg.backend.clone(), cfg.state.stats.clone(), shutdown_rx)?;

        let async_peer = unsafe { tokio::io::unix::AsyncFd::register(peer_fd) }?;
        let epoch = std::time::Instant::now();
        let mut dev = ChannelDevice::new(1500);
        let mut iface = build_interface(
            &mut dev,
            &[IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))],
            false,
            smol_instant(epoch, std::time::Instant::now()),
        );
        let mut sockets = SocketSet::new(Vec::new());
        let mut sock = new_tcp_socket();
        sock.connect(
            iface.context(),
            to_smol_endpoint(SocketAddr::new(fake_ip, tcp_port)),
            to_smol_endpoint("10.0.0.2:44444".parse()?),
        )
        .unwrap();
        let handle = sockets.add(sock);

        let payload = b"hello-via-fakedns-tun";
        let mut sent = false;
        let mut received = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        while received.len() < payload.len() && Instant::now() < deadline {
            iface.poll(
                smol_instant(epoch, std::time::Instant::now()),
                &mut dev,
                &mut sockets,
            );
            while let Some(pkt) = dev.pop_tx() {
                let _ =
                    unsafe { libc::write(async_peer.as_raw_fd(), pkt.as_ptr().cast(), pkt.len()) };
            }
            {
                let s = sockets.get_mut::<smoltcp::socket::tcp::Socket>(handle);
                if !sent && s.may_send() {
                    s.send_slice(payload).unwrap();
                    sent = true;
                }
                if s.can_recv() {
                    let _ = s.recv(|data| {
                        received.extend_from_slice(data);
                        (data.len(), ())
                    });
                }
            }
            let mut buf = vec![0u8; 2048];
            let rc =
                unsafe { libc::read(async_peer.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if rc > 0 {
                buf.truncate(rc as usize);
                dev.push_rx(buf);
            } else {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
        assert_eq!(received.as_slice(), payload);

        let _ = shutdown_tx.send(true);
        let _ = timeout(Duration::from_secs(2), tun_handle).await;
        tcp_task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn tun_fd_ipv6_tcp_and_udp_roundtrip() -> Result<()> {
        let Ok(tcp6) = TcpListener::bind("[::1]:0").await else {
            // Skip cleanly if host/container disables IPv6 loopback.
            return Ok(());
        };
        let tcp6_addr = tcp6.local_addr()?;
        let tcp6_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp6.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let udp6 = UdpSocket::bind("[::1]:0").await?;
        let udp6_addr = udp6.local_addr()?;
        let udp6_task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((n, from)) = udp6.recv_from(&mut buf).await {
                let _ = udp6.send_to(&buf[..n], from).await;
            }
        });

        let (peer_fd, tun_fd) = make_socketpair();
        let tun_raw = tun_fd.as_raw_fd();
        std::mem::forget(tun_fd);

        let cfg = crate::config::load_json(
            &serde_json::json!({
                "inbounds": [{
                    "tag": "tun-v6",
                    "protocol": "tun",
                    "settings": {
                        "mtu": 1420,
                        "tunFd": tun_raw,
                        "address": ["fdfe:dcba:9876::1/126"]
                    }
                }],
                "outbounds": [{
                    "tag": "direct",
                    "protocol": "freedom"
                }]
            })
            .to_string(),
        )
        .await?;

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let tun_inbound = cfg.tun.into_iter().next().unwrap();
        let tun_handle =
            tun_inbound.start_handle(cfg.backend.clone(), cfg.state.stats.clone(), shutdown_rx)?;

        // IPv6 UDP roundtrip
        let client_v6: SocketAddr = "[fdfe:dcba:9876::2]:51234".parse()?;
        let udp_pkt = build_udp_packet(client_v6, udp6_addr, b"hello-tun-udp6").unwrap();
        let n = unsafe { libc::write(peer_fd.as_raw_fd(), udp_pkt.as_ptr().cast(), udp_pkt.len()) };
        assert_eq!(n as usize, udp_pkt.len());

        let async_peer = unsafe { tokio::io::unix::AsyncFd::register(peer_fd) }?;
        let reply = timeout(Duration::from_secs(3), async {
            let mut buf = vec![0u8; 2048];
            loop {
                let mut guard = async_peer.readable().await?;
                let rc = unsafe {
                    libc::read(async_peer.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len())
                };
                if rc > 0 {
                    buf.truncate(rc as usize);
                    return Ok::<Vec<u8>, std::io::Error>(buf);
                }
                guard.clear_ready();
            }
        })
        .await??;
        let (r_src, r_dst, r_payload) = parse_udp_packet(&reply).expect("valid IPv6 UDP reply");
        assert_eq!(r_src, udp6_addr);
        assert_eq!(r_dst, client_v6);
        assert_eq!(r_payload, b"hello-tun-udp6");

        // IPv6 TCP roundtrip
        let epoch = std::time::Instant::now();
        let mut dev = ChannelDevice::new(1420);
        let mut iface = build_interface(
            &mut dev,
            &[IpAddr::V6("fdfe:dcba:9876::2".parse()?)],
            false,
            smol_instant(epoch, std::time::Instant::now()),
        );
        let mut sockets = SocketSet::new(Vec::new());
        let mut sock = new_tcp_socket();
        sock.connect(
            iface.context(),
            to_smol_endpoint(tcp6_addr),
            to_smol_endpoint("[fdfe:dcba:9876::2]:52345".parse()?),
        )
        .unwrap();
        let handle = sockets.add(sock);

        let payload = b"hello-tun-tcp6-payload";
        let mut sent = false;
        let mut received = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        while received.len() < payload.len() && Instant::now() < deadline {
            iface.poll(
                smol_instant(epoch, std::time::Instant::now()),
                &mut dev,
                &mut sockets,
            );
            while let Some(pkt) = dev.pop_tx() {
                let _ =
                    unsafe { libc::write(async_peer.as_raw_fd(), pkt.as_ptr().cast(), pkt.len()) };
            }
            {
                let s = sockets.get_mut::<smoltcp::socket::tcp::Socket>(handle);
                if !sent && s.may_send() {
                    s.send_slice(payload).unwrap();
                    sent = true;
                }
                if s.can_recv() {
                    let _ = s.recv(|data| {
                        received.extend_from_slice(data);
                        (data.len(), ())
                    });
                }
            }
            let mut buf = vec![0u8; 2048];
            let rc =
                unsafe { libc::read(async_peer.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if rc > 0 {
                buf.truncate(rc as usize);
                dev.push_rx(buf);
            } else {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
        assert_eq!(received.as_slice(), payload);

        let _ = shutdown_tx.send(true);
        let _ = timeout(Duration::from_secs(2), tun_handle).await;
        tcp6_task.abort();
        udp6_task.abort();
        Ok(())
    }

    #[test]
    fn tun_parse_accepts_and_ignores_auto_route() {
        assert!(
            Inbound::parse(serde_json::json!({
                "tag": "tun-in",
                "protocol": "tun",
                "settings": { "autoRoute": true }
            }))
            .is_ok()
        );
    }

    #[test]
    fn tun_parse_gateway_alias_and_rejected_settings() {
        let p = Inbound::parse(serde_json::json!({
            "tag": "t", "settings": {"gateway": ["198.18.0.1/16"], "dns": ["1.1.1.1"]}
        }))
        .unwrap();
        assert_eq!(p.addresses.len(), 1);
        // Xray refuses to start rather than leave system DNS bypassing the TUN.
        assert!(
            Inbound::parse(serde_json::json!({
                "tag": "t", "settings": {"autoSystemDnsToGateway": true}
            }))
            .is_err()
        );
        // packetInfo only makes sense for an externally supplied fd.
        assert!(
            Inbound::parse(serde_json::json!({"tag": "t", "settings": {"packetInfo": true}}))
                .is_err()
        );
        assert!(
            Inbound::parse(serde_json::json!({
                "tag": "t", "settings": {"packetInfo": true, "tunFd": 5}
            }))
            .is_ok()
        );
        // Several IPv4 addresses cannot be applied by SIOCSIFADDR.
        assert!(
            Inbound::parse(serde_json::json!({
                "tag": "t", "settings": {"address": ["10.0.0.1/24", "10.0.1.1/24"]}
            }))
            .is_err()
        );
    }

    #[test]
    fn tun_bind_key_changes_with_restart_relevant_settings() {
        let key = |settings: serde_json::Value| {
            Inbound::parse(serde_json::json!({"tag": "t", "settings": settings}))
                .unwrap()
                .bind_key()
        };
        let base = key(serde_json::json!({"address": ["198.18.0.1/16"]}));
        assert_eq!(base, key(serde_json::json!({"address": ["198.18.0.1/16"]})));
        assert_ne!(base, key(serde_json::json!({"address": ["198.18.0.2/16"]})));
        assert_ne!(
            base,
            key(serde_json::json!({"address": ["198.18.0.1/16"], "maxTcpSessions": 7}))
        );
        assert_ne!(
            base,
            key(serde_json::json!({"address": ["198.18.0.1/16"], "udpTimeout": 9}))
        );
        assert_ne!(
            base,
            key(serde_json::json!({"address": ["198.18.0.1/16"], "maxUdpSessions": 7}))
        );
    }

    #[test]
    fn ip_fragments_are_detected() {
        let mut v4 = vec![0u8; 28];
        v4[0] = 0x45;
        assert!(!unix::is_ip_fragment(&v4));
        v4[6] = 0x20; // MF
        assert!(unix::is_ip_fragment(&v4));
        v4[6] = 0x40; // DF only
        assert!(!unix::is_ip_fragment(&v4));
        v4[6] = 0x00;
        v4[7] = 0x08; // offset != 0
        assert!(unix::is_ip_fragment(&v4));
        let mut v6 = vec![0u8; 48];
        v6[0] = 0x60;
        v6[6] = 17;
        assert!(!unix::is_ip_fragment(&v6));
        v6[6] = 44;
        assert!(unix::is_ip_fragment(&v6));
    }
}
