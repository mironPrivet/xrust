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
use ipnet::IpNet;
use serde::Deserialize;
use smoltcp::iface::SocketSet;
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
    COOKIE_REPLY_LEN, HANDSHAKE_INIT_LEN, HANDSHAKE_RESP_LEN, HandshakeReplay, MSG_COOKIE_REPLY,
    MSG_HANDSHAKE_INIT, MSG_HANDSHAKE_RESP, MSG_TRANSPORT_DATA, PeerCrypto,
    parse_handshake_initiation, public_from_private,
};
use self::stack::{
    ChannelDevice, TcpBridge, WgTcpStream, build_interface, build_udp_packet, new_tcp_socket,
    packet_dst_ip, packet_src_ip, parse_tcp_syn, parse_udp_packet, smol_instant, to_smol_endpoint,
};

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
            IpNet::V4(v4) => put(&mut self.v4, v4.trunc(), |n| n.prefix_len(), peer_idx),
            IpNet::V6(v6) => put(&mut self.v6, v6.trunc(), |n| n.prefix_len(), peer_idx),
        }
    }

    /// Longest-prefix match for `ip`.
    pub fn lookup(&self, ip: IpAddr) -> Option<usize> {
        match ip {
            IpAddr::V4(v4) => self
                .v4
                .iter()
                .find(|(net, _)| net.contains(&v4))
                .map(|(_, idx)| *idx),
            IpAddr::V6(v6) => self
                .v6
                .iter()
                .find(|(net, _)| net.contains(&v6))
                .map(|(_, idx)| *idx),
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
struct RawSettings {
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
    tx_queue: VecDeque<Vec<u8>>,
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
    let mut device = ChannelDevice::new(config.mtu);
    let mut iface = build_interface(
        &mut device,
        &config.addresses,
        false,
        smol_instant(epoch, Instant::now()),
    );
    let mut sockets = SocketSet::new(vec![]);
    let mut tcp_bridges: Vec<TcpBridge> = Vec::new();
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

    let mut recv_buf = vec![0u8; 65_536];
    let mut next_keepalive_check = Instant::now() + Duration::from_secs(1);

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
        let now = Instant::now();
        let smol_now = smol_instant(epoch, now);

        // 1. Poll smoltcp and pump TCP bridges until quiescent.
        for _ in 0..8 {
            iface.poll(smol_now, &mut device, &mut sockets);
            let mut i = 0;
            while i < tcp_bridges.len() {
                if tcp_bridges[i].pump(&mut sockets) {
                    let b = tcp_bridges.swap_remove(i);
                    sockets.remove(b.handle);
                } else {
                    i += 1;
                }
            }
            if !iface
                .poll(smol_now, &mut device, &mut sockets)
                .eq(&smoltcp::iface::PollResult::SocketStateChanged)
                && device.rx_queue.is_empty()
            {
                break;
            }
        }

        // 2. Drain outbound IP packets from smoltcp -> encrypt via WireGuard -> UDP send.
        while let Some(ip_pkt) = device.pop_tx() {
            if let Some(dst_ip) = packet_dst_ip(&ip_pkt) {
                if let Some(peer_idx) = allowed.lookup(dst_ip) {
                    send_or_queue_to_peer(
                        &mut peers[peer_idx],
                        peer_idx,
                        ip_pkt,
                        &mut index_to_peer,
                        &socket,
                    )
                    .await;
                }
            }
        }

        // 3. Periodic keepalive & rekey check.
        let now = Instant::now();
        if now >= next_keepalive_check {
            next_keepalive_check = now + Duration::from_secs(1);
            // Drop handles of dead flows whose CloseUdp command was lost (full channel).
            udp_ports.retain(|_, tx| !tx.is_closed());
            for (peer_idx, peer) in peers.iter_mut().enumerate() {
                peer.crypto.expire_sessions(now);
                // Give up after REKEY_ATTEMPT_TIME: stale queued packets are discarded
                // and a fresh attempt starts with the next outgoing packet.
                if peer.crypto.attempt_expired(now) {
                    peer.tx_queue.clear();
                }
                if !peer.tx_queue.is_empty() && peer.crypto.needs_handshake(now) {
                    if let Ok((init_pkt, idx)) = peer.crypto.initiate_handshake() {
                        index_to_peer.insert(idx, peer_idx);
                        let _ = socket.send_to(&init_pkt, peer.endpoint).await;
                    }
                } else if peer.crypto.rekey_wanted(now) && peer.crypto.needs_handshake(now) {
                    if let Ok((init_pkt, idx)) = peer.crypto.initiate_handshake() {
                        index_to_peer.insert(idx, peer_idx);
                        let _ = socket.send_to(&init_pkt, peer.endpoint).await;
                    }
                } else if let Some(ka) = peer.crypto.maybe_keepalive(now) {
                    let _ = socket.send_to(&ka, peer.endpoint).await;
                }
            }
            prune_indexes(&mut index_to_peer, |p, i| peers[p].crypto.owns_index(i));
        }

        // 4. Compute next wakeup deadline.
        let poll_wait = iface
            .poll_delay(smol_instant(epoch, Instant::now()), &sockets)
            .map(|d| Duration::from_micros(d.total_micros()))
            .unwrap_or(Duration::from_millis(250))
            .min(Duration::from_millis(250));
        let sleep_dur =
            poll_wait.min(next_keepalive_check.saturating_duration_since(Instant::now()));

        tokio::select! {
            biased;
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else {
                    return Ok(());
                };
                handle_outbound_cmd(
                    cmd,
                    &config,
                    &mut iface,
                    &mut sockets,
                    &mut tcp_bridges,
                    &mut udp_ports,
                    &mut next_ephemeral,
                    &alloc_port,
                    &wake,
                    &allowed,
                    &mut peers,
                    &mut index_to_peer,
                    bind_addr,
                    &mut socket,
                    &local_addr_slot,
                    &rebind_count,
                ).await;
                // Drain any other queued commands without waiting.
                while let Ok(cmd) = cmd_rx.try_recv() {
                    handle_outbound_cmd(
                        cmd,
                        &config,
                        &mut iface,
                        &mut sockets,
                        &mut tcp_bridges,
                        &mut udp_ports,
                        &mut next_ephemeral,
                        &alloc_port,
                        &wake,
                        &allowed,
                        &mut peers,
                        &mut index_to_peer,
                        bind_addr,
                        &mut socket,
                        &local_addr_slot,
                        &rebind_count,
                    ).await;
                }
            }
            res = socket.recv_from(&mut recv_buf) => {
                if let Ok((n, from)) = res {
                    handle_outbound_wire_packet(
                        &recv_buf[..n],
                        from,
                        &mut peers,
                        &mut index_to_peer,
                        &allowed,
                        &mut device,
                        &mut udp_ports,
                        &socket,
                    ).await;
                    // Drain any additional immediately readable UDP packets.
                    for _ in 0..64 {
                        match socket.try_recv_from(&mut recv_buf) {
                            Ok((n, from)) => {
                                handle_outbound_wire_packet(
                                    &recv_buf[..n],
                                    from,
                                    &mut peers,
                                    &mut index_to_peer,
                                    &allowed,
                                    &mut device,
                                    &mut udp_ports,
                                    &socket,
                                ).await;
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
            _ = wake.notified() => {}
            _ = tokio::time::sleep(sleep_dur) => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_outbound_cmd(
    cmd: OutboundCmd,
    config: &DeviceConfig,
    iface: &mut smoltcp::iface::Interface,
    sockets: &mut SocketSet<'static>,
    tcp_bridges: &mut Vec<TcpBridge>,
    udp_ports: &mut HashMap<u16, mpsc::Sender<(SocketAddr, Vec<u8>)>>,
    next_ephemeral: &mut u16,
    alloc_port: &impl Fn(&mut u16, &HashMap<u16, mpsc::Sender<(SocketAddr, Vec<u8>)>>) -> Option<u16>,
    wake: &Arc<Notify>,
    allowed: &AllowedIpsTable,
    peers: &mut [OutboundPeer],
    index_to_peer: &mut HashMap<u32, usize>,
    bind_addr: SocketAddr,
    socket: &mut UdpSocket,
    local_addr_slot: &Arc<std::sync::Mutex<Option<SocketAddr>>>,
    rebind_count: &Arc<std::sync::atomic::AtomicU64>,
) {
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
                return;
            };
            let Some(local_port) = alloc_port(next_ephemeral, udp_ports) else {
                let _ = reply.send(Err(anyhow::anyhow!(
                    "WireGuard outbound has no free local port"
                )));
                return;
            };
            let mut tcp_sock = new_tcp_socket();
            let cx = iface.context();
            if let Err(err) = tcp_sock.connect(
                cx,
                to_smol_endpoint(dst),
                to_smol_endpoint(SocketAddr::new(local_ip, local_port)),
            ) {
                let _ = reply.send(Err(anyhow::anyhow!("smoltcp connect failed: {err:?}")));
                return;
            }
            let handle = sockets.add(tcp_sock);
            let (stream, to_app, from_app) = WgTcpStream::pair(wake.clone());
            let (conn_tx, conn_rx) = oneshot::channel();
            tcp_bridges.push(TcpBridge::new(handle, to_app, from_app, Some(conn_tx)));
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
                return;
            }
            let Some(local_port) = alloc_port(next_ephemeral, udp_ports) else {
                let _ = reply.send(Err(anyhow::anyhow!(
                    "WireGuard outbound has no free local port"
                )));
                return;
            };
            let (tx, rx) = mpsc::channel(64);
            udp_ports.insert(local_port, tx);
            let _ = reply.send(Ok((local_port, rx)));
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
                if let Some(ip_pkt) =
                    build_udp_packet(SocketAddr::new(local_ip, local_port), dst, &payload)
                {
                    if let Some(peer_idx) = allowed.lookup(dst.ip()) {
                        send_or_queue_to_peer(
                            &mut peers[peer_idx],
                            peer_idx,
                            ip_pkt,
                            index_to_peer,
                            socket,
                        )
                        .await;
                    }
                }
            }
        }
        OutboundCmd::CloseUdp { local_port } => {
            udp_ports.remove(&local_port);
        }
        OutboundCmd::Rebind => {
            match bind_udp(bind_addr).await {
                Ok(new_socket) => {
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
            for (peer_idx, peer) in peers.iter_mut().enumerate() {
                if peer.crypto.has_active_session()
                    && let Ok(ka) = peer.crypto.seal_transport(&[])
                {
                    let _ = socket.send_to(&ka, peer.endpoint).await;
                }
                peer.crypto.reset_attempt();
                if let Ok((init_pkt, idx)) = peer.crypto.initiate_handshake() {
                    index_to_peer.insert(idx, peer_idx);
                    let _ = socket.send_to(&init_pkt, peer.endpoint).await;
                }
            }
        }
    }
}

async fn send_or_queue_to_peer(
    peer: &mut OutboundPeer,
    peer_idx: usize,
    ip_pkt: Vec<u8>,
    index_to_peer: &mut HashMap<u32, usize>,
    socket: &UdpSocket,
) {
    if peer.crypto.has_active_session() {
        if let Ok(wire) = peer.crypto.seal_transport(&ip_pkt) {
            let _ = socket.send_to(&wire, peer.endpoint).await;
        }
        return;
    }
    let now = Instant::now();
    if peer.crypto.attempt_expired(now) {
        // The previous attempt gave up: drop stale packets, start over for this one.
        peer.tx_queue.clear();
        peer.crypto.reset_attempt();
    }
    if peer.tx_queue.len() >= MAX_QUEUED_PACKETS_PER_PEER {
        peer.tx_queue.pop_front();
    }
    peer.tx_queue.push_back(ip_pkt);
    if peer.crypto.needs_handshake(now) {
        if let Ok((init_pkt, idx)) = peer.crypto.initiate_handshake() {
            index_to_peer.insert(idx, peer_idx);
            let _ = socket.send_to(&init_pkt, peer.endpoint).await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_outbound_wire_packet(
    raw: &[u8],
    from: SocketAddr,
    peers: &mut [OutboundPeer],
    index_to_peer: &mut HashMap<u32, usize>,
    allowed: &AllowedIpsTable,
    device: &mut ChannelDevice,
    udp_ports: &mut HashMap<u16, mpsc::Sender<(SocketAddr, Vec<u8>)>>,
    socket: &UdpSocket,
) {
    if raw.len() < 8 {
        return;
    }
    match raw[0] {
        MSG_HANDSHAKE_RESP if raw.len() == HANDSHAKE_RESP_LEN => {
            let receiver_idx = u32::from_le_bytes(raw[8..12].try_into().unwrap());
            let Some(&peer_idx) = index_to_peer.get(&receiver_idx) else {
                return;
            };
            let peer = &mut peers[peer_idx];
            if let Ok((_local_idx, keepalive)) = peer.crypto.consume_handshake_response(raw) {
                peer.endpoint = from;
                // Send confirmation keepalive (or queued packets).
                if peer.tx_queue.is_empty() {
                    let _ = socket.send_to(&keepalive, peer.endpoint).await;
                } else {
                    while let Some(pkt) = peer.tx_queue.pop_front() {
                        if let Ok(wire) = peer.crypto.seal_transport(&pkt) {
                            let _ = socket.send_to(&wire, peer.endpoint).await;
                        }
                    }
                }
            }
        }
        MSG_COOKIE_REPLY if raw.len() == COOKIE_REPLY_LEN => {
            let receiver_idx = u32::from_le_bytes(raw[4..8].try_into().unwrap());
            if let Some(&peer_idx) = index_to_peer.get(&receiver_idx) {
                let _ = peers[peer_idx].crypto.consume_cookie_reply(raw);
            }
        }
        MSG_TRANSPORT_DATA => {
            let receiver_idx = u32::from_le_bytes(raw[4..8].try_into().unwrap());
            let Some(&peer_idx) = index_to_peer.get(&receiver_idx) else {
                return;
            };
            let peer = &mut peers[peer_idx];
            let Ok(maybe_pkt) = peer.crypto.open_transport(raw) else {
                return;
            };
            peer.endpoint = from;
            let Some(ip_pkt) = maybe_pkt else {
                return; // Keepalive
            };
            // Cryptokey routing verification
            let Some(src_ip) = packet_src_ip(&ip_pkt) else {
                return;
            };
            if !allowed.allowed_for_peer(peer_idx, src_ip) {
                return;
            }
            // Route UDP replies directly to our UDP port table; everything else goes to smoltcp.
            if let Some((src, dst, payload)) = parse_udp_packet(&ip_pkt) {
                if let Some(tx) = udp_ports.get(&dst.port()) {
                    let _ = tx.try_send((src, payload));
                    return;
                }
            }
            device.push_rx(ip_pkt);
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Inbound (`Inbound::WireGuard`)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawInboundProfile {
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
        // Bind every socket before spawning any actor: a range that is only
        // partially free must not leave half its ports listening.
        let mut sockets = Vec::new();
        for address in &self.addresses {
            sockets.push(bind_inbound_udp(*address, &self.socket_options)?);
        }
        let handshake = Arc::new(InboundHandshakeState::new(
            self.config.peers.len(),
            Instant::now(),
        ));
        let inbound = Arc::new(self);
        let mut handles = Vec::new();
        for socket in sockets {
            let local_addr = socket.local_addr()?;
            let inbound = inbound.clone();
            let backend = backend.clone();
            let traffic = traffic.clone();
            let shutdown = shutdown.clone();
            let handshake = handshake.clone();
            handles.push(tokio::spawn(async move {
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
        Ok(handles)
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
    crate::address::apply_udp_socket_options(&sock, options)?;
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

struct InboundUdpReply {
    peer_idx: usize,
    src: SocketAddr,
    dst: SocketAddr,
    data: Vec<u8>,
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
    let mut device = ChannelDevice::new(inbound.config.mtu);
    let mut iface = build_interface(
        &mut device,
        &inbound.config.addresses,
        true, // Accept TCP connections to ANY destination IP!
        smol_instant(epoch, Instant::now()),
    );
    let mut sockets = SocketSet::new(vec![]);
    let mut tcp_bridges: Vec<TcpBridge> = Vec::new();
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

    let wake = Arc::new(Notify::new());
    let (udp_reply_tx, mut udp_reply_rx) = mpsc::channel::<InboundUdpReply>(256);
    let mut udp_sessions: HashMap<(usize, SocketAddr), InboundUdpSession> = HashMap::new();

    let mut recv_buf = vec![0u8; 65_536];
    let mut next_maintenance = Instant::now() + Duration::from_secs(1);

    loop {
        let now = Instant::now();
        let smol_now = smol_instant(epoch, now);

        // 1. Poll smoltcp and pump all TCP bridges.
        for _ in 0..8 {
            iface.poll(smol_now, &mut device, &mut sockets);
            let mut i = 0;
            while i < tcp_bridges.len() {
                if tcp_bridges[i].pump(&mut sockets) {
                    let b = tcp_bridges.swap_remove(i);
                    flows.remove(b.handle);
                    sockets.remove(b.handle);
                } else {
                    i += 1;
                }
            }
            if iface.poll(smol_now, &mut device, &mut sockets)
                != smoltcp::iface::PollResult::SocketStateChanged
                && device.rx_queue.is_empty()
            {
                break;
            }
        }

        // 1b. Start upstream dials for flows whose in-tunnel handshake completed, abort stale ones.
        spawn_established_flows(
            &mut flows,
            &mut sockets,
            listener_addr,
            &inbound,
            &backend,
            &traffic,
            &peers,
        );

        // 2. Drain outbound IP packets from smoltcp -> encrypt -> send to peer.
        while let Some(ip_pkt) = device.pop_tx() {
            if let Some(dst_ip) = packet_dst_ip(&ip_pkt) {
                if let Some(peer_idx) = allowed.lookup(dst_ip) {
                    let peer = &mut peers[peer_idx];
                    if let Some(ep) = peer.endpoint {
                        if let Ok(wire) = peer.crypto.seal_transport(&ip_pkt) {
                            let _ = socket.send_to(&wire, ep).await;
                        }
                    }
                }
            }
        }

        // 3. Periodic maintenance (keepalives + idle UDP session cleanup).
        let now = Instant::now();
        if now >= next_maintenance {
            next_maintenance = now + Duration::from_secs(1);
            for peer in &mut peers {
                peer.crypto.expire_sessions(now);
                if let Some(ep) = peer.endpoint {
                    if let Some(ka) = peer.crypto.maybe_keepalive(now) {
                        let _ = socket.send_to(&ka, ep).await;
                    }
                }
            }
            prune_indexes(&mut index_to_peer, |p, i| peers[p].crypto.owns_index(i));
            udp_sessions.retain(|_, s| {
                !s.tx.is_closed() && now.saturating_duration_since(s.last_active) < UDP_SESSION_IDLE
            });
        }

        let poll_wait = iface
            .poll_delay(smol_instant(epoch, Instant::now()), &sockets)
            .map(|d| Duration::from_micros(d.total_micros()))
            .unwrap_or(Duration::from_millis(250))
            .min(Duration::from_millis(250));
        let sleep_dur = poll_wait.min(next_maintenance.saturating_duration_since(Instant::now()));

        tokio::select! {
            biased;
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
            }
            Some(reply) = udp_reply_rx.recv() => {
                send_inbound_udp_reply(reply, &mut peers, &socket).await;
                while let Ok(reply) = udp_reply_rx.try_recv() {
                    send_inbound_udp_reply(reply, &mut peers, &socket).await;
                }
            }
            res = socket.recv_from(&mut recv_buf) => {
                let mut next = Some(res);
                // Drain up to 64 additional immediately readable datagrams per wakeup.
                for _ in 0..65 {
                    let r = match next.take() {
                        Some(r) => r,
                        None => socket.try_recv_from(&mut recv_buf),
                    };
                    let Ok((n, from)) = r else { break };
                    handle_inbound_wire_packet(
                        &recv_buf[..n],
                        from,
                        listener_addr,
                        &inbound,
                        &backend,
                        &traffic,
                        &mut peers,
                        &pub_to_peer,
                        &mut index_to_peer,
                        &allowed,
                        &mut device,
                        &mut iface,
                        &mut sockets,
                        &mut tcp_bridges,
                        &mut flows,
                        &wake,
                        &mut udp_sessions,
                        &udp_reply_tx,
                        &socket,
                        epoch,
                        &handshake,
                    ).await;
                }
            }
            _ = wake.notified() => {}
            _ = tokio::time::sleep(sleep_dur) => {}
        }
    }
}

async fn send_inbound_udp_reply(
    reply: InboundUdpReply,
    peers: &mut [InboundPeer],
    socket: &UdpSocket,
) {
    let Some(peer) = peers.get_mut(reply.peer_idx) else {
        return;
    };
    let Some(ep) = peer.endpoint else {
        return;
    };
    if let Some(ip_pkt) = build_udp_packet(reply.src, reply.dst, &reply.data) {
        if let Ok(wire) = peer.crypto.seal_transport(&ip_pkt) {
            let _ = socket.send_to(&wire, ep).await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_inbound_wire_packet(
    raw: &[u8],
    from: SocketAddr,
    listener_addr: SocketAddr,
    inbound: &Arc<Inbound>,
    backend: &Arc<Backend>,
    traffic: &Arc<Traffic>,
    peers: &mut [InboundPeer],
    pub_to_peer: &HashMap<[u8; 32], usize>,
    index_to_peer: &mut HashMap<u32, usize>,
    allowed: &AllowedIpsTable,
    device: &mut ChannelDevice,
    iface: &mut smoltcp::iface::Interface,
    sockets: &mut SocketSet<'static>,
    tcp_bridges: &mut Vec<TcpBridge>,
    flows: &mut TcpFlows,
    wake: &Arc<Notify>,
    udp_sessions: &mut HashMap<(usize, SocketAddr), InboundUdpSession>,
    udp_reply_tx: &mpsc::Sender<InboundUdpReply>,
    socket: &UdpSocket,
    epoch: Instant,
    handshake: &InboundHandshakeState,
) {
    if raw.len() < 8 {
        return;
    }
    match raw[0] {
        MSG_HANDSHAKE_INIT if raw.len() == HANDSHAKE_INIT_LEN => {
            // Unauthenticated packets reach an X25519 here: bound the rate
            // across every port of this inbound, not once per actor.
            if !handshake.allow_limiter(Instant::now()) {
                return;
            }
            let Ok(parsed) = parse_handshake_initiation(
                &inbound.config.secret_key,
                &inbound.config.public_key,
                raw,
            ) else {
                return;
            };
            let Some(&peer_idx) = pub_to_peer.get(&parsed.peer_pub) else {
                return;
            };
            let peer = &mut peers[peer_idx];
            if let Ok((resp, local_idx)) = peer.crypto.accept_initiation(parsed) {
                peer.endpoint = Some(from);
                index_to_peer.insert(local_idx, peer_idx);
                let _ = socket.send_to(&resp, from).await;
            }
        }
        MSG_TRANSPORT_DATA => {
            let receiver_idx = u32::from_le_bytes(raw[4..8].try_into().unwrap());
            let Some(&peer_idx) = index_to_peer.get(&receiver_idx) else {
                return;
            };
            let peer = &mut peers[peer_idx];
            let Ok(maybe_pkt) = peer.crypto.open_transport(raw) else {
                return;
            };
            peer.endpoint = Some(from);
            let Some(ip_pkt) = maybe_pkt else {
                return; // Keepalive
            };
            let Some(src_ip) = packet_src_ip(&ip_pkt) else {
                return;
            };
            if !allowed.allowed_for_peer(peer_idx, src_ip) {
                return;
            }

            // 1. UDP packet: dispatch into xrust's native UDP relay.
            if let Some((src, dst, payload)) = parse_udp_packet(&ip_pkt) {
                let email = peer.email.clone();
                let key = (peer_idx, src);
                let now = Instant::now();
                // A session whose relay task ended is a black hole: recreate it.
                if udp_sessions.get(&key).is_some_and(|s| s.tx.is_closed()) {
                    udp_sessions.remove(&key);
                }
                if !udp_sessions.contains_key(&key)
                    && (udp_sessions.len() >= MAX_UDP_TOTAL
                        || udp_sessions.keys().filter(|(p, _)| *p == peer_idx).count()
                            >= MAX_UDP_PER_PEER)
                {
                    return;
                }
                let session = udp_sessions.entry(key).or_insert_with(|| {
                    let (pkt_tx, pkt_rx) = mpsc::channel::<Packet>(64);
                    let (rep_tx, mut rep_rx) = mpsc::channel::<Packet>(64);
                    let inbound = inbound.clone();
                    let backend = backend.clone();
                    let traffic = traffic.clone();
                    let udp_reply_tx = udp_reply_tx.clone();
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
                        let forward_replies = async move {
                            while let Some(pkt) = rep_rx.recv().await {
                                if let Host::Ip(reply_ip) = pkt.target.host {
                                    let _ = udp_reply_tx
                                        .send(InboundUdpReply {
                                            peer_idx,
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
                    InboundUdpSession {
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

            // 2. TCP SYN: create a listening smoltcp socket on `dst` and feed the SYN.
            if let Some((src, dst)) = parse_tcp_syn(&ip_pkt) {
                if !flows.tuples.contains_key(&(src, dst)) {
                    if !flows.can_admit(peer_idx) {
                        // Per-peer / global flow limit reached: drop the SYN.
                        return;
                    }
                    let mut tcp_sock = new_tcp_socket();
                    if tcp_sock.listen(to_smol_endpoint(dst)).is_ok() {
                        let handle = sockets.add(tcp_sock);
                        flows.insert((src, dst), handle, peer_idx);
                        let (stream, to_app, from_app) = WgTcpStream::pair(wake.clone());
                        tcp_bridges.push(TcpBridge::new(handle, to_app, from_app, None));
                        // The upstream dial starts only after the in-tunnel handshake
                        // completed (see `spawn_established_flows`).
                        flows.pending.insert(
                            (src, dst),
                            PendingFlow {
                                stream,
                                since: Instant::now(),
                                peer_idx,
                            },
                        );
                    }
                }
            }

            device.push_rx(ip_pkt);
            // Poll immediately so a SYN transitions the new listening socket to SynReceived
            // before any concurrent SYN to the same dst arrives.
            iface.poll(smol_instant(epoch, Instant::now()), device, sockets);
        }
        _ => {}
    }
}

/// Starts the upstream dial for every parked flow whose TCP handshake finished, and aborts
/// flows that never left `Listen`/`SynReceived` within `PENDING_SYN_TIMEOUT`.
fn spawn_established_flows(
    flows: &mut TcpFlows,
    sockets: &mut SocketSet<'static>,
    listener_addr: SocketAddr,
    inbound: &Arc<Inbound>,
    backend: &Arc<Backend>,
    traffic: &Arc<Traffic>,
    peers: &[InboundPeer],
) {
    use smoltcp::socket::tcp::{Socket, State};
    if flows.pending.is_empty() {
        return;
    }
    let keys: Vec<_> = flows.pending.keys().copied().collect();
    for key in keys {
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
                    .is_some_and(|f| f.since.elapsed() > PENDING_SYN_TIMEOUT)
                {
                    sock.abort();
                    flows.pending.remove(&key);
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve_inbound_tcp(
    mut stream: WgTcpStream,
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
    let (mut remote, outbound_tag) = timeout(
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
    let _: std::io::Result<()> = crate::half_close::until_idle(relay, progress, idle).await;
    Ok(())
}

#[cfg(test)]
mod tests;
