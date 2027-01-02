//! `dokodemo-door` / `tunnel` inbound: TCP/UDP port forwarding and Linux
//! transparent proxy (`followRedirect` via `SO_ORIGINAL_DST` / TPROXY).

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use serde::Deserialize;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::Instant;
use uuid::Uuid;

use crate::backend::{Backend, Flow};
use crate::canonical_address;
use crate::routing::{Host, Target, validate_domain};
use crate::sniff::{Detected, Sniffing};
use crate::state::Traffic;
use crate::udp::{self, ContextInfo, Packet};

const MAX_DATAGRAM: usize = 65_535;
const UDP_IDLE: Duration = Duration::from_secs(120);
const MAX_UDP_SESSIONS: usize = 4096;

pub struct Inbound {
    pub tag: String,
    /// Every listener, in ascending port order.
    pub addresses: Vec<SocketAddr>,
    target_host: Option<Host>,
    target_port: u16,
    tcp: bool,
    udp: bool,
    follow_redirect: bool,
    /// Local port -> (rewrite host, rewrite port), see Xray `portMap`.
    port_map: HashMap<u16, (Option<Host>, Option<u16>)>,
    socket_options: crate::config::SocketOptions,
    pub(crate) sniffing: Sniffing,
}

/// Xray `NetworkList`: either `"tcp,udp"` or `["tcp", "udp"]`.
#[derive(Deserialize)]
#[serde(untagged)]
enum NetworkList {
    One(String),
    Many(Vec<String>),
}

impl NetworkList {
    fn parts(&self) -> Vec<&str> {
        match self {
            Self::One(s) => s.split(',').collect(),
            Self::Many(v) => v.iter().flat_map(|s| s.split(',')).collect(),
        }
    }
}

fn parse_host(text: &str) -> Result<Host> {
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Ok(Host::Ip(ip));
    }
    validate_domain(text)?;
    Ok(Host::Name(text.to_string()))
}

/// Parses one `portMap` value (`host:port`, either side may be empty).
fn parse_port_map_value(value: &str) -> Result<(Option<Host>, Option<u16>)> {
    let (host, port) = value
        .rsplit_once(':')
        .with_context(|| format!("invalid portMap value: {value}"))?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let host = if host.is_empty() {
        None
    } else {
        Some(parse_host(host).with_context(|| format!("invalid portMap value: {value}"))?)
    };
    let port = if port.is_empty() {
        None
    } else {
        Some(
            port.parse::<u16>()
                .with_context(|| format!("invalid portMap value: {value}"))?,
        )
    };
    Ok((host, port))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Profile {
    #[serde(default)]
    tag: String,
    #[serde(default)]
    port: crate::config::PortSpec,
    #[serde(default)]
    listen: Option<String>,
    #[serde(default)]
    settings: Option<Settings>,
    #[serde(default)]
    stream_settings: crate::config::InboundStreamSettings,
    sniffing: Option<Sniffing>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Settings {
    #[serde(default, alias = "rewriteAddress")]
    address: String,
    #[serde(default, alias = "rewritePort")]
    port: u16,
    #[serde(default, alias = "allowedNetwork")]
    network: Option<NetworkList>,
    #[serde(default)]
    port_map: HashMap<String, String>,
    #[serde(default)]
    follow_redirect: bool,
    #[serde(default)]
    user_level: u32,
}

impl Inbound {
    pub fn parse(value: serde_json::Value) -> Result<Self> {
        let profile: Profile =
            serde_json::from_value(value).context("invalid dokodemo-door/tunnel inbound")?;
        ensure!(!profile.port.is_empty(), "invalid dokodemo-door port");
        let settings = profile.settings.unwrap_or_default();
        let _ = settings.user_level;
        let parts = match settings.network.as_ref() {
            Some(list) => list.parts(),
            None => vec!["tcp"],
        };
        let mut tcp = false;
        let mut udp = false;
        let mut any = false;
        for part in parts {
            match part.trim().to_ascii_lowercase().as_str() {
                "" => continue,
                "tcp" => tcp = true,
                "udp" => udp = true,
                other => bail!("unsupported dokodemo-door network: {other}"),
            }
            any = true;
        }
        if !any {
            // Empty list: Xray default (tcp).
            tcp = true;
        }
        ensure!(tcp || udp, "dokodemo-door requires tcp and/or udp network");
        let target_host = if settings.address.is_empty() {
            None
        } else if let Ok(ip) = settings.address.parse::<IpAddr>() {
            Some(Host::Ip(ip))
        } else {
            validate_domain(&settings.address)?;
            Some(Host::Name(settings.address))
        };
        // Like Xray: without followRedirect an empty address/port means "the local
        // address/port the connection arrived on" (see `fixed_target`).
        let mut port_map = HashMap::new();
        for (key, value) in &settings.port_map {
            let local: u16 = key
                .parse()
                .with_context(|| format!("invalid portMap key: {key}"))?;
            port_map.insert(local, parse_port_map_value(value)?);
        }
        let listen =
            crate::config::listen_ip(profile.listen.as_deref(), IpAddr::V4(Ipv4Addr::UNSPECIFIED))
                .context("invalid dokodemo-door listen IP")?;
        let addresses: Vec<SocketAddr> = profile
            .port
            .ports()
            .iter()
            .map(|port| SocketAddr::new(listen, *port))
            .collect();
        let socket_options = profile.stream_settings.sockopt;
        socket_options.warn_unimplemented_inbound("dokodemo-door inbound");
        Ok(Self {
            tag: profile.tag,
            addresses,
            target_host,
            target_port: settings.port,
            tcp,
            udp,
            follow_redirect: settings.follow_redirect,
            port_map,
            socket_options,
            sniffing: profile.sniffing.unwrap_or_default(),
        })
    }

    pub(crate) fn networks(&self) -> (bool, bool) {
        (
            self.tcp,
            self.udp && !(self.follow_redirect && self.target_host.is_none()),
        )
    }

    pub(crate) fn bind_tcp(&self, address: SocketAddr) -> Result<TcpListener> {
        crate::bind_tcp_listener(address, &self.socket_options)
            .with_context(|| format!("bind dokodemo-door TCP {address}"))
    }

    pub(crate) fn bind_udp(&self, address: SocketAddr) -> Result<UdpSocket> {
        let sock = socket2::Socket::new(
            socket2::Domain::for_address(address),
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        if address.is_ipv6() {
            sock.set_only_v6(self.socket_options.v6only)?;
        }
        crate::address::apply_udp_socket_options(&sock, &self.socket_options)?;
        sock.set_nonblocking(true)?;
        sock.bind(&address.into())
            .with_context(|| format!("bind dokodemo-door UDP {address}"))?;
        Ok(UdpSocket::from_std(sock.into())?)
    }

    pub(crate) fn start_bound(
        self: &Arc<Self>,
        tcp_listeners: Vec<TcpListener>,
        udp_sockets: Vec<UdpSocket>,
        backend: Arc<Backend>,
        traffic: Arc<Traffic>,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Vec<tokio::task::JoinHandle<Result<()>>> {
        let inbound = self;
        if inbound.udp && !inbound.networks().1 {
            // UDP has no TPROXY/original-destination support: without a fixed target
            // the socket would swallow datagrams silently, so do not bind it at all.
            crate::log::emit_inbound(
                &inbound.tag,
                crate::log::Level::Warning,
                "proxy/dokodemo",
                &format!(
                    "{}: followRedirect over UDP is not supported without address/port, UDP listener disabled",
                    crate::state::display_tag(&inbound.tag)
                ),
            );
        }
        let mut handles = Vec::new();
        for listener in tcp_listeners {
            handles.push(tokio::spawn(serve_tcp(
                listener,
                inbound.clone(),
                backend.clone(),
                traffic.clone(),
                shutdown.clone(),
            )));
        }
        for socket in udp_sockets {
            handles.push(tokio::spawn(serve_udp(
                Arc::new(socket),
                inbound.clone(),
                backend.clone(),
                traffic.clone(),
                shutdown.clone(),
            )));
        }
        handles
    }

    /// Target for the non-redirect case (Xray `Process`, `!FollowRedirect` branch):
    /// rewrite address/port, defaulting to the local address/port of the
    /// connection, then `portMap` by local port.
    fn fixed_target(&self, local: SocketAddr) -> Target {
        let local = canonical_address(local);
        let override_entry = self.port_map.get(&local.port());
        let host = override_entry
            .and_then(|(h, _)| h.as_ref())
            .or(self.target_host.as_ref())
            .cloned()
            .unwrap_or(Host::Ip(if local.is_ipv4() {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            } else {
                IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
            }));
        let port = override_entry
            .and_then(|(_, p)| *p)
            .unwrap_or(if self.target_port != 0 {
                self.target_port
            } else {
                local.port()
            });
        Target { host, port }
    }

    #[cfg(test)]
    fn resolve_target(&self, socket: &TcpStream) -> Result<Target> {
        let local = canonical_address(socket.local_addr()?);
        self.resolve_target_with_local(socket, local)
    }

    fn resolve_target_with_local(&self, socket: &TcpStream, local: SocketAddr) -> Result<Target> {
        if self.follow_redirect {
            // Xray replaces `dest` with the original destination entirely;
            // rewriteAddress/rewritePort do not override it.
            // In explicit TPROXY mode the kernel already exposes the original
            // destination via `socket.local_addr()`, so skip the failing
            // `getsockopt(SO_ORIGINAL_DST)` syscall.
            if self.socket_options.tproxy != crate::config::TProxyMode::TProxy
                && let Some(orig) = original_dst(socket, local)
            {
                let orig = canonical_address(orig);
                return Ok(Target {
                    host: Host::Ip(orig.ip()),
                    port: orig.port(),
                });
            }
            let is_own_listener = self.addresses.iter().any(|address| {
                *address == local
                    || (address.ip().is_unspecified() && address.port() == local.port())
            });
            if !is_own_listener {
                return Ok(Target {
                    host: Host::Ip(local.ip()),
                    port: local.port(),
                });
            }
            let host = self
                .target_host
                .clone()
                .context("dokodemo-door: unable to get destination")?;
            ensure!(
                self.target_port != 0,
                "dokodemo-door: unable to get destination"
            );
            return Ok(Target {
                host,
                port: self.target_port,
            });
        }
        Ok(self.fixed_target(local))
    }
}

#[cfg(target_os = "linux")]
fn original_dst(socket: &TcpStream, local: SocketAddr) -> Option<SocketAddr> {
    use std::mem::MaybeUninit;
    use std::os::fd::AsRawFd;
    const SO_ORIGINAL_DST: libc::c_int = 80;
    const IP6T_SO_ORIGINAL_DST: libc::c_int = 80;
    let fd = socket.as_raw_fd();
    if local.is_ipv4() {
        let mut addr = MaybeUninit::<libc::sockaddr_in>::uninit();
        let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_IP,
                SO_ORIGINAL_DST,
                addr.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if rc == 0 && (len as usize) >= std::mem::size_of::<libc::sockaddr_in>() {
            let addr = unsafe { addr.assume_init() };
            let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
            let port = u16::from_be(addr.sin_port);
            if port != 0 {
                return Some(SocketAddr::new(IpAddr::V4(ip), port));
            }
        }
    } else {
        let mut addr = MaybeUninit::<libc::sockaddr_in6>::uninit();
        let mut len = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_IPV6,
                IP6T_SO_ORIGINAL_DST,
                addr.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if rc == 0 && (len as usize) >= std::mem::size_of::<libc::sockaddr_in6>() {
            let addr = unsafe { addr.assume_init() };
            let ip = std::net::Ipv6Addr::from(addr.sin6_addr.s6_addr);
            let port = u16::from_be(addr.sin6_port);
            if port != 0 {
                return Some(SocketAddr::new(IpAddr::V6(ip), port));
            }
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn original_dst(_socket: &TcpStream, _local: SocketAddr) -> Option<SocketAddr> {
    None
}

async fn serve_tcp(
    listener: TcpListener,
    inbound: Arc<Inbound>,
    backend: Arc<Backend>,
    traffic: Arc<Traffic>,
    shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let mut acceptor = crate::inbound_pipeline::TcpAcceptor::new(
        listener,
        inbound.tag.clone(),
        "dokodemo",
        traffic.clone(),
        shutdown,
    );
    crate::log::info(
        "transport/internet/tcp",
        &format!(
            "listening tcp on {} [{}, {}]",
            acceptor.local_addr()?,
            acceptor.tag(),
            acceptor.protocol(),
        ),
    );
    while let Some(accepted) = acceptor.next().await? {
        let (inbound, backend, traffic) = (inbound.clone(), backend.clone(), traffic.clone());
        tokio::spawn(async move {
            let _slot = accepted._slot;
            let _active = accepted._active;
            if let Err(error) =
                handle_tcp(accepted.socket, accepted.peer, &inbound, &backend, traffic).await
            {
                crate::inbound_pipeline::log_inbound_event(
                    &inbound.tag,
                    "dokodemo",
                    Some(accepted.peer),
                    "tcp",
                    crate::log::Level::Debug,
                    &format!("closed: {error:#}"),
                );
            }
        });
    }
    Ok(())
}

async fn handle_tcp(
    mut socket: TcpStream,
    mut peer: SocketAddr,
    inbound: &Inbound,
    backend: &Backend,
    traffic: Arc<Traffic>,
) -> Result<()> {
    let local_listener = canonical_address(socket.local_addr()?);
    let listen_address = inbound
        .addresses
        .iter()
        .copied()
        .find(|address| address.port() == local_listener.port())
        .or_else(|| inbound.addresses.first().copied())
        .unwrap_or(local_listener);
    let listener = if inbound.socket_options.accept_proxy_protocol {
        let (proxy_peer, proxy_listener) = crate::inbound_pipeline::read_proxy_protocol(
            &mut socket,
            peer,
            local_listener,
            listen_address,
            &inbound.socket_options.trusted_proxy_protocol_sources,
        )
        .await?;
        peer = proxy_peer;
        proxy_listener
    } else {
        local_listener
    };
    let target = inbound.resolve_target_with_local(&socket, local_listener)?;
    let flow = Flow {
        inbound: &inbound.tag,
        email: "",
        id: Uuid::nil(),
        route: 0,
        peer,
        listener,
    };
    if inbound.sniffing.enabled {
        crate::relay_sniffed_tcp(
            socket,
            backend,
            &target,
            &inbound.sniffing,
            flow,
            traffic,
            None,
            None,
            None,
        )
        .await
    } else {
        let origin = crate::open_metered_tcp(
            backend,
            &target,
            &inbound.sniffing,
            flow,
            traffic,
            &Detected::default(),
        )
        .await?;
        crate::relay_plain_tcp(socket, origin).await
    }
}

const LRU_TOUCH_INTERVAL: Duration = Duration::from_secs(1);

struct SessionEntry<S> {
    session: S,
    last_active: Instant,
    lru_pushed_at: Instant,
    generation: u64,
}

/// Bounded UDP session table with O(1) amortized LRU/expiry eviction using a
/// generation-stamped `VecDeque`.
struct SessionTable<S> {
    max_sessions: usize,
    idle_timeout: Duration,
    entries: HashMap<SocketAddr, SessionEntry<S>>,
    lru: VecDeque<(SocketAddr, u64)>,
    next_gen: u64,
}

impl<S> SessionTable<S> {
    fn new(max_sessions: usize, idle_timeout: Duration) -> Self {
        Self {
            max_sessions: max_sessions.max(1),
            idle_timeout,
            entries: HashMap::new(),
            lru: VecDeque::new(),
            next_gen: 0,
        }
    }

    fn touch_if_live(
        &mut self,
        peer: SocketAddr,
        now: Instant,
        is_live: impl Fn(&S) -> bool,
    ) -> Option<&mut S> {
        if self.lru.len() > self.max_sessions.saturating_mul(4).max(64) {
            self.compact_lru();
        }
        let std::collections::hash_map::Entry::Occupied(occupied) = self.entries.entry(peer) else {
            return None;
        };
        if !is_live(&occupied.get().session) {
            occupied.remove();
            return None;
        }
        let entry = occupied.into_mut();
        entry.last_active = now;
        if now.duration_since(entry.lru_pushed_at) >= LRU_TOUCH_INTERVAL {
            entry.lru_pushed_at = now;
            if self.lru.back().is_none_or(|(p, _)| *p != peer) {
                self.next_gen = self.next_gen.wrapping_add(1);
                entry.generation = self.next_gen;
                self.lru.push_back((peer, entry.generation));
            }
        }
        Some(&mut entry.session)
    }

    fn insert(&mut self, peer: SocketAddr, session: S, now: Instant, is_live: impl Fn(&S) -> bool) {
        if !self.entries.contains_key(&peer) && self.entries.len() >= self.max_sessions {
            self.evict_for_slot(now, &is_live);
        }
        self.next_gen = self.next_gen.wrapping_add(1);
        let generation = self.next_gen;
        self.lru.push_back((peer, generation));
        self.entries.insert(
            peer,
            SessionEntry {
                session,
                last_active: now,
                lru_pushed_at: now,
                generation,
            },
        );
        if self.lru.len() > self.max_sessions.saturating_mul(4).max(64) {
            self.compact_lru();
        }
    }

    fn evict_for_slot(&mut self, now: Instant, is_live: &impl Fn(&S) -> bool) {
        while self.entries.len() >= self.max_sessions {
            let Some((candidate, generation)) = self.lru.pop_front() else {
                if let Some(&key) = self.entries.keys().next() {
                    self.entries.remove(&key);
                } else {
                    break;
                }
                continue;
            };
            let matches = self
                .entries
                .get(&candidate)
                .is_some_and(|entry| entry.generation == generation);
            if matches {
                self.entries.remove(&candidate);
            }
        }
        // Opportunistically peel consecutive stale, finished, or expired entries
        // sitting at the head of the queue (O(1) amortized).
        while let Some(&(candidate, generation)) = self.lru.front() {
            match self.entries.get(&candidate) {
                None => {
                    self.lru.pop_front();
                }
                Some(entry) if entry.generation != generation => {
                    self.lru.pop_front();
                }
                Some(entry)
                    if !is_live(&entry.session)
                        || now.duration_since(entry.last_active) >= self.idle_timeout =>
                {
                    self.lru.pop_front();
                    self.entries.remove(&candidate);
                }
                Some(_) => break,
            }
        }
    }

    fn sweep(&mut self, now: Instant, is_live: impl Fn(&S) -> bool) {
        while let Some(&(candidate, generation)) = self.lru.front() {
            match self.entries.get(&candidate) {
                None => {
                    self.lru.pop_front();
                }
                Some(entry) if entry.generation != generation => {
                    self.lru.pop_front();
                }
                Some(entry)
                    if !is_live(&entry.session)
                        || now.duration_since(entry.last_active) >= self.idle_timeout =>
                {
                    self.lru.pop_front();
                    self.entries.remove(&candidate);
                }
                Some(_) => break,
            }
        }
        self.entries.retain(|_, entry| {
            is_live(&entry.session) && now.duration_since(entry.last_active) < self.idle_timeout
        });
        if self.lru.len() > self.entries.len().saturating_mul(2).max(64) {
            self.compact_lru();
        }
    }

    fn compact_lru(&mut self) {
        self.lru.retain(|(peer, generation)| {
            self.entries
                .get(peer)
                .is_some_and(|entry| entry.generation == *generation)
        });
    }
}

struct UdpSession {
    tx: mpsc::Sender<Packet>,
    direct: Arc<udp::Direct>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for UdpSession {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn serve_udp(
    socket: Arc<UdpSocket>,
    inbound: Arc<Inbound>,
    backend: Arc<Backend>,
    traffic: Arc<Traffic>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    if inbound.follow_redirect && inbound.target_host.is_none() {
        return Ok(());
    }
    let local_addr = socket.local_addr()?;
    let fixed_target = inbound.fixed_target(local_addr);
    let listener = canonical_address(local_addr);
    let mut sessions: SessionTable<UdpSession> = SessionTable::new(MAX_UDP_SESSIONS, UDP_IDLE);
    let mut batch = crate::tproxy::UdpRecvBatch::new_without_orig_dst(
        crate::tproxy::DEFAULT_RECV_BATCH_SIZE,
        MAX_DATAGRAM,
    );
    let mut sweep = tokio::time::interval(Duration::from_secs(30));
    sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
            }
            _ = sweep.tick() => {
                let now = Instant::now();
                sessions.sweep(now, |s| !s.task.is_finished());
            }
            recv = batch.recv_from(&socket) => {
                if recv.is_err() {
                    // Transient recv errors (ICMP-induced resets, EMFILE, ENOBUFS)
                    // must not kill the listener; back off briefly and keep going.
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
                let now = Instant::now();
                let mut last_checked_ip: Option<(IpAddr, bool)> = None;
                for pkt in batch.iter() {
                    let raw_peer = pkt.peer;
                    let peer = canonical_address(raw_peer);
                    let peer_ip = peer.ip();
                    let banned = match last_checked_ip {
                        Some((ip, banned)) if ip == peer_ip => banned,
                        _ => {
                            let banned = crate::tblocker::registry().is_ip_banned(peer_ip);
                            last_checked_ip = Some((peer_ip, banned));
                            banned
                        }
                    };
                    if banned {
                        continue;
                    }
                    let data = pkt.data;
                    if let Some(session) =
                        sessions.touch_if_live(peer, now, |s| !s.task.is_finished())
                    {
                        // Fast path: send straight onto the published direct UDP
                        // route without cloning `fixed_target` (`Host::Name`),
                        // allocating a `Vec<u8>`, or waking the session task.
                        if !inbound.sniffing.udp_bittorrent(data)
                            && session.direct.try_send(&fixed_target, data)
                        {
                            continue;
                        }
                        session.direct.queue();
                        if session
                            .tx
                            .try_send(Packet {
                                target: fixed_target.clone(),
                                data: Bytes::copy_from_slice(data),
                            })
                            .is_err()
                        {
                            session.direct.unqueue();
                        }
                        continue;
                    }
                    let (up_tx, up_rx) = mpsc::channel::<Packet>(32);
                    let direct = Arc::new(udp::Direct::default());
                    direct.queue();
                    if up_tx
                        .try_send(Packet {
                            target: fixed_target.clone(),
                            data: Bytes::copy_from_slice(data),
                        })
                        .is_err()
                    {
                        direct.unqueue();
                    }
                    let sock = socket.clone();
                    let inbound = inbound.clone();
                    let backend = backend.clone();
                    let traffic = traffic.clone();
                    let direct_for_task = direct.clone();
                    let task = tokio::spawn(async move {
                        let flow = Flow {
                            inbound: &inbound.tag,
                            email: "",
                            id: Uuid::nil(),
                            route: 0,
                            peer,
                            listener,
                        };
                        let info = ContextInfo {
                            backend: &backend,
                            traffic,
                            flow,
                            sniffing: &inbound.sniffing,
                        };
                        // Replies are sent straight onto the inbound UDP socket
                        // by whichever route receiver gets them, without an extra
                        // channel hop or session-task wakeup.
                        let seal: Box<udp::Seal> = Box::new(move |reply, wire| {
                            wire.clear();
                            wire.extend_from_slice(&reply.data);
                            (wire.len() <= MAX_DATAGRAM).then_some(raw_peer)
                        });
                        let replies =
                            udp::Replies::Datagram(Arc::new(udp::DatagramSink::new(sock, seal)));
                        let _ =
                            udp::relay_packets_with(up_rx, replies, &info, Some(&direct_for_task))
                                .await;
                    });
                    sessions.insert(
                        peer,
                        UdpSession {
                            tx: up_tx,
                            direct,
                            task,
                        },
                        now,
                        |s| !s.task.is_finished(),
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dokodemo_and_tunnel_configs() {
        let cfg = serde_json::json!({
            "tag": "tproxy-in",
            "listen": "127.0.0.1",
            "port": 12345,
            "protocol": "dokodemo-door",
            "settings": {
                "network": "tcp,udp",
                "followRedirect": true
            },
            "sniffing": {
                "enabled": true,
                "destOverride": ["http", "tls", "quic"]
            }
        });
        let inbound = Inbound::parse(cfg).unwrap();
        assert_eq!(inbound.tag, "tproxy-in");
        assert!(inbound.tcp && inbound.udp && inbound.follow_redirect);

        let port_fwd = serde_json::json!({
            "tag": "fwd",
            "port": 8080,
            "protocol": "tunnel",
            "settings": {
                "address": "1.1.1.1",
                "port": 53,
                "network": "udp"
            }
        });
        let inbound2 = Inbound::parse(port_fwd).unwrap();
        assert!(!inbound2.tcp && inbound2.udp);
        assert_eq!(inbound2.target_port, 53);
    }

    fn parse(settings: serde_json::Value) -> Result<Inbound> {
        Inbound::parse(serde_json::json!({
            "tag": "t", "port": 1080, "listen": "127.0.0.1", "settings": settings
        }))
    }

    #[test]
    fn stream_settings_sockopt_is_parsed() {
        let inbound = Inbound::parse(serde_json::json!({
            "tag": "t", "port": 1080, "listen": "127.0.0.1",
            "settings": {"address": "1.1.1.1", "port": 53, "network": "udp"},
            "streamSettings": {"sockopt": {"mark": 5, "interface": "lo"}}
        }))
        .unwrap();
        assert_eq!(inbound.socket_options.mark, 5);
        assert_eq!(inbound.socket_options.interface, "lo");
    }

    #[test]
    fn network_accepts_array_and_string() {
        let i =
            parse(serde_json::json!({"address": "1.1.1.1", "port": 53, "network": ["tcp", "udp"]}))
                .unwrap();
        assert!(i.tcp && i.udp);
        let i = parse(serde_json::json!({"address": "1.1.1.1", "port": 53, "network": ["udp"]}))
            .unwrap();
        assert!(!i.tcp && i.udp);
        assert!(parse(serde_json::json!({"network": ["icmp"]})).is_err());
    }

    #[test]
    fn empty_address_and_port_default_to_local() {
        let i = parse(serde_json::json!({"network": "tcp"})).unwrap();
        let t = i.fixed_target("127.0.0.1:1080".parse().unwrap());
        assert_eq!(t.port, 1080);
        assert!(matches!(t.host, Host::Ip(IpAddr::V4(ip)) if ip == Ipv4Addr::LOCALHOST));
        // v4-mapped local address of a dual-stack listener stays IPv4.
        let t = i.fixed_target("[::ffff:127.0.0.1]:1080".parse().unwrap());
        assert!(matches!(t.host, Host::Ip(IpAddr::V4(_))));
        let t = i.fixed_target("[::1]:1080".parse().unwrap());
        assert!(matches!(t.host, Host::Ip(IpAddr::V6(_))));
    }

    #[test]
    fn port_map_rewrites_by_local_port() {
        let i = parse(serde_json::json!({
            "address": "9.9.9.9", "port": 1,
            "portMap": {"1080": "2.2.2.2:443", "1081": ":8443", "1082": "example.com:"}
        }))
        .unwrap();
        let t = i.fixed_target("127.0.0.1:1080".parse().unwrap());
        assert_eq!(t.port, 443);
        assert!(matches!(t.host, Host::Ip(ip) if ip == "2.2.2.2".parse::<IpAddr>().unwrap()));
        let t = i.fixed_target("127.0.0.1:1081".parse().unwrap());
        assert_eq!(t.port, 8443);
        assert!(matches!(t.host, Host::Ip(ip) if ip == "9.9.9.9".parse::<IpAddr>().unwrap()));
        let t = i.fixed_target("127.0.0.1:1082".parse().unwrap());
        assert_eq!(t.port, 1);
        assert!(matches!(t.host, Host::Name(ref n) if n == "example.com"));
        let t = i.fixed_target("127.0.0.1:5000".parse().unwrap());
        assert_eq!(t.port, 1);
        assert!(parse(serde_json::json!({"portMap": {"1": "nocolon"}})).is_err());
        assert!(parse(serde_json::json!({"portMap": {"x": "1.1.1.1:1"}})).is_err());
    }

    #[tokio::test]
    async fn follow_redirect_ignores_rewrite_address() {
        // Without a real REDIRECT the original dst is unavailable and the local address
        // of the socket is used, never the rewrite address when it differs from listener.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let mut i = parse(serde_json::json!({
            "address": "9.9.9.9", "port": 99, "followRedirect": true
        }))
        .unwrap();
        // listener address differs from the socket's local address -> local address wins.
        i.addresses = vec!["127.0.0.1:1".parse().unwrap()];
        let t = i.resolve_target(&server).unwrap();
        assert_eq!(t.port, addr.port());
        assert!(matches!(t.host, Host::Ip(ip) if ip == addr.ip()));
        drop(client);
    }

    #[test]
    fn session_table_evicts_lru_and_expired_in_o1() {
        let base = Instant::now();
        let mut table: SessionTable<(u32, bool)> = SessionTable::new(3, Duration::from_secs(120));
        let p1: SocketAddr = "127.0.0.1:1001".parse().unwrap();
        let p2: SocketAddr = "127.0.0.1:1002".parse().unwrap();
        let p3: SocketAddr = "127.0.0.1:1003".parse().unwrap();
        let p4: SocketAddr = "127.0.0.1:1004".parse().unwrap();
        let p5: SocketAddr = "127.0.0.1:1005".parse().unwrap();

        table.insert(p1, (1, true), base, |s| s.1);
        table.insert(p2, (2, true), base + Duration::from_secs(1), |s| s.1);
        table.insert(p3, (3, true), base + Duration::from_secs(2), |s| s.1);

        // Touch p1 after > LRU_TOUCH_INTERVAL so p2 becomes the LRU entry.
        let hit = table.touch_if_live(p1, base + Duration::from_secs(5), |s| s.1);
        assert_eq!(hit.map(|s| s.0), Some(1));

        // Inserting p4 must evict p2 (the LRU), keeping p1 and p3.
        table.insert(p4, (4, true), base + Duration::from_secs(6), |s| s.1);
        assert_eq!(table.entries.len(), 3);
        assert!(table.entries.contains_key(&p1));
        assert!(!table.entries.contains_key(&p2));
        assert!(table.entries.contains_key(&p3));
        assert!(table.entries.contains_key(&p4));

        // Mark p3 dead; touch_if_live removes it lazily.
        table.entries.get_mut(&p3).unwrap().session.1 = false;
        assert!(
            table
                .touch_if_live(p3, base + Duration::from_secs(7), |s| s.1)
                .is_none()
        );
        assert_eq!(table.entries.len(), 2);

        // Inserting p5 now fits without evicting p1 or p4.
        table.insert(p5, (5, true), base + Duration::from_secs(8), |s| s.1);
        assert_eq!(table.entries.len(), 3);
        assert!(table.entries.contains_key(&p1));
        assert!(table.entries.contains_key(&p4));
        assert!(table.entries.contains_key(&p5));

        // Sweep after idle_timeout removes expired entries.
        table.sweep(base + Duration::from_secs(200), |s| s.1);
        assert!(table.entries.is_empty());
    }
}
