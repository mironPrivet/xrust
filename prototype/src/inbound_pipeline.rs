//! Unified inbound accept pipeline, cancellation/drain token, admission guards,
//! PROXY protocol enforcement, and structured inbound diagnostics.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, ensure};
use ipnet::IpNet;
use socket2::{SockRef, TcpKeepalive};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::timeout;
use xcommon::finalmask::proxy_protocol::HeaderParser;

use crate::log::{self, Level};
use crate::metrics::{ActiveConnGuard, InboundCounters};
use crate::state::Traffic;
use crate::{CONNECT_TIMEOUT, accept_tcp, canonical_address, max_inbound_connections};

/// Lightweight cancellation token backed by `tokio::sync::watch<bool>`,
/// providing uniform graceful drain and shutdown across all inbounds.
#[derive(Clone)]
pub struct ShutdownToken {
    rx: watch::Receiver<bool>,
}

impl ShutdownToken {
    pub fn new(rx: watch::Receiver<bool>) -> Self {
        Self { rx }
    }

    pub async fn cancelled(&mut self) {
        if *self.rx.borrow() {
            return;
        }
        loop {
            if self.rx.changed().await.is_err() || *self.rx.borrow() {
                return;
            }
        }
    }
}

/// An accepted TCP connection that has already passed shutdown, IP-ban (`tblocker`),
/// and concurrency-limit admission checks, holding its slot and metrics guards.
pub struct AcceptedTcp {
    pub socket: TcpStream,
    pub peer: SocketAddr,
    pub _slot: OwnedSemaphorePermit,
    pub _active: ActiveConnGuard,
}

/// Unified TCP accept loop helper shared across `vless`, `socks`/`http`/`mixed`,
/// `dokodemo`, and `shadowsocks` inbounds.
pub struct TcpAcceptor {
    listener: TcpListener,
    slots: Arc<Semaphore>,
    counters: Arc<InboundCounters>,
    traffic: Arc<Traffic>,
    tag: String,
    protocol: &'static str,
    shutdown: ShutdownToken,
    limit_log: LimitLog,
}

/// Rate limiter for the "connection limit reached" warning: one line per
/// interval with the number of connections dropped since the previous one.
#[derive(Default)]
struct LimitLog {
    last: Option<std::time::Instant>,
    dropped: u64,
}

impl LimitLog {
    const INTERVAL: Duration = Duration::from_secs(5);

    /// Records a drop; returns the number of drops to report when a line is due.
    fn record(&mut self, now: std::time::Instant) -> Option<u64> {
        self.dropped += 1;
        match self.last {
            Some(last) if now.duration_since(last) < Self::INTERVAL => None,
            _ => {
                self.last = Some(now);
                Some(std::mem::take(&mut self.dropped))
            }
        }
    }
}

impl TcpAcceptor {
    pub fn new(
        listener: TcpListener,
        tag: impl Into<String>,
        protocol: &'static str,
        traffic: Arc<Traffic>,
        shutdown: watch::Receiver<bool>,
    ) -> Self {
        Self::with_limit(
            listener,
            tag,
            protocol,
            traffic,
            shutdown,
            max_inbound_connections(),
        )
    }

    pub fn with_limit(
        listener: TcpListener,
        tag: impl Into<String>,
        protocol: &'static str,
        traffic: Arc<Traffic>,
        shutdown: watch::Receiver<bool>,
        max_connections: usize,
    ) -> Self {
        let tag = tag.into();
        let counters = traffic.metrics.inbound_counters(&tag, protocol);
        Self {
            listener,
            slots: Arc::new(Semaphore::new(max_connections.max(1))),
            counters,
            traffic,
            tag,
            protocol,
            shutdown: ShutdownToken::new(shutdown),
            limit_log: LimitLog::default(),
        }
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }

    pub fn protocol(&self) -> &'static str {
        self.protocol
    }

    /// Accepts the next admitted TCP connection, or returns `Ok(None)` when
    /// graceful shutdown is triggered.
    pub async fn next(&mut self) -> Result<Option<AcceptedTcp>> {
        loop {
            let (socket, peer) = tokio::select! {
                biased;
                _ = self.shutdown.cancelled() => return Ok(None),
                accepted = accept_tcp(&self.listener) => accepted?,
            };
            let peer = canonical_address(peer);
            if crate::tblocker::registry().is_ip_banned(peer.ip())
                || crate::probe_defense::global().is_banned(peer.ip())
            {
                log_inbound_event(
                    &self.tag,
                    self.protocol,
                    Some(peer),
                    "accept",
                    Level::Debug,
                    "dropped banned peer IP",
                );
                continue;
            }
            let Ok(slot) = self.slots.clone().try_acquire_owned() else {
                if let Some(dropped) = self.limit_log.record(std::time::Instant::now()) {
                    log_inbound_event(
                        &self.tag,
                        self.protocol,
                        Some(peer),
                        "accept",
                        Level::Warning,
                        &format!(
                            "connection limit reached, dropping incoming TCP connection ({dropped} dropped)"
                        ),
                    );
                }
                continue;
            };
            let active = self.traffic.metrics.track_connection(&self.counters);
            return Ok(Some(AcceptedTcp {
                socket,
                peer,
                _slot: slot,
                _active: active,
            }));
        }
    }
}

/// Applies Xray-compatible TCP keepalive parameters (`tcpKeepAliveIdle`,
/// `tcpKeepAliveInterval`) to an accepted socket.
pub fn apply_tcp_keepalive(socket: &TcpStream, idle: u64, interval: u64) -> Result<()> {
    if idle != 0 || interval != 0 {
        let delay = if idle == 0 { interval } else { idle };
        let mut keepalive = TcpKeepalive::new().with_time(Duration::from_secs(delay));
        if interval != 0 {
            keepalive = keepalive.with_interval(Duration::from_secs(interval));
        }
        SockRef::from(socket).set_tcp_keepalive(&keepalive)?;
    }
    Ok(())
}

/// Reads and validates a HAProxy PROXY protocol v1/v2 header from `socket` when
/// enabled, enforcing trusted source networks (or loopback when bound to loopback).
pub async fn read_proxy_protocol(
    socket: &mut TcpStream,
    peer: SocketAddr,
    local_listener: SocketAddr,
    listen_address: SocketAddr,
    trusted: &[IpNet],
) -> Result<(SocketAddr, SocketAddr)> {
    ensure!(
        (listen_address.ip().is_loopback() && peer.ip().is_loopback())
            || trusted.iter().any(|network| network.contains(&peer.ip())),
        "PROXY protocol sender is not trusted"
    );
    let (source, destination) = timeout(
        CONNECT_TIMEOUT,
        crate::proxy_protocol::addresses(socket, peer, local_listener),
    )
    .await??;
    Ok((canonical_address(source), canonical_address(destination)))
}

/// Reads the finalmask PROXY header before the stream wrapper is created, so
/// the effective peer is known before transport/TLS setup and routing.
/// The finalmask parser is used here (not the legacy one) so the accepted
/// header set, bounds and `LOCAL`/`UNKNOWN` handling stay identical.
pub async fn read_finalmask_proxy_header(
    socket: &mut TcpStream,
    peer: SocketAddr,
    listen_address: SocketAddr,
    trusted: &[IpNet],
) -> Result<Option<SocketAddr>> {
    ensure!(
        !trusted.is_empty(),
        "finalmask proxy-protocol requires trustedProxyProtocolSources"
    );
    ensure!(
        (listen_address.ip().is_loopback() && peer.ip().is_loopback())
            || trusted.iter().any(|network| network.contains(&peer.ip())),
        "PROXY protocol sender is not trusted"
    );
    let source = timeout(CONNECT_TIMEOUT, async {
        let mut parser = HeaderParser::new();
        let mut buf = [0u8; 536];
        let mut fed = 0usize;
        while !parser.is_done() {
            let n = socket.peek(&mut buf).await?;
            if n == 0 {
                return Err(anyhow::anyhow!(std::io::Error::from(
                    std::io::ErrorKind::UnexpectedEof
                )));
            }
            if n > fed {
                let slice = &buf[fed..n];
                let rest = parser.feed(slice)?;
                fed += slice.len() - rest.len();
                if parser.is_done() {
                    socket.read_exact(&mut buf[..fed]).await?;
                    break;
                }
                if fed == buf.len() {
                    socket.read_exact(&mut buf[..fed]).await?;
                    fed = 0;
                }
            } else {
                socket.read_exact(&mut buf[..fed]).await?;
                fed = 0;
                let mut byte = [0u8; 1];
                socket.read_exact(&mut byte).await?;
                let _ = parser.feed(&byte)?;
            }
        }
        Ok::<_, anyhow::Error>(parser.source())
    })
    .await??;
    Ok(source.map(canonical_address))
}

/// Emits a structured inbound diagnostic event respecting `log.maskAddress` and
/// per-inbound `log.inbounds[]` configuration.
pub fn log_inbound_event(
    tag: &str,
    protocol: &str,
    peer: Option<SocketAddr>,
    stage: &str,
    level: Level,
    detail: &str,
) {
    if !crate::log::enabled_for(tag, level) {
        return;
    }
    log::emit_inbound_with(tag, level, module_for(protocol), || {
        inbound_message(crate::state::display_tag(tag), peer, stage, detail)
    });
}

/// Xray-style module path of the code that handles `protocol`. Transport labels
/// (`reality`, `grpc`, `xhttp`, ...) all carry VLESS sessions.
fn module_for(protocol: &str) -> &'static str {
    match protocol {
        "socks" => "proxy/socks",
        "http" => "proxy/http",
        "shadowsocks" | "ss2022" => "proxy/shadowsocks/inbound",
        "dokodemo" => "proxy/dokodemo",
        "hysteria2" => "proxy/hysteria/inbound",
        "tun" => "proxy/tun",
        "reality" => "transport/internet/reality",
        _ => "proxy/vless/inbound",
    }
}

/// `inbound reality-in from 203.0.113.7:51234: session: broken pipe`; listener-level
/// events have no peer: `inbound tun0: ready (name=tun0, ...)`.
fn inbound_message(tag: &str, peer: Option<SocketAddr>, stage: &str, detail: &str) -> String {
    let tag = if tag.is_empty() { "-" } else { tag };
    let from = match peer {
        Some(addr) => format!(" from {addr}"),
        None => String::new(),
    };
    format!("inbound {tag}{from}: {stage}: {detail}")
}

/// Emits a structured inbound error diagnostic.
pub fn log_inbound_error(
    tag: &str,
    protocol: &str,
    peer: Option<SocketAddr>,
    stage: &str,
    error: &anyhow::Error,
) {
    if !crate::log::is_any_error_enabled() {
        return;
    }
    let level = crate::log::session_level(error);
    if !crate::log::enabled_for(tag, level) {
        return;
    }
    log_inbound_event(tag, protocol, peer, stage, level, &format!("{error:#}"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limit_log_reports_once_per_interval() {
        let mut log = LimitLog::default();
        let start = std::time::Instant::now();
        assert_eq!(log.record(start), Some(1));
        assert_eq!(log.record(start + Duration::from_secs(1)), None);
        assert_eq!(log.record(start + Duration::from_secs(2)), None);
        // Drops at +1s, +2s and +6s have accumulated since the first report.
        assert_eq!(log.record(start + Duration::from_secs(6)), Some(3));
    }

    #[tokio::test]
    async fn finalmask_proxy_header_is_read_and_trusted() -> Result<()> {
        use tokio::io::AsyncWriteExt;

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let mut client = TcpStream::connect(addr).await?;
        let (mut server, accepted) = listener.accept().await?;
        let trusted = ["127.0.0.1/32".parse::<IpNet>()?];
        client
            .write_all(b"PROXY TCP4 203.0.113.7 127.0.0.1 4321 443\r\npayload")
            .await?;
        let source = read_finalmask_proxy_header(&mut server, accepted, addr, &trusted).await?;
        assert_eq!(source, Some("203.0.113.7:4321".parse()?));
        let mut rest = [0u8; 7];
        server.read_exact(&mut rest).await?;
        assert_eq!(&rest, b"payload");

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let public = SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            addr.port(),
        );
        let _client = TcpStream::connect(addr).await?;
        let (mut server, accepted) = listener.accept().await?;
        let wrong = ["10.0.0.0/8".parse::<IpNet>()?];
        let error = read_finalmask_proxy_header(&mut server, accepted, public, &wrong)
            .await
            .expect_err("untrusted finalmask PROXY sender must be refused");
        assert!(format!("{error:#}").contains("not trusted"), "{error:#}");
        Ok(())
    }

    #[tokio::test]
    async fn tcp_acceptor_enforces_limit_metrics_and_graceful_shutdown() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let traffic = Arc::new(Traffic::default());
        let (tx, rx) = watch::channel(false);
        let mut acceptor =
            TcpAcceptor::with_limit(listener, "test-in", "test", traffic.clone(), rx, 1);

        let client1 = TcpStream::connect(addr).await?;
        let accepted1 = acceptor.next().await?.expect("first connection admitted");
        assert_eq!(traffic.metrics.total_active_connections(), 1);

        // Second connection hits semaphore limit and is dropped while first holds slot.
        let _client2 = TcpStream::connect(addr).await?;
        drop(accepted1);
        drop(client1);
        assert_eq!(traffic.metrics.total_active_connections(), 0);

        // Trigger graceful shutdown -> next() returns Ok(None).
        let _ = tx.send(true);
        assert!(acceptor.next().await?.is_none());
        Ok(())
    }
}
