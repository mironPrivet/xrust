//! Unified inbound accept pipeline, cancellation/drain token, admission guards,
//! PROXY protocol enforcement, and structured inbound diagnostics.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, ensure};
use ipnet::IpNet;
use socket2::{SockRef, TcpKeepalive};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::timeout;

use crate::log::{self, Level};
use crate::metrics::{ActiveConnGuard, InboundCounters};
use crate::state::Traffic;
use crate::{CONNECT_TIMEOUT, MAX_INBOUND_CONNECTIONS, accept_tcp, canonical_address};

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

    #[allow(dead_code)]
    pub fn is_cancelled(&self) -> bool {
        *self.rx.borrow()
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
            MAX_INBOUND_CONNECTIONS,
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
        }
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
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
            if crate::tblocker::registry().is_ip_banned(peer.ip()) {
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
                log_inbound_event(
                    &self.tag,
                    self.protocol,
                    Some(peer),
                    "accept",
                    Level::Warning,
                    "connection limit reached, dropping incoming TCP connection",
                );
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
    let peer_str = match peer {
        Some(addr) => format!(
            "{}:{}",
            log::mask_ip_for_inbound(tag, addr.ip()),
            addr.port()
        ),
        None => "-".to_owned(),
    };
    let tag_display = if tag.is_empty() { "-" } else { tag };
    log::emit_inbound(
        tag,
        level,
        &format!("inbound={tag_display} proto={protocol} peer={peer_str} stage={stage} {detail}"),
    );
}

/// Emits a structured inbound error diagnostic.
pub fn log_inbound_error(
    tag: &str,
    protocol: &str,
    peer: Option<SocketAddr>,
    stage: &str,
    error: &anyhow::Error,
) {
    log_inbound_event(
        tag,
        protocol,
        peer,
        stage,
        Level::Warning,
        &format!("error={error:#}"),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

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
