//! Hysteria 2 outbound, following Xray's `proxy/hysteria` client: one QUIC
//! connection to the server carries every TCP stream and UDP session.

use std::io;
use std::pin::Pin;
use std::sync::atomic::{
    AtomicU32, AtomicU64,
    Ordering::{self, Relaxed},
};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll, ready};

use anyhow::{Context as _, Result, bail, ensure};
use bytes::{BufMut, Bytes};
use quinn::crypto::rustls::QuicClientConfig;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::hysteria::{
    Defragmenter, FRAME_TCP_REQUEST, FragmentEncoder, MAX_ADDRESS, MAX_PADDING, RawDatagram,
    STATUS_AUTH_OK, encode_whole, padding, put_padding, put_varint, read_varint_slice,
};
use crate::quic::{self, Congestion, Params};
use crate::routing::{Router, Target};
use crate::udpmask::UdpMask;

const MAX_MESSAGE: u64 = 2048;

pub struct Settings {
    pub server: Target,
    /// The name asked for in TLS.
    pub name: String,
    pub auth: String,
    pub crypto: Arc<QuicClientConfig>,
    pub params: Params,
    pub fingerprint: Option<xcommon::quic_fingerprint::QuicProfile>,
    pub mask: UdpMask,
    pub mark: u32,
    /// `sockopt.interface` (empty: none).
    pub device: String,
    pub strategy: crate::address::Strategy,
}

#[derive(Clone)]
pub struct Outbound(Arc<Shared>);

struct Shared {
    settings: Settings,
    connection: RwLock<Option<Arc<Connection>>>,
    dial_lock: tokio::sync::Mutex<()>,
    generation: AtomicU64,
}

type Reply = Bytes;

/// What a UDP session has been sent so far, and where its packets go.
struct Inbox {
    packets: mpsc::Sender<Reply>,
    fragments: Defragmenter,
}

struct Connection {
    quic: quinn::Connection,
    endpoint: quic::RebindableEndpoint,
    generation: u64,
    /// Dropping it closes the connection.
    _http: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    /// Whether the server relays UDP.
    udp: bool,
    sessions: Mutex<quic::FastIntMap<u32, Inbox>>,
    next_session: AtomicU32,
}

impl Outbound {
    pub fn new(settings: Settings) -> Result<Self> {
        ensure!(!settings.auth.is_empty(), "Hysteria outbound without auth");
        // Reported now rather than at the first connection.
        transport(&settings.params, Arc::default(), settings.fingerprint)?;
        Ok(Self(Arc::new(Shared {
            settings,
            connection: RwLock::new(None),
            dial_lock: tokio::sync::Mutex::new(()),
            generation: AtomicU64::new(0),
        })))
    }

    /// Handles an OS or manual network change: attempts live QUIC UDP socket
    /// rebind / connection migration, and immediately closes and evicts the
    /// connection on failure so the next stream/UDP reconnects without waiting
    /// for idle timeouts.
    pub fn on_network_changed(&self) {
        let evicted = {
            let mut current = self
                .0
                .connection
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(conn) = current.as_ref()
                && conn.quic.close_reason().is_none()
                && conn.endpoint.rebind().is_ok()
            {
                return;
            }
            self.0.generation.fetch_add(1, Ordering::AcqRel);
            current.take()
        };
        if let Some(conn) = evicted {
            conn.quic.close(0u32.into(), b"network changed");
        }
    }

    /// Forcefully closes and evicts the pooled QUIC connection.
    pub fn reset_connections(&self) {
        let evicted = {
            let mut current = self
                .0
                .connection
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.0.generation.fetch_add(1, Ordering::AcqRel);
            current.take()
        };
        if let Some(conn) = evicted {
            conn.quic.close(0u32.into(), b"reset");
        }
    }

    #[cfg(test)]
    pub(crate) fn current_local_addr(&self) -> Option<std::net::SocketAddr> {
        self.0
            .connection
            .read()
            .ok()?
            .as_ref()
            .and_then(|c| c.endpoint.local_addr().ok())
    }

    /// The connection in use, or a new one.
    async fn connection(&self, router: &Router) -> Result<Arc<Connection>> {
        // Fast path: non-blocking read lock for healthy pooled connections.
        let current_gen = self.0.generation.load(Ordering::Acquire);
        {
            let guard = self
                .0
                .connection
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(connection) = guard.as_ref()
                && connection.generation == current_gen
                && connection.quic.close_reason().is_none()
            {
                return Ok(Arc::clone(connection));
            }
        }

        // Slow path: serialize reconnects so a burst of tunnels dials once.
        let _dialing = self.0.dial_lock.lock().await;
        let stale = {
            let mut guard = self
                .0
                .connection
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let current_gen = self.0.generation.load(Ordering::Acquire);
            if let Some(connection) = guard.as_ref()
                && connection.generation == current_gen
                && connection.quic.close_reason().is_none()
            {
                return Ok(Arc::clone(connection));
            }
            guard.take()
        };
        if let Some(stale) = stale {
            stale.quic.close(0u32.into(), b"stale");
        }
        let dial_gen = self.0.generation.load(Ordering::Acquire);
        let connection = timeout(
            crate::CONNECT_TIMEOUT,
            dial(&self.0.settings, router, dial_gen),
        )
        .await
        .context("Hysteria server did not answer")??;
        {
            let mut guard = self
                .0
                .connection
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if self.0.generation.load(Ordering::Acquire) == dial_gen {
                *guard = Some(Arc::clone(&connection));
            }
        }
        Ok(connection)
    }

    pub async fn tcp(&self, router: &Router, target: &Target) -> Result<Stream> {
        let connection = self.connection(router).await?;
        let (mut send, receive) = connection.quic.open_bi().await?;
        let address = target.authority();
        let request = quic::with_tx_slab(16 + address.len() + 512, |buf| {
            put_varint(buf, FRAME_TCP_REQUEST);
            put_varint(buf, address.len() as u64);
            buf.put_slice(address.as_bytes());
            put_padding(buf, 64, 512);
            buf.split().freeze()
        });
        send.write_all(&request).await?;
        Ok(Stream {
            send,
            receive,
            response: Some(Vec::new()),
            early: Bytes::new(),
            _connection: connection,
        })
    }

    /// A UDP session and the packets that come back on it.
    pub async fn udp(&self, router: &Router) -> Result<(Session, mpsc::Receiver<Reply>)> {
        let connection = self.connection(router).await?;
        ensure!(connection.udp, "the Hysteria server does not relay UDP");
        let id = connection.next_session.fetch_add(1, Relaxed);
        let (packets, replies) = mpsc::channel(64);
        connection.sessions.lock().unwrap().insert(
            id,
            Inbox {
                packets,
                fragments: Defragmenter::default(),
            },
        );
        let session = Session {
            connection,
            id,
            next_packet: 0,
            last_target: None,
        };
        Ok((session, replies))
    }
}

fn transport(
    params: &Params,
    rate: Arc<AtomicU64>,
    fingerprint: Option<xcommon::quic_fingerprint::QuicProfile>,
) -> Result<quinn::TransportConfig> {
    let defaults = quic::Defaults {
        stream_window: 8 << 20,
        connection_window: 20 << 20,
        idle: 30,
        keep_alive: 0,
        streams: 100,
    };
    params.transport_with_profile(
        &defaults,
        params.congestion(Congestion::Brutal)?,
        rate,
        fingerprint,
    )
}

/// What Brutal sends at: bounded by what the server says it can receive.
fn brutal_rate(congestion: Congestion, up: u64, server_receives: u64) -> u64 {
    match congestion {
        Congestion::Brutal if up != 0 && server_receives != 0 => up.min(server_receives),
        Congestion::ForceBrutal => up,
        _ => 0,
    }
}

/// Closes the QUIC connection unless disarmed: a failed or cancelled dial
/// must not leave the connection (and its UDP socket) alive until idle timeout.
struct CloseOnDrop(Option<quinn::Connection>);

impl CloseOnDrop {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        if let Some(quic) = self.0.take() {
            quic.close(0x101u32.into(), b"");
        }
    }
}

async fn dial(settings: &Settings, router: &Router, generation: u64) -> Result<Arc<Connection>> {
    let addresses = router
        .resolve_as(&settings.server, settings.strategy)
        .await?;
    let address = *addresses.first().context("no address for the server")?;
    let rate = Arc::new(AtomicU64::new(0));
    let mut config = quinn::ClientConfig::new(settings.crypto.clone());
    config.transport_config(Arc::new(transport(
        &settings.params,
        rate.clone(),
        settings.fingerprint,
    )?));
    let (quic, endpoint) = quic::connect_with_endpoint(
        address,
        &settings.name,
        config,
        &settings.mask,
        settings.mark,
        &settings.device,
    )
    .await?;
    // Close the QUIC connection on any early return, as Go's dialer does.
    let mut guard = CloseOnDrop(Some(quic.clone()));

    let (mut driver, mut http) = h3::client::builder()
        .send_grease(false)
        .build(h3_quinn::Connection::new(quic.clone()))
        .await?;
    tokio::spawn(async move {
        let error = driver.wait_idle().await;
        if !error.is_h3_no_error() {
            crate::log::debug(
                "proxy/hysteria/outbound",
                &format!("connection to the server closed: {error}"),
            );
        }
    });
    let down = settings.params.down()?;
    let request = http::Request::post("https://hysteria/auth")
        .header("hysteria-auth", &settings.auth)
        .header("hysteria-cc-rx", down)
        .header("hysteria-padding", padding(256, 2048))
        .body(())?;
    let mut stream = http.send_request(request).await?;
    stream.finish().await?;
    let response = stream.recv_response().await?;
    ensure!(
        response.status().as_u16() == STATUS_AUTH_OK,
        "Hysteria authentication failed: {}",
        response.status()
    );
    let header = |name: &str| response.headers().get(name)?.to_str().ok();
    let receives = header("hysteria-cc-rx").and_then(|value| value.parse().ok());
    rate.store(
        brutal_rate(
            settings.params.congestion(Congestion::Brutal)?,
            settings.params.up()?,
            receives.unwrap_or(0),
        ),
        Relaxed,
    );
    guard.disarm();
    let connection = Arc::new(Connection {
        quic,
        endpoint,
        generation,
        udp: header("hysteria-udp").is_some_and(|value| value == "true"),
        _http: http,
        sessions: Mutex::default(),
        next_session: AtomicU32::new(1),
    });
    tokio::spawn(receive_datagrams(
        connection.quic.clone(),
        Arc::downgrade(&connection),
    ));
    Ok(connection)
}

/// Hands the datagrams of one connection to their sessions.
async fn receive_datagrams(quic: quinn::Connection, owner: std::sync::Weak<Connection>) {
    // The session of the last whole datagram: the next ones mostly go there
    // too, without the sessions lock. A weak sender, so that a session that
    // ends still sees its queue close.
    let mut last: Option<(u32, mpsc::WeakSender<Reply>)> = None;
    while let Ok(data) = quic.read_datagram().await {
        let Some(RawDatagram {
            session,
            packet,
            fragment,
            count,
            address,
            data,
        }) = RawDatagram::parse(data)
        else {
            continue;
        };
        drop(address);
        if count <= 1
            && let Some((id, packets)) = &last
            && *id == session
        {
            if let Some(packets) = packets.upgrade() {
                // A full queue drops, as a socket buffer would.
                let _ = packets.try_send(data);
                continue;
            }
            last = None;
        }
        let Some(connection) = owner.upgrade() else {
            break;
        };
        let mut sessions = connection.sessions.lock().unwrap();
        let Some(inbox) = sessions.get_mut(&session) else {
            continue;
        };
        if count <= 1 {
            last = Some((session, inbox.packets.downgrade()));
        }
        if let Some(data) = inbox.fragments.push_part(packet, fragment, count, data) {
            // A full queue drops, as a socket buffer would. The datagram slice
            // or defragmented buffer passes through zero-copy as `Bytes`.
            let _ = inbox.packets.try_send(data);
        }
    }
    // The senders go with the connection, which ends the sessions.
    if let Some(connection) = owner.upgrade() {
        connection.sessions.lock().unwrap().clear();
    }
}

pub struct Session {
    connection: Arc<Connection>,
    id: u32,
    next_packet: u16,
    /// Cached formatted authority of the last destination: a UDP session mostly
    /// sends packets to the same target.
    last_target: Option<(Target, String)>,
}

impl Session {
    pub async fn send(&mut self, target: &Target, data: &[u8]) -> Result<()> {
        let Some(limit) = self.connection.quic.max_datagram_size() else {
            bail!("the Hysteria server takes no datagrams");
        };
        if self
            .last_target
            .as_ref()
            .is_none_or(|(cached, _)| cached != target)
        {
            let authority = target.authority();
            ensure!(authority.len() <= MAX_ADDRESS, "destination name too long");
            self.last_target = Some((target.clone(), authority));
        }
        let address = self.last_target.as_ref().unwrap().1.as_str();
        if let Some(whole) = encode_whole(self.id, address, data, limit) {
            self.connection.quic.send_datagram_wait(whole).await?;
            return Ok(());
        }
        self.next_packet = self.next_packet.wrapping_add(1).max(1);
        for part in FragmentEncoder::new(self.id, self.next_packet, address, data, limit) {
            self.connection.quic.send_datagram_wait(part).await?;
        }
        Ok(())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.connection.sessions.lock().unwrap().remove(&self.id);
    }
}

/// One TCP stream; the server's answer is taken off the front of the download.
pub struct Stream {
    send: quinn::SendStream,
    receive: quinn::RecvStream,
    /// The response while it is still arriving.
    response: Option<Vec<u8>>,
    /// Origin bytes that came with the response.
    early: Bytes,
    _connection: Arc<Connection>,
}

/// The length of the response header at the front of `data`, once all there.
fn response_length(data: &[u8]) -> Result<Option<usize>> {
    let Some(&status) = data.first() else {
        return Ok(None);
    };
    let Some((message, at)) = read_varint_slice(data, 1) else {
        return Ok(None);
    };
    ensure!(message <= MAX_MESSAGE, "invalid Hysteria message length");
    let end = at + message as usize;
    let Some(text) = data.get(at..end) else {
        return Ok(None);
    };
    ensure!(
        status == 0,
        "Hysteria server refused: {}",
        String::from_utf8_lossy(text)
    );
    let Some((filler, at)) = read_varint_slice(data, end) else {
        return Ok(None);
    };
    ensure!(filler <= MAX_PADDING, "invalid Hysteria padding length");
    let end = at + filler as usize;
    Ok((data.len() >= end).then_some(end))
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while let Some(header) = &mut this.response {
            let mut chunk = [0; 2048];
            let mut read = ReadBuf::new(&mut chunk);
            ready!(AsyncRead::poll_read(
                Pin::new(&mut this.receive),
                cx,
                &mut read
            ))?;
            let filled = read.filled();
            if filled.is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            if header.is_empty() {
                if let Some(length) = response_length(filled).map_err(io::Error::other)? {
                    this.response = None;
                    let trailing = &filled[length..];
                    if !trailing.is_empty() {
                        let copied = trailing.len().min(buffer.remaining());
                        buffer.put_slice(&trailing[..copied]);
                        if copied < trailing.len() {
                            this.early = Bytes::copy_from_slice(&trailing[copied..]);
                        }
                        return Poll::Ready(Ok(()));
                    }
                    break;
                }
                header.extend_from_slice(filled);
                continue;
            }
            header.extend_from_slice(filled);
            if let Some(length) = response_length(header).map_err(io::Error::other)? {
                let header = this.response.take().unwrap();
                let trailing = &header[length..];
                if !trailing.is_empty() {
                    let copied = trailing.len().min(buffer.remaining());
                    buffer.put_slice(&trailing[..copied]);
                    if copied < trailing.len() {
                        this.early = Bytes::from(header).slice(length + copied..);
                    }
                    return Poll::Ready(Ok(()));
                }
                break;
            }
        }
        if !this.early.is_empty() {
            let length = this.early.len().min(buffer.remaining());
            buffer.put_slice(&this.early.split_to(length));
            return Poll::Ready(Ok(()));
        }
        AsyncRead::poll_read(Pin::new(&mut this.receive), cx, buffer)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_response_header() {
        let data = [0, 2, b'o', b'k', 3, 1, 2, 3, 9, 9];
        for cut in 0..8 {
            assert_eq!(response_length(&data[..cut]).unwrap(), None, "{cut}");
        }
        assert_eq!(response_length(&data).unwrap(), Some(8));
        assert!(response_length(&[1, 2, b'n', b'o', 0]).is_err());
    }

    #[test]
    fn brutal_needs_both_bandwidths() {
        assert_eq!(brutal_rate(Congestion::Brutal, 100, 40), 40);
        assert_eq!(brutal_rate(Congestion::Brutal, 100, 0), 0);
        assert_eq!(brutal_rate(Congestion::Brutal, 0, 40), 0);
        assert_eq!(brutal_rate(Congestion::ForceBrutal, 100, 40), 100);
        assert_eq!(brutal_rate(Congestion::Bbr, 100, 40), 0);
    }

    #[tokio::test]
    async fn hysteria_outbound_rebinds_and_resets_quic_cleanly() -> Result<()> {
        use std::net::SocketAddr;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio::task::JoinSet;

        // 1. Local TCP echo target.
        let echo = TcpListener::bind("127.0.0.1:0").await?;
        let echo_addr = echo.local_addr()?;
        let echo_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = echo.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        // 2. Self-signed TLS cert & local Hysteria 2 inbound.
        let key = rcgen::generate_simple_self_signed(vec!["hy.test".into()])?;
        let cert_pem: Vec<String> = key.cert.pem().lines().map(str::to_owned).collect();
        let key_pem: Vec<String> = key
            .signing_key
            .serialize_pem()
            .lines()
            .map(str::to_owned)
            .collect();
        let pin = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, key.cert.der());
        let crypto = quic::client_crypto(
            vec![pin.as_ref().try_into().unwrap()],
            || Ok(Vec::new()),
            b"h3",
        )?;

        let udp_probe = std::net::UdpSocket::bind("127.0.0.1:0")?;
        let hy_port = udp_probe.local_addr()?.port();
        drop(udp_probe);

        let inbound = crate::hysteria::Inbound::parse(serde_json::json!({
            "tag": "hy-in",
            "listen": "127.0.0.1",
            "port": hy_port,
            "protocol": "hysteria",
            "settings": {
                "version": 2,
                "clients": [{"auth": "secret-pass", "email": "u@test"}]
            },
            "streamSettings": {
                "network": "hysteria",
                "security": "tls",
                "tlsSettings": {
                    "certificates": [{
                        "certificate": cert_pem,
                        "key": key_pem
                    }]
                }
            }
        }))?;

        let outbounds: Vec<crate::egress::Outbound> = serde_json::from_value(serde_json::json!([
            {"tag": "direct", "protocol": "freedom"}
        ]))?;
        let server_router = Router::new(
            crate::routing::RoutingConfig::default(),
            outbounds,
            Some(vec![echo_addr]),
            None,
        )?;
        let client_outbounds: Vec<crate::egress::Outbound> =
            serde_json::from_value(serde_json::json!([
                {"tag": "direct", "protocol": "freedom"}
            ]))?;
        let router = Router::new(
            crate::routing::RoutingConfig::default(),
            client_outbounds,
            None,
            None,
        )?;
        let backend = Arc::new(crate::backend::Backend::Native(server_router));
        let stats = Arc::new(crate::state::Traffic::default());
        let mut services = JoinSet::new();
        inbound.start(&mut services, backend, stats)?;

        let outbound = Outbound::new(Settings {
            server: Target::socket(SocketAddr::from(([127, 0, 0, 1], hy_port))),
            name: "hy.test".into(),
            auth: "secret-pass".into(),
            crypto,
            params: Params::default(),
            fingerprint: None,
            mask: UdpMask::default(),
            mark: 0,
            device: String::new(),
            strategy: crate::address::Strategy::default(),
        })?;

        // Initial TCP stream over Hysteria 2.
        let mut s1 = outbound.tcp(&router, &Target::socket(echo_addr)).await?;
        s1.write_all(b"before").await?;
        let mut buf = [0u8; 6];
        s1.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"before");
        drop(s1);

        let addr_before = outbound
            .current_local_addr()
            .expect("hysteria connection should be pooled");

        // Trigger network change: QUIC socket rebinds live to a new UDP port.
        let start = std::time::Instant::now();
        outbound.on_network_changed();
        let addr_after = outbound
            .current_local_addr()
            .expect("rebound hysteria connection should remain pooled");
        assert_ne!(
            addr_before.port(),
            addr_after.port(),
            "Hysteria 2 QUIC endpoint must switch to a new UDP port on network change"
        );

        // Traffic over the migrated QUIC connection recovers in milliseconds.
        let mut s2 = outbound.tcp(&router, &Target::socket(echo_addr)).await?;
        s2.write_all(b"rebind").await?;
        s2.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"rebind");
        assert!(start.elapsed() < std::time::Duration::from_millis(500));
        drop(s2);

        // Hard reset immediately evicts and next stream reconnects cleanly.
        let start_reset = std::time::Instant::now();
        outbound.reset_connections();
        assert!(outbound.current_local_addr().is_none());
        let mut s3 = outbound.tcp(&router, &Target::socket(echo_addr)).await?;
        s3.write_all(b"newcon").await?;
        s3.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"newcon");
        assert!(start_reset.elapsed() < std::time::Duration::from_millis(500));

        services.abort_all();
        echo_task.abort();
        Ok(())
    }
}
