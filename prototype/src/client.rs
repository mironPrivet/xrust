//! Local `socks`, `http` and `mixed` inbounds: what an application on the client talks to.
//!
//! As in Xray, a `socks` inbound also serves HTTP proxy requests on the same port.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, mpsc};
use tokio::time::timeout;
use uuid::Uuid;

use crate::backend::{Backend, Flow};
use crate::egress::{put_socks_target, read_socks_target};
use crate::routing::{Host, Target, validate_domain};
use crate::sniff::{Detected, Sniffing};
use crate::state::Traffic;
use crate::udp::{self, ContextInfo, Packet};
use crate::{CONNECT_TIMEOUT, MAX_INBOUND_CONNECTIONS, accept_tcp, canonical_address};

const MAX_HEADER: usize = 16 * 1024;
const MAX_DATAGRAM: usize = 65_535;

pub struct Inbound {
    pub tag: String,
    pub address: SocketAddr,
    protocol: Protocol,
    accounts: Vec<Account>,
    udp: bool,
    sniffing: Sniffing,
}

#[derive(Clone, Copy, PartialEq)]
enum Protocol {
    Socks,
    Http,
}

#[derive(Deserialize)]
struct Account {
    user: String,
    pass: String,
}

#[derive(Deserialize)]
struct Profile {
    protocol: String,
    #[serde(default)]
    tag: String,
    port: u16,
    listen: Option<IpAddr>,
    #[serde(default)]
    settings: Option<Settings>,
    sniffing: Option<Sniffing>,
}

#[derive(Default, Deserialize)]
struct Settings {
    #[serde(default)]
    auth: String,
    #[serde(default)]
    accounts: Vec<Account>,
    #[serde(default)]
    udp: bool,
}

impl Inbound {
    pub fn parse(value: serde_json::Value) -> Result<Self> {
        let profile: Profile =
            serde_json::from_value(value).context("unsupported local inbound")?;
        let protocol = match profile.protocol.as_str() {
            "socks" | "mixed" => Protocol::Socks,
            "http" => Protocol::Http,
            other => bail!("unsupported local inbound {other}"),
        };
        let settings = profile.settings.unwrap_or_default();
        let accounts = match (protocol, settings.auth.as_str()) {
            (Protocol::Socks, "" | "noauth") => Vec::new(),
            (Protocol::Socks, "password") => {
                ensure!(!settings.accounts.is_empty(), "SOCKS accounts are missing");
                settings.accounts
            }
            (Protocol::Http, "") => settings.accounts,
            _ => bail!("unsupported local inbound authentication"),
        };
        ensure!(profile.port != 0, "invalid local inbound port");
        Ok(Self {
            tag: profile.tag,
            // Xray's default is every address; a client proxy without a password
            // must not become an open proxy by omission.
            address: SocketAddr::new(
                profile.listen.unwrap_or(Ipv4Addr::LOCALHOST.into()),
                profile.port,
            ),
            protocol,
            accounts,
            udp: settings.udp,
            sniffing: profile.sniffing.unwrap_or_default(),
        })
    }

    fn allows(&self, user: &[u8], pass: &[u8]) -> bool {
        use subtle::ConstantTimeEq;
        self.accounts.iter().any(|account| {
            bool::from(account.user.as_bytes().ct_eq(user) & account.pass.as_bytes().ct_eq(pass))
        })
    }
}

pub async fn serve(
    listener: TcpListener,
    inbound: Arc<Inbound>,
    backend: Arc<Backend>,
    traffic: Arc<Traffic>,
) -> Result<()> {
    println!("local proxy ready on {}", listener.local_addr()?);
    let slots = Arc::new(Semaphore::new(MAX_INBOUND_CONNECTIONS));
    loop {
        let (socket, peer) = accept_tcp(&listener).await?;
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let (inbound, backend, traffic) = (inbound.clone(), backend.clone(), traffic.clone());
        tokio::spawn(async move {
            let _slot = slot;
            if let Err(error) =
                session(socket, canonical_address(peer), &inbound, &backend, traffic).await
            {
                eprintln!("local session closed: {error:#}");
            }
        });
    }
}

/// What the application asked for.
#[derive(Debug, PartialEq)]
enum Request {
    /// A tunnel to the target; `pending` goes to it before anything else.
    Connect {
        target: Target,
        pending: Vec<u8>,
    },
    Associate,
}

async fn session(
    socket: TcpStream,
    peer: SocketAddr,
    inbound: &Inbound,
    backend: &Backend,
    traffic: Arc<Traffic>,
) -> Result<()> {
    let listener = canonical_address(socket.local_addr()?);
    let mut stream = BufReader::new(socket);
    let request = timeout(CONNECT_TIMEOUT, handshake(&mut stream, inbound)).await??;
    let flow = Flow {
        inbound: &inbound.tag,
        email: "",
        id: Uuid::nil(),
        route: 0,
        peer,
        listener,
    };
    match request {
        Request::Associate => {
            let relay = UdpSocket::bind((listener.ip(), 0)).await?;
            let mut reply = vec![5, 0, 0];
            put_socks_target(&mut reply, &Target::socket(relay.local_addr()?))?;
            stream.write_all(&reply).await?;
            stream.flush().await?;
            let ctx = ContextInfo {
                backend,
                traffic,
                sniffing: &inbound.sniffing,
                flow,
            };
            associate(stream, relay, peer.ip(), &ctx).await
        }
        Request::Connect {
            target,
            mut pending,
        } => {
            // Bytes the application sent behind its request must not be lost.
            pending.extend_from_slice(stream.buffer());
            let socket = stream.into_inner();
            let stream = Prefixed::new(pending, socket);
            if inbound.sniffing.enabled {
                crate::relay_sniffed_tcp(
                    stream,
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
                crate::relay_plain_tcp(stream, origin).await
            }
        }
    }
}

/// Reads the proxy request and answers it, except for UDP ASSOCIATE.
///
/// Success is reported before the destination is reached, as Xray does.
async fn handshake<S>(stream: &mut BufReader<S>, inbound: &Inbound) -> Result<Request>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    use tokio::io::AsyncBufReadExt;
    let first = *stream.fill_buf().await?.first().context("closed at once")?;
    if inbound.protocol == Protocol::Socks && first == 5 {
        socks(stream, inbound).await
    } else {
        http(stream, inbound).await
    }
}

async fn socks<S>(stream: &mut BufReader<S>, inbound: &Inbound) -> Result<Request>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let _version = stream.read_u8().await?;
    let mut methods = vec![0; stream.read_u8().await?.into()];
    stream.read_exact(&mut methods).await?;
    let wanted = if inbound.accounts.is_empty() { 0 } else { 2 };
    if !methods.contains(&wanted) {
        stream.write_all(&[5, 0xff]).await?;
        stream.flush().await?;
        bail!("SOCKS client offers no accepted method");
    }
    stream.write_all(&[5, wanted]).await?;
    stream.flush().await?;
    if wanted == 2 {
        ensure!(stream.read_u8().await? == 1, "unknown SOCKS auth version");
        let mut user = vec![0; stream.read_u8().await?.into()];
        stream.read_exact(&mut user).await?;
        let mut pass = vec![0; stream.read_u8().await?.into()];
        stream.read_exact(&mut pass).await?;
        let allowed = inbound.allows(&user, &pass);
        stream.write_all(&[1, u8::from(!allowed)]).await?;
        stream.flush().await?;
        ensure!(allowed, "wrong SOCKS password");
    }
    let mut header = [0; 3];
    stream.read_exact(&mut header).await?;
    ensure!(header[0] == 5 && header[2] == 0, "invalid SOCKS request");
    let command = header[1];
    let target = read_socks_target(stream).await;
    match command {
        1 => {
            let target = target?;
            // The bound address is not known yet and no client needs it.
            stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            stream.flush().await?;
            Ok(Request::Connect {
                target,
                pending: Vec::new(),
            })
        }
        // The address a client announces for UDP is usually 0.0.0.0:0.
        3 if inbound.udp => Ok(Request::Associate),
        _ => {
            stream.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            stream.flush().await?;
            bail!("unsupported SOCKS command {command}")
        }
    }
}

async fn http<S>(stream: &mut BufReader<S>, inbound: &Inbound) -> Result<Request>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    use tokio::io::AsyncBufReadExt;
    let mut lines = Vec::new();
    let mut size = 0;
    loop {
        let mut line = Vec::new();
        let limit = (MAX_HEADER - size) as u64;
        (&mut *stream)
            .take(limit)
            .read_until(b'\n', &mut line)
            .await?;
        ensure!(line.ends_with(b"\n"), "truncated or oversized HTTP header");
        size += line.len();
        let line = String::from_utf8(line).context("HTTP header is not text")?;
        let line = line.trim_end_matches(['\r', '\n']).to_owned();
        if line.is_empty() {
            break;
        }
        lines.push(line);
    }
    let (request, headers) = lines.split_first().context("empty HTTP request")?;
    let mut parts = request.split(' ');
    let (Some(method), Some(uri), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        bail!("invalid HTTP request line");
    };
    ensure!(version.starts_with("HTTP/1."), "unsupported HTTP version");
    if !inbound.accounts.is_empty() && !headers.iter().any(|line| authorized(line, inbound)) {
        stream
            .write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\n\
                  Proxy-Authenticate: Basic realm=\"proxy\"\r\nContent-Length: 0\r\n\
                  Connection: close\r\n\r\n",
            )
            .await?;
        stream.flush().await?;
        bail!("HTTP proxy request without credentials");
    }
    if method.eq_ignore_ascii_case("CONNECT") {
        let target = authority(uri, None)?;
        stream
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await?;
        stream.flush().await?;
        return Ok(Request::Connect {
            target,
            pending: Vec::new(),
        });
    }
    // A plain request names the whole URL; the server expects only its path.
    let rest = uri
        .strip_prefix("http://")
        .context("not an HTTP proxy request")?;
    let (host, path) = match rest.find(['/', '?']) {
        Some(index) => rest.split_at(index),
        None => (rest, "/"),
    };
    let target = authority(host, Some(80))?;
    let slash = if path.starts_with('?') { "/" } else { "" };
    let mut head = format!("{method} {slash}{path} {version}\r\n");
    for line in headers {
        let name = line.split(':').next().unwrap_or_default();
        let hop = ["proxy-authorization", "proxy-connection", "connection"];
        if !hop.iter().any(|skip| name.eq_ignore_ascii_case(skip)) {
            head.push_str(line);
            head.push_str("\r\n");
        }
    }
    // One request per connection: the next one may name another server.
    head.push_str("Connection: close\r\n\r\n");
    Ok(Request::Connect {
        target,
        pending: head.into_bytes(),
    })
}

fn authorized(line: &str, inbound: &Inbound) -> bool {
    let Some((name, value)) = line.split_once(':') else {
        return false;
    };
    let value = value.trim();
    name.eq_ignore_ascii_case("proxy-authorization")
        && value
            .split_once(' ')
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("basic"))
            .and_then(|(_, encoded)| STANDARD.decode(encoded.trim()).ok())
            .is_some_and(|decoded| {
                let mut pair = decoded.splitn(2, |byte| *byte == b':');
                let user = pair.next().unwrap_or_default();
                pair.next().is_some_and(|pass| inbound.allows(user, pass))
            })
}

fn authority(text: &str, default_port: Option<u16>) -> Result<Target> {
    let authority: http::uri::Authority = text.parse().context("invalid destination")?;
    let port = authority
        .port_u16()
        .or(default_port)
        .context("destination port is missing")?;
    let host = authority
        .host()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let host = match host.parse::<IpAddr>() {
        Ok(ip) => Host::Ip(ip),
        Err(_) => Host::Name(validate_domain(host)?.to_ascii_lowercase()),
    };
    ensure!(port != 0, "invalid destination port");
    Ok(Target { host, port })
}

/// Relays SOCKS UDP datagrams for as long as the control connection stays open.
async fn associate(
    mut control: impl AsyncRead + Unpin,
    socket: UdpSocket,
    client: IpAddr,
    ctx: &ContextInfo<'_>,
) -> Result<()> {
    let (packets, packet_rx) = mpsc::channel::<Packet>(32);
    let (reply_tx, mut replies) = mpsc::channel::<Packet>(32);
    let pump = async {
        let mut data = vec![0; MAX_DATAGRAM];
        let mut source = None;
        loop {
            tokio::select! {
                received = socket.recv_from(&mut data) => {
                    let (size, from) = received?;
                    // Only the application that opened the association may use it.
                    if canonical_address(from).ip() != client
                        || size < 4
                        || data[..3] != [0, 0, 0]
                    {
                        continue;
                    }
                    let mut body = &data[3..size];
                    let Ok(target) = read_socks_target(&mut body).await else {
                        continue;
                    };
                    source = Some(from);
                    let packet = Packet { target, data: body.to_vec() };
                    if packets.send(packet).await.is_err() {
                        break;
                    }
                }
                reply = replies.recv() => {
                    let Some(reply) = reply else { break };
                    let Some(source) = source else { continue };
                    let mut wire = vec![0, 0, 0];
                    put_socks_target(&mut wire, &reply.target)?;
                    wire.extend_from_slice(&reply.data);
                    // A datagram the application cannot take is simply lost.
                    let _ = socket.send_to(&wire, source).await;
                }
            }
        }
        Ok::<_, anyhow::Error>(())
    };
    let closed = async {
        let mut sink = [0; 64];
        while control.read(&mut sink).await? != 0 {}
        Ok::<_, anyhow::Error>(())
    };
    tokio::select! {
        result = pump => result,
        result = closed => result,
        result = udp::relay_packets(packet_rx, reply_tx, ctx) => result,
    }
}

/// A stream whose first bytes were already read from the socket.
struct Prefixed {
    prefix: bytes::Bytes,
    socket: TcpStream,
}

impl Prefixed {
    fn new(prefix: Vec<u8>, socket: TcpStream) -> Self {
        Self {
            prefix: prefix.into(),
            socket,
        }
    }
}

impl AsyncRead for Prefixed {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use bytes::Buf;
        if !self.prefix.is_empty() {
            let size = self.prefix.len().min(buffer.remaining());
            buffer.put_slice(&self.prefix[..size]);
            self.prefix.advance(size);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.socket).poll_read(cx, buffer)
    }
}

impl AsyncWrite for Prefixed {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.socket).poll_write(cx, data)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.socket).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inbound(json: serde_json::Value) -> Inbound {
        Inbound::parse(json).unwrap()
    }

    /// Feeds `sent` to the handshake; returns its result and what it answered.
    async fn run(inbound: &Inbound, sent: &[u8]) -> (Result<Request>, Vec<u8>) {
        let (mut application, proxy) = tokio::io::duplex(64 * 1024);
        application.write_all(sent).await.unwrap();
        application.shutdown().await.unwrap();
        let mut stream = BufReader::new(proxy);
        let result = handshake(&mut stream, inbound).await;
        drop(stream);
        let mut answer = Vec::new();
        application.read_to_end(&mut answer).await.unwrap();
        (result, answer)
    }

    fn connect(host: &str, port: u16, pending: &str) -> Request {
        let host = match host.parse() {
            Ok(ip) => Host::Ip(ip),
            Err(_) => Host::Name(host.into()),
        };
        Request::Connect {
            target: Target { host, port },
            pending: pending.into(),
        }
    }

    #[test]
    fn listens_on_loopback_unless_told_otherwise() {
        let parsed = inbound(serde_json::json!({"protocol": "socks", "port": 1080}));
        assert_eq!(parsed.address, "127.0.0.1:1080".parse().unwrap());
        assert!(!parsed.udp);
    }

    #[tokio::test]
    async fn socks_connect_to_a_name() {
        let socks = inbound(serde_json::json!({"protocol": "socks", "port": 1}));
        let sent = b"\x05\x01\x00\x05\x01\x00\x03\x0bexample.com\x01\xbb";
        let (request, answer) = run(&socks, sent).await;
        assert_eq!(request.unwrap(), connect("example.com", 443, ""));
        assert_eq!(answer, b"\x05\x00\x05\x00\x00\x01\0\0\0\0\0\0");
    }

    #[tokio::test]
    async fn socks_password_is_required_and_checked() {
        let socks = inbound(
            serde_json::json!({"protocol": "socks", "port": 1, "settings":
            {"auth": "password", "accounts": [{"user": "u", "pass": "secret"}]}}),
        );
        let (request, answer) = run(&socks, b"\x05\x01\x00").await;
        assert!(request.is_err());
        assert_eq!(answer, b"\x05\xff");
        let (request, answer) = run(&socks, b"\x05\x01\x02\x01\x01u\x05wrong").await;
        assert!(request.is_err());
        assert_eq!(answer, b"\x05\x02\x01\x01");
        let sent = b"\x05\x01\x02\x01\x01u\x06secret\x05\x01\x00\x01\x01\x02\x03\x04\x00\x50";
        let (request, _) = run(&socks, sent).await;
        assert_eq!(request.unwrap(), connect("1.2.3.4", 80, ""));
    }

    #[tokio::test]
    async fn udp_associate_needs_udp_enabled() {
        let sent = b"\x05\x01\x00\x05\x03\x00\x01\0\0\0\0\0\0";
        let off = inbound(serde_json::json!({"protocol": "socks", "port": 1}));
        let (request, answer) = run(&off, sent).await;
        assert!(request.is_err());
        assert_eq!(answer[2..4], [5, 7]);
        let on = inbound(serde_json::json!(
            {"protocol": "socks", "port": 1, "settings": {"udp": true}}
        ));
        assert_eq!(run(&on, sent).await.0.unwrap(), Request::Associate);
    }

    #[tokio::test]
    async fn http_connect_also_on_a_socks_port() {
        for protocol in ["http", "socks"] {
            let proxy = inbound(serde_json::json!({"protocol": protocol, "port": 1}));
            let sent = b"CONNECT [::1]:8443 HTTP/1.1\r\nHost: x\r\n\r\n";
            let (request, answer) = run(&proxy, sent).await;
            assert_eq!(request.unwrap(), connect("::1", 8443, ""));
            assert_eq!(answer, b"HTTP/1.1 200 Connection established\r\n\r\n");
        }
    }

    #[tokio::test]
    async fn plain_http_is_rewritten_for_the_origin() {
        let proxy = inbound(serde_json::json!({"protocol": "http", "port": 1}));
        let sent = b"GET http://Example.com?q=1 HTTP/1.1\r\nHost: Example.com\r\n\
            Proxy-Connection: keep-alive\r\nAccept: */*\r\n\r\n";
        let (request, answer) = run(&proxy, sent).await;
        let head = "GET /?q=1 HTTP/1.1\r\nHost: Example.com\r\nAccept: */*\r\n\
            Connection: close\r\n\r\n";
        assert_eq!(request.unwrap(), connect("example.com", 80, head));
        assert!(answer.is_empty());
    }

    #[tokio::test]
    async fn http_password_is_required_and_not_forwarded() {
        let proxy = inbound(
            serde_json::json!({"protocol": "http", "port": 1, "settings":
            {"accounts": [{"user": "u", "pass": "secret"}]}}),
        );
        let (request, answer) = run(&proxy, b"CONNECT a.test:443 HTTP/1.1\r\n\r\n").await;
        assert!(request.is_err());
        assert!(answer.starts_with(b"HTTP/1.1 407"));
        let sent = b"GET http://a.test:8080/x HTTP/1.1\r\n\
            Proxy-Authorization: Basic dTpzZWNyZXQ=\r\n\r\n";
        let (request, _) = run(&proxy, sent).await;
        let head = "GET /x HTTP/1.1\r\nConnection: close\r\n\r\n";
        assert_eq!(request.unwrap(), connect("a.test", 8080, head));
    }
}
