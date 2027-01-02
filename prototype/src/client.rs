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
use tokio::sync::mpsc;
use tokio::time::timeout;
use uuid::Uuid;

use crate::backend::{Backend, Flow};
use crate::egress::{put_socks_target, read_socks_target};
use crate::routing::{Host, Target, validate_domain};
use crate::sniff::{Detected, Sniffing};
use crate::state::Traffic;
use crate::udp::{self, ContextInfo, Packet};
use crate::{CONNECT_TIMEOUT, canonical_address};

const MAX_HEADER: usize = 16 * 1024;
const MAX_DATAGRAM: usize = 65_535;

pub struct Inbound {
    pub tag: String,
    /// Every listener, in ascending port order.
    pub addresses: Vec<SocketAddr>,
    protocol: Protocol,
    accounts: Vec<Account>,
    udp: bool,
    udp_ip: Option<IpAddr>,
    pub(crate) socket_options: crate::config::SocketOptions,
    pub(crate) sniffing: Sniffing,
}

#[derive(Clone, Copy, PartialEq)]
enum Protocol {
    Socks,
    Http,
}

#[derive(Deserialize)]
struct Account {
    user: String,
    #[serde(default)]
    pass: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Profile {
    protocol: String,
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
    #[serde(default)]
    auth: String,
    #[serde(default)]
    users: Vec<Account>,
    #[serde(default)]
    accounts: Option<Vec<Account>>,
    #[serde(default)]
    udp: bool,
    #[serde(default)]
    ip: Option<String>,
    #[serde(default)]
    user_level: u32,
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
        let _ = settings.user_level;
        // Xray: when `accounts` is set it takes precedence over `users`.
        let configured = settings.accounts.unwrap_or(settings.users);
        let accounts = match (protocol, settings.auth.as_str()) {
            (Protocol::Socks, "noauth") => Vec::new(),
            (Protocol::Socks, "password") => {
                ensure!(!configured.is_empty(), "SOCKS accounts are missing");
                configured
            }
            (Protocol::Socks, "") => configured,
            (Protocol::Http, "noauth") => Vec::new(),
            (Protocol::Http, "password") => {
                ensure!(!configured.is_empty(), "HTTP accounts are missing");
                configured
            }
            (Protocol::Http, "") => configured,
            _ => bail!("unsupported local inbound authentication"),
        };
        if protocol == Protocol::Socks {
            for account in &accounts {
                ensure!(
                    account.user.len() <= 255 && account.pass.len() <= 255,
                    "SOCKS credentials exceed 255 bytes"
                );
            }
        }
        ensure!(!profile.port.is_empty(), "invalid local inbound port");
        let listen =
            crate::config::listen_ip(profile.listen.as_deref(), Ipv4Addr::LOCALHOST.into())
                .context("invalid local listen IP")?;
        let addresses = profile
            .port
            .ports()
            .iter()
            .map(|port| SocketAddr::new(listen, *port))
            .collect();
        let socket_options = profile.stream_settings.sockopt;
        socket_options.warn_unimplemented_inbound("local socks/http inbound");
        Ok(Self {
            tag: profile.tag,
            // Xray's default is every address; a client proxy without a password
            // must not become an open proxy by omission.
            addresses,
            protocol,
            accounts,
            udp: settings.udp,
            udp_ip: settings
                .ip
                .as_deref()
                .and_then(|s| s.trim().parse::<IpAddr>().ok()),
            socket_options,
            sniffing: profile.sniffing.unwrap_or_default(),
        })
    }

    fn authenticate(&self, user: &[u8], pass: &[u8]) -> Option<String> {
        use subtle::ConstantTimeEq;
        // Visit every account (no early exit) so timing does not reveal which one matched.
        let mut matched = None;
        for account in &self.accounts {
            let ok = bool::from(
                account.user.as_bytes().ct_eq(user) & account.pass.as_bytes().ct_eq(pass),
            );
            if ok && matched.is_none() {
                matched = Some(account.user.clone());
            }
        }
        matched
    }
}

pub type LiveInbound = Arc<std::sync::RwLock<Arc<Inbound>>>;

pub async fn serve_live(
    listener: TcpListener,
    live: LiveInbound,
    backend: Arc<Backend>,
    traffic: Arc<Traffic>,
    shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let (tag, proto) = {
        let cur = live.read().unwrap();
        let proto = match cur.protocol {
            Protocol::Socks => "socks",
            Protocol::Http => "http",
        };
        (cur.tag.clone(), proto)
    };
    let mut acceptor =
        crate::inbound_pipeline::TcpAcceptor::new(listener, tag, proto, traffic.clone(), shutdown);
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
        let inbound = live.read().unwrap().clone();
        let (backend, traffic) = (backend.clone(), traffic.clone());
        tokio::spawn(async move {
            let _slot = accepted._slot;
            let _active = accepted._active;
            if let Err(error) =
                session(accepted.socket, accepted.peer, &inbound, &backend, traffic).await
            {
                crate::inbound_pipeline::log_inbound_error(
                    &inbound.tag,
                    proto,
                    Some(accepted.peer),
                    "session",
                    &error,
                );
            }
        });
    }
    Ok(())
}

struct Handshake {
    request: Request,
    user: String,
    /// UDP ASSOCIATE: the client port announced in the request (non-zero), if any.
    assoc_port: Option<u16>,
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
    let mut stream = BufReader::new(socket);
    let Handshake {
        request,
        user,
        assoc_port,
    } = timeout(CONNECT_TIMEOUT, handshake(&mut stream, inbound)).await??;
    let flow = Flow {
        inbound: &inbound.tag,
        email: &user,
        id: Uuid::nil(),
        route: 0,
        peer,
        listener,
    };
    match request {
        Request::Associate => {
            let bind_ip = inbound.udp_ip.unwrap_or_else(|| listener.ip());
            let relay = crate::address::bind_inbound_udp(
                SocketAddr::new(bind_ip, 0),
                &inbound.socket_options,
            )?;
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
            associate(stream, relay, peer.ip(), assoc_port, &ctx).await
        }
        Request::Connect {
            target,
            mut pending,
        } => {
            // Bytes the application sent behind its request must not be lost.
            pending.extend_from_slice(stream.buffer());
            let socket = stream.into_inner();
            if inbound.sniffing.enabled {
                crate::relay_sniffed_tcp_with_pending(
                    socket,
                    backend,
                    &target,
                    &inbound.sniffing,
                    flow,
                    traffic,
                    None,
                    None,
                    None,
                    pending,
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
                if pending.is_empty() {
                    crate::relay_plain_tcp(socket, origin).await
                } else {
                    crate::relay_plain_tcp(Prefixed::new(pending, socket), origin).await
                }
            }
        }
    }
}

/// Reads the proxy request and answers it, except for UDP ASSOCIATE.
///
/// Success is reported before the destination is reached, as Xray does.
async fn handshake<S>(stream: &mut BufReader<S>, inbound: &Inbound) -> Result<Handshake>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    use tokio::io::AsyncBufReadExt;
    let first = *stream.fill_buf().await?.first().context("closed at once")?;
    if inbound.protocol == Protocol::Socks && first == 5 {
        socks(stream, inbound).await
    } else if inbound.protocol == Protocol::Socks && first == 4 {
        socks4(stream, inbound).await
    } else {
        http(stream, inbound).await
    }
}

async fn read_c_string<S: AsyncRead + Unpin>(stream: &mut S, max: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let b = stream.read_u8().await?;
        if b == 0 {
            return Ok(out);
        }
        ensure!(out.len() < max, "SOCKS4 field exceeds limit");
        out.push(b);
    }
}

async fn socks4<S>(stream: &mut BufReader<S>, inbound: &Inbound) -> Result<Handshake>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut head = [0u8; 8];
    stream.read_exact(&mut head).await?;
    ensure!(head[0] == 4, "invalid SOCKS4 version");
    if !inbound.accounts.is_empty() {
        stream.write_all(&[0, 0x5b, 0, 0, 0, 0, 0, 0]).await?;
        stream.flush().await?;
        bail!("SOCKS4 rejected when authentication is required");
    }
    let _userid = read_c_string(stream, 256).await?;
    let port = u16::from_be_bytes([head[2], head[3]]);
    let ip = [head[4], head[5], head[6], head[7]];
    let host = if ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] != 0 {
        let domain = read_c_string(stream, 256).await?;
        let name = std::str::from_utf8(&domain).context("SOCKS4a domain is not UTF-8")?;
        validate_domain(name)?;
        Host::Name(name.to_ascii_lowercase())
    } else {
        Host::Ip(Ipv4Addr::from(ip).into())
    };
    if head[1] != 1 {
        stream.write_all(&[0, 0x5b, 0, 0, 0, 0, 0, 0]).await?;
        stream.flush().await?;
        bail!("unsupported SOCKS4 command {}", head[1]);
    }
    ensure!(port != 0, "invalid SOCKS4 destination port");
    stream.write_all(&[0, 0x5a, 0, 0, 0, 0, 0, 0]).await?;
    stream.flush().await?;
    Ok(Handshake {
        request: Request::Connect {
            target: Target { host, port },
            pending: Vec::new(),
        },
        user: String::new(),
        assoc_port: None,
    })
}

async fn socks<S>(stream: &mut BufReader<S>, inbound: &Inbound) -> Result<Handshake>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let _version = stream.read_u8().await?;
    let nmethods = usize::from(stream.read_u8().await?);
    let mut methods_buf = [0u8; 255];
    let methods = &mut methods_buf[..nmethods];
    stream.read_exact(methods).await?;
    let wanted = if inbound.accounts.is_empty() { 0 } else { 2 };
    if !methods.contains(&wanted) {
        stream.write_all(&[5, 0xff]).await?;
        stream.flush().await?;
        bail!("SOCKS client offers no accepted method");
    }
    stream.write_all(&[5, wanted]).await?;
    stream.flush().await?;
    let mut authed_user = String::new();
    if wanted == 2 {
        let auth_ver = stream.read_u8().await?;
        ensure!(matches!(auth_ver, 1 | 5), "unknown SOCKS auth version");
        let mut user = vec![0; stream.read_u8().await?.into()];
        stream.read_exact(&mut user).await?;
        let mut pass = vec![0; stream.read_u8().await?.into()];
        stream.read_exact(&mut pass).await?;
        let matched = inbound.authenticate(&user, &pass);
        if let Some(username) = matched {
            stream.write_all(&[1, 0]).await?;
            stream.flush().await?;
            authed_user = username;
        } else {
            stream.write_all(&[1, 0xff]).await?;
            stream.flush().await?;
            bail!("wrong SOCKS password");
        }
    }
    let mut header = [0; 3];
    stream.read_exact(&mut header).await?;
    ensure!(header[0] == 5 && header[2] == 0, "invalid SOCKS request");
    let command = header[1];
    // Unsupported commands are answered at once, without waiting for an address.
    if !(command == 1 || (command == 3 && inbound.udp)) {
        stream.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        stream.flush().await?;
        bail!("unsupported SOCKS command {command}");
    }
    let target = read_socks_target(stream).await;
    match command {
        1 => {
            let target = target?;
            // The bound address is not known yet and no client needs it.
            stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            stream.flush().await?;
            Ok(Handshake {
                request: Request::Connect {
                    target,
                    pending: Vec::new(),
                },
                user: authed_user,
                assoc_port: None,
            })
        }
        // The address a client announces for UDP is usually 0.0.0.0:0; a concrete
        // port pins the source port of the client's datagrams (Xray does the same).
        3 if inbound.udp => Ok(Handshake {
            request: Request::Associate,
            user: authed_user,
            assoc_port: target.ok().map(|t| t.port).filter(|p| *p != 0),
        }),
        _ => {
            stream.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            stream.flush().await?;
            bail!("unsupported SOCKS command {command}")
        }
    }
}

async fn http<S>(stream: &mut BufReader<S>, inbound: &Inbound) -> Result<Handshake>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    use tokio::io::AsyncBufReadExt;
    let mut lines: Vec<Vec<u8>> = Vec::new();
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
        while matches!(line.last(), Some(b'\r' | b'\n')) {
            line.pop();
        }
        if line.is_empty() {
            break;
        }
        if !lines.is_empty() {
            // obs-fold and bare CR could hide a hop-by-hop/credential header.
            ensure!(
                !matches!(line[0], b' ' | b'\t') && !line.contains(&b'\r'),
                "malformed HTTP header line"
            );
        }
        lines.push(line);
    }
    let (request, headers) = lines.split_first().context("empty HTTP request")?;
    if let Err(error) = validate_http_framing(headers) {
        stream
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await?;
        stream.flush().await?;
        return Err(error);
    }
    let request = std::str::from_utf8(request).context("HTTP request line is not text")?;
    ensure!(
        !request
            .bytes()
            .any(|byte| matches!(byte, b'\r' | b'\n' | 0)),
        "invalid HTTP request line"
    );
    let mut parts = request.split(' ');
    let (Some(method), Some(uri), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        bail!("invalid HTTP request line");
    };
    ensure!(parts.next().is_none(), "invalid HTTP request line");
    ensure!(
        method
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)),
        "invalid HTTP method"
    );
    ensure!(
        !uri.bytes().any(|byte| byte <= 0x20 || byte == 0x7f),
        "invalid HTTP request target"
    );
    ensure!(
        matches!(version, "HTTP/1.0" | "HTTP/1.1"),
        "unsupported HTTP version"
    );
    let authed_user = if inbound.accounts.is_empty() {
        String::new()
    } else if let Some(user) = headers.iter().find_map(|line| authorized(line, inbound)) {
        user
    } else {
        stream
            .write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\n\
                  Proxy-Authenticate: Basic realm=\"proxy\"\r\nContent-Length: 0\r\n\
                  Connection: close\r\n\r\n",
            )
            .await?;
        stream.flush().await?;
        bail!("HTTP proxy request without credentials");
    };
    if method.eq_ignore_ascii_case("CONNECT") {
        let target = authority(uri, None)?;
        stream
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await?;
        stream.flush().await?;
        return Ok(Handshake {
            request: Request::Connect {
                target,
                pending: Vec::new(),
            },
            user: authed_user,
            assoc_port: None,
        });
    }
    // A plain request names the whole URL; the server expects only its path.
    let rest = match uri.get(..7) {
        Some(scheme) if scheme.eq_ignore_ascii_case("http://") => &uri[7..],
        _ => bail!("not an HTTP proxy request"),
    };
    let (host, path) = match rest.find(['/', '?']) {
        Some(index) => rest.split_at(index),
        None => (rest, "/"),
    };
    let target = authority(host, Some(80))?;
    let slash = if path.starts_with('?') { "/" } else { "" };
    let mut head = format!("{method} {slash}{path} {version}\r\n").into_bytes();
    // Hop-by-hop headers (RFC 9110 7.6.1) plus every token named by `Connection:`.
    const STATIC_HOP_HEADERS: &[&[u8]] = &[
        b"proxy-authorization",
        b"proxy-authenticate",
        b"proxy-connection",
        b"connection",
        b"keep-alive",
        b"te",
        b"trailer",
        b"trailers",
        b"transfer-encoding",
        b"upgrade",
    ];
    let mut extra_hop: Vec<&[u8]> = Vec::new();
    for line in headers {
        if let Some(colon) = line.iter().position(|b| *b == b':') {
            if line[..colon].eq_ignore_ascii_case(b"connection") {
                for token in line[colon + 1..].split(|b| *b == b',') {
                    let token = token.trim_ascii();
                    // A client must not be able to strip framing or the host
                    // through `Connection`: that turns a valid CL into CL.0.
                    let protected = [
                        b"content-length".as_slice(),
                        b"transfer-encoding",
                        b"host",
                        b"trailer",
                        b"trailers",
                    ]
                    .iter()
                    .any(|name| token.eq_ignore_ascii_case(name));
                    if !token.is_empty() && !protected {
                        extra_hop.push(token);
                    }
                }
            }
        }
    }
    let mut host_sent = false;
    for line in headers {
        let name = line.split(|b| *b == b':').next().unwrap_or_default();
        if name.eq_ignore_ascii_case(b"host") {
            if host_sent {
                continue;
            }
            host_sent = true;
            // The origin is the one named in the URL, not whatever the client claims.
            head.extend_from_slice(b"Host: ");
            head.extend_from_slice(host.as_bytes());
            head.extend_from_slice(b"\r\n");
        } else if !STATIC_HOP_HEADERS
            .iter()
            .any(|skip| name.eq_ignore_ascii_case(skip))
            && !extra_hop.iter().any(|skip| name.eq_ignore_ascii_case(skip))
        {
            head.extend_from_slice(line);
            head.extend_from_slice(b"\r\n");
        }
    }
    if !host_sent {
        head.extend_from_slice(b"Host: ");
        head.extend_from_slice(host.as_bytes());
        head.extend_from_slice(b"\r\n");
    }
    // One request per connection: the next one may name another server.
    head.extend_from_slice(b"Connection: close\r\n\r\n");
    Ok(Handshake {
        request: Request::Connect {
            target,
            pending: head,
        },
        user: authed_user,
        assoc_port: None,
    })
}

/// RFC 9110 `tchar`: the characters a field-name token may contain.
fn is_http_tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Rejects request framing this proxy cannot safely relay. It forwards the
/// body untouched, so a chunked request would reach the origin with a header
/// the proxy did not decode; a second Content-Length is the classic smuggling
/// ambiguity. Every line must have a colon and a non-empty RFC 9110 token as
/// its field name: lenient downstream parsers may otherwise read delimiters or
/// control characters here differently from this proxy.
fn validate_http_framing(headers: &[Vec<u8>]) -> Result<()> {
    let mut transfer_encoding = false;
    let mut content_length = 0usize;
    for line in headers {
        let Some(colon) = line.iter().position(|byte| *byte == b':') else {
            bail!("malformed HTTP header line without colon");
        };
        let name = &line[..colon];
        ensure!(
            !name.is_empty() && name.iter().copied().all(is_http_tchar),
            "malformed HTTP header name"
        );
        if name.eq_ignore_ascii_case(b"transfer-encoding") {
            transfer_encoding = true;
        } else if name.eq_ignore_ascii_case(b"content-length") {
            content_length += 1;
            let value = line[colon + 1..].trim_ascii();
            ensure!(
                !value.is_empty() && value.iter().all(u8::is_ascii_digit),
                "invalid Content-Length"
            );
        }
    }
    ensure!(
        !transfer_encoding,
        "HTTP proxy request uses Transfer-Encoding"
    );
    ensure!(
        content_length <= 1,
        "HTTP proxy request has duplicate Content-Length"
    );
    Ok(())
}

fn authorized(line: &[u8], inbound: &Inbound) -> Option<String> {
    let colon = line.iter().position(|b| *b == b':')?;
    let (name, value) = (&line[..colon], &line[colon + 1..]);
    if !name.eq_ignore_ascii_case(b"proxy-authorization") {
        return None;
    }
    let value = std::str::from_utf8(value).ok()?;
    let decoded = value
        .trim()
        .split_once(' ')
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("basic"))
        .and_then(|(_, encoded)| STANDARD.decode(encoded.trim()).ok())?;
    let mut pair = decoded.splitn(2, |byte| *byte == b':');
    let user = pair.next().unwrap_or_default();
    let pass = pair.next()?;
    inbound.authenticate(user, pass)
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

/// Whether a datagram from `from` may use the association: same IP as the TCP
/// control peer; the announced port (if any) for the first datagram, and
/// afterwards only the latched source address.
fn udp_source_allowed(
    from: SocketAddr,
    client: IpAddr,
    announced_port: Option<u16>,
    latched: Option<SocketAddr>,
) -> bool {
    if from.ip() != client {
        return false;
    }
    match latched {
        Some(source) => from == canonical_address(source),
        None => announced_port.is_none_or(|port| from.port() == port),
    }
}

/// Relays SOCKS UDP datagrams for as long as the control connection stays open.
async fn associate(
    mut control: impl AsyncRead + Unpin,
    socket: UdpSocket,
    client: IpAddr,
    announced_port: Option<u16>,
    ctx: &ContextInfo<'_>,
) -> Result<()> {
    let (packets, packet_rx) = mpsc::channel::<Packet>(32);
    let (reply_tx, mut replies) = mpsc::channel::<Packet>(32);
    let pump = async {
        let mut data = vec![0; MAX_DATAGRAM];
        let mut wire = Vec::with_capacity(2048);
        let mut source = None;
        loop {
            tokio::select! {
                received = socket.recv_from(&mut data) => {
                    let (size, from) = received?;
                    // Only the application that opened the association may use it, and
                    // only from one source port: the announced one, else the first seen.
                    if !udp_source_allowed(canonical_address(from), client, announced_port, source)
                        || size < 4
                        || data[..3] != [0, 0, 0]
                    {
                        continue;
                    }
                    let mut body = &data[3..size];
                    let Ok(target) = read_socks_target(&mut body).await else {
                        continue;
                    };
                    if body.is_empty() {
                        continue;
                    }
                    if source.is_none() {
                        source = Some(from);
                    }
                    let packet = Packet {
                        target,
                        data: bytes::Bytes::copy_from_slice(body),
                    };
                    if packets.send(packet).await.is_err() {
                        break;
                    }
                }
                reply = replies.recv() => {
                    let Some(reply) = reply else { break };
                    let Some(source) = source else { continue };
                    wire.clear();
                    wire.extend_from_slice(&[0, 0, 0]);
                    // A reply that cannot be encoded is dropped, not fatal.
                    if put_socks_target(&mut wire, &reply.target).is_err() {
                        continue;
                    }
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

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.socket).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.socket.is_write_vectored()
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

    #[test]
    fn stream_settings_sockopt_is_parsed() {
        let inbound = inbound(serde_json::json!({
            "protocol": "socks", "port": 1,
            "streamSettings": {"sockopt": {"mark": 5, "interface": "lo"}}
        }));
        assert_eq!(inbound.socket_options.mark, 5);
        assert_eq!(inbound.socket_options.interface, "lo");
    }

    /// Feeds `sent` to the handshake; returns its result and what it answered.
    async fn run(inbound: &Inbound, sent: &[u8]) -> (Result<Request>, Vec<u8>) {
        let (request, answer, _) = run_with_user(inbound, sent).await;
        (request, answer)
    }

    async fn run_with_user(inbound: &Inbound, sent: &[u8]) -> (Result<Request>, Vec<u8>, String) {
        let (mut application, proxy) = tokio::io::duplex(64 * 1024);
        application.write_all(sent).await.unwrap();
        application.shutdown().await.unwrap();
        let mut stream = BufReader::new(proxy);
        let result = handshake(&mut stream, inbound).await;
        drop(stream);
        let mut answer = Vec::new();
        application.read_to_end(&mut answer).await.unwrap();
        match result {
            Ok(h) => (Ok(h.request), answer, h.user),
            Err(e) => (Err(e), answer, String::new()),
        }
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
        assert_eq!(parsed.addresses[0], "127.0.0.1:1080".parse().unwrap());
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
        assert_eq!(answer, b"\x05\x02\x01\xff");
        let sent = b"\x05\x01\x02\x01\x01u\x06secret\x05\x01\x00\x01\x01\x02\x03\x04\x00\x50";
        let (request, _, user) = run_with_user(&socks, sent).await;
        assert_eq!(request.unwrap(), connect("1.2.3.4", 80, ""));
        assert_eq!(user, "u");
        // Xray auth version 5 is accepted on SOCKS5 password sub-negotiation too.
        let sent_v5 = b"\x05\x01\x02\x05\x01u\x06secret\x05\x01\x00\x01\x01\x02\x03\x04\x00\x50";
        let (request, _, user) = run_with_user(&socks, sent_v5).await;
        assert_eq!(request.unwrap(), connect("1.2.3.4", 80, ""));
        assert_eq!(user, "u");
    }

    #[tokio::test]
    async fn socks_users_alias_accounts_precedence_and_socks4_rejection() {
        let mixed = inbound(serde_json::json!({
            "protocol": "mixed",
            "port": 1,
            "listen": "",
            "settings": {"users": [{"user": "alice", "pass": "pw"}]}
        }));
        assert_eq!(mixed.addresses[0], "127.0.0.1:1".parse().unwrap());
        let (res, _) = run(&mixed, b"\x05\x01\x00").await;
        assert!(res.is_err(), "omitted auth with users must enforce auth");
        // SOCKS4 must be rejected when auth is enabled.
        let (res, ans) = run(&mixed, b"\x04\x01\x00\x50\x01\x02\x03\x04\x00").await;
        assert!(res.is_err());
        assert_eq!(ans, b"\x00\x5b\0\0\0\0\0\0");
        // `accounts` overrides `users`.
        let overridden = inbound(serde_json::json!({
            "protocol": "socks",
            "port": 1,
            "settings": {
                "users": [{"user": "old", "pass": "1"}],
                "accounts": [{"user": "new", "pass": "2"}]
            }
        }));
        let (res, _) = run(&overridden, b"\x05\x01\x02\x01\x03old\x011").await;
        assert!(res.is_err());
        let (res, _, user) = run_with_user(
            &overridden,
            b"\x05\x01\x02\x01\x03new\x012\x05\x01\x00\x01\x01\x02\x03\x04\x00\x50",
        )
        .await;
        assert!(res.is_ok());
        assert_eq!(user, "new");
    }

    #[tokio::test]
    async fn socks4a_connect_without_auth_succeeds() {
        let socks = inbound(serde_json::json!({"protocol": "socks", "port": 1}));
        let sent = b"\x04\x01\x01\xbb\x00\x00\x00\x01u\x00Example.com\x00";
        let (req, ans) = run(&socks, sent).await;
        assert_eq!(req.unwrap(), connect("example.com", 443, ""));
        assert_eq!(ans, b"\x00\x5a\0\0\0\0\0\0");
    }

    #[tokio::test]
    async fn socks_outbound_authenticates_with_socks_inbound() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let socks_in = Arc::new(inbound(serde_json::json!({
            "protocol": "socks",
            "port": addr.port(),
            "settings": {"auth": "password", "accounts": [{"user": "u1", "pass": "p:2"}]}
        })));
        let task = tokio::spawn(async move {
            let (sock, _) = server.accept().await.unwrap();
            let mut stream = BufReader::new(sock);
            handshake(&mut stream, &socks_in).await.unwrap()
        });
        let outbound: crate::routing::Outbound = serde_json::from_value(serde_json::json!({
            "tag": "s",
            "protocol": "socks",
            "settings": {"servers": [{"address": "127.0.0.1", "port": addr.port(),
                "users": [{"user": "u1", "pass": "p:2"}]}]}
        }))
        .unwrap();
        let crate::egress::Egress::Socks(proxy) = crate::egress::Egress::compile(outbound).unwrap()
        else {
            panic!("expected socks egress");
        };
        let target = Target {
            host: Host::Name("example.com".into()),
            port: 443,
        };
        let _stream = proxy.socks_connect(&target).await.unwrap();
        let hs = task.await.unwrap();
        assert_eq!(hs.user, "u1");
        assert_eq!(hs.request, connect("example.com", 443, ""));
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
        // Go's Request.Write always emits Host (request.Host = URL.Host, port kept).
        let head = "GET /x HTTP/1.1\r\nHost: a.test:8080\r\nConnection: close\r\n\r\n";
        assert_eq!(request.unwrap(), connect("a.test", 8080, head));
    }

    #[tokio::test]
    async fn plain_http_scheme_case_host_and_hop_headers() {
        let proxy = inbound(serde_json::json!({"protocol": "http", "port": 1}));
        let sent =
            b"GET HTTP://a.test/x HTTP/1.1\r\nHost: evil.test\r\nConnection: X-Secret, close\r\n\
            X-Secret: 1\r\nTE: trailers\r\nUpgrade: websocket\r\nAccept: */*\r\n\r\n";
        let (request, _) = run(&proxy, sent).await;
        let head = "GET /x HTTP/1.1\r\nHost: a.test\r\nAccept: */*\r\nConnection: close\r\n\r\n";
        assert_eq!(request.unwrap(), connect("a.test", 80, head));
        // Host is added when the client omitted it.
        let (request, _) = run(&proxy, b"GET http://a.test:81/ HTTP/1.1\r\n\r\n").await;
        let head = "GET / HTTP/1.1\r\nHost: a.test:81\r\nConnection: close\r\n\r\n";
        assert_eq!(request.unwrap(), connect("a.test", 81, head));
    }

    #[tokio::test]
    async fn http_rejects_transfer_encoding_and_ambiguous_content_length() {
        let proxy = inbound(serde_json::json!({"protocol": "http", "port": 1}));
        for sent in [
            b"POST http://a.test/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
                .as_slice(),
            b"POST http://a.test/ HTTP/1.1\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            b"POST http://a.test/ HTTP/1.1\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabcd",
            b"POST http://a.test/ HTTP/1.1\r\nContent-Length: nope\r\n\r\n",
        ] {
            let (request, answer) = run(&proxy, sent).await;
            assert!(
                request.is_err(),
                "{}",
                String::from_utf8_lossy(sent)
            );
            assert!(
                answer.starts_with(b"HTTP/1.1 400 "),
                "missing 400 for {}: {:?}",
                String::from_utf8_lossy(sent),
                answer
            );
        }
    }

    #[test]
    fn http_tchar_is_exactly_the_rfc_9110_token_set() {
        for byte in 0..=u8::MAX {
            let expected = byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte);
            assert_eq!(is_http_tchar(byte), expected, "{byte:#04x}");
        }
        for forbidden in [
            b' ', b'\t', b'\r', b'\n', 0x0b, 0x0c, b':', b'(', b')', b'<', b'>', b'@', b',', b';',
            b'\\', b'"', b'/', b'[', b']', b'?', b'=', b'{', b'}', 0x7f, 0x80, 0xff,
        ] {
            assert!(!is_http_tchar(forbidden), "{forbidden:#04x}");
        }
    }

    #[tokio::test]
    async fn http_rejects_non_tchar_and_colonless_header_names_with_400() {
        let proxy = inbound(serde_json::json!({"protocol": "http", "port": 1}));
        for sent in [
            b"POST http://a.test/ HTTP/1.1\r\nContent-Length\x0b: 0\r\n\r\n".as_slice(),
            b"POST http://a.test/ HTTP/1.1\r\nTransfer-Encoding\x0c: chunked\r\n\r\n",
            b"POST http://a.test/ HTTP/1.1\r\nX(Bad): 1\r\n\r\n",
            b"POST http://a.test/ HTTP/1.1\r\nX@Bad: 1\r\n\r\n",
            b"POST http://a.test/ HTTP/1.1\r\nX/Bad: 1\r\n\r\n",
            b"POST http://a.test/ HTTP/1.1\r\nX\x7fBad: 1\r\n\r\n",
            b"POST http://a.test/ HTTP/1.1\r\nX\x00Bad: 1\r\n\r\n",
            b"POST http://a.test/ HTTP/1.1\r\n: value\r\n\r\n",
            b"POST http://a.test/ HTTP/1.1\r\nHost\r\n\r\n",
            b"POST http://a.test/ HTTP/1.1\r\nX-No-Colon\r\nContent-Length: 0\r\n\r\n",
        ] {
            let (request, answer) = run(&proxy, sent).await;
            assert!(
                request.is_err(),
                "malformed field name was accepted: {:?}",
                sent.escape_ascii()
            );
            assert!(
                answer.starts_with(b"HTTP/1.1 400 "),
                "missing 400 for {:?}: {:?}",
                sent.escape_ascii(),
                answer
            );
        }
    }

    #[tokio::test]
    async fn http_forwards_valid_token_names_and_obs_text_values() {
        let proxy = inbound(serde_json::json!({"protocol": "http", "port": 1}));
        let sent = b"GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\n\
            X-Token!#$%&'*+-.^_`|~09: caf\xe9\r\n\r\n";
        let (request, answer) = run(&proxy, sent).await;
        assert!(answer.is_empty(), "unexpected response: {:?}", answer);
        let Request::Connect { pending, .. } = request.unwrap() else {
            panic!("expected a forward request");
        };
        let expected = b"X-Token!#$%&'*+-.^_`|~09: caf\xe9\r\n";
        assert!(
            pending
                .windows(expected.len())
                .any(|window| window == expected),
            "{:?}",
            pending.escape_ascii()
        );
        assert!(pending.ends_with(b"Connection: close\r\n\r\n"));
    }

    #[tokio::test]
    async fn connection_cannot_strip_request_framing() {
        let proxy = inbound(serde_json::json!({"protocol": "http", "port": 1}));
        let sent = b"POST http://a.test/ HTTP/1.1\r\nConnection: content-length\r\n\
            Content-Length: 4\r\n\r\nBODY";
        let (request, _) = run(&proxy, sent).await;
        let Request::Connect { pending, .. } = request.unwrap() else {
            panic!("expected a forward request");
        };
        let head = String::from_utf8_lossy(&pending).to_ascii_lowercase();
        assert!(head.contains("content-length: 4"), "{head}");
        assert!(head.contains("connection: close"), "{head}");
    }

    #[tokio::test]
    async fn http_request_line_rejects_bare_cr() {
        let proxy = inbound(serde_json::json!({"protocol": "http", "port": 1}));
        let sent = b"GET http://a.test/pa\rX-Evil: 1 HTTP/1.1\r\nHost: a.test\r\n\r\n";
        let (request, _) = run(&proxy, sent).await;
        assert!(request.is_err());
    }

    #[tokio::test]
    async fn http_accepts_non_utf8_header_and_rejects_obs_fold() {
        let proxy = inbound(serde_json::json!({"protocol": "http", "port": 1}));
        let sent = b"GET http://a.test/ HTTP/1.1\r\nCookie: caf\xe9\r\n\r\n";
        let (request, _) = run(&proxy, sent).await;
        match request.unwrap() {
            Request::Connect { pending, .. } => {
                assert!(pending.windows(6).any(|w| w == b"caf\xe9\r\n"));
                assert!(pending.ends_with(b"Connection: close\r\n\r\n"));
            }
            other => panic!("unexpected {other:?}"),
        }
        let folded =
            b"GET http://a.test/ HTTP/1.1\r\nX: 1\r\n Proxy-Authorization: Basic eDp5\r\n\r\n";
        assert!(run(&proxy, folded).await.0.is_err());
    }

    #[tokio::test]
    async fn socks_unsupported_command_answers_without_address() {
        let socks = inbound(serde_json::json!({"protocol": "socks", "port": 1}));
        // BIND (2) with no address bytes after the header.
        let (request, answer) = run(&socks, b"\x05\x01\x00\x05\x02\x00").await;
        assert!(request.is_err());
        assert_eq!(answer, b"\x05\x00\x05\x07\x00\x01\0\0\0\0\0\0");
    }

    #[test]
    fn udp_source_is_latched_and_port_pinned() {
        let ip: IpAddr = "10.0.0.2".parse().unwrap();
        let a: SocketAddr = "10.0.0.2:5000".parse().unwrap();
        let b: SocketAddr = "10.0.0.2:5001".parse().unwrap();
        let other: SocketAddr = "10.0.0.3:5000".parse().unwrap();
        assert!(udp_source_allowed(a, ip, None, None));
        assert!(!udp_source_allowed(other, ip, None, None));
        // after the first datagram other ports of the same IP are ignored
        assert!(udp_source_allowed(a, ip, None, Some(a)));
        assert!(!udp_source_allowed(b, ip, None, Some(a)));
        // announced port pins the first datagram too
        assert!(udp_source_allowed(a, ip, Some(5000), None));
        assert!(!udp_source_allowed(b, ip, Some(5000), None));
    }

    #[test]
    fn authenticate_matches_any_account() {
        let socks = inbound(
            serde_json::json!({"protocol": "socks", "port": 1, "settings":
            {"accounts": [{"user": "a", "pass": "1"}, {"user": "b", "pass": "2"}]}}),
        );
        assert_eq!(socks.authenticate(b"b", b"2").as_deref(), Some("b"));
        assert_eq!(socks.authenticate(b"a", b"1").as_deref(), Some("a"));
        assert!(socks.authenticate(b"a", b"2").is_none());
    }

    #[tokio::test]
    async fn xray_socks_udp_target_encoding() {
        let ipv6_target = Target::socket(
            "[0102:0304:0506:0708:0900:0102:0304:0506]:1024"
                .parse()
                .unwrap(),
        );
        let domain_target = Target {
            host: Host::Name("example.com".into()),
            port: 53,
        };
        let ipv4_target = Target::socket("127.0.0.1:8080".parse().unwrap());
        for target in [ipv6_target, domain_target, ipv4_target] {
            let mut packet = vec![0u8, 0, 0];
            put_socks_target(&mut packet, &target).unwrap();
            packet.push(b'a');
            assert_eq!(&packet[..3], &[0, 0, 0]);
            let mut rest = &packet[3..];
            let decoded = read_socks_target(&mut rest).await.unwrap();
            assert_eq!(decoded, target);
            assert_eq!(rest, b"a");
        }
    }

    #[tokio::test]
    async fn xray_socks_read_username_password_and_socks4_null() {
        let socks = inbound(serde_json::json!({
            "protocol": "socks",
            "port": 1,
            "settings": {"auth": "password", "accounts": [{"user": "a", "pass": "bc"}]}
        }));
        let valid = b"\x05\x01\x02\x05\x01a\x02bc\x05\x01\x00\x01\x7f\x00\x00\x01\x00\x50";
        let (req, _, user) = run_with_user(&socks, valid).await;
        assert_eq!(req.unwrap(), connect("127.0.0.1", 80, ""));
        assert_eq!(user, "a");

        // Truncated username length (0x18) fails
        let truncated = b"\x05\x01\x02\x05\x18a\x02bc";
        let (req, _) = run(&socks, truncated).await;
        assert!(req.is_err());

        // SOCKS4 read_c_string (TestReadUntilNull equivalent)
        let mut cursor = b"ab\0tail".as_slice();
        assert_eq!(read_c_string(&mut cursor, 256).await.unwrap(), b"ab");
        assert_eq!(cursor, b"tail");
        let mut unterminated = b"a".as_slice();
        assert!(read_c_string(&mut unterminated, 256).await.is_err());
    }

    #[test]
    fn xray_socks_and_http_config_shapes() {
        let socks = inbound(serde_json::json!({
            "protocol": "socks",
            "port": 1080,
            "listen": "127.0.0.1",
            "settings": {
                "auth": "password",
                "accounts": [{"user": "my-username", "pass": "my-password"}],
                "udp": false,
                "ip": "127.0.0.1",
                "userLevel": 1
            }
        }));
        assert!(matches!(socks.protocol, Protocol::Socks));
        assert!(!socks.udp);
        assert_eq!(
            socks
                .authenticate(b"my-username", b"my-password")
                .as_deref(),
            Some("my-username")
        );
        assert!(socks.authenticate(b"my-username", b"wrong").is_none());

        let http_in = inbound(serde_json::json!({
            "protocol": "http",
            "port": 8080,
            "settings": {
                "accounts": [{"user": "my-username", "pass": "my-password"}],
                "userLevel": 1
            }
        }));
        assert!(matches!(http_in.protocol, Protocol::Http));
        assert_eq!(
            http_in
                .authenticate(b"my-username", b"my-password")
                .as_deref(),
            Some("my-username")
        );
    }

    #[tokio::test]
    async fn http_rejects_https_scheme_in_non_connect_request() {
        let proxy = inbound(serde_json::json!({"protocol": "http", "port": 8080}));
        let (mut client, server) = tokio::io::duplex(2048);
        let task = tokio::spawn(async move {
            let mut reader = BufReader::new(server);
            handshake(&mut reader, &proxy).await
        });
        client
            .write_all(b"GET https://example.com/path HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        assert!(task.await.unwrap().is_err());
    }

    #[test]
    fn socks_empty_or_non_ip_udp_setting_does_not_fail_or_panic() {
        for bad_ip in ["", "   ", "not-an-ip", "localhost"] {
            let socks = inbound(serde_json::json!({
                "protocol": "socks",
                "port": 1080,
                "settings": {"auth": "noauth", "udp": true, "ip": bad_ip}
            }));
            assert!(socks.udp);
            assert_eq!(socks.udp_ip, None);
        }
        let valid = inbound(serde_json::json!({
            "protocol": "socks",
            "port": 1080,
            "settings": {"auth": "noauth", "udp": true, "ip": "127.0.0.1"}
        }));
        assert_eq!(valid.udp_ip, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    }
}
