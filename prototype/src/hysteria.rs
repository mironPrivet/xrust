//! Hysteria 2 inbound, following Xray's `proxy/hysteria` and
//! `transport/internet/hysteria`: one HTTP/3 request authenticates a QUIC
//! connection, whose streams then carry TCP and whose datagrams carry UDP.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::timeout;
use uuid::Uuid;

use crate::backend::{Backend, Flow};
use crate::masquerade::Masquerade;
use crate::quic::{self, Certificate, Certificates, Congestion, Params};
use crate::routing::{Host, Target};
use crate::sniff::{Detected, Sniffing};
use crate::state::{Traffic, User, user_key};
use crate::udp::{self, Activity, ContextInfo, Packet, until_idle};
use crate::udpmask::UdpMask;
use crate::{CONNECT_TIMEOUT, MAX_INBOUND_CONNECTIONS, canonical_address};

pub const ACCOUNT_TYPE: &str = "xray.proxy.hysteria.account.Account";

#[derive(Clone, PartialEq, prost::Message)]
pub struct Account {
    #[prost(string, tag = "1")]
    pub auth: String,
}

pub(crate) const STATUS_AUTH_OK: u16 = 233;
pub(crate) const FRAME_TCP_REQUEST: u64 = 0x401;
pub(crate) const MAX_ADDRESS: usize = 2048;
pub(crate) const MAX_PADDING: u64 = 4096;
const MAX_UDP_SESSIONS: usize = 1024;
const UDP_HEADER: usize = 8;

/// Accounts by their `auth`; a UUID is found without its route bytes.
pub type Users = RwLock<crate::state::UserMap<String, Client>>;

#[derive(Clone)]
pub struct Client {
    pub auth: String,
    pub user: User,
}

impl Client {
    pub fn new(auth: String, email: String) -> Result<Self> {
        ensure!(!auth.is_empty(), "empty Hysteria auth");
        Ok(Self {
            auth,
            user: User::new(email, "")?,
        })
    }

    pub fn key(auth: &str) -> String {
        match Uuid::parse_str(auth) {
            Ok(id) => user_key(id).to_string(),
            Err(_) => auth.to_owned(),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Profile {
    #[serde(default)]
    tag: String,
    #[serde(default)]
    port: crate::config::PortSpec,
    #[serde(default)]
    listen: Option<String>,
    settings: Settings,
    stream_settings: Stream,
    sniffing: Option<Sniffing>,
}

fn default_version() -> u8 {
    2
}

#[derive(Deserialize)]
struct Settings {
    #[serde(default = "default_version")]
    version: u8,
    #[serde(default)]
    clients: Option<Vec<ProfileClient>>,
    #[serde(default)]
    users: Vec<ProfileClient>,
}

#[derive(Clone, Deserialize)]
struct ProfileClient {
    auth: String,
    #[serde(default)]
    email: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Stream {
    network: String,
    #[serde(default)]
    security: String,
    tls_settings: Tls,
    #[serde(default)]
    hysteria_settings: HysteriaSettings,
    #[serde(default)]
    finalmask: Option<crate::finalmask::FinalMask>,
    #[serde(default)]
    sockopt: crate::config::SocketOptions,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Tls {
    certificates: Vec<Certificate>,
    #[serde(default)]
    reject_unknown_sni: bool,
    #[serde(default, rename = "serverName")]
    _server_name: String,
    // QUIC is TLS 1.3 and Hysteria is "h3", whatever is written.
    #[serde(default, rename = "alpn")]
    _alpn: Vec<String>,
    #[serde(default, rename = "minVersion")]
    _min_version: String,
    #[serde(default, rename = "maxVersion")]
    _max_version: String,
}

/// Xray's `HysteriaConfig`. Unknown names are ignored there and here (with a warning,
/// see `Inbound::parse`).
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct HysteriaSettings {
    version: u8,
    auth: String,
    udp_idle_timeout: u64,
    masquerade: crate::masquerade::Settings,
    /// Not in Xray 26.11.9 (its decoder ignores it), but a panel passes it on from
    /// Hysteria's own server option: congestion control ignores the bandwidth the
    /// client declares, so Brutal never starts and BBR carries the connection.
    ignore_client_bandwidth: bool,
    // Xray's flat masquerade keys; `masquerade` is this core's own spelling.
    masq_type: Option<String>,
    masq_file: Option<std::path::PathBuf>,
    masq_url: Option<String>,
    masq_url_rewrite_host: Option<bool>,
    masq_url_x_forwarded: Option<bool>,
    masq_url_insecure: Option<bool>,
    masq_string: Option<String>,
    masq_string_headers: Option<HashMap<String, String>>,
    masq_string_status_code: Option<i32>,
}

/// The names `HysteriaSettings` reads.
const HYSTERIA_SETTINGS: &[&str] = &[
    "version",
    "auth",
    "udpIdleTimeout",
    "masquerade",
    "ignoreClientBandwidth",
    // Xray's flat masquerade spelling, mapped in `Inbound::parse`.
    "masqType",
    "masqFile",
    "masqUrl",
    "masqUrlRewriteHost",
    "masqUrlXForwarded",
    "masqUrlInsecure",
    "masqString",
    "masqStringHeaders",
    "masqStringStatusCode",
];

/// The names `masquerade` reads, as Xray's `Masquerade`.
const MASQUERADE_SETTINGS: &[&str] = &[
    "type",
    "dir",
    "url",
    "rewriteHost",
    "xForwarded",
    "insecure",
    "content",
    "headers",
    "statusCode",
];

pub struct Inbound {
    pub tag: String,
    /// Every listener, in ascending port order.
    pub addresses: Vec<SocketAddr>,
    pub socket_options: crate::config::SocketOptions,
    pub users: Arc<Users>,
    /// One password for everybody, used while there are no accounts.
    auth: String,
    sniffing: Sniffing,
    certificates: Arc<Certificates>,
    udp_idle: Duration,
    masquerade: Arc<Masquerade>,
    congestion: Congestion,
    /// `ignoreClientBandwidth`: Brutal is left out, as when the client names no rate.
    ignore_client_bandwidth: bool,
    up: u64,
    down: u64,
    quic: Params,
    udp_mask: UdpMask,
    /// Shared by all QUIC connections of this inbound.
    defrag: Arc<DefragBudget>,
}

pub struct StartedInbound {
    pub endpoints: Vec<quinn::Endpoint>,
    pub tasks: Vec<tokio::task::JoinHandle<Result<()>>>,
}

/// Hysteria QUIC endpoints whose sockets are already bound. Used by reload to
/// validate a replacement listener before stopping the current one; sockets
/// for addresses still owned by the old listener are bound in `start`.
pub struct PreparedInbound {
    inbound: Arc<Inbound>,
    endpoints: HashMap<SocketAddr, quinn::Endpoint>,
}

impl PreparedInbound {
    pub fn inbound(&self) -> &Arc<Inbound> {
        &self.inbound
    }

    fn bind_address(&mut self, address: SocketAddr) -> Result<()> {
        if self.endpoints.contains_key(&address) {
            return Ok(());
        }
        let inbound = self.inbound.clone();
        let endpoint = quic::listen_with(
            address,
            inbound.server_config(Arc::default())?,
            &inbound.udp_mask,
            inbound.socket_options.mark as u32,
            &inbound.socket_options.interface,
            inbound.socket_options.v6only,
        )?;
        self.endpoints.insert(address, endpoint);
        Ok(())
    }

    pub fn start(
        mut self,
        backend: Arc<Backend>,
        traffic: Arc<Traffic>,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Result<StartedInbound> {
        let inbound = self.inbound.clone();
        // Bind addresses that were retained by the old listener after it has
        // stopped. Do this for every address before spawning even one loop.
        for address in &inbound.addresses {
            self.bind_address(*address)?;
        }
        let mut endpoints = Vec::with_capacity(inbound.addresses.len());
        for address in &inbound.addresses {
            if let Some(endpoint) = self.endpoints.remove(address) {
                endpoints.push(endpoint);
            }
        }
        let mut handles = Vec::new();
        for endpoint in endpoints.clone() {
            let inbound = inbound.clone();
            let backend = backend.clone();
            let traffic = traffic.clone();
            let shutdown = shutdown.clone();
            handles.push(tokio::spawn(async move {
                crate::log::info(
                    "proxy/hysteria/inbound",
                    &format!(
                        "listening UDP on {} [{}]",
                        endpoint.local_addr()?,
                        crate::state::display_tag(&inbound.tag)
                    ),
                );
                let slots = Arc::new(tokio::sync::Semaphore::new(MAX_INBOUND_CONNECTIONS));
                let counters = traffic.metrics.inbound_counters(&inbound.tag, "hysteria2");
                let mut shutdown = crate::inbound_pipeline::ShutdownToken::new(shutdown);
                loop {
                    let incoming = tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => return Ok(()),
                        next = endpoint.accept() => {
                            let Some(incoming) = next else {
                                break;
                            };
                            incoming
                        }
                    };
                    let peer = canonical_address(incoming.remote_address());
                    if crate::tblocker::registry().is_ip_banned(peer.ip()) {
                        incoming.refuse();
                        continue;
                    }
                    let Ok(slot) = slots.clone().try_acquire_owned() else {
                        incoming.refuse();
                        continue;
                    };
                    let active = traffic.metrics.track_connection(&counters);
                    let (inbound, backend, traffic) =
                        (inbound.clone(), backend.clone(), traffic.clone());
                    let listener = canonical_address(endpoint.local_addr()?);
                    tokio::spawn(async move {
                        let _slot = slot;
                        let _active = active;
                        let tag = inbound.tag.clone();
                        if let Err(error) =
                            connection(incoming, listener, inbound, backend, traffic).await
                        {
                            crate::inbound_pipeline::log_inbound_error(
                                &tag,
                                "hysteria2",
                                Some(peer),
                                "session",
                                &error,
                            );
                        }
                    });
                }
                bail!("Hysteria endpoint closed")
            }));
        }
        Ok(StartedInbound {
            endpoints,
            tasks: handles,
        })
    }
}

impl Inbound {
    pub fn parse(value: serde_json::Value) -> Result<Self> {
        let what = format!(
            "Hysteria inbound {}",
            value["tag"].as_str().unwrap_or("untagged")
        );
        let hysteria = value.pointer("/streamSettings/hysteriaSettings");
        crate::config::warn_unknown_fields(hysteria, HYSTERIA_SETTINGS, &what);
        crate::config::warn_unknown_fields(
            hysteria.and_then(|settings| settings.get("masquerade")),
            MASQUERADE_SETTINGS,
            &format!("{what} masquerade"),
        );
        let profile: Profile =
            serde_json::from_value(value).context("unsupported Hysteria inbound")?;
        let stream = profile.stream_settings;
        let socket_options = stream.sockopt;
        let mut settings = stream.hysteria_settings;
        let mut masquerade = std::mem::take(&mut settings.masquerade);
        masquerade.apply_hysteria_masq(
            settings.masq_type.as_deref(),
            settings.masq_file.as_deref(),
            settings.masq_url.as_deref(),
            settings.masq_url_rewrite_host,
            settings.masq_url_x_forwarded,
            settings.masq_url_insecure,
            settings.masq_string.as_deref(),
            settings.masq_string_headers.as_ref(),
            settings.masq_string_status_code,
        )?;
        ensure!(
            profile.settings.version == 2 && matches!(settings.version, 0 | 2),
            "only Hysteria version 2 is supported"
        );
        ensure!(
            matches!(stream.network.as_str(), "hysteria" | "hysteria2") && stream.security == "tls",
            "Hysteria needs the hysteria transport with TLS"
        );
        ensure!(!profile.port.is_empty(), "inbound without a port");
        ensure!(
            matches!(settings.udp_idle_timeout, 0 | 2..=600),
            "udpIdleTimeout must be between 2 and 600"
        );
        let mask = stream.finalmask.unwrap_or_default();
        let udp_mask = UdpMask::compile(&mask.udp, false)?;
        let quic = mask.quic_params.unwrap_or_default();
        let (up, down) = (quic.up()?, quic.down()?);
        let congestion = quic.congestion(Congestion::Brutal)?;
        let mut users = HashMap::new();
        for account in profile.settings.clients.unwrap_or(profile.settings.users) {
            let client = Client::new(account.auth, account.email)?;
            ensure!(
                users.insert(Client::key(&client.auth), client).is_none(),
                "duplicate Hysteria auth"
            );
        }
        let mut certificates = stream.tls_settings.certificates;
        ensure!(
            certificates.len() == 1,
            "expected one inbound TLS certificate"
        );
        let certificates = Certificates::new(
            certificates.pop().unwrap(),
            stream.tls_settings.reject_unknown_sni,
        )?;
        let listen =
            crate::config::listen_ip(profile.listen.as_deref(), IpAddr::V4(Ipv4Addr::UNSPECIFIED))
                .context("invalid Hysteria listen address")?;
        let addresses = profile
            .port
            .ports()
            .iter()
            .map(|port| SocketAddr::new(listen, *port))
            .collect();
        Ok(Self {
            tag: profile.tag,
            addresses,
            socket_options,
            users: Arc::new(RwLock::new(users.into())),
            auth: settings.auth,
            sniffing: profile.sniffing.unwrap_or_default(),
            certificates: Arc::new(certificates),
            udp_idle: Duration::from_secs(match settings.udp_idle_timeout {
                0 => 60,
                seconds => seconds,
            }),
            masquerade: Arc::new(Masquerade::compile(masquerade)?),
            congestion,
            ignore_client_bandwidth: settings.ignore_client_bandwidth,
            up,
            down,
            quic,
            udp_mask,
            defrag: Arc::new(DefragBudget::default()),
        })
    }

    pub(crate) fn udp_idle_seconds(&self) -> u64 {
        self.udp_idle.as_secs()
    }

    pub(crate) fn ignore_client_bandwidth(&self) -> bool {
        self.ignore_client_bandwidth
    }

    /// Brutal's rate in bytes per second for a client that can receive `receive`;
    /// 0 leaves the connection to BBR (Xray's hub.go).
    fn brutal_rate(&self, receive: u64) -> u64 {
        match self.congestion {
            Congestion::Brutal if self.up != 0 && receive != 0 && !self.ignore_client_bandwidth => {
                self.up.min(receive)
            }
            Congestion::ForceBrutal => self.up,
            _ => 0,
        }
    }

    fn authenticate(&self, auth: &str) -> Option<(Client, u16)> {
        let users = self.users.read().unwrap();
        // Xray reads a UUID's route bytes as it does for VLESS.
        let route = Uuid::parse_str(auth)
            .map(|id| u16::from_be_bytes([id.as_bytes()[6], id.as_bytes()[7]]))
            .unwrap_or(0);
        if users.is_empty() {
            return (!self.auth.is_empty() && auth == self.auth).then(|| {
                let client = Client::new(auth.to_owned(), String::new()).ok()?;
                Some((client, route))
            })?;
        }
        users
            .get(&Client::key(auth))
            .map(|client| (client.clone(), route))
    }

    /// The transport settings of one connection; `rate` is Brutal's, 0 for BBR.
    fn server_config(&self, rate: Arc<AtomicU64>) -> Result<quinn::ServerConfig> {
        let defaults = quic::Defaults {
            stream_window: 8 << 20,
            connection_window: 20 << 20,
            idle: 30,
            keep_alive: 0,
            streams: 1024,
        };
        let transport = self.quic.transport(&defaults, self.congestion, rate)?;
        quic::server_config(self.certificates.clone(), b"h3", transport)
    }

    #[allow(dead_code)]
    pub fn start(
        self,
        services: &mut JoinSet<Result<()>>,
        backend: Arc<Backend>,
        traffic: Arc<Traffic>,
    ) -> Result<()> {
        let (tx, rx) = tokio::sync::watch::channel(false);
        for handle in self.start_handles(backend, traffic, rx)?.tasks {
            let tx = tx.clone();
            services.spawn(async move {
                let _keep_tx = tx;
                handle.await?
            });
        }
        Ok(())
    }

    /// Binds the QUIC endpoints that are free now. Addresses in `deferred`
    /// belong to the old listener and are bound by [`PreparedInbound::start`]
    /// after it has stopped.
    pub(crate) fn prepare(self, deferred: &HashSet<SocketAddr>) -> Result<PreparedInbound> {
        let inbound = Arc::new(self);
        let mut prepared = PreparedInbound {
            inbound,
            endpoints: HashMap::new(),
        };
        let addresses = prepared.inbound.addresses.clone();
        for address in addresses {
            if !deferred.contains(&address) {
                prepared.bind_address(address)?;
            }
        }
        Ok(prepared)
    }

    pub fn start_handles(
        self,
        backend: Arc<Backend>,
        traffic: Arc<Traffic>,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Result<StartedInbound> {
        self.prepare(&HashSet::new())?
            .start(backend, traffic, shutdown)
    }
}

pub(crate) fn padding(min: usize, max: usize) -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut seed = [0; 2];
    let _ = aws_lc_rs::rand::fill(&mut seed);
    let mut bytes = vec![0; min + usize::from(u16::from_ne_bytes(seed)) % (max - min)];
    let _ = aws_lc_rs::rand::fill(&mut bytes);
    for byte in &mut bytes {
        *byte = ALPHABET[usize::from(*byte) % ALPHABET.len()];
    }
    String::from_utf8(bytes).expect("ASCII padding")
}

/// An authenticated connection.
struct Session {
    client: Client,
    route: u16,
    peer: SocketAddr,
    listener: SocketAddr,
    inbound: Arc<Inbound>,
    backend: Arc<Backend>,
    traffic: Arc<Traffic>,
}

impl Session {
    fn flow(&self) -> Flow<'_> {
        Flow {
            inbound: &self.inbound.tag,
            email: &self.client.user.email,
            id: Uuid::parse_str(&self.client.auth).unwrap_or(Uuid::nil()),
            route: self.route,
            peer: self.peer,
            listener: self.listener,
        }
    }
}

type H3 = h3::server::Connection<h3_quinn::Connection, Bytes>;

type H3Stream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Shows a visitor the masquerade.
async fn visit(
    request: http::Request<()>,
    stream: H3Stream,
    masquerade: Arc<Masquerade>,
    peer: IpAddr,
) -> Result<()> {
    let (mut send, receive) = stream.split();
    let (queue, body) = mpsc::channel(1);
    let _upload = AbortOnDrop(tokio::spawn(crate::masquerade::collect(receive, queue)));
    let response = masquerade.serve(request, body, peer).await?;
    let (head, mut body) = response.into_parts();
    send.send_response(http::Response::from_parts(head, ()))
        .await?;
    while let Some(data) = body.next().await? {
        send.send_data(data).await?;
    }
    send.finish().await?;
    Ok(())
}

/// Answers HTTP/3 as a web server would until a request authenticates.
async fn authenticate(
    http: &mut H3,
    inbound: &Inbound,
    rate: &AtomicU64,
    peer: IpAddr,
) -> Result<Option<(Client, u16)>> {
    let mut visits = JoinSet::new();
    loop {
        // A visitor browsing keeps the connection; QUIC's idle timeout ends the rest.
        let accepted = if visits.is_empty() {
            timeout(CONNECT_TIMEOUT, http.accept()).await?
        } else {
            tokio::select! {
                request = http.accept() => request,
                _ = visits.join_next() => continue,
            }
        };
        let Some(resolver) = accepted? else {
            return Ok(None);
        };
        let (request, mut stream) = timeout(CONNECT_TIMEOUT, resolver.resolve_request()).await??;
        // Go checks only r.Host (the :authority), never a separate Host header.
        let is_hysteria_host = request.uri().host() == Some("hysteria");
        let auth = (request.method() == http::Method::POST
            && is_hysteria_host
            && request.uri().path() == "/auth")
            .then(|| request.headers().get("hysteria-auth")?.to_str().ok())
            .flatten();
        let Some((client, route)) = auth.and_then(|auth| inbound.authenticate(auth)) else {
            let masquerade = inbound.masquerade.clone();
            visits.spawn(async move {
                if let Err(error) = visit(request, stream, masquerade, peer).await {
                    crate::log::emit(
                        crate::log::session_level(&error),
                        "proxy/hysteria/inbound",
                        &format!("masquerade request failed: {error:#}"),
                    );
                }
            });
            continue;
        };
        // What the client can receive caps what Brutal may send.
        let receive: u64 = request
            .headers()
            .get("hysteria-cc-rx")
            .and_then(|value| value.to_str().ok()?.parse().ok())
            .unwrap_or(0);
        rate.store(inbound.brutal_rate(receive), Relaxed);
        let response = http::Response::builder()
            .status(STATUS_AUTH_OK)
            .header("hysteria-udp", "true")
            // 0 tells the client the server takes no declared rate, so it runs BBR too.
            .header(
                "hysteria-cc-rx",
                if inbound.ignore_client_bandwidth { 0 } else { inbound.down },
            )
            .header("hysteria-padding", padding(256, 2048));
        stream.send_response(response.body(())?).await?;
        stream.finish().await?;
        return Ok(Some((client, route)));
    }
}

async fn connection(
    incoming: quinn::Incoming,
    listener: SocketAddr,
    inbound: Arc<Inbound>,
    backend: Arc<Backend>,
    traffic: Arc<Traffic>,
) -> Result<()> {
    let rate = Arc::new(AtomicU64::new(0));
    let config = Arc::new(inbound.server_config(rate.clone())?);
    let connection = timeout(CONNECT_TIMEOUT, incoming.accept_with(config)?).await??;
    let peer = canonical_address(connection.remote_address());
    // Held for the connection's life: dropping it would close the connection.
    let mut http: H3 = h3::server::builder()
        .send_grease(false)
        .build(h3_quinn::Connection::new(connection.clone()))
        .await?;
    let Some((client, route)) = authenticate(&mut http, &inbound, &rate, peer.ip()).await? else {
        return Ok(());
    };
    let session = Arc::new(Session {
        client,
        route,
        peer,
        listener,
        inbound,
        backend,
        traffic,
    });
    let _online = session
        .traffic
        .track_online(&session.client.user.email, session.peer.ip());
    let mut streams = JoinSet::new();
    let tcp = async {
        loop {
            tokio::select! {
                stream = connection.accept_bi() => {
                    let (send, receive) = stream?;
                    let session = session.clone();
                    streams.spawn(async move {
                        if let Err(error) = tcp_stream(send, receive, &session).await {
                            crate::log::emit(
                                crate::log::session_level(&error),
                                "proxy/hysteria/inbound",
                                &format!("stream closed: {error:#}"),
                            );
                        }
                    });
                }
                Some(_) = streams.join_next() => {}
            }
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    };
    let result = tokio::select! {
        result = tcp => result,
        result = udp_sessions(&connection, &session) => result,
        _ = session.client.user.revoked() => Ok(()),
    };
    // HTTP/3's "no error".
    connection.close(0x100u32.into(), b"");
    drop(http);
    match result {
        Err(error)
            if matches!(
                error.downcast_ref::<quinn::ConnectionError>(),
                Some(quinn::ConnectionError::ApplicationClosed(_))
                    | Some(quinn::ConnectionError::TimedOut)
            ) =>
        {
            Ok(())
        }
        other => other,
    }
}

/// A QUIC variable-length integer.
async fn read_varint(input: &mut (impl AsyncRead + Unpin)) -> Result<u64> {
    let first = input.read_u8().await?;
    let mut value = u64::from(first & 0x3f);
    for _ in 1..1 << (first >> 6) {
        value = value << 8 | u64::from(input.read_u8().await?);
    }
    Ok(value)
}

pub(crate) fn varint_len(value: u64) -> usize {
    match value {
        0..64 => 1,
        64..16_384 => 2,
        16_384..1_073_741_824 => 4,
        _ => 8,
    }
}

pub(crate) fn put_varint(buffer: &mut impl BufMut, value: u64) {
    match value {
        0..64 => buffer.put_u8(value as u8),
        64..16_384 => buffer.put_u16(value as u16 | 0x4000),
        16_384..1_073_741_824 => buffer.put_u32(value as u32 | 0x8000_0000),
        _ => buffer.put_u64(value | 0xc000_0000_0000_0000),
    }
}

pub(crate) fn read_varint_slice(data: &[u8], at: usize) -> Option<(u64, usize)> {
    let first = *data.get(at)?;
    let length = 1usize << (first >> 6);
    let bytes = data.get(at..at + length)?;
    let value = bytes[1..]
        .iter()
        .fold(u64::from(first & 0x3f), |acc, &b| acc << 8 | u64::from(b));
    Some((value, at + length))
}

/// Encodes a Hysteria 2 TCP request frame: `[0x401, addr_len, addr, pad_len, pad]`.
pub(crate) fn encode_tcp_request_frame(addr: &str, pad: &[u8]) -> Bytes {
    let mut buf = BytesMut::with_capacity(6 + addr.len() + pad.len());
    put_varint(&mut buf, FRAME_TCP_REQUEST);
    put_varint(&mut buf, addr.len() as u64);
    buf.put_slice(addr.as_bytes());
    put_varint(&mut buf, pad.len() as u64);
    buf.put_slice(pad);
    buf.freeze()
}

/// Decodes a Hysteria 2 TCP request frame, returning `(address, consumed_bytes)`.
pub(crate) fn decode_tcp_request_frame(data: &[u8]) -> Result<(String, usize)> {
    let (frame, at) = read_varint_slice(data, 0).context("truncated frame type")?;
    ensure!(frame == FRAME_TCP_REQUEST, "not a Hysteria TCP request");
    let (addr_len, at) = read_varint_slice(data, at).context("truncated address length")?;
    let addr_len = usize::try_from(addr_len).context("address length overflow")?;
    ensure!(
        (1..=MAX_ADDRESS).contains(&addr_len),
        "invalid address length"
    );
    let addr_end = at + addr_len;
    let addr_bytes = data.get(at..addr_end).context("truncated address")?;
    let addr = std::str::from_utf8(addr_bytes)?.to_owned();
    let (pad_len, at) = read_varint_slice(data, addr_end).context("truncated padding length")?;
    ensure!(pad_len <= MAX_PADDING, "invalid padding length");
    let end = at + pad_len as usize;
    ensure!(data.len() >= end, "truncated padding");
    Ok((addr, end))
}

/// "host:port", with IPv6 addresses in brackets.
fn parse_target(address: &str) -> Result<Target> {
    if let Ok(address) = address.parse::<SocketAddr>() {
        ensure!(address.port() != 0, "destination without a port");
        return Ok(Target::socket(address));
    }
    let (host, port) = address
        .rsplit_once(':')
        .context("destination without a port")?;
    let port: u16 = port.parse().context("invalid destination port")?;
    ensure!(port != 0, "destination without a port");
    Ok(Target {
        host: Host::Name(crate::routing::validate_domain(host)?.to_ascii_lowercase()),
        port,
    })
}

async fn tcp_stream(
    mut send: quinn::SendStream,
    mut receive: quinn::RecvStream,
    session: &Session,
) -> Result<()> {
    let target = timeout(CONNECT_TIMEOUT, async {
        ensure!(
            read_varint(&mut receive).await? == FRAME_TCP_REQUEST,
            "not a Hysteria TCP request"
        );
        let length = usize::try_from(read_varint(&mut receive).await?)
            .ok()
            .filter(|length| (1..=MAX_ADDRESS).contains(length))
            .context("invalid address length")?;
        let mut address = vec![0; length];
        receive.read_exact(&mut address).await?;
        let padding = read_varint(&mut receive).await?;
        ensure!(padding <= MAX_PADDING, "invalid padding length");
        let mut rem = padding as usize;
        let mut scratch = [0u8; 512];
        while rem > 0 {
            let chunk = rem.min(scratch.len());
            receive.read_exact(&mut scratch[..chunk]).await?;
            rem -= chunk;
        }
        parse_target(std::str::from_utf8(&address)?)
    })
    .await??;
    // Answered before connecting, as Xray does.
    let filler = padding(128, 1024);
    let mut response = BytesMut::with_capacity(4 + filler.len());
    response.put_u8(0);
    put_varint(&mut response, 0);
    put_varint(&mut response, filler.len() as u64);
    response.put_slice(filler.as_bytes());
    send.write_all(&response).await?;

    let sniffing = &session.inbound.sniffing;
    let origin = if sniffing.enabled {
        crate::open_sniffed_tcp(
            &mut receive,
            &session.backend,
            &target,
            sniffing,
            session.flow(),
            session.traffic.clone(),
        )
        .await?
    } else {
        crate::open_metered_tcp(
            &session.backend,
            &target,
            sniffing,
            session.flow(),
            session.traffic.clone(),
            &Detected::default(),
        )
        .await?
    };
    let idle = origin.meter().policy().conn_idle_timeout();
    let (mut origin_read, mut origin_write) = origin.into_split();
    let progress = crate::half_close::Progress::default();
    let up = async {
        let mut reader = progress.reader(&mut receive);
        crate::half_close::copy(&mut reader, &mut origin_write).await?;
        let _ = origin_write.shutdown().await;
        Ok::<_, anyhow::Error>(())
    };
    let down = async {
        let mut reader = progress.reader(&mut origin_read);
        crate::half_close::copy(&mut reader, &mut send).await?;
        let _ = send.shutdown().await;
        Ok::<_, anyhow::Error>(())
    };
    let relay = crate::half_close::join(up, down, progress.clone());
    crate::half_close::until_idle(relay, progress.clone(), idle).await?;
    Ok(())
}

/// One datagram of a UDP session, possibly a fragment of a packet.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Datagram {
    pub session: u32,
    pub packet: u16,
    pub fragment: u8,
    pub count: u8,
    pub address: String,
    pub data: Bytes,
}

/// A datagram whose address is still raw bytes, so that a session can compare
/// it with the last one before parsing.
pub(crate) struct RawDatagram {
    pub session: u32,
    pub packet: u16,
    pub fragment: u8,
    pub count: u8,
    pub address: Bytes,
    pub data: Bytes,
}

impl RawDatagram {
    pub fn parse(mut input: Bytes) -> Option<Self> {
        if input.len() < UDP_HEADER + 1 {
            return None;
        }
        let (session, packet) = (input.get_u32(), input.get_u16());
        let (fragment, count) = (input.get_u8(), input.get_u8());
        let first = input.get_u8();
        let mut length = u64::from(first & 0x3f);
        for _ in 1..1 << (first >> 6) {
            length = length << 8 | u64::from(input.has_remaining().then(|| input.get_u8())?);
        }
        let length = usize::try_from(length).ok()?;
        // At least one byte of data follows the address.
        if length == 0 || length > MAX_ADDRESS || input.len() <= length {
            return None;
        }
        let address = input.split_to(length);
        std::str::from_utf8(&address).ok()?;
        Some(Self {
            session,
            packet,
            fragment,
            count,
            address,
            data: input,
        })
    }
}

/// Encodes an unfragmented datagram, or None when it does not fit in `limit`.
pub(crate) fn encode_whole(
    session: u32,
    address: &str,
    data: &[u8],
    limit: usize,
) -> Option<Bytes> {
    let size = UDP_HEADER + varint_len(address.len() as u64) + address.len() + data.len();
    if size > limit {
        return None;
    }
    let mut out = BytesMut::with_capacity(size);
    out.put_u32(session);
    out.put_u16(0);
    out.put_u8(0);
    out.put_u8(1);
    put_varint(&mut out, address.len() as u64);
    out.put_slice(address.as_bytes());
    out.put_slice(data);
    Some(out.freeze())
}

impl Datagram {
    pub fn parse(input: Bytes) -> Option<Self> {
        let raw = RawDatagram::parse(input)?;
        Some(Self {
            session: raw.session,
            packet: raw.packet,
            fragment: raw.fragment,
            count: raw.count,
            address: String::from_utf8(raw.address.to_vec()).ok()?,
            data: raw.data,
        })
    }

    pub fn encode(&self) -> Bytes {
        let mut out =
            BytesMut::with_capacity(UDP_HEADER + 2 + self.address.len() + self.data.len());
        out.put_u32(self.session);
        out.put_u16(self.packet);
        out.put_u8(self.fragment);
        out.put_u8(self.count);
        put_varint(&mut out, self.address.len() as u64);
        out.put_slice(self.address.as_bytes());
        out.put_slice(&self.data);
        out.freeze()
    }

    /// Exact encoded header length (varint length of the address is 1/2/4/8 bytes).
    fn header_size(&self) -> usize {
        UDP_HEADER + varint_len(self.address.len() as u64) + self.address.len()
    }

    /// Splits a packet into datagrams of at most `limit` bytes.
    pub fn fragments(self, limit: usize, id: u16) -> Vec<Self> {
        let header = self.header_size();
        if header + self.data.len() <= limit {
            return vec![self];
        }
        let Some(size) = limit.checked_sub(header).filter(|&size| size > 0) else {
            return Vec::new();
        };
        let count = self.data.len().div_ceil(size);
        if count > usize::from(u8::MAX) {
            return Vec::new();
        }
        (0..count)
            .map(|index| Self {
                session: self.session,
                packet: id,
                fragment: index as u8,
                count: count as u8,
                address: self.address.clone(),
                data: self
                    .data
                    .slice(index * size..self.data.len().min((index + 1) * size)),
            })
            .collect()
    }
}

/// One UDP packet can be at most 65 535 bytes; a partial packet never needs
/// more than that.
const MAX_DEFRAG_BYTES: usize = 65_536;
/// Budget for all unfinished Hysteria fragments of one inbound. Whole UDP
/// datagrams never enter the budget: they are forwarded immediately.
const MAX_DEFRAG_TOTAL_BYTES: usize = 8 << 20;
const MAX_DEFRAG_PARTIALS: usize = 256;
const DEFRAG_TTL: Duration = Duration::from_secs(5);
const DEFRAG_SWEEP_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Default)]
struct DefragBudgetState {
    bytes: usize,
    partials: usize,
}

/// Shared by every UDP session of one Hysteria inbound. It bounds both the
/// bytes held by unfinished fragments and the number of active partial
/// packets, so one authenticated connection cannot multiply the old 1 MiB
/// per-session cap by `MAX_UDP_SESSIONS` and exhaust memory.
#[derive(Default)]
struct DefragBudget {
    state: Mutex<DefragBudgetState>,
    dropped: AtomicU64,
}

impl DefragBudget {
    fn lock(&self) -> std::sync::MutexGuard<'_, DefragBudgetState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn note_drop(&self) {
        self.dropped.fetch_add(1, Relaxed);
    }

    fn take_dropped(&self) -> u64 {
        self.dropped.swap(0, Relaxed)
    }

    fn try_start(&self) -> bool {
        let mut state = self.lock();
        if state.partials >= MAX_DEFRAG_PARTIALS {
            drop(state);
            self.note_drop();
            return false;
        }
        state.partials += 1;
        true
    }

    fn release_partial(&self) {
        let mut state = self.lock();
        state.partials = state.partials.saturating_sub(1);
    }

    fn try_grow(&self, bytes: usize) -> bool {
        let mut state = self.lock();
        if state.bytes.saturating_add(bytes) > MAX_DEFRAG_TOTAL_BYTES {
            drop(state);
            self.note_drop();
            return false;
        }
        state.bytes += bytes;
        true
    }

    fn shrink(&self, bytes: usize) {
        let mut state = self.lock();
        state.bytes = state.bytes.saturating_sub(bytes);
    }

    #[cfg(test)]
    fn usage(&self) -> (usize, usize) {
        let state = self.lock();
        (state.bytes, state.partials)
    }
}

/// Collects the fragments of one packet at a time, as Xray does.
pub(crate) struct Defragmenter {
    packet: u16,
    parts: Vec<Option<Bytes>>,
    bytes: usize,
    started: Option<tokio::time::Instant>,
    budget: Arc<DefragBudget>,
}

impl Default for Defragmenter {
    fn default() -> Self {
        Self::new(Arc::new(DefragBudget::default()))
    }
}

impl Defragmenter {
    fn new(budget: Arc<DefragBudget>) -> Self {
        Self {
            packet: 0,
            parts: Vec::new(),
            bytes: 0,
            started: None,
            budget,
        }
    }

    fn reset(&mut self) {
        if !self.parts.is_empty() {
            self.budget.release_partial();
        }
        self.budget.shrink(self.bytes);
        self.parts.clear();
        self.bytes = 0;
        self.started = None;
    }

    /// Drops a partial packet after [`DEFRAG_TTL`] even if no further fragment
    /// for it arrives. Called before every datagram and by the periodic sweep.
    fn expire(&mut self, now: tokio::time::Instant) {
        if self
            .started
            .is_some_and(|started| now.duration_since(started) >= DEFRAG_TTL)
        {
            self.reset();
        }
    }

    pub fn push(&mut self, datagram: &Datagram) -> Option<Bytes> {
        self.push_part(
            datagram.packet,
            datagram.fragment,
            datagram.count,
            datagram.data.clone(),
        )
    }

    /// Takes one fragment; the whole packet once all its fragments are in.
    pub fn push_part(
        &mut self,
        packet: u16,
        fragment: u8,
        count: u8,
        data: Bytes,
    ) -> Option<Bytes> {
        let now = tokio::time::Instant::now();
        self.expire(now);
        if count <= 1 {
            // A whole datagram is not part of the packet being assembled;
            // dropping the partial packet here would lose it for good.
            return Some(data);
        }
        if fragment >= count {
            return None;
        }
        let stale = self
            .started
            .is_none_or(|started| now.duration_since(started) >= DEFRAG_TTL);
        if stale || packet != self.packet || self.parts.len() != usize::from(count) {
            self.reset();
            if !self.budget.try_start() {
                return None;
            }
            self.packet = packet;
            self.parts = vec![None; usize::from(count)];
            self.started = Some(now);
        }
        let index = usize::from(fragment);
        let old = self.parts[index].as_ref().map_or(0, Bytes::len);
        let new_bytes = self.bytes.saturating_sub(old).saturating_add(data.len());
        if new_bytes > MAX_DEFRAG_BYTES {
            self.budget.note_drop();
            self.reset();
            return None;
        }
        if new_bytes > self.bytes {
            if !self.budget.try_grow(new_bytes - self.bytes) {
                return None;
            }
        } else if new_bytes < self.bytes {
            self.budget.shrink(self.bytes - new_bytes);
        }
        self.bytes = new_bytes;
        self.parts[index] = Some(data);
        if self.parts.iter().any(Option::is_none) {
            return None;
        }
        let total = self.bytes;
        let mut data = BytesMut::with_capacity(total);
        for part in self.parts.drain(..) {
            data.put_slice(&part.unwrap());
        }
        self.budget.shrink(total);
        self.budget.release_partial();
        self.bytes = 0;
        self.started = None;
        Some(data.freeze())
    }
}

impl Drop for Defragmenter {
    fn drop(&mut self) {
        self.reset();
    }
}

/// Uplink state of one UDP session, kept by the datagram reader.
struct Uplink {
    packets: mpsc::Sender<Packet>,
    fragments: Defragmenter,
    activity: Arc<Activity>,
    /// The last destination as sent and as parsed: a session mostly talks to one.
    last: Option<(Bytes, Target)>,
}

impl Uplink {
    /// The destination of `address`, parsed only when it changed.
    fn target(&mut self, address: Bytes) -> Option<Target> {
        if let Some((raw, target)) = &self.last
            && *raw == address
        {
            return Some(target.clone());
        }
        let target = parse_target(std::str::from_utf8(&address).ok()?).ok()?;
        self.last = Some((address, target.clone()));
        Some(target)
    }
}

async fn udp_sessions(connection: &quinn::Connection, session: &Arc<Session>) -> Result<()> {
    let mut sessions = HashMap::<u32, Uplink>::new();
    let mut relays = JoinSet::new();
    let mut sweep = tokio::time::interval(DEFRAG_SWEEP_INTERVAL);
    sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    sweep.tick().await;
    loop {
        let data = tokio::select! {
            data = connection.read_datagram() => data?,
            Some(_) = relays.join_next() => {
                sessions.retain(|_, uplink| !uplink.packets.is_closed());
                continue;
            }
            _ = sweep.tick() => {
                let now = tokio::time::Instant::now();
                for uplink in sessions.values_mut() {
                    uplink.fragments.expire(now);
                }
                let dropped = session.inbound.defrag.take_dropped();
                if dropped > 0 {
                    crate::log::warn(
                        "proxy/hysteria/inbound",
                        &format!(
                            "dropped {dropped} oversized or incomplete UDP fragment(s) [{}]",
                            crate::state::display_tag(&session.inbound.tag)
                        ),
                    );
                }
                continue;
            }
        };
        let Some(datagram) = RawDatagram::parse(data) else {
            continue;
        };
        let count = sessions.len();
        let uplink = match sessions.entry(datagram.session) {
            std::collections::hash_map::Entry::Occupied(entry)
                if !entry.get().packets.is_closed() =>
            {
                entry.into_mut()
            }
            entry => {
                // A closed session's slot is reused.
                let fresh = matches!(entry, std::collections::hash_map::Entry::Vacant(_));
                if count - usize::from(!fresh) >= MAX_UDP_SESSIONS {
                    continue;
                }
                // Packets go straight to the relay; the session task only
                // carries replies and watches the idle time.
                let (packets, input) = mpsc::channel(64);
                let activity = Arc::new(Activity::new());
                let defrag = session.inbound.defrag.clone();
                let (connection, session, id) =
                    (connection.clone(), session.clone(), datagram.session);
                let relay_activity = activity.clone();
                relays.spawn(async move {
                    if let Err(error) =
                        udp_session(connection, session, id, input, relay_activity).await
                    {
                        crate::log::emit(
                            crate::log::session_level(&error),
                            "proxy/hysteria/inbound",
                            &format!("UDP session closed: {error:#}"),
                        );
                    }
                });
                let uplink = Uplink {
                    packets,
                    fragments: Defragmenter::new(defrag),
                    activity,
                    last: None,
                };
                match entry {
                    std::collections::hash_map::Entry::Occupied(mut entry) => {
                        entry.insert(uplink);
                        entry.into_mut()
                    }
                    std::collections::hash_map::Entry::Vacant(entry) => entry.insert(uplink),
                }
            }
        };
        let RawDatagram {
            packet,
            fragment,
            count,
            address,
            data,
            ..
        } = datagram;
        let Some(data) = uplink.fragments.push_part(packet, fragment, count, data) else {
            continue;
        };
        let Some(target) = uplink.target(address) else {
            continue;
        };
        uplink.activity.touch();
        // The datagram's own buffer becomes the packet when nothing else holds it.
        let _ = uplink.packets.try_send(Packet {
            target,
            data: data.into(),
        });
    }
}

/// The replies of one UDP session, encoded and queued on the connection by
/// the task that receives them from the destination.
pub(crate) struct Replies {
    connection: quinn::Connection,
    id: u32,
    activity: Arc<Activity>,
    /// Packet ids of fragmented replies, and the last source address as
    /// sent: replies of a session mostly come from one address.
    state: std::sync::Mutex<(u16, Option<(Target, Arc<str>)>)>,
    /// Serializes whole fragmented replies. The receiver's defragmenter holds
    /// one packet at a time, so fragments of another reply must not be queued
    /// between ours while a send is waiting for room.
    fragment_gate: tokio::sync::Mutex<()>,
    /// Set when a reply could not be queued: the session ends, as it did
    /// when replies had a task of their own.
    failed: tokio::sync::Notify,
}

impl Replies {
    /// Err ends the session: the connection is gone.
    pub(crate) async fn send(&self, reply: Packet) -> Result<(), ()> {
        self.activity.touch();
        let Some(limit) = self.connection.max_datagram_size() else {
            return Ok(());
        };
        let address = {
            let mut state = self.state.lock().unwrap();
            if state
                .1
                .as_ref()
                .is_none_or(|(target, _)| *target != reply.target)
            {
                state.1 = Some((reply.target.clone(), reply.target.authority().into()));
            }
            state.1.as_ref().expect("reply address").1.clone()
        };
        if let Some(whole) = encode_whole(self.id, &address, &reply.data, limit) {
            return self.queue(whole).await;
        }
        // Packet ids belong only to fragmented replies. Allocate one and send
        // every fragment under the same gate, including queue backpressure.
        send_fragmented(
            &self.fragment_gate,
            || {
                let next = {
                    let mut state = self.state.lock().unwrap();
                    state.0 = state.0.wrapping_add(1).max(1);
                    state.0
                };
                let datagram = Datagram {
                    session: self.id,
                    packet: 0,
                    fragment: 0,
                    count: 1,
                    address: address.to_string(),
                    data: reply.data.into(),
                };
                datagram
                    .fragments(limit, next)
                    .into_iter()
                    .map(|fragment| fragment.encode())
                    .collect()
            },
            |part| self.queue(part),
        )
        .await
    }

    /// Queues a datagram, waiting for room; a failure ends the session (a
    /// lost connection also ends it through `closed()`).
    async fn queue(&self, datagram: Bytes) -> Result<(), ()> {
        let result = self.connection.send_datagram_wait(datagram).await;
        if result.is_err() {
            // A stored permit: the session sees it even if not waiting yet.
            self.failed.notify_one();
        }
        result.map_err(drop)
    }
}

/// Sends one fragmented reply while holding the session's fragment gate.
/// `prepare` runs under the gate too, so packet-id allocation order matches
/// the order in which complete replies reach the connection.
async fn send_fragmented<P, F, Fut>(
    gate: &tokio::sync::Mutex<()>,
    prepare: P,
    mut queue: F,
) -> Result<(), ()>
where
    P: FnOnce() -> Vec<Bytes>,
    F: FnMut(Bytes) -> Fut,
    Fut: Future<Output = Result<(), ()>>,
{
    let _gate = gate.lock().await;
    for part in prepare() {
        queue(part).await?;
    }
    Ok(())
}

async fn udp_session(
    connection: quinn::Connection,
    session: Arc<Session>,
    id: u32,
    input: mpsc::Receiver<Packet>,
    activity: Arc<Activity>,
) -> Result<()> {
    let ctx = ContextInfo {
        backend: &session.backend,
        traffic: session.traffic.clone(),
        sniffing: &session.inbound.sniffing,
        flow: session.flow(),
    };
    // Idle time counts traffic in both directions, as Go's InterConn does.
    let idle = session.inbound.udp_idle;
    let replies = Arc::new(Replies {
        connection,
        id,
        activity: activity.clone(),
        state: Default::default(),
        fragment_gate: tokio::sync::Mutex::new(()),
        failed: tokio::sync::Notify::new(),
    });
    tokio::select! {
        () = until_idle(&activity, idle) => Ok(()),
        () = replies.failed.notified() => bail!("Hysteria UDP reply failed"),
        result = udp::relay_packets(input, udp::Replies::Hysteria(replies.clone()), &ctx) => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inbound_json(settings: serde_json::Value, quic: serde_json::Value) -> serde_json::Value {
        let key = rcgen::generate_simple_self_signed(vec!["hy2.test".into()]).unwrap();
        let pem = |text: String| text.lines().map(str::to_owned).collect::<Vec<_>>();
        serde_json::json!({
            "tag": "hy2", "port": 8443, "protocol": "hysteria",
            "settings": {"version": 2, "clients": [{"auth": "pw", "email": "a@b"}]},
            "streamSettings": {
                "network": "hysteria", "security": "tls",
                "tlsSettings": {"certificates": [{
                    "certificate": pem(key.cert.pem()),
                    "key": pem(key.signing_key.serialize_pem()),
                    "usage": "encipherment", "buildChain": true}]},
                "hysteriaSettings": settings,
                "finalmask": {"quicParams": quic},
            }
        })
    }

    #[test]
    fn go_only_fields_do_not_reject_the_inbound() {
        // The names Xray's decoder ignores, as a panel sends them.
        let inbound = Inbound::parse(inbound_json(
            serde_json::json!({
                "version": 2, "auth": "", "udpIdleTimeout": 30,
                "ignoreClientBandwidth": true, "someFutureOption": 1,
                "masquerade": {"type": "string", "content": "hi", "statusCode": 200,
                               "unknownMasq": true}
            }),
            serde_json::json!({}),
        ))
        .unwrap();
        assert!(inbound.ignore_client_bandwidth);
        assert_eq!(inbound.udp_idle, Duration::from_secs(30));
        assert_eq!(inbound.addresses[0].ip(), IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    }

    #[test]
    fn xray_masq_fields_fill_the_masquerade() {
        let inbound = Inbound::parse(inbound_json(
            serde_json::json!({
                "version": 2,
                "masqType": "string",
                "masqString": "hello",
                "masqStringStatusCode": 204,
                "masqStringHeaders": {"x-test": "1"}
            }),
            serde_json::json!({}),
        ))
        .unwrap();
        let Masquerade::Text {
            content,
            headers,
            status,
        } = inbound.masquerade.as_ref()
        else {
            panic!("expected a text masquerade");
        };
        assert_eq!(content.as_ref(), b"hello");
        assert_eq!(headers.get("x-test").map(String::as_str), Some("1"));
        assert_eq!(*status, 204);
    }

    #[test]
    fn an_inbound_without_a_tag_gets_an_internal_key() {
        let mut value = inbound_json(serde_json::json!({}), serde_json::json!({}));
        value.as_object_mut().unwrap().remove("tag");
        let inbound = Inbound::parse(value).unwrap();
        assert!(inbound.tag.is_empty());
    }

    #[test]
    fn a_port_spec_creates_one_listener_per_port() {
        let mut value = inbound_json(serde_json::json!({}), serde_json::json!({}));
        value["listen"] = serde_json::json!("127.0.0.1");
        value["port"] = serde_json::json!("10443,10444");
        let inbound = Inbound::parse(value).unwrap();
        assert_eq!(inbound.addresses.len(), 2);
        assert_eq!(inbound.addresses[0].port(), 10443);
        assert_eq!(inbound.addresses[1].port(), 10444);
    }

    #[tokio::test]
    async fn every_port_in_a_spec_is_bound_before_the_accept_loops() {
        let sockets: Vec<std::net::UdpSocket> = (0..2)
            .map(|_| std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
            .collect();
        let ports: Vec<u16> = sockets
            .iter()
            .map(|socket| socket.local_addr().unwrap().port())
            .collect();
        drop(sockets);
        let mut value = inbound_json(serde_json::json!({}), serde_json::json!({}));
        value["listen"] = serde_json::json!("127.0.0.1");
        value["port"] = serde_json::json!(format!("{},{}", ports[0], ports[1]));
        let inbound = Inbound::parse(value).unwrap();
        let outbounds: Vec<crate::routing::Outbound> =
            serde_json::from_value(serde_json::json!([{"tag": "direct", "protocol": "freedom"}]))
                .unwrap();
        let router =
            crate::routing::Router::new(Default::default(), outbounds, None, None).unwrap();
        let backend = Arc::new(Backend::Native(router));
        let traffic = Arc::new(crate::state::Traffic::default());
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let started = inbound.start_handles(backend, traffic, rx).unwrap();
        for port in ports {
            assert!(
                std::net::UdpSocket::bind(("127.0.0.1", port)).is_err(),
                "Hysteria endpoint must own UDP port {port}"
            );
        }
        for handle in started.tasks {
            handle.abort();
        }
        drop(started.endpoints);
    }

    #[test]
    fn listen_is_optional_empty_or_localhost() {
        let mut value = inbound_json(serde_json::json!({}), serde_json::json!({}));
        assert!(value.get("listen").is_none());
        let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        assert_eq!(
            Inbound::parse(value.clone()).unwrap().addresses[0].ip(),
            any
        );
        value["listen"] = serde_json::json!("");
        assert_eq!(
            Inbound::parse(value.clone()).unwrap().addresses[0].ip(),
            any
        );
        value["listen"] = serde_json::json!("localhost");
        assert!(
            Inbound::parse(value.clone()).unwrap().addresses[0]
                .ip()
                .is_loopback()
        );
        value["listen"] = serde_json::json!("192.0.2.7");
        assert_eq!(
            Inbound::parse(value.clone()).unwrap().addresses[0]
                .ip()
                .to_string(),
            "192.0.2.7"
        );
        value["listen"] = serde_json::json!("not-an-address");
        assert!(Inbound::parse(value).is_err());
    }

    #[test]
    fn validation_xray_has_still_applies() {
        for (settings, message) in [
            (serde_json::json!({"version": 1}), "version 2"),
            (serde_json::json!({"udpIdleTimeout": 1}), "udpIdleTimeout"),
            (serde_json::json!({"udpIdleTimeout": 601}), "udpIdleTimeout"),
            (
                serde_json::json!({"masquerade": {"type": "nonsense"}}),
                "unknown masquerade type",
            ),
        ] {
            let error = Inbound::parse(inbound_json(settings, serde_json::json!({})))
                .err()
                .unwrap_or_else(|| panic!("{message} accepted"));
            assert!(format!("{error:#}").contains(message), "{error:#}");
        }
    }

    #[test]
    fn ignore_client_bandwidth_keeps_brutal_off() {
        let quic = serde_json::json!({"congestion": "brutal", "brutalUp": "100 mbps",
                                      "brutalDown": "100 mbps"});
        let honour = Inbound::parse(inbound_json(serde_json::json!({}), quic.clone())).unwrap();
        let ignore = Inbound::parse(inbound_json(
            serde_json::json!({"ignoreClientBandwidth": true}),
            quic,
        ))
        .unwrap();
        let client = 5_000_000;
        assert_eq!(honour.brutal_rate(client), client);
        assert_eq!(honour.brutal_rate(0), 0);
        assert_eq!(ignore.brutal_rate(client), 0);
        assert_eq!(ignore.brutal_rate(0), 0);

        let forced = Inbound::parse(inbound_json(
            serde_json::json!({"ignoreClientBandwidth": true}),
            serde_json::json!({"congestion": "force-brutal", "brutalUp": "100 mbps"}),
        ))
        .unwrap();
        // 100 mbps = 100 * 1000^2 / 8 (Go `Bandwidth.Bps`: decimal multiples, bits to bytes).
        assert_eq!(forced.brutal_rate(0), 12_500_000);
    }

    #[test]
    fn datagrams_split_and_join() {
        let datagram = Datagram {
            session: 7,
            packet: 0,
            fragment: 0,
            count: 1,
            address: "192.0.2.1:53".into(),
            data: (0..3000).map(|i| i as u8).collect::<Vec<_>>().into(),
        };
        let parts = datagram.fragments(1200, 9);
        assert!(parts.len() == 3 && parts.iter().all(|p| p.encode().len() <= 1200));
        let mut defragmenter = Defragmenter::default();
        let mut whole = None;
        for part in &parts {
            let parsed = Datagram::parse(part.encode()).unwrap();
            assert_eq!(&parsed, part);
            whole = defragmenter.push(&parsed);
        }
        assert_eq!(
            whole.unwrap(),
            (0..3000).map(|i| i as u8).collect::<Vec<_>>()
        );
    }

    #[test]
    fn unfinished_fragments_are_bounded_by_size() {
        let mut defragmenter = Defragmenter::default();
        let part = |index: u8, count: u8| Datagram {
            session: 1,
            packet: 7,
            fragment: index,
            count,
            address: "192.0.2.1:53".into(),
            data: Bytes::from(vec![0u8; 64 * 1024]),
        };
        let count = 20;
        for index in 0..count {
            assert!(defragmenter.push(&part(index, count)).is_none());
            if index > 0 && defragmenter.parts.is_empty() {
                break;
            }
        }
        // The accumulated fragments exceeded the cap and were dropped.
        assert!(defragmenter.parts.is_empty());
        assert_eq!(defragmenter.bytes, 0);
    }

    #[test]
    fn defrag_budget_is_shared_and_bounded() {
        let budget = Arc::new(DefragBudget::default());
        let piece = MAX_DEFRAG_TOTAL_BYTES / MAX_DEFRAG_PARTIALS;
        let mut defrag = Vec::new();
        for _ in 0..MAX_DEFRAG_PARTIALS {
            let mut one = Defragmenter::new(budget.clone());
            assert!(
                one.push_part(1, 0, 2, Bytes::from(vec![0u8; piece]))
                    .is_none()
            );
            defrag.push(one);
        }
        assert_eq!(
            budget.usage(),
            (MAX_DEFRAG_TOTAL_BYTES, MAX_DEFRAG_PARTIALS)
        );

        let mut extra = Defragmenter::new(budget.clone());
        assert!(extra.push_part(2, 0, 2, Bytes::from_static(b"x")).is_none());
        assert!(extra.parts.is_empty());
        assert_eq!(
            budget.usage(),
            (MAX_DEFRAG_TOTAL_BYTES, MAX_DEFRAG_PARTIALS)
        );

        drop(defrag);
        assert_eq!(budget.usage(), (0, 0));
    }

    #[test]
    fn defrag_budget_is_released_when_a_packet_completes() {
        let budget = Arc::new(DefragBudget::default());
        let mut one = Defragmenter::new(budget.clone());
        assert!(
            one.push_part(1, 0, 2, Bytes::from_static(b"left"))
                .is_none()
        );
        assert_eq!(budget.usage(), (4, 1));
        assert_eq!(
            one.push_part(1, 1, 2, Bytes::from_static(b"right")),
            Some(Bytes::from_static(b"leftright"))
        );
        assert_eq!(budget.usage(), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn a_whole_datagram_expires_a_stale_partial() {
        let budget = Arc::new(DefragBudget::default());
        let mut one = Defragmenter::new(budget.clone());
        assert!(one.push_part(1, 0, 2, Bytes::from_static(b"a")).is_none());
        assert_eq!(budget.usage(), (1, 1));
        tokio::time::advance(DEFRAG_TTL + Duration::from_secs(1)).await;
        assert_eq!(
            one.push_part(2, 0, 1, Bytes::from_static(b"whole")),
            Some(Bytes::from_static(b"whole"))
        );
        assert_eq!(budget.usage(), (0, 0));
    }

    #[test]
    fn a_whole_datagram_between_fragments_does_not_drop_the_partial_packet() {
        let mut defragmenter = Defragmenter::default();
        let first = Datagram {
            session: 1,
            packet: 7,
            fragment: 0,
            count: 2,
            address: "192.0.2.1:53".into(),
            data: Bytes::from_static(b"a"),
        };
        let whole = Datagram {
            session: 1,
            packet: 8,
            fragment: 0,
            count: 1,
            address: "192.0.2.1:53".into(),
            data: Bytes::from_static(b"whole"),
        };
        let second = Datagram {
            fragment: 1,
            data: Bytes::from_static(b"b"),
            ..first.clone()
        };
        assert_eq!(defragmenter.push(&first), None);
        assert_eq!(
            defragmenter.push(&whole),
            Some(Bytes::from_static(b"whole"))
        );
        assert_eq!(
            defragmenter.push(&second),
            Some(Bytes::from_static(b"ab")),
            "the whole datagram must not reset the fragments of another packet"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn unfinished_fragments_expire_after_the_ttl() {
        let mut defragmenter = Defragmenter::default();
        let first = Datagram {
            session: 1,
            packet: 9,
            fragment: 0,
            count: 2,
            address: "192.0.2.1:53".into(),
            data: Bytes::from_static(b"a"),
        };
        let second = Datagram {
            fragment: 1,
            data: Bytes::from_static(b"b"),
            ..first.clone()
        };
        assert!(defragmenter.push(&first).is_none());
        tokio::time::advance(DEFRAG_TTL + Duration::from_secs(1)).await;
        // The stale first fragment is forgotten, so the second starts a new set.
        assert!(defragmenter.push(&second).is_none());
        assert_eq!(defragmenter.push(&first).unwrap().as_ref(), b"ab");
    }

    #[test]
    fn fragment_header_size_is_exact() {
        let address = "192.0.2.1:53".to_string();
        let mut datagram = Datagram {
            session: 1,
            packet: 0,
            fragment: 0,
            count: 1,
            address,
            data: Bytes::new(),
        };
        assert_eq!(datagram.header_size(), UDP_HEADER + 1 + 12);
        // Exactly fits the limit: no fragmentation.
        datagram.data = vec![7u8; 1200 - datagram.header_size()].into();
        assert_eq!(datagram.fragments(1200, 3).len(), 1);
        assert_eq!(varint_len(63), 1);
        assert_eq!(varint_len(64), 2);
        assert_eq!(varint_len(16_384), 4);
        assert_eq!(varint_len(1 << 30), 8);
    }

    #[test]
    fn whole_datagrams_encode_like_datagram() {
        let datagram = Datagram {
            session: 5,
            packet: 0,
            fragment: 0,
            count: 1,
            address: "example.com:443".into(),
            data: Bytes::from_static(b"payload"),
        };
        let wire = datagram.encode();
        assert_eq!(
            encode_whole(5, "example.com:443", b"payload", wire.len()).unwrap(),
            wire
        );
        assert!(encode_whole(5, "example.com:443", b"payload", wire.len() - 1).is_none());
        let raw = RawDatagram::parse(wire).unwrap();
        assert_eq!(&raw.address[..], b"example.com:443");
        assert_eq!(&raw.data[..], b"payload");
    }

    #[test]
    fn uplink_parses_a_destination_once_per_change() {
        let (packets, _input) = mpsc::channel(1);
        let mut uplink = Uplink {
            packets,
            fragments: Defragmenter::default(),
            activity: Arc::new(Activity::new()),
            last: None,
        };
        let a = uplink.target(Bytes::from_static(b"192.0.2.1:53")).unwrap();
        assert_eq!(a.port, 53);
        assert_eq!(
            uplink.target(Bytes::from_static(b"192.0.2.1:53")).unwrap(),
            a
        );
        let b = uplink.target(Bytes::from_static(b"a.test:443")).unwrap();
        assert!(matches!(b.host, Host::Name(_)));
        assert!(uplink.target(Bytes::from_static(b"\xff:1")).is_none());
        assert!(uplink.target(Bytes::from_static(b"a.test")).is_none());
        // A bad address does not replace the cached one.
        assert_eq!(uplink.target(Bytes::from_static(b"a.test:443")).unwrap(), b);
    }

    #[tokio::test]
    async fn concurrent_fragmented_replies_are_not_interleaved() {
        let gate = Arc::new(tokio::sync::Mutex::new(()));
        let (queued, mut wire) = mpsc::channel::<Bytes>(64);
        let payload = |byte: u8| vec![byte; 700];
        let parts = |session: u32, packet: u16, data: Vec<u8>| {
            Datagram {
                session,
                packet: 0,
                fragment: 0,
                count: 1,
                address: "example.test:53".into(),
                data: data.into(),
            }
            .fragments(160, packet)
            .into_iter()
            .map(|fragment| {
                assert!(fragment.count > 1, "the reply must be fragmented");
                fragment.encode()
            })
            .collect::<Vec<_>>()
        };
        let send = |parts: Vec<Bytes>| {
            let gate = gate.clone();
            let queued = queued.clone();
            async move {
                send_fragmented(
                    &gate,
                    || parts,
                    |part| {
                        let queued = queued.clone();
                        async move {
                            tokio::task::yield_now().await;
                            queued.send(part).await.map_err(drop)
                        }
                    },
                )
                .await
            }
        };
        let first = parts(7, 41, payload(0x11));
        let second = parts(7, 42, payload(0x22));
        let (one, two) = tokio::join!(send(first), send(second));
        assert_eq!(one, Ok(()));
        assert_eq!(two, Ok(()));
        drop(queued);

        let mut received = Vec::new();
        while let Some(datagram) = wire.recv().await {
            received.push(RawDatagram::parse(datagram).expect("encoded datagram"));
        }
        assert!(
            received.windows(2).all(|pair| {
                pair[0].packet == pair[1].packet || pair[0].fragment + 1 == pair[0].count
            }),
            "fragments of two replies were interleaved"
        );
        let mut reassembler = Defragmenter::default();
        let mut whole = Vec::new();
        for datagram in received {
            if let Some(data) = reassembler.push_part(
                datagram.packet,
                datagram.fragment,
                datagram.count,
                datagram.data,
            ) {
                whole.push(data);
            }
        }
        assert_eq!(whole.len(), 2);
        assert!(whole.iter().any(|data| *data == payload(0x11)));
        assert!(whole.iter().any(|data| *data == payload(0x22)));
    }

    #[tokio::test(start_paused = true)]
    async fn idle_timer_follows_activity() {
        let activity = Arc::new(Activity::new());
        let idle = Duration::from_secs(60);
        let start = tokio::time::Instant::now();
        let toucher = {
            let activity = activity.clone();
            tokio::spawn(async move {
                for _ in 0..3 {
                    tokio::time::sleep(Duration::from_secs(40)).await;
                    activity.touch();
                }
            })
        };
        until_idle(&activity, idle).await;
        toucher.await.unwrap();
        let elapsed = start.elapsed();
        assert!(elapsed >= Duration::from_secs(180) && elapsed < Duration::from_secs(182));
    }

    #[tokio::test(start_paused = true)]
    async fn activity_deadline_moves_with_traffic() {
        let activity = Activity::new();
        let idle = Duration::from_secs(60);
        let first = activity.deadline(idle);
        tokio::time::advance(Duration::from_secs(30)).await;
        activity.touch();
        assert_eq!(activity.deadline(idle) - first, Duration::from_secs(30));
    }

    #[test]
    fn targets_take_names_and_addresses() {
        assert_eq!(parse_target("[::1]:80").unwrap().port, 80);
        assert!(matches!(
            parse_target("a.test:443").unwrap().host,
            Host::Name(_)
        ));
        assert!(parse_target("a.test").is_err());
    }

    #[test]
    fn xray_hysteria_udp_message_valid_and_invalid() {
        let want = Datagram {
            session: 1,
            packet: 2,
            fragment: 0,
            count: 1,
            address: "example.com:443".into(),
            data: Bytes::from_static(b"hello"),
        };
        let wire = want.encode();
        let parsed = Datagram::parse(wire.clone()).unwrap();
        assert_eq!(parsed, want);

        // Short header (< 8 bytes)
        assert!(Datagram::parse(wire.slice(..7)).is_none());

        // Zero address length varint after the 8-byte header
        let mut zero_addr_len = wire.to_vec();
        zero_addr_len[8] = 0;
        assert!(Datagram::parse(Bytes::from(zero_addr_len)).is_none());

        // No payload after address
        let no_data = Datagram {
            session: 1,
            packet: 0,
            fragment: 0,
            count: 1,
            address: "example.com:443".into(),
            data: Bytes::new(),
        };
        assert!(Datagram::parse(no_data.encode()).is_none());
    }

    #[tokio::test]
    async fn hysteria2_e2e_loopback_tcp_and_udp() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, UdpSocket};
        use tokio::task::JoinSet;

        // 1. Local TCP echo server.
        let tcp_echo = TcpListener::bind("127.0.0.1:0").await?;
        let tcp_echo_addr = tcp_echo.local_addr()?;
        let tcp_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp_echo.accept().await {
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

        // 2. Local UDP echo server.
        let udp_echo = UdpSocket::bind("127.0.0.1:0").await?;
        let udp_echo_addr = udp_echo.local_addr()?;
        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
                let _ = udp_echo.send_to(&buf[..n], peer).await;
            }
        });

        // 3. Self-signed cert & Hysteria 2 inbound with extra Xray tlsSettings fields.
        let key = rcgen::generate_simple_self_signed(vec!["hy2-e2e.test".into()])?;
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

        let inbound = Inbound::parse(serde_json::json!({
            "tag": "hy2-e2e-in",
            "listen": "127.0.0.1",
            "port": hy_port,
            "protocol": "hysteria2",
            "settings": {
                "clients": [{"auth": "e2e-pass-233", "email": "e2e@test", "level": 0}]
            },
            "streamSettings": {
                "network": "hysteria2",
                "security": "tls",
                "tlsSettings": {
                    "certificates": [{
                        "certificate": cert_pem,
                        "key": key_pem
                    }],
                    "enableSessionResumption": true,
                    "fingerprint": "chrome"
                }
            }
        }))?;

        let server_outbounds: Vec<crate::egress::Outbound> =
            serde_json::from_value(serde_json::json!([
                {"tag": "direct", "protocol": "freedom"}
            ]))?;
        let server_router = crate::routing::Router::new(
            crate::routing::RoutingConfig::default(),
            server_outbounds,
            Some(vec![tcp_echo_addr, udp_echo_addr]),
            None,
        )?;
        let client_outbounds: Vec<crate::egress::Outbound> =
            serde_json::from_value(serde_json::json!([
                {"tag": "direct", "protocol": "freedom"}
            ]))?;
        let client_router = crate::routing::Router::new(
            crate::routing::RoutingConfig::default(),
            client_outbounds,
            None,
            None,
        )?;
        let backend = Arc::new(crate::backend::Backend::Native(server_router));
        let stats = Arc::new(crate::state::Traffic::default());
        let mut services = JoinSet::new();
        inbound.start(&mut services, backend, stats)?;

        let outbound = crate::hysteria_out::Outbound::new(crate::hysteria_out::Settings {
            server: Target::socket(SocketAddr::from(([127, 0, 0, 1], hy_port))),
            name: "hy2-e2e.test".into(),
            auth: "e2e-pass-233".into(),
            crypto,
            params: Params::default(),
            fingerprint: None,
            mask: UdpMask::default(),
            mark: 0,
            device: String::new(),
            strategy: crate::address::Strategy::default(),
        })?;

        // 4. TCP byte-for-byte payload integrity (64 KiB).
        let payload: Vec<u8> = (0..65536).map(|i| ((i * 31 + 7) % 251) as u8).collect();
        let mut stream = outbound
            .tcp(&client_router, &Target::socket(tcp_echo_addr))
            .await?;
        stream.write_all(&payload).await?;
        let mut echoed = vec![0u8; payload.len()];
        stream.read_exact(&mut echoed).await?;
        assert_eq!(echoed, payload, "TCP payload must match byte-for-byte");
        drop(stream);

        // 5. UDP datagram roundtrip over the same authenticated Hysteria 2 QUIC connection.
        let (mut udp_sess, mut udp_rx) = outbound.udp(&client_router).await?;
        let udp_payload = b"hysteria2-udp-e2e-payload-check";
        udp_sess
            .send(&Target::socket(udp_echo_addr), udp_payload)
            .await?;
        let (_addr, reply) = timeout(Duration::from_secs(3), udp_rx.recv())
            .await?
            .context("expected UDP reply")?;
        assert_eq!(reply.as_slice(), udp_payload);

        services.abort_all();
        tcp_task.abort();
        udp_task.abort();
        Ok(())
    }
}
