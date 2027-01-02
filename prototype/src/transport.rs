//! Client side of the WebSocket, gRPC and XHTTP (stream-one) transports.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{
    AtomicBool, AtomicI64, AtomicU64, AtomicUsize,
    Ordering::{Relaxed, Release},
};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use h2::client::SendRequest;
use http::header::{CONTENT_TYPE, HeaderValue, TE, USER_AGENT as HTTP_USER_AGENT};
use http::{Method, Request, Uri};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Mutex, OnceCell, watch};

use crate::{bdp, grpc, ws, xhttp_config, xhttp_link};

/// Matches the only ClientHello the outbound offers.
pub const BROWSER: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:148.0) Gecko/20100101 Firefox/148.0";
/// Connection-level HTTP/2 receive window (1 GiB, matching Go's `http2.Transport`).
/// Per-stream windows bound memory for each stream; keeping the shared connection
/// window wide prevents unread streams from stalling healthy ones on the same link.
pub const H2_CONNECTION_WINDOW: u32 = 1 << 30;
/// Where an XHTTP download stream window starts, and where adaptive growth stops
/// (64 KiB base, up to 4 MiB under the process-wide window budget).
const XHTTP_WINDOW: u32 = bdp::H2_BASE_WINDOW;
const XHTTP_WINDOW_LIMIT: u32 = bdp::STREAM_WINDOW_LIMIT;
const GRPC_WINDOW: u32 = bdp::H2_BASE_WINDOW;
const GRPC_WINDOW_LIMIT: u32 = bdp::STREAM_WINDOW_LIMIT;

#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WsSettings {
    #[serde(default)]
    path: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    headers: std::collections::HashMap<String, String>,
    #[serde(default, rename = "heartbeatPeriod")]
    heartbeat_period: u32,
    #[serde(default, rename = "acceptProxyProtocol")]
    _accept_proxy_protocol: bool,
    #[serde(default, rename = "maxEarlyData")]
    _max_early_data: u32,
    #[serde(default, rename = "earlyDataHeaderName")]
    _early_data_header_name: String,
}

pub use crate::grpc::Settings as GrpcSettings;

/// Shared gRPC H2 connection state: `(generation_epoch, conn_id, sender, received)`.
pub type GrpcSharedConn = (u64, u64, SendRequest<Bytes>, Arc<bdp::Received>);

#[derive(Clone)]
pub enum Transport {
    Raw,
    WebSocket {
        path: String,
        host: String,
        headers: Vec<(String, String)>,
    },
    HttpUpgrade {
        settings: crate::httpupgrade::Settings,
        host: String,
    },
    Grpc {
        http_uri: Uri,
        https_uri: Uri,
        multi: bool,
        user_agent: HeaderValue,
        keepalive: Option<bdp::Keepalive>,
        initial_window: Option<u32>,
        generation: Arc<AtomicU64>,
        next_conn_id: Arc<AtomicU64>,
        shared: Arc<std::sync::RwLock<Option<GrpcSharedConn>>>,
        dial_lock: Arc<Mutex<()>>,
    },
    Xhttp {
        config: Arc<xhttp_config::Config>,
        authority: String,
        pool: Pool,
        /// HTTP/1.1 connections between uploads.
        idle: xhttp_link::Idle,
    },
}

/// Idle connections kept where `xmux` does not bound their number.
const MAX_IDLE: usize = 4;
/// Time a ping has to be answered, as in Go's HTTP/2 transport.
const PING_TIMEOUT: Duration = Duration::from_secs(15);

/// XHTTP connections and the tunnels each carries, shared as Xray's `xmux` says.
#[derive(Clone)]
pub struct Pool(Arc<Shared>);

struct Shared {
    xmux: xhttp_config::Xmux,
    // Drawn once, as Xray draws them for each destination. 0 is no limit.
    concurrency: usize,
    connections: usize,
    generation: AtomicU64,
    entries: std::sync::Mutex<Vec<Arc<Pooled>>>,
    /// Dials the server again without the router, for a tunnel already running.
    redial: std::sync::Mutex<Option<xhttp_link::Dial>>,
}

struct Pooled {
    /// Empty while dialling; whoever else picked this connection waits on it.
    link: OnceCell<xhttp_link::Link>,
    generation: AtomicU64,
    tunnels: AtomicUsize,
    uses_left: AtomicI64,
    requests_left: AtomicI64,
    until: Option<Instant>,
}

/// Counts a tunnel on its connection for as long as it lives.
pub struct Lease {
    pool: Pool,
    entry: Arc<Pooled>,
}

impl Lease {
    /// This connection has taken all the requests it may.
    pub fn spent(&self) -> bool {
        self.entry.requests_left.load(Relaxed) <= 0
            || self
                .entry
                .until
                .is_some_and(|until| Instant::now() >= until)
    }

    /// An HTTP/2 connection for a running tunnel's further requests, as Xray
    /// picks one when this one is spent. `None` where it cannot be dialled.
    pub async fn renew(&self) -> Option<Result<(xhttp_link::Link, Lease)>> {
        let dial = self.pool.0.redial.lock().unwrap().clone()?;
        let keep_alive = self.pool.0.xmux.keep_alive();
        let next = self
            .pool
            .get(|| xhttp_link::Link::h2(dial.clone(), keep_alive));
        Some(next.await)
    }

    /// One more request has gone out on this connection.
    pub fn requested(&self) {
        self.entry.requests_left.fetch_sub(1, Relaxed);
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if self.entry.tunnels.fetch_sub(1, Relaxed) != 1 {
            return;
        }
        let now = Instant::now();
        let usable = self.entry.uses_left.load(Relaxed) != 0
            && self.entry.requests_left.load(Relaxed) > 0
            && self.entry.until.is_none_or(|until| now < until);
        let mut entries = self.pool.0.entries.lock().unwrap();
        if !usable {
            entries.retain(|entry| !Arc::ptr_eq(entry, &self.entry));
            return;
        }
        if self.pool.0.connections != 0 {
            return;
        }
        let idle = entries
            .iter()
            .filter(|entry| entry.tunnels.load(Relaxed) == 0)
            .count();
        if idle > MAX_IDLE {
            // Dropping its last sender closes the connection.
            entries.retain(|entry| !Arc::ptr_eq(entry, &self.entry));
        }
    }
}

fn pick(count: usize) -> usize {
    if count <= 1 {
        return 0;
    }
    let top = u32::try_from(count - 1).unwrap_or(u32::MAX);
    xhttp_config::Range { from: 0, to: top }.random()
}

impl Pool {
    pub fn new(xmux: xhttp_config::Xmux) -> Self {
        Self(Arc::new(Shared {
            concurrency: xmux.max_concurrency.random(),
            connections: xmux.max_connections.random(),
            xmux,
            generation: AtomicU64::new(0),
            entries: Default::default(),
            redial: Default::default(),
        }))
    }

    /// The connection for a new tunnel, chosen as Xray's `XmuxManager` does.
    fn claim(&self) -> Lease {
        let shared = &*self.0;
        let mut entries = shared.entries.lock().unwrap();
        let now = Instant::now();
        let current_gen = shared.generation.load(Relaxed);
        entries.retain(|entry| {
            entry.generation.load(Relaxed) == current_gen
                && entry.uses_left.load(Relaxed) != 0
                && entry.requests_left.load(Relaxed) > 0
                && entry.until.is_none_or(|until| now < until)
        });
        let is_open = |entry: &&Arc<Pooled>| {
            shared.concurrency == 0 || entry.tunnels.load(Relaxed) < shared.concurrency
        };
        let open_count = if entries.len() < shared.connections {
            0
        } else {
            entries.iter().filter(is_open).count()
        };
        let entry = if open_count == 0 {
            let drawn = |range: xhttp_config::Range| range.random() as i64;
            let reuses = drawn(shared.xmux.c_max_reuse_times);
            let requests = drawn(shared.xmux.h_max_request_times);
            let seconds = shared.xmux.h_max_reusable_secs.random() as u64;
            let entry = Arc::new(Pooled {
                link: OnceCell::new(),
                generation: AtomicU64::new(current_gen),
                tunnels: AtomicUsize::new(0),
                uses_left: AtomicI64::new(if reuses > 0 { reuses - 1 } else { -1 }),
                requests_left: AtomicI64::new(if requests > 0 { requests } else { i64::MAX }),
                until: (seconds > 0).then(|| now + Duration::from_secs(seconds)),
            });
            entries.push(entry.clone());
            entry
        } else {
            let idx = pick(open_count);
            let entry = entries
                .iter()
                .filter(is_open)
                .nth(idx)
                .expect("open_count > 0")
                .clone();
            if entry.uses_left.load(Relaxed) > 0 {
                entry.uses_left.fetch_sub(1, Relaxed);
            }
            entry
        };
        entry.tunnels.fetch_add(1, Relaxed);
        Lease {
            pool: self.clone(),
            entry,
        }
    }

    fn forget(&self, gone: &Arc<Pooled>) {
        self.0
            .entries
            .lock()
            .unwrap()
            .retain(|entry| !Arc::ptr_eq(entry, gone));
    }

    pub fn clear(&self) {
        self.0.generation.fetch_add(1, Relaxed);
        let mut entries = self.0.entries.lock().unwrap();
        for entry in entries.drain(..) {
            if let Some(link) = entry.link.get() {
                link.close_now();
            }
        }
    }

    /// Fast Rebind handler: evicts all TCP/H2/H1 pooled entries immediately,
    /// while attempting live QUIC socket rebind on pooled HTTP/3 entries
    /// (closing and evicting them immediately if rebind fails).
    pub fn on_network_changed(&self) {
        let next_gen = self.0.generation.fetch_add(1, Relaxed) + 1;
        let mut entries = self.0.entries.lock().unwrap();
        entries.retain(|entry| {
            if let Some(link) = entry.link.get()
                && link.on_network_changed()
            {
                entry.generation.store(next_gen, Relaxed);
                true
            } else {
                false
            }
        });
    }

    pub fn redial_with(&self, dial: xhttp_link::Dial) {
        *self.0.redial.lock().unwrap() = Some(dial);
    }

    pub fn cached_dial(&self) -> Option<xhttp_link::Dial> {
        self.0.redial.lock().unwrap().clone()
    }

    /// A connection that can take a request, dialled by `dial` where needed.
    pub async fn get<F>(&self, dial: impl Fn() -> F) -> Result<(xhttp_link::Link, Lease)>
    where
        F: Future<Output = Result<xhttp_link::Link>>,
    {
        // A connection the server has closed is only found out by asking it.
        for _ in 0..3 {
            let lease = self.claim();
            let link = match lease.entry.link.get_or_try_init(&dial).await {
                Ok(link) => link.clone(),
                Err(error) => {
                    self.forget(&lease.entry);
                    return Err(error);
                }
            };
            match link.ready().await {
                Some(link) => return Ok((link, lease)),
                None => self.forget(&lease.entry),
            }
        }
        bail!("the server keeps closing XHTTP connections")
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.0.entries.lock().unwrap().len()
    }
}

impl Transport {
    pub fn reset_connections(&self) {
        match self {
            Self::Xhttp { pool, idle, .. } => {
                idle.lock().unwrap().clear();
                pool.clear();
            }
            Self::Grpc {
                shared, generation, ..
            } => {
                generation.fetch_add(1, Relaxed);
                *shared.write().unwrap() = None;
            }
            _ => {}
        }
    }

    /// Fast Rebind handler for network changes: immediately evicts stale TCP
    /// pools (XHTTP H1/H2, gRPC h2) and attempts QUIC socket rebind on XHTTP H3.
    pub fn on_network_changed(&self) {
        match self {
            Self::Xhttp { pool, idle, .. } => {
                idle.lock().unwrap().clear();
                pool.on_network_changed();
            }
            Self::Grpc {
                shared, generation, ..
            } => {
                generation.fetch_add(1, Relaxed);
                *shared.write().unwrap() = None;
            }
            _ => {}
        }
    }

    /// `default_host` names the server in requests that do not set a host.
    pub fn compile(
        network: &str,
        default_host: &str,
        ws: Option<WsSettings>,
        grpc: Option<GrpcSettings>,
        xhttp: Option<serde_json::Value>,
        upgrade: Option<crate::httpupgrade::Settings>,
    ) -> Result<Self> {
        let or_default = |host: String| {
            if host.is_empty() {
                default_host.to_owned()
            } else {
                host
            }
        };
        ensure!(
            ws.is_none() || matches!(network, "ws" | "websocket"),
            "wsSettings on a non-WebSocket outbound"
        );
        ensure!(
            grpc.is_none() || network == "grpc",
            "grpcSettings on a non-gRPC outbound"
        );
        ensure!(
            xhttp.is_none() || matches!(network, "xhttp" | "splithttp"),
            "xhttpSettings on a non-XHTTP outbound"
        );
        ensure!(
            upgrade.is_none() || network == "httpupgrade",
            "httpupgradeSettings on another transport"
        );
        Ok(match network {
            "httpupgrade" => {
                let settings = upgrade.unwrap_or_default();
                settings.validate()?;
                Self::HttpUpgrade {
                    settings,
                    host: default_host.to_owned(),
                }
            }
            "raw" | "tcp" => Self::Raw,
            "ws" | "websocket" => {
                let settings = ws.unwrap_or_default();
                let mut host = settings.host;
                let mut extra_headers = Vec::new();
                if settings.heartbeat_period > 0 {
                    // Carried to `websocket`, which strips it before sending.
                    extra_headers.push((
                        WS_HEARTBEAT_HEADER.to_owned(),
                        settings.heartbeat_period.to_string(),
                    ));
                }
                for (name, value) in settings.headers {
                    if name.eq_ignore_ascii_case("host") {
                        if host.is_empty() {
                            host = value;
                        }
                    } else {
                        extra_headers.push((name, value));
                    }
                }
                Self::WebSocket {
                    path: ws_normalized_path(&settings.path),
                    host: or_default(host),
                    headers: extra_headers,
                }
            }
            "grpc" => {
                let settings = grpc.unwrap_or_default();
                settings.validate()?;
                let (single, multi) = grpc::paths(&settings.service_name);
                let keepalive = settings.client_keepalive();
                let initial_window = settings.initial_window_size();
                let path = if settings.multi_mode { multi } else { single };
                let authority = grpc::format_authority(&or_default(settings.authority));
                let http_uri: Uri = format!("http://{authority}{path}")
                    .parse()
                    .context("invalid gRPC HTTP URI")?;
                let https_uri: Uri = format!("https://{authority}{path}")
                    .parse()
                    .context("invalid gRPC HTTPS URI")?;
                let user_agent = if settings.user_agent.is_empty() {
                    HeaderValue::from_static("grpc-go/1.76.0")
                } else {
                    HeaderValue::from_str(&settings.user_agent)
                        .context("invalid gRPC user_agent")?
                };
                Self::Grpc {
                    http_uri,
                    https_uri,
                    multi: settings.multi_mode,
                    user_agent,
                    keepalive,
                    initial_window,
                    generation: Arc::new(AtomicU64::new(0)),
                    next_conn_id: Arc::new(AtomicU64::new(0)),
                    shared: Arc::new(std::sync::RwLock::new(None)),
                    dial_lock: Arc::new(Mutex::new(())),
                }
            }
            "xhttp" | "splithttp" => {
                let config =
                    xhttp_config::Config::parse(xhttp.unwrap_or_else(|| serde_json::json!({})))?;
                Self::Xhttp {
                    authority: or_default(config.host.clone()),
                    pool: Pool::new(config.xmux),
                    config: Arc::new(config),
                    idle: Default::default(),
                }
            }
            _ => bail!("unsupported VLESS outbound transport {network}"),
        })
    }

    /// ALPN of a TLS connection carrying this transport when none is written.
    pub fn alpn(&self) -> &'static [&'static [u8]] {
        match self {
            Self::Raw | Self::Xhttp { .. } => &[b"h2", b"http/1.1"],
            Self::WebSocket { .. } | Self::HttpUpgrade { .. } => &[b"http/1.1"],
            Self::Grpc { .. } => &[b"h2"],
        }
    }
}

/// Internal marker header: `heartbeatPeriod` travels in `Transport::WebSocket::headers`
/// and is removed again by [`websocket`]; it is never sent.
const WS_HEARTBEAT_HEADER: &str = "x-xrust-ws-heartbeat";

/// Like Xray's `GetNormalizedPath`: a leading `/` is added when missing and only the
/// `ed` query parameter (early data, not sent) is dropped; other parameters stay.
fn ws_normalized_path(path: &str) -> String {
    let (base, query) = path.split_once('?').unwrap_or((path, ""));
    let mut normalized = if base.starts_with('/') {
        base.to_owned()
    } else {
        format!("/{base}")
    };
    let query: Vec<&str> = query
        .split('&')
        .filter(|pair| !pair.is_empty() && *pair != "ed" && !pair.starts_with("ed="))
        .collect();
    if !query.is_empty() {
        normalized.push('?');
        normalized.push_str(&query.join("&"));
    }
    normalized
}

pub async fn websocket<S>(
    io: S,
    path: &str,
    host: &str,
    headers: &[(String, String)],
    _secure: bool,
) -> Result<ws::ClientWs<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut heartbeat = 0u32;
    let mut wire_headers = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        if name == WS_HEARTBEAT_HEADER {
            heartbeat = value.parse().unwrap_or(0);
            continue;
        }
        wire_headers.push((name.as_str(), value.as_str()));
    }
    // Xray's dialer gives the handshake 8 seconds.
    tokio::time::timeout(
        Duration::from_secs(8),
        ws::connect(io, path, host, &wire_headers, BROWSER, heartbeat),
    )
    .await
    .context("WebSocket handshake timed out")?
}

/// Runs the HTTP/2 handshake of an XHTTP connection and drives it. Pings every
/// `keep_alive` so that a dead connection does not go on collecting tunnels, and the
/// download windows follow the bandwidth-delay product within `budget`.
pub(crate) async fn connect_h2_with_budget<S>(
    io: S,
    keep_alive: Option<Duration>,
    budget: Arc<bdp::WindowBudget>,
) -> Result<(SendRequest<Bytes>, Arc<bdp::Received>, Arc<AtomicBool>)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let keepalive = keep_alive.map(|idle| bdp::Keepalive {
        idle,
        timeout: PING_TIMEOUT,
        permit_without_stream: true,
    });
    connect_adaptive(
        io,
        xhttp_builder(),
        XHTTP_WINDOW,
        XHTTP_WINDOW_LIMIT,
        keepalive,
        true,
        budget,
    )
    .await
}

/// As `connect_adaptive`, for gRPC.
pub async fn connect_grpc<S>(
    io: S,
    keepalive: Option<bdp::Keepalive>,
    initial_window: Option<u32>,
) -> Result<(SendRequest<Bytes>, Arc<bdp::Received>)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    connect_grpc_with_budget(io, keepalive, initial_window, bdp::WindowBudget::global()).await
}

async fn connect_grpc_with_budget<S>(
    io: S,
    keepalive: Option<bdp::Keepalive>,
    initial_window: Option<u32>,
    budget: Arc<bdp::WindowBudget>,
) -> Result<(SendRequest<Bytes>, Arc<bdp::Received>)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let base = initial_window.unwrap_or(GRPC_WINDOW);
    let adaptive = initial_window.is_none();
    let mut builder = h2::client::Builder::new();
    builder
        .initial_window_size(base)
        .initial_connection_window_size(H2_CONNECTION_WINDOW.max(base))
        .max_frame_size(64 * 1024)
        .max_send_buffer_size(grpc::SEND_BUFFER)
        .enable_push(false);
    let (sender, received, _) = connect_adaptive(
        io,
        builder,
        base,
        GRPC_WINDOW_LIMIT,
        keepalive,
        adaptive,
        budget,
    )
    .await?;
    Ok((sender, received))
}

/// A client connection whose per-stream receive window starts at `base` and
/// follows the bandwidth-delay product up to `limit` when `adaptive` is true.
async fn connect_adaptive<S>(
    io: S,
    builder: h2::client::Builder,
    base: u32,
    limit: u32,
    keepalive: Option<bdp::Keepalive>,
    adaptive: bool,
    budget: Arc<bdp::WindowBudget>,
) -> Result<(SendRequest<Bytes>, Arc<bdp::Received>, Arc<AtomicBool>)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sender, mut connection) = builder.handshake::<_, Bytes>(io).await?;
    let received = Arc::new(bdp::Received::with_budget(budget));
    let alive = Arc::new(AtomicBool::new(true));
    // Streams take up a new window as they read (`bdp::StreamWindow`); the receiver
    // only keeps the estimator running.
    let (grown, window) = watch::channel(base);
    let ping_pong = connection.ping_pong();
    let measured = received.clone();
    let alive_driver = alive.clone();
    tokio::spawn(async move {
        struct AliveGuard(Arc<AtomicBool>);
        impl Drop for AliveGuard {
            fn drop(&mut self) {
                self.0.store(false, Release);
            }
        }
        let _alive_guard = AliveGuard(alive_driver);
        let _window = window;
        let estimate = async {
            match ping_pong {
                Some(ping_pong) => {
                    bdp::run(ping_pong, measured, base, limit, grown, keepalive, adaptive).await
                }
                None => std::future::pending().await,
            }
        };
        tokio::pin!(estimate);
        let mut estimating = true;
        loop {
            tokio::select! {
                result = &mut connection => {
                    if let Err(error) = result {
                        crate::log::debug("transport/internet/grpc", &format!("outbound connection closed: {error}"));
                    }
                    break;
                }
                // Only a dead connection ends it; dropping the connection fails its
                // streams and makes the next tunnel dial again.
                () = &mut estimate, if estimating => {
                    if keepalive.is_some() {
                        break;
                    }
                    estimating = false;
                }
            }
        }
    });
    Ok((sender, received, alive))
}

/// Opens a gRPC `Tun` or `TunMulti` call directly over the HTTP/2 stream using
/// pre-parsed [`Uri`] and [`HeaderValue`] metadata (zero per-stream parsing).
pub async fn grpc_tunnel_prepared(
    sender: SendRequest<Bytes>,
    arrived: Arc<bdp::Received>,
    uri: Uri,
    user_agent: HeaderValue,
    multi: bool,
) -> Result<grpc::Stream> {
    let mut request = Request::builder().method(Method::POST).uri(uri).body(())?;
    let headers = request.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/grpc"));
    headers.insert(TE, HeaderValue::from_static("trailers"));
    headers.insert(HTTP_USER_AGENT, user_agent);
    let mut sender = sender.ready().await?;
    let (response, send) = sender.send_request(request, false)?;
    Ok(grpc::Stream::client(response, send, arrived, multi))
}

/// Opens a gRPC `Tun` or `TunMulti` call directly over the HTTP/2 stream.
#[allow(dead_code)]
pub async fn grpc_tunnel(
    sender: SendRequest<Bytes>,
    arrived: Arc<bdp::Received>,
    scheme: &str,
    authority: &str,
    path: &str,
    user_agent: &str,
    multi: bool,
) -> Result<grpc::Stream> {
    let formatted = grpc::format_authority(authority);
    let uri: Uri = format!("{scheme}://{formatted}{path}").parse()?;
    let ua = if user_agent == "grpc-go/1.76.0" {
        HeaderValue::from_static("grpc-go/1.76.0")
    } else {
        HeaderValue::from_str(user_agent)?
    };
    grpc_tunnel_prepared(sender, arrived, uri, ua, multi).await
}

pub fn xhttp_builder() -> h2::client::Builder {
    let mut builder = h2::client::Builder::new();
    builder
        .initial_window_size(XHTTP_WINDOW)
        .initial_connection_window_size(H2_CONNECTION_WINDOW)
        .initial_max_send_streams(xhttp_link::H2_INITIAL_STREAMS)
        .max_frame_size(64 * 1024)
        .enable_push(false);
    builder
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ws_path_keeps_query_and_leading_slashes() {
        assert_eq!(ws_normalized_path("w?ed=2048"), "/w");
        assert_eq!(
            ws_normalized_path("/ws?token=abc&ed=1&x=2"),
            "/ws?token=abc&x=2"
        );
        assert_eq!(ws_normalized_path("//ws"), "//ws");
        assert_eq!(ws_normalized_path(""), "/");
    }

    #[test]
    fn ws_heartbeat_travels_as_internal_header() {
        let ws = Transport::compile(
            "ws",
            "server.test",
            Some(
                serde_json::from_value(serde_json::json!({
                    "heartbeatPeriod": 20, "acceptProxyProtocol": false
                }))
                .unwrap(),
            ),
            None,
            None,
            None,
        )
        .unwrap();
        assert!(matches!(ws, Transport::WebSocket { headers, .. }
            if headers == [(WS_HEARTBEAT_HEADER.to_owned(), "20".to_owned())]));
    }

    #[test]
    fn paths_and_hosts_take_xray_forms() {
        let ws = Transport::compile(
            "ws",
            "server.test",
            Some(serde_json::from_value(serde_json::json!({"path": "w?ed=2048"})).unwrap()),
            None,
            None,
            None,
        )
        .unwrap();
        assert!(matches!(ws, Transport::WebSocket { path, host, .. }
            if path == "/w" && host == "server.test"));
        let xhttp = Transport::compile(
            "xhttp",
            "server.test",
            None,
            None,
            Some(
                serde_json::from_value(serde_json::json!({"path": "/x", "host": "cdn.test"}))
                    .unwrap(),
            ),
            None,
        )
        .unwrap();
        assert!(matches!(xhttp, Transport::Xhttp { config, authority, .. }
            if config.path == "/x/" && authority == "cdn.test"));
    }

    async fn h2_link(
        peers: &std::sync::Mutex<Vec<tokio::io::DuplexStream>>,
    ) -> Result<xhttp_link::Link> {
        tokio::time::sleep(Duration::from_millis(20)).await;
        let (client, server) = tokio::io::duplex(1 << 16);
        peers.lock().unwrap().push(server);
        let client = std::sync::Mutex::new(Some(client));
        let dial: xhttp_link::Dial = Arc::new(move || {
            let client = client.lock().unwrap().take();
            Box::pin(async move {
                let client = client.ok_or_else(|| anyhow::anyhow!("dialled twice"))?;
                Ok(Box::new(client) as Box<dyn crate::backend::Tunnel>)
            })
        });
        xhttp_link::Link::h2(dial, None).await
    }

    fn pool(xmux: serde_json::Value) -> Pool {
        let config = xhttp_config::Config::parse(serde_json::json!({"xmux": xmux})).unwrap();
        Pool::new(config.xmux)
    }

    /// How many connections `tunnels` simultaneous tunnels dial.
    async fn burst(pool: &Pool, tunnels: usize) -> (usize, Vec<Lease>) {
        let peers = std::sync::Mutex::new(Vec::new());
        let opened =
            futures_util::future::join_all((0..tunnels).map(|_| pool.get(|| h2_link(&peers))))
                .await;
        let leases = opened.into_iter().map(|opened| opened.unwrap().1).collect();
        let dialled = peers.lock().unwrap().len();
        (dialled, leases)
    }

    // Without `xmux` Xray carries everything over three connections.
    #[tokio::test]
    async fn a_burst_of_tunnels_shares_xrays_three_connections() {
        assert_eq!(burst(&pool(serde_json::json!({})), 20).await.0, 3);
    }

    #[tokio::test]
    async fn xmux_limits_are_followed() {
        let four = pool(serde_json::json!({"maxConnections": 4}));
        assert_eq!(burst(&four, 20).await.0, 4);
        let pairs = pool(serde_json::json!({"maxConcurrency": 2}));
        assert_eq!(burst(&pairs, 6).await.0, 3);
        // A connection that has served its requests takes no more tunnels.
        let spent = pool(serde_json::json!({"maxConnections": 1, "hMaxRequestTimes": 2}));
        let peers = std::sync::Mutex::new(Vec::new());
        for _ in 0..6 {
            spent.get(|| h2_link(&peers)).await.unwrap().1.requested();
        }
        assert_eq!(peers.lock().unwrap().len(), 3);
        let once = pool(serde_json::json!({"maxConnections": 1, "cMaxReuseTimes": 3}));
        assert_eq!(burst(&once, 6).await.0, 2);
    }

    #[tokio::test]
    async fn a_failed_dial_is_forgotten() {
        let pool = pool(serde_json::json!({"maxConnections": 1}));
        let failed = pool.get(|| async { anyhow::bail!("refused") }).await;
        assert!(failed.is_err());
        assert_eq!(pool.len(), 0);
        assert_eq!(burst(&pool, 3).await.0, 1);
    }

    // A long packet-up upload moves on once its connection has served its requests.
    #[tokio::test]
    async fn a_spent_connection_is_replaced_for_further_requests() {
        let pool = pool(serde_json::json!({"maxConnections": 1, "hMaxRequestTimes": 2}));
        let peers = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (_, lease) = pool.get(|| h2_link(&peers)).await.unwrap();
        lease.requested();
        assert!(!lease.spent());
        lease.requested();
        assert!(lease.spent());
        assert!(lease.renew().await.is_none(), "nothing to dial with yet");
        let dialled = peers.clone();
        pool.redial_with(Arc::new(move || {
            let peers = dialled.clone();
            Box::pin(async move {
                let (client, server) = tokio::io::duplex(1 << 16);
                peers.lock().unwrap().push(server);
                Ok(Box::new(client) as Box<dyn crate::backend::Tunnel>)
            })
        }));
        let (_, next) = lease.renew().await.unwrap().unwrap();
        assert!(!next.spent());
        assert_eq!(peers.lock().unwrap().len(), 2);
    }

    /// An XHTTP server allowing `limit` streams a connection, and the dialer to it.
    /// It answers every request and holds the stream until the client lets go.
    fn limited_server(limit: u32) -> (xhttp_link::Dial, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let (dialled, live) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let counts = (dialled.clone(), live.clone());
        let dial: xhttp_link::Dial = Arc::new(move || {
            let (dialled, live) = counts.clone();
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                let (client, server) = tokio::io::duplex(1 << 16);
                dialled.fetch_add(1, Relaxed);
                live.fetch_add(1, Relaxed);
                tokio::spawn(async move {
                    let mut connection = h2::server::Builder::new()
                        .max_concurrent_streams(limit)
                        .handshake::<_, Bytes>(server)
                        .await
                        .unwrap();
                    while let Some(Ok((request, mut respond))) = connection.accept().await {
                        tokio::spawn(async move {
                            let _request = request;
                            let ok = http::Response::new(());
                            if let Ok(mut send) = respond.send_response(ok, false) {
                                let _ = std::future::poll_fn(|cx| send.poll_reset(cx)).await;
                            }
                        });
                    }
                    live.fetch_sub(1, Relaxed);
                });
                Ok(Box::new(client) as Box<dyn crate::backend::Tunnel>)
            })
        });
        (dial, dialled, live)
    }

    /// A stream-up tunnel: a download and an upload, both answered and kept open.
    async fn stream_up(pool: &Pool, dial: &xhttp_link::Dial) -> impl Sized + use<> {
        let (link, lease) = pool
            .get(|| xhttp_link::Link::h2(dial.clone(), None))
            .await
            .unwrap();
        let down = Request::get("http://a.test/d").body(()).unwrap();
        let (down, _) = link.open(down, false).await.unwrap();
        let up = Request::post("http://a.test/u").body(()).unwrap();
        let (up, upload) = link.open(up, true).await.unwrap();
        let answered = tokio::time::timeout(Duration::from_secs(2), async {
            (down.await.unwrap(), up.await.unwrap())
        });
        let bodies = answered
            .await
            .expect("a stream queued behind a full connection");
        (bodies, upload, link, lease)
    }

    // The server's stream limit is not a limit on tunnels: Xray's HTTP/2 transport
    // dials another connection instead of queueing behind a full one.
    #[tokio::test]
    async fn tunnels_past_the_servers_stream_limit_get_more_connections() {
        let (dial, dialled, live) = limited_server(4);
        let pool = pool(serde_json::json!({}));
        let mut tunnels = Vec::new();
        for _ in 0..20 {
            tunnels.push(stream_up(&pool, &dial).await);
        }
        // 40 streams at 4 a connection.
        assert!(live.load(Relaxed) >= 10, "{}", live.load(Relaxed));
        assert_eq!(pool.len(), 3);
        // Once idle, each of Xray's three is back to a single connection.
        drop(tunnels);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(live.load(Relaxed), 3);
        // Which the next tunnel takes without dialling.
        let before = dialled.load(Relaxed);
        let _tunnel = stream_up(&pool, &dial).await;
        assert_eq!(dialled.load(Relaxed), before);
    }

    // Many tunnels may pick the connection before any of them has opened a stream.
    #[tokio::test]
    async fn a_burst_past_the_stream_limit_does_not_queue() {
        let (dial, dialled, _) = limited_server(100);
        let pool = pool(serde_json::json!({"maxConnections": 1}));
        let burst = (0..150).map(|_| stream_up(&pool, &dial));
        let _tunnels = futures_util::future::join_all(burst).await;
        assert_eq!(dialled.load(Relaxed), 3);
    }

    /// A server sending on every stream as much as flow control lets it, and
    /// counting what each took, in the order the requests came.
    fn flooding_server(server: tokio::io::DuplexStream) -> Arc<std::sync::Mutex<Vec<usize>>> {
        let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
        let counted = sent.clone();
        tokio::spawn(async move {
            let mut connection = h2::server::Builder::new()
                .handshake::<_, Bytes>(server)
                .await
                .unwrap();
            while let Some(Ok((_request, mut respond))) = connection.accept().await {
                let sent = counted.clone();
                let stream = {
                    let mut sent = sent.lock().unwrap();
                    sent.push(0);
                    sent.len() - 1
                };
                let ok = http::Response::new(());
                let mut send = respond.send_response(ok, false).unwrap();
                tokio::spawn(async move {
                    loop {
                        send.reserve_capacity(16 * 1024);
                        let Some(Ok(size)) =
                            std::future::poll_fn(|cx| send.poll_capacity(cx)).await
                        else {
                            break;
                        };
                        if send.send_data(vec![0; size].into(), false).is_err() {
                            break;
                        }
                        sent.lock().unwrap()[stream] += size;
                    }
                });
            }
        });
        sent
    }

    async fn flooded_link() -> (xhttp_link::Link, Arc<std::sync::Mutex<Vec<usize>>>) {
        let (client, server) = tokio::io::duplex(1 << 20);
        let sent = flooding_server(server);
        let client = std::sync::Mutex::new(Some(client));
        let dial: xhttp_link::Dial = Arc::new(move || {
            let client = client.lock().unwrap().take().unwrap();
            Box::pin(async move { Ok(Box::new(client) as Box<dyn crate::backend::Tunnel>) })
        });
        let budget = bdp::WindowBudget::new(bdp::PROCESS_WINDOW_BUDGET);
        (
            xhttp_link::Link::h2_with_budget(dial, None, budget)
                .await
                .unwrap(),
            sent,
        )
    }

    async fn download(link: &xhttp_link::Link) -> xhttp_link::Download {
        let request = Request::get("http://a.test/d").body(()).unwrap();
        link.open(request, false).await.unwrap().0.await.unwrap()
    }

    // The connection's window is shared: as small as a few streams', downloads that
    // nobody reads would freeze every other stream on it.
    #[tokio::test]
    async fn unread_xhttp_downloads_do_not_stop_the_others() {
        let (link, _) = flooded_link().await;
        let mut unread = Vec::new();
        for _ in 0..40 {
            unread.push(download(&link).await);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        let mut fresh = download(&link).await;
        let data = tokio::time::timeout(Duration::from_secs(2), fresh.next()).await;
        assert!(
            data.expect("stalled behind unread streams")
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn unread_grpc_downloads_do_not_stop_the_others() {
        let (client, server) = tokio::io::duplex(1 << 20);
        flooding_server(server);
        let budget = bdp::WindowBudget::new(bdp::PROCESS_WINDOW_BUDGET);
        let (sender, _) = connect_grpc_with_budget(client, None, None, budget)
            .await
            .unwrap();
        let open = || async {
            let mut sender = sender.clone().ready().await.unwrap();
            let request = Request::get("http://a.test/d").body(()).unwrap();
            let (response, _) = sender.send_request(request, true).unwrap();
            response.await.unwrap().into_body()
        };
        let mut unread = Vec::new();
        for _ in 0..8 {
            unread.push(open().await);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        let mut fresh = open().await;
        let data = tokio::time::timeout(Duration::from_secs(2), fresh.data()).await;
        assert!(data.expect("stalled behind unread streams").is_some());
    }

    // With the connection's window out of the way a stream's window is all that
    // bounds what an unread download holds, so it grows no further than Go's.
    #[tokio::test]
    async fn a_grown_stream_window_stays_within_gos() {
        let (link, sent) = flooded_link().await;
        let mut read = download(&link).await;
        let mut taken = 0;
        while taken < 256 << 20 {
            let data = read.next().await.unwrap().unwrap();
            taken += data.len();
            read.consumed(data.len()).unwrap();
        }
        let _unread = download(&link).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        let held = sent.lock().unwrap()[1];
        assert!(held <= 4 << 20, "{held}");
        assert!(held >= 1 << 20, "{held}");
    }

    // Even after a fast stream grows the window, opening many unread downloads
    // must pull the per-stream window back down within the process budget instead
    // of letting every unread stream buffer 4 MiB.
    #[tokio::test]
    async fn many_unread_xhttp_downloads_stay_within_memory_budget() {
        let (link, sent) = flooded_link().await;
        let mut fast = download(&link).await;
        let mut taken = 0;
        while taken < 64 << 20 {
            let data = fast.next().await.unwrap().unwrap();
            taken += data.len();
            fast.consumed(data.len()).unwrap();
        }
        drop(fast);

        let mut unread = Vec::new();
        for _ in 0..40 {
            unread.push(download(&link).await);
        }
        tokio::time::sleep(Duration::from_millis(600)).await;
        let counts = sent.lock().unwrap().clone();
        let buffered: usize = counts[1..].iter().sum();
        let last = *counts.last().unwrap();
        assert!(
            buffered <= 64 << 20,
            "40 unread XHTTP streams buffered {buffered} bytes (expected <= 64 MiB)"
        );
        assert!(
            last <= 1 << 20,
            "40th unread XHTTP stream still had grown window: {last} bytes"
        );
        // And a fresh stream must still not stall behind the unread ones.
        let mut fresh = download(&link).await;
        let data = tokio::time::timeout(Duration::from_secs(2), fresh.next()).await;
        assert!(
            data.expect("stalled behind unread streams")
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn many_unread_grpc_downloads_stay_within_memory_budget() {
        let (client, server) = tokio::io::duplex(1 << 20);
        let sent = flooding_server(server);
        let budget = bdp::WindowBudget::new(bdp::PROCESS_WINDOW_BUDGET);
        let (sender, arrived) = connect_grpc_with_budget(client, None, None, budget)
            .await
            .unwrap();
        let open = || {
            let sender = sender.clone();
            let arrived = arrived.clone();
            async move {
                let mut sender = sender.ready().await.unwrap();
                let request = Request::get("http://a.test/d").body(()).unwrap();
                let (response, _) = sender.send_request(request, true).unwrap();
                let guard = arrived.track_stream();
                (response.await.unwrap().into_body(), guard)
            }
        };
        let mut unread = Vec::new();
        for _ in 0..40 {
            unread.push(open().await);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        let buffered: usize = sent.lock().unwrap().iter().sum();
        assert!(
            buffered <= 16 << 20,
            "40 unread gRPC streams buffered {buffered} bytes (expected <= 16 MiB)"
        );
        let (mut fresh, _guard) = open().await;
        let data = tokio::time::timeout(Duration::from_secs(2), fresh.data()).await;
        assert!(data.expect("stalled behind unread streams").is_some());
    }

    #[test]
    fn xmux_takes_one_of_the_two_limits() {
        let both = serde_json::json!({"xmux": {"maxConnections": 2, "maxConcurrency": 2}});
        assert!(xhttp_config::Config::parse(both).is_err());
    }

    // Beyond a few, connections with nothing on them are closed.
    #[tokio::test]
    async fn only_a_few_idle_connections_are_kept() {
        let pool = pool(serde_json::json!({"maxConcurrency": 1}));
        let (dialled, leases) = burst(&pool, 3 * MAX_IDLE).await;
        assert_eq!((dialled, pool.len()), (3 * MAX_IDLE, 3 * MAX_IDLE));
        drop(leases);
        assert_eq!(pool.len(), MAX_IDLE);
    }

    #[test]
    fn subscription_extras_load() {
        let grpc: GrpcSettings = serde_json::from_value(serde_json::json!({
            "serviceName": "s", "multiMode": true, "authority": "auth.test",
            "idle_timeout": 60, "health_check_timeout": 20,
            "permit_without_stream": true, "initial_windows_size": 262144,
            "user_agent": "x"}))
        .unwrap();
        let transport = Transport::compile("grpc", "h", None, Some(grpc), None, None).unwrap();
        assert!(matches!(
            transport,
            Transport::Grpc {
                http_uri,
                https_uri,
                multi: true,
                user_agent,
                keepalive: Some(keepalive),
                initial_window: Some(262_144),
                ..
            } if http_uri.path() == "/s/TunMulti"
                && http_uri.authority().map(|a| a.as_str()) == Some("auth.test")
                && https_uri.scheme_str() == Some("https")
                && https_uri.path() == "/s/TunMulti"
                && user_agent == "x"
                && keepalive.idle == Duration::from_secs(60)
                && keepalive.timeout == Duration::from_secs(20)
                && keepalive.permit_without_stream
        ));
        let xhttp = serde_json::json!({
            "path": "/x", "mode": "auto", "noGRPCHeader": false, "xPaddingBytes": "100-1000",
            "scMaxEachPostBytes": 1000000, "extra": {"xmux": {"maxConcurrency": 1}}});
        assert!(Transport::compile("xhttp", "h", None, None, Some(xhttp), None).is_ok());
    }

    #[test]
    fn settings_for_another_transport_are_refused() {
        let grpc = serde_json::from_value(serde_json::json!({"serviceName": "s"})).unwrap();
        assert!(Transport::compile("tcp", "h", None, Some(grpc), None, None).is_err());
        assert!(Transport::compile("kcp", "h", None, None, None, None).is_err());
    }

    #[tokio::test]
    async fn spent_pool_entry_is_evicted_on_lease_drop_even_with_max_connections() {
        let pool = pool(serde_json::json!({"maxConnections": 2, "hMaxRequestTimes": 1}));
        let peers = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (_, lease) = pool.get(|| h2_link(&peers)).await.unwrap();
        assert_eq!(pool.len(), 1);
        lease.requested();
        assert!(lease.spent());
        drop(lease);
        assert_eq!(pool.len(), 0);
    }

    #[tokio::test]
    async fn connect_grpc_keepalive_closes_unresponsive_peer_respecting_permit_without_stream() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn silent_peer(mut peer: tokio::io::DuplexStream) {
            peer.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap();
            let mut sink = [0u8; 1024];
            while peer.read(&mut sink).await.is_ok_and(|n| n != 0) {}
        }

        // 1. permit_without_stream = true: closes idle connection even with 0 streams.
        let (client_io, peer_io) = tokio::io::duplex(1 << 16);
        let peer_task = tokio::spawn(silent_peer(peer_io));
        let keepalive = Some(bdp::Keepalive {
            idle: Duration::from_millis(25),
            timeout: Duration::from_millis(50),
            permit_without_stream: true,
        });
        let (sender, _arrived) = connect_grpc(client_io, keepalive, None).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if sender.clone().ready().await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("dead gRPC client connection should close after health_check_timeout");
        peer_task.abort();

        // 2. permit_without_stream = false: stays alive while idle, closes once a stream opens.
        let (client_io, peer_io) = tokio::io::duplex(1 << 16);
        let peer_task = tokio::spawn(silent_peer(peer_io));
        let keepalive = Some(bdp::Keepalive {
            idle: Duration::from_millis(25),
            timeout: Duration::from_millis(50),
            permit_without_stream: false,
        });
        let (sender, arrived) = connect_grpc(client_io, keepalive, None).await.unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(
            sender.clone().ready().await.is_ok(),
            "connection with permit_without_stream=false must stay open with 0 streams"
        );
        let _stream = grpc_tunnel(
            sender.clone(),
            arrived,
            "http",
            "example.test",
            "/s/Tun",
            "grpc-go/1.76.0",
            false,
        )
        .await
        .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if sender.clone().ready().await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("active gRPC stream on dead peer should trigger keepalive close");
        peer_task.abort();
    }

    #[tokio::test]
    async fn xhttp_and_grpc_pools_evict_immediately_on_network_changed() {
        // 1. XHTTP/xmux H2 pool eviction + fast rebuild.
        let xhttp = Transport::compile(
            "xhttp",
            "example.test",
            None,
            None,
            Some(serde_json::json!({"path": "/x", "extra": {"xmux": {"maxConnections": 2}}})),
            None,
        )
        .unwrap();
        let Transport::Xhttp { pool, idle, .. } = &xhttp else {
            unreachable!()
        };
        let peers = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (_, lease) = pool.get(|| h2_link(&peers)).await.unwrap();
        drop(lease);
        assert_eq!(pool.len(), 1);

        let start = Instant::now();
        xhttp.on_network_changed();
        assert_eq!(pool.len(), 0, "XHTTP H2 pool must evict immediately");
        assert!(idle.lock().unwrap().is_empty());

        // Fast rebuild succeeds in milliseconds.
        let (_, lease2) = pool.get(|| h2_link(&peers)).await.unwrap();
        drop(lease2);
        assert_eq!(pool.len(), 1);
        assert!(start.elapsed() < Duration::from_millis(500));

        // 2. gRPC/h2 shared pool eviction + generation bump.
        let grpc_settings: GrpcSettings =
            serde_json::from_value(serde_json::json!({"serviceName": "s"})).unwrap();
        let grpc_transport = Transport::compile(
            "grpc",
            "example.test",
            None,
            Some(grpc_settings),
            None,
            None,
        )
        .unwrap();
        let Transport::Grpc {
            shared, generation, ..
        } = &grpc_transport
        else {
            unreachable!()
        };
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let server_task = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            while let Some(Ok(_)) = conn.accept().await {}
        });
        let (sender, received) = connect_grpc(client_io, None, None).await.unwrap();
        let gen_before = generation.load(Relaxed);
        *shared.write().unwrap() = Some((gen_before, 1, sender, received));
        assert!(shared.read().unwrap().is_some());

        grpc_transport.on_network_changed();
        assert_eq!(generation.load(Relaxed), gen_before + 1);
        assert!(
            shared.read().unwrap().is_none(),
            "gRPC shared h2 connection must be evicted immediately"
        );
        server_task.abort();
    }

    #[tokio::test]
    async fn xhttp_h3_pool_rebinds_quic_socket_on_network_changed() {
        use crate::quic;
        use crate::udpmask::UdpMask;

        let key = rcgen::generate_simple_self_signed(vec!["h3.test".into()]).unwrap();
        let certificates = quic::Certificates::new(
            vec![quic::Certificate {
                certificate: Some(key.cert.pem().lines().map(str::to_owned).collect()),
                certificate_file: None,
                key: Some(
                    key.signing_key
                        .serialize_pem()
                        .lines()
                        .map(str::to_owned)
                        .collect(),
                ),
                key_file: None,
                ocsp_stapling: 0,
                one_time_loading: true,
            }],
            false,
        )
        .unwrap();
        let server_cfg = quic::server_config(
            Arc::new(certificates),
            b"h3",
            quinn::TransportConfig::default(),
        )
        .unwrap();
        let server = quic::listen_with(
            "127.0.0.1:0".parse().unwrap(),
            server_cfg,
            &UdpMask::default(),
            0,
            "",
            false,
        )
        .unwrap();
        let server_addr = server.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let conn = server.accept().await.unwrap().await.unwrap();
            let mut h3_srv: h3::server::Connection<h3_quinn::Connection, Bytes> =
                h3::server::builder()
                    .build(h3_quinn::Connection::new(conn))
                    .await
                    .unwrap();
            while let Ok(Some(resolver)) = h3_srv.accept().await {
                tokio::spawn(async move {
                    if let Ok((_req, mut stream)) = resolver.resolve_request().await {
                        let resp = http::Response::builder().status(200).body(()).unwrap();
                        let _ = stream.send_response(resp).await;
                        let _ = stream.send_data(Bytes::from_static(b"ok")).await;
                        let _ = stream.finish().await;
                    }
                });
            }
        });

        let pin = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, key.cert.der());
        let crypto = quic::client_crypto(
            vec![pin.as_ref().try_into().unwrap()],
            || Ok(Vec::new()),
            b"h3",
        )
        .unwrap();
        let client_cfg = quinn::ClientConfig::new(crypto);

        let pool = pool(serde_json::json!({"maxConnections": 1}));
        let ep_slot = Arc::new(std::sync::Mutex::new(None::<quic::RebindableEndpoint>));
        let ep_slot_dial = ep_slot.clone();
        let (link, lease) = pool
            .get(|| {
                let client_cfg = client_cfg.clone();
                let ep_slot_dial = ep_slot_dial.clone();
                async move {
                    let (conn, ep) = quic::connect_with_endpoint(
                        server_addr,
                        "h3.test",
                        client_cfg,
                        &UdpMask::default(),
                        0,
                        "",
                    )
                    .await?;
                    *ep_slot_dial.lock().unwrap() = Some(ep.clone());
                    xhttp_link::h3_with_endpoint(conn, Some(ep)).await
                }
            })
            .await
            .unwrap();
        drop(lease);
        let addr_before = ep_slot
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .local_addr()
            .unwrap();

        // Trigger network change: H3 link should rebind its UDP socket live and stay pooled.
        let start = Instant::now();
        pool.on_network_changed();
        assert_eq!(pool.len(), 1, "rebound H3 connection should stay pooled");
        let addr_after = ep_slot
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .local_addr()
            .unwrap();
        assert_ne!(
            addr_before.port(),
            addr_after.port(),
            "H3 QUIC endpoint must bind a fresh UDP port on network change"
        );

        // Verify H3 request over the migrated connection succeeds in milliseconds.
        let req = Request::get("https://h3.test/ping").body(()).unwrap();
        let (answer, _) = link.open(req, false).await.unwrap();
        let mut download = answer.await.unwrap();
        let body = download.next().await.unwrap().unwrap();
        assert_eq!(&body[..], b"ok");
        assert!(start.elapsed() < Duration::from_millis(500));

        server_task.abort();
    }

    #[tokio::test]
    async fn outbound_websocket_transfers_several_megabytes_without_write_buffer_full() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client_io, server_io) = tokio::io::duplex(32 * 1024);
        let total_bytes: usize = 4 * 1024 * 1024;
        let payload: Vec<u8> = (0..total_bytes)
            .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
            .collect();
        let expected = payload.clone();

        let server = tokio::spawn(async move {
            let settings = ws::Settings {
                path: "/ws".into(),
                host: "ws.test".into(),
                ..Default::default()
            };
            let (mut ws_server, _) = ws::accept(server_io, &settings, &[]).await.unwrap();
            let mut received = Vec::with_capacity(total_bytes);
            let mut buf = vec![0u8; 64 * 1024];
            while received.len() < total_bytes {
                let n = ws_server.read(&mut buf).await.unwrap();
                assert!(n > 0, "unexpected EOF after {} bytes", received.len());
                received.extend_from_slice(&buf[..n]);
            }
            received
        });

        let mut client = websocket(client_io, "/ws", "ws.test", &[], true)
            .await
            .unwrap();
        // Write in 128 KiB chunks so Ws::poll_write hits the 64 KiB frame cap repeatedly.
        for chunk in payload.chunks(128 * 1024) {
            client.write_all(chunk).await.unwrap();
        }
        client.flush().await.unwrap();

        let received = server.await.unwrap();
        assert_eq!(received.len(), expected.len());
        assert_eq!(received, expected);
    }

    #[tokio::test]
    async fn outbound_grpc_tunnel_sends_xray_compatible_headers_and_hunk_frames() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            let (req, mut respond) = conn.accept().await.unwrap().unwrap();
            let drive = tokio::spawn(async move {
                while let Some(res) = conn.accept().await {
                    if res.is_err() {
                        break;
                    }
                }
            });
            assert_eq!(req.method(), http::Method::POST);
            assert_eq!(req.uri().path(), "/myservice/Tun");
            assert_eq!(
                req.uri().authority().map(|a| a.as_str()),
                Some("example.com")
            );
            assert_eq!(
                req.headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok()),
                Some("application/grpc")
            );
            assert_eq!(
                req.headers().get("te").and_then(|v| v.to_str().ok()),
                Some("trailers")
            );
            assert_eq!(
                req.headers()
                    .get("user-agent")
                    .and_then(|v| v.to_str().ok()),
                Some("grpc-go/1.76.0")
            );

            let resp = http::Response::builder()
                .status(http::StatusCode::OK)
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let mut send = respond.send_response(resp, false).unwrap();
            let mut body = req.into_body();
            let chunk = body.data().await.unwrap().unwrap();
            // Echo back the exact gRPC Hunk frame.
            send.send_data(chunk, false).unwrap();
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
            send.send_trailers(trailers).unwrap();
            let _ = drive.await;
        });

        let (sender, arrived) = connect_grpc(client_io, None, None).await.unwrap();
        let mut stream = grpc_tunnel(
            sender,
            arrived,
            "https",
            "example.com",
            "/myservice/Tun",
            "grpc-go/1.76.0",
            false,
        )
        .await
        .unwrap();
        stream.write_all(b"hello xray grpc").await.unwrap();
        stream.flush().await.unwrap();

        let mut echoed = vec![0u8; 15];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"hello xray grpc");
        drop(stream);
        server.await.unwrap();
    }
}
