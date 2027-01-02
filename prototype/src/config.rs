use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use crate::backend::Backend;
use crate::fallback::{Fallback, FallbackConfig};
use crate::go_router::{GoRouter, connect_abstract};
use anyhow::{Context, Result, bail, ensure};
use rustls::ServerConfig;
use rustls::crypto::{Credentials, Identity, SelectedCredential, SingleCredential};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use rustls::server::{
    ClientHello, ClientHelloVerifier, NoServerSessionStorage, RealityClientHello,
    RealityClientHelloProbe, ServerCredentialResolver, Tls13Tickets,
};
use rustls_aws_lc_rs::reality::{
    RealityServerVerifierConfig, default_x25519_tls13_reality_provider,
};
use rustls_aws_lc_rs::{DEFAULT_PROVIDER, DEFAULT_TLS12_PROVIDER, DEFAULT_TLS13_PROVIDER};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Child;
use uuid::Uuid;

use crate::routing::{Host, Outbound, Router, RoutingConfig, Target};
use crate::sniff::Sniffing;
use crate::state::{State, Traffic, User, Users, VISION, user_key};

pub struct Inbound {
    pub tag: String,
    /// Every TCP/QUIC listener, in ascending port order. Empty for a unix
    /// socket inbound.
    pub addresses: Vec<SocketAddr>,
    pub unix: Option<UnixListen>,
    pub fallbacks: Vec<Fallback>,
    pub fragment: Option<Arc<crate::finalmask::Fragment>>,
    pub transport: Transport,
    pub users: Arc<Users>,
    pub socket_options: SocketOptions,
    pub sniffing: Sniffing,
    pub decryption: Option<Arc<crate::vless_enc::ServerInstance>>,
    pub smux: Option<crate::smux::InboundConfig>,
}

pub enum Transport {
    Reality {
        tls: Arc<ServerConfig>,
        verifier: Arc<VerifyServerName>,
        fallback: Option<RealityTarget>,
        fallback_proxy_version: u8,
        fallback_limits: crate::fallback_limit::Limits,
        xhttp: Option<Arc<crate::xhttp::Settings>>,
        grpc: Option<Arc<crate::grpc::Settings>>,
        post_handshake: Arc<crate::mimic::PostHandshake>,
    },
    Grpc(crate::grpc::Settings),
    /// VLESS with nothing around it, for links that are private already.
    Raw,
    /// Cleartext XHTTP behind a reverse proxy.
    Xhttp(Arc<crate::xhttp::Settings>),
    Tls {
        tls: Arc<crate::cert_reload::ReloadableTlsAcceptor>,
        xhttp: Option<Arc<crate::xhttp::Settings>>,
        grpc: Option<Arc<crate::grpc::Settings>>,
    },
    WebSocket(crate::ws::Settings),
    /// XHTTP over HTTP/3: a QUIC listener in place of a TCP one.
    Http3 {
        server: quinn::ServerConfig,
        mask: crate::udpmask::UdpMask,
        xhttp: Arc<crate::xhttp::Settings>,
    },
    WebSocketTls {
        tls: Arc<crate::cert_reload::ReloadableTlsAcceptor>,
        settings: crate::ws::Settings,
    },
    HttpUpgrade(crate::httpupgrade::Settings),
    HttpUpgradeTls {
        tls: Arc<crate::cert_reload::ReloadableTlsAcceptor>,
        settings: crate::httpupgrade::Settings,
    },
}

impl Transport {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Reality { .. } => "reality",
            Self::Grpc(_) => "grpc",
            Self::Raw => "raw",
            Self::Xhttp(_) => "xhttp",
            Self::Tls { .. } => "tls",
            Self::WebSocket(_) => "ws",
            Self::Http3 { .. } => "h3",
            Self::WebSocketTls { .. } => "ws-tls",
            Self::HttpUpgrade(_) => "httpupgrade",
            Self::HttpUpgradeTls { .. } => "httpupgrade-tls",
        }
    }
}

/// A "/path,0666" listen address.
pub struct UnixListen {
    pub path: PathBuf,
    pub mode: Option<u32>,
}

/// Xray's JSON decoder ignores fields it does not know. Doing the same keeps a panel
/// profile loadable when the panel is newer than this core, but a typo must not pass
/// unseen, so each ignored name is logged as a warning.
pub(crate) fn warn_unknown_fields(value: Option<&serde_json::Value>, known: &[&str], what: &str) {
    let Some(object) = value.and_then(|value| value.as_object()) else {
        return;
    };
    for name in object.keys().filter(|name| !known.contains(&name.as_str())) {
        crate::log::warn(
            "infra/conf",
            &crate::i18n::ignoring_unknown_field(what, name),
        );
    }
}

/// A string list as Xray's `StringList` reads it: `["a", "b"]` or `"a,b"`.
fn de_string_list<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> std::result::Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum List {
        Many(Vec<String>),
        One(String),
    }
    Ok(match List::deserialize(input)? {
        List::Many(items) => items,
        List::One(text) => text
            .split(',')
            .filter(|item| !item.is_empty())
            .map(str::to_owned)
            .collect(),
    })
}

/// Upper bound on listeners one inbound may open from a port range/list.
/// A config with `"port": "1-65535"` must not create 65k sockets.
pub const MAX_INBOUND_PORTS: usize = 1024;

/// Xray's inbound `port`: a number, `"1000-2000"`, `"443,8443"`, or a list of
/// those. Ports are normalised to an ascending, duplicate-free list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PortSpec {
    ports: Vec<u16>,
}

impl PortSpec {
    pub fn ports(&self) -> &[u16] {
        &self.ports
    }

    pub fn is_empty(&self) -> bool {
        self.ports.is_empty()
    }

    fn push_number(&mut self, port: u64) -> Result<()> {
        ensure!(
            (1..=u64::from(u16::MAX)).contains(&port),
            "invalid inbound port {port}"
        );
        let port = port as u16;
        if self.ports.contains(&port) {
            return Ok(());
        }
        ensure!(
            self.ports.len() < MAX_INBOUND_PORTS,
            "too many inbound ports (limit {MAX_INBOUND_PORTS})"
        );
        self.ports.push(port);
        Ok(())
    }

    fn push_text(&mut self, text: &str) -> Result<()> {
        for part in text.split(',') {
            let part = part.trim();
            ensure!(!part.is_empty(), "empty inbound port");
            if let Some((from, to)) = part.split_once('-') {
                let from: u64 = from
                    .trim()
                    .parse()
                    .with_context(|| format!("invalid inbound port range {part:?}"))?;
                let to: u64 = to
                    .trim()
                    .parse()
                    .with_context(|| format!("invalid inbound port range {part:?}"))?;
                ensure!(from <= to, "reversed inbound port range {part:?}");
                ensure!(
                    (1..=u64::from(u16::MAX)).contains(&from)
                        && (1..=u64::from(u16::MAX)).contains(&to),
                    "invalid inbound port range {part:?}"
                );
                let count = (to - from) as usize + 1;
                ensure!(
                    count <= MAX_INBOUND_PORTS,
                    "too many inbound ports (limit {MAX_INBOUND_PORTS})"
                );
                for port in from..=to {
                    self.push_number(port)?;
                }
            } else {
                self.push_number(
                    part.parse()
                        .with_context(|| format!("invalid inbound port {part:?}"))?,
                )?;
            }
        }
        Ok(())
    }

    fn finish(&mut self) -> Result<()> {
        ensure!(!self.ports.is_empty(), "inbound port list is empty");
        self.ports.sort_unstable();
        self.ports.dedup();
        ensure!(
            self.ports.len() <= MAX_INBOUND_PORTS,
            "too many inbound ports (limit {MAX_INBOUND_PORTS})"
        );
        Ok(())
    }
}

impl<'de> Deserialize<'de> for PortSpec {
    fn deserialize<D: serde::Deserializer<'de>>(input: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Item {
            Number(u64),
            Text(String),
        }
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Number(u64),
            Text(String),
            List(Vec<Item>),
        }
        let raw = Raw::deserialize(input)?;
        let mut spec = Self::default();
        let result = match raw {
            Raw::Number(port) => spec.push_number(port),
            Raw::Text(text) => spec.push_text(&text),
            Raw::List(items) => {
                let mut result = Ok(());
                for item in items {
                    result = match item {
                        Item::Number(port) => spec.push_number(port),
                        Item::Text(text) => spec.push_text(&text),
                    };
                    if result.is_err() {
                        break;
                    }
                }
                result
            }
        };
        result
            .and_then(|()| spec.finish())
            .map(|()| spec)
            .map_err(serde::de::Error::custom)
    }
}

/// An inbound's `listen` as Xray reads it: absent or empty is `default` (every
/// address), `localhost` is loopback, otherwise an IP literal.
pub(crate) fn listen_ip(listen: Option<&str>, default: IpAddr) -> Result<IpAddr> {
    match listen.map(str::trim) {
        None | Some("") => Ok(default),
        Some(name) if name.eq_ignore_ascii_case("localhost") => {
            Ok(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
        }
        Some(text) => text
            .parse()
            .with_context(|| format!("unsupported listen address {text:?}")),
    }
}

fn listen_addresses(
    listen: Option<&str>,
    ports: &PortSpec,
) -> Result<(Vec<SocketAddr>, Option<UnixListen>)> {
    let any = IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
    let listen = listen.unwrap_or_default();
    if listen.starts_with('/') {
        let (path, mode) = match listen.split_once(',') {
            Some((path, mode)) => {
                let mode = u32::from_str_radix(mode, 8).context("invalid unix socket mode")?;
                (path, Some(mode))
            }
            None => (listen, None),
        };
        let unix = UnixListen {
            path: path.into(),
            mode,
        };
        return Ok((Vec::new(), Some(unix)));
    }
    let ip = listen_ip(Some(listen), any)?;
    ensure!(!ports.is_empty(), "inbound without a port");
    Ok((
        ports
            .ports()
            .iter()
            .map(|port| SocketAddr::new(ip, *port))
            .collect(),
        None,
    ))
}

pub struct Config {
    pub inbounds: Vec<Inbound>,
    pub shadowsocks: Vec<crate::shadowsocks::Inbound>,
    pub hysteria: Vec<crate::hysteria::Inbound>,
    pub wireguard: Vec<crate::wireguard::Inbound>,
    pub anytls: Vec<crate::anytls::AnyTlsInboundConfig>,
    pub tuic: Vec<crate::tuic::TuicInbound>,
    pub shadowtls: Vec<crate::shadowtls::ShadowTlsInboundConfig>,
    pub naive: Vec<crate::naive::NaiveInboundConfig>,
    pub mieru: Vec<crate::mieru::MieruInboundConfig>,
    pub shadowquic: Vec<crate::shadowquic::ShadowQuicInbound>,
    pub masque: Vec<crate::masque::MasqueInbound>,
    /// Client side: local proxies for applications on this host.
    pub local: Vec<crate::client::Inbound>,
    pub dokodemo: Vec<crate::dokodemo::Inbound>,
    pub tun: Vec<crate::tun::Inbound>,
    pub reverse_bridges: Vec<crate::reverse::Bridge>,
    pub api_socket: Option<String>,
    pub api_tcp: Option<SocketAddr>,
    pub api_mode: crate::api_clash::ApiMode,
    pub clash_api: Option<crate::api_clash::ClashApiConfig>,
    pub auto_redirect: Option<crate::tproxy::AutoRedirectConfig>,
    pub io_uring: crate::io_uring_copy::IoUringConfig,
    pub probe_defense: crate::probe_defense::ProbeDefenseConfig,
    pub metrics_listen: Option<SocketAddr>,
    pub cert_reloader: Arc<crate::cert_reload::CertReloader>,
    pub backend: Arc<Backend>,
    pub companion: Option<Child>,
    pub state: Arc<State>,
}

#[derive(Deserialize)]
struct LegacyConfig {
    listen: SocketAddr,
    targets: Vec<SocketAddr>,
    uuid: String,
    server_name: String,
    client_version: [u8; 3],
    short_id: String,
    private_key: String,
}

#[derive(Deserialize)]
struct VersionConfig {
    #[serde(default)]
    min: String,
    #[serde(default)]
    max: String,
}

impl VersionConfig {
    fn check(&self, core_version: &str) -> Result<()> {
        if !self.min.is_empty() && compare_versions(&self.min, core_version)? > 0 {
            bail!("this config must be run on version {} or higher", self.min);
        }
        if !self.max.is_empty() && compare_versions(&self.max, core_version)? < 0 {
            bail!("this config should be run on version {} or lower", self.max);
        }
        Ok(())
    }
}

/// Xray's `app/version` comparison: dot-separated integers, zero-padded to equal length.
fn compare_versions(a: &str, b: &str) -> Result<i8> {
    let parse = |text: &str| -> Result<Vec<i64>> {
        text.split('.')
            .map(|part| {
                part.parse::<i64>()
                    .with_context(|| format!("invalid version component {part:?} in {text:?}"))
            })
            .collect()
    };
    let a = parse(a)?;
    let b = parse(b)?;
    let len = a.len().max(b.len());
    for index in 0..len {
        let left = a.get(index).copied().unwrap_or(0);
        let right = b.get(index).copied().unwrap_or(0);
        if left < right {
            return Ok(-1);
        }
        if left > right {
            return Ok(1);
        }
    }
    Ok(0)
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ApiConfig {
    #[serde(default)]
    tag: String,
    #[serde(default)]
    listen: String,
    #[serde(default, rename = "type", alias = "mode", alias = "protocol")]
    pub api_type: crate::api_clash::ApiMode,
    #[serde(default)]
    pub clash: Option<crate::api_clash::ClashApiConfig>,
    /// XRUST extension: the gRPC API has no authentication, so a non-loopback
    /// `listen` needs this explicit opt-in (or `XRUST_API_ALLOW_REMOTE=1`).
    #[serde(default, rename = "allowRemote")]
    allow_remote: bool,
    #[serde(default)]
    _services: Vec<String>,
}

fn api_remote_allowed(config: bool) -> bool {
    config
        || std::env::var("XRUST_API_ALLOW_REMOTE").is_ok_and(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
}

fn check_api_tcp(address: SocketAddr, allow_remote: bool) -> Result<()> {
    if address.ip().is_loopback() {
        return Ok(());
    }
    ensure!(
        allow_remote,
        "api.listen {address} is not loopback; the gRPC API has no authentication. \
         Set api.allowRemote=true or XRUST_API_ALLOW_REMOTE=1 to expose it deliberately"
    );
    crate::log::warn(
        "app/commander",
        &format!("gRPC API is exposed on {address} without authentication"),
    );
    Ok(())
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MetricsConfig {
    #[serde(default, rename = "tag")]
    _tag: String,
    #[serde(default)]
    listen: String,
}

#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PolicyConfig {
    #[serde(default)]
    pub max_connections_per_user: usize,
    #[serde(default)]
    pub speed_limit: Option<String>,
    #[serde(default)]
    pub uplink_speed_limit: Option<String>,
    #[serde(default)]
    pub downlink_speed_limit: Option<String>,
    #[serde(default)]
    pub speed_burst: Option<String>,
    #[serde(default, rename = "speedScope")]
    pub speed_scope: crate::shaper::SpeedScope,
    #[serde(default, rename = "speedRedis")]
    pub speed_redis: Option<crate::shaper::SpeedRedisConfig>,
    #[serde(default)]
    pub levels: HashMap<String, PolicyLevelConfig>,
    #[serde(default)]
    pub system: Option<PolicySystemConfig>,
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PolicySystemConfig {
    #[serde(default)]
    pub stats_inbound_uplink: bool,
    #[serde(default)]
    pub stats_inbound_downlink: bool,
    #[serde(default)]
    pub stats_outbound_uplink: bool,
    #[serde(default)]
    pub stats_outbound_downlink: bool,
}

#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PolicyLevelConfig {
    // Seconds as uint32, as Xray's `policy.Second`: a larger number is refused.
    #[serde(default)]
    pub handshake: Option<u32>,
    #[serde(default)]
    pub conn_idle: Option<u32>,
    #[serde(default)]
    pub uplink_only: Option<u32>,
    #[serde(default)]
    pub downlink_only: Option<u32>,
    #[serde(default)]
    pub max_connections_per_user: usize,
    #[serde(default)]
    pub speed_limit: Option<String>,
    #[serde(default)]
    pub uplink_speed_limit: Option<String>,
    #[serde(default)]
    pub downlink_speed_limit: Option<String>,
    #[serde(default)]
    pub speed_burst: Option<String>,
    #[serde(default)]
    pub buffer_size: Option<i32>,
    #[serde(default)]
    pub stats_user_uplink: bool,
    #[serde(default)]
    pub stats_user_downlink: bool,
    #[serde(default)]
    pub stats_user_online: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct CompiledPolicy {
    pub default_level: crate::state::LevelPolicy,
    pub levels: HashMap<u32, crate::state::LevelPolicy>,
    pub system: crate::state::SystemPolicy,
    pub max_connections_per_user: usize,
    pub speed_scope: crate::shaper::SpeedScope,
    pub speed_redis: Option<crate::shaper::SpeedRedisConfig>,
}

impl CompiledPolicy {
    pub fn apply(&self, stats: &Traffic) {
        stats
            .policy
            .apply_with_system(self.default_level, self.levels.clone(), self.system);
        stats
            .user_limiter
            .set_max_per_user(self.max_connections_per_user);
        stats.shaper.apply_policy_with_scope(
            &self.default_level,
            &self.levels,
            self.speed_scope,
            self.speed_redis.clone(),
        );
    }
}

const POLICY_FIELDS: &[&str] = &[
    "maxConnectionsPerUser",
    "speedLimit",
    "uplinkSpeedLimit",
    "downlinkSpeedLimit",
    "speedBurst",
    "speedScope",
    "speedRedis",
    "levels",
    "system",
];
const POLICY_SYSTEM_FIELDS: &[&str] = &[
    "statsInboundUplink",
    "statsInboundDownlink",
    "statsOutboundUplink",
    "statsOutboundDownlink",
];
const POLICY_LEVEL_FIELDS: &[&str] = &[
    "handshake",
    "connIdle",
    "uplinkOnly",
    "downlinkOnly",
    "maxConnectionsPerUser",
    "speedLimit",
    "uplinkSpeedLimit",
    "downlinkSpeedLimit",
    "speedBurst",
    "bufferSize",
    "statsUserUplink",
    "statsUserDownlink",
    "statsUserOnline",
];

/// Xray ignores policy fields it does not know; so do we, but each one is logged.
pub(crate) fn warn_policy_fields(policy: Option<&serde_json::Value>) {
    warn_unknown_fields(policy, POLICY_FIELDS, "policy");
    warn_unknown_fields(
        policy.and_then(|policy| policy.get("system")),
        POLICY_SYSTEM_FIELDS,
        "policy.system",
    );
    if let Some(levels) = policy
        .and_then(|policy| policy.get("levels"))
        .and_then(|levels| levels.as_object())
    {
        for (level, value) in levels {
            warn_unknown_fields(
                Some(value),
                POLICY_LEVEL_FIELDS,
                &format!("policy.levels.{level}"),
            );
        }
    }
}

fn no_outbounds() -> serde_json::Value {
    serde_json::Value::Array(Vec::new())
}

pub(crate) mod strict;

const PROFILE_FIELDS: &[&str] = &[
    "language",
    "version",
    "log",
    "api",
    "metrics",
    "policy",
    "fakedns",
    "fakeDns",
    "inbounds",
    "outbounds",
    "routing",
    "dns",
    "observatory",
    "burstObservatory",
    "reverse",
    "hints",
    "stats",
    "autoRedirect",
    "auto_redirect",
    "ioUring",
    "io_uring",
    "probeDefense",
    "probe_defense",
];

#[derive(Deserialize)]
struct Profile {
    #[serde(default)]
    language: Option<crate::i18n::Language>,
    #[serde(default)]
    version: Option<VersionConfig>,
    #[serde(default)]
    log: Option<crate::log::LogConfig>,
    #[serde(default)]
    api: Option<ApiConfig>,
    #[serde(default)]
    metrics: Option<MetricsConfig>,
    #[serde(default)]
    policy: Option<PolicyConfig>,
    #[serde(default, alias = "fakeDns")]
    fakedns: Option<crate::fakedns::FakeDnsConfig>,
    #[serde(default)]
    inbounds: Vec<serde_json::Value>,
    /// Optional as in Xray: Remnanode serves `{}` until the panel sends a profile.
    #[serde(default = "no_outbounds")]
    outbounds: serde_json::Value,
    #[serde(default)]
    routing: serde_json::Value,
    #[serde(default)]
    dns: Option<serde_json::Value>,
    #[serde(default)]
    observatory: Option<crate::balancer::ObservatoryConfig>,
    #[serde(default, rename = "burstObservatory")]
    burst_observatory: Option<crate::balancer::BurstObservatoryConfig>,
    #[serde(default)]
    reverse: Option<crate::reverse::ReverseConfig>,
    #[serde(default)]
    hints: Option<crate::hints::HintsConfig>,
    #[serde(default, rename = "autoRedirect", alias = "auto_redirect")]
    pub auto_redirect: Option<crate::tproxy::AutoRedirectConfig>,
    #[serde(default, rename = "ioUring", alias = "io_uring")]
    pub io_uring: crate::io_uring_copy::IoUringConfig,
    #[serde(default, rename = "probeDefense", alias = "probe_defense")]
    pub probe_defense: crate::probe_defense::ProbeDefenseConfig,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VlessInbound {
    #[serde(default)]
    tag: String,
    #[serde(default)]
    port: PortSpec,
    #[serde(default)]
    listen: Option<String>,
    settings: VlessSettings,
    // Xray: absent streamSettings is plain raw TCP.
    #[serde(default)]
    stream_settings: StreamSettings,
    #[serde(default)]
    sniffing: Option<Sniffing>,
}

const VLESS_INBOUND_FIELDS: &[&str] = &[
    "tag",
    "protocol",
    "port",
    "listen",
    "settings",
    "streamSettings",
    "sniffing",
    "smux",
];

const VLESS_SETTINGS_FIELDS: &[&str] = &[
    "users",
    "clients",
    "decryption",
    "fallbacks",
    "flow",
    "testseed",
    "clientsDefaults",
];
const VLESS_CLIENT_FIELDS: &[&str] = &[
    "id",
    "email",
    "flow",
    "level",
    "encryption",
    "reverse",
    "testseed",
    "speedLimit",
    "uplinkSpeedLimit",
    "downlinkSpeedLimit",
    "speedBurst",
];

/// Unknown fields as Xray treats them: ignored, but not silently.
fn warn_vless_inbound_fields(value: &serde_json::Value) {
    warn_unknown_fields(Some(value), VLESS_INBOUND_FIELDS, "VLESS inbound");
    let settings = value.get("settings");
    warn_unknown_fields(settings, VLESS_SETTINGS_FIELDS, "VLESS settings");
    if settings
        .and_then(|s| s.get("testseed"))
        .is_some_and(|v| !v.is_null())
    {
        crate::log::warn(
            "infra/conf",
            "VLESS settings: ignoring unsupported field \"testseed\"",
        );
    }
    for list in ["users", "clients"] {
        for client in settings
            .and_then(|settings| settings.get(list))
            .and_then(|list| list.as_array())
            .into_iter()
            .flatten()
        {
            warn_unknown_fields(Some(client), VLESS_CLIENT_FIELDS, "VLESS client");
            if client.get("testseed").is_some_and(|v| !v.is_null()) {
                crate::log::warn(
                    "infra/conf",
                    "VLESS client: ignoring unsupported field \"testseed\"",
                );
            }
        }
    }
    let stream = value.get("streamSettings");
    warn_unknown_fields(stream, STREAM_SETTINGS_FIELDS, "streamSettings");
    for ignored in [
        "kcpSettings",
        "hysteriaSettings",
        "masqueSettings",
        "xdriveSettings",
    ] {
        if stream
            .and_then(|s| s.get(ignored))
            .is_some_and(|v| !v.is_null())
        {
            crate::log::warn(
                "infra/conf",
                &format!("streamSettings: ignoring unsupported field {ignored:?}"),
            );
        }
    }
    warn_unknown_fields(
        stream.and_then(|stream| stream.get("tlsSettings")),
        TLS_SETTINGS_FIELDS,
        "tlsSettings",
    );
    warn_unknown_fields(
        stream.and_then(|stream| stream.get("realitySettings")),
        REALITY_SETTINGS_FIELDS,
        "realitySettings",
    );
    let sockopt = stream.and_then(|stream| stream.get("sockopt"));
    warn_unknown_fields(sockopt, SOCKOPT_FIELDS, "sockopt");
}

// Fields Xray reads that this core accepts and does not use.
#[allow(dead_code)]
#[derive(Deserialize)]
struct VlessSettings {
    #[serde(default)]
    decryption: String,
    #[serde(default)]
    flow: String,
    /// Xray reads `users` and `clients`; `clients` wins when both are present.
    #[serde(default)]
    users: Option<Vec<VlessClient>>,
    #[serde(default)]
    clients: Option<Vec<VlessClient>>,
    /// Remnawave's per-inbound defaults for clients without an explicit flow.
    #[serde(default, rename = "clientsDefaults")]
    clients_defaults: Option<VlessClientsDefaults>,
    #[serde(default)]
    fallbacks: Vec<FallbackConfig>,
    /// Vision padding test seed: read by Xray, no effect on a server here.
    #[serde(default)]
    testseed: serde::de::IgnoredAny,
}

/// `clientsDefaults` written by Remnawave. Unknown keys are ignored on purpose:
/// the panel may add fields before the core learns about them, and they must not
/// stop the inbound from loading.
#[derive(Deserialize)]
struct VlessClientsDefaults {
    #[serde(default)]
    flow: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VlessReverseConfig {
    pub tag: String,
}

// Fields Xray reads that this core accepts and does not use.
#[allow(dead_code)]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VlessClient {
    id: String,
    /// Xray refuses a non-empty `encryption` on an inbound user.
    #[serde(default)]
    encryption: String,
    #[serde(default)]
    testseed: serde::de::IgnoredAny,
    /// Modern VLESS reverse proxy account (`reverse: { tag: "..." }`).
    #[serde(default)]
    reverse: Option<VlessReverseConfig>,
    #[serde(default)]
    email: String,
    #[serde(default)]
    flow: String,
    #[serde(default)]
    level: u32,
    #[serde(default)]
    speed_limit: Option<String>,
    #[serde(default)]
    uplink_speed_limit: Option<String>,
    #[serde(default)]
    downlink_speed_limit: Option<String>,
    #[serde(default)]
    speed_burst: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InboundTcpHeader {
    #[serde(default, rename = "type")]
    kind: String,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InboundTcpSettings {
    #[serde(default)]
    accept_proxy_protocol: bool,
    #[serde(default)]
    header: InboundTcpHeader,
}

const STREAM_SETTINGS_FIELDS: &[&str] = &[
    "address",
    "port",
    "method",
    "network",
    "security",
    "finalmask",
    "tlsSettings",
    "realitySettings",
    "rawSettings",
    "tcpSettings",
    "xhttpSettings",
    "splithttpSettings",
    "kcpSettings",
    "grpcSettings",
    "wsSettings",
    "httpupgradeSettings",
    "hysteriaSettings",
    "masqueSettings",
    "xdriveSettings",
    "sockopt",
];

// Fields Xray reads that this core accepts and does not use.
#[allow(dead_code)]
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StreamSettings {
    /// Xray's `method` overrides `network`; absent both, the transport is raw TCP.
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    network: Option<String>,
    #[serde(default)]
    security: String,
    // Fields of Xray's StreamConfig that no inbound here uses.
    #[serde(default)]
    address: serde::de::IgnoredAny,
    #[serde(default)]
    port: serde::de::IgnoredAny,
    #[serde(default)]
    kcp_settings: serde::de::IgnoredAny,
    #[serde(default)]
    hysteria_settings: serde::de::IgnoredAny,
    #[serde(default)]
    masque_settings: serde::de::IgnoredAny,
    #[serde(default)]
    xdrive_settings: serde::de::IgnoredAny,
    /// Parsed only under `security: "reality"`: Xray's `Build` ignores a leftover
    /// block otherwise, so its required fields must not fail a plain-security inbound.
    reality_settings: Option<serde_json::Value>,
    /// Parsed only under `security: "tls"` (see `reality_settings`).
    tls_settings: Option<serde_json::Value>,
    #[serde(alias = "rawSettings")]
    tcp_settings: Option<InboundTcpSettings>,
    ws_settings: Option<crate::ws::Settings>,
    httpupgrade_settings: Option<crate::httpupgrade::Settings>,
    #[serde(alias = "splithttpSettings")]
    xhttp_settings: Option<crate::xhttp::Settings>,
    grpc_settings: Option<crate::grpc::Settings>,
    #[serde(default)]
    sockopt: SocketOptions,
    finalmask: Option<crate::finalmask::FinalMask>,
}

const TLS_SETTINGS_FIELDS: &[&str] = &[
    "allowInsecure",
    "certificates",
    "serverName",
    "alpn",
    "enableSessionResumption",
    "disableSystemRoot",
    "minVersion",
    "maxVersion",
    "cipherSuites",
    "fingerprint",
    "rejectUnknownSni",
    "curvePreferences",
    "masterKeyLog",
    "pinnedPeerCertSha256",
    "verifyPeerCertByName",
    "echServerKeys",
    "echConfigList",
    "echSockopt",
    "useSystemCA",
];

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct InboundTlsSettings {
    #[serde(default)]
    certificates: Vec<InboundTlsCertificate>,
    #[serde(default)]
    pub(crate) acme: Option<crate::acme::AcmeConfig>,
    // Xray accepts serverName on inbound TLS. With a single certificate it
    // does not affect certificate selection; retain strict parsing elsewhere.
    #[serde(default)]
    server_name: String,
    #[serde(default)]
    min_version: String,
    #[serde(default)]
    max_version: String,
    #[serde(default, deserialize_with = "de_string_list")]
    alpn: Vec<String>,
    #[serde(default)]
    pub(crate) reject_unknown_sni: bool,
    #[serde(default)]
    pub(crate) enable_session_resumption: bool,
    /// Opt-in Linux Kernel TLS (kTLS) offload (safe default: `false`).
    #[serde(default)]
    pub(crate) ktls: bool,
    #[serde(default, rename = "useSystemCA")]
    pub(crate) _use_system_ca: bool,
    #[serde(default)]
    _disable_system_root: bool,
    #[serde(default)]
    _cipher_suites: String,
    #[serde(default)]
    _fingerprint: String,
    #[serde(default, deserialize_with = "de_string_list")]
    _curve_preferences: Vec<String>,
    #[serde(default)]
    _master_key_log: String,
    #[serde(default)]
    ech_server_keys: String,
    // Client-side fields Xray reads on every TLS block; an inbound does not use them.
    #[serde(default)]
    _pinned_peer_cert_sha256: serde::de::IgnoredAny,
    #[serde(default)]
    _verify_peer_cert_by_name: serde::de::IgnoredAny,
    #[serde(default)]
    _ech_config_list: serde::de::IgnoredAny,
    #[serde(default)]
    _ech_sockopt: serde::de::IgnoredAny,
    #[serde(default)]
    pub(crate) allow_insecure: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InboundTlsCertificate {
    certificate: Option<Vec<String>>,
    certificate_file: Option<PathBuf>,
    key: Option<Vec<String>>,
    key_file: Option<PathBuf>,
    /// Xray's reload period for the files; no OCSP response is stapled.
    #[serde(default)]
    ocsp_stapling: u64,
    #[serde(default)]
    one_time_loading: bool,
    /// Xray's `usage` and `buildChain`: read, not needed by a server certificate here.
    #[serde(default, rename = "usage")]
    _usage: String,
    #[serde(default, rename = "buildChain")]
    _build_chain: bool,
}

impl InboundTlsSettings {
    /// Xray's `usage` "verify" and "issue" certificates are for client
    /// verification and CA signing, never for serving; only the others are kept.
    fn keep_server_certificates(&mut self) {
        self.certificates.retain(|certificate| {
            !matches!(
                certificate._usage.to_ascii_lowercase().as_str(),
                "verify" | "issue"
            )
        });
    }

    /// The listener of XHTTP/3, with quic-go's defaults as Xray leaves them.
    fn compile_h3(mut self, params: &crate::quic::Params) -> Result<quinn::ServerConfig> {
        use crate::quic::{self, Congestion};
        self.keep_server_certificates();
        ensure!(
            !self.certificates.is_empty(),
            "expected at least one inbound TLS certificate"
        );
        let certificates = quic::Certificates::new(
            self.certificates
                .into_iter()
                .map(|certificate| quic::Certificate {
                    certificate: certificate.certificate,
                    certificate_file: certificate.certificate_file,
                    key: certificate.key,
                    key_file: certificate.key_file,
                    ocsp_stapling: certificate.ocsp_stapling,
                    one_time_loading: certificate.one_time_loading,
                })
                .collect(),
            self.reject_unknown_sni,
        )?;
        let congestion = params.congestion(Congestion::Bbr)?;
        ensure!(
            congestion != Congestion::Brutal,
            "XHTTP/3 takes force-brutal, not brutal"
        );
        let defaults = quic::Defaults {
            stream_window: 6 << 20,
            connection_window: 15 << 20,
            idle: 30,
            keep_alive: 0,
            streams: 100,
        };
        let rate = Arc::new(std::sync::atomic::AtomicU64::new(params.up()?));
        let transport = params.transport(&defaults, congestion, rate)?;
        quic::server_config(Arc::new(certificates), b"h3", transport)
    }

    pub(crate) fn compile_resolved(mut self) -> Result<ResolvedInboundTls> {
        let _ = &self.server_name;
        ensure!(
            !self.allow_insecure,
            "allowInsecure has been removed; use pinnedPeerCertSha256 and verifyPeerCertByName"
        );
        if !self._cipher_suites.is_empty() {
            crate::log::warn(
                "transport/internet/tls",
                "inbound tlsSettings.cipherSuites is not enforced by rustls and will be ignored",
            );
        }
        if !self._curve_preferences.is_empty() {
            crate::log::warn(
                "transport/internet/tls",
                "inbound tlsSettings.curvePreferences is not enforced by rustls and will be ignored",
            );
        }
        let ech = self.parse_ech_server_config()?;
        if !self._master_key_log.is_empty() {
            crate::log::warn(
                "transport/internet/tls",
                "inbound tlsSettings.masterKeyLog is not supported and will be ignored",
            );
        }
        let provider = tls_provider(&self.min_version, &self.max_version)?;
        self.keep_server_certificates();

        let acme_cfg = self.acme.take().filter(|a| a.enabled);
        let acme_paths = if let Some(ref acme) = acme_cfg {
            let existing_paths =
                self.certificates
                    .iter()
                    .find_map(|c| match (&c.certificate_file, &c.key_file) {
                        (Some(cert), Some(key)) => Some((cert.clone(), key.clone())),
                        _ => None,
                    });
            let (cert_path, key_path) = existing_paths.unwrap_or_else(|| {
                let (c, k) = acme.default_cert_paths();
                if self.certificates.is_empty() {
                    self.certificates.push(InboundTlsCertificate {
                        certificate: None,
                        certificate_file: Some(c.clone()),
                        key: None,
                        key_file: Some(k.clone()),
                        ocsp_stapling: 0,
                        one_time_loading: false,
                        _usage: String::new(),
                        _build_chain: false,
                    });
                }
                (c, k)
            });
            Some((cert_path, key_path))
        } else {
            None
        };

        let enable_ktls = self.ktls;
        if enable_ktls {
            crate::ktls::warn_if_kernel_unsupported("inbound TLS");
        }

        ensure!(
            !self.certificates.is_empty(),
            "expected at least one inbound TLS certificate"
        );
        let certificates = self.certificates;
        let alpn: Vec<Vec<u8>> = if self.alpn.is_empty() {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        } else {
            self.alpn.into_iter().map(String::into_bytes).collect()
        };
        let reject_unknown_sni = self.reject_unknown_sni;
        let enable_session_resumption = self.enable_session_resumption;
        let mut reload_paths = Vec::new();
        for certificate in &certificates {
            if !certificate.one_time_loading
                && let (Some(cert), Some(key)) =
                    (&certificate.certificate_file, &certificate.key_file)
            {
                reload_paths.push(cert.clone());
                reload_paths.push(key.clone());
            }
        }
        let fallback_provider = provider.clone();
        let fallback_alpn = alpn.clone();
        let source = CertificateSource {
            certificates,
            provider,
        };
        let build = move || {
            build_inbound_tls_config(
                &source,
                &alpn,
                reject_unknown_sni,
                enable_session_resumption,
                enable_ktls,
            )
        };
        let acceptor = if reload_paths.is_empty() {
            crate::cert_reload::ReloadableTlsAcceptor::static_config(build()?)
        } else if let Some(ref acme) = acme_cfg {
            let fallback = crate::acme::build_fallback_self_signed_config(
                &fallback_provider,
                &acme.domains,
                &fallback_alpn,
            )?;
            crate::cert_reload::ReloadableTlsAcceptor::from_file_paths_or_fallback(
                reload_paths,
                build,
                fallback,
            )
        } else {
            crate::cert_reload::ReloadableTlsAcceptor::from_file_paths(reload_paths, build)?
        };
        let acceptor = Arc::new(acceptor);
        if let (Some(acme), Some((cert_path, key_path))) = (acme_cfg, acme_paths)
            && tokio::runtime::Handle::try_current().is_ok()
        {
            crate::acme::spawn_renewal_task(acme, cert_path, key_path, Arc::downgrade(&acceptor));
        }
        Ok(ResolvedInboundTls { acceptor, ech })
    }

    pub(crate) fn parse_ech_server_config(
        &self,
    ) -> Result<Option<Arc<crate::ech_server::EchServerConfig>>> {
        let raw = self.ech_server_keys.trim();
        if raw.is_empty() {
            return Ok(None);
        }
        let cfg = if std::path::Path::new(raw).is_file() {
            crate::ech_server::EchServerConfig::from_file(raw)
                .with_context(|| format!("failed to load echServerKeys file {raw:?}"))?
        } else {
            crate::ech_server::EchServerConfig::from_pem_or_base64(raw)
                .context("failed to parse inbound tlsSettings.echServerKeys")?
        };
        Ok(Some(Arc::new(cfg)))
    }

    fn compile(self) -> Result<Arc<crate::cert_reload::ReloadableTlsAcceptor>> {
        Ok(self.compile_resolved()?.acceptor)
    }
}

/// Resolved inbound TLS acceptor together with optional server-side ECH keys.
pub struct ResolvedInboundTls {
    pub acceptor: Arc<crate::cert_reload::ReloadableTlsAcceptor>,
    pub ech: Option<Arc<crate::ech_server::EchServerConfig>>,
}

fn build_inbound_tls_config(
    source: &CertificateSource,
    alpn: &[Vec<u8>],
    reject_unknown_sni: bool,
    enable_session_resumption: bool,
    enable_ktls: bool,
) -> Result<Arc<ServerConfig>> {
    let loaded = source.load()?;
    let resolver = StaticCertificate {
        loaded,
        reject_unknown_sni,
    };
    let mut tls = ServerConfig::builder(Arc::new(source.provider.clone()))
        .with_no_client_auth()
        .with_server_credential_resolver(Arc::new(resolver))
        .context("invalid inbound TLS credentials")?;
    tls.alpn_protocols = alpn.iter().map(|p| p.clone().into()).collect();
    if enable_ktls {
        tls.enable_secret_extraction = true;
    }
    if enable_session_resumption {
        // Emit 2 TLS 1.3 session tickets like nginx when session resumption is enabled.
        tls.send_tls13_tickets = Tls13Tickets { default: 2, max: 2 };
    } else {
        tls.send_tls13_tickets = Tls13Tickets { default: 0, max: 0 };
        tls.session_storage = Arc::new(NoServerSessionStorage {});
    }
    Ok(Arc::new(tls))
}
#[derive(Debug)]
struct CertificateSource {
    certificates: Vec<InboundTlsCertificate>,
    provider: rustls::crypto::CryptoProvider,
}

#[derive(Debug)]
struct Loaded {
    leaf: CertificateDer<'static>,
    credential: SingleCredential,
}

impl CertificateSource {
    fn load(&self) -> Result<Vec<Loaded>> {
        self.certificates
            .iter()
            .map(|certificate| {
                let certificate_pem = tls_pem(
                    certificate.certificate.as_deref(),
                    certificate.certificate_file.as_deref(),
                )?;
                let key_pem = tls_pem(certificate.key.as_deref(), certificate.key_file.as_deref())?;
                let chain = CertificateDer::pem_slice_iter(&certificate_pem)
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .context("invalid inbound TLS certificate PEM")?;
                let leaf = chain
                    .first()
                    .context("missing inbound TLS certificate")?
                    .clone();
                let identity =
                    Identity::from_cert_chain(chain).context("missing inbound TLS certificate")?;
                let key = PrivateKeyDer::from_pem_slice(&key_pem)
                    .context("invalid inbound TLS key PEM")?;
                let credentials = Credentials::from_der(Arc::new(identity), key, &self.provider)
                    .context("invalid inbound TLS credentials")?;
                Ok(Loaded {
                    leaf,
                    credential: SingleCredential::from(credentials),
                })
            })
            .collect()
    }
}

/// Loaded certificate snapshots, selected by SNI and optionally rejecting unknown SNI.
#[derive(Debug)]
struct StaticCertificate {
    loaded: Vec<Loaded>,
    reject_unknown_sni: bool,
}

impl ServerCredentialResolver for StaticCertificate {
    fn resolve(&self, hello: &ClientHello<'_>) -> Result<SelectedCredential, rustls::Error> {
        if let Some(name) = hello.server_name() {
            let server_name = rustls::pki_types::ServerName::DnsName(name.to_owned());
            for entry in &self.loaded {
                if let Ok(parsed) = rustls::server::ParsedCertificate::try_from(&entry.leaf)
                    && rustls::client::verify_server_name(&parsed, &server_name).is_ok()
                {
                    return entry.credential.resolve(hello);
                }
            }
        }
        if self.reject_unknown_sni {
            return Err(rustls::Error::General(
                if hello.server_name().is_some() {
                    "unknown server name"
                } else {
                    "no server name"
                }
                .into(),
            ));
        }
        self.loaded
            .first()
            .ok_or_else(|| rustls::Error::General("no inbound TLS certificates".into()))?
            .credential
            .resolve(hello)
    }
}

fn tls_pem(inline: Option<&[String]>, path: Option<&std::path::Path>) -> Result<Vec<u8>> {
    // Xray reads the file when both are given.
    match (inline, path) {
        (_, Some(path)) if !path.as_os_str().is_empty() => {
            std::fs::read(path).context("read inbound TLS PEM file")
        }
        (Some(lines), _) if !lines.is_empty() => Ok(lines.join("\n").into_bytes()),
        _ => bail!("expected a file or inline source for inbound TLS PEM"),
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SockoptDomainStrategy {
    #[default]
    AsIs,
    UseIP,
    UseIPv4,
    UseIPv6,
    UseIPv4v6,
    UseIPv6v4,
    ForceIP,
    ForceIPv4,
    ForceIPv6,
    ForceIPv4v6,
    ForceIPv6v4,
}

impl SockoptDomainStrategy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AsIs => "AsIs",
            Self::UseIP => "UseIP",
            Self::UseIPv4 => "UseIPv4",
            Self::UseIPv6 => "UseIPv6",
            Self::UseIPv4v6 => "UseIPv4v6",
            Self::UseIPv6v4 => "UseIPv6v4",
            Self::ForceIP => "ForceIP",
            Self::ForceIPv4 => "ForceIPv4",
            Self::ForceIPv6 => "ForceIPv6",
            Self::ForceIPv4v6 => "ForceIPv4v6",
            Self::ForceIPv6v4 => "ForceIPv6v4",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        if raw.is_empty() || raw.eq_ignore_ascii_case("asis") {
            Ok(Self::AsIs)
        } else if raw.eq_ignore_ascii_case("useip") {
            Ok(Self::UseIP)
        } else if raw.eq_ignore_ascii_case("useipv4") {
            Ok(Self::UseIPv4)
        } else if raw.eq_ignore_ascii_case("useipv6") {
            Ok(Self::UseIPv6)
        } else if raw.eq_ignore_ascii_case("useipv4v6") {
            Ok(Self::UseIPv4v6)
        } else if raw.eq_ignore_ascii_case("useipv6v4") {
            Ok(Self::UseIPv6v4)
        } else if raw.eq_ignore_ascii_case("forceip") {
            Ok(Self::ForceIP)
        } else if raw.eq_ignore_ascii_case("forceipv4") {
            Ok(Self::ForceIPv4)
        } else if raw.eq_ignore_ascii_case("forceipv6") {
            Ok(Self::ForceIPv6)
        } else if raw.eq_ignore_ascii_case("forceipv4v6") {
            Ok(Self::ForceIPv4v6)
        } else if raw.eq_ignore_ascii_case("forceipv6v4") {
            Ok(Self::ForceIPv6v4)
        } else {
            bail!("unsupported domain strategy: {raw}")
        }
    }
}

fn de_sockopt_domain_strategy<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> std::result::Result<SockoptDomainStrategy, D::Error> {
    let raw = Option::<std::borrow::Cow<'de, str>>::deserialize(input)?;
    SockoptDomainStrategy::parse(raw.as_deref().unwrap_or("")).map_err(serde::de::Error::custom)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TProxyMode {
    #[default]
    Off,
    TProxy,
    Redirect,
}

impl TProxyMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::TProxy => "tproxy",
            Self::Redirect => "redirect",
        }
    }

    pub fn parse(raw: &str) -> Self {
        if raw.eq_ignore_ascii_case("tproxy") {
            Self::TProxy
        } else if raw.eq_ignore_ascii_case("redirect") {
            Self::Redirect
        } else {
            Self::Off
        }
    }
}

fn de_tproxy_mode<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> std::result::Result<TProxyMode, D::Error> {
    let raw = Option::<std::borrow::Cow<'de, str>>::deserialize(input)?;
    Ok(TProxyMode::parse(raw.as_deref().unwrap_or("")))
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AddressPortStrategy {
    #[default]
    None,
    SrvPortOnly,
    SrvAddressOnly,
    SrvPortAndAddress,
    TxtPortOnly,
    TxtAddressOnly,
    TxtPortAndAddress,
}

impl AddressPortStrategy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::SrvPortOnly => "SrvPortOnly",
            Self::SrvAddressOnly => "SrvAddressOnly",
            Self::SrvPortAndAddress => "SrvPortAndAddress",
            Self::TxtPortOnly => "TxtPortOnly",
            Self::TxtAddressOnly => "TxtAddressOnly",
            Self::TxtPortAndAddress => "TxtPortAndAddress",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        if raw.is_empty() || raw.eq_ignore_ascii_case("none") {
            Ok(Self::None)
        } else if raw.eq_ignore_ascii_case("srvportonly") {
            Ok(Self::SrvPortOnly)
        } else if raw.eq_ignore_ascii_case("srvaddressonly") {
            Ok(Self::SrvAddressOnly)
        } else if raw.eq_ignore_ascii_case("srvportandaddress") {
            Ok(Self::SrvPortAndAddress)
        } else if raw.eq_ignore_ascii_case("txtportonly") {
            Ok(Self::TxtPortOnly)
        } else if raw.eq_ignore_ascii_case("txtaddressonly") {
            Ok(Self::TxtAddressOnly)
        } else if raw.eq_ignore_ascii_case("txtportandaddress") {
            Ok(Self::TxtPortAndAddress)
        } else {
            bail!("unsupported address and port strategy: {raw}")
        }
    }
}

fn de_address_port_strategy<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> std::result::Result<AddressPortStrategy, D::Error> {
    let raw = Option::<std::borrow::Cow<'de, str>>::deserialize(input)?;
    AddressPortStrategy::parse(raw.as_deref().unwrap_or("")).map_err(serde::de::Error::custom)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HappyEyeballsConfig {
    #[serde(default, rename = "prioritizeIPv6")]
    pub prioritize_ipv6: bool,
    #[serde(default)]
    pub try_delay_ms: u64,
    #[serde(default = "default_happy_eyeballs_interleave")]
    pub interleave: u32,
    #[serde(default = "default_happy_eyeballs_max_concurrent_try")]
    pub max_concurrent_try: u32,
}

const fn default_happy_eyeballs_interleave() -> u32 {
    1
}

const fn default_happy_eyeballs_max_concurrent_try() -> u32 {
    4
}

/// Xray keeps a pointer here: `null` is the same as leaving the block out.
fn de_happy_eyeballs<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> std::result::Result<HappyEyeballsConfig, D::Error> {
    Ok(Option::<HappyEyeballsConfig>::deserialize(input)?.unwrap_or_default())
}

impl Default for HappyEyeballsConfig {
    fn default() -> Self {
        Self {
            prioritize_ipv6: false,
            try_delay_ms: 0,
            interleave: 1,
            max_concurrent_try: 4,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomSockoptConfig {
    #[serde(default)]
    pub system: String,
    #[serde(default)]
    pub network: String,
    #[serde(default)]
    pub level: String,
    #[serde(default)]
    pub opt: String,
    #[serde(default)]
    pub value: String,
    #[serde(default, rename = "type")]
    pub kind: String,
}

fn de_tcp_fast_open<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> std::result::Result<i32, D::Error> {
    struct TfoVisitor;
    impl<'de> serde::de::Visitor<'de> for TfoVisitor {
        type Value = i32;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a boolean, integer, or null for tcpFastOpen")
        }

        fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<i32, E> {
            Ok(0)
        }

        fn visit_none<E: serde::de::Error>(self) -> std::result::Result<i32, E> {
            Ok(0)
        }

        fn visit_bool<E: serde::de::Error>(self, v: bool) -> std::result::Result<i32, E> {
            Ok(if v { 256 } else { -1 })
        }

        fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<i32, E> {
            Ok(v.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32)
        }

        fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<i32, E> {
            Ok(v.min(i32::MAX as u64) as i32)
        }

        fn visit_f64<E: serde::de::Error>(self, v: f64) -> std::result::Result<i32, E> {
            // `as` saturates at both ends and maps NaN to 0.
            Ok(v.min(i32::MAX as f64) as i32)
        }
    }
    input.deserialize_any(TfoVisitor)
}

pub(crate) const SOCKOPT_FIELDS: &[&str] = &[
    "mark",
    "tcpFastOpen",
    "tproxy",
    "acceptProxyProtocol",
    "domainStrategy",
    "dialerProxy",
    "tcpKeepAliveInterval",
    "tcpKeepAliveIdle",
    "tcpCongestion",
    "tcpWindowClamp",
    "tcpMaxSeg",
    "penetrate",
    "tcpUserTimeout",
    "v6only",
    "interface",
    "tcpMptcp",
    "customSockopt",
    "addressPortStrategy",
    "happyEyeballs",
    "trustedXForwardedFor",
    // XRUST's own, besides Xray's:
    "tcpNoDelay",
    "trustedProxyProtocolSources",
];

/// The subset of `streamSettings` an inbound other than VLESS needs: only
/// `sockopt` is applied to its listener.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct InboundStreamSettings {
    #[serde(default)]
    pub sockopt: SocketOptions,
}

fn de_mark<'de, D: serde::Deserializer<'de>>(input: D) -> std::result::Result<i32, D::Error> {
    let mark = i32::deserialize(input)?;
    if mark < 0 {
        return Err(serde::de::Error::custom("sockopt.mark must be >= 0"));
    }
    Ok(mark)
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SocketOptions {
    #[serde(default, deserialize_with = "de_mark")]
    pub mark: i32,
    // Accepted for Xray config compatibility; Nagle is always off, as in Go.
    #[serde(default, rename = "tcpNoDelay")]
    pub _tcp_no_delay: bool,
    #[serde(default)]
    pub tcp_keep_alive_idle: i32,
    #[serde(default)]
    pub tcp_keep_alive_interval: i32,
    #[serde(default, deserialize_with = "de_tcp_fast_open")]
    pub tcp_fast_open: i32,
    #[serde(default, deserialize_with = "de_tproxy_mode")]
    pub tproxy: TProxyMode,
    #[serde(default, deserialize_with = "de_sockopt_domain_strategy")]
    pub domain_strategy: SockoptDomainStrategy,
    #[serde(default)]
    pub dialer_proxy: String,
    // Go matches JSON keys case-insensitively; both spellings occur in profiles.
    #[serde(default, rename = "tcpCongestion")]
    pub tcp_congestion: String,
    #[serde(default, rename = "tcpcongestion")]
    tcp_congestion_lower: String,
    #[serde(default)]
    pub tcp_window_clamp: i32,
    #[serde(default)]
    pub tcp_max_seg: i32,
    #[serde(default)]
    pub penetrate: bool,
    #[serde(default)]
    pub tcp_user_timeout: i32,
    #[serde(default)]
    pub v6only: bool,
    #[serde(default)]
    pub interface: String,
    #[serde(default)]
    pub tcp_mptcp: bool,
    /// Opt-in Linux Kernel TLS (kTLS) offload (safe default: `false`).
    #[serde(default)]
    pub ktls: bool,
    #[serde(default)]
    pub custom_sockopt: Vec<CustomSockoptConfig>,
    #[serde(default, deserialize_with = "de_address_port_strategy")]
    pub address_port_strategy: AddressPortStrategy,
    #[serde(default, deserialize_with = "de_happy_eyeballs")]
    pub happy_eyeballs: HappyEyeballsConfig,
    #[serde(default)]
    pub accept_proxy_protocol: bool,
    #[serde(default)]
    pub trusted_proxy_protocol_sources: Vec<ipnet::IpNet>,
    #[serde(default)]
    pub trusted_x_forwarded_for: Vec<String>,
}

impl SocketOptions {
    /// Warn when an option that changes the wire framing is accepted but not
    /// implemented for this inbound type.
    pub(crate) fn warn_unimplemented_inbound(&self, what: &str) {
        if self.accept_proxy_protocol {
            crate::log::warn(
                "infra/conf",
                &format!(
                    "{what}: acceptProxyProtocol is not implemented; the PROXY header will be parsed as payload"
                ),
            );
        }
    }

    /// The congestion control name, whichever spelling the profile used.
    pub fn tcp_congestion(&self) -> &str {
        if self.tcp_congestion_lower.is_empty() {
            &self.tcp_congestion
        } else {
            &self.tcp_congestion_lower
        }
    }

    #[inline]
    pub fn tcp_fast_open_enabled(&self) -> bool {
        self.tcp_fast_open > 0
    }

    /// Applies any `customSockopt` entries matching the current OS to `socket`.
    pub fn apply_to_socket(&self, socket: &socket2::Socket) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            Self::apply_custom_sockopt_fd(&self.custom_sockopt, socket.as_raw_fd())
        }
        #[cfg(not(unix))]
        {
            let _ = socket;
            Ok(())
        }
    }

    /// Applies `customSockopt` entries matching the current OS to a raw Unix socket FD.
    #[cfg(unix)]
    pub fn apply_custom_sockopt_fd(
        entries: &[CustomSockoptConfig],
        fd: std::os::fd::RawFd,
    ) -> std::io::Result<()> {
        fn matches_current_os(system: &str) -> bool {
            let sys = system.trim();
            if sys.is_empty() {
                return true;
            }
            if cfg!(target_os = "macos") && sys.eq_ignore_ascii_case("darwin") {
                return true;
            }
            sys.eq_ignore_ascii_case(std::env::consts::OS)
        }

        fn parse_sockopt_int(raw: &str) -> Option<i32> {
            let trimmed = raw.trim();
            if trimmed.eq_ignore_ascii_case("SOL_SOCKET") {
                return Some(libc::SOL_SOCKET);
            }
            if trimmed.eq_ignore_ascii_case("IPPROTO_IP") {
                return Some(libc::IPPROTO_IP);
            }
            if trimmed.eq_ignore_ascii_case("IPPROTO_IPV6") {
                return Some(libc::IPPROTO_IPV6);
            }
            if trimmed.eq_ignore_ascii_case("IPPROTO_TCP") {
                return Some(libc::IPPROTO_TCP);
            }
            if trimmed.eq_ignore_ascii_case("IPPROTO_UDP") {
                return Some(libc::IPPROTO_UDP);
            }
            if trimmed.eq_ignore_ascii_case("SO_REUSEADDR") {
                return Some(libc::SO_REUSEADDR);
            }
            if trimmed.eq_ignore_ascii_case("SO_KEEPALIVE") {
                return Some(libc::SO_KEEPALIVE);
            }
            if trimmed.eq_ignore_ascii_case("TCP_NODELAY") {
                return Some(libc::TCP_NODELAY);
            }
            if let Some(hex) = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
            {
                return i32::from_str_radix(hex, 16).ok();
            }
            trimmed.parse::<i32>().ok()
        }

        for entry in entries {
            if !matches_current_os(&entry.system) {
                continue;
            }
            let level = parse_sockopt_int(&entry.level).ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("invalid customSockopt level {:?}", entry.level),
                )
            })?;
            let opt = parse_sockopt_int(&entry.opt).ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("invalid customSockopt opt {:?}", entry.opt),
                )
            })?;
            let rc = match entry.kind.trim().to_ascii_lowercase().as_str() {
                "" | "int" => {
                    let val = parse_sockopt_int(&entry.value).ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!("invalid customSockopt int value {:?}", entry.value),
                        )
                    })?;
                    // SAFETY: `val` is a valid `i32` for the duration of `setsockopt`.
                    unsafe {
                        libc::setsockopt(
                            fd,
                            level,
                            opt,
                            (&val as *const i32).cast(),
                            std::mem::size_of::<i32>() as libc::socklen_t,
                        )
                    }
                }
                "str" => {
                    let bytes = entry.value.as_bytes();
                    // SAFETY: `bytes` points to valid memory of length `bytes.len()`.
                    unsafe {
                        libc::setsockopt(
                            fd,
                            level,
                            opt,
                            bytes.as_ptr().cast(),
                            bytes.len() as libc::socklen_t,
                        )
                    }
                }
                other => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("unsupported customSockopt type {other:?}"),
                    ));
                }
            };
            if rc != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(())
    }
}

const REALITY_SETTINGS_FIELDS: &[&str] = &[
    "masterKeyLog",
    "show",
    "target",
    "dest",
    "type",
    "xver",
    "serverNames",
    "privateKey",
    "minClientVer",
    "maxClientVer",
    "maxTimeDiff",
    "shortIds",
    "mldsa65Seed",
    "limitFallbackUpload",
    "limitFallbackDownload",
    "requireMlkem",
    "fingerprint",
    "serverName",
    "password",
    "publicKey",
    "shortId",
    "mldsa65Verify",
    "spiderX",
];

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RealitySettings {
    #[serde(default)]
    show: bool,
    #[serde(default)]
    xver: u8,
    #[serde(alias = "dest", deserialize_with = "reality_target")]
    target: RealityTarget,
    private_key: String,
    server_names: Vec<String>,
    short_ids: Vec<String>,
    #[serde(default)]
    min_client_ver: String,
    #[serde(default)]
    max_client_ver: String,
    #[serde(default)]
    max_time_diff: u64,
    #[serde(default)]
    limit_fallback_upload: crate::fallback_limit::Limit,
    #[serde(default)]
    mldsa65_seed: String,
    #[serde(default)]
    limit_fallback_download: crate::fallback_limit::Limit,
    #[serde(default)]
    require_mlkem: bool,
    // What a client of this inbound would be given; unused by the server.
    #[serde(default, rename = "spiderX")]
    _spider_x: String,
    #[serde(default, rename = "fingerprint")]
    _fingerprint: String,
    #[serde(default, rename = "publicKey")]
    _public_key: String,
    // Client-side fields Xray reads on every REALITY block.
    #[serde(default, rename = "type")]
    _kind: serde::de::IgnoredAny,
    #[serde(default, rename = "masterKeyLog")]
    _master_key_log: serde::de::IgnoredAny,
    #[serde(default, rename = "serverName")]
    _server_name: serde::de::IgnoredAny,
    #[serde(default, rename = "password")]
    _password: serde::de::IgnoredAny,
    #[serde(default, rename = "shortId")]
    _short_id: serde::de::IgnoredAny,
    #[serde(default, rename = "mldsa65Verify")]
    _mldsa65_verify: serde::de::IgnoredAny,
}

impl Drop for RealitySettings {
    fn drop(&mut self) {
        // Best-effort zeroize secret key material before freeing.
        unsafe {
            self.private_key.as_bytes_mut().fill(0);
            self.mldsa65_seed.as_bytes_mut().fill(0);
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

/// Decodes `realitySettings`. Xray reads both `target` and its older name
/// `dest` and uses `target` when a profile carries both.
fn reality_settings(mut value: serde_json::Value) -> Result<RealitySettings> {
    if let Some(object) = value.as_object_mut()
        && object.contains_key("target")
    {
        object.remove("dest");
    }
    Ok(serde_json::from_value(value)?)
}

#[derive(Debug, Clone)]
pub enum RealityTarget {
    Address(SocketAddr),
    Domain(Target),
    Unix(PathBuf),
    AbstractUnix(String),
}

impl RealityTarget {
    /// A literal address that is certainly this listener. A domain is only
    /// resolved per connection, which drops the listener's own address.
    pub(crate) fn points_to(&self, listener: SocketAddr) -> bool {
        match self {
            Self::Address(address) => {
                *address == listener
                    || (listener.ip().is_unspecified()
                        && address.port() == listener.port()
                        && (address.ip().is_loopback() || address.ip().is_unspecified()))
            }
            Self::Domain(_) | Self::Unix(_) | Self::AbstractUnix(_) => false,
        }
    }
}

fn reality_target<'de, D: serde::Deserializer<'de>>(input: D) -> Result<RealityTarget, D::Error> {
    let value = serde_json::Value::deserialize(input)?;
    RealityTarget::from_value(value).map_err(serde::de::Error::custom)
}

impl RealityTarget {
    pub fn from_value(value: serde_json::Value) -> Result<RealityTarget> {
        match value {
            serde_json::Value::Number(port) => {
                let port = port
                    .as_u64()
                    .and_then(|p| u16::try_from(p).ok())
                    .filter(|&p| p != 0)
                    .ok_or_else(|| anyhow::anyhow!("invalid target address"))?;
                Ok(RealityTarget::Address(SocketAddr::from((
                    std::net::Ipv4Addr::LOCALHOST,
                    port,
                ))))
            }
            serde_json::Value::String(text) => RealityTarget::parse(&text),
            _ => bail!("invalid target address"),
        }
    }

    pub fn parse(value: &str) -> Result<RealityTarget> {
        if value.starts_with('/') && !value.as_bytes().contains(&0) {
            return Ok(RealityTarget::Unix(PathBuf::from(value)));
        }
        if let Some(name) = value.strip_prefix('@') {
            if !name.is_empty() && !name.as_bytes().contains(&0) {
                return Ok(RealityTarget::AbstractUnix(name.to_owned()));
            }
            bail!("invalid target address");
        }
        if let Ok(port) = value.parse::<u16>() {
            if port != 0 {
                return Ok(RealityTarget::Address(SocketAddr::from((
                    std::net::Ipv4Addr::LOCALHOST,
                    port,
                ))));
            }
        } else if let Ok(address) = value.parse::<SocketAddr>() {
            if address.port() != 0 {
                return Ok(RealityTarget::Address(address));
            }
        } else if let Some((name, port)) = value.rsplit_once(':') {
            // Go accepts any name here (underscores, IDN); a colon would be a bare IPv6.
            if let Ok(port) = port.parse::<u16>()
                && port != 0
                && !name.is_empty()
                && !name.contains([':', '/', ' '])
            {
                return Ok(RealityTarget::Domain(Target {
                    host: Host::Name(name.to_owned()),
                    port,
                }));
            }
        }
        bail!("invalid target address")
    }
}

#[cfg(test)]
mod inbound_tls_settings_tests {
    use super::*;

    #[test]
    fn accepts_xray_server_name_with_single_certificate() {
        let settings: InboundTlsSettings = serde_json::from_value(serde_json::json!({
            "certificates": [{
                "certificateFile": "/tmp/test.crt",
                "keyFile": "/tmp/test.key"
            }],
            "serverName": "example.test",
            "alpn": ["http/1.1"]
        }))
        .unwrap();
        assert_eq!(settings.server_name, "example.test");
        assert_eq!(settings.certificates.len(), 1);
    }
}

#[cfg(test)]
mod reality_target_tests {
    use super::*;

    #[derive(serde::Deserialize)]
    struct Holder(#[serde(deserialize_with = "reality_target")] RealityTarget);

    #[test]
    fn accepts_unix_socket_target() {
        let Holder(target) = serde_json::from_str::<Holder>(r#""/dev/shm/nginx.sock""#).unwrap();
        assert!(
            matches!(target, RealityTarget::Unix(path) if path == PathBuf::from("/dev/shm/nginx.sock"))
        );
    }

    #[test]
    fn accepts_and_validates_abstract_unix_socket_target() {
        let Holder(target) = serde_json::from_str::<Holder>(r#""@nginx.sock""#).unwrap();
        assert!(matches!(target, RealityTarget::AbstractUnix(name) if name == "nginx.sock"));
        assert!(RealityTarget::parse("@").is_err());
        assert!(RealityTarget::parse("@bad\0name").is_err());
    }

    #[test]
    fn target_wins_over_dest_as_in_xray() {
        let base = serde_json::json!({
            "target": "127.0.0.1:8443", "dest": "127.0.0.1:9443",
            "privateKey": "k", "serverNames": ["example.test"], "shortIds": [""],
        });
        let settings = reality_settings(base.clone()).unwrap();
        let expected: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        assert!(matches!(settings.target, RealityTarget::Address(a) if a == expected));
        let mut only_dest = base;
        only_dest.as_object_mut().unwrap().remove("target");
        let settings = reality_settings(only_dest).unwrap();
        let expected: SocketAddr = "127.0.0.1:9443".parse().unwrap();
        assert!(matches!(settings.target, RealityTarget::Address(a) if a == expected));
    }

    #[test]
    fn rejects_relative_socket_target() {
        assert!(serde_json::from_str::<Holder>(r#""nginx.sock""#).is_err());
    }

    #[test]
    fn bare_port_defaults_to_loopback_ipv4() {
        let Holder(from_str) = serde_json::from_str::<Holder>(r#""5555""#).unwrap();
        let Holder(from_num) = serde_json::from_str::<Holder>("5555").unwrap();
        let expected: SocketAddr = "127.0.0.1:5555".parse().unwrap();
        assert!(matches!(from_str, RealityTarget::Address(addr) if addr == expected));
        assert!(matches!(from_num, RealityTarget::Address(addr) if addr == expected));
        assert!(serde_json::from_str::<Holder>(r#""0""#).is_err());
        assert!(serde_json::from_str::<Holder>("0").is_err());
    }

    #[test]
    fn verify_server_name_supports_empty_sni_only_when_configured() {
        let (_tls, empty_allowed) = reality_tls(
            "Ocuri4kkSgShfsHt1JuHZnLQcH2ifM2xCbKTI3j_CRk",
            &["0123456789abcdef".to_owned()],
            vec![String::new()],
            [0; 3],
            [255; 3],
            Duration::from_secs(30),
            None,
            false,
        )
        .unwrap();
        assert!(empty_allowed.matches(None));
        assert!(empty_allowed.matches(Some("")));
        assert!(!empty_allowed.matches(Some("example.com")));

        let (_tls, domain_only) = reality_tls(
            "Ocuri4kkSgShfsHt1JuHZnLQcH2ifM2xCbKTI3j_CRk",
            &["0123456789abcdef".to_owned()],
            vec!["example.com".to_owned()],
            [0; 3],
            [255; 3],
            Duration::from_secs(30),
            None,
            false,
        )
        .unwrap();
        assert!(domain_only.matches(Some("Example.COM")));
        assert!(!domain_only.matches(None));
        assert!(!domain_only.matches(Some("")));
    }
}

#[derive(Debug)]
struct NoFallbackCredential;

impl ServerCredentialResolver for NoFallbackCredential {
    fn resolve(&self, _: &ClientHello<'_>) -> Result<SelectedCredential, rustls::Error> {
        Err(rustls::Error::NoSuitableCertificate)
    }
}

const MLKEM768_X25519_GROUP: u16 = 0x11ec;
const MLKEM768_X25519_CLIENT_SHARE_LEN: usize = 1184 + 32;

fn is_valid_mlkem768_share(share: Option<&[u8]>) -> bool {
    share.is_some_and(|bytes| bytes.len() == MLKEM768_X25519_CLIENT_SHARE_LEN)
}

/// Returns `true` if an encoded TLS ClientHello handshake message offers a valid
/// `X25519MLKEM768` (`0x11ec`, 1216-byte) entry in its `key_share` (`0x0033`) extension.
pub(crate) fn client_hello_has_mlkem768_share(handshake: &[u8]) -> bool {
    fn take<'a>(buf: &'a [u8], offset: &mut usize, len: usize) -> Option<&'a [u8]> {
        let end = offset.checked_add(len)?;
        let slice = buf.get(*offset..end)?;
        *offset = end;
        Some(slice)
    }
    fn read_u16(buf: &[u8], offset: &mut usize) -> Option<u16> {
        let bytes = take(buf, offset, 2)?;
        Some(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    let parse = || -> Option<bool> {
        if handshake.len() < 4 || handshake[0] != 1 {
            return Some(false);
        }
        let body_len = (usize::from(handshake[1]) << 16)
            | (usize::from(handshake[2]) << 8)
            | usize::from(handshake[3]);
        let body = handshake.get(4..4usize.checked_add(body_len)?)?;

        let mut offset = 0usize;
        let _ = take(body, &mut offset, 2 + 32)?; // legacy_version + random
        let session_id_len = usize::from(*take(body, &mut offset, 1)?.first()?);
        let _ = take(body, &mut offset, session_id_len)?;
        let cipher_suites_len = usize::from(read_u16(body, &mut offset)?);
        let _ = take(body, &mut offset, cipher_suites_len)?;
        let compression_len = usize::from(*take(body, &mut offset, 1)?.first()?);
        let _ = take(body, &mut offset, compression_len)?;
        if offset == body.len() {
            return Some(false);
        }
        let extensions_len = usize::from(read_u16(body, &mut offset)?);
        let extensions = take(body, &mut offset, extensions_len)?;

        let mut ext_off = 0usize;
        while ext_off < extensions.len() {
            let ext_type = read_u16(extensions, &mut ext_off)?;
            let ext_len = usize::from(read_u16(extensions, &mut ext_off)?);
            let ext_data = take(extensions, &mut ext_off, ext_len)?;
            if ext_type == 0x0033 {
                let mut ks_off = 0usize;
                let shares_len = usize::from(read_u16(ext_data, &mut ks_off)?);
                let shares = take(ext_data, &mut ks_off, shares_len)?;
                let mut s_off = 0usize;
                while s_off < shares.len() {
                    let group = read_u16(shares, &mut s_off)?;
                    let share_len = usize::from(read_u16(shares, &mut s_off)?);
                    let share = take(shares, &mut s_off, share_len)?;
                    if group == MLKEM768_X25519_GROUP && is_valid_mlkem768_share(Some(share)) {
                        return Some(true);
                    }
                }
            }
        }
        Some(false)
    };

    parse().unwrap_or(false)
}

const MAX_REALITY_REPLAY_ENTRIES: usize = 65_536;
const MIN_REALITY_REPLAY_TTL: Duration = Duration::from_secs(60);

#[derive(Debug)]
struct ReplayCache {
    ttl: Duration,
    inner: std::sync::Mutex<ReplayCacheInner>,
}

#[derive(Debug, Default)]
struct ReplayCacheInner {
    map: HashMap<[u8; 32], std::time::Instant>,
    order: std::collections::VecDeque<([u8; 32], std::time::Instant)>,
}

impl ReplayCache {
    fn new(skew: Duration) -> Self {
        Self {
            ttl: skew.max(MIN_REALITY_REPLAY_TTL),
            inner: std::sync::Mutex::new(ReplayCacheInner::default()),
        }
    }

    /// Returns `true` if `token` has not been seen within `self.ttl` (and records it),
    /// or `false` if it is a replay.
    fn check_and_insert(&self, token: [u8; 32]) -> bool {
        let now = std::time::Instant::now();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        while let Some(&(old_token, old_exp)) = inner.order.front() {
            if old_exp > now {
                break;
            }
            inner.order.pop_front();
            if inner.map.get(&old_token) == Some(&old_exp) {
                inner.map.remove(&old_token);
            }
        }
        if inner.map.get(&token).is_some_and(|&exp| exp > now) {
            return false;
        }
        while inner.map.len() >= MAX_REALITY_REPLAY_ENTRIES {
            let Some((old_token, old_exp)) = inner.order.pop_front() else {
                inner.map.clear();
                break;
            };
            if inner.map.get(&old_token) == Some(&old_exp) {
                inner.map.remove(&old_token);
            }
        }
        let exp = now + self.ttl;
        inner.map.insert(token, exp);
        inner.order.push_back((token, exp));
        true
    }
}

#[derive(Debug)]
pub struct VerifyServerName {
    names: Vec<String>,
    reality: Arc<dyn ClientHelloVerifier>,
    require_mlkem: bool,
    replay_cache: ReplayCache,
}

impl VerifyServerName {
    pub fn names(&self) -> &[String] {
        &self.names
    }

    #[cfg(test)]
    pub fn require_mlkem(&self) -> bool {
        self.require_mlkem
    }

    fn matches(&self, name: Option<&str>) -> bool {
        let name = name.unwrap_or("");
        self.names
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(name))
    }

    pub fn classify(&self, probe: &RealityClientHelloProbe) -> Result<RealityProbeVerdict> {
        if self.require_mlkem && !client_hello_has_mlkem768_share(probe.handshake()) {
            return Ok(RealityProbeVerdict::Rejected);
        }
        if !self.matches(probe.server_name()) || !self.reality.verify_client_hello_probe(probe)? {
            return Ok(RealityProbeVerdict::Rejected);
        }
        let token = *blake3::hash(probe.handshake()).as_bytes();
        if self.replay_cache.check_and_insert(token) {
            Ok(RealityProbeVerdict::Accepted)
        } else {
            Ok(RealityProbeVerdict::Replay)
        }
    }

    pub fn accepts(&self, probe: &RealityClientHelloProbe) -> Result<bool> {
        Ok(self.classify(probe)? == RealityProbeVerdict::Accepted)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RealityProbeVerdict {
    Accepted,
    Rejected,
    Replay,
}

impl ClientHelloVerifier for VerifyServerName {
    fn finish_reality_certificate(
        &self,
        auth_key: &[u8; 32],
        certificate: &[u8],
        client_hello: &[u8],
        server_hello: &[u8],
    ) -> Result<Option<Vec<u8>>, rustls::Error> {
        self.reality
            .finish_reality_certificate(auth_key, certificate, client_hello, server_hello)
    }

    fn verify_client_hello(&self, hello: &RealityClientHello<'_>) -> Result<(), rustls::Error> {
        if !self.matches(hello.server_name().map(|name| name.as_ref())) {
            return Err(rustls::Error::General("unexpected REALITY SNI".into()));
        }
        if self.require_mlkem
            && !is_valid_mlkem768_share(
                hello.key_share(rustls::crypto::kx::NamedGroup::X25519MLKEM768),
            )
        {
            return Err(rustls::Error::General(
                "REALITY requires X25519MLKEM768 key_share".into(),
            ));
        }
        self.reality.verify_client_hello(hello)
    }

    fn reality_auth_key(
        &self,
        hello: &RealityClientHello<'_>,
    ) -> Result<Option<[u8; 32]>, rustls::Error> {
        self.reality.reality_auth_key(hello)
    }

    fn hash_config(&self, hash: &mut dyn std::hash::Hasher) {
        for name in &self.names {
            hash.write(name.as_bytes());
            hash.write_u8(0);
        }
        hash.write_u8(u8::from(self.require_mlkem));
        self.reality.hash_config(hash);
    }
}

#[allow(dead_code)]
pub async fn load(argument: &str) -> Result<Config> {
    load_many(&[argument.to_owned()]).await
}

pub async fn load_many(arguments: &[String]) -> Result<Config> {
    load_many_inner(arguments, false).await
}

pub async fn dump_merged(arguments: &[String]) -> Result<String> {
    let value = read_and_merge(arguments).await?;
    Ok(serde_json::to_string_pretty(&value)?)
}

pub(crate) async fn read_and_merge(arguments: &[String]) -> Result<serde_json::Value> {
    read_inspected(arguments, |_, _, _| {}).await
}

async fn read_inspected(
    arguments: &[String],
    mut inspect: impl FnMut(usize, &str, &serde_json::Value),
) -> Result<serde_json::Value> {
    ensure!(!arguments.is_empty(), "supply a config file");
    let mut merged: Option<serde_json::Value> = None;
    for (index, argument) in arguments.iter().enumerate() {
        let bytes = if argument == "stdin:" || argument == "-" {
            use std::io::Read;
            let mut buf = Vec::new();
            std::io::stdin()
                .read_to_end(&mut buf)
                .context("read config from stdin")?;
            buf
        } else if argument.starts_with('@') {
            tokio::time::timeout(Duration::from_secs(10), fetch(argument)).await??
        } else {
            std::fs::read(PathBuf::from(argument))
                .with_context(|| format!("read config file {argument}"))?
        };
        // Xray reads JSONC (comments, trailing commas) from every config file.
        let text = String::from_utf8(bytes).context("config is not valid UTF-8")?;
        let clean = crate::cli::strip_jsonc(&text);
        let value: serde_json::Value =
            serde_json::from_str(&clean).context("decode config JSON")?;
        inspect(index, &clean, &value);
        if let Some(base) = merged.as_mut() {
            crate::cli::merge_json_named(base, value, argument);
        } else {
            merged = Some(value);
        }
    }
    Ok(merged.expect("non-empty arguments"))
}

/// Applies the same normalisation a profile gets before its fingerprints are
/// compared: nulls are not settings, and Xray lower-cases `protocol`.
pub(crate) fn normalize_inbound(value: &mut serde_json::Value) {
    strip_nulls(value);
    lowercase_protocol(value);
}

fn strip_nulls(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            map.retain(|_, v| !v.is_null());
            for v in map.values_mut() {
                strip_nulls(v);
            }
        }
        serde_json::Value::Array(items) => {
            for v in items.iter_mut() {
                strip_nulls(v);
            }
        }
        _ => {}
    }
}

pub async fn load_json(json: &str) -> Result<Config> {
    let value: serde_json::Value = serde_json::from_str(json).context("decode config JSON")?;
    load_value(value).await
}

async fn load_many_inner(arguments: &[String], _reserved: bool) -> Result<Config> {
    let value = read_and_merge(arguments).await?;
    load_value(value).await
}

/// Like [`load_many`], and hands the merged JSON to `inspect` before it is
/// consumed: the files are read and parsed once, and the tree (about 0.8 KB per
/// client) is not kept for what little a caller needs from it later.
pub async fn load_many_with<T>(
    arguments: &[String],
    inspect: impl FnOnce(&serde_json::Value) -> T,
) -> Result<(Config, T)> {
    let value = read_and_merge(arguments).await?;
    let seen = inspect(&value);
    Ok((load_value(value).await?, seen))
}

/// Xray applies `env` by mutating the process environment, but config loading
/// happens after Tokio has started its worker threads. `setenv` would race with
/// any concurrent `getenv` in this process or its libraries, so a non-empty
/// block is refused on startup and reload alike; the service environment is
/// the safe place for these variables.
fn reject_env(value: &serde_json::Value) -> Result<()> {
    if let Some(env) = value.get("env") {
        let env_map = env
            .as_object()
            .context("env must be an object of string values")?;
        for (k, v) in env_map {
            ensure!(v.is_string(), "env.{k} must be a string");
        }
        ensure!(
            env_map.is_empty(),
            "`env` cannot be applied after startup; set these variables in the service environment"
        );
    }
    Ok(())
}

async fn load_value(mut value: serde_json::Value) -> Result<Config> {
    strip_nulls(&mut value);
    reject_env(&value)?;
    refuse_retired(&value)?;
    if is_legacy_fixture(&value) {
        from_legacy(serde_json::from_value(value).context("decode legacy test fixture config")?)
    } else {
        from_profile(value).await
    }
}

/// The isolated REALITY test fixture (`listen`/`targets`/`private_key`...), not an
/// Xray profile. Anything else is a profile: Xray accepts `{}` (Remnanode serves it
/// until the panel sends a config) and then idles with no inbounds.
fn is_legacy_fixture(value: &serde_json::Value) -> bool {
    value.get("inbounds").is_none()
        && value.get("reverse").is_none()
        && [
            "listen",
            "targets",
            "private_key",
            "short_id",
            "client_version",
        ]
        .iter()
        .any(|key| value.get(key).is_some())
}

/// Remnanode starts the core before its internal server listens, and the core is
/// restarted by the supervisor when it exits. Waiting a few seconds for the socket
/// avoids a restart loop; the error names the socket as Xray's does.
async fn connect_config_socket(
    name: &str,
) -> Result<impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> {
    connect_config_socket_within(name, Duration::from_secs(5)).await
}

async fn connect_config_socket_within(
    name: &str,
    wait: Duration,
) -> Result<impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> {
    let deadline = Instant::now() + wait;
    loop {
        match connect_abstract(name).await {
            Ok(stream) => return Ok(stream),
            Err(error) => {
                let retry = error.downcast_ref::<std::io::Error>().is_some_and(|e| {
                    matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                    )
                });
                if !retry || Instant::now() >= deadline {
                    return Err(error)
                        .with_context(|| format!("failed to dial to config socket @{name}"));
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

async fn fetch(reference: &str) -> Result<Vec<u8>> {
    let (name, path) = reference[1..]
        .split_once(':')
        .context("invalid config socket reference")?;
    ensure!(
        !name.is_empty()
            && path.starts_with("/internal/get-config?")
            && !path.contains(['\r', '\n', ' ']),
        "invalid internal config path"
    );
    let mut stream = connect_config_socket(name).await?;
    stream
        .write_all(
            format!("GET {path} HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await?;
    const MAX_CONFIG: u64 = 64 * 1024 * 1024;
    let mut response = Vec::new();
    stream
        .take(MAX_CONFIG + 1)
        .read_to_end(&mut response)
        .await?;
    ensure!(
        response.len() as u64 <= MAX_CONFIG,
        "config response too large"
    );
    let head = response
        .windows(4)
        .position(|bytes| bytes == b"\r\n\r\n")
        .context("invalid config HTTP response")?;
    let headers = std::str::from_utf8(&response[..head])?;
    ensure!(
        headers
            .lines()
            .next()
            .is_some_and(|line| line.split_ascii_whitespace().nth(1) == Some("200")),
        "Remnanode rejected config request"
    );
    ensure!(
        !headers.to_ascii_lowercase().contains("transfer-encoding:"),
        "unsupported config HTTP transfer encoding"
    );

    if let Some(length) = headers
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(name, value)| {
            name.eq_ignore_ascii_case("content-length")
                .then_some(value.trim())
        })
    {
        ensure!(
            response.len() - head - 4 == length.parse::<usize>()?,
            "incomplete config response"
        );
    }
    Ok(response.split_off(head + 4))
}

#[cfg(all(test, target_os = "linux"))]
mod config_socket_tests {
    use super::*;

    #[tokio::test]
    async fn dialling_gives_up_after_the_wait_and_names_the_socket() {
        let name = format!("rwint-gone-{}", uuid::Uuid::new_v4().simple());
        let started = Instant::now();
        let error = connect_config_socket_within(&name, Duration::from_millis(500))
            .await
            .err()
            .unwrap();
        let text = format!("{error:#}");
        assert!(text.contains(&format!("@{name}")), "{text}");
        assert!(started.elapsed() >= Duration::from_millis(400));
        assert!(started.elapsed() < Duration::from_secs(4));
    }

    #[tokio::test]
    async fn dialling_succeeds_once_the_socket_appears() {
        use std::os::linux::net::SocketAddrExt;
        let name = format!("rwint-late-{}", uuid::Uuid::new_v4().simple());
        let late = name.clone();
        let server = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let address =
                std::os::unix::net::SocketAddr::from_abstract_name(late.as_bytes()).unwrap();
            let listener = std::os::unix::net::UnixListener::bind_addr(&address).unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
            drop(listener);
        });
        connect_config_socket_within(&name, Duration::from_secs(3))
            .await
            .unwrap_or_else(|error| panic!("{error:#}"));
        server.abort();
    }

    #[test]
    fn listen_reads_as_xray_does() {
        let any = IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
        assert_eq!(listen_ip(None, any).unwrap(), any);
        assert_eq!(listen_ip(Some(""), any).unwrap(), any);
        assert_eq!(listen_ip(Some(" "), any).unwrap(), any);
        assert!(listen_ip(Some("localhost"), any).unwrap().is_loopback());
        assert!(listen_ip(Some("::1"), any).unwrap().is_loopback());
        assert!(listen_ip(Some("nonsense"), any).is_err());
    }
}

#[cfg(test)]
mod retired_tests {
    use super::*;

    #[test]
    fn a_profile_with_a_retired_protocol_is_refused_with_advice() {
        for (side, protocol, name) in [
            ("inbounds", "trojan", "Trojan"),
            ("inbounds", "vmess", "VMess"),
            ("outbounds", "trojan", "Trojan"),
            ("outbounds", "VMess", "VMess"),
        ] {
            let profile = serde_json::json!({side: [{"tag": "t", "protocol": protocol}]});
            let error = refuse_retired(&profile).unwrap_err().to_string();
            assert!(
                error.contains(name) && error.contains("safer alternative"),
                "{error}"
            );
        }
        refuse_retired(&serde_json::json!({"inbounds": [{"protocol": "vless"}]})).unwrap();
    }

    // A file with one side only takes another way through the loader.
    #[tokio::test]
    async fn the_loader_refuses_it_in_any_shape_of_file() {
        for (index, side) in ["inbounds", "outbounds"].into_iter().enumerate() {
            let path =
                std::env::temp_dir().join(format!("retired-{}-{index}.json", std::process::id()));
            let profile = serde_json::json!({side: [{"tag": "t", "protocol": "vmess"}]});
            std::fs::write(&path, profile.to_string()).unwrap();
            let error = load(path.to_str().unwrap()).await.err().unwrap();
            std::fs::remove_file(&path).unwrap();
            assert!(
                format!("{error:#}").contains("VMess is not supported"),
                "{error:#}"
            );
        }
    }
}

fn from_legacy(config: LegacyConfig) -> Result<Config> {
    ensure!(
        config.listen.ip().is_loopback()
            && !config.targets.is_empty()
            && config
                .targets
                .iter()
                .all(|target| target.ip().is_loopback()),
        "test addresses must be loopback"
    );
    let router = Router::new(
        RoutingConfig::default(),
        vec![Outbound {
            tag: "DIRECT".into(),
            protocol: "freedom".into(),
            settings: serde_json::Value::Null,
            stream: serde_json::Value::Null,
            send_through: None,
            mux: None,
            smux: None,
            _target_strategy: None,
            _proxy_settings: None,
        }],
        Some(config.targets),
        None,
    )?;
    // The original isolated test fixture runs both flows with the same UUID.
    let id = Uuid::parse_str(&config.uuid)?;
    let users = Arc::new(RwLock::new(crate::state::UserMap::from_iter([(
        id,
        User::new("".into(), "")?,
    )])));
    let (tls, verifier) = reality_tls(
        &config.private_key,
        &[config.short_id],
        vec![config.server_name],
        config.client_version,
        [255; 3],
        Duration::from_secs(30),
        None,
        false,
    )?;
    Ok(assemble(
        vec![Inbound {
            tag: "test".into(),
            addresses: vec![config.listen],
            unix: None,
            fallbacks: Vec::new(),
            fragment: None,
            transport: Transport::Reality {
                tls,
                verifier,
                fallback: None,
                fallback_proxy_version: 0,
                fallback_limits: Default::default(),
                xhttp: None,
                grpc: None,
                post_handshake: Default::default(),
            },
            users,
            socket_options: SocketOptions::default(),
            sniffing: Sniffing::default(),
            decryption: None,
            smux: None,
        }],
        Vec::new(),
        None,
        Backend::Native(router),
        None,
    ))
}

/// Refuses a profile that asks for a retired protocol anywhere, before any part
/// of it is handed on (the routing companion would speak them).
fn refuse_retired(profile: &serde_json::Value) -> Result<()> {
    for side in ["inbounds", "outbounds"] {
        for entry in profile[side].as_array().into_iter().flatten() {
            let protocol = entry["protocol"].as_str().unwrap_or_default();
            if let Some(name) = crate::retired::named(protocol) {
                let tag = entry["tag"].as_str().unwrap_or("untagged");
                bail!("{side} \"{tag}\": {}", crate::retired::message(name));
            }
        }
    }
    Ok(())
}

pub(crate) struct ReloadConfig {
    pub log: Option<crate::log::LogConfig>,
    pub policy: CompiledPolicy,
    pub inbounds: Vec<Inbound>,
    pub shadowsocks: Vec<crate::shadowsocks::Inbound>,
    pub hysteria: Vec<crate::hysteria::Inbound>,
    pub wireguard: Vec<crate::wireguard::Inbound>,
    pub local: Vec<crate::client::Inbound>,
    pub dokodemo: Vec<crate::dokodemo::Inbound>,
    pub tun: Vec<crate::tun::Inbound>,
    pub masque: Vec<crate::masque::MasqueInbound>,
    pub reverse_bridges: Vec<crate::reverse::Bridge>,
    pub reverse_portals: Vec<Arc<crate::reverse::Portal>>,
    /// Handlers as written in the profile, for `HandlerService.ListInbounds`.
    pub inbound_views: HashMap<String, crate::state::InboundView>,
    pub routing: RoutingConfig,
    pub outbounds: Vec<Outbound>,
    pub dns: Option<crate::dns::Config>,
    pub fakedns: Option<crate::fakedns::FakeDnsConfig>,
    pub observatory: Option<crate::balancer::ObservatoryConfig>,
    pub burst_observatory: Option<crate::balancer::BurstObservatoryConfig>,
    pub metrics_listen: Option<SocketAddr>,
    /// Built here so an invalid `hints` section fails before anything changes.
    pub hints: crate::hints::NodeLoadSampler,
    pub client_hints: bool,
}

/// One inbound parsed outside the full profile, for `HandlerService.AddInbound`.
pub(crate) enum ParsedInbound {
    Vless(Inbound),
    Shadowsocks(crate::shadowsocks::Inbound),
    Hysteria(crate::hysteria::Inbound),
    Wireguard(crate::wireguard::Inbound),
    Local(crate::client::Inbound),
    Dokodemo(crate::dokodemo::Inbound),
    Tun(crate::tun::Inbound),
}

impl ParsedInbound {
    pub(crate) fn tag(&self) -> &str {
        match self {
            Self::Vless(inbound) => &inbound.tag,
            Self::Shadowsocks(inbound) => &inbound.tag,
            Self::Hysteria(inbound) => &inbound.tag,
            Self::Wireguard(inbound) => &inbound.tag,
            Self::Local(inbound) => &inbound.tag,
            Self::Dokodemo(inbound) => &inbound.tag,
            Self::Tun(inbound) => &inbound.tag,
        }
    }
}

/// Parses one inbound object exactly as a config profile would, so a dynamic
/// inbound and a configured one go through the same validation.
pub(crate) fn parse_inbound(
    mut value: serde_json::Value,
    existing: &[Inbound],
) -> Result<ParsedInbound> {
    strip_nulls(&mut value);
    refuse_retired(&value)?;
    lowercase_protocol(&mut value);
    match value["protocol"].as_str() {
        Some("vless") => Ok(ParsedInbound::Vless(parse_vless_inbound(value, existing)?)),
        Some("hysteria" | "hysteria2") => Ok(ParsedInbound::Hysteria(
            crate::hysteria::Inbound::parse(value)?,
        )),
        Some("wireguard") => Ok(ParsedInbound::Wireguard(crate::wireguard::Inbound::parse(
            value,
        )?)),
        Some("shadowsocks") => Ok(ParsedInbound::Shadowsocks(
            crate::shadowsocks::Inbound::parse(value)?,
        )),
        Some("socks" | "http" | "mixed") => {
            Ok(ParsedInbound::Local(crate::client::Inbound::parse(value)?))
        }
        Some("dokodemo-door" | "tunnel") => Ok(ParsedInbound::Dokodemo(
            crate::dokodemo::Inbound::parse(value)?,
        )),
        Some("tun") => Ok(ParsedInbound::Tun(crate::tun::Inbound::parse(value)?)),
        Some(other) => match crate::retired::named(other) {
            Some(name) => bail!("{}", crate::retired::message(name)),
            None => bail!("unsupported inbound protocol {other}"),
        },
        None => bail!("inbound without a protocol"),
    }
}

/// Parses and validates an Xray/XRUST JSON profile for hot-reload without
/// mutating global logger, router, or listener state.
/// Inbound tags that serve the gRPC API: the one named like `api.tag` and, as in
/// Xray's classic setup, any a routing rule sends to `api.tag`.
fn api_inbound_tags(
    api_tag: Option<&str>,
    routing: &serde_json::Value,
) -> std::collections::HashSet<String> {
    let Some(api_tag) = api_tag else {
        return Default::default();
    };
    let rules = routing["rules"].as_array().into_iter().flatten();
    rules
        .filter(|rule| rule["outboundTag"] == api_tag)
        .flat_map(|rule| match &rule["inboundTag"] {
            serde_json::Value::Array(tags) => tags.iter().filter_map(|t| t.as_str()).collect(),
            tag => tag.as_str().into_iter().collect::<Vec<_>>(),
        })
        .chain([api_tag])
        .map(str::to_owned)
        .collect()
}

/// Xray allows inbounds without a tag and keeps them in an untagged list.
/// This core keys its maps by tag, so an untagged inbound gets a private key
/// that `state::display_tag` maps back to `""` for the API and logs. Explicit
/// tags are still unique; only the empty ones may repeat.
fn name_inbounds<'a>(
    tags: impl Iterator<Item = &'a mut String>,
    allowed_internal: &std::collections::HashSet<String>,
) -> Result<std::collections::HashSet<String>> {
    let tags: Vec<&mut String> = tags.collect();
    let mut seen = std::collections::HashSet::new();
    for tag in &tags {
        if !tag.is_empty() {
            // Dynamic inbounds keep the private key they were added under, so
            // replaying their JSON must not fail the reserved-prefix check.
            ensure!(
                !tag.starts_with(crate::state::INTERNAL_TAG_PREFIX)
                    || allowed_internal.contains(tag.as_str()),
                "inbound tag uses a reserved prefix"
            );
            ensure!(seen.insert((*tag).clone()), "duplicate inbound tag");
        }
    }
    let mut next = 0usize;
    for tag in tags {
        if tag.is_empty() {
            loop {
                let candidate = format!("{}untagged-{next}", crate::state::INTERNAL_TAG_PREFIX);
                next += 1;
                if seen.insert(candidate.clone()) {
                    *tag = candidate;
                    break;
                }
            }
        }
    }
    Ok(seen)
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum RawInboundKind {
    Vless,
    Shadowsocks,
    Hysteria,
    Wireguard,
    Local,
    Dokodemo,
    Tun,
}

/// The profile's own JSON for every inbound, keyed by the tag the runtime
/// assigned. `ListInbounds` returns it as the `json` proxy settings, so a
/// panel sees the handler it configured rather than an empty typed message.
#[allow(clippy::too_many_arguments)]
fn configured_inbound_views(
    raw: Vec<(serde_json::Value, RawInboundKind)>,
    inbounds: &[Inbound],
    shadowsocks: &[crate::shadowsocks::Inbound],
    hysteria: &[crate::hysteria::Inbound],
    wireguard: &[crate::wireguard::Inbound],
    local: &[crate::client::Inbound],
    dokodemo: &[crate::dokodemo::Inbound],
    tun: &[crate::tun::Inbound],
) -> Result<HashMap<String, crate::state::InboundView>> {
    let mut next: HashMap<RawInboundKind, usize> = HashMap::new();
    let mut views = HashMap::new();
    for (mut value, kind) in raw {
        let index = next.entry(kind).or_default();
        let tag = match kind {
            RawInboundKind::Vless => &inbounds[*index].tag,
            RawInboundKind::Shadowsocks => &shadowsocks[*index].tag,
            RawInboundKind::Hysteria => &hysteria[*index].tag,
            RawInboundKind::Wireguard => &wireguard[*index].tag,
            RawInboundKind::Local => &local[*index].tag,
            RawInboundKind::Dokodemo => &dokodemo[*index].tag,
            RawInboundKind::Tun => &tun[*index].tag,
        };
        *index += 1;
        if let Some(object) = value.as_object_mut() {
            object.insert(
                "tag".to_owned(),
                serde_json::Value::String(crate::state::display_tag(tag).to_owned()),
            );
        }
        views.insert(
            tag.clone(),
            crate::state::InboundView {
                proxy_type: "json".to_owned(),
                proxy_value: serde_json::to_vec(&value)?,
                ..Default::default()
            },
        );
    }
    Ok(views)
}

#[cfg(test)]
pub(crate) fn parse_reload_parts(value: serde_json::Value) -> Result<ReloadConfig> {
    parse_reload_parts_allowing(value, &std::collections::HashSet::new())
}

/// Parses a reload profile, allowing the private tags of dynamic inbounds that
/// `ConfigReloader` replayed into it. Every other tag still may not use the
/// reserved prefix.
pub(crate) fn parse_reload_parts_allowing(
    mut value: serde_json::Value,
    allowed_internal: &std::collections::HashSet<String>,
) -> Result<ReloadConfig> {
    strip_nulls(&mut value);
    reject_env(&value)?;
    refuse_retired(&value)?;
    if let Some(lang) = value
        .get("language")
        .and_then(|v| v.as_str())
        .and_then(|s| crate::i18n::Language::parse(s).ok())
    {
        crate::i18n::set_config_language(lang);
    }
    warn_unknown_fields(Some(&value), PROFILE_FIELDS, "profile");
    warn_policy_fields(value.get("policy"));
    let profile: Profile = serde_json::from_value(value).context("decode Xray profile")?;
    if let Some(lang) = profile.language {
        crate::i18n::set_config_language(lang);
    }
    if let Some(version) = &profile.version {
        version.check(env!("CARGO_PKG_VERSION"))?;
    }
    let mut inbounds = Vec::new();
    let mut shadowsocks = Vec::new();
    let mut hysteria = Vec::new();
    let mut wireguard = Vec::new();
    let mut anytls = Vec::new();
    let mut tuic = Vec::new();
    let mut shadowtls = Vec::new();
    let mut naive = Vec::new();
    let mut mieru = Vec::new();
    let mut shadowquic = Vec::new();
    let mut masque = Vec::new();
    let mut local = Vec::new();
    let mut dokodemo = Vec::new();
    let mut tun = Vec::new();
    let mut raw_kinds = Vec::new();
    let api_tag = profile
        .api
        .as_ref()
        .map(|a| a.tag.as_str())
        .filter(|t| !t.is_empty())
        .map(str::to_owned);
    let api_inbounds = api_inbound_tags(api_tag.as_deref(), &profile.routing);
    for mut value in profile.inbounds {
        lowercase_protocol(&mut value);
        match value["protocol"].as_str() {
            Some("tunnel") if value["tag"] == "REMNAWAVE_API_INBOUND" => {}
            Some("dokodemo-door" | "tunnel")
                if value["tag"]
                    .as_str()
                    .is_some_and(|tag| api_inbounds.contains(tag)) => {}
            Some("vless") => {
                raw_kinds.push((value.clone(), RawInboundKind::Vless));
                inbounds.push(parse_vless_inbound(value, &inbounds)?);
            }
            Some("hysteria" | "hysteria2") => {
                raw_kinds.push((value.clone(), RawInboundKind::Hysteria));
                hysteria.push(crate::hysteria::Inbound::parse(value)?)
            }
            Some("wireguard") => {
                raw_kinds.push((value.clone(), RawInboundKind::Wireguard));
                wireguard.push(crate::wireguard::Inbound::parse(value)?)
            }
            Some("shadowsocks") => {
                raw_kinds.push((value.clone(), RawInboundKind::Shadowsocks));
                shadowsocks.push(crate::shadowsocks::Inbound::parse(value)?)
            }
            Some("socks" | "http" | "mixed") => {
                raw_kinds.push((value.clone(), RawInboundKind::Local));
                local.push(crate::client::Inbound::parse(value)?)
            }
            Some("dokodemo-door" | "tunnel") => {
                raw_kinds.push((value.clone(), RawInboundKind::Dokodemo));
                dokodemo.push(crate::dokodemo::Inbound::parse(value)?)
            }
            Some("tun") => {
                raw_kinds.push((value.clone(), RawInboundKind::Tun));
                tun.push(crate::tun::Inbound::parse(value)?)
            }
            Some("anytls") => {
                anytls.push(parse_anytls_inbound(value)?);
            }
            Some("tuic" | "tuic5") => {
                tuic.push(parse_tuic_inbound(value)?);
            }
            Some("shadowtls") => {
                shadowtls.push(parse_shadowtls_inbound(value)?);
            }
            Some("naive") => {
                naive.push(parse_naive_inbound(value)?);
            }
            Some("mieru") => {
                mieru.push(parse_mieru_inbound(value)?);
            }
            Some("shadowquic") => {
                shadowquic.push(parse_shadowquic_inbound(value)?);
            }
            Some("masque") => {
                masque.push(parse_masque_inbound(value)?);
            }
            Some(other) => match crate::retired::named(other) {
                Some(name) => bail!("{}", crate::retired::message(name)),
                None => bail!("unsupported inbound protocol {other}"),
            },
            None => bail!("inbound without a protocol"),
        }
    }
    let (reverse_bridges, mut reverse_portals) = if let Some(rev) = profile.reverse {
        let bridges = rev
            .bridges
            .into_iter()
            .map(crate::reverse::Bridge::new)
            .collect::<Result<Vec<_>>>()?;
        let portals = rev
            .portals
            .into_iter()
            .map(crate::reverse::Portal::new)
            .collect::<Result<Vec<_>>>()?;
        (bridges, portals)
    } else {
        (Vec::new(), Vec::new())
    };
    let reverse_bridges = register_vless_reverse(
        &inbounds,
        &profile.outbounds,
        reverse_bridges,
        &mut reverse_portals,
    )?;
    // As Xray, a profile may have no inbounds at all: the core then only idles.
    let mut tags = name_inbounds(
        inbounds
            .iter_mut()
            .map(|inbound| &mut inbound.tag)
            .chain(shadowsocks.iter_mut().map(|inbound| &mut inbound.tag))
            .chain(local.iter_mut().map(|inbound| &mut inbound.tag))
            .chain(dokodemo.iter_mut().map(|inbound| &mut inbound.tag))
            .chain(tun.iter_mut().map(|inbound| &mut inbound.tag))
            .chain(hysteria.iter_mut().map(|inbound| &mut inbound.tag))
            .chain(wireguard.iter_mut().map(|inbound| &mut inbound.tag))
            .chain(masque.iter_mut().map(|inbound| &mut inbound.config.tag)),
        allowed_internal,
    )?;
    for bridge in &reverse_bridges {
        ensure!(tags.insert(bridge.tag.clone()), "duplicate inbound tag");
    }
    let inbound_views = configured_inbound_views(
        raw_kinds,
        &inbounds,
        &shadowsocks,
        &hysteria,
        &wireguard,
        &local,
        &dokodemo,
        &tun,
    )?;
    let policy = compile_policy(profile.policy.as_ref())?;
    let mut routing_val = profile.routing;
    if let Some(tag) = api_tag.as_deref()
        && let Some(rules) = routing_val.get_mut("rules").and_then(|v| v.as_array_mut())
    {
        rules.retain(|rule| rule.get("outboundTag").and_then(|v| v.as_str()) != Some(tag));
    }
    let routing = if routing_val.is_null() {
        RoutingConfig::default()
    } else {
        serde_json::from_value(routing_val).context("unsupported native routing rule")?
    };
    let outbounds = serde_json::from_value(profile.outbounds)?;
    let dns = profile
        .dns
        .map(serde_json::from_value)
        .transpose()
        .context("unsupported native DNS settings")?;
    let metrics_listen = resolve_metrics_listen(profile.metrics.as_ref())?;
    Ok(ReloadConfig {
        log: profile.log,
        policy,
        inbounds,
        shadowsocks,
        hysteria,
        wireguard,
        local,
        dokodemo,
        tun,
        masque,
        reverse_bridges,
        reverse_portals,
        inbound_views,
        routing,
        outbounds,
        dns,
        fakedns: profile.fakedns,
        observatory: profile.observatory,
        burst_observatory: profile.burst_observatory,
        metrics_listen,
        client_hints: crate::hints::client_enabled(profile.hints.as_ref()),
        hints: crate::hints::NodeLoadSampler::new(&profile.hints.unwrap_or_default())?,
    })
}

/// Whether a VLESS inbound on this transport can run Vision (TLS or REALITY over TCP).
fn vision_capable(transport: &Transport) -> bool {
    matches!(
        transport,
        Transport::Tls {
            xhttp: None,
            grpc: None,
            ..
        } | Transport::Reality {
            xhttp: None,
            grpc: None,
            ..
        }
    )
}

/// Xray lower-cases `protocol`, so `"VLESS"` is `"vless"`.
fn lowercase_protocol(value: &mut serde_json::Value) {
    if let Some(protocol) = value.get_mut("protocol")
        && let Some(text) = protocol.as_str()
        && text.bytes().any(|b| b.is_ascii_uppercase())
    {
        *protocol = serde_json::Value::String(text.to_ascii_lowercase());
    }
}

fn parse_vless_inbound(mut value: serde_json::Value, existing: &[Inbound]) -> Result<Inbound> {
    warn_vless_inbound_fields(&value);
    let smux = match value.get("smux").filter(|v| !v.is_null()) {
        Some(raw) => Some(
            serde_json::from_value::<crate::smux::InboundSettings>(raw.clone())
                .context("invalid inbound smux settings")?
                .compile()?,
        ),
        None => None,
    };
    // A unix listener has no port; Xray profiles often still write `"port": 0`.
    // It must not fail PortSpec's positive-port check before `listen` is read.
    if value["listen"]
        .as_str()
        .is_some_and(|listen| listen.starts_with('/'))
        && let Some(object) = value.as_object_mut()
    {
        object.remove("port");
    }
    let config: VlessInbound =
        serde_json::from_value(value).context("unsupported VLESS inbound")?;
    let decryption = crate::vless_enc::ServerInstance::parse(&config.settings.decryption)?;
    // Precedence: client.flow, then settings.flow, then clientsDefaults.flow.
    let default_flow = if config.settings.flow.is_empty() {
        config
            .settings
            .clients_defaults
            .map(|defaults| defaults.flow)
            .unwrap_or_default()
    } else {
        config.settings.flow
    };
    ensure!(
        matches!(default_flow.as_str(), "" | VISION),
        "unsupported inbound flow"
    );
    ensure!(
        decryption.is_none() || default_flow != VISION,
        "VLESS settings: Vision flow (xtls-rprx-vision) cannot be used together with VLESS decryption"
    );
    let (addresses, unix) = listen_addresses(config.listen.as_deref(), &config.port)?;
    let mut stream = config.stream_settings;
    let transport = stream.transport(&addresses)?;
    let mut users = HashMap::new();
    let mut emails = std::collections::HashSet::new();
    // Xray: `clients` takes the place of `users` when both are present.
    let clients = config
        .settings
        .clients
        .or(config.settings.users)
        .unwrap_or_default();
    for client in clients {
        ensure!(
            client.encryption.is_empty(),
            "VLESS users: \"encryption\" should not be in inbound settings"
        );
        let id = Uuid::parse_str(&client.id).context("invalid client UUID")?;
        ensure!(
            client.email.is_empty() || emails.insert(client.email.to_lowercase()),
            "VLESS users: user {} already exists",
            client.email
        );
        let flow = if client.flow.is_empty() {
            &default_flow
        } else {
            &client.flow
        };
        ensure!(
            decryption.is_none() || flow != VISION,
            "VLESS settings: Vision flow (xtls-rprx-vision) cannot be used together with VLESS decryption"
        );
        let flow = if flow.is_empty() || vision_capable(&transport) {
            flow
        } else {
            // Xray loads this and the flow simply never works there; one default flow
            // for every client of a panel inbound must not stop the whole profile.
            crate::log::warn(
                "infra/conf",
                &format!(
                    "VLESS client {:?}: ignoring flow {flow:?}, Vision needs a TLS or REALITY TCP inbound",
                    client.email
                ),
            );
            ""
        };
        let client_speed = crate::shaper::resolve_speed_fields(
            client.speed_limit.as_deref(),
            client.uplink_speed_limit.as_deref(),
            client.downlink_speed_limit.as_deref(),
            client.speed_burst.as_deref(),
        )
        .with_context(|| format!("invalid speed limit for client {:?}", client.email))?;
        let reverse_tag = match client.reverse {
            Some(rev) => {
                let tag = rev.tag.trim().to_owned();
                ensure!(
                    !tag.is_empty(),
                    "VLESS client reverse.tag must not be empty"
                );
                Some(tag)
            }
            None => None,
        };
        ensure!(
            users
                .insert(
                    user_key(id),
                    User::new(client.email, flow)?
                        .with_id(id)
                        .with_level(client.level)
                        .with_speed_limit(client_speed)
                        .with_reverse_tag(reverse_tag),
                )
                .is_none(),
            "duplicate client UUID"
        );
    }
    ensure!(
        unix.is_none()
            || matches!(
                transport,
                Transport::Xhttp(_)
                    | Transport::Grpc(_)
                    | Transport::WebSocket(_)
                    | Transport::HttpUpgrade(_)
            ),
        "a unix socket inbound carries a cleartext transport"
    );
    ensure!(
        !existing.iter().any(|old: &Inbound| {
            (!config.tag.is_empty() && old.tag == config.tag)
                || (unix.is_none()
                    && old.unix.is_none()
                    && old
                        .addresses
                        .iter()
                        .any(|address| addresses.contains(address))
                    // One port may serve TCP and QUIC at once.
                    && matches!(old.transport, Transport::Http3 { .. })
                        == matches!(transport, Transport::Http3 { .. }))
        }),
        "duplicate or invalid inbound"
    );
    let fallbacks = config
        .settings
        .fallbacks
        .into_iter()
        .map(Fallback::compile)
        .collect::<Result<Vec<_>>>()?;
    ensure!(
        decryption.is_none() || fallbacks.is_empty(),
        "VLESS settings: fallbacks cannot be used together with decryption"
    );
    ensure!(
        fallbacks.is_empty()
            || matches!(
                transport,
                Transport::Tls { xhttp: None, grpc: None, .. }
                    | Transport::Reality { xhttp: None, grpc: None, .. }
            )
            // Xray ignores the list on other transports.
            || matches!(transport, Transport::Tls { .. }),
        "fallbacks require a TLS or REALITY TCP inbound"
    );
    if matches!(
        transport,
        Transport::Tls {
            xhttp: None,
            grpc: None,
            ..
        }
    ) && !fallbacks.iter().any(Fallback::is_default)
    {
        crate::log::warn(
            "proxy/vless/inbound",
            &format!(
                "inbound {}: TLS VLESS inbound has no default fallback (dest without name/alpn/path)",
                crate::state::display_tag(&config.tag),
            ),
        );
    }
    let fragment = stream
        .finalmask
        .take()
        .map(crate::finalmask::FinalMask::compile)
        .transpose()?
        .flatten()
        .map(Arc::new);
    ensure!(
        fragment.as_deref().is_none_or(|f| !f.requires_tls())
            || matches!(transport, Transport::Reality { .. } | Transport::Tls { .. }),
        "finalmask tlshello fragmentation requires a TLS or REALITY inbound"
    );
    if fragment
        .as_deref()
        .is_some_and(crate::finalmask::Fragment::has_proxy_protocol)
    {
        ensure!(
            !stream.sockopt.accept_proxy_protocol,
            "finalmask proxy-protocol cannot be combined with acceptProxyProtocol"
        );
        ensure!(
            !stream.sockopt.trusted_proxy_protocol_sources.is_empty(),
            "finalmask proxy-protocol requires trustedProxyProtocolSources"
        );
    }
    Ok(Inbound {
        tag: config.tag,
        addresses,
        unix,
        fallbacks,
        fragment,
        transport,
        users: Arc::new(RwLock::new(users.into())),
        socket_options: stream.sockopt,
        sniffing: config.sniffing.unwrap_or_default(),
        decryption,
        smux,
    })
}

pub(crate) fn register_vless_portal(
    tag: &str,
    portals: &mut Vec<Arc<crate::reverse::Portal>>,
) -> Result<()> {
    if let Some(p) = portals.iter().find(|p| p.tag() == tag) {
        ensure!(
            p.is_vless(),
            "VLESS reverse tag conflicts with legacy portal"
        );
    } else {
        portals.push(crate::reverse::Portal::vless(tag.to_owned()));
    }
    Ok(())
}

fn register_vless_reverse(
    inbounds: &[Inbound],
    outbounds: &serde_json::Value,
    mut bridges: Vec<crate::reverse::Bridge>,
    portals: &mut Vec<Arc<crate::reverse::Portal>>,
) -> Result<Vec<crate::reverse::Bridge>> {
    for inbound in inbounds {
        for user in inbound.users.read().unwrap().values() {
            if let Some(tag) = &user.reverse_tag {
                register_vless_portal(tag, portals)?;
            }
        }
    }
    for outbound in outbounds.as_array().into_iter().flatten() {
        if outbound["protocol"] != "vless" {
            continue;
        }
        let settings = &outbound["settings"];
        let account = settings.pointer("/vnext/0/users/0").unwrap_or(settings);
        if let Some(tag) = account.pointer("/reverse/tag").and_then(|v| v.as_str()) {
            let outbound = outbound["tag"].as_str().unwrap_or_default();
            ensure!(
                !tag.trim().is_empty() && tag == tag.trim(),
                "invalid reverse.tag"
            );
            bridges.push(crate::reverse::Bridge::vless(
                tag.to_owned(),
                outbound.to_owned(),
            ));
        }
    }
    Ok(bridges)
}

async fn from_profile(value: serde_json::Value) -> Result<Config> {
    let companion_path = std::env::var_os("XRUST_ROUTE_CORE").map(PathBuf::from);
    if let Some(lang) = value
        .get("language")
        .and_then(|v| v.as_str())
        .and_then(|s| crate::i18n::Language::parse(s).ok())
    {
        crate::i18n::set_config_language(lang);
    }
    warn_unknown_fields(Some(&value), PROFILE_FIELDS, "profile");
    warn_policy_fields(value.get("policy"));
    let profile: Profile = serde_json::from_value(value.clone()).context("decode Xray profile")?;
    if let Some(lang) = profile.language {
        crate::i18n::set_config_language(lang);
    }
    if let Some(version) = &profile.version {
        version.check(env!("CARGO_PKG_VERSION"))?;
    }
    if let Some(log) = &profile.log {
        #[cfg(test)]
        let _log = crate::log::test_log_guard();
        crate::log::init(log)?;
    }
    let mut inbounds = Vec::new();
    let mut shadowsocks = Vec::new();
    let mut hysteria = Vec::new();
    let mut wireguard = Vec::new();
    let mut anytls = Vec::new();
    let mut tuic = Vec::new();
    let mut shadowtls = Vec::new();
    let mut naive = Vec::new();
    let mut mieru = Vec::new();
    let mut shadowquic = Vec::new();
    let mut masque = Vec::new();
    let mut local = Vec::new();
    let mut dokodemo = Vec::new();
    let mut tun = Vec::new();
    let mut raw_kinds = Vec::new();
    let mut api = None;
    let mut api_tcp: Option<SocketAddr> = None;
    let api_mode = profile.api.as_ref().map(|a| a.api_type).unwrap_or_default();
    let clash_api = profile.api.as_ref().and_then(|a| a.clash.clone());
    let api_tag = profile
        .api
        .as_ref()
        .map(|a| a.tag.as_str())
        .filter(|t| !t.is_empty())
        .map(str::to_owned);
    let api_allow_remote = profile.api.as_ref().is_some_and(|api| api.allow_remote);
    let api_inbounds = api_inbound_tags(api_tag.as_deref(), &profile.routing);
    if let Some(api_cfg) = &profile.api
        && !api_cfg.listen.is_empty()
    {
        if api_cfg.listen.starts_with('@') {
            api = Some(api_cfg.listen.clone());
        } else {
            let address = api_cfg
                .listen
                .parse::<SocketAddr>()
                .with_context(|| format!("invalid api.listen address: {}", api_cfg.listen))?;
            check_api_tcp(address, api_remote_allowed(api_cfg.allow_remote))?;
            api_tcp = Some(address);
        }
    }
    for mut value in profile.inbounds {
        lowercase_protocol(&mut value);
        match value["protocol"].as_str() {
            Some("tunnel") if value["tag"] == "REMNAWAVE_API_INBOUND" => {
                ensure!(api.is_none(), "duplicate Remnanode API inbound");
                api = Some(
                    value["listen"]
                        .as_str()
                        .context("API socket missing")?
                        .to_owned(),
                );
            }
            Some("dokodemo-door" | "tunnel")
                if value["tag"]
                    .as_str()
                    .is_some_and(|tag| api_inbounds.contains(tag)) =>
            {
                let listen_ip = listen_ip(
                    value["listen"].as_str(),
                    IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                )
                .context("invalid API inbound listen IP")?;
                let ports: PortSpec =
                    serde_json::from_value(value.get("port").cloned().unwrap_or_default())
                        .context("invalid API inbound port")?;
                ensure!(
                    ports.ports().len() == 1,
                    "API inbound needs exactly one port"
                );
                let address = SocketAddr::new(listen_ip, ports.ports()[0]);
                check_api_tcp(address, api_remote_allowed(api_allow_remote))?;
                api_tcp = Some(address);
            }
            Some("vless") => {
                raw_kinds.push((value.clone(), RawInboundKind::Vless));
                inbounds.push(parse_vless_inbound(value, &inbounds)?);
            }
            Some("hysteria" | "hysteria2") => {
                raw_kinds.push((value.clone(), RawInboundKind::Hysteria));
                hysteria.push(crate::hysteria::Inbound::parse(value)?)
            }
            Some("wireguard") => {
                raw_kinds.push((value.clone(), RawInboundKind::Wireguard));
                wireguard.push(crate::wireguard::Inbound::parse(value)?)
            }
            Some("shadowsocks") => {
                raw_kinds.push((value.clone(), RawInboundKind::Shadowsocks));
                shadowsocks.push(crate::shadowsocks::Inbound::parse(value)?)
            }
            Some("socks" | "http" | "mixed") => {
                raw_kinds.push((value.clone(), RawInboundKind::Local));
                local.push(crate::client::Inbound::parse(value)?)
            }
            Some("dokodemo-door" | "tunnel") => {
                raw_kinds.push((value.clone(), RawInboundKind::Dokodemo));
                dokodemo.push(crate::dokodemo::Inbound::parse(value)?)
            }
            Some("tun") => {
                raw_kinds.push((value.clone(), RawInboundKind::Tun));
                tun.push(crate::tun::Inbound::parse(value)?)
            }
            Some("anytls") => {
                anytls.push(parse_anytls_inbound(value)?);
            }
            Some("tuic" | "tuic5") => {
                tuic.push(parse_tuic_inbound(value)?);
            }
            Some("shadowtls") => {
                shadowtls.push(parse_shadowtls_inbound(value)?);
            }
            Some("naive") => {
                naive.push(parse_naive_inbound(value)?);
            }
            Some("mieru") => {
                mieru.push(parse_mieru_inbound(value)?);
            }
            Some("shadowquic") => {
                shadowquic.push(parse_shadowquic_inbound(value)?);
            }
            Some("masque") => {
                masque.push(parse_masque_inbound(value)?);
            }
            Some(other) => match crate::retired::named(other) {
                Some(name) => bail!("{}", crate::retired::message(name)),
                None => bail!("unsupported inbound protocol {other}"),
            },
            None => bail!("inbound without a protocol"),
        }
    }
    let (reverse_bridges, mut reverse_portals) = if let Some(rev) = profile.reverse {
        let bridges = rev
            .bridges
            .into_iter()
            .map(crate::reverse::Bridge::new)
            .collect::<Result<Vec<_>>>()?;
        let portals = rev
            .portals
            .into_iter()
            .map(crate::reverse::Portal::new)
            .collect::<Result<Vec<_>>>()?;
        (bridges, portals)
    } else {
        (Vec::new(), Vec::new())
    };
    let reverse_bridges = register_vless_reverse(
        &inbounds,
        &profile.outbounds,
        reverse_bridges,
        &mut reverse_portals,
    )?;
    // As Xray, a profile may have no inbounds at all: the core then only idles.
    let mut tags = name_inbounds(
        inbounds
            .iter_mut()
            .map(|inbound| &mut inbound.tag)
            .chain(shadowsocks.iter_mut().map(|inbound| &mut inbound.tag))
            .chain(local.iter_mut().map(|inbound| &mut inbound.tag))
            .chain(dokodemo.iter_mut().map(|inbound| &mut inbound.tag))
            .chain(tun.iter_mut().map(|inbound| &mut inbound.tag))
            .chain(hysteria.iter_mut().map(|inbound| &mut inbound.tag))
            .chain(wireguard.iter_mut().map(|inbound| &mut inbound.tag))
            .chain(masque.iter_mut().map(|inbound| &mut inbound.config.tag)),
        &std::collections::HashSet::new(),
    )?;
    for bridge in &reverse_bridges {
        ensure!(tags.insert(bridge.tag.clone()), "duplicate inbound tag");
    }
    let inbound_views = configured_inbound_views(
        raw_kinds,
        &inbounds,
        &shadowsocks,
        &hysteria,
        &wireguard,
        &local,
        &dokodemo,
        &tun,
    )?;
    let metrics_listen = resolve_metrics_listen(profile.metrics.as_ref())?;
    let compiled_policy = compile_policy(profile.policy.as_ref())?;
    if let Some(path) = companion_path {
        ensure!(
            shadowsocks.is_empty(),
            "Shadowsocks requires native routing"
        );
        ensure!(local.is_empty(), "local proxies require native routing");
        ensure!(dokodemo.is_empty(), "dokodemo-door requires native routing");
        ensure!(hysteria.is_empty(), "Hysteria requires native routing");
        ensure!(wireguard.is_empty(), "WireGuard requires native routing");
        ensure!(tun.is_empty(), "TUN requires native routing");
        ensure!(
            reverse_bridges.is_empty() && reverse_portals.is_empty(),
            "reverse proxy requires native routing"
        );
        let (backend, child) = GoRouter::start(&path, value).await?;
        let mut config = assemble(
            inbounds,
            shadowsocks,
            api,
            Backend::Go(backend),
            Some(child),
        );
        config.metrics_listen = metrics_listen;
        *config.state.configured_inbounds.write().unwrap() = inbound_views;
        compiled_policy.apply(&config.state.stats);
        Ok(config)
    } else {
        let mut routing_val = profile.routing;
        // Drop GUI-client API routing rules (`outboundTag == api.tag`) since the gRPC
        // API is served directly on `api_tcp` without going through the data router.
        if let Some(tag) = api_tag.as_deref()
            && let Some(rules) = routing_val.get_mut("rules").and_then(|v| v.as_array_mut())
        {
            rules.retain(|rule| rule.get("outboundTag").and_then(|v| v.as_str()) != Some(tag));
        }
        let routing = if routing_val.is_null() {
            RoutingConfig::default()
        } else {
            serde_json::from_value(routing_val).context("unsupported native routing rule")?
        };
        let outbounds = serde_json::from_value(profile.outbounds)?;
        let dns = profile
            .dns
            .map(serde_json::from_value)
            .transpose()
            .context("unsupported native DNS settings")?;
        let client_hints = crate::hints::client_enabled(profile.hints.as_ref());
        let hints_cfg = profile.hints.unwrap_or_default();
        let load_sampler = Arc::new(crate::hints::NodeLoadSampler::new(&hints_cfg)?);
        let mut router = Router::new_with_reverse(routing, outbounds, None, dns, reverse_portals)?;
        router.set_hints_enabled(client_hints);
        if let Some(fakedns_cfg) = profile.fakedns {
            let fakedns = Arc::new(crate::fakedns::FakeDns::compile(fakedns_cfg.into_pools())?);
            router.set_fakedns(fakedns);
        }
        if let Some(observatory) = profile.observatory {
            router.observe(observatory);
        }
        if let Some(burst) = profile.burst_observatory {
            router.observe_burst(burst)?;
        }
        router.set_local(
            local
                .iter()
                .map(|inbound| inbound.tag.clone())
                .chain(dokodemo.iter().map(|inbound| inbound.tag.clone()))
                .chain(tun.iter().map(|inbound| inbound.tag.clone()))
                .chain(reverse_bridges.iter().map(|bridge| bridge.tag.clone()))
                .collect(),
        );
        if router.has_bittorrent_rule() {
            let any_sniffing = inbounds
                .iter()
                .any(|i| i.sniffing.content_sniffing_enabled())
                || shadowsocks
                    .iter()
                    .any(|i| i.sniffing.content_sniffing_enabled())
                || hysteria
                    .iter()
                    .any(|i| i.sniffing.content_sniffing_enabled())
                || local.iter().any(|i| i.sniffing.content_sniffing_enabled())
                || dokodemo
                    .iter()
                    .any(|i| i.sniffing.content_sniffing_enabled())
                || tun.iter().any(|i| i.sniffing.content_sniffing_enabled());
            if !any_sniffing {
                crate::log::warn(
                    "app/router",
                    "routing rule matches protocol \"bittorrent\" but no inbound has content sniffing enabled (sniffing.enabled=true and metadataOnly=false); BitTorrent detection will not trigger",
                );
            }
        }
        let mut config = assemble(inbounds, shadowsocks, api, Backend::Native(router), None);
        config.api_tcp = api_tcp;
        config.api_mode = api_mode;
        config.clash_api = clash_api;
        config.auto_redirect = profile.auto_redirect;
        config.io_uring = profile.io_uring;
        config.probe_defense = profile.probe_defense;
        config.anytls = anytls;
        config.tuic = tuic;
        config.shadowtls = shadowtls;
        config.naive = naive;
        config.mieru = mieru;
        config.shadowquic = shadowquic;
        config.masque = masque;
        config.metrics_listen = metrics_listen;
        if let Some(state) = Arc::get_mut(&mut config.state)
            && let Some(stats) = Arc::get_mut(&mut state.stats)
        {
            stats.load_sampler = load_sampler;
        }
        compiled_policy.apply(&config.state.stats);
        config.local = local;
        config.dokodemo = dokodemo;
        config.tun = tun;
        config.reverse_bridges = reverse_bridges;
        // The API manages their accounts like any inbound's.
        {
            let mut hysteria_map = config.state.hysteria.write().unwrap();
            *hysteria_map = hysteria
                .iter()
                .map(|inbound| (inbound.tag.clone(), inbound.users.clone()))
                .collect();
        }
        config.hysteria = hysteria;
        config.wireguard = wireguard;
        *config.state.configured_inbounds.write().unwrap() = inbound_views;
        Ok(config)
    }
}

type Carrier = (
    Option<Arc<crate::xhttp::Settings>>,
    Option<Arc<crate::grpc::Settings>>,
);

impl StreamSettings {
    /// Xray only reads the settings block of the network in use; a panel template
    /// may carry the others over. They are dropped with a warning, like unknown fields.
    fn drop_foreign_settings(&mut self, network: &str) {
        fn drop_block<T>(block: &mut Option<T>, name: &str, network: &str) {
            if block.take().is_some() {
                crate::log::warn(
                    "infra/conf",
                    &format!("streamSettings: ignoring {name} on a {network} inbound"),
                );
            }
        }
        if !matches!(network, "raw" | "tcp") {
            drop_block(&mut self.tcp_settings, "tcpSettings", network);
        }
        if !matches!(network, "ws" | "websocket") {
            drop_block(&mut self.ws_settings, "wsSettings", network);
        }
        if network != "httpupgrade" {
            drop_block(
                &mut self.httpupgrade_settings,
                "httpupgradeSettings",
                network,
            );
        }
        if !matches!(network, "xhttp" | "splithttp") {
            drop_block(&mut self.xhttp_settings, "xhttpSettings", network);
        }
        if network != "grpc" {
            drop_block(&mut self.grpc_settings, "grpcSettings", network);
        }
    }

    fn xhttp(&mut self) -> Result<Arc<crate::xhttp::Settings>> {
        Ok(Arc::new(self.xhttp_settings.take().unwrap_or_default()))
    }

    /// What runs inside TLS or REALITY.
    fn carrier(&mut self, network: &str) -> Result<Carrier> {
        let xhttp = if matches!(network, "xhttp" | "splithttp") {
            Some(self.xhttp()?)
        } else {
            ensure!(
                self.xhttp_settings.is_none(),
                "unexpected XHTTP settings on this inbound"
            );
            None
        };
        let grpc = if network == "grpc" {
            let settings = self.grpc_settings.take().unwrap_or_default();
            settings.validate()?;
            Some(Arc::new(settings))
        } else {
            ensure!(
                self.grpc_settings.is_none(),
                "unexpected gRPC settings on this inbound"
            );
            None
        };
        Ok((xhttp, grpc))
    }

    fn take_tls_settings(&mut self) -> Result<InboundTlsSettings> {
        let raw = self.tls_settings.take().context("missing tlsSettings")?;
        serde_json::from_value(raw).context("invalid tlsSettings")
    }

    fn transport(&mut self, addresses: &[SocketAddr]) -> Result<Transport> {
        // A unix listener has no address; every TCP/QUIC listener must satisfy
        // the transport's exposure checks.
        let all_loopback = addresses
            .iter()
            .all(|address| address.port() == 0 || address.ip().is_loopback());
        // Xray lower-cases network and security, lets `method` replace `network`,
        // and reads only the settings block of the chosen network.
        let network = self
            .method
            .as_deref()
            .or(self.network.as_deref())
            .unwrap_or("raw")
            .to_ascii_lowercase();
        let network = if network.is_empty() {
            "raw".into()
        } else {
            network
        };
        let security = self.security.to_ascii_lowercase();
        self.drop_foreign_settings(&network);
        if security != "tls" {
            if self.tls_settings.take().is_some() {
                crate::log::warn(
                    "infra/conf",
                    "streamSettings: ignoring tlsSettings without security \"tls\"",
                );
            }
        }
        if security != "reality" {
            if self.reality_settings.take().is_some() {
                crate::log::warn(
                    "infra/conf",
                    "streamSettings: ignoring realitySettings without security \"reality\"",
                );
            }
        }
        if let Some(tcp) = self.tcp_settings.take() {
            ensure!(
                tcp.header.kind.is_empty() || tcp.header.kind.eq_ignore_ascii_case("none"),
                "unsupported tcpSettings header type: {}",
                tcp.header.kind
            );
            self.sockopt.accept_proxy_protocol |= tcp.accept_proxy_protocol;
        }
        if network == "httpupgrade" {
            ensure!(
                self.reality_settings.is_none()
                    && self.ws_settings.is_none()
                    && self.grpc_settings.is_none()
                    && self.xhttp_settings.is_none(),
                "unexpected settings on an HTTPUpgrade inbound"
            );
            let settings = self.httpupgrade_settings.take().unwrap_or_default();
            settings.validate()?;
            self.sockopt.accept_proxy_protocol |= settings.accept_proxy_protocol;
            return match security.as_str() {
                "" | "none" => {
                    ensure!(self.tls_settings.is_none(), "tlsSettings without TLS");
                    ensure!(
                        !self.sockopt.accept_proxy_protocol || all_loopback,
                        "PROXY protocol requires a loopback HTTPUpgrade listener"
                    );
                    Ok(Transport::HttpUpgrade(settings))
                }
                "tls" => {
                    ensure!(
                        !self.sockopt.accept_proxy_protocol
                            || all_loopback
                            || !self.sockopt.trusted_proxy_protocol_sources.is_empty(),
                        "PROXY protocol on a non-loopback listener requires trustedProxyProtocolSources"
                    );
                    let mut tls_settings = self.take_tls_settings()?;
                    tls_settings.ktls |= self.sockopt.ktls;
                    self.sockopt.ktls |= tls_settings.ktls;
                    let tls = tls_settings.compile()?;
                    Ok(Transport::HttpUpgradeTls { tls, settings })
                }
                _ => bail!("unsupported HTTPUpgrade security"),
            };
        }
        ensure!(
            self.httpupgrade_settings.is_none(),
            "httpupgradeSettings on another transport"
        );
        match (network.as_str(), security.as_str()) {
            ("ws" | "websocket", "" | "none") => {
                ensure!(
                    self.reality_settings.is_none()
                        && self.tls_settings.is_none()
                        && self.grpc_settings.is_none()
                        && self.xhttp_settings.is_none(),
                    "unexpected security settings on a WebSocket inbound"
                );
                let settings = self.ws_settings.take().unwrap_or_default();
                ensure!(
                    settings.path.starts_with('/'),
                    "WebSocket path must start with '/'"
                );
                self.sockopt.accept_proxy_protocol |= settings.accept_proxy_protocol;
                ensure!(
                    !self.sockopt.accept_proxy_protocol || all_loopback,
                    "PROXY protocol requires a loopback WebSocket listener"
                );
                Ok(Transport::WebSocket(settings))
            }
            ("ws" | "websocket", "tls") => {
                ensure!(
                    self.reality_settings.is_none()
                        && self.grpc_settings.is_none()
                        && self.xhttp_settings.is_none(),
                    "unexpected transport settings on TLS WebSocket inbound"
                );
                let settings = self.ws_settings.take().unwrap_or_default();
                ensure!(
                    settings.path.starts_with('/'),
                    "WebSocket path must start with '/'"
                );
                self.sockopt.accept_proxy_protocol |= settings.accept_proxy_protocol;
                ensure!(
                    !self.sockopt.accept_proxy_protocol
                        || all_loopback
                        || !self.sockopt.trusted_proxy_protocol_sources.is_empty(),
                    "PROXY protocol on a non-loopback listener requires trustedProxyProtocolSources"
                );
                let mut tls_settings = self.take_tls_settings()?;
                tls_settings.ktls |= self.sockopt.ktls;
                self.sockopt.ktls |= tls_settings.ktls;
                let tls = tls_settings.compile()?;
                Ok(Transport::WebSocketTls { tls, settings })
            }
            ("grpc", "" | "none") => {
                ensure!(
                    all_loopback
                        && self.reality_settings.is_none()
                        && self.tls_settings.is_none()
                        && self.ws_settings.is_none()
                        && self.xhttp_settings.is_none()
                        // A unix socket's peer is the proxy on this host, which may name the client.
                        && (addresses.is_empty() || !self.sockopt.accept_proxy_protocol),
                    "cleartext gRPC requires a loopback listener behind a TLS reverse proxy"
                );
                let settings = self.grpc_settings.take().unwrap_or_default();
                settings.validate()?;
                Ok(Transport::Grpc(settings))
            }
            ("raw" | "tcp", "" | "none") => {
                ensure!(
                    self.reality_settings.is_none()
                        && self.tls_settings.is_none()
                        && self.ws_settings.is_none()
                        && self.xhttp_settings.is_none()
                        && self.grpc_settings.is_none(),
                    "unexpected settings on a cleartext inbound"
                );
                Ok(Transport::Raw)
            }
            ("xhttp" | "splithttp", "" | "none") => {
                ensure!(
                    self.reality_settings.is_none()
                        && self.tls_settings.is_none()
                        && self.ws_settings.is_none()
                        && self.grpc_settings.is_none(),
                    "unexpected settings on a cleartext XHTTP inbound"
                );
                Ok(Transport::Xhttp(self.xhttp()?))
            }
            (network @ ("raw" | "tcp" | "xhttp" | "splithttp" | "grpc"), "reality") => {
                ensure!(
                    self.ws_settings.is_none() && self.tls_settings.is_none(),
                    "unexpected transport settings on REALITY inbound"
                );
                ensure!(
                    !self.sockopt.accept_proxy_protocol
                        || all_loopback
                        || !self.sockopt.trusted_proxy_protocol_sources.is_empty(),
                    "public REALITY PROXY protocol requires trustedProxyProtocolSources"
                );
                let (xhttp, grpc) = self.carrier(network)?;
                let reality = reality_settings(
                    self.reality_settings
                        .take()
                        .context("missing realitySettings")?,
                )
                .context("invalid realitySettings")?;
                let _ = reality.show;
                ensure!(
                    reality.xver <= 2,
                    "unsupported REALITY proxy protocol version"
                );
                ensure!(
                    addresses
                        .iter()
                        .all(|address| !reality.target.points_to(*address)),
                    "REALITY fallback points to its own listener"
                );
                let (tls, verifier) = reality_tls(
                    &reality.private_key,
                    &reality.short_ids,
                    reality.server_names.clone(),
                    version(&reality.min_client_ver, [0; 3])?,
                    version(&reality.max_client_ver, [255; 3])?,
                    Duration::from_millis(reality.max_time_diff),
                    mldsa65_seed(&reality.mldsa65_seed, &reality.private_key)?,
                    reality.require_mlkem,
                )?;
                Ok(Transport::Reality {
                    tls,
                    verifier,
                    fallback: Some(reality.target.clone()),
                    fallback_proxy_version: reality.xver,
                    fallback_limits: crate::fallback_limit::Limits {
                        upload: reality.limit_fallback_upload,
                        download: reality.limit_fallback_download,
                    },
                    xhttp,
                    grpc,
                    post_handshake: Default::default(),
                })
            }
            (network @ ("raw" | "tcp" | "xhttp" | "splithttp" | "grpc"), "tls") => {
                ensure!(
                    self.reality_settings.is_none()
                        && self.ws_settings.is_none()
                        && !self.sockopt.accept_proxy_protocol,
                    "unexpected transport settings or PROXY protocol on TLS inbound"
                );
                let (xhttp, grpc) = self.carrier(network)?;
                let mut tls = self.take_tls_settings()?;
                if let Some(xhttp) = &xhttp
                    && tls.alpn == ["h3"]
                {
                    // QUIC takes the whole finalmask here; there is no TCP to shape.
                    let finalmask = self.finalmask.take().unwrap_or_default();
                    let params = finalmask.quic_params.unwrap_or_default();
                    return Ok(Transport::Http3 {
                        mask: crate::udpmask::UdpMask::compile(&finalmask.udp, false)?,
                        server: tls.compile_h3(&params)?,
                        xhttp: xhttp.clone(),
                    });
                }
                tls.ktls |= self.sockopt.ktls;
                self.sockopt.ktls |= tls.ktls;
                Ok(Transport::Tls {
                    tls: tls.compile()?,
                    xhttp,
                    grpc,
                })
            }
            _ => bail!("unsupported VLESS inbound transport"),
        }
    }
}

pub(crate) fn tls_provider(
    min_version: &str,
    max_version: &str,
) -> Result<rustls::crypto::CryptoProvider> {
    // Xray ignores a version it does not know. TLS 1.0 and 1.1 are not offered by
    // this stack, so as a minimum they mean the 1.2 floor; as a maximum they cannot
    // be honoured and stay an error.
    let min_version = match min_version {
        "1.0" | "1.1" => "1.2",
        "1.2" | "1.3" => min_version,
        _ => "",
    };
    let max_version = match max_version {
        "1.2" | "1.3" | "1.0" | "1.1" => max_version,
        _ => "",
    };
    let mut provider = match (min_version, max_version) {
        ("" | "1.2", "" | "1.3") => DEFAULT_PROVIDER,
        ("" | "1.2", "1.2") => return Ok(DEFAULT_TLS12_PROVIDER),
        ("1.3", "" | "1.3") => DEFAULT_TLS13_PROVIDER,
        _ => bail!("unsupported TLS version range"),
    };
    provider.tls13_cipher_suites =
        std::borrow::Cow::Borrowed(crate::tls_stream::tls13_cipher_suites());
    Ok(provider)
}

fn version(value: &str, default: [u8; 3]) -> Result<[u8; 3]> {
    if value.is_empty() {
        return Ok(default);
    }
    let mut out = [0u8; 3];
    for (index, part) in value.split('.').enumerate() {
        ensure!(index < 3, "invalid REALITY client version: {value}");
        ensure!(
            !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()),
            "invalid REALITY client version: {value}"
        );
        out[index] = part
            .parse::<u8>()
            .with_context(|| format!("invalid REALITY client version: {value}"))?;
    }
    Ok(out)
}

/// Xray's checks: 32 bytes of unpadded URL-safe base64, distinct from the
/// private key.
fn mldsa65_seed(seed: &str, private_key: &str) -> Result<Option<[u8; 32]>> {
    if seed.is_empty() {
        return Ok(None);
    }
    ensure!(
        seed != private_key,
        "mldsa65Seed and privateKey can not be the same value"
    );
    base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, seed)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .map(Some)
        .context("invalid mldsa65Seed")
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn reality_tls(
    private_key: &str,
    short_ids: &[String],
    names: Vec<String>,
    minimum: [u8; 3],
    maximum: [u8; 3],
    skew: Duration,
    mldsa65: Option<[u8; 32]>,
    require_mlkem: bool,
) -> Result<(Arc<ServerConfig>, Arc<VerifyServerName>)> {
    ensure!(minimum <= maximum, "invalid REALITY version range");
    ensure!(
        !short_ids.is_empty() && !names.is_empty(),
        "REALITY short IDs and server names required"
    );
    ensure!(
        !private_key.is_empty()
            && base64::Engine::decode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                private_key,
            )
            .is_ok_and(|bytes| bytes.len() == 32),
        "invalid REALITY privateKey"
    );
    let parse_id = |id: &str| -> Result<Vec<u8>> {
        ensure!(
            id.len() <= 16 && id.len() % 2 == 0 && id.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid REALITY short ID"
        );
        (0..id.len())
            .step_by(2)
            .map(|index| Ok(u8::from_str_radix(&id[index..index + 2], 16)?))
            .collect()
    };
    let ids = short_ids
        .iter()
        .map(|id| parse_id(id))
        .collect::<Result<Vec<_>>>()?;
    let mut provider = default_x25519_tls13_reality_provider();
    provider.tls13_cipher_suites =
        std::borrow::Cow::Borrowed(crate::tls_stream::tls13_cipher_suites());
    if require_mlkem {
        provider.kx_groups = std::borrow::Cow::Owned(vec![
            rustls_aws_lc_rs::kx_group::X25519MLKEM768,
            rustls_aws_lc_rs::kx_group::X25519,
        ]);
    }
    let mut tls = ServerConfig::builder(Arc::new(provider))
        .with_no_client_auth()
        .with_server_credential_resolver(Arc::new(NoFallbackCredential))?;
    let mut reality =
        RealityServerVerifierConfig::from_xray_fields(minimum, &short_ids[0], private_key)?
            .with_short_ids(ids)
            .with_client_version_range(minimum, maximum)
            .with_max_time_skew(skew);
    if let Some(seed) = mldsa65 {
        reality = reality.with_mldsa65_seed(seed);
    }
    reality.install_into(&mut tls)?;
    // Go REALITY issues no tickets of its own; see `mimic` for what follows Finished.
    tls.send_tls13_tickets = Tls13Tickets { default: 0, max: 0 };
    if skew.is_zero() {
        crate::log::warn(
            "transport/internet/reality",
            "realitySettings.maxTimeDiff is 0 (timestamp skew check disabled); set a positive millisecond bound for stronger replay defense",
        );
    }
    if short_ids.iter().any(|id| id.is_empty()) {
        crate::log::warn(
            "transport/internet/reality",
            "realitySettings.shortIds contains an empty shortId (\"\")",
        );
    }
    let verifier = Arc::new(VerifyServerName {
        names,
        reality: reality.build_verifier()?,
        require_mlkem,
        replay_cache: ReplayCache::new(skew),
    });
    tls.dangerous()
        .set_reality_client_hello_verifier(Some(verifier.clone()));
    Ok((Arc::new(tls), verifier))
}

/// Validates a REALITY server settings JSON object against the exact same rules
/// used by inbound compilation (`reality_tls` + `xver` + `target`/`dest`).
pub fn validate_reality_settings_json(json: &str) -> Result<serde_json::Value> {
    let reality = reality_settings(serde_json::from_str(json)?)?;
    ensure!(
        reality.xver <= 2,
        "unsupported REALITY proxy protocol version"
    );
    let min_ver = version(&reality.min_client_ver, [0; 3])?;
    let max_ver = version(&reality.max_client_ver, [255; 3])?;
    let seed = mldsa65_seed(&reality.mldsa65_seed, &reality.private_key)?;
    let _ = reality_tls(
        &reality.private_key,
        &reality.short_ids,
        reality.server_names.clone(),
        min_ver,
        max_ver,
        Duration::from_millis(reality.max_time_diff),
        seed,
        reality.require_mlkem,
    )?;
    let normalized_short_ids: Vec<String> = reality
        .short_ids
        .iter()
        .map(|id| {
            let mut padded = [0u8; 8];
            for (i, chunk) in id.as_bytes().chunks_exact(2).take(8).enumerate() {
                let s = std::str::from_utf8(chunk).unwrap_or("00");
                padded[i] = u8::from_str_radix(s, 16).unwrap_or(0);
            }
            padded
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        })
        .collect();
    let target_type = match &reality.target {
        RealityTarget::Address(_) | RealityTarget::Domain(_) => "tcp",
        RealityTarget::Unix(_) | RealityTarget::AbstractUnix(_) => "unix",
    };
    Ok(serde_json::json!({
        "ok": true,
        "xver": reality.xver,
        "targetType": target_type,
        "serverNames": reality.server_names,
        "shortIds": normalized_short_ids,
        "minClientVer": min_ver,
        "maxClientVer": max_ver,
        "maxTimeDiff": reality.max_time_diff,
    }))
}

fn resolve_metrics_listen(metrics: Option<&MetricsConfig>) -> Result<Option<SocketAddr>> {
    let raw = std::env::var("XRUST_METRICS_LISTEN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            metrics
                .map(|m| m.listen.trim().to_owned())
                .filter(|s| !s.is_empty())
        });
    match raw {
        Some(addr) => {
            Ok(Some(addr.parse::<SocketAddr>().with_context(|| {
                format!("invalid metrics listen address: {addr}")
            })?))
        }
        None => Ok(None),
    }
}

pub(crate) fn compile_policy(policy: Option<&PolicyConfig>) -> Result<CompiledPolicy> {
    let mut levels = HashMap::new();
    let mut default_level = crate::state::LevelPolicy::default();
    let mut system = crate::state::SystemPolicy::default();
    let mut top_speed_limit = None;
    if let Some(policy) = policy {
        if let Some(sys) = policy.system {
            system = crate::state::SystemPolicy {
                stats_inbound_uplink: sys.stats_inbound_uplink,
                stats_inbound_downlink: sys.stats_inbound_downlink,
                stats_outbound_uplink: sys.stats_outbound_uplink,
                stats_outbound_downlink: sys.stats_outbound_downlink,
            };
        }
        top_speed_limit = crate::shaper::resolve_speed_fields(
            policy.speed_limit.as_deref(),
            policy.uplink_speed_limit.as_deref(),
            policy.downlink_speed_limit.as_deref(),
            policy.speed_burst.as_deref(),
        )
        .context("invalid top-level policy speed limit")?;
        levels.reserve(policy.levels.len());
        for (key, cfg) in &policy.levels {
            let level_id: u32 = key
                .parse()
                .with_context(|| format!("invalid policy level key {key:?}"))?;
            let mut lp = crate::state::LevelPolicy::default();
            if let Some(v) = cfg.handshake {
                lp.handshake_secs = v.into();
            }
            if let Some(v) = cfg.conn_idle {
                lp.conn_idle_secs = v.into();
            }
            if let Some(v) = cfg.uplink_only {
                lp.uplink_only_secs = v.into();
            }
            if let Some(v) = cfg.downlink_only {
                lp.downlink_only_secs = v.into();
            }
            if let Some(bs) = cfg.buffer_size {
                lp.buffer_size = if bs < 0 { -1 } else { bs.saturating_mul(1024) };
            }
            lp.stats_user_uplink = cfg.stats_user_uplink;
            lp.stats_user_downlink = cfg.stats_user_downlink;
            lp.stats_user_online = cfg.stats_user_online;
            lp.max_connections_per_user = cfg.max_connections_per_user;
            if let Some(limit) = crate::shaper::resolve_speed_fields(
                cfg.speed_limit.as_deref(),
                cfg.uplink_speed_limit.as_deref(),
                cfg.downlink_speed_limit.as_deref(),
                cfg.speed_burst.as_deref(),
            )
            .with_context(|| format!("invalid policy.levels.{key} speed limit"))?
            {
                lp.speed_limit = limit;
            }
            if level_id == 0 {
                default_level = lp;
            }
            levels.insert(level_id, lp);
        }
    }
    if let Some(top) = top_speed_limit
        && default_level.speed_limit.is_unlimited()
    {
        default_level.speed_limit = top;
    }
    let max_connections_per_user = resolve_max_conns_per_user(policy)?;
    default_level.max_connections_per_user = max_connections_per_user;
    let mut speed_scope = policy
        .map(|p| p.speed_scope)
        .unwrap_or(crate::shaper::SpeedScope::Local);
    let speed_redis = policy.and_then(|p| p.speed_redis.clone());
    if speed_scope == crate::shaper::SpeedScope::Global {
        match speed_redis.as_ref() {
            Some(redis_cfg) => {
                crate::shaper_sync::parse_redis_url(&redis_cfg.url)
                    .context("invalid policy.speedRedis.url")?;
            }
            None => {
                crate::log::warn(
                    "app/shaper",
                    "policy.speedScope is \"global\" but policy.speedRedis is not configured; falling back to local shaping",
                );
                speed_scope = crate::shaper::SpeedScope::Local;
            }
        }
    }
    Ok(CompiledPolicy {
        default_level,
        levels,
        system,
        max_connections_per_user,
        speed_scope,
        speed_redis,
    })
}

fn resolve_max_conns_per_user(policy: Option<&PolicyConfig>) -> Result<usize> {
    if let Ok(raw) = std::env::var("XRUST_MAX_CONNS_PER_USER") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return trimmed
                .parse::<usize>()
                .with_context(|| format!("invalid XRUST_MAX_CONNS_PER_USER value: {trimmed}"));
        }
    }
    if let Some(policy) = policy {
        if policy.max_connections_per_user > 0 {
            return Ok(policy.max_connections_per_user);
        }
        if let Some(level0) = policy.levels.get("0")
            && level0.max_connections_per_user > 0
        {
            return Ok(level0.max_connections_per_user);
        }
    }
    Ok(0)
}

fn reject_unsupported_inbound_stream_security(
    protocol: &str,
    value: &serde_json::Value,
) -> Result<()> {
    if let Some(security) = value
        .get("streamSettings")
        .and_then(|s| s.get("security"))
        .and_then(|v| v.as_str())
    {
        let security = security.trim();
        if !security.is_empty() && !security.eq_ignore_ascii_case("none") {
            bail!(
                "{protocol} inbound does not support streamSettings.security={security:?}; \
                 terminate TLS in front of this inbound or remove streamSettings.security"
            );
        }
    }
    Ok(())
}

fn parse_anytls_inbound(value: serde_json::Value) -> Result<crate::anytls::AnyTlsInboundConfig> {
    reject_unsupported_inbound_stream_security("anytls", &value)?;
    let settings = value
        .get("settings")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    let mut cfg: crate::anytls::AnyTlsInboundConfig =
        serde_json::from_value(settings).context("invalid anytls inbound settings")?;
    if cfg.listen.is_none() {
        cfg.listen = value
            .get("listen")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
    }
    if cfg.port == 0 {
        cfg.port = value
            .get("port")
            .and_then(|v| v.as_u64())
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(0);
    }
    Ok(cfg)
}

fn parse_tuic_inbound(value: serde_json::Value) -> Result<crate::tuic::TuicInbound> {
    let cfg: crate::tuic::TuicInboundConfig = if let Some(settings) = value.get("settings") {
        serde_json::from_value(settings.clone()).context("invalid tuic inbound settings")?
    } else {
        serde_json::from_value(value).context("invalid tuic inbound configuration")?
    };
    crate::tuic::TuicInbound::new(cfg)
}

fn parse_shadowtls_inbound(
    value: serde_json::Value,
) -> Result<crate::shadowtls::ShadowTlsInboundConfig> {
    let settings = value
        .get("settings")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    let mut cfg: crate::shadowtls::ShadowTlsInboundConfig =
        serde_json::from_value(settings).context("invalid shadowtls inbound settings")?;
    if cfg.listen.is_none() {
        cfg.listen = value
            .get("listen")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
    }
    if cfg.port == 0 {
        cfg.port = value
            .get("port")
            .and_then(|v| v.as_u64())
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(0);
    }
    Ok(cfg)
}

fn parse_naive_inbound(value: serde_json::Value) -> Result<crate::naive::NaiveInboundConfig> {
    reject_unsupported_inbound_stream_security("naive", &value)?;
    let settings = value
        .get("settings")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    let mut cfg: crate::naive::NaiveInboundConfig =
        serde_json::from_value(settings).context("invalid naive inbound settings")?;
    if cfg.users.is_empty() && !cfg.allow_anonymous {
        bail!(
            "naive inbound requires at least one entry in settings.users \
             (set settings.allowAnonymous=true to explicitly allow unauthenticated access)"
        );
    }
    if cfg.tag.is_empty() {
        if let Some(tag) = value.get("tag").and_then(|v| v.as_str()) {
            cfg.tag = tag.to_owned();
        }
    }
    if cfg.listen.is_none() {
        cfg.listen = value
            .get("listen")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
    }
    if cfg.port == 0 {
        cfg.port = value
            .get("port")
            .and_then(|v| v.as_u64())
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(0);
    }
    Ok(cfg)
}

fn parse_mieru_inbound(value: serde_json::Value) -> Result<crate::mieru::MieruInboundConfig> {
    let settings = value
        .get("settings")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    let mut cfg: crate::mieru::MieruInboundConfig =
        serde_json::from_value(settings).context("invalid mieru inbound settings")?;
    if cfg.listen.is_none() {
        cfg.listen = value
            .get("listen")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
    }
    if cfg.port == 0 {
        cfg.port = value
            .get("port")
            .and_then(|v| v.as_u64())
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(0);
    }
    Ok(cfg)
}

fn parse_shadowquic_inbound(
    value: serde_json::Value,
) -> Result<crate::shadowquic::ShadowQuicInbound> {
    let cfg: crate::shadowquic::ShadowQuicInboundConfig = if let Some(settings) =
        value.get("settings")
    {
        serde_json::from_value(settings.clone()).context("invalid shadowquic inbound settings")?
    } else {
        serde_json::from_value(value).context("invalid shadowquic inbound configuration")?
    };
    crate::shadowquic::ShadowQuicInbound::new(cfg)
}

fn parse_masque_inbound(value: serde_json::Value) -> Result<crate::masque::MasqueInbound> {
    let mut cfg: crate::masque::MasqueInboundConfig = if let Some(settings) = value.get("settings")
    {
        serde_json::from_value(settings.clone()).context("invalid masque inbound settings")?
    } else {
        serde_json::from_value(value.clone()).context("invalid masque inbound configuration")?
    };
    if cfg.tag.is_empty()
        && let Some(tag) = value.get("tag").and_then(|v| v.as_str())
    {
        cfg.tag = tag.to_owned();
    }
    crate::masque::MasqueInbound::new(cfg)
}

fn assemble(
    inbounds: Vec<Inbound>,
    shadowsocks: Vec<crate::shadowsocks::Inbound>,
    api_socket: Option<String>,
    backend: Backend,
    companion: Option<Child>,
) -> Config {
    let cert_reloader = Arc::new(crate::cert_reload::CertReloader::new());
    for inbound in &inbounds {
        match &inbound.transport {
            Transport::Tls { tls, .. }
            | Transport::WebSocketTls { tls, .. }
            | Transport::HttpUpgradeTls { tls, .. } => {
                cert_reloader.register(tls);
            }
            _ => {}
        }
    }
    let state = State {
        ss2022: RwLock::new(
            shadowsocks
                .iter()
                .filter_map(|inbound| Some((inbound.tag.clone(), inbound.modern.as_ref()?.info())))
                .collect(),
        ),
        inbounds: RwLock::new(
            inbounds
                .iter()
                .map(|inbound| (inbound.tag.clone(), inbound.users.clone()))
                .collect(),
        ),
        shadowsocks: RwLock::new(
            shadowsocks
                .iter()
                .map(|inbound| (inbound.tag.clone(), inbound.users.clone()))
                .collect(),
        ),
        hysteria: RwLock::new(HashMap::new()),
        configured_inbounds: std::sync::RwLock::new(HashMap::new()),
        dynamic_inbounds: std::sync::RwLock::new(HashMap::new()),
        removed_inbounds: std::sync::RwLock::new(std::collections::HashSet::new()),
        removed_users: std::sync::RwLock::new(std::collections::HashMap::new()),
        mutations: tokio::sync::Mutex::new(()),
        stats: Arc::new(Traffic::default()),
        started: Instant::now(),
    };
    let metrics_listen = resolve_metrics_listen(None).ok().flatten();
    if let Ok(limit) = resolve_max_conns_per_user(None)
        && limit > 0
    {
        state.stats.user_limiter.set_max_per_user(limit);
    }
    Config {
        inbounds,
        shadowsocks,
        hysteria: Vec::new(),
        wireguard: Vec::new(),
        anytls: Vec::new(),
        tuic: Vec::new(),
        shadowtls: Vec::new(),
        naive: Vec::new(),
        mieru: Vec::new(),
        shadowquic: Vec::new(),
        masque: Vec::new(),
        local: Vec::new(),
        dokodemo: Vec::new(),
        tun: Vec::new(),
        reverse_bridges: Vec::new(),
        api_socket,
        api_tcp: None,
        api_mode: crate::api_clash::ApiMode::default(),
        clash_api: None,
        auto_redirect: None,
        io_uring: crate::io_uring_copy::IoUringConfig::default(),
        probe_defense: crate::probe_defense::ProbeDefenseConfig::default(),
        metrics_listen,
        cert_reloader,
        backend: Arc::new(backend),
        companion,
        state: Arc::new(state),
    }
}

#[cfg(test)]
mod reality_alpn_tests {
    use super::*;

    /// Xray's REALITY server has no NextProtos, so its EncryptedExtensions
    /// stays empty and fits a target that sends none of its own.
    #[tokio::test]
    async fn reality_inbounds_negotiate_no_alpn() {
        for (network, settings) in [
            ("xhttp", serde_json::json!({"path": "/x"})),
            ("grpc", serde_json::json!({"serviceName": "x"})),
        ] {
            let mut stream = serde_json::json!({
                "network": network, "security": "reality",
                "realitySettings": {
                    "privateKey": "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA",
                    "shortIds": ["01"], "serverNames": ["example.test"],
                    "target": "127.0.0.1:1",
                },
            });
            stream[format!("{network}Settings")] = settings;
            let profile = serde_json::json!({
                "inbounds": [{
                    "tag": "in", "listen": "127.0.0.1", "port": 18443, "protocol": "vless",
                    "settings": {"decryption": "none", "clients": []},
                    "streamSettings": stream,
                }],
                "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            });
            let path = std::env::temp_dir().join(format!("xrust-alpn-{}.json", Uuid::new_v4()));
            std::fs::write(&path, serde_json::to_vec(&profile).unwrap()).unwrap();
            let config = load(path.to_str().unwrap()).await;
            std::fs::remove_file(path).unwrap();
            let config = config.unwrap();
            let Transport::Reality { tls, .. } = &config.inbounds[0].transport else {
                panic!("expected a REALITY inbound");
            };
            assert!(tls.alpn_protocols.is_empty(), "{network}");
        }
    }
}

#[cfg(test)]
mod reality_fallback_limit_tests {
    use super::*;

    #[test]
    fn reads_xray_limit_fallback_settings() {
        let settings: RealitySettings = serde_json::from_value(serde_json::json!({
            "target": "127.0.0.1:1", "privateKey": "k", "serverNames": [], "shortIds": [],
            "limitFallbackUpload": {"afterBytes": 1, "bytesPerSec": 2, "burstBytesPerSec": 3},
        }))
        .unwrap();
        let upload = settings.limit_fallback_upload;
        assert_eq!(
            (
                upload.after_bytes,
                upload.bytes_per_sec,
                upload.burst_bytes_per_sec
            ),
            (1, 2, 3)
        );
        assert_eq!(settings.limit_fallback_download.bytes_per_sec, 0);
    }
}

#[cfg(test)]
mod reality_mldsa65_tests {
    use super::*;

    #[test]
    fn checks_the_seed_as_xray_does() {
        let seed = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA";
        assert_eq!(mldsa65_seed("", seed).unwrap(), None);
        assert_eq!(
            mldsa65_seed(seed, "other").unwrap().unwrap()[..3],
            [1, 2, 3]
        );
        assert!(mldsa65_seed(seed, seed).is_err());
        assert!(mldsa65_seed("AQID", "other").is_err());
        assert!(mldsa65_seed("not base64!", "other").is_err());
    }
}

#[cfg(test)]
mod reality_require_mlkem_tests {
    use super::*;

    fn client_hello_with_extensions(extensions: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // legacy_version
        body.extend_from_slice(&[0x11; 32]); // random
        body.push(32); // session_id_len
        body.extend_from_slice(&[0x22; 32]); // session_id
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher_suites
        body.extend_from_slice(&[0x01, 0x00]); // compression
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(extensions);

        let mut handshake = vec![1];
        handshake.extend_from_slice(&[
            ((body.len() >> 16) & 0xff) as u8,
            ((body.len() >> 8) & 0xff) as u8,
            (body.len() & 0xff) as u8,
        ]);
        handshake.extend_from_slice(&body);
        handshake
    }

    fn ext(ext_type: u16, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + data.len());
        out.extend_from_slice(&ext_type.to_be_bytes());
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
        out
    }

    fn key_share_ext(entries: &[(u16, usize)]) -> Vec<u8> {
        let mut shares = Vec::new();
        for &(group, len) in entries {
            shares.extend_from_slice(&group.to_be_bytes());
            shares.extend_from_slice(&(len as u16).to_be_bytes());
            shares.resize(shares.len() + len, 0xab);
        }
        let mut data = Vec::with_capacity(2 + shares.len());
        data.extend_from_slice(&(shares.len() as u16).to_be_bytes());
        data.extend_from_slice(&shares);
        ext(0x0033, &data)
    }

    #[test]
    fn reality_settings_require_mlkem_defaults_false_and_parses_bool() {
        let omitted: RealitySettings = serde_json::from_value(serde_json::json!({
            "target": "127.0.0.1:1",
            "privateKey": "k",
            "serverNames": ["example.test"],
            "shortIds": ["01"],
        }))
        .unwrap();
        assert!(!omitted.require_mlkem);

        let enabled: RealitySettings = serde_json::from_value(serde_json::json!({
            "target": "127.0.0.1:1",
            "privateKey": "k",
            "serverNames": ["example.test"],
            "shortIds": ["01"],
            "requireMlkem": true,
        }))
        .unwrap();
        assert!(enabled.require_mlkem);

        let disabled: RealitySettings = serde_json::from_value(serde_json::json!({
            "target": "127.0.0.1:1",
            "privateKey": "k",
            "serverNames": ["example.test"],
            "shortIds": ["01"],
            "requireMlkem": false,
        }))
        .unwrap();
        assert!(!disabled.require_mlkem);
    }

    #[test]
    fn client_hello_mlkem_key_share_detection_is_strict() {
        // Valid X25519MLKEM768 key share (1216 bytes) alongside X25519.
        let hybrid =
            client_hello_with_extensions(&key_share_ext(&[(0x11ec, 1184 + 32), (0x001d, 32)]));
        assert!(client_hello_has_mlkem768_share(&hybrid));

        // Only X25519 key share -> false.
        let classic = client_hello_with_extensions(&key_share_ext(&[(0x001d, 32)]));
        assert!(!client_hello_has_mlkem768_share(&classic));

        // supported_groups (0x000a) lists 0x11ec, but key_share only sends X25519 -> false.
        let mut exts = ext(0x000a, &[0x00, 0x04, 0x11, 0xec, 0x00, 0x1d]);
        exts.extend_from_slice(&key_share_ext(&[(0x001d, 32)]));
        let groups_only = client_hello_with_extensions(&exts);
        assert!(!client_hello_has_mlkem768_share(&groups_only));

        // 0x11ec key share with wrong length -> false.
        let bad_len = client_hello_with_extensions(&key_share_ext(&[(0x11ec, 32)]));
        assert!(!client_hello_has_mlkem768_share(&bad_len));

        // Malformed / truncated / non-ClientHello inputs -> false, no panic.
        for bad in [
            &[][..],
            &[1, 0, 0, 0][..],
            &[2, 0, 0, 4, 0, 0, 0, 0][..],
            &hybrid[..20],
        ] {
            assert!(!client_hello_has_mlkem768_share(bad));
        }
    }
}

#[cfg(test)]
mod client_profile_tests {
    use serde_json::{Value, json};

    /// What a subscription client writes: every extra here is one Xray accepts.
    fn profile() -> Value {
        json!({
            "log": {"loglevel": "warning"}, "remarks": "x", "stats": {},
            "policy": {"levels": {"8": {"connIdle": 300}}},
            "inbounds": [{"tag": "socks", "port": 1080, "listen": "127.0.0.1",
                "protocol": "socks", "settings": {"udp": true},
                "sniffing": {"enabled": true, "destOverride": ["http", "tls"], "routeOnly": true}}],
            "outbounds": [
                {"tag": "proxy", "protocol": "vless", "mux": {"enabled": false, "concurrency": -1},
                 "settings": {"vnext": [{"address": "192.0.2.1", "port": 443, "users": [{
                     "id": "ff207bb7-09ae-41ee-9a93-1da42158174c", "encryption": "none",
                     "flow": "xtls-rprx-vision", "security": "auto", "level": 8, "email": "t@t"}]}]},
                 "streamSettings": {"network": "raw", "security": "reality",
                     "tcpSettings": {"header": {"type": "none"}},
                     "sockopt": {"mark": 0, "dialerProxy": ""},
                     "realitySettings": {"serverName": "example.com", "shortId": "0102",
                         "publicKey": "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI",
                         "fingerprint": "chrome", "allowInsecure": false, "alpn": ["h2"],
                         "mldsa65Verify": "", "spiderX": ""}}},
                {"tag": "direct", "protocol": "freedom"},
                {"tag": "block", "protocol": "blackhole",
                 "settings": {"response": {"type": "http"}}}
            ],
            "routing": {"domainStrategy": "AsIs", "domainMatcher": "hybrid", "rules": [
                {"type": "field", "network": "udp", "port": "443", "outboundTag": "block"}]}
        })
    }

    #[test]
    fn a_negative_sockopt_mark_is_rejected() {
        let error = serde_json::from_value::<super::SocketOptions>(json!({"mark": -1}))
            .expect_err("negative mark must be rejected");
        assert!(error.to_string().contains("mark"), "{error}");
        assert!(serde_json::from_value::<super::SocketOptions>(json!({"mark": 0})).is_ok());
    }

    fn flat(mut profile: Value) -> Value {
        profile["outbounds"][0]["settings"] = json!({"address": "192.0.2.1", "port": 443,
            "id": "ff207bb7-09ae-41ee-9a93-1da42158174c", "encryption": "none",
            "flow": "xtls-rprx-vision"});
        profile
    }

    #[tokio::test]
    async fn subscription_configs_load() {
        for value in [profile(), flat(profile())] {
            let config = super::from_profile(value).await.unwrap();
            assert_eq!(config.local.len(), 1);
        }
    }

    // As in Xray: an application on this host may reach the local network through
    // `freedom`; a user of a server inbound may not.
    #[tokio::test]
    async fn untagged_inbounds_get_private_keys_and_keep_empty_display_tags() {
        let value = json!({
            "inbounds": [
                {"protocol": "vless", "port": 10001,
                 "settings": {"decryption": "none", "clients": []}},
                {"protocol": "vless", "port": 10002,
                 "settings": {"decryption": "none", "clients": []}},
                {"protocol": "shadowsocks", "port": 10003,
                 "settings": {"method": "aes-256-gcm", "password": "pw"}},
                {"protocol": "socks", "port": 10004, "settings": {"auth": "noauth"}},
                {"protocol": "dokodemo-door", "port": 10005,
                 "settings": {"address": "127.0.0.1", "port": 9, "network": "tcp"}},
            ],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
        });
        let config = super::from_profile(value).await.unwrap();
        assert_eq!(config.inbounds.len(), 2);
        assert_eq!(config.shadowsocks.len(), 1);
        assert_eq!(config.local.len(), 1);
        assert_eq!(config.dokodemo.len(), 1);
        let tags: Vec<&str> = config
            .inbounds
            .iter()
            .map(|inbound| inbound.tag.as_str())
            .chain(
                config
                    .shadowsocks
                    .iter()
                    .map(|inbound| inbound.tag.as_str()),
            )
            .chain(config.local.iter().map(|inbound| inbound.tag.as_str()))
            .chain(config.dokodemo.iter().map(|inbound| inbound.tag.as_str()))
            .collect();
        assert_eq!(
            tags.iter()
                .filter(|tag| crate::state::display_tag(tag).is_empty())
                .count(),
            tags.len()
        );
        let mut unique = tags.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), tags.len());
    }

    #[tokio::test]
    async fn duplicate_explicit_inbound_tags_are_still_rejected() {
        let value = json!({
            "inbounds": [
                {"tag": "same", "protocol": "vless", "port": 10011,
                 "settings": {"decryption": "none", "clients": []}},
                {"tag": "same", "protocol": "socks", "port": 10012},
            ],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
        });
        let error = super::from_profile(value).await.err().unwrap();
        assert!(format!("{error:#}").contains("duplicate inbound tag"));
    }

    #[tokio::test]
    async fn private_destinations_are_open_to_local_inbounds_only() {
        let value = json!({
            "inbounds": [{"tag": "socks", "port": 1080, "protocol": "socks"}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        });
        let config = super::from_profile(value).await.unwrap();
        let crate::backend::Backend::Native(router) = config.backend.as_ref() else {
            panic!("native routing expected");
        };
        let target = crate::routing::Target::socket("192.168.1.1:80".parse().unwrap());
        for (inbound, allowed) in [("socks", true), ("vless-in", false)] {
            let flow = crate::backend::Flow {
                inbound,
                email: "",
                id: uuid::Uuid::nil(),
                route: 0,
                peer: "127.0.0.1:1".parse().unwrap(),
                listener: "127.0.0.1:2".parse().unwrap(),
            };
            let route = router
                .route(
                    &target,
                    "tcp",
                    flow,
                    &Default::default(),
                    &Default::default(),
                )
                .await;
            assert_eq!(route.is_ok(), allowed, "{inbound}");
        }
    }

    #[tokio::test]
    async fn features_that_would_be_silently_dropped_are_refused() {
        let reality = "/outbounds/0/streamSettings/realitySettings";
        for (path, value) in [
            (
                "/outbounds/0/streamSettings/sockopt/dialerProxy".to_owned(),
                json!("other"),
            ),
            (
                "/outbounds/0/streamSettings/tcpSettings/header/type".to_owned(),
                json!("http"),
            ),
            (format!("{reality}/mldsa65Verify"), json!("AAAA")),
            (format!("{reality}/fingerprint"), json!("netscape")),
        ] {
            let mut broken = profile();
            *broken.pointer_mut(&path).unwrap() = value;
            assert!(super::from_profile(broken).await.is_err(), "{path}");
        }
    }

    #[test]
    fn reality_client_version_matches_xray_parsing() {
        assert_eq!(super::version("", [0; 3]).unwrap(), [0, 0, 0]);
        assert_eq!(super::version("", [255; 3]).unwrap(), [255, 255, 255]);
        assert_eq!(super::version("0", [255; 3]).unwrap(), [0, 0, 0]);
        assert_eq!(super::version("26", [0; 3]).unwrap(), [26, 0, 0]);
        assert_eq!(super::version("1.8", [0; 3]).unwrap(), [1, 8, 0]);
        assert_eq!(super::version("26.3.27", [0; 3]).unwrap(), [26, 3, 27]);
        assert_eq!(
            super::version("255.255.255", [0; 3]).unwrap(),
            [255, 255, 255]
        );
        for bad in [
            "1.2.3.4", "256", "1.256.0", "1.", ".1", "1..2", "v1.8.0", "-1",
        ] {
            assert!(super::version(bad, [0; 3]).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn top_level_version_bounds_are_enforced() {
        let base = |version_obj: serde_json::Value| {
            json!({
                "version": version_obj,
                "inbounds": [{"tag": "socks", "port": 1080, "protocol": "socks"}],
                "outbounds": [{"tag": "direct", "protocol": "freedom"}]
            })
        };
        assert!(
            super::from_profile(base(json!({"min": "1.8", "max": "99"})))
                .await
                .is_ok()
        );
        assert!(
            super::from_profile(base(json!({
                "min": env!("CARGO_PKG_VERSION"),
                "max": env!("CARGO_PKG_VERSION")
            })))
            .await
            .is_ok()
        );
        assert!(
            super::from_profile(base(json!({"min": "99.0.0"})))
                .await
                .is_err()
        );
        assert!(
            super::from_profile(base(json!({"max": "1.0.0"})))
                .await
                .is_err()
        );
        assert!(
            super::from_profile(base(json!({"min": "bad"})))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn outbound_tls_min_max_version_and_ws_default_settings() {
        let value = json!({
            "inbounds": [{
                "tag": "ws-in",
                "port": 10086,
                "protocol": "vless",
                "settings": {"decryption": "none", "clients": []},
                "streamSettings": {"network": "ws", "security": "none"}
            }],
            "outbounds": [{
                "tag": "tls-out",
                "protocol": "vless",
                "settings": {"vnext": [{"address": "example.com", "port": 443, "users": [{
                    "id": "ff207bb7-09ae-41ee-9a93-1da42158174c", "encryption": "none"
                }]}]},
                "streamSettings": {
                    "network": "raw",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "example.com",
                        "minVersion": "1.3",
                        "maxVersion": "1.3",
                        "pinnedPeerCertSha256": "0000000000000000000000000000000000000000000000000000000000000000"
                    }
                }
            }]
        });
        assert!(super::from_profile(value).await.is_ok());
    }

    #[tokio::test]
    async fn proxy_protocol_supported_on_tls_ws_and_httpupgrade_inbounds() {
        let cert = rcgen::generate_simple_self_signed(vec!["example.test".into()]).unwrap();
        let dir = std::env::temp_dir().join(format!("xrust-pp-tls-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, cert.cert.pem()).unwrap();
        std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();

        for (network, settings_key) in
            [("ws", "wsSettings"), ("httpupgrade", "httpupgradeSettings")]
        {
            // Loopback listener with acceptProxyProtocol on transport settings succeeds.
            let ok_cfg = json!({
                "inbounds": [{
                    "tag": format!("{network}-tls-pp"),
                    "listen": "127.0.0.1",
                    "port": 18444,
                    "protocol": "vless",
                    "settings": {"decryption": "none", "clients": []},
                    "streamSettings": {
                        "network": network,
                        "security": "tls",
                        "tlsSettings": {"certificates": [{
                            "certificateFile": cert_path.to_str().unwrap(),
                            "keyFile": key_path.to_str().unwrap()
                        }]},
                        settings_key: {"path": "/ws", "acceptProxyProtocol": true}
                    }
                }],
                "outbounds": [{"tag": "direct", "protocol": "freedom"}]
            });
            let loaded = super::from_profile(ok_cfg).await.unwrap();
            assert!(loaded.inbounds[0].socket_options.accept_proxy_protocol);

            // Non-loopback listener without trustedProxyProtocolSources is rejected.
            let bad_cfg = json!({
                "inbounds": [{
                    "tag": format!("{network}-tls-pp-bad"),
                    "listen": "0.0.0.0",
                    "port": 18445,
                    "protocol": "vless",
                    "settings": {"decryption": "none", "clients": []},
                    "streamSettings": {
                        "network": network,
                        "security": "tls",
                        "tlsSettings": {"certificates": [{
                            "certificateFile": cert_path.to_str().unwrap(),
                            "keyFile": key_path.to_str().unwrap()
                        }]},
                        settings_key: {"path": "/ws", "acceptProxyProtocol": true}
                    }
                }],
                "outbounds": [{"tag": "direct", "protocol": "freedom"}]
            });
            assert!(super::from_profile(bad_cfg).await.is_err());

            // Non-loopback listener WITH trustedProxyProtocolSources succeeds.
            let trusted_cfg = json!({
                "inbounds": [{
                    "tag": format!("{network}-tls-pp-trusted"),
                    "listen": "0.0.0.0",
                    "port": 18446,
                    "protocol": "vless",
                    "settings": {"decryption": "none", "clients": []},
                    "streamSettings": {
                        "network": network,
                        "security": "tls",
                        "tlsSettings": {"certificates": [{
                            "certificateFile": cert_path.to_str().unwrap(),
                            "keyFile": key_path.to_str().unwrap()
                        }]},
                        settings_key: {"path": "/ws", "acceptProxyProtocol": true},
                        "sockopt": {"trustedProxyProtocolSources": ["10.0.0.0/8"]}
                    }
                }],
                "outbounds": [{"tag": "direct", "protocol": "freedom"}]
            });
            let loaded_trusted = super::from_profile(trusted_cfg).await.unwrap();
            assert!(
                loaded_trusted.inbounds[0]
                    .socket_options
                    .accept_proxy_protocol
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod api_inbound_tests {
    use serde_json::json;

    /// Old-style Xray API: any dokodemo inbound routed to `api.tag` serves the
    /// API, whatever the inbound itself is called.
    #[tokio::test]
    async fn dokodemo_routed_to_api_tag_serves_the_api() {
        let config = super::load_json(
            r#"{"api":{"tag":"API","services":["RoutingService"]},
            "inbounds":[
              {"tag":"socks","listen":"127.0.0.1","port":1080,"protocol":"socks"},
              {"tag":"API_IN","listen":"127.0.0.1","port":10090,"protocol":"dokodemo-door",
               "settings":{"address":"127.0.0.1"}}],
            "outbounds":[{"tag":"DIRECT","protocol":"freedom"}],
            "routing":{"rules":[{"type":"field","inboundTag":["API_IN"],"outboundTag":"API"}]}}"#,
        )
        .await
        .unwrap();
        assert_eq!(config.api_tcp, Some("127.0.0.1:10090".parse().unwrap()));
        assert!(config.dokodemo.is_empty());
    }

    #[tokio::test]
    async fn non_loopback_api_tcp_requires_an_explicit_opt_in() {
        let refused = json!({
            "api": {"listen": "0.0.0.0:10085"},
            "outbounds": [{"tag": "DIRECT", "protocol": "freedom"}],
        });
        let error = super::load_json(&refused.to_string()).await.err().unwrap();
        assert!(format!("{error:#}").contains("not loopback"), "{error:#}");

        let allowed = json!({
            "api": {"listen": "0.0.0.0:10085", "allowRemote": true},
            "outbounds": [{"tag": "DIRECT", "protocol": "freedom"}],
        });
        let config = super::load_json(&allowed.to_string()).await.unwrap();
        assert_eq!(config.api_tcp, Some("0.0.0.0:10085".parse().unwrap()));
    }

    #[tokio::test]
    async fn non_empty_env_is_refused_after_startup() {
        let refused = json!({
            "env": {"XRUST_TEST_VALUE": "1"},
            "outbounds": [{"tag": "DIRECT", "protocol": "freedom"}],
        });
        let error = super::load_json(&refused.to_string()).await.err().unwrap();
        assert!(format!("{error:#}").contains("env"), "{error:#}");

        let empty = json!({
            "env": {},
            "outbounds": [{"tag": "DIRECT", "protocol": "freedom"}],
        });
        super::load_json(&empty.to_string()).await.unwrap();
    }
}

#[cfg(test)]
mod read_and_merge_tests {
    use super::*;

    #[tokio::test]
    async fn merge_honours_tail_file_name_and_jsonc() {
        let dir = std::env::temp_dir().join(format!("xrust-merge-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let base = dir.join("00_base.json");
        let head = dir.join("10_extra.json");
        let tail = dir.join("99_tail.json");
        std::fs::write(&base, r#"{"outbounds": [{"tag": "a"}]}"#).unwrap();
        std::fs::write(
            &head,
            "// comment\n{\"outbounds\": [{\"tag\": \"h\"},], # x\n}",
        )
        .unwrap();
        std::fs::write(&tail, "/* c */ {\"outbounds\": [{\"tag\": \"z\"}]}").unwrap();
        let args: Vec<String> = [&base, &head, &tail]
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        let merged = read_and_merge(&args).await.unwrap();
        let tags: Vec<&str> = merged["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o["tag"].as_str().unwrap())
            .collect();
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(tags, ["h", "a", "z"]);
    }
}

#[cfg(test)]
mod port_spec_tests {
    use super::PortSpec;
    use serde_json::json;

    fn spec(value: serde_json::Value) -> PortSpec {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn port_spec_accepts_numbers_ranges_lists_and_mixed_values() {
        assert_eq!(spec(json!(8080)).ports(), [8080]);
        assert_eq!(spec(json!("8080")).ports(), [8080]);
        assert_eq!(
            spec(json!("1000-1002,1002,2000")).ports(),
            [1000, 1001, 1002, 2000]
        );
        assert_eq!(
            spec(json!(["443", "8443,9443", 10443])).ports(),
            [443, 8443, 9443, 10443]
        );
        assert_eq!(spec(json!(" 10 , 20-21 ")).ports(), [10, 20, 21]);
        // The cap bounds the normalised set, not duplicate pushes.
        assert_eq!(spec(json!("1-1024,1")).ports().len(), 1024);
        assert_eq!(spec(json!("1-700,700-1024")).ports().len(), 1024);
        assert!(serde_json::from_value::<PortSpec>(json!("1-1024,1025")).is_err());
    }

    #[test]
    fn port_spec_rejects_zero_reversed_empty_and_excessive_lists() {
        for value in [
            json!(0),
            json!("0"),
            json!("5-3"),
            json!(""),
            json!(","),
            json!([]),
            json!("65536"),
            json!("1-1025"),
        ] {
            assert!(
                serde_json::from_value::<PortSpec>(value.clone()).is_err(),
                "{value}"
            );
        }
        assert_eq!(spec(json!("1-1024")).ports().len(), 1024);
    }
}

#[cfg(test)]
mod inbound_view_tests {
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use serde_json::json;

    #[test]
    fn every_inbound_kind_gets_the_profile_json_as_its_view() {
        let (wireguard_key, _) = crate::wireguard::noise::generate_keypair().unwrap();
        let key = rcgen::generate_simple_self_signed(vec!["hy2.test".into()]).unwrap();
        let pem = |text: String| text.lines().map(str::to_owned).collect::<Vec<_>>();
        let hysteria = json!({
            "tag": "hy2", "port": 18443, "protocol": "hysteria",
            "settings": {"version": 2, "clients": [{"auth": "pw", "email": "a@b"}]},
            "streamSettings": {"network": "hysteria", "security": "tls",
                "tlsSettings": {"certificates": [{
                    "certificate": pem(key.cert.pem()),
                    "key": pem(key.signing_key.serialize_pem()),
                    "usage": "encipherment"}]},
                "hysteriaSettings": {"version": 2}},
        });
        let profile = json!({"inbounds": [
            {"tag": "vless", "port": 18441, "protocol": "vless",
                "settings": {"decryption": "none", "clients": []}},
            {"tag": "ss", "port": 18442, "protocol": "shadowsocks",
                "settings": {"method": "chacha20-poly1305", "password": "pw", "network": "tcp"}},
            {"tag": "socks", "port": 18444, "protocol": "socks",
                "settings": {"auth": "noauth", "udp": false}},
            {"tag": "dk", "port": 18445, "protocol": "dokodemo-door",
                "settings": {"address": "127.0.0.1", "port": 80, "network": "tcp"}},
            {"tag": "wg", "port": 18446, "protocol": "wireguard",
                "settings": {"secretKey": STANDARD.encode(wireguard_key),
                    "address": ["10.99.0.1/32"], "peers": []}},
            {"tag": "tun0", "protocol": "tun",
                "settings": {"name": "xrust0", "address": ["10.98.0.1/24"]}},
            {"port": 18447, "protocol": "vless",
                "settings": {"decryption": "none", "clients": []}},
            hysteria,
        ]});
        let parts = parse_reload_parts(profile).unwrap();
        let expected = ["vless", "ss", "socks", "dk", "wg", "tun0", "hy2"];
        assert_eq!(parts.inbound_views.len(), expected.len() + 1);
        let (internal, untagged) = parts
            .inbound_views
            .iter()
            .find(|(tag, _)| tag.starts_with('\0'))
            .expect("an untagged handler is kept under an internal key");
        assert!(internal.starts_with(crate::state::INTERNAL_TAG_PREFIX));
        let untagged: serde_json::Value = serde_json::from_slice(&untagged.proxy_value).unwrap();
        assert_eq!(untagged["tag"], "");
        for tag in expected {
            let view = parts
                .inbound_views
                .get(tag)
                .unwrap_or_else(|| panic!("missing {tag}"));
            assert_eq!(view.proxy_type, "json", "{tag}");
            let value: serde_json::Value = serde_json::from_slice(&view.proxy_value).unwrap();
            assert_eq!(value["tag"], tag);
        }
        let dokodemo: serde_json::Value =
            serde_json::from_slice(&parts.inbound_views["dk"].proxy_value).unwrap();
        assert_eq!(dokodemo["protocol"], "dokodemo-door");
    }

    #[test]
    fn a_reload_with_non_empty_env_is_refused() {
        let error = parse_reload_parts(json!({"env": {"X": "1"}}))
            .err()
            .expect("a reload must not apply env");
        assert!(format!("{error:#}").contains("env"), "{error:#}");
        assert!(parse_reload_parts(json!({"env": {}})).is_ok());
    }

    #[test]
    fn an_inbound_tag_cannot_use_the_private_prefix() {
        let profile = json!({"inbounds": [{
            "tag": "\0xrust-untagged-0", "port": 18448, "protocol": "vless",
            "settings": {"decryption": "none", "clients": []},
        }]});
        let error = parse_reload_parts(profile)
            .err()
            .expect("a reserved tag must be rejected");
        assert!(
            format!("{error:#}").contains("reserved prefix"),
            "{error:#}"
        );
    }

    #[tokio::test]
    async fn the_startup_loader_publishes_the_same_views() {
        let profile = json!({"inbounds": [
            {"tag": "v", "port": 18451, "protocol": "vless",
                "settings": {"decryption": "none", "clients": []}},
            {"tag": "dk", "port": 18452, "protocol": "dokodemo-door",
                "settings": {"address": "127.0.0.1", "port": 80, "network": "tcp"}},
        ]});
        let config = load_json(&profile.to_string()).await.unwrap();
        let views = config.state.configured_inbounds.read().unwrap();
        assert_eq!(views.len(), 2);
        for tag in ["v", "dk"] {
            let view = views.get(tag).unwrap_or_else(|| panic!("missing {tag}"));
            assert_eq!(view.proxy_type, "json", "{tag}");
            let value: serde_json::Value = serde_json::from_slice(&view.proxy_value).unwrap();
            assert_eq!(value["tag"], tag);
        }
    }
}

#[cfg(test)]
mod policy_timeout_tests {
    use super::*;

    fn level0(policy: serde_json::Value) -> Result<crate::state::LevelPolicy> {
        let parsed: PolicyConfig = serde_json::from_value(policy)?;
        Ok(compile_policy(Some(&parsed))?.default_level)
    }

    #[test]
    fn timeouts_are_uint32_seconds_as_in_xray() {
        let max = level0(serde_json::json!({"levels": {"0": {"handshake": u32::MAX}}})).unwrap();
        assert_eq!(max.handshake_secs, u64::from(u32::MAX));
        for field in ["handshake", "connIdle", "uplinkOnly", "downlinkOnly"] {
            let over = serde_json::json!({"levels": {"0": {field: 5_000_000_000u64}}});
            assert!(
                level0(over).is_err(),
                "{field} above uint32 must be refused"
            );
        }
    }
}

#[cfg(test)]
mod finalmask_proxy_tests {
    fn profile(trusted: Option<serde_json::Value>, legacy: bool) -> serde_json::Value {
        let mut stream = serde_json::json!({
            "network": "raw",
            "security": "none",
            "finalmask": {"tcp": [{"type": "proxy-protocol"}]}
        });
        if legacy {
            stream["tcpSettings"] = serde_json::json!({"acceptProxyProtocol": true});
        }
        if let Some(trusted) = trusted {
            stream["sockopt"] = serde_json::json!({"trustedProxyProtocolSources": trusted});
        }
        serde_json::json!({
            "inbounds": [{
                "tag": "v", "listen": "0.0.0.0", "port": 18447,
                "protocol": "vless",
                "settings": {"decryption": "none", "clients": []},
                "streamSettings": stream
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}]
        })
    }

    #[tokio::test]
    async fn finalmask_proxy_requires_trusted_sources_and_rejects_legacy() {
        let missing = super::from_profile(profile(None, false)).await;
        assert!(
            missing.is_err(),
            "untrusted finalmask proxy must be rejected"
        );

        let trusted = super::from_profile(profile(Some(serde_json::json!(["10.0.0.0/8"])), false))
            .await
            .unwrap();
        assert!(
            trusted.inbounds[0]
                .fragment
                .as_deref()
                .is_some_and(crate::finalmask::Fragment::has_proxy_protocol)
        );

        let both = super::from_profile(profile(Some(serde_json::json!(["10.0.0.0/8"])), true))
            .await
            .err()
            .expect("legacy + finalmask PROXY must be rejected");
        assert!(
            format!("{both:#}").contains("cannot be combined"),
            "{both:#}"
        );
    }
}

#[cfg(test)]
mod sockopt_null_tests {
    use super::*;

    #[test]
    fn null_happy_eyeballs_means_the_defaults() {
        let parsed: SocketOptions =
            serde_json::from_value(serde_json::json!({"happyEyeballs": null})).unwrap();
        assert_eq!(parsed.happy_eyeballs, HappyEyeballsConfig::default());
        let partial: SocketOptions =
            serde_json::from_value(serde_json::json!({"happyEyeballs": {"tryDelayMs": 250}}))
                .unwrap();
        assert_eq!(partial.happy_eyeballs.interleave, 1);
        assert_eq!(partial.happy_eyeballs.max_concurrent_try, 4);
        assert_eq!(partial.happy_eyeballs.try_delay_ms, 250);
    }

    #[test]
    fn inbound_tls_session_tickets_and_cipher_order() {
        let cert = rcgen::generate_simple_self_signed(vec!["example.test".to_owned()]).unwrap();
        let source = CertificateSource {
            certificates: vec![InboundTlsCertificate {
                certificate: Some(cert.cert.pem().lines().map(str::to_owned).collect()),
                certificate_file: None,
                key: Some(
                    cert.signing_key
                        .serialize_pem()
                        .lines()
                        .map(str::to_owned)
                        .collect(),
                ),
                key_file: None,
                ocsp_stapling: 0,
                one_time_loading: true,
                _usage: String::new(),
                _build_chain: false,
            }],
            provider: tls_provider("", "").unwrap(),
        };
        let alpn = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

        let enabled = build_inbound_tls_config(&source, &alpn, false, true, false).unwrap();
        assert_eq!(enabled.send_tls13_tickets.default, 2);
        assert_eq!(enabled.send_tls13_tickets.max, 2);
        assert!(!enabled.enable_secret_extraction);

        let disabled = build_inbound_tls_config(&source, &alpn, true, false, true).unwrap();
        assert_eq!(disabled.send_tls13_tickets.default, 0);
        assert_eq!(disabled.send_tls13_tickets.max, 0);
        assert!(disabled.enable_secret_extraction);
    }

    #[test]
    fn reality_replay_cache_rejects_duplicate_client_hello() {
        let cache = ReplayCache::new(Duration::from_secs(60));
        let token_a = [0x11_u8; 32];
        let token_b = [0x22_u8; 32];

        assert!(cache.check_and_insert(token_a));
        // Duplicate ClientHello token MUST be rejected as a replay.
        assert!(!cache.check_and_insert(token_a));
        // Distinct ClientHello token MUST be accepted.
        assert!(cache.check_and_insert(token_b));
    }

    #[test]
    fn api_config_defaults_to_xray_grpc() {
        let cfg: ApiConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(cfg.api_type, crate::api_clash::ApiMode::XrayGrpc);
        assert!(cfg.api_type.enable_xray_grpc());
        assert!(!cfg.api_type.enable_clash_rest());
        assert!(cfg.clash.is_none());
    }

    #[test]
    fn api_config_switches_to_clash_and_both() {
        let clash: ApiConfig = serde_json::from_str(
            r#"{
                "type": "clash",
                "clash": {
                    "listen": "127.0.0.1:9090",
                    "secret": "top-secret"
                }
            }"#,
        )
        .unwrap();
        assert_eq!(clash.api_type, crate::api_clash::ApiMode::ClashRest);
        assert!(!clash.api_type.enable_xray_grpc());
        assert!(clash.api_type.enable_clash_rest());
        assert_eq!(clash.clash.as_ref().unwrap().listen, "127.0.0.1:9090");
        assert_eq!(clash.clash.as_ref().unwrap().secret, "top-secret");

        let both: ApiConfig = serde_json::from_str(r#"{"type": "both"}"#).unwrap();
        assert_eq!(both.api_type, crate::api_clash::ApiMode::Both);
        assert!(both.api_type.enable_xray_grpc());
        assert!(both.api_type.enable_clash_rest());
    }

    #[test]
    fn profile_deserializes_auto_redirect_and_io_uring() {
        let profile: Profile = serde_json::from_str(
            r#"{
                "autoRedirect": {
                    "enabled": true,
                    "mode": "tproxy",
                    "tproxyPort": 12345
                },
                "ioUring": {
                    "enabled": true,
                    "ring_entries": 128,
                    "sqpoll": false
                }
            }"#,
        )
        .unwrap();
        let ar = profile
            .auto_redirect
            .expect("autoRedirect should deserialize");
        assert!(ar.enabled);
        assert_eq!(ar.mode, crate::tproxy::RedirectMode::Tproxy);
        assert_eq!(ar.tproxy_port, 12345);
        assert!(profile.io_uring.enabled);
        assert_eq!(profile.io_uring.ring_entries, 128);
        assert!(!profile.io_uring.sqpoll);
    }

    #[test]
    fn custom_sockopt_parses_and_applies_to_socket() {
        let opts: SocketOptions = serde_json::from_value(serde_json::json!({
            "customSockopt": [
                {
                    "system": "",
                    "level": "SOL_SOCKET",
                    "opt": "SO_REUSEADDR",
                    "value": "1",
                    "type": "int"
                },
                {
                    "system": "nonexistent-os",
                    "level": "999999",
                    "opt": "999999",
                    "value": "bad",
                    "type": "int"
                }
            ]
        }))
        .unwrap();
        assert_eq!(opts.custom_sockopt.len(), 2);
        let socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .unwrap();
        opts.apply_to_socket(&socket).unwrap();
        assert!(socket.reuse_address().unwrap());
    }

    #[test]
    fn simultaneous_observatory_and_burst_observatory_compiles() {
        let value = serde_json::json!({
            "inbounds": [],
            "outbounds": [
                { "tag": "direct", "protocol": "freedom" },
                { "tag": "proxy-a", "protocol": "freedom" }
            ],
            "observatory": {
                "subjectSelector": ["proxy-"],
                "probeUrl": "https://www.google.com/generate_204",
                "probeInterval": "30s"
            },
            "burstObservatory": {
                "subjectSelector": ["direct"],
                "pingConfig": {
                    "destination": "https://www.google.com/generate_204",
                    "interval": "30s"
                }
            }
        });
        let reloaded = parse_reload_parts(value).unwrap();
        assert!(reloaded.observatory.is_some());
        assert!(reloaded.burst_observatory.is_some());
    }

    #[test]
    fn anytls_and_naive_reject_unsupported_stream_security() {
        let anytls_tls = serde_json::json!({
            "listen": "127.0.0.1",
            "port": 8443,
            "protocol": "anytls",
            "settings": { "users": [{ "name": "alice", "password": "secret" }] },
            "streamSettings": { "security": "tls" }
        });
        let err = parse_anytls_inbound(anytls_tls).unwrap_err();
        assert!(
            err.to_string().contains("streamSettings.security"),
            "unexpected error: {err:#}"
        );

        let naive_tls = serde_json::json!({
            "listen": "127.0.0.1",
            "port": 8444,
            "protocol": "naive",
            "settings": { "users": [{ "username": "alice", "password": "secret" }] },
            "streamSettings": { "security": "tls" }
        });
        let err = parse_naive_inbound(naive_tls).unwrap_err();
        assert!(
            err.to_string().contains("streamSettings.security"),
            "unexpected error: {err:#}"
        );

        // security: "none" is explicitly allowed.
        let anytls_none = serde_json::json!({
            "listen": "127.0.0.1",
            "port": 8443,
            "protocol": "anytls",
            "settings": { "users": [{ "name": "alice", "password": "secret" }] },
            "streamSettings": { "security": "none" }
        });
        assert!(parse_anytls_inbound(anytls_none).is_ok());
    }

    #[test]
    fn naive_inbound_rejects_empty_users_unless_allow_anonymous() {
        let empty_users = serde_json::json!({
            "listen": "127.0.0.1",
            "port": 8444,
            "protocol": "naive",
            "settings": { "users": [] }
        });
        let err = parse_naive_inbound(empty_users).unwrap_err();
        assert!(
            err.to_string().contains("settings.users"),
            "unexpected error: {err:#}"
        );

        let allow_anon = serde_json::json!({
            "listen": "127.0.0.1",
            "port": 8444,
            "protocol": "naive",
            "settings": { "users": [], "allowAnonymous": true }
        });
        assert!(parse_naive_inbound(allow_anon).is_ok());
    }

    #[test]
    fn vless_inbound_rejects_vision_with_decryption() {
        let x25519 = crate::cli::generate_x25519(None, false).unwrap();
        let decryption = format!(
            "mlkem768x25519plus.native.600s.100-35-50.{}",
            x25519.private_key
        );

        let client_vision = serde_json::json!({
            "inbounds": [{
                "tag": "vless-enc-vision",
                "listen": "127.0.0.1",
                "port": 14443,
                "protocol": "vless",
                "settings": {
                    "decryption": decryption,
                    "clients": [{
                        "id": "11111111-1111-1111-1111-111111111111",
                        "flow": "xtls-rprx-vision",
                        "email": "alice@example.com"
                    }]
                },
                "streamSettings": { "network": "raw", "security": "none" }
            }],
            "outbounds": [{ "tag": "direct", "protocol": "freedom" }]
        });
        let err = parse_reload_parts(client_vision)
            .err()
            .expect("client Vision + decryption should fail");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("Vision flow") && msg.contains("decryption"),
            "unexpected error: {msg}"
        );

        let default_vision = serde_json::json!({
            "inbounds": [{
                "tag": "vless-enc-default-vision",
                "listen": "127.0.0.1",
                "port": 14444,
                "protocol": "vless",
                "settings": {
                    "decryption": decryption,
                    "flow": "xtls-rprx-vision",
                    "clients": []
                },
                "streamSettings": { "network": "raw", "security": "none" }
            }],
            "outbounds": [{ "tag": "direct", "protocol": "freedom" }]
        });
        let err = parse_reload_parts(default_vision)
            .err()
            .expect("default Vision + decryption should fail");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("Vision flow") && msg.contains("decryption"),
            "unexpected error: {msg}"
        );
    }

    #[tokio::test]
    async fn outbound_tls_rejects_disable_system_root() {
        let cfg = serde_json::json!({
            "inbounds": [{
                "tag": "local",
                "listen": "127.0.0.1",
                "port": 1080,
                "protocol": "socks",
                "settings": {}
            }],
            "outbounds": [{
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": "example.com",
                        "port": 443,
                        "users": [{"id": "11111111-1111-1111-1111-111111111111", "encryption": "none"}]
                    }]
                },
                "streamSettings": {
                    "network": "raw",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "example.com",
                        "disableSystemRoot": true
                    }
                }
            }]
        })
        .to_string();
        let err = match load_json(&cfg).await {
            Ok(_) => panic!("disableSystemRoot: true should be rejected"),
            Err(err) => err,
        };
        let msg = format!("{err:#}");
        assert!(msg.contains("disableSystemRoot"), "unexpected error: {msg}");
    }

    #[tokio::test]
    async fn outbound_tls_and_sockopt_unsupported_fields_are_accepted_with_warnings() {
        let cfg = serde_json::json!({
            "inbounds": [{
                "tag": "local",
                "listen": "127.0.0.1",
                "port": 1080,
                "protocol": "socks",
                "settings": {}
            }],
            "outbounds": [{
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": "example.com",
                        "port": 443,
                        "users": [{"id": "11111111-1111-1111-1111-111111111111", "encryption": "none"}]
                    }]
                },
                "streamSettings": {
                    "network": "raw",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "example.com",
                        "verifyPeerCertByName": "example.com",
                        "certificates": [{"usage": "verify"}],
                        "cipherSuites": "TLS_AES_128_GCM_SHA256",
                        "masterKeyLog": "/tmp/keylog"
                    },
                    "sockopt": {
                        "tcpFastOpen": true,
                        "tcpWindowClamp": 65535
                    }
                }
            }]
        })
        .to_string();
        assert!(load_json(&cfg).await.is_ok());
    }
}
