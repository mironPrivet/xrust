use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsOption};
use hickory_proto::rr::{Name, RData, RecordType};
use ipnet::IpNet;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use rustls::{ClientConfig, RootCertStore};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::lookup_host;
use tokio::time::timeout;

use crate::geodata::Geodata;
use crate::routing::Domains;
use crate::tls_stream::TlsStream;

const CACHE_LIMIT: usize = 4096;
const CACHE_SHARDS: usize = 16;

/// A bounded, sharded map from (lowercase) names to shared answers with expiry.
///
/// A hit takes one shard read lock, allocates nothing and clones an `Arc`.
/// A full shard first drops entries past `expires + grace` and then the entry
/// closest to expiry, so the bound holds whatever names clients ask for.
pub(crate) struct AnswerCache {
    shards: Box<[std::sync::RwLock<HashMap<Box<str>, Cached>>; CACHE_SHARDS]>,
    per_shard: usize,
    /// How long an expired answer is still worth keeping; `None` keeps it until
    /// evicted for room (serve-stale without a limit).
    grace: Option<Duration>,
    hasher: std::hash::RandomState,
}

#[derive(Clone)]
pub(crate) struct Cached {
    pub ips: Arc<[IpAddr]>,
    pub expires: Instant,
}

impl AnswerCache {
    pub(crate) fn new(limit: usize, grace: Option<Duration>) -> Self {
        Self {
            shards: Box::new(std::array::from_fn(|_| Default::default())),
            per_shard: limit.div_ceil(CACHE_SHARDS).max(1),
            grace,
            hasher: std::hash::RandomState::new(),
        }
    }

    fn shard(&self, name: &str) -> &std::sync::RwLock<HashMap<Box<str>, Cached>> {
        use std::hash::BuildHasher;
        &self.shards[self.hasher.hash_one(name) as usize % CACHE_SHARDS]
    }

    /// The answer stored for `name`, expired or not.
    pub(crate) fn get(&self, name: &str) -> Option<Cached> {
        self.shard(name)
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .cloned()
    }

    pub(crate) fn insert(&self, name: &str, ips: Arc<[IpAddr]>, ttl: Duration) {
        let now = Instant::now();
        let mut shard = self.shard(name).write().unwrap_or_else(|e| e.into_inner());
        if shard.len() >= self.per_shard && !shard.contains_key(name) {
            if let Some(grace) = self.grace {
                shard.retain(|_, answer| answer.expires + grace > now);
            }
            if shard.len() >= self.per_shard
                && let Some(soonest) = shard
                    .iter()
                    .min_by_key(|(_, answer)| answer.expires)
                    .map(|(name, _)| name.clone())
            {
                shard.remove(&soonest);
            }
        }
        let cached = Cached {
            ips,
            expires: now + ttl,
        };
        match shard.get_mut(name) {
            Some(slot) => *slot = cached,
            None => {
                shard.insert(name.into(), cached);
            }
        }
    }

    pub(crate) fn clear(&self) {
        for shard in self.shards.iter() {
            shard.write().unwrap_or_else(|e| e.into_inner()).clear();
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| shard.read().unwrap().len())
            .sum()
    }
}

/// `name` without a trailing dot, lowercased; borrowed when already so.
fn normalized_name(name: &str) -> std::borrow::Cow<'_, str> {
    let name = name.trim_end_matches('.');
    if name.bytes().any(|byte| byte.is_ascii_uppercase()) {
        std::borrow::Cow::Owned(name.to_ascii_lowercase())
    } else {
        std::borrow::Cow::Borrowed(name)
    }
}

/// Positive answers of the system resolver (`getaddrinfo`) are reused this long.
/// Xray asks the system on every dial; so does glibc unless the host runs a
/// caching daemon. Short enough to follow DNS-based failover and geo-steering
/// (CDN records are rarely below 20-30 s), long enough to fold the bursts in
/// which a client opens many connections to one site into one lookup.
pub(crate) const SYSTEM_POSITIVE_TTL: Duration = Duration::from_secs(10);
/// Failed system lookups are remembered briefly so a burst of connections to a
/// dead name does not tie up the blocking pool, without hiding a recovery.
pub(crate) const SYSTEM_NEGATIVE_TTL: Duration = Duration::from_secs(2);
/// Bound on distinct names (anti-DoS: clients choose the names).
const SYSTEM_CACHE_LIMIT: usize = 4096;

/// A short-lived cache in front of the system resolver; see [`SYSTEM_POSITIVE_TTL`].
pub(crate) struct SystemCache(AnswerCache);

impl Default for SystemCache {
    fn default() -> Self {
        Self(AnswerCache::new(SYSTEM_CACHE_LIMIT, Some(Duration::ZERO)))
    }
}

impl SystemCache {
    /// The addresses of `name` (an empty answer is a cached failure), or `None`
    /// when they must be asked for.
    pub(crate) fn get(&self, name: &str) -> Option<Arc<[IpAddr]>> {
        let name = name.to_ascii_lowercase_cow();
        self.0
            .get(&name)
            .filter(|answer| answer.expires > Instant::now())
            .map(|answer| answer.ips)
    }

    pub(crate) fn insert(&self, name: &str, ips: Option<&[IpAddr]>) {
        let name = name.to_ascii_lowercase_cow();
        match ips {
            Some(ips) if !ips.is_empty() => {
                let mut kept: Vec<IpAddr> = Vec::with_capacity(ips.len().min(MAX_ANSWER_IPS));
                for ip in ips {
                    if kept.len() < MAX_ANSWER_IPS && !kept.contains(ip) {
                        kept.push(*ip);
                    }
                }
                self.0.insert(&name, kept.into(), SYSTEM_POSITIVE_TTL);
            }
            _ => self.0.insert(&name, Arc::from([]), SYSTEM_NEGATIVE_TTL),
        }
    }

    pub(crate) fn clear(&self) {
        self.0.clear();
    }
}

trait LowercaseCow {
    fn to_ascii_lowercase_cow(&self) -> std::borrow::Cow<'_, str>;
}

impl LowercaseCow for str {
    /// Lowercased, borrowed when already so. The trailing dot is kept: for the
    /// system resolver `name.` and `name` differ (search domains).
    fn to_ascii_lowercase_cow(&self) -> std::borrow::Cow<'_, str> {
        if self.bytes().any(|byte| byte.is_ascii_uppercase()) {
            std::borrow::Cow::Owned(self.to_ascii_lowercase())
        } else {
            std::borrow::Cow::Borrowed(self)
        }
    }
}
/// Caps concurrent blocking `getaddrinfo` calls so a dead system resolver cannot
/// exhaust tokio's blocking pool.
static SYSTEM_LOOKUPS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(32);
/// Max addresses kept per answer (a hostile upstream can return thousands).
const MAX_ANSWER_IPS: usize = 64;
const QUERY_TIMEOUT: Duration = Duration::from_millis(4000);

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    hosts: HostMap,
    #[serde(default)]
    servers: Vec<ServerConfig>,
    #[serde(default)]
    tag: String,
    #[serde(default)]
    disable_cache: bool,
    #[serde(default)]
    disable_fallback: bool,
    #[serde(default)]
    disable_fallback_if_match: bool,
    #[serde(default)]
    query_strategy: Strategy,
    #[serde(default)]
    client_ip: String,
    #[serde(default)]
    serve_stale: bool,
    #[serde(default, rename = "serveExpiredTTL")]
    serve_expired_ttl: u64,
    #[serde(default)]
    enable_parallel_query: bool,
    #[serde(default)]
    use_system_hosts: bool,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum HostValue {
    One(String),
    Many(Vec<String>),
}

enum HostTarget {
    Ips(Vec<IpAddr>),
    Alias(String),
    /// Xray `"#<rcode>"`: answer with this RCODE (`#0` = empty answer).
    Rcode(u16),
}

/// DNS RCODE carried as an error (Xray `dns.RCodeError`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsRcode(pub u16);

impl std::fmt::Display for DnsRcode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DNS rcode {}", self.0)
    }
}

impl std::error::Error for DnsRcode {}

/// `hosts` object keeping the written order (Xray evaluates rules in order).
#[derive(Default)]
struct HostMap(Vec<(String, HostValue)>);

impl<'de> Deserialize<'de> for HostMap {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = HostMap;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a DNS hosts object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(entry) = map.next_entry::<String, HostValue>()? {
                    out.push(entry);
                }
                Ok(HostMap(out))
            }
        }
        deserializer.deserialize_map(Visitor)
    }
}

struct HostRule {
    matcher: Domains,
    target: HostTarget,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ServerConfig {
    Address(String),
    WithDomains(ServerObject),
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServerObject {
    address: String,
    port: Option<u16>,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    skip_fallback: bool,
    #[serde(default)]
    tag: String,
    #[serde(default)]
    query_strategy: Option<Strategy>,
    #[serde(default)]
    disable_cache: bool,
    #[serde(default)]
    timeout_ms: u64,
    #[serde(default, rename = "expectIPs")]
    expect_ips: Vec<String>,
    #[serde(default, rename = "unexpectedIPs")]
    unexpected_ips: Vec<String>,
    #[serde(default)]
    client_ip: String,
    #[serde(default)]
    final_query: bool,
    /// Names Xray ignores; kept to report them.
    #[serde(flatten)]
    extra: HashMap<String, serde_json::Value>,
}

#[derive(Default, Clone, Copy)]
enum Strategy {
    #[default]
    UseIP,
    UseIPv4,
    UseIPv6,
}

/// Xray `resolveQueryStrategy`: case-insensitive with `_`/`-` aliases. `UseSys`
/// maps to `UseIP` (no route check here). Unknown values are rejected.
impl<'de> Deserialize<'de> for Strategy {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let key = text.to_ascii_lowercase().replace(['_', '-'], "");
        match key.as_str() {
            "" | "useip" | "usesys" | "usesystem" => Ok(Self::UseIP),
            "useip4" | "useipv4" => Ok(Self::UseIPv4),
            "useip6" | "useipv6" => Ok(Self::UseIPv6),
            _ => Err(serde::de::Error::custom(format!(
                "unknown DNS queryStrategy {text:?}"
            ))),
        }
    }
}

enum ServerAddress {
    System,
    FakeDns,
    Udp(SocketAddr),
    Tcp(SocketAddr),
    Tls(TlsUpstream),
    Https(HttpsUpstream),
    Quic(QuicUpstream),
}

const POOL_MAX_IDLE: usize = 4;
const POOL_IDLE_TTL: Duration = Duration::from_secs(30);
const DOQ_NO_ERROR: u32 = 0;

struct PooledQuic {
    id: u64,
    generation: u64,
    peer: SocketAddr,
    conn: quinn::Connection,
    endpoint: quinn::Endpoint,
    last_used: Instant,
}

struct QuicUpstream {
    host: String,
    port: u16,
    local: bool,
    pool: tokio::sync::Mutex<Option<PooledQuic>>,
    dial_lock: tokio::sync::Mutex<()>,
    next_id: AtomicU64,
    generation: AtomicU64,
    #[cfg(test)]
    zero_rtt_accepted: AtomicU64,
    #[cfg(test)]
    zero_rtt_rejected: AtomicU64,
}

impl QuicUpstream {
    fn parse(rest: &str, port: Option<u16>, local: bool) -> Result<Self> {
        ensure!(
            !rest.contains('?') && !rest.contains('#'),
            "DoQ URL query/fragment is unsupported"
        );
        let authority = rest
            .split_once('/')
            .map_or(rest, |(authority, _)| authority);
        ensure!(!authority.is_empty(), "DoQ URL lacks authority");
        let (host, explicit_port) = if let Some(bracketed) = authority.strip_prefix('[') {
            let (host, suffix) = bracketed
                .split_once(']')
                .context("invalid DoQ IPv6 endpoint")?;
            host.parse::<Ipv6Addr>()
                .context("invalid DoQ IPv6 address")?;
            let port = if suffix.is_empty() {
                None
            } else {
                Some(
                    suffix
                        .strip_prefix(':')
                        .context("invalid DoQ endpoint suffix")?,
                )
            };
            (host, port)
        } else if authority.parse::<IpAddr>().is_ok() {
            (authority, None)
        } else {
            authority
                .rsplit_once(':')
                .map_or((authority, None), |(host, port)| (host, Some(port)))
        };
        let explicit_port = explicit_port
            .map(|value| value.parse::<u16>().context("invalid DoQ port"))
            .transpose()?;
        ensure!(
            port.zip(explicit_port)
                .is_none_or(|(left, right)| left == right),
            "conflicting DoQ ports"
        );
        let port = explicit_port.or(port).unwrap_or(853);
        ensure!(port != 0, "invalid DoQ port");
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        ensure!(!host.is_empty(), "empty DoQ host");
        quinn::rustls::pki_types::ServerName::try_from(host.clone())
            .context("invalid DoQ server name")?;
        Ok(Self {
            host,
            port,
            local,
            pool: tokio::sync::Mutex::new(None),
            dial_lock: tokio::sync::Mutex::new(()),
            next_id: AtomicU64::new(1),
            generation: AtomicU64::new(0),
            #[cfg(test)]
            zero_rtt_accepted: AtomicU64::new(0),
            #[cfg(test)]
            zero_rtt_rejected: AtomicU64::new(0),
        })
    }
}

struct PooledH2 {
    id: u64,
    generation: u64,
    peer: SocketAddr,
    sender: h2::client::SendRequest<bytes::Bytes>,
    _driver: AbortOnDrop<Result<(), h2::Error>>,
    last_used: Instant,
}

struct HttpsUpstream {
    tls: TlsUpstream,
    uri: http::Uri,
    pool: tokio::sync::Mutex<Option<PooledH2>>,
    next_id: AtomicU64,
    generation: AtomicU64,
}

impl HttpsUpstream {
    fn parse(address: &str, port: Option<u16>) -> Result<Self> {
        let uri: http::Uri = address.parse().context("invalid DoH URL")?;
        ensure!(uri.scheme_str() == Some("https"), "DoH URL must use HTTPS");
        let authority = uri.authority().context("DoH URL lacks authority")?;
        ensure!(uri.path().starts_with('/'), "DoH URL lacks path");
        ensure!(uri.query().is_none(), "DoH URL query is unsupported");
        let tls = TlsUpstream::parse_with_default(authority.as_str(), port, 443)?;
        Ok(Self {
            tls,
            uri,
            pool: tokio::sync::Mutex::new(None),
            next_id: AtomicU64::new(1),
            generation: AtomicU64::new(0),
        })
    }
}
struct TlsUpstream {
    host: String,
    port: u16,
    server_name: ServerName<'static>,
    pool: Mutex<Vec<(SocketAddr, TlsStream<rustls::ClientSide>, Instant)>>,
}

impl TlsUpstream {
    fn parse(address: &str, port: Option<u16>) -> Result<Self> {
        Self::parse_with_default(address, port, 853)
    }

    fn parse_with_default(address: &str, port: Option<u16>, default_port: u16) -> Result<Self> {
        let address = address.strip_suffix('/').unwrap_or(address);
        let (host, explicit_port) = if let Some(bracketed) = address.strip_prefix('[') {
            let (host, suffix) = bracketed
                .split_once(']')
                .context("invalid DoT IPv6 endpoint")?;
            host.parse::<std::net::Ipv6Addr>()
                .context("invalid DoT IPv6 address")?;
            let port = if suffix.is_empty() {
                None
            } else {
                Some(
                    suffix
                        .strip_prefix(':')
                        .context("invalid DoT endpoint suffix")?,
                )
            };
            (host, port)
        } else if address.parse::<IpAddr>().is_ok() {
            (address, None)
        } else {
            address
                .rsplit_once(':')
                .map_or((address, None), |(host, port)| (host, Some(port)))
        };
        let explicit_port = explicit_port
            .map(|value| value.parse::<u16>().context("invalid DoT port"))
            .transpose()?;
        ensure!(
            port.zip(explicit_port)
                .is_none_or(|(left, right)| left == right),
            "conflicting DoT ports"
        );
        let port = explicit_port.or(port).unwrap_or(default_port);
        ensure!(port != 0, "invalid DoT port");
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let server_name = ServerName::try_from(host.clone()).context("invalid DoT server name")?;
        Ok(Self {
            host,
            port,
            server_name,
            pool: Mutex::new(Vec::new()),
        })
    }

    fn take_pooled(
        &self,
        allow_tcp: &impl Fn(SocketAddr) -> bool,
    ) -> Option<(SocketAddr, TlsStream<rustls::ClientSide>)> {
        let mut pool = self.pool.lock().unwrap();
        let now = Instant::now();
        pool.retain(|(_, _, used)| now.duration_since(*used) < POOL_IDLE_TTL);
        let pos = pool.iter().rposition(|(peer, _, _)| allow_tcp(*peer))?;
        let (peer, stream, _) = pool.swap_remove(pos);
        Some((peer, stream))
    }

    fn put_pooled(&self, peer: SocketAddr, stream: TlsStream<rustls::ClientSide>) {
        let mut pool = self.pool.lock().unwrap();
        let now = Instant::now();
        pool.retain(|(_, _, used)| now.duration_since(*used) < POOL_IDLE_TTL);
        if pool.len() < POOL_MAX_IDLE {
            pool.push((peer, stream, now));
        }
    }
}
fn load_system_certificates() -> Result<Vec<CertificateDer<'static>>> {
    const FILES: [&str; 5] = [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
        "/etc/ssl/cert.pem",
    ];
    const DIRS: [&str; 3] = [
        "/apex/com.android.conscrypt/cacerts",
        "/system/etc/security/cacerts",
        "/data/misc/user/0/cacerts-added",
    ];

    if let Some(path) = std::env::var_os("SSL_CERT_FILE") {
        let bundle = std::fs::read(path).context("read configured system CA bundle")?;
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&bundle)
            .filter_map(Result::ok)
            .collect();
        ensure!(
            !certs.is_empty(),
            "configured SSL_CERT_FILE has no usable certificates"
        );
        return Ok(certs);
    }

    if let Some(bundle) = FILES.into_iter().find_map(|path| std::fs::read(path).ok()) {
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&bundle)
            .filter_map(Result::ok)
            .collect();
        if !certs.is_empty() {
            return Ok(certs);
        }
    }

    let mut certs = Vec::new();
    let mut dirs: Vec<std::path::PathBuf> = Vec::new();
    if let Some(env_dirs) = std::env::var_os("SSL_CERT_DIR") {
        dirs.extend(std::env::split_paths(&env_dirs));
    }
    for dir in DIRS {
        dirs.push(std::path::PathBuf::from(dir));
    }

    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(data) = std::fs::read(&path) else {
                continue;
            };
            for cert in CertificateDer::pem_slice_iter(&data).filter_map(Result::ok) {
                certs.push(cert);
            }
        }
        // On Android 14+, /apex/com.android.conscrypt/cacerts is the canonical store;
        // if we loaded system roots there, still check user-added certs, skip legacy dupes.
        if !certs.is_empty() && dir == std::path::Path::new("/apex/com.android.conscrypt/cacerts") {
            if let Ok(entries) = std::fs::read_dir("/data/misc/user/0/cacerts-added") {
                for entry in entries.flatten() {
                    if let Ok(data) = std::fs::read(entry.path()) {
                        for cert in CertificateDer::pem_slice_iter(&data).filter_map(Result::ok) {
                            certs.push(cert);
                        }
                    }
                }
            }
            break;
        }
    }

    ensure!(
        !certs.is_empty(),
        "no system root certificates; pin the server certificate instead"
    );
    Ok(certs)
}

pub fn system_certificates() -> Result<Vec<CertificateDer<'static>>> {
    if std::env::var_os("SSL_CERT_FILE").is_some() || std::env::var_os("SSL_CERT_DIR").is_some() {
        return load_system_certificates();
    }
    static CACHE: std::sync::OnceLock<Vec<CertificateDer<'static>>> = std::sync::OnceLock::new();
    if let Some(cached) = CACHE.get() {
        return Ok(cached.clone());
    }
    let loaded = load_system_certificates()?;
    let _ = CACHE.set(loaded.clone());
    Ok(loaded)
}

pub fn system_roots_arc() -> Result<Arc<RootCertStore>> {
    if std::env::var_os("SSL_CERT_FILE").is_some() || std::env::var_os("SSL_CERT_DIR").is_some() {
        return Ok(Arc::new(system_roots()?));
    }
    static ROOTS_CACHE: std::sync::OnceLock<Arc<RootCertStore>> = std::sync::OnceLock::new();
    if let Some(cached) = ROOTS_CACHE.get() {
        return Ok(Arc::clone(cached));
    }
    let loaded = Arc::new(system_roots()?);
    let _ = ROOTS_CACHE.set(Arc::clone(&loaded));
    Ok(loaded)
}

pub fn system_roots() -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    let (loaded, _) = roots.add_parsable_certificates(load_system_certificates()?);
    ensure!(loaded != 0, "system CA bundle has no usable certificates");
    Ok(roots)
}

fn system_tls_config() -> Result<Arc<ClientConfig>> {
    let roots = system_roots_arc()?;
    let config = ClientConfig::builder(Arc::new(rustls_aws_lc_rs::DEFAULT_PROVIDER))
        .with_root_certificates(roots)
        .with_no_client_auth()?;
    Ok(Arc::new(config))
}

fn build_doq_client_config(roots: quinn::rustls::RootCertStore) -> Result<quinn::ClientConfig> {
    let provider = Arc::new(quinn::rustls::crypto::aws_lc_rs::default_provider());
    let mut crypto = quinn::rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&quinn::rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    crypto.alpn_protocols = vec![b"doq".to_vec()];
    crypto.enable_early_data = true;
    crypto.resumption = quinn::rustls::client::Resumption::in_memory_sessions(256);
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(crypto)?;
    let mut config = quinn::ClientConfig::new(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_idle_timeout(Some(POOL_IDLE_TTL.try_into()?))
        .keep_alive_interval(None)
        .max_concurrent_bidi_streams(100u32.into())
        .max_concurrent_uni_streams(0u32.into());
    config.transport_config(Arc::new(transport));
    Ok(config)
}

fn system_doq_client_config() -> Result<quinn::ClientConfig> {
    let mut roots = quinn::rustls::RootCertStore::empty();
    let (loaded, _) = roots.add_parsable_certificates(system_certificates()?);
    ensure!(loaded != 0, "system CA bundle has no usable certificates");
    build_doq_client_config(roots)
}

struct Server {
    address: ServerAddress,
    domains: Domains,
    skip_fallback: bool,
    /// Routing sees this instead of the resolver's tag.
    tag: String,
    query_strategy: Option<Strategy>,
    disable_cache: bool,
    timeout: Duration,
    expect_ips: Vec<IpNet>,
    unexpected_ips: Vec<IpNet>,
    /// `"*"` in expectIPs / unexpectedIPs: filter only reorders, never drops the answer.
    expect_prior: bool,
    unexpected_prior: bool,
    client_subnet: Option<ClientSubnet>,
    final_query: bool,
}

pub struct Resolver {
    hosts: Vec<HostRule>,
    servers: Vec<Server>,
    strategy: Strategy,
    /// Whether unmatched servers are asked at all, and after a domain match.
    fallback: (bool, bool),
    pub tag: String,
    /// Indexed by `ipv4_only`.
    cache: Option<[AnswerCache; 2]>,
    serve_stale: bool,
    serve_expired_ttl: Duration,
    tls: Option<Arc<ClientConfig>>,
    doh_tls: Option<Arc<ClientConfig>>,
    doq: Option<quinn::ClientConfig>,
    fakedns: Option<Arc<crate::fakedns::FakeDns>>,
}

fn parse_ip_endpoint(
    text: &str,
    explicit_port: Option<u16>,
    default_port: u16,
) -> Result<SocketAddr> {
    let text = text.trim().trim_end_matches('/');
    if let Ok(addr) = text.parse::<SocketAddr>() {
        let port = explicit_port.unwrap_or(addr.port());
        ensure!(port != 0, "invalid DNS upstream port");
        return Ok(SocketAddr::new(addr.ip(), port));
    }
    let ip: IpAddr = text
        .parse()
        .with_context(|| format!("DNS upstream must be an IP, localhost, tcp://, tls://, https://, or quic:// (got {text:?})"))?;
    let port = explicit_port.unwrap_or(default_port);
    ensure!(port != 0, "invalid DNS upstream port");
    Ok(SocketAddr::new(ip, port))
}

fn load_system_hosts(hosts: &mut Vec<HostRule>, geodata: &mut Geodata) {
    #[cfg(unix)]
    let path = "/etc/hosts";
    #[cfg(windows)]
    let path = r"C:\Windows\System32\drivers\etc\hosts";
    let Ok(bytes) = std::fs::read(path) else {
        return;
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut by_name: HashMap<String, Vec<IpAddr>> = HashMap::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        let mut parts = line.split_whitespace();
        let Some(ip_str) = parts.next() else {
            continue;
        };
        let Ok(ip) = ip_str.parse::<IpAddr>() else {
            continue;
        };
        for name in parts {
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            if name.is_empty() {
                continue;
            }
            let entry = by_name.entry(name).or_default();
            if !entry.contains(&ip) {
                entry.push(ip);
            }
        }
    }
    for (name, ips) in by_name {
        if let Ok(matcher) = Domains::compile(vec![format!("full:{name}")], geodata) {
            hosts.push(HostRule {
                matcher,
                target: HostTarget::Ips(ips),
            });
        }
    }
}

fn parse_client_subnet(text: &str) -> Result<Option<ClientSubnet>> {
    if text.is_empty() {
        return Ok(None);
    }
    if let Ok(net) = text.parse::<IpNet>() {
        return Ok(Some(ClientSubnet::new(net.addr(), net.prefix_len(), 0)));
    }
    let ip: IpAddr = text
        .parse()
        .with_context(|| format!("invalid DNS clientIp: {text}"))?;
    let prefix = if ip.is_ipv4() { 24 } else { 56 };
    Ok(Some(ClientSubnet::new(ip, prefix, 0)))
}

fn compile_ip_nets(items: &[String], geodata: &mut Geodata) -> Result<Vec<IpNet>> {
    let mut nets = Vec::new();
    for item in items {
        if item == "*" {
            // Xray "priority" mode, handled by the caller.
            continue;
        }
        if let Some((group, _)) = geodata.cidrs(item)? {
            nets.extend(group);
        } else if let Ok(net) = item.parse::<IpNet>() {
            nets.push(net);
        } else if let Ok(ip) = item.parse::<IpAddr>() {
            nets.push(IpNet::from(ip));
        } else {
            bail!("invalid DNS IP matcher: {item}");
        }
    }
    Ok(nets)
}

impl Resolver {
    pub fn compile(config: Config, geodata: &mut Geodata) -> Result<Self> {
        let mut hosts = Vec::with_capacity(config.hosts.0.len());
        for (pattern, value) in config.hosts.0 {
            let spec = if pattern.contains(':') {
                pattern
            } else {
                format!("full:{pattern}")
            };
            let matcher = Domains::compile(vec![spec], geodata)?;
            let target = match value {
                HostValue::One(text) => match text.parse::<IpAddr>() {
                    Ok(ip) => HostTarget::Ips(vec![ip]),
                    Err(_) if text.starts_with('#') => HostTarget::Rcode(
                        text[1..]
                            .parse::<u16>()
                            .with_context(|| format!("invalid DNS host rcode: {text}"))?,
                    ),
                    Err(_) => {
                        ensure!(!text.is_empty(), "empty DNS host mapping");
                        HostTarget::Alias(text.trim_end_matches('.').to_ascii_lowercase())
                    }
                },
                HostValue::Many(list) => {
                    ensure!(!list.is_empty(), "empty DNS host mapping list");
                    let ips = list
                        .iter()
                        .map(|item| {
                            item.parse::<IpAddr>()
                                .with_context(|| format!("invalid DNS host IP: {item}"))
                        })
                        .collect::<Result<Vec<_>>>()?;
                    HostTarget::Ips(ips)
                }
            };
            hosts.push(HostRule { matcher, target });
        }
        if config.use_system_hosts {
            load_system_hosts(&mut hosts, geodata);
        }
        let _ = config.enable_parallel_query;
        let default_subnet = parse_client_subnet(&config.client_ip)?;
        let mut servers = config
            .servers
            .into_iter()
            .map(|server| {
                let obj = match server {
                    ServerConfig::Address(address) => ServerObject {
                        address,
                        ..Default::default()
                    },
                    ServerConfig::WithDomains(obj) => obj,
                };
                let address = if obj.address.eq_ignore_ascii_case("localhost") {
                    ServerAddress::System
                } else if matches!(
                    obj.address.to_ascii_lowercase().as_str(),
                    "fakedns" | "fakedns+others"
                ) {
                    ServerAddress::FakeDns
                } else if let Some(authority) = obj
                    .address
                    .strip_prefix("tls+local://")
                    .or_else(|| obj.address.strip_prefix("tls://"))
                {
                    ServerAddress::Tls(TlsUpstream::parse(authority, obj.port)?)
                } else if let Some(rest) = obj.address.strip_prefix("https+local://") {
                    ServerAddress::Https(HttpsUpstream::parse(
                        &format!("https://{rest}"),
                        obj.port,
                    )?)
                } else if obj.address.starts_with("https://") {
                    ServerAddress::Https(HttpsUpstream::parse(&obj.address, obj.port)?)
                } else if let Some(rest) = obj.address.strip_prefix("quic+local://") {
                    ServerAddress::Quic(QuicUpstream::parse(rest, obj.port, true)?)
                } else if let Some(rest) = obj.address.strip_prefix("quic://") {
                    ServerAddress::Quic(QuicUpstream::parse(rest, obj.port, false)?)
                } else if let Some(authority) = obj
                    .address
                    .strip_prefix("tcp+local://")
                    .or_else(|| obj.address.strip_prefix("tcp://"))
                {
                    ServerAddress::Tcp(parse_ip_endpoint(authority, obj.port, 53)?)
                } else {
                    ServerAddress::Udp(parse_ip_endpoint(&obj.address, obj.port, 53)?)
                };
                let client_subnet = if obj.client_ip.is_empty() {
                    default_subnet
                } else {
                    parse_client_subnet(&obj.client_ip)?
                };
                if !obj.extra.is_empty() {
                    crate::log::warn(
                        "infra/conf",
                        &format!(
                            "dns server {}: ignoring unknown fields {:?}",
                            obj.address,
                            obj.extra.keys().collect::<Vec<_>>()
                        ),
                    );
                }
                Ok(Server {
                    address,
                    domains: Domains::compile(obj.domains, geodata)?,
                    skip_fallback: obj.skip_fallback,
                    tag: obj.tag,
                    query_strategy: obj.query_strategy,
                    disable_cache: obj.disable_cache,
                    timeout: if obj.timeout_ms > 0 {
                        Duration::from_millis(obj.timeout_ms)
                    } else {
                        QUERY_TIMEOUT
                    },
                    expect_ips: compile_ip_nets(&obj.expect_ips, geodata)?,
                    unexpected_ips: compile_ip_nets(&obj.unexpected_ips, geodata)?,
                    expect_prior: obj.expect_ips.iter().any(|item| item == "*"),
                    unexpected_prior: obj.unexpected_ips.iter().any(|item| item == "*"),
                    client_subnet,
                    final_query: obj.final_query,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        if servers.is_empty() {
            servers.push(Server {
                address: ServerAddress::System,
                domains: Domains::default(),
                skip_fallback: false,
                tag: String::new(),
                query_strategy: None,
                disable_cache: false,
                timeout: QUERY_TIMEOUT,
                expect_ips: Vec::new(),
                unexpected_ips: Vec::new(),
                expect_prior: false,
                unexpected_prior: false,
                client_subnet: default_subnet,
                final_query: false,
            });
        }
        let tls = servers
            .iter()
            .any(|server| matches!(server.address, ServerAddress::Tls(_)))
            .then(system_tls_config)
            .transpose()?;
        let doh_tls = if servers
            .iter()
            .any(|server| matches!(server.address, ServerAddress::Https(_)))
        {
            let mut config = (*system_tls_config()?).clone();
            config.alpn_protocols = vec![b"h2".as_slice().into()];
            Some(Arc::new(config))
        } else {
            None
        };
        let doq = servers
            .iter()
            .any(|server| matches!(server.address, ServerAddress::Quic(_)))
            .then(system_doq_client_config)
            .transpose()?;
        let fakedns = if servers
            .iter()
            .any(|server| matches!(server.address, ServerAddress::FakeDns))
        {
            Some(Arc::new(crate::fakedns::FakeDns::compile(Vec::new())?))
        } else {
            None
        };
        Ok(Self {
            hosts,
            servers,
            strategy: config.query_strategy,
            fallback: (!config.disable_fallback, !config.disable_fallback_if_match),
            tag: config.tag,
            cache: (!config.disable_cache).then(|| {
                // Expired answers are kept as long as serve-stale may still use them.
                let grace = match (config.serve_stale, config.serve_expired_ttl) {
                    (false, _) => Some(Duration::ZERO),
                    (true, 0) => None,
                    (true, secs) => Some(Duration::from_secs(secs)),
                };
                std::array::from_fn(|_| AnswerCache::new(CACHE_LIMIT, grace))
            }),
            serve_stale: config.serve_stale,
            serve_expired_ttl: Duration::from_secs(config.serve_expired_ttl),
            tls,
            doh_tls,
            doq,
            fakedns,
        })
    }

    pub fn set_fakedns(&mut self, fakedns: Arc<crate::fakedns::FakeDns>) {
        self.fakedns = Some(fakedns);
    }

    pub fn fakedns(&self) -> Option<&Arc<crate::fakedns::FakeDns>> {
        self.fakedns.as_ref()
    }

    /// Resolves `name` for internal use (routing, dialing). The `fakedns` server is
    /// skipped, as in Xray (`FakeEnable` is only set for DNS-protocol queries).
    pub async fn lookup(
        &self,
        name: &str,
        ipv4_only: bool,
        allow_udp: impl Fn(&str, SocketAddr) -> bool,
        allow_tcp: impl Fn(&str, SocketAddr) -> bool,
    ) -> Result<Vec<IpAddr>> {
        self.lookup_with(name, ipv4_only, false, allow_udp, allow_tcp)
            .await
    }

    /// Like [`Self::lookup`]; `fake` enables the `fakedns` server (answers to clients
    /// of the `dns` outbound/inbound only).
    pub async fn lookup_with(
        &self,
        name: &str,
        ipv4_only: bool,
        fake: bool,
        allow_udp: impl Fn(&str, SocketAddr) -> bool,
        allow_tcp: impl Fn(&str, SocketAddr) -> bool,
    ) -> Result<Vec<IpAddr>> {
        self.lookup_shared(name, ipv4_only, fake, allow_udp, allow_tcp)
            .await
            .map(|ips| ips.to_vec())
    }

    /// Like [`Self::lookup_with`]; a cached answer is shared, not copied.
    pub async fn lookup_shared(
        &self,
        name: &str,
        ipv4_only: bool,
        fake: bool,
        allow_udp: impl Fn(&str, SocketAddr) -> bool,
        allow_tcp: impl Fn(&str, SocketAddr) -> bool,
    ) -> Result<Arc<[IpAddr]>> {
        let mut name = normalized_name(name);
        ensure!(!name.is_empty(), "empty domain name");
        let (v4, v6) = match self.strategy {
            Strategy::UseIP => (true, !ipv4_only),
            Strategy::UseIPv4 => (true, false),
            Strategy::UseIPv6 if !ipv4_only => (false, true),
            Strategy::UseIPv6 => bail!("DNS strategy excludes IPv4"),
        };
        for _ in 0..4 {
            // Xray merges every matching rule: an RCODE rule wins, IPs are concatenated.
            let mut matched_any = false;
            let mut ips: Vec<IpAddr> = Vec::new();
            let mut alias: Option<&String> = None;
            for rule in self.hosts.iter().filter(|rule| rule.matcher.matches(&name)) {
                matched_any = true;
                match &rule.target {
                    HostTarget::Rcode(code) => {
                        bail!(DnsRcode(*code));
                    }
                    HostTarget::Ips(list) => ips.extend(list.iter().copied()),
                    HostTarget::Alias(target) => {
                        alias.get_or_insert(target);
                    }
                }
            }
            if !matched_any {
                break;
            }
            if !ips.is_empty() {
                let mut seen = std::collections::HashSet::new();
                ips.retain(|ip| seen.insert(*ip));
                let matched: Vec<IpAddr> = ips
                    .into_iter()
                    .filter(|ip| (v4 && ip.is_ipv4()) || (v6 && ip.is_ipv6()))
                    .collect();
                ensure!(!matched.is_empty(), "DNS host mapping excluded by strategy");
                return Ok(matched.into());
            }
            match alias {
                Some(alias) if **alias != *name => name = std::borrow::Cow::Borrowed(alias),
                _ => break,
            }
        }
        let name: &str = &name;
        let cache = self
            .cache
            .as_ref()
            .map(|caches| &caches[usize::from(ipv4_only)]);
        let mut stale_ips = None;
        if let Some(answer) = cache.and_then(|cache| cache.get(name)) {
            let now = Instant::now();
            if answer.expires > now {
                return Ok(answer.ips);
            }
            if self.serve_stale
                && (self.serve_expired_ttl.is_zero()
                    || now.duration_since(answer.expires) <= self.serve_expired_ttl)
            {
                stale_ips = Some(answer.ips);
            }
        }
        let query = Name::from_ascii(format!("{name}."))?;
        let priority = |server: &&Server| {
            server.domains.matches(name)
                || matches!(server.address, ServerAddress::System) && is_local_name(name)
        };
        for server in self.order(priority) {
            let (sv4, sv6) = match server.query_strategy {
                Some(Strategy::UseIP) => (v4, v6),
                Some(Strategy::UseIPv4) => (v4, false),
                Some(Strategy::UseIPv6) => (false, v6),
                None => (v4, v6),
            };
            if !sv4 && !sv6 {
                continue;
            }
            let tag = if server.tag.is_empty() {
                &self.tag
            } else {
                &server.tag
            };
            let allow_udp = |address| allow_udp(tag, address);
            let allow_tcp = |address| allow_tcp(tag, address);
            let (mut ips, ttl) = match &server.address {
                ServerAddress::FakeDns => {
                    if !fake {
                        continue;
                    }
                    let Some(fakedns) = &self.fakedns else {
                        continue;
                    };
                    let ips = fakedns.resolve(name, sv4, sv6);
                    if !ips.is_empty() {
                        return Ok(ips.into());
                    }
                    continue;
                }
                ServerAddress::System => {
                    let Ok(addresses) = system_lookup(name, 0, server.timeout).await else {
                        continue;
                    };
                    let ips = addresses
                        .into_iter()
                        .map(|addr| addr.ip())
                        .filter(|ip| (sv4 && ip.is_ipv4()) || (sv6 && ip.is_ipv6()))
                        .collect::<Vec<_>>();
                    (ips, 0)
                }
                address => {
                    let transport = match address {
                        ServerAddress::Udp(address) if allow_udp(*address) => {
                            QueryTransport::Udp(*address)
                        }
                        ServerAddress::Tcp(address) if allow_tcp(*address) => {
                            QueryTransport::Tcp(*address)
                        }
                        ServerAddress::Tls(upstream) => QueryTransport::Tls(
                            upstream,
                            self.tls
                                .as_ref()
                                .context("DoT client configuration unavailable")?,
                        ),
                        ServerAddress::Https(upstream) => QueryTransport::Https(
                            upstream,
                            self.doh_tls
                                .as_ref()
                                .context("DoH client configuration unavailable")?,
                        ),
                        ServerAddress::Quic(upstream) => QueryTransport::Quic(
                            upstream,
                            self.doq
                                .as_ref()
                                .context("DoQ client configuration unavailable")?,
                        ),
                        _ => continue,
                    };
                    let (ips, ttl, complete) = resolve_records(
                        transport,
                        &query,
                        QueryOptions {
                            v4: sv4,
                            v6: sv6,
                            timeout: server.timeout,
                            client_subnet: server.client_subnet,
                        },
                        &allow_udp,
                        &allow_tcp,
                    )
                    .await;
                    // A failed A/AAAA branch must not poison the cache with a partial answer.
                    (ips, if complete { ttl } else { 0 })
                }
            };
            if !server.expect_ips.is_empty() {
                let kept: Vec<IpAddr> = ips
                    .iter()
                    .copied()
                    .filter(|ip| server.expect_ips.iter().any(|net| net.contains(ip)))
                    .collect();
                if !server.expect_prior || !kept.is_empty() {
                    ips = kept;
                }
            }
            if !server.unexpected_ips.is_empty() {
                let kept: Vec<IpAddr> = ips
                    .iter()
                    .copied()
                    .filter(|ip| !server.unexpected_ips.iter().any(|net| net.contains(ip)))
                    .collect();
                if !server.unexpected_prior || !kept.is_empty() {
                    ips = kept;
                }
            }
            if ips.is_empty() {
                if server.final_query {
                    break;
                }
                continue;
            }
            let mut seen = std::collections::HashSet::new();
            ips.retain(|ip| seen.insert(*ip));
            ips.truncate(MAX_ANSWER_IPS);
            let ips: Arc<[IpAddr]> = ips.into();
            if let Some(cache) = cache
                && !server.disable_cache
                && ttl != 0
            {
                cache.insert(
                    name,
                    ips.clone(),
                    Duration::from_secs(u64::from(ttl.min(86400))),
                );
            }
            return Ok(ips);
        }
        if let Some(ips) = stale_ips {
            return Ok(ips);
        }
        bail!("no address from configured DNS servers")
    }
}

impl Resolver {
    pub fn reset_pools(&self) {
        for cache in self.cache.iter().flatten() {
            cache.clear();
        }
        for server in &self.servers {
            match &server.address {
                ServerAddress::Tls(upstream) => {
                    upstream.pool.lock().unwrap().clear();
                }
                ServerAddress::Https(upstream) => {
                    upstream.generation.fetch_add(1, Ordering::Relaxed);
                    if let Ok(mut guard) = upstream.pool.try_lock() {
                        *guard = None;
                    }
                }
                ServerAddress::Quic(upstream) => {
                    upstream.generation.fetch_add(1, Ordering::Relaxed);
                    if let Ok(mut guard) = upstream.pool.try_lock()
                        && let Some(pooled) = guard.take()
                    {
                        pooled.conn.close(DOQ_NO_ERROR.into(), b"");
                    }
                }
                _ => {}
            }
        }
    }

    /// Fast Rebind handler for network / route / IP changes: flushes DNS cache
    /// and TCP/TLS/DoH pools immediately, and attempts live QUIC socket rebind
    /// on pooled DoQ upstreams (closing & evicting on failure).
    pub fn on_network_changed(&self) {
        for cache in self.cache.iter().flatten() {
            cache.clear();
        }
        for server in &self.servers {
            match &server.address {
                ServerAddress::Tls(upstream) => {
                    upstream.pool.lock().unwrap().clear();
                }
                ServerAddress::Https(upstream) => {
                    upstream.generation.fetch_add(1, Ordering::Relaxed);
                    if let Ok(mut guard) = upstream.pool.try_lock() {
                        *guard = None;
                    }
                }
                ServerAddress::Quic(upstream) => {
                    if let Ok(mut guard) = upstream.pool.try_lock() {
                        if let Some(pooled) = guard.as_ref() {
                            let local: SocketAddr = if pooled.peer.is_ipv6() {
                                (Ipv6Addr::UNSPECIFIED, 0).into()
                            } else {
                                (Ipv4Addr::UNSPECIFIED, 0).into()
                            };
                            let migrated = pooled.conn.close_reason().is_none()
                                && crate::quic::socket(local)
                                    .ok()
                                    .and_then(|sock| pooled.endpoint.rebind(sock).ok())
                                    .is_some();
                            if migrated {
                                continue;
                            }
                        }
                        upstream.generation.fetch_add(1, Ordering::Relaxed);
                        if let Some(pooled) = guard.take() {
                            pooled.conn.close(DOQ_NO_ERROR.into(), b"network changed");
                        }
                    } else {
                        upstream.generation.fetch_add(1, Ordering::Relaxed);
                    }
                }
                _ => {}
            }
        }
    }

    /// Xray's order: the servers matching the domain, then the rest where
    /// falling back is allowed; the first server if that leaves none.
    fn order(&self, matches: impl Fn(&&Server) -> bool) -> Vec<&Server> {
        let mut order: Vec<&Server> = self.servers.iter().filter(&matches).collect();
        let (always, after_match) = self.fallback;
        if always && (after_match || order.is_empty()) {
            order.extend(
                self.servers
                    .iter()
                    .filter(|server| !matches(server) && !server.skip_fallback),
            );
        }
        if order.is_empty() {
            order.extend(self.servers.first());
        }
        // Xray `sortClients`: the list ends at the first `finalQuery` server.
        if let Some(position) = order.iter().position(|server| server.final_query) {
            order.truncate(position + 1);
        }
        order
    }
}

#[derive(Clone, Copy)]
enum QueryTransport<'a> {
    Udp(SocketAddr),
    Tcp(SocketAddr),
    Tls(&'a TlsUpstream, &'a Arc<ClientConfig>),
    Https(&'a HttpsUpstream, &'a Arc<ClientConfig>),
    Quic(&'a QuicUpstream, &'a quinn::ClientConfig),
}

#[derive(Clone, Copy)]
struct QueryOptions {
    v4: bool,
    v6: bool,
    timeout: Duration,
    client_subnet: Option<ClientSubnet>,
}

async fn resolve_records(
    transport: QueryTransport<'_>,
    query: &Name,
    options: QueryOptions,
    allow_udp: &impl Fn(SocketAddr) -> bool,
    allow_tcp: &impl Fn(SocketAddr) -> bool,
) -> (Vec<IpAddr>, u32, bool) {
    let find = |enabled, kind| async move {
        if enabled {
            timeout(
                options.timeout,
                resolve(
                    transport,
                    query.clone(),
                    kind,
                    options.client_subnet,
                    allow_udp,
                    allow_tcp,
                ),
            )
            .await
            .ok()
            .and_then(Result::ok)
        } else {
            None
        }
    };
    let (a, aaaa) = tokio::join!(
        find(options.v4, RecordType::A),
        find(options.v6, RecordType::AAAA)
    );
    let mut ips = Vec::new();
    let mut ttl = u32::MAX;
    let complete = (!options.v4 || a.is_some()) && (!options.v6 || aaaa.is_some());
    for (mut records, expires) in [a, aaaa].into_iter().flatten() {
        if !records.is_empty() {
            ips.append(&mut records);
            ttl = ttl.min(expires);
        }
    }
    (ips, ttl, complete)
}

async fn resolve(
    transport: QueryTransport<'_>,
    mut name: Name,
    kind: RecordType,
    client_subnet: Option<ClientSubnet>,
    allow_udp: impl Fn(SocketAddr) -> bool,
    allow_tcp: impl Fn(SocketAddr) -> bool,
) -> Result<(Vec<IpAddr>, u32)> {
    let mut ttl = u32::MAX;
    for _ in 0..8 {
        let answer = exchange(
            transport,
            Query::query(name.clone(), kind),
            client_subnet,
            &allow_udp,
            &allow_tcp,
        )
        .await?;
        let mut found_alias = false;
        for _ in 0..8 {
            let mut ips = Vec::new();
            let mut alias = None;
            for record in answer.answers.iter().filter(|record| record.name == name) {
                match (kind, &record.data) {
                    (RecordType::A, RData::A(ip)) => ips.push(IpAddr::V4(ip.0)),
                    (RecordType::AAAA, RData::AAAA(ip)) => ips.push(IpAddr::V6(ip.0)),
                    (_, RData::CNAME(target)) => alias = Some(target.0.clone()),
                    _ => continue,
                }
                ttl = ttl.min(record.ttl);
            }
            if !ips.is_empty() {
                return Ok((ips, ttl));
            }
            let Some(target) = alias else { break };
            name = target;
            found_alias = true;
        }
        if !found_alias {
            return Ok((Vec::new(), 0));
        }
    }
    bail!("DNS CNAME chain is too long")
}

struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn send_doh_request(
    sender: h2::client::SendRequest<bytes::Bytes>,
    uri: &http::Uri,
    bytes: &[u8],
) -> Result<Vec<u8>> {
    let mut sender = sender.ready().await?;
    let request = http::Request::builder()
        .method(http::Method::POST)
        .uri(uri.clone())
        .header(http::header::CONTENT_TYPE, "application/dns-message")
        .header(http::header::ACCEPT, "application/dns-message")
        .body(())?;
    let (response, mut body) = sender.send_request(request, false)?;
    body.send_data(bytes.to_vec().into(), true)?;
    let response = response.await?;
    ensure!(
        response.status().is_success(),
        "DoH upstream returned HTTP error"
    );
    let mut body = response.into_body();
    let mut answer = Vec::new();
    while let Some(chunk) = body.data().await {
        answer.extend_from_slice(&chunk?);
        ensure!(answer.len() <= 65535, "DoH response too large");
    }
    Ok(answer)
}

async fn doq_stream_exchange(conn: &quinn::Connection, bytes: &[u8]) -> Result<Vec<u8>> {
    let len = u16::try_from(bytes.len()).context("DoQ query too large")?;
    let (mut send, mut recv) = conn.open_bi().await?;
    let mut framed = Vec::with_capacity(2 + bytes.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(bytes);
    send.write_all(&framed).await?;
    send.finish()?;
    let mut len_buf = [0u8; 2];
    recv.read_exact(&mut len_buf).await?;
    let resp_len = usize::from(u16::from_be_bytes(len_buf));
    ensure!(resp_len > 0, "empty DoQ response");
    let mut response = vec![0u8; resp_len];
    recv.read_exact(&mut response).await?;
    Ok(response)
}

async fn dial_and_exchange_doq(
    upstream: &QuicUpstream,
    config: &quinn::ClientConfig,
    peer: SocketAddr,
    bytes: &[u8],
    query: &Query,
) -> Result<(quinn::Connection, quinn::Endpoint, Message)> {
    let local: SocketAddr = match peer {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let udp_socket = crate::quic::socket(local)?;
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        udp_socket,
        Arc::new(quinn::TokioRuntime),
    )?;
    let connecting = endpoint.connect_with(config.clone(), peer, &upstream.host)?;

    match connecting.into_0rtt() {
        Ok((conn, zero_rtt_accepted)) => match doq_stream_exchange(&conn, bytes).await {
            Ok(answer) => {
                let accepted = zero_rtt_accepted.await;
                #[cfg(test)]
                if accepted {
                    upstream.zero_rtt_accepted.fetch_add(1, Ordering::Relaxed);
                } else {
                    upstream.zero_rtt_rejected.fetch_add(1, Ordering::Relaxed);
                }
                let _ = accepted;
                let reply = checked_reply(&answer, 0, query)?;
                Ok((conn, endpoint, reply))
            }
            Err(first_err) => {
                let accepted = zero_rtt_accepted.await;
                #[cfg(test)]
                if accepted {
                    upstream.zero_rtt_accepted.fetch_add(1, Ordering::Relaxed);
                } else {
                    upstream.zero_rtt_rejected.fetch_add(1, Ordering::Relaxed);
                }
                let _ = accepted;
                if conn.close_reason().is_some() {
                    return Err(first_err).context("DoQ 0-RTT connection failed");
                }
                // 0-RTT was rejected (or stream reset before 1-RTT), but the 1-RTT handshake
                // succeeded; retry the query once on the established 1-RTT connection.
                let answer = doq_stream_exchange(&conn, bytes)
                    .await
                    .context("DoQ 1-RTT retry after 0-RTT rejection failed")?;
                let reply = checked_reply(&answer, 0, query)?;
                Ok((conn, endpoint, reply))
            }
        },
        Err(connecting) => {
            let conn = connecting.await.context("DoQ handshake failed")?;
            let answer = doq_stream_exchange(&conn, bytes).await?;
            let reply = checked_reply(&answer, 0, query)?;
            Ok((conn, endpoint, reply))
        }
    }
}

fn interleave_families(addresses: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let mut v6 = addresses.iter().copied().filter(SocketAddr::is_ipv6);
    let mut v4 = addresses.iter().copied().filter(SocketAddr::is_ipv4);
    let first_is_v6 = addresses.first().is_some_and(SocketAddr::is_ipv6);
    let mut out = Vec::with_capacity(addresses.len());
    loop {
        let (a, b) = if first_is_v6 {
            (v6.next(), v4.next())
        } else {
            (v4.next(), v6.next())
        };
        match (a, b) {
            (Some(x), Some(y)) => {
                out.push(x);
                out.push(y);
            }
            (Some(x), None) | (None, Some(x)) => out.push(x),
            (None, None) => break,
        }
    }
    out
}

async fn doq_exchange(
    upstream: &QuicUpstream,
    config: &quinn::ClientConfig,
    bytes: &[u8],
    query: &Query,
    allow_udp: &impl Fn(SocketAddr) -> bool,
) -> Result<Message> {
    let current_gen = upstream.generation.load(Ordering::Relaxed);
    let pooled = {
        let mut guard = upstream.pool.lock().await;
        if let Some(conn) = guard.as_mut()
            && conn.generation == current_gen
            && conn.last_used.elapsed() < POOL_IDLE_TTL
            && conn.conn.close_reason().is_none()
            && (upstream.local || allow_udp(conn.peer))
        {
            conn.last_used = Instant::now();
            Some((conn.id, conn.conn.clone()))
        } else {
            if let Some(stale) = guard.take() {
                stale.conn.close(DOQ_NO_ERROR.into(), b"");
            }
            None
        }
    };

    if let Some((tried_id, conn)) = &pooled {
        if let Ok(answer) = doq_stream_exchange(conn, bytes).await
            && let Ok(reply) = checked_reply(&answer, 0, query)
        {
            return Ok(reply);
        }
        let mut guard = upstream.pool.lock().await;
        if guard.as_ref().is_some_and(|c| c.id == *tried_id)
            && let Some(stale) = guard.take()
        {
            stale.conn.close(DOQ_NO_ERROR.into(), b"");
        }
    }

    // Serialize dialing so concurrent queries (e.g. A + AAAA) share one QUIC connection.
    let _dial_guard = upstream.dial_lock.lock().await;

    let dial_gen = upstream.generation.load(Ordering::Relaxed);
    let existing = {
        let mut guard = upstream.pool.lock().await;
        if let Some(conn) = guard.as_mut()
            && conn.generation == dial_gen
            && pooled
                .as_ref()
                .is_none_or(|(tried_id, _)| conn.id != *tried_id)
            && conn.last_used.elapsed() < POOL_IDLE_TTL
            && conn.conn.close_reason().is_none()
            && (upstream.local || allow_udp(conn.peer))
        {
            conn.last_used = Instant::now();
            Some(conn.conn.clone())
        } else {
            if let Some(stale) = guard.take() {
                stale.conn.close(DOQ_NO_ERROR.into(), b"");
            }
            None
        }
    };

    if let Some(conn) = existing {
        drop(_dial_guard);
        let answer = doq_stream_exchange(&conn, bytes).await?;
        return checked_reply(&answer, 0, query);
    }

    // Bootstrap with system DNS so resolving a DoQ domain name never recurses into itself.
    let addresses: Vec<SocketAddr> = if let Ok(ip) = upstream.host.parse::<IpAddr>() {
        let addr = SocketAddr::new(ip, upstream.port);
        if upstream.local || allow_udp(addr) {
            vec![addr]
        } else {
            Vec::new()
        }
    } else {
        lookup_host((upstream.host.as_str(), upstream.port))
            .await?
            .filter(|address| upstream.local || allow_udp(*address))
            .collect()
    };
    ensure!(!addresses.is_empty(), "DoQ upstream is blocked by routing");

    let addresses = interleave_families(addresses);
    let (peer, conn, endpoint, reply) = if addresses.len() == 1 {
        let peer = addresses[0];
        let (conn, endpoint, reply) =
            dial_and_exchange_doq(upstream, config, peer, bytes, query).await?;
        (peer, conn, endpoint, reply)
    } else {
        use futures_util::stream::{FuturesUnordered, StreamExt};
        let mut attempts = FuturesUnordered::new();
        for (idx, peer) in addresses.into_iter().take(4).enumerate() {
            attempts.push(async move {
                if idx > 0 {
                    tokio::time::sleep(Duration::from_millis(50 * idx as u64)).await;
                }
                dial_and_exchange_doq(upstream, config, peer, bytes, query)
                    .await
                    .map(|(conn, endpoint, reply)| (peer, conn, endpoint, reply))
            });
        }
        let mut last_err = None;
        let mut winner = None;
        while let Some(res) = attempts.next().await {
            match res {
                Ok(ok) => {
                    winner = Some(ok);
                    break;
                }
                Err(err) => last_err = Some(err),
            }
        }
        match winner {
            Some(ok) => ok,
            None => {
                return Err(last_err.unwrap_or_else(|| anyhow::anyhow!("DoQ connection failed")));
            }
        }
    };

    if conn.close_reason().is_none() && upstream.generation.load(Ordering::Relaxed) == dial_gen {
        let conn_id = upstream.next_id.fetch_add(1, Ordering::Relaxed);
        let mut guard = upstream.pool.lock().await;
        if let Some(prev) = guard.replace(PooledQuic {
            id: conn_id,
            generation: dial_gen,
            peer,
            conn,
            endpoint,
            last_used: Instant::now(),
        }) {
            prev.conn.close(DOQ_NO_ERROR.into(), b"");
        }
    }
    Ok(reply)
}

async fn exchange(
    transport: QueryTransport<'_>,
    query: Query,
    client_subnet: Option<ClientSubnet>,
    allow_udp: impl Fn(SocketAddr) -> bool,
    allow_tcp: impl Fn(SocketAddr) -> bool,
) -> Result<Message> {
    let id = if matches!(transport, QueryTransport::Quic(..)) {
        // RFC 9250 §4.2.1: queries sent over DoQ MUST set the DNS Message ID to 0.
        0
    } else {
        let mut random = [0u8; 2];
        aws_lc_rs::rand::fill(&mut random)
            .map_err(|_| anyhow::anyhow!("DNS query ID generation failed"))?;
        u16::from_ne_bytes(random)
    };
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(query.clone());
    if let Some(subnet) = client_subnet {
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        edns.options_mut().insert(EdnsOption::Subnet(subnet));
        message.set_edns(edns);
    }
    let bytes = message.to_vec()?;
    let reply = match transport {
        QueryTransport::Udp(address) => {
            udp_exchange(address, &bytes, id, &query, allow_tcp).await?
        }
        QueryTransport::Tcp(address) => {
            ensure!(allow_tcp(address), "TCP DNS upstream is blocked by routing");
            let mut socket = crate::nodelay(crate::address::connect_tcp(address).await?)?;
            checked_reply(&tcp_exchange(&mut socket, &bytes).await?, id, &query)?
        }
        QueryTransport::Tls(upstream, tls) => {
            if let Some((peer, mut stream)) = upstream.take_pooled(&allow_tcp)
                && let Ok(raw) = tcp_exchange(&mut stream, &bytes).await
                && let Ok(reply) = checked_reply(&raw, id, &query)
            {
                upstream.put_pooled(peer, stream);
                reply
            } else {
                // Bootstrap with system DNS so resolving the DoT name never recurses into itself.
                let addresses: Vec<_> = lookup_host((upstream.host.as_str(), upstream.port))
                    .await?
                    .filter(|address| allow_tcp(*address))
                    .collect();
                ensure!(!addresses.is_empty(), "DoT upstream is blocked by routing");
                let socket =
                    crate::nodelay(crate::address::connect_tcp_any(addresses.as_slice()).await?)?;
                let peer = socket.peer_addr()?;
                let mut stream =
                    TlsStream::connect(socket, tls.clone(), upstream.server_name.clone())
                        .await
                        .context("DoT TLS handshake failed")?;
                let reply = checked_reply(&tcp_exchange(&mut stream, &bytes).await?, id, &query)?;
                upstream.put_pooled(peer, stream);
                reply
            }
        }
        QueryTransport::Https(upstream, tls) => {
            let current_gen = upstream.generation.load(Ordering::Relaxed);
            let pooled = {
                let mut guard = upstream.pool.lock().await;
                if let Some(conn) = guard.as_mut()
                    && conn.generation == current_gen
                    && conn.last_used.elapsed() < POOL_IDLE_TTL
                    && allow_tcp(conn.peer)
                {
                    conn.last_used = Instant::now();
                    Some((conn.id, conn.sender.clone()))
                } else {
                    *guard = None;
                    None
                }
            };
            let pooled_reply = if let Some((tried_id, sender)) = &pooled {
                send_doh_request(sender.clone(), &upstream.uri, &bytes)
                    .await
                    .and_then(|answer| checked_reply(&answer, id, &query))
                    .ok()
                    .map(|reply| (*tried_id, reply))
            } else {
                None
            };
            if let Some((_, reply)) = pooled_reply {
                reply
            } else {
                let existing = {
                    let mut guard = upstream.pool.lock().await;
                    if let Some(conn) = guard.as_mut()
                        && let Some((tried_id, _)) = pooled.as_ref()
                        && conn.id == *tried_id
                    {
                        *guard = None;
                    }
                    let dial_gen = upstream.generation.load(Ordering::Relaxed);
                    if let Some(conn) = guard.as_mut()
                        && conn.generation == dial_gen
                        && conn.last_used.elapsed() < POOL_IDLE_TTL
                        && allow_tcp(conn.peer)
                    {
                        conn.last_used = Instant::now();
                        Some(conn.sender.clone())
                    } else {
                        None
                    }
                };
                let sender = if let Some(sender) = existing {
                    sender
                } else {
                    let dial_gen = upstream.generation.load(Ordering::Relaxed);
                    // Dial outside the pool mutex so slow upstreams cannot stall concurrent queries.
                    let addresses: Vec<_> =
                        lookup_host((upstream.tls.host.as_str(), upstream.tls.port))
                            .await?
                            .filter(|address| allow_tcp(*address))
                            .collect();
                    ensure!(!addresses.is_empty(), "DoH upstream is blocked by routing");
                    let socket = crate::nodelay(
                        crate::address::connect_tcp_any(addresses.as_slice()).await?,
                    )?;
                    let peer = socket.peer_addr()?;
                    let stream =
                        TlsStream::connect(socket, tls.clone(), upstream.tls.server_name.clone())
                            .await
                            .context("DoH TLS handshake failed")?;
                    let mut builder = h2::client::Builder::new();
                    builder.enable_push(false).max_send_buffer_size(64 * 1024);
                    let (sender, connection) = builder.handshake::<_, bytes::Bytes>(stream).await?;
                    let conn_id = upstream.next_id.fetch_add(1, Ordering::Relaxed);
                    let mut guard = upstream.pool.lock().await;
                    if let Some(existing) = guard.as_mut()
                        && existing.generation == dial_gen
                        && allow_tcp(existing.peer)
                    {
                        existing.last_used = Instant::now();
                        existing.sender.clone()
                    } else if upstream.generation.load(Ordering::Relaxed) == dial_gen {
                        *guard = Some(PooledH2 {
                            id: conn_id,
                            generation: dial_gen,
                            peer,
                            sender: sender.clone(),
                            _driver: AbortOnDrop(tokio::spawn(connection)),
                            last_used: Instant::now(),
                        });
                        sender
                    } else {
                        tokio::spawn(connection);
                        sender
                    }
                };
                let answer = send_doh_request(sender, &upstream.uri, &bytes).await?;
                checked_reply(&answer, id, &query)?
            }
        }
        QueryTransport::Quic(upstream, config) => {
            doq_exchange(upstream, config, &bytes, &query, &allow_udp).await?
        }
    };
    ensure!(
        !reply.metadata.truncation && reply.metadata.response_code == ResponseCode::NoError,
        "DNS upstream did not return a successful answer"
    );
    Ok(reply)
}

/// Xray `localTLDsAndDotlessDomainsRules`: names the system resolver answers first.
fn is_local_name(name: &str) -> bool {
    const TLDS: [&str; 8] = [
        "local",
        "localdomain",
        "localhost",
        "lan",
        "home.arpa",
        "example",
        "invalid",
        "test",
    ];
    !name.contains('.')
        || TLDS.iter().any(|tld| {
            name.strip_suffix(tld)
                .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
        })
}

/// System (getaddrinfo) lookup bounded in time and in concurrent blocking threads.
async fn system_lookup(host: &str, port: u16, limit: Duration) -> Result<Vec<SocketAddr>> {
    timeout(limit, async {
        let _permit = SYSTEM_LOOKUPS.acquire().await?;
        Ok::<_, anyhow::Error>(lookup_host((host, port)).await?.collect::<Vec<_>>())
    })
    .await?
}

async fn udp_exchange(
    address: SocketAddr,
    bytes: &[u8],
    id: u16,
    query: &Query,
    allow_tcp: impl Fn(SocketAddr) -> bool,
) -> Result<Message> {
    let bind: SocketAddr = if address.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = crate::address::bind_udp(bind).await?;
    socket.connect(address).await?;
    socket.send(bytes).await?;
    let mut buffer = [0u8; 4096];
    // The socket is connected, but datagrams with a wrong id/question (spoof attempts
    // or late replies) are ignored; the caller's timeout bounds the wait.
    let reply = loop {
        let size = socket.recv(&mut buffer).await?;
        if let Ok(reply) = checked_reply(&buffer[..size], id, query) {
            break reply;
        }
    };
    if !reply.metadata.truncation {
        return Ok(reply);
    }
    ensure!(allow_tcp(address), "DNS TCP fallback is blocked by routing");
    let mut stream = crate::nodelay(crate::address::connect_tcp(address).await?)?;
    checked_reply(&tcp_exchange(&mut stream, bytes).await?, id, query)
}

async fn tcp_exchange(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    bytes: &[u8],
) -> Result<Vec<u8>> {
    stream.write_u16(u16::try_from(bytes.len())?).await?;
    stream.write_all(bytes).await?;
    stream.flush().await?;
    let mut response = vec![0; usize::from(stream.read_u16().await?)];
    stream.read_exact(&mut response).await?;
    Ok(response)
}

fn checked_reply(bytes: &[u8], id: u16, query: &Query) -> Result<Message> {
    let reply = Message::from_vec(bytes)?;
    ensure!(
        reply.metadata.id == id
            && reply.metadata.message_type == MessageType::Response
            && reply.metadata.op_code == OpCode::Query
            && reply.queries.as_slice() == std::slice::from_ref(query),
        "DNS reply does not match the query"
    );
    Ok(reply)
}

fn rcode_from_u16(code: u16) -> ResponseCode {
    match code {
        0 => ResponseCode::NoError,
        1 => ResponseCode::FormErr,
        2 => ResponseCode::ServFail,
        3 => ResponseCode::NXDomain,
        4 => ResponseCode::NotImp,
        5 => ResponseCode::Refused,
        _ => ResponseCode::ServFail,
    }
}

/// Handles a single raw DNS wire query for Xray's `dns` outbound (`protocol: "dns"`).
pub async fn handle_dns_packet(
    raw: &[u8],
    outbound: &crate::egress::DnsOutbound,
    resolver: Option<&Arc<Resolver>>,
) -> Result<Option<Vec<u8>>> {
    let request = Message::from_vec(raw)?;
    let Some(query) = request.queries.first().cloned() else {
        return Ok(None);
    };
    let qtype = query.query_type();
    if outbound.blocks_type(u16::from(qtype)) {
        let mut resp = Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
        resp.metadata.recursion_desired = request.metadata.recursion_desired;
        resp.metadata.recursion_available = true;
        resp.metadata.response_code = ResponseCode::Refused;
        resp.add_query(query);
        return Ok(Some(resp.to_vec()?));
    }
    let is_ip_query = matches!(qtype, RecordType::A | RecordType::AAAA);
    if !is_ip_query {
        match outbound.non_ip_query.as_str() {
            "drop" => return Ok(None),
            "reject" => {
                let mut resp =
                    Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
                resp.metadata.recursion_desired = request.metadata.recursion_desired;
                resp.metadata.recursion_available = true;
                resp.metadata.response_code = ResponseCode::Refused;
                resp.add_query(query);
                return Ok(Some(resp.to_vec()?));
            }
            _ => {
                if let Some(addr) = outbound.forward_addr() {
                    let bind: SocketAddr = if addr.is_ipv4() {
                        (Ipv4Addr::UNSPECIFIED, 0).into()
                    } else {
                        (Ipv6Addr::UNSPECIFIED, 0).into()
                    };
                    let sock = crate::address::bind_udp(bind).await?;
                    sock.connect(addr).await?;
                    sock.send(raw).await?;
                    let mut buf = vec![0u8; 4096];
                    let n = timeout(Duration::from_secs(3), sock.recv(&mut buf)).await??;
                    buf.truncate(n);
                    return Ok(Some(buf));
                }
                let mut resp =
                    Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
                resp.metadata.recursion_desired = request.metadata.recursion_desired;
                resp.metadata.recursion_available = true;
                resp.metadata.response_code = ResponseCode::NoError;
                resp.add_query(query);
                return Ok(Some(resp.to_vec()?));
            }
        }
    }
    let domain = query.name().to_utf8();
    let domain = domain.trim_end_matches('.');
    let ipv4_only = qtype == RecordType::A;
    let mut rcode = ResponseCode::NoError;
    let resolved: Vec<IpAddr> = if let Some(resolver) = resolver {
        match resolver
            .lookup_with(domain, ipv4_only, true, |_, _| true, |_, _| true)
            .await
        {
            Ok(ips) => ips,
            Err(error) => {
                // Hosts `#<rcode>` rules answer with that RCODE; other failures stay an empty NOERROR.
                if let Some(DnsRcode(code)) = error.downcast_ref::<DnsRcode>() {
                    rcode = rcode_from_u16(*code);
                }
                Vec::new()
            }
        }
    } else {
        system_lookup(domain, 53, Duration::from_secs(4))
            .await
            .map(|addrs| addrs.into_iter().map(|addr| addr.ip()).collect())
            .unwrap_or_default()
    };
    let mut resp = Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
    resp.metadata.recursion_desired = request.metadata.recursion_desired;
    resp.metadata.recursion_available = true;
    resp.metadata.response_code = rcode;
    resp.add_query(query.clone());
    let name = query.name().clone();
    for ip in resolved {
        match (qtype, ip) {
            (RecordType::A, IpAddr::V4(v4)) => {
                resp.add_answer(hickory_proto::rr::Record::from_rdata(
                    name.clone(),
                    60,
                    RData::A(hickory_proto::rr::rdata::A(v4)),
                ));
            }
            (RecordType::AAAA, IpAddr::V6(v6)) => {
                resp.add_answer(hickory_proto::rr::Record::from_rdata(
                    name.clone(),
                    60,
                    RData::AAAA(hickory_proto::rr::rdata::AAAA(v6)),
                ));
            }
            _ => {}
        }
    }
    Ok(Some(resp.to_vec()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ips(list: &[&str]) -> Arc<[IpAddr]> {
        list.iter().map(|ip| ip.parse().unwrap()).collect()
    }

    #[test]
    fn answer_cache_is_bounded_and_evicts_the_soonest_expiry() {
        let cache = AnswerCache::new(CACHE_SHARDS * 2, Some(Duration::ZERO));
        for n in 0..1000 {
            cache.insert(
                &format!("n{n}.test"),
                ips(&["192.0.2.1"]),
                Duration::from_secs(60 + n),
            );
        }
        assert!(cache.len() <= CACHE_SHARDS * 2);
        // The newest names (longest TTL) are the ones kept.
        assert!(cache.get("n999.test").is_some());
        assert!(cache.get("n0.test").is_none());
        // A refresh replaces the answer in place.
        cache.insert("n999.test", ips(&["192.0.2.2"]), Duration::from_secs(1));
        assert_eq!(&*cache.get("n999.test").unwrap().ips, &*ips(&["192.0.2.2"]));
        cache.clear();
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn answer_cache_drops_expired_answers_first() {
        let cache = AnswerCache::new(CACHE_SHARDS, Some(Duration::ZERO));
        // Fill one shard's slot with an expired answer, then a fresh name in the same shard.
        let mut names = (0..).map(|n| format!("e{n}.test"));
        let first = names.next().unwrap();
        cache.insert(&first, ips(&["192.0.2.1"]), Duration::ZERO);
        let shard = |name: &str| std::ptr::from_ref(cache.shard(name));
        let same = names.find(|name| shard(name) == shard(&first)).unwrap();
        cache.insert(&same, ips(&["192.0.2.3"]), Duration::from_secs(60));
        assert!(cache.get(&first).is_none());
        assert!(cache.get(&same).is_some());
    }

    #[test]
    fn system_cache_keeps_answers_briefly_and_failures_shorter() {
        let cache = SystemCache::default();
        assert!(cache.get("a.test").is_none());
        let answer: Vec<IpAddr> = vec!["192.0.2.1".parse().unwrap(); 3];
        cache.insert("A.Test", Some(&answer));
        // Case-insensitive, deduplicated.
        assert_eq!(&*cache.get("a.test").unwrap(), &*ips(&["192.0.2.1"]));
        cache.insert("dead.test", None);
        assert!(cache.get("dead.test").unwrap().is_empty());
        assert!(SYSTEM_NEGATIVE_TTL < SYSTEM_POSITIVE_TTL);
        assert!(SYSTEM_POSITIVE_TTL <= Duration::from_secs(30));
        // `name.` is not `name` to the system resolver (search domains).
        assert!(cache.get("a.test.").is_none());
        cache.clear();
        assert!(cache.get("a.test").is_none());
    }

    #[test]
    fn system_cache_is_bounded() {
        let cache = SystemCache::default();
        let answer: Vec<IpAddr> = vec!["192.0.2.1".parse().unwrap()];
        for n in 0..(SYSTEM_CACHE_LIMIT * 3) {
            cache.insert(&format!("r{n}.test"), Some(&answer));
        }
        assert!(cache.0.len() <= SYSTEM_CACHE_LIMIT + CACHE_SHARDS);
    }
    use hickory_proto::rr::{Record, rdata::A};
    use tokio::net::UdpSocket;

    #[test]
    fn parses_remnawave_doh_object_server() -> Result<()> {
        let config: Config = serde_json::from_str(
            r#"{"servers":[{"address":"https://dns.google/dns-query","skipFallback":false}],"queryStrategy":"UseIPv4"}"#,
        )?;
        assert_eq!(config.servers.len(), 1);
        let ServerConfig::WithDomains(server) = &config.servers[0] else {
            bail!("expected object DNS server");
        };
        assert_eq!(server.address, "https://dns.google/dns-query");
        assert!(!server.skip_fallback);
        assert!(matches!(config.query_strategy, Strategy::UseIPv4));
        Ok(())
    }

    #[test]
    fn parses_doh_url_without_downgrade() -> Result<()> {
        let upstream = HttpsUpstream::parse("https://dns.google/dns-query", None)?;
        assert_eq!(upstream.tls.host, "dns.google");
        assert_eq!(upstream.tls.port, 443);
        assert_eq!(upstream.uri.path(), "/dns-query");
        assert!(HttpsUpstream::parse("http://dns.google/dns-query", None).is_err());
        assert!(HttpsUpstream::parse("https://dns.google/dns-query?secret=1", None).is_err());
        Ok(())
    }
    use std::net::Ipv4Addr;

    #[test]
    fn dot_endpoint_preserves_identity_and_selects_the_port() -> Result<()> {
        let endpoint = TlsUpstream::parse("DNS.Quad9.Net.", None)?;
        assert_eq!(
            (endpoint.host.as_str(), endpoint.port),
            ("dns.quad9.net", 853)
        );
        let endpoint = TlsUpstream::parse("[2620:fe::fe]:8853", None)?;
        assert_eq!(
            (endpoint.host.as_str(), endpoint.port),
            ("2620:fe::fe", 8853)
        );
        assert!(TlsUpstream::parse("dns.quad9.net:853", Some(8853)).is_err());
        assert!(TlsUpstream::parse("dns.quad9.net:0", None).is_err());
        assert!(TlsUpstream::parse("dns.quad9.net/dns-query", None).is_err());
        Ok(())
    }

    async fn reply_once(socket: UdpSocket, ip: Ipv4Addr) -> Result<()> {
        let mut bytes = [0; 512];
        let (size, peer) = socket.recv_from(&mut bytes).await?;
        let mut reply = Message::from_vec(&bytes[..size])?;
        let question = &reply.queries[0];
        assert_eq!(question.query_type(), RecordType::A);
        let answer = Record::from_rdata(question.name().clone(), 60, RData::A(A(ip)));
        reply.metadata.message_type = MessageType::Response;
        reply.add_answer(answer);
        socket.send_to(&reply.to_vec()?, peer).await?;
        Ok(())
    }

    #[tokio::test]
    async fn matched_resolver_precedes_fallback_and_caches_ipv4() -> Result<()> {
        let fallback = UdpSocket::bind("127.0.0.1:0").await?;
        let matched = UdpSocket::bind("127.0.0.1:0").await?;
        let upstream = |socket: &UdpSocket, domains| -> Result<ServerConfig> {
            Ok(ServerConfig::WithDomains(ServerObject {
                address: "127.0.0.1".into(),
                port: Some(socket.local_addr()?.port()),
                domains,
                ..Default::default()
            }))
        };
        let resolver = Resolver::compile(
            Config {
                servers: vec![
                    upstream(&fallback, vec![])?,
                    upstream(&matched, vec!["domain:ru".into()])?,
                ],
                tag: "dns_inbound".into(),
                query_strategy: Strategy::UseIPv4,
                ..Default::default()
            },
            &mut Geodata::default(),
        )?;
        let fallback_ip = Ipv4Addr::new(1, 2, 3, 4);
        let matched_ip = Ipv4Addr::new(4, 3, 2, 1);
        let fallback = tokio::spawn(reply_once(fallback, fallback_ip));
        let matched = tokio::spawn(reply_once(matched, matched_ip));
        let lookup = |name| resolver.lookup(name, false, |_, _| true, |_, _| true);
        assert_eq!(lookup("example.ru").await?, [IpAddr::V4(matched_ip)]);
        assert_eq!(lookup("EXAMPLE.RU.").await?, [IpAddr::V4(matched_ip)]);
        assert_eq!(lookup("example.com").await?, [IpAddr::V4(fallback_ip)]);
        fallback.await??;
        matched.await??;
        Ok(())
    }
}

#[cfg(test)]
mod order_tests {
    use super::*;

    fn asked(extra: serde_json::Value, name: &str) -> Vec<u16> {
        let mut config = serde_json::json!({"servers": [
            {"address": "192.0.2.1", "port": 1},
            {"address": "192.0.2.2", "port": 2, "domains": ["domain:ru"], "tag": "ru-dns"},
            {"address": "192.0.2.3", "port": 3, "skipFallback": true}]});
        config
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let config = serde_json::from_value(config).unwrap();
        let resolver = Resolver::compile(config, &mut Geodata::default()).unwrap();
        resolver
            .order(|server| server.domains.matches(name))
            .iter()
            .map(|server| match server.address {
                ServerAddress::Udp(address) => address.port(),
                _ => 0,
            })
            .collect()
    }

    #[test]
    fn fallback_switches_follow_xray() {
        let none = serde_json::json!({});
        assert_eq!(asked(none.clone(), "a.ru"), [2, 1]);
        assert_eq!(asked(none, "a.com"), [1, 2]);
        let matched = serde_json::json!({"disableFallbackIfMatch": true});
        assert_eq!(asked(matched.clone(), "a.ru"), [2]);
        assert_eq!(asked(matched, "a.com"), [1, 2]);
        assert_eq!(
            asked(serde_json::json!({"disableFallback": true}), "a.com"),
            [1]
        );
    }
}

#[cfg(test)]
mod pool_tests {
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use hickory_proto::rr::{RData, Record, rdata::A};
    use rustls::ServerConfig as RustlsServerConfig;
    use rustls::crypto::Identity;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::net::TcpListener;

    use super::*;

    fn test_tls_configs(
        alpn: Vec<&'static [u8]>,
    ) -> Result<(Arc<RustlsServerConfig>, Arc<ClientConfig>)> {
        let certified = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()])?;
        let cert_der = certified.cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.signing_key.serialize_der(),
        ));
        let provider = Arc::new(rustls_aws_lc_rs::DEFAULT_PROVIDER);
        let identity = Arc::new(Identity::from_cert_chain(vec![cert_der.clone()])?);
        let mut server = RustlsServerConfig::builder(provider.clone())
            .with_no_client_auth()
            .with_single_cert(identity, key_der)?;
        server.alpn_protocols = alpn.iter().copied().map(Into::into).collect();
        let mut roots = RootCertStore::empty();
        roots.add(cert_der)?;
        let mut client = ClientConfig::builder(provider)
            .with_root_certificates(roots)
            .with_no_client_auth()?;
        client.alpn_protocols = alpn.iter().copied().map(Into::into).collect();
        Ok((Arc::new(server), Arc::new(client)))
    }

    fn dns_reply(request: &[u8], ip: Ipv4Addr) -> Result<Vec<u8>> {
        let mut message = Message::from_vec(request)?;
        let query = &message.queries[0];
        let answer = Record::from_rdata(query.name().clone(), 60, RData::A(A(ip)));
        message.metadata.message_type = MessageType::Response;
        message.add_answer(answer);
        Ok(message.to_vec()?)
    }

    #[tokio::test]
    async fn dot_reuses_pooled_tls_connection_across_queries() -> Result<()> {
        let (server_tls, client_tls) = test_tls_configs(Vec::new())?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_srv = accepts.clone();
        let ip = Ipv4Addr::new(10, 20, 30, 40);

        let server_task = tokio::spawn(async move {
            loop {
                let (socket, _) = listener.accept().await?;
                accepts_srv.fetch_add(1, Ordering::Relaxed);
                let tls = server_tls.clone();
                tokio::spawn(async move {
                    let mut stream =
                        TlsStream::accept_masked(socket, tls, Vec::new(), None).await?;
                    loop {
                        let mut len_buf = [0u8; 2];
                        if stream.read_exact(&mut len_buf).await.is_err() {
                            break;
                        }
                        let len = u16::from_be_bytes(len_buf) as usize;
                        let mut req = vec![0u8; len];
                        stream.read_exact(&mut req).await?;
                        let resp = dns_reply(&req, ip)?;
                        stream.write_all(&(resp.len() as u16).to_be_bytes()).await?;
                        stream.write_all(&resp).await?;
                        stream.flush().await?;
                    }
                    Ok::<_, anyhow::Error>(())
                });
            }
            #[allow(unreachable_code)]
            Ok::<_, anyhow::Error>(())
        });

        let config = Config {
            servers: vec![ServerConfig::Address(format!("tls://127.0.0.1:{port}"))],
            tag: "dns".into(),
            disable_cache: true,
            query_strategy: Strategy::UseIPv4,
            ..Default::default()
        };
        let mut resolver = Resolver::compile(config, &mut Geodata::default())?;
        resolver.tls = Some(client_tls);

        for name in ["a.test", "b.test", "c.test"] {
            assert_eq!(
                resolver
                    .lookup(name, false, |_, _| true, |_, _| true)
                    .await?,
                [IpAddr::V4(ip)]
            );
        }
        assert_eq!(accepts.load(Ordering::Relaxed), 1);
        server_task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn doh_reuses_pooled_h2_connection_across_queries() -> Result<()> {
        let (server_tls, client_tls) = test_tls_configs(vec![b"h2"])?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_srv = accepts.clone();
        let ip = Ipv4Addr::new(10, 20, 30, 41);

        let server_task = tokio::spawn(async move {
            loop {
                let (socket, _) = listener.accept().await?;
                accepts_srv.fetch_add(1, Ordering::Relaxed);
                let tls = server_tls.clone();
                tokio::spawn(async move {
                    let stream = TlsStream::accept_masked(socket, tls, Vec::new(), None).await?;
                    let mut conn = h2::server::handshake(stream).await?;
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        let mut body = req.into_body();
                        let mut data = Vec::new();
                        while let Some(chunk) = body.data().await {
                            data.extend_from_slice(&chunk?);
                        }
                        let reply = dns_reply(&data, ip)?;
                        let resp = http::Response::builder().status(200).body(())?;
                        let mut send = respond.send_response(resp, false)?;
                        send.send_data(reply.into(), true)?;
                    }
                    Ok::<_, anyhow::Error>(())
                });
            }
            #[allow(unreachable_code)]
            Ok::<_, anyhow::Error>(())
        });

        let config = Config {
            servers: vec![ServerConfig::Address(format!(
                "https://127.0.0.1:{port}/dns-query"
            ))],
            tag: "dns".into(),
            disable_cache: true,
            query_strategy: Strategy::UseIPv4,
            ..Default::default()
        };
        let mut resolver = Resolver::compile(config, &mut Geodata::default())?;
        resolver.doh_tls = Some(client_tls);

        for name in ["a.test", "b.test", "c.test"] {
            assert_eq!(
                resolver
                    .lookup(name, false, |_, _| true, |_, _| true)
                    .await?,
                [IpAddr::V4(ip)]
            );
        }
        assert_eq!(accepts.load(Ordering::Relaxed), 1);
        server_task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn dot_and_doh_reconnect_after_server_closes_idle_connection() -> Result<()> {
        let (dot_srv_tls, dot_cli_tls) = test_tls_configs(Vec::new())?;
        let dot_listener = TcpListener::bind("127.0.0.1:0").await?;
        let dot_port = dot_listener.local_addr()?.port();
        let dot_accepts = Arc::new(AtomicUsize::new(0));
        let dot_accepts_srv = dot_accepts.clone();
        let dot_ip = Ipv4Addr::new(10, 20, 30, 42);
        let dot_task = tokio::spawn(async move {
            loop {
                let (socket, _) = dot_listener.accept().await?;
                dot_accepts_srv.fetch_add(1, Ordering::Relaxed);
                let tls = dot_srv_tls.clone();
                tokio::spawn(async move {
                    let mut stream =
                        TlsStream::accept_masked(socket, tls, Vec::new(), None).await?;
                    let mut len_buf = [0u8; 2];
                    stream.read_exact(&mut len_buf).await?;
                    let len = u16::from_be_bytes(len_buf) as usize;
                    let mut req = vec![0u8; len];
                    stream.read_exact(&mut req).await?;
                    let resp = dns_reply(&req, dot_ip)?;
                    stream.write_all(&(resp.len() as u16).to_be_bytes()).await?;
                    stream.write_all(&resp).await?;
                    stream.shutdown().await?;
                    Ok::<_, anyhow::Error>(())
                });
            }
            #[allow(unreachable_code)]
            Ok::<_, anyhow::Error>(())
        });

        let mut dot_resolver = Resolver::compile(
            Config {
                servers: vec![ServerConfig::Address(format!("tls://127.0.0.1:{dot_port}"))],
                tag: "dns".into(),
                disable_cache: true,
                query_strategy: Strategy::UseIPv4,
                ..Default::default()
            },
            &mut Geodata::default(),
        )?;
        dot_resolver.tls = Some(dot_cli_tls);
        assert_eq!(
            dot_resolver
                .lookup("one.test", false, |_, _| true, |_, _| true)
                .await?,
            [IpAddr::V4(dot_ip)]
        );
        // Yield briefly so the server FIN reaches the socket before the second query.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(
            dot_resolver
                .lookup("two.test", false, |_, _| true, |_, _| true)
                .await?,
            [IpAddr::V4(dot_ip)]
        );
        assert_eq!(dot_accepts.load(Ordering::Relaxed), 2);
        dot_task.abort();

        let (doh_srv_tls, doh_cli_tls) = test_tls_configs(vec![b"h2"])?;
        let doh_listener = TcpListener::bind("127.0.0.1:0").await?;
        let doh_port = doh_listener.local_addr()?.port();
        let doh_accepts = Arc::new(AtomicUsize::new(0));
        let doh_accepts_srv = doh_accepts.clone();
        let doh_ip = Ipv4Addr::new(10, 20, 30, 43);
        let doh_task = tokio::spawn(async move {
            loop {
                let (socket, _) = doh_listener.accept().await?;
                doh_accepts_srv.fetch_add(1, Ordering::Relaxed);
                let tls = doh_srv_tls.clone();
                tokio::spawn(async move {
                    let stream = TlsStream::accept_masked(socket, tls, Vec::new(), None).await?;
                    let mut conn = h2::server::handshake(stream).await?;
                    if let Some(Ok((req, mut respond))) = conn.accept().await {
                        let mut body = req.into_body();
                        let mut data = Vec::new();
                        while let Some(chunk) = body.data().await {
                            data.extend_from_slice(&chunk?);
                        }
                        let reply = dns_reply(&data, doh_ip)?;
                        let resp = http::Response::builder().status(200).body(())?;
                        let mut send = respond.send_response(resp, false)?;
                        send.send_data(reply.into(), true)?;
                        conn.graceful_shutdown();
                        while conn.accept().await.is_some() {}
                    }
                    Ok::<_, anyhow::Error>(())
                });
            }
            #[allow(unreachable_code)]
            Ok::<_, anyhow::Error>(())
        });

        let mut doh_resolver = Resolver::compile(
            Config {
                servers: vec![ServerConfig::Address(format!(
                    "https://127.0.0.1:{doh_port}/dns-query"
                ))],
                tag: "dns".into(),
                disable_cache: true,
                query_strategy: Strategy::UseIPv4,
                ..Default::default()
            },
            &mut Geodata::default(),
        )?;
        doh_resolver.doh_tls = Some(doh_cli_tls);
        assert_eq!(
            doh_resolver
                .lookup("one.test", false, |_, _| true, |_, _| true)
                .await?,
            [IpAddr::V4(doh_ip)]
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(
            doh_resolver
                .lookup("two.test", false, |_, _| true, |_, _| true)
                .await?,
            [IpAddr::V4(doh_ip)]
        );
        assert_eq!(doh_accepts.load(Ordering::Relaxed), 2);
        doh_task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn static_hosts_resolve_ips_and_aliases() -> Result<()> {
        let config: Config = serde_json::from_value(serde_json::json!({
            "hosts": {
                "dns.google": ["8.8.8.8", "2001:4860:4860::8888"],
                "domain:alias.test": "dns.google",
                "single.test": "1.1.1.1"
            }
        }))?;
        let resolver = Resolver::compile(config, &mut Geodata::default())?;
        assert_eq!(
            resolver
                .lookup("dns.google", false, |_, _| true, |_, _| true)
                .await?,
            vec![
                "8.8.8.8".parse::<IpAddr>()?,
                "2001:4860:4860::8888".parse::<IpAddr>()?,
            ]
        );
        assert_eq!(
            resolver
                .lookup("dns.google", true, |_, _| true, |_, _| true)
                .await?,
            vec!["8.8.8.8".parse::<IpAddr>()?]
        );
        assert_eq!(
            resolver
                .lookup("sub.alias.test", true, |_, _| true, |_, _| true)
                .await?,
            vec!["8.8.8.8".parse::<IpAddr>()?]
        );
        assert_eq!(
            resolver
                .lookup("single.test", false, |_, _| true, |_, _| true)
                .await?,
            vec!["1.1.1.1".parse::<IpAddr>()?]
        );
        Ok(())
    }
}

#[cfg(test)]
mod doq_tests {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use hickory_proto::rr::{
        RData, Record,
        rdata::{A, AAAA},
    };
    use quinn::crypto::rustls::QuicServerConfig;
    use quinn::rustls as quic_tls;
    use quinn::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    use super::*;

    fn test_doq_configs(
        allow_early_data: bool,
    ) -> Result<(
        quinn::ServerConfig,
        quinn::ClientConfig,
        rcgen::CertifiedKey<rcgen::KeyPair>,
    )> {
        let certified = rcgen::generate_simple_self_signed(vec![
            "127.0.0.1".into(),
            "::1".into(),
            "localhost".into(),
        ])?;
        let server = build_server_config_from_cert(&certified, allow_early_data)?;
        let mut roots = quic_tls::RootCertStore::empty();
        roots.add(certified.cert.der().clone())?;
        let client = build_doq_client_config(roots)?;
        Ok((server, client, certified))
    }

    fn build_server_config_from_cert(
        certified: &rcgen::CertifiedKey<rcgen::KeyPair>,
        allow_early_data: bool,
    ) -> Result<quinn::ServerConfig> {
        let cert_der = certified.cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.signing_key.serialize_der(),
        ));
        let provider = Arc::new(quic_tls::crypto::aws_lc_rs::default_provider());
        let mut server_tls = quic_tls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&quic_tls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)?;
        server_tls.alpn_protocols = vec![b"doq".to_vec()];
        server_tls.max_early_data_size = if allow_early_data { u32::MAX } else { 0 };
        let quic_server = QuicServerConfig::try_from(server_tls)?;
        let mut server = quinn::ServerConfig::with_crypto(Arc::new(quic_server));
        let mut transport = quinn::TransportConfig::default();
        transport
            .max_idle_timeout(Some(Duration::from_secs(30).try_into()?))
            .max_concurrent_bidi_streams(100u32.into());
        server.transport_config(Arc::new(transport));
        Ok(server)
    }

    struct DoqServerState {
        accepts: AtomicUsize,
        streams: AtomicUsize,
        alpns: Mutex<Vec<Option<Vec<u8>>>>,
        query_ids: Mutex<Vec<u16>>,
        subnets: Mutex<Vec<Option<ClientSubnet>>>,
    }

    impl DoqServerState {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                accepts: AtomicUsize::new(0),
                streams: AtomicUsize::new(0),
                alpns: Mutex::default(),
                query_ids: Mutex::default(),
                subnets: Mutex::default(),
            })
        }
    }

    struct TestDoqServer {
        addr: SocketAddr,
        endpoint: quinn::Endpoint,
        state: Arc<DoqServerState>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for TestDoqServer {
        fn drop(&mut self) {
            self.task.abort();
            self.endpoint.close(DOQ_NO_ERROR.into(), b"shutdown");
        }
    }

    fn spawn_doq_server<F>(
        bind: SocketAddr,
        server_config: quinn::ServerConfig,
        close_after_streams: Option<usize>,
        responder: F,
    ) -> Result<TestDoqServer>
    where
        F: Fn(&str, RecordType) -> (Option<Ipv4Addr>, Option<Ipv6Addr>) + Send + Sync + 'static,
    {
        let endpoint = quinn::Endpoint::server(server_config, bind)?;
        let addr = endpoint.local_addr()?;
        let state = DoqServerState::new();
        let state_srv = state.clone();
        let endpoint_srv = endpoint.clone();
        let responder = Arc::new(responder);

        let task = tokio::spawn(async move {
            while let Some(incoming) = endpoint_srv.accept().await {
                let state = state_srv.clone();
                let responder = responder.clone();
                tokio::spawn(async move {
                    let Ok(connecting) = incoming.accept() else {
                        return;
                    };
                    let conn = match connecting.into_0rtt() {
                        Ok((conn, _established)) => conn,
                        Err(connecting) => match connecting.await {
                            Ok(conn) => conn,
                            Err(_) => return,
                        },
                    };
                    state.accepts.fetch_add(1, Ordering::Relaxed);
                    let alpn = conn
                        .handshake_data()
                        .and_then(|data| {
                            data.downcast::<quinn::crypto::rustls::HandshakeData>().ok()
                        })
                        .and_then(|hd| hd.protocol);
                    state.alpns.lock().unwrap().push(alpn);

                    let mut handled_on_conn = 0usize;
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        let mut len_buf = [0u8; 2];
                        if recv.read_exact(&mut len_buf).await.is_err() {
                            break;
                        }
                        let len = usize::from(u16::from_be_bytes(len_buf));
                        let mut req = vec![0u8; len];
                        if recv.read_exact(&mut req).await.is_err() {
                            break;
                        }
                        let Ok(mut msg) = Message::from_vec(&req) else {
                            break;
                        };
                        state.streams.fetch_add(1, Ordering::Relaxed);
                        state.query_ids.lock().unwrap().push(msg.metadata.id);
                        let subnet = msg.edns.as_ref().and_then(|edns| {
                            edns.options().as_ref().iter().find_map(|(_, opt)| {
                                if let EdnsOption::Subnet(subnet) = opt {
                                    Some(*subnet)
                                } else {
                                    None
                                }
                            })
                        });
                        state.subnets.lock().unwrap().push(subnet);

                        let Some(question) = msg.queries.first().cloned() else {
                            break;
                        };
                        let qname = question.name().to_utf8();
                        let qname_trimmed = qname.trim_end_matches('.');
                        let qtype = question.query_type();
                        let (v4, v6) = responder(qname_trimmed, qtype);
                        msg.metadata.message_type = MessageType::Response;
                        msg.metadata.recursion_available = true;
                        msg.metadata.response_code = ResponseCode::NoError;
                        match qtype {
                            RecordType::A => {
                                if let Some(ip) = v4 {
                                    msg.add_answer(Record::from_rdata(
                                        question.name().clone(),
                                        60,
                                        RData::A(A(ip)),
                                    ));
                                }
                            }
                            RecordType::AAAA => {
                                if let Some(ip) = v6 {
                                    msg.add_answer(Record::from_rdata(
                                        question.name().clone(),
                                        60,
                                        RData::AAAA(AAAA(ip)),
                                    ));
                                }
                            }
                            _ => {}
                        }
                        let Ok(resp) = msg.to_vec() else {
                            break;
                        };
                        let mut framed = Vec::with_capacity(2 + resp.len());
                        framed.extend_from_slice(&(resp.len() as u16).to_be_bytes());
                        framed.extend_from_slice(&resp);
                        if send.write_all(&framed).await.is_err() {
                            break;
                        }
                        let _ = send.finish();

                        handled_on_conn += 1;
                        if close_after_streams.is_some_and(|limit| handled_on_conn >= limit) {
                            // Wait briefly so the response stream flushes before CONNECTION_CLOSE.
                            tokio::time::sleep(Duration::from_millis(15)).await;
                            conn.close(DOQ_NO_ERROR.into(), b"test-close");
                            break;
                        }
                    }
                });
            }
        });

        Ok(TestDoqServer {
            addr,
            endpoint,
            state,
            task,
        })
    }

    #[test]
    fn parses_doq_urls_and_object_servers() -> Result<()> {
        let host = QuicUpstream::parse("DNS.AdGuard-DNS.com.", None, false)?;
        assert_eq!(
            (host.host.as_str(), host.port, host.local),
            ("dns.adguard-dns.com", 853, false)
        );

        let with_path = QuicUpstream::parse("dns.nextdns.io:8853/dns-query", None, true)?;
        assert_eq!(
            (with_path.host.as_str(), with_path.port, with_path.local),
            ("dns.nextdns.io", 8853, true)
        );

        let trailing_slash = QuicUpstream::parse("94.140.14.14/", None, false)?;
        assert_eq!(
            (trailing_slash.host.as_str(), trailing_slash.port),
            ("94.140.14.14", 853)
        );

        let v4_port = QuicUpstream::parse("127.0.0.1", Some(8853), true)?;
        assert_eq!((v4_port.host.as_str(), v4_port.port), ("127.0.0.1", 8853));

        let v4_same_port = QuicUpstream::parse("127.0.0.1:8853", Some(8853), false)?;
        assert_eq!(
            (v4_same_port.host.as_str(), v4_same_port.port),
            ("127.0.0.1", 8853)
        );

        let v6_default = QuicUpstream::parse("[::1]", None, true)?;
        assert_eq!((v6_default.host.as_str(), v6_default.port), ("::1", 853));

        let v6_port = QuicUpstream::parse("[2620:fe::fe]:8853/dns-query", None, false)?;
        assert_eq!((v6_port.host.as_str(), v6_port.port), ("2620:fe::fe", 8853));

        let v6_bare = QuicUpstream::parse("2620:fe::fe", None, false)?;
        assert_eq!((v6_bare.host.as_str(), v6_bare.port), ("2620:fe::fe", 853));

        // Invalid DoQ endpoints
        assert!(QuicUpstream::parse("dns.adguard-dns.com:853", Some(8853), false).is_err());
        assert!(QuicUpstream::parse("dns.adguard-dns.com:0", None, false).is_err());
        assert!(QuicUpstream::parse("dns.adguard-dns.com", Some(0), false).is_err());
        assert!(QuicUpstream::parse("", None, false).is_err());
        assert!(QuicUpstream::parse("/dns-query", None, false).is_err());
        assert!(QuicUpstream::parse("[::1", None, false).is_err());
        assert!(QuicUpstream::parse("dns.adguard-dns.com?foo=bar", None, false).is_err());
        assert!(QuicUpstream::parse("dns.adguard-dns.com/path#frag", None, false).is_err());

        // Full object config parsing with all DNS options
        let config: Config = serde_json::from_str(
            r#"{
                "servers": [
                    "quic://dns.adguard-dns.com",
                    {
                        "address": "quic+local://[::1]",
                        "port": 8853,
                        "domains": ["domain:example.org"],
                        "expectIPs": ["10.0.0.0/8"],
                        "skipFallback": true,
                        "clientIp": "203.0.113.5",
                        "disableCache": true,
                        "tag": "doq-local"
                    }
                ],
                "queryStrategy": "UseIP"
            }"#,
        )?;
        let resolver = Resolver::compile(config, &mut Geodata::default())?;
        assert_eq!(resolver.servers.len(), 2);
        assert!(resolver.doq.is_some());
        match &resolver.servers[0].address {
            ServerAddress::Quic(u) => {
                assert_eq!(u.host, "dns.adguard-dns.com");
                assert_eq!(u.port, 853);
                assert!(!u.local);
            }
            _ => bail!("expected Quic upstream for first server"),
        }
        match &resolver.servers[1].address {
            ServerAddress::Quic(u) => {
                assert_eq!(u.host, "::1");
                assert_eq!(u.port, 8853);
                assert!(u.local);
            }
            _ => bail!("expected Quic upstream for second server"),
        }
        assert!(resolver.servers[1].skip_fallback);
        assert!(resolver.servers[1].disable_cache);
        assert_eq!(resolver.servers[1].tag, "doq-local");
        assert!(resolver.servers[1].client_subnet.is_some());
        assert_eq!(resolver.servers[1].expect_ips.len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn doq_a_and_aaaa_wire_protocol_alpn_and_local_routing() -> Result<()> {
        let (server_cfg, client_cfg, _) = test_doq_configs(false)?;
        let ip4 = Ipv4Addr::new(10, 42, 0, 1);
        let ip6 = "2001:db8:42::1".parse::<Ipv6Addr>()?;
        let srv = spawn_doq_server("127.0.0.1:0".parse()?, server_cfg, None, move |_, _| {
            (Some(ip4), Some(ip6))
        })?;

        // 1. quic+local:// resolves both A and AAAA and bypasses allow_udp = false.
        let mut local_resolver = Resolver::compile(
            Config {
                servers: vec![ServerConfig::Address(format!(
                    "quic+local://127.0.0.1:{}",
                    srv.addr.port()
                ))],
                disable_cache: true,
                query_strategy: Strategy::UseIP,
                ..Default::default()
            },
            &mut Geodata::default(),
        )?;
        local_resolver.doq = Some(client_cfg.clone());

        let ips = local_resolver
            .lookup("dual.test", false, |_, _| false, |_, _| false)
            .await?;
        assert_eq!(ips, vec![IpAddr::V4(ip4), IpAddr::V6(ip6)]);

        // Verify ALPN "doq" and RFC 9250 §4.2.1 Message ID == 0.
        let alpns = srv.state.alpns.lock().unwrap().clone();
        assert!(!alpns.is_empty());
        assert!(
            alpns
                .iter()
                .all(|a| a.as_deref() == Some(b"doq".as_slice()))
        );
        let ids = srv.state.query_ids.lock().unwrap().clone();
        assert_eq!(ids.len(), 2);
        assert!(ids.iter().all(|&id| id == 0));

        // 2. quic:// respects allow_udp routing policy.
        let mut routed_resolver = Resolver::compile(
            Config {
                servers: vec![ServerConfig::Address(format!(
                    "quic://127.0.0.1:{}",
                    srv.addr.port()
                ))],
                disable_cache: true,
                query_strategy: Strategy::UseIPv4,
                ..Default::default()
            },
            &mut Geodata::default(),
        )?;
        routed_resolver.doq = Some(client_cfg);

        assert!(
            routed_resolver
                .lookup("blocked.test", false, |_, _| false, |_, _| true)
                .await
                .is_err()
        );
        assert_eq!(
            routed_resolver
                .lookup("allowed.test", false, |_, _| true, |_, _| false)
                .await?,
            vec![IpAddr::V4(ip4)]
        );
        Ok(())
    }

    #[tokio::test]
    async fn doq_reuses_connection_across_sequential_and_concurrent_queries() -> Result<()> {
        let (server_cfg, client_cfg, _) = test_doq_configs(false)?;
        let ip4 = Ipv4Addr::new(10, 42, 1, 1);
        let ip6 = "2001:db8:42::2".parse::<Ipv6Addr>()?;
        let srv = spawn_doq_server("127.0.0.1:0".parse()?, server_cfg, None, move |_, _| {
            (Some(ip4), Some(ip6))
        })?;

        let mut resolver = Resolver::compile(
            Config {
                servers: vec![ServerConfig::Address(format!(
                    "quic+local://127.0.0.1:{}",
                    srv.addr.port()
                ))],
                disable_cache: true,
                query_strategy: Strategy::UseIP,
                ..Default::default()
            },
            &mut Geodata::default(),
        )?;
        resolver.doq = Some(client_cfg);

        // Concurrent cold-start queries (each issuing A + AAAA = 6 streams total) must coalesce onto 1 QUIC connection.
        let (r1, r2, r3) = tokio::join!(
            resolver.lookup("c1.test", false, |_, _| true, |_, _| true),
            resolver.lookup("c2.test", false, |_, _| true, |_, _| true),
            resolver.lookup("c3.test", false, |_, _| true, |_, _| true),
        );
        for res in [r1, r2, r3] {
            assert_eq!(res?, vec![IpAddr::V4(ip4), IpAddr::V6(ip6)]);
        }

        // Sequential queries reuse the same connection.
        for name in ["s1.test", "s2.test"] {
            assert_eq!(
                resolver
                    .lookup(name, true, |_, _| true, |_, _| true)
                    .await?,
                vec![IpAddr::V4(ip4)]
            );
        }

        assert_eq!(srv.state.accepts.load(Ordering::Relaxed), 1);
        assert_eq!(srv.state.streams.load(Ordering::Relaxed), 8);
        Ok(())
    }

    #[tokio::test]
    async fn doq_reconnects_after_server_closes_connection() -> Result<()> {
        let (server_cfg, client_cfg, _) = test_doq_configs(false)?;
        let ip = Ipv4Addr::new(10, 42, 2, 1);
        let srv = spawn_doq_server("127.0.0.1:0".parse()?, server_cfg, Some(1), move |_, _| {
            (Some(ip), None)
        })?;

        let mut resolver = Resolver::compile(
            Config {
                servers: vec![ServerConfig::Address(format!(
                    "quic://127.0.0.1:{}",
                    srv.addr.port()
                ))],
                disable_cache: true,
                query_strategy: Strategy::UseIPv4,
                ..Default::default()
            },
            &mut Geodata::default(),
        )?;
        resolver.doq = Some(client_cfg);

        assert_eq!(
            resolver
                .lookup("first.test", false, |_, _| true, |_, _| true)
                .await?,
            vec![IpAddr::V4(ip)]
        );
        // Wait for server CONNECTION_CLOSE to reach client.
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(
            resolver
                .lookup("second.test", false, |_, _| true, |_, _| true)
                .await?,
            vec![IpAddr::V4(ip)]
        );

        assert_eq!(srv.state.accepts.load(Ordering::Relaxed), 2);
        assert_eq!(srv.state.streams.load(Ordering::Relaxed), 2);
        Ok(())
    }

    #[tokio::test]
    async fn doq_zero_rtt_resumption_and_rejection_fallback() -> Result<()> {
        let (server_cfg_0rtt, client_cfg, certified) = test_doq_configs(true)?;
        let ip = Ipv4Addr::new(10, 42, 3, 1);
        let srv = spawn_doq_server(
            "127.0.0.1:0".parse()?,
            server_cfg_0rtt,
            Some(1),
            move |_, _| (Some(ip), None),
        )?;

        let mut resolver = Resolver::compile(
            Config {
                servers: vec![ServerConfig::Address(format!(
                    "quic+local://127.0.0.1:{}",
                    srv.addr.port()
                ))],
                disable_cache: true,
                query_strategy: Strategy::UseIPv4,
                ..Default::default()
            },
            &mut Geodata::default(),
        )?;
        resolver.doq = Some(client_cfg);

        // Connection #1: full 1-RTT handshake; server issues a 0-RTT-capable NewSessionTicket and then closes.
        assert_eq!(
            resolver
                .lookup("ticket.test", false, |_, _| true, |_, _| true)
                .await?,
            vec![IpAddr::V4(ip)]
        );
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Connection #2: resumes via 0-RTT and server accepts early data.
        assert_eq!(
            resolver
                .lookup("zero-rtt-ok.test", false, |_, _| true, |_, _| true)
                .await?,
            vec![IpAddr::V4(ip)]
        );
        tokio::time::sleep(Duration::from_millis(50)).await;

        let upstream = match &resolver.servers[0].address {
            ServerAddress::Quic(u) => u,
            _ => bail!("expected Quic upstream"),
        };
        assert_eq!(srv.state.accepts.load(Ordering::Relaxed), 2);
        assert!(
            upstream.zero_rtt_accepted.load(Ordering::Relaxed) >= 1,
            "expected 0-RTT resumption to be accepted on reconnect"
        );

        // Swap server config to a fresh config with max_early_data_size = 0 (rejects 0-RTT).
        let reject_cfg = build_server_config_from_cert(&certified, false)?;
        srv.endpoint.set_server_config(Some(reject_cfg));

        // Connection #3: client attempts 0-RTT with cached ticket, server rejects 0-RTT,
        // client cleanly retries over the established 1-RTT connection.
        assert_eq!(
            resolver
                .lookup("zero-rtt-reject.test", false, |_, _| true, |_, _| true)
                .await?,
            vec![IpAddr::V4(ip)]
        );
        assert_eq!(srv.state.accepts.load(Ordering::Relaxed), 3);
        assert!(
            upstream.zero_rtt_rejected.load(Ordering::Relaxed) >= 1,
            "expected 0-RTT rejection fallback to be exercised"
        );
        Ok(())
    }

    #[tokio::test]
    async fn doq_sends_client_ip_edns_subnet() -> Result<()> {
        let (server_cfg, client_cfg, _) = test_doq_configs(false)?;
        let ip = Ipv4Addr::new(10, 42, 4, 1);
        let srv = spawn_doq_server("127.0.0.1:0".parse()?, server_cfg, None, move |_, _| {
            (Some(ip), None)
        })?;

        let config: Config = serde_json::from_value(serde_json::json!({
            "clientIp": "198.51.100.7",
            "disableCache": true,
            "queryStrategy": "UseIPv4",
            "servers": [
                {
                    "address": format!("quic+local://127.0.0.1:{}", srv.addr.port())
                },
                {
                    "address": format!("quic+local://127.0.0.1:{}", srv.addr.port()),
                    "domains": ["domain:override.test"],
                    "clientIp": "203.0.113.42"
                }
            ]
        }))?;
        let mut resolver = Resolver::compile(config, &mut Geodata::default())?;
        resolver.doq = Some(client_cfg);

        assert_eq!(
            resolver
                .lookup("sub.override.test", false, |_, _| true, |_, _| true)
                .await?,
            vec![IpAddr::V4(ip)]
        );
        assert_eq!(
            resolver
                .lookup("default.test", false, |_, _| true, |_, _| true)
                .await?,
            vec![IpAddr::V4(ip)]
        );

        let subnets = srv.state.subnets.lock().unwrap().clone();
        assert_eq!(subnets.len(), 2);
        let s0 = subnets[0].expect("expected server-level ECS option");
        // RFC 7871 §6 masks host bits beyond source_prefix (/24) on the wire.
        assert_eq!(s0.addr(), IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)));
        assert_eq!(s0.source_prefix(), 24);
        let s1 = subnets[1].expect("expected global clientIp ECS option");
        assert_eq!(s1.addr(), IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)));
        assert_eq!(s1.source_prefix(), 24);
        Ok(())
    }

    #[tokio::test]
    async fn doq_domains_expect_ips_and_skip_fallback() -> Result<()> {
        let certified = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()])?;
        let mut roots = quic_tls::RootCertStore::empty();
        roots.add(certified.cert.der().clone())?;
        let client_cfg = build_doq_client_config(roots)?;

        let fallback_ip = Ipv4Addr::new(198, 51, 100, 10);
        let special_ok_ip = Ipv4Addr::new(10, 99, 1, 1);
        let special_bad_ip = Ipv4Addr::new(192, 0, 2, 99);
        let skip_ip = Ipv4Addr::new(10, 88, 1, 1);

        let fallback_srv = spawn_doq_server(
            "127.0.0.1:0".parse()?,
            build_server_config_from_cert(&certified, false)?,
            None,
            move |_, _| (Some(fallback_ip), None),
        )?;
        let special_srv = spawn_doq_server(
            "127.0.0.1:0".parse()?,
            build_server_config_from_cert(&certified, false)?,
            None,
            move |name, _| {
                if name.starts_with("ok.") {
                    (Some(special_ok_ip), None)
                } else {
                    (Some(special_bad_ip), None)
                }
            },
        )?;
        let skip_srv = spawn_doq_server(
            "127.0.0.1:0".parse()?,
            build_server_config_from_cert(&certified, false)?,
            None,
            move |_, _| (Some(skip_ip), None),
        )?;

        let config: Config = serde_json::from_value(serde_json::json!({
            "disableCache": true,
            "queryStrategy": "UseIPv4",
            "servers": [
                {
                    "address": format!("quic+local://127.0.0.1:{}", fallback_srv.addr.port())
                },
                {
                    "address": format!("quic+local://127.0.0.1:{}", special_srv.addr.port()),
                    "domains": ["domain:special.test"],
                    "expectIPs": ["10.99.0.0/16"]
                },
                {
                    "address": format!("quic+local://127.0.0.1:{}", skip_srv.addr.port()),
                    "domains": ["domain:only.test"],
                    "skipFallback": true
                }
            ]
        }))?;
        let mut resolver = Resolver::compile(config, &mut Geodata::default())?;
        resolver.doq = Some(client_cfg);

        // Matches special_srv and satisfies expectIPs.
        assert_eq!(
            resolver
                .lookup("ok.special.test", false, |_, _| true, |_, _| true)
                .await?,
            vec![IpAddr::V4(special_ok_ip)]
        );
        // Matches special_srv, fails expectIPs -> falls back to fallback_srv (skipping skip_srv).
        assert_eq!(
            resolver
                .lookup("mismatch.special.test", false, |_, _| true, |_, _| true)
                .await?,
            vec![IpAddr::V4(fallback_ip)]
        );
        // Unmatched domain uses fallback_srv and never queries skip_srv.
        assert_eq!(
            resolver
                .lookup("general.test", false, |_, _| true, |_, _| true)
                .await?,
            vec![IpAddr::V4(fallback_ip)]
        );
        assert_eq!(skip_srv.state.streams.load(Ordering::Relaxed), 0);

        // Domain explicitly matching skip_srv still queries it.
        assert_eq!(
            resolver
                .lookup("a.only.test", false, |_, _| true, |_, _| true)
                .await?,
            vec![IpAddr::V4(skip_ip)]
        );
        assert_eq!(skip_srv.state.streams.load(Ordering::Relaxed), 1);
        Ok(())
    }

    #[tokio::test]
    async fn doq_hostname_bootstrap_ipv6_and_reset_pools() -> Result<()> {
        let (server_cfg, client_cfg, certified) = test_doq_configs(false)?;
        let ip = Ipv4Addr::new(10, 42, 5, 1);
        let srv = spawn_doq_server("127.0.0.1:0".parse()?, server_cfg, None, move |_, _| {
            (Some(ip), None)
        })?;

        // Hostname bootstrap ("localhost") resolves via system DNS without recursing into Resolver.
        let mut resolver = Resolver::compile(
            Config {
                servers: vec![ServerConfig::Address(format!(
                    "quic+local://localhost:{}",
                    srv.addr.port()
                ))],
                disable_cache: true,
                query_strategy: Strategy::UseIPv4,
                ..Default::default()
            },
            &mut Geodata::default(),
        )?;
        resolver.doq = Some(client_cfg.clone());

        assert_eq!(
            resolver
                .lookup("boot1.test", false, |_, _| true, |_, _| true)
                .await?,
            vec![IpAddr::V4(ip)]
        );
        assert_eq!(srv.state.accepts.load(Ordering::Relaxed), 1);

        // reset_pools() closes the pooled QUIC connection so the next query establishes a new one.
        resolver.reset_pools();
        assert_eq!(
            resolver
                .lookup("boot2.test", false, |_, _| true, |_, _| true)
                .await?,
            vec![IpAddr::V4(ip)]
        );
        assert_eq!(srv.state.accepts.load(Ordering::Relaxed), 2);

        // IPv6 loopback test when IPv6 is enabled on the host.
        if let Ok(srv6) = spawn_doq_server(
            "[::1]:0".parse()?,
            build_server_config_from_cert(&certified, false)?,
            None,
            move |_, _| (Some(ip), None),
        ) {
            let mut resolver6 = Resolver::compile(
                Config {
                    servers: vec![ServerConfig::Address(format!(
                        "quic+local://[::1]:{}",
                        srv6.addr.port()
                    ))],
                    disable_cache: true,
                    query_strategy: Strategy::UseIPv4,
                    ..Default::default()
                },
                &mut Geodata::default(),
            )?;
            resolver6.doq = Some(client_cfg);
            assert_eq!(
                resolver6
                    .lookup("v6.test", false, |_, _| true, |_, _| true)
                    .await?,
                vec![IpAddr::V4(ip)]
            );
            assert_eq!(srv6.state.accepts.load(Ordering::Relaxed), 1);
        }
        Ok(())
    }

    #[tokio::test]
    async fn doq_on_network_changed_rebinds_and_flushes_cache_fast() -> Result<()> {
        let (server_cfg, client_cfg, _certified) = test_doq_configs(false)?;
        let ip = Ipv4Addr::new(10, 42, 9, 1);
        let srv = spawn_doq_server("127.0.0.1:0".parse()?, server_cfg, None, move |_, _| {
            (Some(ip), None)
        })?;

        let mut resolver = Resolver::compile(
            Config {
                servers: vec![ServerConfig::Address(format!(
                    "quic+local://127.0.0.1:{}",
                    srv.addr.port()
                ))],
                disable_cache: false,
                query_strategy: Strategy::UseIPv4,
                ..Default::default()
            },
            &mut Geodata::default(),
        )?;
        resolver.doq = Some(client_cfg);

        // First query establishes DoQ connection and populates cache.
        assert_eq!(
            resolver
                .lookup("fastrebind.test", false, |_, _| true, |_, _| true)
                .await?,
            vec![IpAddr::V4(ip)]
        );
        assert_eq!(srv.state.streams.load(Ordering::Relaxed), 1);

        // Cached lookup hits cache (no extra stream).
        assert_eq!(
            resolver
                .lookup("fastrebind.test", false, |_, _| true, |_, _| true)
                .await?,
            vec![IpAddr::V4(ip)]
        );
        assert_eq!(srv.state.streams.load(Ordering::Relaxed), 1);

        // Network change flushes DNS cache and rebinds DoQ UDP socket live.
        let start = Instant::now();
        resolver.on_network_changed();
        assert_eq!(
            resolver
                .lookup("fastrebind.test", false, |_, _| true, |_, _| true)
                .await?,
            vec![IpAddr::V4(ip)]
        );
        assert_eq!(
            srv.state.streams.load(Ordering::Relaxed),
            2,
            "cache must be flushed so query hits DoQ upstream again"
        );
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "DoQ recovery after network change must complete in milliseconds"
        );
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires external internet access to public DoQ server"]
    async fn doq_live_public_adguard_smoke() -> Result<()> {
        let resolver = Resolver::compile(
            Config {
                servers: vec![ServerConfig::Address(
                    "quic+local://dns.adguard-dns.com".into(),
                )],
                disable_cache: true,
                query_strategy: Strategy::UseIP,
                ..Default::default()
            },
            &mut Geodata::default(),
        )?;
        let ips = resolver
            .lookup("example.com", false, |_, _| true, |_, _| true)
            .await?;
        assert!(!ips.is_empty(), "expected at least one IP from public DoQ");
        Ok(())
    }
}

#[cfg(test)]
mod audit_fix_tests {
    use super::*;

    fn compile(value: serde_json::Value) -> Result<Resolver> {
        let config: Config = serde_json::from_value(value)?;
        Resolver::compile(config, &mut Geodata::default())
    }

    async fn look(resolver: &Resolver, name: &str) -> Result<Vec<IpAddr>> {
        resolver.lookup(name, false, |_, _| true, |_, _| true).await
    }

    #[test]
    fn query_timeout_matches_xray() {
        assert_eq!(QUERY_TIMEOUT, Duration::from_millis(4000));
    }

    #[test]
    fn query_strategy_is_case_insensitive_with_aliases() -> Result<()> {
        for (text, v4_only) in [
            ("useip", false),
            ("UseIP", false),
            ("use_ip", false),
            ("useipv4", true),
            ("use-ip4", true),
            ("UseIPv4", true),
        ] {
            let config: Config =
                serde_json::from_value(serde_json::json!({ "queryStrategy": text }))?;
            assert_eq!(
                matches!(config.query_strategy, Strategy::UseIPv4),
                v4_only,
                "{text}"
            );
        }
        let config: Config =
            serde_json::from_value(serde_json::json!({"queryStrategy": "useip6"}))?;
        assert!(matches!(config.query_strategy, Strategy::UseIPv6));
        assert!(
            serde_json::from_value::<Config>(serde_json::json!({"queryStrategy": "bogus"}))
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn hosts_rcode_rule_blocks_domain() -> Result<()> {
        let resolver = compile(serde_json::json!({"hosts": {"blocked.test": "#3"}}))?;
        let error = look(&resolver, "blocked.test").await.unwrap_err();
        assert_eq!(error.downcast_ref::<DnsRcode>(), Some(&DnsRcode(3)));
        Ok(())
    }

    #[tokio::test]
    async fn hosts_merge_all_matching_rules_in_written_order() -> Result<()> {
        let resolver = compile(serde_json::json!({"hosts": {
            "domain:example.com": "1.1.1.1",
            "full:a.example.com": "2.2.2.2"
        }}))?;
        let ips = look(&resolver, "a.example.com").await?;
        assert_eq!(
            ips,
            vec!["1.1.1.1".parse::<IpAddr>()?, "2.2.2.2".parse::<IpAddr>()?]
        );
        Ok(())
    }

    #[test]
    fn local_names_follow_xray_list() {
        for name in [
            "printer",
            "x.lan",
            "lan",
            "a.local",
            "a.home.arpa",
            "a.test",
            "b.invalid",
            "c.example",
            "d.localdomain",
        ] {
            assert!(is_local_name(name), "{name}");
        }
        // Go: regex `^[^.]+$` makes every dotless name local (so "mylan" is),
        // the TLD rules are suffix matches on label boundaries.
        assert!(is_local_name("mylan"));
        for name in ["example.com", "notlan.com", "a.testing", "my.lan.com"] {
            assert!(!is_local_name(name), "{name}");
        }
    }

    #[tokio::test]
    async fn fakedns_server_is_skipped_for_internal_lookups() -> Result<()> {
        let resolver = compile(serde_json::json!({"servers": ["fakedns"], "hosts": {}}))?;
        assert!(look(&resolver, "fake.test").await.is_err());
        let ips = resolver
            .lookup_with("fake.test", true, true, |_, _| true, |_, _| true)
            .await?;
        assert_eq!(ips.len(), 1);
        assert!(resolver.fakedns().unwrap().lookup(ips[0]).is_some());
        Ok(())
    }

    #[tokio::test]
    async fn empty_name_is_rejected() -> Result<()> {
        let resolver = compile(serde_json::json!({}))?;
        assert!(look(&resolver, ".").await.is_err());
        Ok(())
    }

    #[test]
    fn expect_ips_star_is_priority_mode() -> Result<()> {
        let resolver = compile(serde_json::json!({"servers": [
            {"address": "192.0.2.1", "port": 1, "expectIPs": ["*", "10.0.0.0/8"], "unexpectedIPs": ["*"]}
        ]}))?;
        let server = &resolver.servers[0];
        assert!(server.expect_prior && server.unexpected_prior);
        assert_eq!(server.expect_ips.len(), 1);
        Ok(())
    }

    #[test]
    fn final_query_truncates_order() -> Result<()> {
        let resolver = compile(serde_json::json!({"servers": [
            {"address": "192.0.2.1", "port": 1, "finalQuery": true},
            {"address": "192.0.2.2", "port": 2}
        ]}))?;
        assert_eq!(resolver.order(|_| true).len(), 1);
        Ok(())
    }

    #[test]
    fn localhost_server_is_case_insensitive() -> Result<()> {
        let resolver = compile(serde_json::json!({"servers": ["LocalHost"]}))?;
        assert!(matches!(resolver.servers[0].address, ServerAddress::System));
        Ok(())
    }

    #[tokio::test]
    async fn udp_exchange_ignores_mismatched_datagrams() -> Result<()> {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let address = server.local_addr()?;
        let query = Query::query(Name::from_ascii("spoof.test.")?, RecordType::A);
        let mut message = Message::new(7, MessageType::Query, OpCode::Query);
        message.add_query(query.clone());
        let bytes = message.to_vec()?;
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (_, peer) = server.recv_from(&mut buf).await?;
            let mut bad = Message::new(99, MessageType::Response, OpCode::Query);
            bad.add_query(query.clone());
            server.send_to(&bad.to_vec()?, peer).await?;
            let mut good = Message::new(7, MessageType::Response, OpCode::Query);
            good.add_query(query);
            server.send_to(&good.to_vec()?, peer).await?;
            Ok::<_, anyhow::Error>(())
        });
        let query = Query::query(Name::from_ascii("spoof.test.")?, RecordType::A);
        let reply = timeout(
            Duration::from_secs(3),
            udp_exchange(address, &bytes, 7, &query, |_| false),
        )
        .await??;
        assert_eq!(reply.metadata.id, 7);
        task.await??;
        Ok(())
    }
}
