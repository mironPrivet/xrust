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
const QUERY_TIMEOUT: Duration = Duration::from_millis(1400);

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    hosts: HashMap<String, HostValue>,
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
#[serde(rename_all = "camelCase", deny_unknown_fields)]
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
}

#[derive(Default, Clone, Copy, Deserialize)]
enum Strategy {
    #[default]
    UseIP,
    UseIPv4,
    UseIPv6,
}

enum ServerAddress {
    System,
    FakeDns,
    Udp(SocketAddr),
    Tcp(SocketAddr),
    Tls(TlsUpstream),
    Https(HttpsUpstream),
}

const POOL_MAX_IDLE: usize = 4;
const POOL_IDLE_TTL: Duration = Duration::from_secs(30);

struct PooledH2 {
    id: u64,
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
        ensure!(!certs.is_empty(), "configured SSL_CERT_FILE has no usable certificates");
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
    client_subnet: Option<ClientSubnet>,
    final_query: bool,
}

struct CachedAnswer {
    ips: Vec<IpAddr>,
    expires: Instant,
}

pub struct Resolver {
    hosts: Vec<HostRule>,
    servers: Vec<Server>,
    strategy: Strategy,
    /// Whether unmatched servers are asked at all, and after a domain match.
    fallback: (bool, bool),
    pub tag: String,
    cache: Option<Mutex<HashMap<(String, bool), CachedAnswer>>>,
    serve_stale: bool,
    serve_expired_ttl: Duration,
    tls: Option<Arc<ClientConfig>>,
    doh_tls: Option<Arc<ClientConfig>>,
    fakedns: Option<Arc<crate::fakedns::FakeDns>>,
}

fn parse_ip_endpoint(text: &str, explicit_port: Option<u16>, default_port: u16) -> Result<SocketAddr> {
    let text = text.trim().trim_end_matches('/');
    if let Ok(addr) = text.parse::<SocketAddr>() {
        let port = explicit_port.unwrap_or(addr.port());
        ensure!(port != 0, "invalid DNS upstream port");
        return Ok(SocketAddr::new(addr.ip(), port));
    }
    let ip: IpAddr = text
        .parse()
        .with_context(|| format!("DNS upstream must be an IP, localhost, tcp://, tls://, or https:// (got {text:?})"))?;
    let port = explicit_port.unwrap_or(default_port);
    ensure!(port != 0, "invalid DNS upstream port");
    Ok(SocketAddr::new(ip, port))
}

fn load_system_hosts(hosts: &mut Vec<HostRule>, geodata: &mut Geodata) {
    #[cfg(unix)]
    let path = "/etc/hosts";
    #[cfg(windows)]
    let path = r"C:\Windows\System32\drivers\etc\hosts";
    let Ok(text) = std::fs::read_to_string(path) else {
        return;
    };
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
            let entry = by_name.entry(name.to_ascii_lowercase()).or_default();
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
        let mut hosts = Vec::with_capacity(config.hosts.len());
        for (pattern, value) in config.hosts {
            let spec = if pattern.contains(':') {
                pattern
            } else {
                format!("full:{pattern}")
            };
            let matcher = Domains::compile(vec![spec], geodata)?;
            let target = match value {
                HostValue::One(text) => match text.parse::<IpAddr>() {
                    Ok(ip) => HostTarget::Ips(vec![ip]),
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
                let address = if obj.address == "localhost" {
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
                    ServerAddress::Https(HttpsUpstream::parse(&format!("https://{rest}"), obj.port)?)
                } else if obj.address.starts_with("https://") {
                    ServerAddress::Https(HttpsUpstream::parse(&obj.address, obj.port)?)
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
            cache: (!config.disable_cache).then(Mutex::default),
            serve_stale: config.serve_stale,
            serve_expired_ttl: Duration::from_secs(config.serve_expired_ttl),
            tls,
            doh_tls,
            fakedns,
        })
    }

    pub fn set_fakedns(&mut self, fakedns: Arc<crate::fakedns::FakeDns>) {
        self.fakedns = Some(fakedns);
    }

    pub fn fakedns(&self) -> Option<&Arc<crate::fakedns::FakeDns>> {
        self.fakedns.as_ref()
    }

    pub async fn lookup(
        &self,
        name: &str,
        ipv4_only: bool,
        allow_udp: impl Fn(&str, SocketAddr) -> bool,
        allow_tcp: impl Fn(&str, SocketAddr) -> bool,
    ) -> Result<Vec<IpAddr>> {
        let mut name = name.trim_end_matches('.').to_ascii_lowercase();
        let (v4, v6) = match self.strategy {
            Strategy::UseIP => (true, !ipv4_only),
            Strategy::UseIPv4 => (true, false),
            Strategy::UseIPv6 if !ipv4_only => (false, true),
            Strategy::UseIPv6 => bail!("DNS strategy excludes IPv4"),
        };
        for _ in 0..4 {
            let Some(rule) = self.hosts.iter().find(|rule| rule.matcher.matches(&name)) else {
                break;
            };
            match &rule.target {
                HostTarget::Ips(ips) => {
                    let matched: Vec<IpAddr> = ips
                        .iter()
                        .copied()
                        .filter(|ip| (v4 && ip.is_ipv4()) || (v6 && ip.is_ipv6()))
                        .collect();
                    ensure!(!matched.is_empty(), "DNS host mapping excluded by strategy");
                    return Ok(matched);
                }
                HostTarget::Alias(alias) => {
                    if *alias == name {
                        break;
                    }
                    name = alias.clone();
                }
            }
        }
        let key = (name, ipv4_only);
        let mut stale_ips = None;
        if let Some(cache) = &self.cache {
            if let Some(answer) = cache.lock().unwrap().get(&key) {
                let now = Instant::now();
                if answer.expires > now {
                    return Ok(answer.ips.clone());
                }
                if self.serve_stale
                    && (self.serve_expired_ttl.is_zero()
                        || now.duration_since(answer.expires) <= self.serve_expired_ttl)
                {
                    stale_ips = Some(answer.ips.clone());
                }
            }
        }
        let query = Name::from_ascii(format!("{}.", key.0))?;
        let priority = |server: &&Server| {
            server.domains.matches(&key.0)
                || matches!(server.address, ServerAddress::System)
                    && (!key.0.contains('.')
                        || key.0.ends_with(".localhost")
                        || key.0.ends_with(".local")
                        || key.0.ends_with(".home.arpa"))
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
                    let Some(fakedns) = &self.fakedns else {
                        continue;
                    };
                    let ips = fakedns.resolve(&key.0, sv4, sv6);
                    if !ips.is_empty() {
                        return Ok(ips);
                    }
                    continue;
                }
                ServerAddress::System => {
                    let Ok(Ok(addresses)) =
                        timeout(server.timeout, lookup_host((key.0.as_str(), 0))).await
                    else {
                        continue;
                    };
                    let ips = addresses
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
                        _ => continue,
                    };
                    resolve_records(
                        transport,
                        &query,
                        sv4,
                        sv6,
                        server.timeout,
                        server.client_subnet,
                        &allow_tcp,
                    )
                    .await
                }
            };
            if !server.expect_ips.is_empty() {
                ips.retain(|ip| server.expect_ips.iter().any(|net| net.contains(ip)));
            }
            if !server.unexpected_ips.is_empty() {
                ips.retain(|ip| !server.unexpected_ips.iter().any(|net| net.contains(ip)));
            }
            if ips.is_empty() {
                if server.final_query {
                    break;
                }
                continue;
            }
            ips.dedup();
            if let Some(cache) = &self.cache
                && !server.disable_cache
            {
                if ttl != 0 {
                    let mut cache = cache.lock().unwrap();
                    if cache.len() >= CACHE_LIMIT && !cache.contains_key(&key) {
                        let now = Instant::now();
                        cache.retain(|_, answer| answer.expires > now);
                        if cache.len() >= CACHE_LIMIT {
                            if let Some(oldest) = cache.keys().next().cloned() {
                                cache.remove(&oldest);
                            }
                        }
                    }
                    cache.insert(
                        key,
                        CachedAnswer {
                            ips: ips.clone(),
                            expires: Instant::now()
                                + Duration::from_secs(u64::from(ttl.min(86400))),
                        },
                    );
                }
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
        if let Some(cache) = &self.cache {
            cache.lock().unwrap().clear();
        }
        for server in &self.servers {
            match &server.address {
                ServerAddress::Tls(upstream) => {
                    upstream.pool.lock().unwrap().clear();
                }
                ServerAddress::Https(upstream) => {
                    if let Ok(mut guard) = upstream.pool.try_lock() {
                        *guard = None;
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
        order
    }
}

#[derive(Clone, Copy)]
enum QueryTransport<'a> {
    Udp(SocketAddr),
    Tcp(SocketAddr),
    Tls(&'a TlsUpstream, &'a Arc<ClientConfig>),
    Https(&'a HttpsUpstream, &'a Arc<ClientConfig>),
}

async fn resolve_records(
    transport: QueryTransport<'_>,
    query: &Name,
    v4: bool,
    v6: bool,
    query_timeout: Duration,
    client_subnet: Option<ClientSubnet>,
    allow_tcp: &impl Fn(SocketAddr) -> bool,
) -> (Vec<IpAddr>, u32) {
    let find = |enabled, kind| async move {
        if enabled {
            timeout(
                query_timeout,
                resolve(transport, query.clone(), kind, client_subnet, allow_tcp),
            )
            .await
            .ok()
            .and_then(Result::ok)
        } else {
            None
        }
    };
    let (a, aaaa) = tokio::join!(find(v4, RecordType::A), find(v6, RecordType::AAAA));
    let mut ips = Vec::new();
    let mut ttl = u32::MAX;
    for (mut records, expires) in [a, aaaa].into_iter().flatten() {
        if !records.is_empty() {
            ips.append(&mut records);
            ttl = ttl.min(expires);
        }
    }
    (ips, ttl)
}

async fn resolve(
    transport: QueryTransport<'_>,
    mut name: Name,
    kind: RecordType,
    client_subnet: Option<ClientSubnet>,
    allow_tcp: impl Fn(SocketAddr) -> bool,
) -> Result<(Vec<IpAddr>, u32)> {
    let mut ttl = u32::MAX;
    for _ in 0..8 {
        let answer = exchange(
            transport,
            Query::query(name.clone(), kind),
            client_subnet,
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

async fn exchange(
    transport: QueryTransport<'_>,
    query: Query,
    client_subnet: Option<ClientSubnet>,
    allow_tcp: impl Fn(SocketAddr) -> bool,
) -> Result<Message> {
    let mut random = [0u8; 2];
    aws_lc_rs::rand::fill(&mut random)
        .map_err(|_| anyhow::anyhow!("DNS query ID generation failed"))?;
    let id = u16::from_ne_bytes(random);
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
            let pooled = {
                let mut guard = upstream.pool.lock().await;
                if let Some(conn) = guard.as_mut()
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
                    if let Some(conn) = guard.as_mut()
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
                    let stream = TlsStream::connect(
                        socket,
                        tls.clone(),
                        upstream.tls.server_name.clone(),
                    )
                    .await
                    .context("DoH TLS handshake failed")?;
                    let mut builder = h2::client::Builder::new();
                    builder.enable_push(false).max_send_buffer_size(64 * 1024);
                    let (sender, connection) =
                        builder.handshake::<_, bytes::Bytes>(stream).await?;
                    let conn_id = upstream.next_id.fetch_add(1, Ordering::Relaxed);
                    let mut guard = upstream.pool.lock().await;
                    if let Some(existing) = guard.as_mut()
                        && allow_tcp(existing.peer)
                    {
                        existing.last_used = Instant::now();
                        existing.sender.clone()
                    } else {
                        *guard = Some(PooledH2 {
                            id: conn_id,
                            peer,
                            sender: sender.clone(),
                            _driver: AbortOnDrop(tokio::spawn(connection)),
                            last_used: Instant::now(),
                        });
                        sender
                    }
                };
                let answer = send_doh_request(sender, &upstream.uri, &bytes).await?;
                checked_reply(&answer, id, &query)?
            }
        }
    };
    ensure!(
        !reply.metadata.truncation && reply.metadata.response_code == ResponseCode::NoError,
        "DNS upstream did not return a successful answer"
    );
    Ok(reply)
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
    let size = socket.recv(&mut buffer).await?;
    let reply = checked_reply(&buffer[..size], id, query)?;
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
                let mut resp = Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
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
                let mut resp = Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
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
    let resolved: Vec<IpAddr> = if let Some(resolver) = resolver {
        resolver
            .lookup(domain, ipv4_only, |_, _| true, |_, _| true)
            .await
            .unwrap_or_default()
    } else {
        lookup_host((domain, 53))
            .await
            .map(|iter| iter.map(|addr| addr.ip()).collect())
            .unwrap_or_default()
    };
    let mut resp = Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
    resp.metadata.recursion_desired = request.metadata.recursion_desired;
    resp.metadata.recursion_available = true;
    resp.metadata.response_code = ResponseCode::NoError;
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
