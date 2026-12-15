use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context as TaskContext, Poll, ready};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use aws_lc_rs::{aead, digest, rand};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::{Instant, timeout};
use uuid::Uuid;

use crate::backend::{Backend, Flow};
use crate::egress::{put_socks_target, read_socks_target};
use crate::half_close;
use crate::routing::{Host, Target};
use crate::sniff::{Detected, Sniffing};
use crate::ss2022::{self, Keys, Method};
use crate::state::{Traffic, User};
use crate::udp::{self, ContextInfo, Packet};
use crate::{CONNECT_TIMEOUT, canonical_address};

const SALT_SIZE: usize = 32;
const TAG_SIZE: usize = 16;
const MAX_CHUNK: usize = 0x3fff;
/// Bytes moved per syscall; Go reads 64 KiB at a time here.
const BATCH: usize = 4 * MAX_CHUNK;
const MAX_DATAGRAM: usize = 65_507;
const UDP_IDLE: Duration = Duration::from_secs(120);
const MAX_UDP_SESSIONS: usize = 4096;
const MAX_SALTS: usize = 262_144;
const AUTH_WORK_PER_TICK: usize = 4_096;
const AUTH_TICK: Duration = Duration::from_millis(20);
const MAX_AUTH_PEERS: usize = 4_096;
pub const ACCOUNT_TYPE: &str = "xray.proxy.shadowsocks.Account";
#[cfg(test)]
const METHOD: &str = "chacha20-ietf-poly1305";

type Salt = [u8; SALT_SIZE];

/// What a Shadowsocks listener is compiled for. A change requires a fresh
/// listener; only user entries within the same mode can be updated in place.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct BindKey {
    pub addresses: Vec<SocketAddr>,
    pub tcp: bool,
    pub udp: bool,
    pub method: Option<Method>,
    /// A 2022 listener with per-user keys and identity headers.
    pub many: bool,
    /// A 2022 relay listener, which keeps forwarding ciphertext.
    pub relay: bool,
}

pub struct Inbound {
    pub tag: String,
    /// The configured method/cipher string, used to decide whether API-added
    /// users still have usable credentials after a reload.
    pub(crate) method: String,
    /// Every listener, in ascending port order.
    pub addresses: Vec<SocketAddr>,
    pub users: Arc<Users>,
    sniffing: Sniffing,
    tcp: bool,
    udp: bool,
    socket_options: crate::config::SocketOptions,
    salts: Arc<Mutex<Salts>>,
    auth_budget: Mutex<AuthBudget>,
    /// Set for the 2022 methods.
    pub modern: Option<Modern>,
}

/// A Shadowsocks 2022 server.
#[derive(Clone)]
pub struct Modern {
    pub method: Method,
    key: Arc<[u8]>,
    /// Users have keys of their own, named by an identity header.
    many: bool,
    /// Without `many`, the one user the server's key stands for.
    single: Option<Uuid>,
    /// A relay: users are destinations, and connections go on still encrypted.
    relay: bool,
    /// Replay windows shared by every UDP port of this inbound. A user's
    /// session id names one window; keeping them per listener would let a
    /// packet replayed to a sibling port through.
    replay: Arc<Mutex<HashMap<(Uuid, u64), (ss2022::Window, Instant)>>>,
}

/// API-facing capabilities of a Shadowsocks 2022 listener. Unlike [`Modern`]
/// this is a plain snapshot carrying neither key material nor replay state.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ModernInfo {
    method: Method,
    many: bool,
    relay: bool,
}

impl ModernInfo {
    /// The cipher of the 2022 listener.
    pub fn method(self) -> Method {
        self.method
    }

    /// A relay inbound forwards to fixed destinations rather than a user list.
    pub fn is_relay(self) -> bool {
        self.relay
    }

    /// Whether the gRPC user manager may add, remove or list users of the
    /// listener this snapshot came from. Only a multi-user, non-relay 2022
    /// inbound is user-managed. Single-key AES and ChaCha servers authenticate
    /// one configured key and have no user list.
    pub fn supports_user_management(self) -> bool {
        self.many && !self.relay
    }
}

impl Modern {
    /// Snapshot this listener's API-facing capabilities.
    pub fn info(&self) -> ModernInfo {
        ModernInfo {
            method: self.method,
            many: self.many,
            relay: self.relay,
        }
    }

    fn accept_udp_packet(&self, user: Uuid, session: u64, packet: u64) -> bool {
        let now = Instant::now();
        let key = (user, session);
        let mut windows = self.replay.lock().unwrap();
        if windows.len() >= MAX_UDP_SESSIONS && !windows.contains_key(&key) {
            windows.retain(|_, (_, seen)| now.duration_since(*seen) < UDP_IDLE);
            if windows.len() >= MAX_UDP_SESSIONS {
                return false;
            }
        }
        let (window, seen) = windows
            .entry(key)
            .or_insert_with(|| (ss2022::Window::default(), now));
        if !window.fresh(packet) {
            return false;
        }
        *seen = now;
        window.take(packet).is_ok()
    }
}

pub type Users = RwLock<crate::state::UserMap<Uuid, Client>>;

#[derive(Clone)]
pub struct Client {
    id: Uuid,
    pub user: User,
    password: Arc<str>,
    cipher: Cipher,
    master: [u8; 32],
    salt_scope: [u8; 16],
    /// A 2022 user's key and the hash identity headers refer to it by.
    psk: Option<(Arc<[u8]>, [u8; 16])>,
    /// Relay inbounds: where this user's connections are passed on to.
    relay: Option<Target>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct Account {
    #[prost(string, tag = "1")]
    pub password: String,
    #[prost(enumeration = "Cipher", tag = "2")]
    pub cipher_type: i32,
    #[prost(bool, tag = "3")]
    pub iv_check: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
enum Cipher {
    Aes128Gcm = 5,
    Aes256Gcm = 6,
    Chacha20Poly1305 = 7,
}

impl Cipher {
    fn parse_method(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "aes-128-gcm" | "aead_aes_128_gcm" => Some(Self::Aes128Gcm),
            "aes-256-gcm" | "aead_aes_256_gcm" => Some(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" | "aead_chacha20_poly1305" => {
                Some(Self::Chacha20Poly1305)
            }
            _ => None,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::Chacha20Poly1305 => 32,
        }
    }

    fn algorithm(self) -> &'static aead::Algorithm {
        match self {
            Self::Aes128Gcm => &aead::AES_128_GCM,
            Self::Aes256Gcm => &aead::AES_256_GCM,
            Self::Chacha20Poly1305 => &aead::CHACHA20_POLY1305,
        }
    }
}

impl Client {
    #[cfg(test)]
    fn new(id: Uuid, email: String, password: String) -> Result<Self> {
        Self::with_cipher(id, email, password, Cipher::Chacha20Poly1305)
    }

    fn with_cipher(id: Uuid, email: String, password: String, cipher: Cipher) -> Result<Self> {
        ensure!(!password.is_empty(), "empty Shadowsocks password");
        let first = md5::compute(password.as_bytes());
        let mut second = md5::Context::new();
        second.consume(first.0);
        second.consume(password.as_bytes());
        let mut master = [0; 32];
        master[..16].copy_from_slice(&first.0);
        master[16..].copy_from_slice(&second.finalize().0);
        let hash = digest::digest(&digest::SHA256, &master);
        Ok(Self {
            id,
            user: User::new(email, "")?,
            password: password.into(),
            cipher,
            master,
            salt_scope: hash.as_ref()[..16].try_into()?,
            psk: None,
            relay: None,
        })
    }

    fn id_of(email: &str) -> Result<Uuid> {
        let hash = digest::digest(&digest::SHA256, email.as_bytes());
        Ok(Uuid::from_bytes(hash.as_ref()[..16].try_into()?))
    }

    /// A Shadowsocks 2022 account: `password` is its key in base64.
    pub fn modern(method: Method, email: String, password: String) -> Result<Self> {
        let key = method.key(&password)?;
        let hash = ss2022::key_hash(&key);
        Ok(Self {
            id: Self::id_of(&email)?,
            user: User::new(email, "")?,
            password: password.into(),
            cipher: Cipher::Chacha20Poly1305,
            master: [0; 32],
            salt_scope: hash,
            psk: Some((key.into(), hash)),
            relay: None,
        })
    }

    /// Where a relay inbound passes this user's connections on to.
    pub fn relay_target(&self) -> Option<&Target> {
        self.relay.as_ref()
    }

    /// True for users of a relay inbound, which Xray cannot edit at runtime.
    pub fn is_relay(&self) -> bool {
        self.relay.is_some()
    }

    /// The account as the panel's API describes it.
    pub fn typed_account(&self) -> (&'static str, Vec<u8>) {
        use prost::Message;
        match self.psk {
            Some(_) => (
                ss2022::ACCOUNT_TYPE,
                ModernAccount {
                    key: self.password.to_string(),
                }
                .encode_to_vec(),
            ),
            None => (ACCOUNT_TYPE, self.account().encode_to_vec()),
        }
    }

    pub fn from_account(email: String, account: Account) -> Result<Self> {
        // Remnanode's batch API uses 0 to request the inbound cipher.
        let cipher = match account.cipher_type {
            0 | 7 => Cipher::Chacha20Poly1305,
            6 => Cipher::Aes256Gcm,
            // aes-128-gcm uses a 16 byte salt; the wire code here reads 32.
            _ => anyhow::bail!("unsupported Shadowsocks cipher"),
        };
        Self::with_cipher(Self::id_of(&email)?, email, account.password, cipher)
    }

    fn account(&self) -> Account {
        Account {
            password: self.password.to_string(),
            cipher_type: self.cipher as i32,
            iv_check: true,
        }
    }

    pub fn id(&self) -> Uuid {
        self.id
    }

    /// A digest of the key: equal keys give equal scopes (indexed by `UserMap`).
    pub(crate) fn key_scope(&self) -> &[u8; 16] {
        &self.salt_scope
    }

    pub fn same_key(&self, other: &Self) -> bool {
        use subtle::ConstantTimeEq;
        match (&self.psk, &other.psk) {
            (Some((a, _)), Some((b, _))) => a.ct_eq(b).into(),
            _ => self.master.ct_eq(&other.master).into(),
        }
    }
}

/// `xray.proxy.shadowsocks_2022.Account`.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ModernAccount {
    #[prost(string, tag = "1")]
    pub key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    protocol: String,
    #[serde(default)]
    tag: String,
    #[serde(default)]
    port: crate::config::PortSpec,
    #[serde(default)]
    listen: Option<String>,
    settings: Settings,
    #[serde(default, rename = "streamSettings")]
    stream_settings: crate::config::InboundStreamSettings,
    sniffing: Option<Sniffing>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    #[serde(default = "tcp_only")]
    network: Network,
    clients: Option<Vec<ProfileClient>>,
    /// Legacy Xray spelling; `clients` wins when both are present.
    users: Option<Vec<ProfileClient>>,
    #[serde(default)]
    method: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    email: String,
    #[serde(default, rename = "level")]
    _level: u32,
}

/// Xray's network list: `"tcp,udp"` or `["tcp", "udp"]`.
#[derive(Deserialize)]
#[serde(untagged)]
enum Network {
    One(String),
    Many(Vec<String>),
}

impl Network {
    fn joined(&self) -> String {
        match self {
            Self::One(value) => value.clone(),
            Self::Many(values) => values.join(","),
        }
    }
}

fn tcp_only() -> Network {
    Network::One("tcp".into())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileClient {
    id: Option<String>,
    #[serde(default)]
    method: String,
    password: String,
    email: String,
    #[serde(default)]
    level: u32,
    #[serde(default, rename = "ivCheck")]
    _iv_check: bool,
    /// SS-2022 relay destination (`address`/`port`).
    #[serde(default)]
    address: Option<String>,
    #[serde(default)]
    port: u16,
}

/// Shadowsocks listeners whose sockets are already bound. Used by reload to
/// validate a replacement listener before stopping the current one; sockets
/// for addresses still owned by the old listener are bound in `start`.
pub(crate) struct PreparedInbound {
    inbound: Arc<Inbound>,
    tcp: HashMap<SocketAddr, TcpListener>,
    udp: HashMap<SocketAddr, UdpSocket>,
}

impl PreparedInbound {
    pub(crate) fn inbound(&self) -> &Arc<Inbound> {
        &self.inbound
    }

    fn bind_address(&mut self, address: SocketAddr) -> Result<()> {
        let inbound = self.inbound.clone();
        if inbound.tcp && !self.tcp.contains_key(&address) {
            let socket =
                inbound.bind_socket(address, socket2::Type::STREAM, socket2::Protocol::TCP)?;
            socket.listen(crate::LISTEN_BACKLOG)?;
            self.tcp
                .insert(address, TcpListener::from_std(socket.into())?);
        }
        if inbound.udp && !self.udp.contains_key(&address) {
            let socket =
                inbound.bind_socket(address, socket2::Type::DGRAM, socket2::Protocol::UDP)?;
            self.udp
                .insert(address, UdpSocket::from_std(socket.into())?);
        }
        Ok(())
    }

    pub(crate) fn start(
        mut self,
        backend: Arc<Backend>,
        traffic: Arc<Traffic>,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Result<Vec<tokio::task::JoinHandle<Result<()>>>> {
        let inbound = self.inbound.clone();
        // Bind addresses that were retained by the old listener after it has
        // stopped. Do this for every address before spawning even one loop.
        for address in &inbound.addresses {
            self.bind_address(*address)?;
        }
        let mut handles = Vec::new();
        for address in &inbound.addresses {
            if let Some(listener) = self.tcp.remove(address) {
                handles.push(tokio::spawn(serve_tcp(
                    listener,
                    inbound.clone(),
                    backend.clone(),
                    traffic.clone(),
                    shutdown.clone(),
                )));
            }
            if let Some(listener) = self.udp.remove(address) {
                let listener = Arc::new(listener);
                if inbound.modern.is_some() {
                    handles.push(tokio::spawn(serve_modern_udp(
                        listener,
                        inbound.clone(),
                        backend.clone(),
                        traffic.clone(),
                        shutdown.clone(),
                    )));
                } else {
                    handles.push(tokio::spawn(serve_udp(
                        listener,
                        inbound.clone(),
                        backend.clone(),
                        traffic.clone(),
                        shutdown.clone(),
                    )));
                }
            }
        }
        Ok(handles)
    }
}

impl Inbound {
    pub fn parse(value: serde_json::Value) -> Result<Self> {
        let profile: Profile =
            serde_json::from_value(value).context("unsupported Shadowsocks inbound")?;
        ensure!(
            profile.protocol == "shadowsocks" && !profile.port.is_empty(),
            "invalid Shadowsocks inbound"
        );
        let mut settings = profile.settings;
        let method_name = settings.method.clone();
        let network = settings.network.joined();
        let networks: HashSet<_> = network.split(',').map(str::trim).collect();
        ensure!(
            !networks.is_empty() && networks.iter().all(|value| matches!(*value, "tcp" | "udp")),
            "unsupported Shadowsocks network"
        );
        let mut users = HashMap::<Uuid, Client>::new();
        let method = Method::parse(&settings.method);
        // Xray: `clients` takes the place of `users` when both are present.
        let mut configured = settings.clients.take().or(settings.users.take());
        // As Xray: chacha20 2022 has no user list; an empty one means the server's key.
        if method.is_some_and(Method::is_chacha) && configured.as_ref().is_some_and(Vec::is_empty) {
            configured = None;
        }
        let many = configured.is_some();
        let mut modern = match method {
            Some(method) => {
                ensure!(
                    !method.is_chacha() || configured.is_none(),
                    "2022-blake3-chacha20-poly1305 does not support multi-user mode"
                );
                Some(Modern {
                    method,
                    key: method.key(&settings.password)?.into(),
                    // A list, even an empty one the API will fill, means many users:
                    // the server's own key alone never admits anyone then.
                    many,
                    single: None,
                    relay: false,
                    replay: Arc::new(Mutex::new(HashMap::new())),
                })
            }
            None => None,
        };
        // As Xray: a client list, even an empty one, replaces the account here.
        let clients = match configured {
            Some(clients) => {
                ensure!(
                    method.is_some()
                        || settings.method.is_empty()
                        || matches!(
                            Cipher::parse_method(&settings.method),
                            Some(Cipher::Chacha20Poly1305 | Cipher::Aes256Gcm)
                        ),
                    "unsupported Shadowsocks cipher {}",
                    settings.method
                );
                clients
            }
            None => vec![ProfileClient {
                id: None,
                method: settings.method,
                password: settings.password,
                email: settings.email,
                level: 0,
                _iv_check: false,
                address: None,
                port: 0,
            }],
        };
        // As Xray: the first user decides whether this is a relay, and then
        // every user needs a destination and no cipher of its own.
        let relay = method.is_some()
            && many
            && clients
                .first()
                .is_some_and(|client| client.address.is_some());
        if let Some(modern) = &mut modern {
            modern.relay = relay;
        }
        if relay {
            ensure!(
                clients.iter().all(|client| client.address.is_some()),
                "Shadowsocks 2022 (relay): all users must have relay address"
            );
            ensure!(
                clients.iter().all(|client| client.method.is_empty()),
                "Shadowsocks 2022 (relay): users must have empty method"
            );
        }
        for (index, mut config) in clients.into_iter().enumerate() {
            ensure!(config.level == 0, "unsupported Shadowsocks client settings");
            if many && config.email.is_empty() {
                // As Xray: users without an email are told apart by their place.
                config.email = format!("unnamed-user-{index}");
            }
            let mut client = match method {
                Some(method) => {
                    ensure!(
                        config.method.is_empty() || Method::parse(&config.method) == Some(method),
                        "Shadowsocks 2022 users share the server's method"
                    );
                    let mut client = Client::modern(method, config.email, config.password)?;
                    if relay && let Some(address) = &config.address {
                        ensure!(config.port != 0, "Shadowsocks 2022 (relay): missing port");
                        let host = match address.parse::<IpAddr>() {
                            Ok(ip) => Host::Ip(ip),
                            Err(_) => Host::Name(
                                crate::routing::validate_domain(address)
                                    .with_context(|| {
                                        format!("invalid Shadowsocks relay address {address:?}")
                                    })?
                                    .to_ascii_lowercase(),
                            ),
                        };
                        client.relay = Some(Target {
                            host,
                            port: config.port,
                        });
                    }
                    client
                }
                None => {
                    let cipher = Cipher::parse_method(&config.method)
                        .filter(|c| matches!(c, Cipher::Chacha20Poly1305 | Cipher::Aes256Gcm))
                        .context("unsupported Shadowsocks client cipher")?;
                    Client::from_account(
                        config.email,
                        Account {
                            password: config.password,
                            cipher_type: cipher as i32,
                            iv_check: true,
                        },
                    )?
                }
            };
            if let Some(id) = config.id {
                client.id = Uuid::parse_str(&id).context("invalid Shadowsocks user ID")?;
            }
            if config.address.is_some() && method.is_none() {
                crate::log::warn(
                    "proxy/shadowsocks/inbound",
                    &format!(
                        "user {:?}: relay address is only used for 2022 methods",
                        client.user.email
                    ),
                );
            }
            ensure!(
                !users
                    .values()
                    .any(|old| old.user.email == client.user.email || old.same_key(&client)),
                "duplicate Shadowsocks credentials"
            );
            if !many {
                if let Some(modern) = &mut modern {
                    modern.single = Some(client.id());
                }
            }
            ensure!(
                users.insert(client.id(), client).is_none(),
                "duplicate Shadowsocks user ID"
            );
        }
        let listen =
            crate::config::listen_ip(profile.listen.as_deref(), IpAddr::V4(Ipv4Addr::UNSPECIFIED))?;
        let addresses = profile
            .port
            .ports()
            .iter()
            .map(|port| SocketAddr::new(listen, *port))
            .collect();
        let socket_options = profile.stream_settings.sockopt;
        socket_options.warn_unimplemented_inbound("Shadowsocks inbound");
        Ok(Self {
            tag: profile.tag,
            method: method_name,
            addresses,
            socket_options,
            users: Arc::new(RwLock::new(users.into())),
            // A relay only sees ciphertext, so there is nothing to sniff.
            sniffing: if relay {
                Sniffing::default()
            } else {
                profile.sniffing.unwrap_or_default()
            },
            tcp: networks.contains("tcp"),
            udp: networks.contains("udp"),
            salts: Arc::new(Mutex::new(Salts::default())),
            modern,
            auth_budget: Mutex::new(AuthBudget::default()),
        })
    }

    pub(crate) fn bind_key(&self) -> BindKey {
        BindKey {
            addresses: self.addresses.clone(),
            tcp: self.tcp,
            udp: self.udp,
            method: self.modern.as_ref().map(|m| m.method),
            many: self.modern.as_ref().is_some_and(|m| m.many),
            relay: self.modern.as_ref().is_some_and(|m| m.relay),
        }
    }

    fn bind_socket(
        &self,
        address: SocketAddr,
        kind: socket2::Type,
        protocol: socket2::Protocol,
    ) -> Result<socket2::Socket> {
        let ipv4_wildcard = matches!(address, SocketAddr::V4(ip) if ip.ip().is_unspecified());
        let address = match address {
            SocketAddr::V4(ip) if ip.ip().is_unspecified() => {
                (std::net::Ipv6Addr::UNSPECIFIED, ip.port()).into()
            }
            address => address,
        };
        let socket =
            socket2::Socket::new(socket2::Domain::for_address(address), kind, Some(protocol))?;
        if address.is_ipv6() {
            socket.set_only_v6(!ipv4_wildcard && self.socket_options.v6only)?;
        }
        match kind {
            socket2::Type::STREAM => {
                crate::address::apply_tcp_listener_options(&socket, &self.socket_options)?
            }
            _ => crate::address::apply_udp_socket_options(&socket, &self.socket_options)?,
        }
        socket.set_nonblocking(true)?;
        if kind == socket2::Type::STREAM {
            socket.set_reuse_address(true)?;
        }
        socket.bind(&address.into())?;
        Ok(socket)
    }

    /// Binds the sockets that are free now. Addresses in `deferred` belong to
    /// the old listener and are bound by [`PreparedInbound::start`] after it
    /// has stopped.
    pub(crate) fn prepare(self, deferred: &HashSet<SocketAddr>) -> Result<PreparedInbound> {
        let inbound = Arc::new(self);
        let mut prepared = PreparedInbound {
            inbound,
            tcp: HashMap::new(),
            udp: HashMap::new(),
        };
        let addresses = prepared.inbound.addresses.clone();
        for address in addresses {
            if !deferred.contains(&address) {
                prepared.bind_address(address)?;
            }
        }
        Ok(prepared)
    }
}

#[derive(Default)]
struct Salts {
    seen: HashSet<([u8; 16], Salt)>,
    expiry: VecDeque<(Instant, ([u8; 16], Salt))>,
}

impl Salts {
    fn prune(&mut self) {
        let now = Instant::now();
        while self
            .expiry
            .front()
            .is_some_and(|(expires, _)| *expires <= now)
        {
            if let Some((_, entry)) = self.expiry.pop_front() {
                self.seen.remove(&entry);
            }
        }
        if self.seen.is_empty() {
            self.seen.shrink_to_fit();
            self.expiry.shrink_to_fit();
        }
    }

    fn accept(&mut self, key_scope: [u8; 16], salt: Salt) -> Result<()> {
        self.prune();
        let now = Instant::now();
        let entry = (key_scope, salt);
        ensure!(!self.seen.contains(&entry), "duplicate Shadowsocks salt");
        // A full cache forgets its oldest salts rather than refusing new ones.
        while self.seen.len() >= MAX_SALTS {
            let Some((_, oldest)) = self.expiry.pop_front() else {
                break;
            };
            self.seen.remove(&oldest);
        }
        self.seen.insert(entry);
        self.expiry.push_back((now + UDP_IDLE, entry));
        Ok(())
    }
}

fn session_key(client: &Client, salt: &Salt) -> aead::LessSafeKey {
    let key_len = client.cipher.key_len();
    let mut key = [0; 32];
    subkey(
        &salt[..key_len],
        &client.master[..key_len],
        &mut key[..key_len],
    );
    aead::LessSafeKey::new(
        aead::UnboundKey::new(client.cipher.algorithm(), &key[..key_len])
            .expect("fixed AEAD key length"),
    )
}

/// HKDF-SHA1(salt, master, "ss-subkey") into `out` (at most 40 bytes).
///
/// A legacy datagram has a salt of its own, so every one of them derives a
/// key: this runs on SHA-1's compression function, as all inputs fit one
/// block (8 compressions, no allocation), where aws-lc's HKDF costs half as
/// much again (HMAC contexts, two heap keys).
fn subkey(salt: &[u8], master: &[u8], out: &mut [u8]) {
    use sha1::digest::generic_array::GenericArray;
    const IV: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    const INFO: &[u8] = b"ss-subkey";
    // HMAC states after the inner and outer key blocks; keys are <= 64 bytes.
    fn hmac_key(key: &[u8]) -> ([u32; 5], [u32; 5]) {
        let mut block = [0x36; 64];
        block.iter_mut().zip(key).for_each(|(b, k)| *b ^= k);
        let mut inner = IV;
        sha1::compress(&mut inner, &[*GenericArray::from_slice(&block)]);
        block.iter_mut().for_each(|b| *b ^= 0x36 ^ 0x5c);
        let mut outer = IV;
        sha1::compress(&mut outer, &[*GenericArray::from_slice(&block)]);
        (inner, outer)
    }
    // Completes a hash of one 64-byte block plus `tail` (< 56 bytes).
    fn finish(mut state: [u32; 5], tail: &[u8]) -> [u8; 20] {
        let mut block = [0; 64];
        block[..tail.len()].copy_from_slice(tail);
        block[tail.len()] = 0x80;
        block[56..].copy_from_slice(&((64 + tail.len() as u64) * 8).to_be_bytes());
        sha1::compress(&mut state, &[*GenericArray::from_slice(&block)]);
        let mut digest = [0; 20];
        for (bytes, word) in digest.chunks_exact_mut(4).zip(state) {
            bytes.copy_from_slice(&word.to_be_bytes());
        }
        digest
    }
    fn hmac(key: &([u32; 5], [u32; 5]), message: &[u8]) -> [u8; 20] {
        finish(key.1, &finish(key.0, message))
    }
    debug_assert!(salt.len() <= 64 && master.len() < 56 && out.len() <= 40);
    let prk = hmac_key(&hmac(&hmac_key(salt), master));
    // T(1) = HMAC(PRK, info ‖ 1), T(2) = HMAC(PRK, T(1) ‖ info ‖ 2).
    let mut message = [0; 20 + INFO.len() + 1];
    message[..INFO.len()].copy_from_slice(INFO);
    message[INFO.len()] = 1;
    let first = hmac(&prk, &message[..INFO.len() + 1]);
    let (head, rest) = out.split_at_mut(out.len().min(20));
    head.copy_from_slice(&first[..head.len()]);
    if !rest.is_empty() {
        message[..20].copy_from_slice(&first);
        message[20..20 + INFO.len()].copy_from_slice(INFO);
        message[20 + INFO.len()] = 2;
        rest.copy_from_slice(&hmac(&prk, &message)[..rest.len()]);
    }
}

/// Authentication work each source address may cause per tick, so one flooder
/// cannot starve everybody else.
#[derive(Default)]
struct AuthBudget {
    peers: HashMap<IpAddr, (Instant, usize)>,
    /// Rotates the starting user so a list larger than one tick's budget does
    /// not permanently starve the tail.
    cursor: usize,
}

impl AuthBudget {
    /// Charges one candidate attempt. `false` means this peer has spent its
    /// budget for the current tick. Charging as the attempts happen avoids
    /// billing a successful first candidate for the whole batch.
    fn charge(&mut self, peer: IpAddr, cost: usize) -> bool {
        let now = Instant::now();
        let mut peer = peer;
        if !self.peers.contains_key(&peer) && self.peers.len() >= MAX_AUTH_PEERS {
            self.peers
                .retain(|_, (updated, _)| now.duration_since(*updated) < AUTH_TICK);
            if self.peers.len() >= MAX_AUTH_PEERS {
                // Too many sources at once: the rest share one budget.
                peer = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
            }
        }
        let entry = self.peers.entry(peer).or_insert((now, AUTH_WORK_PER_TICK));
        if now.duration_since(entry.0) >= AUTH_TICK {
            *entry = (now, AUTH_WORK_PER_TICK);
        }
        let cost = cost.max(1);
        if entry.1 < cost {
            return false;
        }
        entry.1 -= cost;
        true
    }

    fn next_start(&mut self, len: usize) -> usize {
        let start = self.cursor % len.max(1);
        self.cursor = self.cursor.wrapping_add(1);
        start
    }
}

#[cfg(test)]
thread_local! {
    static AUTH_OPEN_ATTEMPTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn reset_auth_open_attempts() {
    AUTH_OPEN_ATTEMPTS.with(|attempts| attempts.set(0));
}

#[cfg(test)]
fn auth_open_attempts() -> usize {
    AUTH_OPEN_ATTEMPTS.with(std::cell::Cell::get)
}

/// Finds the user whose key opens `ciphertext`. TCP (`replay`) records the salt;
/// UDP, like Xray's legacy mode, has no replay filter. A `hint` (the user this
/// peer last authenticated as) is tried first and costs no budget.
fn authenticate(
    inbound: &Inbound,
    peer: IpAddr,
    salt: Salt,
    ciphertext: &[u8],
    replay: bool,
    hint: Option<Uuid>,
) -> Result<(Client, aead::LessSafeKey, Vec<u8>)> {
    let users = inbound.users.read().unwrap();
    let mut plaintext = ciphertext.to_vec();
    let mut open = |client: &Client| {
        #[cfg(test)]
        AUTH_OPEN_ATTEMPTS.with(|attempts| attempts.set(attempts.get() + 1));
        let key = session_key(client, &salt);
        plaintext.copy_from_slice(ciphertext);
        let opened = key
            .open_in_place(nonce(0), aead::Aad::empty(), &mut plaintext)
            .ok()?
            .len();
        plaintext.truncate(opened);
        Some(key)
    };
    let hinted = hint
        .and_then(|id| users.get(&id))
        .filter(|client| client.psk.is_none());
    let mut found = hinted.and_then(|client| open(client).map(|key| (client, key)));
    if found.is_none() {
        // Budget failed authentication too. Charge every candidate key and
        // stop after the budget, so a huge user list cannot multiply the work
        // one packet causes.
        let hinted_id = hinted.map(|hinted| hinted.id);
        let candidates: Vec<&Client> = users
            .values()
            .filter(|client| client.psk.is_none() && hinted_id != Some(client.id))
            .collect();
        if !candidates.is_empty() {
            let cost = 1 + ciphertext.len() / 1024;
            let mut budget = inbound.auth_budget.lock().unwrap();
            let start = budget.next_start(candidates.len());
            for offset in 0..candidates.len() {
                if !budget.charge(peer, cost) {
                    anyhow::bail!("Shadowsocks authentication rate limit reached");
                }
                let client = candidates[(start + offset) % candidates.len()];
                if let Some(key) = open(client) {
                    found = Some((client, key));
                    break;
                }
            }
        }
    }
    let Some((client, key)) = found else {
        anyhow::bail!("Shadowsocks authentication failed");
    };
    if replay {
        inbound
            .salts
            .lock()
            .unwrap()
            .accept(client.salt_scope, salt)?;
    }
    Ok((client.clone(), key, plaintext))
}

fn nonce(sequence: u64) -> aead::Nonce {
    let mut value = [0; aead::NONCE_LEN];
    value[..8].copy_from_slice(&sequence.to_le_bytes());
    aead::Nonce::assume_unique_for_key(value)
}

pub(crate) fn open(key: &aead::LessSafeKey, sequence: u64, data: &mut [u8]) -> Result<usize> {
    key.open_in_place(nonce(sequence), aead::Aad::empty(), data)
        .map(|body| body.len())
        .map_err(|_| anyhow::anyhow!("invalid Shadowsocks AEAD data"))
}

fn seal(key: &aead::LessSafeKey, sequence: u64, data: &mut Vec<u8>) -> Result<()> {
    key.seal_in_place_append_tag(nonce(sequence), aead::Aad::empty(), data)
        .map_err(|_| anyhow::anyhow!("Shadowsocks AEAD encryption failed"))
}

/// A random salt of the server's own: the peer's replay filter is its business,
/// ours only holds what clients sent.
fn response_salt(_client: &Client, _salts: &Mutex<Salts>) -> Result<Salt> {
    let mut salt = [0; SALT_SIZE];
    fill_random(&mut salt)?;
    Ok(salt)
}

/// Random bytes drawn from the system CSPRNG in blocks: a salt or nonce for
/// every datagram costs a few nanoseconds instead of a CSPRNG call each.
/// Every byte is handed out once and wiped from the pool.
pub(crate) fn fill_random(out: &mut [u8]) -> Result<()> {
    const POOL: usize = 1024;
    thread_local! {
        static RANDOM: std::cell::RefCell<([u8; POOL], usize)> =
            const { std::cell::RefCell::new(([0; POOL], POOL)) };
    }
    if out.len() > POOL / 4 {
        return rand::fill(out).map_err(|_| anyhow::anyhow!("random generator failed"));
    }
    RANDOM.with_borrow_mut(|(pool, used)| {
        if POOL - *used < out.len() {
            rand::fill(pool).map_err(|_| anyhow::anyhow!("random generator failed"))?;
            *used = 0;
        }
        let taken = &mut pool[*used..*used + out.len()];
        out.copy_from_slice(taken);
        taken.fill(0);
        *used += out.len();
        Ok(())
    })
}

async fn serve_tcp(
    listener: TcpListener,
    inbound: Arc<Inbound>,
    backend: Arc<Backend>,
    traffic: Arc<Traffic>,
    shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let proto = if inbound.modern.is_some() {
        "ss2022"
    } else {
        "shadowsocks"
    };
    let mut acceptor = crate::inbound_pipeline::TcpAcceptor::new(
        listener,
        inbound.tag.clone(),
        proto,
        traffic.clone(),
        shutdown,
    );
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
        let (inbound, backend, traffic) = (inbound.clone(), backend.clone(), traffic.clone());
        tokio::spawn(async move {
            let _slot = accepted._slot;
            let _active = accepted._active;
            if let Err(error) =
                tcp_session(accepted.socket, accepted.peer, &inbound, &backend, traffic).await
            {
                crate::inbound_pipeline::log_inbound_event(
                    &inbound.tag,
                    proto,
                    Some(accepted.peer),
                    "tcp",
                    crate::log::Level::Debug,
                    &format!("closed: {error:#}"),
                );
            }
        });
    }
    Ok(())
}

async fn tcp_session(
    mut socket: TcpStream,
    peer: SocketAddr,
    inbound: &Inbound,
    backend: &Backend,
    traffic: Arc<Traffic>,
) -> Result<()> {
    if inbound.modern.as_ref().is_some_and(|modern| modern.relay) {
        return relay_tcp(socket, peer, inbound, backend, traffic).await;
    }
    let listener = canonical_address(socket.local_addr()?);
    let opening = timeout(CONNECT_TIMEOUT, async {
        match &inbound.modern {
            Some(modern) => accept_modern(&mut socket, inbound, modern).await,
            None => {
                let mut header = [0; SALT_SIZE + 2 + TAG_SIZE];
                socket.read_exact(&mut header).await?;
                let (client, key, length) = authenticate(
                    inbound,
                    peer.ip(),
                    header[..SALT_SIZE].try_into()?,
                    &header[SALT_SIZE..],
                    true,
                    None,
                )?;
                Ok(Opening::Legacy {
                    client,
                    key,
                    length,
                })
            }
        }
    })
    .await??;
    let client = opening.client().clone();
    let (recv, send) = socket.into_split();
    let (mut ss_reader, mut ss_writer, target) = match opening {
        Opening::Legacy {
            client: _,
            key,
            length,
        } => {
            let first_len = usize::from(length.as_slice().try_into().map(u16::from_be_bytes)?);
            ensure!(first_len <= MAX_CHUNK, "oversize Shadowsocks TCP chunk");
            let mut reader = SsChunkReader::legacy(recv, key, first_len);
            let target = timeout(CONNECT_TIMEOUT, read_socks_target(&mut reader)).await??;
            let writer = SsChunkWriter::legacy(send, &client, &inbound.salts);
            (reader, writer, target)
        }
        Opening::Modern {
            client: _,
            key,
            salt,
            target,
            payload,
        } => {
            let method = inbound
                .modern
                .as_ref()
                .context("not a 2022 inbound")?
                .method;
            let reader = SsChunkReader::modern(recv, key, payload);
            let writer = SsChunkWriter::modern(send, method, &client, salt)?;
            (reader, writer, target)
        }
    };
    let flow = Flow {
        inbound: &inbound.tag,
        email: &client.user.email,
        id: client.id,
        route: 0,
        peer,
        listener,
    };
    let origin = if inbound.sniffing.enabled {
        crate::open_sniffed_tcp(
            &mut ss_reader,
            backend,
            &target,
            &inbound.sniffing,
            flow,
            traffic,
        )
        .await?
    } else {
        crate::open_metered_tcp(
            backend,
            &target,
            &inbound.sniffing,
            flow,
            traffic,
            &Detected::default(),
        )
        .await?
    };
    let progress = half_close::Progress::default();
    let idle = origin.meter().policy().conn_idle_timeout();
    let (source, mut destination) = origin.into_split();
    let mut ss_reader = progress.reader(ss_reader);
    let mut source = progress.reader(source);
    let uplink = async {
        half_close::copy_with_capacity(&mut ss_reader, &mut destination, BATCH).await?;
        destination.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    let downlink = async {
        half_close::copy_with_capacity(&mut source, &mut ss_writer, BATCH).await?;
        ss_writer.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    let relay = half_close::join(uplink, downlink, progress.clone());
    tokio::select! {
        result = half_close::until_idle(relay, progress, idle) => result,
        _ = client.user.revoked() => Ok(()),
    }
}

/// A relay inbound's connection: the identity header names the destination,
/// and the stream goes on still encrypted for that server (Xray `RelayInbound`).
async fn relay_tcp(
    mut socket: TcpStream,
    peer: SocketAddr,
    inbound: &Inbound,
    backend: &Backend,
    traffic: Arc<Traffic>,
) -> Result<()> {
    let modern = inbound.modern.as_ref().context("not a 2022 inbound")?;
    let listener = canonical_address(socket.local_addr()?);
    let (client, forwarded) = timeout(CONNECT_TIMEOUT, async {
        // As Xray: everything the first read brings goes on in one write, since
        // the next hop reads its whole handshake header with a single read.
        let needed = modern.method.key_length() + 16;
        let mut head = vec![0; 16 * 1024];
        let mut size = 0;
        while size < needed {
            let read = socket.read(&mut head[size..]).await?;
            ensure!(read != 0, "short Shadowsocks 2022 relay request");
            size += read;
        }
        head.truncate(size);
        let (identity, forwarded) = ss2022::relay_request(modern.method, &modern.key, &head)?;
        Ok::<_, anyhow::Error>((inbound.named(Some(identity))?, forwarded))
    })
    .await??;
    let target = client.relay.clone().context("not a relay destination")?;
    let flow = Flow {
        inbound: &inbound.tag,
        email: &client.user.email,
        id: client.id,
        route: 0,
        peer,
        listener,
    };
    // Xray's RelayInbound dispatches the next hop through the router, so
    // routing rules and the default outbound apply here too.
    let origin = crate::open_metered_tcp(
        backend,
        &target,
        &inbound.sniffing,
        flow,
        traffic,
        &Detected::default(),
    )
    .await?;
    let progress = half_close::Progress::default();
    let idle = origin.meter().policy().conn_idle_timeout();
    let (source, mut destination) = origin.into_split();
    let (recv, mut send) = socket.into_split();
    let mut recv = progress.reader(recv);
    let mut source = progress.reader(source);
    // `destination` is the metered writer, so these handshake bytes are
    // counted as uplink just like the following copy.
    destination.write_all(&forwarded).await?;
    let uplink = async {
        half_close::copy_with_capacity(&mut recv, &mut destination, BATCH).await?;
        destination.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    let downlink = async {
        half_close::copy_with_capacity(&mut source, &mut send, BATCH).await?;
        send.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    let relay = half_close::join(uplink, downlink, progress.clone());
    tokio::select! {
        result = half_close::until_idle(relay, progress, idle) => result,
        _ = client.user.revoked() => Ok(()),
    }
}

enum ReadPhase {
    Initial { data: Vec<u8>, pos: usize },
    NeedLen,
    NeedChunk { len: usize },
    Plain { pos: usize, end: usize },
    Eof,
}

/// Streaming AEAD chunk reader that decrypts in place and frees its ciphertext
/// buffer whenever stalled between chunks.
struct SsChunkReader<R> {
    inner: R,
    key: aead::LessSafeKey,
    sequence: u64,
    max_chunk: usize,
    phase: ReadPhase,
    wire: Vec<u8>,
    wire_pos: usize,
    wire_filled: usize,
}

impl<R> Drop for SsChunkReader<R> {
    fn drop(&mut self) {
        release_wire_buf(&mut self.wire);
    }
}

impl<R> SsChunkReader<R> {
    fn legacy(inner: R, key: aead::LessSafeKey, first_len: usize) -> Self {
        Self {
            inner,
            key,
            sequence: 1,
            max_chunk: MAX_CHUNK,
            phase: ReadPhase::NeedChunk { len: first_len },
            wire: Vec::new(),
            wire_pos: 0,
            wire_filled: 0,
        }
    }

    fn modern(inner: R, key: aead::LessSafeKey, initial_plain: Vec<u8>) -> Self {
        let phase = if initial_plain.is_empty() {
            ReadPhase::NeedLen
        } else {
            ReadPhase::Initial {
                data: initial_plain,
                pos: 0,
            }
        };
        Self {
            inner,
            key,
            sequence: 2,
            max_chunk: usize::from(u16::MAX),
            phase,
            wire: Vec::new(),
            wire_pos: 0,
            wire_filled: 0,
        }
    }

    fn release_wire_if_empty(&mut self) {
        if self.wire_pos == self.wire_filled {
            release_wire_buf(&mut self.wire);
            self.wire_pos = 0;
            self.wire_filled = 0;
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for SsChunkReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let initial_filled = dst.filled().len();
        let this = &mut *self;
        loop {
            match &mut this.phase {
                ReadPhase::Eof => return Poll::Ready(Ok(())),
                ReadPhase::Initial { data, pos } => {
                    let take = dst.remaining().min(data.len() - *pos);
                    dst.put_slice(&data[*pos..*pos + take]);
                    *pos += take;
                    if *pos == data.len() {
                        this.phase = ReadPhase::NeedLen;
                    }
                    if dst.remaining() == 0 {
                        return Poll::Ready(Ok(()));
                    }
                }
                ReadPhase::Plain { pos, end } => {
                    let take = dst.remaining().min(*end - *pos);
                    dst.put_slice(&this.wire[*pos..*pos + take]);
                    *pos += take;
                    if *pos == *end {
                        this.phase = ReadPhase::NeedLen;
                        if this.wire_pos == this.wire_filled {
                            this.wire_pos = 0;
                            this.wire_filled = 0;
                        }
                    }
                    if dst.remaining() == 0 {
                        return Poll::Ready(Ok(()));
                    }
                }
                ReadPhase::NeedLen | ReadPhase::NeedChunk { .. } => {
                    let needed = match this.phase {
                        ReadPhase::NeedLen => 2 + TAG_SIZE,
                        ReadPhase::NeedChunk { len } => len + TAG_SIZE,
                        _ => unreachable!(),
                    };
                    if this.wire_filled - this.wire_pos < needed {
                        if this.wire.len() - this.wire_pos < needed
                            || this.wire_filled == this.wire.len()
                        {
                            this.wire.copy_within(this.wire_pos..this.wire_filled, 0);
                            this.wire_filled -= this.wire_pos;
                            this.wire_pos = 0;
                            let want = needed.max(BATCH + 4 * (2 + TAG_SIZE) + 4 * TAG_SIZE);
                            if this.wire.len() < want {
                                if this.wire_filled == 0 {
                                    this.wire = take_wire_buf(want);
                                }
                                this.wire.resize(want, 0);
                            }
                        }
                        let mut rb = ReadBuf::new(&mut this.wire[this.wire_filled..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    let clean_eof = matches!(this.phase, ReadPhase::NeedLen)
                                        && this.wire_pos == this.wire_filled;
                                    this.phase = ReadPhase::Eof;
                                    this.wire = Vec::new();
                                    this.wire_pos = 0;
                                    this.wire_filled = 0;
                                    if clean_eof {
                                        return Poll::Ready(Ok(()));
                                    }
                                    return Poll::Ready(Err(io::Error::from(
                                        io::ErrorKind::UnexpectedEof,
                                    )));
                                }
                                this.wire_filled += n;
                            }
                            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                            Poll::Pending => {
                                if dst.filled().len() > initial_filled {
                                    return Poll::Ready(Ok(()));
                                }
                                this.release_wire_if_empty();
                                return Poll::Pending;
                            }
                        }
                        if this.wire_filled - this.wire_pos < needed {
                            continue;
                        }
                    }

                    let start = this.wire_pos;
                    let end = start + needed;
                    match this.phase {
                        ReadPhase::NeedLen => {
                            open(&this.key, this.sequence, &mut this.wire[start..end])
                                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
                            let len = usize::from(u16::from_be_bytes([
                                this.wire[start],
                                this.wire[start + 1],
                            ]));
                            if len > this.max_chunk {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "oversize Shadowsocks TCP chunk",
                                )));
                            }
                            this.wire_pos = end;
                            this.sequence += 1;
                            this.phase = ReadPhase::NeedChunk { len };
                        }
                        ReadPhase::NeedChunk { len: _ } => {
                            let plain_len =
                                open(&this.key, this.sequence, &mut this.wire[start..end])
                                    .map_err(|err| {
                                        io::Error::new(io::ErrorKind::InvalidData, err)
                                    })?;
                            this.wire_pos = end;
                            this.sequence += 1;
                            if plain_len == 0 {
                                this.phase = ReadPhase::NeedLen;
                                if this.wire_pos == this.wire_filled {
                                    this.wire_pos = 0;
                                    this.wire_filled = 0;
                                }
                            } else {
                                this.phase = ReadPhase::Plain {
                                    pos: start,
                                    end: start + plain_len,
                                };
                            }
                        }
                        _ => unreachable!(),
                    }
                }
            }
        }
    }
}

enum WriterMode<'a> {
    Legacy {
        client: &'a Client,
        salts: &'a Mutex<Salts>,
        state: Option<(aead::LessSafeKey, u64)>,
    },
    Modern {
        method: Method,
        psk: &'a [u8],
        request_salt: Vec<u8>,
        state: Option<(aead::LessSafeKey, u64)>,
    },
}

const SS_WIRE_POOL_LIMIT: usize = 2;
const SS_WIRE_BUF_CAP: usize = BATCH + 4 * (2 + 2 * TAG_SIZE) + SALT_SIZE + 64;

thread_local! {
    static SS_WIRE_POOL: std::cell::RefCell<Vec<Vec<u8>>> = const { std::cell::RefCell::new(Vec::new()) };
}

fn take_wire_buf(min_cap: usize) -> Vec<u8> {
    if min_cap <= SS_WIRE_BUF_CAP {
        let reused = SS_WIRE_POOL.with(|pool| pool.borrow_mut().pop());
        if let Some(mut buf) = reused {
            buf.clear();
            return buf;
        }
        return Vec::with_capacity(SS_WIRE_BUF_CAP);
    }
    Vec::with_capacity(min_cap)
}

fn release_wire_buf(buf: &mut Vec<u8>) {
    let mut old = std::mem::take(buf);
    if old.capacity() >= SS_WIRE_BUF_CAP && old.capacity() <= SS_WIRE_BUF_CAP * 2 {
        old.clear();
        let _ = SS_WIRE_POOL.try_with(|pool| {
            let mut pool = pool.borrow_mut();
            if pool.len() < SS_WIRE_POOL_LIMIT {
                pool.push(old);
            }
        });
    }
}

/// Streaming AEAD chunk writer that batches ciphertext frames directly into the
/// socket and returns its buffer to a bounded thread-local pool when flushed or shut down.
struct SsChunkWriter<'a, W> {
    inner: W,
    mode: WriterMode<'a>,
    wire: Vec<u8>,
    wire_pos: usize,
}

impl<W> Drop for SsChunkWriter<'_, W> {
    fn drop(&mut self) {
        release_wire_buf(&mut self.wire);
    }
}

impl<'a, W> SsChunkWriter<'a, W> {
    fn legacy(inner: W, client: &'a Client, salts: &'a Mutex<Salts>) -> Self {
        Self {
            inner,
            mode: WriterMode::Legacy {
                client,
                salts,
                state: None,
            },
            wire: Vec::new(),
            wire_pos: 0,
        }
    }

    fn modern(inner: W, method: Method, client: &'a Client, request_salt: Vec<u8>) -> Result<Self> {
        let (psk, _) = client.psk.as_ref().context("not a 2022 account")?;
        Ok(Self {
            inner,
            mode: WriterMode::Modern {
                method,
                psk,
                request_salt,
                state: None,
            },
            wire: Vec::new(),
            wire_pos: 0,
        })
    }

    fn poll_drain_wire(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>>
    where
        W: AsyncWrite + Unpin,
    {
        while self.wire_pos < self.wire.len() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.wire[self.wire_pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
            }
            self.wire_pos += n;
        }
        self.wire.clear();
        self.wire_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for SsChunkWriter<'_, W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        src: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        ready!(this.poll_drain_wire(cx))?;
        if src.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = src.len().min(BATCH);
        let input = &src[..take];
        let chunks = take.div_ceil(MAX_CHUNK);
        let needed = take + chunks * (2 + 2 * TAG_SIZE) + SALT_SIZE + 64;
        if this.wire.capacity() < needed {
            this.wire = take_wire_buf(needed);
        }
        match &mut this.mode {
            WriterMode::Legacy {
                client,
                salts,
                state,
            } => {
                let (key, sequence) = match state {
                    Some((key, seq)) => (key, seq),
                    None => {
                        let salt = response_salt(client, salts).map_err(io::Error::other)?;
                        let key = session_key(client, &salt);
                        this.wire.extend_from_slice(&salt);
                        let entry = state.insert((key, 0));
                        (&mut entry.0, &mut entry.1)
                    }
                };
                for chunk in input.chunks(MAX_CHUNK) {
                    append_sealed(
                        key,
                        *sequence,
                        &(chunk.len() as u16).to_be_bytes(),
                        &mut this.wire,
                    )
                    .map_err(io::Error::other)?;
                    append_sealed(key, *sequence + 1, chunk, &mut this.wire)
                        .map_err(io::Error::other)?;
                    *sequence += 2;
                }
            }
            WriterMode::Modern {
                method,
                psk,
                request_salt,
                state,
            } => match state {
                Some((key, sequence)) => {
                    for chunk in input.chunks(MAX_CHUNK) {
                        append_sealed(
                            key,
                            *sequence,
                            &(chunk.len() as u16).to_be_bytes(),
                            &mut this.wire,
                        )
                        .map_err(io::Error::other)?;
                        append_sealed(key, *sequence + 1, chunk, &mut this.wire)
                            .map_err(io::Error::other)?;
                        *sequence += 2;
                    }
                }
                None => {
                    let first_len = input.len().min(MAX_CHUNK);
                    let key = ss2022::encode_response_header(
                        *method,
                        psk,
                        request_salt,
                        &input[..first_len],
                        &mut this.wire,
                    )
                    .map_err(io::Error::other)?;
                    let mut sequence = 2;
                    for chunk in input[first_len..].chunks(MAX_CHUNK) {
                        append_sealed(
                            &key,
                            sequence,
                            &(chunk.len() as u16).to_be_bytes(),
                            &mut this.wire,
                        )
                        .map_err(io::Error::other)?;
                        append_sealed(&key, sequence + 1, chunk, &mut this.wire)
                            .map_err(io::Error::other)?;
                        sequence += 2;
                    }
                    *state = Some((key, sequence));
                }
            },
        }
        while this.wire_pos < this.wire.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.wire[this.wire_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(n)) => this.wire_pos += n,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => break,
            }
        }
        if this.wire_pos == this.wire.len() {
            this.wire.clear();
            this.wire_pos = 0;
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.poll_drain_wire(cx))?;
        release_wire_buf(&mut this.wire);
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.poll_drain_wire(cx))?;
        if let WriterMode::Modern {
            method,
            psk,
            request_salt,
            state,
        } = &mut this.mode
            && state.is_none()
        {
            let key =
                ss2022::encode_response_header(*method, psk, request_salt, &[], &mut this.wire)
                    .map_err(io::Error::other)?;
            *state = Some((key, 2));
            ready!(this.poll_drain_wire(cx))?;
        }
        release_wire_buf(&mut this.wire);
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// What an inbound connection's first bytes established.
enum Opening {
    Legacy {
        client: Client,
        key: aead::LessSafeKey,
        length: Vec<u8>,
    },
    Modern {
        client: Client,
        key: aead::LessSafeKey,
        salt: Vec<u8>,
        target: Target,
        /// The first payload bytes decrypted from the request header.
        payload: Vec<u8>,
    },
}

impl Opening {
    fn client(&self) -> &Client {
        match self {
            Self::Legacy { client, .. } | Self::Modern { client, .. } => client,
        }
    }
}

impl Inbound {
    /// The 2022 user whose key hashes to `identity`; the only user without one.
    fn named(&self, identity: Option<[u8; 16]>) -> Result<Client> {
        let users = self.users.read().unwrap();
        if let (
            None,
            Some(Modern {
                single: Some(id), ..
            }),
        ) = (identity, &self.modern)
        {
            // Users added later never share the server's own key.
            return users
                .get(id)
                .cloned()
                .context("unknown Shadowsocks 2022 user");
        }
        users
            .values()
            .find(|client| {
                client
                    .psk
                    .as_ref()
                    .is_some_and(|(_, hash)| identity.is_none_or(|named| named == *hash))
            })
            .cloned()
            .context("unknown Shadowsocks 2022 user")
    }
}

async fn accept_modern(
    socket: &mut (impl AsyncRead + Unpin),
    inbound: &Inbound,
    modern: &Modern,
) -> Result<Opening> {
    let mut salt = vec![0; modern.method.key_length()];
    socket.read_exact(&mut salt).await?;
    let identity = if modern.many {
        let mut header = [0; 16];
        socket.read_exact(&mut header).await?;
        Some(modern.method.identify(&modern.key, &salt, header)?)
    } else {
        None
    };
    let mut fixed = [0; ss2022::FIXED_REQUEST + TAG_SIZE];
    socket.read_exact(&mut fixed).await?;
    let client = inbound.named(identity)?;
    let (psk, _) = client.psk.as_ref().context("not a 2022 account")?;
    let key = modern.method.session(psk, &salt);
    let (target, payload) = ss2022::request_body(socket, &key, &mut fixed).await?;
    // Only an authentic request may take a place in the replay cache.
    let mut seen = [0; SALT_SIZE];
    seen[..salt.len()].copy_from_slice(&salt);
    inbound
        .salts
        .lock()
        .unwrap()
        .accept(client.salt_scope, seen)?;
    Ok(Opening::Modern {
        client,
        key,
        salt,
        target,
        payload,
    })
}

async fn decrypt_tcp(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    key: aead::LessSafeKey,
    first_length: Vec<u8>,
) -> Result<()> {
    let mut length = first_length.as_slice().try_into().map(u16::from_be_bytes)?;
    let mut sequence = 1;
    let mut data = Vec::with_capacity(MAX_CHUNK + TAG_SIZE);
    loop {
        ensure!(
            usize::from(length) <= MAX_CHUNK,
            "oversize Shadowsocks TCP chunk"
        );
        data.resize(usize::from(length) + TAG_SIZE, 0);
        reader.read_exact(&mut data).await?;
        let size = open(&key, sequence, &mut data)?;
        writer.write_all(&data[..size]).await?;
        let mut next = [0; 2 + TAG_SIZE];
        if reader.read(&mut next[..1]).await? == 0 {
            break;
        }
        reader.read_exact(&mut next[1..]).await?;
        open(&key, sequence + 1, &mut next)?;
        length = u16::from_be_bytes([next[0], next[1]]);
        sequence += 2;
    }
    writer.shutdown().await?;
    Ok(())
}

async fn encrypt_tcp(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    client: &Client,
    salts: &Mutex<Salts>,
) -> Result<()> {
    let mut payload = vec![0; BATCH];
    let mut size = reader.read(&mut payload).await?;
    if size != 0 {
        let salt = response_salt(client, salts)?;
        let key = session_key(client, &salt);
        let mut sequence = 0;
        let mut wire = salt.to_vec();
        while size != 0 {
            for chunk in payload[..size].chunks(MAX_CHUNK) {
                append_sealed(
                    &key,
                    sequence,
                    &(chunk.len() as u16).to_be_bytes(),
                    &mut wire,
                )?;
                append_sealed(&key, sequence + 1, chunk, &mut wire)?;
                sequence += 2;
            }
            writer.write_all(&wire).await?;
            wire.clear();
            size = reader.read(&mut payload).await?;
        }
    }
    writer.shutdown().await?;
    Ok(())
}

pub(crate) fn append_sealed(
    key: &aead::LessSafeKey,
    sequence: u64,
    plain: &[u8],
    wire: &mut Vec<u8>,
) -> Result<()> {
    let start = wire.len();
    wire.extend_from_slice(plain);
    let tag = key
        .seal_in_place_separate_tag(nonce(sequence), aead::Aad::empty(), &mut wire[start..])
        .map_err(|_| anyhow::anyhow!("Shadowsocks AEAD encryption failed"))?;
    wire.extend_from_slice(tag.as_ref());
    Ok(())
}

async fn serve_udp(
    socket: Arc<UdpSocket>,
    inbound: Arc<Inbound>,
    backend: Arc<Backend>,
    traffic: Arc<Traffic>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let listener = canonical_address(socket.local_addr()?);
    crate::log::info(
        "transport/internet/udp",
        &format!("listening udp on {listener} [{}]", inbound.tag),
    );
    let mut data = vec![0; MAX_DATAGRAM];
    let mut sessions = HashMap::<(SocketAddr, Uuid), Uplink>::new();
    // Whom each peer last authenticated as, with that session: its next packets
    // try that user first, and a live session is found with one lookup.
    let mut known = HashMap::<SocketAddr, (Uuid, Option<Uplink>)>::new();
    // Ciphertext copy for the known-peer path: a failed open leaves the buffer
    // unspecified, and the full search needs the original.
    let mut scratch = Vec::new();
    let mut cleanup = tokio::time::interval(Duration::from_secs(30));
    cleanup.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    cleanup.tick().await;
    loop {
        let (size, peer) = tokio::select! {
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
                continue;
            }
            _ = cleanup.tick() => {
                sessions.retain(|_, uplink| !uplink.is_closed());
                known.retain(|peer, (id, _)| sessions.contains_key(&(*peer, *id)));
                inbound.salts.lock().unwrap().prune();
                continue;
            }
            // A failed receive (ICMP error, ENOBUFS) must not end the listener.
            received = socket.recv_from(&mut data) => match received {
                Ok(received) => received,
                Err(_) => continue,
            },
        };
        if size < SALT_SIZE + TAG_SIZE + 1 {
            continue;
        }
        let salt: Salt = data[..SALT_SIZE].try_into()?;
        let hint = known.get(&peer);
        if let Some((id, Some(sender))) = hint
            && !sender.is_closed()
            && let Some(length) =
                open_as(&inbound, *id, &salt, &data[SALT_SIZE..size], &mut scratch)
        {
            // The peer's current user and session: no search, no clone of the user.
            if let Ok(packet) = parse_datagram(&mut scratch[..length]).await {
                sender.try_send(packet);
            }
            continue;
        }
        // Not this user's key any more (or tampered, or no live session): the
        // full search decides, on the untouched ciphertext.
        let Ok((client, _, mut plaintext)) = authenticate(
            &inbound,
            peer.ip(),
            salt,
            &data[SALT_SIZE..size],
            false,
            hint.map(|(id, _)| *id),
        ) else {
            continue;
        };
        let fits = known.len() < MAX_UDP_SESSIONS || known.contains_key(&peer);
        if fits {
            known.insert(peer, (client.id, None));
        }
        let Ok(packet) = parse_datagram(&mut plaintext).await else {
            continue;
        };
        let key = (peer, client.id);
        if sessions.get(&key).is_some_and(Uplink::is_closed) {
            sessions.remove(&key);
        }
        if sessions.len() >= MAX_UDP_SESSIONS && !sessions.contains_key(&key) {
            continue;
        }
        let sender = sessions.entry(key).or_insert_with(|| {
            let (uplink, input, activity) = Uplink::new();
            let (socket, inbound, backend, traffic) = (
                socket.clone(),
                inbound.clone(),
                backend.clone(),
                traffic.clone(),
            );
            let client = client.clone();
            tokio::spawn(async move {
                let answers = Answers::Legacy(peer);
                let _ = udp_session(
                    socket, answers, listener, &inbound, &backend, traffic, client, input, activity,
                )
                .await;
            });
            uplink
        });
        if fits {
            known.insert(peer, (client.id, Some(sender.clone())));
        }
        sender.try_send(packet);
    }
}

/// Opens a legacy datagram with user `id`'s key into `scratch`; the plaintext length.
fn open_as(
    inbound: &Inbound,
    id: Uuid,
    salt: &Salt,
    ciphertext: &[u8],
    scratch: &mut Vec<u8>,
) -> Option<usize> {
    let users = inbound.users.read().unwrap();
    let client = users.get(&id).filter(|client| client.psk.is_none())?;
    scratch.clear();
    scratch.extend_from_slice(ciphertext);
    session_key(client, salt)
        .open_in_place(nonce(0), aead::Aad::empty(), &mut scratch[..])
        .ok()
        .map(|plain| plain.len())
}

/// Parses an opened legacy datagram: address, then payload.
async fn parse_datagram(plaintext: &mut [u8]) -> Result<Packet> {
    let first = plaintext
        .first_mut()
        .context("empty Shadowsocks datagram")?;
    *first &= 0x0f;
    let mut body = &plaintext[..];
    let target = read_socks_target(&mut body).await?;
    Ok(Packet {
        target,
        data: body.to_vec(),
    })
}

/// How a UDP session's replies are sealed and where they go.
enum Answers {
    Legacy(SocketAddr),
    /// The client may move; replies follow its latest packet.
    Modern(ss2022::Replies, Arc<Mutex<SocketAddr>>),
    /// A relay passes the next hop's packets back as they are.
    Relay(Arc<Mutex<SocketAddr>>),
}

impl Answers {
    fn peer(&self) -> SocketAddr {
        match self {
            Self::Legacy(peer) => *peer,
            Self::Modern(_, peer) | Self::Relay(peer) => *peer.lock().unwrap(),
        }
    }
}

/// The listener's end of a UDP session: packets go straight to the session's
/// relay, and count as its activity.
#[derive(Clone)]
struct Uplink {
    packets: mpsc::Sender<Packet>,
    activity: Arc<udp::Activity>,
}

impl Uplink {
    fn new() -> (Self, mpsc::Receiver<Packet>, Arc<udp::Activity>) {
        let (packets, input) = mpsc::channel(32);
        let activity = Arc::new(udp::Activity::new());
        let uplink = Self {
            packets,
            activity: activity.clone(),
        };
        (uplink, input, activity)
    }

    fn is_closed(&self) -> bool {
        self.packets.is_closed()
    }

    /// Queues `packet` for the relay; a full queue drops it.
    fn try_send(&self, packet: Packet) {
        self.activity.touch();
        let _ = self.packets.try_send(packet);
    }
}

/// One 2022 client session, scoped to the user that owns the packet id.
/// Session ids are chosen by clients and are not unique across users.
struct Session {
    sender: Uplink,
    peer: Arc<Mutex<SocketAddr>>,
}

async fn serve_modern_udp(
    socket: Arc<UdpSocket>,
    inbound: Arc<Inbound>,
    backend: Arc<Backend>,
    traffic: Arc<Traffic>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let modern = inbound.modern.clone().context("not a 2022 inbound")?;
    let listener = canonical_address(socket.local_addr()?);
    crate::log::info(
        "transport/internet/udp",
        &format!("listening udp on {listener} [{}]", inbound.tag),
    );
    let mut data = vec![0; MAX_DATAGRAM];
    // Replay windows, relay workers, and client addresses are all keyed by
    // the authenticated user as well as the client-chosen session id.
    let mut sessions = HashMap::<(Uuid, u64), Session>::new();
    let mut cleanup = tokio::time::interval(Duration::from_secs(30));
    cleanup.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    cleanup.tick().await;
    loop {
        let (size, peer) = tokio::select! {
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
                continue;
            }
            _ = cleanup.tick() => {
                sessions.retain(|_, session| !session.sender.is_closed());
                continue;
            }
            received = socket.recv_from(&mut data) => match received {
                Ok(received) => received,
                Err(_) => continue,
            },
        };
        let packet = &mut data[..size];
        if modern.relay {
            let Ok((header, identity)) = ss2022::relay_identity(modern.method, &modern.key, packet)
            else {
                continue;
            };
            let id = u64::from_be_bytes(header[..8].try_into()?);
            let number = u64::from_be_bytes(header[8..].try_into()?);
            let Ok(client) = inbound.named(Some(identity)) else {
                continue;
            };
            let (Some(target), Some((psk, _))) = (client.relay.clone(), client.psk.clone()) else {
                continue;
            };
            let Ok(data) = ss2022::relay_packet(modern.method, &psk, &header, packet) else {
                continue;
            };
            if !modern.accept_udp_packet(client.id(), id, number) {
                continue;
            }
            let key = (client.id(), id);
            if sessions
                .get(&key)
                .is_some_and(|session| session.sender.is_closed())
            {
                sessions.remove(&key);
            }
            if !sessions.contains_key(&key) {
                if sessions.len() >= MAX_UDP_SESSIONS {
                    continue;
                }
                let (sender, input, activity) = Uplink::new();
                let at = Arc::new(Mutex::new(peer));
                let answers = Answers::Relay(at.clone());
                let (socket, inbound, backend, traffic, owner) = (
                    socket.clone(),
                    inbound.clone(),
                    backend.clone(),
                    traffic.clone(),
                    client.clone(),
                );
                tokio::spawn(async move {
                    let _ = udp_session(
                        socket, answers, listener, &inbound, &backend, traffic, owner, input,
                        activity,
                    )
                    .await;
                });
                sessions.insert(key, Session { sender, peer: at });
            }
            let session = sessions.get_mut(&key).context("session just inserted")?;
            *session.peer.lock().unwrap() = peer;
            let _ = session.sender.try_send(Packet { target, data });
            continue;
        }
        let (id, number, client, psk, target, payload) = if modern.method.is_chacha() {
            let Ok((id, number, target, payload)) =
                ss2022::open_chacha_client_packet(&modern.key, packet).await
            else {
                continue;
            };
            let Ok(client) = inbound.named(None) else {
                continue;
            };
            let Some((psk, _)) = client.psk.clone() else {
                continue;
            };
            (id, number, client, psk, target, payload)
        } else {
            let Ok((header, identity)) =
                ss2022::packet_identity(modern.method, &modern.key, packet, modern.many)
            else {
                continue;
            };
            let id = u64::from_be_bytes(header[..8].try_into()?);
            let number = u64::from_be_bytes(header[8..].try_into()?);
            // Select the user from the authenticated identity on every
            // packet; never infer ownership from the client-chosen id.
            let Ok(client) = inbound.named(identity) else {
                continue;
            };
            let Some((psk, _)) = client.psk.clone() else {
                continue;
            };
            let body = &mut packet[if modern.many { 32 } else { 16 }..];
            let Ok((target, payload)) =
                ss2022::packet_payload(modern.method, &psk, &header, body).await
            else {
                continue;
            };
            (id, number, client, psk, target, payload)
        };
        if !modern.accept_udp_packet(client.id(), id, number) {
            continue;
        }
        let key = (client.id(), id);
        if sessions
            .get(&key)
            .is_some_and(|session| session.sender.is_closed())
        {
            sessions.remove(&key);
        }
        if !sessions.contains_key(&key) {
            if sessions.len() >= MAX_UDP_SESSIONS {
                continue;
            }
            let (sender, input, activity) = Uplink::new();
            let at = Arc::new(Mutex::new(peer));
            let Ok(replies) = ss2022::Replies::new(modern.method, &psk, id) else {
                continue;
            };
            let answers = Answers::Modern(replies, at.clone());
            let (socket, inbound, backend, traffic, owner) = (
                socket.clone(),
                inbound.clone(),
                backend.clone(),
                traffic.clone(),
                client.clone(),
            );
            tokio::spawn(async move {
                let _ = udp_session(
                    socket, answers, listener, &inbound, &backend, traffic, owner, input, activity,
                )
                .await;
            });
            sessions.insert(key, Session { sender, peer: at });
        }
        let session = sessions.get_mut(&key).context("session just inserted")?;
        *session.peer.lock().unwrap() = peer;
        session.sender.try_send(Packet {
            target,
            data: payload,
        });
    }
}

/// `salt ‖ seal(address ‖ payload)` built in one buffer and sealed in place.
fn seal_legacy_reply(
    client: &Client,
    salt: &Salt,
    reply: &Packet,
    wire: &mut Vec<u8>,
) -> Result<()> {
    wire.clear();
    wire.reserve(SALT_SIZE + 1 + 1 + 255 + 2 + reply.data.len() + TAG_SIZE);
    wire.extend_from_slice(salt);
    put_socks_target(wire, &reply.target)?;
    wire.extend_from_slice(&reply.data);
    let tag = session_key(client, salt)
        .seal_in_place_separate_tag(nonce(0), aead::Aad::empty(), &mut wire[SALT_SIZE..])
        .map_err(|_| anyhow::anyhow!("Shadowsocks AEAD encryption failed"))?;
    wire.extend_from_slice(tag.as_ref());
    Ok(())
}

async fn udp_session(
    socket: Arc<UdpSocket>,
    answers: Answers,
    listener: SocketAddr,
    inbound: &Inbound,
    backend: &Backend,
    traffic: Arc<Traffic>,
    client: Client,
    input: mpsc::Receiver<Packet>,
    activity: Arc<udp::Activity>,
) -> Result<()> {
    let ctx = ContextInfo {
        backend,
        traffic,
        sniffing: &inbound.sniffing,
        flow: Flow {
            inbound: &inbound.tag,
            email: &client.user.email,
            id: client.id,
            route: 0,
            peer: canonical_address(answers.peer()),
            listener,
        },
    };
    // Replies are sealed and sent by the task that receives them from the
    // destination, with no hop through this one.
    let seal: Box<udp::Seal> = match answers {
        Answers::Legacy(peer) => {
            let client = client.clone();
            Box::new(move |reply, wire| {
                let mut salt = [0; SALT_SIZE];
                fill_random(&mut salt).ok()?;
                seal_legacy_reply(&client, &salt, reply, wire).ok()?;
                (wire.len() <= MAX_DATAGRAM).then_some(peer)
            })
        }
        Answers::Modern(sealer, peer) => {
            let sealer = Mutex::new(sealer);
            Box::new(move |reply, wire| {
                *wire = sealer
                    .lock()
                    .unwrap()
                    .seal(&reply.target, &reply.data)
                    .ok()?;
                (wire.len() <= MAX_DATAGRAM).then(|| *peer.lock().unwrap())
            })
        }
        // A relay passes the next hop's packets back as they are.
        Answers::Relay(peer) => Box::new(move |reply, wire| {
            wire.clear();
            wire.extend_from_slice(&reply.data);
            (wire.len() <= MAX_DATAGRAM).then(|| *peer.lock().unwrap())
        }),
    };
    let replies = udp::Replies::Datagram(Arc::new(udp::DatagramSink::new(socket, seal)));
    // The listener hands packets straight to the relay and counts them as
    // activity; the session ends after UDP_IDLE without uplink packets.
    tokio::select! {
        () = udp::until_idle(&activity, UDP_IDLE) => Ok(()),
        result = udp::relay_packets(input, replies, &ctx) => result,
        _ = client.user.revoked() => Ok(()),
    }
}

#[cfg(test)]
mod write_tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    #[derive(Default)]
    struct Writes(Vec<Vec<u8>>);

    impl AsyncWrite for Writes {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.0.push(data.to_vec());
            Poll::Ready(Ok(data.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    // Each write is a packet with TCP_NODELAY: a chunk's length and body, and
    // all chunks available at once, belong in one.
    #[tokio::test]
    async fn encrypted_chunks_are_written_together() {
        let client = Client::from_account(
            "a".into(),
            Account {
                password: "secret".into(),
                cipher_type: 0,
                iv_check: false,
            },
        )
        .unwrap();
        let input = vec![5_u8; 2 * BATCH];
        let mut wire = Writes::default();
        encrypt_tcp(
            input.as_slice(),
            &mut wire,
            &client,
            &Mutex::new(Salts::default()),
        )
        .await
        .unwrap();
        // Like Xray, the salt leaves with the first chunk, not as a lone packet.
        assert_eq!(wire.0.len(), 2, "one write per batch");
        // Only full chunks: a read one byte longer than a chunk would add a one-byte one.
        let chunk = 2 + TAG_SIZE + MAX_CHUNK + TAG_SIZE;
        assert_eq!(wire.0.concat().len(), SALT_SIZE + 8 * chunk);

        let salt: Salt = wire.0[0][..SALT_SIZE].try_into().unwrap();
        let key = session_key(&client, &salt);
        let mut batch = wire.0.concat().split_off(SALT_SIZE);
        let (mut sequence, mut plain) = (0, Vec::new());
        let mut rest = batch.as_mut_slice();
        while !rest.is_empty() {
            let (length, tail) = rest.split_at_mut(2 + TAG_SIZE);
            open(&key, sequence, length).unwrap();
            let size = usize::from(u16::from_be_bytes([length[0], length[1]]));
            assert!(size <= MAX_CHUNK);
            let (body, tail) = tail.split_at_mut(size + TAG_SIZE);
            open(&key, sequence + 1, body).unwrap();
            plain.extend_from_slice(&body[..size]);
            sequence += 2;
            rest = tail;
        }
        assert_eq!(plain, input);
    }
}

/// The client side: a Shadowsocks server used as an outbound.
#[derive(Clone)]
pub struct Remote {
    server: Target,
    client: Client,
    /// Set for the 2022 methods.
    modern: Option<Arc<Keys>>,
    /// This UDP flow's 2022 session id and next packet number.
    session: Arc<(u64, AtomicU64)>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoteSettings {
    address: String,
    port: u16,
    method: String,
    password: String,
    #[serde(default, rename = "level")]
    _level: u32,
    #[serde(default, rename = "email")]
    _email: String,
    // Which networks the server takes; ours are asked for either.
    #[serde(default, rename = "network")]
    _network: serde_json::Value,
    #[serde(default)]
    uot: bool,
    #[serde(default, rename = "UoTVersion")]
    _uot_version: u32,
    #[serde(default, rename = "ivCheck")]
    _iv_check: bool,
}

/// How long the request header waits for the application's first bytes.
const FIRST_PAYLOAD: Duration = Duration::from_millis(100);

impl Remote {
    /// Xray's `{"servers": [...]}` form or one server written into `settings`.
    pub fn parse(mut settings: serde_json::Value) -> Result<Self> {
        if let Some(servers) = settings.get_mut("servers").and_then(|v| v.as_array_mut()) {
            ensure!(servers.len() == 1, "expected one Shadowsocks server");
            settings = servers.remove(0);
        }
        let settings: RemoteSettings = serde_json::from_value(settings)?;
        ensure!(!settings.uot, "Shadowsocks UDP over TCP is not supported");
        let (modern, legacy_cipher) = match Method::parse(&settings.method) {
            Some(method) => (
                Some(Arc::new(Keys::parse(method, &settings.password)?)),
                Cipher::Chacha20Poly1305,
            ),
            None => {
                let cipher = Cipher::parse_method(&settings.method)
                    .filter(|c| matches!(c, Cipher::Chacha20Poly1305 | Cipher::Aes256Gcm))
                    .with_context(|| {
                        format!("unsupported Shadowsocks cipher {}", settings.method)
                    })?;
                (None, cipher)
            }
        };
        let host = match settings.address.parse() {
            Ok(ip) => crate::routing::Host::Ip(ip),
            Err(_) => crate::routing::Host::Name(
                crate::routing::validate_domain(&settings.address)?.to_owned(),
            ),
        };
        ensure!(settings.port != 0, "invalid Shadowsocks port");
        Ok(Self {
            server: Target {
                host,
                port: settings.port,
            },
            client: Client::with_cipher(
                Uuid::nil(),
                "outbound".into(),
                settings.password,
                legacy_cipher,
            )?,
            modern,
            session: new_session(),
        })
    }

    /// This server with a UDP session of its own, one for each flow.
    pub fn flow(&self) -> Self {
        Self {
            session: new_session(),
            ..self.clone()
        }
    }

    async fn addresses(&self, router: &crate::routing::Router) -> Result<Vec<SocketAddr>> {
        router.resolve(&self.server, false, false).await
    }

    /// A tunnel to `target` through the server.
    pub async fn connect(
        &self,
        router: &crate::routing::Router,
        target: &Target,
    ) -> Result<tokio::io::DuplexStream> {
        let addresses = self.addresses(router).await?;
        let socket = crate::nodelay(crate::address::connect_tcp_any(addresses.as_slice()).await?)?;
        let mut header = Vec::new();
        put_socks_target(&mut header, target)?;
        let (local, remote) = tokio::io::duplex(2 * BATCH);
        let client = self.client.clone();
        let modern = self.modern.clone();
        let target = target.clone();
        tokio::spawn(async move {
            let relayed = match modern {
                Some(keys) => relay_modern(socket, remote, target, &keys).await,
                None => relay_client(socket, remote, header, client).await,
            };
            if let Err(error) = relayed {
                crate::log::debug("proxy/shadowsocks/outbound", &format!("closed: {error:#}"));
            }
        });
        Ok(local)
    }

    /// The datagram carrying `data` to `target`, and where to send it.
    pub fn seal_datagram(&self, target: &Target, data: &[u8]) -> Result<Vec<u8>> {
        if let Some(keys) = &self.modern {
            let packet = self.session.1.fetch_add(1, Relaxed);
            return keys.seal_datagram(self.session.0, packet, target, data);
        }
        let mut salt = [0; SALT_SIZE];
        fill_random(&mut salt)?;
        let mut body = Vec::new();
        put_socks_target(&mut body, target)?;
        body.extend_from_slice(data);
        seal(&session_key(&self.client, &salt), 0, &mut body)?;
        let mut packet = salt.to_vec();
        packet.append(&mut body);
        Ok(packet)
    }

    /// The payload of a datagram from the server.
    pub async fn open_datagram(&self, packet: &mut [u8]) -> Result<Vec<u8>> {
        if let Some(keys) = &self.modern {
            return keys.open_datagram(self.session.0, packet).await;
        }
        ensure!(
            packet.len() > SALT_SIZE + TAG_SIZE,
            "short Shadowsocks datagram"
        );
        let (salt, body) = packet.split_at_mut(SALT_SIZE);
        let salt: Salt = (&*salt).try_into()?;
        let size = open(&session_key(&self.client, &salt), 0, body)?;
        let mut rest = &body[..size];
        read_socks_target(&mut rest).await?;
        Ok(rest.to_vec())
    }

    pub async fn udp_socket(&self, router: &crate::routing::Router) -> Result<UdpSocket> {
        let address = *self
            .addresses(router)
            .await?
            .first()
            .context("no Shadowsocks server address")?;
        let bind: SocketAddr = if address.is_ipv4() {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
        };
        let socket = crate::address::bind_udp(bind).await?;
        socket.connect(address).await?;
        Ok(socket)
    }
}

fn new_session() -> Arc<(u64, AtomicU64)> {
    let mut id = [0; 8];
    // A failed generator gives a session the server may confuse, never a leak.
    let _ = rand::fill(&mut id);
    Arc::new((u64::from_be_bytes(id), AtomicU64::new(0)))
}

async fn relay_modern(
    mut socket: TcpStream,
    tunnel: tokio::io::DuplexStream,
    target: Target,
    keys: &Keys,
) -> Result<()> {
    let (mut from_app, to_app) = tokio::io::split(tunnel);
    let (recv, send) = socket.split();
    let mut first = vec![0; MAX_CHUNK];
    let size = match timeout(FIRST_PAYLOAD, from_app.read(&mut first)).await {
        Ok(size) => size?,
        Err(_) => 0,
    };
    let request = keys.request(&target, &first[..size])?;
    let recv = BufReader::with_capacity(BATCH, recv);
    keys.relay(recv, send, from_app, to_app, request).await
}

async fn relay_client(
    mut socket: TcpStream,
    tunnel: tokio::io::DuplexStream,
    mut header: Vec<u8>,
    client: Client,
) -> Result<()> {
    let (mut from_app, to_app) = tokio::io::split(tunnel);
    let (recv, mut send) = socket.split();
    let uplink = async {
        // The header leaves with the first payload, so its length gives nothing away.
        let mut first = vec![0; MAX_CHUNK];
        if let Ok(size) = timeout(FIRST_PAYLOAD, from_app.read(&mut first)).await {
            header.extend_from_slice(&first[..size?]);
        }
        let input = header.as_slice().chain(from_app);
        encrypt_tcp(input, &mut send, &client, &Mutex::new(Salts::default())).await
    };
    let downlink = async {
        let mut recv = BufReader::with_capacity(BATCH, recv);
        let mut first = [0; SALT_SIZE + 2 + TAG_SIZE];
        recv.read_exact(&mut first).await?;
        let salt: Salt = first[..SALT_SIZE].try_into()?;
        let key = session_key(&client, &salt);
        let length = &mut first[SALT_SIZE..];
        let size = open(&key, 0, length)?;
        decrypt_tcp(&mut recv, to_app, key, length[..size].to_vec()).await
    };
    tokio::try_join!(uplink, downlink)?;
    Ok(())
}

#[cfg(test)]
mod remote_tests {
    use super::*;

    #[tokio::test]
    async fn both_xray_forms_parse_and_other_ciphers_do_not() {
        let server = serde_json::json!({
            "address": "192.0.2.1", "port": 8388, "method": METHOD, "password": "p"});
        assert!(Remote::parse(serde_json::json!({"servers": [server.clone()]})).is_ok());
        assert!(Remote::parse(server.clone()).is_ok());
        let mut aes = server.clone();
        aes["method"] = "aes-256-gcm".into();
        let aes_remote = Remote::parse(aes).unwrap();
        let target = Target::socket("1.2.3.4:53".parse().unwrap());
        let mut pkt = aes_remote.seal_datagram(&target, b"hello-aes").unwrap();
        assert_eq!(
            aes_remote.open_datagram(&mut pkt).await.unwrap(),
            b"hello-aes"
        );
        let mut other = server;
        other["method"] = "rc4-md5".into();
        assert!(Remote::parse(other).is_err());
    }

    #[tokio::test]
    async fn a_datagram_opens_with_the_same_password() {
        let remote = Remote::parse(serde_json::json!({
            "address": "192.0.2.1", "port": 1, "method": METHOD, "password": "p"}))
        .unwrap();
        let target = Target::socket("1.2.3.4:53".parse().unwrap());
        let mut packet = remote.seal_datagram(&target, b"query").unwrap();
        assert_eq!(remote.open_datagram(&mut packet).await.unwrap(), b"query");
    }

    #[tokio::test]
    async fn chunk_io_roundtrips_large_stream_and_empty_2022_shutdown() -> Result<()> {
        let psk = vec![0x42u8; 16];
        let request_salt = vec![0x11u8; 16];
        let client = Client::modern(
            Method::Aes128,
            "u@test".into(),
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &psk),
        )?;

        // Multi-chunk (> 2 * MAX_CHUNK) response round-trip via SsChunkWriter + SsChunkReader.
        let (srv_io, mut cli_io) = tokio::io::duplex(256 * 1024);
        let payload: Vec<u8> = (0..(2 * MAX_CHUNK + 123))
            .map(|i| (i % 251) as u8)
            .collect();
        let expected = payload.clone();
        let req_salt_srv = request_salt.clone();
        let writer_task = tokio::spawn(async move {
            let mut w = SsChunkWriter::modern(srv_io, Method::Aes128, &client, req_salt_srv)?;
            w.write_all(&payload).await?;
            w.flush().await?;
            assert!(w.wire.is_empty());
            w.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        });

        let mut hdr = vec![0u8; 16 + 1 + 8 + 16 + 2 + ss2022::TAG];
        cli_io.read_exact(&mut hdr).await?;
        let key = Method::Aes128.session(&psk, &hdr[..16]);
        let fixed = &mut hdr[16..];
        open(&key, 0, fixed)?;
        let first_len = usize::from(u16::from_be_bytes([fixed[25], fixed[26]]));
        let mut first = vec![0u8; first_len + ss2022::TAG];
        cli_io.read_exact(&mut first).await?;
        let n = open(&key, 1, &mut first)?;
        first.truncate(n);
        let mut reader = SsChunkReader::modern(cli_io, key, first);
        let mut got = Vec::new();
        reader.read_to_end(&mut got).await?;
        writer_task.await??;
        assert_eq!(got, expected);

        // Empty shutdown emits a valid 2022 empty first chunk so reader sees clean EOF.
        let client2 = Client::modern(
            Method::Aes128,
            "u2@test".into(),
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &psk),
        )?;
        let (srv_io, mut cli_io) = tokio::io::duplex(4096);
        let empty_writer = tokio::spawn(async move {
            let mut w = SsChunkWriter::modern(srv_io, Method::Aes128, &client2, request_salt)?;
            w.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        });
        let mut hdr = vec![0u8; 16 + 1 + 8 + 16 + 2 + ss2022::TAG];
        cli_io.read_exact(&mut hdr).await?;
        let key = Method::Aes128.session(&psk, &hdr[..16]);
        let fixed = &mut hdr[16..];
        open(&key, 0, fixed)?;
        let first_len = usize::from(u16::from_be_bytes([fixed[25], fixed[26]]));
        assert_eq!(first_len, 0);
        let mut first = vec![0u8; ss2022::TAG];
        cli_io.read_exact(&mut first).await?;
        assert_eq!(open(&key, 1, &mut first)?, 0);
        let mut reader = SsChunkReader::modern(cli_io, key, Vec::new());
        let mut empty = Vec::new();
        reader.read_to_end(&mut empty).await?;
        empty_writer.await??;
        assert!(empty.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn xray_ss_legacy_udp_roundtrip_and_short_payload() {
        let remote = Remote::parse(serde_json::json!({
            "address": "192.0.2.1",
            "port": 8388,
            "method": METHOD,
            "password": "test-password"
        }))
        .unwrap();
        let targets = [
            Target::socket("127.0.0.1:1234".parse().unwrap()),
            Target::socket("[::1]:1234".parse().unwrap()),
            Target {
                host: crate::routing::Host::Name("example.com".into()),
                port: 123,
            },
        ];
        for (i, target) in targets.iter().enumerate() {
            let msg = format!("test payload {i}");
            let mut pkt = remote.seal_datagram(target, msg.as_bytes()).unwrap();
            assert_eq!(
                remote.open_datagram(&mut pkt).await.unwrap(),
                msg.as_bytes()
            );
        }
        let mut too_short = b"short payload".to_vec();
        assert!(remote.open_datagram(&mut too_short).await.is_err());
    }

    #[tokio::test]
    async fn xray_ss_large_stream_transfer_100k() -> Result<()> {
        let client = Client::new(Uuid::nil(), "u@test".into(), "large-stream-pass".into())?;
        let client_reader = client.clone();
        let (srv_io, mut cli_io) = tokio::io::duplex(256 * 1024);
        let payload: Vec<u8> = (0..(100 * 1024)).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();

        let writer_task = tokio::spawn(async move {
            let salts = Mutex::new(Salts::default());
            let mut w = SsChunkWriter::legacy(srv_io, &client, &salts);
            w.write_all(&payload).await?;
            w.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        });

        let mut salt = [0u8; SALT_SIZE];
        cli_io.read_exact(&mut salt).await?;
        let key = session_key(&client_reader, &salt);
        let mut first_len_buf = [0u8; 2 + TAG_SIZE];
        cli_io.read_exact(&mut first_len_buf).await?;
        open(&key, 0, &mut first_len_buf)?;
        let first_len = usize::from(u16::from_be_bytes([first_len_buf[0], first_len_buf[1]]));
        let mut reader = SsChunkReader::legacy(cli_io, key, first_len);
        let mut got = Vec::new();
        reader.read_to_end(&mut got).await?;
        writer_task.await??;
        assert_eq!(got, expected);
        Ok(())
    }
}

#[cfg(test)]
mod audit_fix_tests {
    use super::*;

    const KEY32: &str = "c2VydmVyIGtleSBvZiB0aGlydHktdHdvIGJ5dGVzISE=";

    /// The compression-function HKDF gives what aws-lc's HKDF-SHA1 gives,
    /// for every legacy key size and any salt.
    #[test]
    fn subkey_matches_aws_lc_hkdf_sha1() {
        use aws_lc_rs::hkdf;
        struct Length(usize);
        impl hkdf::KeyType for Length {
            fn len(&self) -> usize {
                self.0
            }
        }
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as u8
        };
        for round in 0..200 {
            for len in [16, 24, 32, 1 + round % 40] {
                let salt: Vec<u8> = (0..len).map(|_| next()).collect();
                let master: Vec<u8> = (0..len.min(55)).map(|_| next()).collect();
                let mut ours = [0; 40];
                subkey(&salt, &master, &mut ours[..len]);
                let mut expected = [0; 40];
                hkdf::Salt::new(hkdf::HKDF_SHA1_FOR_LEGACY_USE_ONLY, &salt)
                    .extract(&master)
                    .expand(&[b"ss-subkey"], Length(len))
                    .unwrap()
                    .fill(&mut expected[..len])
                    .unwrap();
                assert_eq!(ours[..len], expected[..len], "length {len}");
            }
        }
        // A known answer (Shadowsocks' chacha20-ietf-poly1305 with an all-zero
        // salt, password "bench-password"), from aws-lc before the switch.
        let client = Client::new(Uuid::nil(), "a".into(), "bench-password".into()).unwrap();
        let mut key = [0; 32];
        subkey(&[0; 32], &client.master, &mut key);
        let mut expected = [0; 32];
        hkdf::Salt::new(hkdf::HKDF_SHA1_FOR_LEGACY_USE_ONLY, &[0; 32])
            .extract(&client.master)
            .expand(&[b"ss-subkey"], Length(32))
            .unwrap()
            .fill(&mut expected)
            .unwrap();
        assert_eq!(key, expected);
    }

    #[test]
    fn pooled_random_bytes_do_not_repeat() {
        let mut seen = HashSet::new();
        // Several pool refills, salts and nonces of different sizes.
        for size in [32, 24, 8, 32, 16].into_iter().cycle().take(2000) {
            let mut bytes = vec![0; size];
            fill_random(&mut bytes).unwrap();
            assert!(bytes.iter().any(|&b| b != 0));
            assert!(seen.insert(bytes), "random bytes handed out twice");
        }
        // Larger requests skip the pool.
        let mut big = [0; 4096];
        fill_random(&mut big).unwrap();
        assert!(big.iter().filter(|&&b| b == 0).count() < 100);
    }

    fn parse(settings: serde_json::Value) -> Result<Inbound> {
        Inbound::parse(serde_json::json!({
            "protocol": "shadowsocks", "tag": "ss", "port": 1, "settings": settings}))
    }

    fn packet(client: &Client, salt: Salt, body: &[u8]) -> Vec<u8> {
        let mut data = body.to_vec();
        seal(&session_key(client, &salt), 0, &mut data).unwrap();
        data
    }

    #[test]
    fn a_full_replay_cache_forgets_the_oldest_instead_of_refusing() {
        let mut salts = Salts::default();
        let salt = |n: usize| {
            let mut salt = [0; SALT_SIZE];
            salt[..8].copy_from_slice(&(n as u64).to_le_bytes());
            salt
        };
        for n in 0..MAX_SALTS + 5 {
            salts.accept([0; 16], salt(n)).unwrap();
        }
        assert_eq!(salts.seen.len(), MAX_SALTS);
        // The newest are still remembered, the oldest are gone.
        assert!(salts.accept([0; 16], salt(MAX_SALTS + 4)).is_err());
        assert!(salts.accept([0; 16], salt(0)).is_ok());
    }

    #[test]
    fn udp_replay_windows_are_shared_by_every_port_task() {
        let modern = Modern {
            method: Method::Aes128,
            key: Arc::from(vec![0u8; 16]),
            many: true,
            single: None,
            relay: false,
            replay: Arc::new(Mutex::new(HashMap::new())),
        };
        let sibling_port = modern.clone();
        let user = Uuid::new_v4();
        assert!(modern.accept_udp_packet(user, 42, 7));
        assert!(
            !sibling_port.accept_udp_packet(user, 42, 7),
            "the same packet must not pass through a second listener"
        );
        assert!(sibling_port.accept_udp_packet(user, 42, 8));
    }

    #[test]
    fn replies_do_not_fill_the_replay_cache() {
        let client = Client::new(Uuid::nil(), "u".into(), "p".into()).unwrap();
        let salts = Mutex::new(Salts::default());
        for _ in 0..1000 {
            response_salt(&client, &salts).unwrap();
        }
        assert!(salts.lock().unwrap().seen.is_empty());
    }

    #[test]
    fn udp_authentication_has_no_replay_filter_and_tcp_has() {
        let inbound = parse(serde_json::json!({
            "method": METHOD, "password": "secret", "network": ["tcp", "udp"]}))
        .unwrap();
        assert!(inbound.tcp && inbound.udp);
        let client = inbound
            .users
            .read()
            .unwrap()
            .values()
            .next()
            .unwrap()
            .clone();
        let salt = [7; SALT_SIZE];
        let wire = packet(&client, salt, b"\x01\x02\x03\x04\x05\x06");
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        for _ in 0..3 {
            authenticate(&inbound, peer, salt, &wire, false, None).unwrap();
        }
        authenticate(&inbound, peer, salt, &wire, true, None).unwrap();
        assert!(authenticate(&inbound, peer, salt, &wire, true, None).is_err());
    }

    #[test]
    fn a_known_user_is_tried_first_without_spending_the_budget() {
        let inbound = parse(serde_json::json!({
            "method": METHOD, "password": "secret"}))
        .unwrap();
        let client = inbound
            .users
            .read()
            .unwrap()
            .values()
            .next()
            .unwrap()
            .clone();
        let salt = [9; SALT_SIZE];
        let wire = packet(&client, salt, b"payload");
        let peer: IpAddr = "192.0.2.2".parse().unwrap();
        for _ in 0..100 {
            authenticate(&inbound, peer, salt, &wire, false, Some(client.id)).unwrap();
        }
        assert!(inbound.auth_budget.lock().unwrap().peers.is_empty());
    }

    #[test]
    fn known_peer_path_opens_only_with_its_users_key() {
        let inbound = parse(serde_json::json!({
            "method": METHOD, "clients": [
                {"password": "one", "email": "a", "method": METHOD},
                {"password": "two", "email": "b", "method": METHOD}]}))
        .unwrap();
        let users: Vec<Client> = inbound.users.read().unwrap().values().cloned().collect();
        let (a, b) = (&users[0], &users[1]);
        let salt = [3; SALT_SIZE];
        let wire = packet(a, salt, b"\x01\x7f\x00\x00\x01\x00\x35hello");
        let mut scratch = Vec::new();
        let length = open_as(&inbound, a.id, &salt, &wire, &mut scratch).unwrap();
        assert_eq!(&scratch[..length], b"\x01\x7f\x00\x00\x01\x00\x35hello");
        // Another user's key, a tampered packet or a removed user fall through
        // to the full search, which costs budget.
        assert!(open_as(&inbound, b.id, &salt, &wire, &mut scratch).is_none());
        let mut tampered = wire.clone();
        tampered[0] ^= 1;
        assert!(open_as(&inbound, a.id, &salt, &tampered, &mut scratch).is_none());
        inbound.users.write().unwrap().remove(&a.id);
        assert!(open_as(&inbound, a.id, &salt, &wire, &mut scratch).is_none());
        assert!(inbound.auth_budget.lock().unwrap().peers.is_empty());
    }

    #[tokio::test]
    async fn legacy_reply_is_salt_then_sealed_address_and_payload() {
        let client = Client::new(Uuid::nil(), "u".into(), "p".into()).unwrap();
        let salt = [5; SALT_SIZE];
        let reply = Packet {
            target: Target {
                host: crate::routing::Host::Ip("198.51.100.7".parse().unwrap()),
                port: 53,
            },
            data: b"answer".to_vec(),
        };
        let mut wire = vec![1, 2, 3];
        seal_legacy_reply(&client, &salt, &reply, &mut wire).unwrap();
        assert_eq!(&wire[..SALT_SIZE], &salt);
        let mut body = wire[SALT_SIZE..].to_vec();
        let length = open(&session_key(&client, &salt), 0, &mut body).unwrap();
        let mut plain = &body[..length];
        assert_eq!(read_socks_target(&mut plain).await.unwrap(), reply.target);
        assert_eq!(plain, b"answer");
        // The same as the previous construction (seal, then prefix the salt).
        let mut old = Vec::new();
        put_socks_target(&mut old, &reply.target).unwrap();
        old.extend_from_slice(&reply.data);
        seal(&session_key(&client, &salt), 0, &mut old).unwrap();
        assert_eq!(&wire[SALT_SIZE..], &old[..]);
    }

    #[tokio::test]
    async fn parsed_datagram_keeps_payload_and_strips_flags() {
        let mut plain = b"\x31\x7f\x00\x00\x01\x00\x35hello".to_vec();
        let packet = parse_datagram(&mut plain).await.unwrap();
        assert_eq!(packet.target.port, 53);
        assert_eq!(
            packet.target.host,
            crate::routing::Host::Ip("127.0.0.1".parse().unwrap())
        );
        assert_eq!(packet.data, b"hello");
        assert!(parse_datagram(&mut []).await.is_err());
        assert!(parse_datagram(&mut [0x09, 1]).await.is_err());
    }

    #[test]
    fn the_auth_budget_is_kept_per_source_address() {
        let mut budget = AuthBudget::default();
        let (a, b): (IpAddr, IpAddr) = ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap());
        for _ in 0..AUTH_WORK_PER_TICK {
            assert!(budget.charge(a, 1));
        }
        assert!(!budget.charge(a, 1));
        assert!(budget.charge(b, 1));
    }

    #[test]
    fn a_successful_login_is_not_charged_for_the_whole_user_list() {
        let mut users = HashMap::new();
        for index in 0..100 {
            let client = Client::with_cipher(
                Uuid::new_v4(),
                format!("u{index}@test"),
                format!("pw-{index}"),
                Cipher::Chacha20Poly1305,
            )
            .unwrap();
            users.insert(client.id(), client);
        }
        let inbound = Inbound {
            tag: "ss".into(),
            method: METHOD.to_owned(),
            addresses: Vec::new(),
            users: Arc::new(RwLock::new(users.into())),
            sniffing: Sniffing::default(),
            tcp: true,
            udp: false,
            socket_options: crate::config::SocketOptions::default(),
            salts: Arc::new(Mutex::new(Salts::default())),
            auth_budget: Mutex::new(AuthBudget::default()),
            modern: None,
        };
        let client = inbound
            .users
            .read()
            .unwrap()
            .values()
            .next()
            .unwrap()
            .clone();
        let salt = [5; SALT_SIZE];
        let wire = packet(&client, salt, b"payload");
        reset_auth_open_attempts();
        // The cursor starts at zero, so the first candidate is the first user.
        authenticate(
            &inbound,
            "192.0.2.4".parse().unwrap(),
            salt,
            &wire,
            false,
            None,
        )
        .unwrap();
        assert!(
            auth_open_attempts() <= 2,
            "a first-candidate success spent {} opens",
            auth_open_attempts()
        );
    }

    #[test]
    fn a_wrong_password_tries_only_the_budgeted_number_of_users() {
        let mut users = HashMap::new();
        for index in 0..10_000 {
            let client = Client::with_cipher(
                Uuid::new_v4(),
                format!("u{index}@test"),
                format!("pw-{index}"),
                Cipher::Chacha20Poly1305,
            )
            .unwrap();
            users.insert(client.id(), client);
        }
        let inbound = Inbound {
            tag: "ss".into(),
            method: METHOD.to_owned(),
            addresses: Vec::new(),
            users: Arc::new(RwLock::new(users.into())),
            sniffing: Sniffing::default(),
            tcp: true,
            udp: false,
            socket_options: crate::config::SocketOptions::default(),
            salts: Arc::new(Mutex::new(Salts::default())),
            auth_budget: Mutex::new(AuthBudget::default()),
            modern: None,
        };
        reset_auth_open_attempts();
        // A large packet makes each candidate expensive, so the budget allows
        // only a few real AEAD opens even with 10k users configured.
        let ciphertext = vec![0u8; 1024 * 1024];
        let cost = 1 + ciphertext.len() / 1024;
        let error = authenticate(
            &inbound,
            "192.0.2.9".parse().unwrap(),
            [9u8; SALT_SIZE],
            &ciphertext,
            false,
            None,
        )
        .err()
        .expect("wrong password must not authenticate");
        let attempts = auth_open_attempts();
        assert!(
            attempts <= AUTH_WORK_PER_TICK / cost,
            "{attempts} AEAD opens exceed the budget"
        );
        assert!(attempts < 10_000, "the whole user list was tried");
        let text = format!("{error:#}");
        assert!(
            text.contains("rate limit") || text.contains("authentication failed"),
            "{text}"
        );
    }

    #[test]
    fn aes_128_gcm_accounts_are_refused_for_want_of_a_16_byte_salt() {
        let account = Account {
            password: "p".into(),
            cipher_type: 5,
            iv_check: true,
        };
        assert!(Client::from_account("u".into(), account).is_err());
    }

    #[test]
    fn an_empty_client_list_with_2022_chacha_means_the_server_key() {
        let inbound = parse(serde_json::json!({
            "method": "2022-blake3-chacha20-poly1305", "password": KEY32, "clients": []}))
        .unwrap();
        assert!(!inbound.modern.as_ref().unwrap().many);
        assert_eq!(inbound.users.read().unwrap().len(), 1);
    }

    #[test]
    fn users_added_later_never_take_over_a_single_key_inbound() {
        let inbound = parse(serde_json::json!({
            "method": "2022-blake3-chacha20-poly1305", "password": KEY32}))
        .unwrap();
        let first = inbound.named(None).unwrap().id();
        for n in 0..16 {
            let key = base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                [n as u8 + 1; 32],
            );
            let extra = Client::modern(
                Method::parse("2022-blake3-chacha20-poly1305").unwrap(),
                format!("extra{n}"),
                key,
            )
            .unwrap();
            inbound.users.write().unwrap().insert(extra.id(), extra);
            assert_eq!(inbound.named(None).unwrap().id(), first);
        }
    }

    #[test]
    fn many_users_without_an_email_get_names_of_their_own() {
        let inbound = parse(serde_json::json!({
            "method": "2022-blake3-aes-256-gcm", "password": KEY32,
            "clients": [{"password": KEY32, "email": ""},
                        {"password": "dXNlcidzIG93biBrZXk6IHRoaXJ0eS10d28gYnl0ZXM=", "email": ""}]}))
        .unwrap();
        assert_eq!(inbound.users.read().unwrap().len(), 2);
    }

    #[test]
    fn network_may_be_a_list_or_a_string() {
        for network in [
            serde_json::json!(["tcp", "udp"]),
            serde_json::json!("tcp,udp"),
        ] {
            let inbound = parse(serde_json::json!({
                "method": METHOD, "password": "p", "network": network}))
            .unwrap();
            assert!(inbound.tcp && inbound.udp);
        }
        assert!(
            parse(serde_json::json!({
            "method": METHOD, "password": "p", "network": ["sctp"]}))
            .is_err()
        );
    }

    #[test]
    fn stream_settings_sockopt_is_parsed() {
        let inbound = Inbound::parse(serde_json::json!({
            "protocol": "shadowsocks", "tag": "ss", "port": 1,
            "settings": {"method": METHOD, "password": "p"},
            "streamSettings": {"sockopt": {"mark": 5, "interface": "lo"}}
        }))
        .unwrap();
        assert_eq!(inbound.socket_options.mark, 5);
        assert_eq!(inbound.socket_options.interface, "lo");
    }
}

#[cfg(test)]
mod relay_tests {
    use super::*;

    const SERVER_KEY: &str = "MDEyMzQ1Njc4OWFiY2RlZg==";
    const USER_KEY: &str = "ZmVkY2JhOTg3NjU0MzIxMA==";

    fn profile(clients: serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "tag": "ss", "port": 18444, "protocol": "shadowsocks",
            "settings": {
                "method": "2022-blake3-aes-128-gcm",
                "password": SERVER_KEY,
                "clients": clients,
                "network": "tcp"
            }
        })
    }

    fn relay_profile() -> serde_json::Value {
        profile(serde_json::json!([
            {"password": USER_KEY, "email": "a@test", "address": "192.0.2.10", "port": 1080}
        ]))
    }

    #[test]
    fn relay_destinations_are_parsed_like_xray() {
        let inbound = Inbound::parse(relay_profile()).unwrap();
        assert!(inbound.modern.as_ref().unwrap().relay);
        let users = inbound.users.read().unwrap();
        let client = users.values().next().unwrap();
        assert!(client.is_relay());
        assert_eq!(
            client.relay_target().unwrap().authority(),
            "192.0.2.10:1080"
        );
    }

    #[test]
    fn relay_needs_an_address_for_every_user_and_no_cipher() {
        for clients in [
            serde_json::json!([
                {"password": USER_KEY, "email": "a@test", "address": "192.0.2.10", "port": 1080},
                {"password": SERVER_KEY, "email": "b@test"}
            ]),
            serde_json::json!([
                {"password": USER_KEY, "email": "a@test", "address": "192.0.2.10", "port": 1080,
                 "method": "2022-blake3-aes-128-gcm"}
            ]),
            serde_json::json!([
                {"password": USER_KEY, "email": "a@test", "address": "192.0.2.10"}
            ]),
        ] {
            assert!(Inbound::parse(profile(clients)).is_err());
        }
    }

    #[test]
    fn users_without_an_address_are_no_relay() {
        let inbound = Inbound::parse(profile(serde_json::json!([
            {"password": USER_KEY, "email": "a@test"}
        ])))
        .unwrap();
        assert!(!inbound.modern.as_ref().unwrap().relay);
        assert!(
            !inbound
                .users
                .read()
                .unwrap()
                .values()
                .next()
                .unwrap()
                .is_relay()
        );
    }

    #[test]
    fn the_relay_inbound_drops_sniffing() {
        let mut value = relay_profile();
        value["sniffing"] = serde_json::json!({"enabled": true, "destOverride": ["tls"]});
        assert!(!Inbound::parse(value).unwrap().sniffing.enabled);
    }

    const DESTINATION_KEY: &str = "YWJjZGVmZ2hpamtsbW5vcA==";

    fn chain() -> (Keys, Vec<u8>, Vec<u8>) {
        let method = Method::Aes128;
        let keys = Keys::parse(method, &format!("{SERVER_KEY}:{DESTINATION_KEY}")).unwrap();
        (
            keys,
            method.key(SERVER_KEY).unwrap(),
            method.key(DESTINATION_KEY).unwrap(),
        )
    }

    #[tokio::test]
    async fn a_relayed_tcp_request_reaches_the_next_hop_encrypted_for_it() {
        let (keys, relay_key, destination_key) = chain();
        let method = Method::Aes128;
        let target = Target {
            host: Host::Name("example.test".into()),
            port: 443,
        };
        let (salt, wire, _) = keys.request(&target, b"hello").unwrap();
        let (identity, forwarded) = ss2022::relay_request(method, &relay_key, &wire).unwrap();
        assert_eq!(identity, ss2022::key_hash(&destination_key));
        // The next hop is a plain single-key server: salt, then its fixed header.
        assert_eq!(forwarded[..16], salt[..]);
        let key = method.session(&destination_key, &salt);
        let mut fixed = forwarded[16..16 + ss2022::FIXED_REQUEST + TAG_SIZE].to_vec();
        let mut rest = &forwarded[16 + fixed.len()..];
        let (opened, payload) = ss2022::request_body(&mut rest, &key, &mut fixed)
            .await
            .unwrap();
        assert_eq!(opened, target);
        assert!(payload.ends_with(b"hello"));
    }

    #[tokio::test]
    async fn a_relayed_udp_packet_reaches_the_next_hop_encrypted_for_it() {
        let (keys, relay_key, destination_key) = chain();
        let method = Method::Aes128;
        let target = Target::socket("192.0.2.1:53".parse().unwrap());
        let wire = keys.seal_datagram(7, 3, &target, b"query").unwrap();
        let (header, identity) = ss2022::relay_identity(method, &relay_key, &wire).unwrap();
        assert_eq!(identity, ss2022::key_hash(&destination_key));
        let forwarded = ss2022::relay_packet(method, &destination_key, &header, &wire).unwrap();
        // What a single-key server makes of it.
        let (seen, none) =
            ss2022::packet_identity(method, &destination_key, &forwarded, false).unwrap();
        assert!(none.is_none());
        assert_eq!(seen, header);
        let mut body = forwarded[16..].to_vec();
        let (opened, data) = ss2022::packet_payload(method, &destination_key, &seen, &mut body)
            .await
            .unwrap();
        assert_eq!(opened, target);
        assert_eq!(data, b"query");
    }

    #[test]
    fn relay_destinations_are_validated() {
        for (address, port) in [("bad domain", 1080u16), ("192.0.2.10", 0), ("", 1080)] {
            let clients = serde_json::json!([{
                "password": USER_KEY, "email": "a@test", "address": address, "port": port
            }]);
            assert!(
                Inbound::parse(profile(clients)).is_err(),
                "{address:?}:{port} was accepted"
            );
        }
    }

    #[tokio::test]
    async fn relay_udp_uses_the_named_users_key_and_keeps_empty_payload() {
        let method = Method::Aes128;
        let server = method.key(SERVER_KEY).unwrap();
        let target = Target::socket("192.0.2.1:53".parse().unwrap());
        for (user_text, payload) in [(USER_KEY, &b"a"[..]), (DESTINATION_KEY, &b""[..])] {
            let user = method.key(user_text).unwrap();
            let keys = Keys::parse(method, &format!("{SERVER_KEY}:{user_text}")).unwrap();
            let wire = keys.seal_datagram(1, 0, &target, payload).unwrap();
            let (header, identity) = ss2022::relay_identity(method, &server, &wire).unwrap();
            assert_eq!(identity, ss2022::key_hash(&user));
            let forwarded = ss2022::relay_packet(method, &user, &header, &wire).unwrap();
            let (seen, none) = ss2022::packet_identity(method, &user, &forwarded, false).unwrap();
            assert!(none.is_none());
            let mut body = forwarded[16..].to_vec();
            let (opened, data) = ss2022::packet_payload(method, &user, &seen, &mut body)
                .await
                .unwrap();
            assert_eq!(opened, target);
            assert_eq!(data, payload);
        }
    }

    #[test]
    fn a_relay_refuses_a_request_naming_nobody() {
        let inbound = Inbound::parse(relay_profile()).unwrap();
        let unknown = Method::Aes128.key(DESTINATION_KEY).unwrap();
        assert!(inbound.named(Some(ss2022::key_hash(&unknown))).is_err());
    }

    #[tokio::test]
    async fn relay_udp_sessions_with_the_same_id_stay_with_their_owners() {
        let method = Method::Aes128;
        let server = method.key(SERVER_KEY).unwrap();
        let key_a = method.key(USER_KEY).unwrap();
        let key_b = method.key(DESTINATION_KEY).unwrap();
        let listener = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let relay_addr = listener.local_addr().unwrap();
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let inbound = Inbound::parse(serde_json::json!({
            "tag": "ss-relay", "listen": "127.0.0.1", "port": relay_addr.port(),
            "protocol": "shadowsocks",
            "settings": {
                "method": "2022-blake3-aes-128-gcm",
                "password": SERVER_KEY,
                "network": "udp",
                "clients": [
                    {"password": USER_KEY, "email": "a@test",
                     "address": "127.0.0.1", "port": echo_addr.port()},
                    {"password": DESTINATION_KEY, "email": "b@test",
                     "address": "127.0.0.1", "port": echo_addr.port()}
                ]
            }
        }))
        .unwrap();
        assert!(inbound.modern.as_ref().unwrap().relay);
        let outbounds: Vec<crate::egress::Outbound> = serde_json::from_value(serde_json::json!([
            {"tag": "direct", "protocol": "freedom"}
        ]))
        .unwrap();
        let backend = Arc::new(Backend::Native(
            crate::routing::Router::new(
                crate::routing::RoutingConfig::default(),
                outbounds,
                Some(vec![echo_addr]),
                None,
            )
            .unwrap(),
        ));
        let traffic = Arc::new(Traffic::default());
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let server_task = tokio::spawn(serve_modern_udp(
            listener.clone(),
            Arc::new(inbound),
            backend,
            traffic,
            stop_rx,
        ));
        let client_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let keys_a = Keys::parse(method, &format!("{SERVER_KEY}:{USER_KEY}")).unwrap();
        let keys_b = Keys::parse(method, &format!("{SERVER_KEY}:{DESTINATION_KEY}")).unwrap();
        let target = Target::socket(echo_addr);
        let same_session = 0x1122_3344_5566_7788;
        let wire_a = keys_a
            .seal_datagram(same_session, 0, &target, b"from-a")
            .unwrap();
        let wire_b = keys_b
            .seal_datagram(same_session, 0, &target, b"from-b")
            .unwrap();
        let forwarded = |packet: &[u8], key: &[u8]| {
            let (header, _) = ss2022::relay_identity(method, &server, packet).unwrap();
            ss2022::relay_packet(method, key, &header, packet).unwrap()
        };
        let forwarded_a = forwarded(&wire_a, &key_a);
        let forwarded_b = forwarded(&wire_b, &key_b);

        client_a.send_to(&wire_a, relay_addr).await.unwrap();
        let mut outgoing_a = vec![0u8; 4096];
        let (size_a, worker_a) = timeout(Duration::from_secs(2), echo.recv_from(&mut outgoing_a))
            .await
            .expect("relay must forward user A's packet")
            .unwrap();
        outgoing_a.truncate(size_a);
        assert_eq!(outgoing_a, forwarded_a);

        client_b.send_to(&wire_b, relay_addr).await.unwrap();
        let mut outgoing_b = vec![0u8; 4096];
        let (size_b, worker_b) = timeout(Duration::from_secs(2), echo.recv_from(&mut outgoing_b))
            .await
            .expect("relay must forward user B's packet")
            .unwrap();
        outgoing_b.truncate(size_b);
        assert_eq!(outgoing_b, forwarded_b);
        assert_ne!(
            worker_a, worker_b,
            "the two users must own independent relay workers"
        );

        echo.send_to(&outgoing_a, worker_a).await.unwrap();
        echo.send_to(&outgoing_b, worker_b).await.unwrap();
        let mut reply_a = vec![0u8; 4096];
        let (size_a, source_a) = timeout(Duration::from_secs(2), client_a.recv_from(&mut reply_a))
            .await
            .expect("user A must receive its own reply")
            .unwrap();
        assert_eq!(source_a, relay_addr);
        assert_eq!(&reply_a[..size_a], outgoing_a.as_slice());
        let mut reply_b = vec![0u8; 4096];
        let (size_b, source_b) = timeout(Duration::from_secs(2), client_b.recv_from(&mut reply_b))
            .await
            .expect("user B must receive its own reply")
            .unwrap();
        assert_eq!(source_b, relay_addr);
        assert_eq!(&reply_b[..size_b], outgoing_b.as_slice());

        stop_tx.send(true).unwrap();
        server_task.await.unwrap().unwrap();
    }
}
