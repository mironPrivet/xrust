use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context as TaskContext, Poll, Waker, ready};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use aws_lc_rs::{aead, digest, rand};
use bytes::Bytes;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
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
const MAX_MODERN_CHUNK: usize = 0xffff;
/// Bytes moved per syscall; Go reads 64 KiB at a time here.
pub(crate) const BATCH: usize = 4 * MAX_CHUNK;
/// SS2022 SIP022 allows 65,535-byte chunks (one full 64 KiB chunk per write).
pub(crate) const MODERN_BATCH: usize = MAX_MODERN_CHUNK;
const MAX_DATAGRAM: usize = 65_507;
const UDP_IDLE: Duration = Duration::from_secs(120);
const MAX_UDP_SESSIONS: usize = 4096;
const REPLAY_SHARDS: usize = 32;
const MAX_REPLAY_PER_SHARD: usize = MAX_UDP_SESSIONS / REPLAY_SHARDS;
const AUTH_BATCH_SIZE: usize = 16;
const MAX_SALTS: usize = 262_144;
const SALT_SHARDS: usize = 32;
const MAX_SALTS_PER_SHARD: usize = MAX_SALTS / SALT_SHARDS;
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

type ReplayShardMap = HashMap<(Uuid, u64), (ss2022::Window, Instant)>;
type ReplayShards = [Mutex<ReplayShardMap>; REPLAY_SHARDS];

fn new_replay_shards() -> Arc<ReplayShards> {
    Arc::new(std::array::from_fn(|_| Mutex::new(HashMap::new())))
}

fn replay_shard(user: Uuid, session: u64) -> usize {
    let bytes = user.as_bytes();
    let u0 = u64::from_le_bytes(bytes[..8].try_into().unwrap());
    let u1 = u64::from_le_bytes(bytes[8..].try_into().unwrap());
    let mut h = u0 ^ u1.rotate_left(17) ^ session.rotate_left(31);
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^= h >> 31;
    (h as usize) & (REPLAY_SHARDS - 1)
}

#[derive(Clone, Default)]
struct LegacySnapshot {
    generation: Option<u64>,
    clients: Arc<Vec<Client>>,
}

pub struct Inbound {
    pub tag: String,
    /// The configured method/cipher string, used to decide whether API-added
    /// users still have usable credentials after a reload.
    pub(crate) method: String,
    /// Every listener, in ascending port order.
    pub addresses: Vec<SocketAddr>,
    pub users: Arc<Users>,
    pub(crate) sniffing: Sniffing,
    tcp: bool,
    udp: bool,
    socket_options: crate::config::SocketOptions,
    salts: Arc<Salts>,
    auth_budget: Mutex<AuthBudget>,
    /// Cached snapshot of legacy users so `authenticate()` drops `users.read()`
    /// before running HKDF-SHA1 + AEAD trial decryptions.
    legacy_snapshot: Mutex<LegacySnapshot>,
    /// Set for the 2022 methods.
    pub modern: Option<Modern>,
}

/// A Shadowsocks 2022 server.
#[derive(Clone)]
pub struct Modern {
    pub method: Method,
    key: Arc<[u8]>,
    /// Pre-expanded AES-ECB key schedule for `key` (None for ChaCha20).
    ecb: Option<Arc<ss2022::AesEcbKey>>,
    /// Pre-initialized XChaCha20-Poly1305 AEAD context (ChaCha20 only).
    xchacha: Option<Arc<ss2022::EvpAead>>,
    /// Users have keys of their own, named by an identity header.
    many: bool,
    /// Without `many`, the one user the server's key stands for.
    single: Option<Uuid>,
    /// A relay: users are destinations, and connections go on still encrypted.
    relay: bool,
    /// Sharded replay windows shared by every UDP port of this inbound. A user's
    /// session id names one window; keeping them per listener would let a
    /// packet replayed to a sibling port through.
    replay: Arc<ReplayShards>,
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

    /// Read-only replay pre-check run before AEAD decryption so replayed
    /// packets are dropped before crypto without letting unauthenticated
    /// packets pollute the replay window.
    fn is_udp_packet_fresh(&self, user: Uuid, session: u64, packet: u64) -> bool {
        if packet == u64::MAX {
            return false;
        }
        let windows = self.replay[replay_shard(user, session)].lock().unwrap();
        match windows.get(&(user, session)) {
            Some((window, _)) => window.fresh(packet),
            None => true,
        }
    }

    fn accept_udp_packet_at(&self, user: Uuid, session: u64, packet: u64, now: Instant) -> bool {
        let key = (user, session);
        let mut windows = self.replay[replay_shard(user, session)].lock().unwrap();
        if windows.len() >= MAX_REPLAY_PER_SHARD && !windows.contains_key(&key) {
            windows.retain(|_, (_, seen)| now.duration_since(*seen) < UDP_IDLE);
            if windows.len() >= MAX_REPLAY_PER_SHARD {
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

    #[cfg(test)]
    fn accept_udp_packet(&self, user: Uuid, session: u64, packet: u64) -> bool {
        self.accept_udp_packet_at(user, session, packet, Instant::now())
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
    /// Pre-expanded AES-ECB key schedule for a 2022 AES user's key.
    ecb: Option<Arc<ss2022::AesEcbKey>>,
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
    XChacha20Poly1305 = 8,
}

impl Cipher {
    fn parse_method(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "aes-128-gcm" | "aead_aes_128_gcm" => Some(Self::Aes128Gcm),
            "aes-256-gcm" | "aead_aes_256_gcm" => Some(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" | "aead_chacha20_poly1305" => {
                Some(Self::Chacha20Poly1305)
            }
            "xchacha20-ietf-poly1305" | "xchacha20-poly1305" | "aead_xchacha20_poly1305" => {
                Some(Self::XChacha20Poly1305)
            }
            _ => None,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::Chacha20Poly1305 | Self::XChacha20Poly1305 => 32,
        }
    }

    fn evp_aead_fn(self) -> unsafe extern "C" fn() -> *const aws_lc_sys::EVP_AEAD {
        match self {
            Self::Aes128Gcm => aws_lc_sys::EVP_aead_aes_128_gcm,
            Self::Aes256Gcm => aws_lc_sys::EVP_aead_aes_256_gcm,
            Self::Chacha20Poly1305 => aws_lc_sys::EVP_aead_chacha20_poly1305,
            Self::XChacha20Poly1305 => aws_lc_sys::EVP_aead_xchacha20_poly1305,
        }
    }

    fn nonce_len(self) -> usize {
        match self {
            Self::XChacha20Poly1305 => 24,
            Self::Aes128Gcm | Self::Aes256Gcm | Self::Chacha20Poly1305 => aead::NONCE_LEN,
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
            ecb: None,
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
        let ecb = if method.is_chacha() {
            None
        } else {
            Some(Arc::new(ss2022::AesEcbKey::new(method, &key)?))
        };
        Ok(Self {
            id: Self::id_of(&email)?,
            user: User::new(email, "")?,
            password: password.into(),
            cipher: Cipher::Chacha20Poly1305,
            master: [0; 32],
            salt_scope: hash,
            psk: Some((key.into(), hash)),
            ecb,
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
            8 => Cipher::XChacha20Poly1305,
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
pub(crate) struct Profile {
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

impl Inbound {
    pub(crate) fn bind_tcp(&self, address: SocketAddr) -> Result<TcpListener> {
        let socket = self.bind_socket(address, socket2::Type::STREAM, socket2::Protocol::TCP)?;
        socket.listen(crate::LISTEN_BACKLOG)?;
        Ok(TcpListener::from_std(socket.into())?)
    }

    pub(crate) fn bind_udp(&self, address: SocketAddr) -> Result<UdpSocket> {
        let socket = self.bind_socket(address, socket2::Type::DGRAM, socket2::Protocol::UDP)?;
        Ok(UdpSocket::from_std(socket.into())?)
    }

    pub(crate) fn start_bound(
        self: &Arc<Self>,
        tcp: Vec<TcpListener>,
        udp: Vec<UdpSocket>,
        backend: Arc<Backend>,
        traffic: Arc<Traffic>,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Vec<tokio::task::JoinHandle<Result<()>>> {
        let inbound = self;
        let mut handles = Vec::new();
        for listener in tcp {
            handles.push(tokio::spawn(serve_tcp(
                listener,
                inbound.clone(),
                backend.clone(),
                traffic.clone(),
                shutdown.clone(),
            )));
        }
        for listener in udp {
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

        handles
    }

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
                let key: Arc<[u8]> = method.key(&settings.password)?.into();
                let ecb = if method.is_chacha() {
                    None
                } else {
                    Some(Arc::new(ss2022::AesEcbKey::new(method, &key)?))
                };
                let xchacha = if method.is_chacha() {
                    Some(Arc::new(ss2022::EvpAead::xchacha20_poly1305(&key)?))
                } else {
                    None
                };
                Some(Modern {
                    method,
                    key,
                    ecb,
                    xchacha,
                    // A list, even an empty one the API will fill, means many users:
                    // the server's own key alone never admits anyone then.
                    many,
                    single: None,
                    relay: false,
                    replay: new_replay_shards(),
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
                            Some(
                                Cipher::Chacha20Poly1305
                                    | Cipher::Aes256Gcm
                                    | Cipher::XChacha20Poly1305
                            )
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
                        .filter(|c| {
                            matches!(
                                c,
                                Cipher::Chacha20Poly1305
                                    | Cipher::Aes256Gcm
                                    | Cipher::XChacha20Poly1305
                            )
                        })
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
            salts: Arc::new(Salts::default()),
            modern,
            auth_budget: Mutex::new(AuthBudget::default()),
            legacy_snapshot: Mutex::new(LegacySnapshot::default()),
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
}

#[derive(Default)]
struct SaltShard {
    seen: HashSet<([u8; 16], Salt)>,
    expiry: VecDeque<(Instant, ([u8; 16], Salt))>,
}

impl SaltShard {
    fn prune(&mut self, now: Instant) {
        while self
            .expiry
            .front()
            .is_some_and(|(expires, _)| *expires <= now)
        {
            if let Some((_, entry)) = self.expiry.pop_front() {
                self.seen.remove(&entry);
            }
        }
    }

    fn accept(&mut self, key_scope: [u8; 16], salt: Salt) -> Result<()> {
        let now = Instant::now();
        self.prune(now);
        let entry = (key_scope, salt);
        ensure!(self.seen.insert(entry), "duplicate Shadowsocks salt");
        // A full cache forgets its oldest salts rather than refusing new ones.
        while self.seen.len() > MAX_SALTS_PER_SHARD {
            let Some((_, oldest)) = self.expiry.pop_front() else {
                break;
            };
            self.seen.remove(&oldest);
        }
        self.expiry.push_back((now + UDP_IDLE, entry));
        Ok(())
    }
}

fn salt_shard(salt: &Salt) -> usize {
    let mut h = u64::from_le_bytes(salt[..8].try_into().unwrap());
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^= h >> 31;
    (h as usize) & (SALT_SHARDS - 1)
}

struct Salts {
    shards: [Mutex<SaltShard>; SALT_SHARDS],
}

impl Default for Salts {
    fn default() -> Self {
        Self {
            shards: std::array::from_fn(|_| Mutex::new(SaltShard::default())),
        }
    }
}

impl Salts {
    fn prune(&self, now: Instant) {
        for shard in &self.shards {
            shard.lock().unwrap().prune(now);
        }
    }

    fn accept(&self, key_scope: [u8; 16], salt: Salt) -> Result<()> {
        self.shards[salt_shard(&salt)]
            .lock()
            .unwrap()
            .accept(key_scope, salt)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| shard.lock().unwrap().seen.len())
            .sum()
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.shards
            .iter()
            .all(|shard| shard.lock().unwrap().seen.is_empty())
    }
}

enum SessionKey {
    Evp {
        aead: ss2022::EvpAead,
        xchacha: bool,
    },
    LessSafe(aead::LessSafeKey),
}

fn xnonce(sequence: u64) -> [u8; 24] {
    let mut value = [0u8; 24];
    value[..8].copy_from_slice(&sequence.to_le_bytes());
    value
}

impl SessionKey {
    fn from_evp_12(aead: ss2022::EvpAead) -> Self {
        Self::Evp {
            aead,
            xchacha: false,
        }
    }

    fn open(&self, sequence: u64, data: &mut [u8]) -> Result<usize> {
        match self {
            Self::Evp { aead, xchacha } => {
                if *xchacha {
                    let n = xnonce(sequence);
                    aead.open_in_place(&n, data).map(|body| body.len())
                } else {
                    let n = ss2022::nonce_bytes(sequence);
                    aead.open_in_place(&n, data).map(|body| body.len())
                }
            }
            Self::LessSafe(key) => open(key, sequence, data),
        }
    }

    fn open_into(&self, sequence: u64, ciphertext: &[u8], out: &mut Vec<u8>) -> Result<usize> {
        match self {
            Self::Evp { aead, xchacha } => {
                if *xchacha {
                    let n = xnonce(sequence);
                    aead.open_into(&n, ciphertext, out).map(|body| body.len())
                } else {
                    let n = ss2022::nonce_bytes(sequence);
                    aead.open_into(&n, ciphertext, out).map(|body| body.len())
                }
            }
            Self::LessSafe(key) => {
                out.clear();
                out.extend_from_slice(ciphertext);
                let len = open(key, sequence, out)?;
                out.truncate(len);
                Ok(len)
            }
        }
    }

    #[cfg(test)]
    fn seal(&self, sequence: u64, data: &mut Vec<u8>) -> Result<()> {
        let tag = self.seal_separate_tag(sequence, data)?;
        data.extend_from_slice(&tag);
        Ok(())
    }

    fn seal_separate_tag(&self, sequence: u64, data: &mut [u8]) -> Result<[u8; TAG_SIZE]> {
        match self {
            Self::Evp { aead, xchacha } => {
                if *xchacha {
                    let n = xnonce(sequence);
                    aead.seal_in_place_separate_tag(&n, data)
                } else {
                    let n = ss2022::nonce_bytes(sequence);
                    aead.seal_in_place_separate_tag(&n, data)
                }
            }
            Self::LessSafe(key) => key
                .seal_in_place_separate_tag(nonce(sequence), aead::Aad::empty(), data)
                .map(|tag| tag.as_ref().try_into().expect("16-byte AEAD tag"))
                .map_err(|_| anyhow::anyhow!("Shadowsocks AEAD encryption failed")),
        }
    }

    fn append_sealed(&self, sequence: u64, plain: &[u8], wire: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::Evp { aead, xchacha } => {
                if *xchacha {
                    let n = xnonce(sequence);
                    aead.append_sealed(&n, plain, wire)
                } else {
                    let n = ss2022::nonce_bytes(sequence);
                    aead.append_sealed(&n, plain, wire)
                }
            }
            Self::LessSafe(key) => append_sealed(key, sequence, plain, wire),
        }
    }
}

fn session_key_from_parts(cipher: Cipher, master: &[u8; 32], salt: &Salt) -> SessionKey {
    let key_len = cipher.key_len();
    let mut key = [0; 32];
    subkey(&salt[..key_len], &master[..key_len], &mut key[..key_len]);
    let aead = ss2022::EvpAead::new_raw(cipher.evp_aead_fn(), &key[..key_len])
        .expect("fixed AEAD key length");
    SessionKey::Evp {
        aead,
        xchacha: cipher == Cipher::XChacha20Poly1305,
    }
}

fn session_key(client: &Client, salt: &Salt) -> SessionKey {
    session_key_from_parts(client.cipher, &client.master, salt)
}

/// Zero-allocation one-shot legacy AEAD open directly into `scratch`.
fn open_legacy_into(
    cipher: Cipher,
    master: &[u8; 32],
    salt: &Salt,
    ciphertext: &[u8],
    scratch: &mut Vec<u8>,
) -> Option<usize> {
    let key_len = cipher.key_len();
    let mut key = [0u8; 32];
    subkey(&salt[..key_len], &master[..key_len], &mut key[..key_len]);
    let zero_nonce = [0u8; 24];
    ss2022::evp_open_into_oneshot(
        cipher.evp_aead_fn(),
        &key[..key_len],
        &zero_nonce[..cipher.nonce_len()],
        ciphertext,
        scratch,
    )
    .ok()
    .map(|plain| plain.len())
}

/// Zero-allocation one-shot legacy AEAD open in place.
fn open_legacy_in_place(
    cipher: Cipher,
    master: &[u8; 32],
    salt: &Salt,
    data: &mut [u8],
) -> Result<usize> {
    let key_len = cipher.key_len();
    let mut key = [0u8; 32];
    subkey(&salt[..key_len], &master[..key_len], &mut key[..key_len]);
    let zero_nonce = [0u8; 24];
    ss2022::evp_open_in_place_oneshot(
        cipher.evp_aead_fn(),
        &key[..key_len],
        &zero_nonce[..cipher.nonce_len()],
        data,
    )
    .map(|plain| plain.len())
}

/// Zero-allocation one-shot legacy AEAD seal in place, returning the 16-byte tag.
fn seal_legacy_in_place(
    cipher: Cipher,
    master: &[u8; 32],
    salt: &Salt,
    data: &mut [u8],
) -> Result<[u8; TAG_SIZE]> {
    let key_len = cipher.key_len();
    let mut key = [0u8; 32];
    subkey(&salt[..key_len], &master[..key_len], &mut key[..key_len]);
    let zero_nonce = [0u8; 24];
    ss2022::evp_seal_in_place_oneshot(
        cipher.evp_aead_fn(),
        &key[..key_len],
        &zero_nonce[..cipher.nonce_len()],
        data,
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
    fn peer_entry(&mut self, peer: IpAddr, now: Instant) -> (IpAddr, &mut (Instant, usize)) {
        let mut key = peer;
        if !self.peers.contains_key(&key) && self.peers.len() >= MAX_AUTH_PEERS {
            self.peers
                .retain(|_, (updated, _)| now.saturating_duration_since(*updated) < AUTH_TICK);
            if self.peers.len() >= MAX_AUTH_PEERS {
                // Too many sources at once: the rest share one budget.
                key = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
            }
        }
        let entry = self.peers.entry(key).or_insert((now, AUTH_WORK_PER_TICK));
        if now.saturating_duration_since(entry.0) >= AUTH_TICK {
            *entry = (now, AUTH_WORK_PER_TICK);
        }
        (key, entry)
    }

    /// Charges one candidate attempt. `false` means this peer has spent its
    /// budget for the current tick. Charging as the attempts happen avoids
    /// billing a successful first candidate for the whole batch.
    #[cfg(test)]
    fn charge(&mut self, peer: IpAddr, cost: usize) -> bool {
        let now = Instant::now();
        let (_, entry) = self.peer_entry(peer, now);
        let cost = cost.max(1);
        if entry.1 < cost {
            return false;
        }
        entry.1 -= cost;
        true
    }

    /// Reserves up to `max_attempts` candidate trials of `cost` each from
    /// `peer`'s current tick budget so callers can drop the mutex during crypto.
    fn charge_slice(
        &mut self,
        peer: IpAddr,
        cost: usize,
        max_attempts: usize,
        now: Instant,
    ) -> (IpAddr, Instant, usize) {
        let (key, entry) = self.peer_entry(peer, now);
        let cost = cost.max(1);
        let granted = (entry.1 / cost).min(max_attempts);
        entry.1 -= granted * cost;
        (key, entry.0, granted)
    }

    /// Refunds unused attempts from a prior `charge_slice` if still in the same tick.
    fn refund(&mut self, key: IpAddr, tick_start: Instant, amount: usize) {
        if amount == 0 {
            return;
        }
        if let Some(entry) = self.peers.get_mut(&key)
            && entry.0 == tick_start
        {
            entry.1 = (entry.1 + amount).min(AUTH_WORK_PER_TICK);
        }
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

/// Returns a guaranteed-fresh snapshot of all legacy (`psk.is_none()`) users
/// and drops `inbound.users.read()` immediately.
fn legacy_candidates(inbound: &Inbound) -> Arc<Vec<Client>> {
    let users = inbound.users.read().unwrap();
    let generation = users.generation();
    let mut slot = inbound.legacy_snapshot.lock().unwrap();
    if slot.generation == Some(generation) {
        return Arc::clone(&slot.clients);
    }
    let clients: Arc<Vec<Client>> = Arc::new(
        users
            .values()
            .filter(|client| client.psk.is_none())
            .cloned()
            .collect(),
    );
    slot.generation = Some(generation);
    slot.clients = Arc::clone(&clients);
    clients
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
) -> Result<(Client, SessionKey, Vec<u8>)> {
    let mut plaintext = Vec::with_capacity(ciphertext.len().saturating_sub(TAG_SIZE));
    let mut open_parts = |cipher: Cipher, master: &[u8; 32]| {
        #[cfg(test)]
        AUTH_OPEN_ATTEMPTS.with(|attempts| attempts.set(attempts.get() + 1));
        let key = session_key_from_parts(cipher, master, &salt);
        key.open_into(0, ciphertext, &mut plaintext).ok()?;
        Some(key)
    };

    enum QuickAuth {
        Empty,
        /// Single-user legacy inbound: bypasses `legacy_snapshot` and `auth_budget`.
        Single(Client),
        /// Multi-user inbound with a hinted user to try first without a second `users.read()`.
        HintedThenMulti(Client),
        Multi,
    }

    let quick = {
        let users = inbound.users.read().unwrap();
        if users.is_empty() {
            QuickAuth::Empty
        } else if users.len() == 1 {
            match users.values().next().filter(|client| client.psk.is_none()) {
                Some(client) => QuickAuth::Single(client.clone()),
                None => QuickAuth::Empty,
            }
        } else if let Some(client) = hint.and_then(|id| {
            users
                .get(&id)
                .filter(|client| client.psk.is_none())
                .cloned()
        }) {
            QuickAuth::HintedThenMulti(client)
        } else {
            QuickAuth::Multi
        }
    };

    let mut hinted_id = None;
    let mut found: Option<(Client, SessionKey)> = None;
    let mut search_multi = false;
    match quick {
        QuickAuth::Empty => {}
        QuickAuth::Single(client) => {
            if let Some(key) = open_parts(client.cipher, &client.master) {
                found = Some((client, key));
            }
        }
        QuickAuth::HintedThenMulti(client) => {
            hinted_id = Some(client.id);
            if let Some(key) = open_parts(client.cipher, &client.master) {
                found = Some((client, key));
            } else {
                search_multi = true;
            }
        }
        QuickAuth::Multi => {
            search_multi = true;
        }
    }

    if search_multi && found.is_none() {
        // Snapshot legacy users and immediately drop `users.read()`, then
        // charge small budget slices and drop `auth_budget` across crypto.
        let candidates = legacy_candidates(inbound);
        if candidates.len() == 1 {
            let client = &candidates[0];
            if hinted_id != Some(client.id)
                && let Some(key) = open_parts(client.cipher, &client.master)
            {
                found = Some((client.clone(), key));
            }
        } else {
            let has_other = if hinted_id.is_some() {
                candidates.iter().any(|c| Some(c.id) != hinted_id)
            } else {
                !candidates.is_empty()
            };
            if has_other {
                let cost = 1 + ciphertext.len() / 1024;
                let total = candidates.len();
                let auth_start = Instant::now();
                let mut idx = 0usize;
                let mut want = total.min(AUTH_BATCH_SIZE);
                let (start, mut bucket, mut tick, mut granted) = {
                    let mut budget = inbound.auth_budget.lock().unwrap();
                    let start = budget.next_start(total);
                    let (bucket, tick, granted) = budget.charge_slice(peer, cost, want, auth_start);
                    (start, bucket, tick, granted)
                };
                loop {
                    if granted == 0 {
                        anyhow::bail!("Shadowsocks authentication rate limit reached");
                    }
                    let mut used = 0usize;
                    while used < granted && idx < total {
                        let client = &candidates[(start + idx) % total];
                        idx += 1;
                        if hinted_id == Some(client.id) {
                            continue;
                        }
                        used += 1;
                        if let Some(key) = open_parts(client.cipher, &client.master) {
                            let unused = granted - used;
                            if unused > 0 {
                                inbound.auth_budget.lock().unwrap().refund(
                                    bucket,
                                    tick,
                                    unused * cost,
                                );
                            }
                            found = Some((client.clone(), key));
                            break;
                        }
                    }
                    if found.is_some() {
                        break;
                    }
                    if idx >= total {
                        let unused = granted - used;
                        if unused > 0 {
                            inbound
                                .auth_budget
                                .lock()
                                .unwrap()
                                .refund(bucket, tick, unused * cost);
                        }
                        break;
                    }
                    if granted < want {
                        anyhow::bail!("Shadowsocks authentication rate limit reached");
                    }
                    want = (total - idx).min(AUTH_BATCH_SIZE);
                    let (b, t, g) = inbound
                        .auth_budget
                        .lock()
                        .unwrap()
                        .charge_slice(peer, cost, want, auth_start);
                    bucket = b;
                    tick = t;
                    granted = g;
                }
            }
        }
    }

    let Some((client, key)) = found else {
        anyhow::bail!("Shadowsocks authentication failed");
    };
    if replay {
        inbound.salts.accept(client.salt_scope, salt)?;
    }
    Ok((client, key, plaintext))
}

pub(crate) fn nonce(sequence: u64) -> aead::Nonce {
    let mut value = [0; aead::NONCE_LEN];
    value[..8].copy_from_slice(&sequence.to_le_bytes());
    aead::Nonce::assume_unique_for_key(value)
}

pub(crate) fn open(key: &aead::LessSafeKey, sequence: u64, data: &mut [u8]) -> Result<usize> {
    key.open_in_place(nonce(sequence), aead::Aad::empty(), data)
        .map(|body| body.len())
        .map_err(|_| anyhow::anyhow!("invalid Shadowsocks AEAD data"))
}

/// A random salt of the server's own: the peer's replay filter is its business,
/// ours only holds what clients sent.
fn response_salt(_client: &Client, _salts: &Salts) -> Result<Salt> {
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
    if inbound.modern.as_ref().is_some_and(|modern| modern.relay) {
        return relay_tcp(socket, peer, listener, inbound, backend, traffic).await;
    }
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
            wire,
            wire_pos,
        } => {
            let method = inbound
                .modern
                .as_ref()
                .context("not a 2022 inbound")?
                .method;
            let reader = SsChunkReader::modern_with_wire(recv, key, payload, wire, wire_pos);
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
        crate::open_sniffed_tcp_level(
            &mut ss_reader,
            backend,
            &target,
            &inbound.sniffing,
            flow,
            traffic,
            client.user.level,
        )
        .await?
    } else {
        crate::open_metered_tcp_level(
            backend,
            &target,
            &inbound.sniffing,
            flow,
            traffic,
            &Detected::default(),
            client.user.level,
        )
        .await?
    };
    let copy_cap = if inbound.modern.is_some() {
        MODERN_BATCH
    } else {
        BATCH
    };
    let progress = half_close::Progress::default();
    let idle = origin.meter().policy().conn_idle_timeout();
    let (source, mut destination) = origin.into_split();
    let mut ss_reader = progress.reader(ss_reader);
    let mut source = progress.reader(source);
    let uplink = async {
        half_close::copy_with_capacity(&mut ss_reader, &mut destination, copy_cap).await?;
        destination.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    let downlink = async {
        half_close::copy_with_capacity(&mut source, &mut ss_writer, copy_cap).await?;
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
    listener: SocketAddr,
    inbound: &Inbound,
    backend: &Backend,
    traffic: Arc<Traffic>,
) -> Result<()> {
    let modern = inbound.modern.as_ref().context("not a 2022 inbound")?;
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
    let mut origin = crate::open_metered_tcp_level(
        backend,
        &target,
        &inbound.sniffing,
        flow,
        traffic,
        &Detected::default(),
        client.user.level,
    )
    .await?;
    // `origin` is `Metered<Box<dyn Tunnel>>`, so these handshake bytes are
    // counted as uplink before handing off to `relay_plain_tcp` (enabling
    // Linux `splice(2)` zero-copy forwarding on plain TCP legs).
    origin.write_all(&forwarded).await?;
    tokio::select! {
        result = crate::relay_plain_tcp(socket, origin) => result,
        _ = client.user.revoked() => Ok(()),
    }
}

enum ReadPhase {
    LegacyClientHeader {
        client: Client,
    },
    ModernClientHeader {
        keys: Arc<Keys>,
        request_salt: [u8; SALT_SIZE],
        salt_len: usize,
    },
    Initial {
        data: Vec<u8>,
        pos: usize,
    },
    NeedLen,
    NeedChunk {
        len: usize,
    },
    Plain {
        pos: usize,
        end: usize,
    },
    Eof,
}

struct SsReaderState {
    key: Option<SessionKey>,
    sequence: u64,
    max_chunk: usize,
    phase: ReadPhase,
    wire: Vec<u8>,
    wire_pos: usize,
}

impl Drop for SsReaderState {
    fn drop(&mut self) {
        release_wire_buf(&mut self.wire);
    }
}

impl SsReaderState {
    fn legacy(key: SessionKey, first_len: usize) -> Self {
        Self {
            key: Some(key),
            sequence: 1,
            max_chunk: MAX_CHUNK,
            phase: ReadPhase::NeedChunk { len: first_len },
            wire: Vec::new(),
            wire_pos: 0,
        }
    }

    fn legacy_client(client: Client) -> Self {
        Self {
            key: None,
            sequence: 0,
            max_chunk: MAX_CHUNK,
            phase: ReadPhase::LegacyClientHeader { client },
            wire: Vec::new(),
            wire_pos: 0,
        }
    }

    fn modern_with_wire(
        key: ss2022::EvpAead,
        initial_plain: Vec<u8>,
        wire: Vec<u8>,
        wire_pos: usize,
    ) -> Self {
        let phase = if initial_plain.is_empty() {
            ReadPhase::NeedLen
        } else {
            ReadPhase::Initial {
                data: initial_plain,
                pos: 0,
            }
        };
        Self {
            key: Some(SessionKey::from_evp_12(key)),
            sequence: 2,
            max_chunk: MAX_MODERN_CHUNK,
            phase,
            wire,
            wire_pos,
        }
    }

    #[cfg(test)]
    fn modern_less_safe(key: aead::LessSafeKey, initial_plain: Vec<u8>) -> Self {
        let phase = if initial_plain.is_empty() {
            ReadPhase::NeedLen
        } else {
            ReadPhase::Initial {
                data: initial_plain,
                pos: 0,
            }
        };
        Self {
            key: Some(SessionKey::LessSafe(key)),
            sequence: 2,
            max_chunk: MAX_MODERN_CHUNK,
            phase,
            wire: Vec::new(),
            wire_pos: 0,
        }
    }

    fn modern_at(key: aead::LessSafeKey, sequence: u64) -> Self {
        Self {
            key: Some(SessionKey::LessSafe(key)),
            sequence,
            max_chunk: MAX_MODERN_CHUNK,
            phase: ReadPhase::NeedLen,
            wire: Vec::new(),
            wire_pos: 0,
        }
    }

    fn modern_client(keys: Arc<Keys>, salt: &[u8]) -> Self {
        let mut request_salt = [0u8; SALT_SIZE];
        let salt_len = salt.len().min(SALT_SIZE);
        request_salt[..salt_len].copy_from_slice(&salt[..salt_len]);
        Self {
            key: None,
            sequence: 0,
            max_chunk: MAX_MODERN_CHUNK,
            phase: ReadPhase::ModernClientHeader {
                keys,
                request_salt,
                salt_len,
            },
            wire: Vec::new(),
            wire_pos: 0,
        }
    }

    fn set_modern_request_salt(&mut self, salt: &[u8]) {
        if let ReadPhase::ModernClientHeader {
            request_salt,
            salt_len,
            ..
        } = &mut self.phase
        {
            let len = salt.len().min(SALT_SIZE);
            request_salt[..len].copy_from_slice(&salt[..len]);
            *salt_len = len;
        }
    }

    fn release_wire_if_empty(&mut self) {
        if self.wire_pos == self.wire.len() {
            release_wire_buf(&mut self.wire);
            self.wire_pos = 0;
        }
    }

    fn poll_read<R: AsyncRead + Unpin>(
        &mut self,
        inner: &mut R,
        cx: &mut TaskContext<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let initial_filled = dst.filled().len();
        loop {
            match &mut self.phase {
                ReadPhase::Eof => return Poll::Ready(Ok(())),
                ReadPhase::Initial { data, pos } => {
                    let take = dst.remaining().min(data.len() - *pos);
                    dst.put_slice(&data[*pos..*pos + take]);
                    *pos += take;
                    if *pos == data.len() {
                        self.phase = ReadPhase::NeedLen;
                    }
                    if dst.remaining() == 0 {
                        return Poll::Ready(Ok(()));
                    }
                }
                ReadPhase::Plain { pos, end } => {
                    let take = dst.remaining().min(*end - *pos);
                    dst.put_slice(&self.wire[*pos..*pos + take]);
                    *pos += take;
                    if *pos == *end {
                        self.phase = ReadPhase::NeedLen;
                        if self.wire_pos == self.wire.len() {
                            self.wire.clear();
                            self.wire_pos = 0;
                        }
                    }
                    if dst.remaining() == 0 {
                        // Hold `self.wire` across consecutive ready reads; only
                        // release it to `SS_WIRE_POOL` on `Poll::Pending`, EOF,
                        // or `Drop`.
                        return Poll::Ready(Ok(()));
                    }
                }
                ReadPhase::LegacyClientHeader { .. }
                | ReadPhase::ModernClientHeader { .. }
                | ReadPhase::NeedLen
                | ReadPhase::NeedChunk { .. } => {
                    let needed = match &self.phase {
                        ReadPhase::LegacyClientHeader { .. } => SALT_SIZE + 2 + TAG_SIZE,
                        ReadPhase::ModernClientHeader { salt_len, .. } => {
                            *salt_len + 1 + 8 + *salt_len + 2 + TAG_SIZE
                        }
                        ReadPhase::NeedLen => 2 + TAG_SIZE,
                        ReadPhase::NeedChunk { len } => *len + TAG_SIZE,
                        _ => unreachable!(),
                    };
                    if self.wire.len() - self.wire_pos < needed {
                        if self.wire_pos == self.wire.len() && self.wire_pos > 0 {
                            self.wire.clear();
                            self.wire_pos = 0;
                        }
                        if self.wire.capacity() - self.wire_pos < needed
                            || self.wire.len() == self.wire.capacity()
                        {
                            let unread = self.wire.len() - self.wire_pos;
                            if self.wire_pos > 0 {
                                if unread > 0 {
                                    self.wire.copy_within(self.wire_pos.., 0);
                                }
                                self.wire.truncate(unread);
                                self.wire_pos = 0;
                            }
                            let want = needed.max(BATCH + 4 * (2 + TAG_SIZE) + 4 * TAG_SIZE);
                            if self.wire.capacity() < want {
                                if self.wire.is_empty() {
                                    self.wire = take_wire_buf(want);
                                } else {
                                    self.wire.reserve(want - self.wire.len());
                                }
                            }
                        }
                        let read_res = {
                            let spare = self.wire.spare_capacity_mut();
                            debug_assert!(!spare.is_empty());
                            let mut rb = ReadBuf::uninit(spare);
                            Pin::new(&mut *inner)
                                .poll_read(cx, &mut rb)
                                .map_ok(|()| rb.filled().len())
                        };
                        match read_res {
                            Poll::Ready(Ok(0)) => {
                                let clean_eof = matches!(
                                    self.phase,
                                    ReadPhase::NeedLen | ReadPhase::LegacyClientHeader { .. }
                                ) && self.wire_pos == self.wire.len();
                                self.phase = ReadPhase::Eof;
                                release_wire_buf(&mut self.wire);
                                self.wire_pos = 0;
                                if clean_eof {
                                    return Poll::Ready(Ok(()));
                                }
                                return Poll::Ready(Err(io::Error::from(
                                    io::ErrorKind::UnexpectedEof,
                                )));
                            }
                            Poll::Ready(Ok(n)) => {
                                let new_len = self.wire.len() + n;
                                // SAFETY: `poll_read` initialized the first `n` bytes of
                                // `self.wire.spare_capacity_mut()`, and `new_len <= capacity`.
                                unsafe {
                                    self.wire.set_len(new_len);
                                }
                            }
                            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                            Poll::Pending => {
                                self.release_wire_if_empty();
                                if dst.filled().len() > initial_filled {
                                    return Poll::Ready(Ok(()));
                                }
                                return Poll::Pending;
                            }
                        }
                        if self.wire.len() - self.wire_pos < needed {
                            continue;
                        }
                    }

                    let start = self.wire_pos;
                    let end = start + needed;
                    match &self.phase {
                        ReadPhase::LegacyClientHeader { client } => {
                            let salt: Salt =
                                self.wire[start..start + SALT_SIZE].try_into().unwrap();
                            let key = session_key(client, &salt);
                            key.open(0, &mut self.wire[start + SALT_SIZE..end])
                                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
                            let len = usize::from(u16::from_be_bytes([
                                self.wire[start + SALT_SIZE],
                                self.wire[start + SALT_SIZE + 1],
                            ]));
                            if len > MAX_CHUNK {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "oversize Shadowsocks TCP chunk",
                                )));
                            }
                            self.key = Some(key);
                            self.wire_pos = end;
                            self.sequence = 1;
                            self.max_chunk = MAX_CHUNK;
                            self.phase = ReadPhase::NeedChunk { len };
                        }
                        ReadPhase::ModernClientHeader {
                            keys,
                            request_salt,
                            salt_len,
                        } => {
                            let (key, first_len) = keys
                                .open_response_header_evp(
                                    &request_salt[..*salt_len],
                                    &mut self.wire[start..end],
                                )
                                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
                            self.key = Some(SessionKey::from_evp_12(key));
                            self.wire_pos = end;
                            self.sequence = 1;
                            self.max_chunk = MAX_MODERN_CHUNK;
                            self.phase = ReadPhase::NeedChunk { len: first_len };
                        }
                        ReadPhase::NeedLen => {
                            let key = self.key.as_ref().expect("reader key initialized");
                            key.open(self.sequence, &mut self.wire[start..end])
                                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
                            let len = usize::from(u16::from_be_bytes([
                                self.wire[start],
                                self.wire[start + 1],
                            ]));
                            if len > self.max_chunk {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "oversize Shadowsocks TCP chunk",
                                )));
                            }
                            self.wire_pos = end;
                            self.sequence += 1;
                            self.phase = ReadPhase::NeedChunk { len };
                        }
                        ReadPhase::NeedChunk { len: _ } => {
                            let key = self.key.as_ref().expect("reader key initialized");
                            let plain_len = key
                                .open(self.sequence, &mut self.wire[start..end])
                                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
                            self.wire_pos = end;
                            self.sequence += 1;
                            if plain_len == 0 {
                                self.phase = ReadPhase::NeedLen;
                                if self.wire_pos == self.wire.len() {
                                    self.wire.clear();
                                    self.wire_pos = 0;
                                }
                            } else {
                                self.phase = ReadPhase::Plain {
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

/// Streaming AEAD chunk reader that decrypts in place and frees its ciphertext
/// buffer whenever stalled between chunks.
pub(crate) struct SsChunkReader<R> {
    inner: R,
    state: SsReaderState,
}

impl<R> SsChunkReader<R> {
    fn legacy(inner: R, key: SessionKey, first_len: usize) -> Self {
        Self {
            inner,
            state: SsReaderState::legacy(key, first_len),
        }
    }

    #[cfg(test)]
    fn modern(inner: R, key: aead::LessSafeKey, initial_plain: Vec<u8>) -> Self {
        Self {
            inner,
            state: SsReaderState::modern_less_safe(key, initial_plain),
        }
    }

    fn modern_with_wire(
        inner: R,
        key: ss2022::EvpAead,
        initial_plain: Vec<u8>,
        wire: Vec<u8>,
        wire_pos: usize,
    ) -> Self {
        Self {
            inner,
            state: SsReaderState::modern_with_wire(key, initial_plain, wire, wire_pos),
        }
    }

    pub(crate) fn modern_at(inner: R, key: aead::LessSafeKey, sequence: u64) -> Self {
        Self {
            inner,
            state: SsReaderState::modern_at(key, sequence),
        }
    }

    pub(crate) fn modern_client(inner: R, keys: Keys, request_salt: Vec<u8>) -> Self {
        Self {
            inner,
            state: SsReaderState::modern_client(Arc::new(keys), &request_salt),
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for SsChunkReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        this.state.poll_read(&mut this.inner, cx, dst)
    }
}

enum WriterMode<'a> {
    Legacy {
        client: &'a Client,
        salts: &'a Salts,
        state: Option<(SessionKey, u64)>,
    },
    Modern {
        method: Method,
        psk: &'a [u8],
        request_salt: Vec<u8>,
        state: Option<(ss2022::EvpAead, u64)>,
    },
    ModernClientStarted {
        key: aead::LessSafeKey,
        sequence: u64,
    },
}

const SS_WIRE_POOL_LIMIT: usize = 24;
/// Pooled wire buffer capacity sized to fit legacy 4-chunk batches, modern
/// 64 KiB (`0xFFFF`) chunks + response header, and `ModernUnsent` initial requests.
const SS_WIRE_BUF_CAP: usize = 68 * 1024;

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

/// RAII wrapper that returns a pooled wire buffer to `SS_WIRE_POOL` on early error exit.
struct PooledWire(Vec<u8>);

impl PooledWire {
    fn new(min_cap: usize) -> Self {
        Self(take_wire_buf(min_cap))
    }

    fn into_inner(mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

impl Drop for PooledWire {
    fn drop(&mut self) {
        release_wire_buf(&mut self.0);
    }
}

/// Streaming AEAD chunk writer that batches ciphertext frames directly into the
/// socket and returns its buffer to a bounded thread-local pool when flushed or shut down.
pub(crate) struct SsChunkWriter<'a, W> {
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
    fn legacy(inner: W, client: &'a Client, salts: &'a Salts) -> Self {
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

    pub(crate) fn modern_client_started(
        inner: W,
        key: aead::LessSafeKey,
        sequence: u64,
        initial_wire: Vec<u8>,
    ) -> Self {
        Self {
            inner,
            mode: WriterMode::ModernClientStarted { key, sequence },
            wire: initial_wire,
            wire_pos: 0,
        }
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
        let (batch_limit, chunk_limit) = match &this.mode {
            WriterMode::Legacy { .. } => (BATCH, MAX_CHUNK),
            WriterMode::Modern { .. } | WriterMode::ModernClientStarted { .. } => {
                (MODERN_BATCH, MAX_MODERN_CHUNK)
            }
        };
        let take = src.len().min(batch_limit);
        let input = &src[..take];
        let chunks = take.div_ceil(chunk_limit);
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
                    key.append_sealed(
                        *sequence,
                        &(chunk.len() as u16).to_be_bytes(),
                        &mut this.wire,
                    )
                    .map_err(io::Error::other)?;
                    key.append_sealed(*sequence + 1, chunk, &mut this.wire)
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
                    for chunk in input.chunks(MAX_MODERN_CHUNK) {
                        key.append_sealed(
                            &ss2022::nonce_bytes(*sequence),
                            &(chunk.len() as u16).to_be_bytes(),
                            &mut this.wire,
                        )
                        .map_err(io::Error::other)?;
                        key.append_sealed(
                            &ss2022::nonce_bytes(*sequence + 1),
                            chunk,
                            &mut this.wire,
                        )
                        .map_err(io::Error::other)?;
                        *sequence += 2;
                    }
                }
                None => {
                    let first_len = input.len().min(MAX_MODERN_CHUNK);
                    let key = ss2022::encode_response_header_evp(
                        *method,
                        psk,
                        request_salt,
                        &input[..first_len],
                        &mut this.wire,
                    )
                    .map_err(io::Error::other)?;
                    let mut sequence = 2;
                    for chunk in input[first_len..].chunks(MAX_MODERN_CHUNK) {
                        key.append_sealed(
                            &ss2022::nonce_bytes(sequence),
                            &(chunk.len() as u16).to_be_bytes(),
                            &mut this.wire,
                        )
                        .map_err(io::Error::other)?;
                        key.append_sealed(
                            &ss2022::nonce_bytes(sequence + 1),
                            chunk,
                            &mut this.wire,
                        )
                        .map_err(io::Error::other)?;
                        sequence += 2;
                    }
                    *state = Some((key, sequence));
                }
            },
            WriterMode::ModernClientStarted { key, sequence } => {
                for chunk in input.chunks(MAX_MODERN_CHUNK) {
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
            release_wire_buf(&mut this.wire);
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
                ss2022::encode_response_header_evp(*method, psk, request_salt, &[], &mut this.wire)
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
        key: SessionKey,
        length: Vec<u8>,
    },
    Modern {
        client: Client,
        key: ss2022::EvpAead,
        salt: Vec<u8>,
        target: Target,
        /// The first payload bytes decrypted from the request header.
        payload: Vec<u8>,
        /// Any trailing ciphertext bytes read in the initial TCP segment, passed into `SsChunkReader`.
        wire: Vec<u8>,
        wire_pos: usize,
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
    fn find_modern_client<'a>(
        &self,
        users: &'a crate::state::UserMap<Uuid, Client>,
        identity: Option<[u8; 16]>,
    ) -> Option<&'a Client> {
        match identity {
            Some(named) => {
                let secret = u64::from_le_bytes(named[..8].try_into().unwrap());
                users
                    .keys_with_secret(secret)
                    .iter()
                    .filter_map(|id| users.get(id))
                    .find(|client| client.psk.as_ref().is_some_and(|(_, hash)| *hash == named))
            }
            None => {
                if let Some(Modern {
                    single: Some(id), ..
                }) = &self.modern
                {
                    // Users added later never share the server's own key.
                    return users.get(id);
                }
                users.values().find(|client| client.psk.is_some())
            }
        }
    }

    /// The 2022 user whose key hashes to `identity`; the only user without one.
    fn named(&self, identity: Option<[u8; 16]>) -> Result<Client> {
        let users = self.users.read().unwrap();
        self.find_modern_client(&users, identity)
            .cloned()
            .context("unknown Shadowsocks 2022 user")
    }

    fn client_by_id(&self, id: Uuid) -> Result<Client> {
        let users = self.users.read().unwrap();
        users
            .get(&id)
            .cloned()
            .context("unknown Shadowsocks 2022 user")
    }
}

async fn accept_modern(
    socket: &mut (impl AsyncRead + Unpin),
    inbound: &Inbound,
    modern: &Modern,
) -> Result<Opening> {
    let salt_len = modern.method.key_length();
    let fixed_off = salt_len + if modern.many { 16 } else { 0 };
    let prefix_len = fixed_off + ss2022::FIXED_REQUEST + TAG_SIZE;
    let mut wire = PooledWire::new(MODERN_BATCH);
    while wire.0.len() < prefix_len {
        let n = socket.read_buf(&mut wire.0).await?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
    }
    let salt = wire.0[..salt_len].to_vec();
    let identity = if modern.many {
        let header: [u8; 16] = wire.0[salt_len..salt_len + 16].try_into().unwrap();
        Some(modern.method.identify(&modern.key, &salt, header)?)
    } else {
        None
    };
    let client = inbound.named(identity)?;
    let (psk, _) = client.psk.as_ref().context("not a 2022 account")?;
    let key = modern.method.session_evp(psk, &salt)?;
    let body_len = ss2022::parse_request_fixed_evp(&key, &mut wire.0[fixed_off..prefix_len])?;
    let body_end = prefix_len + body_len + TAG_SIZE;
    if wire.0.capacity() < body_end {
        wire.0.reserve(body_end - wire.0.len());
    }
    while wire.0.len() < body_end {
        let n = socket.read_buf(&mut wire.0).await?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
    }
    let (target, payload) =
        ss2022::parse_request_body_evp(&key, &mut wire.0[prefix_len..body_end])?;
    // Only an authentic request may take a place in the replay cache.
    let mut seen = [0; SALT_SIZE];
    seen[..salt.len()].copy_from_slice(&salt);
    inbound.salts.accept(client.salt_scope, seen)?;
    let (trailing_wire, wire_pos) = if body_end < wire.0.len() {
        (wire.into_inner(), body_end)
    } else {
        (Vec::new(), 0)
    };
    Ok(Opening::Modern {
        client,
        key,
        salt,
        target,
        payload,
        wire: trailing_wire,
        wire_pos,
    })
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
    let mut batch = crate::tproxy::UdpRecvBatch::new_without_orig_dst(
        crate::tproxy::DEFAULT_RECV_BATCH_SIZE,
        MAX_DATAGRAM,
    );
    let mut sessions = HashMap::<(SocketAddr, Uuid), Uplink>::new();
    // Whom each peer last authenticated as, with that session: its next packets
    // try that user first, and a live session is found with one lookup.
    let mut known = HashMap::<SocketAddr, (Uuid, Option<Uplink>)>::new();
    // Generation-stamped local snapshot of legacy user keys so steady-state
    // packets avoid taking `inbound.users.read()` per packet.
    let mut local_gen: Option<u64> = None;
    let mut local_users = HashMap::<Uuid, (Cipher, [u8; 32])>::new();
    // Reusable plaintext buffer for the known-peer path: a failed open leaves
    // the original datagram in `batch` untouched for the full search.
    let mut scratch = Vec::new();
    let mut cleanup = tokio::time::interval(Duration::from_secs(30));
    cleanup.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    cleanup.tick().await;
    loop {
        tokio::select! {
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
                continue;
            }
            _ = cleanup.tick() => {
                sessions.retain(|_, uplink| !uplink.is_closed());
                known.retain(|peer, (id, _)| sessions.contains_key(&(*peer, *id)));
                inbound.salts.prune(Instant::now());
                continue;
            }
            // A failed receive (ICMP error, ENOBUFS) must not end the listener.
            received = batch.recv_from(&socket) => match received {
                Ok(_) => {}
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
            },
        }
        {
            let users = inbound.users.read().unwrap();
            let cur_gen = users.generation();
            if local_gen != Some(cur_gen) {
                local_users.clear();
                for client in users.values() {
                    if client.psk.is_none() {
                        local_users.insert(client.id, (client.cipher, client.master));
                    }
                }
                local_gen = Some(cur_gen);
            }
        }
        let batch_now = Instant::now();
        for pkt in batch.iter() {
            let data = pkt.data;
            let peer = pkt.peer;
            if crate::tblocker::registry().is_ip_banned(peer.ip()) {
                continue;
            }
            if data.len() < SALT_SIZE + TAG_SIZE + 1 {
                continue;
            }
            let salt: Salt = data[..SALT_SIZE].try_into()?;
            let hint = known.get(&peer);
            if let Some((id, Some(sender))) = hint
                && !sender.is_closed()
                && let Some((cipher, master)) = local_users.get(id)
                && let Some(length) =
                    open_legacy_into(*cipher, master, &salt, &data[SALT_SIZE..], &mut scratch)
            {
                // The peer's current user and session: no lock, no search, no copy on direct path.
                if let Ok((target, payload)) = parse_datagram(&mut scratch[..length]) {
                    sender.send_slice(target, payload, &inbound.sniffing, batch_now);
                }
                continue;
            }
            // Not this user's key any more (or tampered, or no live session): the
            // full search decides, on the untouched ciphertext.
            let Ok((client, _, mut plaintext)) = authenticate(
                &inbound,
                peer.ip(),
                salt,
                &data[SALT_SIZE..],
                false,
                hint.map(|(id, _)| *id),
            ) else {
                continue;
            };
            let fits = known.len() < MAX_UDP_SESSIONS || known.contains_key(&peer);
            if fits {
                known.insert(peer, (client.id, None));
            }
            let Ok((target, payload)) = parse_datagram(&mut plaintext) else {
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
                let (uplink, input, activity, direct) = Uplink::new();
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
                        socket, answers, listener, &inbound, &backend, traffic, client, input,
                        activity, direct,
                    )
                    .await;
                });
                uplink
            });
            if fits {
                known.insert(peer, (client.id, Some(sender.clone())));
            }
            sender.send_slice(target, payload, &inbound.sniffing, batch_now);
        }
    }
}

/// Opens a legacy datagram with user `id`'s key into `scratch`; the plaintext length.
#[cfg(test)]
fn open_as(
    inbound: &Inbound,
    id: Uuid,
    salt: &Salt,
    ciphertext: &[u8],
    scratch: &mut Vec<u8>,
) -> Option<usize> {
    let (cipher, master) = {
        let users = inbound.users.read().unwrap();
        let client = users.get(&id).filter(|client| client.psk.is_none())?;
        (client.cipher, client.master)
    };
    open_legacy_into(cipher, &master, salt, ciphertext, scratch)
}

/// Parses an opened legacy datagram in place: address, then borrowed payload slice.
fn parse_datagram(plaintext: &mut [u8]) -> Result<(Target, &[u8])> {
    let first = plaintext
        .first_mut()
        .context("empty Shadowsocks datagram")?;
    *first &= 0x0f;
    ss2022::parse_socks_target(plaintext)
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

/// The listener's end of a UDP session: packets take the published direct route
/// fast path when available (zero channel hop, zero `Bytes` copy) or fall back
/// to the session's relay channel.
#[derive(Clone)]
struct Uplink {
    packets: mpsc::Sender<Packet>,
    activity: Arc<udp::Activity>,
    direct: Arc<udp::Direct>,
}

impl Uplink {
    fn new() -> (
        Self,
        mpsc::Receiver<Packet>,
        Arc<udp::Activity>,
        Arc<udp::Direct>,
    ) {
        let (packets, input) = mpsc::channel(32);
        let activity = Arc::new(udp::Activity::new());
        let direct = Arc::new(udp::Direct::default());
        let uplink = Self {
            packets,
            activity: activity.clone(),
            direct: direct.clone(),
        };
        (uplink, input, activity, direct)
    }

    fn is_closed(&self) -> bool {
        self.packets.is_closed()
    }

    /// Sends `payload` to `target` via the direct UDP shortcut if published,
    /// otherwise queues it onto the session relay channel.
    fn send_slice(&self, target: Target, payload: &[u8], sniffing: &Sniffing, now: Instant) {
        self.activity.touch_at(now);
        if !sniffing.udp_bittorrent(payload) && self.direct.try_send(&target, payload) {
            return;
        }
        self.direct.queue();
        if self
            .packets
            .try_send(Packet {
                target,
                data: Bytes::copy_from_slice(payload),
            })
            .is_err()
        {
            self.direct.unqueue();
        }
    }

    /// Same as [`Self::send_slice`], borrowing `target` so the direct fast path
    /// avoids cloning `Target` (`Host::Name`).
    fn send_slice_ref(&self, target: &Target, payload: &[u8], sniffing: &Sniffing, now: Instant) {
        self.activity.touch_at(now);
        if !sniffing.udp_bittorrent(payload) && self.direct.try_send(target, payload) {
            return;
        }
        self.direct.queue();
        if self
            .packets
            .try_send(Packet {
                target: target.clone(),
                data: Bytes::copy_from_slice(payload),
            })
            .is_err()
        {
            self.direct.unqueue();
        }
    }
}

/// One 2022 client session, scoped to the user that owns the packet id.
/// Session ids are chosen by clients and are not unique across users.
struct Session {
    sender: Uplink,
    peer: Arc<Mutex<SocketAddr>>,
    last_peer: SocketAddr,
    /// Cached AEAD subkey for `(user_id, client_session_id)` paired with the
    /// `Arc<[u8]>` PSK it was derived from so key rotation invalidates it.
    rx_key: Option<(Arc<[u8]>, ss2022::EvpAead)>,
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
    let mut batch = crate::tproxy::UdpRecvBatch::new_without_orig_dst(
        crate::tproxy::DEFAULT_RECV_BATCH_SIZE,
        MAX_DATAGRAM,
    );
    // Replay windows, relay workers, and client addresses are all keyed by
    // the authenticated user as well as the client-chosen session id.
    let mut sessions = HashMap::<(Uuid, u64), Session>::new();
    // Generation-stamped local user maps refreshed at most once per batch so
    // steady-state packets never take `inbound.users.read()` or clone `Arc`s.
    let mut local_gen: Option<u64> = None;
    let mut local_relay = HashMap::<[u8; 16], (Uuid, Arc<ss2022::AesEcbKey>, Target)>::new();
    let mut local_many = HashMap::<[u8; 16], (Uuid, Arc<[u8]>)>::new();
    let mut local_single: Option<(Uuid, Arc<[u8]>)> = None;
    let mut scratch = Vec::new();
    let mut cleanup = tokio::time::interval(Duration::from_secs(30));
    cleanup.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    cleanup.tick().await;
    loop {
        tokio::select! {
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
            received = batch.recv_from(&socket) => match received {
                Ok(_) => {}
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
            },
        }
        {
            let users = inbound.users.read().unwrap();
            let cur_gen = users.generation();
            if local_gen != Some(cur_gen) {
                if modern.relay {
                    local_relay.clear();
                    for client in users.values() {
                        if let (Some((_, hash)), Some(ecb), Some(target)) =
                            (&client.psk, &client.ecb, &client.relay)
                        {
                            local_relay.insert(*hash, (client.id, Arc::clone(ecb), target.clone()));
                        }
                    }
                } else if modern.many {
                    local_many.clear();
                    for client in users.values() {
                        if let Some((psk, hash)) = &client.psk {
                            local_many.insert(*hash, (client.id, Arc::clone(psk)));
                        }
                    }
                } else {
                    local_single = inbound.find_modern_client(&users, None).and_then(|client| {
                        client
                            .psk
                            .as_ref()
                            .map(|(psk, _)| (client.id, Arc::clone(psk)))
                    });
                }
                local_gen = Some(cur_gen);
            }
        }
        let batch_now = Instant::now();
        let now_secs = ss2022::unix_secs_now();
        for pkt in batch.iter() {
            let packet = pkt.data;
            let peer = pkt.peer;
            if crate::tblocker::registry().is_ip_banned(peer.ip()) {
                continue;
            }
            if modern.relay {
                let Some(server_ecb) = modern.ecb.as_deref() else {
                    continue;
                };
                let Ok((header, identity)) = ss2022::relay_identity_with_ecb(server_ecb, packet)
                else {
                    continue;
                };
                let id = u64::from_be_bytes(header[..8].try_into()?);
                let number = u64::from_be_bytes(header[8..].try_into()?);
                let Some((user_id, user_ecb, target)) = local_relay.get(&identity) else {
                    continue;
                };
                let user_id = *user_id;
                if !modern.is_udp_packet_fresh(user_id, id, number) {
                    continue;
                }
                let Ok(forwarded) =
                    ss2022::relay_packet_with_ecb_into(user_ecb, &header, packet, &mut scratch)
                else {
                    continue;
                };
                if !modern.accept_udp_packet_at(user_id, id, number, batch_now) {
                    continue;
                }
                let key = (user_id, id);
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
                    let Ok(owner) = inbound.client_by_id(user_id) else {
                        continue;
                    };
                    let (sender, input, activity, direct) = Uplink::new();
                    let at = Arc::new(Mutex::new(peer));
                    let answers = Answers::Relay(at.clone());
                    let (socket, inbound, backend, traffic) = (
                        socket.clone(),
                        inbound.clone(),
                        backend.clone(),
                        traffic.clone(),
                    );
                    tokio::spawn(async move {
                        let _ = udp_session(
                            socket, answers, listener, &inbound, &backend, traffic, owner, input,
                            activity, direct,
                        )
                        .await;
                    });
                    sessions.insert(
                        key,
                        Session {
                            sender,
                            peer: at,
                            last_peer: peer,
                            rx_key: None,
                        },
                    );
                }
                let session = sessions.get_mut(&key).context("session just inserted")?;
                if session.last_peer != peer {
                    *session.peer.lock().unwrap() = peer;
                    session.last_peer = peer;
                }
                session
                    .sender
                    .send_slice_ref(target, forwarded, &inbound.sniffing, batch_now);
                continue;
            }
            let (user_id, id, number, psk, derived_rx_key, target, payload): (
                Uuid,
                u64,
                u64,
                &Arc<[u8]>,
                Option<ss2022::EvpAead>,
                Target,
                &[u8],
            ) = if modern.method.is_chacha() {
                let Some(xchacha) = modern.xchacha.as_deref() else {
                    continue;
                };
                let Some((user_id, psk)) = local_single.as_ref() else {
                    continue;
                };
                let Ok((id, number, target, payload)) =
                    ss2022::open_chacha_client_packet_into(xchacha, packet, now_secs, &mut scratch)
                else {
                    continue;
                };
                (*user_id, id, number, psk, None, target, payload)
            } else {
                let Some(server_ecb) = modern.ecb.as_deref() else {
                    continue;
                };
                let Ok((header, identity)) =
                    ss2022::packet_identity_with_ecb(server_ecb, packet, modern.many)
                else {
                    continue;
                };
                let id = u64::from_be_bytes(header[..8].try_into()?);
                let number = u64::from_be_bytes(header[8..].try_into()?);
                // Select the user from the authenticated identity on every
                // packet; never infer ownership from the client-chosen id.
                let Some((user_id, psk)) = (match identity {
                    Some(id_hash) => local_many.get(&id_hash),
                    None => local_single.as_ref(),
                }) else {
                    continue;
                };
                let user_id = *user_id;
                // Read-only replay pre-check BEFORE AEAD decryption so replayed
                // packets never spend AEAD or KDF work; unauthenticated packets
                // cannot pollute the window because mutation happens only below.
                if !modern.is_udp_packet_fresh(user_id, id, number) {
                    continue;
                }
                let body = &packet[if modern.many { 32 } else { 16 }..];
                let cached_key = sessions
                    .get(&(user_id, id))
                    .filter(|s| !s.sender.is_closed())
                    .and_then(|s| s.rx_key.as_ref())
                    .filter(|(cached_psk, _)| Arc::ptr_eq(cached_psk, psk))
                    .map(|(_, key)| key);
                if let Some(rx_key) = cached_key {
                    let Ok((target, payload)) = ss2022::packet_payload_with_evp_into(
                        rx_key,
                        &header,
                        body,
                        now_secs,
                        &mut scratch,
                    ) else {
                        continue;
                    };
                    (user_id, id, number, psk, None, target, payload)
                } else {
                    let Ok(rx_key) = modern.method.session_evp(psk, &header[..8]) else {
                        continue;
                    };
                    let Ok((target, payload)) = ss2022::packet_payload_with_evp_into(
                        &rx_key,
                        &header,
                        body,
                        now_secs,
                        &mut scratch,
                    ) else {
                        continue;
                    };
                    (user_id, id, number, psk, Some(rx_key), target, payload)
                }
            };
            if !modern.accept_udp_packet_at(user_id, id, number, batch_now) {
                continue;
            }
            let key = (user_id, id);
            if sessions.get(&key).is_some_and(|session| {
                session.sender.is_closed()
                    || session
                        .rx_key
                        .as_ref()
                        .is_some_and(|(cached_psk, _)| !Arc::ptr_eq(cached_psk, psk))
            }) {
                sessions.remove(&key);
            }
            if !sessions.contains_key(&key) {
                if sessions.len() >= MAX_UDP_SESSIONS {
                    continue;
                }
                let Ok(owner) = inbound.client_by_id(user_id) else {
                    continue;
                };
                if !owner
                    .psk
                    .as_ref()
                    .is_some_and(|(cur, _)| Arc::ptr_eq(cur, psk))
                {
                    continue;
                }
                let (sender, input, activity, direct) = Uplink::new();
                let at = Arc::new(Mutex::new(peer));
                let Ok(replies) = ss2022::Replies::with_precomputed(
                    modern.method,
                    psk,
                    owner.ecb.clone(),
                    modern.xchacha.clone(),
                    id,
                ) else {
                    continue;
                };
                let answers = Answers::Modern(replies, at.clone());
                let (socket, inbound, backend, traffic) = (
                    socket.clone(),
                    inbound.clone(),
                    backend.clone(),
                    traffic.clone(),
                );
                tokio::spawn(async move {
                    let _ = udp_session(
                        socket, answers, listener, &inbound, &backend, traffic, owner, input,
                        activity, direct,
                    )
                    .await;
                });
                sessions.insert(
                    key,
                    Session {
                        sender,
                        peer: at,
                        last_peer: peer,
                        rx_key: derived_rx_key.map(|k| (Arc::clone(psk), k)),
                    },
                );
            } else if let Some(k) = derived_rx_key
                && let Some(session) = sessions.get_mut(&key)
            {
                session.rx_key = Some((Arc::clone(psk), k));
            }
            let session = sessions.get_mut(&key).context("session just inserted")?;
            if session.last_peer != peer {
                *session.peer.lock().unwrap() = peer;
                session.last_peer = peer;
            }
            session
                .sender
                .send_slice(target, payload, &inbound.sniffing, batch_now);
        }
    }
}

const MAX_UDP_PACKET: usize = u16::MAX as usize;

/// `salt ‖ seal(address ‖ payload)` built in one buffer and sealed in place.
fn seal_legacy_reply(
    client: &Client,
    salt: &Salt,
    reply: &Packet,
    wire: &mut Vec<u8>,
) -> Result<()> {
    ensure!(
        reply.data.len() <= MAX_UDP_PACKET.saturating_sub(SALT_SIZE + TAG_SIZE),
        "Shadowsocks UDP packet too large"
    );
    wire.clear();
    wire.reserve((SALT_SIZE + 1 + 1 + 255 + 2 + reply.data.len() + TAG_SIZE).min(MAX_UDP_PACKET));
    wire.extend_from_slice(salt);
    put_socks_target(wire, &reply.target)?;
    ensure!(
        wire.len()
            .checked_add(reply.data.len())
            .and_then(|n| n.checked_add(TAG_SIZE))
            .is_some_and(|n| n <= MAX_UDP_PACKET),
        "Shadowsocks UDP packet too large"
    );
    wire.extend_from_slice(&reply.data);
    let tag = seal_legacy_in_place(client.cipher, &client.master, salt, &mut wire[SALT_SIZE..])?;
    wire.extend_from_slice(&tag);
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
    direct: Arc<udp::Direct>,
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
        Answers::Modern(sealer, peer) => Box::new(move |reply, wire| {
            // Read the peer address first and never hold any lock across AES-ECB/AEAD.
            let dest = *peer.lock().unwrap();
            sealer.seal_into(&reply.target, &reply.data, wire).ok()?;
            (wire.len() <= MAX_DATAGRAM).then_some(dest)
        }),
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
        result = udp::relay_packets_with(input, replies, &ctx, Some(&direct)) => result,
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
        let salts = Salts::default();
        let mut writer = SsChunkWriter::legacy(&mut wire, &client, &salts);
        writer.write_all(&input).await.unwrap();
        writer.shutdown().await.unwrap();
        drop(writer);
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
            key.open(sequence, length).unwrap();
            let size = usize::from(u16::from_be_bytes([length[0], length[1]]));
            assert!(size <= MAX_CHUNK);
            let (body, tail) = tail.split_at_mut(size + TAG_SIZE);
            key.open(sequence + 1, body).unwrap();
            plain.extend_from_slice(&body[..size]);
            sequence += 2;
            rest = tail;
        }
        assert_eq!(plain, input);
    }
}

/// Per-flow outbound SS2022 UDP session state: owns the pre-derived TX AEAD
/// key and last-seen `(server_session, rx_key)` so outbound UDP avoids global
/// `Keys` mutex scans and `rotate_left` churn on every packet.
struct RemoteUdpSession {
    id: u64,
    packet: AtomicU64,
    tx_key: Option<ss2022::EvpAead>,
    rx_key: Mutex<Option<(u64, Arc<ss2022::EvpAead>)>>,
}

/// The client side: a Shadowsocks server used as an outbound.
#[derive(Clone)]
pub struct Remote {
    server: Target,
    client: Client,
    /// Set for the 2022 methods.
    modern: Option<Arc<Keys>>,
    /// This UDP flow's 2022 session id, packet counter, and per-flow AEAD keys.
    session: Arc<RemoteUdpSession>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RemoteSettings {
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
                    .filter(|c| {
                        matches!(
                            c,
                            Cipher::Chacha20Poly1305
                                | Cipher::Aes256Gcm
                                | Cipher::XChacha20Poly1305
                        )
                    })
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
        let session = new_session(modern.as_deref());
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
            session,
        })
    }

    /// This server with a UDP session of its own, one for each flow.
    pub fn flow(&self) -> Self {
        Self {
            session: new_session(self.modern.as_deref()),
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
    ) -> Result<OutboundStream> {
        let addresses = self.addresses(router).await?;
        let socket = crate::nodelay(crate::address::connect_tcp_any(addresses.as_slice()).await?)?;
        match &self.modern {
            Some(keys) => {
                let mut check = Vec::with_capacity(32);
                put_socks_target(&mut check, target)?;
                Ok(OutboundStream::modern(
                    socket,
                    Arc::clone(keys),
                    target.clone(),
                ))
            }
            None => {
                let mut header = Vec::with_capacity(32);
                put_socks_target(&mut header, target)?;
                Ok(OutboundStream::legacy(socket, self.client.clone(), header))
            }
        }
    }

    /// Seals a datagram carrying `data` to `target` in place into `out`, reusing its allocation.
    pub(crate) fn seal_datagram_into(
        &self,
        target: &Target,
        data: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<()> {
        if let Some(keys) = &self.modern {
            let packet = self.session.packet.fetch_add(1, Relaxed);
            return keys.seal_datagram_with_key_into(
                self.session.id,
                packet,
                self.session.tx_key.as_ref(),
                target,
                data,
                out,
            );
        }
        ensure!(
            data.len() <= MAX_UDP_PACKET.saturating_sub(SALT_SIZE + TAG_SIZE),
            "Shadowsocks UDP packet too large"
        );
        let mut salt = [0; SALT_SIZE];
        fill_random(&mut salt)?;
        out.clear();
        out.reserve((SALT_SIZE + 1 + 1 + 255 + 2 + data.len() + TAG_SIZE).min(MAX_UDP_PACKET));
        out.extend_from_slice(&salt);
        put_socks_target(out, target)?;
        ensure!(
            out.len()
                .checked_add(data.len())
                .and_then(|n| n.checked_add(TAG_SIZE))
                .is_some_and(|n| n <= MAX_UDP_PACKET),
            "Shadowsocks UDP packet too large"
        );
        out.extend_from_slice(data);
        let tag = seal_legacy_in_place(
            self.client.cipher,
            &self.client.master,
            &salt,
            &mut out[SALT_SIZE..],
        )?;
        out.extend_from_slice(&tag);
        Ok(())
    }

    /// The datagram carrying `data` to `target`, and where to send it.
    pub fn seal_datagram(&self, target: &Target, data: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.seal_datagram_into(target, data, &mut out)?;
        Ok(out)
    }

    /// Decrypts a datagram from the server in place, returning the payload slice.
    pub(crate) fn open_datagram_in_place<'a>(&self, packet: &'a mut [u8]) -> Result<&'a [u8]> {
        if let Some(keys) = &self.modern {
            return keys.open_datagram_in_place_with_cache(
                self.session.id,
                &self.session.rx_key,
                packet,
            );
        }
        ensure!(
            packet.len() > SALT_SIZE + TAG_SIZE,
            "short Shadowsocks datagram"
        );
        let (salt, body) = packet.split_at_mut(SALT_SIZE);
        let salt: Salt = (&*salt).try_into()?;
        let size = open_legacy_in_place(self.client.cipher, &self.client.master, &salt, body)?;
        ss2022::skip_socks_target(&body[..size])
    }

    /// The payload of a datagram from the server.
    pub async fn open_datagram(&self, packet: &mut [u8]) -> Result<Vec<u8>> {
        Ok(self.open_datagram_in_place(packet)?.to_vec())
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

fn new_session(modern: Option<&Keys>) -> Arc<RemoteUdpSession> {
    let mut id_bytes = [0; 8];
    // A failed generator gives a session the server may confuse, never a leak.
    let _ = rand::fill(&mut id_bytes);
    let id = u64::from_be_bytes(id_bytes);
    let tx_key = modern.and_then(|keys| keys.derive_udp_session_key(id));
    Arc::new(RemoteUdpSession {
        id,
        packet: AtomicU64::new(0),
        tx_key,
        rx_key: Mutex::new(None),
    })
}

enum OutboundWriterMode {
    LegacyUnsent {
        client: Client,
        target_header: Vec<u8>,
    },
    LegacyActive {
        key: SessionKey,
        sequence: u64,
    },
    ModernUnsent {
        keys: Arc<Keys>,
        target: Target,
    },
    ModernActive {
        key: ss2022::EvpAead,
        sequence: u64,
    },
}

struct OutboundWriterState {
    mode: OutboundWriterMode,
    wire: Vec<u8>,
    wire_pos: usize,
}

impl Drop for OutboundWriterState {
    fn drop(&mut self) {
        release_wire_buf(&mut self.wire);
    }
}

enum OutboundReadWait {
    PendingRequest {
        timer: Option<Pin<Box<tokio::time::Sleep>>>,
    },
    DrainingEmptyHeader,
    Ready,
}

/// Direct streaming outbound Shadowsocks / Shadowsocks 2022 TCP tunnel.
///
/// Streams AEAD chunks directly over the underlying socket without an
/// intermediate `DuplexStream` or background relay task, returning wire buffers
/// to `SS_WIRE_POOL` whenever idle.
pub struct OutboundStream<S = TcpStream> {
    inner: S,
    reader: SsReaderState,
    writer: OutboundWriterState,
    read_wait: OutboundReadWait,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
}

impl<S> OutboundStream<S> {
    fn legacy(inner: S, client: Client, target_header: Vec<u8>) -> Self {
        Self {
            inner,
            reader: SsReaderState::legacy_client(client.clone()),
            writer: OutboundWriterState {
                mode: OutboundWriterMode::LegacyUnsent {
                    client,
                    target_header,
                },
                wire: Vec::new(),
                wire_pos: 0,
            },
            read_wait: OutboundReadWait::PendingRequest { timer: None },
            read_waker: None,
            write_waker: None,
        }
    }

    fn modern(inner: S, keys: Arc<Keys>, target: Target) -> Self {
        Self {
            inner,
            reader: SsReaderState::modern_client(Arc::clone(&keys), &[]),
            writer: OutboundWriterState {
                mode: OutboundWriterMode::ModernUnsent { keys, target },
                wire: Vec::new(),
                wire_pos: 0,
            },
            read_wait: OutboundReadWait::PendingRequest { timer: None },
            read_waker: None,
            write_waker: None,
        }
    }

    fn encode_initial_request(&mut self, src: &[u8]) -> io::Result<usize> {
        match &self.writer.mode {
            OutboundWriterMode::LegacyUnsent {
                client,
                target_header,
            } => {
                let take = src.len().min(BATCH);
                let input = &src[..take];
                let total_plain = target_header.len() + take;
                let chunks = total_plain.div_ceil(MAX_CHUNK).max(1);
                let needed = SALT_SIZE + total_plain + chunks * (2 + 2 * TAG_SIZE);
                if self.writer.wire.capacity() < needed {
                    self.writer.wire = take_wire_buf(needed);
                } else {
                    self.writer.wire.clear();
                }
                self.writer.wire_pos = 0;
                let mut salt = [0u8; SALT_SIZE];
                fill_random(&mut salt).map_err(io::Error::other)?;
                let key = session_key(client, &salt);
                self.writer.wire.extend_from_slice(&salt);
                // Coalesce target address with the first payload chunk so its length gives nothing away.
                let first_take = take.min(MAX_CHUNK.saturating_sub(target_header.len()));
                let first_len = target_header.len() + first_take;
                key.append_sealed(0, &(first_len as u16).to_be_bytes(), &mut self.writer.wire)
                    .map_err(io::Error::other)?;
                let body_start = self.writer.wire.len();
                self.writer.wire.extend_from_slice(target_header);
                self.writer.wire.extend_from_slice(&input[..first_take]);
                let tag = key
                    .seal_separate_tag(1, &mut self.writer.wire[body_start..])
                    .map_err(io::Error::other)?;
                self.writer.wire.extend_from_slice(&tag);
                let mut sequence = 2u64;
                for chunk in input[first_take..].chunks(MAX_CHUNK) {
                    key.append_sealed(
                        sequence,
                        &(chunk.len() as u16).to_be_bytes(),
                        &mut self.writer.wire,
                    )
                    .map_err(io::Error::other)?;
                    key.append_sealed(sequence + 1, chunk, &mut self.writer.wire)
                        .map_err(io::Error::other)?;
                    sequence += 2;
                }
                self.writer.mode = OutboundWriterMode::LegacyActive { key, sequence };
                Ok(take)
            }
            OutboundWriterMode::ModernUnsent { keys, target } => {
                let take = src.len().min(MODERN_BATCH);
                let input = &src[..take];
                let first_len = take.min(MAX_CHUNK);
                let needed = SALT_SIZE + 16 * 4 + 1024 + take + 4 * (2 + 2 * TAG_SIZE);
                if self.writer.wire.capacity() < needed {
                    self.writer.wire = take_wire_buf(needed);
                } else {
                    self.writer.wire.clear();
                }
                self.writer.wire_pos = 0;
                let (salt, key) = keys
                    .request_into_evp(target, &input[..first_len], &mut self.writer.wire)
                    .map_err(io::Error::other)?;
                self.reader.set_modern_request_salt(&salt);
                let mut sequence = 2u64;
                for chunk in input[first_len..].chunks(MAX_MODERN_CHUNK) {
                    key.append_sealed(
                        &ss2022::nonce_bytes(sequence),
                        &(chunk.len() as u16).to_be_bytes(),
                        &mut self.writer.wire,
                    )
                    .map_err(io::Error::other)?;
                    key.append_sealed(
                        &ss2022::nonce_bytes(sequence + 1),
                        chunk,
                        &mut self.writer.wire,
                    )
                    .map_err(io::Error::other)?;
                    sequence += 2;
                }
                self.writer.mode = OutboundWriterMode::ModernActive { key, sequence };
                Ok(take)
            }
            OutboundWriterMode::LegacyActive { .. } | OutboundWriterMode::ModernActive { .. } => {
                unreachable!("encode_initial_request called after header was sent")
            }
        }
    }

    fn poll_drain_wire(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while self.writer.wire_pos < self.writer.wire.len() {
            match Pin::new(&mut self.inner)
                .poll_write(cx, &self.writer.wire[self.writer.wire_pos..])
            {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(n)) => self.writer.wire_pos += n,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.writer.wire.clear();
        self.writer.wire_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn try_flush_wire_nonblocking(&mut self, cx: &mut TaskContext<'_>) -> io::Result<bool>
    where
        S: AsyncWrite + Unpin,
    {
        let before = self.writer.wire_pos;
        while self.writer.wire_pos < self.writer.wire.len() {
            match Pin::new(&mut self.inner)
                .poll_write(cx, &self.writer.wire[self.writer.wire_pos..])
            {
                Poll::Ready(Ok(0)) => {
                    return Err(io::Error::from(io::ErrorKind::WriteZero));
                }
                Poll::Ready(Ok(n)) => self.writer.wire_pos += n,
                Poll::Ready(Err(err)) => return Err(err),
                Poll::Pending => break,
            }
        }
        let made_progress = self.writer.wire_pos != before;
        if self.writer.wire_pos == self.writer.wire.len() {
            release_wire_buf(&mut self.writer.wire);
            self.writer.wire_pos = 0;
        }
        Ok(made_progress)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for OutboundStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            match &mut this.read_wait {
                OutboundReadWait::PendingRequest { timer } => {
                    let sleep =
                        timer.get_or_insert_with(|| Box::pin(tokio::time::sleep(FIRST_PAYLOAD)));
                    match sleep.as_mut().poll(cx) {
                        Poll::Pending => {
                            this.read_waker = Some(cx.waker().clone());
                            return Poll::Pending;
                        }
                        Poll::Ready(()) => {
                            this.encode_initial_request(&[])?;
                            this.read_wait = OutboundReadWait::DrainingEmptyHeader;
                        }
                    }
                }
                OutboundReadWait::DrainingEmptyHeader => match this.poll_drain_wire(cx) {
                    Poll::Pending => {
                        this.read_waker = Some(cx.waker().clone());
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Ready(Ok(())) => {
                        release_wire_buf(&mut this.writer.wire);
                        this.read_wait = OutboundReadWait::Ready;
                        if let Some(waker) = this.write_waker.take() {
                            waker.wake();
                        }
                    }
                },
                OutboundReadWait::Ready => {
                    if this.writer.wire_pos < this.writer.wire.len() && this.write_waker.is_none() {
                        let _ = this.try_flush_wire_nonblocking(cx)?;
                    }
                    return this.reader.poll_read(&mut this.inner, cx, dst);
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for OutboundStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        src: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        match this.poll_drain_wire(cx) {
            Poll::Pending => {
                this.write_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            Poll::Ready(Err(err)) => {
                this.write_waker = None;
                return Poll::Ready(Err(err));
            }
            Poll::Ready(Ok(())) => {
                this.write_waker = None;
            }
        }
        if matches!(this.read_wait, OutboundReadWait::DrainingEmptyHeader) {
            this.read_wait = OutboundReadWait::Ready;
            if let Some(waker) = this.read_waker.take() {
                waker.wake();
            }
        }
        if src.is_empty() {
            release_wire_buf(&mut this.writer.wire);
            return Poll::Ready(Ok(0));
        }
        let take = match &mut this.writer.mode {
            OutboundWriterMode::LegacyUnsent { .. } | OutboundWriterMode::ModernUnsent { .. } => {
                let take = this.encode_initial_request(src)?;
                this.read_wait = OutboundReadWait::Ready;
                if let Some(waker) = this.read_waker.take() {
                    waker.wake();
                }
                take
            }
            OutboundWriterMode::LegacyActive { key, sequence } => {
                let take = src.len().min(BATCH);
                let input = &src[..take];
                let chunks = take.div_ceil(MAX_CHUNK);
                let needed = take + chunks * (2 + 2 * TAG_SIZE);
                if this.writer.wire.capacity() < needed {
                    this.writer.wire = take_wire_buf(needed);
                }
                for chunk in input.chunks(MAX_CHUNK) {
                    key.append_sealed(
                        *sequence,
                        &(chunk.len() as u16).to_be_bytes(),
                        &mut this.writer.wire,
                    )
                    .map_err(io::Error::other)?;
                    key.append_sealed(*sequence + 1, chunk, &mut this.writer.wire)
                        .map_err(io::Error::other)?;
                    *sequence += 2;
                }
                take
            }
            OutboundWriterMode::ModernActive { key, sequence } => {
                let take = src.len().min(MODERN_BATCH);
                let input = &src[..take];
                let chunks = take.div_ceil(MAX_MODERN_CHUNK);
                let needed = take + chunks * (2 + 2 * TAG_SIZE);
                if this.writer.wire.capacity() < needed {
                    this.writer.wire = take_wire_buf(needed);
                }
                for chunk in input.chunks(MAX_MODERN_CHUNK) {
                    key.append_sealed(
                        &ss2022::nonce_bytes(*sequence),
                        &(chunk.len() as u16).to_be_bytes(),
                        &mut this.writer.wire,
                    )
                    .map_err(io::Error::other)?;
                    key.append_sealed(
                        &ss2022::nonce_bytes(*sequence + 1),
                        chunk,
                        &mut this.writer.wire,
                    )
                    .map_err(io::Error::other)?;
                    *sequence += 2;
                }
                take
            }
        };
        let _ = this.try_flush_wire_nonblocking(cx)?;
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if matches!(
            this.writer.mode,
            OutboundWriterMode::LegacyUnsent { .. } | OutboundWriterMode::ModernUnsent { .. }
        ) {
            this.encode_initial_request(&[])?;
            this.read_wait = OutboundReadWait::Ready;
            if let Some(waker) = this.read_waker.take() {
                waker.wake();
            }
        }
        match this.poll_drain_wire(cx) {
            Poll::Pending => {
                this.write_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            Poll::Ready(Err(err)) => {
                this.write_waker = None;
                return Poll::Ready(Err(err));
            }
            Poll::Ready(Ok(())) => {
                this.write_waker = None;
            }
        }
        if matches!(this.read_wait, OutboundReadWait::DrainingEmptyHeader) {
            this.read_wait = OutboundReadWait::Ready;
            if let Some(waker) = this.read_waker.take() {
                waker.wake();
            }
        }
        release_wire_buf(&mut this.writer.wire);
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if matches!(
            this.writer.mode,
            OutboundWriterMode::LegacyUnsent { .. } | OutboundWriterMode::ModernUnsent { .. }
        ) {
            this.encode_initial_request(&[])?;
            this.read_wait = OutboundReadWait::Ready;
            if let Some(waker) = this.read_waker.take() {
                waker.wake();
            }
        }
        match this.poll_drain_wire(cx) {
            Poll::Pending => {
                this.write_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            Poll::Ready(Err(err)) => {
                this.write_waker = None;
                return Poll::Ready(Err(err));
            }
            Poll::Ready(Ok(())) => {
                this.write_waker = None;
            }
        }
        if matches!(this.read_wait, OutboundReadWait::DrainingEmptyHeader) {
            this.read_wait = OutboundReadWait::Ready;
            if let Some(waker) = this.read_waker.take() {
                waker.wake();
            }
        }
        release_wire_buf(&mut this.writer.wire);
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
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
            let salts = Salts::default();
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
        key.open(0, &mut first_len_buf)?;
        let first_len = usize::from(u16::from_be_bytes([first_len_buf[0], first_len_buf[1]]));
        let mut reader = SsChunkReader::legacy(cli_io, key, first_len);
        let mut got = Vec::new();
        reader.read_to_end(&mut got).await?;
        writer_task.await??;
        assert_eq!(got, expected);
        Ok(())
    }

    #[tokio::test]
    async fn xchacha20_poly1305_udp_roundtrip() -> Result<()> {
        for method in ["xchacha20-ietf-poly1305", "xchacha20-poly1305"] {
            let remote = Remote::parse(serde_json::json!({
                "address": "192.0.2.1",
                "port": 8388,
                "method": method,
                "password": "xchacha-secret-password"
            }))?;
            assert_eq!(remote.client.cipher, Cipher::XChacha20Poly1305);
            let target = Target::socket("198.51.100.7:53".parse().unwrap());
            let mut pkt = remote.seal_datagram(&target, b"hello xchacha udp")?;
            assert_eq!(remote.open_datagram(&mut pkt).await?, b"hello xchacha udp");

            // Also verify inbound parse + authenticate + open_as + seal_legacy_reply.
            let inbound = Inbound::parse(serde_json::json!({
                "protocol": "shadowsocks",
                "tag": "ss-xchacha",
                "port": 8388,
                "settings": {
                    "method": method,
                    "password": "xchacha-secret-password",
                    "network": "tcp,udp"
                }
            }))?;
            let wire = remote.seal_datagram(&target, b"inbound xchacha udp")?;
            let salt: Salt = wire[..SALT_SIZE].try_into()?;
            let (client, _, mut plain) = authenticate(
                &inbound,
                "192.0.2.10".parse().unwrap(),
                salt,
                &wire[SALT_SIZE..],
                false,
                None,
            )?;
            let (parsed_target, parsed_data) = parse_datagram(&mut plain)?;
            assert_eq!(parsed_target, target);
            assert_eq!(parsed_data, b"inbound xchacha udp");

            let mut scratch = Vec::new();
            let len = open_as(&inbound, client.id, &salt, &wire[SALT_SIZE..], &mut scratch)
                .context("open_as failed for xchacha20")?;
            assert_eq!(&scratch[..len], &plain[..]);

            let reply = Packet {
                target: target.clone(),
                data: Bytes::from_static(b"xchacha reply"),
            };
            let mut reply_wire = Vec::new();
            seal_legacy_reply(&client, &salt, &reply, &mut reply_wire)?;
            assert_eq!(
                remote.open_datagram(&mut reply_wire).await?,
                b"xchacha reply"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn xchacha20_poly1305_tcp_stream_roundtrip() -> Result<()> {
        let client = Client::with_cipher(
            Uuid::nil(),
            "u@test".into(),
            "xchacha-tcp-pass".into(),
            Cipher::XChacha20Poly1305,
        )?;
        let client_reader = client.clone();
        let (srv_io, mut cli_io) = tokio::io::duplex(256 * 1024);
        let payload: Vec<u8> = (0..(2 * MAX_CHUNK + 517))
            .map(|i| (i % 251) as u8)
            .collect();
        let expected = payload.clone();

        let writer_task = tokio::spawn(async move {
            let salts = Salts::default();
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
        key.open(0, &mut first_len_buf)?;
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
        session_key(client, &salt).seal(0, &mut data).unwrap();
        data
    }

    #[test]
    fn a_full_replay_cache_forgets_the_oldest_instead_of_refusing() {
        let salts = Salts::default();
        // Keep `salt[..8]` constant so every salt exercises one shard's eviction bound.
        let salt = |n: usize| {
            let mut salt = [0; SALT_SIZE];
            salt[8..16].copy_from_slice(&(n as u64).to_le_bytes());
            salt
        };
        for n in 0..MAX_SALTS_PER_SHARD + 5 {
            salts.accept([0; 16], salt(n)).unwrap();
        }
        assert_eq!(salts.len(), MAX_SALTS_PER_SHARD);
        // The newest are still remembered, the oldest are gone.
        assert!(
            salts
                .accept([0; 16], salt(MAX_SALTS_PER_SHARD + 4))
                .is_err()
        );
        assert!(salts.accept([0; 16], salt(0)).is_ok());

        // Distinct `salt[..8]` values distribute across multiple shards.
        let mut touched = HashSet::new();
        for n in 0..256u64 {
            let mut s = [0; SALT_SIZE];
            s[..8].copy_from_slice(&n.to_le_bytes());
            touched.insert(salt_shard(&s));
        }
        assert!(touched.len() >= SALT_SHARDS / 2);
    }

    #[test]
    fn udp_replay_windows_are_shared_by_every_port_task() {
        let modern = Modern {
            method: Method::Aes128,
            key: Arc::from(vec![0u8; 16]),
            ecb: Some(Arc::new(
                ss2022::AesEcbKey::new(Method::Aes128, &[0u8; 16]).unwrap(),
            )),
            xchacha: None,
            many: true,
            single: None,
            relay: false,
            replay: new_replay_shards(),
        };
        let sibling_port = modern.clone();
        let user = Uuid::new_v4();
        // Pre-AEAD replay pre-check is read-only and never pollutes the window.
        assert!(modern.is_udp_packet_fresh(user, 42, 7));
        assert!(modern.is_udp_packet_fresh(user, 42, 7));
        assert!(!modern.is_udp_packet_fresh(user, 42, u64::MAX));
        assert!(modern.accept_udp_packet(user, 42, 7));
        assert!(
            !sibling_port.is_udp_packet_fresh(user, 42, 7),
            "pre-AEAD replay check must reject already accepted packets"
        );
        assert!(
            !sibling_port.accept_udp_packet(user, 42, 7),
            "the same packet must not pass through a second listener"
        );
        assert!(sibling_port.is_udp_packet_fresh(user, 42, 8));
        assert!(sibling_port.accept_udp_packet(user, 42, 8));
    }

    #[test]
    fn replies_do_not_fill_the_replay_cache() {
        let client = Client::new(Uuid::nil(), "u".into(), "p".into()).unwrap();
        let salts = Salts::default();
        for _ in 0..1000 {
            response_salt(&client, &salts).unwrap();
        }
        assert!(salts.is_empty());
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

    #[test]
    fn legacy_candidates_caches_by_generation_and_invalidates_on_mutation() {
        let inbound = parse(serde_json::json!({
        "method": METHOD, "clients": [
            {"password": "one", "email": "a@test", "method": METHOD}
        ]}))
        .unwrap();
        // Initial UserMap starts at generation 0; unpopulated snapshot must still
        // build the candidate list rather than treating None as generation 0.
        assert_eq!(inbound.users.read().unwrap().generation(), 0);
        let first = legacy_candidates(&inbound);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].user.email, "a@test");

        // Repeated calls without mutation reuse the exact same Arc<Vec<Client>>.
        let second = legacy_candidates(&inbound);
        assert!(Arc::ptr_eq(&first, &second));

        // Adding a legacy user bumps generation and invalidates the cached snapshot.
        let added = Client::new(Uuid::new_v4(), "b@test".into(), "two".into()).unwrap();
        let added_id = added.id;
        let gen_before = inbound.users.read().unwrap().generation();
        inbound.users.write().unwrap().insert(added_id, added);
        assert_ne!(inbound.users.read().unwrap().generation(), gen_before);
        let after_add = legacy_candidates(&inbound);
        assert!(!Arc::ptr_eq(&first, &after_add));
        assert_eq!(after_add.len(), 2);
        assert!(
            after_add
                .iter()
                .any(|c| c.id == added_id && &*c.password == "two")
        );

        // Replacing an existing user at the same key bumps generation and refreshes.
        let replaced = Client::new(added_id, "b@test".into(), "two-updated".into()).unwrap();
        let gen_before = inbound.users.read().unwrap().generation();
        inbound.users.write().unwrap().insert(added_id, replaced);
        assert_ne!(inbound.users.read().unwrap().generation(), gen_before);
        let after_replace = legacy_candidates(&inbound);
        assert!(!Arc::ptr_eq(&after_add, &after_replace));
        assert_eq!(after_replace.len(), 2);
        assert!(
            after_replace
                .iter()
                .any(|c| c.id == added_id && &*c.password == "two-updated")
        );

        // Removing a user bumps generation, invalidates, and subsequent calls hit cache.
        let gen_before = inbound.users.read().unwrap().generation();
        inbound.users.write().unwrap().remove(&added_id);
        assert_ne!(inbound.users.read().unwrap().generation(), gen_before);
        let after_remove = legacy_candidates(&inbound);
        assert!(!Arc::ptr_eq(&after_replace, &after_remove));
        assert_eq!(after_remove.len(), 1);
        assert_eq!(after_remove[0].user.email, "a@test");
        let after_remove_cached = legacy_candidates(&inbound);
        assert!(Arc::ptr_eq(&after_remove, &after_remove_cached));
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
            data: Bytes::from_static(b"answer"),
        };
        let mut wire = vec![1, 2, 3];
        seal_legacy_reply(&client, &salt, &reply, &mut wire).unwrap();
        assert_eq!(&wire[..SALT_SIZE], &salt);
        let mut body = wire[SALT_SIZE..].to_vec();
        let length = session_key(&client, &salt).open(0, &mut body).unwrap();
        let mut plain = &body[..length];
        assert_eq!(read_socks_target(&mut plain).await.unwrap(), reply.target);
        assert_eq!(plain, b"answer");
        // The same as the previous construction (seal, then prefix the salt).
        let mut old = Vec::new();
        put_socks_target(&mut old, &reply.target).unwrap();
        old.extend_from_slice(&reply.data);
        session_key(&client, &salt).seal(0, &mut old).unwrap();
        assert_eq!(&wire[SALT_SIZE..], &old[..]);
    }

    #[test]
    fn parsed_datagram_keeps_payload_and_strips_flags() {
        let mut plain = b"\x31\x7f\x00\x00\x01\x00\x35hello".to_vec();
        let (target, data) = parse_datagram(&mut plain).unwrap();
        assert_eq!(target.port, 53);
        assert_eq!(
            target.host,
            crate::routing::Host::Ip("127.0.0.1".parse().unwrap())
        );
        assert_eq!(data, b"hello");
        assert!(parse_datagram(&mut []).is_err());
        assert!(parse_datagram(&mut [0x09, 1]).is_err());
    }

    #[test]
    fn single_user_legacy_auth_bypasses_budget_and_snapshot() {
        let inbound = parse(serde_json::json!({
            "method": METHOD, "password": "only-user-pass"}))
        .unwrap();
        let client = inbound
            .users
            .read()
            .unwrap()
            .values()
            .next()
            .unwrap()
            .clone();
        let salt = [11; SALT_SIZE];
        let wire = packet(&client, salt, b"single-user-payload");
        let peer: IpAddr = "192.0.2.55".parse().unwrap();
        let (authed, _, plain) = authenticate(&inbound, peer, salt, &wire, false, None).unwrap();
        assert_eq!(authed.id, client.id);
        assert_eq!(plain, b"single-user-payload");
        assert!(inbound.auth_budget.lock().unwrap().peers.is_empty());
        assert!(inbound.legacy_snapshot.lock().unwrap().generation.is_none());
        // Failed auth on single-user inbound also bypasses budget and snapshot.
        let mut bad = wire.clone();
        bad[0] ^= 1;
        assert!(authenticate(&inbound, peer, salt, &bad, false, None).is_err());
        assert!(inbound.auth_budget.lock().unwrap().peers.is_empty());
        assert!(inbound.legacy_snapshot.lock().unwrap().generation.is_none());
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
            salts: Arc::new(Salts::default()),
            auth_budget: Mutex::new(AuthBudget::default()),
            legacy_snapshot: Mutex::new(LegacySnapshot::default()),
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
            salts: Arc::new(Salts::default()),
            auth_budget: Mutex::new(AuthBudget::default()),
            legacy_snapshot: Mutex::new(LegacySnapshot::default()),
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
        let (opened, data) =
            ss2022::packet_payload(method, &destination_key, &seen, &mut body).unwrap();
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
            let (opened, data) = ss2022::packet_payload(method, &user, &seen, &mut body).unwrap();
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

    #[test]
    fn legacy_udp_seal_rejects_oversized_payload_without_panic() {
        let client = Client::with_cipher(
            Uuid::nil(),
            "oversized".into(),
            "secret-pass".into(),
            Cipher::Aes256Gcm,
        )
        .unwrap();
        let salt = [0x42u8; SALT_SIZE];
        let target = Target::socket(SocketAddr::new(Ipv4Addr::new(1, 1, 1, 1).into(), 53));
        let oversized = Packet {
            target: target.clone(),
            data: Bytes::from(vec![0u8; MAX_UDP_PACKET]),
        };
        let mut wire = Vec::new();
        assert!(seal_legacy_reply(&client, &salt, &oversized, &mut wire).is_err());

        // Exactly at the boundary where salt + addr(7) + data + tag > MAX_UDP_PACKET.
        let boundary = Packet {
            target,
            data: Bytes::from(vec![0u8; MAX_UDP_PACKET - SALT_SIZE - TAG_SIZE - 6]),
        };
        assert!(seal_legacy_reply(&client, &salt, &boundary, &mut wire).is_err());
    }

    #[tokio::test]
    async fn outbound_stream_legacy_roundtrips_client_first_server_first_and_empty_eof()
    -> Result<()> {
        let client = Client::with_cipher(
            Uuid::nil(),
            "u@test".into(),
            "outbound-legacy-pass".into(),
            Cipher::Chacha20Poly1305,
        )?;
        let target = Target {
            host: Host::Name("example.test".into()),
            port: 443,
        };
        let mut target_hdr = Vec::new();
        put_socks_target(&mut target_hdr, &target)?;

        // 1. Client-speaks-first large multi-chunk roundtrip (header coalesced with first payload).
        let (cli_wire, mut srv_wire) = tokio::io::duplex(256 * 1024);
        let mut out = OutboundStream::legacy(cli_wire, client.clone(), target_hdr.clone());
        let sent_payload: Vec<u8> = (0..(2 * MAX_CHUNK + 777))
            .map(|i| (i % 251) as u8)
            .collect();
        let expected_req = sent_payload.clone();
        let expected_target = target.clone();
        let srv_client = client.clone();
        let srv_task = tokio::spawn(async move {
            let mut hdr = [0u8; SALT_SIZE + 2 + TAG_SIZE];
            srv_wire.read_exact(&mut hdr).await?;
            let salt: Salt = hdr[..SALT_SIZE].try_into().unwrap();
            let key = session_key(&srv_client, &salt);
            key.open(0, &mut hdr[SALT_SIZE..])?;
            let first_len = usize::from(u16::from_be_bytes([hdr[SALT_SIZE], hdr[SALT_SIZE + 1]]));
            let (recv, send) = tokio::io::split(srv_wire);
            let mut reader = SsChunkReader::legacy(recv, key, first_len);
            let got_target = read_socks_target(&mut reader).await?;
            assert_eq!(got_target, expected_target);
            let mut got = Vec::new();
            reader.read_to_end(&mut got).await?;
            assert_eq!(got, expected_req);

            let salts = Salts::default();
            let mut writer = SsChunkWriter::legacy(send, &srv_client, &salts);
            writer.write_all(b"legacy-response-ok").await?;
            writer.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        });
        out.write_all(&sent_payload).await?;
        out.shutdown().await?;
        let mut resp = Vec::new();
        out.read_to_end(&mut resp).await?;
        srv_task.await??;
        assert_eq!(resp, b"legacy-response-ok");

        // 2. Server-speaks-first (caller calls read() before ever writing).
        let (cli_wire, mut srv_wire) = tokio::io::duplex(64 * 1024);
        let mut out = OutboundStream::legacy(cli_wire, client.clone(), target_hdr.clone());
        let expected_target = target.clone();
        let srv_client = client.clone();
        let srv_task = tokio::spawn(async move {
            let mut hdr = [0u8; SALT_SIZE + 2 + TAG_SIZE];
            srv_wire.read_exact(&mut hdr).await?;
            let salt: Salt = hdr[..SALT_SIZE].try_into().unwrap();
            let key = session_key(&srv_client, &salt);
            key.open(0, &mut hdr[SALT_SIZE..])?;
            let first_len = usize::from(u16::from_be_bytes([hdr[SALT_SIZE], hdr[SALT_SIZE + 1]]));
            let (recv, send) = tokio::io::split(srv_wire);
            let mut reader = SsChunkReader::legacy(recv, key, first_len);
            let got_target = read_socks_target(&mut reader).await?;
            assert_eq!(got_target, expected_target);

            let salts = Salts::default();
            let mut writer = SsChunkWriter::legacy(send, &srv_client, &salts);
            writer.write_all(b"SSH-2.0-banner\r\n").await?;
            writer.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        });
        let mut banner = Vec::new();
        timeout(Duration::from_secs(2), out.read_to_end(&mut banner)).await??;
        srv_task.await??;
        assert_eq!(banner, b"SSH-2.0-banner\r\n");

        // 3. Server closes cleanly without sending any bytes -> clean EOF on legacy outbound.
        let (cli_wire, mut srv_wire) = tokio::io::duplex(16 * 1024);
        let mut out = OutboundStream::legacy(cli_wire, client.clone(), target_hdr);
        let srv_task = tokio::spawn(async move {
            let mut hdr = [0u8; SALT_SIZE + 2 + TAG_SIZE];
            srv_wire.read_exact(&mut hdr).await?;
            drop(srv_wire);
            Ok::<_, anyhow::Error>(())
        });
        out.write_all(b"ping").await?;
        out.flush().await?;
        let mut empty = Vec::new();
        out.read_to_end(&mut empty).await?;
        srv_task.await??;
        assert!(empty.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn outbound_stream_ss2022_roundtrips_and_accept_modern_preserves_trailing_chunks()
    -> Result<()> {
        let inbound = Inbound::parse(profile(serde_json::json!([
            {"password": USER_KEY, "email": "u@test"}
        ])))?;
        let modern = inbound.modern.as_ref().unwrap().clone();
        let keys = Arc::new(Keys::parse(
            Method::Aes128,
            &format!("{SERVER_KEY}:{USER_KEY}"),
        )?);
        let target = Target {
            host: Host::Name("ss2022.example.test".into()),
            port: 8443,
        };

        // 1. Client-speaks-first multi-chunk (> MAX_CHUNK so trailing chunk arrives right after header).
        let (cli_wire, mut srv_wire) = tokio::io::duplex(256 * 1024);
        let mut out = OutboundStream::modern(cli_wire, Arc::clone(&keys), target.clone());
        let sent_payload: Vec<u8> = (0..(2 * MAX_CHUNK + 321))
            .map(|i| (i % 241) as u8)
            .collect();
        let expected_req = sent_payload.clone();
        let expected_target = target.clone();
        let inbound_arc = Arc::new(inbound);
        let srv_inbound = Arc::clone(&inbound_arc);
        let srv_modern = modern.clone();
        let srv_task = tokio::spawn(async move {
            let Opening::Modern {
                client,
                key,
                salt,
                target,
                payload,
                wire,
                wire_pos,
            } = accept_modern(&mut srv_wire, &srv_inbound, &srv_modern).await?
            else {
                anyhow::bail!("expected modern opening");
            };
            assert_eq!(target, expected_target);
            let (recv, send) = tokio::io::split(srv_wire);
            let mut reader = SsChunkReader::modern_with_wire(recv, key, payload, wire, wire_pos);
            let mut got = Vec::new();
            reader.read_to_end(&mut got).await?;
            assert_eq!(got, expected_req);

            let mut writer = SsChunkWriter::modern(send, Method::Aes128, &client, salt)?;
            writer.write_all(b"ss2022-reply-ok").await?;
            writer.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        });
        out.write_all(&sent_payload).await?;
        out.shutdown().await?;
        let mut resp = Vec::new();
        out.read_to_end(&mut resp).await?;
        srv_task.await??;
        assert_eq!(resp, b"ss2022-reply-ok");

        // 2. Server-speaks-first (caller reads before writing -> timer flushes empty request header).
        let (cli_wire, mut srv_wire) = tokio::io::duplex(64 * 1024);
        let mut out = OutboundStream::modern(cli_wire, Arc::clone(&keys), target.clone());
        let srv_inbound = Arc::clone(&inbound_arc);
        let srv_modern = modern.clone();
        let expected_target = target.clone();
        let srv_task = tokio::spawn(async move {
            let Opening::Modern {
                client,
                salt,
                target,
                payload,
                ..
            } = accept_modern(&mut srv_wire, &srv_inbound, &srv_modern).await?
            else {
                anyhow::bail!("expected modern opening");
            };
            assert_eq!(target, expected_target);
            assert!(payload.is_empty());
            let mut writer = SsChunkWriter::modern(srv_wire, Method::Aes128, &client, salt)?;
            writer.write_all(b"220 smtp.example.test\r\n").await?;
            writer.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        });
        let mut banner = Vec::new();
        timeout(Duration::from_secs(2), out.read_to_end(&mut banner)).await??;
        srv_task.await??;
        assert_eq!(banner, b"220 smtp.example.test\r\n");

        // 3. Remote::seal_datagram_into + open_datagram_in_place roundtrip (legacy + SS2022).
        let legacy_remote = Remote::parse(serde_json::json!({
            "address": "192.0.2.1", "port": 8388, "method": METHOD, "password": "pw"
        }))?;
        let mut pkt = Vec::new();
        legacy_remote.seal_datagram_into(&target, b"udp-into", &mut pkt)?;
        let cap = pkt.capacity();
        assert_eq!(legacy_remote.open_datagram_in_place(&mut pkt)?, b"udp-into");
        legacy_remote.seal_datagram_into(&target, b"udp-2", &mut pkt)?;
        assert!(pkt.capacity() >= cap);
        assert_eq!(legacy_remote.open_datagram_in_place(&mut pkt)?, b"udp-2");
        Ok(())
    }

    #[tokio::test]
    async fn ss2022_downlink_emits_64k_chunks_and_roundtrips() -> Result<()> {
        let psk = vec![0x66u8; 32];
        let request_salt = vec![0x22u8; 32];
        let psk_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &psk);
        let client = Client::modern(Method::Aes256, "u64k@test".into(), psk_b64)?;

        // Write 2 full 65,535-byte chunks + 777 trailing bytes.
        let payload: Vec<u8> = (0..(2 * MAX_MODERN_CHUNK + 777))
            .map(|i| (i % 251) as u8)
            .collect();
        let expected = payload.clone();
        let (srv_io, mut cli_io) = tokio::io::duplex(512 * 1024);
        let req_salt_srv = request_salt.clone();
        let writer_task = tokio::spawn(async move {
            let mut w = SsChunkWriter::modern(srv_io, Method::Aes256, &client, req_salt_srv)?;
            w.write_all(&payload).await?;
            w.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        });

        // Verify the first response chunk length is a full 0xFFFF (65,535) bytes, not 0x3FFF.
        let mut hdr = vec![0u8; 32 + 1 + 8 + 32 + 2 + ss2022::TAG];
        cli_io.read_exact(&mut hdr).await?;
        let key = Method::Aes256.session(&psk, &hdr[..32]);
        let fixed = &mut hdr[32..];
        open(&key, 0, fixed)?;
        let first_len = usize::from(u16::from_be_bytes([fixed[41], fixed[42]]));
        assert_eq!(
            first_len, MAX_MODERN_CHUNK,
            "SS2022 downlink must emit 65,535-byte chunks"
        );
        let mut first = vec![0u8; first_len + ss2022::TAG];
        cli_io.read_exact(&mut first).await?;
        let n = open(&key, 1, &mut first)?;
        first.truncate(n);

        // Verify the second chunk is also 65,535 bytes on the wire.
        let mut len2_buf = [0u8; 2 + ss2022::TAG];
        cli_io.read_exact(&mut len2_buf).await?;
        open(&key, 2, &mut len2_buf)?;
        let len2 = usize::from(u16::from_be_bytes([len2_buf[0], len2_buf[1]]));
        assert_eq!(len2, MAX_MODERN_CHUNK);
        let mut chunk2 = vec![0u8; len2 + ss2022::TAG];
        cli_io.read_exact(&mut chunk2).await?;
        let n2 = open(&key, 3, &mut chunk2)?;
        chunk2.truncate(n2);

        // Read the remaining trailing chunk through SsChunkReader::modern_at.
        let mut reader = SsChunkReader::modern_at(cli_io, key, 4);
        let mut tail = Vec::new();
        reader.read_to_end(&mut tail).await?;
        writer_task.await??;

        let mut got = Vec::with_capacity(expected.len());
        got.extend_from_slice(&first);
        got.extend_from_slice(&chunk2);
        got.extend_from_slice(&tail);
        assert_eq!(got, expected);
        Ok(())
    }

    #[test]
    fn remote_flow_uses_per_flow_ss2022_udp_tx_and_rx_keys() -> Result<()> {
        for (method_name, key_len) in [
            ("2022-blake3-aes-128-gcm", 16),
            ("2022-blake3-aes-256-gcm", 32),
            ("2022-blake3-chacha20-poly1305", 32),
        ] {
            let method = Method::parse(method_name).unwrap();
            let psk = vec![0x33u8; key_len];
            let psk_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &psk);
            let base = Remote::parse(serde_json::json!({
                "address": "192.0.2.1",
                "port": 8388,
                "method": method_name,
                "password": psk_b64,
            }))?;
            let flow = base.flow();
            assert_ne!(base.session.id, flow.session.id);
            assert_eq!(flow.session.tx_key.is_some(), !method.is_chacha());

            let target = Target::socket("9.9.9.9:53".parse().unwrap());
            let mut wire = Vec::new();
            flow.seal_datagram_into(&target, b"flow-req", &mut wire)?;
            if method.is_chacha() {
                let (sid, num, got_target, got_payload) =
                    ss2022::open_chacha_client_packet(&psk, &mut wire)?;
                assert_eq!(sid, flow.session.id);
                assert_eq!(num, 0);
                assert_eq!(got_target, target);
                assert_eq!(got_payload, b"flow-req");
            } else {
                let (hdr, id) = ss2022::packet_identity(method, &psk, &wire, false)?;
                assert!(id.is_none());
                assert_eq!(
                    u64::from_be_bytes(hdr[..8].try_into().unwrap()),
                    flow.session.id
                );
                let (got_target, got_payload) =
                    ss2022::packet_payload(method, &psk, &hdr, &mut wire[16..])?;
                assert_eq!(got_target, target);
                assert_eq!(got_payload, b"flow-req");
            }

            let replies = ss2022::Replies::new(method, &psk, flow.session.id)?;
            let mut r1 = replies.seal(&target, b"flow-resp-1")?;
            let mut r2 = replies.seal(&target, b"flow-resp-2")?;
            assert_eq!(flow.open_datagram_in_place(&mut r1)?, b"flow-resp-1");
            assert_eq!(flow.open_datagram_in_place(&mut r2)?, b"flow-resp-2");
            assert_eq!(
                flow.session.rx_key.lock().unwrap().is_some(),
                !method.is_chacha()
            );
        }
        Ok(())
    }
}
