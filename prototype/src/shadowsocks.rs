use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use aws_lc_rs::{aead, digest, hkdf, rand};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, mpsc};
use tokio::time::{Instant, timeout};
use uuid::Uuid;

use crate::backend::{Backend, Flow};
use crate::egress::{put_socks_target, read_socks_target};
use crate::routing::Target;
use crate::sniff::{Detected, Sniffing};
use crate::ss2022::{self, Keys, Method};
use crate::state::{Traffic, User};
use crate::udp::{self, ContextInfo, Packet};
use crate::{CONNECT_TIMEOUT, MAX_INBOUND_CONNECTIONS, accept_tcp, canonical_address};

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
pub const ACCOUNT_TYPE: &str = "xray.proxy.shadowsocks.Account";
const METHOD: &str = "chacha20-ietf-poly1305";

type Salt = [u8; SALT_SIZE];

pub struct Inbound {
    pub tag: String,
    pub address: SocketAddr,
    pub users: Arc<Users>,
    sniffing: Sniffing,
    tcp: bool,
    udp: bool,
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
}

pub type Users = RwLock<HashMap<Uuid, Client>>;

#[derive(Clone)]
pub struct Client {
    id: Uuid,
    pub user: User,
    password: Arc<str>,
    master: [u8; 32],
    salt_scope: [u8; 16],
    /// A 2022 user's key and the hash identity headers refer to it by.
    psk: Option<(Arc<[u8]>, [u8; 16])>,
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
    Chacha20Poly1305 = 7,
}

impl Client {
    fn new(id: Uuid, email: String, password: String) -> Result<Self> {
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
            master,
            salt_scope: hash.as_ref()[..16].try_into()?,
            psk: None,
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
            master: [0; 32],
            salt_scope: hash,
            psk: Some((key.into(), hash)),
        })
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
        ensure!(
            account.cipher_type == 0 || account.cipher_type == Cipher::Chacha20Poly1305 as i32,
            "unsupported Shadowsocks cipher"
        );
        Self::new(Self::id_of(&email)?, email, account.password)
    }

    fn account(&self) -> Account {
        Account {
            password: self.password.to_string(),
            cipher_type: Cipher::Chacha20Poly1305 as i32,
            iv_check: true,
        }
    }

    pub fn id(&self) -> Uuid {
        self.id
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
    tag: String,
    port: u16,
    listen: Option<IpAddr>,
    settings: Settings,
    sniffing: Option<Sniffing>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    #[serde(default = "tcp_only")]
    network: String,
    clients: Option<Vec<ProfileClient>>,
    #[serde(default)]
    method: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    email: String,
    #[serde(default, rename = "level")]
    _level: u32,
}

fn tcp_only() -> String {
    "tcp".into()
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
}

impl Inbound {
    pub fn parse(value: serde_json::Value) -> Result<Self> {
        let profile: Profile =
            serde_json::from_value(value).context("unsupported Shadowsocks inbound")?;
        ensure!(
            profile.protocol == "shadowsocks" && profile.port != 0,
            "invalid Shadowsocks inbound"
        );
        let settings = profile.settings;
        let networks: HashSet<_> = settings.network.split(',').map(str::trim).collect();
        ensure!(
            !networks.is_empty() && networks.iter().all(|value| matches!(*value, "tcp" | "udp")),
            "unsupported Shadowsocks network"
        );
        let mut users = HashMap::<Uuid, Client>::new();
        let method = Method::parse(&settings.method);
        let modern = match method {
            Some(method) => Some(Modern {
                method,
                key: method.key(&settings.password)?.into(),
                // A list, even an empty one the API will fill, means many users:
                // the server's own key alone never admits anyone then.
                many: settings.clients.is_some(),
            }),
            None => None,
        };
        // As Xray: a client list, even an empty one, replaces the account here.
        let clients = match settings.clients {
            Some(clients) => {
                ensure!(
                    method.is_some() || settings.method.is_empty() || settings.method == METHOD,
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
            }],
        };
        for config in clients {
            ensure!(config.level == 0, "unsupported Shadowsocks client settings");
            let mut client = match method {
                Some(method) => {
                    ensure!(
                        config.method.is_empty() || Method::parse(&config.method) == Some(method),
                        "Shadowsocks 2022 users share the server's method"
                    );
                    Client::modern(method, config.email, config.password)?
                }
                None => {
                    ensure!(config.method == METHOD, "unsupported Shadowsocks client settings");
                    Client::from_account(
                        config.email,
                        Account {
                            password: config.password,
                            cipher_type: Cipher::Chacha20Poly1305 as i32,
                            iv_check: true,
                        },
                    )?
                }
            };
            if let Some(id) = config.id {
                client.id = Uuid::parse_str(&id).context("invalid Shadowsocks user ID")?;
            }
            ensure!(
                !users
                    .values()
                    .any(|old| old.user.email == client.user.email || old.same_key(&client)),
                "duplicate Shadowsocks credentials"
            );
            ensure!(
                users.insert(client.id(), client).is_none(),
                "duplicate Shadowsocks user ID"
            );
        }
        Ok(Self {
            tag: profile.tag,
            address: SocketAddr::new(
                profile.listen.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                profile.port,
            ),
            users: Arc::new(RwLock::new(users)),
            sniffing: profile.sniffing.unwrap_or_default(),
            tcp: networks.contains("tcp"),
            udp: networks.contains("udp"),
            salts: Arc::new(Mutex::new(Salts::default())),
            modern,
            auth_budget: Mutex::new(AuthBudget {
                updated: Instant::now(),
                remaining: AUTH_WORK_PER_TICK,
            }),
        })
    }

    pub fn start(
        self,
        services: &mut tokio::task::JoinSet<Result<()>>,
        backend: Arc<Backend>,
        traffic: Arc<Traffic>,
    ) -> Result<()> {
        let bind = |kind, protocol| -> Result<socket2::Socket> {
            let address = match self.address {
                SocketAddr::V4(ip) if ip.ip().is_unspecified() => {
                    (std::net::Ipv6Addr::UNSPECIFIED, ip.port()).into()
                }
                address => address,
            };
            let socket =
                socket2::Socket::new(socket2::Domain::for_address(address), kind, Some(protocol))?;
            if address.ip().is_unspecified() {
                socket.set_only_v6(false)?;
            }
            socket.set_nonblocking(true)?;
            if kind == socket2::Type::STREAM {
                socket.set_reuse_address(true)?;
            }
            socket.bind(&address.into())?;
            Ok(socket)
        };
        let tcp = if self.tcp {
            let socket = bind(socket2::Type::STREAM, socket2::Protocol::TCP)?;
            socket.listen(crate::LISTEN_BACKLOG)?;
            Some(TcpListener::from_std(socket.into())?)
        } else {
            None
        };
        let udp = if self.udp {
            Some(UdpSocket::from_std(
                bind(socket2::Type::DGRAM, socket2::Protocol::UDP)?.into(),
            )?)
        } else {
            None
        };
        let inbound = Arc::new(self);
        if let Some(listener) = tcp {
            services.spawn(serve_tcp(
                listener,
                inbound.clone(),
                backend.clone(),
                traffic.clone(),
            ));
        }
        if let Some(listener) = udp {
            let listener = Arc::new(listener);
            if inbound.modern.is_some() {
                services.spawn(serve_modern_udp(listener, inbound, backend, traffic));
            } else {
                services.spawn(serve_udp(listener, inbound, backend, traffic));
            }
        }
        Ok(())
    }
}

#[derive(Default)]
struct Salts {
    seen: HashSet<([u8; 16], Salt)>,
    expiry: VecDeque<(Instant, ([u8; 16], Salt))>,
}

impl Salts {
    fn accept(&mut self, key_scope: [u8; 16], salt: Salt) -> Result<()> {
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
        ensure!(self.seen.len() < MAX_SALTS, "Shadowsocks replay cache full");
        let entry = (key_scope, salt);
        ensure!(self.seen.insert(entry), "duplicate Shadowsocks salt");
        self.expiry.push_back((now + UDP_IDLE, entry));
        Ok(())
    }
}

struct KeyLength;
impl hkdf::KeyType for KeyLength {
    fn len(&self) -> usize {
        32
    }
}

fn session_key(client: &Client, salt: &Salt) -> aead::LessSafeKey {
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA1_FOR_LEGACY_USE_ONLY, salt).extract(&client.master);
    let mut key = [0; 32];
    prk.expand(&[b"ss-subkey"], KeyLength)
        .expect("valid Shadowsocks HKDF length")
        .fill(&mut key)
        .expect("fixed key length");
    aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &key).expect("fixed ChaCha20 key length"),
    )
}

struct AuthBudget {
    updated: Instant,
    remaining: usize,
}

impl AuthBudget {
    fn take(&mut self, work: usize) -> bool {
        if self.updated.elapsed() >= AUTH_TICK {
            self.updated = Instant::now();
            self.remaining = AUTH_WORK_PER_TICK;
        }
        let Some(remaining) = self.remaining.checked_sub(work) else {
            return false;
        };
        self.remaining = remaining;
        true
    }
}

fn authenticate(
    inbound: &Inbound,
    salt: Salt,
    ciphertext: &[u8],
) -> Result<(Client, aead::LessSafeKey, Vec<u8>)> {
    let users = inbound.users.read().unwrap();
    // Budget failed authentication too. Each candidate key processes the packet.
    let work = (1 + ciphertext.len() / 1024)
        .saturating_mul(users.len())
        .min(AUTH_WORK_PER_TICK);
    ensure!(
        inbound.auth_budget.lock().unwrap().take(work),
        "Shadowsocks authentication rate limit reached"
    );
    let mut plaintext = ciphertext.to_vec();
    for client in users.values().filter(|client| client.psk.is_none()) {
        let key = session_key(client, &salt);
        plaintext.copy_from_slice(ciphertext);
        if let Ok(opened) = key.open_in_place(nonce(0), aead::Aad::empty(), &mut plaintext) {
            let size = opened.len();
            plaintext.truncate(size);
            inbound
                .salts
                .lock()
                .unwrap()
                .accept(client.salt_scope, salt)?;
            return Ok((client.clone(), key, plaintext));
        }
    }
    anyhow::bail!("Shadowsocks authentication failed");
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

fn response_salt(client: &Client, salts: &Mutex<Salts>) -> Result<Salt> {
    let mut salt = [0; SALT_SIZE];
    rand::fill(&mut salt).map_err(|_| anyhow::anyhow!("Shadowsocks random salt failed"))?;
    salts.lock().unwrap().accept(client.salt_scope, salt)?;
    Ok(salt)
}

async fn serve_tcp(
    listener: TcpListener,
    inbound: Arc<Inbound>,
    backend: Arc<Backend>,
    traffic: Arc<Traffic>,
) -> Result<()> {
    println!(
        "Shadowsocks TCP listener ready on {}",
        listener.local_addr()?
    );
    let slots = Arc::new(Semaphore::new(MAX_INBOUND_CONNECTIONS));
    loop {
        let (socket, peer) = accept_tcp(&listener).await?;
        if let Ok(permit) = slots.clone().try_acquire_owned() {
            let (inbound, backend, traffic) = (inbound.clone(), backend.clone(), traffic.clone());
            tokio::spawn(async move {
                let _permit = permit;
                let _ =
                    tcp_session(socket, canonical_address(peer), &inbound, &backend, traffic).await;
            });
        }
    }
}

async fn tcp_session(
    mut socket: TcpStream,
    peer: SocketAddr,
    inbound: &Inbound,
    backend: &Backend,
    traffic: Arc<Traffic>,
) -> Result<()> {
    let listener = canonical_address(socket.local_addr()?);
    let opening = timeout(CONNECT_TIMEOUT, async {
        match &inbound.modern {
            Some(modern) => accept_modern(&mut socket, inbound, modern).await,
            None => {
                let mut header = [0; SALT_SIZE + 2 + TAG_SIZE];
                socket.read_exact(&mut header).await?;
                let (client, key, length) = authenticate(
                    inbound,
                    header[..SALT_SIZE].try_into()?,
                    &header[SALT_SIZE..],
                )?;
                Ok(Opening::Legacy { client, key, length })
            }
        }
    })
    .await??;
    let client = opening.client().clone();
    let (recv, mut send) = socket.split();
    // Length and body of a chunk usually arrive together.
    let mut recv = BufReader::with_capacity(BATCH, recv);
    let (mut proxy, clear) = tokio::io::duplex(BATCH / 2);
    let (clear_recv, mut clear_send) = tokio::io::split(clear);
    let transport = async {
        match opening {
            Opening::Legacy { client, key, length } => {
                tokio::try_join!(
                    decrypt_tcp(&mut recv, clear_send, key, length),
                    encrypt_tcp(clear_recv, &mut send, &client, &inbound.salts),
                )?;
            }
            Opening::Modern { client, key, salt, head } => {
                let method = inbound.modern.as_ref().context("not a 2022 inbound")?.method;
                let (psk, _) = client.psk.as_ref().context("not a 2022 account")?;
                tokio::try_join!(
                    async {
                        clear_send.write_all(&head).await?;
                        ss2022::decrypt_chunks(&mut recv, clear_send, key, 2).await
                    },
                    ss2022::respond(clear_recv, &mut send, method, psk, &salt),
                )?;
            }
        }
        Ok::<_, anyhow::Error>(())
    };
    let forward = async {
        let target = timeout(CONNECT_TIMEOUT, read_socks_target(&mut proxy)).await??;
        let flow = Flow {
            inbound: &inbound.tag,
            email: &client.user.email,
            id: client.id,
            route: 0,
            peer,
            listener,
        };
        let mut origin = if inbound.sniffing.enabled {
            crate::open_sniffed_tcp(
                &mut proxy,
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
        tokio::io::copy_bidirectional_with_sizes(&mut proxy, &mut origin, BATCH, BATCH).await?;
        Ok::<_, anyhow::Error>(())
    };
    tokio::select! {
        result = async { tokio::try_join!(transport, forward).map(|_| ()) } => result,
        _ = client.user.revoked() => Ok(()),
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
        /// The destination, as the relay reads it, and the first payload.
        head: Vec<u8>,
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
    inbound.salts.lock().unwrap().accept(client.salt_scope, seen)?;
    let mut head = Vec::new();
    put_socks_target(&mut head, &target)?;
    head.extend_from_slice(&payload);
    Ok(Opening::Modern {
        client,
        key,
        salt,
        head,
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
) -> Result<()> {
    let listener = canonical_address(socket.local_addr()?);
    println!("Shadowsocks UDP listener ready on {listener}");
    let mut data = vec![0; MAX_DATAGRAM];
    let mut sessions = HashMap::<(SocketAddr, Uuid), mpsc::Sender<Packet>>::new();
    let mut cleanup = Instant::now();
    loop {
        let (size, peer) = socket.recv_from(&mut data).await?;
        if size < SALT_SIZE + TAG_SIZE + 1 {
            continue;
        }
        let salt = data[..SALT_SIZE].try_into()?;
        let Ok((client, _, mut plaintext)) = authenticate(&inbound, salt, &data[SALT_SIZE..size])
        else {
            continue;
        };
        plaintext[0] &= 0x0f;
        let mut body = plaintext.as_slice();
        let Ok(target) = read_socks_target(&mut body).await else {
            continue;
        };
        if cleanup.elapsed() >= Duration::from_secs(1) {
            sessions.retain(|_, sender| !sender.is_closed());
            cleanup = Instant::now();
        }
        let key = (peer, client.id);
        if sessions.get(&key).is_some_and(mpsc::Sender::is_closed) {
            sessions.remove(&key);
        }
        if sessions.len() >= MAX_UDP_SESSIONS && !sessions.contains_key(&key) {
            continue;
        }
        let sender = sessions.entry(key).or_insert_with(|| {
            let (sender, input) = mpsc::channel(32);
            let (socket, inbound, backend, traffic) = (
                socket.clone(),
                inbound.clone(),
                backend.clone(),
                traffic.clone(),
            );
            tokio::spawn(async move {
                let answers = Answers::Legacy(peer);
                let _ = udp_session(
                    socket, answers, listener, &inbound, &backend, traffic, client, input,
                )
                .await;
            });
            sender
        });
        let _ = sender.try_send(Packet {
            target,
            data: body.to_vec(),
        });
    }
}

/// How a UDP session's replies are sealed and where they go.
enum Answers {
    Legacy(SocketAddr),
    /// The client may move; replies follow its latest packet.
    Modern(ss2022::Replies, Arc<Mutex<SocketAddr>>),
}

impl Answers {
    fn peer(&self) -> SocketAddr {
        match self {
            Self::Legacy(peer) => *peer,
            Self::Modern(_, peer) => *peer.lock().unwrap(),
        }
    }
}

/// One 2022 client session, known by the id in its packets.
struct Session {
    sender: mpsc::Sender<Packet>,
    peer: Arc<Mutex<SocketAddr>>,
    window: ss2022::Window,
    client: Client,
}

async fn serve_modern_udp(
    socket: Arc<UdpSocket>,
    inbound: Arc<Inbound>,
    backend: Arc<Backend>,
    traffic: Arc<Traffic>,
) -> Result<()> {
    let modern = inbound.modern.clone().context("not a 2022 inbound")?;
    let listener = canonical_address(socket.local_addr()?);
    println!("Shadowsocks UDP listener ready on {listener}");
    let mut data = vec![0; MAX_DATAGRAM];
    let mut sessions = HashMap::<u64, Session>::new();
    let mut cleanup = Instant::now();
    loop {
        let (size, peer) = socket.recv_from(&mut data).await?;
        let packet = &mut data[..size];
        let Ok((header, identity)) =
            ss2022::packet_identity(modern.method, &modern.key, packet, modern.many)
        else {
            continue;
        };
        let id = u64::from_be_bytes(header[..8].try_into()?);
        let number = u64::from_be_bytes(header[8..].try_into()?);
        if cleanup.elapsed() >= Duration::from_secs(1) {
            sessions.retain(|_, session| !session.sender.is_closed());
            cleanup = Instant::now();
        }
        if sessions.get(&id).is_some_and(|session| session.sender.is_closed()) {
            sessions.remove(&id);
        }
        let known = sessions.get(&id);
        if known.is_some_and(|session| !session.window.fresh(number)) {
            continue;
        }
        let client = match known {
            Some(session) => session.client.clone(),
            None => match inbound.named(identity) {
                Ok(client) => client,
                Err(_) => continue,
            },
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
        if !sessions.contains_key(&id) {
            if sessions.len() >= MAX_UDP_SESSIONS {
                continue;
            }
            let (sender, input) = mpsc::channel(32);
            let at = Arc::new(Mutex::new(peer));
            let answers = Answers::Modern(
                ss2022::Replies::new(modern.method, &psk, id)?,
                at.clone(),
            );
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
                )
                .await;
            });
            sessions.insert(
                id,
                Session {
                    sender,
                    peer: at,
                    window: Default::default(),
                    client,
                },
            );
        }
        let session = sessions.get_mut(&id).context("session just inserted")?;
        if session.window.take(number).is_ok() {
            *session.peer.lock().unwrap() = peer;
            let _ = session.sender.try_send(Packet {
                target,
                data: payload,
            });
        }
    }
}

async fn udp_session(
    socket: Arc<UdpSocket>,
    mut answers: Answers,
    listener: SocketAddr,
    inbound: &Inbound,
    backend: &Backend,
    traffic: Arc<Traffic>,
    client: Client,
    mut input: mpsc::Receiver<Packet>,
) -> Result<()> {
    let (packets, packet_rx) = mpsc::channel(32);
    let (reply_tx, mut replies) = mpsc::channel::<Packet>(32);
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
    let send = async {
        while let Ok(Some(packet)) = timeout(UDP_IDLE, input.recv()).await {
            if packets.send(packet).await.is_err() {
                break;
            }
        }
        Ok::<_, anyhow::Error>(())
    };
    let recv = async {
        while let Some(reply) = replies.recv().await {
            let peer = answers.peer();
            let wire = match &mut answers {
                Answers::Modern(sealer, _) => sealer.seal(&reply.target, &reply.data)?,
                Answers::Legacy(_) => {
                    let mut packet = Vec::new();
                    put_socks_target(&mut packet, &reply.target)?;
                    packet.extend_from_slice(&reply.data);
                    let salt = response_salt(&client, &inbound.salts)?;
                    seal(&session_key(&client, &salt), 0, &mut packet)?;
                    let mut wire = salt.to_vec();
                    wire.extend_from_slice(&packet);
                    wire
                }
            };
            if wire.len() <= MAX_DATAGRAM {
                socket.send_to(&wire, peer).await?;
            }
        }
        Ok::<_, anyhow::Error>(())
    };
    tokio::select! {
        result = send => result,
        result = recv => result,
        result = udp::relay_packets(packet_rx, reply_tx, &ctx) => result,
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
    _network: String,
    #[serde(default)]
    uot: bool,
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
        let modern = match Method::parse(&settings.method) {
            Some(method) => Some(Arc::new(Keys::parse(method, &settings.password)?)),
            None => {
                ensure!(
                    settings.method == METHOD,
                    "unsupported Shadowsocks cipher {}",
                    settings.method
                );
                None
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
            client: Client::new(Uuid::nil(), "outbound".into(), settings.password)?,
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
        let socket = crate::nodelay(TcpStream::connect(addresses.as_slice()).await?)?;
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
                eprintln!("Shadowsocks outbound closed: {error:#}");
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
        rand::fill(&mut salt).map_err(|_| anyhow::anyhow!("Shadowsocks random salt failed"))?;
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
        let socket = UdpSocket::bind(bind).await?;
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

    #[test]
    fn both_xray_forms_parse_and_other_ciphers_do_not() {
        let server = serde_json::json!({
            "address": "192.0.2.1", "port": 8388, "method": METHOD, "password": "p"});
        assert!(Remote::parse(serde_json::json!({"servers": [server.clone()]})).is_ok());
        assert!(Remote::parse(server.clone()).is_ok());
        let mut other = server;
        other["method"] = "aes-256-gcm".into();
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
}
