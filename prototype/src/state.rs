use Ordering::Relaxed;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Result, ensure};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;
use uuid::Uuid;

pub const VISION: &str = "xtls-rprx-vision";
pub type Users = RwLock<HashMap<Uuid, User>>;

/// VLESS accounts are found without the 7th and 8th bytes, which a client may
/// set to pick a route (`vlessRoute`).
pub fn user_key(id: Uuid) -> Uuid {
    let mut bytes = id.into_bytes();
    bytes[6] = 0;
    bytes[7] = 0;
    Uuid::from_bytes(bytes)
}

/// Prefix of the internal key of an inbound without a tag. Xray keeps such
/// handlers in an untagged list while its maps are tag-keyed; this core keeps
/// one map, so untagged inbounds get a key that cannot be a user tag.
pub(crate) const INTERNAL_TAG_PREFIX: &str = "\0xrust-";

/// The tag Xray reports for an inbound. Internal untagged keys are empty.
pub(crate) fn display_tag(tag: &str) -> &str {
    if tag.starts_with(INTERNAL_TAG_PREFIX) {
        ""
    } else {
        tag
    }
}

/// A unique internal key for an inbound added through the API without a tag.
pub(crate) fn new_untagged_tag() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    format!(
        "{INTERNAL_TAG_PREFIX}dynamic-{}",
        NEXT.fetch_add(1, Relaxed)
    )
}

#[derive(Clone)]
pub struct User {
    /// The account UUID as configured; nil for protocols without one.
    pub id: Uuid,
    pub email: String,
    pub vision: bool,
    /// Policy level (`policy.levels[N]`), default 0.
    pub level: u32,
    /// Optional per-user speed limit override (overrides `policy.levels[level]`).
    pub speed_limit: Option<crate::shaper::SpeedLimit>,
    /// Generation counter: `u64::MAX` means permanently revoked, incrementing kicks active sessions.
    generation: watch::Sender<u64>,
    /// Added at runtime through the API (not from the config file); a reload
    /// must keep such accounts, as Xray does.
    dynamic: bool,
}

impl User {
    pub fn new(email: String, flow: &str) -> Result<Self> {
        ensure!(matches!(flow, "" | VISION), "unsupported client flow");
        ensure!(!email.contains(">>>"), "invalid client email");
        Ok(Self {
            id: Uuid::nil(),
            email,
            vision: flow == VISION,
            level: 0,
            speed_limit: None,
            generation: watch::channel(0).0,
            dynamic: false,
        })
    }

    /// Marks the account as added through the API at runtime.
    pub fn with_dynamic(mut self) -> Self {
        self.dynamic = true;
        self
    }

    /// True for accounts added through the API rather than the config file.
    #[cfg(test)]
    pub fn is_dynamic(&self) -> bool {
        self.dynamic
    }

    pub fn with_id(mut self, id: Uuid) -> Self {
        self.id = id;
        self
    }

    pub fn with_level(mut self, level: u32) -> Self {
        self.level = level;
        self
    }

    pub fn with_speed_limit(mut self, speed_limit: Option<crate::shaper::SpeedLimit>) -> Self {
        self.speed_limit = speed_limit;
        self
    }

    pub fn cancel(&self) {
        self.generation.send_replace(u64::MAX);
    }

    /// Terminates all currently-active sessions for this user without permanently revoking the account.
    pub fn kick(&self) {
        self.generation.send_modify(|epoch| {
            if *epoch < u64::MAX - 1 {
                *epoch += 1;
            }
        });
    }

    pub async fn revoked(&self) {
        let mut rx = self.generation.subscribe();
        let initial = *rx.borrow();
        let _ = rx.wait_for(|val| *val == u64::MAX || *val != initial).await;
    }
}

pub struct DynamicInbound {
    pub receiver_type: String,
    pub receiver_value: Vec<u8>,
    pub proxy_type: String,
    pub proxy_value: Vec<u8>,
    /// The full inbound JSON as applied, replayed by a config reload so an
    /// inbound added through the gRPC API keeps listening.
    pub config: serde_json::Value,
    pub users: Option<Arc<Users>>,
    pub ss_users: Option<Arc<crate::shadowsocks::Users>>,
    pub ss2022: Option<crate::ss2022::Method>,
}

/// What `HandlerService.ListInbounds` reports for one configured inbound.
///
/// The profile's own JSON is kept because the core parses each protocol into
/// its own runtime type; this is the exact handler the operator wrote, and it
/// is what a panel can send back through `AddInbound`.
#[derive(Clone, Default)]
pub struct InboundView {
    pub receiver_type: String,
    pub receiver_value: Vec<u8>,
    pub proxy_type: String,
    pub proxy_value: Vec<u8>,
}

pub struct State {
    pub inbounds: RwLock<HashMap<String, Arc<Users>>>,
    /// The method of each Shadowsocks 2022 inbound.
    pub ss2022: RwLock<HashMap<String, crate::ss2022::Method>>,
    pub shadowsocks: RwLock<HashMap<String, Arc<crate::shadowsocks::Users>>>,
    pub hysteria: RwLock<HashMap<String, Arc<crate::hysteria::Users>>>,
    /// Handlers that came from the profile, by internal tag. Dynamic inbounds
    /// live in `dynamic_inbounds`; this map is replaced by every reload.
    pub configured_inbounds: RwLock<HashMap<String, InboundView>>,
    pub dynamic_inbounds: RwLock<HashMap<String, DynamicInbound>>,
    pub removed_inbounds: RwLock<HashSet<String>>,
    pub mutations: tokio::sync::Mutex<()>,
    pub stats: Arc<Traffic>,
    pub started: Instant,
}

/// Default per-connection buffer size in bytes, matching Go Xray-core's
/// `features/policy/policy.go:readDefaultBufferSize()`.
pub const fn default_buffer_size() -> i32 {
    #[cfg(any(target_arch = "arm", target_arch = "mips"))]
    {
        0
    }
    #[cfg(any(target_arch = "aarch64", target_arch = "mips64"))]
    {
        4 * 1024
    }
    #[cfg(not(any(
        target_arch = "arm",
        target_arch = "mips",
        target_arch = "aarch64",
        target_arch = "mips64"
    )))]
    {
        512 * 1024
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LevelPolicy {
    pub handshake_secs: u64,
    pub conn_idle_secs: u64,
    pub uplink_only_secs: u64,
    pub downlink_only_secs: u64,
    /// Per-connection buffer size in bytes (`-1` means unlimited).
    pub buffer_size: i32,
    pub stats_user_uplink: bool,
    pub stats_user_downlink: bool,
    pub stats_user_online: bool,
    pub max_connections_per_user: usize,
    pub speed_limit: crate::shaper::SpeedLimit,
}

impl Default for LevelPolicy {
    fn default() -> Self {
        Self {
            handshake_secs: 60,
            conn_idle_secs: 300,
            uplink_only_secs: 1,
            downlink_only_secs: 1,
            buffer_size: default_buffer_size(),
            stats_user_uplink: false,
            stats_user_downlink: false,
            stats_user_online: false,
            max_connections_per_user: 0,
            speed_limit: crate::shaper::SpeedLimit::UNLIMITED,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SystemPolicy {
    pub stats_inbound_uplink: bool,
    pub stats_inbound_downlink: bool,
    pub stats_outbound_uplink: bool,
    pub stats_outbound_downlink: bool,
}

/// Atomically hot-reloadable runtime policy (timeouts, per-level overrides, limits).
pub struct RuntimePolicy {
    handshake_secs: AtomicU64,
    conn_idle_secs: AtomicU64,
    uplink_only_secs: AtomicU64,
    downlink_only_secs: AtomicU64,
    has_non_zero_levels: std::sync::atomic::AtomicBool,
    level0: RwLock<LevelPolicy>,
    levels: RwLock<HashMap<u32, LevelPolicy>>,
    system: RwLock<SystemPolicy>,
    /// Set once a configured policy is applied; until then every counter is kept.
    enforce_stats: std::sync::atomic::AtomicBool,
}

impl Default for RuntimePolicy {
    fn default() -> Self {
        let def = LevelPolicy::default();
        Self {
            handshake_secs: AtomicU64::new(def.handshake_secs),
            conn_idle_secs: AtomicU64::new(def.conn_idle_secs),
            uplink_only_secs: AtomicU64::new(def.uplink_only_secs),
            downlink_only_secs: AtomicU64::new(def.downlink_only_secs),
            has_non_zero_levels: std::sync::atomic::AtomicBool::new(false),
            level0: RwLock::new(def),
            levels: RwLock::new(HashMap::new()),
            system: RwLock::new(SystemPolicy::default()),
            enforce_stats: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

impl RuntimePolicy {
    #[allow(dead_code)]
    pub fn apply(&self, default_level: LevelPolicy, levels: HashMap<u32, LevelPolicy>) {
        self.apply_with_system(default_level, levels, SystemPolicy::default());
    }

    pub fn apply_with_system(
        &self,
        default_level: LevelPolicy,
        levels: HashMap<u32, LevelPolicy>,
        system: SystemPolicy,
    ) {
        self.handshake_secs
            .store(default_level.handshake_secs, Ordering::Release);
        self.conn_idle_secs
            .store(default_level.conn_idle_secs, Ordering::Release);
        self.uplink_only_secs
            .store(default_level.uplink_only_secs, Ordering::Release);
        self.downlink_only_secs
            .store(default_level.downlink_only_secs, Ordering::Release);
        let has_non_zero = levels.keys().any(|&k| k != 0);
        *self.level0.write().unwrap() = default_level;
        *self.levels.write().unwrap() = levels;
        *self.system.write().unwrap() = system;
        self.enforce_stats.store(true, Ordering::Release);
        self.has_non_zero_levels
            .store(has_non_zero, Ordering::Release);
    }

    pub fn handshake_timeout(&self) -> Duration {
        Duration::from_secs(self.handshake_secs.load(Ordering::Acquire))
    }

    pub fn conn_idle_timeout(&self) -> Duration {
        Duration::from_secs(self.conn_idle_secs.load(Ordering::Acquire))
    }

    pub fn uplink_only_timeout(&self) -> Duration {
        Duration::from_secs(self.uplink_only_secs.load(Ordering::Acquire))
    }

    pub fn downlink_only_timeout(&self) -> Duration {
        Duration::from_secs(self.downlink_only_secs.load(Ordering::Acquire))
    }

    /// Whether `statsUser*`/`statsInbound*`/`statsOutbound*` gate the counters.
    pub fn stats_flags_enforced(&self) -> bool {
        self.enforce_stats.load(Ordering::Acquire)
    }

    pub fn system(&self) -> SystemPolicy {
        *self.system.read().unwrap()
    }

    #[inline]
    pub fn level(&self, level: u32) -> LevelPolicy {
        if level == 0 {
            return *self.level0.read().unwrap();
        }
        if !self.has_non_zero_levels.load(Ordering::Acquire) {
            return LevelPolicy::default();
        }
        self.levels
            .read()
            .unwrap()
            .get(&level)
            .copied()
            .unwrap_or_default()
    }
}

const ONLINE_SHARDS: usize = 16;

fn online_shard(email: &str) -> usize {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in email.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    (hash as usize) & (ONLINE_SHARDS - 1)
}

#[derive(Default)]
pub struct Traffic {
    pub counters: Mutex<HashMap<String, Arc<Counter>>>,
    /// Addresses with at least one live session, per user email, sharded by email
    /// to avoid cross-user lock contention on connect/disconnect bursts.
    online: [Mutex<HashMap<String, HashMap<IpAddr, OnlineIp>>>; ONLINE_SHARDS],
    pub metrics: Arc<crate::metrics::MetricsRegistry>,
    pub user_limiter: Arc<UserConnLimiter>,
    pub policy: Arc<RuntimePolicy>,
    pub shaper: Arc<crate::shaper::UserShaper>,
    pub load_sampler: Arc<crate::hints::NodeLoadSampler>,
}

struct OnlineIp {
    sessions: usize,
    /// When the newest session from this address started, as Xray reports it.
    last_seen: i64,
}

/// One live session of a user from one address; dropping it ends the session.
///
/// This is Xray's reference-counted online map: an address is online exactly
/// while one of these exists for it, however the session ends.
pub struct OnlineGuard {
    stats: Arc<Traffic>,
    shard: usize,
    email: String,
    ip: IpAddr,
}

impl Drop for OnlineGuard {
    fn drop(&mut self) {
        let mut online = self.stats.online[self.shard]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(ips) = online.get_mut(&self.email) else {
            return;
        };
        if let Some(entry) = ips.get_mut(&self.ip) {
            entry.sessions -= 1;
            if entry.sessions == 0 {
                ips.remove(&self.ip);
            }
        }
        if ips.is_empty() {
            online.remove(&self.email);
        }
    }
}

/// Addresses as Xray prints them: IPv6 in brackets.
fn online_address(ip: &IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => format!("[{ip}]"),
    }
}

fn listed(ips: &HashMap<IpAddr, OnlineIp>) -> HashMap<String, i64> {
    ips.iter()
        .map(|(ip, entry)| (online_address(ip), entry.last_seen))
        .collect()
}

/// Per-user active connection limiter with RAII release guards.
#[derive(Default)]
pub struct UserConnLimiter {
    max_per_user: AtomicUsize,
    counts: Mutex<HashMap<String, Arc<AtomicUsize>>>,
}

/// RAII guard that decrements a user's active connection count on drop.
pub struct ConnGuard {
    counter: Option<Arc<AtomicUsize>>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        if let Some(counter) = &self.counter {
            counter.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

impl UserConnLimiter {
    #[cfg(test)]
    pub fn new(max_per_user: usize) -> Self {
        Self {
            max_per_user: AtomicUsize::new(max_per_user),
            counts: Mutex::new(HashMap::new()),
        }
    }

    pub fn set_max_per_user(&self, max_per_user: usize) {
        self.max_per_user.store(max_per_user, Ordering::Release);
    }

    pub fn max_per_user(&self) -> usize {
        self.max_per_user.load(Ordering::Acquire)
    }

    /// Acquires one connection slot for `user_key` (email or UUID).
    /// Returns `None` if `max_per_user > 0` and the user has already reached the cap.
    pub fn acquire(&self, user_key: &str) -> Option<ConnGuard> {
        let max = self.max_per_user.load(Ordering::Acquire);
        if max == 0 {
            return Some(ConnGuard { counter: None });
        }
        let counter = {
            let mut map = self.counts.lock().unwrap_or_else(|e| e.into_inner());
            map.entry(user_key.to_owned())
                .or_insert_with(|| Arc::new(AtomicUsize::new(0)))
                .clone()
        };
        let mut current = counter.load(Ordering::Acquire);
        loop {
            if current >= max {
                return None;
            }
            match counter.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(ConnGuard {
                        counter: Some(counter),
                    });
                }
                Err(actual) => current = actual,
            }
        }
    }

    #[cfg(test)]
    pub fn active_for(&self, user_key: &str) -> usize {
        self.counts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(user_key)
            .map_or(0, |c| c.load(Ordering::Acquire))
    }

    /// Removes a user's counter entry when the account is removed, unless live
    /// connections still hold it (the limit must not reset on remove+add).
    pub fn remove_user(&self, user_key: &str) {
        let mut map = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if map
            .get(user_key)
            .is_some_and(|c| Arc::strong_count(c) <= 1 && c.load(Ordering::Acquire) == 0)
        {
            map.remove(user_key);
        }
    }

    /// Drops idle entries that have no active connections or live guards.
    pub fn prune_idle(&self) {
        self.counts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|_, c| Arc::strong_count(c) > 1 || c.load(Ordering::Acquire) > 0);
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

impl Traffic {
    pub fn total_bytes(&self) -> i64 {
        let guard = self.counters.lock().unwrap_or_else(|e| e.into_inner());
        guard.values().map(|c| read_counter(c, false)).sum()
    }

    /// Starts the load sampler and forgets shaper buckets nobody uses.
    pub fn start_housekeeping(self: &Arc<Self>) {
        self.load_sampler.start(self.metrics.clone());
        let stats = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(60));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let Some(stats) = stats.upgrade() else {
                    break;
                };
                stats.shaper.prune_idle(Duration::from_secs(300));
                stats.user_limiter.prune_idle();
                stats.prune_user_counters();
            }
        });
    }

    /// Counts one session of `email` from `ip` until the guard is dropped.
    /// Anonymous and loopback sessions are not listed, as in Xray.
    pub fn track_online(self: &Arc<Self>, email: &str, ip: IpAddr) -> Option<OnlineGuard> {
        let ip = ip.to_canonical();
        let local =
            ip == IpAddr::from(Ipv4Addr::LOCALHOST) || ip == IpAddr::from(Ipv6Addr::LOCALHOST);
        if email.is_empty() || local {
            return None;
        }
        let time = now();
        let shard = online_shard(email);
        let mut online = self.online[shard].lock().unwrap_or_else(|e| e.into_inner());
        // Looked up first so that a user who is already online costs no allocation.
        if !online.contains_key(email) {
            online.insert(email.to_owned(), HashMap::new());
        }
        let entry = online.get_mut(email)?.entry(ip).or_insert(OnlineIp {
            sessions: 0,
            last_seen: time,
        });
        entry.sessions += 1;
        entry.last_seen = time;
        drop(online);
        Some(OnlineGuard {
            stats: self.clone(),
            shard,
            email: email.to_owned(),
            ip,
        })
    }

    /// Forgets a UUID-less removed account's shaper and limiter. Its traffic
    /// counters stay, as in Xray (nothing unregisters them): the panel removes a
    /// user before every re-add and still has to read and reset the bytes.
    /// Its sessions are cancelled separately and leave the online map as they end.
    pub fn remove_user(&self, email: &str) {
        if !email.is_empty() {
            self.shaper.remove_user(email);
            self.user_limiter.remove_user(email);
        }
    }

    /// Drops user counters that are zero and held by no live session; they are
    /// re-created on the next byte. Counters with unread traffic are kept.
    pub fn prune_user_counters(&self) {
        self.counters
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|name, counter| {
                !name.starts_with("user>>>")
                    || Arc::strong_count(counter) > 1
                    || read_counter(counter, false) != 0
            });
    }

    /// The addresses of one user, `None` when it has no live session.
    pub fn online_ips(&self, email: &str) -> Option<HashMap<String, i64>> {
        self.online[online_shard(email)]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(email)
            .map(listed)
    }

    pub fn online_users(&self) -> Vec<String> {
        let mut users = Vec::new();
        for shard in &self.online {
            let online = shard.lock().unwrap_or_else(|e| e.into_inner());
            users.extend(online.keys().cloned());
        }
        users
    }

    pub fn online(&self) -> HashMap<String, HashMap<String, i64>> {
        let mut all = HashMap::new();
        for shard in &self.online {
            let online = shard.lock().unwrap_or_else(|e| e.into_inner());
            for (email, ips) in online.iter() {
                all.insert(email.clone(), listed(ips));
            }
        }
        all
    }
}

#[derive(Clone)]
pub struct Meter(Arc<MeterInner>);

struct MeterInner {
    stats: Arc<Traffic>,
    email: String,
    shaper_key: String,
    /// Keeps the user online for as long as any clone of the meter lives.
    _online: Option<OnlineGuard>,
    inbound: String,
    outbound: Option<String>,
    up: OnceLock<Vec<Arc<Counter>>>,
    down: OnceLock<Vec<Arc<Counter>>>,
    bucket: OnceLock<Arc<crate::shaper::UserBucket>>,
    shard: usize,
    level: u32,
}

const SHARDS: usize = 8;
static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);

// Separate the hot shared counters from each other at cache-line granularity.
#[repr(align(64))]
#[derive(Default)]
struct CounterShard(AtomicI64);

pub struct Counter {
    value: AtomicI64,
    shards: Option<Box<[CounterShard; SHARDS]>>,
}

impl Counter {
    fn new(shared: bool) -> Self {
        Self {
            value: AtomicI64::new(0),
            shards: shared.then(|| Box::new(std::array::from_fn(|_| CounterShard::default()))),
        }
    }

    fn add(&self, shard: usize, size: i64) {
        let counter = self
            .shards
            .as_ref()
            .map_or(&self.value, |shards| &shards[shard].0);
        counter.fetch_add(size, Relaxed);
    }
}

pub fn read_counter(counter: &Counter, reset: bool) -> i64 {
    let read = |value: &AtomicI64| {
        if reset {
            value.swap(0, Relaxed)
        } else {
            value.load(Relaxed)
        }
    };
    counter.shards.as_ref().map_or_else(
        || read(&counter.value),
        |shards| {
            shards
                .iter()
                .fold(0_i64, |total, shard| total.saturating_add(read(&shard.0)))
        },
    )
}

impl Meter {
    pub fn new(
        stats: Arc<Traffic>,
        inbound: &str,
        outbound: Option<&str>,
        email: &str,
        ip: IpAddr,
    ) -> Self {
        Self::new_with_id(stats, inbound, outbound, email, Uuid::nil(), ip)
    }

    pub fn new_with_id(
        stats: Arc<Traffic>,
        inbound: &str,
        outbound: Option<&str>,
        email: &str,
        id: Uuid,
        ip: IpAddr,
    ) -> Self {
        let online = stats.track_online(email, ip);
        let shaper_key = if !email.is_empty() {
            email.to_owned()
        } else if !id.is_nil() {
            id.to_string()
        } else {
            String::new()
        };
        Self(Arc::new(MeterInner {
            stats,
            email: email.to_owned(),
            shaper_key,
            _online: online,
            inbound: inbound.to_owned(),
            outbound: outbound.map(str::to_owned),
            up: OnceLock::new(),
            down: OnceLock::new(),
            bucket: OnceLock::new(),
            shard: NEXT_SHARD.fetch_add(1, Relaxed) % SHARDS,
            level: 0,
        }))
    }

    /// Sets the policy level of the session's user, which picks the
    /// `statsUser*` flags. Call right after construction, before any clone.
    pub fn with_level(mut self, level: u32) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.0) {
            inner.level = level;
        }
        self
    }

    pub fn policy(&self) -> &Arc<RuntimePolicy> {
        &self.0.stats.policy
    }

    #[inline]
    fn bucket(&self) -> Option<&Arc<crate::shaper::UserBucket>> {
        let inner = &self.0;
        if inner.shaper_key.is_empty() {
            return None;
        }
        if let Some(bucket) = inner.bucket.get() {
            return Some(bucket);
        }
        if !inner.stats.shaper.is_enabled() {
            return None;
        }
        let bucket = inner.stats.shaper.bucket_for(&inner.shaper_key)?;
        let _ = inner.bucket.set(bucket);
        inner.bucket.get()
    }

    #[inline]
    pub fn shape_chunk_limit(&self, uplink: bool) -> Option<usize> {
        self.bucket().and_then(|b| b.max_chunk(uplink))
    }

    #[inline]
    pub fn reserve_shape(&self, size: usize, uplink: bool) -> Duration {
        self.bucket()
            .map_or(Duration::ZERO, |b| b.reserve(size, uplink))
    }

    /// Asynchronously paces `size` bytes for datagram/UDP paths.
    /// Zero-overhead no-op when shaping is disabled for this user.
    pub async fn shape(&self, size: usize, uplink: bool) {
        let wait = self.reserve_shape(size, uplink);
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }

    pub fn add(&self, size: usize, uplink: bool) {
        if size == 0 {
            return;
        }
        let inner = &self.0;
        let (handles, direction) = if uplink {
            (&inner.up, "uplink")
        } else {
            (&inner.down, "downlink")
        };
        let handles = handles.get_or_init(|| {
            let policy = &inner.stats.policy;
            let (user_on, inbound_on, outbound_on) = if policy.stats_flags_enforced() {
                let level = policy.level(inner.level);
                let system = policy.system();
                if uplink {
                    (
                        level.stats_user_uplink,
                        system.stats_inbound_uplink,
                        system.stats_outbound_uplink,
                    )
                } else {
                    (
                        level.stats_user_downlink,
                        system.stats_inbound_downlink,
                        system.stats_outbound_downlink,
                    )
                }
            } else {
                (true, true, true)
            };
            let mut registry = inner
                .stats
                .counters
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut handles = Vec::with_capacity(3);
            let mut register = |kind, tag| {
                let name = format!("{kind}>>>{tag}>>>traffic>>>{direction}");
                handles.push(
                    registry
                        .entry(name)
                        .or_insert_with(|| Arc::new(Counter::new(kind != "user")))
                        .clone(),
                );
            };
            if inbound_on {
                register("inbound", display_tag(inner.inbound.as_str()));
            }
            if outbound_on && let Some(tag) = inner.outbound.as_deref() {
                register("outbound", tag);
            }
            if user_on && !inner.email.is_empty() {
                register("user", inner.email.as_str());
            }
            handles
        });
        for counter in handles {
            counter.add(inner.shard, size as i64);
        }
        inner.stats.metrics.add_bytes(size as u64, uplink);
    }
}

pub struct Metered<T> {
    inner: T,
    meter: Meter,
    read_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    read_sleeping: bool,
    write_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    write_sleeping: bool,
}

impl<T> Metered<T> {
    pub fn new(inner: T, meter: Meter) -> Self {
        Self {
            inner,
            meter,
            read_sleep: None,
            read_sleeping: false,
            write_sleep: None,
            write_sleeping: false,
        }
    }

    pub fn inner(&self) -> &T {
        &self.inner
    }

    pub fn meter(&self) -> &Meter {
        &self.meter
    }

    pub fn into_parts(self) -> (T, Meter) {
        (self.inner, self.meter)
    }
}

impl Metered<Box<dyn crate::backend::Tunnel>> {
    pub fn into_split(
        self,
    ) -> (
        Metered<Box<dyn AsyncRead + Unpin + Send>>,
        Metered<Box<dyn AsyncWrite + Unpin + Send>>,
    ) {
        let (read, write) = crate::split_boxed_tunnel(self.inner);
        (
            Metered::new(read, self.meter.clone()),
            Metered::new(write, self.meter),
        )
    }
}

fn arm_sleep(slot: &mut Option<Pin<Box<tokio::time::Sleep>>>, wait: Duration) {
    let deadline = tokio::time::Instant::now() + wait;
    match slot {
        Some(sleep) => sleep.as_mut().reset(deadline),
        None => *slot = Some(Box::pin(tokio::time::sleep_until(deadline))),
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Metered<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.read_sleeping {
            if let Some(sleep) = this.read_sleep.as_mut()
                && sleep.as_mut().poll(cx).is_pending()
            {
                return Poll::Pending;
            }
            this.read_sleeping = false;
        }

        let (result, read_bytes) = if let Some(limit) = this.meter.shape_chunk_limit(false)
            && buffer.remaining() > limit
        {
            let slice = buffer.initialize_unfilled_to(limit);
            let mut sub = ReadBuf::new(slice);
            let result = Pin::new(&mut this.inner).poll_read(cx, &mut sub);
            let n = sub.filled().len();
            if matches!(result, Poll::Ready(Ok(()))) && n > 0 {
                buffer.advance(n);
            }
            (result, n)
        } else {
            let previous = buffer.filled().len();
            let result = Pin::new(&mut this.inner).poll_read(cx, buffer);
            let n = if matches!(result, Poll::Ready(Ok(()))) {
                buffer.filled().len().saturating_sub(previous)
            } else {
                0
            };
            (result, n)
        };

        if read_bytes > 0 {
            this.meter.add(read_bytes, false);
            let wait = this.meter.reserve_shape(read_bytes, false);
            if !wait.is_zero() {
                arm_sleep(&mut this.read_sleep, wait);
                this.read_sleeping = true;
            }
        }
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Metered<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if this.write_sleeping {
            if let Some(sleep) = this.write_sleep.as_mut()
                && sleep.as_mut().poll(cx).is_pending()
            {
                return Poll::Pending;
            }
            this.write_sleeping = false;
        }

        let to_write = match this.meter.shape_chunk_limit(true) {
            Some(limit) if bytes.len() > limit => &bytes[..limit],
            _ => bytes,
        };
        let result = Pin::new(&mut this.inner).poll_write(cx, to_write);
        if let Poll::Ready(Ok(size)) = result
            && size > 0
        {
            this.meter.add(size, true);
            let wait = this.meter.reserve_shape(size, true);
            if !wait.is_zero() {
                arm_sleep(&mut this.write_sleep, wait);
                this.write_sleeping = true;
            }
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn concurrent_shared_counter_resets_keep_every_byte() {
        let counter = Counter::new(true);
        let finished = AtomicUsize::new(0);
        let mut collected = 0;
        thread::scope(|scope| {
            for shard in 0..SHARDS {
                let counter = &counter;
                let finished = &finished;
                scope.spawn(move || {
                    for _ in 0..10_000 {
                        counter.add(shard, 17);
                    }
                    finished.fetch_add(1, Relaxed);
                });
            }
            while finished.load(Relaxed) != SHARDS {
                collected += read_counter(&counter, true);
                thread::yield_now();
            }
        });
        collected += read_counter(&counter, true);
        assert_eq!(collected, SHARDS as i64 * 10_000 * 17);
        assert_eq!(read_counter(&counter, false), 0);
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn session(stats: &Arc<Traffic>, email: &str, address: &str) -> Meter {
        Meter::new(stats.clone(), "in", Some("out"), email, ip(address))
    }

    #[test]
    fn an_address_is_online_exactly_while_a_session_holds_it() {
        let stats = Arc::new(Traffic::default());
        let first = session(&stats, "user@test", "198.51.100.1");
        let relay_half = first.clone();
        let second = session(&stats, "user@test", "::ffff:198.51.100.1");
        let moved = session(&stats, "user@test", "2001:db8::1");
        let mut ips: Vec<_> = stats.online_ips("user@test").unwrap().into_keys().collect();
        ips.sort();
        assert_eq!(ips, ["198.51.100.1", "[2001:db8::1]"]);

        drop(first);
        drop(second);
        assert_eq!(stats.online_ips("user@test").unwrap().len(), 2);
        drop(relay_half);
        assert_eq!(stats.online_ips("user@test").unwrap().len(), 1);
        drop(moved);
        assert!(stats.online_ips("user@test").is_none());
        assert!(stats.online_users().is_empty());
    }

    #[test]
    fn anonymous_and_loopback_sessions_are_not_listed() {
        let stats = Arc::new(Traffic::default());
        let _held = [
            session(&stats, "", "198.51.100.1"),
            session(&stats, "user@test", "127.0.0.1"),
            session(&stats, "user@test", "::1"),
            session(&stats, "user@test", "::ffff:127.0.0.1"),
        ];
        assert!(stats.online().is_empty());
    }

    #[test]
    fn concurrent_connects_and_disconnects_leave_nothing_behind() {
        let stats = Arc::new(Traffic::default());
        let held = session(&stats, "user3@test", "198.51.100.200");
        thread::scope(|scope| {
            for worker in 0..8 {
                let stats = &stats;
                scope.spawn(move || {
                    for turn in 0..2_000 {
                        let email = format!("user{}@test", turn % 5);
                        let _a = session(stats, &email, &format!("198.51.100.{}", turn % 7));
                        let _b = session(stats, &email, &format!("203.0.113.{worker}"));
                    }
                });
            }
        });
        assert_eq!(stats.online_users(), ["user3@test"]);
        assert_eq!(stats.online_ips("user3@test").unwrap().len(), 1);
        drop(held);
        assert!(stats.online().is_empty());
    }

    #[tokio::test]
    async fn aborted_session_leaves_the_online_map() {
        let stats = Arc::new(Traffic::default());
        let meter = session(&stats, "user@test", "198.51.100.1");
        let task = tokio::spawn(async move {
            let _meter = meter;
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;
        assert_eq!(stats.online_users(), ["user@test"]);
        task.abort();
        let _ = task.await;
        assert!(stats.online().is_empty());
    }

    #[test]
    fn a_removed_account_keeps_its_counters_and_live_sessions_stay_honest() {
        let stats = Arc::new(Traffic::default());
        let old = session(&stats, "user@test", "198.51.100.1");
        old.add(512, true);
        old.add(1024, false);
        stats.remove_user("user@test");
        {
            let counters = stats.counters.lock().unwrap();
            let up = &counters["user>>>user@test>>>traffic>>>uplink"];
            assert_eq!(read_counter(up, false), 512);
        }
        // The new session shares the same counter, so nothing is lost.
        let new_meter = session(&stats, "user@test", "198.51.100.2");
        new_meter.add(100, true);
        assert_eq!(
            read_counter(
                &stats.counters.lock().unwrap()["user>>>user@test>>>traffic>>>uplink"],
                false
            ),
            612
        );
        drop(new_meter);
        // Re-added at once, as the panel does on an account update.
        let new = session(&stats, "user@test", "198.51.100.1");
        drop(old);
        assert_eq!(stats.online_users(), ["user@test"]);
        drop(new);
        assert!(stats.online().is_empty());
    }

    #[test]
    fn xray_stats_counter_add_reset_value() {
        let counter = Counter::new(true);
        counter.add(0, 1);
        assert_eq!(read_counter(&counter, false), 1);
        assert_eq!(read_counter(&counter, true), 1);
        assert_eq!(read_counter(&counter, false), 0);
    }

    #[test]
    fn user_conn_limiter_enforces_cap_and_releases_on_drop() {
        let limiter = UserConnLimiter::new(2);
        let g1 = limiter.acquire("alice@test").expect("1st conn allowed");
        let g2 = limiter.acquire("alice@test").expect("2nd conn allowed");
        assert!(limiter.acquire("alice@test").is_none(), "3rd conn rejected");
        assert_eq!(limiter.active_for("alice@test"), 2);

        // Another user is unaffected.
        let _bob = limiter.acquire("bob@test").expect("bob allowed");
        assert_eq!(limiter.active_for("bob@test"), 1);

        // Dropping g1 frees a slot for alice.
        drop(g1);
        assert_eq!(limiter.active_for("alice@test"), 1);
        let g3 = limiter.acquire("alice@test").expect("slot freed");
        assert_eq!(limiter.active_for("alice@test"), 2);
        drop(g2);
        drop(g3);
        assert_eq!(limiter.active_for("alice@test"), 0);
    }

    #[tokio::test]
    async fn user_conn_guard_releases_when_task_is_aborted() {
        let limiter = Arc::new(UserConnLimiter::new(1));
        let guard = limiter.acquire("cancel@test").expect("1st conn allowed");
        assert!(limiter.acquire("cancel@test").is_none());

        let handle = tokio::spawn(async move {
            let _guard = guard;
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;
        handle.abort();
        let _ = handle.await;

        assert_eq!(limiter.active_for("cancel@test"), 0);
        assert!(limiter.acquire("cancel@test").is_some());
    }

    #[test]
    fn user_conn_limiter_prunes_idle_and_removes_user() {
        let stats = Traffic::default();
        stats.user_limiter.set_max_per_user(2);

        let g_active = stats.user_limiter.acquire("active@test").unwrap();
        let g_idle = stats.user_limiter.acquire("idle@test").unwrap();
        let g_removed = stats.user_limiter.acquire("removed@test").unwrap();
        drop(g_idle);
        drop(g_removed);

        stats.remove_user("removed@test");
        assert!(
            !stats
                .user_limiter
                .counts
                .lock()
                .unwrap()
                .contains_key("removed@test")
        );

        stats.user_limiter.prune_idle();
        let map = stats.user_limiter.counts.lock().unwrap();
        assert!(map.contains_key("active@test"));
        assert!(!map.contains_key("idle@test"));
        drop(map);
        drop(g_active);
        stats.user_limiter.prune_idle();
        assert!(stats.user_limiter.counts.lock().unwrap().is_empty());
    }

    #[test]
    fn prune_user_counters_keeps_unread_and_live_counters() {
        let stats = Arc::new(Traffic::default());
        let live = session(&stats, "live@test", "198.51.100.1");
        live.add(1, true);
        let gone = session(&stats, "gone@test", "198.51.100.2");
        gone.add(5, true);
        drop(gone);
        stats.prune_user_counters();
        {
            let counters = stats.counters.lock().unwrap();
            assert!(counters.contains_key("user>>>live@test>>>traffic>>>uplink"));
            // Unread bytes survive the prune.
            assert!(counters.contains_key("user>>>gone@test>>>traffic>>>uplink"));
        }
        let name = "user>>>gone@test>>>traffic>>>uplink";
        let counter = stats.counters.lock().unwrap()[name].clone();
        assert_eq!(read_counter(&counter, true), 5);
        drop(counter);
        stats.prune_user_counters();
        assert!(!stats.counters.lock().unwrap().contains_key(name));
        assert!(
            stats
                .counters
                .lock()
                .unwrap()
                .contains_key("user>>>live@test>>>traffic>>>uplink")
        );
    }

    #[test]
    fn stats_policy_flags_gate_counters_once_a_policy_is_applied() {
        let stats = Arc::new(Traffic::default());
        let mut level = LevelPolicy::default();
        level.stats_user_uplink = true;
        let system = SystemPolicy {
            stats_inbound_downlink: true,
            ..SystemPolicy::default()
        };
        stats
            .policy
            .apply_with_system(level, HashMap::new(), system);
        let meter = session(&stats, "u@test", "198.51.100.1");
        meter.add(10, true);
        meter.add(20, false);
        let names: HashSet<String> = stats.counters.lock().unwrap().keys().cloned().collect();
        assert_eq!(
            names,
            HashSet::from([
                "user>>>u@test>>>traffic>>>uplink".to_owned(),
                "inbound>>>in>>>traffic>>>downlink".to_owned(),
            ])
        );
    }

    #[test]
    fn stats_flags_do_not_gate_before_a_policy_is_applied() {
        let stats = Arc::new(Traffic::default());
        let meter = session(&stats, "u@test", "198.51.100.1");
        meter.add(10, true);
        assert_eq!(stats.counters.lock().unwrap().len(), 3);
    }

    #[test]
    fn user_limit_survives_remove_while_connections_are_live() {
        let stats = Traffic::default();
        stats.user_limiter.set_max_per_user(1);
        let guard = stats.user_limiter.acquire("a@test").unwrap();
        stats.remove_user("a@test");
        assert!(stats.user_limiter.acquire("a@test").is_none());
        drop(guard);
    }

    #[test]
    fn dynamic_flag_is_opt_in() {
        let user = User::new("d@test".into(), "").unwrap();
        assert!(!user.is_dynamic());
        assert!(user.with_dynamic().is_dynamic());
    }
}
