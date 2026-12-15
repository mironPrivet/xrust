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
use tokio::sync::Notify;
use uuid::Uuid;

pub const VISION: &str = "xtls-rprx-vision";
pub type Users = RwLock<UserMap<Uuid, User>>;

/// An account with an email, as the user maps index it.
pub trait Account {
    fn email(&self) -> &str;

    /// A digest of the account's secret when accounts must not share one
    /// (equal secrets give equal digests); indexed like the email.
    fn secret(&self) -> Option<u64> {
        None
    }
}

impl Account for User {
    fn email(&self) -> &str {
        &self.email
    }
}

impl Account for crate::shadowsocks::Client {
    fn email(&self) -> &str {
        &self.user.email
    }

    fn secret(&self) -> Option<u64> {
        let scope = self.key_scope();
        Some(u64::from_le_bytes(scope[..8].try_into().expect("8 bytes")))
    }
}

impl Account for crate::hysteria::Client {
    fn email(&self) -> &str {
        &self.user.email
    }
}

/// The keys of the accounts whose emails (or secrets) share one hash.
#[derive(Clone)]
enum Bucket<K> {
    One(K),
    Many(Vec<K>),
}

impl<K> Bucket<K> {
    fn keys(&self) -> &[K] {
        match self {
            Self::One(key) => std::slice::from_ref(key),
            Self::Many(keys) => keys,
        }
    }
}

type Index<K> = HashMap<u64, Bucket<K>>;

fn index_add<K: Clone + PartialEq>(index: &mut Index<K>, hash: u64, key: &K) {
    use std::collections::hash_map::Entry;
    match index.entry(hash) {
        Entry::Vacant(slot) => {
            slot.insert(Bucket::One(key.clone()));
        }
        Entry::Occupied(mut slot) => match slot.get_mut() {
            Bucket::One(old) if old == key => {}
            Bucket::One(old) => {
                let old = old.clone();
                *slot.get_mut() = Bucket::Many(vec![old, key.clone()]);
            }
            Bucket::Many(keys) => {
                if !keys.contains(key) {
                    keys.push(key.clone());
                }
            }
        },
    }
}

fn index_remove<K: PartialEq>(index: &mut Index<K>, hash: u64, key: &K) {
    use std::collections::hash_map::Entry;
    let Entry::Occupied(mut slot) = index.entry(hash) else {
        return;
    };
    match slot.get_mut() {
        Bucket::One(old) => {
            if old == key {
                slot.remove();
            }
        }
        Bucket::Many(keys) => {
            keys.retain(|old| old != key);
            match keys.len() {
                0 => {
                    slot.remove();
                }
                1 => {
                    let last = keys.pop().expect("one key");
                    *slot.get_mut() = Bucket::One(last);
                }
                _ => {}
            }
        }
    }
}

/// The accounts of one inbound and an index from email to account, so that the
/// panel's AddUser/RemoveUser cost the same with 10 and with 100 000 users.
///
/// Reads go straight to the map (`Deref`); every change goes through the methods
/// below, which keep the index. The index holds a 64-bit hash of the lowercased
/// email, not the email itself: candidates are checked against the account.
pub struct UserMap<K, V> {
    map: HashMap<K, V>,
    by_email: Index<K>,
    by_secret: Index<K>,
    hasher: std::hash::RandomState,
}

impl<K, V> Default for UserMap<K, V> {
    fn default() -> Self {
        Self {
            map: HashMap::new(),
            by_email: HashMap::new(),
            by_secret: HashMap::new(),
            hasher: std::hash::RandomState::new(),
        }
    }
}

impl<K, V> std::ops::Deref for UserMap<K, V> {
    type Target = HashMap<K, V>;

    fn deref(&self) -> &Self::Target {
        &self.map
    }
}

impl<K: Clone + Eq + std::hash::Hash, V: Account> From<HashMap<K, V>> for UserMap<K, V> {
    fn from(map: HashMap<K, V>) -> Self {
        let mut users = Self::default();
        users.by_email.reserve(map.len());
        for (key, value) in &map {
            users.index(key, value);
        }
        users.map = map;
        users
    }
}

impl<K: Clone + Eq + std::hash::Hash, V: Account> FromIterator<(K, V)> for UserMap<K, V> {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        Self::from(iter.into_iter().collect::<HashMap<_, _>>())
    }
}

impl<K: Clone + Eq + std::hash::Hash, V: Account> UserMap<K, V> {
    fn email_hash(&self, email: &str) -> u64 {
        use std::hash::{BuildHasher, Hasher};
        let mut hasher = self.hasher.build_hasher();
        for byte in email.bytes() {
            hasher.write_u8(byte.to_ascii_lowercase());
        }
        hasher.write_usize(email.len());
        hasher.finish()
    }

    fn index(&mut self, key: &K, value: &V) {
        if !value.email().is_empty() {
            let hash = self.email_hash(value.email());
            index_add(&mut self.by_email, hash, key);
        }
        if let Some(secret) = value.secret() {
            index_add(&mut self.by_secret, secret, key);
        }
    }

    fn unindex(&mut self, key: &K, email: &str, secret: Option<u64>) {
        if !email.is_empty() {
            let hash = self.email_hash(email);
            index_remove(&mut self.by_email, hash, key);
        }
        if let Some(secret) = secret {
            index_remove(&mut self.by_secret, secret, key);
        }
    }

    /// Adds or replaces the account at `key`, returning the replaced one.
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        let old = self.map.remove(&key);
        if let Some(old) = &old {
            self.unindex(&key, old.email(), old.secret());
        }
        self.index(&key, &value);
        self.map.insert(key, value);
        old
    }

    pub fn remove(&mut self, key: &K) -> Option<V> {
        let old = self.map.remove(key)?;
        self.unindex(key, old.email(), old.secret());
        Some(old)
    }

    pub fn retain(&mut self, mut keep: impl FnMut(&K, &mut V) -> bool) {
        let mut dropped = Vec::new();
        self.map.retain(|key, value| {
            let kept = keep(key, value);
            if !kept {
                dropped.push((key.clone(), value.email().to_owned(), value.secret()));
            }
            kept
        });
        for (key, email, secret) in dropped {
            self.unindex(&key, &email, secret);
        }
    }

    pub fn clear(&mut self) {
        self.map.clear();
        self.by_email.clear();
        self.by_secret.clear();
    }

    /// Changes the account at `key` in place, keeping the index.
    pub fn update<R>(&mut self, key: &K, change: impl FnOnce(&mut V) -> R) -> Option<R> {
        let mut value = self.map.remove(key)?;
        self.unindex(key, value.email(), value.secret());
        let result = change(&mut value);
        self.index(key, &value);
        self.map.insert(key.clone(), value);
        Some(result)
    }

    /// The keys of the accounts whose secret digest is `secret` (candidates:
    /// the caller compares the secrets themselves).
    pub fn keys_with_secret(&self, secret: u64) -> &[K] {
        self.by_secret.get(&secret).map_or(&[], Bucket::keys)
    }

    /// The keys of the accounts called `email`: compared exactly, or ignoring
    /// ASCII case as Xray's validators do. Without an email the map is scanned.
    pub fn keys_with_email<'a>(
        &'a self,
        email: &'a str,
        ignore_case: bool,
    ) -> impl Iterator<Item = &'a K> + 'a {
        let matches = move |value: &V| {
            if ignore_case {
                value.email().eq_ignore_ascii_case(email)
            } else {
                value.email() == email
            }
        };
        let indexed: &[K] = if email.is_empty() {
            &[]
        } else {
            self.by_email
                .get(&self.email_hash(email))
                .map_or(&[], Bucket::keys)
        };
        let scanned = email.is_empty().then(|| {
            self.map
                .iter()
                .filter(move |(_, v)| matches(v))
                .map(|(k, _)| k)
        });
        indexed
            .iter()
            .filter(move |key| self.map.get(*key).is_some_and(matches))
            .chain(scanned.into_iter().flatten())
    }

    /// Whether an account is called `email` (exact comparison).
    pub fn has_email(&self, email: &str) -> bool {
        self.keys_with_email(email, false).next().is_some()
    }
}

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
    /// Shared by every clone of the account (the map entry and its live sessions).
    signal: Arc<UserSignal>,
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
            signal: Arc::default(),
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
        self.signal.generation.store(REVOKED, Ordering::Release);
        self.signal.notify.notify_waiters();
    }

    /// Terminates all currently-active sessions for this user without permanently revoking the account.
    pub fn kick(&self) {
        let _ = self
            .signal
            .generation
            .try_update(Ordering::AcqRel, Ordering::Acquire, |epoch| {
                (epoch < REVOKED - 1).then(|| epoch + 1)
            });
        self.signal.notify.notify_waiters();
    }

    /// Resolves once the account is revoked or its sessions are kicked after the
    /// first poll (the generation is snapshotted then).
    pub async fn revoked(&self) {
        let signal = &*self.signal;
        let initial = signal.generation.load(Ordering::Acquire);
        loop {
            let notified = signal.notify.notified();
            tokio::pin!(notified);
            // Registered before the check, so a change in between still wakes us.
            notified.as_mut().enable();
            let now = signal.generation.load(Ordering::Acquire);
            if now == REVOKED || now != initial {
                return;
            }
            notified.await;
        }
    }
}

/// `u64::MAX`: the account is permanently revoked.
const REVOKED: u64 = u64::MAX;

/// Kick/revoke signal of one account: a generation counter and the sessions
/// waiting on it. 64 bytes in one allocation, where a `watch` channel took ~470.
#[derive(Default)]
struct UserSignal {
    generation: AtomicU64,
    notify: Notify,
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
    pub ss2022: Option<crate::shadowsocks::ModernInfo>,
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
    /// The method and user-management capabilities of each Shadowsocks 2022
    /// inbound.
    pub ss2022: RwLock<HashMap<String, crate::shadowsocks::ModernInfo>>,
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
    (fnv1a(email.as_bytes()) as usize) & (ONLINE_SHARDS - 1)
}

const COUNTER_SHARDS: usize = 16;

/// Xray's stats manager: named traffic counters, sharded by name so that new
/// sessions registering their counters and the panel reading them do not
/// serialise on one lock. Names are shared `Arc<str>`s; a lookup allocates nothing.
#[derive(Default)]
pub struct CounterRegistry {
    shards: [RwLock<HashMap<Arc<str>, Arc<Counter>>>; COUNTER_SHARDS],
}

impl CounterRegistry {
    fn shard(&self, name: &str) -> &RwLock<HashMap<Arc<str>, Arc<Counter>>> {
        &self.shards[fnv1a(name.as_bytes()) as usize & (COUNTER_SHARDS - 1)]
    }

    /// The counter called `name`, if registered.
    pub fn get(&self, name: &str) -> Option<Arc<Counter>> {
        self.shard(name)
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .cloned()
    }

    /// The counter called `name`, registered on first use. `shared` counters are
    /// striped across cache lines (inbound/outbound totals touched by every session).
    pub fn get_or_create(&self, name: &str, shared: bool) -> Arc<Counter> {
        let shard = self.shard(name);
        if let Some(counter) = shard.read().unwrap_or_else(|e| e.into_inner()).get(name) {
            return counter.clone();
        }
        shard
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .entry(Arc::from(name))
            .or_insert_with(|| Arc::new(Counter::new(shared)))
            .clone()
    }

    /// Calls `visit` for every counter, shard by shard under that shard's read
    /// lock: sessions keep registering counters in the other shards, and reading
    /// or resetting a value (an atomic swap) needs no write lock.
    pub fn for_each(&self, mut visit: impl FnMut(&str, &Counter)) {
        for shard in &self.shards {
            for (name, counter) in shard.read().unwrap_or_else(|e| e.into_inner()).iter() {
                visit(name, counter);
            }
        }
    }

    fn retain(&self, mut keep: impl FnMut(&str, &Arc<Counter>) -> bool) {
        for shard in &self.shards {
            shard
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .retain(|name, counter| keep(name, counter));
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| shard.read().unwrap_or_else(|e| e.into_inner()).len())
            .sum()
    }

    #[cfg(test)]
    pub fn names(&self) -> HashSet<String> {
        let mut names = HashSet::new();
        self.for_each(|name, _| {
            names.insert(name.to_owned());
        });
        names
    }
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

thread_local! {
    /// Scratch space for counter names, so registering a session allocates nothing.
    static COUNTER_NAME: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

/// Calls `with` on `{kind}>>>{tag}>>>traffic>>>{direction}`, Xray's counter
/// name, built in a reused buffer.
fn with_traffic_name<R>(kind: &str, tag: &str, direction: &str, with: impl FnOnce(&str) -> R) -> R {
    COUNTER_NAME.with(|name| {
        let mut name = name.borrow_mut();
        name.clear();
        for part in [kind, ">>>", tag, ">>>traffic>>>", direction] {
            name.push_str(part);
        }
        with(&name)
    })
}

/// The traffic counter of `kind`/`tag`, looked up (or registered) without
/// allocating once it exists.
fn traffic_counter(
    registry: &CounterRegistry,
    kind: &str,
    tag: &str,
    direction: &str,
) -> Arc<Counter> {
    with_traffic_name(kind, tag, direction, |name| {
        registry.get_or_create(name, kind != "user")
    })
}

impl CounterRegistry {
    /// Reads (and with `reset` zeroes) the traffic counter of `kind`/`tag`;
    /// `None` when it is not registered.
    pub fn read_traffic(&self, kind: &str, tag: &str, direction: &str, reset: bool) -> Option<i64> {
        with_traffic_name(kind, tag, direction, |name| {
            self.shard(name)
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .get(name)
                .map(|counter| read_counter(counter, reset))
        })
    }
}

#[derive(Default)]
pub struct Traffic {
    pub counters: CounterRegistry,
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
        let mut total = 0_i64;
        self.counters
            .for_each(|_, counter| total = total.wrapping_add(read_counter(counter, false)));
        total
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
        self.counters.retain(|name, counter| {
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
    /// The user's email, inbound tag and outbound tag in one allocation.
    names: Box<str>,
    email_end: usize,
    inbound_end: usize,
    has_outbound: bool,
    /// The shaper/limiter key when the user has no email: its UUID.
    id_key: Option<Box<str>>,
    /// Keeps the user online for as long as any clone of the meter lives.
    _online: Option<OnlineGuard>,
    up: OnceLock<Handles>,
    down: OnceLock<Handles>,
    bucket: OnceLock<Arc<crate::shaper::UserBucket>>,
    shard: usize,
    level: u32,
}

/// The counters one direction of a session adds to: inbound, outbound, user.
type Handles = [Option<Arc<Counter>>; 3];

impl MeterInner {
    fn email(&self) -> &str {
        &self.names[..self.email_end]
    }

    fn inbound(&self) -> &str {
        &self.names[self.email_end..self.inbound_end]
    }

    fn outbound(&self) -> Option<&str> {
        self.has_outbound.then(|| &self.names[self.inbound_end..])
    }

    fn shaper_key(&self) -> &str {
        match &self.id_key {
            Some(id) => id,
            None => self.email(),
        }
    }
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
        let id_key = (email.is_empty() && !id.is_nil()).then(|| id.to_string().into_boxed_str());
        let outbound_len = outbound.map_or(0, str::len);
        let mut names = String::with_capacity(email.len() + inbound.len() + outbound_len);
        names.push_str(email);
        names.push_str(inbound);
        names.push_str(outbound.unwrap_or_default());
        Self(Arc::new(MeterInner {
            stats,
            names: names.into_boxed_str(),
            email_end: email.len(),
            inbound_end: email.len() + inbound.len(),
            has_outbound: outbound.is_some(),
            id_key,
            _online: online,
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
        if inner.shaper_key().is_empty() {
            return None;
        }
        if let Some(bucket) = inner.bucket.get() {
            return Some(bucket);
        }
        if !inner.stats.shaper.is_enabled() {
            return None;
        }
        let bucket = inner.stats.shaper.bucket_for(inner.shaper_key())?;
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
            let registry = &inner.stats.counters;
            let mut handles: Handles = Default::default();
            if inbound_on {
                handles[0] = Some(traffic_counter(
                    registry,
                    "inbound",
                    display_tag(inner.inbound()),
                    direction,
                ));
            }
            if outbound_on && let Some(tag) = inner.outbound() {
                handles[1] = Some(traffic_counter(registry, "outbound", tag, direction));
            }
            if user_on && !inner.email().is_empty() {
                handles[2] = Some(traffic_counter(registry, "user", inner.email(), direction));
            }
            handles
        });
        for counter in handles.iter().flatten() {
            counter.add(inner.shard, size as i64);
        }
        inner
            .stats
            .metrics
            .add_bytes_sharded(inner.shard, size as u64, uplink);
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
            let up = stats
                .counters
                .get("user>>>user@test>>>traffic>>>uplink")
                .unwrap();
            assert_eq!(read_counter(&up, false), 512);
        }
        // The new session shares the same counter, so nothing is lost.
        let new_meter = session(&stats, "user@test", "198.51.100.2");
        new_meter.add(100, true);
        assert_eq!(
            read_counter(
                &stats
                    .counters
                    .get("user>>>user@test>>>traffic>>>uplink")
                    .unwrap(),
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
            let counters = stats.counters.names();
            assert!(counters.contains("user>>>live@test>>>traffic>>>uplink"));
            // Unread bytes survive the prune.
            assert!(counters.contains("user>>>gone@test>>>traffic>>>uplink"));
        }
        let name = "user>>>gone@test>>>traffic>>>uplink";
        let counter = stats.counters.get(name).unwrap();
        assert_eq!(read_counter(&counter, true), 5);
        drop(counter);
        stats.prune_user_counters();
        assert!(stats.counters.get(name).is_none());
        assert!(
            stats
                .counters
                .get("user>>>live@test>>>traffic>>>uplink")
                .is_some()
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
        let names = stats.counters.names();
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
        assert_eq!(stats.counters.len(), 3);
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

    fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
        let waker = std::task::Waker::noop();
        future.poll(&mut Context::from_waker(waker))
    }

    #[tokio::test]
    async fn kick_and_cancel_reach_every_clone_and_only_later_sessions_survive() {
        let user = User::new("k@test".into(), "").unwrap();
        let session = user.clone();
        let mut armed = Box::pin(session.revoked());
        assert!(poll_once(armed.as_mut()).is_pending());
        user.kick();
        tokio::time::timeout(Duration::from_secs(1), armed)
            .await
            .expect("a kick ends sessions armed before it");
        // A session that starts after the kick is not ended by it.
        let mut later = Box::pin(session.revoked());
        assert!(poll_once(later.as_mut()).is_pending());
        tokio::task::yield_now().await;
        assert!(poll_once(later.as_mut()).is_pending());
        user.cancel();
        tokio::time::timeout(Duration::from_secs(1), later)
            .await
            .expect("revocation ends live sessions");
        // Revoked for good: new sessions end at once, and a kick does not undo it.
        user.kick();
        let mut after = Box::pin(user.revoked());
        assert!(poll_once(after.as_mut()).is_ready());
    }

    #[tokio::test]
    async fn many_sessions_wait_on_one_signal() {
        let user = User::new("m@test".into(), "").unwrap();
        let tasks: Vec<_> = (0..64)
            .map(|_| {
                let user = user.clone();
                tokio::spawn(async move { user.revoked().await })
            })
            .collect();
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(10)).await;
        user.kick();
        for task in tasks {
            tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .unwrap()
                .unwrap();
        }
    }

    fn named(email: &str) -> User {
        User::new(email.into(), "").unwrap()
    }

    fn emails(map: &UserMap<u32, User>, email: &str, ignore_case: bool) -> Vec<u32> {
        let mut keys: Vec<u32> = map.keys_with_email(email, ignore_case).copied().collect();
        keys.sort();
        keys
    }

    #[test]
    fn user_map_index_follows_every_change() {
        let mut map: UserMap<u32, User> =
            UserMap::from_iter([(1, named("A@x")), (2, named("b@x")), (3, named(""))]);
        assert_eq!(emails(&map, "A@x", false), [1]);
        assert!(emails(&map, "a@x", false).is_empty());
        assert_eq!(emails(&map, "a@X", true), [1]);
        assert_eq!(emails(&map, "", false), [3]);
        assert!(map.has_email("b@x") && !map.has_email("c@x"));

        // Same email, different case: both found when case is ignored.
        map.insert(4, named("a@x"));
        assert_eq!(emails(&map, "A@X", true), [1, 4]);
        assert_eq!(emails(&map, "a@x", false), [4]);

        // Replacing the account at a key moves its index entry.
        assert!(map.insert(1, named("c@x")).is_some());
        assert_eq!(emails(&map, "a@x", true), [4]);
        assert_eq!(emails(&map, "c@x", false), [1]);

        map.update(&2, |user| user.email = "d@x".into());
        assert!(!map.has_email("b@x"));
        assert_eq!(emails(&map, "d@x", false), [2]);

        map.remove(&4);
        assert!(emails(&map, "a@x", true).is_empty());
        map.retain(|key, _| *key != 1);
        assert!(!map.has_email("c@x"));
        assert_eq!(emails(&map, "d@x", false), [2]);
        map.clear();
        assert!(!map.has_email("d@x") && map.is_empty());
    }

    #[test]
    fn user_map_matches_a_linear_scan() {
        let mut map: UserMap<u32, User> = UserMap::default();
        let mut seed = 7_u32;
        for step in 0..5_000 {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            let key = seed % 97;
            let email = format!("U{}@x", (seed >> 8) % 31);
            match step % 3 {
                0 | 1 => {
                    map.insert(key, named(&email));
                }
                _ => {
                    map.remove(&key);
                }
            }
            let probe = format!("u{}@X", (seed >> 16) % 31);
            let mut scan: Vec<u32> = map
                .iter()
                .filter(|(_, user)| user.email.eq_ignore_ascii_case(&probe))
                .map(|(key, _)| *key)
                .collect();
            scan.sort();
            assert_eq!(emails(&map, &probe, true), scan);
        }
    }

    #[test]
    fn counter_registry_reuses_counters_and_snapshots_by_pattern() {
        let stats = Arc::new(Traffic::default());
        let a = session(&stats, "a@test", "198.51.100.1");
        let b = session(&stats, "a@test", "198.51.100.2");
        a.add(10, true);
        b.add(5, true);
        b.add(7, false);
        let up = stats
            .counters
            .get("user>>>a@test>>>traffic>>>uplink")
            .unwrap();
        assert_eq!(read_counter(&up, false), 15);
        let mut total = 0;
        let mut seen = 0;
        stats.counters.for_each(|name, counter| {
            if name.contains("inbound>>>") {
                seen += 1;
                total += read_counter(counter, true);
            }
        });
        assert_eq!((seen, total), (2, 22));
        assert_eq!(
            stats
                .counters
                .read_traffic("user", "a@test", "downlink", true),
            Some(7)
        );
        assert_eq!(
            stats
                .counters
                .read_traffic("user", "a@test", "downlink", false),
            Some(0)
        );
        assert_eq!(
            stats
                .counters
                .read_traffic("user", "nobody", "uplink", false),
            None
        );
        assert_eq!(
            read_counter(
                &stats
                    .counters
                    .get("inbound>>>in>>>traffic>>>uplink")
                    .unwrap(),
                false
            ),
            0
        );
        // Bytes that arrive after a reset are counted from zero, on the same counter.
        a.add(3, true);
        assert_eq!(read_counter(&up, false), 18);
        assert_eq!(stats.counters.len(), 6);
    }

    #[test]
    fn dynamic_flag_is_opt_in() {
        let user = User::new("d@test".into(), "").unwrap();
        assert!(!user.is_dynamic());
        assert!(user.with_dynamic().is_dynamic());
    }
}
