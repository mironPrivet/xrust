use Ordering::Relaxed;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicU64, AtomicUsize, Ordering};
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
    generation: u64,
}

impl<K, V> Default for UserMap<K, V> {
    fn default() -> Self {
        Self {
            map: HashMap::new(),
            by_email: HashMap::new(),
            by_secret: HashMap::new(),
            hasher: std::hash::RandomState::new(),
            generation: 0,
        }
    }
}

impl<K, V> UserMap<K, V> {
    #[allow(dead_code)]
    pub(crate) fn generation(&self) -> u64 {
        self.generation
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
        self.generation = self.generation.wrapping_add(1);
        old
    }

    pub fn remove(&mut self, key: &K) -> Option<V> {
        let old = self.map.remove(key)?;
        self.unindex(key, old.email(), old.secret());
        self.generation = self.generation.wrapping_add(1);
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
        self.generation = self.generation.wrapping_add(1);
    }

    pub fn clear(&mut self) {
        self.map.clear();
        self.by_email.clear();
        self.by_secret.clear();
        self.generation = self.generation.wrapping_add(1);
    }

    /// Changes the account at `key` in place, keeping the index.
    pub fn update<R>(&mut self, key: &K, change: impl FnOnce(&mut V) -> R) -> Option<R> {
        let mut value = self.map.remove(key)?;
        self.unindex(key, value.email(), value.secret());
        let result = change(&mut value);
        self.index(key, &value);
        self.map.insert(key.clone(), value);
        self.generation = self.generation.wrapping_add(1);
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
    /// Optional modern VLESS reverse proxy portal tag (`clients[].reverse.tag`).
    pub reverse_tag: Option<String>,
    /// Shared by every clone of the account (the map entry and its live sessions).
    signal: Arc<UserSignal>,
    /// Added at runtime through the API (not from the config file); a reload
    /// must keep such accounts, as Xray does.
    dynamic: bool,
    /// Originated from the static config file (or replaced one that was
    /// removed via API), so removing it must suppress resurrection on reload.
    from_config: bool,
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
            reverse_tag: None,
            signal: Arc::default(),
            dynamic: false,
            from_config: true,
        })
    }

    /// Marks the account as added through the API at runtime.
    pub fn with_dynamic(mut self) -> Self {
        self.dynamic = true;
        self.from_config = false;
        self
    }

    /// Overrides whether the account is tracked as originating from the config
    /// file (used when re-adding a previously removed config user via API).
    pub fn with_from_config(mut self, from_config: bool) -> Self {
        self.from_config = from_config;
        self
    }

    /// True for accounts added through the API rather than the config file.
    pub fn is_dynamic(&self) -> bool {
        self.dynamic
    }

    /// True when removing this user must record a tombstone in
    /// `State::removed_users` so config reloads do not resurrect it.
    pub fn is_from_config(&self) -> bool {
        self.from_config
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

    pub fn with_reverse_tag(mut self, reverse_tag: Option<String>) -> Self {
        self.reverse_tag = reverse_tag;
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
    /// Users removed via gRPC `RemoveUser` per inbound tag, so a subsequent
    /// config reload does not resurrect them unless re-added via `AddUser`.
    pub removed_users: RwLock<HashMap<String, HashSet<uuid::Uuid>>>,
    pub mutations: tokio::sync::Mutex<()>,
    pub stats: Arc<Traffic>,
    pub started: Instant,
}

impl State {
    /// Retains only removed-user tombstones that still exist in `config_keys`
    /// for `tag`, removing `tag` from the outer map once empty.
    #[allow(dead_code)]
    pub(crate) fn prune_removed_users(&self, tag: &str, config_keys: &HashSet<Uuid>) {
        let mut removed = self
            .removed_users
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(set) = removed.get_mut(tag) {
            set.retain(|key| config_keys.contains(key));
            if set.is_empty() {
                removed.remove(tag);
            }
        }
    }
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

const STAT_ENFORCE: u8 = 1 << 0;
const STAT_INBOUND_UPLINK: u8 = 1 << 1;
const STAT_INBOUND_DOWNLINK: u8 = 1 << 2;
const STAT_OUTBOUND_UPLINK: u8 = 1 << 3;
const STAT_OUTBOUND_DOWNLINK: u8 = 1 << 4;
const STAT_LEVEL0_UPLINK: u8 = 1 << 5;
const STAT_LEVEL0_DOWNLINK: u8 = 1 << 6;
const STAT_LEVEL0_ONLINE: u8 = 1 << 7;

#[inline]
fn pack_stats_bits(enforce: bool, level0: &LevelPolicy, system: SystemPolicy) -> u8 {
    let mut bits = 0u8;
    if enforce {
        bits |= STAT_ENFORCE;
    }
    if system.stats_inbound_uplink {
        bits |= STAT_INBOUND_UPLINK;
    }
    if system.stats_inbound_downlink {
        bits |= STAT_INBOUND_DOWNLINK;
    }
    if system.stats_outbound_uplink {
        bits |= STAT_OUTBOUND_UPLINK;
    }
    if system.stats_outbound_downlink {
        bits |= STAT_OUTBOUND_DOWNLINK;
    }
    if level0.stats_user_uplink {
        bits |= STAT_LEVEL0_UPLINK;
    }
    if level0.stats_user_downlink {
        bits |= STAT_LEVEL0_DOWNLINK;
    }
    if level0.stats_user_online {
        bits |= STAT_LEVEL0_ONLINE;
    }
    bits
}

/// Atomically hot-reloadable runtime policy (timeouts, per-level overrides, limits).
pub struct RuntimePolicy {
    handshake_secs: AtomicU64,
    conn_idle_secs: AtomicU64,
    uplink_only_secs: AtomicU64,
    downlink_only_secs: AtomicU64,
    has_non_zero_levels: AtomicBool,
    /// Packed `enforce_stats` + `SystemPolicy` + level-0 `statsUser*` flags for
    /// lock-free hot-path evaluation.
    stats_bits: AtomicU8,
    level0: RwLock<LevelPolicy>,
    levels: RwLock<HashMap<u32, LevelPolicy>>,
}

impl Default for RuntimePolicy {
    fn default() -> Self {
        let def = LevelPolicy::default();
        Self {
            handshake_secs: AtomicU64::new(def.handshake_secs),
            conn_idle_secs: AtomicU64::new(def.conn_idle_secs),
            uplink_only_secs: AtomicU64::new(def.uplink_only_secs),
            downlink_only_secs: AtomicU64::new(def.downlink_only_secs),
            has_non_zero_levels: AtomicBool::new(false),
            stats_bits: AtomicU8::new(pack_stats_bits(false, &def, SystemPolicy::default())),
            level0: RwLock::new(def),
            levels: RwLock::new(HashMap::new()),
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
        *self.level0.write().unwrap_or_else(|e| e.into_inner()) = default_level;
        *self.levels.write().unwrap_or_else(|e| e.into_inner()) = levels;
        self.has_non_zero_levels
            .store(has_non_zero, Ordering::Release);
        self.stats_bits.store(
            pack_stats_bits(true, &default_level, system),
            Ordering::Release,
        );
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
    #[inline]
    pub fn stats_flags_enforced(&self) -> bool {
        self.stats_bits.load(Ordering::Relaxed) & STAT_ENFORCE != 0
    }

    #[inline]
    pub fn system(&self) -> SystemPolicy {
        let bits = self.stats_bits.load(Ordering::Relaxed);
        SystemPolicy {
            stats_inbound_uplink: bits & STAT_INBOUND_UPLINK != 0,
            stats_inbound_downlink: bits & STAT_INBOUND_DOWNLINK != 0,
            stats_outbound_uplink: bits & STAT_OUTBOUND_UPLINK != 0,
            stats_outbound_downlink: bits & STAT_OUTBOUND_DOWNLINK != 0,
        }
    }

    /// Whether `statsUserOnline` permits online tracking for `level`.
    /// Lock-free for level 0 and whenever no non-zero level overrides exist.
    #[inline]
    pub fn user_online_enabled(&self, level: u32) -> bool {
        let bits = self.stats_bits.load(Ordering::Acquire);
        if bits & STAT_ENFORCE == 0 {
            return true;
        }
        if level == 0 {
            return bits & STAT_LEVEL0_ONLINE != 0;
        }
        if !self.has_non_zero_levels.load(Ordering::Acquire) {
            return false;
        }
        self.level(level).stats_user_online
    }

    /// Returns `(user_on, inbound_on, outbound_on)` for `level` and direction.
    /// Lock-free for level 0 and whenever no non-zero level overrides exist.
    #[inline]
    pub fn traffic_stats_enabled(&self, level: u32, uplink: bool) -> (bool, bool, bool) {
        let bits = self.stats_bits.load(Ordering::Acquire);
        if bits & STAT_ENFORCE == 0 {
            return (true, true, true);
        }
        let (inbound_on, outbound_on) = if uplink {
            (
                bits & STAT_INBOUND_UPLINK != 0,
                bits & STAT_OUTBOUND_UPLINK != 0,
            )
        } else {
            (
                bits & STAT_INBOUND_DOWNLINK != 0,
                bits & STAT_OUTBOUND_DOWNLINK != 0,
            )
        };
        let user_on = if level == 0 {
            if uplink {
                bits & STAT_LEVEL0_UPLINK != 0
            } else {
                bits & STAT_LEVEL0_DOWNLINK != 0
            }
        } else if !self.has_non_zero_levels.load(Ordering::Acquire) {
            false
        } else {
            let lp = self.level(level);
            if uplink {
                lp.stats_user_uplink
            } else {
                lp.stats_user_downlink
            }
        };
        (user_on, inbound_on, outbound_on)
    }

    #[inline]
    pub fn level(&self, level: u32) -> LevelPolicy {
        if level == 0 {
            return *self.level0.read().unwrap_or_else(|e| e.into_inner());
        }
        if !self.has_non_zero_levels.load(Ordering::Acquire) {
            return LevelPolicy::default();
        }
        self.levels
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&level)
            .copied()
            .unwrap_or_default()
    }
}

/// Pads `T` to 128-byte alignment to prevent false sharing across CPU cache
/// lines and adjacent-line prefetchers.
#[repr(align(128))]
#[derive(Default)]
struct CachePadded<T>(T);

impl<T> std::ops::Deref for CachePadded<T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> std::ops::DerefMut for CachePadded<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

const ONLINE_SHARDS: usize = 16;

const _: () = assert!(ONLINE_SHARDS.is_power_of_two());
const _: () = assert!(ONLINE_SHARDS <= u8::MAX as usize + 1);

fn online_shard(email: &str) -> usize {
    (fnv1a(email.as_bytes()) as usize) & (ONLINE_SHARDS - 1)
}

const COUNTER_SHARDS: usize = 16;

/// Xray's stats manager: named traffic counters, sharded by name so that new
/// sessions registering their counters and the panel reading them do not
/// serialise on one lock. Names are shared `Arc<str>`s; a lookup allocates nothing.
#[derive(Default)]
pub struct CounterRegistry {
    shards: [CachePadded<RwLock<HashMap<Arc<str>, Arc<Counter>>>>; COUNTER_SHARDS],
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
/// allocating once it exists. Multi-stream user counters dynamically promote to
/// sharded stripes once shared across concurrent sessions.
fn traffic_counter(
    registry: &CounterRegistry,
    kind: &str,
    tag: &str,
    direction: &str,
) -> Arc<Counter> {
    let counter = with_traffic_name(kind, tag, direction, |name| {
        registry.get_or_create(name, kind != "user")
    });
    if kind == "user" && Arc::strong_count(&counter) > 2 {
        counter.enable_sharding();
    }
    counter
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
    online: [CachePadded<Mutex<HashMap<Arc<str>, OnlineUser>>>; ONLINE_SHARDS],
    pub metrics: Arc<crate::metrics::MetricsRegistry>,
    pub user_limiter: Arc<UserConnLimiter>,
    pub policy: Arc<RuntimePolicy>,
    pub shaper: Arc<crate::shaper::UserShaper>,
    pub load_sampler: Arc<crate::hints::NodeLoadSampler>,
}

struct OnlineUser {
    key: Arc<str>,
    ips: OnlineIps,
}

enum OnlineIps {
    One(IpAddr, OnlineIp),
    Many(HashMap<IpAddr, OnlineIp>),
}

impl OnlineIps {
    fn add(&mut self, ip: IpAddr, time: i64) {
        match self {
            Self::One(existing_ip, entry) if *existing_ip == ip => {
                entry.sessions += 1;
                entry.last_seen = time;
            }
            Self::One(existing_ip, existing_entry) => {
                let mut map = HashMap::with_capacity(2);
                map.insert(*existing_ip, *existing_entry);
                map.insert(
                    ip,
                    OnlineIp {
                        sessions: 1,
                        last_seen: time,
                    },
                );
                *self = Self::Many(map);
            }
            Self::Many(map) => {
                let entry = map.entry(ip).or_insert(OnlineIp {
                    sessions: 0,
                    last_seen: time,
                });
                entry.sessions += 1;
                entry.last_seen = time;
            }
        }
    }

    /// Decrements the session count for `ip` and returns `true` when no active
    /// sessions remain for any IP (the caller should remove the `OnlineUser`).
    fn remove(&mut self, ip: &IpAddr) -> bool {
        match self {
            Self::One(existing_ip, entry) => {
                if existing_ip == ip {
                    entry.sessions -= 1;
                    entry.sessions == 0
                } else {
                    false
                }
            }
            Self::Many(map) => {
                if let Some(entry) = map.get_mut(ip) {
                    entry.sessions -= 1;
                    if entry.sessions == 0 {
                        map.remove(ip);
                        match map.len() {
                            0 => return true,
                            1 => {
                                let (last_ip, last_entry) = map.drain().next().expect("one ip");
                                *self = Self::One(last_ip, last_entry);
                                return false;
                            }
                            _ => return false,
                        }
                    }
                }
                map.is_empty()
            }
        }
    }

    #[inline]
    fn len(&self) -> usize {
        match self {
            Self::One(_, _) => 1,
            Self::Many(map) => map.len(),
        }
    }

    #[inline]
    fn for_each(&self, mut visit: impl FnMut(IpAddr, i64)) {
        match self {
            Self::One(ip, entry) => visit(*ip, entry.last_seen),
            Self::Many(map) => {
                for (&ip, entry) in map {
                    visit(ip, entry.last_seen);
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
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
    email: Arc<str>,
    ip: IpAddr,
}

impl Drop for OnlineGuard {
    fn drop(&mut self) {
        self.stats
            .untrack_online(self.shard, self.email.as_ref(), self.ip);
    }
}

/// Addresses as Xray prints them: IPv6 in brackets.
pub(crate) fn online_address(ip: &IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => format!("[{ip}]"),
    }
}

fn listed(ips: &OnlineIps) -> HashMap<String, i64> {
    let mut out = HashMap::with_capacity(ips.len());
    ips.for_each(|ip, last_seen| {
        out.insert(online_address(&ip), last_seen);
    });
    out
}

const LIMITER_SHARDS: usize = 16;

/// Per-user active connection limiter with RAII release guards.
#[derive(Default)]
pub struct UserConnLimiter {
    max_per_user: CachePadded<AtomicUsize>,
    counts: [CachePadded<RwLock<HashMap<Arc<str>, Arc<CachePadded<AtomicUsize>>>>>; LIMITER_SHARDS],
}

/// RAII guard that decrements a user's active connection count on drop.
pub struct ConnGuard {
    counter: Option<Arc<CachePadded<AtomicUsize>>>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        if let Some(counter) = &self.counter {
            counter.fetch_sub(1, Ordering::Release);
        }
    }
}

impl UserConnLimiter {
    #[inline]
    fn shard(&self, user_key: &str) -> &RwLock<HashMap<Arc<str>, Arc<CachePadded<AtomicUsize>>>> {
        &self.counts[(fnv1a(user_key.as_bytes()) as usize) & (LIMITER_SHARDS - 1)]
    }

    #[cfg(test)]
    pub fn new(max_per_user: usize) -> Self {
        Self {
            max_per_user: CachePadded(AtomicUsize::new(max_per_user)),
            counts: Default::default(),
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
        let shard = self.shard(user_key);
        let counter = if let Some(existing) = shard
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(user_key)
        {
            existing.clone()
        } else {
            shard
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .entry(Arc::from(user_key))
                .or_insert_with(|| Arc::new(CachePadded(AtomicUsize::new(0))))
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
        self.shard(user_key)
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(user_key)
            .map_or(0, |c| c.load(Ordering::Acquire))
    }

    #[cfg(test)]
    fn contains_key(&self, user_key: &str) -> bool {
        self.shard(user_key)
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(user_key)
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.counts
            .iter()
            .all(|s| s.read().unwrap_or_else(|e| e.into_inner()).is_empty())
    }

    /// Removes a user's counter entry when the account is removed, unless live
    /// connections still hold it (the limit must not reset on remove+add).
    pub fn remove_user(&self, user_key: &str) {
        let mut map = self
            .shard(user_key)
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if map
            .get(user_key)
            .is_some_and(|c| Arc::strong_count(c) <= 1 && c.load(Ordering::Acquire) == 0)
        {
            map.remove(user_key);
        }
    }

    /// Drops idle entries that have no active connections or live guards.
    pub fn prune_idle(&self) {
        for shard in &self.counts {
            shard
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .retain(|_, c| Arc::strong_count(c) > 1 || c.load(Ordering::Acquire) > 0);
        }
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

    /// Tracks one online session inline without cloning `Arc<Traffic>` or `Arc<str>`.
    /// The caller MUST invoke [`Self::untrack_online`] with the same `(shard, email, ip)`
    /// when the session ends.
    fn track_online_inline(&self, email: &str, ip: IpAddr, level: u32) -> Option<(u8, IpAddr)> {
        if !self.policy.user_online_enabled(level) {
            return None;
        }
        let ip = ip.to_canonical();
        let local =
            ip == IpAddr::from(Ipv4Addr::LOCALHOST) || ip == IpAddr::from(Ipv6Addr::LOCALHOST);
        if email.is_empty() || local {
            return None;
        }
        let time = now();
        let shard = online_shard(email);
        let mut online = self.online[shard].lock().unwrap_or_else(|e| e.into_inner());
        if let Some(user) = online.get_mut(email) {
            user.ips.add(ip, time);
        } else {
            let key: Arc<str> = Arc::from(email);
            online.insert(
                key.clone(),
                OnlineUser {
                    key,
                    ips: OnlineIps::One(
                        ip,
                        OnlineIp {
                            sessions: 1,
                            last_seen: time,
                        },
                    ),
                },
            );
        }
        drop(online);
        Some((shard as u8, ip))
    }

    fn untrack_online(&self, shard: usize, email: &str, ip: IpAddr) {
        let mut online = self.online[shard].lock().unwrap_or_else(|e| e.into_inner());
        let remove_user = online
            .get_mut(email)
            .is_some_and(|user| user.ips.remove(&ip));
        if remove_user {
            online.remove(email);
        }
    }

    /// Counts one session of `email` from `ip` until the guard is dropped.
    /// Anonymous and loopback sessions are not listed, as in Xray.
    /// Respects `policy.levels[0].statsUserOnline` when stats policy is enforced.
    pub fn track_online(self: &Arc<Self>, email: &str, ip: IpAddr) -> Option<OnlineGuard> {
        self.track_online_level(email, ip, 0)
    }

    /// Like [`Self::track_online`], evaluating `statsUserOnline` against `level`.
    pub fn track_online_level(
        self: &Arc<Self>,
        email: &str,
        ip: IpAddr,
        level: u32,
    ) -> Option<OnlineGuard> {
        if !self.policy.user_online_enabled(level) {
            return None;
        }
        let ip = ip.to_canonical();
        let local =
            ip == IpAddr::from(Ipv4Addr::LOCALHOST) || ip == IpAddr::from(Ipv6Addr::LOCALHOST);
        if email.is_empty() || local {
            return None;
        }
        let time = now();
        let shard = online_shard(email);
        let mut online = self.online[shard].lock().unwrap_or_else(|e| e.into_inner());
        let email_key = if let Some(user) = online.get_mut(email) {
            user.ips.add(ip, time);
            user.key.clone()
        } else {
            let key: Arc<str> = Arc::from(email);
            online.insert(
                key.clone(),
                OnlineUser {
                    key: key.clone(),
                    ips: OnlineIps::One(
                        ip,
                        OnlineIp {
                            sessions: 1,
                            last_seen: time,
                        },
                    ),
                },
            );
            key
        };
        drop(online);
        Some(OnlineGuard {
            stats: self.clone(),
            shard,
            email: email_key,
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
            .map(|user| listed(&user.ips))
    }

    /// Number of distinct active IP addresses for `email`, or `None` when offline.
    /// Performs zero heap allocations.
    pub fn online_ip_count(&self, email: &str) -> Option<usize> {
        self.online[online_shard(email)]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(email)
            .map(|user| user.ips.len())
    }

    /// Visits every active `(email, ip, last_seen)` entry across all online shards,
    /// holding only one shard lock at a time. Keep `f` fast to avoid delaying
    /// connect/disconnect bursts on that shard.
    pub fn for_each_online<F>(&self, mut f: F)
    where
        F: FnMut(&Arc<str>, IpAddr, i64),
    {
        for shard in &self.online {
            let online = shard.lock().unwrap_or_else(|e| e.into_inner());
            for (email, user) in online.iter() {
                user.ips.for_each(|ip, last_seen| f(email, ip, last_seen));
            }
        }
    }

    pub fn online_users(&self) -> Vec<String> {
        let mut users = Vec::new();
        for shard in &self.online {
            let online = shard.lock().unwrap_or_else(|e| e.into_inner());
            users.extend(online.keys().map(|k| k.as_ref().to_owned()));
        }
        users
    }

    pub fn online(&self) -> HashMap<String, HashMap<String, i64>> {
        let mut all = HashMap::new();
        for shard in &self.online {
            let online = shard.lock().unwrap_or_else(|e| e.into_inner());
            for (email, user) in online.iter() {
                all.insert(email.as_ref().to_owned(), listed(&user.ips));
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
    /// Precomputed `UserShaper` bucket shard index for `self.shaper_key()`.
    shaper_shard: u8,
    /// The shaper/limiter key when the user has no email: its UUID.
    id_key: Option<Box<str>>,
    /// Keeps the user online for as long as any clone of the meter lives,
    /// stored inline and untracked in `Drop` via `self.stats` without an extra
    /// `Arc<Traffic>` or `Arc<str>` refcount pair.
    online: Option<(u8, IpAddr)>,
    up: OnceLock<Handles>,
    down: OnceLock<Handles>,
    bucket: OnceLock<Arc<crate::shaper::UserBucket>>,
    shaper_miss_gen: AtomicU64,
    clash: Option<crate::api_clash::ClashConnectionHandle>,
    level: u32,
}

impl Drop for MeterInner {
    fn drop(&mut self) {
        if let Some((shard, ip)) = self.online {
            self.stats.untrack_online(shard as usize, self.email(), ip);
        }
    }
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

const SHARDS: usize = crate::metrics::BYTE_SHARDS;

// Separate the hot shared counters from each other at 128-byte granularity to
// prevent adjacent-line prefetcher false sharing across worker threads.
#[repr(align(128))]
#[derive(Default)]
struct CounterShard(AtomicI64);

/// Traffic byte counter padded to 128 bytes to prevent false sharing between
/// adjacent user counters. Shared inbound/outbound counters start sharded across
/// `SHARDS` cache-line-padded stripes; per-user counters start unsharded and
/// lazily promote to sharded stripes when shared across concurrent sessions.
#[repr(align(128))]
pub struct Counter {
    value: AtomicI64,
    shards: OnceLock<Box<[CounterShard; SHARDS]>>,
}

impl Counter {
    fn new(shared: bool) -> Self {
        let shards = OnceLock::new();
        if shared {
            let _ = shards.set(Box::new(std::array::from_fn(|_| CounterShard::default())));
        }
        Self {
            value: AtomicI64::new(0),
            shards,
        }
    }

    #[inline]
    fn enable_sharding(&self) {
        let _ = self
            .shards
            .get_or_init(|| Box::new(std::array::from_fn(|_| CounterShard::default())));
    }

    #[inline]
    fn add(&self, shard: usize, size: i64) {
        let counter = self
            .shards
            .get()
            .map_or(&self.value, |shards| &shards[shard & (SHARDS - 1)].0);
        counter.fetch_add(size, Relaxed);
    }
}

pub fn read_counter(counter: &Counter, reset: bool) -> i64 {
    let read = |value: &AtomicI64| {
        if reset {
            if value.load(Relaxed) != 0 {
                value.swap(0, Relaxed)
            } else {
                0
            }
        } else {
            value.load(Relaxed)
        }
    };
    let mut total = read(&counter.value);
    if let Some(shards) = counter.shards.get() {
        for shard in shards.iter() {
            total = total.saturating_add(read(&shard.0));
        }
    }
    total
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
        Self::new_with_id_level(stats, inbound, outbound, email, id, ip, 0)
    }

    pub fn new_with_id_level(
        stats: Arc<Traffic>,
        inbound: &str,
        outbound: Option<&str>,
        email: &str,
        id: Uuid,
        ip: IpAddr,
        level: u32,
    ) -> Self {
        let online = stats.track_online_inline(email, ip, level);
        let id_key = (email.is_empty() && !id.is_nil()).then(|| id.to_string().into_boxed_str());
        let shaper_shard =
            crate::shaper::UserShaper::shard_index(id_key.as_deref().unwrap_or(email)) as u8;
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
            shaper_shard,
            id_key,
            online,
            up: OnceLock::new(),
            down: OnceLock::new(),
            bucket: OnceLock::new(),
            shaper_miss_gen: AtomicU64::new(0),
            clash: None,
            level,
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

    /// Attaches a Clash API connection handle so traffic and `DELETE /connections`
    /// cancellation are tracked on this `Meter` without wrapping the underlying tunnel.
    /// Call right after construction, before any clone.
    pub fn with_clash_tracker(mut self, tracker: crate::api_clash::ClashConnectionHandle) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.0) {
            inner.clash = Some(tracker);
        }
        self
    }

    #[inline]
    pub fn is_clash_cancelled(&self) -> bool {
        self.0
            .clash
            .as_ref()
            .is_some_and(crate::api_clash::ClashConnectionHandle::is_cancelled)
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
        let shaper_gen = inner
            .stats
            .shaper
            .shard_generation_by_index(inner.shaper_shard as usize);
        if inner.shaper_miss_gen.load(Relaxed) == shaper_gen {
            return None;
        }
        match inner.stats.shaper.bucket_for(inner.shaper_key()) {
            Some(bucket) => {
                let _ = inner.bucket.set(bucket);
                inner.bucket.get()
            }
            None => {
                inner.shaper_miss_gen.store(shaper_gen, Relaxed);
                None
            }
        }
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
            let (user_on, inbound_on, outbound_on) = inner
                .stats
                .policy
                .traffic_stats_enabled(inner.level, uplink);
            let registry = &inner.stats.counters;
            let mut handles: Handles = Default::default();
            let inbound_tag = display_tag(inner.inbound());
            if inbound_on && !inbound_tag.is_empty() {
                handles[0] = Some(traffic_counter(registry, "inbound", inbound_tag, direction));
            }
            if outbound_on && let Some(tag) = inner.outbound() {
                handles[1] = Some(traffic_counter(registry, "outbound", tag, direction));
            }
            if user_on && !inner.email().is_empty() {
                handles[2] = Some(traffic_counter(registry, "user", inner.email(), direction));
            }
            handles
        });
        let shard = crate::metrics::current_shard();
        for counter in handles.iter().flatten() {
            counter.add(shard, size as i64);
        }
        inner
            .stats
            .metrics
            .add_bytes_sharded(shard, size as u64, uplink);
        if let Some(clash) = &inner.clash {
            let bytes = size as u64;
            if uplink {
                clash.record_traffic(bytes, 0);
            } else {
                clash.record_traffic(0, bytes);
            }
        }
    }
}

/// Local byte accumulation threshold before flushing `Metered<T>` traffic
/// updates to shared atomic counters. Pending bytes also flush immediately on
/// `Poll::Pending`, EOF, error, `poll_flush`, `poll_shutdown`, `into_parts`,
/// `into_split`, and `Drop`.
const METER_FLUSH_THRESHOLD: usize = 256 * 1024;

pub struct Metered<T> {
    inner: T,
    meter: Meter,
    read_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    read_sleeping: bool,
    write_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    write_sleeping: bool,
    pending_read: usize,
    pending_write: usize,
}

impl<T> Drop for Metered<T> {
    fn drop(&mut self) {
        self.flush_pending();
    }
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
            pending_read: 0,
            pending_write: 0,
        }
    }

    #[inline]
    fn flush_pending_read(&mut self) {
        if self.pending_read > 0 {
            let n = std::mem::take(&mut self.pending_read);
            self.meter.add(n, false);
        }
    }

    #[inline]
    fn flush_pending_write(&mut self) {
        if self.pending_write > 0 {
            let n = std::mem::take(&mut self.pending_write);
            self.meter.add(n, true);
        }
    }

    #[inline]
    fn flush_pending(&mut self) {
        self.flush_pending_read();
        self.flush_pending_write();
    }

    pub fn inner(&self) -> &T {
        &self.inner
    }

    pub fn meter(&self) -> &Meter {
        &self.meter
    }

    pub fn into_parts(mut self) -> (T, Meter) {
        self.flush_pending();
        // Drop armed timers before suppressing `Drop` via `ManuallyDrop`.
        self.read_sleep = None;
        self.write_sleep = None;
        let this = std::mem::ManuallyDrop::new(self);
        // SAFETY: `this` is wrapped in `ManuallyDrop`, so `Drop::drop` will not run
        // and no field will be double-dropped. `read_sleep` and `write_sleep` are
        // already `None` and `pending_read`/`pending_write` have been flushed.
        let inner = unsafe { std::ptr::read(&this.inner) };
        let meter = unsafe { std::ptr::read(&this.meter) };
        (inner, meter)
    }
}

impl Metered<Box<dyn crate::backend::Tunnel>> {
    pub fn into_split(
        self,
    ) -> (
        Metered<Box<dyn AsyncRead + Unpin + Send>>,
        Metered<Box<dyn AsyncWrite + Unpin + Send>>,
    ) {
        let (inner, meter) = self.into_parts();
        let (read, write) = crate::split_boxed_tunnel(inner);
        (
            Metered::new(read, meter.clone()),
            Metered::new(write, meter),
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
        if this.meter.is_clash_cancelled() {
            this.flush_pending_read();
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "connection closed by Clash API",
            )));
        }
        if this.read_sleeping {
            if let Some(sleep) = this.read_sleep.as_mut()
                && sleep.as_mut().poll(cx).is_pending()
            {
                this.flush_pending_read();
                return Poll::Pending;
            }
            this.read_sleeping = false;
        }

        let bucket = this.meter.bucket();
        let (result, read_bytes) = if let Some(limit) = bucket.and_then(|b| b.max_chunk(false))
            && buffer.remaining() > limit
        {
            let mut sub = buffer.take(limit);
            let result = Pin::new(&mut this.inner).poll_read(cx, &mut sub);
            let filled = if matches!(result, Poll::Ready(Ok(()))) {
                sub.filled().len()
            } else {
                0
            };
            let initialized = sub.initialized().len();
            if initialized > 0 {
                // SAFETY: `sub` was created from `buffer.take(limit)` over `buffer`'s unfilled
                // portion; `sub.initialized().len()` bytes of that prefix are now initialized.
                unsafe {
                    buffer.assume_init(initialized);
                }
            }
            if filled > 0 {
                buffer.advance(filled);
            }
            (result, filled)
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

        match &result {
            Poll::Ready(Ok(())) => {
                if read_bytes > 0 {
                    this.pending_read = this.pending_read.saturating_add(read_bytes);
                    if let Some(bucket) = bucket {
                        let wait = bucket.reserve(read_bytes, false);
                        if !wait.is_zero() {
                            arm_sleep(&mut this.read_sleep, wait);
                            this.read_sleeping = true;
                        }
                    }
                    if this.pending_read >= METER_FLUSH_THRESHOLD {
                        this.flush_pending_read();
                    }
                } else {
                    // EOF (or 0-byte read): flush any accumulated bytes immediately.
                    this.flush_pending_read();
                }
            }
            Poll::Pending | Poll::Ready(Err(_)) => {
                this.flush_pending_read();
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
        if this.meter.is_clash_cancelled() {
            this.flush_pending_write();
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "connection closed by Clash API",
            )));
        }
        if this.write_sleeping {
            if let Some(sleep) = this.write_sleep.as_mut()
                && sleep.as_mut().poll(cx).is_pending()
            {
                this.flush_pending_write();
                return Poll::Pending;
            }
            this.write_sleeping = false;
        }

        let bucket = this.meter.bucket();
        let to_write = match bucket.and_then(|b| b.max_chunk(true)) {
            Some(limit) if bytes.len() > limit => &bytes[..limit],
            _ => bytes,
        };
        let result = Pin::new(&mut this.inner).poll_write(cx, to_write);
        match result {
            Poll::Ready(Ok(size)) if size > 0 => {
                this.pending_write = this.pending_write.saturating_add(size);
                if let Some(bucket) = bucket {
                    let wait = bucket.reserve(size, true);
                    if !wait.is_zero() {
                        arm_sleep(&mut this.write_sleep, wait);
                        this.write_sleeping = true;
                    }
                }
                if this.pending_write >= METER_FLUSH_THRESHOLD {
                    this.flush_pending_write();
                }
            }
            Poll::Ready(Ok(_)) | Poll::Ready(Err(_)) | Poll::Pending => {
                this.flush_pending_write();
            }
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        this.flush_pending();
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        this.flush_pending();
        Pin::new(&mut this.inner).poll_shutdown(cx)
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
        assert!(!stats.user_limiter.contains_key("removed@test"));

        stats.user_limiter.prune_idle();
        assert!(stats.user_limiter.contains_key("active@test"));
        assert!(!stats.user_limiter.contains_key("idle@test"));
        drop(g_active);
        stats.user_limiter.prune_idle();
        assert!(stats.user_limiter.is_empty());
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

    #[test]
    fn stats_user_online_policy_is_enforced() {
        let stats = Arc::new(Traffic::default());
        let mut level0 = LevelPolicy::default();
        level0.stats_user_online = false;
        let mut level1 = LevelPolicy::default();
        level1.stats_user_online = true;
        let mut levels = HashMap::new();
        levels.insert(1, level1);
        stats.policy.apply(level0, levels);

        let _m0 = Meter::new_with_id_level(
            stats.clone(),
            "in",
            Some("out"),
            "off@test",
            Uuid::nil(),
            ip("198.51.100.1"),
            0,
        );
        assert!(stats.online_ips("off@test").is_none());

        let _m1 = Meter::new_with_id_level(
            stats.clone(),
            "in",
            Some("out"),
            "on@test",
            Uuid::nil(),
            ip("198.51.100.2"),
            1,
        );
        assert!(stats.online_ips("on@test").is_some());
    }

    #[test]
    fn untagged_inbound_does_not_register_empty_inbound_counter() {
        let stats = Arc::new(Traffic::default());
        let meter = Meter::new(
            stats.clone(),
            "",
            Some("direct"),
            "u@test",
            ip("198.51.100.3"),
        );
        meter.add(42, true);
        meter.add(84, false);

        assert!(
            stats
                .counters
                .get("inbound>>>>>>traffic>>>uplink")
                .is_none()
        );
        assert!(
            stats
                .counters
                .get("inbound>>>>>>traffic>>>downlink")
                .is_none()
        );
        assert_eq!(
            stats
                .counters
                .read_traffic("user", "u@test", "uplink", false),
            Some(42)
        );
    }

    #[test]
    fn runtime_policy_packed_stats_bits_match_system_and_levels() {
        let policy = RuntimePolicy::default();
        assert!(!policy.stats_flags_enforced());
        assert!(policy.user_online_enabled(0));
        assert!(policy.user_online_enabled(5));
        assert_eq!(policy.traffic_stats_enabled(0, true), (true, true, true));
        assert_eq!(policy.traffic_stats_enabled(3, false), (true, true, true));

        let mut level0 = LevelPolicy::default();
        level0.stats_user_uplink = true;
        level0.stats_user_downlink = false;
        level0.stats_user_online = true;

        let mut level2 = LevelPolicy::default();
        level2.stats_user_uplink = false;
        level2.stats_user_downlink = true;
        level2.stats_user_online = false;

        let mut levels = HashMap::new();
        levels.insert(2, level2);
        let system = SystemPolicy {
            stats_inbound_uplink: true,
            stats_inbound_downlink: false,
            stats_outbound_uplink: false,
            stats_outbound_downlink: true,
        };
        policy.apply_with_system(level0, levels, system);

        assert!(policy.stats_flags_enforced());
        assert_eq!(policy.system(), system);
        assert!(policy.user_online_enabled(0));
        assert!(!policy.user_online_enabled(2));
        assert!(!policy.user_online_enabled(9));
        assert_eq!(policy.traffic_stats_enabled(0, true), (true, true, false));
        assert_eq!(policy.traffic_stats_enabled(0, false), (false, false, true));
        assert_eq!(policy.traffic_stats_enabled(2, true), (false, true, false));
        assert_eq!(policy.traffic_stats_enabled(2, false), (true, false, true));
        assert_eq!(policy.traffic_stats_enabled(9, false), (false, false, true));
    }

    #[tokio::test]
    async fn metered_shaped_read_handles_uninit_read_buf() {
        use std::mem::MaybeUninit;
        use tokio::io::AsyncWriteExt;

        let stats = Arc::new(Traffic::default());
        let lp = LevelPolicy {
            speed_limit: crate::shaper::SpeedLimit {
                uplink_bps: 100_000,
                downlink_bps: 100_000,
                burst_bytes: 2048,
            },
            ..Default::default()
        };
        stats.shaper.apply_policy(&lp, &HashMap::new());

        let (mut writer, reader) = tokio::io::duplex(8192);
        let payload = vec![0x5Au8; 4096];
        writer.write_all(&payload).await.unwrap();
        drop(writer);

        let meter = session(&stats, "shaped-uninit@test", "198.51.100.4");
        let mut metered = Metered::new(reader, meter);

        let mut raw = [MaybeUninit::<u8>::uninit(); 4096];
        let mut buf = ReadBuf::uninit(&mut raw);
        let n = std::future::poll_fn(|cx| {
            let prev = buf.filled().len();
            match Pin::new(&mut metered).poll_read(cx, &mut buf) {
                Poll::Ready(Ok(())) => {
                    Poll::Ready(Ok::<usize, std::io::Error>(buf.filled().len() - prev))
                }
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            }
        })
        .await
        .unwrap();
        assert!(
            n > 0 && n <= 2048,
            "shaped read must respect chunk limit: {n}"
        );
        assert!(buf.filled().iter().all(|&b| b == 0x5A));
    }

    #[test]
    fn user_map_generation_increments_on_mutations() {
        let mut map: UserMap<u32, User> = UserMap::default();
        assert_eq!(map.generation(), 0);

        map.insert(1, named("a@test"));
        assert_eq!(map.generation(), 1);
        map.insert(2, named("b@test"));
        assert_eq!(map.generation(), 2);

        // Missing key remove/update is a no-op and does not advance generation.
        assert!(map.remove(&99).is_none());
        assert_eq!(map.generation(), 2);
        assert!(map.update(&99, |_| ()).is_none());
        assert_eq!(map.generation(), 2);

        map.update(&1, |u| u.email = "a2@test".into());
        assert_eq!(map.generation(), 3);

        map.retain(|k, _| *k == 1);
        assert_eq!(map.generation(), 4);

        assert!(map.remove(&1).is_some());
        assert_eq!(map.generation(), 5);

        map.clear();
        assert_eq!(map.generation(), 6);

        let from_iter: UserMap<u32, User> = UserMap::from_iter([(1, named("x@test"))]);
        assert_eq!(from_iter.generation(), 0);
    }

    #[test]
    fn cache_padded_enforces_128_byte_alignment() {
        assert_eq!(std::mem::align_of::<CachePadded<AtomicUsize>>(), 128);
        assert_eq!(std::mem::size_of::<CachePadded<AtomicUsize>>(), 128);
        let limiter = UserConnLimiter::default();
        let max_addr = std::ptr::addr_of!(limiter.max_per_user) as usize;
        let shard0_addr = std::ptr::addr_of!(limiter.counts[0]) as usize;
        assert!(
            max_addr.abs_diff(shard0_addr) >= 128,
            "max_per_user and counts[0] must not share a 128-byte cache line"
        );
    }

    #[test]
    fn online_ips_transitions_between_one_and_many_and_counts_and_iterates() {
        let stats = Arc::new(Traffic::default());
        assert_eq!(stats.online_ip_count("u@test"), None);

        // 0 -> 1 IP: stored inline as OnlineIps::One without HashMap allocation.
        let s1a = session(&stats, "u@test", "198.51.100.1");
        assert_eq!(stats.online_ip_count("u@test"), Some(1));
        {
            let shard = stats.online[online_shard("u@test")].lock().unwrap();
            assert!(matches!(
                shard.get("u@test").unwrap().ips,
                OnlineIps::One(_, _)
            ));
        }

        // Second session from same IP stays in OnlineIps::One.
        let s1b = session(&stats, "u@test", "::ffff:198.51.100.1");
        assert_eq!(stats.online_ip_count("u@test"), Some(1));
        {
            let shard = stats.online[online_shard("u@test")].lock().unwrap();
            assert!(matches!(
                shard.get("u@test").unwrap().ips,
                OnlineIps::One(_, _)
            ));
        }

        // Second distinct IP promotes OnlineIps::One -> OnlineIps::Many.
        let s2 = session(&stats, "u@test", "2001:db8::2");
        assert_eq!(stats.online_ip_count("u@test"), Some(2));
        {
            let shard = stats.online[online_shard("u@test")].lock().unwrap();
            assert!(matches!(
                shard.get("u@test").unwrap().ips,
                OnlineIps::Many(_)
            ));
        }

        // Third distinct IP stays in OnlineIps::Many.
        let s3 = session(&stats, "u@test", "203.0.113.3");
        let other = session(&stats, "other@test", "198.51.100.9");
        assert_eq!(stats.online_ip_count("u@test"), Some(3));
        assert_eq!(stats.online_ip_count("other@test"), Some(1));

        // for_each_online visits every active (email, ip, last_seen).
        let mut seen: Vec<(String, String)> = Vec::new();
        stats.for_each_online(|email, addr, _last_seen| {
            seen.push((email.as_ref().to_owned(), online_address(&addr)));
        });
        seen.sort();
        assert_eq!(
            seen,
            vec![
                ("other@test".to_owned(), "198.51.100.9".to_owned()),
                ("u@test".to_owned(), "198.51.100.1".to_owned()),
                ("u@test".to_owned(), "203.0.113.3".to_owned()),
                ("u@test".to_owned(), "[2001:db8::2]".to_owned()),
            ]
        );

        // Dropping s3 leaves 2 IPs (still Many); dropping s1a leaves ip1 refcount=1 (still Many).
        drop(s3);
        drop(s1a);
        assert_eq!(stats.online_ip_count("u@test"), Some(2));

        // Dropping s1b removes ip1 and demotes Many -> One with remaining ip2.
        drop(s1b);
        assert_eq!(stats.online_ip_count("u@test"), Some(1));
        {
            let shard = stats.online[online_shard("u@test")].lock().unwrap();
            assert!(matches!(
                shard.get("u@test").unwrap().ips,
                OnlineIps::One(addr, _) if addr == ip("2001:db8::2")
            ));
        }

        // Dropping last session removes the OnlineUser entry cleanly.
        drop(s2);
        drop(other);
        assert_eq!(stats.online_ip_count("u@test"), None);
        assert_eq!(stats.online_ip_count("other@test"), None);
        let mut empty = 0;
        stats.for_each_online(|_, _, _| empty += 1);
        assert_eq!(empty, 0);
    }

    #[test]
    fn user_from_config_defaults_and_prune_removed_users() {
        let cfg = User::new("cfg@test".into(), "").unwrap();
        assert!(!cfg.is_dynamic());
        assert!(cfg.is_from_config());

        let dyn_user = User::new("dyn@test".into(), "").unwrap().with_dynamic();
        assert!(dyn_user.is_dynamic());
        assert!(!dyn_user.is_from_config());

        let restored = User::new("restored@test".into(), "")
            .unwrap()
            .with_dynamic()
            .with_from_config(true);
        assert!(restored.is_dynamic());
        assert!(restored.is_from_config());

        let state = State {
            inbounds: RwLock::new(HashMap::new()),
            ss2022: RwLock::new(HashMap::new()),
            shadowsocks: RwLock::new(HashMap::new()),
            hysteria: RwLock::new(HashMap::new()),
            configured_inbounds: RwLock::new(HashMap::new()),
            dynamic_inbounds: RwLock::new(HashMap::new()),
            removed_inbounds: RwLock::new(HashSet::new()),
            removed_users: RwLock::new(HashMap::new()),
            mutations: tokio::sync::Mutex::new(()),
            stats: Arc::new(Traffic::default()),
            started: Instant::now(),
        };
        let keep_key = user_key(Uuid::new_v4());
        let stale_key = user_key(Uuid::new_v4());
        let other_key = user_key(Uuid::new_v4());
        {
            let mut removed = state.removed_users.write().unwrap();
            removed.insert("in-a".into(), HashSet::from([keep_key, stale_key]));
            removed.insert("in-b".into(), HashSet::from([other_key]));
        }

        // Pruning in-a retains only keys still in config.
        state.prune_removed_users("in-a", &HashSet::from([keep_key]));
        {
            let removed = state.removed_users.read().unwrap();
            assert_eq!(removed.get("in-a"), Some(&HashSet::from([keep_key])));
            assert_eq!(removed.get("in-b"), Some(&HashSet::from([other_key])));
        }

        // Pruning in-a with empty config removes the outer map entry completely.
        state.prune_removed_users("in-a", &HashSet::new());
        {
            let removed = state.removed_users.read().unwrap();
            assert!(!removed.contains_key("in-a"));
            assert!(removed.contains_key("in-b"));
        }
    }

    #[test]
    fn presence_multi_stream_single_carrier_no_eternal_online() {
        let stats = Arc::new(Traffic::default());
        stats.user_limiter.set_max_per_user(16);

        let email = "carrier@test";
        // Simulate a single carrier holding 1 carrier guard + 4 child streams on IP1
        // (including IPv4-mapped IPv6) and 2 child streams on IP2.
        let mut ip1_streams = vec![
            session(&stats, email, "198.51.100.10"),
            session(&stats, email, "198.51.100.10"),
            session(&stats, email, "::ffff:198.51.100.10"),
            session(&stats, email, "198.51.100.10"),
            session(&stats, email, "198.51.100.10"),
        ];
        let mut ip2_streams = vec![
            session(&stats, email, "2001:db8::10"),
            session(&stats, email, "2001:db8::10"),
        ];
        let mut conn_guards: Vec<_> = (0..7)
            .map(|_| stats.user_limiter.acquire(email).expect("within cap"))
            .collect();
        assert_eq!(stats.user_limiter.active_for(email), 7);

        // Closing streams one by one keeps IP1 online until the last one drops.
        while ip1_streams.len() > 1 {
            ip1_streams.pop();
            conn_guards.pop();
            let ips = stats
                .online_ips(email)
                .expect("user must stay online while streams remain");
            assert!(ips.contains_key("198.51.100.10"));
            assert!(ips.contains_key("[2001:db8::10]"));
        }

        // Closing the last stream on IP1 removes IP1, leaving only IP2.
        ip1_streams.pop();
        conn_guards.pop();
        let ips = stats
            .online_ips(email)
            .expect("user must stay online while IP2 has streams");
        assert!(!ips.contains_key("198.51.100.10"));
        assert!(ips.contains_key("[2001:db8::10]"));

        // Closing one stream on IP2 keeps IP2 online; closing the last removes the user.
        ip2_streams.pop();
        conn_guards.pop();
        assert!(
            stats
                .online_ips(email)
                .expect("IP2 still has 1 stream")
                .contains_key("[2001:db8::10]")
        );
        ip2_streams.pop();
        conn_guards.pop();

        // Post-cycle baseline assertions: no "eternal online" and zero active counts.
        assert!(stats.online_ips(email).is_none());
        assert!(stats.online_users().is_empty());
        assert!(stats.online().is_empty());
        assert_eq!(stats.user_limiter.active_for(email), 0);
        stats.user_limiter.prune_idle();
        assert!(
            stats
                .user_limiter
                .counts
                .iter()
                .all(|shard| shard.read().unwrap().is_empty())
        );
    }

    #[tokio::test]
    async fn presence_rapid_id_email_reuse_and_revoke_do_not_clobber_new_owner() {
        let stats = Arc::new(Traffic::default());
        stats.user_limiter.set_max_per_user(8);
        let email = "reused@test";
        let shared_id = Uuid::new_v4();

        for cycle in 0..32u32 {
            let old_owner = User::new(email.into(), "").unwrap().with_id(shared_id);
            let old_meter = Meter::new_with_id(
                stats.clone(),
                "in",
                Some("out"),
                email,
                shared_id,
                ip("198.51.100.1"),
            );
            let old_guard = stats.user_limiter.acquire(email).expect("old guard");
            let old_session = old_owner.clone();
            let old_task = tokio::spawn(async move {
                let _m = old_meter;
                let _g = old_guard;
                old_session.revoked().await;
            });
            tokio::task::yield_now().await;

            // Revoke/remove old owner and immediately reuse the same email + UUID
            // (or a fresh UUID on odd cycles) for a new owner.
            stats.remove_user(email);
            old_owner.cancel();

            let new_id = if cycle % 2 == 0 {
                shared_id
            } else {
                Uuid::new_v4()
            };
            let new_owner = User::new(email.into(), "").unwrap().with_id(new_id);
            let new_meter = Meter::new_with_id(
                stats.clone(),
                "in",
                Some("out"),
                email,
                new_id,
                ip("198.51.100.1"),
            );
            let new_meter_ip2 = Meter::new_with_id(
                stats.clone(),
                "in",
                Some("out"),
                email,
                new_id,
                ip("198.51.100.2"),
            );
            let new_guard = stats.user_limiter.acquire(email).expect("new guard");

            // Wait for old owner's revoked session to drop its Meter + ConnGuard.
            tokio::time::timeout(Duration::from_secs(1), old_task)
                .await
                .expect("old session exits on cancel")
                .unwrap();

            // Old owner teardown must NOT clobber new owner's online presence or active count.
            let ips = stats
                .online_ips(email)
                .expect("new owner must remain online after old owner teardown");
            assert!(ips.contains_key("198.51.100.1"));
            assert!(ips.contains_key("198.51.100.2"));
            assert_eq!(stats.user_limiter.active_for(email), 1);

            // New owner's signal must remain unrevoked.
            let mut armed = Box::pin(new_owner.revoked());
            assert!(poll_once(armed.as_mut()).is_pending());

            drop(new_meter);
            drop(new_meter_ip2);
            drop(new_guard);
        }

        // Post-cycle baseline assertions: online maps and active counters return to zero.
        assert!(stats.online_ips(email).is_none());
        assert!(stats.online_users().is_empty());
        assert!(stats.online().is_empty());
        assert_eq!(stats.user_limiter.active_for(email), 0);
        stats.user_limiter.prune_idle();
        assert!(
            stats
                .user_limiter
                .counts
                .iter()
                .all(|shard| shard.read().unwrap().is_empty())
        );
    }

    #[test]
    fn counter_is_cache_line_padded_and_promotes_multi_stream_user_losslessly() {
        assert_eq!(std::mem::align_of::<Counter>(), 128);
        assert_eq!(std::mem::size_of::<Counter>(), 128);

        let stats = Arc::new(Traffic::default());
        let s1 = session(&stats, "multi@test", "198.51.100.1");
        s1.add(100, true);
        {
            let up = stats
                .counters
                .get("user>>>multi@test>>>traffic>>>uplink")
                .unwrap();
            // Single stream keeps the counter unsharded.
            assert!(up.shards.get().is_none());
            assert_eq!(read_counter(&up, false), 100);
        }

        // Concurrent second session promotes the user counter to sharded stripes without losing prior bytes.
        let s2 = session(&stats, "multi@test", "198.51.100.2");
        s2.add(250, true);
        let up = stats
            .counters
            .get("user>>>multi@test>>>traffic>>>uplink")
            .unwrap();
        assert!(up.shards.get().is_some());
        assert_eq!(read_counter(&up, true), 350);
        assert_eq!(read_counter(&up, false), 0);

        // Concurrent adds + resets across threads after promotion keep every byte.
        let finished = AtomicUsize::new(0);
        let mut collected = 0i64;
        thread::scope(|scope| {
            for shard in 0..SHARDS {
                let up = &up;
                let finished = &finished;
                scope.spawn(move || {
                    for _ in 0..2_000 {
                        up.add(shard, 13);
                    }
                    finished.fetch_add(1, Relaxed);
                });
            }
            while finished.load(Relaxed) != SHARDS {
                collected += read_counter(&up, true);
                thread::yield_now();
            }
        });
        collected += read_counter(&up, true);
        assert_eq!(collected, SHARDS as i64 * 2_000 * 13);
        drop(s1);
        drop(s2);
    }

    #[tokio::test]
    async fn metered_batches_until_threshold_and_flushes_on_flush_eof_into_parts_and_drop() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let stats = Arc::new(Traffic::default());

        // 1. Write batching: small writes stay pending until flush/shutdown/threshold.
        let (writer, mut reader) = tokio::io::duplex(512 * 1024);
        let drain = tokio::spawn(async move {
            let mut buf = vec![0u8; 64 * 1024];
            while reader.read(&mut buf).await.unwrap_or(0) > 0 {}
        });
        let meter = session(&stats, "batch@test", "198.51.100.5");
        let mut metered = Metered::new(writer, meter);

        let small = vec![1u8; 4096];
        metered.write_all(&small).await.unwrap();
        assert_eq!(
            stats
                .counters
                .read_traffic("user", "batch@test", "uplink", false),
            None
        );

        // poll_flush flushes accumulated write bytes immediately.
        metered.flush().await.unwrap();
        assert_eq!(
            stats
                .counters
                .read_traffic("user", "batch@test", "uplink", false),
            Some(4096)
        );

        // Crossing 256 KiB flushes automatically without needing flush/Pending/drop.
        let big = vec![2u8; METER_FLUSH_THRESHOLD];
        metered.write_all(&big).await.unwrap();
        assert_eq!(
            stats
                .counters
                .read_traffic("user", "batch@test", "uplink", false),
            Some((4096 + METER_FLUSH_THRESHOLD) as i64)
        );

        // into_parts flushes any remaining pending bytes before disassembling.
        metered.write_all(&small).await.unwrap();
        let (_inner, _meter) = metered.into_parts();
        assert_eq!(
            stats
                .counters
                .read_traffic("user", "batch@test", "uplink", false),
            Some((8192 + METER_FLUSH_THRESHOLD) as i64)
        );
        drain.abort();

        // 2. Read batching: flushes on EOF and on Drop.
        let (mut tx, rx) = tokio::io::duplex(64 * 1024);
        tx.write_all(&[3u8; 1024]).await.unwrap();
        drop(tx);
        let meter_r = session(&stats, "batch-r@test", "198.51.100.6");
        let mut metered_r = Metered::new(rx, meter_r);
        let mut out = vec![0u8; 2048];
        let n = metered_r.read(&mut out).await.unwrap();
        assert_eq!(n, 1024);
        // Drop flushes pending read bytes even before reading EOF.
        drop(metered_r);
        assert_eq!(
            stats
                .counters
                .read_traffic("user", "batch-r@test", "downlink", false),
            Some(1024)
        );
    }
}
