use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use Ordering::Relaxed;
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
        })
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
    pub users: Option<Arc<Users>>,
    pub ss_users: Option<Arc<crate::shadowsocks::Users>>,
    pub ss2022: Option<crate::ss2022::Method>,
    pub task: Option<tokio::task::AbortHandle>,
}

pub struct State {
    pub inbounds: RwLock<HashMap<String, Arc<Users>>>,
    /// The method of each Shadowsocks 2022 inbound.
    pub ss2022: RwLock<HashMap<String, crate::ss2022::Method>>,
    pub shadowsocks: RwLock<HashMap<String, Arc<crate::shadowsocks::Users>>>,
    pub hysteria: RwLock<HashMap<String, Arc<crate::hysteria::Users>>>,
    pub dynamic_inbounds: RwLock<HashMap<String, DynamicInbound>>,
    pub removed_inbounds: RwLock<HashSet<String>>,
    pub mutations: tokio::sync::Mutex<()>,
    pub stats: Arc<Traffic>,
    pub started: Instant,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LevelPolicy {
    pub handshake_secs: u64,
    pub conn_idle_secs: u64,
    pub uplink_only_secs: u64,
    pub downlink_only_secs: u64,
    pub max_connections_per_user: usize,
    pub speed_limit: crate::shaper::SpeedLimit,
}

impl Default for LevelPolicy {
    fn default() -> Self {
        Self {
            handshake_secs: 60,
            conn_idle_secs: 300,
            uplink_only_secs: 120,
            downlink_only_secs: 120,
            max_connections_per_user: 0,
            speed_limit: crate::shaper::SpeedLimit::UNLIMITED,
        }
    }
}

/// Atomically hot-reloadable runtime policy (timeouts, per-level overrides, limits).
pub struct RuntimePolicy {
    handshake_secs: AtomicU64,
    conn_idle_secs: AtomicU64,
    uplink_only_secs: AtomicU64,
    downlink_only_secs: AtomicU64,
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
            levels: RwLock::new(HashMap::new()),
        }
    }
}

impl RuntimePolicy {
    pub fn apply(&self, default_level: LevelPolicy, levels: HashMap<u32, LevelPolicy>) {
        self.handshake_secs
            .store(default_level.handshake_secs.max(1), Ordering::Release);
        self.conn_idle_secs
            .store(default_level.conn_idle_secs.max(1), Ordering::Release);
        self.uplink_only_secs
            .store(default_level.uplink_only_secs.max(1), Ordering::Release);
        self.downlink_only_secs
            .store(default_level.downlink_only_secs.max(1), Ordering::Release);
        *self.levels.write().unwrap() = levels;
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

    pub fn level(&self, level: u32) -> LevelPolicy {
        self.levels
            .read()
            .unwrap()
            .get(&level)
            .cloned()
            .unwrap_or(LevelPolicy {
                handshake_secs: self.handshake_secs.load(Ordering::Acquire),
                conn_idle_secs: self.conn_idle_secs.load(Ordering::Acquire),
                uplink_only_secs: self.uplink_only_secs.load(Ordering::Acquire),
                downlink_only_secs: self.downlink_only_secs.load(Ordering::Acquire),
                max_connections_per_user: 0,
                speed_limit: crate::shaper::SpeedLimit::UNLIMITED,
            })
    }
}

#[derive(Default)]
pub struct Traffic {
    pub counters: Mutex<HashMap<String, Arc<Counter>>>,
    online: Mutex<HashMap<String, HashMap<IpAddr, i64>>>,
    clock: AtomicI64,
    pub metrics: Arc<crate::metrics::MetricsRegistry>,
    pub user_limiter: Arc<UserConnLimiter>,
    pub policy: Arc<RuntimePolicy>,
    pub shaper: Arc<crate::shaper::UserShaper>,
    pub load_sampler: Arc<crate::hints::NodeLoadSampler>,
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
            let mut map = self.counts.lock().unwrap();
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

    pub fn active_for(&self, user_key: &str) -> usize {
        self.counts
            .lock()
            .unwrap()
            .get(user_key)
            .map_or(0, |c| c.load(Ordering::Acquire))
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

impl Traffic {
    pub fn init_clock(&self) {
        self.clock.store(now(), Relaxed);
    }

    pub fn total_bytes(&self) -> i64 {
        let guard = self.counters.lock().unwrap();
        guard
            .values()
            .map(|c| read_counter(c, false))
            .sum()
    }

    pub fn start_clock(self: &Arc<Self>) {
        self.clock.store(now(), Relaxed);
        self.load_sampler.start(self.metrics.clone());
        let stats = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut sweep = 0u64;
            loop {
                ticker.tick().await;
                let Some(stats) = stats.upgrade() else {
                    break;
                };
                let current = now();
                stats.clock.store(current, Relaxed);
                sweep += 1;
                if sweep.is_multiple_of(60) {
                    stats.prune_online(current);
                }
            }
        });
    }

    fn prune_online(&self, time: i64) {
        let mut online = self.online.lock().unwrap();
        online.retain(|_, ips| {
            ips.retain(|_, seen| time - *seen < 300);
            !ips.is_empty()
        });
        drop(online);
        self.shaper.prune_idle(Duration::from_secs(300));
    }

    fn touch(&self, email: &str, ip: IpAddr, time: i64) {
        if !email.is_empty() {
            let mut online = self.online.lock().unwrap();
            if let Some(ips) = online.get_mut(email) {
                ips.insert(ip, time);
            } else {
                let mut ips = HashMap::new();
                ips.insert(ip, time);
                online.insert(email.to_owned(), ips);
            }
        }
    }

    pub fn remove_online(&self, email: &str) {
        self.online.lock().unwrap().remove(email);
        if !email.is_empty() {
            let mut counters = self.counters.lock().unwrap();
            counters.remove(&format!("user>>>{email}>>>traffic>>>uplink"));
            counters.remove(&format!("user>>>{email}>>>traffic>>>downlink"));
            drop(counters);
            self.shaper.remove_user(email);
        }
    }

    pub fn online(&self) -> HashMap<String, HashMap<String, i64>> {
        let mut online = self.online.lock().unwrap();
        let time = now();
        online.retain(|_, ips| {
            ips.retain(|_, seen| time - *seen < 300);
            !ips.is_empty()
        });
        online
            .iter()
            .map(|(email, ips)| {
                (
                    email.clone(),
                    ips.iter()
                        .map(|(ip, seen)| (ip.to_string(), *seen))
                        .collect(),
                )
            })
            .collect()
    }
}

#[derive(Clone)]
pub struct Meter(Arc<MeterInner>);

struct MeterInner {
    stats: Arc<Traffic>,
    email: String,
    shaper_key: String,
    ip: IpAddr,
    inbound: String,
    outbound: Option<String>,
    up: OnceLock<Vec<Arc<Counter>>>,
    down: OnceLock<Vec<Arc<Counter>>>,
    bucket: OnceLock<Arc<crate::shaper::UserBucket>>,
    next_touch: AtomicI64,
    shard: usize,
}

const ONLINE_UPDATE_INTERVAL: i64 = 5;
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
        let cached = stats.clock.load(Relaxed);
        let time = if cached > 0 { cached } else { now() };
        if !email.is_empty() {
            stats.touch(email, ip, time);
        }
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
            ip,
            inbound: inbound.to_owned(),
            outbound: outbound.map(str::to_owned),
            up: OnceLock::new(),
            down: OnceLock::new(),
            bucket: OnceLock::new(),
            next_touch: AtomicI64::new(time + ONLINE_UPDATE_INTERVAL),
            shard: NEXT_SHARD.fetch_add(1, Relaxed) % SHARDS,
        }))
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
    pub fn is_shaped(&self) -> bool {
        self.bucket().is_some_and(|b| b.is_shaped())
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
            let mut registry = inner.stats.counters.lock().unwrap();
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
            register("inbound", inner.inbound.as_str());
            if let Some(tag) = inner.outbound.as_deref() {
                register("outbound", tag);
            }
            if !inner.email.is_empty() {
                register("user", inner.email.as_str());
            }
            handles
        });
        for counter in handles {
            counter.add(inner.shard, size as i64);
        }
        inner.stats.metrics.add_bytes(size as u64, uplink);
        if !inner.email.is_empty() {
            let time = inner.stats.clock.load(Relaxed);
            let next = inner.next_touch.load(Relaxed);
            if time >= next
                && inner
                    .next_touch
                    .compare_exchange(next, time + ONLINE_UPDATE_INTERVAL, Relaxed, Relaxed)
                    .is_ok()
            {
                inner.stats.touch(&inner.email, inner.ip, time);
            }
        }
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

    #[test]
    fn remove_online_clears_online_map_and_user_counters() {
        let stats = Arc::new(Traffic::default());
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let meter = Meter::new(stats.clone(), "in", Some("out"), "user@test", ip);
        meter.add(512, true);
        meter.add(1024, false);
        stats.touch("user@test", ip, now());
        assert!(stats.online().contains_key("user@test"));
        assert!(
            stats
                .counters
                .lock()
                .unwrap()
                .contains_key("user>>>user@test>>>traffic>>>uplink")
        );

        stats.remove_online("user@test");
        assert!(!stats.online().contains_key("user@test"));
        let counters = stats.counters.lock().unwrap();
        assert!(!counters.contains_key("user>>>user@test>>>traffic>>>uplink"));
        assert!(!counters.contains_key("user>>>user@test>>>traffic>>>downlink"));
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
}
