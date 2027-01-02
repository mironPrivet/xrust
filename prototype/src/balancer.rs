//! Xray's balancers, observatory, and burst observatory that measure outbounds.

use std::cell::Cell;
use std::cmp::Reverse;
use std::collections::HashMap;
use std::mem::MaybeUninit;
use std::ops::Deref;
use std::sync::atomic::{
    AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering, Ordering::Relaxed,
};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use regex::Regex;
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout};

use crate::backend::{Backend, Tunnel, dial};
use crate::hints::{HintCache, HintCacheReadGuard};
use crate::routing::{Host, Router, StringList, Target};
use crate::tls_stream::TlsStream;

const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const PROBE_URL: &str = "https://www.google.com/generate_204";
const BURST_PROBE_URL: &str = "https://connectivitycheck.gstatic.com/generate_204";
const MIN_BURST_INTERVAL: Duration = Duration::from_secs(10);
const DEFAULT_BURST_INTERVAL: Duration = Duration::from_secs(60);

/// Initial accelerated recovery probe delay after an outbound is evicted.
const RECOVERY_INITIAL_BACKOFF: Duration = Duration::from_millis(500);
/// Upper bound on accelerated recovery probe backoff (further capped by observer interval).
const RECOVERY_MAX_BACKOFF: Duration = Duration::from_secs(15);
/// Consecutive successful recovery probes required to restore an evicted node (anti-flapping).
const RECOVERY_SUCCESS_THRESHOLD: u32 = 2;
/// Adaptive RTT spike ratio relative to the node's healthy EWMA baseline.
const RTT_SPIKE_RATIO: f64 = 2.5;
/// Minimum absolute RTT jump above baseline to qualify as a spike.
const RTT_SPIKE_MIN_DELTA: Duration = Duration::from_millis(80);
/// Ignore sub-2ms pooled/mux dial opens when tracking real-traffic dial RTT baselines.
const DIAL_RTT_MIN_SAMPLE: Duration = Duration::from_millis(2);
/// Linear decay window for an RTT spike penalty if no further spikes arrive.
const SPIKE_DECAY_WINDOW: Duration = Duration::from_secs(30);
/// Slow EWMA alpha for healthy baseline RTT.
const EWMA_BASELINE_ALPHA: f64 = 0.2;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BalancerConfig {
    tag: String,
    #[serde(default)]
    selector: StringList,
    #[serde(default)]
    fallback_tag: String,
    #[serde(default)]
    strategy: Option<StrategyConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrategyConfig {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    settings: serde_json::Value,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LeastLoadConfig {
    #[serde(default)]
    costs: Vec<CostConfig>,
    #[serde(default)]
    baselines: Vec<String>,
    #[serde(default)]
    expected: i32,
    #[serde(default, rename = "maxRTT", alias = "maxRtt")]
    max_rtt: String,
    #[serde(default)]
    tolerance: f64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CostConfig {
    #[serde(default)]
    regexp: bool,
    #[serde(rename = "match", default)]
    matcher: String,
    #[serde(default)]
    value: f64,
}

struct CostWeight {
    matcher: CostMatcher,
    value: f64,
}

enum CostMatcher {
    Substring(String),
    Regex(Regex),
}

struct LeastLoad {
    costs: Vec<CostWeight>,
    baselines: Vec<Duration>,
    expected: usize,
    max_rtt: Option<Duration>,
    tolerance: f64,
    tag_cost_sqrt: Box<[f64]>,
}

fn seed_prng() -> u64 {
    static FALLBACK_SEQ: AtomicU64 = AtomicU64::new(1);
    let mut bytes = [0u8; 8];
    let mut s = if aws_lc_rs::rand::fill(&mut bytes).is_ok() {
        u64::from_ne_bytes(bytes)
    } else {
        0
    };
    if s == 0 {
        let seq = FALLBACK_SEQ.fetch_add(1, Relaxed);
        let addr = (&bytes as *const [u8; 8]) as usize as u64;
        s = (addr ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15)).wrapping_add(0x9E37_79B9_7F4A_7C15);
        s = (s ^ (s >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        s = (s ^ (s >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        s ^= s >> 31;
        if s == 0 {
            s = 0x9E37_79B9_7F4A_7C15;
        }
    }
    s
}

#[inline]
fn fast_rand_usize() -> usize {
    thread_local! {
        static RNG: Cell<u64> = Cell::new(seed_prng());
    }
    RNG.with(|cell| {
        let mut x = cell.get();
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        cell.set(x);
        x.wrapping_mul(0x2545_F491_4F6C_DD1D) as usize
    })
}

#[inline]
fn contains_sorted(tags: &[String], tag: &str) -> bool {
    tags.binary_search_by(|t| t.as_str().cmp(tag)).is_ok()
}

enum Strategy {
    Random,
    RoundRobin,
    LeastPing,
    LeastLoad(LeastLoad),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HealthStats {
    pub all: usize,
    pub fail: usize,
    pub average: Duration,
    pub deviation: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutboundHealth {
    pub alive: bool,
    pub delay: Duration,
    pub health_ping: Option<HealthStats>,
}

const TS_NONE: i64 = i64::MIN;

static NEXT_OBSERVER_ID: AtomicU64 = AtomicU64::new(1);

#[inline]
fn next_observer_id() -> u64 {
    NEXT_OBSERVER_ID.fetch_add(1, Relaxed)
}

#[repr(align(128))]
struct PaddedAtomicUsize(AtomicUsize);

impl PaddedAtomicUsize {
    const fn new(value: usize) -> Self {
        Self(AtomicUsize::new(value))
    }

    #[inline]
    fn fetch_add(&self, value: usize, ordering: Ordering) -> usize {
        self.0.fetch_add(value, ordering)
    }
}

#[derive(Clone, Copy)]
struct LazyNow(Option<Instant>);

impl LazyNow {
    #[inline]
    const fn new() -> Self {
        Self(None)
    }

    #[inline]
    const fn from_instant(now: Instant) -> Self {
        Self(Some(now))
    }

    #[inline]
    fn get(&mut self) -> Instant {
        *self.0.get_or_insert_with(Instant::now)
    }
}

#[derive(Clone, Copy, Default)]
struct CacheMeta {
    has_active_spike: bool,
    expires_at: Option<Instant>,
}

impl CacheMeta {
    #[inline]
    fn fold_expiry(&mut self, exp: Option<Instant>) {
        if let Some(t) = exp {
            self.expires_at = Some(match self.expires_at {
                Some(cur) => cur.min(t),
                None => t,
            });
        }
    }
}

#[inline]
fn nth_set_bit(mut mask: u64, mut n: usize) -> usize {
    debug_assert!(n < mask.count_ones() as usize);
    while n > 0 {
        mask &= mask - 1;
        n -= 1;
    }
    mask.trailing_zeros() as usize
}

enum PoolIndices {
    Inline { buf: [usize; 64], len: usize },
    Heap(Vec<usize>),
}

impl PoolIndices {
    #[inline]
    fn as_slice(&self) -> &[usize] {
        match self {
            Self::Inline { buf, len } => &buf[..*len],
            Self::Heap(v) => v.as_slice(),
        }
    }

    #[inline]
    fn to_mask(&self) -> u64 {
        let mut mask = 0u64;
        for &idx in self.as_slice() {
            debug_assert!(idx < 64);
            mask |= 1u64 << idx;
        }
        mask
    }

    #[inline]
    fn into_boxed_slice(self) -> Box<[usize]> {
        match self {
            Self::Inline { buf, len } => buf[..len].into(),
            Self::Heap(v) => v.into_boxed_slice(),
        }
    }
}

/// Lock-free seqlock cache of precomputed balancer pick pools for `tags.len() <= 64`.
#[repr(align(128))]
struct PickCacheSlot {
    /// `0` = empty, odd = write in progress, even >= 2 = valid snapshot.
    seq: AtomicU64,
    obs_id_a: AtomicU64,
    obs_id_b: AtomicU64,
    obs_version: AtomicU64,
    /// Signed ns offset from `Balancer::cache_epoch` (`TS_NONE` = no sample expiry).
    expires_at_ns: AtomicI64,
    /// Bitmask of selected indices in `0..tags.len()`.
    pool_mask: AtomicU64,
    /// Serializes cache refreshes (only acquired on cache miss).
    write_lock: Mutex<()>,
}

impl PickCacheSlot {
    fn new() -> Self {
        Self {
            seq: AtomicU64::new(0),
            obs_id_a: AtomicU64::new(0),
            obs_id_b: AtomicU64::new(0),
            obs_version: AtomicU64::new(0),
            expires_at_ns: AtomicI64::new(TS_NONE),
            pool_mask: AtomicU64::new(0),
            write_lock: Mutex::new(()),
        }
    }

    #[inline]
    fn try_load(
        &self,
        obs_key: (u64, u64),
        obs_version: u64,
        epoch: Instant,
        now: &mut LazyNow,
    ) -> Option<u64> {
        let mut spins = 0u32;
        loop {
            let s1 = self.seq.load(Ordering::Acquire);
            if s1 == 0 {
                return None;
            }
            if s1 & 1 != 0 {
                spins += 1;
                if spins >= 4 {
                    return None;
                }
                std::hint::spin_loop();
                continue;
            }
            let id_a = self.obs_id_a.load(Relaxed);
            let id_b = self.obs_id_b.load(Relaxed);
            let ver = self.obs_version.load(Relaxed);
            let exp_ns = self.expires_at_ns.load(Relaxed);
            let mask = self.pool_mask.load(Relaxed);

            std::sync::atomic::fence(Ordering::Acquire);
            let s2 = self.seq.load(Relaxed);
            if s1 == s2 {
                if id_a != obs_key.0 || id_b != obs_key.1 || ver != obs_version {
                    return None;
                }
                if exp_ns != TS_NONE && instant_to_offset_ns(epoch, now.get()) > exp_ns {
                    return None;
                }
                return Some(mask);
            }
            spins += 1;
            if spins >= 4 {
                return None;
            }
            std::hint::spin_loop();
        }
    }

    fn store(&self, obs_key: (u64, u64), obs_version: u64, expires_at_ns: i64, pool_mask: u64) {
        let Ok(_guard) = self.write_lock.try_lock() else {
            return;
        };
        let s = self.seq.load(Relaxed);
        if s >= 2
            && self.obs_id_a.load(Relaxed) == obs_key.0
            && self.obs_id_b.load(Relaxed) == obs_key.1
        {
            let cur_ver = self.obs_version.load(Relaxed);
            if cur_ver > obs_version {
                return;
            }
            if cur_ver == obs_version {
                let cur_exp = self.expires_at_ns.load(Relaxed);
                if cur_exp == TS_NONE || (expires_at_ns != TS_NONE && expires_at_ns <= cur_exp) {
                    return;
                }
            }
        }
        self.seq.store(s.wrapping_add(1), Relaxed);
        std::sync::atomic::fence(Ordering::Release);

        self.obs_id_a.store(obs_key.0, Relaxed);
        self.obs_id_b.store(obs_key.1, Relaxed);
        self.obs_version.store(obs_version, Relaxed);
        self.expires_at_ns.store(expires_at_ns, Relaxed);
        self.pool_mask.store(pool_mask, Relaxed);

        let next = s.wrapping_add(2);
        self.seq
            .store(if next == 0 { 2 } else { next }, Ordering::Release);
    }
}

struct LargePickCache {
    obs_key: (u64, u64),
    obs_version: u64,
    expires_at: Option<Instant>,
    pool: Box<[usize]>,
}

#[inline]
fn instant_to_offset_ns(epoch: Instant, t: Instant) -> i64 {
    if let Some(d) = t.checked_duration_since(epoch) {
        i64::try_from(d.as_nanos()).unwrap_or(i64::MAX)
    } else if let Some(d) = epoch.checked_duration_since(t) {
        let ns = d.as_nanos();
        if ns >= i64::MAX as u128 {
            i64::MIN + 1
        } else {
            -(ns as i64)
        }
    } else {
        0
    }
}

#[inline]
fn offset_ns_to_instant(epoch: Instant, offset_ns: i64) -> Instant {
    if offset_ns >= 0 {
        epoch + Duration::from_nanos(offset_ns as u64)
    } else {
        epoch
            .checked_sub(Duration::from_nanos(offset_ns.unsigned_abs()))
            .unwrap_or(epoch)
    }
}

#[derive(Default)]
struct ColdReactiveState {
    /// Number of consecutive failures since eviction.
    consecutive_failures: u32,
    /// Number of consecutive successful recovery probes while evicted (hysteresis).
    recovery_successes: u32,
    /// Earliest instant the background loop should run the next accelerated recovery probe.
    next_recovery_probe_at: Option<Instant>,
    /// Slow EWMA baseline of healthy observatory probe RTTs.
    probe_baseline: Option<Duration>,
    /// Consecutive healthy probe samples after a spike (hysteresis for clearing penalty).
    post_spike_healthy: u32,
    /// True when an immediate background verification probe was requested (e.g. dial RTT spike).
    probe_requested: bool,
}

#[repr(align(64))]
struct AlignedAtomicU64(AtomicU64);

#[repr(align(64))]
struct ReactiveSlot {
    /// True when the node has been immediately evicted due to a dial/handshake or probe failure.
    evicted: AtomicBool,
    /// Active RTT spike penalty added to effective RTT in ns (`0` = Duration::ZERO).
    spike_penalty_ns: AtomicU64,
    /// Signed ns offset from `ReactiveTracker::epoch` when `spike_penalty` was last set (`TS_NONE` = None).
    spike_at_ns: AtomicI64,
    /// Cold recovery/probe state touched only on failures, spikes, or periodic probes.
    cold: Mutex<ColdReactiveState>,
    /// Slow EWMA baseline of healthy real-traffic dial/handshake RTTs in ns (`0` = None).
    /// Isolated on its own cache line so hot dial writes never false-share with read-mostly fields.
    dial_baseline_ns: AlignedAtomicU64,
}

impl ReactiveSlot {
    fn new() -> Self {
        Self {
            evicted: AtomicBool::new(false),
            spike_penalty_ns: AtomicU64::new(0),
            spike_at_ns: AtomicI64::new(TS_NONE),
            cold: Mutex::new(ColdReactiveState::default()),
            dial_baseline_ns: AlignedAtomicU64(AtomicU64::new(0)),
        }
    }
}

enum SlotRef<'a> {
    Static(&'a ReactiveSlot),
    Extra(Arc<ReactiveSlot>),
}

impl Deref for SlotRef<'_> {
    type Target = ReactiveSlot;

    #[inline]
    fn deref(&self) -> &ReactiveSlot {
        match self {
            Self::Static(slot) => slot,
            Self::Extra(slot) => slot,
        }
    }
}

fn ewma_duration(prev: Duration, sample: Duration, alpha: f64) -> Duration {
    let nanos = prev.as_secs_f64() * 1e9 * (1.0 - alpha) + sample.as_secs_f64() * 1e9 * alpha;
    if !nanos.is_finite() || nanos <= 0.0 {
        Duration::ZERO
    } else if nanos >= u64::MAX as f64 {
        Duration::from_nanos(u64::MAX)
    } else {
        Duration::from_nanos(nanos as u64)
    }
}

fn is_rtt_spike(baseline: Duration, sample: Duration) -> bool {
    let ratio_ns = baseline.as_secs_f64() * 1e9 * RTT_SPIKE_RATIO;
    let ratio_threshold = if !ratio_ns.is_finite() || ratio_ns >= u64::MAX as f64 {
        Duration::from_nanos(u64::MAX)
    } else {
        Duration::from_nanos(ratio_ns.max(0.0) as u64)
    };
    let delta_threshold = baseline.saturating_add(RTT_SPIKE_MIN_DELTA);
    sample >= ratio_threshold.max(delta_threshold)
}

fn recovery_backoff(consecutive_failures: u32, max_interval: Duration) -> Duration {
    let shift = consecutive_failures.saturating_sub(1).min(5);
    let factor = 1u32 << shift;
    let cap = max_interval
        .min(RECOVERY_MAX_BACKOFF)
        .max(RECOVERY_INITIAL_BACKOFF);
    RECOVERY_INITIAL_BACKOFF.saturating_mul(factor).min(cap)
}

/// Event-driven per-outbound reactive health tracker shared by `Observatory` and `BurstObservatory`.
///
/// Provides instant eviction on dial/handshake/probe failures, adaptive RTT spike detection,
/// accelerated recovery probe scheduling, and hysteresis to prevent flapping.
pub(crate) struct ReactiveTracker {
    epoch: Instant,
    slots: Box<[(Box<str>, ReactiveSlot)]>,
    has_extra: AtomicBool,
    extra: RwLock<HashMap<Box<str>, Arc<ReactiveSlot>>>,
    evicted_count: AtomicUsize,
    version: AtomicU64,
    wake: Arc<tokio::sync::Notify>,
}

impl Default for ReactiveTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl ReactiveTracker {
    fn new() -> Self {
        Self {
            epoch: Instant::now(),
            slots: Box::new([]),
            has_extra: AtomicBool::new(false),
            extra: RwLock::default(),
            evicted_count: AtomicUsize::new(0),
            version: AtomicU64::new(0),
            wake: Arc::new(tokio::sync::Notify::new()),
        }
    }

    fn for_tags(tags: &[String]) -> Self {
        let mut unique: Vec<&str> = tags.iter().map(String::as_str).collect();
        unique.sort_unstable();
        unique.dedup();
        let slots: Box<[(Box<str>, ReactiveSlot)]> = unique
            .into_iter()
            .map(|t| (Box::<str>::from(t), ReactiveSlot::new()))
            .collect();
        Self {
            epoch: Instant::now(),
            slots,
            has_extra: AtomicBool::new(false),
            extra: RwLock::default(),
            evicted_count: AtomicUsize::new(0),
            version: AtomicU64::new(0),
            wake: Arc::new(tokio::sync::Notify::new()),
        }
    }

    #[inline]
    fn version(&self) -> u64 {
        self.version.load(Ordering::Acquire)
    }

    fn wake_handle(&self) -> Arc<tokio::sync::Notify> {
        self.wake.clone()
    }

    #[inline]
    fn slot_at_hint(&self, tag: &str, hint_idx: Option<usize>) -> Option<SlotRef<'_>> {
        if let Some(idx) = hint_idx
            && let Some((t, slot)) = self.slots.get(idx)
            && t.as_ref() == tag
        {
            return Some(SlotRef::Static(slot));
        }
        self.slot_for(tag)
    }

    #[inline]
    fn slot_for(&self, tag: &str) -> Option<SlotRef<'_>> {
        if let Ok(idx) = self.slots.binary_search_by(|(t, _)| t.as_ref().cmp(tag)) {
            return Some(SlotRef::Static(&self.slots[idx].1));
        }
        if !self.has_extra.load(Ordering::Acquire) {
            return None;
        }
        self.extra
            .read()
            .unwrap()
            .get(tag)
            .cloned()
            .map(SlotRef::Extra)
    }

    #[inline]
    fn get_or_insert_slot(&self, tag: &str) -> SlotRef<'_> {
        if let Ok(idx) = self.slots.binary_search_by(|(t, _)| t.as_ref().cmp(tag)) {
            return SlotRef::Static(&self.slots[idx].1);
        }
        if self.has_extra.load(Ordering::Acquire)
            && let Some(slot) = self.extra.read().unwrap().get(tag).cloned()
        {
            return SlotRef::Extra(slot);
        }
        let mut extra = self.extra.write().unwrap();
        let slot = if let Some(existing) = extra.get(tag) {
            existing.clone()
        } else {
            let created = Arc::new(ReactiveSlot::new());
            extra.insert(Box::<str>::from(tag), created.clone());
            created
        };
        self.has_extra.store(true, Ordering::Release);
        SlotRef::Extra(slot)
    }

    fn record_failure_at(&self, tag: &str, now: Instant, max_interval: Duration) {
        let slot = self.get_or_insert_slot(tag);
        {
            let mut cold = slot.cold.lock().unwrap();
            if !slot.evicted.swap(true, Ordering::AcqRel) {
                self.evicted_count.fetch_add(1, Relaxed);
            }
            cold.consecutive_failures = cold.consecutive_failures.saturating_add(1);
            cold.recovery_successes = 0;
            cold.probe_requested = false;
            let backoff = recovery_backoff(cold.consecutive_failures, max_interval);
            cold.next_recovery_probe_at = Some(now + backoff);
            self.version.fetch_add(1, Ordering::Release);
        }
        self.wake.notify_one();
    }

    fn record_probe_success_at(&self, tag: &str, rtt: Duration, now: Instant) {
        let slot = self.get_or_insert_slot(tag);
        let mut notify = false;
        {
            let mut cold = slot.cold.lock().unwrap();
            cold.probe_requested = false;
            if slot.evicted.load(Ordering::Acquire) {
                cold.recovery_successes = cold.recovery_successes.saturating_add(1);
                if cold.recovery_successes >= RECOVERY_SUCCESS_THRESHOLD {
                    // Hysteresis threshold met: smoothly restore the node.
                    if slot.evicted.swap(false, Ordering::AcqRel) {
                        self.evicted_count.fetch_sub(1, Relaxed);
                    }
                    cold.consecutive_failures = 0;
                    cold.recovery_successes = 0;
                    cold.next_recovery_probe_at = None;
                    slot.spike_penalty_ns.store(0, Ordering::Release);
                    slot.spike_at_ns.store(TS_NONE, Ordering::Release);
                    cold.post_spike_healthy = 0;
                    cold.probe_baseline = Some(match cold.probe_baseline {
                        Some(prev) => ewma_duration(prev, rtt, 0.5),
                        None => rtt,
                    });
                    self.version.fetch_add(1, Ordering::Release);
                } else {
                    // Schedule the confirmation probe quickly.
                    cold.next_recovery_probe_at = Some(now + RECOVERY_INITIAL_BACKOFF);
                    notify = true;
                }
            } else if let Some(base) = cold.probe_baseline {
                if is_rtt_spike(base, rtt) {
                    let excess_ns =
                        rtt.saturating_sub(base).as_nanos().min(u64::MAX as u128) as u64;
                    let cur_ns = slot.spike_penalty_ns.load(Relaxed);
                    let new_penalty_ns = cur_ns.max(excess_ns);
                    let at_ns = instant_to_offset_ns(self.epoch, now);
                    slot.spike_at_ns.store(at_ns, Ordering::Release);
                    slot.spike_penalty_ns
                        .store(new_penalty_ns, Ordering::Release);
                    cold.post_spike_healthy = 0;
                    // Nudge baseline only slightly (5%) so a sustained shift eventually adapts
                    // while sudden spikes remain penalized immediately.
                    cold.probe_baseline = Some(ewma_duration(base, rtt, 0.05));
                    self.version.fetch_add(1, Ordering::Release);
                } else {
                    cold.probe_baseline = Some(ewma_duration(base, rtt, EWMA_BASELINE_ALPHA));
                    if slot.spike_penalty_ns.load(Relaxed) != 0 {
                        cold.post_spike_healthy = cold.post_spike_healthy.saturating_add(1);
                        if cold.post_spike_healthy >= RECOVERY_SUCCESS_THRESHOLD {
                            slot.spike_penalty_ns.store(0, Ordering::Release);
                            slot.spike_at_ns.store(TS_NONE, Ordering::Release);
                            cold.post_spike_healthy = 0;
                            self.version.fetch_add(1, Ordering::Release);
                        }
                    }
                }
            } else {
                cold.probe_baseline = Some(rtt);
            }
        }
        if notify {
            self.wake.notify_one();
        }
    }

    fn record_dial_success_at(&self, tag: &str, rtt: Duration, now: Instant) {
        if rtt < DIAL_RTT_MIN_SAMPLE {
            return;
        }
        let slot = self.get_or_insert_slot(tag);
        if slot.evicted.load(Ordering::Acquire) {
            return;
        }
        let rtt_ns = rtt.as_nanos().min(u64::MAX as u128).max(1) as u64;
        let mut base_ns = slot.dial_baseline_ns.0.load(Relaxed);
        loop {
            if base_ns == 0 {
                match slot
                    .dial_baseline_ns
                    .0
                    .compare_exchange_weak(0, rtt_ns, Relaxed, Relaxed)
                {
                    Ok(_) => return,
                    Err(cur) => {
                        base_ns = cur;
                        continue;
                    }
                }
            }
            let base = Duration::from_nanos(base_ns);
            if !is_rtt_spike(base, rtt) {
                let next = ewma_duration(base, rtt, EWMA_BASELINE_ALPHA);
                let next_ns = next.as_nanos().min(u64::MAX as u128).max(1) as u64;
                if next_ns != base_ns && next_ns.abs_diff(base_ns) >= (base_ns >> 6) {
                    slot.dial_baseline_ns.0.store(next_ns, Relaxed);
                }
                return;
            }
            break;
        }

        // Slow path: RTT spike detected; serialize spike update and wake recovery prober.
        let mut notify = false;
        {
            let mut cold = slot.cold.lock().unwrap();
            if !slot.evicted.load(Ordering::Acquire) {
                let base = Duration::from_nanos(base_ns);
                let excess_ns = rtt.saturating_sub(base).as_nanos().min(u64::MAX as u128) as u64;
                let cur_ns = slot.spike_penalty_ns.load(Relaxed);
                let new_penalty_ns = cur_ns.max(excess_ns);
                let at_ns = instant_to_offset_ns(self.epoch, now);
                slot.spike_at_ns.store(at_ns, Ordering::Release);
                slot.spike_penalty_ns
                    .store(new_penalty_ns, Ordering::Release);
                cold.post_spike_healthy = 0;
                cold.probe_requested = true;
                self.version.fetch_add(1, Ordering::Release);
                notify = true;
            }
        }
        if notify {
            self.wake.notify_one();
        }
    }

    #[inline]
    fn is_evicted(&self, tag: &str) -> bool {
        self.slot_for(tag)
            .is_some_and(|s| s.evicted.load(Ordering::Acquire))
    }

    #[inline]
    fn spike_penalty_for_slot_lazy(&self, slot: &ReactiveSlot, now: &mut LazyNow) -> Duration {
        let penalty_ns = slot.spike_penalty_ns.load(Ordering::Acquire);
        if penalty_ns == 0 {
            return Duration::ZERO;
        }
        let at_ns = slot.spike_at_ns.load(Ordering::Acquire);
        if at_ns == TS_NONE {
            return Duration::ZERO;
        }
        let spike_at = offset_ns_to_instant(self.epoch, at_ns);
        let age = now.get().saturating_duration_since(spike_at);
        if age >= SPIKE_DECAY_WINDOW {
            return Duration::ZERO;
        }
        let remaining = 1.0 - (age.as_secs_f64() / SPIKE_DECAY_WINDOW.as_secs_f64());
        let nanos = (penalty_ns as f64) * remaining;
        if !nanos.is_finite() || nanos <= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_nanos(nanos.min(u64::MAX as f64) as u64)
        }
    }

    #[inline]
    fn spike_penalty_at(&self, tag: &str, now: Instant) -> Duration {
        let Some(slot) = self.slot_for(tag) else {
            return Duration::ZERO;
        };
        let mut lazy = LazyNow::from_instant(now);
        self.spike_penalty_for_slot_lazy(&slot, &mut lazy)
    }

    #[inline]
    fn has_evicted(&self) -> bool {
        self.evicted_count.load(Relaxed) > 0
    }

    fn next_probe_deadline(&self, now: Instant, allowed_tags: &[String]) -> Option<Instant> {
        let mut earliest: Option<Instant> = None;
        for tag in allowed_tags {
            let Some(slot) = self.slot_for(tag) else {
                continue;
            };
            let cold = slot.cold.lock().unwrap();
            if cold.probe_requested {
                return Some(now);
            }
            if slot.evicted.load(Ordering::Acquire)
                && let Some(at) = cold.next_recovery_probe_at
            {
                earliest = Some(match earliest {
                    Some(cur) => cur.min(at),
                    None => at,
                });
            }
        }
        earliest
    }

    fn take_due_probes(
        &self,
        now: Instant,
        allowed_tags: &[String],
        max_interval: Duration,
    ) -> Vec<String> {
        let mut due = Vec::new();
        for tag in allowed_tags {
            let Some(slot) = self.slot_for(tag) else {
                continue;
            };
            let mut cold = slot.cold.lock().unwrap();
            let evicted = slot.evicted.load(Ordering::Acquire);
            let is_due = cold.probe_requested
                || (evicted && cold.next_recovery_probe_at.is_some_and(|at| at <= now));
            if is_due {
                cold.probe_requested = false;
                if evicted {
                    // Temporarily push deadline forward until probe completes so we don't spin.
                    let backoff = recovery_backoff(cold.consecutive_failures, max_interval);
                    cold.next_recovery_probe_at = Some(now + backoff);
                }
                due.push(tag.clone());
            }
        }
        due
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CandidateFlags {
    pub(crate) dead: bool,
    pub(crate) evicted: bool,
    pub(crate) spiking: bool,
}

pub enum Observer {
    Observatory(Observatory),
    Burst(BurstObservatory),
    Both {
        observatory: Observatory,
        burst: BurstObservatory,
        tags: Vec<String>,
    },
}

impl Observer {
    pub fn both(observatory: Observatory, burst: BurstObservatory) -> Self {
        let mut tags = observatory.tags.clone();
        tags.extend(burst.tags.iter().cloned());
        tags.sort();
        tags.dedup();
        Self::Both {
            observatory,
            burst,
            tags,
        }
    }

    #[inline]
    fn cache_key(&self) -> (u64, u64) {
        match self {
            Self::Observatory(observatory) => (observatory.id, 0),
            Self::Burst(burst) => (0, burst.id),
            Self::Both {
                observatory, burst, ..
            } => (observatory.id, burst.id),
        }
    }

    #[inline]
    fn version(&self) -> u64 {
        match self {
            Self::Observatory(observatory) => observatory.version(),
            Self::Burst(burst) => burst.version(),
            Self::Both {
                observatory, burst, ..
            } => observatory.version().wrapping_add(burst.version()),
        }
    }

    #[allow(dead_code)]
    pub(crate) fn status(&self, tag: &str) -> Option<OutboundHealth> {
        self.status_at(tag, Instant::now())
    }

    #[allow(dead_code)]
    pub(crate) fn status_at(&self, tag: &str, now: Instant) -> Option<OutboundHealth> {
        let mut lazy = LazyNow::from_instant(now);
        let mut meta = CacheMeta::default();
        self.status_lazy(tag, &mut lazy, &mut meta)
    }

    fn status_lazy(
        &self,
        tag: &str,
        now: &mut LazyNow,
        meta: &mut CacheMeta,
    ) -> Option<OutboundHealth> {
        match self {
            Self::Observatory(observatory) => observatory.status_lazy(tag, now, meta),
            Self::Burst(burst) => burst.status_lazy(tag, now, meta),
            Self::Both {
                observatory, burst, ..
            } => observatory
                .status_lazy(tag, now, meta)
                .or_else(|| burst.status_lazy(tag, now, meta)),
        }
    }

    pub fn tags(&self) -> &[String] {
        match self {
            Self::Observatory(observatory) => &observatory.tags,
            Self::Burst(burst) => &burst.tags,
            Self::Both { tags, .. } => tags,
        }
    }

    pub fn tracks(&self, tag: &str) -> bool {
        contains_sorted(self.tags(), tag)
    }

    /// Immediately evicts `tag` on a real-traffic dial/handshake/timeout failure and wakes
    /// accelerated background recovery probing.
    pub fn record_dial_failure(&self, tag: &str) {
        let now = Instant::now();
        match self {
            Self::Observatory(observatory) => {
                observatory
                    .reactive
                    .record_failure_at(tag, now, observatory.interval);
            }
            Self::Burst(burst) => {
                burst.reactive.record_failure_at(tag, now, burst.interval);
            }
            Self::Both {
                observatory, burst, ..
            } => {
                if contains_sorted(&observatory.tags, tag) {
                    observatory
                        .reactive
                        .record_failure_at(tag, now, observatory.interval);
                }
                if contains_sorted(&burst.tags, tag) {
                    burst.reactive.record_failure_at(tag, now, burst.interval);
                }
            }
        }
    }

    /// Feeds a successful real-traffic dial/handshake duration into adaptive RTT spike detection.
    pub fn record_dial_success(&self, tag: &str, rtt: Duration) {
        let now = Instant::now();
        match self {
            Self::Observatory(observatory) => {
                observatory.reactive.record_dial_success_at(tag, rtt, now);
            }
            Self::Burst(burst) => {
                burst.reactive.record_dial_success_at(tag, rtt, now);
            }
            Self::Both {
                observatory, burst, ..
            } => {
                if contains_sorted(&observatory.tags, tag) {
                    observatory.reactive.record_dial_success_at(tag, rtt, now);
                }
                if contains_sorted(&burst.tags, tag) {
                    burst.reactive.record_dial_success_at(tag, rtt, now);
                }
            }
        }
    }

    #[allow(dead_code)]
    pub fn is_evicted(&self, tag: &str) -> bool {
        match self {
            Self::Observatory(observatory) => observatory.reactive.is_evicted(tag),
            Self::Burst(burst) => burst.reactive.is_evicted(tag),
            Self::Both {
                observatory, burst, ..
            } => {
                (contains_sorted(&observatory.tags, tag) && observatory.reactive.is_evicted(tag))
                    || (contains_sorted(&burst.tags, tag) && burst.reactive.is_evicted(tag))
            }
        }
    }

    #[allow(dead_code)]
    pub(crate) fn spike_penalty_at(&self, tag: &str, now: Instant) -> Duration {
        match self {
            Self::Observatory(observatory) => observatory.spike_penalty_at(tag, now),
            Self::Burst(burst) => burst.spike_penalty_at(tag, now),
            Self::Both {
                observatory, burst, ..
            } => {
                let obs_p = if contains_sorted(&observatory.tags, tag) {
                    observatory.spike_penalty_at(tag, now)
                } else {
                    Duration::ZERO
                };
                let burst_p = if contains_sorted(&burst.tags, tag) {
                    burst.spike_penalty_at(tag, now)
                } else {
                    Duration::ZERO
                };
                obs_p.max(burst_p)
            }
        }
    }

    #[allow(dead_code)]
    pub fn spike_penalty(&self, tag: &str) -> Duration {
        self.spike_penalty_at(tag, Instant::now())
    }

    #[cfg(test)]
    pub(crate) fn candidate_flags_at(
        &self,
        tag: &str,
        now: Instant,
        check_dead: bool,
    ) -> CandidateFlags {
        let mut lazy = LazyNow::from_instant(now);
        let mut meta = CacheMeta::default();
        self.candidate_flags_lazy(tag, &mut lazy, check_dead, &mut meta)
    }

    fn candidate_flags_lazy(
        &self,
        tag: &str,
        now: &mut LazyNow,
        check_dead: bool,
        meta: &mut CacheMeta,
    ) -> CandidateFlags {
        match self {
            Self::Observatory(observatory) => {
                let (alive, evicted, spiking, _) =
                    observatory.candidate_state_lazy(tag, now, check_dead, meta);
                CandidateFlags {
                    dead: alive == Some(false),
                    evicted,
                    spiking,
                }
            }
            Self::Burst(burst) => {
                let (alive, evicted, spiking, _) =
                    burst.candidate_state_lazy(tag, now, check_dead, meta);
                CandidateFlags {
                    dead: alive == Some(false),
                    evicted,
                    spiking,
                }
            }
            Self::Both {
                observatory, burst, ..
            } => {
                let mut obs_meta = CacheMeta::default();
                let (obs_alive, obs_evicted, obs_spiking, in_obs) =
                    observatory.candidate_state_lazy(tag, now, check_dead, &mut obs_meta);
                let need_burst_status = check_dead && obs_alive.is_none();
                let mut burst_meta = CacheMeta::default();
                let (burst_alive, burst_evicted, burst_spiking, in_burst) =
                    burst.candidate_state_lazy(tag, now, need_burst_status, &mut burst_meta);
                let spiking = (in_obs && obs_spiking) || (in_burst && burst_spiking);
                if spiking {
                    meta.has_active_spike = true;
                }
                meta.fold_expiry(burst_meta.expires_at);
                CandidateFlags {
                    dead: obs_alive.or(burst_alive) == Some(false),
                    evicted: (in_obs && obs_evicted) || (in_burst && burst_evicted),
                    spiking,
                }
            }
        }
    }
}

pub struct Balancer {
    /// Sorted, as Xray selects them.
    tags: Box<[Arc<str>]>,
    strategy: Strategy,
    fallback: Option<Arc<str>>,
    /// Cache-line padded round-robin counter to avoid false sharing under concurrent picks.
    next: PaddedAtomicUsize,
    has_override: AtomicBool,
    override_target: RwLock<Option<Arc<str>>>,
    cache_epoch: Instant,
    /// Version-stamped lock-free pick pool cache for `tags.len() <= 64`.
    pick_cache: PickCacheSlot,
    /// Version-stamped pick pool cache for large balancers (`tags.len() > 64`).
    large_cache: Option<Box<RwLock<Option<LargePickCache>>>>,
}

fn selected<'a>(tags: impl Iterator<Item = &'a String>, selector: &[String]) -> Vec<String> {
    let mut tags: Vec<String> = tags
        .filter(|tag| selector.iter().any(|prefix| tag.starts_with(prefix)))
        .cloned()
        .collect();
    tags.sort();
    tags
}

fn extract_first_number(text: &str) -> Option<f64> {
    let start = text.find(|c: char| c.is_ascii_digit())?;
    let rest = &text[start..];
    let mut end = 0;
    let mut seen_dot = false;
    for (idx, ch) in rest.char_indices() {
        if ch.is_ascii_digit() {
            end = idx + 1;
        } else if ch == '.' && !seen_dot {
            seen_dot = true;
            end = idx + 1;
        } else {
            break;
        }
    }
    let slice = rest[..end].trim_end_matches('.');
    slice.parse::<f64>().ok().filter(|v| v.is_finite())
}

impl LeastLoad {
    fn compile(settings: serde_json::Value) -> Result<Self> {
        let config: LeastLoadConfig = if settings.is_null() {
            LeastLoadConfig::default()
        } else {
            serde_json::from_value(settings).context("invalid leastLoad strategy settings")?
        };
        let mut costs = Vec::with_capacity(config.costs.len());
        for cost in config.costs {
            let matcher = if cost.regexp {
                CostMatcher::Regex(
                    Regex::new(&cost.matcher).context("invalid leastLoad cost regexp")?,
                )
            } else {
                CostMatcher::Substring(cost.matcher)
            };
            costs.push(CostWeight {
                matcher,
                value: cost.value,
            });
        }
        let mut baselines = Vec::new();
        for text in config.baselines {
            let parsed = parse_signed_duration(&text)
                .with_context(|| format!("invalid leastLoad baseline {text:?}"))?;
            if parsed > 0 {
                baselines.push(Duration::from_nanos(parsed as u64));
            }
        }
        let max_rtt = if config.max_rtt.is_empty() {
            None
        } else {
            let parsed = parse_signed_duration(&config.max_rtt)
                .with_context(|| format!("invalid leastLoad maxRTT {:?}", config.max_rtt))?;
            (parsed > 0).then(|| Duration::from_nanos(parsed as u64))
        };
        let tolerance = if !config.tolerance.is_finite() {
            0.0
        } else {
            config.tolerance.clamp(0.0, 1.0)
        };
        Ok(Self {
            costs,
            baselines,
            expected: config.expected.max(0) as usize,
            max_rtt,
            tolerance,
            tag_cost_sqrt: Box::new([]),
        })
    }

    fn precompute_tags(&mut self, tags: &[Arc<str>]) {
        self.tag_cost_sqrt = tags
            .iter()
            .map(|tag| {
                let w = self.weight(tag.as_ref());
                if w == 1.0 { 1.0 } else { w.sqrt() }
            })
            .collect();
    }

    fn weight(&self, tag: &str) -> f64 {
        for cost in &self.costs {
            let matched = match &cost.matcher {
                CostMatcher::Substring(needle) => {
                    (!needle.is_empty() && tag.contains(needle)).then_some(needle.as_str())
                }
                CostMatcher::Regex(regex) => regex.find(tag).map(|m| m.as_str()),
            };
            let Some(matched) = matched else {
                continue;
            };
            if cost.value > 0.0 && cost.value.is_finite() {
                return cost.value;
            }
            return extract_first_number(matched).unwrap_or(1.0);
        }
        1.0
    }

    #[inline]
    fn scale_duration(value: Duration, cost_sqrt: f64) -> Duration {
        if cost_sqrt == 1.0 {
            return value;
        }
        let scaled = (value.as_secs_f64() * 1e9) * cost_sqrt;
        if !scaled.is_finite() || scaled <= 0.0 {
            Duration::ZERO
        } else if scaled >= u64::MAX as f64 {
            Duration::from_nanos(u64::MAX)
        } else {
            Duration::from_nanos(scaled as u64)
        }
    }

    #[cfg(test)]
    fn apply_cost(&self, tag: &str, value: Duration) -> Duration {
        let weight = self.weight(tag);
        if weight == 1.0 {
            return value;
        }
        Self::scale_duration(value, weight.sqrt())
    }

    fn select_least_load_count_by<T>(&self, items: &[T], cost: impl Fn(&T) -> Duration) -> usize {
        let available = items.len();
        if self.expected > available {
            return available;
        }
        let expected = self.expected.max(1);
        if self.baselines.is_empty() {
            return expected;
        }
        let mut count = 0;
        for baseline in &self.baselines {
            while count < available && cost(&items[count]) < *baseline {
                count += 1;
            }
            if count >= expected {
                break;
            }
        }
        if self.expected > 0 && count < expected {
            count = expected;
        }
        count
    }

    #[cfg(test)]
    fn select_least_load_count(&self, sorted_costs: &[Duration]) -> usize {
        self.select_least_load_count_by(sorted_costs, |&d| d)
    }

    #[cfg(test)]
    fn pick<'a>(
        &self,
        tags: &'a [String],
        observer: Option<&Observer>,
        hints: Option<&HintCache>,
    ) -> Option<&'a str> {
        let mut now = LazyNow::new();
        let hints_guard = hints
            .filter(|h| h.has_entries())
            .and_then(|h| h.read_at(now.get().into_std()));
        let mut meta = CacheMeta::default();
        let pool = self.select_pool_lazy(
            tags,
            observer,
            hints_guard.as_ref(),
            &[],
            &mut now,
            &mut meta,
        );
        let slice = pool.as_slice();
        match slice.len() {
            0 => None,
            1 => Some(tags[slice[0]].as_str()),
            len => Some(tags[slice[fast_rand_usize() % len]].as_str()),
        }
    }

    fn select_pool_lazy<'a, T: AsRef<str>>(
        &self,
        tags: &'a [T],
        observer: Option<&Observer>,
        hints_guard: Option<&HintCacheReadGuard<'_>>,
        excluded: &[String],
        now: &mut LazyNow,
        meta: &mut CacheMeta,
    ) -> PoolIndices {
        let Some(observer) = observer else {
            return PoolIndices::Inline {
                buf: [0; 64],
                len: 0,
            };
        };
        #[derive(Clone, Copy)]
        struct Node<'a> {
            tag: &'a str,
            tag_idx: usize,
            count_all: usize,
            count_fail: usize,
            rtt_average: Duration,
            rtt_deviation_cost: Duration,
        }

        const STACK_CAP: usize = 64;
        let use_precomputed = self.tag_cost_sqrt.len() == tags.len();
        let use_stack = tags.len() <= STACK_CAP;
        let mut stack_buf: [MaybeUninit<Node<'a>>; STACK_CAP] = [MaybeUninit::uninit(); STACK_CAP];
        let mut stack_len = 0usize;
        let mut heap_buf: Vec<Node<'a>> = if use_stack {
            Vec::new()
        } else {
            Vec::with_capacity(tags.len())
        };

        for (idx, item) in tags.iter().enumerate() {
            let tag = item.as_ref();
            if excluded.iter().any(|e| e.as_str() == tag) {
                continue;
            }
            let Some(health) = observer.status_lazy(tag, now, meta) else {
                continue;
            };
            if !health.alive {
                continue;
            }
            if let Some(max_rtt) = self.max_rtt
                && health.delay >= max_rtt
            {
                continue;
            }
            let cost_sqrt = if use_precomputed {
                self.tag_cost_sqrt[idx]
            } else {
                let w = self.weight(tag);
                if w == 1.0 { 1.0 } else { w.sqrt() }
            };
            let node = if let Some(hp) = health.health_ping {
                if hp.all > 0
                    && self.tolerance > 0.0
                    && (hp.fail as f64 / hp.all as f64) > self.tolerance
                {
                    continue;
                }
                let eff_avg =
                    hints_guard.map_or(hp.average, |h| h.effective_delay(tag, hp.average));
                let overload_extra = eff_avg.saturating_sub(hp.average);
                let eff_dev = hp.deviation.saturating_add(overload_extra);
                Node {
                    tag,
                    tag_idx: idx,
                    count_all: hp.all,
                    count_fail: hp.fail,
                    rtt_average: eff_avg,
                    rtt_deviation_cost: Self::scale_duration(eff_dev, cost_sqrt),
                }
            } else {
                let eff_delay =
                    hints_guard.map_or(health.delay, |h| h.effective_delay(tag, health.delay));
                Node {
                    tag,
                    tag_idx: idx,
                    count_all: 1,
                    count_fail: 1,
                    rtt_average: eff_delay,
                    rtt_deviation_cost: Self::scale_duration(eff_delay, cost_sqrt),
                }
            };
            if use_stack {
                stack_buf[stack_len].write(node);
                stack_len += 1;
            } else {
                heap_buf.push(node);
            }
        }

        let nodes: &mut [Node<'a>] = if use_stack {
            // SAFETY: `stack_buf[..stack_len]` has been initialized element-by-element above,
            // and `Node<'a>` is `Copy` (no drop glue).
            unsafe {
                std::slice::from_raw_parts_mut(stack_buf.as_mut_ptr().cast::<Node<'a>>(), stack_len)
            }
        } else {
            heap_buf.as_mut_slice()
        };

        if nodes.is_empty() {
            return PoolIndices::Inline {
                buf: [0; 64],
                len: 0,
            };
        }
        nodes.sort_unstable_by(|a, b| {
            a.rtt_deviation_cost
                .cmp(&b.rtt_deviation_cost)
                .then_with(|| a.rtt_average.cmp(&b.rtt_average))
                .then_with(|| a.count_fail.cmp(&b.count_fail))
                .then_with(|| Reverse(a.count_all).cmp(&Reverse(b.count_all)))
                .then_with(|| a.tag.cmp(b.tag))
        });

        let count = self.select_least_load_count_by(nodes, |n| n.rtt_deviation_cost);
        let selected = &nodes[..count];
        if selected.len() <= STACK_CAP {
            let mut out = [0usize; STACK_CAP];
            for (i, node) in selected.iter().enumerate() {
                out[i] = node.tag_idx;
            }
            PoolIndices::Inline {
                buf: out,
                len: selected.len(),
            }
        } else {
            PoolIndices::Heap(selected.iter().map(|node| node.tag_idx).collect())
        }
    }
}

impl Balancer {
    pub fn compile<'a>(
        config: BalancerConfig,
        outbounds: impl Iterator<Item = &'a String> + Clone,
    ) -> Result<(String, Self)> {
        let mut strategy = match config.strategy {
            None => Strategy::Random,
            Some(strategy) => match strategy.kind.to_ascii_lowercase().as_str() {
                "" | "random" => Strategy::Random,
                "roundrobin" => Strategy::RoundRobin,
                "leastping" => Strategy::LeastPing,
                "leastload" => Strategy::LeastLoad(LeastLoad::compile(strategy.settings)?),
                other => bail!("unsupported balancing strategy {other}"),
            },
        };
        ensure!(!config.tag.is_empty(), "balancer without a tag");
        // As Xray (infra/conf/router.go): a balancer must select something.
        ensure!(
            !config.selector.is_empty(),
            "balancer {:?}: empty selector list",
            config.tag
        );
        // Xray allows fallbackTag pointing to an absent outbound in shared template
        // balancers; keep it only when the outbound actually exists in this config.
        let fallback: Option<Arc<str>> = Some(config.fallback_tag)
            .filter(|tag| !tag.is_empty() && outbounds.clone().any(|out| out == tag))
            .map(Arc::from);
        let tags: Box<[Arc<str>]> = selected(outbounds, &config.selector)
            .into_iter()
            .map(Arc::from)
            .collect();
        if let Strategy::LeastLoad(ref mut ll) = strategy {
            ll.precompute_tags(&tags);
        }
        let large_cache = (tags.len() > 64).then(|| Box::new(RwLock::new(None)));
        Ok((
            config.tag,
            Self {
                tags,
                strategy,
                fallback,
                next: PaddedAtomicUsize::new(0),
                has_override: AtomicBool::new(false),
                override_target: RwLock::new(None),
                cache_epoch: Instant::now(),
                pick_cache: PickCacheSlot::new(),
                large_cache,
            },
        ))
    }

    pub fn override_target(&self) -> Option<String> {
        if !self.has_override.load(Ordering::Acquire) {
            return None;
        }
        self.override_target
            .read()
            .unwrap()
            .as_deref()
            .map(str::to_owned)
    }

    pub fn set_override(&self, target: Option<String>) {
        let target: Option<Arc<str>> = target.filter(|t| !t.is_empty()).map(Arc::from);
        let has = target.is_some();
        let mut guard = self.override_target.write().unwrap();
        *guard = target;
        self.has_override.store(has, Ordering::Release);
    }

    pub fn principle_targets(
        &self,
        observer: Option<&Observer>,
        hints: Option<&HintCache>,
    ) -> Vec<String> {
        if let Some(target) = self.override_target() {
            return vec![target];
        }
        self.pick_inner(observer, hints)
            .map(|tag| vec![tag.to_string()])
            .unwrap_or_default()
    }

    /// `None` leaves the choice to the default outbound.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn pick(&self, observer: Option<&Observer>, hints: Option<&HintCache>) -> Option<String> {
        self.pick_excluding(observer, hints, &[])
    }

    /// Like [`Self::pick`], but excludes already-attempted outbound tags (used for instant failover).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn pick_excluding(
        &self,
        observer: Option<&Observer>,
        hints: Option<&HintCache>,
        excluded: &[String],
    ) -> Option<String> {
        self.pick_arc_excluding(observer, hints, excluded)
            .map(|tag| tag.to_string())
    }

    /// Zero-allocation variant of [`Self::pick`] returning a shared `Arc<str>`.
    pub fn pick_arc(
        &self,
        observer: Option<&Observer>,
        hints: Option<&HintCache>,
    ) -> Option<Arc<str>> {
        self.pick_arc_excluding(observer, hints, &[])
    }

    /// Zero-allocation variant of [`Self::pick_excluding`] returning a shared `Arc<str>`.
    pub fn pick_arc_excluding(
        &self,
        observer: Option<&Observer>,
        hints: Option<&HintCache>,
        excluded: &[String],
    ) -> Option<Arc<str>> {
        if self.has_override.load(Ordering::Acquire)
            && let Some(target) = self.override_target.read().unwrap().clone()
            && !excluded.iter().any(|e| e.as_str() == target.as_ref())
        {
            return Some(target);
        }
        self.pick_inner_excluding(observer, hints, excluded)
            .cloned()
    }

    /// Returns true if this balancer has at least one candidate outside `excluded`.
    pub fn has_alternative(&self, excluded: &[String]) -> bool {
        self.tags
            .iter()
            .any(|t| !excluded.iter().any(|e| e.as_str() == t.as_ref()))
            || self
                .fallback
                .as_ref()
                .is_some_and(|fb| !excluded.iter().any(|e| e.as_str() == fb.as_ref()))
    }

    fn pick_inner(
        &self,
        observer: Option<&Observer>,
        hints: Option<&HintCache>,
    ) -> Option<&Arc<str>> {
        self.pick_inner_excluding(observer, hints, &[])
    }

    #[inline]
    fn pick_from_slice(&self, pool: &[usize]) -> Option<&Arc<str>> {
        match pool.len() {
            0 => None,
            1 => {
                if matches!(self.strategy, Strategy::RoundRobin) {
                    let _ = self.next.fetch_add(1, Relaxed);
                }
                Some(&self.tags[pool[0]])
            }
            len => {
                let index = match &self.strategy {
                    Strategy::RoundRobin => self.next.fetch_add(1, Relaxed),
                    _ => fast_rand_usize(),
                };
                Some(&self.tags[pool[index % len]])
            }
        }
    }

    #[inline]
    fn pick_from_mask(&self, mask: u64) -> Option<&Arc<str>> {
        if mask == 0 {
            return None;
        }
        let count = mask.count_ones() as usize;
        if count == 1 {
            if matches!(self.strategy, Strategy::RoundRobin) {
                let _ = self.next.fetch_add(1, Relaxed);
            }
            return Some(&self.tags[mask.trailing_zeros() as usize]);
        }
        let pick = match &self.strategy {
            Strategy::RoundRobin => self.next.fetch_add(1, Relaxed) % count,
            _ => fast_rand_usize() % count,
        };
        Some(&self.tags[nth_set_bit(mask, pick)])
    }

    fn compute_pool(
        &self,
        observer: Option<&Observer>,
        hints_guard: Option<&HintCacheReadGuard<'_>>,
        excluded: &[String],
        now: &mut LazyNow,
        meta: &mut CacheMeta,
    ) -> PoolIndices {
        let is_excluded = |tag: &str| excluded.iter().any(|e| e.as_str() == tag);
        match &self.strategy {
            Strategy::LeastPing => {
                let mut best: Option<(Duration, usize)> = None;
                if let Some(obs) = observer {
                    for (idx, tag) in self.tags.iter().enumerate() {
                        let tag_str = tag.as_ref();
                        if is_excluded(tag_str) {
                            continue;
                        }
                        let Some(health) = obs.status_lazy(tag_str, now, meta) else {
                            continue;
                        };
                        if !health.alive {
                            continue;
                        }
                        let effective = hints_guard
                            .map_or(health.delay, |h| h.effective_delay(tag_str, health.delay));
                        if best.is_none_or(|(best_delay, _)| effective < best_delay) {
                            best = Some((effective, idx));
                        }
                    }
                }
                let mut buf = [0usize; 64];
                let len = if let Some((_, idx)) = best {
                    buf[0] = idx;
                    1
                } else {
                    0
                };
                PoolIndices::Inline { buf, len }
            }
            Strategy::LeastLoad(settings) => {
                settings.select_pool_lazy(&self.tags, observer, hints_guard, excluded, now, meta)
            }
            Strategy::Random | Strategy::RoundRobin => {
                // Single-pass lexicographic 3-bit tier selection matching the 3 sequential
                // preferences: (!evicted, !spiking, !overloaded).
                let mut stack_buf = [0usize; 64];
                let mut stack_len = 0usize;
                let mut heap_buf: Vec<usize> = Vec::new();
                let use_stack = self.tags.len() <= stack_buf.len();
                let mut best_tier = u8::MAX;
                let check_dead = self.fallback.is_some();

                for (idx, tag) in self.tags.iter().enumerate() {
                    let tag = tag.as_ref();
                    if is_excluded(tag) {
                        continue;
                    }
                    let (dead, evicted, spiking) = match observer {
                        Some(obs) => {
                            let flags = obs.candidate_flags_lazy(tag, now, check_dead, meta);
                            (flags.dead, flags.evicted, flags.spiking)
                        }
                        None => (false, false, false),
                    };
                    // Dead outbounds are skipped only when there is somewhere to fall back.
                    if check_dead && dead {
                        continue;
                    }
                    let e_bits = (evicted as u8) << 2;
                    if e_bits > best_tier {
                        continue;
                    }
                    let es_bits = e_bits | ((spiking as u8) << 1);
                    if es_bits > best_tier {
                        continue;
                    }
                    let o_bit = hints_guard.is_some_and(|h| h.is_overloaded_or_draining(tag)) as u8;
                    let tier = es_bits | o_bit;
                    if tier < best_tier {
                        best_tier = tier;
                        if use_stack {
                            stack_buf[0] = idx;
                            stack_len = 1;
                        } else {
                            heap_buf.clear();
                            heap_buf.push(idx);
                        }
                    } else if tier == best_tier {
                        if use_stack {
                            stack_buf[stack_len] = idx;
                            stack_len += 1;
                        } else {
                            heap_buf.push(idx);
                        }
                    }
                }
                if use_stack {
                    PoolIndices::Inline {
                        buf: stack_buf,
                        len: stack_len,
                    }
                } else {
                    PoolIndices::Heap(heap_buf)
                }
            }
        }
    }

    fn pick_inner_excluding(
        &self,
        observer: Option<&Observer>,
        hints: Option<&HintCache>,
        excluded: &[String],
    ) -> Option<&Arc<str>> {
        let is_excluded = |tag: &str| excluded.iter().any(|e| e.as_str() == tag);
        if self.tags.is_empty() {
            return self
                .fallback
                .as_ref()
                .filter(|fb| !is_excluded(fb.as_ref()));
        }

        let has_hints = hints.is_some_and(|h| h.has_entries());

        // Fast path: no observer and no active hints — zero `Instant::now()` calls.
        if observer.is_none() && !has_hints {
            return match &self.strategy {
                Strategy::LeastPing | Strategy::LeastLoad(_) => self
                    .fallback
                    .as_ref()
                    .filter(|fb| !is_excluded(fb.as_ref())),
                Strategy::Random | Strategy::RoundRobin => {
                    if excluded.is_empty() {
                        let len = self.tags.len();
                        if len == 1 {
                            if matches!(self.strategy, Strategy::RoundRobin) {
                                let _ = self.next.fetch_add(1, Relaxed);
                            }
                            return Some(&self.tags[0]);
                        }
                        let index = match &self.strategy {
                            Strategy::RoundRobin => self.next.fetch_add(1, Relaxed),
                            _ => fast_rand_usize(),
                        };
                        return Some(&self.tags[index % len]);
                    }
                    let mut now = LazyNow::new();
                    let mut meta = CacheMeta::default();
                    let pool = self.compute_pool(None, None, excluded, &mut now, &mut meta);
                    self.pick_from_slice(pool.as_slice()).or_else(|| {
                        self.fallback
                            .as_ref()
                            .filter(|fb| !is_excluded(fb.as_ref()))
                    })
                }
            };
        }

        let mut now = LazyNow::new();

        // Version-stamped O(1) pick pool cache when no exclusions and no active hints.
        if excluded.is_empty()
            && !has_hints
            && let Some(obs) = observer
        {
            let obs_key = obs.cache_key();
            let obs_ver = obs.version();

            if self.tags.len() <= 64 {
                if let Some(mask) =
                    self.pick_cache
                        .try_load(obs_key, obs_ver, self.cache_epoch, &mut now)
                {
                    return self.pick_from_mask(mask).or(self.fallback.as_ref());
                }
                let mut meta = CacheMeta::default();
                let pool = self.compute_pool(Some(obs), None, &[], &mut now, &mut meta);
                if !meta.has_active_spike && obs.version() == obs_ver {
                    let exp_ns = meta
                        .expires_at
                        .map_or(TS_NONE, |t| instant_to_offset_ns(self.cache_epoch, t));
                    self.pick_cache
                        .store(obs_key, obs_ver, exp_ns, pool.to_mask());
                }
                return self
                    .pick_from_slice(pool.as_slice())
                    .or(self.fallback.as_ref());
            } else if let Some(large) = self.large_cache.as_deref() {
                let cached_pick = {
                    let guard = large.read().unwrap();
                    if let Some(cached) = guard.as_ref()
                        && cached.obs_key == obs_key
                        && cached.obs_version == obs_ver
                        && cached.expires_at.is_none_or(|exp| now.get() <= exp)
                    {
                        Some(self.pick_from_slice(&cached.pool))
                    } else {
                        None
                    }
                };
                if let Some(picked) = cached_pick {
                    return picked.or(self.fallback.as_ref());
                }
                let mut meta = CacheMeta::default();
                let pool = self.compute_pool(Some(obs), None, &[], &mut now, &mut meta);
                let picked = self.pick_from_slice(pool.as_slice());
                if !meta.has_active_spike
                    && obs.version() == obs_ver
                    && let Ok(mut guard) = large.try_write()
                {
                    let should_update = match guard.as_ref() {
                        Some(cur) if cur.obs_key == obs_key => {
                            if cur.obs_version > obs_ver {
                                false
                            } else if cur.obs_version == obs_ver {
                                match (cur.expires_at, meta.expires_at) {
                                    (None, _) => false,
                                    (Some(_), None) => true,
                                    (Some(cur_exp), Some(new_exp)) => new_exp > cur_exp,
                                }
                            } else {
                                true
                            }
                        }
                        _ => true,
                    };
                    if should_update {
                        *guard = Some(LargePickCache {
                            obs_key,
                            obs_version: obs_ver,
                            expires_at: meta.expires_at,
                            pool: pool.into_boxed_slice(),
                        });
                    }
                }
                return picked.or(self.fallback.as_ref());
            }
        }

        let hints_guard = if has_hints {
            hints.and_then(|h| h.read_at(now.get().into_std()))
        } else {
            None
        };
        let mut meta = CacheMeta::default();
        let pool = self.compute_pool(
            observer,
            hints_guard.as_ref(),
            excluded,
            &mut now,
            &mut meta,
        );
        self.pick_from_slice(pool.as_slice()).or_else(|| {
            self.fallback
                .as_ref()
                .filter(|fb| !is_excluded(fb.as_ref()))
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ObservatoryConfig {
    #[serde(default)]
    subject_selector: StringList,
    #[serde(default, alias = "probeURL")]
    probe_url: String,
    #[serde(default)]
    probe_interval: String,
    #[serde(default)]
    enable_concurrency: bool,
}

const OBS_UNTESTED: u64 = 0;
const OBS_FAILED: u64 = 1;

#[inline]
fn encode_obs_status(delay: Option<Duration>) -> u64 {
    match delay {
        None => OBS_FAILED,
        Some(d) => {
            let nanos = d.as_nanos().min((u64::MAX - 2) as u128) as u64;
            2 + nanos
        }
    }
}

#[inline]
fn decode_obs_status(raw: u64) -> Option<Option<Duration>> {
    match raw {
        OBS_UNTESTED => None,
        OBS_FAILED => Some(None),
        v => Some(Some(Duration::from_nanos(v - 2))),
    }
}

pub struct Observatory {
    id: u64,
    version: AtomicU64,
    tags: Vec<String>,
    url: String,
    interval: Duration,
    concurrent: bool,
    /// Sorted lock-free status slots for known tags (`0` = Untested, `1` = Failed, `2 + ns` = Ok).
    slots: Box<[(Box<str>, AtomicU64)]>,
    has_extra: AtomicBool,
    /// Fallback map for any dynamically recorded tag outside `slots`.
    extra: RwLock<HashMap<String, Option<Duration>>>,
    reactive: ReactiveTracker,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BurstObservatoryConfig {
    #[serde(default)]
    subject_selector: StringList,
    #[serde(alias = "pingConfig")]
    ping_config: PingConfig,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PingConfig {
    #[serde(default)]
    destination: String,
    #[serde(default)]
    connectivity: String,
    #[serde(default)]
    interval: String,
    #[serde(default, alias = "samplingCount")]
    sampling: usize,
    #[serde(default)]
    timeout: String,
    #[serde(default)]
    http_method: String,
}

#[derive(Clone, Copy)]
enum PingEntry {
    Untested,
    Failed { at: Instant },
    Ok { at: Instant, rtt: Duration },
}

struct HealthPingRtts {
    idx: usize,
    validity: Duration,
    entries: Vec<PingEntry>,
    cached_health: OutboundHealth,
    valid_until: Option<Instant>,
}

impl HealthPingRtts {
    fn new(cap: usize, validity: Duration) -> Self {
        Self {
            idx: cap.saturating_sub(1),
            validity,
            entries: vec![PingEntry::Untested; cap],
            cached_health: OutboundHealth {
                alive: false,
                delay: Duration::ZERO,
                health_ping: Some(HealthStats {
                    all: 0,
                    fail: 0,
                    average: Duration::ZERO,
                    deviation: Duration::ZERO,
                }),
            },
            valid_until: None,
        }
    }

    fn put(&mut self, now: Instant, sample: Option<Duration>) {
        if self.entries.is_empty() {
            return;
        }
        self.idx = (self.idx + 1) % self.entries.len();
        self.entries[self.idx] = match sample {
            Some(rtt) => PingEntry::Ok { at: now, rtt },
            None => PingEntry::Failed { at: now },
        };
        let (health, valid_until) = self.compute_stats(now);
        self.cached_health = health;
        self.valid_until = valid_until;
    }

    fn compute_stats(&self, now: Instant) -> (OutboundHealth, Option<Instant>) {
        let mut fail = 0usize;
        let mut cnt = 0usize;
        let mut sum_nanos = 0u128;
        let mut earliest_expiry: Option<Instant> = None;
        for &entry in &self.entries {
            match entry {
                PingEntry::Untested => {}
                PingEntry::Failed { at } => {
                    if now.saturating_duration_since(at) <= self.validity {
                        fail += 1;
                        if let Some(exp) = at.checked_add(self.validity) {
                            earliest_expiry = Some(match earliest_expiry {
                                Some(cur) => cur.min(exp),
                                None => exp,
                            });
                        }
                    }
                }
                PingEntry::Ok { at, rtt } => {
                    if now.saturating_duration_since(at) <= self.validity {
                        sum_nanos += rtt.as_nanos();
                        cnt += 1;
                        if let Some(exp) = at.checked_add(self.validity) {
                            earliest_expiry = Some(match earliest_expiry {
                                Some(cur) => cur.min(exp),
                                None => exp,
                            });
                        }
                    }
                }
            }
        }
        let all = cnt + fail;
        if cnt == 0 {
            return (
                OutboundHealth {
                    alive: false,
                    delay: Duration::ZERO,
                    health_ping: Some(HealthStats {
                        all,
                        fail,
                        average: Duration::ZERO,
                        deviation: Duration::ZERO,
                    }),
                },
                earliest_expiry,
            );
        }
        let avg_nanos = sum_nanos / cnt as u128;
        let std_nanos = if cnt < 2 {
            // Matching Xray's HealthPingRTTS: single sample assumes half of average as deviation
            // so 1-sample nodes do not look artificially zero-jitter before more rounds complete.
            (avg_nanos / 2) as f64
        } else {
            let avg_f = avg_nanos as f64;
            let mut sum_sq = 0.0f64;
            for &entry in &self.entries {
                if let PingEntry::Ok { at, rtt } = entry
                    && now.saturating_duration_since(at) <= self.validity
                {
                    let diff = rtt.as_nanos() as f64 - avg_f;
                    sum_sq += diff * diff;
                }
            }
            (sum_sq / cnt as f64).sqrt()
        };
        let average = Duration::from_nanos(avg_nanos.min(u64::MAX as u128) as u64);
        let deviation = Duration::from_nanos(std_nanos.min(u64::MAX as f64) as u64);
        (
            OutboundHealth {
                alive: true,
                delay: average,
                health_ping: Some(HealthStats {
                    all,
                    fail,
                    average,
                    deviation,
                }),
            },
            earliest_expiry,
        )
    }

    #[cfg(test)]
    #[inline]
    fn stats(&self, now: Instant) -> OutboundHealth {
        if self.valid_until.is_none_or(|t| now <= t) {
            return self.cached_health;
        }
        self.compute_stats(now).0
    }
}

#[repr(align(64))]
struct BurstSnapshot {
    /// Seqlock counter: `0` = unpopulated, odd = write in progress, even >= 2 = published snapshot.
    seq: AtomicU64,
    /// Signed ns offset from `BurstObservatory::epoch` (`TS_NONE` = valid indefinitely).
    valid_until_ns: AtomicI64,
    /// Cached `average` (which also equals `delay`) in nanoseconds.
    avg_ns: AtomicU64,
    /// Cached `deviation` in nanoseconds.
    dev_ns: AtomicU64,
    /// Cached `HealthStats::all`.
    all: AtomicUsize,
    /// Cached `HealthStats::fail`.
    fail: AtomicUsize,
    /// Cached `OutboundHealth::alive`.
    alive: AtomicBool,
}

impl BurstSnapshot {
    fn new() -> Self {
        Self {
            seq: AtomicU64::new(0),
            valid_until_ns: AtomicI64::new(TS_NONE),
            avg_ns: AtomicU64::new(0),
            dev_ns: AtomicU64::new(0),
            all: AtomicUsize::new(0),
            fail: AtomicUsize::new(0),
            alive: AtomicBool::new(false),
        }
    }
}

#[repr(align(64))]
struct BurstSlot {
    snap: BurstSnapshot,
    rtts: Mutex<Option<HealthPingRtts>>,
}

impl BurstSlot {
    fn new() -> Self {
        Self {
            snap: BurstSnapshot::new(),
            rtts: Mutex::new(None),
        }
    }

    /// Publishes `health` and `valid_until` into the all-atomic seqlock snapshot.
    /// Caller MUST hold `self.rtts` so writers are strictly serialized.
    fn publish_locked(&self, epoch: Instant, health: OutboundHealth, valid_until: Option<Instant>) {
        let valid_until_ns = match valid_until {
            Some(t) => instant_to_offset_ns(epoch, t),
            None => TS_NONE,
        };
        let hp = health.health_ping.unwrap_or(HealthStats {
            all: 0,
            fail: 0,
            average: health.delay,
            deviation: Duration::ZERO,
        });
        let avg_ns = hp.average.as_nanos().min(u64::MAX as u128) as u64;
        let dev_ns = hp.deviation.as_nanos().min(u64::MAX as u128) as u64;

        let s = self.snap.seq.load(Relaxed);
        self.snap.seq.store(s.wrapping_add(1), Relaxed);
        std::sync::atomic::fence(Ordering::Release);

        self.snap.valid_until_ns.store(valid_until_ns, Relaxed);
        self.snap.avg_ns.store(avg_ns, Relaxed);
        self.snap.dev_ns.store(dev_ns, Relaxed);
        self.snap.all.store(hp.all, Relaxed);
        self.snap.fail.store(hp.fail, Relaxed);
        self.snap.alive.store(health.alive, Relaxed);

        let next = s.wrapping_add(2);
        self.snap
            .seq
            .store(if next == 0 { 2 } else { next }, Ordering::Release);
    }

    fn put(
        &self,
        epoch: Instant,
        now: Instant,
        sample: Option<Duration>,
        sampling: usize,
        validity: Duration,
    ) {
        let mut guard = self.rtts.lock().unwrap();
        let rtts = guard.get_or_insert_with(|| HealthPingRtts::new(sampling, validity));
        rtts.put(now, sample);
        let health = rtts.cached_health;
        let valid_until = rtts.valid_until;
        self.publish_locked(epoch, health, valid_until);
    }

    #[cfg(test)]
    fn replace_rtts(&self, epoch: Instant, rtts: HealthPingRtts) {
        let mut guard = self.rtts.lock().unwrap();
        let health = rtts.cached_health;
        let valid_until = rtts.valid_until;
        *guard = Some(rtts);
        self.publish_locked(epoch, health, valid_until);
    }

    #[inline]
    fn stats_with_expiry_lazy(
        &self,
        epoch: Instant,
        now: &mut LazyNow,
    ) -> Option<(OutboundHealth, Option<Instant>)> {
        let (health, valid_until_ns) = loop {
            let s1 = self.snap.seq.load(Ordering::Acquire);
            if s1 == 0 {
                return None;
            }
            if s1 & 1 != 0 {
                std::hint::spin_loop();
                continue;
            }
            let valid_until_ns = self.snap.valid_until_ns.load(Relaxed);
            let avg_ns = self.snap.avg_ns.load(Relaxed);
            let dev_ns = self.snap.dev_ns.load(Relaxed);
            let all = self.snap.all.load(Relaxed);
            let fail = self.snap.fail.load(Relaxed);
            let alive = self.snap.alive.load(Relaxed);

            std::sync::atomic::fence(Ordering::Acquire);
            let s2 = self.snap.seq.load(Relaxed);
            if s1 == s2 {
                let average = Duration::from_nanos(avg_ns);
                let health = OutboundHealth {
                    alive,
                    delay: average,
                    health_ping: Some(HealthStats {
                        all,
                        fail,
                        average,
                        deviation: Duration::from_nanos(dev_ns),
                    }),
                };
                break (health, valid_until_ns);
            }
            std::hint::spin_loop();
        };

        if valid_until_ns == TS_NONE {
            return Some((health, None));
        }
        let cur_now = now.get();
        let now_ns = instant_to_offset_ns(epoch, cur_now);
        if now_ns <= valid_until_ns {
            return Some((health, Some(offset_ns_to_instant(epoch, valid_until_ns))));
        }

        self.refresh_with_expiry_at(epoch, cur_now)
    }

    #[cold]
    fn refresh_with_expiry_at(
        &self,
        epoch: Instant,
        now: Instant,
    ) -> Option<(OutboundHealth, Option<Instant>)> {
        let mut guard = self.rtts.lock().unwrap();
        let rtts = guard.as_mut()?;
        if rtts.valid_until.is_none_or(|t| now <= t) {
            return Some((rtts.cached_health, rtts.valid_until));
        }
        let (health, valid_until) = rtts.compute_stats(now);
        rtts.cached_health = health;
        rtts.valid_until = valid_until;
        self.publish_locked(epoch, health, valid_until);
        Some((health, valid_until))
    }
}

enum BurstSlotRef<'a> {
    Static(&'a BurstSlot),
    Extra(Arc<BurstSlot>),
}

impl Deref for BurstSlotRef<'_> {
    type Target = BurstSlot;

    #[inline]
    fn deref(&self) -> &BurstSlot {
        match self {
            Self::Static(slot) => slot,
            Self::Extra(slot) => slot,
        }
    }
}

pub struct BurstObservatory {
    id: u64,
    version: AtomicU64,
    tags: Vec<String>,
    destination: String,
    connectivity: String,
    interval: Duration,
    sampling: usize,
    timeout: Duration,
    http_method: String,
    validity: Duration,
    epoch: Instant,
    /// Sorted lock-free seqlock slots for known tags matching `subjectSelector`.
    slots: Box<[(Box<str>, BurstSlot)]>,
    has_extra: AtomicBool,
    /// Fallback map for any dynamically recorded tag outside `slots`.
    extra: RwLock<HashMap<Box<str>, Arc<BurstSlot>>>,
    reactive: ReactiveTracker,
}

impl BurstObservatory {
    pub fn new(config: BurstObservatoryConfig, outbounds: &[String]) -> Result<Self> {
        let destination = config.ping_config.destination.trim();
        let destination = if destination.is_empty() {
            BURST_PROBE_URL.to_owned()
        } else {
            destination.to_owned()
        };
        let connectivity = config.ping_config.connectivity.trim().to_owned();
        let interval = match config.ping_config.interval.as_str() {
            "" => DEFAULT_BURST_INTERVAL,
            text => {
                let parsed = duration(text)
                    .with_context(|| format!("invalid burstObservatory interval {text:?}"))?;
                if parsed.is_zero() {
                    DEFAULT_BURST_INTERVAL
                } else {
                    parsed.max(MIN_BURST_INTERVAL)
                }
            }
        };
        let sampling = if config.ping_config.sampling == 0 {
            10
        } else {
            config.ping_config.sampling
        };
        let probe_timeout = match config.ping_config.timeout.as_str() {
            "" => PROBE_TIMEOUT,
            text => duration(text)
                .filter(|d| !d.is_zero())
                .unwrap_or(PROBE_TIMEOUT),
        };
        let http_method = {
            let trimmed = config.ping_config.http_method.trim();
            if trimmed.is_empty() {
                "HEAD".to_owned()
            } else {
                ensure!(
                    trimmed.bytes().all(|b| b.is_ascii_alphanumeric()),
                    "invalid burstObservatory httpMethod"
                );
                trimmed.to_ascii_uppercase()
            }
        };
        let validity =
            interval.saturating_mul(u32::try_from(sampling.saturating_mul(2)).unwrap_or(u32::MAX));
        let tags = selected(outbounds.iter(), &config.subject_selector);
        let mut unique: Vec<&str> = tags.iter().map(String::as_str).collect();
        unique.sort_unstable();
        unique.dedup();
        let slots: Box<[(Box<str>, BurstSlot)]> = unique
            .into_iter()
            .map(|t| (Box::<str>::from(t), BurstSlot::new()))
            .collect();
        let reactive = ReactiveTracker::for_tags(&tags);
        Ok(Self {
            id: next_observer_id(),
            version: AtomicU64::new(1),
            tags,
            destination,
            connectivity,
            interval,
            sampling,
            timeout: probe_timeout,
            http_method,
            validity,
            epoch: Instant::now(),
            slots,
            has_extra: AtomicBool::new(false),
            extra: RwLock::default(),
            reactive,
        })
    }

    #[inline]
    fn version(&self) -> u64 {
        self.version
            .load(Ordering::Acquire)
            .wrapping_add(self.reactive.version())
    }

    #[inline]
    fn slot_for(&self, tag: &str) -> (Option<usize>, Option<BurstSlotRef<'_>>) {
        if let Ok(idx) = self.slots.binary_search_by(|(t, _)| t.as_ref().cmp(tag)) {
            return (Some(idx), Some(BurstSlotRef::Static(&self.slots[idx].1)));
        }
        if !self.has_extra.load(Ordering::Acquire) {
            return (None, None);
        }
        let slot = self
            .extra
            .read()
            .unwrap()
            .get(tag)
            .cloned()
            .map(BurstSlotRef::Extra);
        (None, slot)
    }

    #[inline]
    fn get_or_insert_slot(&self, tag: &str) -> BurstSlotRef<'_> {
        if let Ok(idx) = self.slots.binary_search_by(|(t, _)| t.as_ref().cmp(tag)) {
            return BurstSlotRef::Static(&self.slots[idx].1);
        }
        if self.has_extra.load(Ordering::Acquire)
            && let Some(slot) = self.extra.read().unwrap().get(tag).cloned()
        {
            return BurstSlotRef::Extra(slot);
        }
        let mut extra = self.extra.write().unwrap();
        let slot = if let Some(existing) = extra.get(tag) {
            existing.clone()
        } else {
            let created = Arc::new(BurstSlot::new());
            extra.insert(Box::<str>::from(tag), created.clone());
            created
        };
        self.has_extra.store(true, Ordering::Release);
        BurstSlotRef::Extra(slot)
    }

    #[inline]
    fn spike_penalty_at(&self, tag: &str, now: Instant) -> Duration {
        self.reactive.spike_penalty_at(tag, now)
    }

    fn candidate_state_lazy(
        &self,
        tag: &str,
        now: &mut LazyNow,
        check_status: bool,
        meta: &mut CacheMeta,
    ) -> (Option<bool>, bool, bool, bool) {
        let slot_idx = self
            .slots
            .binary_search_by(|(t, _)| t.as_ref().cmp(tag))
            .ok();
        let in_tags = slot_idx.is_some();
        let reactive_slot = self.reactive.slot_at_hint(tag, slot_idx);
        let evicted = reactive_slot
            .as_ref()
            .is_some_and(|s| s.evicted.load(Ordering::Acquire));
        let spiking = reactive_slot
            .as_ref()
            .is_some_and(|s| !self.reactive.spike_penalty_for_slot_lazy(s, now).is_zero());
        if spiking {
            meta.has_active_spike = true;
        }
        let alive = if !check_status {
            None
        } else if evicted {
            Some(false)
        } else if let Some(idx) = slot_idx {
            self.slots[idx]
                .1
                .stats_with_expiry_lazy(self.epoch, now)
                .map(|(h, exp)| {
                    meta.fold_expiry(exp);
                    h.alive
                })
        } else if self.has_extra.load(Ordering::Acquire) {
            self.extra
                .read()
                .unwrap()
                .get(tag)
                .cloned()
                .and_then(|slot| slot.stats_with_expiry_lazy(self.epoch, now))
                .map(|(h, exp)| {
                    meta.fold_expiry(exp);
                    h.alive
                })
        } else {
            None
        };
        (alive, evicted, spiking, in_tags)
    }

    #[cfg(test)]
    fn status_at(&self, tag: &str, now: Instant) -> Option<OutboundHealth> {
        let mut lazy = LazyNow::from_instant(now);
        let mut meta = CacheMeta::default();
        self.status_lazy(tag, &mut lazy, &mut meta)
    }

    fn status_lazy(
        &self,
        tag: &str,
        now: &mut LazyNow,
        meta: &mut CacheMeta,
    ) -> Option<OutboundHealth> {
        let (slot_idx, burst_slot) = self.slot_for(tag);
        let reactive_slot = self.reactive.slot_at_hint(tag, slot_idx);
        let evicted = reactive_slot
            .as_ref()
            .is_some_and(|s| s.evicted.load(Ordering::Acquire));
        let base = burst_slot.and_then(|slot| slot.stats_with_expiry_lazy(self.epoch, now));
        match base {
            Some((mut health, exp)) => {
                if evicted {
                    health.alive = false;
                } else {
                    meta.fold_expiry(exp);
                    if health.alive
                        && let Some(rslot) = reactive_slot.as_ref()
                    {
                        let penalty = self.reactive.spike_penalty_for_slot_lazy(rslot, now);
                        if !penalty.is_zero() {
                            meta.has_active_spike = true;
                            health.delay = health.delay.saturating_add(penalty);
                            if let Some(hp) = &mut health.health_ping {
                                hp.average = hp.average.saturating_add(penalty);
                                hp.deviation = hp.deviation.saturating_add(penalty);
                            }
                        }
                    }
                }
                Some(health)
            }
            None if evicted => Some(OutboundHealth {
                alive: false,
                delay: Duration::ZERO,
                health_ping: None,
            }),
            None => None,
        }
    }

    pub(crate) fn record(&self, tag: String, sample: Option<Duration>) {
        let now = Instant::now();
        match sample {
            Some(rtt) => self.reactive.record_probe_success_at(&tag, rtt, now),
            None => self.reactive.record_failure_at(&tag, now, self.interval),
        }
        let slot = self.get_or_insert_slot(&tag);
        slot.put(self.epoch, now, sample, self.sampling, self.validity);
        self.version.fetch_add(1, Ordering::Release);
    }
}

/// Go durations as configs write them: `"30s"`, `"1m30s"`, `"500ms"`, `"1.5s"`, `"-10ms"`, `"0"`.
fn parse_signed_duration(text: &str) -> Option<i128> {
    if text.is_empty() {
        return None;
    }
    let (neg, mut rest) = if let Some(r) = text.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = text.strip_prefix('+') {
        (false, r)
    } else {
        (false, text)
    };
    if rest == "0" {
        return Some(0);
    }
    if rest.is_empty() {
        return None;
    }
    let mut total: i128 = 0;
    while !rest.is_empty() {
        let mut num_end = 0;
        let mut seen_dot = false;
        let mut seen_digit = false;
        for (idx, ch) in rest.char_indices() {
            if ch.is_ascii_digit() {
                seen_digit = true;
                num_end = idx + 1;
            } else if ch == '.' && !seen_dot {
                seen_dot = true;
                num_end = idx + 1;
            } else {
                break;
            }
        }
        if !seen_digit || num_end == rest.len() {
            return None;
        }
        let num_str = &rest[..num_end];
        rest = &rest[num_end..];
        let unit_end = rest
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(rest.len());
        let unit_ns: i128 = match &rest[..unit_end] {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60 * 1_000_000_000,
            "h" => 3_600 * 1_000_000_000,
            _ => return None,
        };
        rest = &rest[unit_end..];

        let (whole_str, frac_str) = num_str.split_once('.').unwrap_or((num_str, ""));
        let whole: i128 = if whole_str.is_empty() {
            0
        } else {
            whole_str.parse().ok()?
        };
        let mut part = whole.checked_mul(unit_ns)?;
        if !frac_str.is_empty() {
            let mut scale = unit_ns;
            let mut frac_val: i128 = 0;
            for b in frac_str.bytes() {
                scale /= 10;
                if scale == 0 {
                    break;
                }
                frac_val = frac_val.checked_add(i128::from(b - b'0') * scale)?;
            }
            part = part.checked_add(frac_val)?;
        }
        total = total.checked_add(part)?;
    }
    Some(if neg { -total } else { total })
}

fn duration(text: &str) -> Option<Duration> {
    let nanos = parse_signed_duration(text)?;
    u64::try_from(nanos).ok().map(Duration::from_nanos)
}

impl Observatory {
    pub fn new(config: ObservatoryConfig, outbounds: &[String]) -> Self {
        let tags = selected(outbounds.iter(), &config.subject_selector);
        let mut unique: Vec<&str> = tags.iter().map(String::as_str).collect();
        unique.sort_unstable();
        unique.dedup();
        let slots: Box<[(Box<str>, AtomicU64)]> = unique
            .into_iter()
            .map(|t| (Box::<str>::from(t), AtomicU64::new(OBS_UNTESTED)))
            .collect();
        let reactive = ReactiveTracker::for_tags(&tags);
        Self {
            id: next_observer_id(),
            version: AtomicU64::new(1),
            tags,
            url: if config.probe_url.is_empty() {
                PROBE_URL.into()
            } else {
                config.probe_url
            },
            interval: duration(&config.probe_interval)
                .filter(|interval| !interval.is_zero())
                .unwrap_or(Duration::from_secs(10)),
            concurrent: config.enable_concurrency,
            slots,
            has_extra: AtomicBool::new(false),
            extra: RwLock::default(),
            reactive,
        }
    }

    #[inline]
    fn version(&self) -> u64 {
        self.version
            .load(Ordering::Acquire)
            .wrapping_add(self.reactive.version())
    }

    fn set_status(&self, tag: &str, delay: Option<Duration>) {
        if let Ok(idx) = self.slots.binary_search_by(|(t, _)| t.as_ref().cmp(tag)) {
            self.slots[idx]
                .1
                .store(encode_obs_status(delay), Ordering::Release);
            self.version.fetch_add(1, Ordering::Release);
            return;
        }
        self.extra.write().unwrap().insert(tag.to_owned(), delay);
        self.has_extra.store(true, Ordering::Release);
        self.version.fetch_add(1, Ordering::Release);
    }

    #[inline]
    fn spike_penalty_at(&self, tag: &str, now: Instant) -> Duration {
        self.reactive.spike_penalty_at(tag, now)
    }

    fn candidate_state_lazy(
        &self,
        tag: &str,
        now: &mut LazyNow,
        check_status: bool,
        meta: &mut CacheMeta,
    ) -> (Option<bool>, bool, bool, bool) {
        let slot_idx = self
            .slots
            .binary_search_by(|(t, _)| t.as_ref().cmp(tag))
            .ok();
        let in_tags = slot_idx.is_some();
        let reactive_slot = self.reactive.slot_at_hint(tag, slot_idx);
        let evicted = reactive_slot
            .as_ref()
            .is_some_and(|s| s.evicted.load(Ordering::Acquire));
        let spiking = reactive_slot
            .as_ref()
            .is_some_and(|s| !self.reactive.spike_penalty_for_slot_lazy(s, now).is_zero());
        if spiking {
            meta.has_active_spike = true;
        }
        let alive = if !check_status {
            None
        } else if evicted {
            Some(false)
        } else {
            let raw = if let Some(idx) = slot_idx {
                decode_obs_status(self.slots[idx].1.load(Ordering::Acquire))
            } else if self.has_extra.load(Ordering::Acquire) {
                self.extra.read().unwrap().get(tag).copied()
            } else {
                None
            };
            raw.map(|delay| delay.is_some())
        };
        (alive, evicted, spiking, in_tags)
    }

    fn status_lazy(
        &self,
        tag: &str,
        now: &mut LazyNow,
        meta: &mut CacheMeta,
    ) -> Option<OutboundHealth> {
        let slot_idx = self
            .slots
            .binary_search_by(|(t, _)| t.as_ref().cmp(tag))
            .ok();
        let reactive_slot = self.reactive.slot_at_hint(tag, slot_idx);
        if reactive_slot
            .as_ref()
            .is_some_and(|s| s.evicted.load(Ordering::Acquire))
        {
            return Some(OutboundHealth {
                alive: false,
                delay: Duration::ZERO,
                health_ping: None,
            });
        }
        let raw = if let Some(idx) = slot_idx {
            decode_obs_status(self.slots[idx].1.load(Ordering::Acquire))
        } else if self.has_extra.load(Ordering::Acquire) {
            self.extra.read().unwrap().get(tag).copied()
        } else {
            None
        };
        raw.map(|delay| match delay {
            Some(delay) => {
                let penalty = reactive_slot.as_ref().map_or(Duration::ZERO, |s| {
                    self.reactive.spike_penalty_for_slot_lazy(s, now)
                });
                if !penalty.is_zero() {
                    meta.has_active_spike = true;
                }
                OutboundHealth {
                    alive: true,
                    delay: delay.saturating_add(penalty),
                    health_ping: None,
                }
            }
            None => OutboundHealth {
                alive: false,
                delay: Duration::ZERO,
                health_ping: None,
            },
        })
    }

    pub(crate) fn record(&self, tag: String, result: Result<Duration>) {
        let now = Instant::now();
        match &result {
            Ok(rtt) => self.reactive.record_probe_success_at(&tag, *rtt, now),
            Err(error) => {
                crate::log::warn(
                    "app/observatory",
                    &format!("outbound {tag} failed its probe: {error:#}"),
                );
                self.reactive.record_failure_at(&tag, now, self.interval);
            }
        }
        self.set_status(&tag, result.ok());
    }
}

/// Supervises observatory probing across hot-reloads: whenever the router swaps
/// its `Observer` (added, modified, or removed), the probe loop restarts cleanly.
pub async fn observe_supervise(
    backend: Arc<Backend>,
    traffic: Option<Arc<crate::state::Traffic>>,
    refresh: Option<Arc<tokio::sync::Notify>>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let Backend::Native(router) = backend.as_ref() else {
        return Ok(());
    };
    let changed = router.observer_changed();
    loop {
        if *shutdown.borrow() {
            return Ok(());
        }
        let notified = changed.notified();
        tokio::pin!(notified);
        if let Some(observer) = router.observer() {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        return Ok(());
                    }
                }
                _ = &mut notified => {
                    // Observer configuration was hot-reloaded; loop to pick up the new one.
                }
                res = run_observer_loop(backend.clone(), observer, traffic.clone(), refresh.clone()) => {
                    if let Err(err) = res {
                        crate::log::warn("app/observatory", &format!("observatory loop ended: {err:#}"));
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
            }
        } else {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        return Ok(());
                    }
                }
                _ = &mut notified => {}
            }
        }
    }
}

#[derive(Clone, Copy)]
enum ObserverRef<'a> {
    Observatory(&'a Observatory),
    Burst(&'a BurstObservatory),
}

impl<'a> ObserverRef<'a> {
    fn reactive(self) -> &'a ReactiveTracker {
        match self {
            Self::Observatory(o) => &o.reactive,
            Self::Burst(b) => &b.reactive,
        }
    }

    fn tags(self) -> &'a [String] {
        match self {
            Self::Observatory(o) => &o.tags,
            Self::Burst(b) => &b.tags,
        }
    }

    fn interval(self) -> Duration {
        match self {
            Self::Observatory(o) => o.interval,
            Self::Burst(b) => b.interval,
        }
    }
}

async fn probe_reactive_tags(
    backend: &Arc<Backend>,
    observer: ObserverRef<'_>,
    tags: Vec<String>,
) -> Result<()> {
    let Backend::Native(router) = backend.as_ref() else {
        bail!("observatory needs native routing");
    };
    match observer {
        ObserverRef::Observatory(observatory) => {
            let mut probes = JoinSet::new();
            for tag in tags {
                let (backend, url) = (backend.clone(), observatory.url.clone());
                probes.spawn(async move {
                    let result = match backend.as_ref() {
                        Backend::Native(router) => {
                            probe(router, Some(&tag), &url, "GET", PROBE_TIMEOUT).await
                        }
                        Backend::Go(_) => Err(anyhow::anyhow!("no native router")),
                    };
                    (tag, result)
                });
            }
            while let Some(done) = probes.join_next().await {
                let (tag, result) = done?;
                observatory.record(tag, result);
            }
        }
        ObserverRef::Burst(burst) => {
            let mut probes = JoinSet::new();
            for tag in tags {
                let backend = backend.clone();
                let dest = burst.destination.clone();
                let method = burst.http_method.clone();
                let probe_timeout = burst.timeout;
                probes.spawn(async move {
                    let Backend::Native(router) = backend.as_ref() else {
                        return (tag, Err(anyhow::anyhow!("no native router")));
                    };
                    let result = probe(router, Some(&tag), &dest, &method, probe_timeout).await;
                    (tag, result)
                });
            }
            let mut failures = Vec::new();
            while let Some(done) = probes.join_next().await {
                let (tag, result) = done?;
                match result {
                    Ok(rtt) => burst.record(tag, Some(rtt)),
                    Err(error) => failures.push((tag, error)),
                }
            }
            if !failures.is_empty() {
                let network_up = if burst.connectivity.is_empty() {
                    true
                } else {
                    probe(
                        router,
                        None,
                        &burst.connectivity,
                        &burst.http_method,
                        burst.timeout,
                    )
                    .await
                    .is_ok()
                };
                if network_up {
                    for (tag, error) in failures {
                        crate::log::warn(
                            "app/observatory/burst",
                            &format!("outbound {tag} failed its recovery health ping: {error:#}"),
                        );
                        burst.record(tag, None);
                    }
                }
            }
        }
    }
    Ok(())
}

/// Waits until the next scheduled full probe round while servicing accelerated
/// reactive recovery probes and spike-verification probes immediately.
/// Returns `Ok(true)` if woken by a network refresh signal.
async fn wait_with_reactive_probes(
    backend: &Arc<Backend>,
    observer: ObserverRef<'_>,
    base: Duration,
    traffic: Option<&Arc<crate::state::Traffic>>,
    refresh: Option<&Arc<tokio::sync::Notify>>,
    idle_rounds: &mut u32,
    last_bytes: &mut i64,
) -> Result<bool> {
    const MAX_IDLE_INTERVAL: Duration = Duration::from_secs(15 * 60);
    let mut dur = base;
    if observer.reactive().has_evicted() {
        // Never slow down recovery via idle backoff while any node is evicted.
        *idle_rounds = 0;
    } else if let Some(t) = traffic {
        let cur = t.total_bytes();
        if cur == *last_bytes {
            *idle_rounds = (*idle_rounds).saturating_add(1);
            let factor = 1u32 << (*idle_rounds).min(4);
            dur = base.saturating_mul(factor).min(MAX_IDLE_INTERVAL);
        } else {
            *last_bytes = cur;
            *idle_rounds = 0;
        }
    }

    let full_deadline = Instant::now() + dur;
    let reactive_wake = observer.reactive().wake_handle();

    loop {
        let now = Instant::now();
        let due = observer
            .reactive()
            .take_due_probes(now, observer.tags(), observer.interval());
        if !due.is_empty() {
            probe_reactive_tags(backend, observer, due).await?;
            continue;
        }
        if now >= full_deadline {
            return Ok(false);
        }

        let next_reactive = observer
            .reactive()
            .next_probe_deadline(now, observer.tags());
        let wake_at = match next_reactive {
            Some(at) if at < full_deadline => at,
            _ => full_deadline,
        };

        if let Some(refresh_notify) = refresh {
            tokio::select! {
                _ = tokio::time::sleep_until(wake_at) => {
                    if wake_at >= full_deadline
                        && next_reactive.is_none_or(|at| at > full_deadline)
                    {
                        return Ok(false);
                    }
                }
                _ = reactive_wake.notified() => {}
                _ = refresh_notify.notified() => return Ok(true),
            }
        } else {
            tokio::select! {
                _ = tokio::time::sleep_until(wake_at) => {
                    if wake_at >= full_deadline
                        && next_reactive.is_none_or(|at| at > full_deadline)
                    {
                        return Ok(false);
                    }
                }
                _ = reactive_wake.notified() => {}
            }
        }
    }
}

async fn run_observer_loop(
    backend: Arc<Backend>,
    observer: Arc<Observer>,
    traffic: Option<Arc<crate::state::Traffic>>,
    refresh: Option<Arc<tokio::sync::Notify>>,
) -> Result<()> {
    let Backend::Native(router) = backend.as_ref() else {
        bail!("observatory needs native routing");
    };
    if observer.tags().is_empty() {
        crate::log::warn("app/observatory", "no outbound matches subjectSelector");
        std::future::pending::<()>().await;
    }

    match observer.as_ref() {
        Observer::Observatory(observatory) => {
            run_observatory_loop(
                router,
                &backend,
                observatory,
                traffic.as_ref(),
                refresh.as_ref(),
            )
            .await
        }
        Observer::Burst(burst) => {
            run_burst_loop(router, &backend, burst, traffic.as_ref(), refresh.as_ref()).await
        }
        Observer::Both {
            observatory, burst, ..
        } => {
            let obs_fut = async {
                if observatory.tags.is_empty() {
                    std::future::pending::<Result<()>>().await
                } else {
                    run_observatory_loop(
                        router,
                        &backend,
                        observatory,
                        traffic.as_ref(),
                        refresh.as_ref(),
                    )
                    .await
                }
            };
            let burst_fut = async {
                if burst.tags.is_empty() {
                    std::future::pending::<Result<()>>().await
                } else {
                    run_burst_loop(router, &backend, burst, traffic.as_ref(), refresh.as_ref())
                        .await
                }
            };
            tokio::try_join!(obs_fut, burst_fut)?;
            Ok(())
        }
    }
}

async fn run_observatory_loop(
    router: &crate::routing::Router,
    backend: &Arc<Backend>,
    observatory: &Observatory,
    traffic: Option<&Arc<crate::state::Traffic>>,
    refresh: Option<&Arc<tokio::sync::Notify>>,
) -> Result<()> {
    let mut last_bytes = traffic.map_or(0, |t| t.total_bytes());
    let mut idle_rounds: u32 = 0;
    loop {
        if observatory.concurrent {
            let mut probes = JoinSet::new();
            for tag in observatory.tags.clone() {
                let (backend, url) = (backend.clone(), observatory.url.clone());
                probes.spawn(async move {
                    let result = match backend.as_ref() {
                        Backend::Native(router) => {
                            probe(router, Some(&tag), &url, "GET", PROBE_TIMEOUT).await
                        }
                        Backend::Go(_) => Err(anyhow::anyhow!("no native router")),
                    };
                    (tag, result)
                });
            }
            while let Some(done) = probes.join_next().await {
                let (tag, result) = done?;
                observatory.record(tag, result);
            }
            if wait_with_reactive_probes(
                backend,
                ObserverRef::Observatory(observatory),
                observatory.interval,
                traffic,
                refresh,
                &mut idle_rounds,
                &mut last_bytes,
            )
            .await?
            {
                idle_rounds = 0;
            }
        } else {
            for tag in &observatory.tags {
                let result = probe(router, Some(tag), &observatory.url, "GET", PROBE_TIMEOUT).await;
                observatory.record(tag.clone(), result);
                if wait_with_reactive_probes(
                    backend,
                    ObserverRef::Observatory(observatory),
                    observatory.interval,
                    traffic,
                    refresh,
                    &mut idle_rounds,
                    &mut last_bytes,
                )
                .await?
                {
                    idle_rounds = 0;
                    break;
                }
            }
        }
    }
}

async fn run_burst_loop(
    router: &crate::routing::Router,
    backend: &Arc<Backend>,
    burst: &BurstObservatory,
    traffic: Option<&Arc<crate::state::Traffic>>,
    refresh: Option<&Arc<tokio::sync::Notify>>,
) -> Result<()> {
    let mut last_bytes = traffic.map_or(0, |t| t.total_bytes());
    let mut idle_rounds: u32 = 0;
    loop {
        let mut probes = JoinSet::new();
        for tag in burst.tags.clone() {
            let backend = backend.clone();
            let dest = burst.destination.clone();
            let method = burst.http_method.clone();
            let probe_timeout = burst.timeout;
            probes.spawn(async move {
                let Backend::Native(router) = backend.as_ref() else {
                    return (tag, Err(anyhow::anyhow!("no native router")));
                };
                let result = probe(router, Some(&tag), &dest, &method, probe_timeout).await;
                (tag, result)
            });
        }
        let mut failures = Vec::new();
        while let Some(done) = probes.join_next().await {
            let (tag, result) = done?;
            match result {
                Ok(rtt) => burst.record(tag, Some(rtt)),
                Err(error) => failures.push((tag, error)),
            }
        }
        if !failures.is_empty() {
            let network_up = if burst.connectivity.is_empty() {
                true
            } else {
                probe(
                    router,
                    None,
                    &burst.connectivity,
                    &burst.http_method,
                    burst.timeout,
                )
                .await
                .is_ok()
            };
            if network_up {
                for (tag, error) in failures {
                    crate::log::warn(
                        "app/observatory/burst",
                        &format!("outbound {tag} failed its health ping: {error:#}"),
                    );
                    burst.record(tag, None);
                }
            } else {
                crate::log::debug(
                    "app/observatory/burst",
                    "connectivity check failed, skipping failure record",
                );
            }
        }
        if wait_with_reactive_probes(
            backend,
            ObserverRef::Burst(burst),
            burst.interval,
            traffic,
            refresh,
            &mut idle_rounds,
            &mut last_bytes,
        )
        .await?
        {
            idle_rounds = 0;
        }
    }
}

fn probe_tls_config() -> Result<Arc<rustls::ClientConfig>> {
    static TLS: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    if let Some(config) = TLS.get() {
        return Ok(config.clone());
    }
    let mut tls = rustls::ClientConfig::builder(Arc::new(rustls_aws_lc_rs::DEFAULT_PROVIDER))
        .with_root_certificates(crate::dns::system_roots_arc()?)
        .with_no_client_auth()?;
    tls.alpn_protocols = vec![b"http/1.1".as_slice().into()];
    let arc = Arc::new(tls);
    Ok(TLS.get_or_init(|| arc.clone()).clone())
}

/// How long an HTTP request (`method`) to `url` takes; when `tag` is `None`, dials directly.
async fn probe(
    router: &Router,
    tag: Option<&str>,
    url: &str,
    method: &str,
    probe_timeout: Duration,
) -> Result<Duration> {
    let uri: http::Uri = url.parse().context("invalid probeUrl")?;
    let secure = uri.scheme_str() == Some("https");
    let name = uri.host().context("probeUrl without a host")?.to_owned();
    let port = uri.port_u16().unwrap_or(if secure { 443 } else { 80 });
    let path = uri.path_and_query().map_or("/", |path| path.as_str());
    let target = Target {
        host: name
            .parse()
            .map(Host::Ip)
            .unwrap_or_else(|_| Host::Name(name.clone())),
        port,
    };
    let started = Instant::now();
    timeout(probe_timeout, async {
        let egress = match tag {
            Some(tag) => router.egress(tag).context("outbound unavailable")?,
            None => Arc::new(crate::egress::Egress::Direct(Default::default())),
        };
        let addresses = match egress.as_ref() {
            crate::egress::Egress::Direct(direct) => {
                direct.addresses(router, &target, false).await?
            }
            _ => Vec::new(),
        };
        let stream = dial(router, &egress, &target, &addresses).await?;
        let mut stream: Box<dyn Tunnel> = if secure {
            let tls = probe_tls_config()?;
            let name = rustls::pki_types::ServerName::try_from(name.clone())?;
            Box::new(TlsStream::connect(stream, tls, name).await?)
        } else {
            stream
        };
        let request =
            format!("{method} {path} HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await?;
        stream.flush().await?;
        let mut status = [0; 5];
        stream.read_exact(&mut status).await?;
        ensure!(&status == b"HTTP/", "probe answer is not HTTP");
        Ok::<_, anyhow::Error>(started.elapsed())
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn balancer(strategy: &str, fallback: &str) -> Balancer {
        let config = serde_json::from_value(serde_json::json!({
            "tag": "b", "selector": ["x-"], "fallbackTag": fallback,
            "strategy": {"type": strategy}}))
        .unwrap();
        let outbounds = ["x-2", "x-1", "other"].map(String::from);
        Balancer::compile(config, outbounds.iter()).unwrap().1
    }

    fn observed(results: &[(&str, Option<u64>)]) -> Observer {
        let config =
            serde_json::from_value(serde_json::json!({"subjectSelector": ["x-"]})).unwrap();
        let observatory = Observatory::new(config, &["x-1".into(), "x-2".into()]);
        for (tag, delay) in results {
            let delay = delay.map(Duration::from_millis);
            observatory.set_status(tag, delay);
        }
        Observer::Observatory(observatory)
    }

    fn burst_observed(entries: &[(&str, OutboundHealth)]) -> Observer {
        let config: BurstObservatoryConfig = serde_json::from_value(serde_json::json!({
            "subjectSelector": ["x-"],
            "pingConfig": {}
        }))
        .unwrap();
        let mut burst = BurstObservatory::new(
            config,
            &entries
                .iter()
                .map(|(t, _)| (*t).to_string())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        burst.validity = Duration::from_secs(600);
        let now = Instant::now();
        for (tag, h) in entries {
            let hp = h.health_ping.unwrap();
            let mut rtts = HealthPingRtts::new(hp.all.max(2), burst.validity);
            let ok_count = hp.all - hp.fail;
            for _ in 0..hp.fail {
                rtts.put(now, None);
            }
            if ok_count == 1 {
                rtts.put(now, Some(hp.average));
            } else if ok_count >= 2 {
                // Place symmetric samples around average so average and stddev match closely.
                for i in 0..ok_count {
                    let sample = if i % 2 == 0 {
                        hp.average + hp.deviation
                    } else {
                        hp.average.saturating_sub(hp.deviation)
                    };
                    rtts.put(now, Some(sample));
                }
            }
            burst
                .get_or_insert_slot(tag)
                .replace_rtts(burst.epoch, rtts);
        }
        Observer::Burst(burst)
    }

    #[test]
    fn least_ping_takes_the_fastest_live_outbound() {
        let observatory = observed(&[("x-1", Some(90)), ("x-2", Some(20))]);
        assert_eq!(
            balancer("leastPing", "other")
                .pick(Some(&observatory), None)
                .as_deref(),
            Some("x-2")
        );
        let observatory = observed(&[("x-1", None), ("x-2", None)]);
        assert_eq!(
            balancer("leastPing", "other")
                .pick(Some(&observatory), None)
                .as_deref(),
            Some("other")
        );
        assert_eq!(
            balancer("leastPing", "").pick(Some(&observatory), None),
            None
        );
    }

    #[test]
    fn round_robin_skips_the_dead_only_with_a_fallback() {
        let observatory = observed(&[("x-1", None)]);
        let with = balancer("roundRobin", "other");
        assert_eq!(with.pick(Some(&observatory), None).as_deref(), Some("x-2"));
        assert_eq!(with.pick(Some(&observatory), None).as_deref(), Some("x-2"));
        let without = balancer("roundRobin", "");
        assert_eq!(
            without.pick(Some(&observatory), None).as_deref(),
            Some("x-1")
        );
        assert_eq!(
            without.pick(Some(&observatory), None).as_deref(),
            Some("x-2")
        );
    }

    #[test]
    fn parses_go_durations() {
        assert_eq!(duration("30s"), Some(Duration::from_secs(30)));
        assert_eq!(duration("1m30s"), Some(Duration::from_secs(90)));
        assert_eq!(duration("500ms"), Some(Duration::from_millis(500)));
        assert_eq!(duration("1.5s"), Some(Duration::from_millis(1500)));
        assert_eq!(duration("100µs"), Some(Duration::from_micros(100)));
        assert_eq!(duration("0"), Some(Duration::ZERO));
        assert_eq!(parse_signed_duration("-10ms"), Some(-10_000_000));
        assert_eq!(duration("-10ms"), None);
        assert_eq!(duration("soon"), None);
    }

    #[test]
    fn an_empty_selector_is_refused_as_in_xray() {
        let outbounds = ["a".to_string()];
        for selector in [serde_json::json!([]), serde_json::json!("")] {
            let config: BalancerConfig =
                serde_json::from_value(serde_json::json!({"tag": "b", "selector": selector}))
                    .unwrap();
            assert!(Balancer::compile(config, outbounds.iter()).is_err());
        }
        let config: BalancerConfig =
            serde_json::from_value(serde_json::json!({"tag": "b"})).unwrap();
        assert!(Balancer::compile(config, outbounds.iter()).is_err());
    }

    #[test]
    fn string_list_selector_accepts_comma_separated_strings() {
        let config: BalancerConfig = serde_json::from_value(serde_json::json!({
            "tag": "b",
            "selector": "a-,b-",
            "strategy": {"type": "random", "settings": {}}
        }))
        .unwrap();
        let outbounds = ["a-1", "b-1", "c-1"].map(String::from);
        let (_, compiled) = Balancer::compile(config, outbounds.iter()).unwrap();
        assert_eq!(
            compiled.tags.iter().map(AsRef::as_ref).collect::<Vec<_>>(),
            vec!["a-1", "b-1"]
        );
    }

    #[test]
    fn least_load_applies_costs_baselines_max_rtt_and_tolerance() {
        let outbounds = ["fast-cost2", "steady-1", "slow-max", "flaky"].map(String::from);
        let config: BalancerConfig = serde_json::from_value(serde_json::json!({
            "tag": "ll",
            "selector": ["fast-", "steady-", "slow-", "flaky"],
            "fallbackTag": "steady-1",
            "strategy": {
                "type": "leastLoad",
                "settings": {
                    "costs": [{"regexp": false, "match": "cost", "value": 9.0}],
                    "baselines": ["25ms"],
                    "expected": 1,
                    "maxRTT": "200ms",
                    "tolerance": 0.25
                }
            }
        }))
        .unwrap();
        let (_, ll) = Balancer::compile(config, outbounds.iter()).unwrap();

        let obs = burst_observed(&[
            // deviation 10ms * sqrt(9) = 30ms weighted (> 25ms baseline, loses to steady-1)
            (
                "fast-cost2",
                OutboundHealth {
                    alive: true,
                    delay: Duration::from_millis(50),
                    health_ping: Some(HealthStats {
                        all: 4,
                        fail: 0,
                        average: Duration::from_millis(50),
                        deviation: Duration::from_millis(10),
                    }),
                },
            ),
            // deviation 15ms * 1.0 = 15ms weighted -> wins!
            (
                "steady-1",
                OutboundHealth {
                    alive: true,
                    delay: Duration::from_millis(60),
                    health_ping: Some(HealthStats {
                        all: 4,
                        fail: 0,
                        average: Duration::from_millis(60),
                        deviation: Duration::from_millis(15),
                    }),
                },
            ),
            // rejected by maxRTT (250ms >= 200ms)
            (
                "slow-max",
                OutboundHealth {
                    alive: true,
                    delay: Duration::from_millis(250),
                    health_ping: Some(HealthStats {
                        all: 4,
                        fail: 0,
                        average: Duration::from_millis(250),
                        deviation: Duration::from_millis(1),
                    }),
                },
            ),
            // rejected by tolerance (2/4 = 0.5 > 0.25)
            (
                "flaky",
                OutboundHealth {
                    alive: true,
                    delay: Duration::from_millis(20),
                    health_ping: Some(HealthStats {
                        all: 4,
                        fail: 2,
                        average: Duration::from_millis(20),
                        deviation: Duration::from_millis(2),
                    }),
                },
            ),
        ]);
        assert_eq!(ll.pick(Some(&obs), None).as_deref(), Some("steady-1"));
    }

    #[test]
    fn health_ping_rtts_computes_single_sample_deviation_and_expires_old_entries() {
        let mut rtts = HealthPingRtts::new(4, Duration::from_secs(20));
        let start = Instant::now();
        rtts.put(start, Some(Duration::from_millis(40)));
        let one = rtts.stats(start);
        assert!(one.alive);
        assert_eq!(one.health_ping.unwrap().average, Duration::from_millis(40));
        assert_eq!(
            one.health_ping.unwrap().deviation,
            Duration::from_millis(20)
        );

        rtts.put(
            start + Duration::from_secs(1),
            Some(Duration::from_millis(60)),
        );
        rtts.put(start + Duration::from_secs(2), None);
        let three = rtts.stats(start + Duration::from_secs(2));
        let hp = three.health_ping.unwrap();
        assert_eq!(hp.all, 3);
        assert_eq!(hp.fail, 1);
        assert_eq!(hp.average, Duration::from_millis(50));
        assert_eq!(hp.deviation, Duration::from_millis(10));

        let expired = rtts.stats(start + Duration::from_secs(30));
        assert!(!expired.alive);
        assert_eq!(expired.health_ping.unwrap().all, 0);
    }

    #[test]
    fn burst_observatory_defaults_and_interval_floor() {
        let cfg: BurstObservatoryConfig = serde_json::from_value(serde_json::json!({
            "subjectSelector": "x-",
            "pingConfig": {"interval": "2s"}
        }))
        .unwrap();
        let burst = BurstObservatory::new(cfg, &["x-1".into(), "y-1".into()]).unwrap();
        assert_eq!(burst.tags, vec!["x-1".to_string()]);
        assert_eq!(burst.destination, BURST_PROBE_URL);
        assert_eq!(burst.interval, MIN_BURST_INTERVAL);
        assert_eq!(burst.sampling, 10);
        assert_eq!(burst.http_method, "HEAD");
        assert_eq!(burst.validity, Duration::from_secs(200));
    }

    #[test]
    fn xray_weight_manager() {
        let ll = LeastLoad::compile(serde_json::json!({
            "costs": [
                {"regexp": false, "match": "x5", "value": 100},
                {"regexp": false, "match": "x8", "value": 0},
                {"regexp": true, "match": r"\bx0+(\.\d+)?\b", "value": 1},
                {"regexp": true, "match": r"\bx\d+(\.\d+)?\b", "value": 0}
            ]
        }))
        .unwrap();
        let tags = [
            ("node name, x5, and more", 100.0),
            ("node name, x8", 8.0),
            ("node name, x15", 15.0),
            ("node name, x0100, and more", 100.0),
            ("node name, x10.1", 10.1),
            ("node name, x00.1, and more", 1.0),
        ];
        for (tag, want) in tags {
            assert_eq!(ll.weight(tag), want, "tag {tag}");
        }
        assert_eq!(
            ll.apply_cost("node name, x5, and more", Duration::from_millis(10)),
            Duration::from_millis(100)
        );
    }

    #[test]
    fn xray_least_load_selection_cases() {
        let ms = |vals: &[u64]| {
            vals.iter()
                .copied()
                .map(Duration::from_millis)
                .collect::<Vec<_>>()
        };
        let make = |expected: i32, baselines: Vec<&str>| {
            LeastLoad::compile(serde_json::json!({
                "expected": expected,
                "baselines": baselines
            }))
            .unwrap()
        };

        // TestSelectLeastExpected
        assert_eq!(
            make(3, vec![]).select_least_load_count(&ms(&[100, 200, 300, 350])),
            3
        );
        // TestSelectLeastExpected2
        assert_eq!(make(3, vec![]).select_least_load_count(&ms(&[100, 200])), 2);
        // TestSelectLeastExpectedAndBaselines
        assert_eq!(
            make(3, vec!["200ms", "300ms", "400ms"])
                .select_least_load_count(&ms(&[100, 200, 250, 300, 310])),
            3
        );
        // TestSelectLeastExpectedAndBaselines2
        assert_eq!(
            make(3, vec!["200ms", "300ms", "400ms"])
                .select_least_load_count(&ms(&[500, 600, 700, 800, 900])),
            3
        );
        // TestSelectLeastLoadBaselines
        assert_eq!(
            make(0, vec!["200ms", "400ms", "600ms"]).select_least_load_count(&ms(&[100, 200, 300])),
            1
        );
        // TestSelectLeastLoadBaselinesNoQualified
        assert_eq!(
            make(0, vec!["200ms", "400ms", "600ms"]).select_least_load_count(&ms(&[800, 1000])),
            0
        );

        // TestSelectLeastLoad + TestSelectLeastLoadWithCost via LeastLoad::pick
        let outbounds = ["a", "b", "c", "untested"].map(String::from);
        let obs = burst_observed(&[
            (
                "a",
                OutboundHealth {
                    alive: true,
                    delay: Duration::from_millis(100),
                    health_ping: Some(HealthStats {
                        all: 4,
                        fail: 0,
                        average: Duration::from_millis(100),
                        deviation: Duration::from_millis(40),
                    }),
                },
            ),
            (
                "b",
                OutboundHealth {
                    alive: true,
                    delay: Duration::from_millis(100),
                    health_ping: Some(HealthStats {
                        all: 4,
                        fail: 0,
                        average: Duration::from_millis(100),
                        deviation: Duration::from_millis(60),
                    }),
                },
            ),
            (
                "c",
                OutboundHealth {
                    alive: true,
                    delay: Duration::from_millis(1000),
                    health_ping: Some(HealthStats {
                        all: 4,
                        fail: 0,
                        average: Duration::from_millis(1000),
                        deviation: Duration::from_millis(0),
                    }),
                },
            ),
        ]);
        let ll_no_cost = LeastLoad::compile(serde_json::json!({
            "expected": 1,
            "maxRTT": "800ms"
        }))
        .unwrap();
        assert_eq!(ll_no_cost.pick(&outbounds, Some(&obs), None), Some("a"));

        let ll_with_cost = LeastLoad::compile(serde_json::json!({
            "costs": [{"match": "a", "value": 9}],
            "expected": 1
        }))
        .unwrap();
        assert_eq!(
            ll_with_cost.pick(&outbounds[..2], Some(&obs), None),
            Some("b")
        );
    }

    #[test]
    fn least_ping_combines_ping_with_in_band_hints() {
        use crate::hints::NodeHint;

        let observatory = observed(&[("x-1", Some(30)), ("x-2", Some(60))]);
        let b = balancer("leastPing", "");
        let hints = HintCache::new();

        // Without hints, lower ping (x-1, 30ms) wins.
        assert_eq!(
            b.pick(Some(&observatory), Some(&hints)).as_deref(),
            Some("x-1")
        );

        // Light load on both: lower ping (x-1) still wins!
        hints.record(
            "x-1",
            NodeHint::from_metrics(Some(0.15), 0.15, 0.15, 0.10, false, 15, 1),
        );
        hints.record(
            "x-2",
            NodeHint::from_metrics(Some(0.10), 0.10, 0.10, 0.10, false, 15, 1),
        );
        assert_eq!(
            b.pick(Some(&observatory), Some(&hints)).as_deref(),
            Some("x-1")
        );

        // Hardware overload (CPU/RAM) on x-1 shifts selection to x-2 despite higher ping.
        hints.record(
            "x-1",
            NodeHint::from_metrics(Some(0.10), 0.94, 0.85, 0.20, false, 15, 2),
        );
        assert_eq!(
            b.pick(Some(&observatory), Some(&hints)).as_deref(),
            Some("x-2")
        );

        // Bandwidth overload on x-1 also shifts selection to x-2.
        hints.record(
            "x-1",
            NodeHint::from_metrics(Some(0.95), 0.10, 0.15, 0.10, false, 15, 3),
        );
        assert_eq!(
            b.pick(Some(&observatory), Some(&hints)).as_deref(),
            Some("x-2")
        );

        // RoundRobin avoids overloaded x-1 when healthy x-2 is available.
        let rr = balancer("roundRobin", "");
        assert_eq!(
            rr.pick(Some(&observatory), Some(&hints)).as_deref(),
            Some("x-2")
        );
        assert_eq!(
            rr.pick(Some(&observatory), Some(&hints)).as_deref(),
            Some("x-2")
        );
    }

    #[test]
    fn least_load_combines_ping_with_in_band_hints() {
        use crate::hints::NodeHint;

        let outbounds = vec!["a".to_string(), "b".to_string()];
        let obs = burst_observed(&[
            (
                "a",
                OutboundHealth {
                    alive: true,
                    delay: Duration::from_millis(30),
                    health_ping: Some(HealthStats {
                        all: 4,
                        fail: 0,
                        average: Duration::from_millis(30),
                        deviation: Duration::from_millis(5),
                    }),
                },
            ),
            (
                "b",
                OutboundHealth {
                    alive: true,
                    delay: Duration::from_millis(60),
                    health_ping: Some(HealthStats {
                        all: 4,
                        fail: 0,
                        average: Duration::from_millis(60),
                        deviation: Duration::from_millis(10),
                    }),
                },
            ),
        ]);
        let ll = LeastLoad::compile(serde_json::json!({ "expected": 1 })).unwrap();
        let hints = HintCache::new();
        assert_eq!(ll.pick(&outbounds, Some(&obs), Some(&hints)), Some("a"));

        // Overloaded node "a" loses to healthy node "b".
        hints.record(
            "a",
            NodeHint::from_metrics(Some(0.92), 0.20, 0.20, 0.10, false, 15, 1),
        );
        hints.record(
            "b",
            NodeHint::from_metrics(Some(0.10), 0.10, 0.10, 0.10, false, 15, 1),
        );
        assert_eq!(ll.pick(&outbounds, Some(&obs), Some(&hints)), Some("b"));
    }

    #[test]
    fn xray_health_ping_results_and_expiration() {
        let mut hr = HealthPingRtts::new(4, Duration::from_secs(3600));
        let t0 = Instant::now();
        for rtt in [60, 140, 60, 140, 60, 60, 140, 60, 140] {
            hr.put(t0, Some(Duration::from_millis(rtt)));
        }
        let s1 = hr.stats(t0).health_ping.unwrap();
        assert_eq!(
            (s1.all, s1.fail, s1.deviation, s1.average),
            (4, 0, Duration::from_millis(40), Duration::from_millis(100))
        );

        hr.put(t0, None);
        hr.put(t0, None);
        let s2 = hr.stats(t0).health_ping.unwrap();
        assert_eq!(
            (s2.all, s2.fail, s2.deviation, s2.average),
            (4, 2, Duration::from_millis(40), Duration::from_millis(100))
        );

        hr.put(t0, None);
        hr.put(t0, None);
        let h3 = hr.stats(t0);
        assert!(!h3.alive);
        let s3 = h3.health_ping.unwrap();
        assert_eq!(
            (s3.all, s3.fail, s3.deviation, s3.average),
            (4, 4, Duration::ZERO, Duration::ZERO)
        );

        // TestHealthPingResultsIgnoreOutdated (deterministic Instant without sleeps)
        let mut hr2 = HealthPingRtts::new(4, Duration::from_millis(10));
        hr2.put(t0, Some(Duration::from_millis(60)));
        hr2.put(t0, Some(Duration::from_millis(140)));
        let t1 = t0 + Duration::from_millis(11);
        hr2.put(t1, Some(Duration::from_millis(60)));
        hr2.put(t1, Some(Duration::from_millis(140)));
        let half = hr2.stats(t1).health_ping.unwrap();
        assert_eq!(
            (half.all, half.fail, half.deviation, half.average),
            (2, 0, Duration::from_millis(40), Duration::from_millis(100))
        );

        let t2 = t1 + Duration::from_millis(11);
        let gone = hr2.stats(t2).health_ping.unwrap();
        assert_eq!(
            (gone.all, gone.fail, gone.deviation, gone.average),
            (0, 0, Duration::ZERO, Duration::ZERO)
        );

        hr2.put(t2, Some(Duration::from_millis(60)));
        let single = hr2.stats(t2).health_ping.unwrap();
        assert_eq!(
            (single.all, single.fail, single.deviation, single.average),
            (1, 0, Duration::from_millis(30), Duration::from_millis(60))
        );
    }

    #[test]
    fn reactive_eviction_and_hysteresis_prevent_flapping() {
        let tracker = ReactiveTracker::new();
        let max_interval = Duration::from_secs(60);
        let t0 = Instant::now();

        // Seed healthy baseline.
        tracker.record_probe_success_at("x-1", Duration::from_millis(30), t0);
        assert!(!tracker.is_evicted("x-1"));

        // Dial/probe failure immediately evicts the node and schedules a 500ms recovery probe.
        tracker.record_failure_at("x-1", t0, max_interval);
        assert!(tracker.is_evicted("x-1"));
        assert!(tracker.has_evicted());
        let first_due = tracker
            .next_probe_deadline(t0, &["x-1".into()])
            .expect("recovery deadline");
        assert_eq!(first_due, t0 + RECOVERY_INITIAL_BACKOFF);

        // 1st recovery probe succeeds: hysteresis keeps node evicted until threshold (2) is met!
        let t1 = t0 + RECOVERY_INITIAL_BACKOFF;
        tracker.record_probe_success_at("x-1", Duration::from_millis(32), t1);
        assert!(
            tracker.is_evicted("x-1"),
            "single probe success must not un-evict (hysteresis)"
        );

        // Flapping: next recovery probe fails -> recovery_successes resets, backoff doubles to 1s.
        let t2 = t1 + RECOVERY_INITIAL_BACKOFF;
        tracker.record_failure_at("x-1", t2, max_interval);
        assert!(tracker.is_evicted("x-1"));
        let backoff_due = tracker
            .next_probe_deadline(t2, &["x-1".into()])
            .expect("backed-off deadline");
        assert_eq!(backoff_due, t2 + Duration::from_secs(1));

        // Two consecutive recovery probe successes smoothly restore the node.
        let t3 = t2 + Duration::from_secs(1);
        tracker.record_probe_success_at("x-1", Duration::from_millis(28), t3);
        assert!(tracker.is_evicted("x-1"));
        let t4 = t3 + RECOVERY_INITIAL_BACKOFF;
        tracker.record_probe_success_at("x-1", Duration::from_millis(29), t4);
        assert!(!tracker.is_evicted("x-1"));
        assert!(!tracker.has_evicted());
    }

    #[test]
    fn adaptive_rtt_spike_switches_immediately_in_observatory_and_burst() {
        // 1. Observatory + leastPing: sudden probe RTT spike and dial RTT spike.
        let cfg = serde_json::from_value(serde_json::json!({"subjectSelector": ["x-"]})).unwrap();
        let obs = Observatory::new(cfg, &["x-1".into(), "x-2".into()]);
        obs.record("x-1".into(), Ok(Duration::from_millis(30)));
        obs.record("x-2".into(), Ok(Duration::from_millis(60)));
        let wrapped = Observer::Observatory(obs);
        let lp = balancer("leastPing", "");
        assert_eq!(lp.pick(Some(&wrapped), None).as_deref(), Some("x-1"));

        // Normal dial jitter (20ms -> 35ms) does NOT trigger a false spike.
        wrapped.record_dial_success("x-1", Duration::from_millis(20));
        wrapped.record_dial_success("x-1", Duration::from_millis(35));
        assert_eq!(wrapped.spike_penalty("x-1"), Duration::ZERO);
        assert_eq!(lp.pick(Some(&wrapped), None).as_deref(), Some("x-1"));

        // Sudden dial RTT spike (20ms -> 250ms) immediately penalizes x-1 -> switches to x-2!
        wrapped.record_dial_success("x-1", Duration::from_millis(250));
        assert!(wrapped.spike_penalty("x-1") >= Duration::from_millis(200));
        assert_eq!(lp.pick(Some(&wrapped), None).as_deref(), Some("x-2"));

        // 2. BurstObservatory + leastLoad: 9 healthy 30ms samples would normally dilute a
        //    single 300ms spike to ~57ms average, but reactive spike detection switches at once!
        let bcfg: BurstObservatoryConfig = serde_json::from_value(serde_json::json!({
            "subjectSelector": ["x-"],
            "pingConfig": {"sampling": 10, "interval": "60s"}
        }))
        .unwrap();
        let burst = BurstObservatory::new(bcfg, &["x-1".into(), "x-2".into()]).unwrap();
        for _ in 0..9 {
            burst.record("x-1".into(), Some(Duration::from_millis(30)));
            burst.record("x-2".into(), Some(Duration::from_millis(60)));
        }
        let burst_obs = Observer::Burst(burst);
        let ll = LeastLoad::compile(serde_json::json!({"expected": 1})).unwrap();
        let tags = vec!["x-1".to_string(), "x-2".to_string()];
        assert_eq!(ll.pick(&tags, Some(&burst_obs), None), Some("x-1"));

        // Single 300ms probe spike on x-1 immediately switches leastLoad to x-2!
        let Observer::Burst(ref b) = burst_obs else {
            unreachable!()
        };
        b.record("x-1".into(), Some(Duration::from_millis(300)));
        assert!(burst_obs.spike_penalty("x-1") >= Duration::from_millis(250));
        assert_eq!(ll.pick(&tags, Some(&burst_obs), None), Some("x-2"));

        // Two healthy probes clear the reactive spike penalty with hysteresis.
        b.record("x-1".into(), Some(Duration::from_millis(30)));
        assert!(
            !burst_obs.spike_penalty("x-1").is_zero(),
            "1 healthy probe should not clear spike penalty yet"
        );
        b.record("x-1".into(), Some(Duration::from_millis(30)));
        assert_eq!(burst_obs.spike_penalty("x-1"), Duration::ZERO);

        // Single failure on BurstObservatory immediately evicts x-1 (does not wait 10 rounds!).
        burst_obs.record_dial_failure("x-1");
        assert!(burst_obs.is_evicted("x-1"));
        assert_eq!(ll.pick(&tags, Some(&burst_obs), None), Some("x-2"));
    }

    #[test]
    fn spike_penalty_decays_linearly_over_window() {
        let tracker = ReactiveTracker::new();
        let t0 = Instant::now();
        tracker.record_probe_success_at("n1", Duration::from_millis(20), t0);
        tracker.record_probe_success_at("n1", Duration::from_millis(220), t0);
        let p0 = tracker.spike_penalty_at("n1", t0);
        assert_eq!(p0, Duration::from_millis(200));
        let p_half = tracker.spike_penalty_at("n1", t0 + SPIKE_DECAY_WINDOW / 2);
        assert!(
            p_half >= Duration::from_millis(95) && p_half <= Duration::from_millis(105),
            "expected ~100ms at half window, got {p_half:?}"
        );
        assert_eq!(
            tracker.spike_penalty_at("n1", t0 + SPIKE_DECAY_WINDOW),
            Duration::ZERO
        );
    }

    #[test]
    fn pick_excluding_and_reactive_round_robin() {
        let obs = observed(&[("x-1", Some(20)), ("x-2", Some(50))]);
        let lp = balancer("leastPing", "other");
        assert_eq!(
            lp.pick_excluding(Some(&obs), None, &["x-1".into()])
                .as_deref(),
            Some("x-2")
        );
        assert_eq!(
            lp.pick_excluding(Some(&obs), None, &["x-1".into(), "x-2".into()])
                .as_deref(),
            Some("other")
        );

        // RoundRobin prefers non-evicted nodes even without a fallbackTag.
        let rr = balancer("roundRobin", "");
        obs.record_dial_failure("x-1");
        assert_eq!(rr.pick(Some(&obs), None).as_deref(), Some("x-2"));
        assert_eq!(rr.pick(Some(&obs), None).as_deref(), Some("x-2"));
    }

    async fn spawn_test_echo() -> (std::net::SocketAddr, tokio::task::AbortHandle) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (addr, task.abort_handle())
    }

    async fn spawn_test_http_204() -> (std::net::SocketAddr, tokio::task::AbortHandle) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock
                        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                        .await;
                });
            }
        });
        (addr, task.abort_handle())
    }

    async fn spawn_test_vless_node(
        bind_addr: std::net::SocketAddr,
    ) -> (
        std::net::SocketAddr,
        Arc<crate::hints::NodeLoadSampler>,
        tokio::task::AbortHandle,
    ) {
        const UUID: &str = "11111111-2222-3333-4444-555555555555";
        let listener = tokio::net::TcpListener::bind(bind_addr).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_json = serde_json::json!({
            "hints": {"enabled": true, "bandwidth": "1Gbit", "maxConnections": 1000, "ttl": 15},
            "inbounds": [{
                "tag": "vless-in",
                "listen": "127.0.0.1",
                "port": addr.port(),
                "protocol": "vless",
                "settings": {
                    "decryption": "none",
                    "clients": [{"id": UUID, "email": "bal@test"}]
                },
                "streamSettings": {"network": "tcp", "security": "none"}
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]
        })
        .to_string();
        let mut cfg = crate::config::load_json(&server_json).await.unwrap();
        if let Some(Backend::Native(router)) = Arc::get_mut(&mut cfg.backend) {
            router.insert_local("vless-in".into());
        }
        let inbound = Arc::new(cfg.inbounds.into_iter().next().unwrap());
        let backend = cfg.backend.clone();
        let traffic = cfg.state.stats.clone();
        let sampler = traffic.load_sampler.clone();
        let task = tokio::spawn(async move {
            while let Ok((stream, peer)) = listener.accept().await {
                let (inbound, backend, traffic) =
                    (inbound.clone(), backend.clone(), traffic.clone());
                tokio::spawn(async move {
                    let _ =
                        crate::vless_session(stream, peer, addr, &inbound, &backend, traffic, None)
                            .await;
                });
            }
        });
        (addr, sampler, task.abort_handle())
    }

    fn test_flow() -> crate::backend::Flow<'static> {
        let addr: std::net::SocketAddr = "127.0.0.1:12345".parse().unwrap();
        crate::backend::Flow {
            inbound: "local",
            email: "bal@test",
            id: uuid::Uuid::nil(),
            route: 0,
            peer: addr,
            listener: addr,
        }
    }

    async fn echo_through(
        backend: &Backend,
        echo_addr: std::net::SocketAddr,
        payload: &[u8],
    ) -> String {
        let target = Target::socket(echo_addr);
        let (mut stream, tag) = backend
            .open_tcp(
                test_flow(),
                &target,
                &crate::sniff::Sniffing::default(),
                &crate::sniff::Detected::default(),
            )
            .await
            .unwrap();
        stream.write_all(payload).await.unwrap();
        stream.flush().await.unwrap();
        let mut reply = vec![0u8; payload.len()];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, payload);
        tag.unwrap()
    }

    #[tokio::test]
    async fn e2e_server_crash_fails_over_in_subsecond_without_waiting_for_probe() {
        const UUID: &str = "11111111-2222-3333-4444-555555555555";
        let (echo_addr, echo_abort) = spawn_test_echo().await;
        let (addr_a, _sampler_a, abort_a) =
            spawn_test_vless_node("127.0.0.1:0".parse().unwrap()).await;
        let (addr_b, _sampler_b, abort_b) =
            spawn_test_vless_node("127.0.0.1:0".parse().unwrap()).await;

        let client_json = serde_json::json!({
            "inbounds": [{"tag": "local", "listen": "127.0.0.1", "port": 1080, "protocol": "socks", "settings": {}}],
            "observatory": {
                "subjectSelector": ["node-"],
                "probeUrl": "http://127.0.0.1:1/",
                "probeInterval": "60s"
            },
            "outbounds": [
                {
                    "tag": "node-a",
                    "protocol": "vless",
                    "settings": {"vnext": [{"address": "127.0.0.1", "port": addr_a.port(),
                        "users": [{"id": UUID, "encryption": "none"}]}]},
                    "streamSettings": {"network": "tcp", "security": "none"}
                },
                {
                    "tag": "node-b",
                    "protocol": "vless",
                    "settings": {"vnext": [{"address": "127.0.0.1", "port": addr_b.port(),
                        "users": [{"id": UUID, "encryption": "none"}]}]},
                    "streamSettings": {"network": "tcp", "security": "none"}
                }
            ],
            "routing": {
                "balancers": [{"tag": "best", "selector": ["node-"], "strategy": {"type": "leastPing"}}],
                "rules": [{"type": "field", "network": "tcp", "balancerTag": "best"}]
            }
        })
        .to_string();

        let cfg = crate::config::load_json(&client_json).await.unwrap();
        let backend = cfg.backend;
        let Backend::Native(router) = backend.as_ref() else {
            panic!("native router");
        };
        let observer = router.observer().unwrap();
        let Observer::Observatory(obs) = observer.as_ref() else {
            panic!("observatory");
        };
        obs.record("node-a".into(), Ok(Duration::from_millis(20)));
        obs.record("node-b".into(), Ok(Duration::from_millis(60)));

        // Healthy baseline: node-a wins.
        assert_eq!(
            echo_through(&backend, echo_addr, b"before-crash").await,
            "node-a"
        );

        // Crash node-a!
        abort_a.abort();
        // Give tokio a moment to drop the listener socket so connect gets immediate ECONNREFUSED.
        tokio::time::sleep(Duration::from_millis(30)).await;

        // First new connection after crash fails over seamlessly to node-b in sub-second!
        let started = Instant::now();
        let picked = echo_through(&backend, echo_addr, b"instant-failover").await;
        let failover_time = started.elapsed();
        assert_eq!(picked, "node-b");
        assert!(
            failover_time < Duration::from_millis(500),
            "expected sub-second failover, took {failover_time:?}"
        );
        assert!(observer.is_evicted("node-a"));

        // Subsequent connections go directly to node-b.
        assert_eq!(
            echo_through(&backend, echo_addr, b"stay-on-b").await,
            "node-b"
        );

        echo_abort.abort();
        abort_b.abort();
    }

    #[tokio::test]
    async fn e2e_burst_observatory_least_load_accelerated_recovery_and_overload() {
        const UUID: &str = "11111111-2222-3333-4444-555555555555";
        let (echo_addr, echo_abort) = spawn_test_echo().await;
        let (probe_addr, probe_abort) = spawn_test_http_204().await;
        let (addr_a, sampler_a, abort_a) =
            spawn_test_vless_node("127.0.0.1:0".parse().unwrap()).await;
        let (addr_b, sampler_b, abort_b) =
            spawn_test_vless_node("127.0.0.1:0".parse().unwrap()).await;

        // Russia-profile compatible JSON shape: leastLoad + burstObservatory + hints.
        let client_json = serde_json::json!({
            "hints": {"enabled": true},
            "inbounds": [{"tag": "local", "listen": "127.0.0.1", "port": 1080, "protocol": "socks", "settings": {}}],
            "burstObservatory": {
                "subjectSelector": ["node-"],
                "pingConfig": {
                    "destination": format!("http://127.0.0.1:{}/generate_204", probe_addr.port()),
                    "interval": "60s",
                    "sampling": 5,
                    "timeout": "2s",
                    "httpMethod": "HEAD"
                }
            },
            "outbounds": [
                {
                    "tag": "node-a",
                    "protocol": "vless",
                    "settings": {"vnext": [{"address": "127.0.0.1", "port": addr_a.port(),
                        "users": [{"id": UUID, "encryption": "none"}]}]},
                    "streamSettings": {"network": "tcp", "security": "none"}
                },
                {
                    "tag": "node-b",
                    "protocol": "vless",
                    "settings": {"vnext": [{"address": "127.0.0.1", "port": addr_b.port(),
                        "users": [{"id": UUID, "encryption": "none"}]}]},
                    "streamSettings": {"network": "tcp", "security": "none"}
                }
            ],
            "routing": {
                "balancers": [{
                    "tag": "russia-bal",
                    "selector": ["node-"],
                    "fallbackTag": "node-b",
                    "strategy": {
                        "type": "leastLoad",
                        "settings": {
                            "expected": 1,
                            "maxRTT": "1s",
                            "baselines": ["500ms"],
                            "tolerance": 0.25,
                            "costs": [{"regexp": false, "match": "node-a", "value": 1.0}]
                        }
                    }
                }],
                "rules": [{"type": "field", "network": "tcp", "balancerTag": "russia-bal"}]
            }
        })
        .to_string();

        let cfg = crate::config::load_json(&client_json).await.unwrap();
        let backend = cfg.backend;
        let Backend::Native(router) = backend.as_ref() else {
            panic!("native router");
        };
        let observer = router.observer().unwrap();
        let Observer::Burst(burst) = observer.as_ref() else {
            panic!("burstObservatory");
        };
        // Seed initial ping history (node-a faster than node-b).
        for _ in 0..3 {
            burst.record("node-a".into(), Some(Duration::from_millis(25)));
            burst.record("node-b".into(), Some(Duration::from_millis(60)));
        }

        // Start background observe_supervise with 60s regular interval.
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let obs_task = tokio::spawn(observe_supervise(backend.clone(), None, None, shutdown_rx));
        // Let initial full probe round finish cleanly.
        tokio::time::sleep(Duration::from_millis(150)).await;

        // 1. Evict node-a as if a transient failure occurred -> traffic immediately shifts to node-b.
        observer.record_dial_failure("node-a");
        assert!(observer.is_evicted("node-a"));
        assert_eq!(
            echo_through(&backend, echo_addr, b"evicted-a").await,
            "node-b"
        );

        // 2. Accelerated recovery probes (500ms + 500ms hysteresis) restore node-a in < 3s
        //    despite the 60s burstObservatory interval!
        let recovery_start = Instant::now();
        let mut recovered = false;
        while recovery_start.elapsed() < Duration::from_secs(4) {
            if !observer.is_evicted("node-a") {
                recovered = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            recovered,
            "node-a should recover via accelerated probes well before 60s interval"
        );
        assert!(
            recovery_start.elapsed() >= Duration::from_millis(800),
            "hysteresis requires 2 recovery probes (~1s), recovered too fast in {:?}",
            recovery_start.elapsed()
        );

        // 3. Overload hint from node-a shifts leastLoad traffic to healthy node-b.
        sampler_a.set_override(Some(crate::hints::NodeHint::from_metrics(
            Some(0.95),
            0.92,
            0.88,
            0.40,
            false,
            15,
            1,
        )));
        sampler_b.set_override(Some(crate::hints::NodeHint::from_metrics(
            Some(0.05),
            0.05,
            0.05,
            0.05,
            false,
            15,
            1,
        )));
        // Deliver hint from node-a via direct dial, then verify balancer picks node-b.
        let egress_a = router.egress("node-a").unwrap();
        let mut stream_a = dial(router, &egress_a, &Target::socket(echo_addr), &[])
            .await
            .unwrap();
        stream_a.write_all(b"hi").await.unwrap();
        let mut r = [0u8; 2];
        stream_a.read_exact(&mut r).await.unwrap();
        assert_eq!(
            echo_through(&backend, echo_addr, b"overload-shift").await,
            "node-b"
        );

        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), obs_task).await;
        echo_abort.abort();
        probe_abort.abort();
        abort_a.abort();
        abort_b.abort();
    }

    #[test]
    fn random_and_round_robin_use_fallback_when_all_candidates_dead() {
        let outbounds = vec!["node-a".to_owned(), "node-b".to_owned(), "fb".to_owned()];
        let obs = Observatory::new(
            ObservatoryConfig {
                subject_selector: StringList(vec!["node-".to_owned()]),
                probe_url: "http://127.0.0.1/".to_owned(),
                probe_interval: "10s".to_owned(),
                enable_concurrency: false,
            },
            &outbounds,
        );
        obs.set_status("node-a", None);
        obs.set_status("node-b", None);
        let observer = Observer::Observatory(obs);

        for strategy in ["random", "roundRobin"] {
            let config: BalancerConfig = serde_json::from_value(serde_json::json!({
                "tag": "bal",
                "selector": ["node-"],
                "fallbackTag": "fb",
                "strategy": { "type": strategy }
            }))
            .unwrap();
            let (_, balancer) = Balancer::compile(config, outbounds.iter()).unwrap();
            assert_eq!(
                balancer.pick(Some(&observer), None).as_deref(),
                Some("fb"),
                "strategy {strategy} should fall back to fallbackTag when all candidates are dead"
            );
            assert_eq!(
                balancer.pick_excluding(Some(&observer), None, &["fb".to_owned()]),
                None,
                "strategy {strategy} should return None when fallbackTag is also excluded"
            );
        }
    }

    #[test]
    fn burst_observatory_seqlock_snapshot_and_expiry_refresh() {
        let cfg: BurstObservatoryConfig = serde_json::from_value(serde_json::json!({
            "subjectSelector": ["x-"],
            "pingConfig": {"sampling": 4, "interval": "10s"}
        }))
        .unwrap();
        let mut burst = BurstObservatory::new(cfg, &["x-1".into(), "x-2".into()]).unwrap();
        burst.validity = Duration::from_secs(20);

        // Unpopulated pre-allocated slot returns None.
        let t0 = Instant::now();
        assert_eq!(burst.status_at("x-1", t0), None);
        assert_eq!(burst.status_at("unknown", t0), None);

        // Record into pre-allocated slot and verify lock-free seqlock read.
        let slot = burst.get_or_insert_slot("x-1");
        slot.put(
            burst.epoch,
            t0,
            Some(Duration::from_millis(40)),
            burst.sampling,
            burst.validity,
        );
        slot.put(
            burst.epoch,
            t0 + Duration::from_secs(5),
            Some(Duration::from_millis(60)),
            burst.sampling,
            burst.validity,
        );
        let h1 = burst.status_at("x-1", t0 + Duration::from_secs(5)).unwrap();
        assert!(h1.alive);
        assert_eq!(h1.delay, Duration::from_millis(50));
        assert_eq!(h1.health_ping.unwrap().all, 2);

        // Advance past first sample's expiry (t0 + 21s) while second sample (t0 + 25s) is valid.
        let t_mid = t0 + Duration::from_secs(21);
        let h_mid = burst.status_at("x-1", t_mid).unwrap();
        assert!(h_mid.alive);
        assert_eq!(h_mid.delay, Duration::from_millis(60));
        assert_eq!(h_mid.health_ping.unwrap().all, 1);

        // Advance past all samples' expiry: refreshes seqlock to valid_until = None (TS_NONE).
        let t_exp = t0 + Duration::from_secs(30);
        let h_exp = burst.status_at("x-1", t_exp).unwrap();
        assert!(!h_exp.alive);
        assert_eq!(h_exp.health_ping.unwrap().all, 0);
        assert_eq!(burst.slots[0].1.snap.valid_until_ns.load(Relaxed), TS_NONE);
        // Repeat read hits the lock-free fast path and matches.
        assert_eq!(
            burst.status_at("x-1", t_exp + Duration::from_secs(10)),
            Some(h_exp)
        );

        // Dynamic tag outside `subjectSelector` falls back to `extra` slot cleanly.
        burst.record("dyn-1".into(), Some(Duration::from_millis(33)));
        let h_dyn = burst.status_at("dyn-1", Instant::now()).unwrap();
        assert!(h_dyn.alive);
        assert_eq!(h_dyn.delay, Duration::from_millis(33));
    }

    #[test]
    fn least_load_handles_stack_and_heap_spill_pools() {
        let tags: Vec<String> = (0..70).map(|i| format!("n-{i:02}")).collect();
        let entries: Vec<(&str, OutboundHealth)> = tags
            .iter()
            .enumerate()
            .map(|(i, tag)| {
                let dev_ms = if i == 67 { 1 } else { 10 + i as u64 };
                (
                    tag.as_str(),
                    OutboundHealth {
                        alive: true,
                        delay: Duration::from_millis(200),
                        health_ping: Some(HealthStats {
                            all: 4,
                            fail: 0,
                            average: Duration::from_millis(200),
                            deviation: Duration::from_millis(dev_ms),
                        }),
                    },
                )
            })
            .collect();
        let obs = burst_observed(&entries);
        let ll = LeastLoad::compile(serde_json::json!({"expected": 1})).unwrap();
        // Heap-spill path (70 > 64) picks n-67 (lowest deviation 1ms).
        assert_eq!(ll.pick(&tags, Some(&obs), None), Some("n-67"));
        // Stack path (64 <= 64) picks n-00 (lowest deviation 10ms among first 64).
        assert_eq!(ll.pick(&tags[..64], Some(&obs), None), Some("n-00"));
    }

    #[test]
    fn reactive_slot_alignment_and_jitter_store_elision() {
        assert!(std::mem::align_of::<ReactiveSlot>() >= 64);
        assert!(std::mem::align_of::<AlignedAtomicU64>() >= 64);

        let tracker = ReactiveTracker::for_tags(&["x-1".into()]);
        let t0 = Instant::now();
        // Initial store: 0 -> 100ms.
        tracker.record_dial_success_at("x-1", Duration::from_millis(100), t0);
        let slot = tracker.slot_for("x-1").unwrap();
        let base0 = slot.dial_baseline_ns.0.load(Relaxed);
        assert_eq!(base0, 100_000_000);

        // Tiny 1ms jitter -> EWMA delta = 0.2ms < 100ms/64 (~1.56ms) -> store elided.
        tracker.record_dial_success_at("x-1", Duration::from_millis(101), t0);
        assert_eq!(slot.dial_baseline_ns.0.load(Relaxed), base0);

        // Larger 20ms shift -> EWMA delta = 4ms >= 1.56ms -> stored.
        tracker.record_dial_success_at("x-1", Duration::from_millis(120), t0);
        assert_eq!(slot.dial_baseline_ns.0.load(Relaxed), 104_000_000);
    }

    #[test]
    fn pick_arc_and_candidate_flags_match_observer_semantics() {
        let obs = observed(&[("x-1", Some(20)), ("x-2", None)]);
        let b = balancer("roundRobin", "other");
        assert_eq!(b.pick_arc(Some(&obs), None).as_deref(), Some("x-1"));
        assert_eq!(
            b.pick_arc_excluding(Some(&obs), None, &["x-1".into(), "x-2".into()])
                .as_deref(),
            Some("other")
        );
        b.set_override(Some("other".into()));
        assert_eq!(b.pick_arc(Some(&obs), None).as_deref(), Some("other"));
        assert_eq!(
            b.pick_arc_excluding(Some(&obs), None, &["other".into()])
                .as_deref(),
            Some("x-1")
        );

        let now = Instant::now();
        let f1 = obs.candidate_flags_at("x-1", now, true);
        assert_eq!(
            f1,
            CandidateFlags {
                dead: false,
                evicted: false,
                spiking: false,
            }
        );
        let f2 = obs.candidate_flags_at("x-2", now, true);
        assert_eq!(
            f2,
            CandidateFlags {
                dead: true,
                evicted: false,
                spiking: false,
            }
        );
        let f2_no_dead = obs.candidate_flags_at("x-2", now, false);
        assert!(!f2_no_dead.dead);
    }

    #[test]
    fn balancer_padding_versioned_pick_cache_and_invalidation() {
        assert_eq!(std::mem::align_of::<PaddedAtomicUsize>(), 128);
        assert_eq!(std::mem::size_of::<PaddedAtomicUsize>(), 128);
        assert_eq!(std::mem::align_of::<PickCacheSlot>(), 128);

        // 1. No-observer fast path for Random and RoundRobin.
        let rr_no_obs = balancer("roundRobin", "other");
        assert_eq!(rr_no_obs.pick(None, None).as_deref(), Some("x-1"));
        assert_eq!(rr_no_obs.pick(None, None).as_deref(), Some("x-2"));
        assert_eq!(rr_no_obs.pick(None, None).as_deref(), Some("x-1"));
        assert_eq!(
            rr_no_obs
                .pick_excluding(None, None, &["x-1".into()])
                .as_deref(),
            Some("x-2")
        );

        // 2. Version-stamped lock-free cache populates on first pick and invalidates on updates.
        let obs1 = observed(&[("x-1", Some(80)), ("x-2", Some(20))]);
        let lp = balancer("leastPing", "other");
        assert_eq!(lp.pick_cache.seq.load(Relaxed), 0);
        assert_eq!(lp.pick(Some(&obs1), None).as_deref(), Some("x-2"));
        let seq_after_first = lp.pick_cache.seq.load(Relaxed);
        assert!(seq_after_first >= 2 && seq_after_first % 2 == 0);
        // Repeated picks hit the cache without rewriting the seqlock.
        assert_eq!(lp.pick(Some(&obs1), None).as_deref(), Some("x-2"));
        assert_eq!(lp.pick_cache.seq.load(Relaxed), seq_after_first);

        // Updating status in the same Observatory bumps version and invalidates the cache.
        let Observer::Observatory(ref inner) = obs1 else {
            unreachable!()
        };
        inner.set_status("x-1", Some(Duration::from_millis(10)));
        assert_eq!(lp.pick(Some(&obs1), None).as_deref(), Some("x-1"));
        assert!(lp.pick_cache.seq.load(Relaxed) > seq_after_first);

        // Eviction via reactive failure bumps version and invalidates cache immediately.
        obs1.record_dial_failure("x-1");
        assert_eq!(lp.pick(Some(&obs1), None).as_deref(), Some("x-2"));

        // Swapping to a distinct Observer instance invalidates cache even with matching version.
        let obs2 = observed(&[("x-1", Some(5)), ("x-2", Some(50))]);
        assert_eq!(lp.pick(Some(&obs2), None).as_deref(), Some("x-1"));

        // 3. Large balancer (>64 tags) uses `large_cache` and invalidates cleanly on update.
        let tags: Vec<String> = (0..70).map(|i| format!("n-{i:02}")).collect();
        let cfg: BalancerConfig = serde_json::from_value(serde_json::json!({
            "tag": "large",
            "selector": ["n-"],
            "strategy": {"type": "leastPing"}
        }))
        .unwrap();
        let (_, large_bal) = Balancer::compile(cfg, tags.iter()).unwrap();
        assert!(large_bal.large_cache.is_some());
        let large_obs_cfg =
            serde_json::from_value(serde_json::json!({"subjectSelector": ["n-"]})).unwrap();
        let large_obs = Observatory::new(large_obs_cfg, &tags);
        for (i, t) in tags.iter().enumerate() {
            large_obs.set_status(t, Some(Duration::from_millis(100 + i as u64)));
        }
        large_obs.set_status("n-67", Some(Duration::from_millis(15)));
        let large_wrapped = Observer::Observatory(large_obs);
        assert_eq!(
            large_bal.pick(Some(&large_wrapped), None).as_deref(),
            Some("n-67")
        );
        // Cached hit.
        assert_eq!(
            large_bal.pick(Some(&large_wrapped), None).as_deref(),
            Some("n-67")
        );
        // Update invalidates large cache.
        let Observer::Observatory(ref lo) = large_wrapped else {
            unreachable!()
        };
        lo.set_status("n-03", Some(Duration::from_millis(5)));
        assert_eq!(
            large_bal.pick(Some(&large_wrapped), None).as_deref(),
            Some("n-03")
        );

        // 4. BurstObservatory cache expires automatically when samples expire.
        let bcfg: BurstObservatoryConfig = serde_json::from_value(serde_json::json!({
            "subjectSelector": ["x-"],
            "pingConfig": {"sampling": 4, "interval": "10s"}
        }))
        .unwrap();
        let mut burst = BurstObservatory::new(bcfg, &["x-1".into(), "x-2".into()]).unwrap();
        burst.validity = Duration::from_millis(20);
        burst.record("x-1".into(), Some(Duration::from_millis(10)));
        let burst_obs = Observer::Burst(burst);
        let ll_cfg: BalancerConfig = serde_json::from_value(serde_json::json!({
            "tag": "ll-burst",
            "selector": ["x-"],
            "fallbackTag": "other",
            "strategy": {"type": "leastLoad", "settings": {"expected": 1}}
        }))
        .unwrap();
        let outbounds = ["x-1", "x-2", "other"].map(String::from);
        let (_, ll_bal) = Balancer::compile(ll_cfg, outbounds.iter()).unwrap();
        assert_eq!(ll_bal.pick(Some(&burst_obs), None).as_deref(), Some("x-1"));
        assert_ne!(ll_bal.pick_cache.expires_at_ns.load(Relaxed), TS_NONE);
        std::thread::sleep(Duration::from_millis(30));
        // After sample validity expires, cache misses and falls back to `other`.
        assert_eq!(
            ll_bal.pick(Some(&burst_obs), None).as_deref(),
            Some("other")
        );

        // 5. `nth_set_bit` correctness across sparse and full masks.
        assert_eq!(nth_set_bit(0b1010_0100, 0), 2);
        assert_eq!(nth_set_bit(0b1010_0100, 1), 5);
        assert_eq!(nth_set_bit(0b1010_0100, 2), 7);
        assert_eq!(nth_set_bit(1u64 << 63, 0), 63);
    }
}
