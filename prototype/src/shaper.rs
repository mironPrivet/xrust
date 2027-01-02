//! Lock-free per-user bandwidth shaper (GCRA / virtual-time token bucket).
//!
//! Enforces aggregate uplink and downlink speed limits per user (`email` or UUID)
//! across all concurrent TCP and UDP connections without hot-path allocations or
//! cross-user contention.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Result, bail, ensure};
use serde::Deserialize;

use crate::state::LevelPolicy;

/// Scope of per-user bandwidth shaping.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SpeedScope {
    #[default]
    Local,
    Global,
}

/// Redis configuration for distributed (`speedScope: "global"`) speed shaping.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpeedRedisConfig {
    pub url: String,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub key_prefix: Option<String>,
    #[serde(default)]
    pub sync_interval_ms: Option<u64>,
    #[serde(default)]
    pub ttl_sec: Option<u64>,
}

impl SpeedRedisConfig {
    pub fn effective_sync_interval_ms(&self) -> u64 {
        self.sync_interval_ms.unwrap_or(1000).clamp(250, 10_000)
    }

    pub fn effective_ttl_sec(&self) -> u64 {
        self.ttl_sec
            .unwrap_or_else(|| {
                (self.effective_sync_interval_ms() * 3)
                    .div_ceil(1000)
                    .max(4)
            })
            .max(1)
    }

    pub fn effective_key_prefix(&self) -> &str {
        self.key_prefix
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("xrust:speed:")
    }

    pub fn effective_node_id(&self) -> String {
        self.node_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(default_node_id)
    }
}

fn default_node_id() -> String {
    static NODE_ID: OnceLock<String> = OnceLock::new();
    NODE_ID
        .get_or_init(|| {
            let pid = std::process::id();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            format!("node-{pid}-{:08x}", (now as u32) ^ pid.rotate_left(13))
        })
        .clone()
}

/// Minimum automatic burst (16 KiB = one `half_close::COPY_BUFFER` chunk).
const MIN_AUTO_BURST_BYTES: u64 = 16 * 1024;
/// Maximum automatic burst (4 MiB) so gigabit streams stay paced without huge spikes.
const MAX_AUTO_BURST_BYTES: u64 = 4 * 1024 * 1024;
/// Minimum per-poll chunk size when shaped.
const MIN_SHAPED_CHUNK: usize = 1024;
/// Maximum per-poll chunk size when shaped.
const MAX_SHAPED_CHUNK: usize = 64 * 1024;

static EPOCH: OnceLock<Instant> = OnceLock::new();

#[inline]
fn now_ns() -> u64 {
    EPOCH.get_or_init(Instant::now).elapsed().as_nanos() as u64
}

/// Resolved per-user speed limit (in bytes/sec and burst bytes).
///
/// A rate of `0` means unlimited in that direction.
/// A `burst_bytes` of `0` means automatic burst (`clamp(rate / 10, 16 KiB, 4 MiB)`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpeedLimit {
    pub uplink_bps: u64,
    pub downlink_bps: u64,
    pub burst_bytes: u64,
}

impl SpeedLimit {
    pub const UNLIMITED: Self = Self {
        uplink_bps: 0,
        downlink_bps: 0,
        burst_bytes: 0,
    };

    #[inline]
    pub fn is_unlimited(self) -> bool {
        self.uplink_bps == 0 && self.downlink_bps == 0
    }

    #[inline]
    pub fn effective_burst(rate_bps: u64, configured_burst: u64) -> u64 {
        if rate_bps == 0 {
            return 0;
        }
        if configured_burst > 0 {
            configured_burst
        } else {
            (rate_bps / 10).clamp(MIN_AUTO_BURST_BYTES, MAX_AUTO_BURST_BYTES)
        }
    }
}

/// Parse a human-readable speed limit string into **bytes per second**.
///
/// Supported formats (case-insensitive for bit units, optional whitespace, optional `/s`):
/// - `"0"` or `""` → `0` (unlimited)
/// - `"50Mbit"`, `"250Mbit"`, `"1Gbit"`, `"1.5Gbit"`, `"500Kbit"`, `"100Mbit/s"`
/// - Synonyms: `"50Mbps"`, `"250Mbps"`, `"1Gbps"`, `"500Kbps"`, `"1000000bps"`, `"1000000bit"`
/// - Explicit byte-rate units (case-sensitive): `"10MB/s"`, `"10MiB/s"`, `"500KB/s"`, `"500KiB/s"`, `"1GB/s"`, `"1GiB/s"`, `"1000B/s"`
pub fn parse_speed(raw: &str) -> Result<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "0" {
        return Ok(0);
    }

    let (num_str, unit_raw) = split_number_and_unit(trimmed)?;
    let value: f64 = num_str
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid speed number in {raw:?}"))?;
    ensure!(
        value.is_finite() && value >= 0.0,
        "speed limit must be a non-negative finite number: {raw:?}"
    );
    if value == 0.0 {
        return Ok(0);
    }

    let unit = unit_raw.trim();
    ensure!(
        !unit.is_empty(),
        "missing speed unit in {raw:?} (expected e.g. Mbit, Gbit, Mbps, Gbps)"
    );

    // Check explicit case-sensitive byte-rate units first (`B/s`, `KB/s`, `MiB/s`, ...).
    let bytes_per_sec = match unit {
        "B/s" => value,
        "KB/s" => value * 1_000.0,
        "MB/s" => value * 1_000_000.0,
        "GB/s" => value * 1_000_000_000.0,
        "KiB/s" => value * 1024.0,
        "MiB/s" => value * 1024.0 * 1024.0,
        "GiB/s" => value * 1024.0 * 1024.0 * 1024.0,
        _ => {
            let lower = unit.to_ascii_lowercase();
            let normalized = lower.strip_suffix("/s").unwrap_or(&lower);
            let bits_per_sec = match normalized {
                "bit" | "bits" | "bps" => value,
                "kbit" | "kbits" | "kbps" => value * 1_000.0,
                "mbit" | "mbits" | "mbps" => value * 1_000_000.0,
                "gbit" | "gbits" | "gbps" => value * 1_000_000_000.0,
                "tbit" | "tbits" | "tbps" => value * 1_000_000_000_000.0,
                _ => bail!(
                    "unsupported speed unit {unit:?} in {raw:?} (expected Mbit, Gbit, Kbit, Mbps, Gbps, Kbps)"
                ),
            };
            bits_per_sec / 8.0
        }
    };

    ensure!(
        bytes_per_sec.is_finite() && bytes_per_sec <= (u64::MAX / 2) as f64,
        "speed limit overflows supported range: {raw:?}"
    );
    Ok((bytes_per_sec.round() as u64).max(1))
}

/// Parse a human-readable burst size string into **bytes**.
///
/// Supported formats:
/// - `"0"` or `""` → `0` (automatic burst)
/// - Raw bytes: `"262144"`
/// - Byte units: `"64KB"`, `"256KiB"`, `"2MB"`, `"4MiB"`, `"1GB"`, `"1GiB"`, `"1024B"`
/// - Bit units: `"16Mbit"`, `"512Kbit"`, `"1Gbit"`
pub fn parse_burst(raw: &str) -> Result<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "0" {
        return Ok(0);
    }

    let (num_str, unit_raw) = split_number_and_unit(trimmed)?;
    let value: f64 = num_str
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid burst number in {raw:?}"))?;
    ensure!(
        value.is_finite() && value >= 0.0,
        "speedBurst must be a non-negative finite number: {raw:?}"
    );
    if value == 0.0 {
        return Ok(0);
    }

    let unit = unit_raw.trim();
    let bytes = if unit.is_empty() {
        value
    } else {
        match unit.to_ascii_lowercase().as_str() {
            "b" => value,
            "kb" => value * 1_000.0,
            "mb" => value * 1_000_000.0,
            "gb" => value * 1_000_000_000.0,
            "kib" => value * 1024.0,
            "mib" => value * 1024.0 * 1024.0,
            "gib" => value * 1024.0 * 1024.0 * 1024.0,
            "bit" | "bits" => value / 8.0,
            "kbit" | "kbits" => value * 1_000.0 / 8.0,
            "mbit" | "mbits" => value * 1_000_000.0 / 8.0,
            "gbit" | "gbits" => value * 1_000_000_000.0 / 8.0,
            _ => bail!(
                "unsupported speedBurst unit {unit:?} in {raw:?} (expected B, KB, KiB, MB, MiB, Mbit)"
            ),
        }
    };

    ensure!(
        bytes.is_finite() && bytes <= (u64::MAX / 2) as f64,
        "speedBurst overflows supported range: {raw:?}"
    );
    Ok((bytes.round() as u64).max(1))
}

fn split_number_and_unit(s: &str) -> Result<(&str, &str)> {
    let mut split_idx = 0;
    let mut seen_dot = false;
    for (idx, ch) in s.char_indices() {
        if ch.is_ascii_digit() {
            split_idx = idx + ch.len_utf8();
        } else if ch == '.' && !seen_dot {
            seen_dot = true;
            split_idx = idx + ch.len_utf8();
        } else if (ch == '+' || ch == '-') && idx == 0 {
            split_idx = idx + ch.len_utf8();
        } else {
            break;
        }
    }
    ensure!(
        split_idx > 0 && &s[..split_idx] != "." && &s[..split_idx] != "-" && &s[..split_idx] != "+",
        "invalid numeric value in {s:?}"
    );
    Ok((&s[..split_idx], &s[split_idx..]))
}

/// Resolve optional `(speedLimit, uplinkSpeedLimit, downlinkSpeedLimit, speedBurst)` fields
/// into a `SpeedLimit`. Returns `Ok(None)` if none of the fields were provided.
pub fn resolve_speed_fields(
    speed_limit: Option<&str>,
    uplink_speed_limit: Option<&str>,
    downlink_speed_limit: Option<&str>,
    speed_burst: Option<&str>,
) -> Result<Option<SpeedLimit>> {
    if speed_limit.is_none()
        && uplink_speed_limit.is_none()
        && downlink_speed_limit.is_none()
        && speed_burst.is_none()
    {
        return Ok(None);
    }
    let base = match speed_limit {
        Some(raw) => parse_speed(raw)?,
        None => 0,
    };
    let uplink_bps = match uplink_speed_limit {
        Some(raw) => parse_speed(raw)?,
        None => base,
    };
    let downlink_bps = match downlink_speed_limit {
        Some(raw) => parse_speed(raw)?,
        None => base,
    };
    let burst_bytes = match speed_burst {
        Some(raw) => parse_burst(raw)?,
        None => 0,
    };
    Ok(Some(SpeedLimit {
        uplink_bps,
        downlink_bps,
        burst_bytes,
    }))
}

/// Read-mostly configuration of an [`AtomicBucket`], isolated on its own
/// 128-byte cache line so hot-path `tat_ns` CAS writes never invalidate it.
#[repr(align(128))]
struct BucketConfig {
    rate_bps: AtomicU64,
    /// Precomputed `ceil((1_000_000_000 << 32) / rate_bps)` in 32.32 fixed-point
    /// nanoseconds per byte (`0` when unlimited).
    ns_per_byte_fp32: AtomicU64,
    burst_bytes: AtomicU64,
    burst_ns: AtomicU64,
    max_chunk: AtomicUsize,
    global_sync: AtomicBool,
}

/// Hot-mutable GCRA scheduling state of an [`AtomicBucket`], isolated on its
/// own 128-byte cache line.
#[repr(align(128))]
struct BucketState {
    tat_ns: AtomicU64,
    window: AtomicU64,
}

/// Lock-free single-direction GCRA (virtual-time token bucket) pacer.
///
/// Uses a single `AtomicU64` (`tat_ns`) CAS loop to assign FIFO departure slots
/// across any number of concurrent streams sharing the same user bucket.
/// Read-mostly config and hot-mutable state occupy distinct 128-byte cache lines.
pub struct AtomicBucket {
    config: BucketConfig,
    state: BucketState,
}

impl Default for AtomicBucket {
    fn default() -> Self {
        Self::new(0, 0)
    }
}

impl AtomicBucket {
    #[inline]
    fn compute_ns_per_byte_fp32(rate_bps: u64) -> u64 {
        if rate_bps == 0 {
            return 0;
        }
        // Maximum value is for rate_bps == 1: (1e9 << 32) = 4.2949e18 < u64::MAX (1.8446e19).
        (1_000_000_000u128 << 32).div_ceil(rate_bps as u128) as u64
    }

    #[inline]
    fn compute_increment_ns(bytes: usize, ns_per_byte_fp32: u64) -> u64 {
        let prod = (bytes as u128) * (ns_per_byte_fp32 as u128);
        let ns = (prod + ((1u128 << 32) - 1)) >> 32;
        u64::try_from(ns).unwrap_or(u64::MAX)
    }

    #[inline]
    fn compute_burst_ns(rate_bps: u64, effective_burst: u64) -> u64 {
        if rate_bps == 0 {
            return 0;
        }
        let burst = effective_burst.max(1);
        u64::try_from((burst as u128) * 1_000_000_000u128 / (rate_bps as u128)).unwrap_or(u64::MAX)
    }

    #[inline]
    fn compute_max_chunk(rate_bps: u64, effective_burst: u64) -> usize {
        if rate_bps == 0 {
            return 0;
        }
        let burst = effective_burst.max(MIN_SHAPED_CHUNK as u64);
        // ~20 ms of traffic per chunk, clamped to [1 KiB, 64 KiB] and <= burst.
        (rate_bps / 50)
            .clamp(MIN_SHAPED_CHUNK as u64, MAX_SHAPED_CHUNK as u64)
            .min(burst) as usize
    }

    pub fn new(rate_bps: u64, burst_bytes: u64) -> Self {
        Self::new_with_sync(rate_bps, burst_bytes, false)
    }

    fn new_with_sync(rate_bps: u64, burst_bytes: u64, global_sync: bool) -> Self {
        let now = now_ns();
        let effective_burst = SpeedLimit::effective_burst(rate_bps, burst_bytes);
        let ns_per_byte_fp32 = Self::compute_ns_per_byte_fp32(rate_bps);
        let burst_ns = Self::compute_burst_ns(rate_bps, effective_burst);
        let max_chunk = Self::compute_max_chunk(rate_bps, effective_burst);
        Self {
            config: BucketConfig {
                rate_bps: AtomicU64::new(rate_bps),
                ns_per_byte_fp32: AtomicU64::new(ns_per_byte_fp32),
                burst_bytes: AtomicU64::new(effective_burst),
                burst_ns: AtomicU64::new(burst_ns),
                max_chunk: AtomicUsize::new(max_chunk),
                global_sync: AtomicBool::new(global_sync),
            },
            state: BucketState {
                tat_ns: AtomicU64::new(now),
                window: AtomicU64::new(0),
            },
        }
    }

    #[inline]
    fn set_global_sync(&self, enabled: bool) {
        self.config.global_sync.store(enabled, Ordering::Relaxed);
    }

    #[inline]
    fn take_window(&self) -> u64 {
        self.state.window.swap(0, Ordering::Relaxed)
    }

    /// Atomically updates rate and burst (hot-reload safe).
    pub fn configure(&self, rate_bps: u64, burst_bytes: u64) {
        let effective_burst = SpeedLimit::effective_burst(rate_bps, burst_bytes);
        if self.config.rate_bps.load(Ordering::Relaxed) == rate_bps
            && self.config.burst_bytes.load(Ordering::Relaxed) == effective_burst
        {
            return;
        }
        let ns_per_byte_fp32 = Self::compute_ns_per_byte_fp32(rate_bps);
        let burst_ns = Self::compute_burst_ns(rate_bps, effective_burst);
        let max_chunk = Self::compute_max_chunk(rate_bps, effective_burst);
        self.config
            .burst_bytes
            .store(effective_burst, Ordering::Release);
        self.config.burst_ns.store(burst_ns, Ordering::Release);
        self.config.max_chunk.store(max_chunk, Ordering::Release);
        self.config
            .ns_per_byte_fp32
            .store(ns_per_byte_fp32, Ordering::Release);
        let prev_rate = self.config.rate_bps.swap(rate_bps, Ordering::Release);
        if prev_rate != rate_bps {
            // Reset virtual schedule to `now` so a rate increase/decrease takes effect immediately.
            let now = now_ns();
            self.state.tat_ns.store(now, Ordering::Release);
        }
    }

    #[inline]
    pub fn rate_bps(&self) -> u64 {
        self.config.rate_bps.load(Ordering::Relaxed)
    }

    /// Maximum bytes to read/write in one poll so a single chunk never reserves
    /// an excessive slice of virtual time.
    #[inline]
    pub fn max_chunk(&self) -> Option<usize> {
        let chunk = self.config.max_chunk.load(Ordering::Relaxed);
        (chunk != 0).then_some(chunk)
    }

    /// Reserves `bytes` from this bucket and returns how long the caller must wait
    /// before issuing the next chunk (or `Duration::ZERO` if within burst budget).
    #[inline]
    pub fn reserve(&self, bytes: usize) -> Duration {
        self.reserve_inner(bytes, false)
    }

    #[inline]
    fn reserve_inner(&self, bytes: usize, force_window: bool) -> Duration {
        if bytes == 0 {
            return Duration::ZERO;
        }
        let ns_per_byte_fp32 = self.config.ns_per_byte_fp32.load(Ordering::Acquire);
        if ns_per_byte_fp32 == 0 {
            return Duration::ZERO;
        }
        if force_window || self.config.global_sync.load(Ordering::Relaxed) {
            self.state.window.fetch_add(bytes as u64, Ordering::Relaxed);
        }
        let increment_ns = Self::compute_increment_ns(bytes, ns_per_byte_fp32);
        let burst_ns = self.config.burst_ns.load(Ordering::Relaxed);

        let now = now_ns();
        let min_tat = now.saturating_sub(burst_ns);

        let mut tat = self.state.tat_ns.load(Ordering::Relaxed);
        loop {
            let base = tat.max(min_tat);
            let new_tat = base.saturating_add(increment_ns);
            match self.state.tat_ns.compare_exchange_weak(
                tat,
                new_tat,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    return Duration::from_nanos(new_tat.saturating_sub(now));
                }
                Err(actual) => tat = actual,
            }
        }
    }

    #[inline]
    fn tat_ns(&self) -> u64 {
        self.state.tat_ns.load(Ordering::Relaxed)
    }
}

/// Measured per-interval demand for an active shaped user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserDemand {
    pub user_key: Arc<str>,
    pub up_bps: u64,
    pub down_bps: u64,
    pub base_limit: SpeedLimit,
}

/// Shared per-user bidirectional token bucket (uplink + downlink).
pub struct UserBucket {
    pub uplink: AtomicBucket,
    pub downlink: AtomicBucket,
    level: AtomicU32,
    override_limit: Mutex<Option<SpeedLimit>>,
    base_limit: Mutex<SpeedLimit>,
}

impl UserBucket {
    fn new(
        level: u32,
        override_limit: Option<SpeedLimit>,
        base: SpeedLimit,
        global_sync: bool,
    ) -> Self {
        Self {
            uplink: AtomicBucket::new_with_sync(base.uplink_bps, base.burst_bytes, global_sync),
            downlink: AtomicBucket::new_with_sync(base.downlink_bps, base.burst_bytes, global_sync),
            level: AtomicU32::new(level),
            override_limit: Mutex::new(override_limit),
            base_limit: Mutex::new(base),
        }
    }

    #[inline]
    pub fn direction(&self, uplink: bool) -> &AtomicBucket {
        if uplink { &self.uplink } else { &self.downlink }
    }

    #[inline]
    pub fn is_shaped(&self) -> bool {
        self.uplink.rate_bps() > 0 || self.downlink.rate_bps() > 0
    }

    #[inline]
    pub fn reserve_up(&self, bytes: usize) -> Duration {
        self.uplink.reserve_inner(bytes, true)
    }

    #[inline]
    pub fn reserve_down(&self, bytes: usize) -> Duration {
        self.downlink.reserve_inner(bytes, true)
    }

    #[inline]
    pub fn reserve(&self, bytes: usize, uplink: bool) -> Duration {
        self.direction(uplink).reserve_inner(bytes, false)
    }

    #[inline]
    pub fn max_chunk(&self, uplink: bool) -> Option<usize> {
        self.direction(uplink).max_chunk()
    }

    pub fn base_limit(&self) -> SpeedLimit {
        *self.base_limit.lock().unwrap()
    }

    fn set_global_sync(&self, enabled: bool) {
        self.uplink.set_global_sync(enabled);
        self.downlink.set_global_sync(enabled);
    }

    fn set_base_and_effective(&self, base: SpeedLimit) {
        *self.base_limit.lock().unwrap() = base;
        self.apply_effective(base);
    }

    fn apply_effective(&self, effective: SpeedLimit) {
        self.uplink
            .configure(effective.uplink_bps, effective.burst_bytes);
        self.downlink
            .configure(effective.downlink_bps, effective.burst_bytes);
    }

    fn has_override(&self) -> bool {
        self.override_limit.lock().unwrap().is_some()
    }

    #[inline]
    fn last_active_ns(&self) -> u64 {
        self.uplink.tat_ns().max(self.downlink.tat_ns())
    }
}

#[derive(Default)]
#[allow(dead_code)]
struct ShaperPolicy {
    default_limit: SpeedLimit,
    levels: HashMap<u32, SpeedLimit>,
    speed_scope: SpeedScope,
    speed_redis: Option<SpeedRedisConfig>,
}

impl ShaperPolicy {
    fn effective_for(&self, level: u32, override_limit: Option<SpeedLimit>) -> SpeedLimit {
        if let Some(limit) = override_limit {
            return limit;
        }
        if let Some(&limit) = self.levels.get(&level)
            && !limit.is_unlimited()
        {
            return limit;
        }
        self.default_limit
    }

    fn has_any_limit(&self) -> bool {
        !self.default_limit.is_unlimited()
            || self.levels.values().any(|limit| !limit.is_unlimited())
    }
}

const BUCKET_SHARDS: usize = 16;

const _: () = assert!(BUCKET_SHARDS.is_power_of_two());
const _: () = assert!(BUCKET_SHARDS <= u8::MAX as usize + 1);

#[repr(align(128))]
struct CachePadded<T>(T);

#[repr(align(128))]
struct BucketShard {
    buckets: CachePadded<RwLock<HashMap<Arc<str>, Arc<UserBucket>>>>,
    generation: CachePadded<AtomicU64>,
}

impl BucketShard {
    fn new() -> Self {
        Self {
            buckets: CachePadded(RwLock::new(HashMap::new())),
            generation: CachePadded(AtomicU64::new(1)),
        }
    }
}

#[inline]
fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// Process-wide per-user bandwidth shaper registry.
///
/// Keyed by user identifier (`email`, or UUID when email is empty).
/// Supports lock-free hot-path checks and atomic live hot-reload.
pub struct UserShaper {
    any_enabled: CachePadded<AtomicBool>,
    default_effective_unlimited: CachePadded<AtomicBool>,
    policy: CachePadded<RwLock<ShaperPolicy>>,
    buckets: [BucketShard; BUCKET_SHARDS],
    sync_tx: tokio::sync::watch::Sender<(SpeedScope, Option<SpeedRedisConfig>)>,
}

impl Default for UserShaper {
    fn default() -> Self {
        let (sync_tx, _) = tokio::sync::watch::channel((SpeedScope::Local, None));
        Self {
            any_enabled: CachePadded(AtomicBool::new(false)),
            default_effective_unlimited: CachePadded(AtomicBool::new(true)),
            policy: CachePadded(RwLock::new(ShaperPolicy::default())),
            buckets: std::array::from_fn(|_| BucketShard::new()),
            sync_tx,
        }
    }
}

impl UserShaper {
    #[inline]
    pub(crate) fn shard_index(user_key: &str) -> usize {
        (fnv1a(user_key.as_bytes()) as usize) & (BUCKET_SHARDS - 1)
    }

    #[inline]
    fn bucket_shard(&self, user_key: &str) -> &BucketShard {
        &self.buckets[Self::shard_index(user_key)]
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.any_enabled.0.load(Ordering::Relaxed)
    }

    #[inline]
    pub(crate) fn shard_generation_by_index(&self, shard_idx: usize) -> u64 {
        self.buckets[shard_idx & (BUCKET_SHARDS - 1)]
            .generation
            .0
            .load(Ordering::Acquire)
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn shard_generation(&self, user_key: &str) -> u64 {
        self.shard_generation_by_index(Self::shard_index(user_key))
    }

    /// Subscribes to `(SpeedScope, Option<SpeedRedisConfig>)` updates for the distributed sync loop.
    pub fn subscribe_sync_config(
        &self,
    ) -> tokio::sync::watch::Receiver<(SpeedScope, Option<SpeedRedisConfig>)> {
        self.sync_tx.subscribe()
    }

    /// Updates policy speed limits and reconfigures all active user buckets in place.
    pub fn apply_policy(&self, default_level: &LevelPolicy, levels: &HashMap<u32, LevelPolicy>) {
        self.apply_policy_with_scope(default_level, levels, SpeedScope::Local, None);
    }

    /// Updates policy speed limits, scope, and Redis config, reconfiguring all active user buckets.
    pub fn apply_policy_with_scope(
        &self,
        default_level: &LevelPolicy,
        levels: &HashMap<u32, LevelPolicy>,
        speed_scope: SpeedScope,
        speed_redis: Option<SpeedRedisConfig>,
    ) {
        let global_sync = speed_scope == SpeedScope::Global;
        let mut policy_guard = self.policy.0.write().unwrap();
        policy_guard.default_limit = default_level.speed_limit;
        policy_guard.levels = levels
            .iter()
            .map(|(&level, lp)| (level, lp.speed_limit))
            .collect();
        policy_guard.speed_scope = speed_scope;
        policy_guard.speed_redis = speed_redis.clone();

        let default_unlimited = policy_guard.effective_for(0, None).is_unlimited();
        self.default_effective_unlimited
            .0
            .store(default_unlimited, Ordering::Release);

        let mut any = policy_guard.has_any_limit();
        for shard in &self.buckets {
            let buckets = shard.buckets.0.read().unwrap();
            for bucket in buckets.values() {
                let level = bucket.level.load(Ordering::Relaxed);
                let override_limit = *bucket.override_limit.lock().unwrap();
                let base = policy_guard.effective_for(level, override_limit);
                bucket.set_global_sync(global_sync);
                bucket.set_base_and_effective(base);
                if !base.is_unlimited() {
                    any = true;
                }
            }
        }
        self.any_enabled.0.store(any, Ordering::Release);
        for shard in &self.buckets {
            shard.generation.0.fetch_add(1, Ordering::Release);
        }
        drop(policy_guard);
        // Initial policy is applied before the sync task subscribes. send()
        // discards that value if there is no receiver yet.
        self.sync_tx.send_replace((speed_scope, speed_redis));
    }

    /// Snapshots per-interval demand for all active shaped users and resets their interval counters.
    pub fn snapshot_active_demands(&self, elapsed_secs: f64) -> Vec<UserDemand> {
        let elapsed = elapsed_secs.max(0.05);
        let mut out = Vec::new();
        for shard in &self.buckets {
            let buckets = shard.buckets.0.read().unwrap();
            for (user_key, bucket) in buckets.iter() {
                let up_bytes = bucket.uplink.take_window();
                let down_bytes = bucket.downlink.take_window();
                let base_limit = bucket.base_limit();
                if base_limit.is_unlimited() {
                    continue;
                }
                if up_bytes == 0 && down_bytes == 0 && Arc::strong_count(bucket) <= 1 {
                    continue;
                }
                // Bytes already shaped to a peer share are a lower bound on
                // offered load. Reporting them as unconstrained demand causes a
                // cap -> half -> cap oscillation when both nodes are saturated.
                let demand = |bytes: u64, bucket: &AtomicBucket, base: u64| {
                    let measured = ((bytes as f64) / elapsed).round() as u64;
                    let rate = bucket.rate_bps();
                    if rate != 0 && measured >= rate - rate / 10 {
                        base
                    } else {
                        measured
                    }
                };
                let up_bps = demand(up_bytes, &bucket.uplink, base_limit.uplink_bps);
                let down_bps = demand(down_bytes, &bucket.downlink, base_limit.downlink_bps);
                out.push(UserDemand {
                    user_key: Arc::clone(user_key),
                    up_bps,
                    down_bps,
                    base_limit,
                });
            }
        }
        out
    }

    /// Atomically updates effective rates for the given users without overwriting their `base_limit`.
    pub fn apply_effective_limits(&self, updates: &[(String, SpeedLimit)]) {
        for (user_key, effective) in updates {
            self.apply_effective_limit(user_key, *effective);
        }
    }

    /// Atomically updates effective rates using shared `Arc<str>` keys (zero string allocations).
    pub(crate) fn apply_effective_limits_arc(&self, updates: &[(Arc<str>, SpeedLimit)]) {
        for (user_key, effective) in updates {
            self.apply_effective_limit(user_key, *effective);
        }
    }

    #[inline]
    fn apply_effective_limit(&self, user_key: &str, effective: SpeedLimit) {
        let buckets = self.bucket_shard(user_key).buckets.0.read().unwrap();
        if let Some(bucket) = buckets.get(user_key) {
            bucket.apply_effective(effective);
        }
    }

    /// Restores all user buckets to their configured `base_limit` (fail-safe on Redis outage or switch to local).
    pub fn reset_effective_limits(&self) {
        for shard in &self.buckets {
            let buckets = shard.buckets.0.read().unwrap();
            for bucket in buckets.values() {
                let base = bucket.base_limit();
                bucket.apply_effective(base);
            }
        }
    }

    /// Registers or updates a user's level and optional per-user speed override.
    ///
    /// Fast-path no-op when shaping is globally disabled (or default level 0 is
    /// effectively unlimited and the user has no existing bucket) and the user has
    /// no per-user override and uses default level 0.
    pub fn configure_user(&self, user_key: &str, level: u32, override_limit: Option<SpeedLimit>) {
        if user_key.is_empty() {
            return;
        }
        if !self.is_enabled() && override_limit.is_none() && level == 0 {
            return;
        }
        let shard = self.bucket_shard(user_key);
        if override_limit.is_none()
            && level == 0
            && self.default_effective_unlimited.0.load(Ordering::Acquire)
            && !shard.buckets.0.read().unwrap().contains_key(user_key)
        {
            return;
        }

        // Hold `policy` read lock across the bucket update (matching `apply_policy`'s
        // lock order: `policy` -> `buckets[i]` -> `override_limit`) so a concurrent
        // `apply_policy` cannot interleave and leave a stale effective limit.
        let mut became_unlimited = false;
        {
            let policy = self.policy.0.read().unwrap();
            let effective = policy.effective_for(level, override_limit);
            let global_sync = policy.speed_scope == SpeedScope::Global;
            if !effective.is_unlimited() && !self.any_enabled.0.load(Ordering::Relaxed) {
                self.any_enabled.0.store(true, Ordering::Release);
            }

            // Fast path: bucket already exists (read lock).
            let existing = shard.buckets.0.read().unwrap().get(user_key).cloned();
            if let Some(bucket) = existing {
                let was_shaped = bucket.is_shaped();
                bucket.level.store(level, Ordering::Relaxed);
                *bucket.override_limit.lock().unwrap() = override_limit;
                bucket.set_global_sync(global_sync);
                if bucket.base_limit() != effective {
                    bucket.set_base_and_effective(effective);
                    shard.generation.0.fetch_add(1, Ordering::Release);
                }
                if was_shaped && !bucket.is_shaped() {
                    became_unlimited = true;
                }
            } else if !effective.is_unlimited() || override_limit.is_some() || level != 0 {
                // Slow path: insert bucket (write lock). Skip inserting unlimited
                // default-level users without overrides so `buckets` stays compact.
                let mut buckets = shard.buckets.0.write().unwrap();
                let bucket = buckets.entry(Arc::from(user_key)).or_insert_with(|| {
                    Arc::new(UserBucket::new(
                        level,
                        override_limit,
                        effective,
                        global_sync,
                    ))
                });
                let was_shaped = bucket.is_shaped();
                bucket.level.store(level, Ordering::Relaxed);
                *bucket.override_limit.lock().unwrap() = override_limit;
                bucket.set_global_sync(global_sync);
                if bucket.base_limit() != effective {
                    bucket.set_base_and_effective(effective);
                }
                if was_shaped && !bucket.is_shaped() {
                    became_unlimited = true;
                }
                shard.generation.0.fetch_add(1, Ordering::Release);
            }
        }
        // Both `policy` and `buckets` guards are dropped before `recompute_enabled`.
        if became_unlimited {
            self.recompute_enabled();
        }
    }

    fn recompute_enabled(&self) {
        let policy_any = self.policy.0.read().unwrap().has_any_limit();
        if policy_any {
            if !self.any_enabled.0.load(Ordering::Relaxed) {
                self.any_enabled.0.store(true, Ordering::Release);
            }
            return;
        }
        let buckets_any = self.buckets.iter().any(|shard| {
            shard
                .buckets
                .0
                .read()
                .unwrap()
                .values()
                .any(|b| b.is_shaped())
        });
        if self.any_enabled.0.load(Ordering::Relaxed) != buckets_any {
            self.any_enabled.0.store(buckets_any, Ordering::Release);
        }
    }

    /// Returns the shared `UserBucket` for `user_key`, creating one if needed.
    /// Returns `None` when shaping is disabled or when `user_key` is effectively unlimited.
    ///
    /// Called at most once per connection (cached in `Meter`).
    pub fn bucket_for(&self, user_key: &str) -> Option<Arc<UserBucket>> {
        if user_key.is_empty() || !self.is_enabled() {
            return None;
        }
        let shard = self.bucket_shard(user_key);
        if let Some(bucket) = shard.buckets.0.read().unwrap().get(user_key) {
            return bucket.is_shaped().then(|| Arc::clone(bucket));
        }
        if self.default_effective_unlimited.0.load(Ordering::Acquire) {
            return None;
        }
        let policy = self.policy.0.read().unwrap();
        let effective = policy.effective_for(0, None);
        if effective.is_unlimited() {
            return None;
        }
        let global_sync = policy.speed_scope == SpeedScope::Global;
        let mut buckets = shard.buckets.0.write().unwrap();
        let bucket = buckets
            .entry(Arc::from(user_key))
            .or_insert_with(|| Arc::new(UserBucket::new(0, None, effective, global_sync)));
        bucket.is_shaped().then(|| Arc::clone(bucket))
    }

    /// Removes a user's bucket (e.g. when the user is deleted via API).
    pub fn remove_user(&self, user_key: &str) {
        if user_key.is_empty() {
            return;
        }
        let shard = self.bucket_shard(user_key);
        let removed = shard.buckets.0.write().unwrap().remove(user_key);
        if let Some(removed) = removed {
            shard.generation.0.fetch_add(1, Ordering::Release);
            if removed.is_shaped() {
                self.recompute_enabled();
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn has_user(&self, user_key: &str) -> bool {
        self.bucket_shard(user_key)
            .buckets
            .0
            .read()
            .unwrap()
            .contains_key(user_key)
    }

    /// Prunes idle buckets that have no active connection references, no per-user override,
    /// and no non-default user level.
    pub fn prune_idle(&self, max_idle: Duration) {
        let now = now_ns();
        let max_idle_ns = max_idle.as_nanos() as u64;
        for shard in &self.buckets {
            let mut buckets = shard.buckets.0.write().unwrap();
            buckets.retain(|_, bucket| {
                Arc::strong_count(bucket) > 1
                    || bucket.has_override()
                    || bucket.level.load(Ordering::Relaxed) != 0
                    || now.saturating_sub(bucket.last_active_ns()) < max_idle_ns
            });
        }
    }

    #[cfg(test)]
    pub fn bucket_count(&self) -> usize {
        self.buckets
            .iter()
            .map(|s| s.buckets.0.read().unwrap().len())
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    #[test]
    fn reserve_saturates_instead_of_truncating_huge_burst_over_tiny_rate() {
        // burst * 1e9 / rate does not fit u64: it must saturate, not wrap to a small value.
        let bucket = AtomicBucket::new(1, u64::MAX / 2);
        let wait = bucket.reserve(1);
        assert!(
            wait <= Duration::from_secs(2),
            "first byte within burst: {wait:?}"
        );
    }

    /// `configure_user` on an existing bucket must not still hold the bucket
    /// map when it recomputes: a writer queued in between deadlocks both.
    #[test]
    fn reconfiguring_a_user_beside_map_writers_does_not_deadlock() {
        let shaper = Arc::new(UserShaper::default());
        let limit = SpeedLimit {
            uplink_bps: 8000,
            downlink_bps: 8000,
            burst_bytes: 1000,
        };
        shaper.configure_user("limited", 0, Some(limit));
        shaper.configure_user("plain", 0, None);
        let (done, finished) = std::sync::mpsc::channel();
        for writer in [false, true] {
            let (shaper, done) = (shaper.clone(), done.clone());
            std::thread::spawn(move || {
                for _ in 0..200_000 {
                    if writer {
                        shaper.remove_user("absent");
                    } else {
                        shaper.configure_user("plain", 0, None);
                    }
                }
                done.send(()).unwrap();
            });
        }
        for _ in 0..2 {
            finished
                .recv_timeout(std::time::Duration::from_secs(30))
                .expect("shaper deadlocked");
        }
    }

    #[test]
    fn parse_speed_supports_mbit_gbit_and_synonyms() {
        assert_eq!(parse_speed("").unwrap(), 0);
        assert_eq!(parse_speed("0").unwrap(), 0);
        assert_eq!(parse_speed("0Mbit").unwrap(), 0);
        assert_eq!(parse_speed("50Mbit").unwrap(), 6_250_000);
        assert_eq!(parse_speed("250Mbit").unwrap(), 31_250_000);
        assert_eq!(parse_speed("1Gbit").unwrap(), 125_000_000);
        assert_eq!(parse_speed("1.5Gbit").unwrap(), 187_500_000);
        assert_eq!(parse_speed("50Mbps").unwrap(), 6_250_000);
        assert_eq!(parse_speed("1Gbps").unwrap(), 125_000_000);
        assert_eq!(parse_speed("100 mbit/s").unwrap(), 12_500_000);
        assert_eq!(parse_speed("500Kbit").unwrap(), 62_500);
        assert_eq!(parse_speed("500kbps").unwrap(), 62_500);
        assert_eq!(parse_speed("8000bit").unwrap(), 1_000);
        assert_eq!(parse_speed("8000bps").unwrap(), 1_000);
        assert_eq!(parse_speed("10MB/s").unwrap(), 10_000_000);
        assert_eq!(parse_speed("1MiB/s").unwrap(), 1_048_576);
    }

    #[test]
    fn parse_speed_rejects_invalid_inputs() {
        for bad in [
            "-10Mbit",
            "50",
            "50Mbytes",
            "abc",
            "10.2.3Mbit",
            "NaNMbit",
            "1e999Gbit",
            ".Mbit",
        ] {
            assert!(parse_speed(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn parse_burst_supports_byte_and_bit_units() {
        assert_eq!(parse_burst("").unwrap(), 0);
        assert_eq!(parse_burst("0").unwrap(), 0);
        assert_eq!(parse_burst("262144").unwrap(), 262_144);
        assert_eq!(parse_burst("64KB").unwrap(), 64_000);
        assert_eq!(parse_burst("64KiB").unwrap(), 65_536);
        assert_eq!(parse_burst("2MB").unwrap(), 2_000_000);
        assert_eq!(parse_burst("4MiB").unwrap(), 4_194_304);
        assert_eq!(parse_burst("16Mbit").unwrap(), 2_000_000);
        assert!(parse_burst("-1MB").is_err());
        assert!(parse_burst("2foo").is_err());
    }

    #[tokio::test]
    async fn single_stream_enforces_mbit_limit_accurately() {
        // 16 Mbit/s = 2_000_000 bytes/sec, tight burst 64 KiB
        let rate_bps = parse_speed("16Mbit").unwrap();
        let burst = parse_burst("64KiB").unwrap();
        let bucket = Arc::new(AtomicBucket::new(rate_bps, burst));

        let duration = Duration::from_millis(750);
        let start = Instant::now();
        let mut total_bytes: u64 = 0;
        let chunk = bucket.max_chunk().unwrap();

        while start.elapsed() < duration {
            let wait = bucket.reserve(chunk);
            total_bytes += chunk as u64;
            if !wait.is_zero() {
                tokio::time::sleep(wait).await;
            }
        }
        let elapsed = start.elapsed().as_secs_f64();
        let measured_mbps = (total_bytes as f64 * 8.0) / elapsed / 1_000_000.0;
        assert!(
            (13.0..=19.0).contains(&measured_mbps),
            "single-stream 16Mbit shaper measured {measured_mbps:.2} Mbit/s (bytes={total_bytes}, elapsed={elapsed:.3}s)"
        );
    }

    #[tokio::test]
    async fn twelve_concurrent_streams_share_aggregate_user_limit() {
        // 24 Mbit/s = 3_000_000 bytes/sec shared across 12 concurrent tasks.
        let shaper = Arc::new(UserShaper::default());
        let default_lp = LevelPolicy {
            speed_limit: SpeedLimit {
                uplink_bps: parse_speed("24Mbit").unwrap(),
                downlink_bps: parse_speed("24Mbit").unwrap(),
                burst_bytes: parse_burst("64KiB").unwrap(),
            },
            ..Default::default()
        };
        shaper.apply_policy(&default_lp, &HashMap::new());

        let bucket = shaper.bucket_for("alice@example.com").unwrap();
        let total = Arc::new(AtomicU64::new(0));
        let duration = Duration::from_millis(800);
        let start = Instant::now();

        let mut handles = Vec::new();
        for _ in 0..12 {
            let bucket = Arc::clone(&bucket);
            let total = Arc::clone(&total);
            handles.push(tokio::spawn(async move {
                let mut mine = 0u64;
                let chunk = bucket.max_chunk(false).unwrap();
                while start.elapsed() < duration {
                    let wait = bucket.reserve(chunk, false);
                    mine += chunk as u64;
                    total.fetch_add(chunk as u64, Ordering::Relaxed);
                    if !wait.is_zero() {
                        tokio::time::sleep(wait).await;
                    }
                }
                mine
            }));
        }

        let mut per_stream = Vec::new();
        for h in handles {
            per_stream.push(h.await.unwrap());
        }

        let elapsed = start.elapsed().as_secs_f64();
        let total_bytes = total.load(Ordering::Relaxed);
        let measured_mbps = (total_bytes as f64 * 8.0) / elapsed / 1_000_000.0;
        assert!(
            (19.0..=28.0).contains(&measured_mbps),
            "12-stream 24Mbit aggregate measured {measured_mbps:.2} Mbit/s"
        );
        // Every stream should have received a meaningful share (no starvation).
        let min_stream = *per_stream.iter().min().unwrap();
        let avg_stream = total_bytes / 12;
        assert!(
            min_stream >= avg_stream / 3,
            "stream starvation detected: min={min_stream}, avg={avg_stream}, all={per_stream:?}"
        );
    }

    #[tokio::test]
    async fn shaped_user_does_not_affect_other_users() {
        let shaper = Arc::new(UserShaper::default());
        let mut levels = HashMap::new();
        let lv1 = LevelPolicy {
            speed_limit: SpeedLimit {
                uplink_bps: parse_speed("8Mbit").unwrap(),
                downlink_bps: parse_speed("8Mbit").unwrap(),
                burst_bytes: parse_burst("32KiB").unwrap(),
            },
            ..Default::default()
        };
        levels.insert(1, lv1);
        shaper.apply_policy(&LevelPolicy::default(), &levels);
        shaper.configure_user("limited@test", 1, None);
        shaper.configure_user("unlimited@test", 0, None);

        let limited = shaper.bucket_for("limited@test").unwrap();
        assert!(limited.is_shaped());
        assert!(
            shaper.bucket_for("unlimited@test").is_none(),
            "unlimited users must not allocate a bucket"
        );
        assert_eq!(shaper.bucket_count(), 1);

        // Even while `limited` is saturated, `unlimited@test` remains unshaped.
        for _ in 0..100 {
            let _ = limited.reserve(16 * 1024, false);
            assert!(shaper.bucket_for("unlimited@test").is_none());
        }
    }

    #[tokio::test]
    async fn hot_reload_updates_active_bucket_rate_immediately() {
        let shaper = Arc::new(UserShaper::default());
        let mut default_lp = LevelPolicy {
            speed_limit: SpeedLimit {
                uplink_bps: parse_speed("10Mbit").unwrap(),
                downlink_bps: parse_speed("10Mbit").unwrap(),
                burst_bytes: 0,
            },
            ..Default::default()
        };
        shaper.apply_policy(&default_lp, &HashMap::new());
        let bucket = shaper.bucket_for("bob@test").unwrap();
        assert_eq!(bucket.uplink.rate_bps(), 1_250_000);
        assert_eq!(bucket.downlink.rate_bps(), 1_250_000);

        // Hot-reload to asymmetric 50Mbit up / 1Gbit down.
        default_lp.speed_limit = SpeedLimit {
            uplink_bps: parse_speed("50Mbit").unwrap(),
            downlink_bps: parse_speed("1Gbit").unwrap(),
            burst_bytes: parse_burst("2MiB").unwrap(),
        };
        shaper.apply_policy(&default_lp, &HashMap::new());
        assert_eq!(bucket.uplink.rate_bps(), 6_250_000);
        assert_eq!(bucket.downlink.rate_bps(), 125_000_000);

        // Hot-reload back to unlimited.
        shaper.apply_policy(&LevelPolicy::default(), &HashMap::new());
        assert_eq!(bucket.uplink.rate_bps(), 0);
        assert_eq!(bucket.downlink.rate_bps(), 0);
        assert!(!shaper.is_enabled());
    }

    #[test]
    fn prune_idle_drops_unreferenced_buckets() {
        let shaper = UserShaper::default();
        let default_lp = LevelPolicy {
            speed_limit: SpeedLimit {
                uplink_bps: parse_speed("10Mbit").unwrap(),
                downlink_bps: parse_speed("10Mbit").unwrap(),
                burst_bytes: 0,
            },
            ..Default::default()
        };
        shaper.apply_policy(&default_lp, &HashMap::new());

        let active = shaper.bucket_for("active@test").unwrap();
        let _ephemeral = shaper.bucket_for("ephemeral@test").unwrap();
        drop(_ephemeral);
        assert_eq!(shaper.bucket_count(), 2);

        // With max_idle = 0, unreferenced bucket is pruned while active bucket stays.
        shaper.prune_idle(Duration::ZERO);
        assert_eq!(shaper.bucket_count(), 1);
        drop(active);
    }

    #[tokio::test]
    async fn metered_tcp_single_and_concurrent_streams_enforce_limit_and_isolate_users() {
        use crate::state::{Meter, Metered, Traffic};
        use std::net::IpAddr;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let stats = Arc::new(Traffic::default());
        let mut levels = HashMap::new();
        let lv0 = LevelPolicy {
            speed_limit: SpeedLimit {
                uplink_bps: parse_speed("20Mbit").unwrap(),
                downlink_bps: parse_speed("20Mbit").unwrap(),
                burst_bytes: parse_burst("64KiB").unwrap(),
            },
            ..Default::default()
        };
        levels.insert(0, lv0.clone());
        let lv1 = LevelPolicy {
            speed_limit: SpeedLimit::UNLIMITED,
            ..Default::default()
        };
        levels.insert(1, lv1);
        stats.shaper.apply_policy(&lv0, &levels);
        stats.shaper.configure_user("shaped@test", 0, None);
        stats
            .shaper
            .configure_user("vip@test", 1, Some(SpeedLimit::UNLIMITED));

        let ip: IpAddr = "127.0.0.1".parse().unwrap();

        // 1. Single stream downlink through Metered<DuplexStream>: expect ~20 Mbit/s.
        {
            let (mut writer, reader) = tokio::io::duplex(256 * 1024);
            let meter = Meter::new(stats.clone(), "vless-in", Some("direct"), "shaped@test", ip);
            let mut metered = Metered::new(reader, meter);
            let producer = tokio::spawn(async move {
                let buf = vec![0xABu8; 32 * 1024];
                while writer.write_all(&buf).await.is_ok() {}
            });

            let duration = Duration::from_millis(750);
            let start = Instant::now();
            let mut total_bytes = 0u64;
            let mut read_buf = vec![0u8; 32 * 1024];
            while start.elapsed() < duration {
                let n = metered.read(&mut read_buf).await.unwrap();
                total_bytes += n as u64;
            }
            let elapsed = start.elapsed().as_secs_f64();
            producer.abort();
            let mbps = (total_bytes as f64 * 8.0) / elapsed / 1_000_000.0;
            assert!(
                (16.0..=24.0).contains(&mbps),
                "single Metered stream 20Mbit measured {mbps:.2} Mbit/s"
            );
        }

        // 2. 12 concurrent streams for shaped@test + 1 stream for vip@test (unlimited):
        //    shaped@test aggregate stays ~20 Mbit/s, vip@test runs unthrottled (>150 Mbit/s).
        {
            let duration = Duration::from_millis(800);
            let start = Instant::now();
            let shaped_total = Arc::new(AtomicU64::new(0));
            let vip_total = Arc::new(AtomicU64::new(0));

            let mut handles = Vec::new();
            for _ in 0..12 {
                let stats = stats.clone();
                let shaped_total = shaped_total.clone();
                handles.push(tokio::spawn(async move {
                    let (mut writer, reader) = tokio::io::duplex(128 * 1024);
                    let meter = Meter::new(stats, "vless-in", Some("direct"), "shaped@test", ip);
                    let mut metered = Metered::new(reader, meter);
                    let producer = tokio::spawn(async move {
                        let buf = vec![0xCDu8; 16 * 1024];
                        while writer.write_all(&buf).await.is_ok() {}
                    });
                    let mut read_buf = vec![0u8; 16 * 1024];
                    while start.elapsed() < duration {
                        let n = metered.read(&mut read_buf).await.unwrap();
                        shaped_total.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    producer.abort();
                }));
            }

            let vip_stats = stats.clone();
            let vip_counter = vip_total.clone();
            let vip_handle = tokio::spawn(async move {
                let (mut writer, reader) = tokio::io::duplex(256 * 1024);
                let meter = Meter::new(vip_stats, "vless-in", Some("direct"), "vip@test", ip);
                let mut metered = Metered::new(reader, meter);
                let producer = tokio::spawn(async move {
                    let buf = vec![0xEFu8; 64 * 1024];
                    while writer.write_all(&buf).await.is_ok() {}
                });
                let mut read_buf = vec![0u8; 64 * 1024];
                while start.elapsed() < duration {
                    let n = metered.read(&mut read_buf).await.unwrap();
                    vip_counter.fetch_add(n as u64, Ordering::Relaxed);
                }
                producer.abort();
            });

            for h in handles {
                h.await.unwrap();
            }
            vip_handle.await.unwrap();

            let elapsed = start.elapsed().as_secs_f64();
            let shaped_mbps =
                (shaped_total.load(Ordering::Relaxed) as f64 * 8.0) / elapsed / 1_000_000.0;
            let vip_mbps = (vip_total.load(Ordering::Relaxed) as f64 * 8.0) / elapsed / 1_000_000.0;

            assert!(
                (16.0..=25.0).contains(&shaped_mbps),
                "12-stream shaped@test aggregate measured {shaped_mbps:.2} Mbit/s (expected ~20 Mbit/s)"
            );
            assert!(
                vip_mbps > 150.0,
                "vip@test should be unaffected by shaped@test, but measured only {vip_mbps:.2} Mbit/s"
            );
        }
    }

    #[tokio::test]
    async fn metered_asymmetric_uplink_and_downlink_limits() {
        use crate::state::{Meter, Metered, Traffic};
        use std::net::IpAddr;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let stats = Arc::new(Traffic::default());
        let lp = LevelPolicy {
            speed_limit: SpeedLimit {
                uplink_bps: parse_speed("10Mbit").unwrap(),
                downlink_bps: parse_speed("40Mbit").unwrap(),
                burst_bytes: parse_burst("32KiB").unwrap(),
            },
            ..Default::default()
        };
        stats.shaper.apply_policy(&lp, &HashMap::new());
        let ip: IpAddr = "127.0.0.1".parse().unwrap();

        // Uplink (poll_write on Metered): ~10 Mbit/s.
        let (writer, mut reader) = tokio::io::duplex(256 * 1024);
        let meter = Meter::new(stats.clone(), "in", Some("out"), "asym@test", ip);
        let mut metered = Metered::new(writer, meter);
        let drain = tokio::spawn(async move {
            let mut buf = vec![0u8; 32 * 1024];
            while reader.read(&mut buf).await.unwrap_or(0) > 0 {}
        });
        let duration = Duration::from_millis(650);
        let start = Instant::now();
        let payload = vec![0x11u8; 16 * 1024];
        let mut up_bytes = 0u64;
        while start.elapsed() < duration {
            let n = metered.write(&payload).await.unwrap();
            up_bytes += n as u64;
        }
        let up_mbps = (up_bytes as f64 * 8.0) / start.elapsed().as_secs_f64() / 1_000_000.0;
        drain.abort();

        // Downlink (poll_read on Metered): ~40 Mbit/s.
        let (mut writer2, reader2) = tokio::io::duplex(256 * 1024);
        let meter2 = Meter::new(stats.clone(), "in", Some("out"), "asym@test", ip);
        let mut metered2 = Metered::new(reader2, meter2);
        let producer = tokio::spawn(async move {
            let buf = vec![0x22u8; 32 * 1024];
            while writer2.write_all(&buf).await.is_ok() {}
        });
        let start2 = Instant::now();
        let mut down_bytes = 0u64;
        let mut read_buf = vec![0u8; 32 * 1024];
        while start2.elapsed() < duration {
            let n = metered2.read(&mut read_buf).await.unwrap();
            down_bytes += n as u64;
        }
        let down_mbps = (down_bytes as f64 * 8.0) / start2.elapsed().as_secs_f64() / 1_000_000.0;
        producer.abort();

        assert!(
            (7.5..=13.5).contains(&up_mbps),
            "asymmetric uplink 10Mbit measured {up_mbps:.2} Mbit/s"
        );
        assert!(
            (30.0..=50.0).contains(&down_mbps),
            "asymmetric downlink 40Mbit measured {down_mbps:.2} Mbit/s"
        );
    }

    #[test]
    fn configure_user_and_apply_policy_concurrent_consistency() {
        let shaper = Arc::new(UserShaper::default());
        let initial = LevelPolicy {
            speed_limit: SpeedLimit {
                uplink_bps: parse_speed("10Mbit").unwrap(),
                downlink_bps: parse_speed("10Mbit").unwrap(),
                burst_bytes: 0,
            },
            ..Default::default()
        };
        let updated = LevelPolicy {
            speed_limit: SpeedLimit {
                uplink_bps: parse_speed("50Mbit").unwrap(),
                downlink_bps: parse_speed("50Mbit").unwrap(),
                burst_bytes: 0,
            },
            ..Default::default()
        };
        shaper.apply_policy(&initial, &HashMap::new());
        shaper.configure_user("race@test", 0, None);

        let s1 = shaper.clone();
        let t1 = std::thread::spawn(move || {
            for _ in 0..2000 {
                s1.configure_user("race@test", 0, None);
            }
        });
        let s2 = shaper.clone();
        let u_clone = updated.clone();
        let t2 = std::thread::spawn(move || {
            for i in 0..2000 {
                if i % 2 == 0 {
                    s2.apply_policy(&initial, &HashMap::new());
                } else {
                    s2.apply_policy(&u_clone, &HashMap::new());
                }
            }
            s2.apply_policy(&u_clone, &HashMap::new());
        });
        t1.join().unwrap();
        t2.join().unwrap();

        // After both threads finish, the final policy (50Mbit) must match the bucket's rate.
        let bucket = shaper.bucket_for("race@test").unwrap();
        assert_eq!(bucket.uplink.rate_bps(), updated.speed_limit.uplink_bps);
    }

    #[test]
    fn demand_window_only_tracks_reserve_in_global_scope() {
        let shaper = UserShaper::default();
        let lp = LevelPolicy {
            speed_limit: SpeedLimit {
                uplink_bps: 10_000_000,
                downlink_bps: 20_000_000,
                burst_bytes: 256 * 1024,
            },
            ..Default::default()
        };

        // In Local scope, hot-path `UserBucket::reserve` skips window accounting.
        shaper.apply_policy_with_scope(&lp, &HashMap::new(), SpeedScope::Local, None);
        let bucket = shaper.bucket_for("scope@test").unwrap();
        let _ = bucket.reserve(50_000, true);
        let _ = bucket.reserve(75_000, false);
        let local_demands = shaper.snapshot_active_demands(1.0);
        assert_eq!(local_demands.len(), 1);
        assert_eq!(local_demands[0].up_bps, 0);
        assert_eq!(local_demands[0].down_bps, 0);

        // Switching to Global scope enables window accounting on the same live bucket.
        shaper.apply_policy_with_scope(&lp, &HashMap::new(), SpeedScope::Global, None);
        let _ = bucket.reserve(50_000, true);
        let _ = bucket.reserve(75_000, false);
        let global_demands = shaper.snapshot_active_demands(1.0);
        assert_eq!(global_demands.len(), 1);
        assert_eq!(global_demands[0].up_bps, 50_000);
        assert_eq!(global_demands[0].down_bps, 75_000);
    }

    #[test]
    fn prune_idle_retains_non_default_level_buckets() {
        let shaper = UserShaper::default();
        let mut levels = HashMap::new();
        let lv1 = LevelPolicy {
            speed_limit: SpeedLimit {
                uplink_bps: parse_speed("10Mbit").unwrap(),
                downlink_bps: parse_speed("10Mbit").unwrap(),
                burst_bytes: 0,
            },
            ..Default::default()
        };
        levels.insert(1, lv1);
        shaper.apply_policy(&LevelPolicy::default(), &levels);
        shaper.configure_user("lv1@test", 1, None);
        assert_eq!(shaper.bucket_count(), 1);

        // Even with max_idle = 0 and no active connections or overrides, level != 0 must stay.
        shaper.prune_idle(Duration::ZERO);
        assert!(shaper.has_user("lv1@test"));
        let bucket = shaper.bucket_for("lv1@test").unwrap();
        assert_eq!(bucket.uplink.rate_bps(), parse_speed("10Mbit").unwrap());
    }

    #[test]
    fn atomic_bucket_cached_max_chunk_and_noop_configure() {
        let expected_chunk = |rate_bps: u64, burst_bytes: u64| -> Option<usize> {
            if rate_bps == 0 {
                return None;
            }
            let effective_burst = SpeedLimit::effective_burst(rate_bps, burst_bytes);
            let burst = effective_burst.max(MIN_SHAPED_CHUNK as u64);
            Some(
                (rate_bps / 50)
                    .clamp(MIN_SHAPED_CHUNK as u64, MAX_SHAPED_CHUNK as u64)
                    .min(burst) as usize,
            )
        };

        let cases = [
            (0, 0),
            (10_000, 0),
            (100_000, 512),
            (1_000_000, 4_096),
            (1_000_000, 0),
            (10_000_000, 64 * 1024),
            (1_000_000_000, 0),
            (0, 16 * 1024),
        ];

        let bucket = AtomicBucket::new(0, 0);
        assert_eq!(bucket.max_chunk(), None);
        for (rate, burst) in cases {
            let fresh = AtomicBucket::new(rate, burst);
            assert_eq!(fresh.max_chunk(), expected_chunk(rate, burst));
            bucket.configure(rate, burst);
            assert_eq!(bucket.max_chunk(), expected_chunk(rate, burst));
        }

        // No-op configure must not disturb `tat_ns`.
        bucket.configure(10_000_000, 64 * 1024);
        let _ = bucket.reserve(32 * 1024);
        let tat_before = bucket.state.tat_ns.load(Ordering::Relaxed);
        bucket.configure(10_000_000, 64 * 1024);
        assert_eq!(bucket.state.tat_ns.load(Ordering::Relaxed), tat_before);
    }

    #[test]
    fn configure_user_unlimited_fast_path_and_recompute_on_transition() {
        assert!(std::mem::align_of::<BucketShard>() >= 128);
        assert!(std::mem::size_of::<BucketShard>() >= 128);
        assert_eq!(std::mem::align_of::<BucketConfig>(), 128);
        assert_eq!(std::mem::align_of::<BucketState>(), 128);
        assert_eq!(std::mem::size_of::<AtomicBucket>(), 256);

        let shaper = UserShaper::default();
        let limit = SpeedLimit {
            uplink_bps: 1_000_000,
            downlink_bps: 1_000_000,
            burst_bytes: 0,
        };
        shaper.configure_user("vip@test", 0, Some(limit));
        assert!(shaper.is_enabled());
        let gen_before = shaper.shard_generation("plain@test");

        // Default level 0 is unlimited and "plain@test" has no bucket: fast-path no-op.
        shaper.configure_user("plain@test", 0, None);
        assert_eq!(shaper.bucket_count(), 1);
        assert_eq!(shaper.shard_generation("plain@test"), gen_before);
        assert!(shaper.is_enabled());

        // Per-shard generation isolation: configuring a user in one shard does not
        // bump generations of other shards, while apply_policy bumps all shards.
        let mut other_key = String::new();
        for i in 0..1000 {
            let candidate = format!("other-{i}@test");
            if UserShaper::shard_index(&candidate) != UserShaper::shard_index("vip@test") {
                other_key = candidate;
                break;
            }
        }
        assert!(!other_key.is_empty());
        let vip_gen = shaper.shard_generation("vip@test");
        let other_gen = shaper.shard_generation(&other_key);
        shaper.configure_user(
            "vip@test",
            0,
            Some(SpeedLimit {
                uplink_bps: 2_000_000,
                downlink_bps: 2_000_000,
                burst_bytes: 0,
            }),
        );
        assert_eq!(shaper.shard_generation("vip@test"), vip_gen + 1);
        assert_eq!(shaper.shard_generation(&other_key), other_gen);

        shaper.apply_policy(&LevelPolicy::default(), &HashMap::new());
        assert_eq!(shaper.shard_generation("vip@test"), vip_gen + 2);
        assert_eq!(shaper.shard_generation(&other_key), other_gen + 1);

        // Transitioning the only shaped user to unlimited triggers recompute_enabled -> false.
        shaper.configure_user("vip@test", 0, None);
        assert!(!shaper.is_enabled());
    }

    #[test]
    fn fixed_point_increment_matches_div_ceil_across_rates() {
        let rates = [
            1u64,
            100,
            10_000,
            1_250_000,      // 10 Mbit/s
            3_000_000,      // 24 Mbit/s
            125_000_000,    // 1 Gbit/s
            1_000_000_000,  // 8 Gbit/s
            10_000_000_000, // 80 Gbit/s
        ];
        let sizes = [1usize, 64, 1024, 16 * 1024, 64 * 1024];
        for rate in rates {
            let fp32 = AtomicBucket::compute_ns_per_byte_fp32(rate);
            assert!(fp32 > 0);
            for bytes in sizes {
                let exact =
                    u64::try_from(((bytes as u128) * 1_000_000_000u128).div_ceil(rate as u128))
                        .unwrap_or(u64::MAX);
                let approx = AtomicBucket::compute_increment_ns(bytes, fp32);
                assert!(
                    approx >= exact && approx <= exact.saturating_add(1),
                    "rate={rate}, bytes={bytes}: exact={exact}, approx={approx}"
                );
            }
        }
        assert_eq!(AtomicBucket::compute_ns_per_byte_fp32(0), 0);
    }
}
