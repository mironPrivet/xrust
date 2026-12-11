//! Server-side node overload sampler and client-side per-node hint cache.
//!
//! Uses the shared wire codec and scoring math from [`xcommon::hints`].

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Result, ensure};
use serde::Deserialize;
pub use xcommon::hints::{
    CAP_V1, DEFAULT_TTL_SECS, FLAG_BANDWIDTH_KNOWN, FLAG_DRAINING, FLAG_OVERLOADED, NodeHint,
    RequestAddons, decode_request_addons, decode_response_addons, effective_delay,
    effective_delay_ms, encode_request_addons, encode_response_addons, hint_decay,
    parse_bandwidth_bps,
};

use crate::metrics::MetricsRegistry;

fn default_true() -> bool {
    true
}

fn default_max_connections() -> usize {
    4096
}

fn default_ttl() -> u8 {
    DEFAULT_TTL_SECS
}

fn default_sample_interval_ms() -> u64 {
    1000
}

/// Optional top-level `"hints"` JSON configuration section.
///
/// - Server: answers with hints by default, and **only** when the client
///   advertises `hints_cap >= 1`.
/// - Client: advertises only when the section is present (see [`client_enabled`]),
///   because xrust servers older than this feature reject unknown VLESS add-ons.
///   Go Xray ignores them.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HintsConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Configured node link capacity (e.g. `"1Gbit"`, `"500Mbps"`, `"100Mbit"`).
    /// When set, server computes channel utilization against this cap.
    #[serde(default)]
    pub bandwidth: String,
    /// Optional Linux network interface name (e.g. `"eth0"`) for `/proc/net/dev`.
    /// When empty, aggregates all non-loopback interfaces and takes max with process traffic.
    #[serde(default)]
    pub interface: String,
    /// Active connection count corresponding to 100% socket utilization.
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    /// Suggested client cache TTL in seconds (1..=255).
    #[serde(default = "default_ttl")]
    pub ttl: u8,
    /// Background sampling interval in milliseconds (clamped to 200..=10_000).
    #[serde(default = "default_sample_interval_ms")]
    pub sample_interval_ms: u64,
}

/// Whether outbound VLESS requests advertise hint support.
pub fn client_enabled(config: Option<&HintsConfig>) -> bool {
    config.is_some_and(|config| config.enabled)
}

impl Default for HintsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bandwidth: String::new(),
            interface: String::new(),
            max_connections: default_max_connections(),
            ttl: default_ttl(),
            sample_interval_ms: default_sample_interval_ms(),
        }
    }
}

/// Lock-free server-side node load sampler.
///
/// A background task refreshes both **bandwidth/channel utilization** and
/// **hardware utilization** (CPU, RAM, active connections) and packs the
/// resulting 8-byte [`NodeHint`] into a single [`AtomicU64`]. Reading the hint
/// on the VLESS handshake hot path is a single relaxed atomic load.
pub struct NodeLoadSampler {
    enabled: AtomicBool,
    draining: AtomicBool,
    /// Non-zero when a manual/test override hint is installed.
    override_hint: AtomicU64,
    /// Latest sampled hint packed via `NodeHint::to_u64()`.
    current: AtomicU64,
    /// Replaced as a whole by a config hot-reload.
    settings: RwLock<SamplerSettings>,
}

#[derive(Clone)]
struct SamplerSettings {
    bandwidth_bps: Option<u64>,
    interface: Option<String>,
    max_connections: usize,
    ttl_secs: u8,
    sample_interval: Duration,
}

impl Default for NodeLoadSampler {
    fn default() -> Self {
        Self::new(&HintsConfig::default()).expect("default HintsConfig is valid")
    }
}

impl NodeLoadSampler {
    pub fn new(config: &HintsConfig) -> Result<Self> {
        let bandwidth_bps = if config.bandwidth.trim().is_empty() {
            None
        } else {
            let parsed = parse_bandwidth_bps(&config.bandwidth);
            ensure!(
                parsed.is_some(),
                "invalid hints.bandwidth {:?} (expected e.g. \"1Gbit\", \"250Mbit\")",
                config.bandwidth
            );
            parsed
        };
        let interface = {
            let trimmed = config.interface.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        };
        let ttl_secs = if config.ttl == 0 {
            DEFAULT_TTL_SECS
        } else {
            config.ttl
        };
        let max_connections = config.max_connections.max(1);
        let sample_interval = Duration::from_millis(config.sample_interval_ms.clamp(200, 10_000));

        // Seed with an initial idle hint so the very first connection already gets a valid frame.
        let initial = NodeHint::from_metrics(
            bandwidth_bps.map(|_| 0.0),
            0.0,
            read_mem_util().unwrap_or(0.0),
            0.0,
            false,
            ttl_secs,
            0,
        );

        Ok(Self {
            enabled: AtomicBool::new(config.enabled),
            draining: AtomicBool::new(false),
            override_hint: AtomicU64::new(0),
            current: AtomicU64::new(initial.to_u64()),
            settings: RwLock::new(SamplerSettings {
                bandwidth_bps,
                interface,
                max_connections,
                ttl_secs,
                sample_interval,
            }),
        })
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Relaxed);
    }

    /// Takes over the `hints` section of an already validated sampler.
    pub fn reconfigure(&self, next: &Self) {
        *self.settings.write().unwrap() = next.settings.read().unwrap().clone();
        self.set_enabled(next.is_enabled());
    }

    /// Marks this node as draining; subsequent hints immediately carry `FLAG_DRAINING`.
    pub fn set_draining(&self, draining: bool) {
        self.draining.store(draining, Ordering::Relaxed);
    }

    /// Installs or clears an explicit hint override (useful for deterministic tests or control hooks).
    pub fn set_override(&self, hint: Option<NodeHint>) {
        self.override_hint
            .store(hint.map_or(0, |h| h.to_u64()), Ordering::Release);
    }

    /// Lock-free hot-path read of the current server overload hint.
    #[inline]
    pub fn current_hint(&self) -> Option<NodeHint> {
        if !self.enabled.load(Ordering::Relaxed) {
            return None;
        }
        let ov = self.override_hint.load(Ordering::Acquire);
        let raw = if ov != 0 {
            ov
        } else {
            self.current.load(Ordering::Relaxed)
        };
        if raw == 0 {
            return None;
        }
        let mut hint = NodeHint::from_u64(raw);
        if self.draining.load(Ordering::Relaxed) {
            hint.flags |= FLAG_DRAINING;
        }
        Some(hint)
    }

    /// Starts the background sampling loop; stops automatically once all strong references drop.
    pub fn start(self: &Arc<Self>, metrics: Arc<MetricsRegistry>) {
        // Runs even when disabled: a hot-reload may enable hints later.
        let weak = Arc::downgrade(self);
        let mut settings = self.settings.read().unwrap().clone();

        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(settings.sample_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            let mut prev_cpu = read_cpu_jiffies();
            let mut prev_proc_bytes = metrics.total_bytes();
            let mut prev_iface_bytes = read_iface_bytes(settings.interface.as_deref());
            let mut prev_at = Instant::now();
            let mut ewma_bw: f32 = 0.0;
            let mut seq: u8 = 0;

            loop {
                ticker.tick().await;
                let Some(sampler) = weak.upgrade() else {
                    break;
                };
                if !sampler.is_enabled() {
                    continue;
                }
                let next = sampler.settings.read().unwrap().clone();
                if next.sample_interval != settings.sample_interval {
                    ticker = tokio::time::interval(next.sample_interval);
                    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    ticker.reset();
                }
                if next.interface != settings.interface {
                    prev_iface_bytes = read_iface_bytes(next.interface.as_deref());
                }
                settings = next;

                let now = Instant::now();
                let dt_secs = now
                    .saturating_duration_since(prev_at)
                    .as_secs_f64()
                    .max(0.05);
                prev_at = now;

                // Sample /proc/* off the Tokio worker threads.
                let iface_name = settings.interface.clone();
                let (cur_cpu, mem_util, cur_iface_bytes) = tokio::task::spawn_blocking(move || {
                    (
                        read_cpu_jiffies(),
                        read_mem_util().unwrap_or(0.0),
                        read_iface_bytes(iface_name.as_deref()),
                    )
                })
                .await
                .unwrap_or((None, 0.0, None));

                // 1. Hardware: CPU utilization via /proc/stat delta.
                let cpu_util = match (prev_cpu, cur_cpu) {
                    (Some((p_idle, p_total)), Some((c_idle, c_total))) if c_total > p_total => {
                        let d_total = (c_total - p_total) as f64;
                        let d_idle = c_idle.saturating_sub(p_idle) as f64;
                        ((d_total - d_idle) / d_total).clamp(0.0, 1.0) as f32
                    }
                    _ => 0.0,
                };
                prev_cpu = cur_cpu;

                // 2. Hardware: RAM / memory pressure via /proc/meminfo (+ cgroup v2 if set).
                // (sampled above in `mem_util`)

                // 3. Hardware: Active connections / socket count relative to configured max.
                let active_conns = metrics.total_active_connections().max(0) as f64;
                let conn_util =
                    (active_conns / settings.max_connections as f64).clamp(0.0, 1.0) as f32;

                // 4. Bandwidth / channel utilization relative to configured link capacity.
                let cur_proc_bytes = metrics.total_bytes();
                let proc_bps =
                    (cur_proc_bytes.saturating_sub(prev_proc_bytes) as f64 * 8.0) / dt_secs;
                prev_proc_bytes = cur_proc_bytes;

                // A proxied byte crosses the interface twice (RX and TX), and a link's
                // capacity is per direction: use the busier direction, not RX + TX.
                let iface_bps = match (prev_iface_bytes, cur_iface_bytes) {
                    (Some((prev_rx, prev_tx)), Some((cur_rx, cur_tx))) => {
                        let delta = cur_rx
                            .saturating_sub(prev_rx)
                            .max(cur_tx.saturating_sub(prev_tx));
                        (delta as f64 * 8.0) / dt_secs
                    }
                    _ => 0.0,
                };
                prev_iface_bytes = cur_iface_bytes;

                let bw_util = settings.bandwidth_bps.map(|cap_bps| {
                    let observed_bps = if settings.interface.is_some() {
                        iface_bps.max(proc_bps)
                    } else {
                        proc_bps.max(iface_bps)
                    };
                    let instant_util = (observed_bps / cap_bps as f64).clamp(0.0, 1.0) as f32;
                    // EWMA (alpha = 0.4) smooths 1s jitter while reacting quickly to saturation.
                    ewma_bw = 0.4 * instant_util + 0.6 * ewma_bw;
                    ewma_bw
                });

                seq = seq.wrapping_add(1);
                let draining = sampler.draining.load(Ordering::Relaxed);
                let hint = NodeHint::from_metrics(
                    bw_util,
                    cpu_util,
                    mem_util,
                    conn_util,
                    draining,
                    settings.ttl_secs,
                    seq,
                );
                sampler.current.store(hint.to_u64(), Ordering::Relaxed);
            }
        });
    }
}

/// Cached server hint together with the monotonic reception timestamp.
#[derive(Clone, Copy, Debug)]
pub struct CachedHint {
    pub hint: NodeHint,
    pub received_at: Instant,
}

/// Client-side thread-safe cache of per-outbound-tag [`NodeHint`]s with TTL decay.
///
/// Designed as a clean, lock-light interface consumed by `balancer.rs`,
/// `observatory` / `burstObservatory`, and reactive balancing.
#[derive(Default)]
pub struct HintCache {
    entries: RwLock<HashMap<String, CachedHint>>,
}

impl HintCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a newly received [`NodeHint`] for outbound `tag`.
    pub fn record(&self, tag: &str, hint: NodeHint) {
        self.record_at(tag, hint, Instant::now());
    }

    /// Records a [`NodeHint`] at an explicit timestamp (deterministic testing).
    pub fn record_at(&self, tag: &str, hint: NodeHint, now: Instant) {
        if tag.is_empty() {
            return;
        }
        let mut guard = self.entries.write().unwrap();
        guard.insert(
            tag.to_owned(),
            CachedHint {
                hint,
                received_at: now,
            },
        );
    }

    /// Returns the cached hint for `tag` if it has not fully expired (`age < 2 * ttl`).
    pub fn get(&self, tag: &str) -> Option<CachedHint> {
        self.get_at(tag, Instant::now())
    }

    pub fn get_at(&self, tag: &str, now: Instant) -> Option<CachedHint> {
        let entry = *self.entries.read().unwrap().get(tag)?;
        let decay = hint_decay(
            now.saturating_duration_since(entry.received_at),
            entry.hint.ttl(),
        );
        (decay > 0.0).then_some(entry)
    }

    /// Returns `(hint, decay)` for `tag` where `decay` is in `(0.0, 1.0]`, or `None` if absent/expired.
    pub fn effective_hint(&self, tag: &str) -> Option<(NodeHint, f64)> {
        self.effective_hint_at(tag, Instant::now())
    }

    pub fn effective_hint_at(&self, tag: &str, now: Instant) -> Option<(NodeHint, f64)> {
        let entry = *self.entries.read().unwrap().get(tag)?;
        let decay = hint_decay(
            now.saturating_duration_since(entry.received_at),
            entry.hint.ttl(),
        );
        (decay > 0.0).then_some((entry.hint, decay))
    }

    /// Combines `measured_rtt` (from `observatory`/`burstObservatory`) with any fresh
    /// cached overload hint for `tag`. Returns `measured_rtt` unchanged if no fresh hint exists.
    pub fn effective_delay(&self, tag: &str, measured_rtt: Duration) -> Duration {
        self.effective_delay_at(tag, measured_rtt, Instant::now())
    }

    pub fn effective_delay_at(&self, tag: &str, measured_rtt: Duration, now: Instant) -> Duration {
        match self.effective_hint_at(tag, now) {
            Some((hint, decay)) => effective_delay(measured_rtt, &hint, decay),
            None => measured_rtt,
        }
    }

    /// Returns `true` if `tag` currently has a fresh hint indicating overload or draining.
    pub fn is_overloaded_or_draining(&self, tag: &str) -> bool {
        self.effective_hint(tag)
            .is_some_and(|(h, decay)| decay >= 0.25 && (h.is_overloaded() || h.is_draining()))
    }

    /// Returns a snapshot of all non-expired cached hints.
    pub fn snapshot(&self) -> HashMap<String, CachedHint> {
        let now = Instant::now();
        self.entries
            .read()
            .unwrap()
            .iter()
            .filter_map(|(k, v)| {
                let decay = hint_decay(now.saturating_duration_since(v.received_at), v.hint.ttl());
                (decay > 0.0).then(|| (k.clone(), *v))
            })
            .collect()
    }

    /// Removes any cached hint for `tag`.
    pub fn clear(&self, tag: &str) {
        self.entries.write().unwrap().remove(tag);
    }
}

/// Reads `(idle_jiffies, total_jiffies)` from Linux `/proc/stat`.
fn read_cpu_jiffies() -> Option<(u64, u64)> {
    #[cfg(target_os = "linux")]
    {
        let content = std::fs::read_to_string("/proc/stat").ok()?;
        parse_proc_stat_cpu(&content)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn parse_proc_stat_cpu(content: &str) -> Option<(u64, u64)> {
    let line = content.lines().find(|l| l.starts_with("cpu "))?;
    let mut vals = line
        .split_whitespace()
        .skip(1)
        .filter_map(|s| s.parse::<u64>().ok());
    let user = vals.next()?;
    let nice = vals.next()?;
    let system = vals.next()?;
    let idle = vals.next()?;
    let iowait = vals.next().unwrap_or(0);
    let irq = vals.next().unwrap_or(0);
    let softirq = vals.next().unwrap_or(0);
    let steal = vals.next().unwrap_or(0);
    let idle_all = idle.saturating_add(iowait);
    let total = user
        .saturating_add(nice)
        .saturating_add(system)
        .saturating_add(idle_all)
        .saturating_add(irq)
        .saturating_add(softirq)
        .saturating_add(steal);
    Some((idle_all, total))
}

/// Reads system RAM utilization (`0.0..=1.0`) from `/proc/meminfo` (and cgroup v2 if limited).
fn read_mem_util() -> Option<f32> {
    #[cfg(target_os = "linux")]
    {
        let sys_util = std::fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|c| parse_proc_meminfo(&c));
        let cg_util = read_cgroup_mem_util();
        match (sys_util, cg_util) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn parse_proc_meminfo(content: &str) -> Option<f32> {
    let mut total: Option<u64> = None;
    let mut available: Option<u64> = None;
    let mut free: Option<u64> = None;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total = rest.split_whitespace().next().and_then(|s| s.parse().ok());
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            available = rest.split_whitespace().next().and_then(|s| s.parse().ok());
        } else if let Some(rest) = line.strip_prefix("MemFree:") {
            free = rest.split_whitespace().next().and_then(|s| s.parse().ok());
        }
        if total.is_some() && available.is_some() {
            break;
        }
    }
    let total = total.filter(|&t| t > 0)?;
    let avail = available.or(free).unwrap_or(0).min(total);
    Some(((total - avail) as f64 / total as f64).clamp(0.0, 1.0) as f32)
}

#[cfg(target_os = "linux")]
fn read_cgroup_mem_util() -> Option<f32> {
    let max_str = std::fs::read_to_string("/sys/fs/cgroup/memory.max").ok()?;
    let max_bytes: u64 = max_str.trim().parse().ok()?;
    if max_bytes == 0 {
        return None;
    }
    let cur_str = std::fs::read_to_string("/sys/fs/cgroup/memory.current").ok()?;
    let cur_bytes: u64 = cur_str.trim().parse().ok()?;
    let inactive_file = std::fs::read_to_string("/sys/fs/cgroup/memory.stat")
        .ok()
        .map_or(0, |stat| parse_inactive_file(&stat));
    Some(cgroup_mem_ratio(cur_bytes, inactive_file, max_bytes))
}

/// `inactive_file` from cgroup v2 `memory.stat` (reclaimable page cache).
fn parse_inactive_file(stat: &str) -> u64 {
    stat.lines()
        .find_map(|line| line.strip_prefix("inactive_file "))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0)
}

/// Working-set ratio: page cache is reclaimable, so it is not memory pressure.
fn cgroup_mem_ratio(current: u64, inactive_file: u64, max: u64) -> f32 {
    (current.saturating_sub(inactive_file) as f64 / max as f64).clamp(0.0, 1.0) as f32
}

/// Reads total (RX, TX) bytes from Linux `/proc/net/dev` for `iface` (or all non-loopback if `None`).
fn read_iface_bytes(iface: Option<&str>) -> Option<(u64, u64)> {
    #[cfg(target_os = "linux")]
    {
        let content = std::fs::read_to_string("/proc/net/dev").ok()?;
        parse_proc_net_dev(&content, iface)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = iface;
        None
    }
}

fn parse_proc_net_dev(content: &str, target_iface: Option<&str>) -> Option<(u64, u64)> {
    let mut sum_rx = 0u64;
    let mut sum_tx = 0u64;
    let mut found = false;
    for line in content.lines().skip(2) {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if let Some(target) = target_iface {
            if name != target {
                continue;
            }
        } else if name == "lo" {
            continue;
        }
        let cols: Vec<&str> = rest.split_whitespace().collect();
        if cols.len() >= 9 {
            let rx = cols[0].parse::<u64>().unwrap_or(0);
            let tx = cols[8].parse::<u64>().unwrap_or(0);
            sum_rx = sum_rx.saturating_add(rx);
            sum_tx = sum_tx.saturating_add(tx);
            found = true;
        }
    }
    found.then_some((sum_rx, sum_tx))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cgroup_memory_excludes_inactive_page_cache() {
        let stat = "anon 100\ninactive_file 4096\nactive_file 10\n";
        assert_eq!(parse_inactive_file(stat), 4096);
        assert_eq!(parse_inactive_file("anon 1\n"), 0);
        let ratio = cgroup_mem_ratio(10_000, 6_000, 10_000);
        assert!((ratio - 0.4).abs() < 1e-6);
        assert_eq!(cgroup_mem_ratio(100, 500, 1000), 0.0);
    }

    #[test]
    fn proc_parsers_work() {
        let stat = "cpu  100 10 50 800 40 0 0 0 0 0\ncpu0 50 5 25 400 20 0 0 0 0 0\n";
        assert_eq!(parse_proc_stat_cpu(stat), Some((840, 1000)));

        let mem = "MemTotal:       16000000 kB\nMemFree:         2000000 kB\nMemAvailable:    4000000 kB\n";
        let util = parse_proc_meminfo(mem).unwrap();
        assert!((util - 0.75).abs() < 1e-4);

        let net = "Inter-|   Receive |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets\n    lo: 999 0 0 0 0 0 0 0 999 0\n  eth0: 1000 1 0 0 0 0 0 0 2000 1\n  eth1: 500 1 0 0 0 0 0 0 500 1\n";
        assert_eq!(parse_proc_net_dev(net, Some("eth0")), Some((1000, 2000)));
        assert_eq!(parse_proc_net_dev(net, None), Some((1500, 2500)));
        assert_eq!(parse_proc_net_dev(net, Some("missing")), None);
    }

    #[test]
    fn hint_cache_ttl_and_decay() {
        let cache = HintCache::new();
        let t0 = Instant::now();
        let hot = NodeHint::from_metrics(Some(0.95), 0.90, 0.50, 0.20, false, 10, 1);
        cache.record_at("node-a", hot, t0);

        // Within TTL (5s <= 10s): full penalty.
        let eff_fresh = cache.effective_delay_at(
            "node-a",
            Duration::from_millis(30),
            t0 + Duration::from_secs(5),
        );
        assert!(eff_fresh > Duration::from_millis(400), "got {eff_fresh:?}");

        // Halfway through decay (15s = ttl + 0.5*ttl): partial penalty, still > raw ping.
        let eff_mid = cache.effective_delay_at(
            "node-a",
            Duration::from_millis(30),
            t0 + Duration::from_secs(15),
        );
        assert!(
            eff_mid > Duration::from_millis(30) && eff_mid < eff_fresh,
            "got {eff_mid:?}"
        );

        // Expired (20s >= 2*ttl): returns raw ping unchanged.
        let eff_expired = cache.effective_delay_at(
            "node-a",
            Duration::from_millis(30),
            t0 + Duration::from_secs(20),
        );
        assert_eq!(eff_expired, Duration::from_millis(30));
        assert!(
            cache
                .get_at("node-a", t0 + Duration::from_secs(20))
                .is_none()
        );
    }

    #[test]
    fn sampler_override_and_draining() {
        let sampler = NodeLoadSampler::new(&HintsConfig {
            bandwidth: "1Gbit".into(),
            ..Default::default()
        })
        .unwrap();
        let initial = sampler.current_hint().unwrap();
        assert!(initial.has_bandwidth());
        assert!(!initial.is_draining());

        let hot = NodeHint::from_metrics(Some(0.95), 0.10, 0.10, 0.10, false, 15, 7);
        sampler.set_override(Some(hot));
        assert_eq!(sampler.current_hint(), Some(hot));

        sampler.set_draining(true);
        assert!(sampler.current_hint().unwrap().is_draining());

        sampler.set_override(None);
        assert!(sampler.current_hint().unwrap().is_draining());

        sampler.set_enabled(false);
        assert!(sampler.current_hint().is_none());
    }
}
