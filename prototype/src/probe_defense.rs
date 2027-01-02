//! Active probing defense: per-IP sliding-window tracker that detects and
//! temporarily bans repeated REALITY shortId/SNI probes, REALITY replay
//! attempts, VLESS unknown-UUID brute-force, and non-TLS scanners.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

const SHARDS: usize = 64;
const _: () = assert!(SHARDS.is_power_of_two());

fn default_enabled() -> bool {
    true
}

fn default_max_failures() -> u32 {
    10
}

fn default_window_secs() -> u64 {
    60
}

fn default_ban_secs() -> u64 {
    300
}

fn default_max_entries() -> usize {
    65_536
}

/// Configuration for [`ProbeDefense`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeDefenseConfig {
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default = "default_max_failures")]
    pub max_failures: u32,
    #[serde(default = "default_window_secs")]
    pub window_secs: u64,
    #[serde(default = "default_ban_secs")]
    pub ban_secs: u64,
    #[serde(default)]
    pub tarpit_ms: u64,
    #[serde(default = "default_max_entries")]
    pub max_entries: usize,
    #[serde(default)]
    pub webhook_url: Option<String>,
}

impl Default for ProbeDefenseConfig {
    fn default() -> Self {
        Self {
            enabled: default_enabled(),
            max_failures: default_max_failures(),
            window_secs: default_window_secs(),
            ban_secs: default_ban_secs(),
            tarpit_ms: 0,
            max_entries: default_max_entries(),
            webhook_url: None,
        }
    }
}

/// Classification of an active probing or authentication failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(usize)]
pub enum ProbeCategory {
    RealityShortId = 0,
    RealityReplay = 1,
    VlessUnknownUuid = 2,
    Scanner = 3,
}

impl ProbeCategory {
    pub const ALL: [Self; 4] = [
        Self::RealityShortId,
        Self::RealityReplay,
        Self::VlessUnknownUuid,
        Self::Scanner,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RealityShortId => "reality_short_id",
            Self::RealityReplay => "reality_replay",
            Self::VlessUnknownUuid => "vless_unknown_uuid",
            Self::Scanner => "scanner",
        }
    }
}

/// Result of recording a failure for a peer IP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureOutcome {
    Disabled,
    Recorded { count: u32, tarpit: Duration },
    Banned { ban_secs: u64, tarpit: Duration },
    AlreadyBanned { tarpit: Duration },
}

impl FailureOutcome {
    /// Returns the configured tarpit delay, if any.
    pub fn tarpit(self) -> Duration {
        match self {
            Self::Disabled => Duration::ZERO,
            Self::Recorded { tarpit, .. }
            | Self::Banned { tarpit, .. }
            | Self::AlreadyBanned { tarpit } => tarpit,
        }
    }
}

/// Point-in-time snapshot of probe defense counters for Prometheus export.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProbeDefenseMetrics {
    pub events: [u64; 4],
    pub bans: [u64; 4],
    pub active_bans: u64,
}

struct IpEntry {
    failures: VecDeque<Instant>,
    banned_until: Option<Instant>,
    last_seen: Instant,
}

#[derive(Default)]
struct Shard {
    entries: HashMap<IpAddr, IpEntry>,
}

#[repr(align(128))]
struct PaddedAtomicU64(AtomicU64);

impl PaddedAtomicU64 {
    const fn new(v: u64) -> Self {
        Self(AtomicU64::new(v))
    }
}

/// Sharded, bounded-memory per-IP active probing defense tracker.
pub struct ProbeDefense {
    enabled: AtomicBool,
    config: RwLock<ProbeDefenseConfig>,
    shards: Box<[Mutex<Shard>; SHARDS]>,
    active_bans: PaddedAtomicU64,
    events_total: [PaddedAtomicU64; 4],
    bans_total: [PaddedAtomicU64; 4],
}

static GLOBAL: LazyLock<ProbeDefense> =
    LazyLock::new(|| ProbeDefense::new(ProbeDefenseConfig::default()));

/// Returns the process-wide [`ProbeDefense`] instance.
pub fn global() -> &'static ProbeDefense {
    &GLOBAL
}

/// Updates the process-wide [`ProbeDefense`] configuration.
pub fn configure_global(config: ProbeDefenseConfig) {
    global().reconfigure(config);
}

#[inline]
fn shard_index(ip: IpAddr) -> usize {
    let mut h: u64 = match ip {
        IpAddr::V4(v4) => u64::from(u32::from(v4)),
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            (bits as u64) ^ ((bits >> 64) as u64).rotate_left(17)
        }
    };
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    (h as usize) & (SHARDS - 1)
}

impl ProbeDefense {
    pub fn new(config: ProbeDefenseConfig) -> Self {
        let enabled = config.enabled;
        Self {
            enabled: AtomicBool::new(enabled),
            config: RwLock::new(config),
            shards: Box::new(std::array::from_fn(|_| Mutex::new(Shard::default()))),
            active_bans: PaddedAtomicU64::new(0),
            events_total: std::array::from_fn(|_| PaddedAtomicU64::new(0)),
            bans_total: std::array::from_fn(|_| PaddedAtomicU64::new(0)),
        }
    }

    /// Replaces the runtime configuration without discarding existing counters.
    pub fn reconfigure(&self, config: ProbeDefenseConfig) {
        self.enabled.store(config.enabled, Ordering::Release);
        *self.config.write().unwrap_or_else(|e| e.into_inner()) = config;
    }

    /// Fast-path check whether `ip` is currently banned.
    /// Zero-lock when disabled or when no bans are active.
    #[inline]
    pub fn is_banned(&self, ip: IpAddr) -> bool {
        self.is_banned_at(ip, Instant::now())
    }

    pub(crate) fn is_banned_at(&self, ip: IpAddr, now: Instant) -> bool {
        if !self.enabled.load(Ordering::Acquire) {
            return false;
        }
        if self.active_bans.0.load(Ordering::Acquire) == 0 {
            return false;
        }
        let mut shard = self.shards[shard_index(ip)]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(entry) = shard.entries.get_mut(&ip) else {
            return false;
        };
        let Some(until) = entry.banned_until else {
            return false;
        };
        if until > now {
            true
        } else {
            entry.banned_until = None;
            self.dec_active_bans();
            false
        }
    }

    /// Records a probing / auth failure for `ip` under `category`.
    pub fn record_failure(&self, ip: IpAddr, category: ProbeCategory) -> FailureOutcome {
        self.record_failure_at(ip, category, Instant::now())
    }

    pub(crate) fn record_failure_at(
        &self,
        ip: IpAddr,
        category: ProbeCategory,
        now: Instant,
    ) -> FailureOutcome {
        if !self.enabled.load(Ordering::Acquire) {
            return FailureOutcome::Disabled;
        }
        let cfg = self
            .config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if !cfg.enabled {
            return FailureOutcome::Disabled;
        }

        self.events_total[category as usize]
            .0
            .fetch_add(1, Ordering::Relaxed);

        let window = Duration::from_secs(cfg.window_secs.max(1));
        let ban_duration = Duration::from_secs(cfg.ban_secs.max(1));
        let max_failures = cfg.max_failures.max(1);
        let tarpit = Duration::from_millis(cfg.tarpit_ms);
        let max_per_shard = (cfg.max_entries.max(SHARDS) + SHARDS - 1) / SHARDS;

        let outcome = {
            let mut shard = self.shards[shard_index(ip)]
                .lock()
                .unwrap_or_else(|e| e.into_inner());

            if !shard.entries.contains_key(&ip) && shard.entries.len() >= max_per_shard {
                self.evict_shard(&mut shard, now, window, max_per_shard);
            }

            let entry = shard.entries.entry(ip).or_insert_with(|| IpEntry {
                failures: VecDeque::with_capacity(max_failures.min(16) as usize),
                banned_until: None,
                last_seen: now,
            });
            entry.last_seen = now;

            if let Some(until) = entry.banned_until {
                if until > now {
                    return FailureOutcome::AlreadyBanned { tarpit };
                }
                entry.banned_until = None;
                self.dec_active_bans();
            }

            while let Some(&ts) = entry.failures.front() {
                if now.saturating_duration_since(ts) >= window {
                    entry.failures.pop_front();
                } else {
                    break;
                }
            }
            entry.failures.push_back(now);
            let count = entry.failures.len() as u32;

            if count >= max_failures {
                entry.failures.clear();
                entry.banned_until = Some(now + ban_duration);
                self.active_bans.0.fetch_add(1, Ordering::AcqRel);
                self.bans_total[category as usize]
                    .0
                    .fetch_add(1, Ordering::Relaxed);
                FailureOutcome::Banned {
                    ban_secs: ban_duration.as_secs(),
                    tarpit,
                }
            } else {
                FailureOutcome::Recorded { count, tarpit }
            }
        };

        if let FailureOutcome::Banned { ban_secs, .. } = outcome {
            crate::log::warn(
                "security/probe-defense",
                &format!(
                    "banned peer {ip} for {ban_secs}s after repeated {} failures",
                    category.as_str()
                ),
            );
            if let Some(url) = cfg.webhook_url.as_deref()
                && !url.is_empty()
            {
                spawn_ban_webhook(url.to_owned(), ip, category, ban_secs);
            }
        }

        outcome
    }

    /// Returns a snapshot of all Prometheus counters.
    pub fn metrics_snapshot(&self) -> ProbeDefenseMetrics {
        ProbeDefenseMetrics {
            events: std::array::from_fn(|i| self.events_total[i].0.load(Ordering::Relaxed)),
            bans: std::array::from_fn(|i| self.bans_total[i].0.load(Ordering::Relaxed)),
            active_bans: self.active_bans.0.load(Ordering::Relaxed),
        }
    }

    #[cfg(test)]
    fn tracked_entries(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.lock().unwrap_or_else(|e| e.into_inner()).entries.len())
            .sum()
    }

    fn dec_active_bans(&self) {
        let _ = self
            .active_bans
            .0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                Some(cur.saturating_sub(1))
            });
    }

    fn evict_shard(&self, shard: &mut Shard, now: Instant, window: Duration, max_per_shard: usize) {
        let mut expired_bans = 0u64;
        shard.entries.retain(|_, entry| {
            if let Some(until) = entry.banned_until {
                if until > now {
                    return true;
                }
                expired_bans += 1;
                entry.banned_until = None;
            }
            now.saturating_duration_since(entry.last_seen) < window
        });
        if expired_bans > 0 {
            let _ = self
                .active_bans
                .0
                .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                    Some(cur.saturating_sub(expired_bans))
                });
        }
        if shard.entries.len() >= max_per_shard
            && let Some((&oldest_ip, _)) = shard
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_seen)
        {
            if let Some(removed) = shard.entries.remove(&oldest_ip)
                && removed.banned_until.is_some_and(|until| until > now)
            {
                self.dec_active_bans();
            }
        }
    }
}

fn spawn_ban_webhook(url: String, ip: IpAddr, category: ProbeCategory, ban_secs: u64) {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let body = serde_json::json!({
        "event": "probe_defense_ban",
        "ip": ip.to_string(),
        "category": category.as_str(),
        "banDurationSec": ban_secs,
        "ts": ts,
    })
    .to_string();

    handle.spawn(async move {
        let _ = post_webhook_best_effort(&url, &body).await;
    });
}

async fn post_webhook_best_effort(url: &str, body: &str) -> anyhow::Result<()> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| anyhow::anyhow!("probe defense webhook supports http:// URLs"))?;
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let addr = if host_port.contains(':') {
        host_port.to_owned()
    } else {
        format!("{host_port}:80")
    };
    let mut stream = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::TcpStream::connect(&addr),
    )
    .await??;
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    tokio::io::AsyncWriteExt::write_all(&mut stream, req.as_bytes()).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ip(n: u32) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(0x0a00_0000 | n))
    }

    #[test]
    fn disabled_mode_never_tracks_or_bans() {
        let defense = ProbeDefense::new(ProbeDefenseConfig {
            enabled: false,
            max_failures: 2,
            ..Default::default()
        });
        let peer = ip(1);
        let now = Instant::now();
        for _ in 0..5 {
            assert_eq!(
                defense.record_failure_at(peer, ProbeCategory::RealityShortId, now),
                FailureOutcome::Disabled
            );
        }
        assert!(!defense.is_banned_at(peer, now));
        assert_eq!(defense.tracked_entries(), 0);
        let snap = defense.metrics_snapshot();
        assert_eq!(snap.events, [0; 4]);
        assert_eq!(snap.bans, [0; 4]);
        assert_eq!(snap.active_bans, 0);
    }

    #[test]
    fn ban_threshold_and_expiry() {
        let defense = ProbeDefense::new(ProbeDefenseConfig {
            enabled: true,
            max_failures: 3,
            window_secs: 60,
            ban_secs: 120,
            tarpit_ms: 50,
            max_entries: 1024,
            webhook_url: None,
        });
        let peer = ip(2);
        let t0 = Instant::now();

        assert_eq!(
            defense.record_failure_at(peer, ProbeCategory::VlessUnknownUuid, t0),
            FailureOutcome::Recorded {
                count: 1,
                tarpit: Duration::from_millis(50)
            }
        );
        assert!(!defense.is_banned_at(peer, t0));

        assert_eq!(
            defense.record_failure_at(
                peer,
                ProbeCategory::VlessUnknownUuid,
                t0 + Duration::from_secs(10)
            ),
            FailureOutcome::Recorded {
                count: 2,
                tarpit: Duration::from_millis(50)
            }
        );
        assert!(!defense.is_banned_at(peer, t0 + Duration::from_secs(10)));

        assert_eq!(
            defense.record_failure_at(
                peer,
                ProbeCategory::VlessUnknownUuid,
                t0 + Duration::from_secs(20)
            ),
            FailureOutcome::Banned {
                ban_secs: 120,
                tarpit: Duration::from_millis(50)
            }
        );
        assert!(defense.is_banned_at(peer, t0 + Duration::from_secs(21)));
        assert!(defense.is_banned_at(peer, t0 + Duration::from_secs(139)));

        // Already banned during ban window.
        assert_eq!(
            defense.record_failure_at(
                peer,
                ProbeCategory::VlessUnknownUuid,
                t0 + Duration::from_secs(30)
            ),
            FailureOutcome::AlreadyBanned {
                tarpit: Duration::from_millis(50)
            }
        );

        // Ban expires at t0 + 20 + 120 = t0 + 140.
        assert!(!defense.is_banned_at(peer, t0 + Duration::from_secs(141)));

        let snap = defense.metrics_snapshot();
        assert_eq!(snap.events[ProbeCategory::VlessUnknownUuid as usize], 4);
        assert_eq!(snap.bans[ProbeCategory::VlessUnknownUuid as usize], 1);
        assert_eq!(snap.active_bans, 0);
    }

    #[test]
    fn sliding_window_expiration_prevents_false_ban() {
        let defense = ProbeDefense::new(ProbeDefenseConfig {
            enabled: true,
            max_failures: 3,
            window_secs: 30,
            ban_secs: 60,
            ..Default::default()
        });
        let peer = ip(3);
        let t0 = Instant::now();

        assert_eq!(
            defense.record_failure_at(peer, ProbeCategory::RealityReplay, t0),
            FailureOutcome::Recorded {
                count: 1,
                tarpit: Duration::ZERO
            }
        );
        assert_eq!(
            defense.record_failure_at(
                peer,
                ProbeCategory::RealityReplay,
                t0 + Duration::from_secs(20)
            ),
            FailureOutcome::Recorded {
                count: 2,
                tarpit: Duration::ZERO
            }
        );
        // At t0 + 35s, the first failure (t0) has expired from the 30s window.
        assert_eq!(
            defense.record_failure_at(
                peer,
                ProbeCategory::RealityReplay,
                t0 + Duration::from_secs(35)
            ),
            FailureOutcome::Recorded {
                count: 2,
                tarpit: Duration::ZERO
            }
        );
        assert!(!defense.is_banned_at(peer, t0 + Duration::from_secs(35)));
    }

    #[test]
    fn bounded_capacity_evicts_oldest_entries() {
        let max_entries = 128; // 2 entries per shard across 64 shards
        let defense = ProbeDefense::new(ProbeDefenseConfig {
            enabled: true,
            max_failures: 10,
            window_secs: 60,
            ban_secs: 300,
            tarpit_ms: 0,
            max_entries,
            webhook_url: None,
        });
        let t0 = Instant::now();
        for i in 0..1000u32 {
            defense.record_failure_at(
                ip(i),
                ProbeCategory::Scanner,
                t0 + Duration::from_millis(u64::from(i)),
            );
        }
        assert!(
            defense.tracked_entries() <= max_entries,
            "tracked {} exceeded max_entries {max_entries}",
            defense.tracked_entries()
        );
    }
}
