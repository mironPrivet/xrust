//! Xray's balancers, observatory, and burst observatory that measure outbounds.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use regex::Regex;
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout};

use crate::backend::{Backend, Tunnel, dial};
use crate::hints::HintCache;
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

#[derive(Clone, Debug, Default)]
struct NodeReactiveState {
    /// True when the node has been immediately evicted due to a dial/handshake or probe failure.
    evicted: bool,
    /// Number of consecutive failures since eviction.
    consecutive_failures: u32,
    /// Number of consecutive successful recovery probes while evicted (hysteresis).
    recovery_successes: u32,
    /// Earliest instant the background loop should run the next accelerated recovery probe.
    next_recovery_probe_at: Option<Instant>,
    /// Slow EWMA baseline of healthy observatory probe RTTs.
    probe_baseline: Option<Duration>,
    /// Slow EWMA baseline of healthy real-traffic dial/handshake RTTs.
    dial_baseline: Option<Duration>,
    /// Active RTT spike penalty added to effective RTT during a sudden latency jump.
    spike_penalty: Duration,
    /// Timestamp when `spike_penalty` was last set or refreshed.
    spike_at: Option<Instant>,
    /// Consecutive healthy probe samples after a spike (hysteresis for clearing penalty).
    post_spike_healthy: u32,
    /// True when an immediate background verification probe was requested (e.g. dial RTT spike).
    probe_requested: bool,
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
    nodes: RwLock<HashMap<String, NodeReactiveState>>,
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
            nodes: RwLock::default(),
            wake: Arc::new(tokio::sync::Notify::new()),
        }
    }

    fn wake_handle(&self) -> Arc<tokio::sync::Notify> {
        self.wake.clone()
    }

    fn record_failure_at(&self, tag: &str, now: Instant, max_interval: Duration) {
        {
            let mut nodes = self.nodes.write().unwrap();
            let state = nodes.entry(tag.to_owned()).or_default();
            state.evicted = true;
            state.consecutive_failures = state.consecutive_failures.saturating_add(1);
            state.recovery_successes = 0;
            state.probe_requested = false;
            let backoff = recovery_backoff(state.consecutive_failures, max_interval);
            state.next_recovery_probe_at = Some(now + backoff);
        }
        self.wake.notify_one();
    }

    fn record_probe_success_at(&self, tag: &str, rtt: Duration, now: Instant) {
        let mut notify = false;
        {
            let mut nodes = self.nodes.write().unwrap();
            let state = nodes.entry(tag.to_owned()).or_default();
            state.probe_requested = false;
            if state.evicted {
                state.recovery_successes = state.recovery_successes.saturating_add(1);
                if state.recovery_successes >= RECOVERY_SUCCESS_THRESHOLD {
                    // Hysteresis threshold met: smoothly restore the node.
                    state.evicted = false;
                    state.consecutive_failures = 0;
                    state.recovery_successes = 0;
                    state.next_recovery_probe_at = None;
                    state.spike_penalty = Duration::ZERO;
                    state.spike_at = None;
                    state.post_spike_healthy = 0;
                    state.probe_baseline = Some(match state.probe_baseline {
                        Some(prev) => ewma_duration(prev, rtt, 0.5),
                        None => rtt,
                    });
                } else {
                    // Schedule the confirmation probe quickly.
                    state.next_recovery_probe_at = Some(now + RECOVERY_INITIAL_BACKOFF);
                    notify = true;
                }
            } else if let Some(base) = state.probe_baseline {
                if is_rtt_spike(base, rtt) {
                    let excess = rtt.saturating_sub(base);
                    state.spike_penalty = state.spike_penalty.max(excess);
                    state.spike_at = Some(now);
                    state.post_spike_healthy = 0;
                    // Nudge baseline only slightly (5%) so a sustained shift eventually adapts
                    // while sudden spikes remain penalized immediately.
                    state.probe_baseline = Some(ewma_duration(base, rtt, 0.05));
                } else {
                    state.probe_baseline = Some(ewma_duration(base, rtt, EWMA_BASELINE_ALPHA));
                    if !state.spike_penalty.is_zero() {
                        state.post_spike_healthy = state.post_spike_healthy.saturating_add(1);
                        if state.post_spike_healthy >= RECOVERY_SUCCESS_THRESHOLD {
                            state.spike_penalty = Duration::ZERO;
                            state.spike_at = None;
                            state.post_spike_healthy = 0;
                        }
                    }
                }
            } else {
                state.probe_baseline = Some(rtt);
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
        let mut notify = false;
        {
            let mut nodes = self.nodes.write().unwrap();
            let state = nodes.entry(tag.to_owned()).or_default();
            if state.evicted {
                return;
            }
            if let Some(base) = state.dial_baseline {
                if is_rtt_spike(base, rtt) {
                    let excess = rtt.saturating_sub(base);
                    state.spike_penalty = state.spike_penalty.max(excess);
                    state.spike_at = Some(now);
                    state.post_spike_healthy = 0;
                    state.probe_requested = true;
                    notify = true;
                } else {
                    state.dial_baseline = Some(ewma_duration(base, rtt, EWMA_BASELINE_ALPHA));
                }
            } else {
                state.dial_baseline = Some(rtt);
            }
        }
        if notify {
            self.wake.notify_one();
        }
    }

    fn is_evicted(&self, tag: &str) -> bool {
        self.nodes
            .read()
            .unwrap()
            .get(tag)
            .is_some_and(|s| s.evicted)
    }

    fn spike_penalty_at(&self, tag: &str, now: Instant) -> Duration {
        let nodes = self.nodes.read().unwrap();
        let Some(state) = nodes.get(tag) else {
            return Duration::ZERO;
        };
        if state.spike_penalty.is_zero() {
            return Duration::ZERO;
        }
        let Some(spike_at) = state.spike_at else {
            return Duration::ZERO;
        };
        let age = now.saturating_duration_since(spike_at);
        if age >= SPIKE_DECAY_WINDOW {
            return Duration::ZERO;
        }
        let remaining = 1.0 - (age.as_secs_f64() / SPIKE_DECAY_WINDOW.as_secs_f64());
        let nanos = state.spike_penalty.as_secs_f64() * 1e9 * remaining;
        if !nanos.is_finite() || nanos <= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_nanos(nanos.min(u64::MAX as f64) as u64)
        }
    }

    fn has_evicted(&self) -> bool {
        self.nodes.read().unwrap().values().any(|s| s.evicted)
    }

    fn next_probe_deadline(&self, now: Instant, allowed_tags: &[String]) -> Option<Instant> {
        let nodes = self.nodes.read().unwrap();
        let mut earliest: Option<Instant> = None;
        for tag in allowed_tags {
            let Some(state) = nodes.get(tag) else {
                continue;
            };
            if state.probe_requested {
                return Some(now);
            }
            if state.evicted
                && let Some(at) = state.next_recovery_probe_at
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
        let mut nodes = self.nodes.write().unwrap();
        let mut due = Vec::new();
        for tag in allowed_tags {
            let Some(state) = nodes.get_mut(tag) else {
                continue;
            };
            let is_due = state.probe_requested
                || (state.evicted && state.next_recovery_probe_at.is_some_and(|at| at <= now));
            if is_due {
                state.probe_requested = false;
                if state.evicted {
                    // Temporarily push deadline forward until probe completes so we don't spin.
                    let backoff = recovery_backoff(state.consecutive_failures, max_interval);
                    state.next_recovery_probe_at = Some(now + backoff);
                }
                due.push(tag.clone());
            }
        }
        due
    }
}

pub enum Observer {
    Observatory(Observatory),
    Burst(BurstObservatory),
}

impl Observer {
    pub(crate) fn status(&self, tag: &str) -> Option<OutboundHealth> {
        match self {
            Self::Observatory(observatory) => observatory.status(tag),
            Self::Burst(burst) => burst.status(tag),
        }
    }

    pub fn tags(&self) -> &[String] {
        match self {
            Self::Observatory(observatory) => &observatory.tags,
            Self::Burst(burst) => &burst.tags,
        }
    }

    pub fn tracks(&self, tag: &str) -> bool {
        self.tags().iter().any(|t| t == tag)
    }

    fn reactive(&self) -> &ReactiveTracker {
        match self {
            Self::Observatory(observatory) => &observatory.reactive,
            Self::Burst(burst) => &burst.reactive,
        }
    }

    fn interval(&self) -> Duration {
        match self {
            Self::Observatory(observatory) => observatory.interval,
            Self::Burst(burst) => burst.interval,
        }
    }

    /// Immediately evicts `tag` on a real-traffic dial/handshake/timeout failure and wakes
    /// accelerated background recovery probing.
    pub fn record_dial_failure(&self, tag: &str) {
        self.reactive()
            .record_failure_at(tag, Instant::now(), self.interval());
    }

    /// Feeds a successful real-traffic dial/handshake duration into adaptive RTT spike detection.
    pub fn record_dial_success(&self, tag: &str, rtt: Duration) {
        self.reactive()
            .record_dial_success_at(tag, rtt, Instant::now());
    }

    pub fn is_evicted(&self, tag: &str) -> bool {
        self.reactive().is_evicted(tag)
    }

    pub fn spike_penalty(&self, tag: &str) -> Duration {
        self.reactive().spike_penalty_at(tag, Instant::now())
    }
}

pub struct Balancer {
    /// Sorted, as Xray selects them.
    tags: Vec<String>,
    strategy: Strategy,
    fallback: Option<String>,
    next: AtomicUsize,
    override_target: RwLock<Option<String>>,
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
        })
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

    fn apply_cost(&self, tag: &str, value: Duration) -> Duration {
        let weight = self.weight(tag);
        if weight == 1.0 {
            return value;
        }
        let scaled = (value.as_secs_f64() * 1e9) * weight.sqrt();
        if !scaled.is_finite() || scaled <= 0.0 {
            Duration::ZERO
        } else if scaled >= u64::MAX as f64 {
            Duration::from_nanos(u64::MAX)
        } else {
            Duration::from_nanos(scaled as u64)
        }
    }

    fn select_least_load_count(&self, sorted_costs: &[Duration]) -> usize {
        let available = sorted_costs.len();
        if self.expected > available {
            return available;
        }
        let expected = self.expected.max(1);
        if self.baselines.is_empty() {
            return expected;
        }
        let mut count = 0;
        for baseline in &self.baselines {
            while count < available && sorted_costs[count] < *baseline {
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
    fn pick<'a>(
        &self,
        tags: &'a [String],
        observer: Option<&Observer>,
        hints: Option<&HintCache>,
    ) -> Option<&'a str> {
        self.pick_excluding(tags, observer, hints, &[])
    }

    fn pick_excluding<'a>(
        &self,
        tags: &'a [String],
        observer: Option<&Observer>,
        hints: Option<&HintCache>,
        excluded: &[String],
    ) -> Option<&'a str> {
        let observer = observer?;
        struct Node<'a> {
            tag: &'a str,
            count_all: usize,
            count_fail: usize,
            rtt_average: Duration,
            rtt_deviation_cost: Duration,
        }

        let mut nodes = Vec::new();
        for tag in tags {
            if excluded.iter().any(|e| e == tag) {
                continue;
            }
            let Some(health) = observer.status(tag) else {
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
            if let Some(hp) = health.health_ping {
                if hp.all > 0
                    && self.tolerance > 0.0
                    && (hp.fail as f64 / hp.all as f64) > self.tolerance
                {
                    continue;
                }
                let eff_avg = hints.map_or(hp.average, |h| h.effective_delay(tag, hp.average));
                let overload_extra = eff_avg.saturating_sub(hp.average);
                let eff_dev = hp.deviation.saturating_add(overload_extra);
                nodes.push(Node {
                    tag,
                    count_all: hp.all,
                    count_fail: hp.fail,
                    rtt_average: eff_avg,
                    rtt_deviation_cost: self.apply_cost(tag, eff_dev),
                });
            } else {
                let eff_delay =
                    hints.map_or(health.delay, |h| h.effective_delay(tag, health.delay));
                nodes.push(Node {
                    tag,
                    count_all: 1,
                    count_fail: 1,
                    rtt_average: eff_delay,
                    rtt_deviation_cost: self.apply_cost(tag, eff_delay),
                });
            }
        }
        if nodes.is_empty() {
            return None;
        }
        nodes.sort_by(|a, b| {
            a.rtt_deviation_cost
                .cmp(&b.rtt_deviation_cost)
                .then_with(|| a.rtt_average.cmp(&b.rtt_average))
                .then_with(|| a.count_fail.cmp(&b.count_fail))
                .then_with(|| Reverse(a.count_all).cmp(&Reverse(b.count_all)))
                .then_with(|| a.tag.cmp(b.tag))
        });

        let sorted_costs: Vec<Duration> = nodes.iter().map(|n| n.rtt_deviation_cost).collect();
        let count = self.select_least_load_count(&sorted_costs);
        let selected = &nodes[..count];
        if selected.is_empty() {
            return None;
        }
        if selected.len() == 1 {
            return Some(selected[0].tag);
        }
        let mut random = [0; 8];
        aws_lc_rs::rand::fill(&mut random).ok()?;
        let idx = usize::from_ne_bytes(random) % selected.len();
        Some(selected[idx].tag)
    }
}

impl Balancer {
    pub fn compile<'a>(
        config: BalancerConfig,
        outbounds: impl Iterator<Item = &'a String> + Clone,
    ) -> Result<(String, Self)> {
        let strategy = match config.strategy {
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
        // Xray allows fallbackTag pointing to an absent outbound in shared template
        // balancers; keep it only when the outbound actually exists in this config.
        let fallback = Some(config.fallback_tag)
            .filter(|tag| !tag.is_empty() && outbounds.clone().any(|out| out == tag));
        Ok((
            config.tag,
            Self {
                tags: selected(outbounds, &config.selector),
                strategy,
                fallback,
                next: AtomicUsize::new(0),
                override_target: RwLock::new(None),
            },
        ))
    }

    pub fn override_target(&self) -> Option<String> {
        self.override_target.read().unwrap().clone()
    }

    pub fn set_override(&self, target: Option<String>) {
        *self.override_target.write().unwrap() = target.filter(|t| !t.is_empty());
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
            .map(|tag| vec![tag.to_owned()])
            .unwrap_or_default()
    }

    /// `None` leaves the choice to the default outbound.
    pub fn pick(&self, observer: Option<&Observer>, hints: Option<&HintCache>) -> Option<String> {
        self.pick_excluding(observer, hints, &[])
    }

    /// Like [`Self::pick`], but excludes already-attempted outbound tags (used for instant failover).
    pub fn pick_excluding(
        &self,
        observer: Option<&Observer>,
        hints: Option<&HintCache>,
        excluded: &[String],
    ) -> Option<String> {
        if let Some(target) = self.override_target()
            && !excluded.iter().any(|e| e == &target)
        {
            return Some(target);
        }
        self.pick_inner_excluding(observer, hints, excluded)
            .map(str::to_owned)
    }

    /// Returns true if this balancer has at least one candidate outside `excluded`.
    pub fn has_alternative(&self, excluded: &[String]) -> bool {
        self.tags.iter().any(|t| !excluded.iter().any(|e| e == t))
            || self
                .fallback
                .as_ref()
                .is_some_and(|fb| !excluded.iter().any(|e| e == fb))
    }

    fn pick_inner(&self, observer: Option<&Observer>, hints: Option<&HintCache>) -> Option<&str> {
        self.pick_inner_excluding(observer, hints, &[])
    }

    fn pick_inner_excluding(
        &self,
        observer: Option<&Observer>,
        hints: Option<&HintCache>,
        excluded: &[String],
    ) -> Option<&str> {
        let is_excluded = |tag: &str| excluded.iter().any(|e| e == tag);
        let status = |tag: &String| observer.and_then(|observer| observer.status(tag));
        let picked = match &self.strategy {
            Strategy::LeastPing => self
                .tags
                .iter()
                .filter(|tag| !is_excluded(tag))
                .filter_map(|tag| {
                    let health = status(tag)?;
                    if !health.alive {
                        return None;
                    }
                    let effective =
                        hints.map_or(health.delay, |h| h.effective_delay(tag, health.delay));
                    Some((effective, tag.as_str()))
                })
                .min_by_key(|(delay, _)| *delay)
                .map(|(_, tag)| tag),
            Strategy::LeastLoad(settings) => {
                settings.pick_excluding(&self.tags, observer, hints, excluded)
            }
            Strategy::Random | Strategy::RoundRobin => {
                // Dead outbounds are skipped only when there is somewhere to fall back.
                let alive: Vec<&String> = self
                    .tags
                    .iter()
                    .filter(|tag| !is_excluded(tag))
                    .filter(|tag| {
                        self.fallback.is_none()
                            || !matches!(status(tag), Some(health) if !health.alive)
                    })
                    .collect();
                // Prefer non-evicted and non-spiking nodes when healthy alternatives exist.
                let reactive_pool: Vec<&String> = if let Some(obs) = observer {
                    let non_evicted: Vec<&String> = alive
                        .iter()
                        .copied()
                        .filter(|tag| !obs.is_evicted(tag))
                        .collect();
                    let base = if non_evicted.is_empty() {
                        alive
                    } else {
                        non_evicted
                    };
                    let non_spiking: Vec<&String> = base
                        .iter()
                        .copied()
                        .filter(|tag| obs.spike_penalty(tag).is_zero())
                        .collect();
                    if non_spiking.is_empty() {
                        base
                    } else {
                        non_spiking
                    }
                } else {
                    alive
                };
                // Prefer non-overloaded, non-draining nodes when healthy alternatives exist.
                let pool: Vec<&String> = if let Some(hints) = hints {
                    let healthy: Vec<&String> = reactive_pool
                        .iter()
                        .copied()
                        .filter(|tag| !hints.is_overloaded_or_draining(tag))
                        .collect();
                    if healthy.is_empty() {
                        reactive_pool
                    } else {
                        healthy
                    }
                } else {
                    reactive_pool
                };
                let index = match &self.strategy {
                    Strategy::RoundRobin => self.next.fetch_add(1, Relaxed),
                    _ => {
                        let mut random = [0; 8];
                        aws_lc_rs::rand::fill(&mut random).ok()?;
                        usize::from_ne_bytes(random)
                    }
                };
                pool.get(index.checked_rem(pool.len())?)
                    .copied()
                    .map(String::as_str)
            }
        };
        picked.or_else(|| self.fallback.as_deref().filter(|fb| !is_excluded(fb)))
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

pub struct Observatory {
    tags: Vec<String>,
    url: String,
    interval: Duration,
    concurrent: bool,
    /// The delay of the last probe, `None` for a failed one.
    status: RwLock<HashMap<String, Option<Duration>>>,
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
}

impl HealthPingRtts {
    fn new(cap: usize, validity: Duration) -> Self {
        Self {
            idx: cap.saturating_sub(1),
            validity,
            entries: vec![PingEntry::Untested; cap],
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
    }

    fn stats(&self, now: Instant) -> OutboundHealth {
        let mut fail = 0usize;
        let mut sum_nanos = 0u128;
        let mut rtts_nanos = Vec::with_capacity(self.entries.len());
        for &entry in &self.entries {
            match entry {
                PingEntry::Untested => {}
                PingEntry::Failed { at } => {
                    if now.saturating_duration_since(at) <= self.validity {
                        fail += 1;
                    }
                }
                PingEntry::Ok { at, rtt } => {
                    if now.saturating_duration_since(at) <= self.validity {
                        let nanos = rtt.as_nanos();
                        sum_nanos += nanos;
                        rtts_nanos.push(nanos);
                    }
                }
            }
        }
        let cnt = rtts_nanos.len();
        let all = cnt + fail;
        if cnt == 0 {
            return OutboundHealth {
                alive: false,
                delay: Duration::ZERO,
                health_ping: Some(HealthStats {
                    all,
                    fail,
                    average: Duration::ZERO,
                    deviation: Duration::ZERO,
                }),
            };
        }
        let avg_nanos = sum_nanos / cnt as u128;
        let std_nanos = if cnt < 2 {
            // Matching Xray's HealthPingRTTS: single sample assumes half of average as deviation
            // so 1-sample nodes do not look artificially zero-jitter before more rounds complete.
            (avg_nanos / 2) as f64
        } else {
            let avg_f = avg_nanos as f64;
            let variance: f64 = rtts_nanos
                .iter()
                .map(|&nanos| {
                    let diff = nanos as f64 - avg_f;
                    diff * diff
                })
                .sum::<f64>()
                / cnt as f64;
            variance.sqrt()
        };
        let average = Duration::from_nanos(avg_nanos.min(u64::MAX as u128) as u64);
        let deviation = Duration::from_nanos(std_nanos.min(u64::MAX as f64) as u64);
        OutboundHealth {
            alive: true,
            delay: average,
            health_ping: Some(HealthStats {
                all,
                fail,
                average,
                deviation,
            }),
        }
    }
}

pub struct BurstObservatory {
    tags: Vec<String>,
    destination: String,
    connectivity: String,
    interval: Duration,
    sampling: usize,
    timeout: Duration,
    http_method: String,
    validity: Duration,
    results: RwLock<HashMap<String, HealthPingRtts>>,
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
        Ok(Self {
            tags: selected(outbounds.iter(), &config.subject_selector),
            destination,
            connectivity,
            interval,
            sampling,
            timeout: probe_timeout,
            http_method,
            validity,
            results: RwLock::default(),
            reactive: ReactiveTracker::new(),
        })
    }

    fn status(&self, tag: &str) -> Option<OutboundHealth> {
        let now = Instant::now();
        let evicted = self.reactive.is_evicted(tag);
        let penalty = self.reactive.spike_penalty_at(tag, now);
        let base = self
            .results
            .read()
            .unwrap()
            .get(tag)
            .map(|rtts| rtts.stats(now));
        match base {
            Some(mut health) => {
                if evicted {
                    health.alive = false;
                } else if health.alive && !penalty.is_zero() {
                    health.delay = health.delay.saturating_add(penalty);
                    if let Some(hp) = &mut health.health_ping {
                        hp.average = hp.average.saturating_add(penalty);
                        hp.deviation = hp.deviation.saturating_add(penalty);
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
        let mut results = self.results.write().unwrap();
        let rtts = results
            .entry(tag)
            .or_insert_with(|| HealthPingRtts::new(self.sampling, self.validity));
        rtts.put(now, sample);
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
        Self {
            tags: selected(outbounds.iter(), &config.subject_selector),
            url: if config.probe_url.is_empty() {
                PROBE_URL.into()
            } else {
                config.probe_url
            },
            interval: duration(&config.probe_interval)
                .filter(|interval| !interval.is_zero())
                .unwrap_or(Duration::from_secs(10)),
            concurrent: config.enable_concurrency,
            status: RwLock::default(),
            reactive: ReactiveTracker::new(),
        }
    }

    fn status(&self, tag: &str) -> Option<OutboundHealth> {
        if self.reactive.is_evicted(tag) {
            return Some(OutboundHealth {
                alive: false,
                delay: Duration::ZERO,
                health_ping: None,
            });
        }
        let penalty = self.reactive.spike_penalty_at(tag, Instant::now());
        self.status
            .read()
            .unwrap()
            .get(tag)
            .map(|delay| match delay {
                Some(delay) => OutboundHealth {
                    alive: true,
                    delay: delay.saturating_add(penalty),
                    health_ping: None,
                },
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
                crate::log::emit(
                    crate::log::Level::Warning,
                    &format!("outbound {tag} failed its probe: {error:#}"),
                );
                self.reactive.record_failure_at(&tag, now, self.interval);
            }
        }
        self.status.write().unwrap().insert(tag, result.ok());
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
                        crate::log::emit(
                            crate::log::Level::Warning,
                            &format!("observatory loop ended: {err:#}"),
                        );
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

async fn probe_reactive_tags(
    backend: &Arc<Backend>,
    observer: &Arc<Observer>,
    tags: Vec<String>,
) -> Result<()> {
    let Backend::Native(router) = backend.as_ref() else {
        bail!("observatory needs native routing");
    };
    match observer.as_ref() {
        Observer::Observatory(observatory) => {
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
        Observer::Burst(burst) => {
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
                        crate::log::emit(
                            crate::log::Level::Warning,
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
    observer: &Arc<Observer>,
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
        crate::log::emit(
            crate::log::Level::Warning,
            "observatory: no outbound matches subjectSelector",
        );
        std::future::pending::<()>().await;
    }
    let mut last_bytes = traffic.as_ref().map_or(0, |t| t.total_bytes());
    let mut idle_rounds: u32 = 0;

    match observer.as_ref() {
        Observer::Observatory(observatory) => loop {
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
                    &backend,
                    &observer,
                    observatory.interval,
                    traffic.as_ref(),
                    refresh.as_ref(),
                    &mut idle_rounds,
                    &mut last_bytes,
                )
                .await?
                {
                    idle_rounds = 0;
                }
            } else {
                for tag in &observatory.tags {
                    let result =
                        probe(router, Some(tag), &observatory.url, "GET", PROBE_TIMEOUT).await;
                    observatory.record(tag.clone(), result);
                    if wait_with_reactive_probes(
                        &backend,
                        &observer,
                        observatory.interval,
                        traffic.as_ref(),
                        refresh.as_ref(),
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
        },
        Observer::Burst(burst) => loop {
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
                        crate::log::emit(
                            crate::log::Level::Warning,
                            &format!("outbound {tag} failed its health ping: {error:#}"),
                        );
                        burst.record(tag, None);
                    }
                } else {
                    crate::log::emit(
                        crate::log::Level::Debug,
                        "burstObservatory: connectivity check failed, skipping failure record",
                    );
                }
            }
            if wait_with_reactive_probes(
                &backend,
                &observer,
                burst.interval,
                traffic.as_ref(),
                refresh.as_ref(),
                &mut idle_rounds,
                &mut last_bytes,
            )
            .await?
            {
                idle_rounds = 0;
            }
        },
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
            observatory
                .status
                .write()
                .unwrap()
                .insert(tag.to_string(), delay);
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
        {
            let mut map = burst.results.write().unwrap();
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
                map.insert((*tag).to_string(), rtts);
            }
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
    fn string_list_selector_accepts_comma_separated_strings() {
        let config: BalancerConfig = serde_json::from_value(serde_json::json!({
            "tag": "b",
            "selector": "a-,b-",
            "strategy": {"type": "random", "settings": {}}
        }))
        .unwrap();
        let outbounds = ["a-1", "b-1", "c-1"].map(String::from);
        let (_, compiled) = Balancer::compile(config, outbounds.iter()).unwrap();
        assert_eq!(compiled.tags, vec!["a-1".to_string(), "b-1".to_string()]);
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
}
