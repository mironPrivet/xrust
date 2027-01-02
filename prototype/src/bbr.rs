//! BBR as Xray's Hysteria runs it (`transport/internet/hysteria/congestion/bbr`,
//! itself Chromium's BBRv1), with its three profiles. quinn's own BBR samples
//! bandwidth far more coarsely and falls behind on a slow or lossy path.
//!
//! It needs to know which packets were acknowledged and lost, which the vendored
//! quinn-proto reports through the PATCHED methods of `Controller`.

use std::any::Any;
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use quinn::congestion::{Controller, ControllerFactory};
use quinn_proto::RttEstimator;

/// quic-go's `InitialPacketSize`, the datagram size Xray seeds BBR with.
const SEED_DATAGRAM: u64 = 1280;
const INITIAL_WINDOW_PACKETS: u64 = 32;
const MIN_WINDOW_PACKETS: u64 = 4;
const MAX_WINDOW_PACKETS: u64 = 20_000;
/// quic-go's `MaxPacketBufferSize`.
const MAX_PACKET: u64 = 1452;
/// Bytes per second below which the pacer never goes.
const MIN_RATE: u64 = 65_536;
const DEFAULT_HIGH_GAIN: f64 = 2.885;
const PACING_GAINS: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];
const BANDWIDTH_WINDOW_ROUNDS: u64 = PACING_GAINS.len() as u64 + 2;
const MIN_RTT_EXPIRY: Duration = Duration::from_secs(10);
/// The largest batch sent at once, and how much sending time one stands for.
const MAX_QUANTUM: u64 = 64 << 10;
const QUANTUM_TIME: Duration = Duration::from_millis(1);
const PROBE_RTT_TIME: Duration = Duration::from_millis(200);
const STARTUP_GROWTH_TARGET: f64 = 1.25;
const FULL_LOSS_EVENTS: u64 = 8;
const LOSS_THRESHOLD: f64 = 0.02;
/// quinn's estimate before the first sample.
const INITIAL_RTT: Duration = Duration::from_millis(333);

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Profile {
    Conservative,
    #[default]
    Standard,
    Aggressive,
}

impl Profile {
    /// `quicParams.bbrProfile`.
    pub fn parse(text: &str) -> Result<Self> {
        Ok(match text.to_ascii_lowercase().as_str() {
            "" | "standard" => Self::Standard,
            "conservative" => Self::Conservative,
            "aggressive" => Self::Aggressive,
            other => bail!("unsupported BBR profile {other:?}"),
        })
    }

    fn config(self) -> Config {
        match self {
            Self::Conservative => Config {
                high_gain: 2.25,
                high_window_gain: 1.75,
                window_gain: 1.75,
                startup_rounds: 2,
                drain_to_target: true,
                detect_overshooting: true,
                lost_multiplier: 1,
                startup_aggregation: false,
                expire_aggregation: false,
                avoid_overestimate: true,
                reduce_on_increase: true,
            },
            Self::Standard => Config {
                high_gain: DEFAULT_HIGH_GAIN,
                high_window_gain: 2.0,
                window_gain: 2.0,
                startup_rounds: 3,
                drain_to_target: false,
                detect_overshooting: false,
                lost_multiplier: 2,
                startup_aggregation: false,
                expire_aggregation: false,
                avoid_overestimate: false,
                reduce_on_increase: false,
            },
            Self::Aggressive => Config {
                high_gain: 3.0,
                high_window_gain: 2.25,
                window_gain: 2.5,
                startup_rounds: 4,
                drain_to_target: false,
                detect_overshooting: false,
                lost_multiplier: 2,
                startup_aggregation: true,
                expire_aggregation: true,
                avoid_overestimate: false,
                reduce_on_increase: false,
            },
        }
    }
}

#[derive(Clone, Copy)]
struct Config {
    high_gain: f64,
    high_window_gain: f64,
    window_gain: f64,
    startup_rounds: u64,
    drain_to_target: bool,
    detect_overshooting: bool,
    lost_multiplier: u64,
    startup_aggregation: bool,
    expire_aggregation: bool,
    avoid_overestimate: bool,
    reduce_on_increase: bool,
}

const NANOS_PER_SEC: u64 = 1_000_000_000;
const MAX_FAST_RATE_BYTES: u64 = u64::MAX / NANOS_PER_SEC;
const PACKETS_SHRINK_THRESHOLD: usize = 8192;
const PACKETS_SHRINK_LEN_LIMIT: usize = 1024;
const PACKETS_SHRINK_TARGET: usize = 4096;

/// Bytes per second.
#[inline]
fn rate(bytes: u64, over: Duration) -> u64 {
    let nanos = over.as_nanos();
    if nanos == 0 {
        return u64::MAX;
    }
    if bytes <= MAX_FAST_RATE_BYTES {
        if nanos <= u128::from(u64::MAX) {
            return (bytes * NANOS_PER_SEC) / (nanos as u64);
        }
        return 0;
    }
    (u128::from(bytes) * u128::from(NANOS_PER_SEC) / nanos).min(u128::from(u64::MAX)) as u64
}

#[inline]
fn bytes_in(rate: u64, time: Duration) -> u64 {
    let nanos = time.as_nanos();
    if let Ok(nanos64) = u64::try_from(nanos)
        && let Some(prod) = rate.checked_mul(nanos64)
    {
        return prod / NANOS_PER_SEC;
    }
    (u128::from(rate).saturating_mul(nanos) / u128::from(NANOS_PER_SEC)).min(u128::from(u64::MAX))
        as u64
}

/// Lightweight SplitMix64 PRNG for non-cryptographic BBR phase jitter.
#[derive(Clone, Copy)]
struct FastRng(u64);

impl FastRng {
    fn seeded() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0x9e37_79b9_7f4a_7c15);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let addr = (&n as *const u64 as usize) as u64;
        let mut rng = Self(n ^ addr.rotate_left(17));
        rng.next_u64();
        rng
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

trait Ranked: Copy + Default {
    fn rank(&self) -> u64;
}

impl Ranked for u64 {
    fn rank(&self) -> u64 {
        *self
    }
}

/// Kathleen Nichols' windowed maximum: the best, second and third best of a
/// window counted in round trips.
#[derive(Clone, Default)]
struct Filter<T: Ranked> {
    estimates: [(T, u64); 3],
}

impl<T: Ranked> Filter<T> {
    fn best(&self) -> T {
        self.estimates[0].0
    }

    fn reset(&mut self, sample: T, time: u64) {
        self.estimates = [(sample, time); 3];
    }

    fn update(&mut self, sample: T, time: u64) {
        let rank = sample.rank();
        let [first, _, third] = self.estimates;
        if first.0.rank() == 0
            || rank >= first.0.rank()
            || time.saturating_sub(third.1) > BANDWIDTH_WINDOW_ROUNDS
        {
            return self.reset(sample, time);
        }
        let new = (sample, time);
        let e = &mut self.estimates;
        if rank >= e[1].0.rank() {
            e[1] = new;
            e[2] = new;
        } else if rank >= e[2].0.rank() {
            e[2] = new;
        }
        if time.saturating_sub(e[0].1) > BANDWIDTH_WINDOW_ROUNDS {
            e[0] = e[1];
            e[1] = e[2];
            e[2] = new;
            if time.saturating_sub(e[0].1) > BANDWIDTH_WINDOW_ROUNDS {
                e[0] = e[1];
                e[1] = e[2];
            }
            return;
        }
        if e[1].0.rank() == e[0].0.rank()
            && time.saturating_sub(e[1].1) > BANDWIDTH_WINDOW_ROUNDS / 4
        {
            e[1] = new;
            e[2] = new;
            return;
        }
        if e[2].0.rank() == e[1].0.rank()
            && time.saturating_sub(e[2].1) > BANDWIDTH_WINDOW_ROUNDS / 2
        {
            e[2] = new;
        }
    }
}

/// How far acknowledgements ran ahead of the bandwidth estimate in one burst.
#[derive(Clone, Copy, Default)]
struct Excess {
    extra: u64,
    acked: u64,
    over: Duration,
}

impl Ranked for Excess {
    fn rank(&self) -> u64 {
        self.extra
    }
}

#[derive(Clone, Default)]
struct AckHeight {
    filter: Filter<Excess>,
    epoch_start: Option<Instant>,
    epoch_bytes: u64,
    threshold: f64,
    reduce_on_increase: bool,
}

impl AckHeight {
    fn update(
        &mut self,
        bandwidth: u64,
        is_new_maximum: bool,
        round: u64,
        now: Instant,
        acked: u64,
    ) -> u64 {
        if self.reduce_on_increase && is_new_maximum {
            let old = self.filter.estimates;
            self.filter = Filter::default();
            for (mut event, at) in old {
                let expected = bytes_in(bandwidth, event.over);
                if expected < event.acked {
                    event.extra = event.acked - expected;
                    self.filter.update(event, at);
                }
            }
        }
        let elapsed = self
            .epoch_start
            .map(|start| now.saturating_duration_since(start));
        let expected = elapsed.map(|elapsed| bytes_in(bandwidth, elapsed));
        match (elapsed, expected) {
            (Some(over), Some(expected))
                if self.epoch_bytes > (self.threshold * expected as f64) as u64 =>
            {
                self.epoch_bytes += acked;
                let extra = self.epoch_bytes.saturating_sub(expected);
                let event = Excess {
                    extra,
                    acked: self.epoch_bytes,
                    over,
                };
                self.filter.update(event, round);
                extra
            }
            _ => {
                self.epoch_start = Some(now);
                self.epoch_bytes = acked;
                0
            }
        }
    }
}

/// What the connection had done when a packet left.
#[derive(Clone, Copy)]
struct SendState {
    app_limited: bool,
    total_sent: u64,
    total_acked: u64,
    in_flight: u64,
}

#[derive(Clone, Copy)]
struct Packet {
    sent: Instant,
    size: u64,
    total_sent_at_last_acked: u64,
    last_acked_sent: Option<Instant>,
    last_acked_at: Instant,
    state: SendState,
}

/// Packets awaiting their fate, by number.
#[derive(Clone, Default)]
struct Packets {
    first: u64,
    slots: VecDeque<Option<Packet>>,
}

impl Packets {
    fn insert(&mut self, number: u64, packet: Packet) {
        if self.slots.is_empty() {
            self.first = number;
        }
        let Some(index) = number.checked_sub(self.first) else {
            return;
        };
        let mut index = index as usize;
        // A huge gap (ack-only packets use numbers too) would allocate a slot for each.
        if index > 4 * MAX_WINDOW_PACKETS as usize {
            self.slots.clear();
            if self.slots.capacity() > PACKETS_SHRINK_THRESHOLD {
                self.slots.shrink_to(PACKETS_SHRINK_TARGET);
            }
            self.first = number;
            index = 0;
        }
        if index >= self.slots.len() {
            self.slots.resize(index + 1, None);
        }
        self.slots[index] = Some(packet);
    }

    fn get(&self, number: u64) -> Option<&Packet> {
        let index = number.checked_sub(self.first)?;
        self.slots.get(index as usize)?.as_ref()
    }

    /// Forgets everything below `number`.
    fn remove_up_to(&mut self, number: u64) {
        let Some(diff) = number.checked_sub(self.first) else {
            return;
        };
        let count = usize::try_from(diff).map_or(self.slots.len(), |d| d.min(self.slots.len()));
        if count == 0 {
            return;
        }
        self.slots.drain(..count);
        self.first += count as u64;
        if self.slots.capacity() > PACKETS_SHRINK_THRESHOLD
            && self.slots.len() < PACKETS_SHRINK_LEN_LIMIT
        {
            self.slots.shrink_to(PACKETS_SHRINK_TARGET);
        }
    }
}

#[derive(Clone, Copy)]
struct AckPoint {
    at: Instant,
    total_acked: u64,
}

#[derive(Clone)]
struct Sampler {
    total_sent: u64,
    total_acked: u64,
    total_lost: u64,
    total_sent_at_last_acked: u64,
    last_acked_sent: Option<Instant>,
    last_acked_at: Instant,
    last_sent_number: u64,
    app_limited: bool,
    end_of_app_limited: Option<u64>,
    packets: Packets,
    /// The two most recent acknowledgement times, and the candidates for the
    /// start of a rate sample, kept only to avoid overestimation.
    recent: [Option<AckPoint>; 2],
    candidates: VecDeque<AckPoint>,
    avoid_overestimate: bool,
    height: AckHeight,
    total_acked_at_last_event: u64,
}

/// What one batch of acknowledgements and losses says.
struct Sample {
    bandwidth: u64,
    app_limited: bool,
    rtt: Option<Duration>,
    last_state: Option<SendState>,
    extra_acked: u64,
}

impl Sampler {
    fn new(now: Instant, config: Config) -> Self {
        Self {
            total_sent: 0,
            total_acked: 0,
            total_lost: 0,
            total_sent_at_last_acked: 0,
            last_acked_sent: None,
            last_acked_at: now,
            last_sent_number: 0,
            app_limited: false,
            end_of_app_limited: None,
            packets: Packets::default(),
            recent: [None; 2],
            candidates: VecDeque::new(),
            avoid_overestimate: config.avoid_overestimate,
            height: AckHeight {
                threshold: if config.avoid_overestimate { 2.0 } else { 1.0 },
                reduce_on_increase: config.reduce_on_increase,
                ..AckHeight::default()
            },
            total_acked_at_last_event: 0,
        }
    }

    fn record_recent_ack(recent: &mut [Option<AckPoint>; 2], now: Instant, total_acked: u64) {
        let point = AckPoint {
            at: now,
            total_acked,
        };
        match recent[1] {
            Some(last) if now > last.at => {
                recent[0] = Some(last);
                recent[1] = Some(point);
            }
            _ => recent[1] = Some(point),
        }
    }

    fn recent_ack(&mut self, now: Instant) {
        Self::record_recent_ack(&mut self.recent, now, self.total_acked);
    }

    fn less_recent_ack(&self) -> Option<AckPoint> {
        match self.recent[0] {
            Some(point) if point.total_acked != 0 => Some(point),
            _ => self.recent[1],
        }
    }

    fn sent(&mut self, now: Instant, number: u64, bytes: u64, in_flight_before: u64) {
        self.last_sent_number = number;
        self.total_sent += bytes;
        // The pipe was empty: rates are measured from here.
        if in_flight_before == 0 {
            self.last_acked_at = now;
            if self.avoid_overestimate {
                self.recent = [None; 2];
                self.recent_ack(now);
                self.candidates.clear();
                self.candidates.extend(self.recent[1]);
            }
            self.total_sent_at_last_acked = self.total_sent;
            self.last_acked_sent = Some(now);
        }
        let packet = Packet {
            sent: now,
            size: bytes,
            total_sent_at_last_acked: self.total_sent_at_last_acked,
            last_acked_sent: self.last_acked_sent,
            last_acked_at: self.last_acked_at,
            state: SendState {
                app_limited: self.app_limited,
                total_sent: self.total_sent,
                total_acked: self.total_acked,
                in_flight: in_flight_before + bytes,
            },
        };
        self.packets.insert(number, packet);
    }

    fn on_app_limited(&mut self) {
        self.app_limited = true;
        self.end_of_app_limited = Some(self.last_sent_number);
    }

    /// The point a rate sample starts from: the last one not past `total_acked`.
    fn choose_start_from(
        candidates: &mut VecDeque<AckPoint>,
        total_acked: u64,
    ) -> Option<AckPoint> {
        if candidates.is_empty() {
            return None;
        }
        let past = candidates
            .iter()
            .skip(1)
            .position(|p| p.total_acked > total_acked);
        let index = past.unwrap_or(candidates.len() - 1);
        candidates.drain(..index);
        candidates.front().copied()
    }

    /// The bandwidth, RTT and send state an acknowledged packet witnesses.
    fn acked(&mut self, now: Instant, number: u64) -> Option<(u64, Duration, SendState)> {
        let packet = self.packets.get(number)?;
        self.total_acked += packet.size;
        self.total_sent_at_last_acked = packet.state.total_sent;
        self.last_acked_sent = Some(packet.sent);
        self.last_acked_at = now;
        if self.avoid_overestimate {
            Self::record_recent_ack(&mut self.recent, now, self.total_acked);
        }
        if self.app_limited && self.end_of_app_limited.is_none_or(|end| number > end) {
            self.app_limited = false;
        }
        let previous = packet.last_acked_sent?;
        let send_rate = match packet.sent.checked_duration_since(previous) {
            Some(over) if !over.is_zero() => rate(
                packet
                    .state
                    .total_sent
                    .saturating_sub(packet.total_sent_at_last_acked),
                over,
            ),
            _ => u64::MAX,
        };
        let start = match self.avoid_overestimate {
            true => Self::choose_start_from(&mut self.candidates, packet.state.total_acked),
            false => None,
        }
        .unwrap_or(AckPoint {
            at: packet.last_acked_at,
            total_acked: packet.state.total_acked,
        });
        let over = now
            .checked_duration_since(start.at)
            .filter(|over| !over.is_zero())?;
        let ack_rate = rate(self.total_acked.saturating_sub(start.total_acked), over);
        Some((
            send_rate.min(ack_rate),
            now.saturating_duration_since(packet.sent),
            packet.state,
        ))
    }

    fn event(
        &mut self,
        now: Instant,
        acked: &[u64],
        lost: &[(u64, u64)],
        maximum: u64,
        round: u64,
    ) -> Sample {
        let mut last_lost = None;
        for &(number, bytes) in lost {
            self.total_lost += bytes;
            if let Some(packet) = self.packets.get(number) {
                last_lost = Some((number, packet.state));
            }
        }
        let mut sample = Sample {
            bandwidth: 0,
            app_limited: false,
            rtt: None,
            last_state: last_lost.map(|(_, state)| state),
            extra_acked: 0,
        };
        if acked.is_empty() {
            return sample;
        }
        let mut last_acked = None;
        for &number in acked {
            let Some((bandwidth, rtt, state)) = self.acked(now, number) else {
                continue;
            };
            last_acked = Some((number, state));
            sample.rtt = Some(sample.rtt.map_or(rtt, |best| best.min(rtt)));
            if bandwidth > sample.bandwidth {
                sample.bandwidth = bandwidth;
                sample.app_limited = state.app_limited;
            }
        }
        sample.last_state = match (last_lost, last_acked) {
            (None, acked) => acked.map(|(_, state)| state),
            (lost, None) => lost.map(|(_, state)| state),
            (Some(lost), Some(acked)) => Some(if lost.0 > acked.0 { lost.1 } else { acked.1 }),
        };
        let newly = self.total_acked - self.total_acked_at_last_event;
        if newly != 0 {
            self.total_acked_at_last_event = self.total_acked;
            sample.extra_acked = self.height.update(
                maximum.max(sample.bandwidth),
                sample.bandwidth > maximum,
                round,
                self.last_acked_at,
                newly,
            );
            if self.avoid_overestimate && sample.extra_acked == 0 {
                self.candidates.extend(self.less_recent_ack());
            }
        }
        sample
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Mode {
    Startup,
    Drain,
    ProbeBandwidth,
    ProbeRtt,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Recovery {
    Out,
    Conservation,
    Growth,
}

#[derive(Clone)]
pub struct Bbr {
    config: Config,
    mode: Mode,
    sampler: Sampler,
    round: u64,
    /// The last packet sent, and the one whose acknowledgement ends this round.
    last_sent: u64,
    round_end: Option<u64>,
    loss_events_in_round: u64,
    bytes_lost_in_round: u64,
    max_bandwidth: Filter<u64>,
    min_rtt: Option<(Duration, Instant)>,
    window: u64,
    mtu: u64,
    pacing_rate: u64,
    pacing_gain: f64,
    window_gain: f64,
    cycle: usize,
    cycle_started: Instant,
    full_bandwidth: bool,
    rounds_without_gain: u64,
    bandwidth_at_last_round: u64,
    exiting_quiescence: bool,
    probe_rtt_end: Option<Instant>,
    probe_rtt_round_passed: bool,
    has_unlimited_sample: bool,
    last_sample_app_limited: bool,
    recovery: Recovery,
    recovery_end: u64,
    recovery_window: u64,
    detect_overshooting: bool,
    lost_while_detecting: u64,
    in_flight: u64,
    /// quinn's view of the path, for the pacer.
    srtt: Duration,
    transport_min_rtt: Option<Duration>,
    /// Cached result of `compute_pacing_window()`, kept exact across all state updates.
    cached_pacing_window: u64,
    /// Lightweight PRNG for ProbeBandwidth phase jitter.
    rng: FastRng,
    /// What happened since the last event, in the order quinn reported it.
    acked: Vec<u64>,
    lost: Vec<(u64, u64)>,
    acked_bytes: u64,
}

impl Bbr {
    pub fn new(now: Instant, mtu: u16, profile: Profile) -> Self {
        let config = profile.config();
        let mtu = u64::from(mtu).min(SEED_DATAGRAM);
        let window = INITIAL_WINDOW_PACKETS * mtu;
        let mut bbr = Self {
            config,
            mode: Mode::Startup,
            sampler: Sampler::new(now, config),
            round: 0,
            last_sent: 0,
            round_end: None,
            loss_events_in_round: 0,
            bytes_lost_in_round: 0,
            max_bandwidth: Filter::default(),
            min_rtt: None,
            window,
            mtu,
            pacing_rate: 0,
            pacing_gain: config.high_gain,
            window_gain: config.high_window_gain,
            cycle: 0,
            cycle_started: now,
            full_bandwidth: false,
            rounds_without_gain: 0,
            bandwidth_at_last_round: 0,
            exiting_quiescence: false,
            probe_rtt_end: None,
            probe_rtt_round_passed: false,
            has_unlimited_sample: false,
            last_sample_app_limited: false,
            recovery: Recovery::Out,
            recovery_end: 0,
            recovery_window: MAX_WINDOW_PACKETS * mtu,
            detect_overshooting: config.detect_overshooting,
            lost_while_detecting: 0,
            in_flight: 0,
            srtt: INITIAL_RTT,
            transport_min_rtt: None,
            cached_pacing_window: 0,
            rng: FastRng::seeded(),
            acked: Vec::new(),
            lost: Vec::new(),
            acked_bytes: 0,
        };
        bbr.refresh_pacing_window();
        bbr
    }

    #[inline]
    fn compute_pacing_window(&self) -> u64 {
        (bytes_in(self.send_rate(), self.srtt) / 5 * 4).max(self.mtu)
    }

    #[inline]
    fn refresh_pacing_window(&mut self) {
        self.cached_pacing_window = self.compute_pacing_window();
    }

    fn initial(&self) -> u64 {
        INITIAL_WINDOW_PACKETS * self.mtu
    }

    fn min_window(&self) -> u64 {
        MIN_WINDOW_PACKETS * self.mtu
    }

    fn max_window(&self) -> u64 {
        MAX_WINDOW_PACKETS * self.mtu
    }

    fn rtt(&self) -> Duration {
        self.min_rtt
            .map(|(rtt, _)| rtt)
            .or(self.transport_min_rtt)
            .unwrap_or(Duration::from_millis(100))
    }

    fn bandwidth(&self) -> u64 {
        self.max_bandwidth.best()
    }

    fn target_window(&self, gain: f64) -> u64 {
        let mut window = (gain * bytes_in(self.bandwidth(), self.rtt()) as f64) as u64;
        if window == 0 {
            window = (gain * self.initial() as f64) as u64;
        }
        window.max(self.min_window())
    }

    /// Bytes per second the pacer is to send at.
    pub fn send_rate(&self) -> u64 {
        let rate = match self.pacing_rate {
            0 => (self.config.high_gain * rate(self.initial(), self.rtt()) as f64) as u64,
            rate => rate,
        };
        rate.max(MIN_RATE)
    }

    fn congestion_window(&self) -> u64 {
        match self.mode {
            Mode::ProbeRtt => self.min_window(),
            _ if self.recovery != Recovery::Out => self.window.min(self.recovery_window),
            _ => self.window,
        }
    }

    fn enter_startup(&mut self) {
        self.mode = Mode::Startup;
        self.pacing_gain = self.config.high_gain;
        self.window_gain = self.config.high_window_gain;
    }

    fn enter_probe_bandwidth(&mut self, now: Instant) {
        self.mode = Mode::ProbeBandwidth;
        self.window_gain = self.config.window_gain;
        // Any phase but the draining one, which only follows the probing one.
        self.cycle = (self.rng.next_u64() as usize) % (PACING_GAINS.len() - 1);
        if self.cycle >= 1 {
            self.cycle += 1;
        }
        self.cycle_started = now;
        self.pacing_gain = PACING_GAINS[self.cycle];
    }

    fn update_recovery(&mut self, last_acked: u64, has_losses: bool, round_start: bool) {
        if !self.full_bandwidth {
            return;
        }
        if has_losses {
            self.recovery_end = self.last_sent;
        }
        if self.recovery == Recovery::Out {
            if has_losses {
                self.recovery = Recovery::Conservation;
                self.recovery_window = 0;
                self.round_end = Some(self.last_sent);
            }
            return;
        }
        if self.recovery == Recovery::Conservation && round_start {
            self.recovery = Recovery::Growth;
        }
        if !has_losses && last_acked > self.recovery_end {
            self.recovery = Recovery::Out;
        }
    }

    fn update_cycle(&mut self, now: Instant, prior_in_flight: u64, has_losses: bool) {
        let mut advance = now.saturating_duration_since(self.cycle_started) > self.rtt();
        if self.pacing_gain > 1.0
            && !has_losses
            && prior_in_flight < self.target_window(self.pacing_gain)
        {
            advance = false;
        }
        if self.pacing_gain < 1.0 && self.in_flight <= self.target_window(1.0) {
            advance = true;
        }
        if !advance {
            return;
        }
        self.cycle = (self.cycle + 1) % PACING_GAINS.len();
        self.cycle_started = now;
        if self.config.drain_to_target
            && self.pacing_gain < 1.0
            && PACING_GAINS[self.cycle] == 1.0
            && self.in_flight > self.target_window(1.0)
        {
            return;
        }
        self.pacing_gain = PACING_GAINS[self.cycle];
    }

    fn check_full_bandwidth(&mut self, last: Option<SendState>) {
        if self.last_sample_app_limited {
            return;
        }
        let target = (self.bandwidth_at_last_round as f64 * STARTUP_GROWTH_TARGET) as u64;
        if self.bandwidth() >= target {
            self.bandwidth_at_last_round = self.bandwidth();
            self.rounds_without_gain = 0;
            if self.config.expire_aggregation {
                self.sampler
                    .height
                    .filter
                    .reset(Excess::default(), self.round);
            }
            return;
        }
        self.rounds_without_gain += 1;
        let excessive_loss = self.loss_events_in_round >= FULL_LOSS_EVENTS
            && last.is_some_and(|state| {
                state.in_flight > 0
                    && self.bytes_lost_in_round > (state.in_flight as f64 * LOSS_THRESHOLD) as u64
            });
        if self.rounds_without_gain >= self.config.startup_rounds || excessive_loss {
            self.full_bandwidth = true;
        }
    }

    fn update_probe_rtt(&mut self, now: Instant, round_start: bool, expired: bool) {
        if expired && !self.exiting_quiescence && self.mode != Mode::ProbeRtt {
            self.mode = Mode::ProbeRtt;
            self.pacing_gain = 1.0;
            self.probe_rtt_end = None;
        }
        if self.mode == Mode::ProbeRtt {
            self.sampler.on_app_limited();
            match self.probe_rtt_end {
                None => {
                    if self.in_flight < self.min_window() + MAX_PACKET {
                        self.probe_rtt_end = Some(now + PROBE_RTT_TIME);
                        self.probe_rtt_round_passed = false;
                    }
                }
                Some(end) => {
                    self.probe_rtt_round_passed |= round_start;
                    if now >= end && self.probe_rtt_round_passed {
                        if let Some((_, since)) = &mut self.min_rtt {
                            *since = now;
                        }
                        if self.full_bandwidth {
                            self.enter_probe_bandwidth(now);
                        } else {
                            self.enter_startup();
                        }
                    }
                }
            }
        }
        self.exiting_quiescence = false;
    }

    fn update_pacing_rate(&mut self, bytes_lost: u64) {
        if self.bandwidth() == 0 {
            return;
        }
        let target = (self.pacing_gain * self.bandwidth() as f64) as u64;
        if self.full_bandwidth {
            self.pacing_rate = target;
            return;
        }
        if self.pacing_rate == 0
            && let Some(min) = self.transport_min_rtt.filter(|min| !min.is_zero())
        {
            self.pacing_rate = rate(self.initial(), min);
            return;
        }
        if self.detect_overshooting {
            self.lost_while_detecting += bytes_lost;
            if self.pacing_rate > target
                && self.lost_while_detecting > 0
                && (self.has_unlimited_sample
                    || self.lost_while_detecting * self.config.lost_multiplier > self.initial())
            {
                let floor = rate(
                    self.initial(),
                    self.transport_min_rtt.unwrap_or(Duration::from_millis(100)),
                );
                self.pacing_rate = target.max(floor);
                self.lost_while_detecting = 0;
                self.detect_overshooting = false;
            }
        }
        self.pacing_rate = self.pacing_rate.max(target);
    }

    /// Room for batched sending and acknowledging, as Linux's BBR leaves
    /// (`bbr_quantization_budget`). Without it a minimum round trip far below
    /// the working one pins the window, and with it the bandwidth estimate, to
    /// a few packets. Xray's has no such term and relies on a coarser clock.
    fn headroom(&self) -> u64 {
        3 * bytes_in(self.send_rate(), QUANTUM_TIME).min(MAX_QUANTUM)
    }

    fn update_window(&mut self, bytes_acked: u64, extra_acked: u64) {
        if self.mode == Mode::ProbeRtt {
            return;
        }
        let mut target = self
            .target_window(self.window_gain)
            .saturating_add(self.headroom());
        if self.full_bandwidth {
            target = target.saturating_add(self.sampler.height.filter.best().extra);
        } else if self.config.startup_aggregation {
            target = target.saturating_add(extra_acked);
        }
        if self.full_bandwidth {
            self.window = target.min(self.window.saturating_add(bytes_acked));
        } else if self.window < target || self.sampler.total_acked < self.initial() {
            self.window = self.window.saturating_add(bytes_acked);
        }
        self.window = self.window.max(self.min_window()).min(self.max_window());
    }

    fn update_recovery_window(&mut self, bytes_acked: u64, bytes_lost: u64) {
        if self.recovery == Recovery::Out {
            return;
        }
        if self.recovery_window == 0 {
            self.recovery_window = (self.in_flight + bytes_acked).max(self.min_window());
            return;
        }
        self.recovery_window = match self.recovery_window.checked_sub(bytes_lost) {
            Some(left) => left,
            None => self.mtu,
        };
        if self.recovery == Recovery::Growth {
            self.recovery_window += bytes_acked;
        }
        self.recovery_window = self
            .recovery_window
            .max(self.in_flight + bytes_acked)
            .max(self.min_window());
    }

    /// One batch of acknowledgements and losses, `in_flight` being what is left.
    fn event(&mut self, now: Instant, in_flight: u64) {
        if self.acked.is_empty() && self.lost.is_empty() {
            return;
        }
        let acked = std::mem::take(&mut self.acked);
        let lost = std::mem::take(&mut self.lost);
        let lost_now: u64 = lost.iter().map(|&(_, bytes)| bytes).sum();
        let prior_in_flight = in_flight + std::mem::take(&mut self.acked_bytes) + lost_now;
        let acked_before = self.sampler.total_acked;
        let lost_before = self.sampler.total_lost;
        if prior_in_flight < self.target_window(1.0) {
            self.sampler.on_app_limited();
        }
        self.in_flight = in_flight;

        let mut round_start = false;
        if let Some(&last) = acked.last() {
            round_start = self.round_end.is_none_or(|end| last > end);
            if round_start {
                self.round += 1;
                self.round_end = Some(self.last_sent);
            }
            self.update_recovery(last, !lost.is_empty(), round_start);
        }

        let sample = self
            .sampler
            .event(now, &acked, &lost, self.bandwidth(), self.round);
        if let Some(state) = sample.last_state {
            self.last_sample_app_limited = state.app_limited;
            self.has_unlimited_sample |= !state.app_limited;
        }
        if self.sampler.total_acked != acked_before
            && (!sample.app_limited || sample.bandwidth > self.bandwidth())
        {
            self.max_bandwidth.update(sample.bandwidth, self.round);
        }
        let mut min_rtt_expired = false;
        if let Some(rtt) = sample.rtt {
            let previous = self.min_rtt;
            min_rtt_expired = previous
                .is_some_and(|(_, since)| now.saturating_duration_since(since) > MIN_RTT_EXPIRY);
            if min_rtt_expired || previous.is_none_or(|(best, _)| rtt < best) {
                self.min_rtt = Some((rtt, now));
            }
        }
        let bytes_lost = self.sampler.total_lost - lost_before;
        if !lost.is_empty() {
            self.loss_events_in_round += 1;
            self.bytes_lost_in_round += bytes_lost;
        }

        if self.mode == Mode::ProbeBandwidth {
            self.update_cycle(now, prior_in_flight, !lost.is_empty());
        }
        if round_start && !self.full_bandwidth {
            self.check_full_bandwidth(sample.last_state);
        }
        if self.mode == Mode::Startup && self.full_bandwidth {
            self.mode = Mode::Drain;
            self.pacing_gain = 1.0 / self.config.high_gain;
            self.window_gain = self.config.high_window_gain;
        }
        if self.mode == Mode::Drain && self.in_flight <= self.target_window(1.0) {
            self.enter_probe_bandwidth(now);
        }
        self.update_probe_rtt(now, round_start, min_rtt_expired);

        let bytes_acked = self.sampler.total_acked - acked_before;
        self.update_pacing_rate(bytes_lost);
        self.update_window(bytes_acked, sample.extra_acked);
        self.update_recovery_window(bytes_acked, bytes_lost);

        // Packets reordered by more than the loss threshold are not kept.
        let least_unacked = match (acked.last(), lost.last()) {
            (Some(&number), _) => number.saturating_sub(2),
            (None, Some(&(number, _))) => number + 1,
            (None, None) => 0,
        };
        self.sampler.packets.remove_up_to(least_unacked);
        if round_start {
            self.loss_events_in_round = 0;
            self.bytes_lost_in_round = 0;
        }
        // Reuse the allocations.
        (self.acked, self.lost) = (acked, lost);
        self.acked.clear();
        self.lost.clear();
        self.refresh_pacing_window();
    }

    fn update_rtt_and_event(
        &mut self,
        now: Instant,
        in_flight: u64,
        srtt: Duration,
        min_rtt: Duration,
    ) {
        let new_min_rtt = Some(min_rtt);
        let rtt_changed = self.srtt != srtt || self.transport_min_rtt != new_min_rtt;
        self.srtt = srtt;
        self.transport_min_rtt = new_min_rtt;
        if self.acked.is_empty() && self.lost.is_empty() {
            if rtt_changed {
                self.refresh_pacing_window();
            }
            return;
        }
        self.event(now, in_flight);
    }
}

impl Controller for Bbr {
    fn on_packet_sent(&mut self, now: Instant, number: u64, bytes: u64, in_flight_before: u64) {
        self.last_sent = number;
        if in_flight_before == 0 {
            self.exiting_quiescence = true;
        }
        self.sampler.sent(now, number, bytes, in_flight_before);
    }

    fn on_packet_acked(&mut self, number: u64, bytes: u64) {
        self.acked.push(number);
        self.acked_bytes += bytes;
    }

    fn on_packet_lost(&mut self, number: u64, bytes: u64) {
        self.lost.push((number, bytes));
    }

    fn on_event_end(&mut self, now: Instant, in_flight: u64, rtt: &RttEstimator) {
        self.update_rtt_and_event(now, in_flight, rtt.get(), rtt.min());
    }

    fn on_congestion_event(&mut self, _: Instant, _: Instant, _: bool, _: u64) {}

    fn on_mtu_update(&mut self, new_mtu: u16) {
        let new = u64::from(new_mtu);
        // As quic-go, whose datagram size only grows.
        if new <= self.mtu {
            return;
        }
        let (old_min, old_initial) = (self.min_window(), self.initial());
        self.mtu = new;
        self.window = match self.window {
            window if window == old_min => self.min_window(),
            window if window == old_initial => self.initial(),
            window => window.max(self.min_window()).min(self.max_window()),
        };
        self.recovery_window = self
            .recovery_window
            .max(self.min_window())
            .min(self.max_window());
        self.refresh_pacing_window();
    }

    fn window(&self) -> u64 {
        self.congestion_window()
    }

    /// quinn paces 1.25 of this per smoothed round trip.
    #[inline]
    fn pacing_window(&self) -> u64 {
        self.cached_pacing_window
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.initial()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

pub struct BbrConfig(pub Profile);

impl ControllerFactory for BbrConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Bbr::new(now, current_mtu, self.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_huge_packet_number_gap_does_not_allocate_every_slot() {
        let now = Instant::now();
        let packet = Packet {
            sent: now,
            size: 1200,
            total_sent_at_last_acked: 0,
            last_acked_sent: None,
            last_acked_at: now,
            state: SendState {
                app_limited: false,
                total_sent: 0,
                total_acked: 0,
                in_flight: 0,
            },
        };
        let mut packets = Packets::default();
        packets.insert(0, packet);
        packets.insert(5_000_000, packet);
        assert!(packets.slots.len() <= 1);
        assert!(packets.get(5_000_000).is_some());
        assert!(packets.get(0).is_none());
        packets.insert(5_000_010, packet);
        assert!(packets.get(5_000_010).is_some());
    }

    /// A bottleneck of `rate` bytes per second behind `rtt`, dropping every
    /// `drop`th packet, driven the way quinn drives a controller.
    fn simulate(profile: Profile, rate: u64, rtt: Duration, drop: u64) -> (u64, Bbr) {
        let start = Instant::now();
        let mtu = 1200u64;
        let mut bbr = Bbr::new(start, mtu as u16, profile);
        let estimate = RttSource(rtt);
        let step = Duration::from_micros(200);
        let (mut now, mut number, mut in_flight, mut delivered) = (start, 0u64, 0u64, 0u64);
        let mut link_free = start;
        let mut budget = 0u64;
        let mut flights: VecDeque<(Instant, u64, bool)> = VecDeque::new();
        while now < start + Duration::from_secs(8) {
            while flights.front().is_some_and(|f| f.0 <= now) {
                let mut acked = 0;
                while flights.front().is_some_and(|f| f.0 <= now) {
                    let (_, number, lost) = flights.pop_front().unwrap();
                    in_flight -= mtu;
                    if lost {
                        bbr.on_packet_lost(number, mtu);
                    } else {
                        bbr.on_packet_acked(number, mtu);
                        acked += mtu;
                    }
                }
                if now > start + Duration::from_secs(4) {
                    delivered += acked;
                }
                bbr.srtt = estimate.0;
                bbr.transport_min_rtt = Some(estimate.0);
                bbr.event(now, in_flight);
            }
            budget = (budget + bytes_in(bbr.send_rate(), step)).min(64 * mtu);
            while budget >= mtu && in_flight + mtu <= bbr.congestion_window() {
                budget -= mtu;
                bbr.on_packet_sent(now, number, mtu, in_flight);
                in_flight += mtu;
                link_free = link_free.max(now) + Duration::from_nanos(mtu * 1_000_000_000 / rate);
                flights.push_back((link_free + rtt, number, drop != 0 && number % drop == 0));
                number += 1;
            }
            now += step;
        }
        (delivered / 4, bbr)
    }

    struct RttSource(Duration);

    #[test]
    fn fills_the_bottleneck_without_overrunning_it() {
        let rate = 12_500_000; // 100 Mbit/s
        for profile in [
            Profile::Conservative,
            Profile::Standard,
            Profile::Aggressive,
        ] {
            let (delivered, bbr) = simulate(profile, rate, Duration::from_millis(60), 0);
            assert!(
                delivered > rate * 9 / 10,
                "{profile:?} delivered {delivered}"
            );
            let estimate = bbr.bandwidth();
            assert!(
                estimate > rate * 9 / 10 && estimate < rate * 12 / 10,
                "{profile:?} estimated {estimate}"
            );
            assert_ne!(bbr.mode, Mode::Startup, "{profile:?}");
        }
    }

    #[test]
    fn random_loss_does_not_collapse_the_rate() {
        let rate = 12_500_000;
        let (delivered, _) = simulate(Profile::Standard, rate, Duration::from_millis(60), 50);
        assert!(
            delivered > rate * 8 / 10,
            "delivered {delivered} at 2% loss"
        );
    }

    /// A minimum round trip far below the one data sees, as small packets
    /// leave on a fast path, must not pin the window to a few packets.
    #[test]
    fn a_tiny_minimum_rtt_does_not_starve_the_window() {
        let start = Instant::now();
        let mut bbr = Bbr::new(start, 1200, Profile::Standard);
        let mut now = start;
        let (mut number, mut sent_bytes) = (0u64, 0u64);
        let tiny = Duration::from_micros(10);
        let real = Duration::from_micros(200);
        bbr.transport_min_rtt = Some(tiny);
        bbr.srtt = real;
        bbr.min_rtt = Some((tiny, now));
        // Every flight is a whole window, all acknowledged `real` later.
        for _ in 0..2000 {
            let first = number;
            let mut in_flight = 0;
            while in_flight + 1200 <= bbr.congestion_window().min(1 << 20) {
                bbr.on_packet_sent(now, number, 1200, in_flight);
                in_flight += 1200;
                number += 1;
            }
            now += real;
            for acked in first..number {
                bbr.on_packet_acked(acked, 1200);
            }
            bbr.event(now, 0);
            sent_bytes += in_flight;
        }
        assert!(
            bbr.congestion_window() > 100_000,
            "window {}",
            bbr.congestion_window()
        );
        assert!(sent_bytes > 100_000_000, "sent {sent_bytes}");
    }

    #[test]
    fn profile_names() {
        assert_eq!(Profile::parse("").unwrap(), Profile::Standard);
        assert_eq!(Profile::parse("Aggressive").unwrap(), Profile::Aggressive);
        assert!(Profile::parse("fast").is_err());
    }

    #[test]
    fn rate_fast_path_matches_u128_reference() {
        fn rate_u128(bytes: u64, over: Duration) -> u64 {
            match over.as_nanos() {
                0 => u64::MAX,
                nanos => {
                    (u128::from(bytes) * 1_000_000_000 / nanos).min(u128::from(u64::MAX)) as u64
                }
            }
        }
        fn bytes_in_u128(rate: u64, time: Duration) -> u64 {
            (u128::from(rate).saturating_mul(time.as_nanos()) / 1_000_000_000)
                .min(u128::from(u64::MAX)) as u64
        }

        let bytes_cases = [
            0u64,
            1,
            2,
            1200,
            65_536,
            1_000_000,
            12_500_000,
            MAX_FAST_RATE_BYTES - 2,
            MAX_FAST_RATE_BYTES - 1,
            MAX_FAST_RATE_BYTES,
            MAX_FAST_RATE_BYTES + 1,
            MAX_FAST_RATE_BYTES + 2,
            u64::MAX / 2,
            u64::MAX - 1,
            u64::MAX,
        ];
        let duration_cases = [
            Duration::ZERO,
            Duration::from_nanos(1),
            Duration::from_nanos(2),
            Duration::from_nanos(7),
            Duration::from_micros(1),
            Duration::from_micros(200),
            Duration::from_millis(60),
            Duration::from_nanos(999_999_999),
            Duration::from_secs(1),
            Duration::from_secs(10),
            Duration::from_nanos(u64::MAX),
            Duration::from_secs(u64::MAX / 1_000_000_000 + 1),
            Duration::from_secs(u64::MAX / 2),
        ];

        for &bytes in &bytes_cases {
            for &over in &duration_cases {
                assert_eq!(
                    rate(bytes, over),
                    rate_u128(bytes, over),
                    "rate mismatch for bytes={bytes}, over={over:?}"
                );
                assert_eq!(
                    bytes_in(bytes, over),
                    bytes_in_u128(bytes, over),
                    "bytes_in mismatch for rate={bytes}, over={over:?}"
                );
            }
        }
    }

    #[test]
    fn cached_pacing_window_matches_uncached_across_transitions() {
        let start = Instant::now();
        for profile in [
            Profile::Conservative,
            Profile::Standard,
            Profile::Aggressive,
        ] {
            let mut bbr = Bbr::new(start, 1200, profile);
            assert_eq!(bbr.pacing_window(), bbr.compute_pacing_window());

            // No-op MTU update (smaller/equal) and growing MTU update.
            bbr.on_mtu_update(1100);
            assert_eq!(bbr.pacing_window(), bbr.compute_pacing_window());
            bbr.on_mtu_update(1350);
            assert_eq!(bbr.pacing_window(), bbr.compute_pacing_window());

            // RTT update with no acked/lost packets (same path as `on_event_end`).
            bbr.update_rtt_and_event(
                start + Duration::from_millis(40),
                0,
                Duration::from_millis(40),
                Duration::from_millis(35),
            );
            assert_eq!(bbr.pacing_window(), bbr.compute_pacing_window());

            // Drive through Startup -> Drain -> ProbeBandwidth -> Recovery -> ProbeRtt -> ProbeBandwidth.
            let rate_bps = 12_500_000u64;
            let link_rtt = Duration::from_millis(50);
            let mtu = 1200u64;
            let mut bbr = Bbr::new(start, mtu as u16, profile);
            assert_eq!(bbr.pacing_window(), bbr.compute_pacing_window());
            let step = Duration::from_millis(1);
            let (mut now, mut number, mut in_flight) = (start, 0u64, 0u64);
            let mut link_free = start;
            let mut budget = 0u64;
            let mut flights: VecDeque<(Instant, u64, bool)> = VecDeque::new();
            let mut saw_probe_bw = false;
            let mut saw_probe_rtt = false;
            let mut saw_recovery = false;
            let mut mtu_bumped = false;

            while now < start + Duration::from_secs(12) {
                if !mtu_bumped && now >= start + Duration::from_secs(2) {
                    bbr.on_mtu_update(1400);
                    assert_eq!(bbr.pacing_window(), bbr.compute_pacing_window());
                    mtu_bumped = true;
                }
                if flights.front().is_some_and(|f| f.0 <= now) {
                    while flights.front().is_some_and(|f| f.0 <= now) {
                        let (_, num, lost) = flights.pop_front().unwrap();
                        in_flight -= mtu;
                        if lost {
                            bbr.on_packet_lost(num, mtu);
                        } else {
                            bbr.on_packet_acked(num, mtu);
                        }
                    }
                    bbr.update_rtt_and_event(now, in_flight, link_rtt, link_rtt);
                    assert_eq!(
                        bbr.pacing_window(),
                        bbr.compute_pacing_window(),
                        "{profile:?} stale cached_pacing_window in mode={:?} recovery={:?}",
                        bbr.mode,
                        bbr.recovery
                    );
                    saw_probe_bw |= bbr.mode == Mode::ProbeBandwidth;
                    saw_probe_rtt |= bbr.mode == Mode::ProbeRtt;
                    saw_recovery |= bbr.recovery != Recovery::Out;
                }
                budget = (budget + bytes_in(bbr.send_rate(), step)).min(64 * mtu);
                while budget >= mtu && in_flight + mtu <= bbr.congestion_window() {
                    budget -= mtu;
                    bbr.on_packet_sent(now, number, mtu, in_flight);
                    in_flight += mtu;
                    link_free =
                        link_free.max(now) + Duration::from_nanos(mtu * 1_000_000_000 / rate_bps);
                    let drop = number > 0 && number % 100 == 0;
                    flights.push_back((link_free + link_rtt, number, drop));
                    number += 1;
                }
                now += step;
            }
            assert!(saw_probe_bw, "{profile:?} never entered ProbeBandwidth");
            assert!(saw_probe_rtt, "{profile:?} never entered ProbeRtt");
            assert!(saw_recovery, "{profile:?} never entered Recovery");
        }
    }

    #[test]
    fn probe_bandwidth_prng_skips_drain_and_covers_valid_phases() {
        let now = Instant::now();
        let mut bbr = Bbr::new(now, 1200, Profile::Standard);
        let mut seen = [false; PACING_GAINS.len()];
        for i in 0..256u64 {
            bbr.enter_probe_bandwidth(now + Duration::from_millis(i));
            assert_ne!(bbr.cycle, 1, "must never pick drain phase 1");
            assert!(bbr.cycle < PACING_GAINS.len());
            assert_eq!(bbr.pacing_gain, PACING_GAINS[bbr.cycle]);
            seen[bbr.cycle] = true;
        }
        assert!(!seen[1]);
        for (phase, &hit) in seen.iter().enumerate() {
            if phase != 1 {
                assert!(hit, "valid phase {phase} was never selected");
            }
        }
    }

    #[test]
    fn packets_drain_and_shrink_behavior() {
        let now = Instant::now();
        let mk_packet = |size: u64| Packet {
            sent: now,
            size,
            total_sent_at_last_acked: 0,
            last_acked_sent: None,
            last_acked_at: now,
            state: SendState {
                app_limited: false,
                total_sent: size,
                total_acked: 0,
                in_flight: size,
            },
        };

        let mut packets = Packets::default();
        // Empty remove_up_to is a no-op.
        packets.remove_up_to(10);
        assert!(packets.slots.is_empty());

        // Insert 10_000 packets starting at packet number 100.
        for n in 100..10_100u64 {
            packets.insert(n, mk_packet(n));
        }
        assert!(packets.slots.capacity() > PACKETS_SHRINK_THRESHOLD);

        // Removing below `first` is a no-op.
        packets.remove_up_to(50);
        packets.remove_up_to(100);
        assert_eq!(packets.first, 100);
        assert_eq!(packets.slots.len(), 10_000);

        // Drain 9_600 packets, leaving 400 (< PACKETS_SHRINK_LEN_LIMIT) -> triggers shrink.
        packets.remove_up_to(9_700);
        assert_eq!(packets.first, 9_700);
        assert_eq!(packets.slots.len(), 400);
        assert!(
            packets.slots.capacity() <= PACKETS_SHRINK_THRESHOLD,
            "expected capacity to shrink, got {}",
            packets.slots.capacity()
        );
        assert!(packets.get(9_699).is_none());
        for n in 9_700..10_100u64 {
            assert_eq!(packets.get(n).unwrap().size, n);
        }

        // Over-draining past the end empties the deque and advances `first` by `len`.
        packets.remove_up_to(50_000);
        assert!(packets.slots.is_empty());
        assert_eq!(packets.first, 10_100);
    }
}
