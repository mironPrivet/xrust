//! grpc-go's bandwidth-delay product estimator (internal/transport/bdp_estimator.go).
//!
//! A fixed receive window caps an upload at window / round trip. grpc-go starts small and
//! doubles the window while a sample of bytes received during one ping fills most of it.

use std::future::poll_fn;
use std::ops::Deref;
use std::sync::atomic::{
    AtomicBool, AtomicU32, AtomicU64, AtomicUsize,
    Ordering::{AcqRel, Acquire, Relaxed, Release},
};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use h2::{Ping, PingPong};
use tokio::sync::{Notify, watch};
use tokio::time::Instant;

#[cfg(test)]
pub const LIMIT: u32 = 16 << 20;
/// Base HTTP/2 per-stream receive window before adaptive growth (64 KiB).
pub const H2_BASE_WINDOW: u32 = 64 << 10;
/// Upper bound for adaptive per-stream receive windows (4 MiB).
pub const STREAM_WINDOW_LIMIT: u32 = 4 << 20;
/// Process-wide budget for adaptive per-stream receive window growth above `H2_BASE_WINDOW`.
/// With `S` active streams (`S < GROWTH_STREAM_CUTOFF`), `S` is quantized upward to the
/// next power-of-two bucket `B` (`1, 2, 4, 8, 16, 32, 64`) and each stream's adaptive
/// ceiling is `base + budget / B`; at or above `GROWTH_STREAM_CUTOFF`, growth is disabled
/// and windows return to `base`, keeping total receive buffers predictably bounded without
/// shrinking the connection window or locking on intra-bucket stream churn.
pub const PROCESS_WINDOW_BUDGET: usize = 16 << 20;
/// Active stream count at which adaptive window growth is disabled in favor of `H2_BASE_WINDOW`.
pub const GROWTH_STREAM_CUTOFF: usize = 64;
const ALPHA: f64 = 0.9;
const BETA: f64 = 0.66;
const GAMMA: u64 = 2;

/// Bit 0 of `Received::bytes` records whether `bdp::run` is armed to wait for
/// incoming bytes; bits 1..64 store the 63-bit byte count (`count << 1`).
const WAITING_BIT: u64 = 1;
const BYTES_COUNT_MASK: u64 = (1u64 << 63) - 1;

#[repr(align(128))]
struct CachePadded<T>(T);

impl<T> Deref for CachePadded<T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

struct CachedCeiling {
    ceiling: AtomicU32,
    bonus: AtomicU32,
    growth_disabled: AtomicBool,
}

/// Process-wide budget limiting how far adaptive per-stream HTTP/2 receive windows may grow.
pub struct WindowBudget {
    budget: usize,
    active_streams: CachePadded<AtomicUsize>,
    cached: CachePadded<CachedCeiling>,
    pressure: watch::Sender<u32>,
}

impl WindowBudget {
    pub fn global() -> Arc<Self> {
        static GLOBAL: OnceLock<Arc<WindowBudget>> = OnceLock::new();
        GLOBAL
            .get_or_init(|| Self::new(PROCESS_WINDOW_BUDGET))
            .clone()
    }

    pub fn new(budget: usize) -> Arc<Self> {
        let initial = budget.min(STREAM_WINDOW_LIMIT as usize) as u32;
        let initial_bonus = budget.min(u32::MAX as usize) as u32;
        let initial_ceiling = H2_BASE_WINDOW
            .saturating_add(initial_bonus)
            .min(STREAM_WINDOW_LIMIT)
            .max(H2_BASE_WINDOW);
        let (pressure, _) = watch::channel(initial);
        Arc::new(Self {
            budget,
            active_streams: CachePadded(AtomicUsize::new(0)),
            cached: CachePadded(CachedCeiling {
                ceiling: AtomicU32::new(initial_ceiling),
                bonus: AtomicU32::new(initial_bonus),
                growth_disabled: AtomicBool::new(false),
            }),
            pressure,
        })
    }

    /// Maximum per-stream receive window allowed right now, given active streams in the process.
    #[inline]
    pub fn ceiling(&self, base: u32, limit: u32) -> u32 {
        if base == H2_BASE_WINDOW && limit == STREAM_WINDOW_LIMIT {
            return self.cached.0.ceiling.load(Acquire);
        }
        if self.cached.0.growth_disabled.load(Acquire) {
            return base.min(limit);
        }
        let bonus = self.cached.0.bonus.load(Acquire);
        base.saturating_add(bonus).min(limit).max(base)
    }

    pub fn subscribe(&self) -> watch::Receiver<u32> {
        self.pressure.subscribe()
    }

    #[inline]
    fn should_publish(last: u32, cur: u32) -> bool {
        let delta = cur.abs_diff(last);
        let step = (last / 8).max(4096);
        delta >= step || ((cur == 0 || cur == STREAM_WINDOW_LIMIT) && last != cur)
    }

    /// Quantizes active stream counts into power-of-two buckets (`1, 2, 4, 8, 16, 32, 64`)
    /// below `GROWTH_STREAM_CUTOFF`, and `usize::MAX` at or above `GROWTH_STREAM_CUTOFF`.
    ///
    /// Rounding up (`next_power_of_two`) preserves the process memory budget
    /// (`streams * (budget / bucket) <= budget`) while letting intra-bucket stream churn
    /// (e.g. 5..=8, 9..=16, 17..=32, 33..=63) skip `watch::Sender` locking and division.
    #[inline]
    fn stream_bucket(streams: usize) -> usize {
        if streams >= GROWTH_STREAM_CUTOFF {
            usize::MAX
        } else {
            streams.max(1).next_power_of_two()
        }
    }

    #[inline]
    fn compute_state_for_bucket(&self, bucket: usize) -> (u32, u32, bool, u32) {
        if bucket == usize::MAX {
            (0u32, H2_BASE_WINDOW, true, 0u32)
        } else {
            let raw_bonus = self.budget / bucket;
            let bonus = raw_bonus.min(u32::MAX as usize) as u32;
            let ceiling = H2_BASE_WINDOW
                .saturating_add(bonus)
                .min(STREAM_WINDOW_LIMIT)
                .max(H2_BASE_WINDOW);
            let cur = raw_bonus.min(STREAM_WINDOW_LIMIT as usize) as u32;
            (bonus, ceiling, false, cur)
        }
    }

    fn update_stream_state(&self, prev_streams: usize, next_streams: usize) {
        let prev_bucket = Self::stream_bucket(prev_streams);
        let next_bucket = Self::stream_bucket(next_streams);
        if prev_bucket == next_bucket {
            return;
        }
        if self.compute_state_for_bucket(prev_bucket) == self.compute_state_for_bucket(next_bucket)
        {
            return;
        }
        // Re-read `active_streams` under `pressure`'s internal lock so concurrent
        // stream open/close cannot overwrite `cached` or `pressure` with stale values.
        self.pressure.send_if_modified(|last| {
            let streams = self.active_streams.0.load(Acquire);
            let bucket = Self::stream_bucket(streams);
            let (bonus, ceiling, disabled, cur) = self.compute_state_for_bucket(bucket);
            if self.cached.0.ceiling.load(Relaxed) != ceiling {
                self.cached.0.ceiling.store(ceiling, Release);
            }
            if self.cached.0.bonus.load(Relaxed) != bonus {
                self.cached.0.bonus.store(bonus, Release);
            }
            if self.cached.0.growth_disabled.load(Relaxed) != disabled {
                self.cached.0.growth_disabled.store(disabled, Release);
            }
            if Self::should_publish(*last, cur) {
                *last = cur;
                true
            } else {
                false
            }
        });
    }

    fn add_stream(&self) {
        let prev = self.active_streams.0.fetch_add(1, AcqRel);
        self.update_stream_state(prev, prev.saturating_add(1));
    }

    fn remove_stream(&self) {
        let prev = self.active_streams.0.fetch_sub(1, AcqRel);
        self.update_stream_state(prev, prev.saturating_sub(1));
    }
}

pub struct Estimator {
    window: u32,
    limit: u32,
    samples: u32,
    rtt: f64,
    max_bandwidth: f64,
}

impl Estimator {
    pub fn new(window: u32, limit: u32) -> Self {
        Self {
            window,
            limit: limit.max(window),
            samples: 0,
            rtt: 0.0,
            max_bandwidth: 0.0,
        }
    }

    /// `bytes` arrived between a ping and its acknowledgement, `rtt` apart.
    /// Returns the new window when it has to grow.
    #[cfg(test)]
    pub fn sample(&mut self, bytes: u64, rtt: Duration) -> Option<u32> {
        self.sample_capped(bytes, rtt, self.limit)
    }

    /// Like `sample`, but capped by a dynamic budget ceiling `cap`.
    pub fn sample_capped(&mut self, bytes: u64, rtt: Duration, cap: u32) -> Option<u32> {
        let ceiling = self.limit.min(cap);
        if self.window >= ceiling {
            return None;
        }
        if rtt.is_zero() {
            return None;
        }
        self.samples = self.samples.saturating_add(1);
        let rtt = rtt.as_secs_f64();
        if self.samples < 10 {
            self.rtt += (rtt - self.rtt) / f64::from(self.samples);
        } else {
            self.rtt += (rtt - self.rtt) * ALPHA;
        }
        // The ping and its acknowledgement take a round trip and a half of data with them.
        let bandwidth = bytes as f64 / (self.rtt * 1.5);
        let fastest = bandwidth >= self.max_bandwidth;
        if fastest {
            self.max_bandwidth = bandwidth;
        }
        if fastest && bytes as f64 >= BETA * f64::from(self.window) {
            let grown = bytes.saturating_mul(GAMMA).min(u64::from(ceiling)) as u32;
            if grown > self.window {
                self.window = grown;
                return Some(grown);
            }
        }
        None
    }

    /// Pulls the current window down to `cap` under stream-count pressure and resets the
    /// peak bandwidth watermark so the window can grow again once pressure clears.
    pub fn cap_window(&mut self, cap: u32) {
        if self.window > cap {
            self.window = cap;
            self.max_bandwidth = 0.0;
        }
    }
}

struct ReceivedWakeups {
    arrived: Notify,
    stream_activity: Notify,
}

/// Bytes received on a connection, reported by its streams.
pub struct Received {
    /// Hot RX byte counter (bits 1..64) packed with `WAITING_BIT` (bit 0).
    /// Isolated on its own 128-byte cache line so per-frame RX accounting never
    /// false-shares with `window`, `budget`, `active_streams`, or `Notify` waitlists.
    bytes: CachePadded<AtomicU64>,
    /// Active stream counter, isolated on its own 128-byte cache line so stream
    /// open/close churn does not invalidate `bytes` or read-mostly `window`/`budget`.
    active_streams: CachePadded<AtomicUsize>,
    /// Cold wakeup waitlists, isolated from hot counters and read-mostly control fields.
    wakeups: CachePadded<ReceivedWakeups>,
    /// Receive window each stream of the connection should have, 0 while it keeps
    /// the one it opened with. See [`StreamWindow`]. Grouped with `budget` on a
    /// read-mostly cache line.
    window: AtomicU32,
    budget: Arc<WindowBudget>,
}

impl Default for Received {
    fn default() -> Self {
        Self::with_budget(WindowBudget::global())
    }
}

/// Counts one open stream on a connection until dropped.
pub struct StreamGuard {
    received: Arc<Received>,
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        self.received.active_streams.fetch_sub(1, Release);
        self.received.budget.remove_stream();
    }
}

/// Clears `WAITING_BIT` if the `arrived` future exits or is cancelled by `tokio::select!`.
struct WaitGuard<'a>(&'a Received);

impl Drop for WaitGuard<'_> {
    fn drop(&mut self) {
        if self.0.is_waiting() {
            self.0.bytes.fetch_and(!WAITING_BIT, Release);
        }
    }
}

impl Received {
    pub fn with_budget(budget: Arc<WindowBudget>) -> Self {
        Self {
            bytes: CachePadded(AtomicU64::new(0)),
            active_streams: CachePadded(AtomicUsize::new(0)),
            wakeups: CachePadded(ReceivedWakeups {
                arrived: Notify::new(),
                stream_activity: Notify::new(),
            }),
            window: AtomicU32::new(0),
            budget,
        }
    }

    pub fn budget(&self) -> &Arc<WindowBudget> {
        &self.budget
    }

    /// Sets the receive window the connection's streams move to as they read.
    pub fn set_window(&self, window: u32) {
        self.window.store(window, Relaxed);
    }

    /// The window a stream should move to now, 0 for none: the published one,
    /// within what the budget allows for the streams open at this moment.
    pub fn window(&self) -> u32 {
        match self.window.load(Relaxed) {
            0 => 0,
            window => window.min(self.budget.ceiling(H2_BASE_WINDOW, STREAM_WINDOW_LIMIT)),
        }
    }

    #[inline]
    pub fn add(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        // Single-atomic hot path: bits 1..64 hold the 63-bit byte count and bit 0
        // holds `WAITING_BIT`. Adding an even delta (`bytes << 1`) can never carry
        // into bit 0 (even on 64-bit wraparound).
        //
        // Soundness (zero lost wakeups, no `SeqCst`):
        // Both `add`'s `fetch_add(delta, Relaxed)` and `bdp::run`'s
        // `fetch_or(WAITING_BIT, AcqRel)` are RMW operations on the *same* atomic
        // word `self.bytes`, so they are totally ordered in its modification order:
        //   1. If `fetch_add` precedes `fetch_or`, `bdp::run` observes the updated
        //      byte count in `fetch_or`'s return value and returns without sleeping.
        //   2. If `fetch_or` precedes `fetch_add`, `fetch_add` observes `WAITING_BIT`
        //      set (unless another producer already cleared it and called `notify_one`)
        //      and enters `wake_waiter()`.
        let prev = self
            .bytes
            .fetch_add((bytes as u64).wrapping_shl(1), Relaxed);
        if (prev & WAITING_BIT) != 0 {
            self.wake_waiter();
        }
    }

    #[cold]
    #[inline(never)]
    fn wake_waiter(&self) {
        // `Acquire` synchronizes-with `bdp::run`'s `fetch_or(WAITING_BIT, AcqRel)`
        // across the release sequence formed by any intervening `Relaxed` `fetch_add`
        // RMWs, ensuring `notified.enable()` happens-before `notify_one()`.
        if (self.bytes.fetch_and(!WAITING_BIT, Acquire) & WAITING_BIT) != 0 {
            self.wakeups.arrived.notify_one();
        }
    }

    #[inline]
    fn bytes_received(&self) -> u64 {
        self.bytes.load(Relaxed) >> 1
    }

    #[inline]
    fn is_waiting(&self) -> bool {
        (self.bytes.load(Relaxed) & WAITING_BIT) != 0
    }

    pub fn track_stream(self: &Arc<Self>) -> Arc<StreamGuard> {
        if self.active_streams.fetch_add(1, Release) == 0 {
            self.wakeups.stream_activity.notify_waiters();
        }
        self.budget.add_stream();
        Arc::new(StreamGuard {
            received: self.clone(),
        })
    }
}

/// Moves one stream's receive window to the connection's [`Received::window`].
///
/// SETTINGS_INITIAL_WINDOW_SIZE would move every stream at once, but lowering it on
/// a live connection makes peers (grpc-go, Go's http2) overrun the smaller window,
/// and the stream is reset with FLOW_CONTROL_ERROR. So the initial window never
/// changes: a window grows with a WINDOW_UPDATE of the stream (`grow_window`), and
/// shrinks by holding back the credit of bytes read until it is down to size. An
/// unread stream keeps the window it opened with.
#[derive(Default)]
pub struct StreamWindow {
    /// What the peer may have in flight once all read bytes are released; `None`
    /// until first used.
    target: Option<u32>,
    /// Read bytes whose credit is held back.
    withheld: u32,
}

impl StreamWindow {
    /// For a stream just opened: gives it the connection's current window, as a
    /// SETTINGS change would have.
    pub fn open(flow: &mut h2::FlowControl, received: &Received) -> Self {
        let mut window = Self::default();
        let _ = window.release(flow, 0, received.window());
        window
    }

    /// Returns the credit of `consumed` bytes the application has read, moving the
    /// window toward `desired` (0 leaves it alone). With `consumed` 0, as when the
    /// stream opens, it only moves the window.
    pub fn release(
        &mut self,
        flow: &mut h2::FlowControl,
        consumed: usize,
        desired: u32,
    ) -> Result<(), h2::Error> {
        let mut release = u32::try_from(consumed).unwrap_or(u32::MAX);
        if desired != 0 {
            // Credit left and bytes held add up to the window the stream has.
            let target = self.target.unwrap_or_else(|| {
                let available = u32::try_from(flow.available_capacity().max(0)).unwrap_or(0);
                let used = u32::try_from(flow.used_capacity()).unwrap_or(u32::MAX);
                available.saturating_add(used)
            });
            let (grow, next) = self.plan(target, desired, &mut release);
            if grow != 0 {
                flow.grow_window(grow as usize)?;
            }
            self.target = Some(next);
        }
        if release != 0 {
            flow.release_capacity(release as usize)?;
        }
        Ok(())
    }

    /// Splits `release` between credit given back and credit held, and returns
    /// how much to grow the window by and the new target.
    fn plan(&mut self, target: u32, desired: u32, release: &mut u32) -> (u32, u32) {
        if target > desired {
            let hold = (*release).min(target - desired);
            self.withheld += hold;
            *release -= hold;
            return (0, target - hold);
        }
        let mut need = desired - target;
        let returned = self.withheld.min(need);
        self.withheld -= returned;
        *release += returned;
        need -= returned;
        (need, desired)
    }
}

/// When to check a quiet connection, and how long to wait for the answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Keepalive {
    pub idle: Duration,
    pub timeout: Duration,
    pub permit_without_stream: bool,
}

/// Pings while data flows and publishes each new window when `adaptive` is true, to
/// `grown` and as [`Received::window`] for the streams to take up (see [`StreamWindow`]).
/// The connection must be polled elsewhere for the pings to travel.
///
/// With `keepalive`, returns once a quiet connection stops answering; without it the
/// function returns once `LIMIT` is reached (or immediately when `!adaptive`), or when
/// the connection or `grown` ends.
pub async fn run(
    mut ping_pong: PingPong,
    received: Arc<Received>,
    window: u32,
    limit: u32,
    grown: watch::Sender<u32>,
    keepalive: Option<Keepalive>,
    adaptive: bool,
) {
    if !adaptive && keepalive.is_none() {
        return;
    }
    let mut estimator = Estimator::new(if adaptive { window } else { limit }, limit);
    let mut published = window;
    let mut pressure = received.budget().subscribe();
    let mut seen = received.bytes_received();
    enum QuietOutcome {
        Activity(u64),
        Ping,
    }

    // Moved only by traffic or a ping, never by window pressure or stream churn, so a
    // dead peer is found however often streams open and close.
    let mut last_activity = Instant::now();
    loop {
        let cap = received.budget().ceiling(window, limit);
        if adaptive && published > cap {
            estimator.cap_window(cap);
            published = cap;
            received.set_window(cap);
            if grown.send(cap).is_err() {
                return;
            }
        }
        let can_grow = adaptive && estimator.window < cap;
        let watch_data = can_grow;
        if !watch_data && received.is_waiting() {
            received.bytes.fetch_and(!WAITING_BIT, Release);
        }
        let seen_snapshot = seen;
        let activity_snapshot = last_activity;
        // One ping at a time, and only after new data while growing: an idle or
        // steady-state connection stays quiet until the keepalive interval elapses.
        let arrived = async {
            if !watch_data {
                return std::future::pending().await;
            }
            let _wait_guard = WaitGuard(&received);
            loop {
                if received.bytes_received() != seen_snapshot {
                    return;
                }
                let notified = received.wakeups.arrived.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                let prev = received.bytes.fetch_or(WAITING_BIT, AcqRel);
                if (prev >> 1) != seen_snapshot {
                    return;
                }
                notified.await;
            }
        };
        let quiet = async {
            let Some(ka) = keepalive else {
                return std::future::pending().await;
            };
            let mut deadline = activity_snapshot + ka.idle;
            loop {
                if !ka.permit_without_stream && received.active_streams.load(Acquire) == 0 {
                    let notified = received.wakeups.stream_activity.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if received.active_streams.load(Acquire) == 0 {
                        notified.await;
                        if !can_grow {
                            let cur = received.bytes_received();
                            if cur != seen_snapshot {
                                return QuietOutcome::Activity(cur);
                            }
                        }
                        deadline = Instant::now() + ka.idle;
                        continue;
                    }
                }
                tokio::time::sleep_until(deadline).await;
                if ka.permit_without_stream || received.active_streams.load(Acquire) > 0 {
                    if !can_grow {
                        let cur = received.bytes_received();
                        if cur != seen_snapshot {
                            return QuietOutcome::Activity(cur);
                        }
                    }
                    return QuietOutcome::Ping;
                }
            }
        };
        let measuring = tokio::select! {
            () = grown.closed(), if keepalive.is_none() => return,
            changed = pressure.changed(), if adaptive => {
                if changed.is_err() {
                    return;
                }
                continue;
            }
            () = arrived => true,
            outcome = quiet => match outcome {
                QuietOutcome::Activity(cur) => {
                    seen = cur;
                    last_activity = Instant::now();
                    continue;
                }
                QuietOutcome::Ping => false,
            },
        };
        let before = seen;
        let sent = Instant::now();
        if ping_pong.send_ping(Ping::opaque()).is_err() {
            return;
        }
        let answer = poll_fn(|cx| ping_pong.poll_pong(cx));
        let answered = match keepalive {
            Some(keepalive) => tokio::time::timeout(keepalive.timeout, answer)
                .await
                .is_ok_and(|pong| pong.is_ok()),
            None => answer.await.is_ok(),
        };
        if !answered {
            return;
        }
        seen = received.bytes_received();
        last_activity = Instant::now();
        if measuring {
            let cap = received.budget().ceiling(window, limit);
            let delta = seen.wrapping_sub(before) & BYTES_COUNT_MASK;
            if let Some(next) = estimator.sample_capped(delta, sent.elapsed(), cap) {
                published = next;
                received.set_window(next);
                if grown.send(next).is_err() {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RTT: Duration = Duration::from_millis(50);

    #[test]
    fn the_window_doubles_a_sample_that_nearly_fills_it() {
        let mut estimator = Estimator::new(1 << 20, LIMIT);
        assert_eq!(estimator.sample(100_000, RTT), None);
        assert_eq!(estimator.sample(900_000, RTT), Some(1_800_000));
        // Not the fastest sample seen: the path, not the window, was the limit.
        assert_eq!(estimator.sample(800_000, 2 * RTT), None);
        assert_eq!(estimator.sample(u64::from(LIMIT), RTT), Some(LIMIT));
        assert_eq!(estimator.sample(u64::from(LIMIT), RTT), None);
    }

    // A path that goes silent (a phone changing networks) must not keep the shared
    // connection: every later tunnel would hang on it.
    #[tokio::test]
    async fn an_unanswered_ping_ends_the_connection() {
        // The peer reads the handshake and then nothing more.
        let (client, mut peer) = tokio::io::duplex(1 << 16);
        let peer = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            // An empty SETTINGS frame completes the server's half of the handshake.
            peer.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap();
            let mut sink = [0; 1024];
            while peer.read(&mut sink).await.is_ok_and(|size| size != 0) {}
        });
        let (_sender, mut connection) = h2::client::Builder::new()
            .handshake::<_, bytes::Bytes>(client)
            .await
            .unwrap();
        let ping_pong = connection.ping_pong().unwrap();
        let (grown, _window) = watch::channel(1 << 20);
        let keepalive = Keepalive {
            idle: Duration::from_millis(20),
            timeout: Duration::from_millis(50),
            permit_without_stream: true,
        };
        let dead = run(
            ping_pong,
            Arc::default(),
            1 << 20,
            LIMIT,
            grown,
            Some(keepalive),
            true,
        );
        tokio::select! {
            () = dead => {}
            _ = connection => panic!("the connection ended by itself"),
            () = tokio::time::sleep(Duration::from_secs(5)) => panic!("still waiting"),
        }
        peer.abort();
    }

    #[tokio::test]
    async fn permit_without_stream_false_waits_for_an_active_stream() {
        let (client, mut peer) = tokio::io::duplex(1 << 16);
        let peer = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            peer.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap();
            let mut sink = [0; 1024];
            while peer.read(&mut sink).await.is_ok_and(|size| size != 0) {}
        });
        let (_sender, mut connection) = h2::client::Builder::new()
            .handshake::<_, bytes::Bytes>(client)
            .await
            .unwrap();
        let ping_pong = connection.ping_pong().unwrap();
        let received = Arc::new(Received::default());
        let (grown, _window) = watch::channel(1 << 20);
        let keepalive = Keepalive {
            idle: Duration::from_millis(25),
            timeout: Duration::from_millis(40),
            permit_without_stream: false,
        };
        let dead = run(
            ping_pong,
            received.clone(),
            1 << 20,
            LIMIT,
            grown,
            Some(keepalive),
            true,
        );
        tokio::pin!(dead);
        // Without any open stream, no keepalive ping fires so the connection stays alive.
        tokio::select! {
            () = &mut dead => panic!("timed out without any active stream"),
            _ = &mut connection => panic!("the connection ended by itself"),
            () = tokio::time::sleep(Duration::from_millis(120)) => {}
        }
        // Once a stream opens, the unanswered keepalive ping closes the dead connection.
        let _guard = received.track_stream();
        tokio::select! {
            () = &mut dead => {}
            _ = &mut connection => panic!("the connection ended by itself"),
            () = tokio::time::sleep(Duration::from_secs(5)) => panic!("still waiting"),
        }
        peer.abort();
    }

    #[test]
    fn a_zero_round_trip_is_not_a_sample() {
        let mut estimator = Estimator::new(1 << 20, LIMIT);
        assert_eq!(estimator.sample(900_000, Duration::ZERO), None);
        assert_eq!(estimator.sample(900_000, RTT), Some(1_800_000));
    }

    // Opening and closing streams (window pressure) must not postpone the ping.
    #[tokio::test]
    async fn stream_churn_does_not_postpone_the_keepalive_ping() {
        let (client, mut peer) = tokio::io::duplex(1 << 16);
        let peer = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            peer.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap();
            let mut sink = [0; 1024];
            while peer.read(&mut sink).await.is_ok_and(|size| size != 0) {}
        });
        let (_sender, mut connection) = h2::client::Builder::new()
            .handshake::<_, bytes::Bytes>(client)
            .await
            .unwrap();
        let ping_pong = connection.ping_pong().unwrap();
        let received = Arc::new(Received::default());
        let (grown, _window) = watch::channel(1 << 20);
        let keepalive = Keepalive {
            idle: Duration::from_millis(150),
            timeout: Duration::from_millis(100),
            permit_without_stream: true,
        };
        let dead = run(
            ping_pong,
            received.clone(),
            1 << 20,
            LIMIT,
            grown,
            Some(keepalive),
            true,
        );
        tokio::pin!(dead);
        let churn = async {
            loop {
                drop(received.track_stream());
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::select! {
            () = &mut dead => {}
            () = churn => {}
            _ = &mut connection => panic!("the connection ended by itself"),
            () = tokio::time::sleep(Duration::from_secs(5)) => panic!("churn postponed the ping"),
        }
        peer.abort();
    }

    #[test]
    fn a_stream_window_shrinks_by_holding_credit_and_grows_by_returning_it() {
        let mut window = StreamWindow::default();
        // 1 MiB window, 256 KiB wanted: read bytes are held until it is down to size.
        let mut release = 600 << 10;
        assert_eq!(
            window.plan(1 << 20, 256 << 10, &mut release),
            (0, 424 << 10)
        );
        assert_eq!((release, window.withheld), (0, 600 << 10));
        let mut release = 300 << 10;
        assert_eq!(
            window.plan(424 << 10, 256 << 10, &mut release),
            (0, 256 << 10)
        );
        assert_eq!((release, window.withheld), (132 << 10, 768 << 10));
        // At size: everything read is given back.
        let mut release = 64 << 10;
        assert_eq!(
            window.plan(256 << 10, 256 << 10, &mut release),
            (0, 256 << 10)
        );
        assert_eq!(release, 64 << 10);
        // Growing gives back what was held before asking for more.
        let mut release = 0;
        assert_eq!(
            window.plan(256 << 10, 512 << 10, &mut release),
            (0, 512 << 10)
        );
        assert_eq!((release, window.withheld), (256 << 10, 512 << 10));
        let mut release = 0;
        assert_eq!(
            window.plan(512 << 10, 2 << 20, &mut release),
            (1 << 20, 2 << 20)
        );
        assert_eq!((release, window.withheld), (512 << 10, 0));
    }

    // The window of a live stream follows `Received::window` both ways, without
    // SETTINGS, and a peer sending all the window allows is never in violation.
    #[tokio::test]
    async fn a_live_stream_window_moves_without_settings() {
        use std::sync::atomic::AtomicUsize;
        let (client, server) = tokio::io::duplex(1 << 22);
        let received = Arc::new(Received::with_budget(WindowBudget::new(
            PROCESS_WINDOW_BUDGET,
        )));
        let reader = received.clone();
        let read_bytes = Arc::new(AtomicUsize::new(0));
        let read_count = read_bytes.clone();
        let (gate, mut opened) = watch::channel(0usize);
        let server = tokio::spawn(async move {
            let mut connection = h2::server::Builder::new()
                .initial_window_size(H2_BASE_WINDOW)
                .initial_connection_window_size(1 << 30)
                .handshake::<_, bytes::Bytes>(server)
                .await
                .unwrap();
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            let _send = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            tokio::spawn(async move { while connection.accept().await.is_some() {} });
            let mut body = request.into_body();
            let mut window = StreamWindow::open(body.flow_control(), &reader);
            loop {
                // Reads only as far as the test lets it.
                while read_count.load(Relaxed) >= *opened.borrow_and_update() {
                    if opened.changed().await.is_err() {
                        return;
                    }
                }
                let Some(data) = body.data().await else {
                    return;
                };
                let data = data.unwrap();
                read_count.fetch_add(data.len(), Relaxed);
                window
                    .release(body.flow_control(), data.len(), reader.window())
                    .unwrap();
            }
        });
        let (client, connection) = h2::client::Builder::new()
            .max_send_buffer_size(32 << 20)
            .handshake::<_, bytes::Bytes>(client)
            .await
            .unwrap();
        tokio::spawn(connection);
        let mut client = client.ready().await.unwrap();
        let request = http::Request::post("http://t/x").body(()).unwrap();
        let (_response, mut send) = client.send_request(request, false).unwrap();
        // Sends all it may and reports how much went out in total.
        let mut sent = 0usize;
        let mut flood = async |send: &mut h2::SendStream<bytes::Bytes>| {
            loop {
                send.reserve_capacity(1 << 20);
                let capacity = tokio::time::timeout(
                    Duration::from_millis(200),
                    poll_fn(|cx| send.poll_capacity(cx)),
                )
                .await;
                let Ok(Some(Ok(capacity))) = capacity else {
                    break;
                };
                send.send_data(vec![0; capacity].into(), false).unwrap();
                sent += capacity;
            }
            sent
        };
        let read = |n| {
            gate.send_modify(|open| *open += n);
        };
        assert_eq!(flood(&mut send).await, H2_BASE_WINDOW as usize);
        // Grown to 1 MiB while reading.
        received.set_window(1 << 20);
        read(1);
        let total = flood(&mut send).await;
        let held = total - read_bytes.load(Relaxed);
        assert_eq!(held, 1 << 20);
        // Down to 128 KiB: what is in flight stays legal, the window closes in.
        received.set_window(128 << 10);
        for _ in 0..20 {
            read(64 << 10);
            flood(&mut send).await;
        }
        let total = flood(&mut send).await;
        let held = total - read_bytes.load(Relaxed);
        assert!(held <= 128 << 10, "{held}");
        assert!(!server.is_finished(), "the server stream failed");
        server.abort();
    }

    #[test]
    fn a_small_sample_leaves_the_window_alone() {
        let mut estimator = Estimator::new(1 << 20, LIMIT);
        assert_eq!(estimator.sample(600_000, RTT), None);
    }

    #[test]
    fn budget_caps_and_shrinks_window_under_stream_pressure() {
        let budget = WindowBudget::new(PROCESS_WINDOW_BUDGET);
        let received = Arc::new(Received::with_budget(budget.clone()));
        assert_eq!(
            budget.ceiling(H2_BASE_WINDOW, STREAM_WINDOW_LIMIT),
            STREAM_WINDOW_LIMIT
        );

        let mut guards = Vec::new();
        for _ in 0..4 {
            guards.push(received.track_stream());
        }
        assert_eq!(
            budget.ceiling(H2_BASE_WINDOW, STREAM_WINDOW_LIMIT),
            STREAM_WINDOW_LIMIT
        );

        for _ in 4..40 {
            guards.push(received.track_stream());
        }
        let cap_40 = budget.ceiling(H2_BASE_WINDOW, STREAM_WINDOW_LIMIT);
        assert!(cap_40 <= 512 << 10, "40 streams cap={cap_40}");

        for _ in 40..500 {
            guards.push(received.track_stream());
        }
        let cap_500 = budget.ceiling(H2_BASE_WINDOW, STREAM_WINDOW_LIMIT);
        assert_eq!(cap_500, H2_BASE_WINDOW);

        for _ in 500..1500 {
            guards.push(received.track_stream());
        }
        let cap_1500 = budget.ceiling(H2_BASE_WINDOW, STREAM_WINDOW_LIMIT);
        assert_eq!(cap_1500, H2_BASE_WINDOW);

        // Estimator shrinks under pressure and can re-grow once streams close.
        let mut estimator = Estimator::new(H2_BASE_WINDOW, STREAM_WINDOW_LIMIT);
        assert_eq!(
            estimator.sample_capped(u64::from(STREAM_WINDOW_LIMIT), RTT, STREAM_WINDOW_LIMIT),
            Some(STREAM_WINDOW_LIMIT)
        );
        estimator.cap_window(cap_500);
        assert_eq!(estimator.window, cap_500);
        guards.clear();
        assert_eq!(
            budget.ceiling(H2_BASE_WINDOW, STREAM_WINDOW_LIMIT),
            STREAM_WINDOW_LIMIT
        );
        let regrown = estimator.sample_capped(u64::from(cap_500), RTT, STREAM_WINDOW_LIMIT);
        assert!(regrown.is_some_and(|w| w > cap_500));
    }

    #[tokio::test]
    async fn steady_state_traffic_does_not_arm_waiting_or_send_keepalive_ping() {
        let (client, mut peer) = tokio::io::duplex(1 << 16);
        let peer = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            peer.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap();
            let mut sink = [0; 1024];
            while peer.read(&mut sink).await.is_ok_and(|size| size != 0) {}
        });
        let (_sender, mut connection) = h2::client::Builder::new()
            .handshake::<_, bytes::Bytes>(client)
            .await
            .unwrap();
        let ping_pong = connection.ping_pong().unwrap();
        let received = Arc::new(Received::default());
        let (grown, _window) = watch::channel(STREAM_WINDOW_LIMIT);
        let keepalive = Keepalive {
            idle: Duration::from_millis(60),
            timeout: Duration::from_millis(50),
            permit_without_stream: true,
        };
        let dead = run(
            ping_pong,
            received.clone(),
            STREAM_WINDOW_LIMIT,
            STREAM_WINDOW_LIMIT,
            grown,
            Some(keepalive),
            false,
        );
        tokio::pin!(dead);
        // Active traffic over >3x keepalive.idle must keep the connection alive
        // without ever arming `received.waiting`.
        for _ in 0..20 {
            received.add(16 << 10);
            assert!(
                !received.is_waiting(),
                "steady-state keepalive must not arm per-frame data wakeup"
            );
            tokio::select! {
                () = &mut dead => panic!("keepalive ping fired while traffic was flowing"),
                _ = &mut connection => panic!("the connection ended by itself"),
                () = tokio::time::sleep(Duration::from_millis(12)) => {}
            }
        }
        // Once traffic stops, keepalive detects silence and exits after timeout.
        tokio::select! {
            () = &mut dead => {}
            _ = &mut connection => panic!("the connection ended by itself"),
            () = tokio::time::sleep(Duration::from_secs(5)) => panic!("still waiting after silence"),
        }
        peer.abort();
    }

    #[test]
    fn cached_ceiling_and_lock_free_pressure_hysteresis_match_formula() {
        let budget = WindowBudget::new(PROCESS_WINDOW_BUDGET);
        let received = Arc::new(Received::with_budget(budget.clone()));
        let mut pressure = budget.subscribe();
        assert_eq!(*pressure.borrow_and_update(), STREAM_WINDOW_LIMIT);

        let expected = |streams: usize, base: u32, limit: u32| -> u32 {
            if streams >= GROWTH_STREAM_CUTOFF {
                return base.min(limit);
            }
            let bucket = streams.max(1).next_power_of_two();
            let bonus = (PROCESS_WINDOW_BUDGET / bucket).min(u32::MAX as usize) as u32;
            base.saturating_add(bonus).min(limit).max(base)
        };

        let mut guards = Vec::new();
        for count in 0..=80 {
            assert_eq!(
                budget.ceiling(H2_BASE_WINDOW, STREAM_WINDOW_LIMIT),
                expected(count, H2_BASE_WINDOW, STREAM_WINDOW_LIMIT),
                "default ceiling mismatch at streams={count}"
            );
            assert_eq!(
                budget.ceiling(128 << 10, 2 << 20),
                expected(count, 128 << 10, 2 << 20),
                "custom ceiling mismatch at streams={count}"
            );
            assert_eq!(
                budget.ceiling(128 << 10, 64 << 10),
                expected(count, 128 << 10, 64 << 10),
                "limit<base ceiling mismatch at streams={count}"
            );
            if count == 4 {
                assert!(
                    !pressure.has_changed().unwrap(),
                    "<=4 streams stays at STREAM_WINDOW_LIMIT without watch notifications"
                );
            }
            if count == GROWTH_STREAM_CUTOFF {
                assert!(pressure.has_changed().unwrap());
                assert_eq!(*pressure.borrow_and_update(), 0);
            }
            if count > GROWTH_STREAM_CUTOFF {
                assert!(
                    !pressure.has_changed().unwrap(),
                    "streams>{GROWTH_STREAM_CUTOFF} must not notify pressure watch"
                );
            }
            guards.push(received.track_stream());
        }
        guards.clear();
        assert!(pressure.has_changed().unwrap());
        assert_eq!(*pressure.borrow_and_update(), STREAM_WINDOW_LIMIT);
        assert_eq!(
            budget.ceiling(H2_BASE_WINDOW, STREAM_WINDOW_LIMIT),
            STREAM_WINDOW_LIMIT
        );
    }

    #[test]
    fn window_budget_concurrent_open_close_converges_without_stale_state() {
        let budget = WindowBudget::new(PROCESS_WINDOW_BUDGET);
        let received = Arc::new(Received::with_budget(budget.clone()));
        let mut pressure = budget.subscribe();

        // Spawn threads hammering across GROWTH_STREAM_CUTOFF (64) simultaneously.
        let mut handles = Vec::new();
        for t in 0..8 {
            let received = received.clone();
            handles.push(std::thread::spawn(move || {
                let mut guards = Vec::with_capacity(12);
                for i in 0..2_000 {
                    let target = if (i + t) % 2 == 0 { 10 } else { 0 };
                    while guards.len() < target {
                        guards.push(received.track_stream());
                    }
                    while guards.len() > target {
                        guards.pop();
                    }
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        // All guards dropped -> must converge to exact 0-stream state.
        assert_eq!(budget.active_streams.0.load(Acquire), 0);
        assert_eq!(
            budget.ceiling(H2_BASE_WINDOW, STREAM_WINDOW_LIMIT),
            STREAM_WINDOW_LIMIT
        );
        assert_eq!(*pressure.borrow_and_update(), STREAM_WINDOW_LIMIT);

        // Verify boundary convergence when holding exactly GROWTH_STREAM_CUTOFF and cutoff-1.
        let mut held: Vec<_> = (0..GROWTH_STREAM_CUTOFF)
            .map(|_| received.track_stream())
            .collect();
        assert_eq!(
            budget.ceiling(H2_BASE_WINDOW, STREAM_WINDOW_LIMIT),
            H2_BASE_WINDOW
        );
        assert_eq!(*pressure.borrow_and_update(), 0);

        held.pop();
        let bucket_63 = (GROWTH_STREAM_CUTOFF - 1).next_power_of_two();
        let expected_63 = H2_BASE_WINDOW
            .saturating_add((PROCESS_WINDOW_BUDGET / bucket_63) as u32)
            .min(STREAM_WINDOW_LIMIT);
        assert_eq!(
            budget.ceiling(H2_BASE_WINDOW, STREAM_WINDOW_LIMIT),
            expected_63
        );
        assert!(*pressure.borrow_and_update() > 0);
    }

    #[tokio::test]
    async fn arrived_dekker_wakeup_does_not_miss_concurrent_bytes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client, mut peer) = tokio::io::duplex(1 << 16);
        let (ping_tx, mut ping_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        let peer_task = tokio::spawn(async move {
            // Read HTTP/2 client connection preface and send empty server SETTINGS.
            let mut preface = [0u8; 24];
            peer.read_exact(&mut preface).await.unwrap();
            peer.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap();
            let mut hdr = [0u8; 9];
            let mut payload = Vec::new();
            while peer.read_exact(&mut hdr).await.is_ok() {
                let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
                let frame_type = hdr[3];
                let flags = hdr[4];
                payload.resize(len, 0);
                if len > 0 && peer.read_exact(&mut payload).await.is_err() {
                    break;
                }
                if frame_type == 4 && (flags & 1) == 0 {
                    // SETTINGS ACK
                    let _ = peer.write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0]).await;
                } else if frame_type == 6 && (flags & 1) == 0 && len == 8 {
                    // PING ACK
                    let mut ack = [0u8; 17];
                    ack[..9].copy_from_slice(&[0, 0, 8, 6, 1, 0, 0, 0, 0]);
                    ack[9..].copy_from_slice(&payload);
                    if peer.write_all(&ack).await.is_err() {
                        break;
                    }
                    let _ = ping_tx.send(());
                }
            }
        });

        let (_sender, mut connection) = h2::client::Builder::new()
            .handshake::<_, bytes::Bytes>(client)
            .await
            .unwrap();
        let ping_pong = connection.ping_pong().unwrap();
        let conn_task = tokio::spawn(async move {
            let _ = connection.await;
        });

        let received = Arc::new(Received::with_budget(WindowBudget::new(
            PROCESS_WINDOW_BUDGET,
        )));
        let (grown_tx, _grown_rx) = watch::channel(H2_BASE_WINDOW);
        let bdp_task = tokio::spawn(run(
            ping_pong,
            received.clone(),
            H2_BASE_WINDOW,
            STREAM_WINDOW_LIMIT,
            grown_tx,
            None,
            true,
        ));

        // Repeatedly wait until `bdp::run` enters the wait state (`WAITING_BIT == 1`)
        // and deliver 1 byte (never saturates Estimator); every wakeup must produce a PING.
        for i in 0..200 {
            tokio::time::timeout(Duration::from_secs(2), async {
                while !received.is_waiting() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("bdp::run did not enter wait state at iteration {i}"));
            received.add(1);
            tokio::time::timeout(Duration::from_secs(2), ping_rx.recv())
                .await
                .unwrap_or_else(|_| panic!("bdp::run missed wakeup at iteration {i}"))
                .expect("peer task exited early");
        }

        bdp_task.abort();
        conn_task.abort();
        peer_task.abort();
    }

    #[test]
    fn received_fields_are_cache_line_isolated() {
        assert_eq!(std::mem::align_of::<CachePadded<AtomicU64>>(), 128);
        assert_eq!(std::mem::size_of::<CachePadded<AtomicU64>>(), 128);
        let received = Received::with_budget(WindowBudget::new(PROCESS_WINDOW_BUDGET));
        let bytes_line = (&*received.bytes as *const AtomicU64 as usize) / 128;
        let streams_line = (&*received.active_streams as *const AtomicUsize as usize) / 128;
        let wakeups_line = (&*received.wakeups as *const ReceivedWakeups as usize) / 128;
        let window_line = (&received.window as *const AtomicU32 as usize) / 128;
        assert_ne!(bytes_line, streams_line);
        assert_ne!(bytes_line, wakeups_line);
        assert_ne!(bytes_line, window_line);
        assert_ne!(streams_line, wakeups_line);
        assert_ne!(streams_line, window_line);
        assert_ne!(wakeups_line, window_line);
    }

    #[test]
    fn received_packed_bytes_wraparound_preserves_waiting_bit() {
        let received = Received::with_budget(WindowBudget::new(PROCESS_WINDOW_BUDGET));
        // Place counter 4 bytes below 63-bit wraparound with WAITING_BIT set.
        let near_max = (BYTES_COUNT_MASK - 3) << 1;
        received.bytes.store(near_max | WAITING_BIT, Release);
        assert!(received.is_waiting());
        let before = received.bytes_received();
        received.add(0);
        assert_eq!(received.bytes_received(), before);
        assert!(received.is_waiting());
        // Adding 10 bytes wraps the 63-bit counter cleanly, triggers wake_waiter (clears bit 0),
        // and preserves exact delta modulo 2^63.
        received.add(10);
        assert!(!received.is_waiting());
        let after = received.bytes_received();
        assert_eq!(after.wrapping_sub(before) & BYTES_COUNT_MASK, 10);
    }

    #[test]
    fn window_budget_quantization_skips_pressure_churn_within_buckets() {
        let budget = WindowBudget::new(PROCESS_WINDOW_BUDGET);
        let received = Arc::new(Received::with_budget(budget.clone()));
        let mut pressure = budget.subscribe();
        let _ = pressure.borrow_and_update();

        let mut guards = Vec::new();
        // Enter bucket 8 (5 streams) and consume the bucket-transition notification.
        for _ in 0..5 {
            guards.push(received.track_stream());
        }
        assert!(pressure.has_changed().unwrap());
        let bucket8_val = *pressure.borrow_and_update();
        let bucket8_ceiling = budget.ceiling(H2_BASE_WINDOW, STREAM_WINDOW_LIMIT);

        // Churn within 5..=8 streams must produce zero watch notifications and identical ceilings.
        for _ in 0..10 {
            for _ in 5..8 {
                guards.push(received.track_stream());
                assert!(!pressure.has_changed().unwrap());
                assert_eq!(
                    budget.ceiling(H2_BASE_WINDOW, STREAM_WINDOW_LIMIT),
                    bucket8_ceiling
                );
            }
            for _ in 5..8 {
                guards.pop();
                assert!(!pressure.has_changed().unwrap());
                assert_eq!(
                    budget.ceiling(H2_BASE_WINDOW, STREAM_WINDOW_LIMIT),
                    bucket8_ceiling
                );
            }
        }
        assert_eq!(*pressure.borrow(), bucket8_val);

        // Enter bucket 64 (33 streams) and verify 33..=63 churn stays silent.
        while guards.len() < 33 {
            guards.push(received.track_stream());
        }
        assert!(pressure.has_changed().unwrap());
        let _ = pressure.borrow_and_update();
        let bucket64_ceiling = budget.ceiling(H2_BASE_WINDOW, STREAM_WINDOW_LIMIT);
        for _ in 33..63 {
            guards.push(received.track_stream());
            assert!(!pressure.has_changed().unwrap());
            assert_eq!(
                budget.ceiling(H2_BASE_WINDOW, STREAM_WINDOW_LIMIT),
                bucket64_ceiling
            );
        }
    }
}
