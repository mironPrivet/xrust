//! grpc-go's bandwidth-delay product estimator (internal/transport/bdp_estimator.go).
//!
//! A fixed receive window caps an upload at window / round trip. grpc-go starts small and
//! doubles the window while a sample of bytes received during one ping fills most of it.

use std::future::poll_fn;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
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
/// With `S` active streams (`S < GROWTH_STREAM_CUTOFF`), each stream's adaptive ceiling is
/// `base + budget / S`; at or above `GROWTH_STREAM_CUTOFF`, growth is disabled and windows
/// return to `base`, keeping total receive buffers predictably bounded without shrinking the
/// connection window.
pub const PROCESS_WINDOW_BUDGET: usize = 16 << 20;
/// Active stream count at which adaptive window growth is disabled in favor of `H2_BASE_WINDOW`.
pub const GROWTH_STREAM_CUTOFF: usize = 64;
/// How soon to retry a window update that found the previous one unacknowledged.
pub const SETTINGS_RETRY: Duration = Duration::from_millis(10);
const ALPHA: f64 = 0.9;
const BETA: f64 = 0.66;
const GAMMA: u64 = 2;

/// Process-wide budget limiting how far adaptive per-stream HTTP/2 receive windows may grow.
pub struct WindowBudget {
    budget: usize,
    active_streams: AtomicUsize,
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
        let (pressure, _) = watch::channel(initial);
        Arc::new(Self {
            budget,
            active_streams: AtomicUsize::new(0),
            pressure,
        })
    }

    /// Maximum per-stream receive window allowed right now, given active streams in the process.
    pub fn ceiling(&self, base: u32, limit: u32) -> u32 {
        let streams = self.active_streams.load(Relaxed).max(1);
        if streams >= GROWTH_STREAM_CUTOFF {
            return base.min(limit);
        }
        let bonus = (self.budget / streams).min(u32::MAX as usize) as u32;
        base.saturating_add(bonus).min(limit).max(base)
    }

    pub fn subscribe(&self) -> watch::Receiver<u32> {
        self.pressure.subscribe()
    }

    fn publish(&self, streams: usize) {
        let cur = if streams >= GROWTH_STREAM_CUTOFF {
            0
        } else {
            (self.budget / streams.max(1)).min(STREAM_WINDOW_LIMIT as usize) as u32
        };
        self.pressure.send_if_modified(|last| {
            let delta = cur.abs_diff(*last);
            let step = (*last / 8).max(4096);
            if delta >= step || ((cur == 0 || cur == STREAM_WINDOW_LIMIT) && *last != cur) {
                *last = cur;
                true
            } else {
                false
            }
        });
    }

    fn add_stream(&self) {
        let n = self.active_streams.fetch_add(1, Relaxed) + 1;
        self.publish(n);
    }

    fn remove_stream(&self) {
        let prev = self.active_streams.fetch_sub(1, Relaxed);
        self.publish(prev.saturating_sub(1));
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

/// Bytes received on a connection, reported by its streams.
pub struct Received {
    bytes: AtomicU64,
    waiting: AtomicBool,
    arrived: Notify,
    active_streams: AtomicUsize,
    stream_activity: Notify,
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
        self.received.active_streams.fetch_sub(1, Relaxed);
        self.received.budget.remove_stream();
    }
}

impl Received {
    pub fn with_budget(budget: Arc<WindowBudget>) -> Self {
        Self {
            bytes: AtomicU64::new(0),
            waiting: AtomicBool::new(false),
            arrived: Notify::new(),
            active_streams: AtomicUsize::new(0),
            stream_activity: Notify::new(),
            budget,
        }
    }

    pub fn budget(&self) -> &Arc<WindowBudget> {
        &self.budget
    }

    pub fn add(&self, bytes: usize) {
        self.bytes.fetch_add(bytes as u64, Relaxed);
        if self.waiting.swap(false, Relaxed) {
            self.arrived.notify_one();
        }
    }

    pub fn track_stream(self: &Arc<Self>) -> Arc<StreamGuard> {
        if self.active_streams.fetch_add(1, Relaxed) == 0 {
            self.stream_activity.notify_waiters();
        }
        self.budget.add_stream();
        Arc::new(StreamGuard {
            received: self.clone(),
        })
    }
}

/// When to check a quiet connection, and how long to wait for the answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Keepalive {
    pub idle: Duration,
    pub timeout: Duration,
    pub permit_without_stream: bool,
}

/// Pings while data flows and publishes each larger window when `adaptive` is true.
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
    let mut seen = received.bytes.load(Relaxed);
    // Moved only by traffic or a ping, never by window pressure or stream churn, so a
    // dead peer is found however often streams open and close.
    let mut last_activity = Instant::now();
    loop {
        let cap = received.budget().ceiling(window, limit);
        if adaptive && published > cap {
            estimator.cap_window(cap);
            published = cap;
            if grown.send(cap).is_err() {
                return;
            }
        }
        let can_grow = adaptive && estimator.window < cap;
        let watch_data = can_grow || keepalive.is_some();
        // One ping at a time, and only after new data: an idle connection stays quiet
        // unless it is to be checked.
        let arrived = async {
            if !watch_data {
                return std::future::pending().await;
            }
            loop {
                let cur = received.bytes.load(Relaxed);
                if cur != seen {
                    return cur;
                }
                let notified = received.arrived.notified();
                received.waiting.store(true, Relaxed);
                let cur = received.bytes.load(Relaxed);
                if cur != seen {
                    received.waiting.store(false, Relaxed);
                    return cur;
                }
                notified.await;
            }
        };
        let quiet = async {
            let Some(ka) = keepalive else {
                return std::future::pending().await;
            };
            let mut deadline = last_activity + ka.idle;
            loop {
                if !ka.permit_without_stream && received.active_streams.load(Relaxed) == 0 {
                    let notified = received.stream_activity.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if received.active_streams.load(Relaxed) == 0 {
                        notified.await;
                        deadline = Instant::now() + ka.idle;
                        continue;
                    }
                }
                tokio::time::sleep_until(deadline).await;
                if ka.permit_without_stream || received.active_streams.load(Relaxed) > 0 {
                    return;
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
            cur = arrived => {
                if !can_grow {
                    // Data arrived while window is capped or fixed: reset the idle timer.
                    seen = cur;
                    last_activity = Instant::now();
                    continue;
                }
                true
            }
            () = quiet => false,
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
        seen = received.bytes.load(Relaxed);
        last_activity = Instant::now();
        if measuring {
            let cap = received.budget().ceiling(window, limit);
            if let Some(next) = estimator.sample_capped(seen - before, sent.elapsed(), cap) {
                published = next;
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
}
