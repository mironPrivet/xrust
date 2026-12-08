//! grpc-go's bandwidth-delay product estimator (internal/transport/bdp_estimator.go).
//!
//! A fixed receive window caps an upload at window / round trip. grpc-go starts small and
//! doubles the window while a sample of bytes received during one ping fills most of it.

use std::future::poll_fn;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::time::Duration;

use h2::{Ping, PingPong};
use tokio::sync::{Notify, watch};
use tokio::time::Instant;

pub const LIMIT: u32 = 16 << 20;
/// How soon to retry a window update that found the previous one unacknowledged.
pub const SETTINGS_RETRY: Duration = Duration::from_millis(10);
const ALPHA: f64 = 0.9;
const BETA: f64 = 0.66;
const GAMMA: u64 = 2;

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
    pub fn sample(&mut self, bytes: u64, rtt: Duration) -> Option<u32> {
        if self.window >= self.limit {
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
            let grown = bytes.saturating_mul(GAMMA).min(u64::from(self.limit)) as u32;
            if grown > self.window {
                self.window = grown;
                return Some(grown);
            }
        }
        None
    }
}

/// Bytes received on a connection, reported by its streams.
#[derive(Default)]
pub struct Received {
    bytes: AtomicU64,
    waiting: AtomicBool,
    arrived: Notify,
    active_streams: AtomicUsize,
    stream_activity: Notify,
}

/// Counts one open stream on a connection until dropped.
pub struct StreamGuard {
    received: Arc<Received>,
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        self.received.active_streams.fetch_sub(1, Relaxed);
    }
}

impl Received {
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
    let mut estimator = Estimator::new(if adaptive { window } else { limit }, limit);
    let mut seen = received.bytes.load(Relaxed);
    loop {
        let can_grow = adaptive && estimator.window < estimator.limit;
        if !can_grow && keepalive.is_none() {
            return;
        }
        // One ping at a time, and only after new data: an idle connection stays quiet
        // unless it is to be checked.
        let arrived = async {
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
            loop {
                if !ka.permit_without_stream && received.active_streams.load(Relaxed) == 0 {
                    let notified = received.stream_activity.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if received.active_streams.load(Relaxed) == 0 {
                        notified.await;
                        continue;
                    }
                }
                tokio::time::sleep(ka.idle).await;
                if ka.permit_without_stream || received.active_streams.load(Relaxed) > 0 {
                    return;
                }
            }
        };
        let measuring = tokio::select! {
            cur = arrived => {
                if !can_grow {
                    // Data arrived while window is maxed or fixed: reset the idle timer.
                    seen = cur;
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
        if measuring
            && let Some(window) = estimator.sample(seen - before, sent.elapsed())
            && grown.send(window).is_err()
        {
            return;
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
    fn a_small_sample_leaves_the_window_alone() {
        let mut estimator = Estimator::new(1 << 20, LIMIT);
        assert_eq!(estimator.sample(600_000, RTT), None);
    }
}
