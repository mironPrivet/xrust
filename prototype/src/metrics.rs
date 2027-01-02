use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::Result;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Notify, watch};

#[repr(align(128))]
#[derive(Default)]
struct InboundShard {
    active: AtomicI64,
    total: AtomicU64,
}

/// Per-(inbound, transport) lock-free connection counters sharded across
/// cache-line-aligned stripes so concurrent accept/close workers never contend.
pub struct InboundCounters {
    shards: Box<[InboundShard; BYTE_SHARDS]>,
}

impl Default for InboundCounters {
    fn default() -> Self {
        Self::new()
    }
}

impl InboundCounters {
    pub fn new() -> Self {
        Self {
            shards: Box::new(std::array::from_fn(|_| InboundShard::default())),
        }
    }

    pub fn active(&self) -> i64 {
        self.shards
            .iter()
            .map(|shard| shard.active.load(Ordering::Relaxed))
            .fold(0_i64, i64::wrapping_add)
            .max(0)
    }

    pub fn total(&self) -> u64 {
        self.shards
            .iter()
            .map(|shard| shard.total.load(Ordering::Relaxed))
            .fold(0_u64, u64::wrapping_add)
    }
}

/// RAII guard for one active inbound connection.
/// Decrements both the per-inbound and global active connection gauges on drop.
pub struct ActiveConnGuard {
    inbound: Arc<InboundCounters>,
    registry: Arc<MetricsRegistry>,
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        let shard = current_shard() & (BYTE_SHARDS - 1);
        self.inbound.shards[shard]
            .active
            .fetch_sub(1, Ordering::Relaxed);
        self.registry.active_shards[shard]
            .0
            .fetch_sub(1, Ordering::Relaxed);
        if self.registry.draining.0.load(Ordering::Relaxed) != 0 {
            std::sync::atomic::fence(Ordering::SeqCst);
            if self.registry.sum_active_shards(Ordering::SeqCst) == 0 {
                self.registry.zero_active.0.notify_waiters();
            }
        }
    }
}

/// Stripes of the hot byte and active-connection counters: every worker thread
/// gets its own stripe so concurrent cores do not bounce a shared cache line.
pub const BYTE_SHARDS: usize = 32;

const _: () = assert!(BYTE_SHARDS.is_power_of_two());
const _: () = assert!(BYTE_SHARDS <= u8::MAX as usize + 1);

static NEXT_THREAD_SHARD: AtomicUsize = AtomicUsize::new(0);
thread_local! {
    static THREAD_SHARD: usize = NEXT_THREAD_SHARD.fetch_add(1, Ordering::Relaxed);
}

/// Returns this OS thread's stripe index for sharded hot-path counters.
#[inline]
pub fn current_shard() -> usize {
    THREAD_SHARD.with(|&s| s)
}

/// `[uplink, downlink]` padded to avoid adjacent-line prefetcher false sharing.
#[repr(align(128))]
#[derive(Default)]
struct ByteShard([AtomicU64; 2]);

#[repr(align(128))]
#[derive(Default)]
struct PaddedI64(AtomicI64);

#[repr(align(128))]
#[derive(Default)]
struct PaddedU64(AtomicU64);

#[repr(align(128))]
#[derive(Default)]
struct PaddedUsize(AtomicUsize);

#[repr(align(128))]
struct PaddedNotify(Notify);

/// Lock-free Prometheus metrics registry for `xrust`.
pub struct MetricsRegistry {
    // Read-mostly hot-path pointers and cold metadata.
    bytes: Box<[ByteShard; BYTE_SHARDS]>,
    active_shards: Box<[PaddedI64; BYTE_SHARDS]>,
    inbounds: RwLock<BTreeMap<(String, &'static str), Arc<InboundCounters>>>,
    started: Instant,
    // Write-heavy / shutdown-coordination fields on isolated 128-byte lines so
    // accept/close and REALITY handshakes never invalidate the read-mostly line.
    draining: PaddedUsize,
    zero_active: PaddedNotify,
    reality_ok: PaddedU64,
    reality_fallback: PaddedU64,
    reality_error: PaddedU64,
}

impl Default for MetricsRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsRegistry {
    pub fn new() -> Self {
        Self {
            bytes: Box::new(std::array::from_fn(|_| ByteShard::default())),
            active_shards: Box::new(std::array::from_fn(|_| PaddedI64::default())),
            inbounds: RwLock::new(BTreeMap::new()),
            started: Instant::now(),
            draining: PaddedUsize::default(),
            zero_active: PaddedNotify(Notify::new()),
            reality_ok: PaddedU64::default(),
            reality_fallback: PaddedU64::default(),
            reality_error: PaddedU64::default(),
        }
    }

    /// Registers (or fetches) the lock-free counter handle for an `(inbound, transport)` pair.
    /// Call once per listener startup so the accept loop does zero locking.
    pub fn inbound_counters(&self, inbound: &str, transport: &'static str) -> Arc<InboundCounters> {
        let inbound = crate::state::display_tag(inbound);
        let key = (inbound.to_owned(), transport);
        if let Some(existing) = self
            .inbounds
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
        {
            return existing.clone();
        }
        self.inbounds
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .entry(key)
            .or_insert_with(|| Arc::new(InboundCounters::default()))
            .clone()
    }

    /// Removes all metric series registered for `inbound` (e.g. when a dynamic
    /// inbound is removed).
    pub fn remove_inbound(&self, inbound: &str) {
        let inbound = crate::state::display_tag(inbound);
        self.inbounds
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(tag, _), _| tag != inbound);
    }

    /// Retains only inbound metric series whose tag is in `active_tags`.
    pub fn prune_inbounds(&self, active_tags: &std::collections::HashSet<&str>) {
        self.inbounds
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(tag, _), _| active_tags.contains(tag.as_str()));
    }

    /// Records a newly accepted connection and returns an RAII guard that decrements
    /// active counts when dropped.
    pub fn track_connection(self: &Arc<Self>, counters: &Arc<InboundCounters>) -> ActiveConnGuard {
        let shard = current_shard() & (BYTE_SHARDS - 1);
        let inbound_shard = &counters.shards[shard];
        inbound_shard.active.fetch_add(1, Ordering::Relaxed);
        inbound_shard.total.fetch_add(1, Ordering::Relaxed);
        self.active_shards[shard].0.fetch_add(1, Ordering::Relaxed);
        ActiveConnGuard {
            inbound: counters.clone(),
            registry: self.clone(),
        }
    }

    /// Records transferred bytes on the hot path on this thread's stripe.
    #[inline]
    pub fn add_bytes(&self, bytes: u64, uplink: bool) {
        self.add_bytes_sharded(current_shard(), bytes, uplink);
    }

    /// Like [`Self::add_bytes`], on stripe `shard` (any value; reduced modulo the stripes).
    #[inline]
    pub fn add_bytes_sharded(&self, shard: usize, bytes: u64, uplink: bool) {
        self.bytes[shard & (BYTE_SHARDS - 1)].0[usize::from(!uplink)]
            .fetch_add(bytes, Ordering::Relaxed);
    }

    fn bytes_in(&self, uplink: bool) -> u64 {
        self.bytes
            .iter()
            .map(|shard| shard.0[usize::from(!uplink)].load(Ordering::Relaxed))
            .fold(0, u64::wrapping_add)
    }

    /// Total uplink bytes tracked by this registry.
    #[inline]
    pub fn bytes_uplink(&self) -> u64 {
        self.bytes_in(true)
    }

    /// Total downlink bytes tracked by this registry.
    #[inline]
    pub fn bytes_downlink(&self) -> u64 {
        self.bytes_in(false)
    }

    #[inline]
    pub fn inc_reality_ok(&self) {
        self.reality_ok.0.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_reality_fallback(&self) {
        self.reality_fallback.0.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_reality_error(&self) {
        self.reality_error.0.fetch_add(1, Ordering::Relaxed);
    }

    fn sum_active_shards(&self, order: Ordering) -> i64 {
        self.active_shards
            .iter()
            .map(|shard| shard.0.load(order))
            .fold(0_i64, i64::wrapping_add)
            .max(0)
    }

    pub fn total_active_connections(&self) -> i64 {
        self.sum_active_shards(Ordering::Relaxed)
    }

    /// Total transferred bytes (uplink + downlink) tracked by this registry.
    #[inline]
    pub fn total_bytes(&self) -> u64 {
        self.bytes_uplink().saturating_add(self.bytes_downlink())
    }

    /// Waits up to `timeout` for all active connections to finish during graceful drain.
    /// Returns `true` if all connections drained to 0, `false` if the timeout elapsed.
    pub async fn drain(&self, timeout: Duration) -> bool {
        struct DrainGuard<'a>(&'a MetricsRegistry);
        impl Drop for DrainGuard<'_> {
            fn drop(&mut self) {
                self.0.draining.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        self.draining.0.fetch_add(1, Ordering::SeqCst);
        let _guard = DrainGuard(self);
        let wait = async {
            loop {
                let notified = self.zero_active.0.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.sum_active_shards(Ordering::SeqCst) == 0 {
                    return;
                }
                let _ = tokio::time::timeout(Duration::from_millis(5), notified).await;
            }
        };
        tokio::time::timeout(timeout, wait).await.is_ok()
    }

    /// Renders all metrics in Prometheus text exposition format (`text/plain; version=0.0.4`).
    pub fn render(&self) -> String {
        let mut out = String::with_capacity(1024);

        let snapshot: Vec<(String, &'static str, i64, u64)> = {
            let guard = self.inbounds.read().unwrap_or_else(|e| e.into_inner());
            guard
                .iter()
                .map(|((inbound, transport), c)| {
                    (inbound.clone(), *transport, c.active().max(0), c.total())
                })
                .collect()
        };

        out.push_str(
            "# HELP xrust_active_connections Current number of active inbound connections.\n",
        );
        out.push_str("# TYPE xrust_active_connections gauge\n");
        for (inbound, transport, active, _) in &snapshot {
            let _ = writeln!(
                out,
                "xrust_active_connections{{inbound=\"{}\",transport=\"{}\"}} {}",
                escape_label(inbound),
                escape_label(transport),
                active
            );
        }

        out.push_str(
            "# HELP xrust_connections_total Total number of accepted inbound connections.\n",
        );
        out.push_str("# TYPE xrust_connections_total counter\n");
        for (inbound, transport, _, total) in &snapshot {
            let _ = writeln!(
                out,
                "xrust_connections_total{{inbound=\"{}\",transport=\"{}\"}} {}",
                escape_label(inbound),
                escape_label(transport),
                total
            );
        }

        out.push_str("# HELP xrust_bytes_total Total bytes transferred.\n");
        out.push_str("# TYPE xrust_bytes_total counter\n");
        let _ = writeln!(
            out,
            "xrust_bytes_total{{direction=\"uplink\"}} {}",
            self.bytes_in(true)
        );
        let _ = writeln!(
            out,
            "xrust_bytes_total{{direction=\"downlink\"}} {}",
            self.bytes_in(false)
        );

        out.push_str("# HELP xrust_reality_handshakes_total Total REALITY handshake outcomes.\n");
        out.push_str("# TYPE xrust_reality_handshakes_total counter\n");
        let _ = writeln!(
            out,
            "xrust_reality_handshakes_total{{result=\"ok\"}} {}",
            self.reality_ok.0.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "xrust_reality_handshakes_total{{result=\"fallback\"}} {}",
            self.reality_fallback.0.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "xrust_reality_handshakes_total{{result=\"error\"}} {}",
            self.reality_error.0.load(Ordering::Relaxed)
        );

        let probe_snap = crate::probe_defense::global().metrics_snapshot();
        out.push_str("# HELP xrust_probe_defense_events_total Total active probing / auth failure events recorded.\n");
        out.push_str("# TYPE xrust_probe_defense_events_total counter\n");
        for cat in crate::probe_defense::ProbeCategory::ALL {
            let _ = writeln!(
                out,
                "xrust_probe_defense_events_total{{category=\"{}\"}} {}",
                cat.as_str(),
                probe_snap.events[cat as usize]
            );
        }
        out.push_str("# HELP xrust_probe_defense_bans_total Total peer IP bans triggered by probe defense.\n");
        out.push_str("# TYPE xrust_probe_defense_bans_total counter\n");
        for cat in crate::probe_defense::ProbeCategory::ALL {
            let _ = writeln!(
                out,
                "xrust_probe_defense_bans_total{{category=\"{}\"}} {}",
                cat.as_str(),
                probe_snap.bans[cat as usize]
            );
        }
        out.push_str("# HELP xrust_probe_defense_active_bans Current number of active probe defense IP bans.\n");
        out.push_str("# TYPE xrust_probe_defense_active_bans gauge\n");
        let _ = writeln!(
            out,
            "xrust_probe_defense_active_bans {}",
            probe_snap.active_bans
        );

        out.push_str("# HELP xrust_process_resident_memory_bytes Resident memory size in bytes.\n");
        out.push_str("# TYPE xrust_process_resident_memory_bytes gauge\n");
        let _ = writeln!(
            out,
            "xrust_process_resident_memory_bytes {}",
            resident_memory_bytes()
        );

        out.push_str("# HELP xrust_uptime_seconds Process uptime in seconds.\n");
        out.push_str("# TYPE xrust_uptime_seconds gauge\n");
        let _ = writeln!(
            out,
            "xrust_uptime_seconds {}",
            self.started.elapsed().as_secs()
        );

        out
    }
}

fn escape_label(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn read_proc_statm_rss() -> u64 {
    use std::sync::OnceLock;
    static PAGE_SIZE: OnceLock<u64> = OnceLock::new();
    let Ok(content) = std::fs::read_to_string("/proc/self/statm") else {
        return 0;
    };
    let Some(resident_pages) = content
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u64>().ok())
    else {
        return 0;
    };
    let page_size = *PAGE_SIZE.get_or_init(|| {
        let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if size > 0 { size as u64 } else { 4096 }
    });
    resident_pages.saturating_mul(page_size)
}

/// Reads process RSS in bytes from `/proc/self/statm` on Linux, cached for 500 ms
/// so scrapes and Clash `/memory` polls avoid repeated `/proc` reads on async workers.
pub fn resident_memory_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        use std::sync::OnceLock;
        const CACHE_TTL_MS: u64 = 500;
        static EPOCH: OnceLock<Instant> = OnceLock::new();
        // Milliseconds since EPOCH + 1 (0 means uninitialized).
        static LAST_REFRESH_MS: AtomicU64 = AtomicU64::new(0);
        static CACHED_RSS: AtomicU64 = AtomicU64::new(0);

        let now_ms = EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64 + 1;
        let last = LAST_REFRESH_MS.load(Ordering::Acquire);
        if last != 0 && now_ms.saturating_sub(last) < CACHE_TTL_MS {
            return CACHED_RSS.load(Ordering::Relaxed);
        }
        if LAST_REFRESH_MS
            .compare_exchange(last, now_ms, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            let rss = read_proc_statm_rss();
            CACHED_RSS.store(rss, Ordering::Release);
            return rss;
        }
        if last != 0 {
            CACHED_RSS.load(Ordering::Acquire)
        } else {
            read_proc_statm_rss()
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

const MAX_METRICS_CONNECTIONS: usize = 64;

/// Lightweight HTTP/1.1 server answering `GET /metrics` with Prometheus text exposition format.
pub async fn serve(
    listener: TcpListener,
    registry: Arc<MetricsRegistry>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    crate::log::info(
        "app/metrics",
        &format!("serving http://{}/metrics", listener.local_addr()?),
    );
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_METRICS_CONNECTIONS));
    loop {
        let stream = tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return Ok(());
                }
                continue;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => stream,
                    Err(error) if error.kind() == std::io::ErrorKind::ConnectionAborted => continue,
                    // EMFILE/ENFILE/ENOMEM must not take the whole core down over a
                    // side endpoint: back off and keep serving.
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                }
            }
        };
        // Bounded: a slow client may hold a slot for the read timeout, no more.
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let registry = registry.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_http(stream, &registry).await;
        });
    }
}

async fn handle_http(mut stream: tokio::net::TcpStream, registry: &MetricsRegistry) -> Result<()> {
    let mut buf = [0u8; 2048];
    // The request line may arrive split over several segments: read up to its end.
    let n = tokio::time::timeout(Duration::from_secs(5), async {
        let mut n = 0;
        while n < buf.len() && !buf[..n].contains(&b'\n') {
            let read = stream.read(&mut buf[n..]).await?;
            if read == 0 {
                break;
            }
            n += read;
        }
        Ok::<_, std::io::Error>(n)
    })
    .await??;
    if n == 0 {
        return Ok(());
    }
    let req = String::from_utf8_lossy(&buf[..n]);
    let first_line = req.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    let response = if matches!(method, "GET" | "HEAD")
        && (path == "/metrics" || path.starts_with("/metrics?"))
    {
        let body = registry.render();
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        if method == "HEAD" {
            header
        } else {
            format!("{header}{body}")
        }
    } else {
        let body = "404 Not Found\n";
        format!(
            "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    stream.write_all(response.as_bytes()).await?;
    let _ = stream.shutdown().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpStream;

    #[test]
    fn render_contains_all_metrics_with_live_values() {
        let reg = Arc::new(MetricsRegistry::new());
        let counters = reg.inbound_counters("vless-in", "reality");
        let guard1 = reg.track_connection(&counters);
        let guard2 = reg.track_connection(&counters);
        drop(guard1);

        reg.add_bytes(1234, true);
        reg.add_bytes(5678, false);
        reg.inc_reality_ok();
        reg.inc_reality_ok();
        reg.inc_reality_fallback();
        reg.inc_reality_error();

        let text = reg.render();
        assert!(
            text.contains(
                "xrust_active_connections{inbound=\"vless-in\",transport=\"reality\"} 1\n"
            )
        );
        assert!(
            text.contains(
                "xrust_connections_total{inbound=\"vless-in\",transport=\"reality\"} 2\n"
            )
        );
        assert!(text.contains("xrust_bytes_total{direction=\"uplink\"} 1234\n"));
        assert!(text.contains("xrust_bytes_total{direction=\"downlink\"} 5678\n"));
        assert!(text.contains("xrust_reality_handshakes_total{result=\"ok\"} 2\n"));
        assert!(text.contains("xrust_reality_handshakes_total{result=\"fallback\"} 1\n"));
        assert!(text.contains("xrust_reality_handshakes_total{result=\"error\"} 1\n"));
        assert!(text.contains("xrust_process_resident_memory_bytes "));
        assert!(text.contains("xrust_uptime_seconds "));

        drop(guard2);
        assert_eq!(reg.total_active_connections(), 0);
    }

    #[test]
    fn sharded_byte_totals_add_up_across_stripes() {
        let reg = MetricsRegistry::new();
        std::thread::scope(|scope| {
            for shard in 0..BYTE_SHARDS * 2 {
                let reg = &reg;
                scope.spawn(move || {
                    for _ in 0..1000 {
                        reg.add_bytes_sharded(shard, 3, true);
                        reg.add_bytes_sharded(shard, 5, false);
                    }
                });
            }
        });
        let n = (BYTE_SHARDS * 2 * 1000) as u64;
        assert_eq!(reg.total_bytes(), n * 8);
        let text = reg.render();
        assert!(text.contains(&format!(
            "xrust_bytes_total{{direction=\"uplink\"}} {}\n",
            n * 3
        )));
        assert!(text.contains(&format!(
            "xrust_bytes_total{{direction=\"downlink\"}} {}\n",
            n * 5
        )));
    }

    #[tokio::test]
    async fn http_loopback_scrape_returns_prometheus_text() {
        let reg = Arc::new(MetricsRegistry::new());
        let counters = reg.inbound_counters("tls-in", "tls");
        let _guard = reg.track_connection(&counters);
        reg.add_bytes(42, true);
        reg.inc_reality_ok();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let server = tokio::spawn(serve(listener, reg.clone(), stop_rx));

        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();

        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(resp.contains("Content-Type: text/plain; version=0.0.4"));
        assert!(
            resp.contains("xrust_active_connections{inbound=\"tls-in\",transport=\"tls\"} 1\n")
        );
        assert!(resp.contains("xrust_connections_total{inbound=\"tls-in\",transport=\"tls\"} 1\n"));
        assert!(resp.contains("xrust_bytes_total{direction=\"uplink\"} 42\n"));
        assert!(resp.contains("xrust_reality_handshakes_total{result=\"ok\"} 1\n"));

        let _ = stop_tx.send(true);
        server.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn split_request_line_is_still_served() {
        let reg = Arc::new(MetricsRegistry::new());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let server = tokio::spawn(serve(listener, reg, stop_rx));

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.set_nodelay(true).unwrap();
        client.write_all(b"GET /met").await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        client
            .write_all(b"rics HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");

        let _ = stop_tx.send(true);
        server.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn graceful_drain_waits_for_inflight_connection() {
        let reg = Arc::new(MetricsRegistry::new());
        let counters = reg.inbound_counters("vless-in", "raw");
        let guard = reg.track_connection(&counters);
        assert_eq!(reg.total_active_connections(), 1);

        let drain_reg = reg.clone();
        let drain_task = tokio::spawn(async move { drain_reg.drain(Duration::from_secs(2)).await });

        // Give drain_task a moment to park on the Notify, then release the connection.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!drain_task.is_finished());
        drop(guard);

        let drained = drain_task.await.unwrap();
        assert!(
            drained,
            "drain should return true once active connections reach 0"
        );
    }

    #[test]
    fn remove_and_prune_inbounds_drop_stale_series() {
        let reg = MetricsRegistry::new();
        let _ = reg.inbound_counters("in-a", "raw");
        let _ = reg.inbound_counters("in-b", "tls");
        let _ = reg.inbound_counters("in-c", "reality");

        reg.remove_inbound("in-b");
        let rendered = reg.render();
        assert!(rendered.contains("inbound=\"in-a\""));
        assert!(!rendered.contains("inbound=\"in-b\""));
        assert!(rendered.contains("inbound=\"in-c\""));

        let active: std::collections::HashSet<&str> = ["in-c"].into_iter().collect();
        reg.prune_inbounds(&active);
        let rendered2 = reg.render();
        assert!(!rendered2.contains("inbound=\"in-a\""));
        assert!(rendered2.contains("inbound=\"in-c\""));
    }

    #[test]
    fn bytes_uplink_and_downlink_match_thread_local_add_bytes() {
        let reg = MetricsRegistry::new();
        std::thread::scope(|scope| {
            for _ in 0..8 {
                let reg = &reg;
                scope.spawn(move || {
                    for _ in 0..250 {
                        reg.add_bytes(11, true);
                        reg.add_bytes(13, false);
                    }
                });
            }
        });
        assert_eq!(reg.bytes_uplink(), 8 * 250 * 11);
        assert_eq!(reg.bytes_downlink(), 8 * 250 * 13);
        assert_eq!(reg.total_bytes(), 8 * 250 * 24);
    }

    #[tokio::test]
    async fn graceful_drain_across_multiple_sharded_connections() {
        let reg = Arc::new(MetricsRegistry::new());
        let counters = reg.inbound_counters("vless-in", "reality");
        let mut guards = Vec::new();
        for _ in 0..16 {
            guards.push(reg.track_connection(&counters));
        }
        assert_eq!(reg.total_active_connections(), 16);

        let drain_reg = reg.clone();
        let drain_task = tokio::spawn(async move { drain_reg.drain(Duration::from_secs(2)).await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!drain_task.is_finished());

        for guard in guards {
            drop(guard);
        }
        assert!(drain_task.await.unwrap());
        assert_eq!(reg.total_active_connections(), 0);
        // Repeated drain returns immediately once drained.
        assert!(reg.drain(Duration::from_millis(100)).await);
    }

    #[test]
    fn sharded_inbound_counters_sum_accurately_across_threads_and_cross_thread_drops() {
        assert_eq!(std::mem::align_of::<InboundShard>(), 128);
        let reg = Arc::new(MetricsRegistry::new());
        let counters = reg.inbound_counters("vless-in", "reality");

        const THREADS: usize = 8;
        const PER_THREAD: usize = 64;
        let (tx, rx) = std::sync::mpsc::channel::<ActiveConnGuard>();

        std::thread::scope(|scope| {
            for _ in 0..THREADS {
                let reg = Arc::clone(&reg);
                let counters = Arc::clone(&counters);
                let tx = tx.clone();
                scope.spawn(move || {
                    for i in 0..PER_THREAD {
                        let guard = reg.track_connection(&counters);
                        if i % 2 == 0 {
                            // Drop on a different thread to exercise cross-thread shard tracking.
                            tx.send(guard).unwrap();
                        }
                    }
                });
            }
        });
        drop(tx);

        let transferred: Vec<ActiveConnGuard> = rx.into_iter().collect();
        let expected_total = (THREADS * PER_THREAD) as u64;
        let expected_active = (THREADS * (PER_THREAD / 2)) as i64;
        assert_eq!(transferred.len() as i64, expected_active);
        assert_eq!(counters.total(), expected_total);
        assert_eq!(counters.active(), expected_active);
        assert_eq!(reg.total_active_connections(), expected_active);

        let rendered = reg.render();
        assert!(rendered.contains(&format!(
            "xrust_active_connections{{inbound=\"vless-in\",transport=\"reality\"}} {expected_active}\n"
        )));
        assert!(rendered.contains(&format!(
            "xrust_connections_total{{inbound=\"vless-in\",transport=\"reality\"}} {expected_total}\n"
        )));

        drop(transferred);
        assert_eq!(counters.active(), 0);
        assert_eq!(counters.total(), expected_total);
        assert_eq!(reg.total_active_connections(), 0);
    }
}
