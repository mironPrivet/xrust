use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::Result;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Notify, watch};

/// Per-(inbound, transport) lock-free connection counters.
#[derive(Default)]
pub struct InboundCounters {
    active: AtomicI64,
    total: AtomicU64,
}

impl InboundCounters {
    pub fn active(&self) -> i64 {
        self.active.load(Ordering::Relaxed)
    }

    pub fn total(&self) -> u64 {
        self.total.load(Ordering::Relaxed)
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
        self.inbound.active.fetch_sub(1, Ordering::AcqRel);
        let prev = self.registry.total_active.fetch_sub(1, Ordering::AcqRel);
        if prev <= 1 {
            self.registry.zero_active.notify_waiters();
        }
    }
}

/// Stripes of the byte totals: every session adds to one, picked by its meter,
/// so concurrent connections do not bounce a single cache line.
pub const BYTE_SHARDS: usize = 8;

/// `[uplink, downlink]` on a cache line of its own.
#[repr(align(64))]
#[derive(Default)]
struct ByteShard([AtomicU64; 2]);

/// Lock-free Prometheus metrics registry for `xrust`.
pub struct MetricsRegistry {
    inbounds: RwLock<BTreeMap<(String, &'static str), Arc<InboundCounters>>>,
    total_active: AtomicI64,
    zero_active: Notify,
    bytes: Box<[ByteShard; BYTE_SHARDS]>,
    reality_ok: AtomicU64,
    reality_fallback: AtomicU64,
    reality_error: AtomicU64,
    started: Instant,
}

impl Default for MetricsRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsRegistry {
    pub fn new() -> Self {
        Self {
            inbounds: RwLock::new(BTreeMap::new()),
            total_active: AtomicI64::new(0),
            zero_active: Notify::new(),
            bytes: Box::new(std::array::from_fn(|_| ByteShard::default())),
            reality_ok: AtomicU64::new(0),
            reality_fallback: AtomicU64::new(0),
            reality_error: AtomicU64::new(0),
            started: Instant::now(),
        }
    }

    /// Registers (or fetches) the lock-free counter handle for an `(inbound, transport)` pair.
    /// Call once per listener startup so the accept loop does zero locking.
    pub fn inbound_counters(&self, inbound: &str, transport: &'static str) -> Arc<InboundCounters> {
        let inbound = crate::state::display_tag(inbound);
        let key = (inbound.to_owned(), transport);
        if let Some(existing) = self.inbounds.read().unwrap().get(&key) {
            return existing.clone();
        }
        self.inbounds
            .write()
            .unwrap()
            .entry(key)
            .or_insert_with(|| Arc::new(InboundCounters::default()))
            .clone()
    }

    /// Records a newly accepted connection and returns an RAII guard that decrements
    /// active counts when dropped.
    pub fn track_connection(self: &Arc<Self>, counters: &Arc<InboundCounters>) -> ActiveConnGuard {
        counters.active.fetch_add(1, Ordering::Relaxed);
        counters.total.fetch_add(1, Ordering::Relaxed);
        self.total_active.fetch_add(1, Ordering::AcqRel);
        ActiveConnGuard {
            inbound: counters.clone(),
            registry: self.clone(),
        }
    }

    /// Records transferred bytes on the hot path with a single lock-free atomic add.
    #[cfg(test)]
    pub fn add_bytes(&self, bytes: u64, uplink: bool) {
        self.add_bytes_sharded(0, bytes, uplink);
    }

    /// Like [`Self::add_bytes`], on stripe `shard` (any value; reduced modulo the stripes).
    #[inline]
    pub fn add_bytes_sharded(&self, shard: usize, bytes: u64, uplink: bool) {
        self.bytes[shard % BYTE_SHARDS].0[usize::from(!uplink)].fetch_add(bytes, Ordering::Relaxed);
    }

    fn bytes_in(&self, uplink: bool) -> u64 {
        self.bytes
            .iter()
            .map(|shard| shard.0[usize::from(!uplink)].load(Ordering::Relaxed))
            .fold(0, u64::wrapping_add)
    }

    #[inline]
    pub fn inc_reality_ok(&self) {
        self.reality_ok.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_reality_fallback(&self) {
        self.reality_fallback.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_reality_error(&self) {
        self.reality_error.fetch_add(1, Ordering::Relaxed);
    }

    pub fn total_active_connections(&self) -> i64 {
        self.total_active.load(Ordering::Acquire).max(0)
    }

    /// Total transferred bytes (uplink + downlink) tracked by this registry.
    #[inline]
    pub fn total_bytes(&self) -> u64 {
        self.bytes_in(true).saturating_add(self.bytes_in(false))
    }

    /// Waits up to `timeout` for all active connections to finish during graceful drain.
    /// Returns `true` if all connections drained to 0, `false` if the timeout elapsed.
    pub async fn drain(&self, timeout: Duration) -> bool {
        let wait = async {
            loop {
                let notified = self.zero_active.notified();
                if self.total_active_connections() == 0 {
                    return;
                }
                notified.await;
            }
        };
        tokio::time::timeout(timeout, wait).await.is_ok()
    }

    /// Renders all metrics in Prometheus text exposition format (`text/plain; version=0.0.4`).
    pub fn render(&self) -> String {
        let mut out = String::with_capacity(1024);

        let snapshot: Vec<(String, &'static str, i64, u64)> = {
            let guard = self.inbounds.read().unwrap();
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
            self.reality_ok.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "xrust_reality_handshakes_total{{result=\"fallback\"}} {}",
            self.reality_fallback.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "xrust_reality_handshakes_total{{result=\"error\"}} {}",
            self.reality_error.load(Ordering::Relaxed)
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

/// Reads process RSS in bytes from `/proc/self/statm` on Linux.
pub fn resident_memory_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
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
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if page_size > 0 {
            resident_pages.saturating_mul(page_size as u64)
        } else {
            resident_pages.saturating_mul(4096)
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
}
