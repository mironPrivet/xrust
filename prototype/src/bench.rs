//! Self-contained loopback benchmark suite (`xrust bench`).
//!
//! Measures raw TCP, VLESS TCP, and Shadowsocks 2022 (AEAD + TCP) loopback
//! throughput (MiB/s & Gbps), p50/p99 chunk RTT latency (ms), and current
//! process RSS (MiB) without requiring any external network access.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result, bail, ensure};
use aws_lc_rs::aead::{self, Aad, Nonce};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

use crate::ss2022::Method as Ss2022Method;

const CHUNK_SIZE: usize = 16 * 1024; // 16 KiB (also fits SS2022 0x3fff max payload cleanly)
const SS2022_CHUNK_SIZE: usize = 16 * 1024 - 1; // 16383 bytes (0x3fff, SS2022 max AEAD chunk)
const DEFAULT_BYTES_MIB: u64 = 16;
const DEFAULT_CONCURRENCY: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BenchSuite {
    All,
    Tcp,
    Vless,
    Ss2022,
}

impl BenchSuite {
    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "all" => Ok(Self::All),
            "tcp" => Ok(Self::Tcp),
            "vless" => Ok(Self::Vless),
            "ss2022" | "ss" | "shadowsocks" => Ok(Self::Ss2022),
            other => bail!("unsupported bench suite '{other}' (expected all|tcp|vless|ss2022)"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct BenchOptions {
    pub suite: BenchSuite,
    pub total_bytes: usize,
    pub concurrency: usize,
    pub json: bool,
}

impl Default for BenchOptions {
    fn default() -> Self {
        Self {
            suite: BenchSuite::All,
            total_bytes: (DEFAULT_BYTES_MIB as usize) * 1024 * 1024,
            concurrency: DEFAULT_CONCURRENCY,
            json: false,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct BenchCaseResult {
    pub name: String,
    pub bytes_transferred: usize,
    pub concurrency: usize,
    pub elapsed_ms: f64,
    pub throughput_mib_s: f64,
    pub throughput_gbps: f64,
    pub p50_ms: f64,
    pub p99_ms: f64,
    pub rss_mib: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BenchReport {
    pub results: Vec<BenchCaseResult>,
    pub rss_mib: f64,
}

impl BenchReport {
    pub fn format_table(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            &mut out,
            "{:<14} {:>10} {:>9} {:>9} {:>9} {:>9}",
            "Suite", "MiB/s", "Gbps", "p50 (ms)", "p99 (ms)", "RSS (MiB)"
        );
        let _ = writeln!(&mut out, "{}", "-".repeat(66));
        for r in &self.results {
            let _ = writeln!(
                &mut out,
                "{:<14} {:>10.1} {:>9.2} {:>9.3} {:>9.3} {:>9.1}",
                r.name, r.throughput_mib_s, r.throughput_gbps, r.p50_ms, r.p99_ms, r.rss_mib
            );
        }
        out
    }

    pub fn format_json(&self) -> Result<String> {
        serde_json::to_string_pretty(self).context("failed to serialize bench report")
    }
}

pub fn bench_help() -> &'static str {
    "usage: xrust bench [--suite all|tcp|vless|ss2022] [--bytes <MiB>] [--concurrency <N>] [--json]\n\n\
     Run self-contained loopback throughput, latency (p50/p99), and RSS benchmarks."
}

pub fn parse_bench_args(args: &[String]) -> Result<BenchOptions> {
    let mut opts = BenchOptions::default();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-h" | "--help" | "help" => {
                println!("{}", bench_help());
                std::process::exit(0);
            }
            "--suite" | "-suite" => {
                i += 1;
                let val = args.get(i).context("missing value for --suite")?;
                opts.suite = BenchSuite::parse(val)?;
            }
            "--bytes" | "-bytes" => {
                i += 1;
                let val = args.get(i).context("missing value for --bytes")?;
                let mib: u64 = val.parse().context("invalid --bytes value (MiB)")?;
                ensure!(mib > 0, "--bytes must be > 0");
                opts.total_bytes = (mib as usize)
                    .checked_mul(1024 * 1024)
                    .context("--bytes overflow")?;
            }
            "--concurrency" | "-concurrency" | "-c" => {
                i += 1;
                let val = args.get(i).context("missing value for --concurrency")?;
                let n: usize = val.parse().context("invalid --concurrency value")?;
                ensure!(n > 0, "--concurrency must be > 0");
                opts.concurrency = n;
            }
            "--json" | "-json" => opts.json = true,
            _ => {
                if let Some(val) = arg
                    .strip_prefix("--suite=")
                    .or_else(|| arg.strip_prefix("-suite="))
                {
                    opts.suite = BenchSuite::parse(val)?;
                } else if let Some(val) = arg
                    .strip_prefix("--bytes=")
                    .or_else(|| arg.strip_prefix("-bytes="))
                {
                    let mib: u64 = val.parse().context("invalid --bytes value (MiB)")?;
                    ensure!(mib > 0, "--bytes must be > 0");
                    opts.total_bytes = (mib as usize)
                        .checked_mul(1024 * 1024)
                        .context("--bytes overflow")?;
                } else if let Some(val) = arg
                    .strip_prefix("--concurrency=")
                    .or_else(|| arg.strip_prefix("-concurrency="))
                {
                    let n: usize = val.parse().context("invalid --concurrency value")?;
                    ensure!(n > 0, "--concurrency must be > 0");
                    opts.concurrency = n;
                } else {
                    bail!("unsupported bench argument: {arg}");
                }
            }
        }
        i += 1;
    }
    Ok(opts)
}

pub async fn run_bench(args: &[String]) -> Result<()> {
    let opts = parse_bench_args(args)?;
    let report = execute_bench(&opts).await?;
    if opts.json {
        println!("{}", report.format_json()?);
    } else {
        print!("{}", report.format_table());
    }
    Ok(())
}

pub async fn execute_bench(opts: &BenchOptions) -> Result<BenchReport> {
    let mut results = Vec::new();
    let run_tcp = matches!(opts.suite, BenchSuite::All | BenchSuite::Tcp);
    let run_vless = matches!(opts.suite, BenchSuite::All | BenchSuite::Vless);
    let run_ss2022 = matches!(opts.suite, BenchSuite::All | BenchSuite::Ss2022);

    if run_tcp {
        results.push(bench_tcp_loopback(opts.total_bytes, opts.concurrency).await?);
    }
    if run_vless {
        results.push(bench_vless_loopback(opts.total_bytes, opts.concurrency).await?);
    }
    if run_ss2022 {
        results.push(bench_ss2022_loopback(opts.total_bytes, opts.concurrency).await?);
    }

    Ok(BenchReport {
        results,
        rss_mib: current_rss_mib(),
    })
}

/// Returns current process resident set size in MiB.
pub fn current_rss_mib() -> f64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
            if let Some(rss_pages) = statm
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u64>().ok())
            {
                let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u64;
                return (rss_pages * page_size) as f64 / (1024.0 * 1024.0);
            }
        }
    }
    #[cfg(unix)]
    {
        let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
        if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) } == 0 {
            let maxrss = usage.ru_maxrss as f64;
            #[cfg(target_os = "macos")]
            {
                return maxrss / (1024.0 * 1024.0);
            }
            #[cfg(not(target_os = "macos"))]
            {
                return maxrss / 1024.0;
            }
        }
    }
    0.0
}

fn percentile_ms(samples_us: &mut [u64], pct: f64) -> f64 {
    if samples_us.is_empty() {
        return 0.0;
    }
    samples_us.sort_unstable();
    let idx = (((samples_us.len() - 1) as f64) * pct).round() as usize;
    samples_us[idx.min(samples_us.len() - 1)] as f64 / 1000.0
}

fn build_result(
    name: &str,
    bytes_transferred: usize,
    concurrency: usize,
    elapsed_secs: f64,
    mut latencies_us: Vec<u64>,
) -> BenchCaseResult {
    let secs = elapsed_secs.max(1e-9);
    let mib = bytes_transferred as f64 / (1024.0 * 1024.0);
    let throughput_mib_s = mib / secs;
    let throughput_gbps = (bytes_transferred as f64 * 8.0) / (secs * 1e9);
    let p50_ms = percentile_ms(&mut latencies_us, 0.50);
    let p99_ms = percentile_ms(&mut latencies_us, 0.99);
    BenchCaseResult {
        name: name.to_owned(),
        bytes_transferred,
        concurrency,
        elapsed_ms: secs * 1000.0,
        throughput_mib_s,
        throughput_gbps,
        p50_ms,
        p99_ms,
        rss_mib: current_rss_mib(),
    }
}

// ---------------------------------------------------------------------------
// 1. Raw TCP loopback baseline
// ---------------------------------------------------------------------------

async fn bench_tcp_loopback(total_bytes: usize, concurrency: usize) -> Result<BenchCaseResult> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr: SocketAddr = listener.local_addr()?;

    let server = tokio::spawn(async move {
        for _ in 0..concurrency {
            if let Ok((mut sock, _)) = listener.accept().await {
                let _ = sock.set_nodelay(true);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; CHUNK_SIZE];
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        }
    });

    let per_worker = (total_bytes / concurrency).max(CHUNK_SIZE);
    let payload = Arc::new(vec![0x5Au8; CHUNK_SIZE]);
    let t0 = Instant::now();

    let mut handles = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        let payload = Arc::clone(&payload);
        handles.push(tokio::spawn(async move {
            let mut stream = TcpStream::connect(addr).await?;
            let _ = stream.set_nodelay(true);
            let mut recv = vec![0u8; CHUNK_SIZE];
            let mut latencies_us = Vec::new();
            let mut transferred = 0usize;

            while transferred < per_worker {
                let len = (per_worker - transferred).min(CHUNK_SIZE);
                let c0 = Instant::now();
                stream.write_all(&payload[..len]).await?;
                stream.read_exact(&mut recv[..len]).await?;
                latencies_us.push(c0.elapsed().as_micros() as u64);
                transferred += len;
            }
            let _ = stream.shutdown().await;
            Ok::<(usize, Vec<u64>), anyhow::Error>((transferred, latencies_us))
        }));
    }

    let mut total_transferred = 0usize;
    let mut all_latencies = Vec::new();
    for h in handles {
        let (n, lats) = h.await??;
        total_transferred += n;
        all_latencies.extend(lats);
    }
    let elapsed = t0.elapsed().as_secs_f64();
    let _ = server.await;

    Ok(build_result(
        "tcp",
        total_transferred,
        concurrency,
        elapsed,
        all_latencies,
    ))
}

// ---------------------------------------------------------------------------
// 2. VLESS TCP loopback (client -> VLESS server -> echo)
// ---------------------------------------------------------------------------

async fn bench_vless_loopback(total_bytes: usize, concurrency: usize) -> Result<BenchCaseResult> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr: SocketAddr = listener.local_addr()?;
    let uuid = Uuid::new_v4();
    let uuid_bytes = *uuid.as_bytes();

    let server = tokio::spawn(async move {
        for _ in 0..concurrency {
            if let Ok((mut sock, _)) = listener.accept().await {
                let _ = sock.set_nodelay(true);
                tokio::spawn(async move {
                    // Read VLESS v0 request header:
                    // version(1) + uuid(16) + addons_len(1) + cmd(1) + port(2) + atyp(1) + ipv4(4) = 26 bytes
                    let mut hdr = [0u8; 26];
                    if sock.read_exact(&mut hdr).await.is_err() {
                        return;
                    }
                    if hdr[0] != 0 || hdr[1..17] != uuid_bytes || hdr[17] != 0 || hdr[18] != 1 {
                        return;
                    }
                    // Send VLESS v0 response header: version(0), addons_len(0)
                    if sock.write_all(&[0u8, 0u8]).await.is_err() {
                        return;
                    }
                    let mut buf = vec![0u8; CHUNK_SIZE];
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        }
    });

    let per_worker = (total_bytes / concurrency).max(CHUNK_SIZE);
    let payload = Arc::new(vec![0xA5u8; CHUNK_SIZE]);
    let t0 = Instant::now();

    let mut handles = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        let payload = Arc::clone(&payload);
        handles.push(tokio::spawn(async move {
            let mut stream = TcpStream::connect(addr).await?;
            let _ = stream.set_nodelay(true);

            // VLESS v0 header
            let mut hdr = [0u8; 26];
            hdr[0] = 0; // version
            hdr[1..17].copy_from_slice(&uuid_bytes);
            hdr[17] = 0; // addons len
            hdr[18] = 1; // TCP command
            hdr[19..21].copy_from_slice(&80u16.to_be_bytes());
            hdr[21] = 1; // IPv4
            hdr[22..26].copy_from_slice(&[127, 0, 0, 1]);
            stream.write_all(&hdr).await?;

            let mut resp = [0u8; 2];
            stream.read_exact(&mut resp).await?;
            ensure!(resp == [0, 0], "invalid VLESS response header");

            let mut recv = vec![0u8; CHUNK_SIZE];
            let mut latencies_us = Vec::new();
            let mut transferred = 0usize;

            while transferred < per_worker {
                let len = (per_worker - transferred).min(CHUNK_SIZE);
                let c0 = Instant::now();
                stream.write_all(&payload[..len]).await?;
                stream.read_exact(&mut recv[..len]).await?;
                latencies_us.push(c0.elapsed().as_micros() as u64);
                transferred += len;
            }
            let _ = stream.shutdown().await;
            Ok::<(usize, Vec<u64>), anyhow::Error>((transferred, latencies_us))
        }));
    }

    let mut total_transferred = 0usize;
    let mut all_latencies = Vec::new();
    for h in handles {
        let (n, lats) = h.await??;
        total_transferred += n;
        all_latencies.extend(lats);
    }
    let elapsed = t0.elapsed().as_secs_f64();
    let _ = server.await;

    Ok(build_result(
        "vless",
        total_transferred,
        concurrency,
        elapsed,
        all_latencies,
    ))
}

// ---------------------------------------------------------------------------
// 3. Shadowsocks 2022 loopback (AEAD encrypt/decrypt + TCP loopback)
// ---------------------------------------------------------------------------

fn make_nonce(counter: u64) -> Nonce {
    let mut bytes = [0u8; 12];
    bytes[..8].copy_from_slice(&counter.to_le_bytes());
    Nonce::assume_unique_for_key(bytes)
}

async fn write_ss2022_chunk(
    stream: &mut TcpStream,
    key: &aead::LessSafeKey,
    nonce_counter: &mut u64,
    plaintext: &[u8],
    scratch: &mut Vec<u8>,
) -> Result<()> {
    // 2-byte big-endian length + 16-byte tag
    let mut len_buf = (plaintext.len() as u16).to_be_bytes().to_vec();
    key.seal_in_place_append_tag(make_nonce(*nonce_counter), Aad::empty(), &mut len_buf)
        .map_err(|_| anyhow::anyhow!("ss2022 length seal failed"))?;
    *nonce_counter += 1;

    scratch.clear();
    scratch.extend_from_slice(&len_buf);
    let payload_start = scratch.len();
    scratch.extend_from_slice(plaintext);
    let tag = key
        .seal_in_place_separate_tag(
            make_nonce(*nonce_counter),
            Aad::empty(),
            &mut scratch[payload_start..],
        )
        .map_err(|_| anyhow::anyhow!("ss2022 payload seal failed"))?;
    *nonce_counter += 1;
    scratch.extend_from_slice(tag.as_ref());

    stream.write_all(scratch).await?;
    Ok(())
}

async fn read_ss2022_chunk(
    stream: &mut TcpStream,
    key: &aead::LessSafeKey,
    nonce_counter: &mut u64,
    out: &mut Vec<u8>,
) -> Result<usize> {
    let mut len_ct = [0u8; 2 + 16];
    if let Err(e) = stream.read_exact(&mut len_ct).await {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            return Ok(0);
        }
        return Err(e.into());
    }
    let len_pt = key
        .open_in_place(make_nonce(*nonce_counter), Aad::empty(), &mut len_ct)
        .map_err(|_| anyhow::anyhow!("ss2022 length open failed"))?;
    *nonce_counter += 1;
    let payload_len = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;

    out.resize(payload_len + 16, 0);
    stream.read_exact(out).await?;
    key.open_in_place(make_nonce(*nonce_counter), Aad::empty(), out)
        .map_err(|_| anyhow::anyhow!("ss2022 payload open failed"))?;
    *nonce_counter += 1;
    out.truncate(payload_len);
    Ok(payload_len)
}

async fn bench_ss2022_loopback(total_bytes: usize, concurrency: usize) -> Result<BenchCaseResult> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr: SocketAddr = listener.local_addr()?;
    let psk = [0x42u8; 16];
    let salt = [0x24u8; 16];

    let server = tokio::spawn(async move {
        for _ in 0..concurrency {
            if let Ok((mut sock, _)) = listener.accept().await {
                let _ = sock.set_nodelay(true);
                tokio::spawn(async move {
                    let dec_key = Ss2022Method::Aes128.session(&psk, &salt);
                    let enc_key = Ss2022Method::Aes128.session(&psk, &salt);
                    let mut dec_nonce = 0u64;
                    let mut enc_nonce = 0u64;
                    let mut plain = Vec::with_capacity(SS2022_CHUNK_SIZE + 16);
                    let mut scratch = Vec::with_capacity(SS2022_CHUNK_SIZE + 64);

                    while let Ok(n) =
                        read_ss2022_chunk(&mut sock, &dec_key, &mut dec_nonce, &mut plain).await
                    {
                        if n == 0 {
                            break;
                        }
                        if write_ss2022_chunk(
                            &mut sock,
                            &enc_key,
                            &mut enc_nonce,
                            &plain[..n],
                            &mut scratch,
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                    }
                });
            }
        }
    });

    let per_worker = (total_bytes / concurrency).max(SS2022_CHUNK_SIZE);
    let payload = Arc::new(vec![0x3Cu8; SS2022_CHUNK_SIZE]);
    let t0 = Instant::now();

    let mut handles = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        let payload = Arc::clone(&payload);
        handles.push(tokio::spawn(async move {
            let mut stream = TcpStream::connect(addr).await?;
            let _ = stream.set_nodelay(true);
            let enc_key = Ss2022Method::Aes128.session(&psk, &salt);
            let dec_key = Ss2022Method::Aes128.session(&psk, &salt);
            let mut enc_nonce = 0u64;
            let mut dec_nonce = 0u64;
            let mut scratch = Vec::with_capacity(SS2022_CHUNK_SIZE + 64);
            let mut recv = Vec::with_capacity(SS2022_CHUNK_SIZE + 16);
            let mut latencies_us = Vec::new();
            let mut transferred = 0usize;

            while transferred < per_worker {
                let len = (per_worker - transferred).min(SS2022_CHUNK_SIZE);
                let c0 = Instant::now();
                write_ss2022_chunk(
                    &mut stream,
                    &enc_key,
                    &mut enc_nonce,
                    &payload[..len],
                    &mut scratch,
                )
                .await?;
                let got =
                    read_ss2022_chunk(&mut stream, &dec_key, &mut dec_nonce, &mut recv).await?;
                ensure!(got == len, "ss2022 echo length mismatch: {got} != {len}");
                latencies_us.push(c0.elapsed().as_micros() as u64);
                transferred += len;
            }
            let _ = stream.shutdown().await;
            Ok::<(usize, Vec<u64>), anyhow::Error>((transferred, latencies_us))
        }));
    }

    let mut total_transferred = 0usize;
    let mut all_latencies = Vec::new();
    for h in handles {
        let (n, lats) = h.await??;
        total_transferred += n;
        all_latencies.extend(lats);
    }
    let elapsed = t0.elapsed().as_secs_f64();
    let _ = server.await;

    Ok(build_result(
        "ss2022",
        total_transferred,
        concurrency,
        elapsed,
        all_latencies,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bench_args_works() {
        let args: Vec<String> = vec![
            "--suite".into(),
            "vless".into(),
            "--bytes".into(),
            "4".into(),
            "--concurrency".into(),
            "2".into(),
            "--json".into(),
        ];
        let opts = parse_bench_args(&args).unwrap();
        assert_eq!(opts.suite, BenchSuite::Vless);
        assert_eq!(opts.total_bytes, 4 * 1024 * 1024);
        assert_eq!(opts.concurrency, 2);
        assert!(opts.json);
    }

    #[tokio::test]
    async fn bench_small_loopback_all_suites_and_json() {
        let opts = BenchOptions {
            suite: BenchSuite::All,
            total_bytes: 128 * 1024, // 128 KiB fast test
            concurrency: 2,
            json: true,
        };
        let report = execute_bench(&opts).await.unwrap();
        assert_eq!(report.results.len(), 3);
        assert_eq!(report.results[0].name, "tcp");
        assert_eq!(report.results[1].name, "vless");
        assert_eq!(report.results[2].name, "ss2022");

        for r in &report.results {
            assert!(r.bytes_transferred >= 32 * 1024 - 2);
            assert!(r.throughput_mib_s > 0.0);
            assert!(r.throughput_gbps > 0.0);
            assert!(r.p99_ms >= r.p50_ms);
        }

        let table = report.format_table();
        assert!(table.contains("Suite"));
        assert!(table.contains("tcp"));
        assert!(table.contains("vless"));
        assert!(table.contains("ss2022"));

        let json_str = report.format_json().unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(parsed["results"].as_array().unwrap().len(), 3);
        assert!(parsed["rss_mib"].is_number());
    }
}
