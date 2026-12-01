//! `limitFallbackUpload` / `limitFallbackDownload`: the throttle REALITY puts on
//! connections it forwards to its target (XTLS/REALITY `RatelimitedConn`).

use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Limit {
    #[serde(default)]
    pub after_bytes: u64,
    #[serde(default)]
    pub bytes_per_sec: u64,
    #[serde(default)]
    pub burst_bytes_per_sec: u64,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Limits {
    pub upload: Limit,
    pub download: Limit,
}

impl Limits {
    pub fn enabled(&self) -> bool {
        self.upload.bytes_per_sec != 0 || self.download.bytes_per_sec != 0
    }
}

/// Copies until EOF, then closes the destination's write side.
pub async fn copy(
    from: &mut (impl AsyncRead + Unpin),
    to: &mut (impl AsyncWrite + Unpin),
    limit: Limit,
) -> std::io::Result<()> {
    let rate = limit.bytes_per_sec as f64;
    let capacity = limit.burst_bytes_per_sec.max(limit.bytes_per_sec) as f64;
    let (mut free, mut tokens, mut filled) = (limit.after_bytes as i64, capacity, Instant::now());
    // io.Copy's buffer size, which is what upstream charges the bucket in.
    let mut buffer = vec![0; 32 * 1024];
    loop {
        let size = from.read(&mut buffer).await?;
        if size == 0 {
            return to.shutdown().await;
        }
        if free > 0 {
            // As upstream, the read that crosses the boundary is free as a whole.
            free -= size as i64;
        } else if rate != 0.0 {
            let now = Instant::now();
            tokens = capacity.min(tokens + (now - filled).as_secs_f64() * rate) - size as f64;
            filled = now;
            if tokens < 0.0 {
                tokio::time::sleep(Duration::from_secs_f64(-tokens / rate)).await;
            }
        }
        to.write_all(&buffer[..size]).await?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn seconds(bytes: usize, limit: Limit) -> f64 {
        let input = vec![5; bytes];
        let mut output = Vec::new();
        let start = Instant::now();
        copy(&mut input.as_slice(), &mut output, limit)
            .await
            .unwrap();
        assert_eq!(output, input);
        start.elapsed().as_secs_f64()
    }

    #[tokio::test(start_paused = true)]
    async fn throttles_past_the_free_bytes_and_the_burst() {
        let limit = Limit {
            after_bytes: 65_536,
            bytes_per_sec: 32_768,
            burst_bytes_per_sec: 65_536,
        };
        // 64 KiB free, 64 KiB from the full bucket, 128 KiB at 32 KiB/s.
        let took = seconds(262_144, limit).await;
        assert!((3.9..4.1).contains(&took), "{took}");
    }

    #[tokio::test(start_paused = true)]
    async fn burst_is_never_below_the_rate_and_zero_rate_is_unlimited() {
        let limit = Limit {
            bytes_per_sec: 32_768,
            ..Limit::default()
        };
        let took = seconds(98_304, limit).await;
        assert!((1.9..2.1).contains(&took), "{took}");
        assert_eq!(seconds(1 << 20, Limit::default()).await, 0.0);
    }
}
