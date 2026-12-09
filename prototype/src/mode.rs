use std::fmt;
use std::str::FromStr;
use std::sync::atomic::{AtomicU8, Ordering};

use anyhow::{Result, bail};
use serde::{Deserialize, Deserializer};

/// Operating performance/resource profile for the xrust core.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum CoreMode {
    /// Hardware efficiency priority for weak VPS (minimal RAM/CPU, conservative buffers/pools/pipes).
    Efficient = 0,
    /// Default balanced profile: matches/beats Go Xray throughput with much lower resource usage.
    #[default]
    Balanced = 1,
    /// Dedicated powerful proxy servers: larger buffers, HTTP/2 windows, batching, pools, and pipes.
    Performance = 2,
}

impl CoreMode {
    pub const VALID_NAMES: &'static [&'static str] = &["efficient", "balanced", "performance"];

    pub fn parse(value: &str) -> Result<Self> {
        match value.trim() {
            "efficient" => Ok(Self::Efficient),
            "balanced" => Ok(Self::Balanced),
            "performance" => Ok(Self::Performance),
            other => bail!(
                "invalid mode {other:?}: expected one of \"efficient\", \"balanced\", \"performance\""
            ),
        }
    }

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Efficient => "efficient",
            Self::Balanced => "balanced",
            Self::Performance => "performance",
        }
    }

    #[inline]
    pub const fn profile(self) -> &'static ModeProfile {
        match self {
            Self::Efficient => &EFFICIENT_PROFILE,
            Self::Balanced => &BALANCED_PROFILE,
            Self::Performance => &PERFORMANCE_PROFILE,
        }
    }

    #[inline]
    const fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::Efficient,
            2 => Self::Performance,
            _ => Self::Balanced,
        }
    }
}

impl fmt::Display for CoreMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CoreMode {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl<'de> Deserialize<'de> for CoreMode {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Concrete hot-path and runtime tuning parameters for a [`CoreMode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModeProfile {
    // half_close.rs
    pub copy_buffer: usize,
    pub copy_pool_limit: usize,
    pub large_copy_max: usize,
    pub large_copy_pool_limit: usize,

    // tls_stream.rs
    pub tls_max_read: usize,
    pub tls_max_write_batch: usize,
    pub tls_buf_pool_limit: usize,
    pub tls_buf_max_cap: usize,

    // splice.rs
    pub big_pipes: usize,

    // grpc.rs
    pub grpc_initial_window: u32,
    pub grpc_initial_conn_window: u32,
    pub grpc_max_send_buffer: usize,

    // xhttp.rs
    pub xhttp_initial_window: u32,
    pub xhttp_initial_conn_window: u32,
    pub xhttp_max_send_buffer: usize,

    // ws.rs
    pub ws_max_frame_batch: usize,

    // shadowsocks.rs
    pub ss_batch_chunks: usize,
    pub ss_wire_pool_limit: usize,

    // main.rs / Tokio runtime
    pub global_queue_interval: u32,
}

pub const EFFICIENT_PROFILE: ModeProfile = ModeProfile {
    copy_buffer: 16 * 1024,
    copy_pool_limit: 4,
    large_copy_max: 32 * 1024,
    large_copy_pool_limit: 2,

    tls_max_read: 32 * 1024,
    tls_max_write_batch: 2 * 16 * 1024,
    tls_buf_pool_limit: 4,
    tls_buf_max_cap: 48 * 1024,

    big_pipes: 16,

    grpc_initial_window: 512 * 1024,
    grpc_initial_conn_window: 2 << 20,
    grpc_max_send_buffer: 16 * 1024,

    xhttp_initial_window: 1 << 20,
    xhttp_initial_conn_window: 1 << 20,
    xhttp_max_send_buffer: 32 * 1024,

    ws_max_frame_batch: 32 * 1024,

    ss_batch_chunks: 2,
    ss_wire_pool_limit: 2,

    global_queue_interval: 31,
};

pub const BALANCED_PROFILE: ModeProfile = ModeProfile {
    copy_buffer: 32 * 1024,
    copy_pool_limit: 8,
    large_copy_max: 64 * 1024,
    large_copy_pool_limit: 4,

    tls_max_read: 64 * 1024,
    tls_max_write_batch: 4 * 16 * 1024,
    tls_buf_pool_limit: 8,
    tls_buf_max_cap: 96 * 1024,

    big_pipes: 32,

    grpc_initial_window: 1 << 20,
    grpc_initial_conn_window: 4 << 20,
    grpc_max_send_buffer: 32 * 1024,

    xhttp_initial_window: 2 << 20,
    xhttp_initial_conn_window: 2 << 20,
    xhttp_max_send_buffer: 64 * 1024,

    ws_max_frame_batch: 64 * 1024,

    ss_batch_chunks: 4,
    ss_wire_pool_limit: 4,

    global_queue_interval: 61,
};

pub const PERFORMANCE_PROFILE: ModeProfile = ModeProfile {
    copy_buffer: 64 * 1024,
    copy_pool_limit: 16,
    large_copy_max: 128 * 1024,
    large_copy_pool_limit: 8,

    tls_max_read: 128 * 1024,
    tls_max_write_batch: 8 * 16 * 1024,
    tls_buf_pool_limit: 16,
    tls_buf_max_cap: 192 * 1024,

    big_pipes: 64,

    grpc_initial_window: 2 << 20,
    grpc_initial_conn_window: 8 << 20,
    grpc_max_send_buffer: 64 * 1024,

    xhttp_initial_window: 4 << 20,
    xhttp_initial_conn_window: 4 << 20,
    xhttp_max_send_buffer: 128 * 1024,

    ws_max_frame_batch: 128 * 1024,

    ss_batch_chunks: 8,
    ss_wire_pool_limit: 8,

    global_queue_interval: 61,
};

static ACTIVE_MODE: AtomicU8 = AtomicU8::new(CoreMode::Balanced as u8);

/// Sets the process-wide active [`CoreMode`].
#[inline]
pub fn set_mode(mode: CoreMode) {
    ACTIVE_MODE.store(mode as u8, Ordering::Relaxed);
}

/// Returns the currently active [`CoreMode`].
#[inline]
pub fn current_mode() -> CoreMode {
    CoreMode::from_u8(ACTIVE_MODE.load(Ordering::Relaxed))
}

/// Zero-overhead hot-path getter returning a `&'static ModeProfile` via a single
/// relaxed atomic load.
#[inline]
pub fn current_profile() -> &'static ModeProfile {
    current_mode().profile()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static MODE_TEST_LOCK: Mutex<()> = Mutex::new(());

    struct ModeGuard(CoreMode);

    impl ModeGuard {
        fn enter(mode: CoreMode) -> Self {
            let prev = current_mode();
            set_mode(mode);
            Self(prev)
        }
    }

    impl Drop for ModeGuard {
        fn drop(&mut self) {
            set_mode(self.0);
        }
    }

    #[test]
    fn parses_all_valid_modes_and_rejects_invalid() {
        assert_eq!(CoreMode::parse("efficient").unwrap(), CoreMode::Efficient);
        assert_eq!(CoreMode::parse("balanced").unwrap(), CoreMode::Balanced);
        assert_eq!(
            CoreMode::parse("performance").unwrap(),
            CoreMode::Performance
        );
        assert_eq!(CoreMode::default(), CoreMode::Balanced);

        for invalid in ["", "turbo", "low", "BALANCED", "fast", "auto"] {
            let err = CoreMode::parse(invalid).unwrap_err().to_string();
            assert!(
                err.contains("efficient")
                    && err.contains("balanced")
                    && err.contains("performance"),
                "error for {invalid:?} should list valid modes: {err}"
            );
        }
    }

    #[test]
    fn serde_deserializes_valid_and_rejects_invalid() {
        #[derive(Deserialize)]
        struct Wrapper {
            #[serde(default)]
            mode: CoreMode,
        }

        let omitted: Wrapper = serde_json::from_str("{}").unwrap();
        assert_eq!(omitted.mode, CoreMode::Balanced);

        let eff: Wrapper = serde_json::from_str(r#"{"mode":"efficient"}"#).unwrap();
        assert_eq!(eff.mode, CoreMode::Efficient);

        let bal: Wrapper = serde_json::from_str(r#"{"mode":"balanced"}"#).unwrap();
        assert_eq!(bal.mode, CoreMode::Balanced);

        let perf: Wrapper = serde_json::from_str(r#"{"mode":"performance"}"#).unwrap();
        assert_eq!(perf.mode, CoreMode::Performance);

        let err = serde_json::from_str::<Wrapper>(r#"{"mode":"ultra"}"#)
            .err()
            .expect("invalid mode must fail")
            .to_string();
        assert!(err.contains("efficient") && err.contains("balanced") && err.contains("performance"));
    }

    #[test]
    fn profiles_are_monotonic_across_modes() {
        let e = CoreMode::Efficient.profile();
        let b = CoreMode::Balanced.profile();
        let p = CoreMode::Performance.profile();

        assert!(e.copy_buffer <= b.copy_buffer && b.copy_buffer <= p.copy_buffer);
        assert!(e.copy_pool_limit <= b.copy_pool_limit && b.copy_pool_limit <= p.copy_pool_limit);
        assert!(e.large_copy_max <= b.large_copy_max && b.large_copy_max <= p.large_copy_max);
        assert!(
            e.large_copy_pool_limit <= b.large_copy_pool_limit
                && b.large_copy_pool_limit <= p.large_copy_pool_limit
        );

        assert!(e.tls_max_read <= b.tls_max_read && b.tls_max_read <= p.tls_max_read);
        assert!(
            e.tls_max_write_batch <= b.tls_max_write_batch
                && b.tls_max_write_batch <= p.tls_max_write_batch
        );
        assert!(
            e.tls_buf_pool_limit <= b.tls_buf_pool_limit
                && b.tls_buf_pool_limit <= p.tls_buf_pool_limit
        );
        assert!(e.tls_buf_max_cap <= b.tls_buf_max_cap && b.tls_buf_max_cap <= p.tls_buf_max_cap);

        assert!(e.big_pipes <= b.big_pipes && b.big_pipes <= p.big_pipes);

        assert!(
            e.grpc_initial_window <= b.grpc_initial_window
                && b.grpc_initial_window <= p.grpc_initial_window
        );
        assert!(
            e.grpc_initial_conn_window <= b.grpc_initial_conn_window
                && b.grpc_initial_conn_window <= p.grpc_initial_conn_window
        );
        assert!(
            e.grpc_max_send_buffer <= b.grpc_max_send_buffer
                && b.grpc_max_send_buffer <= p.grpc_max_send_buffer
        );

        assert!(
            e.xhttp_initial_window <= b.xhttp_initial_window
                && b.xhttp_initial_window <= p.xhttp_initial_window
        );
        assert!(
            e.xhttp_initial_conn_window <= b.xhttp_initial_conn_window
                && b.xhttp_initial_conn_window <= p.xhttp_initial_conn_window
        );
        assert!(
            e.xhttp_max_send_buffer <= b.xhttp_max_send_buffer
                && b.xhttp_max_send_buffer <= p.xhttp_max_send_buffer
        );

        assert!(
            e.ws_max_frame_batch <= b.ws_max_frame_batch
                && b.ws_max_frame_batch <= p.ws_max_frame_batch
        );

        assert!(e.ss_batch_chunks <= b.ss_batch_chunks && b.ss_batch_chunks <= p.ss_batch_chunks);
        assert!(
            e.ss_wire_pool_limit <= b.ss_wire_pool_limit
                && b.ss_wire_pool_limit <= p.ss_wire_pool_limit
        );

        assert!(
            e.global_queue_interval <= b.global_queue_interval
                && b.global_queue_interval <= p.global_queue_interval
        );
    }

    #[test]
    fn switching_modes_updates_active_profile_and_subsystems() {
        let _lock = MODE_TEST_LOCK.lock().unwrap();

        {
            let _guard = ModeGuard::enter(CoreMode::Efficient);
            assert_eq!(current_mode(), CoreMode::Efficient);
            assert_eq!(current_profile(), &EFFICIENT_PROFILE);
            assert_eq!(crate::half_close::copy_buffer_size(), 16 * 1024);
            assert_eq!(crate::shadowsocks::batch_bytes(), 2 * 0x3fff);
        }
        assert_eq!(current_mode(), CoreMode::Balanced);

        {
            let _guard = ModeGuard::enter(CoreMode::Performance);
            assert_eq!(current_mode(), CoreMode::Performance);
            assert_eq!(current_profile(), &PERFORMANCE_PROFILE);
            assert_eq!(crate::half_close::copy_buffer_size(), 64 * 1024);
            assert_eq!(crate::shadowsocks::batch_bytes(), 8 * 0x3fff);
        }
        assert_eq!(current_mode(), CoreMode::Balanced);
    }
}
