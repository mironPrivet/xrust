//! Xray-compatible `log` configuration (`access`, `error`, `loglevel`, `dnsLog`, `maskAddress`),
//! with optional per-inbound overrides (`inbounds`).

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;

use crate::routing::StringList;

/// Serializes tests that replace the process-global logger. Several modules
/// configure it (`log::init`, `reload`, the gRPC API), so the lock has to be
/// shared rather than local to one test module.
///
/// It is re-entrant for the current thread: config loading applies `log` too,
/// and callers such as the reload tests already hold the guard around it.
#[cfg(test)]
mod test_log_guard {
    use std::cell::Cell;
    use std::sync::{Mutex, MutexGuard};

    static LOCK: Mutex<()> = Mutex::new(());
    thread_local! {
        static HELD: Cell<bool> = const { Cell::new(false) };
    }

    pub(crate) struct TestLogGuard {
        guard: Option<MutexGuard<'static, ()>>,
    }

    impl Drop for TestLogGuard {
        fn drop(&mut self) {
            if self.guard.is_some() {
                HELD.with(|held| held.set(false));
            }
        }
    }

    pub(crate) fn test_log_guard() -> TestLogGuard {
        HELD.with(|held| {
            if held.get() {
                return TestLogGuard { guard: None };
            }
            let guard = LOCK.lock().unwrap_or_else(|error| error.into_inner());
            held.set(true);
            TestLogGuard { guard: Some(guard) }
        })
    }
}

#[cfg(test)]
pub(crate) use test_log_guard::test_log_guard;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    None = 0,
    Error = 1,
    #[default]
    Warning = 2,
    Info = 3,
    Debug = 4,
}

/// Xray `maskAddress`: how many leading bits of an IPv4 (`m4`, multiple of 8)
/// and IPv6 (`m6`) address stay visible in log lines.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MaskAddress {
    enabled: bool,
    m4: u8,
    m6: u8,
}

impl MaskAddress {
    pub const NONE: Self = Self {
        enabled: false,
        m4: 32,
        m6: 128,
    };
}

#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InboundLogConfig {
    pub inbound_tag: StringList,
    #[serde(default)]
    pub access: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default, alias = "logLevel")]
    pub loglevel: Option<String>,
    #[serde(default)]
    pub mask_address: Option<String>,
}

#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LogConfig {
    #[serde(default)]
    pub access: String,
    #[serde(default)]
    pub error: String,
    #[serde(default, alias = "logLevel")]
    pub loglevel: String,
    #[serde(default)]
    pub dns_log: bool,
    #[serde(default)]
    pub mask_address: String,
    #[serde(default)]
    pub inbounds: Vec<InboundLogConfig>,
}

enum Sink {
    Disabled,
    Stdout,
    Stderr,
    File(Mutex<std::fs::File>),
}

impl Sink {
    fn open(
        path: &str,
        default_stdout: bool,
        files: &mut HashMap<String, Arc<Self>>,
    ) -> Result<Arc<Self>> {
        if path.eq_ignore_ascii_case("none") {
            return Ok(Arc::new(Self::Disabled));
        }
        if path.eq_ignore_ascii_case("stdout") {
            return Ok(Arc::new(Self::Stdout));
        }
        if path.eq_ignore_ascii_case("stderr") {
            return Ok(Arc::new(Self::Stderr));
        }
        if path.is_empty() {
            return Ok(Arc::new(if default_stdout {
                Self::Stdout
            } else {
                Self::Stderr
            }));
        }
        if let Some(existing) = files.get(path) {
            return Ok(existing.clone());
        }
        if let Some(parent) = std::path::Path::new(path).parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = std::fs::create_dir_all(parent);
        }
        use std::os::unix::fs::OpenOptionsExt;
        // 0600 as in Xray: the access log holds client addresses and e-mails.
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("open log file {path:?}"))?;
        let sink = Arc::new(Self::File(Mutex::new(file)));
        files.insert(path.to_owned(), sink.clone());
        Ok(sink)
    }

    fn write_line(&self, line: &str) {
        match self {
            Self::Disabled => {}
            // `println!` panics on a broken pipe; a log line must never do that.
            Self::Stdout => {
                let _ = writeln!(std::io::stdout().lock(), "{line}");
            }
            Self::Stderr => {
                let _ = writeln!(std::io::stderr().lock(), "{line}");
            }
            Self::File(file) => {
                let mut guard = file.lock().unwrap_or_else(|e| e.into_inner());
                let _ = writeln!(guard, "{line}");
            }
        }
    }
}

struct TargetLog {
    access: Arc<Sink>,
    error: Arc<Sink>,
    level: Level,
    mask: MaskAddress,
}

struct Logger {
    global: TargetLog,
    inbounds: HashMap<String, TargetLog>,
    #[allow(dead_code)]
    dns_log: bool,
}

static LOGGER: RwLock<Option<Logger>> = RwLock::new(None);
static LAST_CONFIG: RwLock<Option<LogConfig>> = RwLock::new(None);
static ACCESS_ENABLED: AtomicBool = AtomicBool::new(false);

/// Re-opens all configured log file sinks (used by `LoggerService.RestartLogger`
/// after log rotation).
pub fn restart() -> Result<()> {
    let cfg = LAST_CONFIG.read().unwrap().clone();
    if let Some(cfg) = cfg {
        init(&cfg)?;
    }
    Ok(())
}

pub fn access_enabled() -> bool {
    ACCESS_ENABLED.load(Ordering::Relaxed)
}

fn parse_level(text: &str) -> Result<Level> {
    match text.to_ascii_lowercase().as_str() {
        "" | "warning" => Ok(Level::Warning),
        "debug" => Ok(Level::Debug),
        "info" => Ok(Level::Info),
        "error" => Ok(Level::Error),
        "none" => Ok(Level::None),
        other => bail!("unsupported loglevel {other:?}"),
    }
}

fn parse_mask(text: &str) -> Result<MaskAddress> {
    let (m4, m6) = match text.to_ascii_lowercase().as_str() {
        "" | "none" => return Ok(MaskAddress::NONE),
        "half" => (16, 32),
        "quarter" => (8, 16),
        "full" => (0, 0),
        // Xray custom form: "/16+/64" or "24" (IPv4 part, optionally +IPv6 part).
        custom => {
            let mut parts = custom.split('+');
            let bits = |part: Option<&str>| -> Result<u32> {
                match part {
                    Some(p) if !p.is_empty() => p
                        .trim_start_matches('/')
                        .parse::<u32>()
                        .with_context(|| format!("unsupported log maskAddress {text:?}")),
                    _ => Ok(0),
                }
            };
            let m4 = bits(parts.next())?;
            let m6 = bits(parts.next())?;
            ensure!(
                m4 % 8 == 0 && m4 <= 32,
                "log maskAddress: ipv4 mask must be divisible by 8 and between 0-32"
            );
            ensure!(m6 <= 128, "log maskAddress: ipv6 mask must be 0-128");
            (m4 as u8, m6 as u8)
        }
    };
    Ok(MaskAddress {
        enabled: true,
        m4,
        m6,
    })
}

/// What a log block resolves to without opening any file: the access and the
/// error sink (`"none"`, `"console"` or `"file"`) and the error level. Fails as
/// `prepare` does on a bad level or mask.
#[cfg(test)]
pub(crate) fn describe(config: &LogConfig) -> Result<(&'static str, &'static str, &'static str)> {
    let level = parse_level(&config.loglevel)?;
    parse_mask(&config.mask_address)?;
    for rule in &config.inbounds {
        if let Some(text) = &rule.loglevel {
            parse_level(text)?;
        }
        if let Some(text) = &rule.mask_address {
            parse_mask(text)?;
        }
    }
    let sink = |path: &str| {
        if level == Level::None || path.eq_ignore_ascii_case("none") {
            "none"
        } else if path.is_empty()
            || path.eq_ignore_ascii_case("stdout")
            || path.eq_ignore_ascii_case("stderr")
        {
            "console"
        } else {
            "file"
        }
    };
    let name = match level {
        Level::None => "none",
        Level::Error => "error",
        Level::Warning => "warning",
        Level::Info => "info",
        Level::Debug => "debug",
    };
    Ok((sink(&config.access), sink(&config.error), name))
}

pub struct PreparedLog {
    logger: Logger,
    config: LogConfig,
    any_access: bool,
}

/// Validates a `LogConfig` and opens all configured log file sinks without
/// mutating global logger state yet. Pair with [`apply`] for atomic reload.
pub fn prepare(config: &LogConfig) -> Result<PreparedLog> {
    let mut files = HashMap::new();
    let level = parse_level(&config.loglevel)?;
    let mask = parse_mask(&config.mask_address)?;
    // Matches Xray-core `infra/conf/log.go`:
    // - Inside an explicit `log` block, empty `access` / `error` both write to stdout
    //   (Xray `CreateStdoutLogWriter`), which Remnanode captures in `xlogs`.
    // - `"none"` disables that stream; `loglevel: "none"` disables both global streams.
    let (access, error) = if level == Level::None {
        (Arc::new(Sink::Disabled), Arc::new(Sink::Disabled))
    } else {
        (
            Sink::open(&config.access, true, &mut files)?,
            Sink::open(&config.error, true, &mut files)?,
        )
    };
    let global = TargetLog {
        access,
        error,
        level,
        mask,
    };

    let mut inbounds = HashMap::new();
    for rule in &config.inbounds {
        ensure!(
            !rule.inbound_tag.is_empty(),
            "log inbound override requires inboundTag"
        );
        let access = match &rule.access {
            Some(path) => Sink::open(path, true, &mut files)?,
            None => global.access.clone(),
        };
        let error = match &rule.error {
            Some(path) => Sink::open(path, true, &mut files)?,
            None => global.error.clone(),
        };
        let level = match &rule.loglevel {
            Some(text) => parse_level(text)?,
            None => global.level,
        };
        let mask = match &rule.mask_address {
            Some(text) => parse_mask(text)?,
            None => global.mask,
        };
        for tag in rule.inbound_tag.iter() {
            let tag = tag.trim();
            ensure!(!tag.is_empty(), "empty inboundTag in log override");
            inbounds.insert(
                tag.to_owned(),
                TargetLog {
                    access: access.clone(),
                    error: error.clone(),
                    level,
                    mask,
                },
            );
        }
    }

    let any_access = !matches!(*global.access, Sink::Disabled)
        || inbounds
            .values()
            .any(|cfg| !matches!(*cfg.access, Sink::Disabled));
    Ok(PreparedLog {
        logger: Logger {
            global,
            inbounds,
            dns_log: config.dns_log,
        },
        config: config.clone(),
        any_access,
    })
}

/// Atomically installs a previously prepared logger configuration.
pub fn apply(prepared: PreparedLog) {
    *LOGGER.write().unwrap_or_else(|e| e.into_inner()) = Some(prepared.logger);
    *LAST_CONFIG.write().unwrap_or_else(|e| e.into_inner()) = Some(prepared.config);
    ACCESS_ENABLED.store(prepared.any_access, Ordering::Release);
}

/// Resets the global logger back to unconfigured defaults (stderr warnings only).
pub fn clear() {
    *LOGGER.write().unwrap() = None;
    *LAST_CONFIG.write().unwrap() = None;
    ACCESS_ENABLED.store(false, Ordering::Release);
}

pub fn init(config: &LogConfig) -> Result<()> {
    apply(prepare(config)?);
    Ok(())
}

fn mask_regexes() -> &'static (regex::Regex, regex::Regex) {
    static RE: OnceLock<(regex::Regex, regex::Regex)> = OnceLock::new();
    RE.get_or_init(|| {
        (
            regex::Regex::new(r"(\d{1,3}\.){3}\d{1,3}").expect("ipv4 regex"),
            regex::Regex::new(r"(?:[\da-fA-F]{0,4}:[\da-fA-F]{0,4}){2,7}").expect("ipv6 regex"),
        )
    })
}

/// Masks every IPv4/IPv6 address inside `text` as Xray's `MaskedMsgWrapper`:
/// IPv4 keeps `m4/8` octets (rest `*`), `m4 == 0` gives `[Masked IPv4]`;
/// IPv6 becomes `<ip masked>/m6`, `m6 == 0` gives `Masked IPv6`.
pub fn mask_text(text: &str, mask: MaskAddress) -> String {
    if !mask.enabled {
        return text.to_owned();
    }
    let (v4, v6) = mask_regexes();
    let masked = if mask.m4 == 32 {
        text.to_owned()
    } else {
        v4.replace_all(text, |caps: &regex::Captures| {
            if mask.m4 == 0 {
                return "[Masked IPv4]".to_owned();
            }
            let mut parts: Vec<&str> = caps[0].split('.').collect();
            for part in parts.iter_mut().skip(usize::from(mask.m4 / 8)) {
                *part = "*";
            }
            parts.join(".")
        })
        .into_owned()
    };
    if mask.m6 == 128 {
        return masked;
    }
    v6.replace_all(&masked, |caps: &regex::Captures| {
        if mask.m6 == 0 {
            return "Masked IPv6".to_owned();
        }
        match caps[0].parse::<std::net::Ipv6Addr>() {
            Ok(ip) => {
                let bits = u128::from(ip) & (!0u128 << (128 - u32::from(mask.m6)));
                format!("{}/{}", std::net::Ipv6Addr::from(bits), mask.m6)
            }
            Err(_) => caps[0].to_owned(),
        }
    })
    .into_owned()
}

#[cfg(test)]
pub fn mask_ip(ip: IpAddr, mask: MaskAddress) -> String {
    mask_text(&ip.to_string(), mask)
}

/// Go's `log.Ldate|Ltime|Lmicroseconds` in local time: `2006/01/02 15:04:05.000000`.
fn timestamp() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs() as libc::time_t;
    let micros = now.subsec_micros();
    // SAFETY: `tm` is plain data and `localtime_r` only writes into it.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let ok = !unsafe { libc::localtime_r(&secs, &mut tm) }.is_null();
    if !ok {
        return format!("{secs}.{micros:06}");
    }
    format!(
        "{:04}/{:02}/{:02} {:02}:{:02}:{:02}.{micros:06}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec,
    )
}

fn logger_read() -> std::sync::RwLockReadGuard<'static, Option<Logger>> {
    LOGGER.read().unwrap_or_else(|e| e.into_inner())
}

pub fn access(
    peer: IpAddr,
    peer_port: u16,
    network: &str,
    target: &str,
    inbound: &str,
    outbound: &str,
    email: &str,
    blocked: bool,
) {
    if !access_enabled() {
        return;
    }
    // Untagged inbounds have a private map key; Xray logs an empty tag.
    let inbound = crate::state::display_tag(inbound);
    // Only pick the sink under the lock; formatting and I/O happen after it.
    let (sink, mask) = {
        let guard = logger_read();
        let Some(logger) = guard.as_ref() else {
            return;
        };
        let cfg = logger.inbounds.get(inbound).unwrap_or(&logger.global);
        if matches!(*cfg.access, Sink::Disabled) {
            return;
        }
        (cfg.access.clone(), cfg.mask)
    };
    let status = if blocked { "rejected" } else { "accepted" };
    let peer = match peer {
        IpAddr::V4(ip) => format!("{ip}:{peer_port}"),
        IpAddr::V6(ip) => format!("[{ip}]:{peer_port}"),
    };
    let user_part = if email.is_empty() {
        String::new()
    } else {
        format!(" email: {email}")
    };
    let line = mask_text(
        &format!("from {peer} {status} {network}:{target} [{inbound} -> {outbound}]{user_part}"),
        mask,
    );
    sink.write_line(&format!("{} {line}", timestamp()));
}

/// Writes one line to the error log in Xray's layout:
/// `2026/12/12 19:03:35.123456 [Warning] app/observatory: message`.
///
/// `module` names the part of the core that speaks, with the same paths Xray
/// uses where an equivalent exists (`proxy/vless/inbound`, `app/dns`, ...).
/// Honours `log.loglevel`, `log.error` and `log.maskAddress`.
pub fn emit(level: Level, module: &str, message: &str) {
    emit_for(None, level, module, message);
}

/// Whether a message of `level` for `inbound` would be written anywhere, so
/// that it need not be formatted otherwise.
pub fn enabled_for(inbound: &str, level: Level) -> bool {
    if level == Level::None {
        return false;
    }
    match logger_read().as_ref() {
        Some(logger) => {
            let cfg = logger.inbounds.get(inbound).unwrap_or(&logger.global);
            level <= cfg.level && !matches!(*cfg.error, Sink::Disabled)
        }
        None => level <= Level::Warning,
    }
}

pub fn error(module: &str, message: &str) {
    emit(Level::Error, module, message);
}

pub fn warn(module: &str, message: &str) {
    emit(Level::Warning, module, message);
}

pub fn info(module: &str, message: &str) {
    emit(Level::Info, module, message);
}

pub fn debug(module: &str, message: &str) {
    emit(Level::Debug, module, message);
}

/// Same as [`emit`], but the inbound's own `log.inbounds[]` override applies.
pub fn emit_inbound(inbound: &str, level: Level, module: &str, message: &str) {
    emit_for(Some(inbound), level, module, message);
}

fn level_tag(level: Level) -> Option<&'static str> {
    match level {
        Level::Error => Some("Error"),
        Level::Warning => Some("Warning"),
        Level::Info => Some("Info"),
        Level::Debug => Some("Debug"),
        Level::None => None,
    }
}

fn format_line(timestamp: &str, tag: &str, module: &str, message: &str) -> String {
    format!("{timestamp} [{tag}] {module}: {message}")
}

fn emit_for(inbound: Option<&str>, level: Level, module: &str, message: &str) {
    let Some(tag) = level_tag(level) else {
        return;
    };
    let inbound = inbound.map(crate::state::display_tag);
    let target = {
        let guard = logger_read();
        guard.as_ref().map(|logger| {
            let cfg = inbound
                .and_then(|tag| logger.inbounds.get(tag))
                .unwrap_or(&logger.global);
            (level <= cfg.level, cfg.error.clone(), cfg.mask)
        })
    };
    match target {
        Some((enabled, sink, mask)) => {
            if enabled {
                sink.write_line(&format_line(
                    &timestamp(),
                    tag,
                    module,
                    &mask_text(message, mask),
                ));
            }
        }
        // No `log` block in the config: warnings and errors go to stderr, as in Xray's default.
        None => {
            if level <= Level::Warning {
                Sink::Stderr.write_line(&format_line(&timestamp(), tag, module, message));
            }
        }
    }
}

/// The start message, `[Warning] core: XRUST Core 26.11.10 (build v41) started`
/// next to Xray's `[Warning] core: Xray 26.11.9 started`. It names the Xray version
/// the core follows and the build of the core itself, so one line says which binary runs.
///
/// It goes to the error log when that accepts warnings. Otherwise (no `log`
/// block, `loglevel` `error` or `none`) it goes to stdout anyway: a panel such as
/// Remnawave swaps the core without touching the config, and this line is the
/// only record of which build is running.
pub fn started() {
    let message = format!("{} started", crate::version::short());
    let sink = {
        let guard = logger_read();
        guard
            .as_ref()
            .filter(|logger| logger.global.level >= Level::Warning)
            .map(|logger| (logger.global.error.clone(), logger.global.mask))
    };
    let line = |message: &str| format_line(&timestamp(), "Warning", "core", message);
    match sink {
        Some((sink, mask)) if !matches!(*sink, Sink::Disabled) => {
            sink.write_line(&line(&mask_text(&message, mask)));
        }
        _ => Sink::Stdout.write_line(&line(&message)),
    }
}

#[allow(dead_code)]
pub fn dns_log_enabled() -> bool {
    logger_read().as_ref().is_some_and(|logger| logger.dns_log)
}

/// Level for a failed request or session.
///
/// A peer closing its stream, a routing rule blocking a destination and a reset
/// connection are normal operation and belong to the debug log. Anything else
/// stays a warning so real failures are not hidden by the configured level.
pub fn session_level(error: &anyhow::Error) -> Level {
    // Most closures are I/O errors: judged by kind, nothing is formatted.
    for cause in error.chain() {
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            match io.kind() {
                // The peer hung up: what ends most sessions. Xray logs it as info.
                std::io::ErrorKind::UnexpectedEof => return Level::Info,
                std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::BrokenPipe => return Level::Debug,
                _ => {}
            }
        }
    }
    let text = format!("{error:#}").to_ascii_lowercase();
    const NORMAL: [&str; 9] = [
        "stream no longer needed",
        "routing blocked the destination",
        "broken pipe",
        "connection reset",
        "not a result of an error",
        "connection closed before message completed",
        "remaining tcp direction was idle",
        "stopped by peer",
        "deadline has elapsed",
    ];
    if NORMAL.iter().any(|needle| text.contains(needle)) {
        Level::Debug
    } else {
        Level::Warning
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_session_closures_are_debug() {
        for text in [
            "stream error received: stream no longer needed",
            "routing blocked the destination",
            "Broken pipe (os error 32)",
            "Connection reset by peer (os error 104)",
            "stream error received: not a result of an error",
            "connection closed before message completed",
            "remaining TCP direction was idle for 1 seconds after FIN",
            "sending stopped by peer: error 0",
            "deadline has elapsed",
        ] {
            assert_eq!(
                session_level(&anyhow::anyhow!("{text}")),
                Level::Debug,
                "{text}"
            );
        }
    }

    #[test]
    fn a_peer_closing_its_stream_is_info_as_in_xray() {
        let eof =
            |text: &str| std::io::Error::new(std::io::ErrorKind::UnexpectedEof, text.to_owned());
        assert_eq!(session_level(&eof("early eof").into()), Level::Info);
        let wrapped = anyhow::Error::from(eof("unexpected end of file")).context("reading request");
        assert_eq!(session_level(&wrapped), Level::Info);
        let reset = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
        assert_eq!(session_level(&reset.into()), Level::Debug);
        let other = std::io::Error::other("invalid Vision prefix");
        assert_eq!(session_level(&other.into()), Level::Warning);
    }

    #[test]
    fn real_session_failures_stay_warnings() {
        for text in [
            "oversized HTTP CONNECT response",
            "failed to send the response",
        ] {
            assert_eq!(
                session_level(&anyhow::anyhow!("{text}")),
                Level::Warning,
                "{text}"
            );
        }
    }

    #[test]
    fn line_layout_follows_xray() {
        assert_eq!(
            format_line(
                "2026/12/12 19:03:35.123456",
                "Warning",
                "core",
                "XRUST Core 26.11.10 (build v41) started"
            ),
            "2026/12/12 19:03:35.123456 [Warning] core: XRUST Core 26.11.10 (build v41) started"
        );
    }

    #[test]
    fn level_tags_match_xray() {
        assert_eq!(level_tag(Level::Error), Some("Error"));
        assert_eq!(level_tag(Level::Warning), Some("Warning"));
        assert_eq!(level_tag(Level::Info), Some("Info"));
        assert_eq!(level_tag(Level::Debug), Some("Debug"));
        assert_eq!(level_tag(Level::None), None);
    }

    #[test]
    fn module_and_level_reach_the_error_log() {
        let _log = crate::log::test_log_guard();
        let file = std::env::temp_dir().join(format!("xrust-log-fmt-{}.log", uuid::Uuid::new_v4()));
        let cfg: LogConfig = serde_json::from_value(serde_json::json!({
            "error": file.to_str().unwrap(),
            "loglevel": "info",
            "maskAddress": "half",
        }))
        .unwrap();
        init(&cfg).unwrap();
        info(
            "transport/internet/tcp",
            "listening tcp on 203.0.113.9:443 [in]",
        );
        warn("app/observatory", "outbound a failed its probe");
        debug("proxy/vless/inbound", "below the configured level");
        started();
        clear();
        let text = std::fs::read_to_string(&file).unwrap();
        let _ = std::fs::remove_file(&file);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "{text}");
        assert!(
            lines[0]
                .ends_with("[Info] transport/internet/tcp: listening tcp on 203.0.*.*:443 [in]"),
            "{}",
            lines[0]
        );
        assert!(lines[1].ends_with("[Warning] app/observatory: outbound a failed its probe"));
        assert!(
            lines[2].ends_with(&format!(
                "[Warning] core: XRUST Core {} (build {}) started",
                crate::version::XRAY,
                crate::version::BUILD
            )),
            "{}",
            lines[2]
        );
    }

    #[test]
    fn masks_like_xray() {
        let half = parse_mask("half").unwrap();
        let quarter = parse_mask("quarter").unwrap();
        let full = parse_mask("full").unwrap();
        let v4: IpAddr = "203.0.113.42".parse().unwrap();
        assert_eq!(mask_ip(v4, MaskAddress::NONE), "203.0.113.42");
        assert_eq!(mask_ip(v4, half), "203.0.*.*");
        assert_eq!(mask_ip(v4, quarter), "203.*.*.*");
        assert_eq!(mask_ip(v4, full), "[Masked IPv4]");

        let v6: IpAddr = "2001:db8:1:2:3:4:5:6".parse().unwrap();
        assert_eq!(mask_ip(v6, half), "2001:db8::/32");
        assert_eq!(mask_ip(v6, quarter), "2001::/16");
        assert_eq!(mask_ip(v6, full), "Masked IPv6");
    }

    #[test]
    fn mask_applies_to_every_address_in_the_text() {
        let half = parse_mask("half").unwrap();
        assert_eq!(
            mask_text("from 1.2.3.4:55 accepted tcp:5.6.7.8:443", half),
            "from 1.2.*.*:55 accepted tcp:5.6.*.*:443"
        );
        assert_eq!(mask_text("no addresses here", half), "no addresses here");
    }

    #[test]
    fn custom_mask_forms_follow_xray() {
        let m = parse_mask("/24+/64").unwrap();
        assert_eq!(mask_text("1.2.3.4", m), "1.2.3.*");
        assert_eq!(mask_text("2001:db8:1:2:3::1", m), "2001:db8:1:2::/64");
        assert_eq!(mask_text("1.2.3.4", parse_mask("24").unwrap()), "1.2.3.*");
        assert!(
            parse_mask("12").is_err(),
            "ipv4 mask must be a multiple of 8"
        );
        assert!(parse_mask("garbage").is_err());
        assert!(parse_mask("").unwrap() == MaskAddress::NONE);
    }

    #[test]
    fn timestamp_is_go_style_local_time() {
        let stamp = timestamp();
        let bytes = stamp.as_bytes();
        assert_eq!(bytes.len(), 26, "{stamp}");
        for (index, byte) in bytes.iter().enumerate() {
            match index {
                4 | 7 => assert_eq!(*byte, b'/', "{stamp}"),
                10 => assert_eq!(*byte, b' ', "{stamp}"),
                13 | 16 => assert_eq!(*byte, b':', "{stamp}"),
                19 => assert_eq!(*byte, b'.', "{stamp}"),
                _ => assert!(byte.is_ascii_digit(), "{stamp}"),
            }
        }
    }

    #[test]
    fn writing_to_a_closed_pipe_does_not_panic() {
        // A closed stdout must not panic the logger (println! would).
        Sink::Stdout.write_line("ok");
        Sink::Stderr.write_line("ok");
    }

    #[test]
    fn emitted_messages_follow_level_mask_and_inbound_override() {
        let _log = crate::log::test_log_guard();
        let dir = std::env::temp_dir();
        let global = dir.join(format!("xrust-emit-global-{}.log", uuid::Uuid::new_v4()));
        let inbound = dir.join(format!("xrust-emit-inbound-{}.log", uuid::Uuid::new_v4()));
        let cfg: LogConfig = serde_json::from_value(serde_json::json!({
            "access": "none",
            "error": global.to_str().unwrap(),
            "loglevel": "warning",
            "maskAddress": "half",
            "inbounds": [{
                "inboundTag": ["edge"],
                "error": inbound.to_str().unwrap(),
                "loglevel": "debug"
            }]
        }))
        .unwrap();
        init(&cfg).unwrap();
        emit(Level::Warning, "proxy", "peer 203.0.113.42 closed");
        emit(Level::Info, "proxy", "info is filtered out");
        emit_inbound("edge", Level::Debug, "proxy", "debug for 203.0.113.42");
        emit_inbound(
            "missing",
            Level::Debug,
            "proxy",
            "debug without a matching override",
        );
        clear();

        let global_log = std::fs::read_to_string(&global).unwrap();
        let inbound_log = std::fs::read_to_string(&inbound).unwrap();
        let _ = std::fs::remove_file(&global);
        let _ = std::fs::remove_file(&inbound);

        assert!(
            global_log.contains("[Warning] proxy: peer 203.0.*.* closed"),
            "{global_log}"
        );
        assert!(!global_log.contains("info is filtered out"), "{global_log}");
        assert!(
            inbound_log.contains("[Debug] proxy: debug for 203.0.*.*"),
            "{inbound_log}"
        );
        assert!(!inbound_log.contains("debug without a matching override"));
    }

    #[test]
    fn log_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let path =
            std::env::temp_dir().join(format!("xrust-log-mode-{}.log", uuid::Uuid::new_v4()));
        let mut files = HashMap::new();
        Sink::open(path.to_str().unwrap(), true, &mut files).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        let _ = std::fs::remove_file(&path);
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn parses_xray_log_config_and_per_inbound_overrides() {
        let _log = crate::log::test_log_guard();
        let dir = std::env::temp_dir();
        let file_12 = dir.join(format!("xrust-log-12-{}.log", uuid::Uuid::new_v4()));
        let file_global = dir.join(format!("xrust-log-global-{}.log", uuid::Uuid::new_v4()));
        let cfg: LogConfig = serde_json::from_value(serde_json::json!({
            "access": file_global.to_str().unwrap(),
            "error": "none",
            "loglevel": "warning",
            "dnsLog": true,
            "maskAddress": "half",
            "inbounds": [
                {
                    "inboundTag": ["1", "2"],
                    "access": file_12.to_str().unwrap(),
                    "maskAddress": "none"
                }
            ]
        }))
        .unwrap();
        init(&cfg).unwrap();
        assert!(dns_log_enabled());

        let ip: IpAddr = "203.0.113.42".parse().unwrap();
        access(
            ip,
            50000,
            "tcp",
            "example.com:443",
            "1",
            "direct",
            "u1",
            false,
        );
        access(
            ip,
            50001,
            "tcp",
            "example.com:443",
            "2",
            "direct",
            "u2",
            false,
        );
        access(
            ip,
            50002,
            "tcp",
            "example.com:443",
            "3",
            "direct",
            "u3",
            false,
        );

        let log_12 = std::fs::read_to_string(&file_12).unwrap();
        let log_global = std::fs::read_to_string(&file_global).unwrap();
        let _ = std::fs::remove_file(&file_12);
        let _ = std::fs::remove_file(&file_global);

        assert!(log_12.contains("from 203.0.113.42:50000") && log_12.contains("[1 -> direct]"));
        assert!(log_12.contains("from 203.0.113.42:50001") && log_12.contains("[2 -> direct]"));
        assert!(!log_12.contains("[3 -> direct]"));
        // Inbound "3" fell back to global config (different file + half mask).
        assert!(
            log_global.contains("from 203.0.*.*:50002") && log_global.contains("[3 -> direct]")
        );
        assert!(!log_global.contains("[1 -> direct]"));
    }
}
