//! Xray-compatible `log` configuration (`access`, `error`, `loglevel`, `dnsLog`, `maskAddress`),
//! with optional per-inbound overrides (`inbounds`).

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{BufWriter, Write};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, mpsc};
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
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex, MutexGuard};

    static LOCK: Mutex<()> = Mutex::new(());
    static ACTIVE: AtomicBool = AtomicBool::new(false);
    static SKIP_AUTO_FLUSH: AtomicBool = AtomicBool::new(false);
    thread_local! {
        static HELD: Cell<bool> = const { Cell::new(false) };
    }

    pub(crate) struct TestLogGuard {
        guard: Option<MutexGuard<'static, ()>>,
    }

    impl Drop for TestLogGuard {
        fn drop(&mut self) {
            if self.guard.is_some() {
                ACTIVE.store(false, Ordering::Release);
                SKIP_AUTO_FLUSH.store(false, Ordering::Release);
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
            ACTIVE.store(true, Ordering::Release);
            TestLogGuard { guard: Some(guard) }
        })
    }

    pub(super) fn auto_flush_enabled() -> bool {
        ACTIVE.load(Ordering::Acquire) && !SKIP_AUTO_FLUSH.load(Ordering::Acquire)
    }

    pub(super) fn set_skip_auto_flush(skip: bool) {
        SKIP_AUTO_FLUSH.store(skip, Ordering::Release);
    }
}

#[cfg(test)]
pub(crate) use test_log_guard::test_log_guard;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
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

const LOG_CHANNEL_CAPACITY: usize = 1024;
const LOG_BATCH_LIMIT: usize = 256;
const LOG_BUF_CAPACITY: usize = 8 * 1024;

static LOG_SENDER: OnceLock<mpsc::SyncSender<LogCommand>> = OnceLock::new();
static DROPPED_LINES: AtomicU64 = AtomicU64::new(0);

type SharedLogFile = Arc<Mutex<BufWriter<std::fs::File>>>;

enum LogCommand {
    WriteFile { file: SharedLogFile, line: String },
    WriteStdout(String),
    WriteStderr(String),
    Flush(mpsc::SyncSender<()>),
}

fn writer_sender() -> &'static mpsc::SyncSender<LogCommand> {
    LOG_SENDER.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<LogCommand>(LOG_CHANNEL_CAPACITY);
        let _ = std::thread::Builder::new()
            .name("xrust-log".to_owned())
            .spawn(move || run_log_writer(rx));
        tx
    })
}

fn run_log_writer(rx: mpsc::Receiver<LogCommand>) {
    let mut stdout = BufWriter::with_capacity(LOG_BUF_CAPACITY, std::io::stdout());
    let mut stderr = BufWriter::with_capacity(LOG_BUF_CAPACITY, std::io::stderr());
    let mut stdout_dirty = false;
    let mut stderr_dirty = false;
    let mut dirty_files: Vec<SharedLogFile> = Vec::with_capacity(8);

    let flush_all = |stdout: &mut BufWriter<std::io::Stdout>,
                     stderr: &mut BufWriter<std::io::Stderr>,
                     stdout_dirty: &mut bool,
                     stderr_dirty: &mut bool,
                     dirty_files: &mut Vec<SharedLogFile>| {
        if *stdout_dirty {
            let _ = stdout.flush();
            *stdout_dirty = false;
        }
        if *stderr_dirty {
            let _ = stderr.flush();
            *stderr_dirty = false;
        }
        for file in dirty_files.drain(..) {
            let mut guard = file.lock().unwrap_or_else(|e| e.into_inner());
            let _ = guard.flush();
        }
    };

    let process = |cmd: LogCommand,
                   stdout: &mut BufWriter<std::io::Stdout>,
                   stderr: &mut BufWriter<std::io::Stderr>,
                   stdout_dirty: &mut bool,
                   stderr_dirty: &mut bool,
                   dirty_files: &mut Vec<SharedLogFile>| match cmd {
        LogCommand::WriteFile { file, line } => {
            {
                let mut guard = file.lock().unwrap_or_else(|e| e.into_inner());
                let _ = guard.write_all(line.as_bytes());
            }
            let ptr = Arc::as_ptr(&file);
            if !dirty_files.iter().any(|f| Arc::as_ptr(f) == ptr) {
                dirty_files.push(file);
            }
        }
        // `println!` panics on a broken pipe; a log line must never do that.
        LogCommand::WriteStdout(line) => {
            let _ = stdout.write_all(line.as_bytes());
            *stdout_dirty = true;
        }
        LogCommand::WriteStderr(line) => {
            let _ = stderr.write_all(line.as_bytes());
            *stderr_dirty = true;
        }
        LogCommand::Flush(ack) => {
            flush_all(stdout, stderr, stdout_dirty, stderr_dirty, dirty_files);
            let _ = ack.send(());
        }
    };

    while let Ok(first) = rx.recv() {
        process(
            first,
            &mut stdout,
            &mut stderr,
            &mut stdout_dirty,
            &mut stderr_dirty,
            &mut dirty_files,
        );
        for _ in 1..LOG_BATCH_LIMIT {
            match rx.try_recv() {
                Ok(cmd) => process(
                    cmd,
                    &mut stdout,
                    &mut stderr,
                    &mut stdout_dirty,
                    &mut stderr_dirty,
                    &mut dirty_files,
                ),
                Err(_) => break,
            }
        }
        flush_all(
            &mut stdout,
            &mut stderr,
            &mut stdout_dirty,
            &mut stderr_dirty,
            &mut dirty_files,
        );
    }
}

fn enqueue_cmd(cmd: LogCommand) {
    match writer_sender().try_send(cmd) {
        Ok(()) =>
        {
            #[cfg(test)]
            if test_log_guard::auto_flush_enabled() {
                flush();
            }
        }
        Err(mpsc::TrySendError::Full(_) | mpsc::TrySendError::Disconnected(_)) => {
            DROPPED_LINES.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Waits for all previously enqueued log lines to be written and flushed by
/// the background log writer thread.
pub fn flush() {
    let Some(tx) = LOG_SENDER.get() else {
        return;
    };
    let (ack_tx, ack_rx) = mpsc::sync_channel(1);
    if tx.send(LogCommand::Flush(ack_tx)).is_ok() {
        let _ = ack_rx.recv();
    }
}

/// Number of log lines dropped because the bounded async log queue was full.
#[allow(dead_code)]
pub fn dropped_lines() -> u64 {
    DROPPED_LINES.load(Ordering::Relaxed)
}

#[derive(Clone)]
enum Sink {
    Disabled,
    Stdout,
    Stderr,
    File(SharedLogFile),
}

impl Sink {
    fn open(
        path: &str,
        default_stdout: bool,
        files: &mut HashMap<String, SharedLogFile>,
    ) -> Result<Self> {
        if path.eq_ignore_ascii_case("none") {
            return Ok(Self::Disabled);
        }
        if path.eq_ignore_ascii_case("stdout") {
            return Ok(Self::Stdout);
        }
        if path.eq_ignore_ascii_case("stderr") {
            return Ok(Self::Stderr);
        }
        if path.is_empty() {
            return Ok(if default_stdout {
                Self::Stdout
            } else {
                Self::Stderr
            });
        }
        if let Some(existing) = files.get(path) {
            return Ok(Self::File(existing.clone()));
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
        let shared = Arc::new(Mutex::new(BufWriter::with_capacity(LOG_BUF_CAPACITY, file)));
        files.insert(path.to_owned(), shared.clone());
        Ok(Self::File(shared))
    }

    fn enqueue_line(self, line: String) {
        match self {
            Self::Disabled => {}
            Self::Stdout => enqueue_cmd(LogCommand::WriteStdout(line)),
            Self::Stderr => enqueue_cmd(LogCommand::WriteStderr(line)),
            Self::File(file) => enqueue_cmd(LogCommand::WriteFile { file, line }),
        }
    }

    #[cfg(test)]
    fn write_line(&self, line: &str) {
        let mut full = String::with_capacity(line.len() + 1);
        full.push_str(line);
        full.push('\n');
        match self {
            Self::Disabled => {}
            Self::Stdout => enqueue_cmd(LogCommand::WriteStdout(full)),
            Self::Stderr => enqueue_cmd(LogCommand::WriteStderr(full)),
            Self::File(file) => {
                let mut guard = file.lock().unwrap_or_else(|e| e.into_inner());
                let _ = guard.write_all(full.as_bytes());
                let _ = guard.flush();
            }
        }
    }
}

struct TargetLog {
    access: Sink,
    error: Sink,
    level: Level,
    mask: MaskAddress,
}

struct Logger {
    global: TargetLog,
    inbounds: HashMap<String, TargetLog>,
    #[allow(dead_code)]
    dns_log: bool,
}

const FAST_SLOW_PATH: u8 = 0;
const FAST_STDOUT: u8 = 1;
const FAST_STDERR: u8 = 2;

#[inline]
const fn encode_error_fast_path(sink: u8, level: u8) -> u8 {
    (sink << 4) | (level & 0x0f)
}

static LOGGER: RwLock<Option<Logger>> = RwLock::new(None);
static LAST_CONFIG: RwLock<Option<LogConfig>> = RwLock::new(None);
static ACCESS_ENABLED: AtomicBool = AtomicBool::new(false);
static MAX_ERROR_LEVEL: AtomicU8 = AtomicU8::new(Level::Warning as u8);
/// Lock-free fast-path cache for global-only, unmasked stdout/stderr access logging.
/// `FAST_SLOW_PATH` means callers must acquire `LOGGER.read()`.
static ACCESS_FAST_PATH: AtomicU8 = AtomicU8::new(FAST_SLOW_PATH);
/// Lock-free fast-path cache for global-only, unmasked stdout/stderr error logging:
/// high nibble encodes `FAST_SLOW_PATH` / `FAST_STDOUT` / `FAST_STDERR`, low nibble
/// encodes the global `Level as u8`. Starts at default unconfigured stderr warnings.
static ERROR_FAST_PATH: AtomicU8 =
    AtomicU8::new(encode_error_fast_path(FAST_STDERR, Level::Warning as u8));

/// Fast lock-free check for whether any configured error sink (global or per-inbound)
/// may accept a message at `level`.
#[inline]
pub fn max_level_enabled(level: Level) -> bool {
    let lvl = level as u8;
    lvl != 0 && lvl <= MAX_ERROR_LEVEL.load(Ordering::Relaxed)
}

/// Re-opens all configured log file sinks (used by `LoggerService.RestartLogger`
/// after log rotation).
pub fn restart() -> Result<()> {
    let cfg = LAST_CONFIG.read().unwrap().clone();
    if let Some(cfg) = cfg {
        init(&cfg)?;
    }
    Ok(())
}

#[inline]
pub fn is_access_enabled() -> bool {
    ACCESS_ENABLED.load(Ordering::Relaxed)
}

#[inline]
pub fn access_enabled() -> bool {
    is_access_enabled()
}

#[inline]
pub fn is_level_enabled(level: Level) -> bool {
    let lvl = level as u8;
    lvl != 0 && lvl <= MAX_ERROR_LEVEL.load(Ordering::Relaxed)
}

#[inline]
pub fn is_any_error_enabled() -> bool {
    MAX_ERROR_LEVEL.load(Ordering::Relaxed) != Level::None as u8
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
    max_error_level: u8,
    access_fast_path: u8,
    error_fast_path: u8,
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
        (Sink::Disabled, Sink::Disabled)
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
        let level = match &rule.loglevel {
            Some(text) => parse_level(text)?,
            None => global.level,
        };
        let access = match &rule.access {
            Some(path) => Sink::open(path, true, &mut files)?,
            None => global.access.clone(),
        };
        let error = if level == Level::None {
            Sink::Disabled
        } else {
            match &rule.error {
                Some(path) => Sink::open(path, true, &mut files)?,
                None => global.error.clone(),
            }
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

    let any_access = !matches!(global.access, Sink::Disabled)
        || inbounds
            .values()
            .any(|cfg| !matches!(cfg.access, Sink::Disabled));
    let mut max_error_level = if matches!(global.error, Sink::Disabled) {
        Level::None as u8
    } else {
        global.level as u8
    };
    for cfg in inbounds.values() {
        if !matches!(cfg.error, Sink::Disabled) {
            max_error_level = max_error_level.max(cfg.level as u8);
        }
    }
    let (access_fast_path, error_fast_path) = if inbounds.is_empty() && !global.mask.enabled {
        let access_fast = match global.access {
            Sink::Stdout => FAST_STDOUT,
            Sink::Stderr => FAST_STDERR,
            Sink::Disabled | Sink::File(_) => FAST_SLOW_PATH,
        };
        let error_fast = if global.level == Level::None {
            FAST_SLOW_PATH
        } else {
            match global.error {
                Sink::Stdout => encode_error_fast_path(FAST_STDOUT, global.level as u8),
                Sink::Stderr => encode_error_fast_path(FAST_STDERR, global.level as u8),
                Sink::Disabled | Sink::File(_) => FAST_SLOW_PATH,
            }
        };
        (access_fast, error_fast)
    } else {
        (FAST_SLOW_PATH, FAST_SLOW_PATH)
    };
    Ok(PreparedLog {
        logger: Logger {
            global,
            inbounds,
            dns_log: config.dns_log,
        },
        config: config.clone(),
        any_access,
        max_error_level,
        access_fast_path,
        error_fast_path,
    })
}

/// Atomically installs a previously prepared logger configuration.
pub fn apply(prepared: PreparedLog) {
    let mut guard = LOGGER.write().unwrap_or_else(|e| e.into_inner());
    // Route concurrent readers through the read lock while swapping state so no
    // reader observes a fast-path sink paired with the previous logger config.
    ACCESS_FAST_PATH.store(FAST_SLOW_PATH, Ordering::Release);
    ERROR_FAST_PATH.store(FAST_SLOW_PATH, Ordering::Release);
    *guard = Some(prepared.logger);
    *LAST_CONFIG.write().unwrap_or_else(|e| e.into_inner()) = Some(prepared.config);
    ACCESS_ENABLED.store(prepared.any_access, Ordering::Release);
    MAX_ERROR_LEVEL.store(prepared.max_error_level, Ordering::Release);
    ACCESS_FAST_PATH.store(prepared.access_fast_path, Ordering::Release);
    ERROR_FAST_PATH.store(prepared.error_fast_path, Ordering::Release);
    drop(guard);
    flush();
}

/// Resets the global logger back to unconfigured defaults (stderr warnings only).
pub fn clear() {
    let mut guard = LOGGER.write().unwrap_or_else(|e| e.into_inner());
    ACCESS_FAST_PATH.store(FAST_SLOW_PATH, Ordering::Release);
    ERROR_FAST_PATH.store(FAST_SLOW_PATH, Ordering::Release);
    *guard = None;
    *LAST_CONFIG.write().unwrap_or_else(|e| e.into_inner()) = None;
    ACCESS_ENABLED.store(false, Ordering::Release);
    MAX_ERROR_LEVEL.store(Level::Warning as u8, Ordering::Release);
    ERROR_FAST_PATH.store(
        encode_error_fast_path(FAST_STDERR, Level::Warning as u8),
        Ordering::Release,
    );
    drop(guard);
    flush();
}

pub fn init(config: &LogConfig) -> Result<()> {
    apply(prepare(config)?);
    Ok(())
}

const SCRATCH_MAX_CAPACITY: usize = 4096;

thread_local! {
    static MASK_SCRATCH: RefCell<String> = const { RefCell::new(String::new()) };
    static SESSION_LEVEL_SCRATCH: RefCell<String> = const { RefCell::new(String::new()) };
}

fn mask_regexes() -> &'static (regex::Regex, regex::Regex) {
    static RE: OnceLock<(regex::Regex, regex::Regex)> = OnceLock::new();
    RE.get_or_init(|| {
        (
            regex::Regex::new(r"(?:\d{1,3}\.){3}\d{1,3}").expect("ipv4 regex"),
            regex::Regex::new(r"(?:[\da-fA-F]{0,4}:[\da-fA-F]{0,4}){2,7}").expect("ipv6 regex"),
        )
    })
}

#[inline]
fn has_ipv6_candidate(text: &str) -> bool {
    text.bytes().filter(|&b| b == b':').take(2).count() >= 2
}

struct Ipv4MaskReplacer {
    keep_octets: usize,
}

impl Ipv4MaskReplacer {
    #[inline]
    fn write_match(&self, matched: &str, dst: &mut String) {
        if self.keep_octets == 0 {
            dst.push_str("[Masked IPv4]");
            return;
        }
        for (idx, part) in matched.split('.').enumerate() {
            if idx > 0 {
                dst.push('.');
            }
            if idx < self.keep_octets {
                dst.push_str(part);
            } else {
                dst.push('*');
            }
        }
    }
}

impl regex::Replacer for Ipv4MaskReplacer {
    fn replace_append(&mut self, caps: &regex::Captures<'_>, dst: &mut String) {
        self.write_match(&caps[0], dst);
    }

    fn no_expansion(&mut self) -> Option<Cow<'_, str>> {
        (self.keep_octets == 0).then_some(Cow::Borrowed("[Masked IPv4]"))
    }
}

struct Ipv6MaskReplacer {
    m6: u8,
}

impl Ipv6MaskReplacer {
    #[inline]
    fn write_match(&self, matched: &str, dst: &mut String) {
        if self.m6 == 0 {
            dst.push_str("Masked IPv6");
            return;
        }
        match matched.parse::<std::net::Ipv6Addr>() {
            Ok(ip) => {
                let bits = u128::from(ip) & (!0u128 << (128 - u32::from(self.m6)));
                let _ = std::fmt::Write::write_fmt(
                    dst,
                    format_args!("{}/{}", std::net::Ipv6Addr::from(bits), self.m6),
                );
            }
            Err(_) => dst.push_str(matched),
        }
    }
}

impl regex::Replacer for Ipv6MaskReplacer {
    fn replace_append(&mut self, caps: &regex::Captures<'_>, dst: &mut String) {
        self.write_match(&caps[0], dst);
    }

    fn no_expansion(&mut self) -> Option<Cow<'_, str>> {
        (self.m6 == 0).then_some(Cow::Borrowed("Masked IPv6"))
    }
}

/// Appends `text` with every match of `re` replaced via `write_match` into `dst`.
/// Returns `false` without modifying `dst` when `re` does not match `text`.
fn replace_all_append(
    re: &regex::Regex,
    text: &str,
    dst: &mut String,
    mut write_match: impl FnMut(&str, &mut String),
) -> bool {
    let mut iter = re.find_iter(text);
    let Some(first) = iter.next() else {
        return false;
    };
    dst.reserve(text.len());
    dst.push_str(&text[..first.start()]);
    write_match(first.as_str(), dst);
    let mut last = first.end();
    for m in iter {
        dst.push_str(&text[last..m.start()]);
        write_match(m.as_str(), dst);
        last = m.end();
    }
    dst.push_str(&text[last..]);
    true
}

/// Masks every IPv4/IPv6 address inside `text` as Xray's `MaskedMsgWrapper`:
/// IPv4 keeps `m4/8` octets (rest `*`), `m4 == 0` gives `[Masked IPv4]`;
/// IPv6 becomes `<ip masked>/m6`, `m6 == 0` gives `Masked IPv6`.
pub fn mask_text<'a>(text: &'a str, mask: MaskAddress) -> Cow<'a, str> {
    if !mask.enabled {
        return Cow::Borrowed(text);
    }
    let need_v4 = mask.m4 < 32 && text.contains('.');
    let need_v6 = mask.m6 < 128 && has_ipv6_candidate(text);
    if !need_v4 && !need_v6 {
        return Cow::Borrowed(text);
    }
    let (v4, v6) = mask_regexes();
    let masked: Cow<'a, str> = if need_v4 {
        v4.replace_all(
            text,
            Ipv4MaskReplacer {
                keep_octets: usize::from(mask.m4 / 8),
            },
        )
    } else {
        Cow::Borrowed(text)
    };
    if !need_v6 {
        return masked;
    }
    let v6_rep = Ipv6MaskReplacer { m6: mask.m6 };
    match masked {
        Cow::Borrowed(s) => v6.replace_all(s, v6_rep),
        Cow::Owned(s) => {
            if !has_ipv6_candidate(&s) {
                return Cow::Owned(s);
            }
            let replaced = match v6.replace_all(&s, v6_rep) {
                Cow::Borrowed(_) => None,
                Cow::Owned(replaced) => Some(replaced),
            };
            Cow::Owned(replaced.unwrap_or(s))
        }
    }
}

fn apply_mask_suffix(buf: &mut String, start: usize, mask: MaskAddress) {
    if !mask.enabled {
        return;
    }
    let slice = &buf[start..];
    let need_v4 = mask.m4 < 32 && slice.contains('.');
    let need_v6 = mask.m6 < 128 && has_ipv6_candidate(slice);
    if !need_v4 && !need_v6 {
        return;
    }
    let (v4, v6) = mask_regexes();
    let v4_rep = Ipv4MaskReplacer {
        keep_octets: usize::from(mask.m4 / 8),
    };
    let v6_rep = Ipv6MaskReplacer { m6: mask.m6 };

    MASK_SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();
        scratch.clear();
        let v4_changed = if need_v4 {
            replace_all_append(v4, &buf[start..], &mut scratch, |m, dst| {
                v4_rep.write_match(m, dst);
            })
        } else {
            false
        };

        if v4_changed {
            buf.truncate(start);
            if need_v6 && has_ipv6_candidate(&scratch) {
                if !replace_all_append(v6, &scratch, buf, |m, dst| {
                    v6_rep.write_match(m, dst);
                }) {
                    buf.push_str(&scratch);
                }
            } else {
                buf.push_str(&scratch);
            }
        } else if need_v6
            && replace_all_append(v6, &buf[start..], &mut scratch, |m, dst| {
                v6_rep.write_match(m, dst);
            })
        {
            buf.truncate(start);
            buf.push_str(&scratch);
        }

        scratch.clear();
        if scratch.capacity() > SCRATCH_MAX_CAPACITY {
            scratch.shrink_to(SCRATCH_MAX_CAPACITY);
        }
    });
}

#[cfg(test)]
pub fn mask_ip(ip: IpAddr, mask: MaskAddress) -> String {
    mask_text(&ip.to_string(), mask).into_owned()
}

thread_local! {
    static TS_CACHE: Cell<(i64, [u8; 19])> = const { Cell::new((i64::MIN, [b'0'; 19])) };
}

#[inline]
fn format_micros(micros: u32) -> [u8; 7] {
    let m = micros.min(999_999);
    [
        b'.',
        b'0' + (m / 100_000) as u8,
        b'0' + ((m / 10_000) % 10) as u8,
        b'0' + ((m / 1_000) % 10) as u8,
        b'0' + ((m / 100) % 10) as u8,
        b'0' + ((m / 10) % 10) as u8,
        b'0' + (m % 10) as u8,
    ]
}

/// Appends Go's `log.Ldate|Ltime|Lmicroseconds` in local time:
/// `2006/01/02 15:04:05.000000`, caching the per-second prefix so `localtime_r`
/// runs at most once per second per thread.
fn write_timestamp(out: &mut String) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs_i64 = now.as_secs() as i64;
    let micros = now.subsec_micros();
    let prefix = TS_CACHE.with(|cache| {
        let (cached_secs, cached_prefix) = cache.get();
        if cached_secs == secs_i64 {
            return Some(cached_prefix);
        }
        let secs = secs_i64 as libc::time_t;
        // SAFETY: `tm` is plain data and `localtime_r` only writes into it.
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        if unsafe { libc::localtime_r(&secs, &mut tm) }.is_null() {
            return None;
        }
        let year = tm.tm_year + 1900;
        let mon = tm.tm_mon + 1;
        let day = tm.tm_mday;
        let hour = tm.tm_hour;
        let min = tm.tm_min;
        let sec = tm.tm_sec;
        if !(0..=9999).contains(&year)
            || !(1..=12).contains(&mon)
            || !(1..=31).contains(&day)
            || !(0..=23).contains(&hour)
            || !(0..=59).contains(&min)
            || !(0..=60).contains(&sec)
        {
            return None;
        }
        let prefix = [
            b'0' + ((year / 1000) % 10) as u8,
            b'0' + ((year / 100) % 10) as u8,
            b'0' + ((year / 10) % 10) as u8,
            b'0' + (year % 10) as u8,
            b'/',
            b'0' + (mon / 10) as u8,
            b'0' + (mon % 10) as u8,
            b'/',
            b'0' + (day / 10) as u8,
            b'0' + (day % 10) as u8,
            b' ',
            b'0' + (hour / 10) as u8,
            b'0' + (hour % 10) as u8,
            b':',
            b'0' + (min / 10) as u8,
            b'0' + (min % 10) as u8,
            b':',
            b'0' + (sec / 10) as u8,
            b'0' + (sec % 10) as u8,
        ];
        cache.set((secs_i64, prefix));
        Some(prefix)
    });
    match prefix {
        Some(prefix) => {
            let mut full = [0u8; 26];
            full[..19].copy_from_slice(&prefix);
            full[19..].copy_from_slice(&format_micros(micros));
            // SAFETY: every byte in `full` is ASCII (`0`-`9`, `/`, ` `, `:`, `.`).
            let s = unsafe { std::str::from_utf8_unchecked(&full) };
            out.push_str(s);
        }
        None => {
            let _ = std::fmt::Write::write_fmt(out, format_args!("{secs_i64}.{micros:06}"));
        }
    }
}

/// Go's `log.Ldate|Ltime|Lmicroseconds` in local time: `2006/01/02 15:04:05.000000`.
#[cfg(test)]
fn timestamp() -> String {
    let mut s = String::with_capacity(26);
    write_timestamp(&mut s);
    s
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
    // Fast path for global-only unmasked stdout/stderr avoids `LOGGER.read()`.
    let (sink, mask) = match ACCESS_FAST_PATH.load(Ordering::Acquire) {
        FAST_STDOUT => (Sink::Stdout, MaskAddress::NONE),
        FAST_STDERR => (Sink::Stderr, MaskAddress::NONE),
        _ => {
            // Only pick the sink under the lock; formatting and I/O happen after it.
            let guard = logger_read();
            let Some(logger) = guard.as_ref() else {
                return;
            };
            let cfg = logger.inbounds.get(inbound).unwrap_or(&logger.global);
            if matches!(cfg.access, Sink::Disabled) {
                return;
            }
            (cfg.access.clone(), cfg.mask)
        }
    };
    let status = if blocked { "rejected" } else { "accepted" };
    let extra_email = if email.is_empty() { 0 } else { 8 + email.len() };
    let cap = 98 + network.len() + target.len() + inbound.len() + outbound.len() + extra_email;
    let mut buf = String::with_capacity(cap);
    write_timestamp(&mut buf);
    buf.push(' ');
    let body_start = buf.len();
    buf.push_str("from ");
    match peer {
        IpAddr::V4(ip) => {
            let _ = std::fmt::Write::write_fmt(&mut buf, format_args!("{ip}:{peer_port}"));
        }
        IpAddr::V6(ip) => {
            let _ = std::fmt::Write::write_fmt(&mut buf, format_args!("[{ip}]:{peer_port}"));
        }
    }
    buf.push(' ');
    buf.push_str(status);
    buf.push(' ');
    buf.push_str(network);
    buf.push(':');
    buf.push_str(target);
    buf.push_str(" [");
    buf.push_str(inbound);
    buf.push_str(" -> ");
    buf.push_str(outbound);
    buf.push(']');
    if !email.is_empty() {
        buf.push_str(" email: ");
        buf.push_str(email);
    }
    apply_mask_suffix(&mut buf, body_start, mask);
    buf.push('\n');
    sink.enqueue_line(buf);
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

/// Same as [`emit`], formatting `args` directly into the log line buffer only
/// when the error logger accepts `level`.
#[allow(dead_code)]
pub fn emit_fmt(level: Level, module: &str, args: std::fmt::Arguments<'_>) {
    emit_fmt_for(None, level, module, args);
}

/// Whether a message of `level` for `inbound` would be written anywhere, so
/// that it need not be formatted otherwise.
pub fn enabled_for(inbound: &str, level: Level) -> bool {
    if !max_level_enabled(level) {
        return false;
    }
    let fast = ERROR_FAST_PATH.load(Ordering::Acquire);
    if (fast >> 4) != FAST_SLOW_PATH {
        return (level as u8) <= (fast & 0x0f);
    }
    let inbound = crate::state::display_tag(inbound);
    match logger_read().as_ref() {
        Some(logger) => {
            let cfg = logger.inbounds.get(inbound).unwrap_or(&logger.global);
            level <= cfg.level && !matches!(cfg.error, Sink::Disabled)
        }
        None => level <= Level::Warning,
    }
}

#[inline]
pub fn emit_with(level: Level, module: &str, message: impl FnOnce() -> String) {
    emit_for_with(None, level, module, message);
}

#[inline]
pub fn emit_inbound_with(
    inbound: &str,
    level: Level,
    module: &str,
    message: impl FnOnce() -> String,
) {
    emit_for_with(Some(inbound), level, module, message);
}

#[inline]
pub fn error(module: &str, message: &str) {
    emit(Level::Error, module, message);
}

#[inline]
pub fn error_with(module: &str, message: impl FnOnce() -> String) {
    emit_with(Level::Error, module, message);
}

#[inline]
pub fn warn(module: &str, message: &str) {
    emit(Level::Warning, module, message);
}

#[inline]
pub fn warn_with(module: &str, message: impl FnOnce() -> String) {
    emit_with(Level::Warning, module, message);
}

#[inline]
pub fn info(module: &str, message: &str) {
    emit(Level::Info, module, message);
}

#[inline]
pub fn info_with(module: &str, message: impl FnOnce() -> String) {
    emit_with(Level::Info, module, message);
}

#[inline]
pub fn debug(module: &str, message: &str) {
    emit(Level::Debug, module, message);
}

#[inline]
pub fn debug_with(module: &str, message: impl FnOnce() -> String) {
    emit_with(Level::Debug, module, message);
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

#[cfg(test)]
fn format_line(timestamp: &str, tag: &str, module: &str, message: &str) -> String {
    format!("{timestamp} [{tag}] {module}: {message}")
}

fn format_error_line_nl(tag: &str, module: &str, message: &str) -> String {
    let mut buf = String::with_capacity(33 + tag.len() + module.len() + message.len());
    write_timestamp(&mut buf);
    buf.push_str(" [");
    buf.push_str(tag);
    buf.push_str("] ");
    buf.push_str(module);
    buf.push_str(": ");
    buf.push_str(message);
    buf.push('\n');
    buf
}

#[allow(dead_code)]
fn format_error_args_nl(
    tag: &str,
    module: &str,
    args: std::fmt::Arguments<'_>,
    mask: MaskAddress,
) -> String {
    if !mask.enabled {
        let mut buf = String::with_capacity(96 + tag.len() + module.len());
        write_timestamp(&mut buf);
        buf.push_str(" [");
        buf.push_str(tag);
        buf.push_str("] ");
        buf.push_str(module);
        buf.push_str(": ");
        let _ = std::fmt::Write::write_fmt(&mut buf, args);
        buf.push('\n');
        return buf;
    }
    if let Some(literal) = args.as_str() {
        let masked = mask_text(literal, mask);
        return format_error_line_nl(tag, module, &masked);
    }
    let mut buf = String::with_capacity(96 + tag.len() + module.len());
    write_timestamp(&mut buf);
    buf.push_str(" [");
    buf.push_str(tag);
    buf.push_str("] ");
    buf.push_str(module);
    buf.push_str(": ");
    let msg_start = buf.len();
    let _ = std::fmt::Write::write_fmt(&mut buf, args);
    apply_mask_suffix(&mut buf, msg_start, mask);
    buf.push('\n');
    buf
}

tokio::task_local! { pub(crate) static CHECK_ONLY: (); }

enum ErrorTarget {
    Skip,
    Sink(Sink, MaskAddress),
}

fn resolve_error_target(inbound: Option<&str>, level: Level) -> ErrorTarget {
    let fast = ERROR_FAST_PATH.load(Ordering::Acquire);
    let fast_sink = fast >> 4;
    if fast_sink != FAST_SLOW_PATH {
        if (level as u8) <= (fast & 0x0f) {
            let sink = if fast_sink == FAST_STDOUT {
                Sink::Stdout
            } else {
                Sink::Stderr
            };
            return ErrorTarget::Sink(sink, MaskAddress::NONE);
        }
        return ErrorTarget::Skip;
    }
    let guard = logger_read();
    match guard.as_ref() {
        Some(logger) => {
            let cfg = inbound
                .and_then(|tag| logger.inbounds.get(tag))
                .unwrap_or(&logger.global);
            if level <= cfg.level && !matches!(cfg.error, Sink::Disabled) {
                ErrorTarget::Sink(cfg.error.clone(), cfg.mask)
            } else {
                ErrorTarget::Skip
            }
        }
        None => {
            if level <= Level::Warning {
                // No `log` block in the config: warnings and errors go to stderr, as in Xray's default.
                ErrorTarget::Sink(Sink::Stderr, MaskAddress::NONE)
            } else {
                ErrorTarget::Skip
            }
        }
    }
}

fn emit_for(inbound: Option<&str>, level: Level, module: &str, message: &str) {
    if !max_level_enabled(level) {
        return;
    }
    // Strict CLI diagnostics are emitted separately, never echo configuration values.
    if CHECK_ONLY.try_with(|_| ()).is_ok() {
        return;
    }
    let Some(tag) = level_tag(level) else {
        return;
    };
    let inbound = inbound.map(crate::state::display_tag);
    match resolve_error_target(inbound, level) {
        ErrorTarget::Skip => {}
        ErrorTarget::Sink(sink, mask) => {
            let masked = mask_text(message, mask);
            sink.enqueue_line(format_error_line_nl(tag, module, &masked));
        }
    }
}

#[allow(dead_code)]
fn emit_fmt_for(inbound: Option<&str>, level: Level, module: &str, args: std::fmt::Arguments<'_>) {
    if !max_level_enabled(level) {
        return;
    }
    if CHECK_ONLY.try_with(|_| ()).is_ok() {
        return;
    }
    let Some(tag) = level_tag(level) else {
        return;
    };
    let inbound = inbound.map(crate::state::display_tag);
    match resolve_error_target(inbound, level) {
        ErrorTarget::Skip => {}
        ErrorTarget::Sink(sink, mask) => {
            sink.enqueue_line(format_error_args_nl(tag, module, args, mask));
        }
    }
}

fn emit_for_with(
    inbound: Option<&str>,
    level: Level,
    module: &str,
    message: impl FnOnce() -> String,
) {
    if !max_level_enabled(level) {
        return;
    }
    // Strict CLI diagnostics are emitted separately, never echo configuration values.
    if CHECK_ONLY.try_with(|_| ()).is_ok() {
        return;
    }
    let Some(tag) = level_tag(level) else {
        return;
    };
    let inbound = inbound.map(crate::state::display_tag);
    match resolve_error_target(inbound, level) {
        ErrorTarget::Skip => {}
        ErrorTarget::Sink(sink, mask) => {
            let text = message();
            let masked = mask_text(&text, mask);
            sink.enqueue_line(format_error_line_nl(tag, module, &masked));
        }
    }
}

/// Lazily emits a log line at `$level`, skipping argument evaluation and
/// formatting completely when `max_level_enabled($level)` is false.
#[macro_export]
macro_rules! log_emit {
    ($level:expr, $module:expr, $($arg:tt)+) => {{
        let __level = $level;
        if $crate::log::max_level_enabled(__level) {
            $crate::log::emit_fmt(__level, $module, ::std::format_args!($($arg)+));
        }
    }};
}

/// Lazily emits a `Debug` log line without evaluating formatting arguments
/// when debug logging is disabled.
#[macro_export]
macro_rules! log_debug {
    ($module:expr, $($arg:tt)+) => {{
        if $crate::log::max_level_enabled($crate::log::Level::Debug) {
            $crate::log::emit_fmt(
                $crate::log::Level::Debug,
                $module,
                ::std::format_args!($($arg)+),
            );
        }
    }};
}

/// Lazily emits an `Info` log line without evaluating formatting arguments
/// when info logging is disabled.
#[macro_export]
macro_rules! log_info {
    ($module:expr, $($arg:tt)+) => {{
        if $crate::log::max_level_enabled($crate::log::Level::Info) {
            $crate::log::emit_fmt(
                $crate::log::Level::Info,
                $module,
                ::std::format_args!($($arg)+),
            );
        }
    }};
}

/// Lazily emits a `Warning` log line without evaluating formatting arguments
/// when warning logging is disabled.
#[macro_export]
macro_rules! log_warn {
    ($module:expr, $($arg:tt)+) => {{
        if $crate::log::max_level_enabled($crate::log::Level::Warning) {
            $crate::log::emit_fmt(
                $crate::log::Level::Warning,
                $module,
                ::std::format_args!($($arg)+),
            );
        }
    }};
}

#[allow(unused_imports)]
pub use crate::{log_debug, log_emit, log_info, log_warn};

/// The start message, `[Warning] core: XRUST Core 26.11.10-xrust.v42 (build v42) started`
/// next to Xray's `[Warning] core: Xray 26.11.9 started`. It names the Xray version
/// the core follows and the build of the core itself, so one line says which binary runs.
///
/// It goes to the error log when that accepts warnings. Otherwise (no `log`
/// block, `loglevel` `error` or `none`) it goes to stdout anyway: a panel such as
/// Remnawave swaps the core without touching the config, and this line is the
/// only record of which build is running.
pub fn started() {
    let message = crate::i18n::core_started(&crate::version::short());
    let sink = {
        let guard = logger_read();
        guard
            .as_ref()
            .filter(|logger| logger.global.level >= Level::Warning)
            .map(|logger| (logger.global.error.clone(), logger.global.mask))
    };
    match sink {
        Some((sink, mask)) if !matches!(sink, Sink::Disabled) => {
            let masked = mask_text(&message, mask);
            sink.enqueue_line(format_error_line_nl("Warning", "core", &masked));
        }
        _ => enqueue_cmd(LogCommand::WriteStdout(format_error_line_nl(
            "Warning", "core", &message,
        ))),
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
    // Most closures are I/O, timeout, or benign HTTP/2 errors: judged by type,
    // nothing is formatted.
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
            continue;
        }
        if cause
            .downcast_ref::<tokio::time::error::Elapsed>()
            .is_some()
        {
            return Level::Debug;
        }
        if let Some(h2_err) = cause.downcast_ref::<h2::Error>()
            && matches!(
                h2_err.reason(),
                Some(h2::Reason::NO_ERROR | h2::Reason::CANCEL)
            )
        {
            return Level::Debug;
        }
    }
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
    SESSION_LEVEL_SCRATCH.with(|cell| {
        let mut buf = cell.borrow_mut();
        buf.clear();
        let _ = std::fmt::Write::write_fmt(&mut *buf, format_args!("{error:#}"));
        buf.make_ascii_lowercase();
        let is_normal = NORMAL.iter().any(|needle| buf.contains(needle));
        buf.clear();
        if buf.capacity() > SCRATCH_MAX_CAPACITY {
            buf.shrink_to(SCRATCH_MAX_CAPACITY);
        }
        if is_normal {
            Level::Debug
        } else {
            Level::Warning
        }
    })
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
                "XRUST Core 26.11.10-xrust.v42 (build v42) started"
            ),
            "2026/12/12 19:03:35.123456 [Warning] core: XRUST Core 26.11.10-xrust.v42 (build v42) started"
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
                "[Warning] core: {} started",
                crate::version::short()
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
        clear();
    }

    #[test]
    fn disabled_log_does_not_create_files_or_enable_fast_paths() {
        let _log = crate::log::test_log_guard();
        let dir = std::env::temp_dir();
        let access_file = dir.join(format!(
            "xrust-log-none-access-{}.log",
            uuid::Uuid::new_v4()
        ));
        let error_file = dir.join(format!("xrust-log-none-error-{}.log", uuid::Uuid::new_v4()));
        let inbound_error_file = dir.join(format!(
            "xrust-log-none-inbound-{}.log",
            uuid::Uuid::new_v4()
        ));
        let cfg: LogConfig = serde_json::from_value(serde_json::json!({
            "access": access_file.to_str().unwrap(),
            "error": error_file.to_str().unwrap(),
            "loglevel": "none",
            "inbounds": [
                {
                    "inboundTag": ["quiet"],
                    "access": "none",
                    "error": inbound_error_file.to_str().unwrap(),
                    "loglevel": "none"
                }
            ]
        }))
        .unwrap();
        init(&cfg).unwrap();

        assert!(
            !access_file.exists(),
            "loglevel=none must not create access file"
        );
        assert!(
            !error_file.exists(),
            "loglevel=none must not create error file"
        );
        assert!(
            !inbound_error_file.exists(),
            "inbound loglevel=none must not create error file"
        );
        assert!(!is_access_enabled());
        assert!(!is_any_error_enabled());
        assert!(!is_level_enabled(Level::Error));
        assert!(!is_level_enabled(Level::Warning));
        assert!(!is_level_enabled(Level::Info));
        assert!(!is_level_enabled(Level::Debug));
        clear();
        assert!(is_level_enabled(Level::Warning));
        assert!(!is_level_enabled(Level::Info));
    }

    #[test]
    fn hot_path_short_circuits_without_evaluating_formatting_args() {
        use std::sync::atomic::AtomicUsize;

        let _log = crate::log::test_log_guard();
        let cfg: LogConfig = serde_json::from_value(serde_json::json!({
            "access": "none",
            "error": "none",
            "loglevel": "none",
        }))
        .unwrap();
        init(&cfg).unwrap();

        let evals = AtomicUsize::new(0);
        let bump = || {
            evals.fetch_add(1, Ordering::Relaxed);
            "formatted".to_owned()
        };
        error_with("proxy/test", bump);
        warn_with("proxy/test", bump);
        info_with("proxy/test", bump);
        debug_with("proxy/test", bump);
        emit_with(Level::Error, "proxy/test", bump);
        emit_inbound_with("in", Level::Warning, "proxy/test", bump);
        assert_eq!(
            evals.load(Ordering::Relaxed),
            0,
            "disabled logger must not evaluate formatting closures"
        );

        let file = std::env::temp_dir().join(format!(
            "xrust-log-short-circuit-{}.log",
            uuid::Uuid::new_v4()
        ));
        let warn_cfg: LogConfig = serde_json::from_value(serde_json::json!({
            "access": "none",
            "error": file.to_str().unwrap(),
            "loglevel": "warning",
        }))
        .unwrap();
        init(&warn_cfg).unwrap();

        debug_with("proxy/test", bump);
        info_with("proxy/test", bump);
        assert_eq!(
            evals.load(Ordering::Relaxed),
            0,
            "below-threshold logs must not evaluate formatting closures"
        );

        warn_with("proxy/test", bump);
        error_with("proxy/test", bump);
        assert_eq!(evals.load(Ordering::Relaxed), 2);

        clear();
        let _ = std::fs::remove_file(&file);
    }

    #[test]
    fn mask_text_borrows_without_allocation_when_disabled_or_unmatched() {
        let input = "from 203.0.113.42:443 accepted tcp:example.com:443";
        assert!(matches!(
            mask_text(input, MaskAddress::NONE),
            Cow::Borrowed(s) if s == input
        ));
        let half = parse_mask("half").unwrap();
        let plain = "no ip addresses in this message";
        assert!(matches!(
            mask_text(plain, half),
            Cow::Borrowed(s) if s == plain
        ));
    }

    #[test]
    fn max_error_level_fast_path_and_lazy_macros_skip_argument_eval() {
        let _log = crate::log::test_log_guard();
        let file =
            std::env::temp_dir().join(format!("xrust-log-lazy-{}.log", uuid::Uuid::new_v4()));
        let cfg: LogConfig = serde_json::from_value(serde_json::json!({
            "access": "none",
            "error": file.to_str().unwrap(),
            "loglevel": "warning",
            "maskAddress": "half",
        }))
        .unwrap();
        init(&cfg).unwrap();

        assert!(!max_level_enabled(Level::None));
        assert!(max_level_enabled(Level::Error));
        assert!(max_level_enabled(Level::Warning));
        assert!(!max_level_enabled(Level::Info));
        assert!(!max_level_enabled(Level::Debug));

        let evaluated = Cell::new(0usize);
        let bump = || {
            let next = evaluated.get() + 1;
            evaluated.set(next);
            next
        };
        log_debug!("test/lazy", "should not run {}", bump());
        log_info!("test/lazy", "should not run {}", bump());
        log_emit!(Level::Debug, "test/lazy", "should not run {}", bump());
        assert_eq!(
            evaluated.get(),
            0,
            "disabled log macros must not evaluate args"
        );

        log_warn!("test/lazy", "warning from 203.0.113.9 count={}", bump());
        log_emit!(Level::Error, "test/lazy", "error count={}", bump());
        assert_eq!(evaluated.get(), 2);

        // Error sink disabled with loglevel=debug must set max_error_level to None.
        let disabled_cfg: LogConfig = serde_json::from_value(serde_json::json!({
            "access": "none",
            "error": "none",
            "loglevel": "debug",
        }))
        .unwrap();
        init(&disabled_cfg).unwrap();
        assert!(!max_level_enabled(Level::Error));
        assert!(!max_level_enabled(Level::Warning));
        assert!(!max_level_enabled(Level::Debug));
        log_warn!("test/lazy", "disabled sink {}", bump());
        assert_eq!(evaluated.get(), 2);

        // Clearing restores default Warning level.
        clear();
        assert!(max_level_enabled(Level::Warning));
        assert!(!max_level_enabled(Level::Info));

        let text = std::fs::read_to_string(&file).unwrap();
        let _ = std::fs::remove_file(&file);
        assert!(
            text.contains("[Warning] test/lazy: warning from 203.0.*.* count=1"),
            "{text}"
        );
        assert!(text.contains("[Error] test/lazy: error count=2"), "{text}");
    }

    #[test]
    fn async_writer_batches_and_flushes_all_lines_in_order() {
        let _log = crate::log::test_log_guard();
        test_log_guard::set_skip_auto_flush(true);
        let file =
            std::env::temp_dir().join(format!("xrust-log-batch-{}.log", uuid::Uuid::new_v4()));
        let cfg: LogConfig = serde_json::from_value(serde_json::json!({
            "access": "none",
            "error": file.to_str().unwrap(),
            "loglevel": "info",
        }))
        .unwrap();
        init(&cfg).unwrap();

        let count = LOG_BATCH_LIMIT + 64;
        for i in 0..count {
            log_info!("test/batch", "seq={i}");
        }
        flush();
        clear();

        let text = std::fs::read_to_string(&file).unwrap();
        let _ = std::fs::remove_file(&file);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), count);
        for (i, line) in lines.iter().enumerate() {
            assert!(
                line.ends_with(&format!("[Info] test/batch: seq={i}")),
                "line {i}: {line}"
            );
        }
    }

    #[test]
    fn mask_replacers_and_apply_mask_suffix_match_all_forms_and_edge_cases() {
        let masks = [
            MaskAddress::NONE,
            parse_mask("quarter").unwrap(),
            parse_mask("half").unwrap(),
            parse_mask("full").unwrap(),
            parse_mask("/24+/64").unwrap(),
            parse_mask("/32+/64").unwrap(),
            parse_mask("/16+/128").unwrap(),
        ];
        let cases = [
            "plain text without separators",
            "host example.com:443 accepted",
            "from 203.0.113.42:55 accepted tcp:198.51.100.7:443",
            "from [2001:db8:1:2:3:4:5:6]:443 accepted tcp:2001:db8:abcd::1:8443",
            "mixed 203.0.113.42 and 2001:db8:1:2:3:4:5:6 and 10.0.0.1",
            "timestamp 12:34:56 with ipv4 192.0.2.9",
            "only timestamp 12:34:56 here",
        ];

        for mask in masks {
            for body in cases {
                let expected = mask_text(body, mask);
                let prefix = "2026/01/02 12:34:56.789012 ";
                let mut buf = format!("{prefix}{body}");
                apply_mask_suffix(&mut buf, prefix.len(), mask);
                assert_eq!(
                    buf,
                    format!("{prefix}{expected}"),
                    "mask={mask:?} body={body:?}"
                );
            }
        }

        let half = parse_mask("half").unwrap();
        let quarter = parse_mask("quarter").unwrap();
        let full = parse_mask("full").unwrap();
        // False-match timestamp must remain intact under non-full IPv6 masks.
        assert_eq!(
            mask_text("at 12:34:56 from 203.0.113.42", half),
            "at 12:34:56 from 203.0.*.*"
        );
        assert_eq!(
            mask_text("at 12:34:56 from 2001:db8:1:2::1", quarter),
            "at 12:34:56 from 2001::/16"
        );
        // Combined IPv4 + IPv6 masking in one pass.
        assert_eq!(
            mask_text("from 1.2.3.4 to 2001:db8:1:2:3:4:5:6", full),
            "from [Masked IPv4] to Masked IPv6"
        );
        // Single colon short-circuits IPv6 regex without allocation.
        let single_colon = "example:443";
        assert!(matches!(
            mask_text(single_colon, half),
            Cow::Borrowed(s) if s == single_colon
        ));
    }

    #[tokio::test]
    async fn session_level_downcasts_elapsed_and_h2_without_formatting() {
        let elapsed = tokio::time::timeout(std::time::Duration::ZERO, std::future::pending::<()>())
            .await
            .unwrap_err();
        assert_eq!(session_level(&anyhow::Error::from(elapsed)), Level::Debug);

        let elapsed_wrapped =
            tokio::time::timeout(std::time::Duration::ZERO, std::future::pending::<()>())
                .await
                .unwrap_err();
        assert_eq!(
            session_level(&anyhow::Error::from(elapsed_wrapped).context("dial timed out")),
            Level::Debug
        );

        let h2_no_err = h2::Error::from(h2::Reason::NO_ERROR);
        assert_eq!(
            session_level(&anyhow::Error::from(h2_no_err).context("h2 stream")),
            Level::Debug
        );
        let h2_cancel = h2::Error::from(h2::Reason::CANCEL);
        assert_eq!(session_level(&anyhow::Error::from(h2_cancel)), Level::Debug);

        let h2_proto = h2::Error::from(h2::Reason::PROTOCOL_ERROR);
        assert_eq!(
            session_level(&anyhow::Error::from(h2_proto)),
            Level::Warning
        );

        // Oversized message exercises the thread-local scratch shrink cap.
        let huge = "x".repeat(SCRATCH_MAX_CAPACITY * 2);
        assert_eq!(session_level(&anyhow::anyhow!("{huge}")), Level::Warning);
        SESSION_LEVEL_SCRATCH.with(|cell| {
            assert!(cell.borrow().capacity() <= SCRATCH_MAX_CAPACITY);
        });
    }

    #[test]
    fn fast_path_caches_track_apply_and_clear_accurately() {
        let _log = crate::log::test_log_guard();

        clear();
        assert_eq!(ACCESS_FAST_PATH.load(Ordering::Acquire), FAST_SLOW_PATH);
        assert_eq!(
            ERROR_FAST_PATH.load(Ordering::Acquire),
            encode_error_fast_path(FAST_STDERR, Level::Warning as u8)
        );
        assert!(enabled_for("any", Level::Warning));
        assert!(!enabled_for("any", Level::Info));

        // Global-only unmasked stdout access + stderr error.
        let cfg: LogConfig = serde_json::from_value(serde_json::json!({
            "access": "stdout",
            "error": "stderr",
            "loglevel": "info",
        }))
        .unwrap();
        init(&cfg).unwrap();
        assert_eq!(ACCESS_FAST_PATH.load(Ordering::Acquire), FAST_STDOUT);
        assert_eq!(
            ERROR_FAST_PATH.load(Ordering::Acquire),
            encode_error_fast_path(FAST_STDERR, Level::Info as u8)
        );
        assert!(enabled_for("vless-in", Level::Info));
        assert!(!enabled_for("vless-in", Level::Debug));

        // Masking disables both fast paths.
        let masked_cfg: LogConfig = serde_json::from_value(serde_json::json!({
            "access": "stdout",
            "error": "stdout",
            "loglevel": "info",
            "maskAddress": "half",
        }))
        .unwrap();
        init(&masked_cfg).unwrap();
        assert_eq!(ACCESS_FAST_PATH.load(Ordering::Acquire), FAST_SLOW_PATH);
        assert_eq!(ERROR_FAST_PATH.load(Ordering::Acquire), FAST_SLOW_PATH);

        // Per-inbound overrides disable both fast paths.
        let override_cfg: LogConfig = serde_json::from_value(serde_json::json!({
            "access": "stdout",
            "error": "stdout",
            "loglevel": "warning",
            "inbounds": [{
                "inboundTag": ["edge"],
                "loglevel": "debug"
            }]
        }))
        .unwrap();
        init(&override_cfg).unwrap();
        assert_eq!(ACCESS_FAST_PATH.load(Ordering::Acquire), FAST_SLOW_PATH);
        assert_eq!(ERROR_FAST_PATH.load(Ordering::Acquire), FAST_SLOW_PATH);
        assert!(enabled_for("edge", Level::Debug));
        assert!(!enabled_for("other", Level::Debug));

        // File access + unmasked stdout error keeps error fast path enabled.
        let file =
            std::env::temp_dir().join(format!("xrust-log-fast-{}.log", uuid::Uuid::new_v4()));
        let mixed_cfg: LogConfig = serde_json::from_value(serde_json::json!({
            "access": file.to_str().unwrap(),
            "error": "stdout",
            "loglevel": "debug",
        }))
        .unwrap();
        init(&mixed_cfg).unwrap();
        assert_eq!(ACCESS_FAST_PATH.load(Ordering::Acquire), FAST_SLOW_PATH);
        assert_eq!(
            ERROR_FAST_PATH.load(Ordering::Acquire),
            encode_error_fast_path(FAST_STDOUT, Level::Debug as u8)
        );
        clear();
        let _ = std::fs::remove_file(&file);
        assert_eq!(ACCESS_FAST_PATH.load(Ordering::Acquire), FAST_SLOW_PATH);
        assert_eq!(
            ERROR_FAST_PATH.load(Ordering::Acquire),
            encode_error_fast_path(FAST_STDERR, Level::Warning as u8)
        );
    }
}
