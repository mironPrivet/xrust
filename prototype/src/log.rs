//! Xray-compatible `log` configuration (`access`, `error`, `loglevel`, `dnsLog`, `maskAddress`),
//! with optional per-inbound overrides (`inbounds`).

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;

use crate::routing::StringList;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    None = 0,
    Error = 1,
    #[default]
    Warning = 2,
    Info = 3,
    Debug = 4,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MaskAddress {
    #[default]
    None,
    Quarter,
    Half,
    Full,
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
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .with_context(|| format!("open log file {path:?}"))?;
        let sink = Arc::new(Self::File(Mutex::new(file)));
        files.insert(path.to_owned(), sink.clone());
        Ok(sink)
    }

    fn write_line(&self, line: &str) {
        match self {
            Self::Disabled => {}
            Self::Stdout => println!("{line}"),
            Self::Stderr => eprintln!("{line}"),
            Self::File(file) => {
                if let Ok(mut guard) = file.lock() {
                    let _ = writeln!(guard, "{line}");
                }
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
    match text.to_ascii_lowercase().as_str() {
        "" | "none" => Ok(MaskAddress::None),
        "quarter" => Ok(MaskAddress::Quarter),
        "half" => Ok(MaskAddress::Half),
        "full" => Ok(MaskAddress::Full),
        other => bail!("unsupported log maskAddress {other:?}"),
    }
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
    // - Inside an explicit `log` block, empty `access` / `error` write to console (stdout/stderr,
    //   which Remnanode captures in `xlogs`).
    // - `"none"` disables that stream; `loglevel: "none"` disables both global streams.
    let (access, error) = if level == Level::None {
        (Arc::new(Sink::Disabled), Arc::new(Sink::Disabled))
    } else {
        (
            Sink::open(&config.access, true, &mut files)?,
            Sink::open(&config.error, false, &mut files)?,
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
            Some(path) => Sink::open(path, false, &mut files)?,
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
    *LOGGER.write().unwrap() = Some(prepared.logger);
    *LAST_CONFIG.write().unwrap() = Some(prepared.config);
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

pub fn mask_ip(ip: IpAddr, mask: MaskAddress) -> String {
    match (ip, mask) {
        (_, MaskAddress::None) => ip.to_string(),
        (_, MaskAddress::Full) => "[masked]".into(),
        (IpAddr::V4(v4), MaskAddress::Quarter) => {
            let [a, b, c, _] = v4.octets();
            format!("{a}.{b}.{c}.0")
        }
        (IpAddr::V4(v4), MaskAddress::Half) => {
            let [a, b, _, _] = v4.octets();
            format!("{a}.{b}.0.0")
        }
        (IpAddr::V6(v6), MaskAddress::Quarter) => {
            let s = v6.segments();
            format!(
                "{:x}:{:x}:{:x}:{:x}:{:x}:{:x}::",
                s[0], s[1], s[2], s[3], s[4], s[5]
            )
        }
        (IpAddr::V6(v6), MaskAddress::Half) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::", s[0], s[1], s[2], s[3])
        }
    }
}

fn timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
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
    let guard = LOGGER.read().unwrap();
    let Some(logger) = guard.as_ref() else {
        return;
    };
    let cfg = logger.inbounds.get(inbound).unwrap_or(&logger.global);
    if matches!(*cfg.access, Sink::Disabled) {
        return;
    }
    let status = if blocked { "rejected" } else { "accepted" };
    let ip = mask_ip(peer, cfg.mask);
    let user_part = if email.is_empty() {
        String::new()
    } else {
        format!(" email: {email}")
    };
    cfg.access.write_line(&format!(
        "{} from {ip}:{peer_port} {status} {network}:{target} [{inbound} -> {outbound}]{user_part}",
        timestamp()
    ));
}

pub fn emit(level: Level, message: &str) {
    emit_for(None, level, message);
}

#[allow(dead_code)]
pub fn emit_inbound(inbound: &str, level: Level, message: &str) {
    emit_for(Some(inbound), level, message);
}

/// Masks `ip` using the configured `maskAddress` policy for `inbound` (or global default).
pub fn mask_ip_for_inbound(inbound: &str, ip: IpAddr) -> String {
    let mask = LOGGER
        .read()
        .unwrap()
        .as_ref()
        .map(|logger| {
            logger
                .inbounds
                .get(inbound)
                .map_or(logger.global.mask, |cfg| cfg.mask)
        })
        .unwrap_or(MaskAddress::None);
    mask_ip(ip, mask)
}

fn emit_for(inbound: Option<&str>, level: Level, message: &str) {
    let guard = LOGGER.read().unwrap();
    match guard.as_ref() {
        Some(logger) => {
            let cfg = inbound
                .and_then(|tag| logger.inbounds.get(tag))
                .unwrap_or(&logger.global);
            if level <= cfg.level && level != Level::None {
                let tag = match level {
                    Level::Error => "Error",
                    Level::Warning => "Warning",
                    Level::Info => "Info",
                    Level::Debug => "Debug",
                    Level::None => return,
                };
                cfg.error
                    .write_line(&format!("{} [{tag}] {message}", timestamp()));
            }
        }
        None => {
            if level <= Level::Warning && level != Level::None {
                eprintln!("{message}");
            }
        }
    }
}

#[allow(dead_code)]
pub fn dns_log_enabled() -> bool {
    LOGGER
        .read()
        .unwrap()
        .as_ref()
        .is_some_and(|logger| logger.dns_log)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_ipv4_and_ipv6_addresses() {
        let v4: IpAddr = "203.0.113.42".parse().unwrap();
        assert_eq!(mask_ip(v4, MaskAddress::None), "203.0.113.42");
        assert_eq!(mask_ip(v4, MaskAddress::Quarter), "203.0.113.0");
        assert_eq!(mask_ip(v4, MaskAddress::Half), "203.0.0.0");
        assert_eq!(mask_ip(v4, MaskAddress::Full), "[masked]");

        let v6: IpAddr = "2001:db8:1:2:3:4:5:6".parse().unwrap();
        assert_eq!(mask_ip(v6, MaskAddress::Half), "2001:db8:1:2::");
        assert_eq!(mask_ip(v6, MaskAddress::Quarter), "2001:db8:1:2:3:4::");
    }

    #[test]
    fn parses_xray_log_config_and_per_inbound_overrides() {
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
            log_global.contains("from 203.0.0.0:50002") && log_global.contains("[3 -> direct]")
        );
        assert!(!log_global.contains("[1 -> direct]"));
    }
}
