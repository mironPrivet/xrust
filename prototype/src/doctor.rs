//! CLI diagnostics (`xrust doctor`) and target prober (`xrust probe`).
//!
//! Output strictly follows Xray-core log severity style (`[Info]`, `[Warning]`,
//! `[Error]`) in English by default (`--lang en`), with optional terse technical
//! Russian (`--lang ru`) and machine-readable JSON (`--json`).

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use futures_util::future::join_all;
use serde::Serialize;
use serde_json::Value;
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::time::timeout;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::cli::strip_jsonc;
use crate::cli_tls::{PingOutcome, load_cert_ders, run_single_ping};

const CERT_EXPIRY_WARN_SECS: i64 = 14 * 24 * 3600;
const REALITY_LATENCY_WARN_MS: u128 = 150;
const DNS_LATENCY_WARN_MS: u128 = 500;
const MIN_RMEM_WMEM_BYTES: u64 = 4 * 1024 * 1024;
const MIN_SOMAXCONN: u64 = 1024;
const FD_ERROR_THRESHOLD: u64 = 4096;
const FD_WARN_THRESHOLD: u64 = 65536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    En,
    Ru,
}

impl Lang {
    fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "en" => Ok(Self::En),
            "ru" => Ok(Self::Ru),
            other => bail!("unsupported language '{other}' (expected 'en' or 'ru')"),
        }
    }

    fn pick<'a>(self, en: &'a str, ru: &'a str) -> &'a str {
        match self {
            Self::En => en,
            Self::Ru => ru,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Error,
}

impl Severity {
    fn tag(self) -> &'static str {
        match self {
            Self::Info => "[Info]",
            Self::Warning => "[Warning]",
            Self::Error => "[Error]",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub severity: Severity,
    pub category: String,
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub errors: usize,
    pub warnings: usize,
    pub infos: usize,
    pub findings: Vec<Finding>,
}

impl DoctorReport {
    pub fn new() -> Self {
        Self {
            errors: 0,
            warnings: 0,
            infos: 0,
            findings: Vec::new(),
        }
    }

    pub fn push(
        &mut self,
        severity: Severity,
        category: impl Into<String>,
        code: impl Into<String>,
        message: impl Into<String>,
    ) {
        match severity {
            Severity::Error => self.errors += 1,
            Severity::Warning => self.warnings += 1,
            Severity::Info => self.infos += 1,
        }
        self.findings.push(Finding {
            severity,
            category: category.into(),
            code: code.into(),
            message: message.into(),
        });
    }

    pub fn format_text(&self, lang: Lang) -> String {
        let mut out = String::new();
        for f in &self.findings {
            let _ = writeln!(
                &mut out,
                "{} [doctor/{}] {}: {}",
                f.severity.tag(),
                f.category,
                f.code,
                f.message
            );
        }
        let summary_label = lang.pick("summary", "итог");
        let _ = writeln!(
            &mut out,
            "[Info] [doctor] {summary_label}: errors={} warnings={} info={}",
            self.errors, self.warnings, self.infos
        );
        out
    }

    pub fn format_json(&self) -> Result<String> {
        serde_json::to_string_pretty(self).context("failed to serialize doctor report")
    }

    fn merge(&mut self, other: DoctorReport) {
        self.errors += other.errors;
        self.warnings += other.warnings;
        self.infos += other.infos;
        self.findings.extend(other.findings);
    }
}

impl Default for DoctorReport {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone)]
pub struct DoctorOptions {
    pub config_path: Option<String>,
    pub json: bool,
    pub lang: Lang,
    pub offline: bool,
    pub timeout_secs: u64,
}

impl Default for DoctorOptions {
    fn default() -> Self {
        Self {
            config_path: None,
            json: false,
            lang: Lang::En,
            offline: false,
            timeout_secs: 5,
        }
    }
}

pub fn doctor_help() -> &'static str {
    "usage: xrust doctor [--config PATH] [--json] [--lang en|ru] [--offline] [--timeout SEC]\n\n\
     Run configuration, system/OS, firewall, and web-server/fallback diagnostics."
}

pub fn probe_help() -> &'static str {
    "usage: xrust probe <host[:port]> [--sni NAME] [--alpn h2,http/1.1] [--timeout SEC] [--json] [--lang en|ru]\n\n\
     Probe a target host:port for DNS, TCP RTT, TLS 1.3, HTTP/2 ALPN, X25519MLKEM768, and REALITY suitability."
}

pub fn parse_doctor_args(args: &[String]) -> Result<DoctorOptions> {
    let mut opts = DoctorOptions::default();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-h" | "--help" | "help" => {
                println!("{}", doctor_help());
                std::process::exit(0);
            }
            "-c" | "-config" | "--config" => {
                i += 1;
                let val = args.get(i).context("missing value for --config")?;
                opts.config_path = Some(val.clone());
            }
            "--json" | "-json" => opts.json = true,
            "--offline" | "--no-net" => opts.offline = true,
            "--lang" | "-lang" => {
                i += 1;
                let val = args.get(i).context("missing value for --lang")?;
                opts.lang = Lang::parse(val)?;
            }
            "--timeout" | "-timeout" => {
                i += 1;
                let val = args.get(i).context("missing value for --timeout")?;
                opts.timeout_secs = val.parse().context("invalid --timeout value")?;
            }
            _ => {
                if let Some(val) = arg
                    .strip_prefix("--config=")
                    .or_else(|| arg.strip_prefix("-config="))
                    .or_else(|| arg.strip_prefix("-c="))
                {
                    opts.config_path = Some(val.to_owned());
                } else if let Some(val) = arg
                    .strip_prefix("--lang=")
                    .or_else(|| arg.strip_prefix("-lang="))
                {
                    opts.lang = Lang::parse(val)?;
                } else if let Some(val) = arg
                    .strip_prefix("--timeout=")
                    .or_else(|| arg.strip_prefix("-timeout="))
                {
                    opts.timeout_secs = val.parse().context("invalid --timeout value")?;
                } else if arg.starts_with('-') {
                    bail!("unsupported doctor argument: {arg}");
                } else if opts.config_path.is_none() {
                    opts.config_path = Some(arg.to_owned());
                } else {
                    bail!("unexpected doctor argument: {arg}");
                }
            }
        }
        i += 1;
    }
    Ok(opts)
}

pub async fn run_doctor(args: &[String]) -> Result<()> {
    let opts = parse_doctor_args(args)?;
    let report = execute_doctor(&opts).await;
    if opts.json {
        println!("{}", report.format_json()?);
    } else {
        print!("{}", report.format_text(opts.lang));
    }
    Ok(())
}

pub async fn execute_doctor(opts: &DoctorOptions) -> DoctorReport {
    let mut report = DoctorReport::new();
    let io_timeout = Duration::from_secs(opts.timeout_secs.max(1));

    let mut config_meta = ConfigMeta::default();

    // 1. Config static diagnostics (populates `config_meta` for downstream checks)
    if let Some(path) = &opts.config_path {
        load_and_analyze_config_file(path, opts.lang, &mut config_meta, &mut report).await;
    } else {
        report.push(
            Severity::Info,
            "config",
            "config.skipped",
            opts.lang.pick(
                "no --config path supplied; skipping config checks",
                "путь --config не указан; проверки конфигурации пропущены",
            ),
        );
    }

    let in_container = is_in_container();
    evaluate_container_env(in_container, opts.lang, &mut report);

    // Run independent async config network, system, firewall, and web-server checks
    // concurrently, then merge findings in deterministic section order.
    let config_net_fut = async {
        let mut sub = DoctorReport::new();
        if !opts.offline {
            check_config_network_targets(&config_meta, io_timeout, opts.lang, &mut sub).await;
        }
        sub
    };
    let ntp_fut = async {
        let mut sub = DoctorReport::new();
        check_ntp_sync(io_timeout, in_container, opts.lang, &mut sub).await;
        sub
    };
    let dns_fut = async {
        let mut sub = DoctorReport::new();
        if !opts.offline {
            check_dns_resolution(io_timeout, opts.lang, &mut sub).await;
        }
        sub
    };
    let outbound_fut = async {
        let mut sub = DoctorReport::new();
        if !opts.offline {
            check_outbound_ports(io_timeout, opts.lang, &mut sub).await;
        }
        sub
    };
    let fw_fut = async {
        let mut sub = DoctorReport::new();
        let fw_active = check_firewall(io_timeout, in_container, opts.lang, &mut sub).await;
        check_listening_exposure(&config_meta, fw_active, opts.lang, &mut sub);
        sub
    };
    let web_fut = async {
        let mut sub = DoctorReport::new();
        check_web_servers(&config_meta, io_timeout, in_container, opts.lang, &mut sub).await;
        sub
    };

    let (config_net_report, ntp_report, dns_report, outbound_report, fw_report, web_report) = tokio::join!(
        config_net_fut,
        ntp_fut,
        dns_fut,
        outbound_fut,
        fw_fut,
        web_fut
    );

    // 1b. Config network diagnostics (REALITY & fallback targets)
    report.merge(config_net_report);

    // 2. System / OS diagnostics
    check_sysctl(config_meta.uses_tun_or_tproxy, opts.lang, &mut report);
    check_fd_limits(opts.lang, &mut report);
    check_ktls(opts.lang, &mut report);
    check_io_uring(opts.lang, &mut report);
    check_mtu_pmtu(opts.lang, &mut report);
    report.merge(ntp_report);
    report.merge(dns_report);
    report.merge(outbound_report);

    // 3. Firewall diagnostics
    report.merge(fw_report);

    // 4. Web-server / reverse proxy diagnostics
    report.merge(web_report);

    report
}

// ---------------------------------------------------------------------------
// Config diagnostics
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct ConfigMeta {
    uses_tun_or_tproxy: bool,
    inbound_ports: Vec<(String, u16, String)>, // (listen, port, protocol)
    exposed_unauth_ports: Vec<(String, u16, String)>,
    reality_targets: Vec<(String, String)>,  // (tag, dest)
    fallback_targets: Vec<(String, String)>, // (tag, dest)
}

async fn load_and_analyze_config_file(
    path: &str,
    lang: Lang,
    meta: &mut ConfigMeta,
    report: &mut DoctorReport,
) {
    let raw = match tokio::fs::read_to_string(path).await {
        Ok(s) => s,
        Err(e) => {
            report.push(
                Severity::Error,
                "config",
                "config.read_failed",
                format!(
                    "{}: {path} ({e})",
                    lang.pick("failed to read config", "ошибка чтения конфигурации")
                ),
            );
            return;
        }
    };
    let stripped = strip_jsonc(&raw);
    let root: Value = match serde_json::from_str(&stripped) {
        Ok(v) => v,
        Err(e) => {
            report.push(
                Severity::Error,
                "config",
                "config.parse_failed",
                format!(
                    "{}: {path} ({e})",
                    lang.pick("invalid JSON syntax", "ошибка синтаксиса JSON")
                ),
            );
            return;
        }
    };

    report.push(
        Severity::Info,
        "config",
        "config.loaded",
        format!(
            "{}: {path}",
            lang.pick("loaded config", "конфигурация загружена")
        ),
    );

    analyze_config_value(&root, lang, meta, report);
}

async fn check_config_network_targets(
    meta: &ConfigMeta,
    io_timeout: Duration,
    lang: Lang,
    report: &mut DoctorReport,
) {
    let reality_futs = meta.reality_targets.iter().map(|(tag, dest)| async move {
        let mut sub = DoctorReport::new();
        probe_reality_target(tag, dest, io_timeout, lang, &mut sub).await;
        sub
    });
    let fallback_futs = meta.fallback_targets.iter().map(|(tag, dest)| async move {
        let mut sub = DoctorReport::new();
        check_fallback_target(tag, dest, io_timeout, lang, &mut sub).await;
        sub
    });
    let (reality_reports, fallback_reports) =
        tokio::join!(join_all(reality_futs), join_all(fallback_futs));
    for sub in reality_reports {
        report.merge(sub);
    }
    for sub in fallback_reports {
        report.merge(sub);
    }
}

fn analyze_config_value(
    root: &Value,
    lang: Lang,
    meta: &mut ConfigMeta,
    report: &mut DoctorReport,
) {
    let mut bound_ports: BTreeMap<(String, u16, String), String> = BTreeMap::new();

    if let Some(inbounds) = root.get("inbounds").and_then(Value::as_array) {
        for (idx, inbound) in inbounds.iter().enumerate() {
            let tag = inbound
                .get("tag")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| format!("inbound[{idx}]"));
            let protocol = inbound
                .get("protocol")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_ascii_lowercase();
            let listen = inbound
                .get("listen")
                .and_then(Value::as_str)
                .unwrap_or("0.0.0.0")
                .to_owned();

            if protocol == "tun" {
                meta.uses_tun_or_tproxy = true;
            }
            if let Some(tproxy) = inbound
                .pointer("/streamSettings/sockopt/tproxy")
                .and_then(Value::as_str)
            {
                if matches!(tproxy, "tproxy" | "redirect") {
                    meta.uses_tun_or_tproxy = true;
                }
            }

            // Port conflicts
            if let Some(port_val) = inbound.get("port") {
                for port in extract_ports(port_val) {
                    meta.inbound_ports
                        .push((listen.clone(), port, protocol.clone()));
                    let proto_family = if matches!(
                        protocol.as_str(),
                        "hysteria"
                            | "hysteria2"
                            | "tuic"
                            | "tuic5"
                            | "wireguard"
                            | "masque"
                            | "shadowquic"
                    ) {
                        "udp"
                    } else {
                        "tcp"
                    };
                    let norm_listen = normalize_listen(&listen);
                    let key = (norm_listen.clone(), port, proto_family.to_owned());
                    if let Some(prev_tag) = bound_ports.insert(key, tag.clone()) {
                        report.push(
                            Severity::Error,
                            "config",
                            "config.port_conflict",
                            format!(
                                "{}: {norm_listen}:{port}/{proto_family} ({prev_tag}, {tag})",
                                lang.pick("port conflict", "конфликт порта")
                            ),
                        );
                    } else if norm_listen == "0.0.0.0" {
                        for ((existing_listen, existing_port, existing_proto), prev_tag) in
                            &bound_ports
                        {
                            if existing_listen != "0.0.0.0"
                                && *existing_port == port
                                && existing_proto == proto_family
                            {
                                report.push(
                                    Severity::Error,
                                    "config",
                                    "config.port_conflict",
                                    format!(
                                        "{}: {norm_listen}:{port}/{proto_family} overlaps {existing_listen}:{port}/{proto_family} ({prev_tag}, {tag})",
                                        lang.pick("port conflict", "конфликт порта")
                                    ),
                                );
                            }
                        }
                    } else {
                        let wild_key = ("0.0.0.0".to_owned(), port, proto_family.to_owned());
                        if let Some(prev_tag) = bound_ports.get(&wild_key) {
                            report.push(
                                Severity::Error,
                                "config",
                                "config.port_conflict",
                                format!(
                                    "{}: {norm_listen}:{port}/{proto_family} overlaps wildcard ({prev_tag}, {tag})",
                                    lang.pick("port conflict", "конфликт порта")
                                ),
                            );
                        }
                    }

                    // Track exposed unauthenticated proxy/API ports
                    if !is_loopback_addr(&listen)
                        && matches!(protocol.as_str(), "socks" | "http" | "dokodemo-door")
                    {
                        let has_auth = inbound
                            .pointer("/settings/accounts")
                            .and_then(Value::as_array)
                            .is_some_and(|a| !a.is_empty())
                            || inbound
                                .pointer("/settings/auth")
                                .and_then(Value::as_str)
                                .is_some_and(|a| a == "password");
                        if !has_auth && protocol != "dokodemo-door" {
                            meta.exposed_unauth_ports.push((
                                listen.clone(),
                                port,
                                protocol.clone(),
                            ));
                        }
                    }
                }
            }

            // Stream settings: TLS, REALITY, network
            let stream = inbound.get("streamSettings");
            let security = stream
                .and_then(|s| s.get("security"))
                .and_then(Value::as_str)
                .unwrap_or("none")
                .to_ascii_lowercase();
            let network = stream
                .and_then(|s| s.get("network"))
                .and_then(Value::as_str)
                .unwrap_or("tcp")
                .to_ascii_lowercase();

            if security == "tls" {
                if let Some(tls) = stream.and_then(|s| s.get("tlsSettings")) {
                    check_tls_settings(&tag, tls, lang, report);
                }
            } else if security == "reality" {
                if let Some(reality) = stream.and_then(|s| s.get("realitySettings")) {
                    check_reality_settings(&tag, reality, lang, meta, report);
                } else {
                    report.push(
                        Severity::Error,
                        "config",
                        "config.reality_missing_settings",
                        format!(
                            "{tag}: {}",
                            lang.pick(
                                "security=reality without realitySettings",
                                "security=reality без секции realitySettings"
                            )
                        ),
                    );
                }
            }

            // VLESS Vision & sniffing checks
            if protocol == "vless" {
                let is_tcp_or_raw = matches!(network.as_str(), "tcp" | "raw");
                if is_tcp_or_raw && matches!(security.as_str(), "reality" | "tls") {
                    if let Some(clients) = inbound
                        .pointer("/settings/clients")
                        .and_then(Value::as_array)
                    {
                        let missing_vision = clients.iter().any(|c| {
                            let flow = c.get("flow").and_then(Value::as_str).unwrap_or("");
                            !flow.starts_with("xtls-rprx-vision")
                        });
                        if missing_vision {
                            report.push(
                                Severity::Warning,
                                "config",
                                "config.vless_missing_vision",
                                format!(
                                    "{tag}: {}",
                                    lang.pick(
                                        "VLESS over TCP/TLS/REALITY without xtls-rprx-vision flow",
                                        "VLESS поверх TCP/TLS/REALITY без flow xtls-rprx-vision"
                                    )
                                ),
                            );
                        }
                    }
                }
                let sniffing_enabled = inbound
                    .pointer("/sniffing/enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if !sniffing_enabled {
                    report.push(
                        Severity::Warning,
                        "config",
                        "config.vless_missing_sniffing",
                        format!(
                            "{tag}: {}",
                            lang.pick(
                                "sniffing disabled on VLESS inbound",
                                "sniffing отключён на VLESS inbound"
                            )
                        ),
                    );
                }
            }

            // Shadowsocks weak cipher check
            if protocol == "shadowsocks" {
                if let Some(method) = inbound.pointer("/settings/method").and_then(Value::as_str) {
                    check_ss_cipher(&tag, method, lang, report);
                }
                if let Some(clients) = inbound
                    .pointer("/settings/clients")
                    .and_then(Value::as_array)
                {
                    for c in clients {
                        if let Some(method) = c.get("method").and_then(Value::as_str) {
                            check_ss_cipher(&tag, method, lang, report);
                        }
                    }
                }
            }

            // Fallbacks
            if let Some(fallbacks) = inbound
                .pointer("/settings/fallbacks")
                .and_then(Value::as_array)
            {
                for fb in fallbacks {
                    if let Some(dest) = fb.get("dest") {
                        let dest_str = match dest {
                            Value::String(s) => s.clone(),
                            Value::Number(n) => format!("127.0.0.1:{n}"),
                            _ => continue,
                        };
                        if !dest_str.is_empty() {
                            meta.fallback_targets.push((tag.clone(), dest_str));
                        }
                    }
                }
            }
        }
    }

    // Outbounds weak cipher check
    if let Some(outbounds) = root.get("outbounds").and_then(Value::as_array) {
        for (idx, outbound) in outbounds.iter().enumerate() {
            let tag = outbound
                .get("tag")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| format!("outbound[{idx}]"));
            let protocol = outbound
                .get("protocol")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            if protocol == "shadowsocks" {
                if let Some(servers) = outbound
                    .pointer("/settings/servers")
                    .and_then(Value::as_array)
                {
                    for s in servers {
                        if let Some(method) = s.get("method").and_then(Value::as_str) {
                            check_ss_cipher(&tag, method, lang, report);
                        }
                    }
                }
            }
        }
    }

    // Clash API exposure check
    check_clash_api(root, &bound_ports, lang, report);

    // Policy timeouts check
    check_policy_timeouts(root, lang, report);
}

fn extract_ports(v: &Value) -> Vec<u16> {
    match v {
        Value::Number(n) => n
            .as_u64()
            .and_then(|p| u16::try_from(p).ok())
            .into_iter()
            .collect(),
        Value::String(s) => {
            let mut ports = Vec::new();
            for part in s.split(',') {
                let part = part.trim();
                if let Some((a, b)) = part.split_once('-') {
                    if let (Ok(start), Ok(end)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>())
                    {
                        for p in start..=end.min(start.saturating_add(64)) {
                            ports.push(p);
                        }
                    }
                } else if let Ok(p) = part.parse::<u16>() {
                    ports.push(p);
                }
            }
            ports
        }
        _ => Vec::new(),
    }
}

fn normalize_listen(listen: &str) -> String {
    match listen.trim() {
        "" | "0.0.0.0" | "::" | "[::]" => "0.0.0.0".to_owned(),
        other => other.trim_matches(['[', ']']).to_owned(),
    }
}

pub(crate) fn is_loopback_addr(addr: &str) -> bool {
    let trimmed = addr.trim();
    if let Ok(ip) = trimmed.trim_matches(['[', ']']).parse::<IpAddr>() {
        return ip.is_loopback();
    }
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        return sa.ip().is_loopback();
    }
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Some((host, _)) = trimmed.rsplit_once(':') {
        let host = host.trim().trim_matches(['[', ']']);
        if host.eq_ignore_ascii_case("localhost") {
            return true;
        }
        return host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
    }
    false
}

fn check_tls_settings(tag: &str, tls: &Value, lang: Lang, report: &mut DoctorReport) {
    if let Some(min_ver) = tls.get("minVersion").and_then(Value::as_str) {
        if matches!(min_ver, "1.0" | "1.1" | "TLS1.0" | "TLS1.1") {
            report.push(
                Severity::Warning,
                "config",
                "config.tls_weak_min_version",
                format!(
                    "{tag}: {} ({min_ver})",
                    lang.pick("weak TLS minVersion", "слабая минимальная версия TLS")
                ),
            );
        }
    }
    if let Some(ciphers) = tls.get("cipherSuites").and_then(Value::as_str) {
        let upper = ciphers.to_ascii_uppercase();
        for weak in [
            "RC4", "3DES", "DES", "NULL", "EXPORT", "MD5", "SHA1", "_CBC_",
        ] {
            if upper.contains(weak) {
                report.push(
                    Severity::Warning,
                    "config",
                    "config.tls_weak_cipher",
                    format!(
                        "{tag}: {} ({weak})",
                        lang.pick("weak TLS cipher suite", "слабый шифр TLS")
                    ),
                );
                break;
            }
        }
    }
    if let Some(certs) = tls.get("certificates").and_then(Value::as_array) {
        for cert in certs {
            if let Some(key_file) = cert.get("keyFile").and_then(Value::as_str) {
                if !key_file.is_empty() && !Path::new(key_file).exists() {
                    report.push(
                        Severity::Error,
                        "config",
                        "config.tls_key_missing",
                        format!(
                            "{tag}: {} ({key_file})",
                            lang.pick("TLS keyFile not found", "файл ключа TLS не найден")
                        ),
                    );
                }
            }
            if let Some(cert_file) = cert.get("certificateFile").and_then(Value::as_str) {
                if !cert_file.is_empty() {
                    check_cert_file(tag, cert_file, lang, report);
                }
            }
        }
    }
}

fn check_cert_file(tag: &str, cert_file: &str, lang: Lang, report: &mut DoctorReport) {
    let raw = match std::fs::read(cert_file) {
        Ok(b) => b,
        Err(e) => {
            report.push(
                Severity::Error,
                "config",
                "config.tls_cert_missing",
                format!(
                    "{tag}: {} ({cert_file}: {e})",
                    lang.pick(
                        "TLS certificateFile unreadable",
                        "не удалось прочитать сертификат TLS"
                    )
                ),
            );
            return;
        }
    };
    let ders = match load_cert_ders(&raw) {
        Ok(d) => d,
        Err(e) => {
            report.push(
                Severity::Error,
                "config",
                "config.tls_cert_invalid",
                format!(
                    "{tag}: {} ({cert_file}: {e})",
                    lang.pick("invalid TLS certificate", "некорректный сертификат TLS")
                ),
            );
            return;
        }
    };
    if let Some(leaf_der) = ders.first() {
        check_cert_der_validity(tag, cert_file, leaf_der, lang, report);
    }
}

fn check_cert_der_validity(
    tag: &str,
    label: &str,
    der: &[u8],
    lang: Lang,
    report: &mut DoctorReport,
) {
    let Ok((_, cert)) = X509Certificate::from_der(der) else {
        report.push(
            Severity::Error,
            "config",
            "config.tls_cert_invalid",
            format!(
                "{tag}: {} ({label})",
                lang.pick(
                    "failed to parse X.509 certificate",
                    "ошибка разбора сертификата X.509"
                )
            ),
        );
        return;
    };
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let not_after = cert.validity().not_after.timestamp();
    let not_before = cert.validity().not_before.timestamp();
    if now > not_after {
        report.push(
            Severity::Error,
            "config",
            "config.tls_cert_expired",
            format!(
                "{tag}: {} ({label}, notAfter={})",
                lang.pick(
                    "TLS certificate expired",
                    "срок действия сертификата TLS истёк"
                ),
                cert.validity().not_after
            ),
        );
    } else if now < not_before {
        report.push(
            Severity::Error,
            "config",
            "config.tls_cert_not_yet_valid",
            format!(
                "{tag}: {} ({label}, notBefore={})",
                lang.pick(
                    "TLS certificate not yet valid",
                    "сертификат TLS ещё не вступил в силу"
                ),
                cert.validity().not_before
            ),
        );
    } else if not_after - now < CERT_EXPIRY_WARN_SECS {
        let days = (not_after - now) / 86400;
        report.push(
            Severity::Warning,
            "config",
            "config.tls_cert_expiring",
            format!(
                "{tag}: {} ({label}, remaining={}d)",
                lang.pick(
                    "TLS certificate expiring soon",
                    "срок действия сертификата TLS скоро истекает"
                ),
                days
            ),
        );
    }
}

fn check_reality_settings(
    tag: &str,
    reality: &Value,
    lang: Lang,
    meta: &mut ConfigMeta,
    report: &mut DoctorReport,
) {
    let priv_key = reality
        .get("privateKey")
        .and_then(Value::as_str)
        .unwrap_or("");
    if priv_key.is_empty() {
        report.push(
            Severity::Error,
            "config",
            "config.reality_missing_private_key",
            format!(
                "{tag}: {}",
                lang.pick("REALITY privateKey is empty", "REALITY privateKey не задан")
            ),
        );
    }
    let short_ids = reality.get("shortIds").and_then(Value::as_array);
    if short_ids.is_none_or(|a| a.is_empty()) {
        report.push(
            Severity::Warning,
            "config",
            "config.reality_empty_short_ids",
            format!(
                "{tag}: {}",
                lang.pick("REALITY shortIds is empty", "REALITY shortIds пуст")
            ),
        );
    }
    if let Some(max_diff) = reality.get("maxTimeDiff").and_then(Value::as_u64) {
        if max_diff > 120_000 {
            report.push(
                Severity::Warning,
                "config",
                "config.reality_max_time_diff",
                format!(
                    "{tag}: {} ({max_diff}ms > 120000ms)",
                    lang.pick(
                        "REALITY maxTimeDiff is unusually large",
                        "REALITY maxTimeDiff превышает рекомендуемое значение"
                    )
                ),
            );
        }
    }
    let dest = reality
        .get("dest")
        .or_else(|| reality.get("target"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if dest.is_empty() {
        report.push(
            Severity::Error,
            "config",
            "config.reality_missing_dest",
            format!(
                "{tag}: {}",
                lang.pick(
                    "REALITY dest/target is empty",
                    "REALITY dest/target не задан"
                )
            ),
        );
    } else {
        meta.reality_targets.push((tag.to_owned(), dest.to_owned()));
    }
}

fn check_ss_cipher(tag: &str, method: &str, lang: Lang, report: &mut DoctorReport) {
    let m = method.to_ascii_lowercase();
    if m == "none" || m == "plain" {
        report.push(
            Severity::Error,
            "config",
            "config.ss_cipher_none",
            format!(
                "{tag}: {} ({method})",
                lang.pick(
                    "unencrypted Shadowsocks cipher",
                    "нешифрованный метод Shadowsocks"
                )
            ),
        );
    } else if matches!(
        m.as_str(),
        "rc4-md5"
            | "aes-128-cfb"
            | "aes-192-cfb"
            | "aes-256-cfb"
            | "aes-128-ctr"
            | "aes-192-ctr"
            | "aes-256-ctr"
            | "chacha20"
            | "chacha20-ietf"
            | "bf-cfb"
            | "des-cfb"
            | "camellia-128-cfb"
            | "camellia-256-cfb"
    ) {
        report.push(
            Severity::Warning,
            "config",
            "config.ss_weak_cipher",
            format!(
                "{tag}: {} ({method})",
                lang.pick(
                    "legacy/non-AEAD Shadowsocks cipher",
                    "устаревший не-AEAD шифр Shadowsocks"
                )
            ),
        );
    }
}

fn check_clash_api(
    root: &Value,
    bound_ports: &BTreeMap<(String, u16, String), String>,
    lang: Lang,
    report: &mut DoctorReport,
) {
    let clash = root
        .pointer("/experimental/clash_api")
        .or_else(|| root.pointer("/experimental/clashApi"))
        .or_else(|| root.get("clashApi"))
        .or_else(|| root.get("clash_api"));
    let Some(clash) = clash else {
        return;
    };
    let controller = clash
        .get("external_controller")
        .or_else(|| clash.get("externalController"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if controller.is_empty() {
        return;
    }
    let secret = clash.get("secret").and_then(Value::as_str).unwrap_or("");
    if !is_loopback_addr(controller) {
        if secret.is_empty() {
            report.push(
                Severity::Error,
                "config",
                "config.clash_api_unauthenticated",
                format!(
                    "{}: {controller}",
                    lang.pick(
                        "Clash API bound to non-loopback without secret",
                        "Clash API привязан к внешнему адресу без secret"
                    )
                ),
            );
        } else if secret.len() < 16 {
            report.push(
                Severity::Warning,
                "config",
                "config.clash_api_weak_secret",
                format!(
                    "{}: {controller} (len={})",
                    lang.pick(
                        "Clash API secret shorter than 16 chars on non-loopback",
                        "длина secret Clash API меньше 16 символов на внешнем адресе"
                    ),
                    secret.len()
                ),
            );
        }
    }
    if controller
        .trim()
        .trim_matches(['[', ']'])
        .parse::<IpAddr>()
        .is_err()
    {
        if let Some((host, port_str)) = controller.rsplit_once(':') {
            if let Ok(port) = port_str.parse::<u16>() {
                let norm = normalize_listen(host);
                let conflict_prev = if norm == "0.0.0.0" {
                    bound_ports.iter().find_map(|((_, p, proto), prev)| {
                        (*p == port && proto == "tcp").then_some(prev)
                    })
                } else {
                    bound_ports
                        .get(&(norm, port, "tcp".to_owned()))
                        .or_else(|| {
                            bound_ports.get(&("0.0.0.0".to_owned(), port, "tcp".to_owned()))
                        })
                };
                if let Some(prev) = conflict_prev {
                    report.push(
                        Severity::Error,
                        "config",
                        "config.port_conflict",
                        format!(
                            "{}: clash_api {controller} conflicts with {prev}",
                            lang.pick("port conflict", "конфликт порта")
                        ),
                    );
                }
            }
        }
    }
}

fn check_policy_timeouts(root: &Value, lang: Lang, report: &mut DoctorReport) {
    let Some(levels) = root.pointer("/policy/levels").and_then(Value::as_object) else {
        return;
    };
    for (level, cfg) in levels {
        if let Some(hs) = cfg.get("handshake").and_then(Value::as_u64) {
            if hs == 0 || hs > 30 {
                report.push(
                    Severity::Warning,
                    "config",
                    "config.timeout_handshake",
                    format!(
                        "policy.levels.{level}.handshake={hs}s: {}",
                        lang.pick(
                            "outside recommended range (1..30s)",
                            "вне рекомендуемого диапазона (1..30s)"
                        )
                    ),
                );
            }
        }
        if let Some(idle) = cfg.get("connIdle").and_then(Value::as_u64) {
            if idle < 30 || idle > 3600 {
                report.push(
                    Severity::Warning,
                    "config",
                    "config.timeout_conn_idle",
                    format!(
                        "policy.levels.{level}.connIdle={idle}s: {}",
                        lang.pick(
                            "outside recommended range (30..3600s)",
                            "вне рекомендуемого диапазона (30..3600s)"
                        )
                    ),
                );
            }
        }
        for field in ["uplinkOnly", "downlinkOnly"] {
            if let Some(val) = cfg.get(field).and_then(Value::as_u64) {
                if val > 60 {
                    report.push(
                        Severity::Warning,
                        "config",
                        "config.timeout_half_close",
                        format!(
                            "policy.levels.{level}.{field}={val}s: {}",
                            lang.pick(
                                "exceeds recommended maximum (60s)",
                                "превышает рекомендуемый максимум (60s)"
                            )
                        ),
                    );
                }
            }
        }
    }
}

async fn probe_reality_target(
    tag: &str,
    dest: &str,
    io_timeout: Duration,
    lang: Lang,
    report: &mut DoctorReport,
) {
    let (host, port) = split_host_port(dest, 443);
    let addr_str = format!("{host}:{port}");
    let t0 = Instant::now();
    let resolved = match timeout(io_timeout, tokio::net::lookup_host(&addr_str)).await {
        Ok(Ok(mut addrs)) => match addrs.next() {
            Some(a) => a,
            None => {
                report.push(
                    Severity::Error,
                    "config",
                    "config.reality_dest_dns",
                    format!(
                        "{tag}: {} ({dest})",
                        lang.pick(
                            "REALITY target DNS returned no addresses",
                            "DNS для REALITY target не вернул адресов"
                        )
                    ),
                );
                return;
            }
        },
        Ok(Err(e)) => {
            report.push(
                Severity::Error,
                "config",
                "config.reality_dest_dns",
                format!(
                    "{tag}: {} ({dest}: {e})",
                    lang.pick(
                        "REALITY target DNS resolution failed",
                        "ошибка DNS-разрешения REALITY target"
                    )
                ),
            );
            return;
        }
        Err(_) => {
            report.push(
                Severity::Error,
                "config",
                "config.reality_dest_timeout",
                format!(
                    "{tag}: {} ({dest})",
                    lang.pick(
                        "REALITY target DNS timed out",
                        "таймаут DNS для REALITY target"
                    )
                ),
            );
            return;
        }
    };

    let alpn = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let sni = if host.parse::<IpAddr>().is_ok() {
        None
    } else {
        Some(host.as_str())
    };
    let res = run_single_ping(resolved, sni, &alpn, None, io_timeout).await;
    let rtt_ms = t0.elapsed().as_millis();

    match res {
        Ok(outcome) => {
            evaluate_reality_ping(tag, dest, &outcome, rtt_ms, lang, report);
        }
        Err(e) => {
            report.push(
                Severity::Error,
                "config",
                "config.reality_dest_unreachable",
                format!(
                    "{tag}: {} ({dest}: {e})",
                    lang.pick(
                        "REALITY target TLS handshake failed",
                        "ошибка TLS-рукопожатия с REALITY target"
                    )
                ),
            );
        }
    }
}

fn evaluate_reality_ping(
    tag: &str,
    dest: &str,
    outcome: &PingOutcome,
    rtt_ms: u128,
    lang: Lang,
    report: &mut DoctorReport,
) {
    if !outcome.is_tls13 {
        report.push(
            Severity::Error,
            "config",
            "config.reality_no_tls13",
            format!(
                "{tag}: {dest} {} ({})",
                lang.pick("does not negotiate TLS 1.3", "не поддерживает TLS 1.3"),
                outcome.tls_version
            ),
        );
    }
    if outcome.alpn != "h2" {
        report.push(
            Severity::Warning,
            "config",
            "config.reality_no_h2",
            format!(
                "{tag}: {dest} {} (alpn={})",
                lang.pick(
                    "does not negotiate HTTP/2 (h2)",
                    "не поддерживает HTTP/2 (h2)"
                ),
                outcome.alpn
            ),
        );
    }
    if !outcome.is_pq_kx {
        report.push(
            Severity::Info,
            "config",
            "config.reality_no_pq_kx",
            format!(
                "{tag}: {dest} {} (kx={})",
                lang.pick(
                    "no post-quantum key exchange (X25519MLKEM768)",
                    "нет постквантового обмена ключами (X25519MLKEM768)"
                ),
                outcome.kx_group
            ),
        );
    }
    if rtt_ms > REALITY_LATENCY_WARN_MS {
        report.push(
            Severity::Warning,
            "config",
            "config.reality_high_latency",
            format!(
                "{tag}: {dest} {} ({rtt_ms}ms > {REALITY_LATENCY_WARN_MS}ms)",
                lang.pick(
                    "high REALITY target latency",
                    "высокая задержка до REALITY target"
                )
            ),
        );
    }
    if outcome.is_tls13 {
        report.push(
            Severity::Info,
            "config",
            "config.reality_dest_ok",
            format!(
                "{tag}: {dest} tls={} alpn={} kx={} rtt={}ms",
                outcome.tls_version, outcome.alpn, outcome.kx_group, rtt_ms
            ),
        );
    }
}

async fn check_fallback_target(
    tag: &str,
    dest: &str,
    io_timeout: Duration,
    lang: Lang,
    report: &mut DoctorReport,
) {
    if dest.starts_with('/') || dest.starts_with('@') {
        if dest.starts_with('/') && !Path::new(dest).exists() {
            report.push(
                Severity::Error,
                "webserver",
                "fallback.unix_missing",
                format!(
                    "{tag}: {} ({dest})",
                    lang.pick(
                        "fallback Unix socket not found",
                        "Unix-сокет fallback не найден"
                    )
                ),
            );
        } else {
            report.push(
                Severity::Info,
                "webserver",
                "fallback.unix_ok",
                format!("{tag}: fallback unix={dest}"),
            );
        }
        return;
    }

    let (host, port) = split_host_port(dest, 80);
    let addr = format!("{host}:{port}");
    match timeout(io_timeout, TcpStream::connect(&addr)).await {
        Ok(Ok(_)) => {
            report.push(
                Severity::Info,
                "webserver",
                "fallback.tcp_ok",
                format!(
                    "{tag}: {} ({addr})",
                    lang.pick("fallback target reachable", "цель fallback доступна")
                ),
            );
        }
        Ok(Err(e)) => {
            report.push(
                Severity::Warning,
                "webserver",
                "fallback.tcp_unreachable",
                format!(
                    "{tag}: {} ({addr}: {e})",
                    lang.pick("fallback target unreachable", "цель fallback недоступна")
                ),
            );
        }
        Err(_) => {
            report.push(
                Severity::Warning,
                "webserver",
                "fallback.tcp_timeout",
                format!(
                    "{tag}: {} ({addr})",
                    lang.pick(
                        "fallback target timed out",
                        "таймаут подключения к fallback"
                    )
                ),
            );
        }
    }
}

// ---------------------------------------------------------------------------
// System / OS diagnostics
// ---------------------------------------------------------------------------

fn detect_container_from_signals(
    dockerenv: bool,
    containerenv: bool,
    cgroup: Option<&str>,
) -> bool {
    if dockerenv || containerenv {
        return true;
    }
    if let Some(cg) = cgroup {
        let lower = cg.to_ascii_lowercase();
        if lower.contains("docker")
            || lower.contains("containerd")
            || lower.contains("kubepods")
            || lower.contains("lxc")
        {
            return true;
        }
    }
    false
}

pub(crate) fn is_in_container() -> bool {
    let dockerenv = Path::new("/.dockerenv").exists();
    let containerenv = Path::new("/run/.containerenv").exists();
    let cgroup = std::fs::read_to_string("/proc/1/cgroup").ok();
    detect_container_from_signals(dockerenv, containerenv, cgroup.as_deref())
}

fn evaluate_container_env(in_container: bool, lang: Lang, report: &mut DoctorReport) {
    if in_container {
        report.push(
            Severity::Info,
            "system",
            "system.container_env",
            lang.pick(
                "running inside a container; host-only checks (firewall, web servers, NTP daemon) are adapted",
                "запуск внутри контейнера; хостовые проверки (файрвол, веб-серверы, NTP-демон) адаптированы",
            ),
        );
    }
}

#[derive(Debug, Default)]
struct SysctlSnapshot {
    tcp_congestion_control: Option<String>,
    default_qdisc: Option<String>,
    rmem_max: Option<u64>,
    wmem_max: Option<u64>,
    tcp_fastopen: Option<u64>,
    ip_forward: Option<u64>,
    somaxconn: Option<u64>,
}

fn read_proc_sys(path: &str) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_owned())
}

fn check_sysctl(uses_tun_or_tproxy: bool, lang: Lang, report: &mut DoctorReport) {
    if !cfg!(target_os = "linux") {
        report.push(
            Severity::Info,
            "system",
            "system.sysctl_non_linux",
            lang.pick(
                "Linux /proc/sys sysctl checks skipped on non-Linux host",
                "проверки Linux /proc/sys пропущены на не-Linux системе",
            ),
        );
        return;
    }

    let snap = SysctlSnapshot {
        tcp_congestion_control: read_proc_sys("/proc/sys/net/ipv4/tcp_congestion_control"),
        default_qdisc: read_proc_sys("/proc/sys/net/core/default_qdisc"),
        rmem_max: read_proc_sys("/proc/sys/net/core/rmem_max").and_then(|s| s.parse().ok()),
        wmem_max: read_proc_sys("/proc/sys/net/core/wmem_max").and_then(|s| s.parse().ok()),
        tcp_fastopen: read_proc_sys("/proc/sys/net/ipv4/tcp_fastopen").and_then(|s| s.parse().ok()),
        ip_forward: read_proc_sys("/proc/sys/net/ipv4/ip_forward").and_then(|s| s.parse().ok()),
        somaxconn: read_proc_sys("/proc/sys/net/core/somaxconn").and_then(|s| s.parse().ok()),
    };

    evaluate_sysctl(&snap, uses_tun_or_tproxy, lang, report);
}

fn evaluate_sysctl(
    snap: &SysctlSnapshot,
    uses_tun_or_tproxy: bool,
    lang: Lang,
    report: &mut DoctorReport,
) {
    if let Some(cc) = &snap.tcp_congestion_control {
        if cc != "bbr" {
            report.push(
                Severity::Warning,
                "system",
                "system.tcp_congestion_control",
                format!(
                    "net.ipv4.tcp_congestion_control={cc} ({})",
                    lang.pick("recommended: bbr", "рекомендуется: bbr")
                ),
            );
        } else {
            report.push(
                Severity::Info,
                "system",
                "system.tcp_congestion_control",
                "net.ipv4.tcp_congestion_control=bbr",
            );
            if let Some(qdisc) = &snap.default_qdisc {
                if qdisc != "fq" {
                    report.push(
                        Severity::Warning,
                        "system",
                        "system.default_qdisc",
                        format!(
                            "net.core.default_qdisc={qdisc} ({})",
                            lang.pick("recommended with bbr: fq", "рекомендуется с bbr: fq")
                        ),
                    );
                }
            }
        }
    }

    if let Some(rmem) = snap.rmem_max {
        if rmem < MIN_RMEM_WMEM_BYTES {
            report.push(
                Severity::Warning,
                "system",
                "system.rmem_max",
                format!("net.core.rmem_max={rmem} (< {MIN_RMEM_WMEM_BYTES})"),
            );
        }
    }
    if let Some(wmem) = snap.wmem_max {
        if wmem < MIN_RMEM_WMEM_BYTES {
            report.push(
                Severity::Warning,
                "system",
                "system.wmem_max",
                format!("net.core.wmem_max={wmem} (< {MIN_RMEM_WMEM_BYTES})"),
            );
        }
    }
    if let Some(tfo) = snap.tcp_fastopen {
        if tfo == 0 {
            report.push(
                Severity::Warning,
                "system",
                "system.tcp_fastopen",
                format!(
                    "net.ipv4.tcp_fastopen=0 ({})",
                    lang.pick("recommended: 3", "рекомендуется: 3")
                ),
            );
        }
    }
    if let Some(fwd) = snap.ip_forward {
        if uses_tun_or_tproxy && fwd == 0 {
            report.push(
                Severity::Error,
                "system",
                "system.ip_forward_disabled",
                format!(
                    "net.ipv4.ip_forward=0 ({})",
                    lang.pick(
                        "required for TUN/TPROXY forwarding",
                        "требуется для маршрутизации TUN/TPROXY"
                    )
                ),
            );
        }
    }
    if let Some(somax) = snap.somaxconn {
        if somax < MIN_SOMAXCONN {
            report.push(
                Severity::Warning,
                "system",
                "system.somaxconn",
                format!("net.core.somaxconn={somax} (< {MIN_SOMAXCONN})"),
            );
        }
    }
}

fn check_fd_limits(lang: Lang, report: &mut DoctorReport) {
    #[cfg(unix)]
    {
        let mut rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) };
        if rc == 0 {
            evaluate_fd_limit(rlim.rlim_cur as u64, rlim.rlim_max as u64, lang, report);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (lang, report);
    }
}

fn evaluate_fd_limit(soft: u64, hard: u64, lang: Lang, report: &mut DoctorReport) {
    if soft < FD_ERROR_THRESHOLD {
        report.push(
            Severity::Error,
            "system",
            "system.fd_limit_critical",
            format!(
                "RLIMIT_NOFILE soft={soft} hard={hard} ({})",
                lang.pick("minimum recommended: 65536", "рекомендуемый минимум: 65536")
            ),
        );
    } else if soft < FD_WARN_THRESHOLD {
        report.push(
            Severity::Warning,
            "system",
            "system.fd_limit_low",
            format!(
                "RLIMIT_NOFILE soft={soft} hard={hard} ({})",
                lang.pick("recommended: >= 65536", "рекомендуется: >= 65536")
            ),
        );
    } else {
        report.push(
            Severity::Info,
            "system",
            "system.fd_limit_ok",
            format!("RLIMIT_NOFILE soft={soft} hard={hard}"),
        );
    }
}

const MTU_WARN_THRESHOLD: u32 = 1400;

fn check_ktls(lang: Lang, report: &mut DoctorReport) {
    #[cfg(not(target_os = "linux"))]
    {
        report.push(
            Severity::Info,
            "system",
            "system.ktls_non_linux",
            lang.pick(
                "kTLS check N/A on non-Linux host",
                "проверка kTLS неприменима на не-Linux системе",
            ),
        );
    }
    #[cfg(target_os = "linux")]
    {
        let module_loaded = Path::new("/sys/module/tls").exists()
            || std::fs::read_to_string("/proc/modules")
                .map(|m| m.lines().any(|l| l.starts_with("tls ")))
                .unwrap_or(false);
        let ulp_ok = probe_ktls_ulp();
        evaluate_ktls(module_loaded, ulp_ok, lang, report);
    }
}

#[cfg(target_os = "linux")]
fn probe_ktls_ulp() -> bool {
    const TCP_ULP: libc::c_int = 31;
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return false;
        }
        let ulp = b"tls\0";
        let rc = libc::setsockopt(
            fd,
            libc::SOL_TCP,
            TCP_ULP,
            ulp.as_ptr().cast(),
            ulp.len() as libc::socklen_t,
        );
        libc::close(fd);
        rc == 0
    }
}

fn evaluate_ktls(module_loaded: bool, ulp_ok: bool, lang: Lang, report: &mut DoctorReport) {
    if module_loaded || ulp_ok {
        report.push(
            Severity::Info,
            "system",
            "system.ktls_available",
            lang.pick(
                "kernel TLS (kTLS) offload is available",
                "ядерный TLS (kTLS) offload доступен",
            ),
        );
    } else {
        report.push(
            Severity::Info,
            "system",
            "system.ktls_unavailable",
            lang.pick(
                "kernel TLS (kTLS) module not loaded (optional; enable with: modprobe tls)",
                "модуль kernel TLS (kTLS) не загружен (опционально; включите: modprobe tls)",
            ),
        );
    }
}

fn parse_kernel_major_minor(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.trim().split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor_str = parts.next()?;
    let minor_digits: String = minor_str
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let minor = minor_digits.parse::<u32>().ok()?;
    Some((major, minor))
}

fn check_io_uring(lang: Lang, report: &mut DoctorReport) {
    #[cfg(not(target_os = "linux"))]
    {
        report.push(
            Severity::Info,
            "system",
            "system.io_uring_non_linux",
            lang.pick(
                "io_uring check N/A on non-Linux host",
                "проверка io_uring неприменима на не-Linux системе",
            ),
        );
    }
    #[cfg(target_os = "linux")]
    {
        let release = read_proc_sys("/proc/sys/kernel/osrelease");
        let disabled =
            read_proc_sys("/proc/sys/kernel/io_uring_disabled").and_then(|s| s.parse::<u64>().ok());
        evaluate_io_uring(release.as_deref(), disabled, lang, report);
    }
}

fn evaluate_io_uring(
    kernel_release: Option<&str>,
    io_uring_disabled: Option<u64>,
    lang: Lang,
    report: &mut DoctorReport,
) {
    if let Some(disabled) = io_uring_disabled {
        if disabled >= 2 {
            report.push(
                Severity::Warning,
                "system",
                "system.io_uring_disabled",
                format!(
                    "kernel.io_uring_disabled={disabled} ({})",
                    lang.pick(
                        "io_uring disabled by sysctl",
                        "io_uring отключён через sysctl"
                    )
                ),
            );
            return;
        } else if disabled == 1 {
            report.push(
                Severity::Warning,
                "system",
                "system.io_uring_restricted",
                format!(
                    "kernel.io_uring_disabled=1 ({})",
                    lang.pick(
                        "io_uring disabled for unprivileged processes",
                        "io_uring отключён для непривилегированных процессов"
                    )
                ),
            );
            return;
        }
    }

    if let Some(rel) = kernel_release {
        if let Some((major, minor)) = parse_kernel_major_minor(rel) {
            if (major, minor) < (5, 10) {
                report.push(
                    Severity::Warning,
                    "system",
                    "system.io_uring_old_kernel",
                    format!(
                        "kernel {rel} ({})",
                        lang.pick(
                            "io_uring recommended on Linux >= 5.10",
                            "io_uring рекомендуется на Linux >= 5.10"
                        )
                    ),
                );
                return;
            }
            let disabled_str = match io_uring_disabled {
                Some(v) => v.to_string(),
                None => "unreadable".to_owned(),
            };
            report.push(
                Severity::Info,
                "system",
                "system.io_uring_available",
                format!(
                    "io_uring available (kernel {rel}, kernel.io_uring_disabled={disabled_str})"
                ),
            );
            return;
        }
    }

    report.push(
        Severity::Info,
        "system",
        "system.io_uring_unknown",
        lang.pick(
            "io_uring availability could not be determined",
            "доступность io_uring не удалось определить",
        ),
    );
}

fn check_mtu_pmtu(lang: Lang, report: &mut DoctorReport) {
    #[cfg(not(target_os = "linux"))]
    {
        report.push(
            Severity::Info,
            "system",
            "system.mtu_non_linux",
            lang.pick(
                "Linux interface MTU / PMTU checks skipped on non-Linux host",
                "проверки MTU / PMTU интерфейсов Linux пропущены на не-Linux системе",
            ),
        );
    }
    #[cfg(target_os = "linux")]
    {
        let mut ifaces = Vec::new();
        if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name == "lo" {
                    continue;
                }
                let operstate =
                    std::fs::read_to_string(entry.path().join("operstate")).unwrap_or_default();
                let state = operstate.trim();
                if state == "down" {
                    continue;
                }
                if let Some(mtu) = std::fs::read_to_string(entry.path().join("mtu"))
                    .ok()
                    .and_then(|s| s.trim().parse::<u32>().ok())
                {
                    ifaces.push((name, mtu));
                }
            }
        }
        ifaces.sort_by(|a, b| a.0.cmp(&b.0));
        let ip_no_pmtu_disc =
            read_proc_sys("/proc/sys/net/ipv4/ip_no_pmtu_disc").and_then(|s| s.parse::<u64>().ok());
        evaluate_mtu_pmtu(&ifaces, ip_no_pmtu_disc, lang, report);
    }
}

fn evaluate_mtu_pmtu(
    ifaces: &[(String, u32)],
    ip_no_pmtu_disc: Option<u64>,
    lang: Lang,
    report: &mut DoctorReport,
) {
    if let Some(val) = ip_no_pmtu_disc {
        if val != 0 {
            report.push(
                Severity::Warning,
                "system",
                "system.pmtu_disc_disabled",
                format!(
                    "net.ipv4.ip_no_pmtu_disc={val} ({})",
                    lang.pick(
                        "Path MTU discovery disabled; recommended: 0",
                        "обнаружение Path MTU отключено; рекомендуется: 0"
                    )
                ),
            );
        }
    }

    if ifaces.is_empty() {
        report.push(
            Severity::Info,
            "system",
            "system.mtu_none",
            lang.pick(
                "no active non-loopback network interfaces found",
                "активные не-loopback сетевые интерфейсы не найдены",
            ),
        );
        return;
    }

    let mut any_low = false;
    for (name, mtu) in ifaces {
        if *mtu < MTU_WARN_THRESHOLD {
            any_low = true;
            report.push(
                Severity::Warning,
                "system",
                "system.mtu_low",
                format!(
                    "interface {name} MTU={mtu} (< {MTU_WARN_THRESHOLD}; {})",
                    lang.pick(
                        "PPPoE/tunnel fragmentation risk for QUIC/WireGuard/Hysteria2",
                        "риск фрагментации PPPoE/туннеля для QUIC/WireGuard/Hysteria2"
                    )
                ),
            );
        }
    }
    if !any_low {
        let summary: Vec<String> = ifaces.iter().map(|(n, m)| format!("{n}={m}")).collect();
        report.push(
            Severity::Info,
            "system",
            "system.mtu_ok",
            format!("active interface MTUs ok: {}", summary.join(", ")),
        );
    }
}

async fn check_ntp_sync(
    io_timeout: Duration,
    in_container: bool,
    lang: Lang,
    report: &mut DoctorReport,
) {
    let (timedatectl_out, chronyc_out) = tokio::join!(
        run_cmd_capture(
            "timedatectl",
            &["show", "-p", "NTPSynchronized", "--value"],
            io_timeout,
        ),
        run_cmd_capture("chronyc", &["tracking"], io_timeout),
    );
    if let Some(out) = timedatectl_out {
        let val = out.trim();
        if val == "yes" {
            report.push(
                Severity::Info,
                "system",
                "system.ntp_synced",
                lang.pick(
                    "NTP clock synchronized",
                    "системные часы синхронизированы по NTP",
                ),
            );
        } else if val == "no" {
            report.push(
                Severity::Warning,
                "system",
                "system.ntp_unsynced",
                lang.pick(
                    "NTP clock not synchronized (affects REALITY maxTimeDiff and SS2022)",
                    "системные часы не синхронизированы по NTP (влияет на REALITY maxTimeDiff и SS2022)",
                ),
            );
        }
        return;
    }
    if let Some(out) = chronyc_out {
        if out.contains("Leap status     : Normal") || out.contains("Stratum") {
            report.push(
                Severity::Info,
                "system",
                "system.ntp_synced",
                lang.pick(
                    "NTP clock synchronized (chrony)",
                    "системные часы синхронизированы (chrony)",
                ),
            );
            return;
        }
    }
    if in_container {
        report.push(
            Severity::Info,
            "system",
            "system.ntp_container",
            lang.pick(
                "NTP daemon tools unavailable inside container (clock is shared with host)",
                "инструменты NTP недоступны внутри контейнера (часы общие с хостом)",
            ),
        );
    } else {
        report.push(
            Severity::Info,
            "system",
            "system.ntp_unknown",
            lang.pick(
                "NTP synchronization status unavailable",
                "статус синхронизации NTP недоступен",
            ),
        );
    }
}

async fn check_dns_resolution(io_timeout: Duration, lang: Lang, report: &mut DoctorReport) {
    let t0 = Instant::now();
    match timeout(io_timeout, tokio::net::lookup_host("cloudflare.com:443")).await {
        Ok(Ok(mut addrs)) => {
            let count = addrs.by_ref().count();
            let ms = t0.elapsed().as_millis();
            if count == 0 {
                report.push(
                    Severity::Error,
                    "system",
                    "system.dns_empty",
                    lang.pick(
                        "system DNS returned no records for cloudflare.com",
                        "системный DNS не вернул записей для cloudflare.com",
                    ),
                );
            } else if ms > DNS_LATENCY_WARN_MS {
                report.push(
                    Severity::Warning,
                    "system",
                    "system.dns_slow",
                    format!(
                        "{}: cloudflare.com ({ms}ms > {DNS_LATENCY_WARN_MS}ms)",
                        lang.pick("slow system DNS resolution", "медленное разрешение DNS")
                    ),
                );
            } else {
                report.push(
                    Severity::Info,
                    "system",
                    "system.dns_ok",
                    format!("DNS cloudflare.com resolved ({count} addrs, {ms}ms)"),
                );
            }
        }
        Ok(Err(e)) => {
            report.push(
                Severity::Error,
                "system",
                "system.dns_failed",
                format!(
                    "{}: {e}",
                    lang.pick("system DNS resolution failed", "ошибка системного DNS")
                ),
            );
        }
        Err(_) => {
            report.push(
                Severity::Error,
                "system",
                "system.dns_timeout",
                lang.pick("system DNS resolution timed out", "таймаут системного DNS"),
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Outbound port & reachability matrix probe
// ---------------------------------------------------------------------------

const OUTBOUND_PORT_PROBE_TIMEOUT_MS: u64 = 2500;

#[derive(Debug, Clone)]
struct PortProbeResult {
    port: u16,
    label: &'static str,
    is_uncommon: bool,
    reachable_targets: Vec<String>,
    total_targets: usize,
}

#[derive(Debug, Clone)]
struct OutboundPortMatrix {
    ports: Vec<PortProbeResult>,
    rf_443_reachable: bool,
    global_443_reachable: bool,
}

fn pick_random_high_ports() -> [u16; 2] {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9e37_79b9_7f4a_7c15);
    let mix1 = nanos
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    let mix2 = mix1
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    let p1 = 10000 + ((mix1 >> 16) % 50000) as u16;
    let mut p2 = 10000 + ((mix2 >> 16) % 50000) as u16;
    if p2 == p1 {
        p2 = if p1 < 59999 { p1 + 1 } else { 10000 };
    }
    [p1, p2]
}

async fn check_outbound_ports(io_timeout: Duration, lang: Lang, report: &mut DoctorReport) {
    let probe_timeout = io_timeout.min(Duration::from_millis(OUTBOUND_PORT_PROBE_TIMEOUT_MS));

    let rf_443_targets: &[&str] = &["ya.ru", "vk.com"];
    let global_443_targets: &[&str] =
        &["cloudflare.com", "google.com", "github.com", "discord.com"];

    let [rand_p1, rand_p2] = pick_random_high_ports();

    let port_specs: Vec<(u16, &'static str, bool, Vec<&'static str>)> = vec![
        (
            443,
            "HTTPS",
            false,
            vec![
                "cloudflare.com",
                "google.com",
                "github.com",
                "discord.com",
                "ya.ru",
                "vk.com",
            ],
        ),
        (
            80,
            "HTTP",
            false,
            vec!["cloudflare.com", "google.com", "ya.ru", "portquiz.net"],
        ),
        (
            53,
            "DNS TCP",
            false,
            vec!["1.1.1.1", "8.8.8.8", "77.88.8.8"],
        ),
        (
            8080,
            "alt HTTP",
            true,
            vec!["cloudflare.com", "1.1.1.1", "portquiz.net"],
        ),
        (
            8443,
            "alt HTTPS",
            true,
            vec!["cloudflare.com", "1.1.1.1", "portquiz.net"],
        ),
        (
            8880,
            "CF alt HTTP",
            true,
            vec!["cloudflare.com", "1.0.0.1", "portquiz.net"],
        ),
        (
            2052,
            "CF alt HTTP",
            true,
            vec!["cloudflare.com", "1.0.0.1", "portquiz.net"],
        ),
        (
            2053,
            "CF alt TLS",
            true,
            vec!["cloudflare.com", "1.0.0.1", "portquiz.net"],
        ),
        (
            2082,
            "CF alt HTTP",
            true,
            vec!["cloudflare.com", "1.0.0.1", "portquiz.net"],
        ),
        (
            2083,
            "CF alt TLS",
            true,
            vec!["cloudflare.com", "1.0.0.1", "portquiz.net"],
        ),
        (
            2086,
            "CF alt HTTP",
            true,
            vec!["cloudflare.com", "1.0.0.1", "portquiz.net"],
        ),
        (
            2087,
            "CF alt TLS",
            true,
            vec!["cloudflare.com", "1.0.0.1", "portquiz.net"],
        ),
        (
            2095,
            "CF alt HTTP",
            true,
            vec!["cloudflare.com", "1.0.0.1", "portquiz.net"],
        ),
        (
            2096,
            "CF alt TLS",
            true,
            vec!["cloudflare.com", "1.0.0.1", "portquiz.net"],
        ),
        (rand_p1, "random high", true, vec!["portquiz.net"]),
        (rand_p2, "random high", true, vec!["portquiz.net"]),
    ];

    let port_futs = port_specs
        .into_iter()
        .map(|(port, label, is_uncommon, targets)| async move {
            let total_targets = targets.len();
            let target_futs = targets.into_iter().map(|host| async move {
                let addr = format!("{host}:{port}");
                let ok = matches!(
                    timeout(probe_timeout, TcpStream::connect(&addr)).await,
                    Ok(Ok(_))
                );
                (host, ok)
            });
            let results = join_all(target_futs).await;
            let reachable_targets: Vec<String> = results
                .into_iter()
                .filter_map(|(h, ok)| ok.then(|| h.to_owned()))
                .collect();
            PortProbeResult {
                port,
                label,
                is_uncommon,
                reachable_targets,
                total_targets,
            }
        });

    let ports = join_all(port_futs).await;

    let (rf_443_reachable, global_443_reachable) = ports
        .iter()
        .find(|p| p.port == 443)
        .map(|p| {
            let rf = p
                .reachable_targets
                .iter()
                .any(|t| rf_443_targets.contains(&t.as_str()));
            let global = p
                .reachable_targets
                .iter()
                .any(|t| global_443_targets.contains(&t.as_str()));
            (rf, global)
        })
        .unwrap_or((false, false));

    let matrix = OutboundPortMatrix {
        ports,
        rf_443_reachable,
        global_443_reachable,
    };
    evaluate_outbound_ports(&matrix, lang, report);
}

fn evaluate_outbound_ports(matrix: &OutboundPortMatrix, lang: Lang, report: &mut DoctorReport) {
    let mut uncommon_total = 0usize;
    let mut uncommon_open = 0usize;
    for p in &matrix.ports {
        if p.is_uncommon {
            uncommon_total += 1;
        }
        if !p.reachable_targets.is_empty() {
            if p.is_uncommon {
                uncommon_open += 1;
            }
            report.push(
                Severity::Info,
                "network",
                format!("network.port_{}_open", p.port),
                format!(
                    "port {}/tcp ({}) {}: {}/{} ({})",
                    p.port,
                    p.label,
                    lang.pick("open", "открыт"),
                    p.reachable_targets.len(),
                    p.total_targets,
                    p.reachable_targets.join(", ")
                ),
            );
        } else {
            report.push(
                Severity::Warning,
                "network",
                format!("network.port_{}_blocked", p.port),
                format!(
                    "port {}/tcp ({}) {}: 0/{}",
                    p.port,
                    p.label,
                    lang.pick(
                        "blocked/filtered (all targets failed)",
                        "заблокирован/фильтруется (все цели недоступны)"
                    ),
                    p.total_targets
                ),
            );
        }
    }

    if uncommon_total > 0 && (matrix.rf_443_reachable || matrix.global_443_reachable) {
        if uncommon_open == 0 {
            report.push(
                Severity::Warning,
                "network",
                "network.egress_uncommon_blocked",
                format!(
                    "{} (0/{uncommon_total})",
                    lang.pick(
                        "egress firewall likely blocking non-standard/high TCP ports",
                        "исходящий файрвол, вероятно, блокирует нестандартные/высокие TCP-порты"
                    )
                ),
            );
        } else if uncommon_open < uncommon_total {
            report.push(
                Severity::Info,
                "network",
                "network.egress_uncommon_partial",
                format!(
                    "{} ({uncommon_open}/{uncommon_total})",
                    lang.pick(
                        "non-standard/high TCP ports partially open",
                        "нестандартные/высокие TCP-порты частично открыты"
                    )
                ),
            );
        } else {
            report.push(
                Severity::Info,
                "network",
                "network.egress_uncommon_open",
                format!(
                    "{} ({uncommon_open}/{uncommon_total})",
                    lang.pick(
                        "all tested non-standard/high TCP ports open (no restrictive egress firewall)",
                        "все проверенные нестандартные/высокие TCP-порты открыты (ограничивающего исходящего файрвола нет)"
                    )
                ),
            );
        }
    }

    match (matrix.rf_443_reachable, matrix.global_443_reachable) {
        (true, true) => {
            report.push(
                Severity::Info,
                "network",
                "network.reachability_unrestricted",
                lang.pick(
                    "outbound reachability: unrestricted (both RF and global HTTPS targets reachable)",
                    "исходящая доступность: без ограничений (доступны и РФ, и глобальные HTTPS-цели)",
                ),
            );
        }
        (true, false) => {
            report.push(
                Severity::Warning,
                "network",
                "network.reachability_rf_only",
                lang.pick(
                    "outbound reachability: RF-restricted / DPI network (RF targets reachable, global HTTPS targets blocked)",
                    "исходящая доступность: сеть с ограничениями РФ / DPI (цели РФ доступны, глобальные HTTPS-цели заблокированы)",
                ),
            );
        }
        (false, true) => {
            report.push(
                Severity::Info,
                "network",
                "network.reachability_global_only",
                lang.pick(
                    "outbound reachability: global HTTPS reachable (RF targets unreachable)",
                    "исходящая доступность: глобальный HTTPS доступен (цели РФ недоступны)",
                ),
            );
        }
        (false, false) => {
            report.push(
                Severity::Error,
                "network",
                "network.reachability_offline",
                lang.pick(
                    "outbound reachability: no outbound HTTPS connectivity (both RF and global targets failed)",
                    "исходящая доступность: нет исходящего HTTPS-соединения (недоступны ни РФ, ни глобальные цели)",
                ),
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Firewall diagnostics
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct FirewallState {
    ufw_active: bool,
    firewalld_active: bool,
    nftables_active: bool,
    iptables_active: bool,
}

impl FirewallState {
    fn any_active(&self) -> bool {
        self.ufw_active || self.firewalld_active || self.nftables_active || self.iptables_active
    }

    fn active_names(&self) -> Vec<&'static str> {
        let mut names = Vec::new();
        if self.ufw_active {
            names.push("ufw");
        }
        if self.firewalld_active {
            names.push("firewalld");
        }
        if self.nftables_active {
            names.push("nftables");
        }
        if self.iptables_active {
            names.push("iptables");
        }
        names
    }
}

async fn detect_firewall(io_timeout: Duration) -> FirewallState {
    let (ufw_out, fwd_out, nft_out, ipt_out) = tokio::join!(
        run_cmd_capture("ufw", &["status"], io_timeout),
        run_cmd_capture("firewall-cmd", &["--state"], io_timeout),
        run_cmd_capture("nft", &["list", "ruleset"], io_timeout),
        run_cmd_capture("iptables", &["-S"], io_timeout),
    );

    let mut st = FirewallState::default();

    if let Some(out) = ufw_out {
        if out.to_ascii_lowercase().contains("status: active") {
            st.ufw_active = true;
        }
    }
    if let Some(out) = fwd_out {
        if out.trim().eq_ignore_ascii_case("running") {
            st.firewalld_active = true;
        }
    }
    if let Some(out) = nft_out {
        if out.contains("chain ") {
            st.nftables_active = true;
        }
    }
    if let Some(out) = ipt_out {
        let non_default = out
            .lines()
            .any(|l| l.starts_with("-A ") || (l.starts_with("-P ") && !l.ends_with("ACCEPT")));
        if non_default {
            st.iptables_active = true;
        }
    }

    st
}

async fn check_firewall(
    io_timeout: Duration,
    in_container: bool,
    lang: Lang,
    report: &mut DoctorReport,
) -> bool {
    let st = detect_firewall(io_timeout).await;
    evaluate_firewall(&st, in_container, lang, report);
    st.any_active()
}

fn evaluate_firewall(
    st: &FirewallState,
    in_container: bool,
    lang: Lang,
    report: &mut DoctorReport,
) {
    if !st.any_active() {
        if in_container {
            report.push(
                Severity::Info,
                "firewall",
                "firewall.container_skipped",
                lang.pick(
                    "no firewall detected inside container (managed on host)",
                    "файрвол внутри контейнера не обнаружен (управляется на хосте)",
                ),
            );
        } else {
            report.push(
                Severity::Warning,
                "firewall",
                "firewall.none_active",
                lang.pick(
                    "no active firewall detected (ufw/nftables/iptables/firewalld)",
                    "активный файрвол не обнаружен (ufw/nftables/iptables/firewalld)",
                ),
            );
        }
    } else {
        report.push(
            Severity::Info,
            "firewall",
            "firewall.active",
            format!(
                "{}: {}",
                lang.pick("active firewall", "активный файрвол"),
                st.active_names().join(", ")
            ),
        );
    }
}

fn check_listening_exposure(
    meta: &ConfigMeta,
    fw_active: bool,
    lang: Lang,
    report: &mut DoctorReport,
) {
    for (listen, port, proto) in &meta.exposed_unauth_ports {
        let sev = if fw_active {
            Severity::Warning
        } else {
            Severity::Error
        };
        report.push(
            sev,
            "firewall",
            "firewall.exposed_unauth_inbound",
            format!(
                "{}: {proto} on {listen}:{port}",
                lang.pick(
                    "unauthenticated proxy inbound bound to non-loopback",
                    "прокси inbound без аутентификации привязан к внешнему адресу"
                )
            ),
        );
    }
}

// ---------------------------------------------------------------------------
// Web-server / reverse proxy diagnostics
// ---------------------------------------------------------------------------

async fn check_web_servers(
    meta: &ConfigMeta,
    io_timeout: Duration,
    in_container: bool,
    lang: Lang,
    report: &mut DoctorReport,
) {
    let (detected, occupied_ports) = tokio::join!(
        detect_web_server_processes(io_timeout),
        detect_listening_web_ports(io_timeout),
    );
    if detected.is_empty() {
        if in_container {
            report.push(
                Severity::Info,
                "webserver",
                "webserver.container_skipped",
                lang.pick(
                    "no web-server process detected inside container (host web servers are not visible)",
                    "процессы веб-серверов внутри контейнера не обнаружены (веб-серверы хоста не видны)",
                ),
            );
        } else {
            report.push(
                Severity::Info,
                "webserver",
                "webserver.none_detected",
                lang.pick(
                    "no local web-server process detected (nginx/caddy/apache/haproxy)",
                    "локальные процессы веб-серверов не обнаружены (nginx/caddy/apache/haproxy)",
                ),
            );
        }
    } else {
        report.push(
            Severity::Info,
            "webserver",
            "webserver.detected",
            format!(
                "{}: {}",
                lang.pick(
                    "detected web-server processes",
                    "обнаружены процессы веб-серверов"
                ),
                detected.join(", ")
            ),
        );
    }

    // Check port 80/443 bindings via ss or lsof
    for (listen, port, proto) in &meta.inbound_ports {
        if (*port == 80 || *port == 443) && occupied_ports.contains(port) {
            report.push(
                Severity::Warning,
                "webserver",
                "webserver.port_occupied",
                format!(
                    "{}: {listen}:{port} ({proto})",
                    lang.pick(
                        "port already bound by another process",
                        "порт уже занят другим процессом"
                    )
                ),
            );
        }
    }
}

async fn detect_web_server_processes(io_timeout: Duration) -> Vec<String> {
    let targets = ["nginx", "caddy", "apache2", "httpd", "haproxy"];
    let mut found = HashSet::new();

    if let Some(out) = run_cmd_capture("ps", &["-eo", "comm="], io_timeout).await {
        for line in out.lines() {
            let name = line
                .trim()
                .rsplit('/')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            for &t in &targets {
                if name == t {
                    found.insert(t.to_owned());
                }
            }
        }
    }

    let mut list: Vec<String> = found.into_iter().collect();
    list.sort();
    list
}

async fn detect_listening_web_ports(io_timeout: Duration) -> HashSet<u16> {
    let mut ports = HashSet::new();
    if let Some(out) = run_cmd_capture("ss", &["-tlnH"], io_timeout).await {
        for line in out.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if let Some(local) = cols.get(3) {
                if let Some((_, p)) = local.rsplit_once(':') {
                    if let Ok(port) = p.parse::<u16>() {
                        if port == 80 || port == 443 {
                            ports.insert(port);
                        }
                    }
                }
            }
        }
    }
    ports
}

async fn run_cmd_capture(program: &str, args: &[&str], io_timeout: Duration) -> Option<String> {
    let mut cmd = Command::new(program);
    cmd.args(args).stdin(Stdio::null()).kill_on_drop(true);
    let output = timeout(io_timeout, cmd.output()).await.ok()?.ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    if output.status.success() || !stdout.is_empty() {
        Some(stdout)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// xrust probe <host:port>
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ProbeOptions {
    pub target: String,
    pub sni: Option<String>,
    pub alpn: Vec<Vec<u8>>,
    pub timeout_secs: u64,
    pub json: bool,
    pub lang: Lang,
}

pub fn parse_probe_args(args: &[String]) -> Result<ProbeOptions> {
    let mut target: Option<String> = None;
    let mut sni: Option<String> = None;
    let mut alpn = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let mut timeout_secs = 5u64;
    let mut json = false;
    let mut lang = Lang::En;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-h" | "--help" | "help" => {
                println!("{}", probe_help());
                std::process::exit(0);
            }
            "--sni" | "-sni" => {
                i += 1;
                sni = Some(args.get(i).context("missing value for --sni")?.clone());
            }
            "--alpn" | "-alpn" => {
                i += 1;
                let val = args.get(i).context("missing value for --alpn")?;
                alpn = val
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(|s| s.as_bytes().to_vec())
                    .collect();
            }
            "--timeout" | "-timeout" => {
                i += 1;
                let val = args.get(i).context("missing value for --timeout")?;
                timeout_secs = val.parse().context("invalid --timeout value")?;
            }
            "--json" | "-json" => json = true,
            "--lang" | "-lang" => {
                i += 1;
                let val = args.get(i).context("missing value for --lang")?;
                lang = Lang::parse(val)?;
            }
            _ => {
                if let Some(val) = arg
                    .strip_prefix("--sni=")
                    .or_else(|| arg.strip_prefix("-sni="))
                {
                    sni = Some(val.to_owned());
                } else if let Some(val) = arg
                    .strip_prefix("--lang=")
                    .or_else(|| arg.strip_prefix("-lang="))
                {
                    lang = Lang::parse(val)?;
                } else if let Some(val) = arg
                    .strip_prefix("--timeout=")
                    .or_else(|| arg.strip_prefix("-timeout="))
                {
                    timeout_secs = val.parse().context("invalid --timeout value")?;
                } else if arg.starts_with('-') {
                    bail!("unsupported probe argument: {arg}");
                } else if target.is_none() {
                    target = Some(arg.to_owned());
                } else {
                    bail!("unexpected probe argument: {arg}");
                }
            }
        }
        i += 1;
    }

    let target = target.context("missing <host:port> argument for probe")?;
    Ok(ProbeOptions {
        target,
        sni,
        alpn,
        timeout_secs: timeout_secs.max(1),
        json,
        lang,
    })
}

pub async fn run_probe(args: &[String]) -> Result<()> {
    let opts = parse_probe_args(args)?;
    let report = execute_probe(&opts).await;
    if opts.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", format_probe_text(&report, opts.lang));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct ProbeReport {
    pub target: String,
    pub resolved_addrs: Vec<String>,
    pub dns_ms: Option<u128>,
    pub tcp_ms: Option<u128>,
    pub tls_ms: Option<u128>,
    pub tls_version: Option<String>,
    pub cipher_suite: Option<String>,
    pub kx_group: Option<String>,
    pub is_pq_kx: bool,
    pub alpn: Option<String>,
    pub reality_suitable: bool,
    pub findings: Vec<Finding>,
}

pub async fn execute_probe(opts: &ProbeOptions) -> ProbeReport {
    let (host, port) = split_host_port(&opts.target, 443);
    let addr_str = format!("{host}:{port}");
    let io_timeout = Duration::from_secs(opts.timeout_secs);

    let mut report = ProbeReport {
        target: addr_str.clone(),
        resolved_addrs: Vec::new(),
        dns_ms: None,
        tcp_ms: None,
        tls_ms: None,
        tls_version: None,
        cipher_suite: None,
        kx_group: None,
        is_pq_kx: false,
        alpn: None,
        reality_suitable: false,
        findings: Vec::new(),
    };

    // 1. DNS
    let t_dns = Instant::now();
    let addrs: Vec<SocketAddr> = match timeout(io_timeout, tokio::net::lookup_host(&addr_str)).await
    {
        Ok(Ok(iter)) => iter.collect(),
        Ok(Err(e)) => {
            report.findings.push(Finding {
                severity: Severity::Error,
                category: "probe".to_owned(),
                code: "probe.dns_failed".to_owned(),
                message: format!(
                    "{}: {addr_str} ({e})",
                    opts.lang
                        .pick("DNS resolution failed", "ошибка DNS-разрешения")
                ),
            });
            return report;
        }
        Err(_) => {
            report.findings.push(Finding {
                severity: Severity::Error,
                category: "probe".to_owned(),
                code: "probe.dns_timeout".to_owned(),
                message: format!(
                    "{}: {addr_str}",
                    opts.lang
                        .pick("DNS resolution timed out", "таймаут DNS-разрешения")
                ),
            });
            return report;
        }
    };
    let dns_ms = t_dns.elapsed().as_millis();
    report.dns_ms = Some(dns_ms);
    report.resolved_addrs = addrs.iter().map(ToString::to_string).collect();
    let Some(&connect_addr) = addrs.first() else {
        report.findings.push(Finding {
            severity: Severity::Error,
            category: "probe".to_owned(),
            code: "probe.dns_empty".to_owned(),
            message: format!(
                "{}: {addr_str}",
                opts.lang
                    .pick("DNS returned no addresses", "DNS не вернул адресов")
            ),
        });
        return report;
    };
    report.findings.push(Finding {
        severity: Severity::Info,
        category: "probe".to_owned(),
        code: "probe.dns_ok".to_owned(),
        message: format!("dns={connect_addr} count={} rtt={dns_ms}ms", addrs.len()),
    });

    // 2. TCP connect RTT
    let t_tcp = Instant::now();
    match timeout(io_timeout, TcpStream::connect(connect_addr)).await {
        Ok(Ok(_)) => {
            let tcp_ms = t_tcp.elapsed().as_millis();
            report.tcp_ms = Some(tcp_ms);
            report.findings.push(Finding {
                severity: Severity::Info,
                category: "probe".to_owned(),
                code: "probe.tcp_ok".to_owned(),
                message: format!("tcp={connect_addr} rtt={tcp_ms}ms"),
            });
            if tcp_ms > REALITY_LATENCY_WARN_MS {
                report.findings.push(Finding {
                    severity: Severity::Warning,
                    category: "probe".to_owned(),
                    code: "probe.tcp_high_latency".to_owned(),
                    message: format!(
                        "{}: {tcp_ms}ms > {REALITY_LATENCY_WARN_MS}ms",
                        opts.lang.pick("high TCP latency", "высокая задержка TCP")
                    ),
                });
            }
        }
        Ok(Err(e)) => {
            report.findings.push(Finding {
                severity: Severity::Error,
                category: "probe".to_owned(),
                code: "probe.tcp_failed".to_owned(),
                message: format!(
                    "{}: {connect_addr} ({e})",
                    opts.lang
                        .pick("TCP connect failed", "ошибка подключения TCP")
                ),
            });
            return report;
        }
        Err(_) => {
            report.findings.push(Finding {
                severity: Severity::Error,
                category: "probe".to_owned(),
                code: "probe.tcp_timeout".to_owned(),
                message: format!(
                    "{}: {connect_addr}",
                    opts.lang
                        .pick("TCP connect timed out", "таймаут подключения TCP")
                ),
            });
            return report;
        }
    }

    // 3. TLS handshake
    let sni_owned = opts
        .sni
        .clone()
        .or_else(|| (host.parse::<IpAddr>().is_err()).then_some(host.clone()));
    let t_tls = Instant::now();
    match run_single_ping(
        connect_addr,
        sni_owned.as_deref(),
        &opts.alpn,
        None,
        io_timeout,
    )
    .await
    {
        Ok(outcome) => {
            let tls_ms = t_tls.elapsed().as_millis();
            report.tls_ms = Some(tls_ms);
            report.tls_version = Some(outcome.tls_version.clone());
            report.cipher_suite = Some(outcome.cipher_suite.clone());
            report.kx_group = Some(outcome.kx_group.clone());
            report.is_pq_kx = outcome.is_pq_kx;
            report.alpn = Some(outcome.alpn.clone());
            report.reality_suitable = outcome.is_tls13 && outcome.alpn == "h2";

            report.findings.push(Finding {
                severity: Severity::Info,
                category: "probe".to_owned(),
                code: "probe.tls_ok".to_owned(),
                message: format!(
                    "tls={} cipher={} kx={} alpn={} rtt={tls_ms}ms",
                    outcome.tls_version, outcome.cipher_suite, outcome.kx_group, outcome.alpn
                ),
            });
            if !outcome.is_tls13 {
                report.findings.push(Finding {
                    severity: Severity::Error,
                    category: "probe".to_owned(),
                    code: "probe.no_tls13".to_owned(),
                    message: opts
                        .lang
                        .pick("TLS 1.3 not negotiated", "TLS 1.3 не согласован")
                        .to_owned(),
                });
            }
            if outcome.alpn != "h2" {
                report.findings.push(Finding {
                    severity: Severity::Warning,
                    category: "probe".to_owned(),
                    code: "probe.no_h2".to_owned(),
                    message: format!(
                        "{} (alpn={})",
                        opts.lang
                            .pick("HTTP/2 (h2) not negotiated", "HTTP/2 (h2) не согласован"),
                        outcome.alpn
                    ),
                });
            }
            if !outcome.is_pq_kx {
                report.findings.push(Finding {
                    severity: Severity::Info,
                    category: "probe".to_owned(),
                    code: "probe.no_pq_kx".to_owned(),
                    message: format!(
                        "{} (kx={})",
                        opts.lang.pick(
                            "post-quantum KX (X25519MLKEM768) not negotiated",
                            "постквантовый KX (X25519MLKEM768) не согласован"
                        ),
                        outcome.kx_group
                    ),
                });
            }
        }
        Err(e) => {
            report.findings.push(Finding {
                severity: Severity::Error,
                category: "probe".to_owned(),
                code: "probe.tls_failed".to_owned(),
                message: format!(
                    "{}: {e}",
                    opts.lang
                        .pick("TLS handshake failed", "ошибка TLS-рукопожатия")
                ),
            });
        }
    }

    report
}

fn format_probe_text(report: &ProbeReport, lang: Lang) -> String {
    let mut out = String::new();
    for f in &report.findings {
        let _ = writeln!(
            &mut out,
            "{} [probe] {}: {}",
            f.severity.tag(),
            f.code,
            f.message
        );
    }
    let verdict = if report.reality_suitable {
        lang.pick("reality_suitable=true", "reality_suitable=true")
    } else {
        lang.pick("reality_suitable=false", "reality_suitable=false")
    };
    let _ = writeln!(
        &mut out,
        "[Info] [probe] target={} {verdict}",
        report.target
    );
    out
}

fn split_host_port(input: &str, default_port: u16) -> (String, u16) {
    let trimmed = input.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((host, after)) = rest.split_once(']') {
            let port = after
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(default_port);
            return (host.to_owned(), port);
        }
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        if !host.contains(':') {
            if let Ok(port) = port_str.parse::<u16>() {
                return (host.to_owned(), port);
            }
        }
    }
    (trimmed.to_owned(), default_port)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn has_cyrillic(s: &str) -> bool {
        s.chars().any(|c| ('\u{0400}'..='\u{04FF}').contains(&c))
    }

    #[test]
    fn doctor_config_detects_port_conflict_weak_cipher_clash_api_and_vless_warnings() {
        let cfg = json!({
            "inbounds": [
                {
                    "tag": "vless-in",
                    "listen": "0.0.0.0",
                    "port": 443,
                    "protocol": "vless",
                    "settings": {
                        "clients": [{"id": "00000000-0000-0000-0000-000000000001"}]
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "reality",
                        "realitySettings": {
                            "dest": "example.com:443",
                            "privateKey": "",
                            "shortIds": [],
                            "maxTimeDiff": 300000
                        }
                    }
                },
                {
                    "tag": "ss-in",
                    "listen": "0.0.0.0",
                    "port": 443,
                    "protocol": "shadowsocks",
                    "settings": {
                        "method": "rc4-md5",
                        "password": "secret"
                    }
                }
            ],
            "experimental": {
                "clash_api": {
                    "external_controller": "0.0.0.0:9090"
                }
            },
            "policy": {
                "levels": {
                    "0": {
                        "handshake": 0,
                        "connIdle": 10,
                        "uplinkOnly": 120
                    }
                }
            }
        });

        let mut meta = ConfigMeta::default();
        let mut report = DoctorReport::new();
        analyze_config_value(&cfg, Lang::En, &mut meta, &mut report);

        let codes: HashSet<&str> = report.findings.iter().map(|f| f.code.as_str()).collect();
        assert!(codes.contains("config.port_conflict"), "{codes:?}");
        assert!(codes.contains("config.vless_missing_vision"), "{codes:?}");
        assert!(codes.contains("config.vless_missing_sniffing"), "{codes:?}");
        assert!(
            codes.contains("config.reality_missing_private_key"),
            "{codes:?}"
        );
        assert!(
            codes.contains("config.reality_empty_short_ids"),
            "{codes:?}"
        );
        assert!(codes.contains("config.reality_max_time_diff"), "{codes:?}");
        assert!(codes.contains("config.ss_weak_cipher"), "{codes:?}");
        assert!(
            codes.contains("config.clash_api_unauthenticated"),
            "{codes:?}"
        );
        assert!(codes.contains("config.timeout_handshake"), "{codes:?}");
        assert!(codes.contains("config.timeout_conn_idle"), "{codes:?}");
        assert!(codes.contains("config.timeout_half_close"), "{codes:?}");

        let text = report.format_text(Lang::En);
        assert!(
            !has_cyrillic(&text),
            "English output must not contain Cyrillic: {text}"
        );
        assert!(text.contains("[Error]"));
        assert!(text.contains("[Warning]"));
        assert!(text.contains("[Info]"));
    }

    #[test]
    fn doctor_firewall_warns_when_none_active() {
        let mut report = DoctorReport::new();
        evaluate_firewall(&FirewallState::default(), false, Lang::En, &mut report);
        assert_eq!(report.warnings, 1);
        assert_eq!(report.findings[0].severity, Severity::Warning);
        assert_eq!(report.findings[0].code, "firewall.none_active");

        let mut container_report = DoctorReport::new();
        evaluate_firewall(
            &FirewallState::default(),
            true,
            Lang::En,
            &mut container_report,
        );
        assert_eq!(container_report.warnings, 0);
        assert_eq!(container_report.findings[0].severity, Severity::Info);
        assert_eq!(
            container_report.findings[0].code,
            "firewall.container_skipped"
        );

        let mut active_report = DoctorReport::new();
        evaluate_firewall(
            &FirewallState {
                ufw_active: true,
                ..Default::default()
            },
            false,
            Lang::En,
            &mut active_report,
        );
        assert_eq!(active_report.warnings, 0);
        assert_eq!(active_report.findings[0].severity, Severity::Info);
    }

    #[test]
    fn doctor_sysctl_and_fd_limit_evaluation() {
        let snap = SysctlSnapshot {
            tcp_congestion_control: Some("cubic".to_owned()),
            default_qdisc: Some("pfifo_fast".to_owned()),
            rmem_max: Some(212_992),
            wmem_max: Some(212_992),
            tcp_fastopen: Some(0),
            ip_forward: Some(0),
            somaxconn: Some(128),
        };
        let mut report = DoctorReport::new();
        evaluate_sysctl(&snap, true, Lang::En, &mut report);
        let codes: HashSet<&str> = report.findings.iter().map(|f| f.code.as_str()).collect();
        assert!(codes.contains("system.tcp_congestion_control"));
        assert!(codes.contains("system.rmem_max"));
        assert!(codes.contains("system.wmem_max"));
        assert!(codes.contains("system.tcp_fastopen"));
        assert!(codes.contains("system.ip_forward_disabled"));
        assert!(codes.contains("system.somaxconn"));
        assert_eq!(report.errors, 1);

        let mut fd_err = DoctorReport::new();
        evaluate_fd_limit(1024, 4096, Lang::En, &mut fd_err);
        assert_eq!(fd_err.errors, 1);

        let mut fd_warn = DoctorReport::new();
        evaluate_fd_limit(8192, 65536, Lang::En, &mut fd_warn);
        assert_eq!(fd_warn.warnings, 1);

        let mut fd_ok = DoctorReport::new();
        evaluate_fd_limit(65536, 1_048_576, Lang::En, &mut fd_ok);
        assert_eq!(fd_ok.infos, 1);
    }

    #[test]
    fn doctor_ru_lang_and_json_output() {
        let mut report = DoctorReport::new();
        evaluate_firewall(&FirewallState::default(), false, Lang::Ru, &mut report);
        let ru_text = report.format_text(Lang::Ru);
        assert!(ru_text.contains("[Warning] [doctor/firewall] firewall.none_active:"));
        assert!(has_cyrillic(&ru_text));

        let json_str = report.format_json().unwrap();
        let parsed: Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(parsed["warnings"], 1);
        assert_eq!(parsed["findings"][0]["code"], "firewall.none_active");
    }

    #[test]
    fn doctor_split_host_port_and_loopback() {
        assert_eq!(
            split_host_port("example.com", 443),
            ("example.com".to_owned(), 443)
        );
        assert_eq!(
            split_host_port("example.com:8443", 443),
            ("example.com".to_owned(), 8443)
        );
        assert_eq!(split_host_port("[::1]:443", 443), ("::1".to_owned(), 443));
        assert!(is_loopback_addr("::1"));
        assert!(is_loopback_addr("[::1]"));
        assert!(is_loopback_addr("[::1]:443"));
        assert!(is_loopback_addr("[::1]:9090"));
        assert!(is_loopback_addr("127.0.0.1"));
        assert!(is_loopback_addr("127.0.0.1:443"));
        assert!(is_loopback_addr("127.0.0.1:9090"));
        assert!(is_loopback_addr("localhost"));
        assert!(is_loopback_addr("localhost:443"));
        assert!(is_loopback_addr("LOCALHOST:9090"));
        assert!(!is_loopback_addr("0.0.0.0"));
        assert!(!is_loopback_addr("0.0.0.0:9090"));
        assert!(!is_loopback_addr("::"));
        assert!(!is_loopback_addr("[::]:443"));
    }

    #[test]
    fn doctor_symmetric_wildcard_port_conflict() {
        // Specific listen before wildcard must be detected just like wildcard before specific.
        let cfg_specific_first = json!({
            "inbounds": [
                {
                    "tag": "local-in",
                    "listen": "127.0.0.1",
                    "port": 443,
                    "protocol": "vless",
                    "sniffing": { "enabled": true }
                },
                {
                    "tag": "wild-in",
                    "listen": "0.0.0.0",
                    "port": 443,
                    "protocol": "trojan"
                }
            ]
        });
        let mut meta = ConfigMeta::default();
        let mut report = DoctorReport::new();
        analyze_config_value(&cfg_specific_first, Lang::En, &mut meta, &mut report);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.code == "config.port_conflict"),
            "expected symmetric wildcard port conflict, got: {:?}",
            report.findings
        );

        let cfg_wild_first = json!({
            "inbounds": [
                {
                    "tag": "wild-in",
                    "listen": "0.0.0.0",
                    "port": 443,
                    "protocol": "trojan"
                },
                {
                    "tag": "local-in",
                    "listen": "127.0.0.1",
                    "port": 443,
                    "protocol": "vless",
                    "sniffing": { "enabled": true }
                }
            ]
        });
        let mut meta2 = ConfigMeta::default();
        let mut report2 = DoctorReport::new();
        analyze_config_value(&cfg_wild_first, Lang::En, &mut meta2, &mut report2);
        assert!(
            report2
                .findings
                .iter()
                .any(|f| f.code == "config.port_conflict"),
            "expected wildcard-first port conflict, got: {:?}",
            report2.findings
        );

        // IPv6 loopback followed by IPv6 wildcard (:: normalizes to 0.0.0.0)
        let cfg_v6_symmetric = json!({
            "inbounds": [
                {
                    "tag": "v6-local",
                    "listen": "::1",
                    "port": 8443,
                    "protocol": "trojan"
                },
                {
                    "tag": "v6-wild",
                    "listen": "::",
                    "port": 8443,
                    "protocol": "trojan"
                }
            ]
        });
        let mut meta3 = ConfigMeta::default();
        let mut report3 = DoctorReport::new();
        analyze_config_value(&cfg_v6_symmetric, Lang::En, &mut meta3, &mut report3);
        assert!(
            report3
                .findings
                .iter()
                .any(|f| f.code == "config.port_conflict"),
            "expected IPv6 symmetric wildcard conflict, got: {:?}",
            report3.findings
        );
    }

    #[test]
    fn doctor_udp_protocol_family_classification() {
        // TCP 443 + MASQUE/TUIC5/ShadowQUIC UDP 443 should NOT conflict with TCP.
        for udp_proto in ["masque", "tuic5", "shadowquic"] {
            let cfg_ok = json!({
                "inbounds": [
                    {
                        "tag": "tcp-in",
                        "listen": "0.0.0.0",
                        "port": 443,
                        "protocol": "trojan"
                    },
                    {
                        "tag": "udp-in",
                        "listen": "0.0.0.0",
                        "port": 443,
                        "protocol": udp_proto
                    }
                ]
            });
            let mut meta = ConfigMeta::default();
            let mut report = DoctorReport::new();
            analyze_config_value(&cfg_ok, Lang::En, &mut meta, &mut report);
            assert!(
                !report
                    .findings
                    .iter()
                    .any(|f| f.code == "config.port_conflict"),
                "TCP 443 + {udp_proto} UDP 443 must not conflict, got: {:?}",
                report.findings
            );
        }

        // Hysteria2 UDP 443 + MASQUE/TUIC5/ShadowQUIC UDP 443 MUST conflict.
        for udp_proto in ["masque", "tuic5", "shadowquic"] {
            let cfg_conflict = json!({
                "inbounds": [
                    {
                        "tag": "hy2-in",
                        "listen": "0.0.0.0",
                        "port": 443,
                        "protocol": "hysteria2"
                    },
                    {
                        "tag": "udp-in",
                        "listen": "0.0.0.0",
                        "port": 443,
                        "protocol": udp_proto
                    }
                ]
            });
            let mut meta = ConfigMeta::default();
            let mut report = DoctorReport::new();
            analyze_config_value(&cfg_conflict, Lang::En, &mut meta, &mut report);
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.code == "config.port_conflict"),
                "hysteria2 UDP 443 + {udp_proto} UDP 443 must conflict, got: {:?}",
                report.findings
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn doctor_run_cmd_capture_enforces_timeout() {
        let start = Instant::now();
        let out = run_cmd_capture("sleep", &["10"], Duration::from_millis(100)).await;
        assert!(out.is_none());
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "run_cmd_capture did not respect timeout: {:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn doctor_offline_runs_cleanly_without_config() {
        let opts = DoctorOptions {
            config_path: None,
            json: false,
            lang: Lang::En,
            offline: true,
            timeout_secs: 2,
        };
        let report = execute_doctor(&opts).await;
        let text = report.format_text(Lang::En);
        assert!(!has_cyrillic(&text));
        assert!(text.contains("[Info] [doctor] summary:"));
    }

    #[test]
    fn evaluate_ktls_reports_available_and_unavailable() {
        let mut r_ok = DoctorReport::new();
        evaluate_ktls(true, false, Lang::En, &mut r_ok);
        assert!(
            r_ok.findings
                .iter()
                .any(|f| f.code == "system.ktls_available")
        );

        let mut r_no = DoctorReport::new();
        evaluate_ktls(false, false, Lang::En, &mut r_no);
        assert!(
            r_no.findings
                .iter()
                .any(|f| f.code == "system.ktls_unavailable")
        );
    }

    #[test]
    fn evaluate_io_uring_checks_disabled_and_kernel_version() {
        assert_eq!(parse_kernel_major_minor("6.8.0-45-generic"), Some((6, 8)));
        assert_eq!(parse_kernel_major_minor("5.4.12-lts"), Some((5, 4)));

        let mut r_ok = DoctorReport::new();
        evaluate_io_uring(Some("6.6.12"), Some(0), Lang::En, &mut r_ok);
        assert!(
            r_ok.findings
                .iter()
                .any(|f| f.code == "system.io_uring_available")
        );

        let mut r_dis = DoctorReport::new();
        evaluate_io_uring(Some("6.6.12"), Some(2), Lang::En, &mut r_dis);
        assert!(
            r_dis
                .findings
                .iter()
                .any(|f| f.code == "system.io_uring_disabled")
        );
        assert_eq!(r_dis.warnings, 1);

        let mut r_old = DoctorReport::new();
        evaluate_io_uring(Some("5.4.0"), Some(0), Lang::En, &mut r_old);
        assert!(
            r_old
                .findings
                .iter()
                .any(|f| f.code == "system.io_uring_old_kernel")
        );
        assert_eq!(r_old.warnings, 1);
    }

    #[test]
    fn evaluate_mtu_pmtu_warns_on_low_mtu_and_disabled_pmtu() {
        let mut r_warn = DoctorReport::new();
        let ifaces = vec![("eth0".to_owned(), 1500), ("ppp0".to_owned(), 1380)];
        evaluate_mtu_pmtu(&ifaces, Some(1), Lang::En, &mut r_warn);
        assert!(r_warn.findings.iter().any(|f| f.code == "system.mtu_low"));
        assert!(
            r_warn
                .findings
                .iter()
                .any(|f| f.code == "system.pmtu_disc_disabled")
        );
        assert_eq!(r_warn.warnings, 2);

        let mut r_ok = DoctorReport::new();
        let ok_ifaces = vec![("eth0".to_owned(), 1500)];
        evaluate_mtu_pmtu(&ok_ifaces, Some(0), Lang::En, &mut r_ok);
        assert!(r_ok.findings.iter().any(|f| f.code == "system.mtu_ok"));
        assert_eq!(r_ok.warnings, 0);
    }

    #[test]
    fn evaluate_container_env_and_signals() {
        assert!(detect_container_from_signals(true, false, None));
        assert!(detect_container_from_signals(false, true, None));
        assert!(detect_container_from_signals(
            false,
            false,
            Some("0::/system.slice/docker-abc.scope")
        ));
        assert!(detect_container_from_signals(
            false,
            false,
            Some("12:pids:/kubepods/burstable/pod123")
        ));
        assert!(detect_container_from_signals(
            false,
            false,
            Some("0::/lxc.payload.ct1")
        ));
        assert!(!detect_container_from_signals(
            false,
            false,
            Some("0::/init.scope")
        ));
        assert!(!detect_container_from_signals(false, false, None));

        let mut r_host = DoctorReport::new();
        evaluate_container_env(false, Lang::En, &mut r_host);
        assert!(r_host.findings.is_empty());

        let mut r_cont = DoctorReport::new();
        evaluate_container_env(true, Lang::En, &mut r_cont);
        assert_eq!(r_cont.infos, 1);
        assert_eq!(r_cont.findings[0].code, "system.container_env");
        assert!(!has_cyrillic(&r_cont.findings[0].message));

        let mut r_cont_ru = DoctorReport::new();
        evaluate_container_env(true, Lang::Ru, &mut r_cont_ru);
        assert_eq!(r_cont_ru.infos, 1);
        assert!(has_cyrillic(&r_cont_ru.findings[0].message));
    }

    #[test]
    fn evaluate_outbound_ports_unrestricted_rf_only_and_offline() {
        // 1. All open, unrestricted
        let unrestricted = OutboundPortMatrix {
            ports: vec![
                PortProbeResult {
                    port: 443,
                    label: "HTTPS",
                    is_uncommon: false,
                    reachable_targets: vec!["cloudflare.com".into(), "ya.ru".into()],
                    total_targets: 6,
                },
                PortProbeResult {
                    port: 8443,
                    label: "alt HTTPS",
                    is_uncommon: true,
                    reachable_targets: vec!["1.1.1.1".into()],
                    total_targets: 3,
                },
            ],
            rf_443_reachable: true,
            global_443_reachable: true,
        };
        let mut r_open = DoctorReport::new();
        evaluate_outbound_ports(&unrestricted, Lang::En, &mut r_open);
        assert_eq!(r_open.errors, 0);
        assert_eq!(r_open.warnings, 0);
        assert!(
            r_open
                .findings
                .iter()
                .any(|f| f.code == "network.port_443_open")
        );
        assert!(
            r_open
                .findings
                .iter()
                .any(|f| f.code == "network.port_8443_open")
        );
        assert!(
            r_open
                .findings
                .iter()
                .any(|f| f.code == "network.egress_uncommon_open")
        );
        assert!(
            r_open
                .findings
                .iter()
                .any(|f| f.code == "network.reachability_unrestricted")
        );

        // 2. RF-only + uncommon ports blocked by egress firewall
        let rf_only = OutboundPortMatrix {
            ports: vec![
                PortProbeResult {
                    port: 443,
                    label: "HTTPS",
                    is_uncommon: false,
                    reachable_targets: vec!["ya.ru".into()],
                    total_targets: 6,
                },
                PortProbeResult {
                    port: 2053,
                    label: "CF alt TLS",
                    is_uncommon: true,
                    reachable_targets: vec![],
                    total_targets: 3,
                },
            ],
            rf_443_reachable: true,
            global_443_reachable: false,
        };
        let mut r_rf = DoctorReport::new();
        evaluate_outbound_ports(&rf_only, Lang::Ru, &mut r_rf);
        assert_eq!(r_rf.errors, 0);
        assert_eq!(r_rf.warnings, 3); // port 2053 blocked + egress_uncommon_blocked + rf_only
        assert!(
            r_rf.findings
                .iter()
                .any(|f| f.code == "network.port_2053_blocked" && f.severity == Severity::Warning)
        );
        assert!(r_rf.findings.iter().any(|f| {
            f.code == "network.egress_uncommon_blocked" && f.severity == Severity::Warning
        }));
        assert!(
            r_rf.findings.iter().any(
                |f| f.code == "network.reachability_rf_only" && f.severity == Severity::Warning
            )
        );
        assert!(has_cyrillic(&r_rf.format_text(Lang::Ru)));

        // 3. Offline (nothing reachable)
        let offline = OutboundPortMatrix {
            ports: vec![PortProbeResult {
                port: 443,
                label: "HTTPS",
                is_uncommon: false,
                reachable_targets: vec![],
                total_targets: 6,
            }],
            rf_443_reachable: false,
            global_443_reachable: false,
        };
        let mut r_off = DoctorReport::new();
        evaluate_outbound_ports(&offline, Lang::En, &mut r_off);
        assert_eq!(r_off.errors, 1);
        assert_eq!(r_off.warnings, 1);
        assert!(
            r_off
                .findings
                .iter()
                .any(|f| f.code == "network.reachability_offline" && f.severity == Severity::Error)
        );
    }
}
