//! Xray-compatible `xrust api` gRPC CLI client.
//!
//! Connects to a running `xrust` (or Go Xray) gRPC API endpoint over TCP
//! (`127.0.0.1:8080`, `http://...`), filesystem Unix socket (`/path/to.sock`,
//! `unix:///path/to.sock`), or Linux abstract Unix socket (`@name`).

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use prost::Message;
use serde_json::{Map, Value, json};
use tonic::transport::{Channel, Endpoint};

use crate::api::handler::{
    Account as VlessAccount, AddInboundRequest, AddOutboundRequest, AddUserOperation,
    AlterInboundRequest, GetInboundUserRequest, InboundHandlerConfig, ListInboundsRequest,
    ListOutboundsRequest, OutboundHandlerConfig, RemoveInboundRequest, RemoveOutboundRequest,
    RemoveUserOperation, TypedMessage as HandlerTypedMessage, User,
    handler_service_client::HandlerServiceClient,
};
use crate::api::logger::{RestartLoggerRequest, logger_service_client::LoggerServiceClient};
use crate::api::routing::{
    AddRuleRequest, GetBalancerInfoRequest, ListRuleRequest, OverrideBalancerTargetRequest,
    RemoveRuleRequest, TypedMessage as RoutingTypedMessage,
    routing_service_client::RoutingServiceClient,
};
use crate::api::stats::{
    GetAllOnlineUsersRequest, GetStatsRequest, GetUsersStatsRequest, QueryStatsRequest,
    SysStatsRequest, stats_service_client::StatsServiceClient,
};

const DEFAULT_SERVER: &str = "127.0.0.1:8080";
const DEFAULT_TIMEOUT_SECS: u64 = 3;

pub fn api_help(subcmd: Option<&str>) -> String {
    match subcmd {
        None | Some("") | Some("-h") | Some("--help") | Some("help") => "\
xrust api provides tools to manipulate XRUST/Xray via its gRPC API.

Usage:

\txrust api <command> [arguments]

The commands are:

\trestartlogger          Restart the logger
\tstats                  Retrieve statistics
\tstatsquery             Query statistics
\tstatssys               Retrieve system statistics
\tstatsonline            Retrieve the online session count for a user
\tstatsonlineiplist      Retrieve a user's online IP addresses and access times
\tstatsgetallonlineusers Retrieve array of all online users
\tlsi                    List inbounds
\tlso                    List outbounds
\tadi                    Add inbounds
\tado                    Add outbounds
\trmi                    Remove inbounds
\trmo                    Remove outbounds
\tadu                    Add users to inbounds
\trmu                    Remove users from inbounds
\tinbounduser            Retrieve inbound user(s) (alias: lsu)
\tinboundusercount       Retrieve inbound user count (alias: lsc)
\tadrules                Add routing rules
\trmrules                Remove routing rules by ruleTag
\tlsrules                List routing rules
\tbi                     Retrieve balancer information (alias: balancerinfo)
\tbo                     Override balancer (alias: balanceroverride)
\tsib                    Block connections by source IP

Common flags:
\t-s, --server <addr>    API address: host:port, /path.sock, or @abstract (default 127.0.0.1:8080)
\t-t, --timeout <sec>    RPC timeout in seconds (default 3)

Use \"xrust api <command> --help\" for more information about a command."
            .to_owned(),
        Some("restartlogger") => "usage: xrust api restartlogger [--server=127.0.0.1:8080] [--timeout=3]".to_owned(),
        Some("stats") => "usage: xrust api stats [--server=127.0.0.1:8080] [-name <counter>] [-reset]".to_owned(),
        Some("statsquery") => "usage: xrust api statsquery [--server=127.0.0.1:8080] [-pattern ''] [-reset]".to_owned(),
        Some("statssys") => "usage: xrust api statssys [--server=127.0.0.1:8080]".to_owned(),
        Some("statsonline") => "usage: xrust api statsonline [--server=127.0.0.1:8080] [-email <email> | -name <counter>]".to_owned(),
        Some("statsonlineiplist") => "usage: xrust api statsonlineiplist [--server=127.0.0.1:8080] [-email <email> | -all [-include-traffic] [-reset]]".to_owned(),
        Some("statsgetallonlineusers") => "usage: xrust api statsgetallonlineusers [--server=127.0.0.1:8080]".to_owned(),
        Some("lsi") => "usage: xrust api lsi [--server=127.0.0.1:8080] [--isOnlyTags=true]".to_owned(),
        Some("lso") => "usage: xrust api lso [--server=127.0.0.1:8080]".to_owned(),
        Some("adi") => "usage: xrust api adi [--server=127.0.0.1:8080] <c1.json> [c2.json]...".to_owned(),
        Some("ado") => "usage: xrust api ado [--server=127.0.0.1:8080] <c1.json> [c2.json]...".to_owned(),
        Some("rmi") => "usage: xrust api rmi [--server=127.0.0.1:8080] <json_file|tag>...".to_owned(),
        Some("rmo") => "usage: xrust api rmo [--server=127.0.0.1:8080] <json_file|tag>...".to_owned(),
        Some("adu") => "usage: xrust api adu [--server=127.0.0.1:8080] <c1.json>... | -tag <tag> -id <uuid> -email <email> [-flow <flow>]".to_owned(),
        Some("rmu") => "usage: xrust api rmu [--server=127.0.0.1:8080] -tag=<tag> <email1> [email2]...".to_owned(),
        Some("inbounduser" | "lsu") => "usage: xrust api inbounduser [--server=127.0.0.1:8080] -tag=<tag> [-email=<email>]".to_owned(),
        Some("inboundusercount" | "lsc") => "usage: xrust api inboundusercount [--server=127.0.0.1:8080] -tag=<tag>".to_owned(),
        Some("adrules") => "usage: xrust api adrules [--server=127.0.0.1:8080] [-append] <c1.json> [c2.json]...".to_owned(),
        Some("rmrules") => "usage: xrust api rmrules [--server=127.0.0.1:8080] <ruleTag1> [ruleTag2]...".to_owned(),
        Some("lsrules") => "usage: xrust api lsrules [--server=127.0.0.1:8080]".to_owned(),
        Some("bi" | "balancerinfo") => "usage: xrust api bi [--server=127.0.0.1:8080] [balancer]...".to_owned(),
        Some("bo" | "balanceroverride") => "usage: xrust api bo [--server=127.0.0.1:8080] -b <balancer> [outboundTag] [-r|-remove]".to_owned(),
        Some("sib") => "usage: xrust api sib [--server=127.0.0.1:8080] -outbound=<tag> [-inbound=<tag>] [-reset] <ip>...".to_owned(),
        Some(other) => format!("unknown api subcommand: {other}\nRun 'xrust help api' for usage."),
    }
}

pub async fn run_api(args: &[String]) -> Result<()> {
    let out = execute_api(args).await?;
    if !out.is_empty() {
        println!("{out}");
    }
    Ok(())
}

/// Executes an `xrust api` command and returns its formatted stdout output.
pub async fn execute_api(args: &[String]) -> Result<String> {
    let Some(first) = args.first().map(String::as_str) else {
        return Ok(api_help(None));
    };
    if matches!(first, "-h" | "--help" | "help") {
        let sub = args.get(1).map(String::as_str);
        return Ok(api_help(sub));
    }
    let rest = &args[1..];
    if rest.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        return Ok(api_help(Some(first)));
    }
    match first {
        "restartlogger" => cmd_restart_logger(rest).await,
        "stats" => cmd_stats(rest).await,
        "statsquery" => cmd_stats_query(rest).await,
        "statssys" => cmd_stats_sys(rest).await,
        "statsonline" => cmd_stats_online(rest).await,
        "statsonlineiplist" => cmd_stats_online_ip_list(rest).await,
        "statsgetallonlineusers" => cmd_stats_get_all_online_users(rest).await,
        "lsi" => cmd_list_inbounds(rest).await,
        "lso" => cmd_list_outbounds(rest).await,
        "adi" => cmd_add_inbounds(rest).await,
        "ado" => cmd_add_outbounds(rest).await,
        "rmi" => cmd_remove_inbounds(rest).await,
        "rmo" => cmd_remove_outbounds(rest).await,
        "adu" => cmd_add_users(rest).await,
        "rmu" => cmd_remove_users(rest).await,
        "inbounduser" | "lsu" => cmd_inbound_user(rest).await,
        "inboundusercount" | "lsc" => cmd_inbound_user_count(rest).await,
        "adrules" => cmd_add_rules(rest).await,
        "rmrules" => cmd_remove_rules(rest).await,
        "lsrules" => cmd_list_rules(rest).await,
        "bi" | "balancerinfo" => cmd_balancer_info(rest).await,
        "bo" | "balanceroverride" => cmd_balancer_override(rest).await,
        "sib" => cmd_source_ip_block(rest).await,
        other => bail!("unknown api subcommand: {other}\nRun 'xrust help api' for usage."),
    }
}

struct CommonOpts {
    server: String,
    timeout_secs: u64,
}

impl Default for CommonOpts {
    fn default() -> Self {
        Self {
            server: DEFAULT_SERVER.to_owned(),
            timeout_secs: DEFAULT_TIMEOUT_SECS,
        }
    }
}

/// Parses `-flag`, `--flag`, `-flag=val`, `--flag=val` uniformly (matching Go `flag`).
fn split_flag(arg: &str) -> Option<(&str, Option<&str>)> {
    if !arg.starts_with('-') || arg == "-" {
        return None;
    }
    let trimmed = arg.trim_start_matches('-');
    if trimmed.is_empty() {
        return None;
    }
    if let Some((k, v)) = trimmed.split_once('=') {
        Some((k, Some(v)))
    } else {
        Some((trimmed, None))
    }
}

fn parse_bool_flag(val: Option<&str>) -> Result<bool> {
    match val {
        None => Ok(true),
        Some("true" | "1" | "t" | "T" | "TRUE" | "True") => Ok(true),
        Some("false" | "0" | "f" | "F" | "FALSE" | "False") => Ok(false),
        Some(other) => bail!("invalid boolean value: {other}"),
    }
}

fn try_parse_common(
    key: &str,
    val: Option<&str>,
    args: &[String],
    idx: &mut usize,
    common: &mut CommonOpts,
) -> Result<bool> {
    match key {
        "s" | "server" => {
            let v = match val {
                Some(v) => v.to_owned(),
                None => {
                    *idx += 1;
                    args.get(*idx).context("missing value for -server")?.clone()
                }
            };
            common.server = v;
            Ok(true)
        }
        "t" | "timeout" => {
            let raw = match val {
                Some(v) => v,
                None => {
                    *idx += 1;
                    args.get(*idx)
                        .context("missing value for -timeout")?
                        .as_str()
                }
            };
            common.timeout_secs = raw
                .parse::<u64>()
                .with_context(|| format!("invalid timeout seconds: {raw}"))?;
            ensure!(common.timeout_secs > 0, "timeout must be > 0");
            Ok(true)
        }
        // Go `-json` (shared.go): output here is always JSON, accept the flag for compatibility.
        "json" => {
            if let Some(v) = val {
                v.parse::<bool>()
                    .with_context(|| format!("invalid value for -json: {v}"))?;
            }
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn take_str_flag(key: &str, val: Option<&str>, args: &[String], idx: &mut usize) -> Result<String> {
    match val {
        Some(v) => Ok(v.to_owned()),
        None => {
            *idx += 1;
            args.get(*idx)
                .with_context(|| format!("missing value for -{key}"))
                .cloned()
        }
    }
}

async fn connect(common: &CommonOpts) -> Result<Channel> {
    let timeout = Duration::from_secs(common.timeout_secs);
    let server = common.server.trim();
    if server.starts_with('@') || server.starts_with('/') || server.starts_with("unix://") {
        return connect_unix(server, timeout).await;
    }
    let uri = if server.starts_with("http://") || server.starts_with("https://") {
        server.to_owned()
    } else {
        format!("http://{server}")
    };
    let endpoint = Endpoint::from_shared(uri.clone())
        .with_context(|| format!("invalid API server address: {server}"))?
        .connect_timeout(timeout)
        .timeout(timeout);
    tokio::time::timeout(timeout, endpoint.connect())
        .await
        .map_err(|_| anyhow::anyhow!("timed out connecting to API server {uri}"))?
        .with_context(|| format!("failed to connect to API server {uri}"))
}

#[cfg(unix)]
async fn connect_unix(server: &str, timeout: Duration) -> Result<Channel> {
    use hyper_util::rt::TokioIo;
    use tokio::net::UnixStream;

    let target = server.to_owned();
    let endpoint = Endpoint::from_static("http://[::]:50051")
        .connect_timeout(timeout)
        .timeout(timeout);
    let service = tower::service_fn(move |_| {
        let target = target.clone();
        async move {
            let stream = if let Some(abs_name) = target.strip_prefix('@') {
                #[cfg(any(target_os = "linux", target_os = "android"))]
                {
                    let name = abs_name.to_owned();
                    let std_stream = connect_abstract_nonblocking(name.as_bytes()).await?;
                    std_stream.set_nonblocking(true)?;
                    UnixStream::from_std(std_stream)?
                }
                #[cfg(not(any(target_os = "linux", target_os = "android")))]
                {
                    let _ = abs_name;
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Unsupported,
                        "abstract Unix sockets are only supported on Linux and Android",
                    ));
                }
            } else {
                let path = target.strip_prefix("unix://").unwrap_or(&target);
                UnixStream::connect(path).await?
            };
            Ok::<_, std::io::Error>(TokioIo::new(stream))
        }
    });
    // tonic's connect_timeout does not apply to custom connectors: bound it explicitly.
    tokio::time::timeout(timeout, endpoint.connect_with_connector(service))
        .await
        .map_err(|_| anyhow::anyhow!("timed out connecting to Unix API socket {server}"))?
        .with_context(|| format!("failed to connect to Unix API socket {server}"))
}

/// Connects to a Linux abstract Unix socket without blocking a thread: a non-blocking
/// `connect` returns EAGAIN when the accept backlog is full, so retry until the caller's
/// outer timeout fires (a `spawn_blocking` connect cannot be cancelled and would hang exit).
#[cfg(all(unix, any(target_os = "linux", target_os = "android")))]
async fn connect_abstract_nonblocking(
    name: &[u8],
) -> std::io::Result<std::os::unix::net::UnixStream> {
    #[cfg(target_os = "android")]
    use std::os::android::net::SocketAddrExt;
    use std::os::fd::FromRawFd;
    #[cfg(target_os = "linux")]
    use std::os::linux::net::SocketAddrExt;
    let _ = std::os::unix::net::SocketAddr::from_abstract_name(name)?; // validates length
    loop {
        // SAFETY: plain libc socket/connect calls; fd ownership moves into UnixStream or is closed.
        let fd = unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (i, b) in name.iter().enumerate() {
            addr.sun_path[i + 1] = *b as libc::c_char;
        }
        let len = (std::mem::size_of::<libc::sa_family_t>() + 1 + name.len()) as libc::socklen_t;
        let rc = unsafe { libc::connect(fd, (&addr as *const libc::sockaddr_un).cast(), len) };
        if rc == 0 {
            return Ok(unsafe { std::os::unix::net::UnixStream::from_raw_fd(fd) });
        }
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        match err.raw_os_error() {
            Some(libc::EAGAIN) | Some(libc::EINTR) => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            _ => return Err(err),
        }
    }
}

#[cfg(not(unix))]
async fn connect_unix(server: &str, _timeout: Duration) -> Result<Channel> {
    bail!("Unix API sockets are not supported on this OS: {server}")
}

fn pretty(v: &Value) -> Result<String> {
    Ok(serde_json::to_string_pretty(v)?)
}

fn read_json_file(path: &str) -> Result<Value> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read JSON file {path}"))?;
    let stripped = crate::cli::strip_jsonc(&raw);
    serde_json::from_str(&stripped).with_context(|| format!("failed to parse JSON file {path}"))
}

// ---------------------------------------------------------------------------
// LoggerService
// ---------------------------------------------------------------------------

async fn cmd_restart_logger(args: &[String]) -> Result<String> {
    let mut common = CommonOpts::default();
    let mut i = 0;
    while i < args.len() {
        if let Some((k, v)) = split_flag(&args[i]) {
            if !try_parse_common(k, v, args, &mut i, &mut common)? {
                bail!("unknown flag for restartlogger: {}", args[i]);
            }
        } else {
            bail!("unexpected argument for restartlogger: {}", args[i]);
        }
        i += 1;
    }
    let ch = connect(&common).await?;
    let mut client = LoggerServiceClient::new(ch);
    client
        .restart_logger(RestartLoggerRequest {})
        .await
        .map_err(|s| anyhow::anyhow!("RestartLogger failed: {}", s.message()))?;
    pretty(&json!({}))
}

// ---------------------------------------------------------------------------
// StatsService
// ---------------------------------------------------------------------------

async fn cmd_stats(args: &[String]) -> Result<String> {
    let mut common = CommonOpts::default();
    let mut name = String::new();
    let mut reset = false;
    let mut i = 0;
    while i < args.len() {
        if let Some((k, v)) = split_flag(&args[i]) {
            if try_parse_common(k, v, args, &mut i, &mut common)? {
                // handled
            } else if k == "name" {
                name = take_str_flag(k, v, args, &mut i)?;
            } else if k == "reset" {
                reset = parse_bool_flag(v)?;
            } else {
                bail!("unknown flag for stats: {}", args[i]);
            }
        } else if name.is_empty() {
            name = args[i].clone();
        } else {
            bail!("unexpected argument for stats: {}", args[i]);
        }
        i += 1;
    }
    ensure!(!name.is_empty(), "counter name is required (-name)");
    let ch = connect(&common).await?;
    let mut client = StatsServiceClient::new(ch);
    let resp = client
        .get_stats(GetStatsRequest { name, reset })
        .await
        .map_err(|s| anyhow::anyhow!("GetStats failed: {}", s.message()))?
        .into_inner();
    let out = match resp.stat {
        Some(st) => json!({ "stat": { "name": st.name, "value": st.value } }),
        None => json!({}),
    };
    pretty(&out)
}

async fn cmd_stats_query(args: &[String]) -> Result<String> {
    let mut common = CommonOpts::default();
    let mut pattern = String::new();
    let mut reset = false;
    let mut i = 0;
    while i < args.len() {
        if let Some((k, v)) = split_flag(&args[i]) {
            if try_parse_common(k, v, args, &mut i, &mut common)? {
                // handled
            } else if k == "pattern" {
                pattern = take_str_flag(k, v, args, &mut i)?;
            } else if k == "reset" {
                reset = parse_bool_flag(v)?;
            } else {
                bail!("unknown flag for statsquery: {}", args[i]);
            }
        } else if pattern.is_empty() {
            pattern = args[i].clone();
        } else {
            bail!("unexpected argument for statsquery: {}", args[i]);
        }
        i += 1;
    }
    let ch = connect(&common).await?;
    let mut client = StatsServiceClient::new(ch);
    let mut stats = client
        .query_stats(QueryStatsRequest { pattern, reset })
        .await
        .map_err(|s| anyhow::anyhow!("QueryStats failed: {}", s.message()))?
        .into_inner()
        .stat;
    stats.sort_by(|a, b| a.name.cmp(&b.name));
    let items: Vec<Value> = stats
        .into_iter()
        .map(|s| json!({ "name": s.name, "value": s.value }))
        .collect();
    pretty(&json!({ "stat": items }))
}

async fn cmd_stats_sys(args: &[String]) -> Result<String> {
    let mut common = CommonOpts::default();
    let mut i = 0;
    while i < args.len() {
        if let Some((k, v)) = split_flag(&args[i]) {
            if !try_parse_common(k, v, args, &mut i, &mut common)? {
                bail!("unknown flag for statssys: {}", args[i]);
            }
        } else {
            bail!("unexpected argument for statssys: {}", args[i]);
        }
        i += 1;
    }
    let ch = connect(&common).await?;
    let mut client = StatsServiceClient::new(ch);
    let r = client
        .get_sys_stats(SysStatsRequest {})
        .await
        .map_err(|s| anyhow::anyhow!("GetSysStats failed: {}", s.message()))?
        .into_inner();
    pretty(&json!({
        "NumGoroutine": r.num_goroutine,
        "NumGC": r.num_gc,
        "Alloc": r.alloc,
        "TotalAlloc": r.total_alloc,
        "Sys": r.sys,
        "Mallocs": r.mallocs,
        "Frees": r.frees,
        "LiveObjects": r.live_objects,
        "PauseTotalNs": r.pause_total_ns,
        "Uptime": r.uptime,
    }))
}

async fn cmd_stats_online(args: &[String]) -> Result<String> {
    let mut common = CommonOpts::default();
    let mut email = String::new();
    let mut name = String::new();
    let mut i = 0;
    while i < args.len() {
        if let Some((k, v)) = split_flag(&args[i]) {
            if try_parse_common(k, v, args, &mut i, &mut common)? {
                // handled
            } else if k == "email" {
                email = take_str_flag(k, v, args, &mut i)?;
            } else if k == "name" {
                name = take_str_flag(k, v, args, &mut i)?;
            } else {
                bail!("unknown flag for statsonline: {}", args[i]);
            }
        } else if email.is_empty() && name.is_empty() {
            email = args[i].clone();
        } else {
            bail!("unexpected argument for statsonline: {}", args[i]);
        }
        i += 1;
    }
    let counter_name = if !name.is_empty() {
        name
    } else if !email.is_empty() {
        format!("user>>>{email}>>>online")
    } else {
        bail!("user email (-email) or counter name (-name) is required");
    };
    let ch = connect(&common).await?;
    let mut client = StatsServiceClient::new(ch);
    let resp = client
        .get_stats_online(GetStatsRequest {
            name: counter_name,
            reset: false,
        })
        .await
        .map_err(|s| anyhow::anyhow!("GetStatsOnline failed: {}", s.message()))?
        .into_inner();
    let out = match resp.stat {
        Some(st) => json!({ "stat": { "name": st.name, "value": st.value } }),
        None => json!({}),
    };
    pretty(&out)
}

async fn cmd_stats_online_ip_list(args: &[String]) -> Result<String> {
    let mut common = CommonOpts::default();
    let mut email = String::new();
    let mut name = String::new();
    let mut all = false;
    let mut include_traffic = false;
    let mut reset = false;
    let mut i = 0;
    while i < args.len() {
        if let Some((k, v)) = split_flag(&args[i]) {
            if try_parse_common(k, v, args, &mut i, &mut common)? {
                // handled
            } else if k == "email" {
                email = take_str_flag(k, v, args, &mut i)?;
            } else if k == "name" {
                name = take_str_flag(k, v, args, &mut i)?;
            } else if k == "all" {
                all = parse_bool_flag(v)?;
            } else if k == "include-traffic" {
                include_traffic = parse_bool_flag(v)?;
            } else if k == "reset" {
                reset = parse_bool_flag(v)?;
            } else {
                bail!("unknown flag for statsonlineiplist: {}", args[i]);
            }
        } else if email.is_empty() && name.is_empty() && !all {
            email = args[i].clone();
        } else {
            bail!("unexpected argument for statsonlineiplist: {}", args[i]);
        }
        i += 1;
    }
    let ch = connect(&common).await?;
    let mut client = StatsServiceClient::new(ch);
    if all {
        let mut users = client
            .get_users_stats(GetUsersStatsRequest {
                include_traffic,
                reset,
            })
            .await
            .map_err(|s| anyhow::anyhow!("GetUsersStats failed: {}", s.message()))?
            .into_inner()
            .users;
        users.sort_by(|a, b| a.email.cmp(&b.email));
        let items: Vec<Value> = users
            .into_iter()
            .map(|u| {
                let mut ips = u.ips;
                ips.sort_by(|a, b| a.ip.cmp(&b.ip));
                let ip_list: Vec<Value> = ips
                    .into_iter()
                    .map(|e| json!({ "ip": e.ip, "lastSeen": e.last_seen }))
                    .collect();
                let mut obj = Map::new();
                obj.insert("email".into(), Value::String(u.email));
                obj.insert("ips".into(), Value::Array(ip_list));
                if let Some(tr) = u.traffic {
                    obj.insert(
                        "traffic".into(),
                        json!({ "uplink": tr.uplink, "downlink": tr.downlink }),
                    );
                }
                Value::Object(obj)
            })
            .collect();
        return pretty(&json!({ "users": items }));
    }
    let counter_name = if !name.is_empty() {
        name
    } else if !email.is_empty() {
        format!("user>>>{email}>>>online")
    } else {
        bail!("specify -email <email> or -all");
    };
    let resp = client
        .get_stats_online_ip_list(GetStatsRequest {
            name: counter_name,
            reset: false,
        })
        .await
        .map_err(|s| anyhow::anyhow!("GetStatsOnlineIpList failed: {}", s.message()))?
        .into_inner();
    let sorted_ips: BTreeMap<String, i64> = resp.ips.into_iter().collect();
    pretty(&json!({
        "name": resp.name,
        "ips": sorted_ips,
    }))
}

async fn cmd_stats_get_all_online_users(args: &[String]) -> Result<String> {
    let mut common = CommonOpts::default();
    let mut i = 0;
    while i < args.len() {
        if let Some((k, v)) = split_flag(&args[i]) {
            if !try_parse_common(k, v, args, &mut i, &mut common)? {
                bail!("unknown flag for statsgetallonlineusers: {}", args[i]);
            }
        } else {
            bail!(
                "unexpected argument for statsgetallonlineusers: {}",
                args[i]
            );
        }
        i += 1;
    }
    let ch = connect(&common).await?;
    let mut client = StatsServiceClient::new(ch);
    let mut users = client
        .get_all_online_users(GetAllOnlineUsersRequest {})
        .await
        .map_err(|s| anyhow::anyhow!("GetAllOnlineUsers failed: {}", s.message()))?
        .into_inner()
        .users;
    users.sort();
    pretty(&json!({ "users": users }))
}

// ---------------------------------------------------------------------------
// HandlerService
// ---------------------------------------------------------------------------

fn typed_msg_json(m: &HandlerTypedMessage) -> Value {
    let mut obj = Map::new();
    obj.insert("type".into(), Value::String(m.r#type.clone()));
    if !m.value.is_empty() {
        obj.insert("value".into(), Value::String(STANDARD.encode(&m.value)));
    }
    Value::Object(obj)
}

async fn cmd_list_inbounds(args: &[String]) -> Result<String> {
    let mut common = CommonOpts::default();
    let mut is_only_tags = false;
    let mut i = 0;
    while i < args.len() {
        if let Some((k, v)) = split_flag(&args[i]) {
            if try_parse_common(k, v, args, &mut i, &mut common)? {
                // handled
            } else if k.eq_ignore_ascii_case("isonlytags") {
                is_only_tags = parse_bool_flag(v)?;
            } else {
                bail!("unknown flag for lsi: {}", args[i]);
            }
        } else {
            bail!("unexpected argument for lsi: {}", args[i]);
        }
        i += 1;
    }
    let ch = connect(&common).await?;
    let mut client = HandlerServiceClient::new(ch);
    let resp = client
        .list_inbounds(ListInboundsRequest { is_only_tags })
        .await
        .map_err(|s| anyhow::anyhow!("ListInbounds failed: {}", s.message()))?
        .into_inner();
    let items: Vec<Value> = resp
        .inbounds
        .into_iter()
        .map(|ib| {
            let mut obj = Map::new();
            obj.insert("tag".into(), Value::String(ib.tag));
            if let Some(rs) = ib.receiver_settings {
                obj.insert("receiverSettings".into(), typed_msg_json(&rs));
            }
            if let Some(ps) = ib.proxy_settings {
                obj.insert("proxySettings".into(), typed_msg_json(&ps));
            }
            Value::Object(obj)
        })
        .collect();
    pretty(&json!({ "inbounds": items }))
}

async fn cmd_list_outbounds(args: &[String]) -> Result<String> {
    let mut common = CommonOpts::default();
    let mut i = 0;
    while i < args.len() {
        if let Some((k, v)) = split_flag(&args[i]) {
            if !try_parse_common(k, v, args, &mut i, &mut common)? {
                bail!("unknown flag for lso: {}", args[i]);
            }
        } else {
            bail!("unexpected argument for lso: {}", args[i]);
        }
        i += 1;
    }
    let ch = connect(&common).await?;
    let mut client = HandlerServiceClient::new(ch);
    let resp = client
        .list_outbounds(ListOutboundsRequest {})
        .await
        .map_err(|s| anyhow::anyhow!("ListOutbounds failed: {}", s.message()))?
        .into_inner();
    let items: Vec<Value> = resp
        .outbounds
        .into_iter()
        .map(|ob| {
            let mut obj = Map::new();
            obj.insert("tag".into(), Value::String(ob.tag));
            if let Some(ss) = ob.sender_settings {
                obj.insert("senderSettings".into(), typed_msg_json(&ss));
            }
            if let Some(ps) = ob.proxy_settings {
                obj.insert("proxySettings".into(), typed_msg_json(&ps));
            }
            if ob.expire != 0 {
                obj.insert("expire".into(), Value::Number(ob.expire.into()));
            }
            if !ob.comment.is_empty() {
                obj.insert("comment".into(), Value::String(ob.comment));
            }
            Value::Object(obj)
        })
        .collect();
    pretty(&json!({ "outbounds": items }))
}

fn extract_objects_list(val: Value, key: &str) -> Result<Vec<Value>> {
    if let Some(arr) = val.get(key).and_then(Value::as_array) {
        return Ok(arr.clone());
    }
    if let Some(arr) = val.as_array() {
        return Ok(arr.clone());
    }
    if val.is_object() {
        return Ok(vec![val]);
    }
    bail!("expected JSON object with \"{key}\" array or single object")
}

async fn cmd_add_inbounds(args: &[String]) -> Result<String> {
    let mut common = CommonOpts::default();
    let mut files = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if let Some((k, v)) = split_flag(&args[i]) {
            if !try_parse_common(k, v, args, &mut i, &mut common)? {
                bail!("unknown flag for adi: {}", args[i]);
            }
        } else {
            files.push(args[i].clone());
        }
        i += 1;
    }
    ensure!(!files.is_empty(), "supply at least one inbound JSON file");
    let ch = connect(&common).await?;
    let mut client = HandlerServiceClient::new(ch);
    let mut added = Vec::new();
    for file in files {
        let doc = read_json_file(&file)?;
        for inbound in extract_objects_list(doc, "inbounds")? {
            let tag = inbound
                .get("tag")
                .and_then(Value::as_str)
                .context("inbound missing \"tag\"")?
                .to_owned();
            let raw = serde_json::to_vec(&inbound)?;
            client
                .add_inbound(AddInboundRequest {
                    inbound: Some(InboundHandlerConfig {
                        tag: tag.clone(),
                        receiver_settings: None,
                        proxy_settings: Some(HandlerTypedMessage {
                            r#type: "json".to_owned(),
                            value: raw,
                        }),
                    }),
                })
                .await
                .map_err(|s| anyhow::anyhow!("AddInbound({tag}) failed: {}", s.message()))?;
            added.push(tag);
        }
    }
    pretty(&json!({ "added": added }))
}

async fn cmd_remove_inbounds(args: &[String]) -> Result<String> {
    let mut common = CommonOpts::default();
    let mut targets = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if let Some((k, v)) = split_flag(&args[i]) {
            if !try_parse_common(k, v, args, &mut i, &mut common)? {
                bail!("unknown flag for rmi: {}", args[i]);
            }
        } else {
            targets.push(args[i].clone());
        }
        i += 1;
    }
    ensure!(
        !targets.is_empty(),
        "supply at least one inbound tag or JSON file"
    );
    let mut tags = Vec::new();
    for t in targets {
        if Path::new(&t).is_file() {
            let doc = read_json_file(&t)?;
            for ib in extract_objects_list(doc, "inbounds")? {
                if let Some(tag) = ib.get("tag").and_then(Value::as_str) {
                    tags.push(tag.to_owned());
                }
            }
        } else {
            tags.push(t);
        }
    }
    let ch = connect(&common).await?;
    let mut client = HandlerServiceClient::new(ch);
    for tag in &tags {
        client
            .remove_inbound(RemoveInboundRequest { tag: tag.clone() })
            .await
            .map_err(|s| anyhow::anyhow!("RemoveInbound({tag}) failed: {}", s.message()))?;
    }
    pretty(&json!({ "removed": tags }))
}

async fn cmd_add_outbounds(args: &[String]) -> Result<String> {
    let mut common = CommonOpts::default();
    let mut files = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if let Some((k, v)) = split_flag(&args[i]) {
            if !try_parse_common(k, v, args, &mut i, &mut common)? {
                bail!("unknown flag for ado: {}", args[i]);
            }
        } else {
            files.push(args[i].clone());
        }
        i += 1;
    }
    ensure!(!files.is_empty(), "supply at least one outbound JSON file");
    let ch = connect(&common).await?;
    let mut client = HandlerServiceClient::new(ch);
    let mut added = Vec::new();
    for file in files {
        let doc = read_json_file(&file)?;
        for outbound in extract_objects_list(doc, "outbounds")? {
            let tag = outbound
                .get("tag")
                .and_then(Value::as_str)
                .context("outbound missing \"tag\"")?
                .to_owned();
            let raw = serde_json::to_vec(&outbound)?;
            client
                .add_outbound(AddOutboundRequest {
                    outbound: Some(OutboundHandlerConfig {
                        tag: tag.clone(),
                        sender_settings: None,
                        proxy_settings: Some(HandlerTypedMessage {
                            r#type: "json".to_owned(),
                            value: raw,
                        }),
                        expire: 0,
                        comment: String::new(),
                    }),
                })
                .await
                .map_err(|s| anyhow::anyhow!("AddOutbound({tag}) failed: {}", s.message()))?;
            added.push(tag);
        }
    }
    pretty(&json!({ "added": added }))
}

async fn cmd_remove_outbounds(args: &[String]) -> Result<String> {
    let mut common = CommonOpts::default();
    let mut targets = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if let Some((k, v)) = split_flag(&args[i]) {
            if !try_parse_common(k, v, args, &mut i, &mut common)? {
                bail!("unknown flag for rmo: {}", args[i]);
            }
        } else {
            targets.push(args[i].clone());
        }
        i += 1;
    }
    ensure!(
        !targets.is_empty(),
        "supply at least one outbound tag or JSON file"
    );
    let mut tags = Vec::new();
    for t in targets {
        if Path::new(&t).is_file() {
            let doc = read_json_file(&t)?;
            for ob in extract_objects_list(doc, "outbounds")? {
                if let Some(tag) = ob.get("tag").and_then(Value::as_str) {
                    tags.push(tag.to_owned());
                }
            }
        } else {
            tags.push(t);
        }
    }
    let ch = connect(&common).await?;
    let mut client = HandlerServiceClient::new(ch);
    for tag in &tags {
        client
            .remove_outbound(RemoveOutboundRequest { tag: tag.clone() })
            .await
            .map_err(|s| anyhow::anyhow!("RemoveOutbound({tag}) failed: {}", s.message()))?;
    }
    pretty(&json!({ "removed": tags }))
}

fn build_add_user_typed(
    protocol: &str,
    client: &Value,
) -> Result<(String, u32, HandlerTypedMessage)> {
    let email = client
        .get("email")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let level = client.get("level").and_then(Value::as_u64).unwrap_or(0) as u32;
    let proto = protocol.to_ascii_lowercase();
    match proto.as_str() {
        "vless" | "" => {
            let id = client
                .get("id")
                .and_then(Value::as_str)
                .context("VLESS client missing \"id\"")?
                .to_owned();
            let flow = client
                .get("flow")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let encryption = client
                .get("encryption")
                .and_then(Value::as_str)
                .unwrap_or("none")
                .to_owned();
            let acct = VlessAccount {
                id,
                flow,
                encryption,
                reverse: Vec::new(),
            };
            Ok((
                email,
                level,
                HandlerTypedMessage {
                    r#type: "xray.proxy.vless.Account".to_owned(),
                    value: acct.encode_to_vec(),
                },
            ))
        }
        "shadowsocks" => {
            let password = client
                .get("password")
                .and_then(Value::as_str)
                .context("Shadowsocks client missing \"password\"")?
                .to_owned();
            let method = client
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if crate::ss2022::Method::parse(method).is_some() {
                let acct = crate::shadowsocks::ModernAccount { key: password };
                Ok((
                    email,
                    level,
                    HandlerTypedMessage {
                        r#type: crate::ss2022::ACCOUNT_TYPE.to_owned(),
                        value: acct.encode_to_vec(),
                    },
                ))
            } else {
                let cipher_type = match method.to_ascii_lowercase().as_str() {
                    "" => 0,
                    "aes-128-gcm" => 5,
                    "aes-256-gcm" => 6,
                    "chacha20-ietf-poly1305" | "chacha20-poly1305" => 7,
                    other => bail!("unsupported Shadowsocks cipher: {other}"),
                };
                let acct = crate::shadowsocks::Account {
                    password,
                    cipher_type,
                    iv_check: false,
                };
                Ok((
                    email,
                    level,
                    HandlerTypedMessage {
                        r#type: crate::shadowsocks::ACCOUNT_TYPE.to_owned(),
                        value: acct.encode_to_vec(),
                    },
                ))
            }
        }
        "ss2022" | "shadowsocks2022" | "shadowsocks-2022" => {
            let password = client
                .get("password")
                .or_else(|| client.get("key"))
                .and_then(Value::as_str)
                .context("Shadowsocks-2022 client missing \"password\"")?
                .to_owned();
            let acct = crate::shadowsocks::ModernAccount { key: password };
            Ok((
                email,
                level,
                HandlerTypedMessage {
                    r#type: crate::ss2022::ACCOUNT_TYPE.to_owned(),
                    value: acct.encode_to_vec(),
                },
            ))
        }
        "hysteria" | "hysteria2" => {
            let auth = client
                .get("auth")
                .or_else(|| client.get("password"))
                .and_then(Value::as_str)
                .context("Hysteria client missing \"auth\"")?
                .to_owned();
            let acct = crate::hysteria::Account { auth };
            Ok((
                email,
                level,
                HandlerTypedMessage {
                    r#type: crate::hysteria::ACCOUNT_TYPE.to_owned(),
                    value: acct.encode_to_vec(),
                },
            ))
        }
        other => bail!("unsupported user protocol for adu: {other}"),
    }
}

async fn cmd_add_users(args: &[String]) -> Result<String> {
    let mut common = CommonOpts::default();
    let mut files = Vec::new();
    let mut tag_flag: Option<String> = None;
    let mut id_flag: Option<String> = None;
    let mut email_flag: Option<String> = None;
    let mut flow_flag: Option<String> = None;
    let mut password_flag: Option<String> = None;
    let mut protocol_flag: Option<String> = None;
    let mut level_flag: u32 = 0;

    let mut i = 0;
    while i < args.len() {
        if let Some((k, v)) = split_flag(&args[i]) {
            if try_parse_common(k, v, args, &mut i, &mut common)? {
                // handled
            } else if k == "tag" {
                tag_flag = Some(take_str_flag(k, v, args, &mut i)?);
            } else if k == "id" || k == "uuid" {
                id_flag = Some(take_str_flag(k, v, args, &mut i)?);
            } else if k == "email" {
                email_flag = Some(take_str_flag(k, v, args, &mut i)?);
            } else if k == "flow" {
                flow_flag = Some(take_str_flag(k, v, args, &mut i)?);
            } else if k == "password" || k == "auth" {
                password_flag = Some(take_str_flag(k, v, args, &mut i)?);
            } else if k == "protocol" {
                protocol_flag = Some(take_str_flag(k, v, args, &mut i)?);
            } else if k == "level" {
                let raw = take_str_flag(k, v, args, &mut i)?;
                level_flag = raw.parse().context("invalid -level")?;
            } else {
                bail!("unknown flag for adu: {}", args[i]);
            }
        } else {
            files.push(args[i].clone());
        }
        i += 1;
    }

    let mut ops: Vec<(String, String, u32, HandlerTypedMessage)> = Vec::new();

    if let Some(tag) = tag_flag {
        let proto = protocol_flag.unwrap_or_else(|| "vless".to_owned());
        let mut obj = Map::new();
        if let Some(id) = id_flag {
            obj.insert("id".into(), Value::String(id));
        }
        if let Some(email) = email_flag {
            obj.insert("email".into(), Value::String(email));
        }
        if let Some(flow) = flow_flag {
            obj.insert("flow".into(), Value::String(flow));
        }
        if let Some(pw) = password_flag {
            obj.insert("password".into(), Value::String(pw.clone()));
            obj.insert("auth".into(), Value::String(pw));
        }
        obj.insert("level".into(), Value::Number(level_flag.into()));
        let (email, level, account) = build_add_user_typed(&proto, &Value::Object(obj))?;
        ops.push((tag, email, level, account));
    }

    for file in files {
        let doc = read_json_file(&file)?;
        for inbound in extract_objects_list(doc, "inbounds")? {
            let tag = inbound
                .get("tag")
                .and_then(Value::as_str)
                .context("inbound missing \"tag\"")?
                .to_owned();
            let proto = inbound
                .get("protocol")
                .and_then(Value::as_str)
                .unwrap_or("vless");
            let clients = inbound
                .get("settings")
                .and_then(|s| s.get("clients"))
                .and_then(Value::as_array)
                .with_context(|| format!("inbound \"{tag}\" missing settings.clients array"))?;
            for client in clients {
                let (email, level, account) = build_add_user_typed(proto, client)?;
                ops.push((tag.clone(), email, level, account));
            }
        }
    }

    ensure!(
        !ops.is_empty(),
        "supply JSON file(s) with inbound users or -tag/-id/-email flags"
    );

    let ch = connect(&common).await?;
    let mut client = HandlerServiceClient::new(ch);
    let mut added = 0usize;
    for (tag, email, level, account) in ops {
        let op = AddUserOperation {
            user: Some(User {
                level,
                email: email.clone(),
                account: Some(account),
            }),
        };
        client
            .alter_inbound(AlterInboundRequest {
                tag: tag.clone(),
                operation: Some(HandlerTypedMessage {
                    r#type: "xray.app.proxyman.command.AddUserOperation".to_owned(),
                    value: op.encode_to_vec(),
                }),
            })
            .await
            .map_err(|s| {
                anyhow::anyhow!(
                    "AlterInbound(AddUser tag={tag} email={email}) failed: {}",
                    s.message()
                )
            })?;
        added += 1;
    }
    pretty(&json!({ "added": added }))
}

async fn cmd_remove_users(args: &[String]) -> Result<String> {
    let mut common = CommonOpts::default();
    let mut tag = String::new();
    let mut emails = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if let Some((k, v)) = split_flag(&args[i]) {
            if try_parse_common(k, v, args, &mut i, &mut common)? {
                // handled
            } else if k == "tag" {
                tag = take_str_flag(k, v, args, &mut i)?;
            } else {
                bail!("unknown flag for rmu: {}", args[i]);
            }
        } else {
            emails.push(args[i].clone());
        }
        i += 1;
    }
    ensure!(!tag.is_empty(), "inbound tag is required (-tag)");
    ensure!(
        !emails.is_empty(),
        "supply at least one user email to remove"
    );
    let ch = connect(&common).await?;
    let mut client = HandlerServiceClient::new(ch);
    for email in &emails {
        let op = RemoveUserOperation {
            email: email.clone(),
        };
        client
            .alter_inbound(AlterInboundRequest {
                tag: tag.clone(),
                operation: Some(HandlerTypedMessage {
                    r#type: "xray.app.proxyman.command.RemoveUserOperation".to_owned(),
                    value: op.encode_to_vec(),
                }),
            })
            .await
            .map_err(|s| {
                anyhow::anyhow!(
                    "AlterInbound(RemoveUser tag={tag} email={email}) failed: {}",
                    s.message()
                )
            })?;
    }
    pretty(&json!({ "removed": emails }))
}

pub(crate) fn decode_account_json(acct: &HandlerTypedMessage) -> Value {
    match acct.r#type.as_str() {
        "xray.proxy.vless.Account" => {
            if let Ok(a) = VlessAccount::decode(acct.value.as_slice()) {
                let mut m = Map::new();
                m.insert("id".into(), Value::String(a.id));
                if !a.flow.is_empty() {
                    m.insert("flow".into(), Value::String(a.flow));
                }
                if !a.encryption.is_empty() {
                    m.insert("encryption".into(), Value::String(a.encryption));
                }
                return Value::Object(m);
            }
        }
        t if t == crate::shadowsocks::ACCOUNT_TYPE => {
            if let Ok(a) = crate::shadowsocks::Account::decode(acct.value.as_slice()) {
                return json!({
                    "password": a.password,
                    "cipherType": a.cipher_type,
                    "ivCheck": a.iv_check,
                });
            }
        }
        t if t == crate::ss2022::ACCOUNT_TYPE => {
            if let Ok(a) = crate::shadowsocks::ModernAccount::decode(acct.value.as_slice()) {
                return json!({ "key": a.key });
            }
        }
        t if t == crate::hysteria::ACCOUNT_TYPE => {
            if let Ok(a) = crate::hysteria::Account::decode(acct.value.as_slice()) {
                return json!({ "auth": a.auth });
            }
        }
        _ => {}
    }
    typed_msg_json(acct)
}

async fn cmd_inbound_user(args: &[String]) -> Result<String> {
    let mut common = CommonOpts::default();
    let mut tag = String::new();
    let mut email = String::new();
    let mut i = 0;
    while i < args.len() {
        if let Some((k, v)) = split_flag(&args[i]) {
            if try_parse_common(k, v, args, &mut i, &mut common)? {
                // handled
            } else if k == "tag" {
                tag = take_str_flag(k, v, args, &mut i)?;
            } else if k == "email" {
                email = take_str_flag(k, v, args, &mut i)?;
            } else {
                bail!("unknown flag for inbounduser: {}", args[i]);
            }
        } else if tag.is_empty() {
            tag = args[i].clone();
        } else {
            bail!("unexpected argument for inbounduser: {}", args[i]);
        }
        i += 1;
    }
    ensure!(!tag.is_empty(), "inbound tag is required (-tag)");
    let ch = connect(&common).await?;
    let mut client = HandlerServiceClient::new(ch);
    let mut users = client
        .get_inbound_users(GetInboundUserRequest { tag, email })
        .await
        .map_err(|s| anyhow::anyhow!("GetInboundUsers failed: {}", s.message()))?
        .into_inner()
        .users;
    users.sort_by(|a, b| a.email.cmp(&b.email));
    let items: Vec<Value> = users
        .into_iter()
        .map(|u| {
            let mut obj = Map::new();
            obj.insert("level".into(), Value::Number(u.level.into()));
            obj.insert("email".into(), Value::String(u.email));
            if let Some(acct) = u.account {
                obj.insert("accountType".into(), Value::String(acct.r#type.clone()));
                obj.insert("account".into(), decode_account_json(&acct));
            }
            Value::Object(obj)
        })
        .collect();
    pretty(&json!({ "users": items }))
}

async fn cmd_inbound_user_count(args: &[String]) -> Result<String> {
    let mut common = CommonOpts::default();
    let mut tag = String::new();
    let mut i = 0;
    while i < args.len() {
        if let Some((k, v)) = split_flag(&args[i]) {
            if try_parse_common(k, v, args, &mut i, &mut common)? {
                // handled
            } else if k == "tag" {
                tag = take_str_flag(k, v, args, &mut i)?;
            } else {
                bail!("unknown flag for inboundusercount: {}", args[i]);
            }
        } else if tag.is_empty() {
            tag = args[i].clone();
        } else {
            bail!("unexpected argument for inboundusercount: {}", args[i]);
        }
        i += 1;
    }
    ensure!(!tag.is_empty(), "inbound tag is required (-tag)");
    let ch = connect(&common).await?;
    let mut client = HandlerServiceClient::new(ch);
    let resp = client
        .get_inbound_users_count(GetInboundUserRequest {
            tag,
            email: String::new(),
        })
        .await
        .map_err(|s| anyhow::anyhow!("GetInboundUsersCount failed: {}", s.message()))?
        .into_inner();
    pretty(&json!({ "count": resp.count }))
}

// ---------------------------------------------------------------------------
// RoutingService
// ---------------------------------------------------------------------------

async fn cmd_add_rules(args: &[String]) -> Result<String> {
    let mut common = CommonOpts::default();
    let mut should_append = false;
    let mut files = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if let Some((k, v)) = split_flag(&args[i]) {
            if try_parse_common(k, v, args, &mut i, &mut common)? {
                // handled
            } else if k == "append" {
                should_append = parse_bool_flag(v)?;
            } else {
                bail!("unknown flag for adrules: {}", args[i]);
            }
        } else {
            files.push(args[i].clone());
        }
        i += 1;
    }
    ensure!(
        !files.is_empty(),
        "supply at least one routing config JSON file"
    );
    let mut all_rules = Vec::new();
    for file in files {
        let doc = read_json_file(&file)?;
        // The AddRule payload only carries rules; do not drop other routing keys silently.
        if let Some(routing) = doc.get("routing").and_then(Value::as_object) {
            for key in ["balancers", "domainStrategy", "domainMatcher"] {
                if routing.contains_key(key) {
                    crate::log::warn(
                        "infra/conf",
                        &format!(
                            "routing.{key} in {file} is ignored by adrules (only rules are sent)"
                        ),
                    );
                }
            }
        }
        if let Some(rules) = doc
            .get("routing")
            .and_then(|r| r.get("rules"))
            .and_then(Value::as_array)
        {
            all_rules.extend(rules.iter().cloned());
        } else if let Some(rules) = doc.get("rules").and_then(Value::as_array) {
            all_rules.extend(rules.iter().cloned());
        } else if let Some(arr) = doc.as_array() {
            all_rules.extend(arr.iter().cloned());
        } else if doc.is_object() {
            all_rules.push(doc);
        } else {
            bail!("file {file} does not contain routing rules");
        }
    }
    let payload = serde_json::to_vec(&json!({ "rules": all_rules }))?;
    let ch = connect(&common).await?;
    let mut client = RoutingServiceClient::new(ch);
    client
        .add_rule(AddRuleRequest {
            config: Some(RoutingTypedMessage {
                r#type: "json".to_owned(),
                value: payload,
            }),
            should_append,
        })
        .await
        .map_err(|s| anyhow::anyhow!("AddRule failed: {}", s.message()))?;
    pretty(&json!({ "added": all_rules.len(), "append": should_append }))
}

async fn cmd_remove_rules(args: &[String]) -> Result<String> {
    let mut common = CommonOpts::default();
    let mut rule_tags = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if let Some((k, v)) = split_flag(&args[i]) {
            if !try_parse_common(k, v, args, &mut i, &mut common)? {
                bail!("unknown flag for rmrules: {}", args[i]);
            }
        } else {
            rule_tags.push(args[i].clone());
        }
        i += 1;
    }
    ensure!(
        !rule_tags.is_empty(),
        "supply at least one ruleTag to remove"
    );
    let ch = connect(&common).await?;
    let mut client = RoutingServiceClient::new(ch);
    for rule_tag in &rule_tags {
        client
            .remove_rule(RemoveRuleRequest {
                rule_tag: rule_tag.clone(),
            })
            .await
            .map_err(|s| anyhow::anyhow!("RemoveRule({rule_tag}) failed: {}", s.message()))?;
    }
    pretty(&json!({ "removed": rule_tags }))
}

async fn cmd_list_rules(args: &[String]) -> Result<String> {
    let mut common = CommonOpts::default();
    let mut i = 0;
    while i < args.len() {
        if let Some((k, v)) = split_flag(&args[i]) {
            if !try_parse_common(k, v, args, &mut i, &mut common)? {
                bail!("unknown flag for lsrules: {}", args[i]);
            }
        } else {
            bail!("unexpected argument for lsrules: {}", args[i]);
        }
        i += 1;
    }
    let ch = connect(&common).await?;
    let mut client = RoutingServiceClient::new(ch);
    let resp = client
        .list_rule(ListRuleRequest {})
        .await
        .map_err(|s| anyhow::anyhow!("ListRule failed: {}", s.message()))?
        .into_inner();
    let items: Vec<Value> = resp
        .rules
        .into_iter()
        .map(|r| json!({ "tag": r.tag, "ruleTag": r.rule_tag }))
        .collect();
    pretty(&json!({ "rules": items }))
}

async fn cmd_balancer_info(args: &[String]) -> Result<String> {
    let mut common = CommonOpts::default();
    let mut tags = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if let Some((k, v)) = split_flag(&args[i]) {
            if !try_parse_common(k, v, args, &mut i, &mut common)? {
                bail!("unknown flag for bi: {}", args[i]);
            }
        } else {
            tags.push(args[i].clone());
        }
        i += 1;
    }
    if tags.is_empty() {
        tags.push(String::new());
    }
    let ch = connect(&common).await?;
    let mut client = RoutingServiceClient::new(ch);
    let mut results = Vec::new();
    for tag in &tags {
        let resp = client
            .get_balancer_info(GetBalancerInfoRequest { tag: tag.clone() })
            .await
            .map_err(|s| anyhow::anyhow!("GetBalancerInfo({tag}) failed: {}", s.message()))?
            .into_inner();
        let entry = match resp.balancer {
            Some(b) => json!({
                "tag": tag,
                "override": {
                    "target": b.r#override.map(|o| o.target).unwrap_or_default()
                },
                "principleTarget": {
                    "tag": b.principle_target.map(|p| p.tag).unwrap_or_default()
                }
            }),
            None => json!({ "tag": tag }),
        };
        results.push(entry);
    }
    if results.len() == 1 {
        pretty(&results[0])
    } else {
        pretty(&json!({ "balancers": results }))
    }
}

async fn cmd_balancer_override(args: &[String]) -> Result<String> {
    let mut common = CommonOpts::default();
    let mut balancer_tag = String::new();
    let mut target = String::new();
    let mut remove = false;
    let mut i = 0;
    while i < args.len() {
        if let Some((k, v)) = split_flag(&args[i]) {
            if try_parse_common(k, v, args, &mut i, &mut common)? {
                // handled
            } else if k == "b" || k == "balancer" {
                balancer_tag = take_str_flag(k, v, args, &mut i)?;
            } else if k == "r" || k == "remove" {
                remove = parse_bool_flag(v)?;
            } else {
                bail!("unknown flag for bo: {}", args[i]);
            }
        } else if target.is_empty() {
            target = args[i].clone();
        } else {
            bail!("unexpected argument for bo: {}", args[i]);
        }
        i += 1;
    }
    ensure!(!balancer_tag.is_empty(), "balancer tag is required (-b)");
    if remove {
        target.clear();
    } else {
        ensure!(
            !target.is_empty(),
            "outbound target tag is required (or pass -r to remove override)"
        );
    }
    let ch = connect(&common).await?;
    let mut client = RoutingServiceClient::new(ch);
    client
        .override_balancer_target(OverrideBalancerTargetRequest {
            balancer_tag: balancer_tag.clone(),
            target: target.clone(),
        })
        .await
        .map_err(|s| anyhow::anyhow!("OverrideBalancerTarget failed: {}", s.message()))?;
    pretty(&json!({ "balancerTag": balancer_tag, "target": target }))
}

async fn cmd_source_ip_block(args: &[String]) -> Result<String> {
    let mut common = CommonOpts::default();
    let mut outbound = String::new();
    let mut inbound = String::new();
    let mut reset = false;
    let mut rule_tag = "sourceIpBlock".to_owned();
    let mut ips = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if let Some((k, v)) = split_flag(&args[i]) {
            if try_parse_common(k, v, args, &mut i, &mut common)? {
                // handled
            } else if k == "ruletag" {
                rule_tag = take_str_flag(k, v, args, &mut i)?;
            } else if k == "outbound" {
                outbound = take_str_flag(k, v, args, &mut i)?;
            } else if k == "inbound" {
                inbound = take_str_flag(k, v, args, &mut i)?;
            } else if k == "reset" {
                reset = parse_bool_flag(v)?;
            } else {
                bail!("unknown flag for sib: {}", args[i]);
            }
        } else {
            ips.push(args[i].clone());
        }
        i += 1;
    }
    ensure!(!outbound.is_empty(), "outbound tag is required (-outbound)");
    ensure!(!ips.is_empty(), "supply at least one source IP or CIDR");
    ensure!(!rule_tag.is_empty(), "ruletag must not be empty");
    let mut rule = Map::new();
    rule.insert("type".into(), Value::String("field".into()));
    rule.insert("ruleTag".into(), Value::String(rule_tag.clone()));
    rule.insert("outboundTag".into(), Value::String(outbound.clone()));
    rule.insert(
        "source".into(),
        Value::Array(ips.iter().cloned().map(Value::String).collect()),
    );
    if !inbound.is_empty() {
        rule.insert(
            "inboundTag".into(),
            Value::Array(vec![Value::String(inbound)]),
        );
    }
    let payload = serde_json::to_vec(&json!({ "rules": [Value::Object(rule)] }))?;
    let ch = connect(&common).await?;
    let mut client = RoutingServiceClient::new(ch);
    if reset {
        let _ = client
            .remove_rule(RemoveRuleRequest {
                rule_tag: rule_tag.clone(),
            })
            .await;
    }
    client
        .add_rule(AddRuleRequest {
            config: Some(RoutingTypedMessage {
                r#type: "json".to_owned(),
                value: payload,
            }),
            should_append: true,
        })
        .await
        .map_err(|s| anyhow::anyhow!("sib AddRule failed: {}", s.message()))?;
    pretty(&json!({ "ruleTag": rule_tag, "outbound": outbound, "source": ips }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::Backend;
    use crate::routing::{Outbound, Router, RoutingConfig};
    use crate::state::{State, Traffic, User as StateUser, user_key};
    use std::collections::{HashMap, HashSet};
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{Arc, RwLock};
    use std::time::Instant;

    fn free_tcp_port() -> u16 {
        use std::sync::atomic::{AtomicU16, Ordering};
        static NEXT: AtomicU16 = AtomicU16::new(23_100);
        loop {
            let port = NEXT.fetch_add(1, Ordering::Relaxed);
            if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
                return port;
            }
        }
    }

    async fn assert_tcp_port_closed(port: u16) {
        // A handshake already queued in the accept backlog may finish just after
        // the listener closes; retry briefly rather than failing on that one.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        loop {
            match tokio::time::timeout(
                Duration::from_millis(100),
                tokio::net::TcpStream::connect(("127.0.0.1", port)),
            )
            .await
            {
                Ok(Err(_)) | Err(_) => return,
                Ok(Ok(stream)) => drop(stream),
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "listener on port {port} must be closed"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    fn sv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    async fn spawn_test_api_server() -> (String, Arc<State>, tokio::task::JoinHandle<()>) {
        let outbounds: Vec<Outbound> = serde_json::from_value(json!([
            {"tag": "DIRECT", "protocol": "freedom"},
            {"tag": "PROXY_A", "protocol": "blackhole"},
            {"tag": "PROXY_B", "protocol": "blackhole"}
        ]))
        .unwrap();
        let routing_cfg: RoutingConfig = serde_json::from_value(json!({
            "balancers": [{
                "tag": "bal-1",
                "selector": ["PROXY_"]
            }],
            "rules": [{
                "type": "field",
                "ruleTag": "initial-rule",
                "domain": ["full:balanced.example"],
                "balancerTag": "bal-1"
            }]
        }))
        .unwrap();
        let router = Router::new(routing_cfg, outbounds, None, None).unwrap();

        let seed_uid = uuid::Uuid::new_v4();
        let seed_user = StateUser::new("seed@example.com".into(), "")
            .unwrap()
            .with_id(seed_uid);
        let traffic = Arc::new(Traffic::default());
        let meter = crate::state::Meter::new(
            traffic.clone(),
            "vless-in",
            None,
            "seed@example.com",
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
        );
        meter.add(1024, true);
        meter.add(4096, false);

        let state = Arc::new(State {
            inbounds: RwLock::new(HashMap::from([(
                "vless-in".to_owned(),
                Arc::new(RwLock::new(crate::state::UserMap::from_iter([(
                    user_key(seed_uid),
                    seed_user,
                )]))),
            )])),
            ss2022: RwLock::default(),
            shadowsocks: RwLock::default(),
            hysteria: RwLock::default(),
            configured_inbounds: RwLock::new(HashMap::new()),
            dynamic_inbounds: RwLock::new(HashMap::new()),
            removed_inbounds: RwLock::new(HashSet::new()),
            mutations: tokio::sync::Mutex::new(()),
            stats: traffic,
            started: Instant::now(),
        });
        let backend = Arc::new(Backend::Native(router));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let st_clone = state.clone();
        let task = tokio::spawn(async move {
            // The seeded session stays open, and so online, while the API serves.
            let _session = meter;
            let _ = crate::api::serve_tcp_listener(listener, st_clone, backend).await;
        });
        (addr, state, task)
    }

    #[tokio::test]
    async fn api_cli_end_to_end_stats_users_inbounds_outbounds_routing_logger() {
        let _log = crate::log::test_log_guard();
        let (addr, _state, server_task) = spawn_test_api_server().await;
        let sflag = format!("--server={addr}");

        // Help works without connecting
        let help = execute_api(&sv(&["--help"])).await.unwrap();
        assert!(help.contains("statsquery"));
        assert!(help.contains("restartlogger"));

        // 1. restartlogger
        let out = execute_api(&sv(&["restartlogger", &sflag])).await.unwrap();
        assert_eq!(serde_json::from_str::<Value>(&out).unwrap(), json!({}));

        // 2. stats / statsquery / statssys / statsonline / statsonlineiplist / statsgetallonlineusers
        let out = execute_api(&sv(&[
            "stats",
            &sflag,
            "-name",
            "user>>>seed@example.com>>>traffic>>>uplink",
        ]))
        .await
        .unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["stat"]["value"], 1024);

        let out = execute_api(&sv(&[
            "statsquery",
            "-s",
            &addr,
            "-pattern=seed@example.com",
        ]))
        .await
        .unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["stat"].as_array().unwrap().len(), 2);

        let out = execute_api(&sv(&["statssys", &sflag])).await.unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert!(v.get("Uptime").is_some());

        let out = execute_api(&sv(&["statsonline", &sflag, "-email", "seed@example.com"]))
            .await
            .unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["stat"]["value"], 1);

        let out = execute_api(&sv(&[
            "statsonlineiplist",
            &sflag,
            "-email=seed@example.com",
        ]))
        .await
        .unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert!(v["ips"].get("198.51.100.7").is_some());

        let out = execute_api(&sv(&[
            "statsonlineiplist",
            &sflag,
            "-all",
            "-include-traffic",
        ]))
        .await
        .unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        let users = v["users"].as_array().unwrap();
        assert_eq!(users.len(), 1);
        assert_eq!(users[0]["traffic"]["downlink"], 4096);

        let out = execute_api(&sv(&["statsgetallonlineusers", &sflag]))
            .await
            .unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["users"], json!(["user>>>seed@example.com>>>online"]));

        // 3. Handler: lsi, inbounduser, inboundusercount, adu, rmu, adi, rmi, lso, ado, rmo
        let out = execute_api(&sv(&["lsi", &sflag, "--isOnlyTags=true"]))
            .await
            .unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["inbounds"][0]["tag"], "vless-in");

        let out = execute_api(&sv(&["inboundusercount", &sflag, "-tag=vless-in"]))
            .await
            .unwrap();
        assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["count"], 1);

        let new_uid = uuid::Uuid::new_v4().to_string();
        let out = execute_api(&sv(&[
            "adu",
            &sflag,
            "-tag=vless-in",
            &format!("-id={new_uid}"),
            "-email=alice@example.com",
            "-flow=xtls-rprx-vision",
        ]))
        .await
        .unwrap();
        assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["added"], 1);

        let out = execute_api(&sv(&[
            "inbounduser",
            &sflag,
            "-tag=vless-in",
            "-email=alice@example.com",
        ]))
        .await
        .unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["users"].as_array().unwrap().len(), 1);
        assert_eq!(v["users"][0]["account"]["id"], new_uid);
        assert_eq!(v["users"][0]["account"]["flow"], "xtls-rprx-vision");

        execute_api(&sv(&["rmu", &sflag, "-tag=vless-in", "alice@example.com"]))
            .await
            .unwrap();
        let out = execute_api(&sv(&["inboundusercount", &sflag, "-tag=vless-in"]))
            .await
            .unwrap();
        assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["count"], 1);

        // File-based adi / rmi and ado / rmo
        let tmp = std::env::temp_dir().join(format!("xrust-cli-api-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let ib_file = tmp.join("ib.json");
        let dyn_port = free_tcp_port();
        std::fs::write(
            &ib_file,
            format!(
                r#"{{"inbounds":[{{"tag":"dyn-in","protocol":"vless","listen":"127.0.0.1","port":{dyn_port},"settings":{{"decryption":"none","clients":[]}}}}]}}"#
            ),
        )
        .unwrap();
        execute_api(&sv(&["adi", &sflag, ib_file.to_str().unwrap()]))
            .await
            .unwrap();
        tokio::net::TcpStream::connect(("127.0.0.1", dyn_port))
            .await
            .expect("adi must start the listener");
        let out = execute_api(&sv(&["lsi", &sflag])).await.unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&out).unwrap()["inbounds"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        execute_api(&sv(&["rmi", &sflag, "dyn-in"])).await.unwrap();
        assert_tcp_port_closed(dyn_port).await;

        let ob_file = tmp.join("ob.json");
        std::fs::write(
            &ob_file,
            r#"{"outbounds":[{"tag":"DYN_BLK","protocol":"blackhole"}]}"#,
        )
        .unwrap();
        execute_api(&sv(&["ado", &sflag, ob_file.to_str().unwrap()]))
            .await
            .unwrap();
        let out = execute_api(&sv(&["lso", &sflag])).await.unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&out).unwrap()["outbounds"]
                .as_array()
                .unwrap()
                .len(),
            4
        );
        execute_api(&sv(&["rmo", &sflag, "DYN_BLK"])).await.unwrap();

        // 4. Routing: lsrules, adrules, rmrules, bi, bo, sib
        let rules_file = tmp.join("rules.json");
        std::fs::write(
            &rules_file,
            r#"{"routing":{"rules":[{"type":"field","ruleTag":"r-cli","domain":["full:ads.example"],"outboundTag":"PROXY_A"}]}}"#,
        )
        .unwrap();
        execute_api(&sv(&[
            "adrules",
            &sflag,
            "-append",
            rules_file.to_str().unwrap(),
        ]))
        .await
        .unwrap();
        let out = execute_api(&sv(&["lsrules", &sflag])).await.unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["rules"].as_array().unwrap().len(), 2);

        execute_api(&sv(&["rmrules", &sflag, "r-cli"]))
            .await
            .unwrap();
        let out = execute_api(&sv(&["lsrules", &sflag])).await.unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&out).unwrap()["rules"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        let out = execute_api(&sv(&["bi", &sflag, "bal-1"])).await.unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["override"]["target"], "");

        execute_api(&sv(&["bo", &sflag, "-b", "bal-1", "PROXY_B"]))
            .await
            .unwrap();
        let out = execute_api(&sv(&["bi", &sflag, "bal-1"])).await.unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&out).unwrap()["override"]["target"],
            "PROXY_B"
        );

        execute_api(&sv(&["bo", &sflag, "-b=bal-1", "-r"]))
            .await
            .unwrap();
        let out = execute_api(&sv(&["bi", &sflag, "bal-1"])).await.unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&out).unwrap()["override"]["target"],
            ""
        );

        execute_api(&sv(&[
            "sib",
            &sflag,
            "-outbound=PROXY_A",
            "-inbound=vless-in",
            "198.51.100.1",
        ]))
        .await
        .unwrap();
        let out = execute_api(&sv(&["lsrules", &sflag])).await.unwrap();
        assert!(out.contains("sourceIpBlock"));

        execute_api(&sv(&[
            "sib",
            &sflag,
            "-outbound=PROXY_A",
            "-ruletag=custom-sib",
            "198.51.100.2",
        ]))
        .await
        .unwrap();
        let out = execute_api(&sv(&["lsrules", &sflag])).await.unwrap();
        assert!(out.contains("custom-sib"));

        let _ = std::fs::remove_dir_all(&tmp);
        server_task.abort();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn api_cli_connects_over_linux_abstract_unix_socket() {
        let outbounds: Vec<Outbound> =
            serde_json::from_value(json!([{"tag": "DIRECT", "protocol": "freedom"}])).unwrap();
        let router = Router::new(RoutingConfig::default(), outbounds, None, None).unwrap();
        let state = Arc::new(State {
            inbounds: RwLock::new(HashMap::from([(
                "abs-in".to_owned(),
                Arc::new(RwLock::new(Default::default())),
            )])),
            ss2022: RwLock::default(),
            shadowsocks: RwLock::default(),
            hysteria: RwLock::default(),
            configured_inbounds: RwLock::new(HashMap::new()),
            dynamic_inbounds: RwLock::new(HashMap::new()),
            removed_inbounds: RwLock::new(HashSet::new()),
            mutations: tokio::sync::Mutex::new(()),
            stats: Arc::new(Traffic::default()),
            started: Instant::now(),
        });
        let backend = Arc::new(Backend::Native(router));
        let sock_name = format!("@xrust-cli-api-{}", uuid::Uuid::new_v4().simple());
        let srv_name = sock_name.clone();
        let server_task = tokio::spawn(async move {
            let _ = crate::api::serve(srv_name, state, backend).await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;

        let out = execute_api(&sv(&["lsi", "-s", &sock_name, "--isOnlyTags=true"]))
            .await
            .unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["inbounds"][0]["tag"], "abs-in");

        server_task.abort();
    }
}
