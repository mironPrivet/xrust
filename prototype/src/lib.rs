pub mod abi;
pub mod address;
mod api;
mod backend;
mod balancer;
mod bbr;
mod bdp;
mod cert_reload;
mod cli;
mod cli_api;
mod cli_tls;
mod client;
#[cfg(test)]
mod client_profile_tests;
#[cfg(test)]
mod compat_tests;
mod config;
mod dns;
mod dokodemo;
mod domain_trie;
mod egress;
pub mod embed;
mod fakedns;
mod fallback;
mod fallback_limit;
mod finalmask;
mod geodata;
mod go_router;
mod grpc;
#[cfg(test)]
mod h3_backpressure_tests;
mod half_close;
pub mod hints;
#[cfg(test)]
mod hints_e2e_tests;
mod httpupgrade;
mod hysteria;
mod hysteria_out;
mod inbound_pipeline;
mod log;
mod masquerade;
pub mod metrics;
mod mimic;
mod mux;
mod net_monitor;
#[cfg(test)]
mod panel_compat_tests;
mod proxy_protocol;
mod quic;
#[cfg(test)]
mod reality_handshake_tests;
mod reload;
mod retired;
mod reverse;
mod routing;
mod shadowsocks;
mod shaper;
mod sniff;
mod splice;
mod ss2022;
mod state;
mod tblocker;
mod tls_stream;
mod transport;
mod tun;
mod udp;
mod udpmask;
mod version;
mod vision;
mod vless;
pub mod vless_enc;
mod webhook;
mod wireguard;
mod ws;
mod xhttp;
mod xhttp_client;
mod xhttp_config;
mod xhttp_link;

use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use backend::{Backend, Flow, Tunnel};
use config::{Inbound, RealityTarget, SocketOptions, Transport, VerifyServerName};
use rustls::server::RealityClientHelloProbe;
use socket2::{Domain, Protocol, Socket, Type};
use state::{Meter, Metered, Traffic};
use subtle::ConstantTimeEq;
use tls_stream::{DirectWrite, SpliceReader, TlsStream};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout, timeout_at};
use uuid::Uuid;
use vless::read_target_allow_zero_port;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_INBOUND_CONNECTIONS: usize = 32_768;
const LISTEN_BACKLOG: i32 = 65_535;

fn remnanode_api_socket(configured: Option<String>, environment: Option<String>) -> Option<String> {
    configured.or_else(|| {
        environment.and_then(|name| {
            let name = name.trim();
            if name.is_empty() {
                None
            } else if name.starts_with('@') {
                Some(name.to_owned())
            } else {
                Some(format!("@{name}"))
            }
        })
    })
}

#[cfg(test)]
mod remnanode_api_socket_tests {
    use super::remnanode_api_socket;

    #[test]
    fn keeps_socket_from_injected_api_inbound() {
        assert_eq!(
            remnanode_api_socket(Some("@profile-api".into()), Some("env-api".into())),
            Some("@profile-api".into())
        );
    }

    #[test]
    fn falls_back_to_remnanode_environment_socket() {
        assert_eq!(
            remnanode_api_socket(None, Some("xtls-api-runtime".into())),
            Some("@xtls-api-runtime".into())
        );
        assert_eq!(
            remnanode_api_socket(None, Some("@xtls-api-runtime".into())),
            Some("@xtls-api-runtime".into())
        );
    }

    #[test]
    fn ignores_empty_environment_socket() {
        assert_eq!(remnanode_api_socket(None, Some("  ".into())), None);
    }

    #[test]
    fn parses_xray_compatible_cli_arguments() {
        use super::{CliAction, parse_cli};
        let s = |items: &[&str]| items.iter().map(|v| (*v).to_owned()).collect::<Vec<_>>();
        assert_eq!(parse_cli(s(&["version"])).unwrap(), CliAction::Version);
        assert_eq!(parse_cli(s(&["-version"])).unwrap(), CliAction::Version);
        assert_eq!(parse_cli(s(&["--version"])).unwrap(), CliAction::Version);
        assert_eq!(parse_cli(s(&["-v"])).unwrap(), CliAction::Version);
        assert_eq!(
            parse_cli(s(&["run", "-c", "a.json"])).unwrap(),
            CliAction::Run {
                paths: vec!["a.json".into()],
                test_only: false,
                dump: false,
                watch_secs: None,
            }
        );
        assert_eq!(
            parse_cli(s(&["run", "-c", "a.json", "-test"])).unwrap(),
            CliAction::Run {
                paths: vec!["a.json".into()],
                test_only: true,
                dump: false,
                watch_secs: None,
            }
        );
        assert_eq!(
            parse_cli(s(&["-test", "-config=a.json", "-format=json"])).unwrap(),
            CliAction::Run {
                paths: vec!["a.json".into()],
                test_only: true,
                dump: false,
                watch_secs: None,
            }
        );
        assert_eq!(
            parse_cli(s(&["run", "-c", "a.json", "-c", "b.json"])).unwrap(),
            CliAction::Run {
                paths: vec!["a.json".into(), "b.json".into()],
                test_only: false,
                dump: false,
                watch_secs: None,
            }
        );
        assert_eq!(
            parse_cli(s(&["a.json"])).unwrap(),
            CliAction::Run {
                paths: vec!["a.json".into()],
                test_only: false,
                dump: false,
                watch_secs: None,
            }
        );
        assert_eq!(
            parse_cli(s(&["run", "-c", "a.json", "--watch=5"])).unwrap(),
            CliAction::Run {
                paths: vec!["a.json".into()],
                test_only: false,
                dump: false,
                watch_secs: Some(5),
            }
        );
        assert_eq!(parse_cli(s(&["help"])).unwrap(), CliAction::Help(None));
        assert_eq!(
            parse_cli(s(&["help", "api"])).unwrap(),
            CliAction::Help(Some("api".into()))
        );
        assert_eq!(
            parse_cli(s(&["api", "statssys"])).unwrap(),
            CliAction::Api(s(&["statssys"]))
        );
        assert_eq!(
            parse_cli(s(&["tls", "cert", "--ca"])).unwrap(),
            CliAction::Tls(s(&["cert", "--ca"]))
        );
        assert_eq!(
            parse_cli(s(&["mlkem768"])).unwrap(),
            CliAction::Mlkem768(vec![])
        );
        assert_eq!(
            parse_cli(s(&["ed25519"])).unwrap(),
            CliAction::Ed25519(vec![])
        );
        assert_eq!(
            parse_cli(s(&["base64", "encode", "-"])).unwrap(),
            CliAction::Base64(s(&["encode", "-"]))
        );
        assert_eq!(
            parse_cli(s(&["convert", "json", "stdin:"])).unwrap(),
            CliAction::Convert(s(&["json", "stdin:"]))
        );
        assert_eq!(
            parse_cli(s(&["uuid", "-i", "example"])).unwrap(),
            CliAction::Uuid(s(&["-i", "example"]))
        );
        assert_eq!(
            parse_cli(s(&["x25519"])).unwrap(),
            CliAction::X25519 {
                args: vec![],
                std_encoding: false
            }
        );
        assert_eq!(
            parse_cli(s(&["mldsa65"])).unwrap(),
            CliAction::Mldsa65(vec![])
        );
        assert!(parse_cli(s(&["run", "-format", "yaml", "-c", "a.json"])).is_err());
        assert!(parse_cli(s(&[])).is_err());
    }
}

#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Freed pages go back within a tenth of a second, so idle memory stays low.
#[cfg(target_env = "musl")]
#[allow(non_upper_case_globals)]
#[unsafe(export_name = "_rjem_malloc_conf")]
pub static malloc_conf: &[u8] =
    b"background_thread:true,narenas:4,dirty_decay_ms:100,muzzy_decay_ms:0,thp:never,metadata_thp:disabled,tcache_max:32768\0";

#[derive(Debug, PartialEq, Eq)]
enum CliAction {
    Version,
    Help(Option<String>),
    Api(Vec<String>),
    Tls(Vec<String>),
    Uuid(Vec<String>),
    X25519 {
        args: Vec<String>,
        std_encoding: bool,
    },
    Ed25519(Vec<String>),
    Mldsa65(Vec<String>),
    Mlkem768(Vec<String>),
    VlessEnc,
    Base64(Vec<String>),
    Convert(Vec<String>),
    Run {
        paths: Vec<String>,
        test_only: bool,
        dump: bool,
        watch_secs: Option<u64>,
    },
}

fn parse_cli(args: impl IntoIterator<Item = String>) -> Result<CliAction> {
    let mut args = args.into_iter().peekable();
    let Some(first) = args.peek() else {
        bail!("supply a config file");
    };
    match first.as_str() {
        "version" | "-version" | "--version" | "-v" => return Ok(CliAction::Version),
        "help" | "-h" | "--help" => {
            args.next();
            return Ok(CliAction::Help(args.next()));
        }
        "api" => {
            args.next();
            return Ok(CliAction::Api(args.collect()));
        }
        "tls" => {
            args.next();
            return Ok(CliAction::Tls(args.collect()));
        }
        "uuid" => {
            args.next();
            return Ok(CliAction::Uuid(args.collect()));
        }
        "x25519" => {
            args.next();
            return Ok(CliAction::X25519 {
                args: args.collect(),
                std_encoding: false,
            });
        }
        "wg" => {
            args.next();
            return Ok(CliAction::X25519 {
                args: args.collect(),
                std_encoding: true,
            });
        }
        "ed25519" => {
            args.next();
            return Ok(CliAction::Ed25519(args.collect()));
        }
        "mldsa65" => {
            args.next();
            return Ok(CliAction::Mldsa65(args.collect()));
        }
        "mlkem768" => {
            args.next();
            return Ok(CliAction::Mlkem768(args.collect()));
        }
        "vlessenc" => {
            return Ok(CliAction::VlessEnc);
        }
        "base64" => {
            args.next();
            return Ok(CliAction::Base64(args.collect()));
        }
        "convert" => {
            args.next();
            return Ok(CliAction::Convert(args.collect()));
        }
        "run" => {
            args.next();
        }
        _ => {}
    }
    let mut test_only = false;
    let mut dump = false;
    let mut watch_secs: Option<u64> = None;
    let mut paths: Vec<String> = Vec::new();
    while let Some(arg) = args.next() {
        if matches!(arg.as_str(), "-test" | "--test") {
            test_only = true;
        } else if matches!(arg.as_str(), "-dump" | "--dump") {
            dump = true;
        } else if matches!(arg.as_str(), "-watch" | "--watch") {
            watch_secs = Some(5);
        } else if let Some(value) = arg
            .strip_prefix("-watch=")
            .or_else(|| arg.strip_prefix("--watch="))
        {
            let secs: u64 = value.parse().context("invalid --watch interval")?;
            ensure!(secs > 0, "--watch interval must be positive");
            watch_secs = Some(secs);
        } else if matches!(arg.as_str(), "-c" | "-config" | "--config") {
            let value = args.next().context("missing config path")?;
            paths.push(value);
        } else if let Some(value) = arg
            .strip_prefix("-c=")
            .or_else(|| arg.strip_prefix("-config="))
            .or_else(|| arg.strip_prefix("--config="))
        {
            ensure!(!value.is_empty(), "missing config path");
            paths.push(value.to_owned());
        } else if matches!(arg.as_str(), "-confdir" | "--confdir" | "-d") {
            let dir = args.next().context("missing confdir path")?;
            for file in cli::confdir_files(std::path::Path::new(&dir))? {
                paths.push(file.to_string_lossy().into_owned());
            }
        } else if let Some(dir) = arg
            .strip_prefix("-confdir=")
            .or_else(|| arg.strip_prefix("--confdir="))
            .or_else(|| arg.strip_prefix("-d="))
        {
            ensure!(!dir.is_empty(), "missing confdir path");
            for file in cli::confdir_files(std::path::Path::new(dir))? {
                paths.push(file.to_string_lossy().into_owned());
            }
        } else if matches!(arg.as_str(), "-format" | "--format") {
            let value = args.next().context("missing config format")?;
            ensure!(
                matches!(value.as_str(), "json" | "auto"),
                "unsupported config format: {value}"
            );
        } else if let Some(value) = arg
            .strip_prefix("-format=")
            .or_else(|| arg.strip_prefix("--format="))
        {
            ensure!(
                matches!(value, "json" | "auto"),
                "unsupported config format: {value}"
            );
        } else if arg.starts_with('-') {
            bail!("unsupported CLI argument: {arg}");
        } else {
            ensure!(paths.is_empty(), "unsupported CLI arguments");
            paths.push(arg);
        }
    }
    ensure!(!paths.is_empty(), "supply a config file");
    Ok(CliAction::Run {
        paths,
        test_only,
        dump,
        watch_secs,
    })
}

pub async fn run_cli() -> Result<()> {
    let action = parse_cli(std::env::args().skip(1))?;
    // Every mode that prints and exits may be piped into a reader that closes
    // early (`| head -n 1`). Restore SIGPIPE there, as Xray does, instead of
    // panicking from `println!`. The daemon keeps Rust's ignored disposition so
    // a lost log consumer cannot terminate live tunnels.
    if !matches!(
        &action,
        CliAction::Run {
            test_only: false,
            dump: false,
            ..
        }
    ) {
        cli::allow_sigpipe();
    }
    let (paths, test_only, dump, watch_secs) = match action {
        CliAction::Version => {
            println!("{}", version::banner());
            println!("A native Rust implementation of Xray-core.");
            return Ok(());
        }
        CliAction::Help(topic) => {
            cli::print_help_for(topic.as_deref());
            return Ok(());
        }
        CliAction::Api(args) => return cli_api::run_api(&args).await,
        CliAction::Tls(args) => return cli_tls::run_tls(&args).await,
        CliAction::Uuid(args) => return cli::run_uuid(&args),
        CliAction::X25519 { args, std_encoding } => return cli::run_x25519(&args, std_encoding),
        CliAction::Ed25519(args) => return cli::run_ed25519(&args),
        CliAction::Mldsa65(args) => return cli::run_mldsa65(&args),
        CliAction::Mlkem768(args) => return cli::run_mlkem768(&args),
        CliAction::VlessEnc => return cli::run_vlessenc(),
        CliAction::Base64(args) => return cli::run_base64(&args),
        CliAction::Convert(args) => return cli::run_convert(&args),
        CliAction::Run {
            paths,
            test_only,
            dump,
            watch_secs,
        } => (paths, test_only, dump, watch_secs),
    };
    if dump {
        println!("{}", config::dump_merged(&paths).await?);
        return Ok(());
    }
    // The fingerprints come from the very tree that is loaded; the tree itself is dropped.
    let (mut config, initial_prints) =
        config::load_many_with(&paths, reload::udp_fingerprints).await?;
    if test_only {
        println!("{}: Configuration OK", version::short());
        return Ok(());
    }
    log::started();
    config.state.stats.start_housekeeping();
    tblocker::registry().attach_state(&config.state);
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let net_backend = config.backend.clone();
    let _net_monitor = net_monitor::spawn_default(
        shutdown_rx.clone(),
        Arc::new(move |_kind| {
            if let Backend::Native(router) = net_backend.as_ref() {
                router.on_network_changed();
            }
        }),
    );
    let config_watch_interval = watch_secs
        .or_else(|| {
            std::env::var("XRUST_CONFIG_WATCH_SECS")
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .filter(|&s| s > 0)
        })
        .map(Duration::from_secs);
    let reloader = Arc::new(reload::ConfigReloader::new(
        paths,
        config.state.clone(),
        config.backend.clone(),
        config.cert_reloader.clone(),
    ));
    reloader.start_initial(&mut config).await?;
    reloader.remember_initial(initial_prints).await;
    let _reload_watcher = reloader.spawn_watcher(
        Duration::from_secs(30),
        config_watch_interval,
        shutdown_rx.clone(),
    );
    let mut services = JoinSet::new();
    if matches!(config.backend.as_ref(), Backend::Native(_)) {
        services.spawn(balancer::observe_supervise(
            config.backend.clone(),
            None,
            None,
            shutdown_rx.clone(),
        ));
    }
    // Expired tblocker bans are otherwise only swept when a table fills up.
    services.spawn(sweep_bans_periodically(Duration::from_secs(60)));
    let api_socket = remnanode_api_socket(
        config.api_socket.take(),
        std::env::var("XTLS_API_SOCKET_PATH").ok(),
    );
    if let Some(name) = api_socket {
        services.spawn(api::serve_with_reloader(
            name,
            config.state.clone(),
            config.backend.clone(),
            Some(reloader.clone()),
        ));
    }
    if let Some(address) = config.api_tcp {
        services.spawn(api::serve_tcp_with_reloader(
            address,
            config.state.clone(),
            config.backend.clone(),
            Some(reloader.clone()),
        ));
    }
    if let Some(metrics_addr) = config.metrics_listen {
        let listener = TcpListener::bind(metrics_addr).await?;
        services.spawn(metrics::serve(
            listener,
            config.state.stats.metrics.clone(),
            shutdown_rx.clone(),
        ));
    }
    let monitor = async {
        match config.companion.as_mut() {
            Some(child) => child.wait().await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        result = shutdown_signal() => {
            result?;
        }
        result = monitor => bail!("routing companion exited ({})", result?),
        // `Some(..)`: the set is empty with the Go routing companion and no API
        // listener, and an empty set must not end the process.
        Some(res) = services.join_next() => {
            res??;
            bail!("service unexpectedly exited");
        }
        error = reloader.wait_inbound_failure() => return Err(error),
    }
    {
        config.state.stats.load_sampler.set_draining(true);
        let _ = shutdown_tx.send(true);
        let quic_endpoints = reloader.stop_all().await;
        let drain_secs = std::env::var("XRUST_DRAIN_TIMEOUT_SECS")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(5);
        let active = config.state.stats.metrics.total_active_connections();
        if active > 0 {
            log::warn(
                "core",
                &format!(
                    "graceful shutdown: stopped accepting new connections, draining {active} active connection(s) (timeout {drain_secs}s)"
                ),
            );
            let drained = config
                .state
                .stats
                .metrics
                .drain(Duration::from_secs(drain_secs))
                .await;
            if !drained {
                let remaining = config.state.stats.metrics.total_active_connections();
                log::warn(
                    "core",
                    &format!(
                        "graceful shutdown: drain timeout reached with {remaining} connection(s) still active"
                    ),
                );
            }
        }
        for endpoint in quic_endpoints {
            endpoint.close(0u32.into(), b"shutdown");
        }
        services.abort_all();
    }
    if let Some(mut child) = config.companion.take() {
        child.kill().await?;
    }
    Ok(())
}

async fn shutdown_signal() -> Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await?;
    }
    Ok(())
}

pub(crate) fn bind(inbound: &Inbound, address: SocketAddr) -> Result<TcpListener> {
    let mut address = address;
    // A config that names 0.0.0.0 asks for IPv4; the dual-stack socket is an
    // implementation detail and must not become IPv6-only through v6only.
    let ipv4_wildcard = address.is_ipv4() && address.ip().is_unspecified();
    if ipv4_wildcard {
        address = SocketAddr::from((Ipv6Addr::UNSPECIFIED, address.port()));
    }
    let socket = Socket::new(
        Domain::for_address(address),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    if address.is_ipv6() {
        let only_v6 = !ipv4_wildcard && inbound.socket_options.v6only;
        if let Err(error) = socket.set_only_v6(only_v6) {
            warn_sockopt(error, "v6only");
        }
    }
    socket.set_reuse_address(true)?;
    apply_listen_sockopt(&socket, &inbound.socket_options)?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if inbound.socket_options.tcp_fast_open_enabled() {
        use std::os::fd::AsRawFd;
        let queue: libc::c_int = inbound.socket_options.tcp_fast_open as libc::c_int;
        // The value is a valid pointer for the duration of this setsockopt call.
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_FASTOPEN,
                (&queue as *const libc::c_int).cast(),
                std::mem::size_of_val(&queue) as libc::socklen_t,
            )
        };
        if result != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    socket.listen(LISTEN_BACKLOG)?;
    Ok(TcpListener::from_std(socket.into())?)
}

/// Binds a TCP listener with inbound `sockopt` for protocols whose listener is
/// created outside the VLESS path.
pub(crate) fn bind_tcp_listener(
    address: SocketAddr,
    options: &SocketOptions,
) -> Result<TcpListener> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    if address.is_ipv6()
        && let Err(error) = socket.set_only_v6(options.v6only)
    {
        warn_sockopt(error, "v6only");
    }
    socket.set_reuse_address(true)?;
    crate::address::apply_tcp_listener_options(&socket, options)?;
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    socket.listen(LISTEN_BACKLOG)?;
    Ok(TcpListener::from_std(socket.into())?)
}

/// Listener socket options applied before binding. `interface` is fatal, as
/// for every other inbound listener; mark and congestion failures only warn.
fn apply_listen_sockopt(socket: &Socket, options: &SocketOptions) -> Result<()> {
    crate::address::apply_tcp_listener_options(socket, options)?;
    Ok(())
}

fn warn_sockopt(error: std::io::Error, what: &str) {
    crate::log::warn(
        "transport/internet",
        &format!("inbound sockopt: {what} failed: {error}"),
    );
}

#[cfg(unix)]
pub(crate) fn bind_unix(unix: &config::UnixListen) -> Result<UnixListener> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    // A socket left behind by an earlier run refuses connections.
    if std::fs::symlink_metadata(&unix.path).is_ok_and(|file| file.file_type().is_socket())
        && std::os::unix::net::UnixStream::connect(&unix.path).is_err()
    {
        std::fs::remove_file(&unix.path)?;
    }
    let listener = UnixListener::bind(&unix.path)
        .with_context(|| format!("listen on {}", unix.path.display()))?;
    if let Some(mode) = unix.mode {
        std::fs::set_permissions(&unix.path, std::fs::Permissions::from_mode(mode))?;
    }
    Ok(listener)
}

pub(crate) type LiveInbound = Arc<std::sync::RwLock<Arc<Inbound>>>;

#[cfg(unix)]
pub(crate) async fn serve_unix(
    listener: UnixListener,
    live: LiveInbound,
    backend: Arc<Backend>,
    traffic: Arc<Traffic>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let slots = Arc::new(Semaphore::new(MAX_INBOUND_CONNECTIONS));
    let (tag, label) = {
        let cur = live.read().unwrap();
        (cur.tag.clone(), cur.transport.label())
    };
    let counters = traffic.metrics.inbound_counters(&tag, label);
    log::info(
        "proxy/vless/inbound",
        &format!("listening unix on {:?} [{tag}]", listener.local_addr()?),
    );
    loop {
        let socket = tokio::select! {
            changed = shutdown.changed() => {
                if shutdown_requested(changed.is_err(), *shutdown.borrow()) {
                    return Ok(());
                }
                continue;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((socket, _)) => socket,
                    Err(error) if error.kind() == std::io::ErrorKind::ConnectionAborted => continue,
                    Err(error) if is_fd_exhaustion(&error) => {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let inbound = live.read().unwrap().clone();
        let (backend, traffic, counters) = (backend.clone(), traffic.clone(), counters.clone());
        tokio::spawn(async move {
            let _slot = slot;
            let _active = traffic.metrics.track_connection(&counters);
            if let Err(error) = unix_session(socket, &inbound, &backend, traffic).await {
                log::emit(
                    log::session_level(&error),
                    "proxy/vless/inbound",
                    &format!("session rejected or closed: {error:#}"),
                );
            }
        });
    }
}

/// The reverse proxy on this host is the peer, and it is trusted.
#[cfg(unix)]
async fn unix_session(
    mut socket: UnixStream,
    inbound: &Arc<Inbound>,
    backend: &Arc<Backend>,
    traffic: Arc<Traffic>,
) -> Result<()> {
    let mut peer = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
    let mut listener = peer;
    if inbound.socket_options.accept_proxy_protocol {
        (peer, listener) = timeout(
            CONNECT_TIMEOUT,
            proxy_protocol::addresses(&mut socket, peer, listener),
        )
        .await??;
    }
    cleartext_session(socket, peer, listener, inbound, backend, traffic).await
}

/// XHTTP over HTTP/3.
pub(crate) async fn serve_http3(
    endpoint: quinn::Endpoint,
    live: LiveInbound,
    backend: Arc<Backend>,
    traffic: Arc<Traffic>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    log::info(
        "transport/internet/splithttp",
        &format!("listening udp (HTTP/3) on {}", endpoint.local_addr()?),
    );
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_INBOUND_CONNECTIONS));
    let (tag, label) = {
        let cur = live.read().unwrap();
        (cur.tag.clone(), cur.transport.label())
    };
    let counters = traffic.metrics.inbound_counters(&tag, label);
    let listener = canonical_address(endpoint.local_addr()?);
    loop {
        let incoming = tokio::select! {
            changed = shutdown.changed() => {
                if shutdown_requested(changed.is_err(), *shutdown.borrow()) {
                    return Ok(());
                }
                continue;
            }
            next = endpoint.accept() => {
                let Some(incoming) = next else {
                    break;
                };
                incoming
            }
        };
        if tblocker::registry().is_ip_banned(canonical_address(incoming.remote_address()).ip()) {
            incoming.refuse();
            continue;
        }
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            incoming.refuse();
            continue;
        };
        let inbound = live.read().unwrap().clone();
        let (backend, traffic, counters) = (backend.clone(), traffic.clone(), counters.clone());
        tokio::spawn(async move {
            let _slot = slot;
            let _active = traffic.metrics.track_connection(&counters);
            let served = async {
                let Transport::Http3 { xhttp, .. } = &inbound.transport else {
                    bail!("not an HTTP/3 inbound");
                };
                let connection = timeout(CONNECT_TIMEOUT, incoming).await??;
                let peer = canonical_address(connection.remote_address());
                let (owner, backend, traffic) = (inbound.clone(), backend.clone(), traffic.clone());
                let session = move |stream, forwarded: Option<std::net::IpAddr>| {
                    let peer = forwarded.map_or(peer, |ip| SocketAddr::new(ip, 0));
                    let (inbound, backend, traffic) =
                        (owner.clone(), backend.clone(), traffic.clone());
                    async move {
                        vless_session(stream, peer, listener, &inbound, &backend, traffic, None)
                            .await
                    }
                };
                xhttp::serve_h3(
                    connection,
                    xhttp,
                    &inbound.socket_options.trusted_x_forwarded_for,
                    session,
                )
                .await
            };
            if let Err(error) = served.await {
                log::emit(
                    log::session_level(&error),
                    "transport/internet/splithttp",
                    &format!("HTTP/3 connection closed: {error:#}"),
                );
            }
        });
    }
    bail!("HTTP/3 endpoint closed")
}

/// gRPC, XHTTP and WebSocket without TLS of their own.
async fn cleartext_session(
    socket: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    peer: SocketAddr,
    listener: SocketAddr,
    inbound: &Arc<Inbound>,
    backend: &Arc<Backend>,
    traffic: Arc<Traffic>,
) -> Result<()> {
    match &inbound.transport {
        Transport::Grpc(settings) => {
            grpc_session(
                socket,
                settings,
                &inbound.socket_options.trusted_x_forwarded_for,
                peer,
                listener,
                inbound,
                backend,
                traffic,
            )
            .await
        }
        Transport::Xhttp(settings) => {
            xhttp_session(
                socket,
                settings,
                &inbound.socket_options.trusted_x_forwarded_for,
                peer,
                listener,
                inbound,
                backend,
                traffic,
            )
            .await
        }
        Transport::WebSocket(settings) => {
            let (stream, forwarded_ip) = timeout(
                CONNECT_TIMEOUT,
                ws::accept(
                    socket,
                    settings,
                    &inbound.socket_options.trusted_x_forwarded_for,
                ),
            )
            .await??;
            let peer = forwarded_ip.map_or(peer, |ip| SocketAddr::new(ip, 0));
            vless_session(
                stream,
                canonical_address(peer),
                canonical_address(listener),
                inbound,
                backend,
                traffic,
                None,
            )
            .await
        }
        Transport::HttpUpgrade(settings) => {
            upgrade_session(socket, settings, peer, listener, inbound, backend, traffic).await
        }
        _ => bail!("not a cleartext transport"),
    }
}

#[allow(clippy::too_many_arguments)]
async fn upgrade_session(
    socket: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    settings: &httpupgrade::Settings,
    peer: SocketAddr,
    listener: SocketAddr,
    inbound: &Arc<Inbound>,
    backend: &Arc<Backend>,
    traffic: Arc<Traffic>,
) -> Result<()> {
    let trusted = &inbound.socket_options.trusted_x_forwarded_for;
    let (stream, forwarded) = timeout(
        CONNECT_TIMEOUT,
        httpupgrade::accept(socket, settings, trusted),
    )
    .await??;
    let peer = forwarded.map_or(peer, |ip| SocketAddr::new(ip, 0));
    vless_session(
        stream,
        canonical_address(peer),
        canonical_address(listener),
        inbound,
        backend,
        traffic,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn grpc_session(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    settings: &grpc::Settings,
    trusted: &[String],
    peer: SocketAddr,
    listener: SocketAddr,
    inbound: &Arc<Inbound>,
    backend: &Arc<Backend>,
    traffic: Arc<Traffic>,
) -> Result<()> {
    grpc::serve(stream, settings, trusted, |stream, forwarded| {
        let (inbound, backend, traffic) = (inbound.clone(), backend.clone(), traffic.clone());
        let peer = forwarded.map_or(peer, |ip| SocketAddr::new(ip, 0));
        async move {
            vless_session(stream, peer, listener, &inbound, &backend, traffic, None).await
        }
    })
    .await
}

#[allow(clippy::too_many_arguments)]
async fn xhttp_session(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    settings: &Arc<xhttp::Settings>,
    trusted: &[String],
    peer: SocketAddr,
    listener: SocketAddr,
    inbound: &Arc<Inbound>,
    backend: &Arc<Backend>,
    traffic: Arc<Traffic>,
) -> Result<()> {
    let (inbound, backend) = (inbound.clone(), backend.clone());
    xhttp::serve(stream, settings, trusted, move |stream, forwarded| {
        let (inbound, backend, traffic) = (inbound.clone(), backend.clone(), traffic.clone());
        let peer = forwarded.map_or(peer, |ip| SocketAddr::new(ip, 0));
        async move {
            let peer = canonical_address(peer);
            vless_session(stream, peer, listener, &inbound, &backend, traffic, None).await
        }
    })
    .await
}

/// What follows a TLS or REALITY handshake without a carrier transport.
async fn raw_session<Io: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut stream: TlsStream<rustls::ServerSide, Io>,
    peer: SocketAddr,
    listener: SocketAddr,
    inbound: &Arc<Inbound>,
    backend: &Arc<Backend>,
    traffic: Arc<Traffic>,
) -> Result<()> {
    if !inbound.fallbacks.is_empty() {
        let head = timeout(CONNECT_TIMEOUT, stream.peek()).await??.to_vec();
        // Closed without a word: Xray does not fall back either.
        if head.is_empty() {
            return Ok(());
        }
        // A version byte and a known account, as Xray tells its clients apart.
        let ours = head.len() >= 18
            && head[0] == 0
            && Uuid::from_slice(&head[1..17]).is_ok_and(|id| {
                inbound
                    .users
                    .read()
                    .unwrap()
                    .contains_key(&state::user_key(id))
            });
        if retired::opens_as_trojan(&head) {
            // Logged only: the client is answered like any stranger.
            log::warn(
                "proxy/vless/inbound",
                &format!("from {peer}: {}", retired::short_message("Trojan")),
            );
        }
        if !ours {
            let fallback = fallback::select(
                &inbound.fallbacks,
                stream.server_name(),
                stream.alpn(),
                &head,
            )
            .context("no fallback matches this connection")?;
            let site = RealitySite {
                target: &fallback.target,
                fragment: None,
                proxy_version: fallback.xver,
                limits: Default::default(),
                peer,
                listener,
            };
            let mut target = site.open(&[]).await?;
            let (mut client_read, mut client_write) = tokio::io::split(stream);
            let (mut target_read, mut target_write) = tokio::io::split(target.io());
            let progress = half_close::Progress::default();
            let up = async {
                let mut reader = progress.reader(&mut client_read);
                half_close::copy(&mut reader, &mut target_write).await?;
                let _ = target_write.shutdown().await;
                Ok::<_, anyhow::Error>(())
            };
            let down = async {
                let mut reader = progress.reader(&mut target_read);
                half_close::copy(&mut reader, &mut client_write).await?;
                let _ = client_write.shutdown().await;
                Ok::<_, anyhow::Error>(())
            };
            half_close::join(up, down, progress.clone()).await?;
            return Ok(());
        }
    }
    let direct = stream.direct_read_control();
    vless_session(
        stream,
        peer,
        listener,
        inbound,
        backend,
        traffic,
        Some(direct),
    )
    .await
}

pub(crate) async fn serve(
    listener: TcpListener,
    live: LiveInbound,
    backend: Arc<Backend>,
    traffic: Arc<Traffic>,
    shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let (tag, label) = {
        let cur = live.read().unwrap();
        (cur.tag.clone(), cur.transport.label())
    };
    let mut acceptor =
        inbound_pipeline::TcpAcceptor::new(listener, tag, label, traffic.clone(), shutdown);
    log::info(
        "transport/internet/tcp",
        &format!(
            "listening tcp on {} [{}, {}]",
            acceptor.local_addr()?,
            acceptor.tag(),
            acceptor.protocol(),
        ),
    );
    while let Some(accepted) = acceptor.next().await? {
        let inbound = live.read().unwrap().clone();
        let backend = backend.clone();
        let traffic = traffic.clone();
        tokio::spawn(async move {
            let _slot = accepted._slot;
            let _active = accepted._active;
            if let Err(error) =
                session(accepted.socket, accepted.peer, &inbound, &backend, traffic).await
            {
                inbound_pipeline::log_inbound_error(
                    &inbound.tag,
                    inbound.transport.label(),
                    Some(accepted.peer),
                    "session",
                    &error,
                );
            }
        });
    }
    Ok(())
}
/// Polls `future` once so that lazily-initialised state (e.g. a watch subscription) is armed.
fn poll_once<F: std::future::Future<Output = ()>>(mut future: std::pin::Pin<&mut F>) {
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    let _ = future.as_mut().poll(&mut cx);
}

/// A closed shutdown sender counts as shutdown (otherwise `changed()` returns
/// `Err` immediately and the accept loop spins).
pub(crate) fn shutdown_requested(sender_dropped: bool, flag: bool) -> bool {
    sender_dropped || flag
}

/// Transient resource exhaustion on accept: back off instead of failing the inbound.
#[cfg(unix)]
fn is_fd_exhaustion(error: &std::io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
    )
}

/// Go ignores the `SetNoDelay` error; a peer that already reset must not kill the listener.
fn enable_nodelay(socket: &TcpStream) {
    let _ = socket.set_nodelay(true);
}

async fn accept_tcp(listener: &TcpListener) -> std::io::Result<(TcpStream, SocketAddr)> {
    loop {
        match listener.accept().await {
            #[cfg(unix)]
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
                ) =>
            {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            #[cfg(windows)]
            Err(error) if matches!(error.raw_os_error(), Some(10024 | 10055)) => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionAborted => {}
            Ok((socket, peer)) => {
                // Go enables TCP_NODELAY on every accepted connection.
                enable_nodelay(&socket);
                return Ok((socket, peer));
            }
            Err(error) => return Err(error),
        }
    }
}
fn canonical_address(address: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(ipv6) = address {
        if let Some(ipv4) = ipv6.ip().to_ipv4_mapped() {
            return (ipv4, address.port()).into();
        }
    }
    address
}

async fn session(
    mut socket: TcpStream,
    peer: SocketAddr,
    inbound: &Arc<Inbound>,
    backend: &Arc<Backend>,
    traffic: Arc<Traffic>,
) -> Result<()> {
    inbound_pipeline::apply_tcp_keepalive(
        &socket,
        u64::try_from(inbound.socket_options.tcp_keep_alive_idle).unwrap_or(0),
        u64::try_from(inbound.socket_options.tcp_keep_alive_interval).unwrap_or(0),
    )?;
    let local_listener = canonical_address(socket.local_addr()?);
    // Trust is decided by the configured listener, not by the accepted
    // socket's local address: a wildcard 0.0.0.0 listener must not trust a
    // loopback peer just because this connection arrived on loopback.
    let listen_address = inbound
        .addresses
        .iter()
        .find(|address| address.port() == local_listener.port())
        .copied()
        .or_else(|| inbound.addresses.first().copied())
        .unwrap_or(local_listener);
    let finalmask_proxy = inbound
        .fragment
        .as_ref()
        .is_some_and(finalmask::Fragment::has_proxy_protocol);
    ensure!(
        !(finalmask_proxy && inbound.socket_options.accept_proxy_protocol),
        "finalmask proxy-protocol cannot be combined with acceptProxyProtocol"
    );
    let (peer, listener, proxy_source) = if inbound.socket_options.accept_proxy_protocol {
        let (peer, listener) = inbound_pipeline::read_proxy_protocol(
            &mut socket,
            peer,
            local_listener,
            listen_address,
            &inbound.socket_options.trusted_proxy_protocol_sources,
        )
        .await?;
        (peer, listener, None)
    } else if finalmask_proxy {
        let source = inbound_pipeline::read_finalmask_proxy_header(
            &mut socket,
            peer,
            listen_address,
            &inbound.socket_options.trusted_proxy_protocol_sources,
        )
        .await?;
        (source.unwrap_or(peer), local_listener, Some(source))
    } else {
        (peer, local_listener, None)
    };
    if let Some(mask) = &inbound.fragment {
        ensure!(
            mask.permits_peer(peer.ip()),
            "peer blocked by finalmask filter"
        );
    }
    if let Some(mask) = inbound
        .fragment
        .as_ref()
        .filter(|m| m.needs_stream_wrapper())
    {
        let masked =
            Arc::new(mask.clone())
                .wrap_tcp(socket, true)
                .with_addrs(local_listener, peer, None);
        let masked = match proxy_source {
            Some(source) => masked.with_proxy_source(source),
            None => masked,
        };
        Box::pin(serve_transport(
            masked, peer, listener, inbound, backend, traffic,
        ))
        .await
    } else {
        serve_transport(socket, peer, listener, inbound, backend, traffic).await
    }
}

async fn serve_transport<Io: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    socket: Io,
    peer: SocketAddr,
    listener: SocketAddr,
    inbound: &Arc<Inbound>,
    backend: &Arc<Backend>,
    traffic: Arc<Traffic>,
) -> Result<()> {
    match &inbound.transport {
        Transport::Reality {
            tls,
            verifier,
            fallback,
            fallback_proxy_version,
            fallback_limits,
            xhttp,
            grpc,
            post_handshake,
        } => {
            let stream = match fallback {
                Some(destination) => {
                    let site = RealitySite {
                        target: destination,
                        fragment: inbound.fragment.as_ref(),
                        proxy_version: *fallback_proxy_version,
                        limits: *fallback_limits,
                        peer,
                        listener,
                    };
                    // Boxed, as every one-off phase below: a future is as large as its
                    // largest state, and the session task keeps that size for life.
                    let accepted =
                        Box::pin(accept_reality(socket, &site, tls, verifier, post_handshake))
                            .await;
                    match accepted {
                        Ok(Some(stream)) => {
                            traffic.metrics.inc_reality_ok();
                            stream
                        }
                        Ok(None) => {
                            traffic.metrics.inc_reality_fallback();
                            inbound_pipeline::log_inbound_event(
                                &inbound.tag,
                                "reality",
                                Some(peer),
                                "fallback",
                                log::Level::Debug,
                                "non-REALITY client passed through to fallback destination",
                            );
                            return Ok(());
                        }
                        Err(err) => {
                            traffic.metrics.inc_reality_error();
                            inbound_pipeline::log_inbound_error(
                                &inbound.tag,
                                "reality",
                                Some(peer),
                                "handshake",
                                &err,
                            );
                            return Err(err);
                        }
                    }
                }
                None => {
                    let res = timeout(
                        CONNECT_TIMEOUT,
                        TlsStream::accept_masked(
                            socket,
                            tls.clone(),
                            Vec::new(),
                            inbound.fragment.as_ref(),
                        ),
                    )
                    .await;
                    match res {
                        Ok(Ok(stream)) => {
                            traffic.metrics.inc_reality_ok();
                            stream
                        }
                        Ok(Err(err)) => {
                            traffic.metrics.inc_reality_error();
                            return Err(err.into());
                        }
                        Err(err) => {
                            traffic.metrics.inc_reality_error();
                            return Err(err.into());
                        }
                    }
                }
            };
            if let Some(settings) = xhttp {
                return Box::pin(xhttp_session(
                    stream,
                    settings,
                    &inbound.socket_options.trusted_x_forwarded_for,
                    peer,
                    listener,
                    inbound,
                    backend,
                    traffic,
                ))
                .await;
            }
            if let Some(settings) = grpc {
                return Box::pin(grpc_session(
                    stream,
                    settings,
                    &inbound.socket_options.trusted_x_forwarded_for,
                    peer,
                    listener,
                    inbound,
                    backend,
                    traffic,
                ))
                .await;
            }
            raw_session(stream, peer, listener, inbound, backend, traffic).await
        }
        Transport::Raw => {
            Box::pin(vless_session(
                socket, peer, listener, inbound, backend, traffic, None,
            ))
            .await
        }
        Transport::Grpc(_)
        | Transport::Xhttp(_)
        | Transport::WebSocket(_)
        | Transport::HttpUpgrade(_) => {
            Box::pin(cleartext_session(
                socket, peer, listener, inbound, backend, traffic,
            ))
            .await
        }
        Transport::WebSocketTls { tls, settings } => {
            let stream = timeout(
                CONNECT_TIMEOUT,
                TlsStream::accept_masked(
                    socket,
                    tls.current(),
                    Vec::new(),
                    inbound.fragment.as_ref(),
                ),
            )
            .await??;
            let (stream, forwarded_ip) = timeout(
                CONNECT_TIMEOUT,
                ws::accept(
                    stream,
                    settings,
                    &inbound.socket_options.trusted_x_forwarded_for,
                ),
            )
            .await??;
            let peer = forwarded_ip.map_or(peer, |ip| SocketAddr::new(ip, 0));
            Box::pin(vless_session(
                stream,
                canonical_address(peer),
                canonical_address(listener),
                inbound,
                backend,
                traffic,
                None,
            ))
            .await
        }
        Transport::HttpUpgradeTls { tls, settings } => {
            let stream = timeout(
                CONNECT_TIMEOUT,
                TlsStream::accept_masked(
                    socket,
                    tls.current(),
                    Vec::new(),
                    inbound.fragment.as_ref(),
                ),
            )
            .await??;
            Box::pin(upgrade_session(
                stream, settings, peer, listener, inbound, backend, traffic,
            ))
            .await
        }
        Transport::Http3 { .. } => bail!("an HTTP/3 inbound takes no TCP connections"),
        Transport::Tls { tls, xhttp, grpc } => {
            let stream = timeout(
                CONNECT_TIMEOUT,
                TlsStream::accept_masked(
                    socket,
                    tls.current(),
                    Vec::new(),
                    inbound.fragment.as_ref(),
                ),
            )
            .await??;
            if let Some(settings) = xhttp {
                return Box::pin(xhttp_session(
                    stream,
                    settings,
                    &inbound.socket_options.trusted_x_forwarded_for,
                    peer,
                    listener,
                    inbound,
                    backend,
                    traffic,
                ))
                .await;
            }
            if let Some(settings) = grpc {
                return Box::pin(grpc_session(
                    stream,
                    settings,
                    &inbound.socket_options.trusted_x_forwarded_for,
                    peer,
                    listener,
                    inbound,
                    backend,
                    traffic,
                ))
                .await;
            }
            raw_session(stream, peer, listener, inbound, backend, traffic).await
        }
    }
}

/// Go enables TCP_NODELAY on every connection it dials.
pub(crate) fn nodelay(socket: TcpStream) -> std::io::Result<TcpStream> {
    socket.set_nodelay(true)?;
    Ok(socket)
}

/// Where and how a connection reaches its inbound's REALITY target.
struct RealitySite<'a> {
    target: &'a RealityTarget,
    /// The inbound's finalmask shapes whatever answers the client first.
    fragment: Option<&'a finalmask::Fragment>,
    proxy_version: u8,
    limits: fallback_limit::Limits,
    peer: SocketAddr,
    listener: SocketAddr,
}

impl RealitySite<'_> {
    /// Connects and forwards what the client has sent so far.
    async fn open(&self, preface: &[u8]) -> Result<RealityConnection> {
        let mut site = self.connect().await?;
        self.forward(&mut site, preface).await?;
        Ok(site)
    }

    async fn connect(&self) -> Result<RealityConnection> {
        timeout(
            CONNECT_TIMEOUT,
            connect_reality_target(self.target, self.listener),
        )
        .await?
    }

    /// Sends the PROXY header, if configured, and what the client has sent so far.
    async fn forward(&self, site: &mut RealityConnection, preface: &[u8]) -> Result<()> {
        let mut hello = if self.proxy_version != 0 {
            proxy_protocol::encode(self.proxy_version, self.peer, self.listener)?
        } else {
            Vec::new()
        };
        hello.extend_from_slice(preface);
        timeout(CONNECT_TIMEOUT, site.io().write_all(&hello)).await??;
        Ok(())
    }
}

/// Authenticates a REALITY client and answers like the target would. `None`
/// means the connection was not one of ours and has been served by the target.
async fn accept_reality<Io: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut socket: Io,
    site: &RealitySite<'_>,
    tls: &Arc<rustls::ServerConfig>,
    verifier: &Arc<config::VerifyServerName>,
    post_handshake: &Arc<mimic::PostHandshake>,
) -> Result<Option<TlsStream<rustls::ServerSide, Io>>> {
    let mut preface = Vec::new();
    // Anything that is not an authentic ClientHello, however malformed or slow,
    // is the target's to answer: closing here would tell it apart from the target.
    let hello = async {
        timeout(
            CONNECT_TIMEOUT,
            client_hello(&mut socket, &mut preface, verifier),
        )
        .await
        .unwrap_or(Ok(None))
    };
    // The target is dialled while the ClientHello is on its way, as upstream
    // REALITY dials it before reading anything: its answer, which every
    // handshake waits for, then comes a connection setup sooner.
    let (hello, target) = tokio::join!(hello, site.connect());
    let hello = hello?;
    let mut target = target?;
    site.forward(&mut target, &preface).await?;
    let Some(hello) = hello else {
        pass_through(socket, target, site.limits, site.fragment).await?;
        return Ok(None);
    };
    let mut raw = Vec::new();
    let flight = timeout(CONNECT_TIMEOUT, mimic::read_flight(target.io(), &mut raw))
        .await
        .unwrap_or(Ok(None))?;
    let Some(flight) = flight else {
        timeout(CONNECT_TIMEOUT, socket.write_all(&raw)).await??;
        pass_through(socket, target, site.limits, site.fragment).await?;
        return Ok(None);
    };
    let name = hello.server_name().unwrap_or("");
    let handshake = timeout(
        CONNECT_TIMEOUT,
        TlsStream::accept_mimic(socket, tls.clone(), preface, flight, site.fragment),
    );
    // A target that gives up on its handshake takes the client's down with it.
    let gave_up = async {
        let mut ignored = [0; 1024];
        while matches!(target.io().read(&mut ignored).await, Ok(size) if size != 0) {}
    };
    let mut stream = tokio::select! {
        result = handshake => result??,
        () = gave_up => bail!("REALITY target closed during the handshake"),
    };
    drop(target);
    let class = mimic::alpn_class(hello.first_alpn());
    let lengths = post_handshake
        .lengths(name, class, || probe_post_handshake(site, name, class))
        .await;
    timeout(CONNECT_TIMEOUT, stream.send_padding(&lengths)).await??;
    Ok(Some(stream))
}

/// Xray `connIdle` default; bounds fallback/probe pass-through so a silent peer cannot pin a slot.
const FALLBACK_CONN_IDLE: Duration = Duration::from_secs(300);

async fn pass_through<Io: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut socket: Io,
    mut site: RealityConnection,
    limits: fallback_limit::Limits,
    fragment: Option<&finalmask::Fragment>,
) -> Result<()> {
    if let (Some(fragment), false) = (fragment, limits.enabled()) {
        let (mut client_read, mut client_write) = tokio::io::split(socket);
        let (mut site_read, mut site_write) = tokio::io::split(site.io());
        let progress = half_close::Progress::default();
        let up = async {
            let mut reader = progress.reader(&mut client_read);
            half_close::copy(&mut reader, &mut site_write).await?;
            let _ = site_write.shutdown().await;
            Ok::<_, anyhow::Error>(())
        };
        let down = async {
            let mut first = vec![0; 16 * 1024];
            let length = site_read.read(&mut first).await?;
            progress.add(length);
            fragment.write(&mut client_write, &first[..length]).await?;
            drop(first);
            let mut reader = progress.reader(&mut site_read);
            half_close::copy(&mut reader, &mut client_write).await?;
            let _ = client_write.shutdown().await;
            Ok::<_, anyhow::Error>(())
        };
        half_close::until_idle(
            half_close::join(up, down, progress.clone()),
            progress.clone(),
            FALLBACK_CONN_IDLE,
        )
        .await?;
        return Ok(());
    }
    if limits.enabled() {
        let (mut client_read, mut client_write) = tokio::io::split(socket);
        let (mut site_read, mut site_write) = match site {
            RealityConnection::Tcp(site) => {
                let (read, write) = site.into_split();
                (Box::new(read) as SiteRead, Box::new(write) as SiteWrite)
            }
            #[cfg(unix)]
            RealityConnection::Unix(site) => {
                let (read, write) = site.into_split();
                (Box::new(read) as SiteRead, Box::new(write) as SiteWrite)
            }
        };
        let progress = half_close::Progress::default();
        let up = async {
            let mut reader = progress.reader(&mut client_read);
            fallback_limit::copy(&mut reader, &mut site_write, limits.upload).await?;
            Ok::<_, anyhow::Error>(())
        };
        let down = async {
            let mut reader = progress.reader(&mut site_read);
            fallback_limit::copy(&mut reader, &mut client_write, limits.download).await?;
            Ok::<_, anyhow::Error>(())
        };
        half_close::until_idle(
            half_close::join(up, down, progress.clone()),
            progress.clone(),
            FALLBACK_CONN_IDLE,
        )
        .await?;
        return Ok(());
    }
    match site {
        RealityConnection::Tcp(mut site) => {
            if splice::enabled()
                && let Some(tcp) =
                    (&mut socket as &mut dyn std::any::Any).downcast_mut::<TcpStream>()
            {
                splice::copy_tcp(tcp, &mut site).await?;
            } else {
                let (mut cr, mut cw) = tokio::io::split(socket);
                let (mut sr, mut sw) = site.split();
                let progress = half_close::Progress::default();
                let up = async {
                    let mut reader = progress.reader(&mut cr);
                    half_close::copy(&mut reader, &mut sw).await?;
                    let _ = sw.shutdown().await;
                    Ok::<_, anyhow::Error>(())
                };
                let down = async {
                    let mut reader = progress.reader(&mut sr);
                    half_close::copy(&mut reader, &mut cw).await?;
                    let _ = cw.shutdown().await;
                    Ok::<_, anyhow::Error>(())
                };
                half_close::until_idle(
                    half_close::join(up, down, progress.clone()),
                    progress.clone(),
                    FALLBACK_CONN_IDLE,
                )
                .await?;
            }
        }
        #[cfg(unix)]
        RealityConnection::Unix(mut site) => {
            let (mut cr, mut cw) = tokio::io::split(socket);
            let (mut sr, mut sw) = site.split();
            let progress = half_close::Progress::default();
            let up = async {
                let mut reader = progress.reader(&mut cr);
                half_close::copy(&mut reader, &mut sw).await?;
                let _ = sw.shutdown().await;
                Ok::<_, anyhow::Error>(())
            };
            let down = async {
                let mut reader = progress.reader(&mut sr);
                half_close::copy(&mut reader, &mut cw).await?;
                let _ = cw.shutdown().await;
                Ok::<_, anyhow::Error>(())
            };
            half_close::until_idle(
                half_close::join(up, down, progress.clone()),
                progress.clone(),
                FALLBACK_CONN_IDLE,
            )
            .await?;
        }
    }
    Ok(())
}

/// Completes one handshake with the target to see what it sends afterwards.
async fn probe_post_handshake(site: &RealitySite<'_>, name: &str, class: u8) -> Vec<usize> {
    static ROOTS: std::sync::LazyLock<Option<Arc<rustls::RootCertStore>>> =
        std::sync::LazyLock::new(|| dns::system_roots().ok().map(Arc::new));
    let probe = async {
        let build_probe_cfg =
            |profile: Option<rustls::client::ClientHelloProfile>| -> Result<Arc<rustls::ClientConfig>> {
                let mut config = if name.is_empty() {
                    let mut config =
                        rustls::ClientConfig::builder(Arc::new(rustls_aws_lc_rs::DEFAULT_PROVIDER))
                            .with_root_certificates(rustls::RootCertStore::empty())
                            .with_no_client_auth()?;
                    config
                        .dangerous()
                        .set_certificate_verifier(Arc::new(crate::masquerade::Unverified));
                    config.enable_sni = false;
                    config
                } else {
                    rustls::ClientConfig::builder(Arc::new(rustls_aws_lc_rs::DEFAULT_PROVIDER))
                        .with_root_certificates(ROOTS.clone().context("no system roots")?)
                        .with_no_client_auth()?
                };
                config.alpn_protocols = match class {
                    0 => Vec::new(),
                    1 => vec![b"http/1.1".as_slice().into()],
                    _ => vec![b"h2".as_slice().into(), b"http/1.1".as_slice().into()],
                };
                if let Some(p) = profile {
                    config.client_hello_profile = p;
                }
                Ok(Arc::new(config))
            };
        let server_name = if name.is_empty() {
            rustls::pki_types::ServerName::IpAddress(
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST).into(),
            )
        } else {
            rustls::pki_types::ServerName::try_from(name.to_owned())?
        };
        let try_probe = |cfg: Arc<rustls::ClientConfig>| {
            let server_name = server_name.clone();
            async move {
                let lengths = match site.open(&[]).await? {
                    RealityConnection::Tcp(socket) => {
                        let tls = TlsStream::connect(socket, cfg, server_name).await?;
                        let (ahead, socket) = tls.into_socket();
                        mimic::read_record_lengths(&mut ahead.as_slice().chain(socket)).await
                    }
                    #[cfg(unix)]
                    RealityConnection::Unix(socket) => {
                        let tls = TlsStream::connect(socket, cfg, server_name).await?;
                        let (ahead, socket) = tls.into_socket();
                        mimic::read_record_lengths(&mut ahead.as_slice().chain(socket)).await
                    }
                };
                Ok::<_, anyhow::Error>(lengths)
            }
        };
        let profile = (class == 2).then_some(rustls::client::ClientHelloProfile::Firefox);
        let lengths = try_probe(build_probe_cfg(profile)?).await?;
        Ok::<_, anyhow::Error>(lengths)
    };
    // As upstream, a failed probe means no post-handshake records for this key.
    match timeout(mimic::PROBE_TIMEOUT, probe).await {
        Ok(Ok(lengths)) => lengths,
        Ok(Err(error)) => {
            log::warn(
                "transport/internet/reality",
                &format!("target probe failed for {name}: {error:#}"),
            );
            Vec::new()
        }
        Err(_) => {
            log::warn(
                "transport/internet/reality",
                &format!("target probe timed out for {name}"),
            );
            Vec::new()
        }
    }
}

/// Learns every target's post-handshake records before the first client asks.
pub(crate) fn start_probes(inbound: &Arc<Inbound>) {
    let Transport::Reality {
        verifier,
        fallback: Some(_),
        ..
    } = &inbound.transport
    else {
        return;
    };
    for name in verifier.names().to_vec() {
        for class in 0..3 {
            let (inbound, name) = (inbound.clone(), name.clone());
            tokio::spawn(async move {
                let Transport::Reality {
                    fallback: Some(target),
                    fallback_proxy_version,
                    post_handshake,
                    ..
                } = &inbound.transport
                else {
                    return;
                };
                let unknown = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
                let site = RealitySite {
                    target,
                    fragment: None,
                    proxy_version: *fallback_proxy_version,
                    limits: Default::default(),
                    peer: unknown,
                    listener: unknown,
                };
                post_handshake
                    .lengths(&name, class, || probe_post_handshake(&site, &name, class))
                    .await;
            });
        }
    }
}

type SiteRead = Box<dyn AsyncRead + Unpin + Send>;
type SiteWrite = Box<dyn AsyncWrite + Unpin + Send>;

enum RealityConnection {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
}

trait SiteIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> SiteIo for T {}

impl RealityConnection {
    fn io(&mut self) -> &mut dyn SiteIo {
        match self {
            Self::Tcp(stream) => stream,
            #[cfg(unix)]
            Self::Unix(stream) => stream,
        }
    }
}

async fn connect_reality_target(
    target: &RealityTarget,
    listener: SocketAddr,
) -> Result<RealityConnection> {
    match target {
        RealityTarget::Address(address) => Ok(RealityConnection::Tcp(nodelay(
            TcpStream::connect(address).await?,
        )?)),
        RealityTarget::Domain(target) => {
            let mut addresses = target.addresses().await?;
            addresses.retain(|address| canonical_address(*address) != listener);
            ensure!(
                !addresses.is_empty(),
                "REALITY fallback has no usable address"
            );
            Ok(RealityConnection::Tcp(nodelay(
                TcpStream::connect(addresses.as_slice()).await?,
            )?))
        }
        #[cfg(unix)]
        RealityTarget::Unix(path) => Ok(RealityConnection::Unix(UnixStream::connect(path).await?)),
        #[cfg(not(unix))]
        RealityTarget::Unix(path) => bail!(
            "Unix REALITY target '{}' is not supported on this OS",
            path.display()
        ),
    }
}

#[cfg(test)]
mod reality_unix_target_tests {
    use super::*;

    #[tokio::test]
    async fn accepted_tcp_disables_nagle() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (client, accepted) = tokio::join!(TcpStream::connect(address), accept_tcp(&listener));
        client.unwrap();
        assert!(accepted.unwrap().0.nodelay().unwrap());
    }

    #[tokio::test]
    async fn accept_survives_peer_reset_before_nodelay() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let client = TcpStream::connect(address).await.unwrap();
        let (socket, _) = listener.accept().await.unwrap();
        drop(client);
        // The helper must never turn a failing setsockopt into an error.
        enable_nodelay(&socket);
    }

    #[tokio::test]
    async fn kick_after_arming_revocation_is_observed() {
        let user = state::User::new("kick@test".into(), "").unwrap();
        let mut revoked = Box::pin(user.revoked());
        poll_once(revoked.as_mut());
        user.kick();
        tokio::time::timeout(Duration::from_secs(1), revoked)
            .await
            .expect("kick between lookup and select must still revoke");
    }

    #[test]
    fn closed_shutdown_sender_counts_as_shutdown() {
        assert!(shutdown_requested(true, false));
        assert!(shutdown_requested(false, true));
        assert!(!shutdown_requested(false, false));
    }

    #[cfg(unix)]
    #[test]
    fn fd_exhaustion_errors_are_transient() {
        for code in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
            assert!(is_fd_exhaustion(&std::io::Error::from_raw_os_error(code)));
        }
        assert!(!is_fd_exhaustion(&std::io::Error::from_raw_os_error(
            libc::EINVAL
        )));
    }

    /// The target is dialled before the client has said anything, as upstream
    /// REALITY does, yet hears nothing until the client speaks, and then the
    /// PROXY header and the client's bytes exactly as they came.
    #[tokio::test]
    async fn the_target_is_dialled_while_the_client_hello_is_awaited() {
        let site = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = RealityTarget::Address(site.local_addr().unwrap());
        let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_address = front.local_addr().unwrap();
        let mut client = TcpStream::connect(front_address).await.unwrap();
        let (socket, peer) = front.accept().await.unwrap();
        let (tls, verifier) = config::reality_tls(
            "Ocuri4kkSgShfsHt1JuHZnLQcH2ifM2xCbKTI3j_CRk",
            &["0123456789abcdef".to_owned()],
            vec!["example.test".to_owned()],
            [0; 3],
            [255; 3],
            Duration::from_secs(30),
            None,
            false,
        )
        .unwrap();
        let reality_site = RealitySite {
            target: &target,
            fragment: None,
            proxy_version: 1,
            limits: Default::default(),
            peer,
            listener: front_address,
        };
        let post = Arc::default();
        let accept = accept_reality(socket, &reality_site, &tls, &verifier, &post);
        let site_side = async {
            let (mut dialled, _) = timeout(Duration::from_secs(2), site.accept())
                .await
                .expect("dialled before the client spoke")
                .unwrap();
            let mut early = [0; 1];
            assert!(
                timeout(Duration::from_millis(100), dialled.read(&mut early))
                    .await
                    .is_err(),
                "nothing is sent before the client speaks"
            );
            client.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
            client.shutdown().await.unwrap();
            let mut heard = Vec::new();
            dialled.read_to_end(&mut heard).await.unwrap();
            let mut expected =
                proxy_protocol::encode(1, peer, front_address).expect("PROXY v1 header");
            expected.extend_from_slice(b"GET / HTTP/1.1\r\n\r\n");
            assert_eq!(heard, expected);
        };
        let (accepted, ()) = tokio::join!(accept, site_side);
        assert!(matches!(accepted, Ok(None)), "served by the target");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn connects_to_unix_fallback() {
        let path = std::env::temp_dir().join(format!("xxrust-{}.sock", Uuid::new_v4()));
        let listener = UnixListener::bind(&path).unwrap();
        let target = RealityTarget::Unix(path.clone());
        let result = connect_reality_target(&target, "127.0.0.1:18443".parse().unwrap()).await;
        assert!(matches!(result, Ok(RealityConnection::Unix(_))));
        listener.accept().await.unwrap();
        std::fs::remove_file(path).unwrap();
    }
}

/// Xray's handshake deadline does not fire early on XHTTP/gRPC streams (so late
/// headers still work), but we still bound abandoned streams by `connIdle` (300 s)
/// so unauthenticated idle streams cannot leak tasks forever.
fn request_timeout(transport: &Transport, policy: &state::RuntimePolicy) -> Option<Duration> {
    let stream_idle = policy.conn_idle_timeout();
    match transport {
        Transport::Xhttp(_) | Transport::Grpc(_) | Transport::Http3 { .. } => Some(stream_idle),
        Transport::Tls { xhttp, grpc, .. } if xhttp.is_some() || grpc.is_some() => {
            Some(stream_idle)
        }
        Transport::Reality { xhttp, grpc, .. } if xhttp.is_some() || grpc.is_some() => {
            Some(stream_idle)
        }
        _ => Some(policy.handshake_timeout()),
    }
}

pub(crate) async fn vless_session(
    stream: impl Tunnel,
    peer: SocketAddr,
    listener: SocketAddr,
    inbound: &Arc<Inbound>,
    backend: &Arc<Backend>,
    traffic: Arc<Traffic>,
    direct: Option<Arc<AtomicBool>>,
) -> Result<()> {
    if let Some(decryption) = &inbound.decryption {
        let deadline = request_timeout(&inbound.transport, &traffic.policy)
            .map(|limit| Instant::now() + limit);
        let encrypted = Box::pin(before(deadline, decryption.handshake(stream))).await??;
        return Box::pin(vless_session_inner(
            encrypted, peer, listener, inbound, backend, traffic, None,
        ))
        .await;
    }
    vless_session_inner(stream, peer, listener, inbound, backend, traffic, direct).await
}

async fn vless_session_inner(
    mut stream: impl Tunnel,
    peer: SocketAddr,
    listener: SocketAddr,
    inbound: &Arc<Inbound>,
    backend: &Arc<Backend>,
    traffic: Arc<Traffic>,
    direct: Option<Arc<AtomicBool>>,
) -> Result<()> {
    // One deadline for the whole request, the target included.
    let deadline =
        request_timeout(&inbound.transport, &traffic.policy).map(|limit| Instant::now() + limit);
    let (id, vision, command, hint_cap) = before(deadline, request_header(&mut stream)).await??;
    let server_hint = if hint_cap >= crate::hints::CAP_V1 {
        traffic.load_sampler.current_hint()
    } else {
        None
    };
    let user = inbound
        .users
        .read()
        .unwrap()
        .get(&state::user_key(id))
        .cloned()
        .context("invalid VLESS UUID")?;
    // Subscribe to revocation now: `revoked()` only snapshots the generation on its
    // first poll, so a kick between lookup and the final select would be missed.
    let mut revoked = Box::pin(user.revoked());
    poll_once(revoked.as_mut());
    let user_limit_key = if user.email.is_empty() {
        id.to_string()
    } else {
        user.email.clone()
    };
    let Some(_user_conn_guard) = traffic.user_limiter.acquire(&user_limit_key) else {
        log::warn(
            "proxy/vless/inbound",
            &format!(
                "connection rejected: user {user_limit_key} exceeded maxConnectionsPerUser ({})",
                traffic.user_limiter.max_per_user()
            ),
        );
        bail!("user connection limit exceeded");
    };
    traffic
        .shaper
        .configure_user(&user_limit_key, user.level, user.speed_limit);
    if !matches!(inbound.transport, Transport::Reality { fallback: None, .. }) {
        ensure!(
            (!vision || user.vision) && (command != 1 || user.vision == vision),
            "VLESS client flow mismatch"
        );
    }
    ensure!(
        !vision || direct.is_some(),
        "Vision requires a TLS or REALITY TCP inbound"
    );
    ensure!(!vision || command != 2, "Vision UDP requires XUDP");
    let target = match command {
        1 | 2 => {
            let target = before(deadline, read_target_allow_zero_port(&mut stream)).await??;
            if target.port == 0 {
                let allow_zero = command == 1
                    && matches!(target.host, routing::Host::Name(_))
                    && matches!(backend.as_ref(), Backend::Native(r) if r.has_reverse_portals());
                ensure!(allow_zero, "invalid VLESS port");
            }
            Some(target)
        }
        3 => None,
        _ => bail!("unsupported VLESS command"),
    };
    let flow = Flow {
        inbound: &inbound.tag,
        email: &user.email,
        id,
        route: u16::from_be_bytes([id.as_bytes()[6], id.as_bytes()[7]]),
        peer,
        listener,
    };
    let proxy = async {
        if command == 1 {
            let target = target.context("missing TCP target")?;
            let raw_reader =
                if vision && splice::enabled() && matches!(backend.as_ref(), Backend::Native(_)) {
                    (&mut stream as &mut dyn std::any::Any)
                        .downcast_mut::<TlsStream>()
                        .and_then(TlsStream::prepare_splice)
                } else {
                    None
                };
            let direct_write = vision
                .then(|| {
                    (&stream as &dyn std::any::Any)
                        .downcast_ref::<TlsStream>()
                        .and_then(|tls| {
                            tls.direct_write(raw_reader.as_ref().map(SpliceReader::shared_socket))
                        })
                })
                .flatten();
            if matches!(backend.as_ref(), Backend::Native(_)) && inbound.sniffing.enabled {
                reply(&mut stream, server_hint).await?;
                return Box::pin(relay_sniffed_tcp_level(
                    stream,
                    backend,
                    &target,
                    &inbound.sniffing,
                    flow,
                    traffic,
                    direct.filter(|_| vision),
                    raw_reader,
                    direct_write,
                    user.level,
                ))
                .await;
            }
            let origin = open_metered_tcp_level(
                backend,
                &target,
                &inbound.sniffing,
                flow,
                traffic,
                &sniff::Detected::default(),
                user.level,
            )
            .await?;
            reply(&mut stream, server_hint).await?;
            if vision {
                Box::pin(relay_vision_tcp(
                    stream,
                    origin,
                    id,
                    direct.as_deref(),
                    raw_reader,
                    direct_write,
                ))
                .await
            } else {
                Box::pin(relay_plain_tcp(stream, origin)).await
            }
        } else if command == 2 {
            reply(&mut stream, server_hint).await?;
            let ctx = udp::ContextInfo {
                backend,
                traffic,
                flow,
                sniffing: &inbound.sniffing,
            };
            let (read, write) = split_stream(stream);
            Box::pin(udp::USER_LEVEL.scope(user.level, udp::relay(read, write, target, ctx, None)))
                .await
        } else {
            reply(&mut stream, server_hint).await?;
            let context = mux::Context {
                inbound: inbound.clone(),
                backend: backend.clone(),
                traffic,
                user: user.clone(),
                id,
                peer,
                listener,
            };
            let (mut read, write) = split_stream(stream);
            Box::pin(async move {
                if vision {
                    let (mut unpacked, mut input) = tokio::io::duplex(128 * 1024);
                    tokio::select! {
                        result = strip_vision(&mut read, &mut unpacked, id, None) => result,
                        result = mux::relay(&mut input, write, context, Some(id)) => result,
                    }
                } else {
                    mux::relay(read, write, context, None).await
                }
            })
            .await
        }
    };
    tokio::select! {
        result = proxy => result,
        _ = &mut revoked => Ok(()),
    }
}

/// Never returns: it must not end a service set that treats exits as failures.
async fn sweep_bans_periodically(period: Duration) -> Result<()> {
    let mut ticker = tokio::time::interval(period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    ticker.tick().await;
    loop {
        ticker.tick().await;
        tblocker::registry().sweep_expired();
    }
}

async fn open_metered_tcp(
    backend: &Backend,
    target: &routing::Target,
    sniffing: &sniff::Sniffing,
    flow: Flow<'_>,
    traffic: Arc<Traffic>,
    detected: &sniff::Detected,
) -> Result<Metered<Box<dyn Tunnel>>> {
    open_metered_tcp_level(backend, target, sniffing, flow, traffic, detected, 0).await
}

/// Like [`open_metered_tcp`], with the user's policy level so that the
/// `statsUser*` flags of that level are honoured.
async fn open_metered_tcp_level(
    backend: &Backend,
    target: &routing::Target,
    sniffing: &sniff::Sniffing,
    flow: Flow<'_>,
    traffic: Arc<Traffic>,
    detected: &sniff::Detected,
    level: u32,
) -> Result<Metered<Box<dyn Tunnel>>> {
    let (origin, tag) = Box::pin(backend.open_tcp(flow, target, sniffing, detected)).await?;
    Ok(Metered::new(
        origin,
        Meter::new_with_id(
            traffic,
            flow.inbound,
            tag.as_deref(),
            flow.email,
            flow.id,
            flow.peer.ip(),
        )
        .with_level(level),
    ))
}

async fn open_sniffed_tcp(
    read: &mut (impl AsyncRead + Unpin),
    backend: &Backend,
    target: &routing::Target,
    sniffing: &sniff::Sniffing,
    flow: Flow<'_>,
    traffic: Arc<Traffic>,
) -> Result<Metered<Box<dyn Tunnel>>> {
    open_sniffed_tcp_level(read, backend, target, sniffing, flow, traffic, 0).await
}

async fn open_sniffed_tcp_level(
    read: &mut (impl AsyncRead + Unpin),
    backend: &Backend,
    target: &routing::Target,
    sniffing: &sniff::Sniffing,
    flow: Flow<'_>,
    traffic: Arc<Traffic>,
    level: u32,
) -> Result<Metered<Box<dyn Tunnel>>> {
    let (prefix, protocol) = Box::pin(sniffing.tcp(read)).await?;
    let mut origin =
        open_metered_tcp_level(backend, target, sniffing, flow, traffic, &protocol, level).await?;
    origin.write_all(&prefix).await?;
    Ok(origin)
}

/// Reads until the ClientHello can be judged; every byte read stays in `bytes`.
/// Returns it only for an authentic REALITY client.
async fn client_hello<Io: AsyncRead + Unpin>(
    socket: &mut Io,
    bytes: &mut Vec<u8>,
    verifier: &VerifyServerName,
) -> Result<Option<RealityClientHelloProbe>> {
    // Read straight into `bytes`: a buffer on the stack would sit in every
    // handshake's future.
    while bytes.len() < 128 * 1024 {
        bytes.reserve(4096);
        let size = socket.read_buf(bytes).await?;
        if size == 0 {
            break;
        }
        if bytes[0] != 22 {
            break;
        }
        match RealityClientHelloProbe::from_tls_records(bytes) {
            Ok(Some(hello)) => {
                return Ok(matches!(verifier.accepts(&hello), Ok(true)).then_some(hello));
            }
            Ok(None) => {}
            Err(_) => break,
        }
    }
    Ok(None)
}

async fn before<F: Future>(deadline: Option<Instant>, future: F) -> Result<F::Output> {
    Ok(match deadline {
        Some(deadline) => timeout_at(deadline, future).await?,
        None => future.await,
    })
}

async fn request_header(reader: &mut (impl AsyncRead + Unpin)) -> Result<(Uuid, bool, u8, u8)> {
    let version = reader.read_u8().await?;
    if version.is_ascii_hexdigit() {
        // Possibly a Trojan client: say so in the log if the rest agrees.
        let mut head = [version; 58];
        if reader.read_exact(&mut head[1..]).await.is_ok() && retired::opens_as_trojan(&head) {
            anyhow::bail!("{}", retired::short_message("Trojan"));
        }
    }
    ensure!(version == 0, "unsupported VLESS version");
    let mut id = [0; 16];
    reader.read_exact(&mut id).await?;
    let mut addons = vec![0; usize::from(reader.read_u8().await?)];
    reader.read_exact(&mut addons).await?;
    let parsed = crate::hints::decode_request_addons(&addons)
        .map_err(|err| anyhow::anyhow!("unsupported VLESS add-ons: {err}"))?;
    ensure!(
        matches!(parsed.flow, "" | state::VISION),
        "unsupported VLESS add-ons"
    );
    Ok((
        Uuid::from_bytes(id),
        parsed.flow == state::VISION,
        reader.read_u8().await?,
        parsed.hint_cap,
    ))
}

async fn reply(
    writer: &mut (impl AsyncWrite + Unpin),
    hint: Option<crate::hints::NodeHint>,
) -> Result<()> {
    if let Some(hint) = hint {
        let addons = crate::hints::encode_response_addons(&hint);
        let mut header = [0u8; 2 + xcommon::hints::RESPONSE_ADDONS_V1_LEN];
        header[0] = 0;
        header[1] = addons.len() as u8;
        header[2..].copy_from_slice(&addons);
        writer.write_all(&header).await?;
    } else {
        writer.write_all(&[0, 0]).await?;
    }
    writer.flush().await?;
    Ok(())
}

async fn strip_vision(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    user: Uuid,
    direct: Option<&AtomicBool>,
) -> Result<()> {
    read_vision_prefix(reader, writer, user, direct).await?;
    half_close::copy(reader, writer).await?;
    writer.shutdown().await?;
    Ok(())
}

async fn read_vision_prefix(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    user: Uuid,
    direct: Option<&AtomicBool>,
) -> Result<bool> {
    let mut prefix = [0; 16];
    reader.read_exact(&mut prefix).await?;
    ensure!(
        bool::from(prefix.ct_eq(user.as_bytes())),
        "invalid Vision prefix"
    );
    // Shared by consecutive frames, since an upload may stay framed for its whole
    // life, and released whenever the peer has nothing more to say.
    let mut buffer = Vec::new();
    let mut batch = VisionBatch::default();
    loop {
        let command = next_command(reader, writer, &mut buffer, &mut batch).await?;
        let mut head = [0u8; 4];
        reader.read_exact(&mut head).await?;
        let content = usize::from(u16::from_be_bytes([head[0], head[1]]));
        let padding = usize::from(u16::from_be_bytes([head[2], head[3]]));
        ensure!(command <= 2, "invalid Vision command");
        if content != 0 {
            batch
                .forward(reader, writer, content, "incomplete Vision payload")
                .await?;
        }
        skip_exact(reader, padding, &mut buffer, "incomplete Vision padding").await?;
        if command == 2 {
            direct
                .context("direct Vision is only supported for TCP")?
                .store(true, Ordering::Relaxed);
            crate::log::debug("proxy/proxy", "Vision uplink switched to direct");
        }
        if command != 0 {
            batch.flush(writer).await?;
            return Ok(command == 2);
        }
    }
}

/// Reads the next frame's command, flushing and freeing the buffers when idle.
async fn next_command(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    buffer: &mut Vec<u8>,
    batch: &mut VisionBatch,
) -> std::io::Result<u8> {
    let mut byte = [0];
    let poll = std::future::poll_fn(|context| {
        let mut filled = tokio::io::ReadBuf::new(&mut byte);
        match std::pin::Pin::new(&mut *reader).poll_read(context, &mut filled) {
            std::task::Poll::Pending => {
                *buffer = Vec::new();
                std::task::Poll::Ready(Ok(None))
            }
            std::task::Poll::Ready(Ok(())) if filled.filled().is_empty() => {
                std::task::Poll::Ready(Err(std::io::ErrorKind::UnexpectedEof.into()))
            }
            std::task::Poll::Ready(result) => {
                std::task::Poll::Ready(result.map(|()| Some(byte[0])))
            }
        }
    })
    .await?;
    if let Some(cmd) = poll {
        return Ok(cmd);
    }
    batch.flush(writer).await?;
    reader.read_exact(&mut byte).await?;
    Ok(byte[0])
}

/// Most unpadded Vision content held back for one write.
const VISION_BATCH: usize = half_close::RELAY_BUFFER_LEN;

/// Unpadded Vision content on its way out: frames carry at most 8 KiB each,
/// and a write per frame would cost a syscall per TLS record. Content leaves
/// once the batch is full, at the end of the framed phase, or when the peer
/// goes quiet; the buffer is then freed, so an idle flow holds none.
#[derive(Default)]
struct VisionBatch {
    bytes: Vec<u8>,
    len: usize,
    /// Written but not yet flushed.
    dirty: bool,
}

impl VisionBatch {
    /// Moves exactly `length` content bytes from `reader` into the batch.
    ///
    /// No read asks for more than is left of the frame: the reader may sit on
    /// a TLS stream whose wire turns raw right after a frame.
    async fn forward(
        &mut self,
        reader: &mut (impl AsyncRead + Unpin),
        writer: &mut (impl AsyncWrite + Unpin),
        mut length: usize,
        truncated: &'static str,
    ) -> Result<()> {
        while length != 0 {
            if self.len == VISION_BATCH {
                self.write(writer).await?;
            }
            if self.bytes.is_empty() {
                self.bytes = half_close::take_buffer();
            }
            let limit = length.min(VISION_BATCH - self.len);
            let read = reader
                .read(&mut self.bytes[self.len..self.len + limit])
                .await?;
            ensure!(read != 0, truncated);
            self.len += read;
            length -= read;
        }
        Ok(())
    }

    async fn write(&mut self, writer: &mut (impl AsyncWrite + Unpin)) -> std::io::Result<()> {
        if self.len != 0 {
            writer.write_all(&self.bytes[..self.len]).await?;
            self.len = 0;
            self.dirty = true;
        }
        Ok(())
    }

    /// Writes and flushes everything held, and frees the buffer.
    async fn flush(&mut self, writer: &mut (impl AsyncWrite + Unpin)) -> std::io::Result<()> {
        self.write(writer).await?;
        half_close::give_buffer(std::mem::take(&mut self.bytes));
        if self.dirty {
            writer.flush().await?;
            self.dirty = false;
        }
        Ok(())
    }
}

/// Discards `length` padding bytes without calling `write` or `flush` on a sink.
async fn skip_exact(
    reader: &mut (impl AsyncRead + Unpin),
    mut length: usize,
    buffer: &mut Vec<u8>,
    truncated: &'static str,
) -> Result<()> {
    // Vision padding is a few hundred bytes: no more room than that.
    let room = length.min(8192);
    if buffer.len() < room {
        buffer.resize(room, 0);
    }
    while length != 0 {
        let limit = length.min(buffer.len());
        let read = reader.read(&mut buffer[..limit]).await?;
        ensure!(read != 0, truncated);
        length -= read;
    }
    Ok(())
}

pub(crate) fn split_boxed_tunnel(
    stream: Box<dyn Tunnel>,
) -> (
    Box<dyn AsyncRead + Unpin + Send>,
    Box<dyn AsyncWrite + Unpin + Send>,
) {
    let type_id = (&*stream as &dyn std::any::Any).type_id();
    if type_id == std::any::TypeId::of::<TcpStream>() {
        let tcp = (stream as Box<dyn std::any::Any>)
            .downcast::<TcpStream>()
            .expect("verified TcpStream TypeId");
        let (r, w) = tcp.into_split();
        return (Box::new(r), Box::new(w));
    }
    if type_id == std::any::TypeId::of::<grpc::Stream>() {
        let grpc = (stream as Box<dyn std::any::Any>)
            .downcast::<grpc::Stream>()
            .expect("verified grpc::Stream TypeId");
        let (r, w) = grpc.into_split();
        return (Box::new(r), Box::new(w));
    }
    let (r, w) = tokio::io::split(stream);
    (Box::new(r), Box::new(w))
}

fn split_stream<S: Tunnel>(
    stream: S,
) -> (
    Box<dyn AsyncRead + Unpin + Send>,
    Box<dyn AsyncWrite + Unpin + Send>,
) {
    let type_id = std::any::TypeId::of::<S>();
    if type_id == std::any::TypeId::of::<TcpStream>() {
        let tcp = (Box::new(stream) as Box<dyn std::any::Any>)
            .downcast::<TcpStream>()
            .expect("verified TcpStream TypeId");
        let (r, w) = tcp.into_split();
        return (Box::new(r), Box::new(w));
    }
    if type_id == std::any::TypeId::of::<grpc::Stream>() {
        let grpc = (Box::new(stream) as Box<dyn std::any::Any>)
            .downcast::<grpc::Stream>()
            .expect("verified grpc::Stream TypeId");
        let (r, w) = grpc.into_split();
        return (Box::new(r), Box::new(w));
    }
    let (r, w) = tokio::io::split(stream);
    (Box::new(r), Box::new(w))
}

/// The origin socket's descriptor for each direction that may splice after
/// Vision: the uplink if the client socket can be read raw (`raw`), the
/// downlink if it can be written raw (`direct.socket`). One descriptor serves
/// both, registered with the reactor only when used ([`splice::register_shared`]).
fn splice_targets(
    origin: &Metered<Box<dyn Tunnel>>,
    raw: bool,
    direct: Option<&DirectWrite>,
) -> (Option<SharedSocket>, Option<SharedSocket>) {
    let downlink = direct.is_some_and(|direct| direct.socket.is_some());
    if !raw && !downlink {
        return (None, None);
    }
    let Some(socket) = (&**origin.inner() as &dyn std::any::Any)
        .downcast_ref::<TcpStream>()
        .and_then(|socket| splice::dup_socket(socket).ok())
        .map(Arc::new)
    else {
        return (None, None);
    };
    let shared = || (Arc::clone(&socket), origin.meter().clone());
    (raw.then(shared), downlink.then(shared))
}

/// A descriptor of a socket that either direction may splice, and its meter.
type SharedSocket = (Arc<std::net::TcpStream>, Meter);

/// Forwards what the TLS layer had already read before the socket is spliced.
async fn drain_read_ahead(
    read: &mut (impl AsyncRead + Unpin),
    write: &mut (impl AsyncWrite + Unpin),
    reader: &SpliceReader,
) -> Result<()> {
    let mut buffer = Vec::new();
    while !reader.at_boundary() {
        buffer.resize(half_close::COPY_BUFFER, 0);
        let size = read.read(&mut buffer).await?;
        if size == 0 {
            break;
        }
        write.write_all(&buffer[..size]).await?;
    }
    write.flush().await?;
    Ok(())
}

async fn relay_raw_uplink(
    read: TcpStream,
    write: &mut (impl AsyncWrite + Unpin),
    target: Option<SharedSocket>,
    progress: &half_close::Progress,
) -> Result<()> {
    if let Some((socket, meter)) =
        target.and_then(|(socket, meter)| Some((splice::register_shared(socket).ok()?, meter)))
    {
        if splice::enabled() {
            progress.spliced();
        }
        match splice::copy_shaped(&read, &socket, Some((&meter, true)), |size| {
            meter.add(size, true);
            progress.add(size);
        })
        .await?
        {
            splice::Transfer::Complete => return Ok(()),
            splice::Transfer::Buffered(tail) => {
                progress.unspliced();
                write.write_all(&tail).await?
            }
        }
    }
    let mut read = progress.reader(read);
    half_close::copy(&mut read, write).await?;
    Ok(())
}

/// Copy buffer of a relay: one 64 KiB socket read carries several TLS records
/// or a whole HTTP/2 frame. Taken from a pool only while data flows.
const RELAY_BUFFER: usize = half_close::RELAY_BUFFER_LEN;

async fn relay_plain_tcp(stream: impl Tunnel, origin: Metered<Box<dyn Tunnel>>) -> Result<()> {
    let policy = origin.meter().policy().clone();
    let progress = half_close::Progress::default();
    if splice::enabled()
        && (&stream as &dyn std::any::Any).is::<TcpStream>()
        && (&**origin.inner() as &dyn std::any::Any).is::<TcpStream>()
    {
        let client: TcpStream = *(Box::new(stream) as Box<dyn std::any::Any>)
            .downcast::<TcpStream>()
            .unwrap();
        let (boxed_origin, meter) = origin.into_parts();
        let remote: TcpStream = *(boxed_origin as Box<dyn std::any::Any>)
            .downcast::<TcpStream>()
            .unwrap();
        return Box::pin(relay_spliced_tcp(client, remote, meter, policy, progress)).await;
    }
    let downlink_cap = if (&stream as &dyn std::any::Any).is::<grpc::Stream>() {
        grpc::HUNK_DATA
    } else if (&stream as &dyn std::any::Any).is::<ws::ServerWs<TcpStream>>() {
        // One 64 KiB WebSocket frame per read: fewer frames and syscalls.
        ws::WRITE_CHUNK
    } else {
        RELAY_BUFFER
    };
    let (read, mut write) = split_stream(stream);
    let (source, mut destination) = origin.into_split();
    let mut read = progress.reader(read);
    let mut source = progress.reader(source);
    let uplink = async {
        half_close::copy_with_capacity(&mut read, &mut destination, RELAY_BUFFER).await?;
        destination.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    let downlink = async {
        half_close::copy_with_capacity(&mut source, &mut write, downlink_cap).await?;
        write.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    let relay = half_close::join_with_timeouts(
        uplink,
        downlink,
        progress.clone(),
        policy.downlink_only_timeout(),
        policy.uplink_only_timeout(),
    );
    half_close::until_idle(relay, progress, policy.conn_idle_timeout()).await
}

async fn relay_spliced_tcp(
    mut client: TcpStream,
    mut remote: TcpStream,
    meter: Meter,
    policy: Arc<state::RuntimePolicy>,
    progress: half_close::Progress,
) -> Result<()> {
    progress.spliced();
    let (c_read, mut c_write) = client.split();
    let (r_read, mut r_write) = remote.split();
    let up_meter = meter.clone();
    let down_meter = meter;
    let up_progress = progress.clone();
    let down_progress = progress.clone();
    let uplink = async {
        if let splice::Transfer::Buffered(leftover) = splice::copy_shaped(
            c_read.as_ref(),
            r_write.as_ref(),
            Some((&up_meter, true)),
            |size| {
                up_meter.add(size, true);
                up_progress.add(size);
            },
        )
        .await?
        {
            up_progress.unspliced();
            if !leftover.is_empty() {
                r_write.write_all(&leftover).await?;
                up_meter.add(leftover.len(), true);
                up_progress.add(leftover.len());
                up_meter.shape(leftover.len(), true).await;
            }
            let mut r = up_progress.reader(c_read);
            let mut w = Metered::new(r_write, up_meter.clone());
            half_close::copy(&mut r, &mut w).await?;
            w.shutdown().await?;
            return Ok::<_, anyhow::Error>(());
        }
        r_write.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    let downlink = async {
        if let splice::Transfer::Buffered(leftover) = splice::copy_shaped(
            r_read.as_ref(),
            c_write.as_ref(),
            Some((&down_meter, false)),
            |size| {
                down_meter.add(size, false);
                down_progress.add(size);
            },
        )
        .await?
        {
            down_progress.unspliced();
            if !leftover.is_empty() {
                c_write.write_all(&leftover).await?;
                down_meter.add(leftover.len(), false);
                down_progress.add(leftover.len());
                down_meter.shape(leftover.len(), false).await;
            }
            let mut r = down_progress.reader(Metered::new(r_read, down_meter.clone()));
            half_close::copy(&mut r, &mut c_write).await?;
        }
        c_write.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    let relay = half_close::join_with_timeouts(
        uplink,
        downlink,
        progress.clone(),
        policy.downlink_only_timeout(),
        policy.uplink_only_timeout(),
    );
    half_close::until_idle(relay, progress, policy.conn_idle_timeout()).await
}

async fn relay_vision_downlink(
    source: &mut (impl AsyncRead + Unpin),
    write: &mut (impl AsyncWrite + Unpin),
    user: Uuid,
    direct: Option<DirectWrite>,
    origin: Option<SharedSocket>,
    progress: &half_close::Progress,
) -> Result<()> {
    let encoder = std::sync::Mutex::new(vision::Encoder::new(user, direct.is_some()));
    relay_vision_padded(source, write, &encoder, direct, origin, progress).await
}

/// Pads `source` into `write` until Vision stops, then copies, directly if it may.
async fn relay_vision_padded(
    source: &mut (impl AsyncRead + Unpin),
    write: &mut (impl AsyncWrite + Unpin),
    encoder: &std::sync::Mutex<vision::Encoder>,
    mut direct: Option<DirectWrite>,
    mut origin: Option<SharedSocket>,
    progress: &half_close::Progress,
) -> Result<()> {
    // Held only while a read returns data: a flow idle in its padded phase,
    // which may be its whole life, holds no buffer.
    let mut buffer = Vec::new();
    while !encoder.lock().unwrap().finished() {
        let length = std::future::poll_fn(|cx| {
            if buffer.is_empty() {
                buffer = half_close::take_buffer();
            }
            let mut read = tokio::io::ReadBuf::new(&mut buffer);
            match std::pin::Pin::new(&mut *source).poll_read(cx, &mut read) {
                std::task::Poll::Pending => {
                    half_close::give_buffer(std::mem::take(&mut buffer));
                    std::task::Poll::Pending
                }
                std::task::Poll::Ready(result) => {
                    std::task::Poll::Ready(result.map(|()| read.filled().len()))
                }
            }
        })
        .await?;
        if length == 0 {
            half_close::give_buffer(buffer);
            return Ok(write.shutdown().await?);
        }
        let output = encoder.lock().unwrap().encode(&buffer[..length]);
        write.write_all(&output.bytes).await?;
        write.flush().await?;
        if let Some(direct) = direct.take_if(|_| output.switch_to_direct) {
            direct.switch.store(true, Ordering::Relaxed);
            crate::log::debug("proxy/proxy", "Vision padded stream switched to direct");
            if output.raw_tail_start < length {
                write
                    .write_all(&buffer[output.raw_tail_start..length])
                    .await?;
            }
            // Both descriptors join the reactor only now, as this flow splices.
            let spliced = match (splice::enabled(), direct.socket, origin.take()) {
                (true, Some(client), Some((origin, meter))) => splice::register_shared(client)
                    .and_then(|client| Ok((client, splice::register_shared(origin)?, meter)))
                    .ok(),
                _ => None,
            };
            if let Some((client, origin, meter)) = &spliced {
                progress.spliced();
                match splice::copy_shaped(origin, client, Some((meter, false)), |size| {
                    meter.add(size, false);
                    progress.add(size);
                })
                .await?
                {
                    splice::Transfer::Complete => return Ok(write.shutdown().await?),
                    splice::Transfer::Buffered(tail) => {
                        progress.unspliced();
                        if !tail.is_empty() {
                            meter.add(tail.len(), false);
                            progress.add(tail.len());
                            write.write_all(&tail).await?;
                            meter.shape(tail.len(), false).await;
                        }
                    }
                }
            }
            break;
        }
    }
    half_close::give_buffer(buffer);
    half_close::copy_with_capacity(source, write, RELAY_BUFFER).await?;
    write.shutdown().await?;
    Ok(())
}

async fn relay_vision_tcp(
    stream: impl Tunnel,
    origin: Metered<Box<dyn Tunnel>>,
    id: Uuid,
    direct: Option<&AtomicBool>,
    raw_reader: Option<SpliceReader>,
    direct_write: Option<DirectWrite>,
) -> Result<()> {
    let progress = half_close::Progress::default();
    let policy = origin.meter().policy().clone();
    let idle = policy.conn_idle_timeout();
    let (raw_target, raw_source) =
        splice_targets(&origin, raw_reader.is_some(), direct_write.as_ref());
    let (read, mut write) = split_stream(stream);
    let (source, mut destination) = origin.into_split();
    let mut read = progress.reader(read);
    let mut source = progress.reader(source);
    let uplink_progress = progress.clone();
    let uplink = async {
        let raw = read_vision_prefix(&mut read, &mut destination, id, direct).await?;
        let raw_reader = raw_reader.filter(|_| raw);
        if let Some(reader) = &raw_reader {
            drain_read_ahead(&mut read, &mut destination, reader).await?;
        }
        if let Some(socket) = raw_reader.and_then(SpliceReader::into_socket) {
            relay_raw_uplink(socket, &mut destination, raw_target, &uplink_progress).await?;
        } else {
            half_close::copy_with_capacity(&mut read, &mut destination, RELAY_BUFFER).await?;
        }
        destination.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    let downlink_progress = progress.clone();
    let downlink = relay_vision_downlink(
        &mut source,
        &mut write,
        id,
        direct_write,
        raw_source,
        &downlink_progress,
    );
    let relay = half_close::join_with_timeouts(
        uplink,
        downlink,
        progress.clone(),
        policy.downlink_only_timeout(),
        policy.uplink_only_timeout(),
    );
    half_close::until_idle(relay, progress, idle).await
}

enum VisionReadState {
    Uuid {
        buf: [u8; 16],
        pos: usize,
    },
    Header {
        buf: [u8; 5],
        pos: usize,
    },
    Content {
        cmd: u8,
        left: usize,
        padding: usize,
    },
    Padding {
        cmd: u8,
        left: usize,
    },
    Passthrough,
    Stopped,
}

/// Zero-copy `AsyncRead` Vision deframer eliminating intermediate `duplex` pipes.
struct VisionStreamReader<R> {
    inner: R,
    user: Uuid,
    direct: Arc<AtomicBool>,
    state: VisionReadState,
    stop_on_direct: bool,
    switched_direct: bool,
}

impl<R> VisionStreamReader<R> {
    fn new(inner: R, user: Uuid, direct: Arc<AtomicBool>) -> Self {
        Self {
            inner,
            user,
            direct,
            state: VisionReadState::Uuid {
                buf: [0; 16],
                pos: 0,
            },
            stop_on_direct: false,
            switched_direct: false,
        }
    }

    fn into_inner(self) -> R {
        self.inner
    }

    fn finish_frame(&mut self, cmd: u8) {
        if cmd == 2 {
            self.direct.store(true, Ordering::Relaxed);
            crate::log::debug("proxy/proxy", "Vision uplink switched to direct");
            self.switched_direct = true;
            self.state = if self.stop_on_direct {
                VisionReadState::Stopped
            } else {
                VisionReadState::Passthrough
            };
        } else if cmd != 0 {
            self.state = VisionReadState::Passthrough;
        } else {
            self.state = VisionReadState::Header {
                buf: [0; 5],
                pos: 0,
            };
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for VisionStreamReader<R> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        dst: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::{Poll, ready};
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = &mut *self;
        loop {
            match &mut this.state {
                VisionReadState::Uuid { buf, pos } => {
                    let start = *pos;
                    let mut rb = tokio::io::ReadBuf::new(&mut buf[start..]);
                    ready!(std::pin::Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                    let n = rb.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(std::io::ErrorKind::UnexpectedEof.into()));
                    }
                    *pos += n;
                    if *pos == 16 {
                        if !bool::from(buf.ct_eq(this.user.as_bytes())) {
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "invalid Vision prefix",
                            )));
                        }
                        this.state = VisionReadState::Header {
                            buf: [0; 5],
                            pos: 0,
                        };
                    }
                }
                VisionReadState::Header { buf, pos } => {
                    let start = *pos;
                    let mut rb = tokio::io::ReadBuf::new(&mut buf[start..]);
                    ready!(std::pin::Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                    let n = rb.filled().len();
                    if n == 0 {
                        return if start == 0 {
                            Poll::Ready(Ok(()))
                        } else {
                            Poll::Ready(Err(std::io::ErrorKind::UnexpectedEof.into()))
                        };
                    }
                    *pos += n;
                    if *pos == 5 {
                        let cmd = buf[0];
                        if cmd > 2 {
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "invalid Vision command",
                            )));
                        }
                        let content = usize::from(u16::from_be_bytes([buf[1], buf[2]]));
                        let padding = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
                        if content > 0 {
                            this.state = VisionReadState::Content {
                                cmd,
                                left: content,
                                padding,
                            };
                        } else if padding > 0 {
                            this.state = VisionReadState::Padding { cmd, left: padding };
                        } else {
                            this.finish_frame(cmd);
                        }
                    }
                }
                VisionReadState::Content { cmd, left, padding } => {
                    let limit = (*left).min(dst.remaining());
                    let unfilled = dst.initialize_unfilled_to(limit);
                    let mut rb = tokio::io::ReadBuf::new(unfilled);
                    ready!(std::pin::Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                    let n = rb.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(std::io::ErrorKind::UnexpectedEof.into()));
                    }
                    dst.advance(n);
                    *left -= n;
                    if *left == 0 {
                        let (cmd, padding) = (*cmd, *padding);
                        if padding > 0 {
                            this.state = VisionReadState::Padding { cmd, left: padding };
                        } else {
                            this.finish_frame(cmd);
                        }
                    }
                    return Poll::Ready(Ok(()));
                }
                VisionReadState::Padding { cmd, left } => {
                    let mut scratch = [0u8; 1024];
                    let limit = (*left).min(scratch.len());
                    let mut rb = tokio::io::ReadBuf::new(&mut scratch[..limit]);
                    ready!(std::pin::Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                    let n = rb.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(std::io::ErrorKind::UnexpectedEof.into()));
                    }
                    *left -= n;
                    if *left == 0 {
                        let cmd = *cmd;
                        this.finish_frame(cmd);
                    }
                }
                VisionReadState::Passthrough => {
                    return std::pin::Pin::new(&mut this.inner).poll_read(cx, dst);
                }
                VisionReadState::Stopped => return Poll::Ready(Ok(())),
            }
        }
    }
}

async fn relay_sniffed_tcp(
    stream: impl Tunnel,
    backend: &Backend,
    target: &routing::Target,
    sniffing: &sniff::Sniffing,
    flow: Flow<'_>,
    traffic: Arc<Traffic>,
    direct: Option<Arc<AtomicBool>>,
    raw_reader: Option<SpliceReader>,
    direct_write: Option<DirectWrite>,
) -> Result<()> {
    relay_sniffed_tcp_level(
        stream,
        backend,
        target,
        sniffing,
        flow,
        traffic,
        direct,
        raw_reader,
        direct_write,
        0,
    )
    .await
}

async fn relay_sniffed_tcp_level(
    stream: impl Tunnel,
    backend: &Backend,
    target: &routing::Target,
    sniffing: &sniff::Sniffing,
    flow: Flow<'_>,
    traffic: Arc<Traffic>,
    direct: Option<Arc<AtomicBool>>,
    raw_reader: Option<SpliceReader>,
    direct_write: Option<DirectWrite>,
    level: u32,
) -> Result<()> {
    let (read, mut write) = split_stream(stream);
    if let Some(direct) = direct {
        let mut vision = VisionStreamReader::new(read, flow.id, direct);
        let progress = half_close::Progress::default();
        let origin = {
            let mut metered = progress.reader(&mut vision);
            open_sniffed_tcp_level(
                &mut metered,
                backend,
                target,
                sniffing,
                flow,
                traffic,
                level,
            )
            .await?
        };
        if raw_reader.is_some() && !vision.switched_direct {
            vision.stop_on_direct = true;
        }
        let policy = origin.meter().policy().clone();
        let idle = policy.conn_idle_timeout();
        let (raw_target, raw_source) =
            splice_targets(&origin, raw_reader.is_some(), direct_write.as_ref());
        let (source, mut destination) = origin.into_split();
        let mut source = progress.reader(source);
        let uplink_progress = progress.clone();
        let up = async {
            {
                let mut metered = uplink_progress.reader(&mut vision);
                half_close::copy(&mut metered, &mut destination).await?;
            }
            let switched = vision.switched_direct;
            let mut read = vision.into_inner();
            if switched && let Some(reader) = raw_reader {
                drain_read_ahead(&mut read, &mut destination, &reader).await?;
                if let Some(socket) = reader.into_socket() {
                    relay_raw_uplink(socket, &mut destination, raw_target, &uplink_progress)
                        .await?;
                } else {
                    // No socket of its own (it could not be registered): the stream,
                    // switched to direct, reads the raw socket just as well.
                    let mut read = uplink_progress.reader(read);
                    half_close::copy_with_capacity(&mut read, &mut destination, RELAY_BUFFER)
                        .await?;
                }
            }
            destination.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        };
        let down_progress = progress.clone();
        let down = relay_vision_downlink(
            &mut source,
            &mut write,
            flow.id,
            direct_write,
            raw_source,
            &down_progress,
        );
        let relay = half_close::join_with_timeouts(
            up,
            down,
            progress.clone(),
            policy.downlink_only_timeout(),
            policy.uplink_only_timeout(),
        );
        half_close::until_idle(relay, progress, idle).await
    } else {
        let progress = half_close::Progress::default();
        let mut read = progress.reader(read);
        let origin =
            open_sniffed_tcp_level(&mut read, backend, target, sniffing, flow, traffic, level)
                .await?;
        let policy = origin.meter().policy().clone();
        let idle = policy.conn_idle_timeout();
        let (source, mut destination) = origin.into_split();
        let mut source = progress.reader(source);
        let up = async {
            half_close::copy(&mut read, &mut destination).await?;
            destination.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        };
        let down = async {
            half_close::copy(&mut source, &mut write).await?;
            write.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        };
        let relay = half_close::join_with_timeouts(
            up,
            down,
            progress.clone(),
            policy.downlink_only_timeout(),
            policy.uplink_only_timeout(),
        );
        half_close::until_idle(relay, progress, idle).await
    }
}

#[cfg(test)]
mod ban_sweep_tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn ban_sweeper_runs_forever_and_expires_bans() {
        let ip: std::net::IpAddr = "198.51.100.77".parse().unwrap();
        tblocker::registry().ban_ip(ip, Duration::from_secs(30));
        let sweeper = sweep_bans_periodically(Duration::from_secs(60));
        tokio::pin!(sweeper);
        // Never finishes by itself (a service exit is treated as a failure).
        assert!(
            tokio::time::timeout(Duration::from_secs(180), &mut sweeper)
                .await
                .is_err()
        );
    }
}

#[cfg(test)]
mod vision_prefix_tests {
    use super::*;

    fn frame(command: u8, content: &[u8], padding: usize) -> Vec<u8> {
        let mut bytes = vec![command];
        bytes.extend((content.len() as u16).to_be_bytes());
        bytes.extend((padding as u16).to_be_bytes());
        bytes.extend(content);
        bytes.resize(bytes.len() + padding, 0);
        bytes
    }

    #[tokio::test]
    async fn strips_padding_across_frames_larger_than_the_buffer() {
        let user = Uuid::from_u128(5);
        let large: Vec<u8> = (0..40_000).map(|i| i as u8).collect();
        let mut wire = user.as_bytes().to_vec();
        wire.extend(frame(0, b"first", 900));
        wire.extend(frame(0, &[], 40_000));
        wire.extend(frame(1, &large, 3));
        wire.extend(b"tail");
        let (mut input, mut output) = (wire.as_slice(), Vec::new());
        let direct = read_vision_prefix(&mut input, &mut output, user, None)
            .await
            .unwrap();
        assert!(!direct);
        assert_eq!(output, [b"first".as_slice(), &large].concat());
        assert_eq!(input, b"tail");
    }

    #[tokio::test]
    async fn rejects_a_truncated_frame() {
        let user = Uuid::from_u128(5);
        for cut in [1, 10] {
            let mut wire = user.as_bytes().to_vec();
            wire.extend(frame(1, b"payload", 4));
            wire.truncate(wire.len() - cut);
            let mut output = Vec::new();
            assert!(
                read_vision_prefix(&mut wire.as_slice(), &mut output, user, None)
                    .await
                    .is_err()
            );
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod listen_sockopt_tests {
    use super::*;
    use socket2::SockRef;

    #[tokio::test]
    async fn inbound_sockopt_reaches_the_listener() {
        let port = {
            let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            probe.local_addr().unwrap().port()
        };
        let profile = |listen: &str| {
            serde_json::json!({
                "inbounds": [{
                    "tag": "v", "listen": listen, "port": port, "protocol": "vless",
                    "settings": {"decryption": "none", "clients": []},
                    "streamSettings": {
                        "network": "raw", "security": "none",
                        "sockopt": {"v6only": true, "tcpCongestion": "cubic"}
                    }
                }],
                "outbounds": [{"tag": "direct", "protocol": "freedom"}]
            })
        };
        let parts = crate::config::parse_reload_parts(profile("::")).unwrap();
        let listener = bind(&parts.inbounds[0], parts.inbounds[0].addresses[0]).unwrap();
        let raw = SockRef::from(&listener);
        assert!(raw.only_v6().unwrap());
        let mut congestion = raw.tcp_congestion().unwrap();
        while congestion.last() == Some(&0) {
            congestion.pop();
        }
        assert_eq!(congestion, b"cubic");
        drop(listener);

        // `0.0.0.0` names IPv4; the dual-stack socket must keep accepting it.
        let parts = crate::config::parse_reload_parts(profile("0.0.0.0")).unwrap();
        let listener = bind(&parts.inbounds[0], parts.inbounds[0].addresses[0]).unwrap();
        assert!(!SockRef::from(&listener).only_v6().unwrap());
    }
}
