//! Embeddable XRUST runtime API for mobile/desktop host applications.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, Weak};

use anyhow::{Context, Result, bail};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

use crate::{api, backend::Backend, balancer, client, config, net_monitor, quic, state, tblocker};

type NetworkHook = dyn Fn() + Send + Sync;

static NETWORK_HOOKS: LazyLock<Mutex<Vec<Weak<NetworkHook>>>> =
    LazyLock::new(|| Mutex::new(Vec::new()));

pub(crate) fn register_network_hook(hook: &Arc<NetworkHook>) {
    let mut hooks = NETWORK_HOOKS.lock().unwrap();
    hooks.retain(|w| w.strong_count() > 0);
    hooks.push(Arc::downgrade(hook));
}

/// Immediately triggers Fast Rebind (0 ms delay) across all running embedded
/// XRUST instances. Returns the number of active instances notified.
///
/// Intended for Android (`ConnectivityManager.NetworkCallback`), iOS
/// (`NWPathMonitor`), and desktop host apps to invoke on Wi-Fi <-> LTE or
/// Wi-Fi <-> Wi-Fi handover.
pub fn on_network_changed() -> usize {
    let active: Vec<Arc<NetworkHook>> = {
        let mut hooks = NETWORK_HOOKS.lock().unwrap();
        let mut live = Vec::with_capacity(hooks.len());
        hooks.retain(|w| {
            if let Some(cb) = w.upgrade() {
                live.push(cb);
                true
            } else {
                false
            }
        });
        live
    };
    let count = active.len();
    for hook in active {
        hook();
    }
    count
}

/// C-ABI / FFI entrypoint for triggering immediate Fast Rebind (0 ms delay)
/// from Android JNI, iOS Swift/Obj-C, or C hosts.
///
/// Returns the number of active XRUST instances notified (0 if none running).
#[unsafe(no_mangle)]
pub extern "C" fn xrust_on_network_changed() -> i32 {
    on_network_changed().min(i32::MAX as usize) as i32
}

/// Returns the core version string.
pub fn version() -> &'static str {
    concat!("XRUST Core ", env!("CARGO_PKG_VERSION"))
}

/// Registers (or clears) the global outbound socket protector callback
/// (for example Android `VpnService.protect(fd)`).
pub fn set_fd_protector(protector: Option<crate::address::FdProtector>) {
    crate::address::set_fd_protector(protector);
}

/// A running embedded XRUST instance backed by its own Tokio runtime thread.
pub struct Instance {
    shutdown: Option<oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
    handle: tokio::runtime::Handle,
    running: Arc<AtomicBool>,
    stats: Arc<state::Traffic>,
    backend: Arc<Backend>,
    observatory_refresh: Arc<tokio::sync::Notify>,
    _network_hook: Arc<NetworkHook>,
}

type ReadyPayload = (
    oneshot::Sender<()>,
    tokio::runtime::Handle,
    Arc<state::Traffic>,
    Arc<Backend>,
    Arc<tokio::sync::Notify>,
);

impl Instance {
    /// Parses `json` as an Xray/XRUST configuration and starts all configured
    /// inbounds, outbounds, DNS, routing, observatory, and API services.
    pub fn start_json(json: &str) -> Result<Self> {
        let json = json.to_owned();
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<ReadyPayload>>(1);
        let running = Arc::new(AtomicBool::new(true));
        let running_bg = running.clone();

        let thread = std::thread::Builder::new()
            .name("xrust-embed".into())
            .stack_size(1024 * 1024)
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .thread_stack_size(1024 * 1024)
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(err) => {
                        running_bg.store(false, Ordering::Release);
                        let _ = ready_tx.send(Err(err.into()));
                        return;
                    }
                };
                let handle = runtime.handle().clone();
                runtime.block_on(async move {
                    let cfg = match config::load_json(&json).await {
                        Ok(cfg) => cfg,
                        Err(err) => {
                            running_bg.store(false, Ordering::Release);
                            let _ = ready_tx.send(Err(err));
                            return;
                        }
                    };
                    // Embedded client mode does not need the 1-second server online-IP clock ticker.
                    cfg.state.stats.init_clock();
                    tblocker::registry().attach_state(&cfg.state);
                    let observatory_refresh = Arc::new(tokio::sync::Notify::new());

                    let mut services = JoinSet::new();
                    let (watch_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
                    let net_backend = cfg.backend.clone();
                    let net_obs = observatory_refresh.clone();
                    let _net_monitor = net_monitor::spawn_default(
                        shutdown_rx.clone(),
                        Arc::new(move |_kind| {
                            if let Backend::Native(router) = net_backend.as_ref() {
                                router.on_network_changed();
                                if router.observer().is_some() {
                                    net_obs.notify_one();
                                }
                            }
                        }),
                    );
                    let start_res: Result<()> = async {
                        for inbound in cfg.inbounds {
                            let backend = cfg.backend.clone();
                            let stats = cfg.state.stats.clone();
                            let shutdown = shutdown_rx.clone();
                            if let Some(unix) = &inbound.unix {
                                #[cfg(unix)]
                                {
                                    let listener = crate::bind_unix(unix)?;
                                    services.spawn(crate::serve_unix(
                                        listener,
                                        Arc::new(inbound),
                                        backend,
                                        stats,
                                        shutdown,
                                    ));
                                    continue;
                                }
                                #[cfg(not(unix))]
                                bail!(
                                    "Unix socket inbound '{}' is not supported on this OS",
                                    unix.path.display()
                                );
                            }
                            if let config::Transport::Http3 { server, mask, .. } =
                                &inbound.transport
                            {
                                let endpoint =
                                    quic::listen(inbound.address, server.clone(), mask)?;
                                services.spawn(crate::serve_http3(
                                    endpoint,
                                    Arc::new(inbound),
                                    backend,
                                    stats,
                                    shutdown,
                                ));
                                continue;
                            }
                            let listener = crate::bind(&inbound)?;
                            let inbound = Arc::new(inbound);
                            crate::start_probes(&inbound);
                            services.spawn(crate::serve(
                                listener, inbound, backend, stats, shutdown,
                            ));
                        }
                        for inbound in cfg.local {
                            let listener = TcpListener::bind(inbound.address)
                                .await
                                .with_context(|| {
                                    format!("bind local inbound {}", inbound.address)
                                })?;
                            services.spawn(client::serve(
                                listener,
                                Arc::new(inbound),
                                cfg.backend.clone(),
                                cfg.state.stats.clone(),
                            ));
                        }
                        for inbound in cfg.dokodemo {
                            inbound.start(
                                &mut services,
                                cfg.backend.clone(),
                                cfg.state.stats.clone(),
                            )?;
                        }
                        for inbound in cfg.hysteria {
                            inbound.start(
                                &mut services,
                                cfg.backend.clone(),
                                cfg.state.stats.clone(),
                            )?;
                        }
                        for inbound in cfg.shadowsocks {
                            inbound.start(
                                &mut services,
                                cfg.backend.clone(),
                                cfg.state.stats.clone(),
                            )?;
                        }
                        for inbound in cfg.wireguard {
                            inbound.start(
                                &mut services,
                                cfg.backend.clone(),
                                cfg.state.stats.clone(),
                            )?;
                        }
                        for bridge in cfg.reverse_bridges {
                            services.spawn(bridge.run(
                                cfg.backend.clone(),
                                cfg.state.stats.clone(),
                                shutdown_rx.clone(),
                            ));
                        }
                        if matches!(
                            cfg.backend.as_ref(),
                            Backend::Native(router) if router.observer().is_some()
                        ) {
                            services.spawn(balancer::observe_with_controls(
                                cfg.backend.clone(),
                                Some(cfg.state.stats.clone()),
                                Some(observatory_refresh.clone()),
                            ));
                        }
                        if let Some(address) = cfg.api_tcp {
                            services.spawn(api::serve_tcp(
                                address,
                                cfg.state.clone(),
                                cfg.backend.clone(),
                            ));
                        }
                        Ok(())
                    }
                    .await;

                    if let Err(err) = start_res {
                        let _ = watch_shutdown_tx.send(true);
                        services.abort_all();
                        running_bg.store(false, Ordering::Release);
                        let _ = ready_tx.send(Err(err));
                        return;
                    }

                    let (shutdown_tx, shutdown_rx) = oneshot::channel();
                    let stats = cfg.state.stats.clone();
                    let backend = cfg.backend.clone();
                    if ready_tx
                        .send(Ok((
                            shutdown_tx,
                            handle,
                            stats,
                            backend,
                            observatory_refresh,
                        )))
                        .is_err()
                    {
                        let _ = watch_shutdown_tx.send(true);
                        services.abort_all();
                        running_bg.store(false, Ordering::Release);
                        return;
                    }

                    tokio::select! {
                        _ = shutdown_rx => {}
                        _ = services.join_next() => {}
                    }
                    let _ = watch_shutdown_tx.send(true);
                    let _ = _net_monitor.await;
                    services.abort_all();
                    running_bg.store(false, Ordering::Release);
                });
            })
            .context("spawn xrust runtime thread")?;

        match ready_rx.recv() {
            Ok(Ok((shutdown, handle, stats, backend, observatory_refresh))) => {
                let hook_backend = backend.clone();
                let hook_obs = observatory_refresh.clone();
                let network_hook: Arc<NetworkHook> = Arc::new(move || {
                    if let Backend::Native(router) = hook_backend.as_ref() {
                        router.on_network_changed();
                        if router.observer().is_some() {
                            hook_obs.notify_one();
                        }
                    }
                });
                register_network_hook(&network_hook);
                Ok(Self {
                    shutdown: Some(shutdown),
                    thread: Some(thread),
                    handle,
                    running,
                    stats,
                    backend,
                    observatory_refresh,
                    _network_hook: network_hook,
                })
            }
            Ok(Err(err)) => {
                let _ = thread.join();
                Err(err)
            }
            Err(_) => {
                let _ = thread.join();
                bail!("xrust runtime thread exited before reporting readiness")
            }
        }
    }

    /// Returns a handle to this instance's Tokio runtime so host bridges (e.g. TUN)
    /// can share the same worker threads instead of spawning a second runtime.
    pub fn runtime_handle(&self) -> tokio::runtime::Handle {
        self.handle.clone()
    }

    /// Immediately triggers Fast Rebind (0 ms delay) on network / route / IP
    /// change: evicts stale TCP pools, rebinds QUIC and WireGuard sockets,
    /// flushes stale DNS pools, and wakes observatory probing.
    pub fn on_network_changed(&self) {
        if let Backend::Native(router) = self.backend.as_ref() {
            router.on_network_changed();
        }
        self.refresh_observatory();
    }

    /// Clears pooled outbound/DNS connections (e.g. on Wi-Fi <-> cellular handover).
    pub fn reset_connections(&self) {
        if let Backend::Native(router) = self.backend.as_ref() {
            router.reset_connections();
        }
    }

    /// Wakes the observatory/burstObservatory loop immediately for a fresh probe round.
    pub fn refresh_observatory(&self) -> bool {
        if matches!(self.backend.as_ref(), Backend::Native(r) if r.observer().is_some()) {
            self.observatory_refresh.notify_one();
            true
        } else {
            false
        }
    }

    /// Returns true while the embedded runtime is active.
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    /// Returns `(name, value)` traffic counters (e.g. `inbound>>>tag>>>traffic>>>uplink`).
    pub fn query_stats(&self, reset: bool) -> Vec<(String, i64)> {
        let guard = self.stats.counters.lock().unwrap();
        guard
            .iter()
            .map(|(name, counter)| (name.clone(), state::read_counter(counter, reset)))
            .collect()
    }

    /// Stops the embedded runtime and waits for its thread to exit.
    pub fn stop(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        self.running.store(false, Ordering::Release);
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    static PROTECTED_COUNT: AtomicUsize = AtomicUsize::new(0);

    extern "C" fn test_protector(fd: i32) -> bool {
        if fd >= 0 {
            PROTECTED_COUNT.fetch_add(1, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    #[test]
    fn embedded_instance_starts_serves_and_stops() -> Result<()> {
        let probe = std::net::TcpListener::bind("127.0.0.1:0")?;
        let port = probe.local_addr()?.port();
        drop(probe);

        set_fd_protector(Some(test_protector));
        let cfg = format!(
            r#"{{
                "inbounds": [{{
                    "tag": "socks-in",
                    "listen": "127.0.0.1",
                    "port": {port},
                    "protocol": "socks",
                    "settings": {{"udp": true}}
                }}],
                "outbounds": [{{
                    "tag": "direct",
                    "protocol": "freedom"
                }}]
            }}"#
        );
        let inst = Instance::start_json(&cfg)?;
        assert!(inst.is_running());
        assert!(version().starts_with("XRUST Core "));
        // Verify local SOCKS5 port is actually listening.
        let _conn = std::net::TcpStream::connect(("127.0.0.1", port))?;
        let _ = inst.query_stats(false);
        // Verify immediate (0 ms) Fast Rebind hooks (Rust API + global + C-ABI FFI).
        let start = std::time::Instant::now();
        inst.on_network_changed();
        assert!(on_network_changed() >= 1);
        assert!(xrust_on_network_changed() >= 1);
        assert!(
            start.elapsed() < std::time::Duration::from_millis(100),
            "manual on_network_changed must be immediate"
        );
        inst.stop();
        assert_eq!(xrust_on_network_changed(), 0);
        set_fd_protector(None);
        Ok(())
    }
}
