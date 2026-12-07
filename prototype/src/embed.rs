//! Embeddable XRUST runtime API for mobile/desktop host applications.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result, bail};
use tokio::sync::oneshot;
use tokio::task::JoinSet;

use crate::{api, backend::Backend, balancer, config, reload, state, tblocker};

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
    reloader: Arc<reload::ConfigReloader>,
}

type ReadyPayload = (
    oneshot::Sender<()>,
    tokio::runtime::Handle,
    Arc<state::Traffic>,
    Arc<Backend>,
    Arc<tokio::sync::Notify>,
    Arc<reload::ConfigReloader>,
);

impl Instance {
    /// Parses `json` as an Xray/XRUST configuration and starts all configured
    /// inbounds, outbounds, DNS, routing, observatory, and API services.
    pub fn start_json(json: &str) -> Result<Self> {
        let json = json.to_owned();
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<ReadyPayload>>(1);
        let running = Arc::new(AtomicBool::new(true));
        let running_bg = running.clone();

        #[cfg(debug_assertions)]
        const EMBED_STACK_SIZE: usize = 4 * 1024 * 1024;
        #[cfg(not(debug_assertions))]
        const EMBED_STACK_SIZE: usize = 1024 * 1024;

        let thread = std::thread::Builder::new()
            .name("xrust-embed".into())
            .stack_size(EMBED_STACK_SIZE)
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .thread_stack_size(EMBED_STACK_SIZE)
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
                    let mut cfg = match config::load_json(&json).await {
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
                    let (watch_shutdown_tx, watch_shutdown_rx) =
                        tokio::sync::watch::channel(false);
                    let reloader = Arc::new(reload::ConfigReloader::new(
                        Vec::new(),
                        cfg.state.clone(),
                        cfg.backend.clone(),
                        cfg.cert_reloader.clone(),
                    ));
                    let start_res: Result<()> = async {
                        Box::pin(reloader.start_initial(&mut cfg)).await?;
                        if matches!(cfg.backend.as_ref(), Backend::Native(_)) {
                            services.spawn(balancer::observe_supervise(
                                cfg.backend.clone(),
                                Some(cfg.state.stats.clone()),
                                Some(observatory_refresh.clone()),
                                watch_shutdown_rx.clone(),
                            ));
                        }
                        if let Some(address) = cfg.api_tcp {
                            services.spawn(api::serve_tcp_with_reloader(
                                address,
                                cfg.state.clone(),
                                cfg.backend.clone(),
                                Some(reloader.clone()),
                            ));
                        }
                        Ok(())
                    }
                    .await;

                    if let Err(err) = start_res {
                        let _ = watch_shutdown_tx.send(true);
                        reloader.stop_all().await;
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
                            reloader.clone(),
                        )))
                        .is_err()
                    {
                        let _ = watch_shutdown_tx.send(true);
                        reloader.stop_all().await;
                        services.abort_all();
                        running_bg.store(false, Ordering::Release);
                        return;
                    }

                    tokio::select! {
                        _ = shutdown_rx => {}
                        _ = services.join_next() => {}
                    }
                    let _ = watch_shutdown_tx.send(true);
                    reloader.stop_all().await;
                    services.abort_all();
                    running_bg.store(false, Ordering::Release);
                });
            })
            .context("spawn xrust runtime thread")?;

        match ready_rx.recv() {
            Ok(Ok((shutdown, handle, stats, backend, observatory_refresh, reloader))) => Ok(Self {
                shutdown: Some(shutdown),
                thread: Some(thread),
                handle,
                running,
                stats,
                backend,
                observatory_refresh,
                reloader,
            }),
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

    /// Atomically hot-reloads this embedded instance with a new JSON configuration
    /// without dropping active connections.
    pub fn reload_json(&self, json: &str) -> Result<()> {
        let reloader = self.reloader.clone();
        let json = json.to_owned();
        self.handle
            .block_on(async move { reloader.reload_from_json(&json).await })?;
        Ok(())
    }

    /// Returns a handle to this instance's Tokio runtime so host bridges (e.g. TUN)
    /// can share the same worker threads instead of spawning a second runtime.
    pub fn runtime_handle(&self) -> tokio::runtime::Handle {
        self.handle.clone()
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
        inst.stop();
        set_fd_protector(None);
        Ok(())
    }
}
