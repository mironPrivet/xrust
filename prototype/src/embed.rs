//! Embeddable XRUST runtime API for mobile/desktop host applications.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, Weak};

use anyhow::{Context, Result, bail};
use tokio::sync::oneshot;
use tokio::task::JoinSet;

use crate::{api, backend::Backend, balancer, config, net_monitor, reload, state, tblocker};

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
    // A panic must not unwind into the host: report no instance notified.
    std::panic::catch_unwind(on_network_changed)
        .map_or(0, |count| count.min(i32::MAX as usize) as i32)
}

/// Starts an embedded XRUST instance from a UTF-8 JSON config string (C-ABI).
/// Returns an opaque heap-allocated handle, or null on failure.
///
/// # Safety
/// `json_ptr` must be a valid NUL-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xrust_start_json(json_ptr: *const std::ffi::c_char) -> *mut Instance {
    if json_ptr.is_null() {
        return std::ptr::null_mut();
    }
    let Ok(json) = unsafe { std::ffi::CStr::from_ptr(json_ptr) }.to_str() else {
        return std::ptr::null_mut();
    };
    match std::panic::catch_unwind(|| Instance::start_json(json)) {
        Ok(Ok(inst)) => Box::into_raw(Box::new(inst)),
        Ok(Err(err)) => {
            crate::log::emit(
                crate::log::Level::Error,
                &format!("xrust_start_json failed: {err:#}"),
            );
            std::ptr::null_mut()
        }
        Err(_) => {
            crate::log::emit(crate::log::Level::Error, "xrust_start_json panicked");
            std::ptr::null_mut()
        }
    }
}

/// Starts an embedded XRUST instance with an existing TUN file descriptor
/// (e.g. Android `VpnService.Builder.establish().detachFd()` or iOS `utun` fd),
/// eliminating any need for an external Tun2Socks bridge.
///
/// # Safety
/// `json_ptr` must be a valid NUL-terminated UTF-8 C string, and `tun_fd` must
/// be an open, valid TUN file descriptor whose ownership is transferred to XRUST.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xrust_start_with_tun_fd(
    json_ptr: *const std::ffi::c_char,
    tun_fd: i32,
) -> *mut Instance {
    if json_ptr.is_null() || tun_fd < 0 {
        return std::ptr::null_mut();
    }
    let Ok(json) = unsafe { std::ffi::CStr::from_ptr(json_ptr) }.to_str() else {
        return std::ptr::null_mut();
    };
    match std::panic::catch_unwind(|| Instance::start_json_with_tun_fd(json, tun_fd)) {
        Ok(Ok(inst)) => Box::into_raw(Box::new(inst)),
        Ok(Err(err)) => {
            crate::log::emit(
                crate::log::Level::Error,
                &format!("xrust_start_with_tun_fd failed: {err:#}"),
            );
            std::ptr::null_mut()
        }
        Err(_) => {
            crate::log::emit(crate::log::Level::Error, "xrust_start_with_tun_fd panicked");
            std::ptr::null_mut()
        }
    }
}

/// Hot-reloads a running embedded XRUST instance from a UTF-8 JSON config string (C-ABI).
/// Returns `0` on success, `-1` on error.
///
/// # Safety
/// `handle` must be a valid pointer returned by `xrust_start_json` or `xrust_start_with_tun_fd`,
/// and `json_ptr` must be a valid NUL-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xrust_reload_json(
    handle: *mut Instance,
    json_ptr: *const std::ffi::c_char,
) -> i32 {
    if handle.is_null() || json_ptr.is_null() {
        return -1;
    }
    let Ok(json) = unsafe { std::ffi::CStr::from_ptr(json_ptr) }.to_str() else {
        return -1;
    };
    let inst = unsafe { &*handle };
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| inst.reload_json(json))) {
        Ok(Ok(())) => 0,
        Ok(Err(err)) => {
            crate::log::emit(
                crate::log::Level::Error,
                &format!("xrust_reload_json failed: {err:#}"),
            );
            -1
        }
        Err(_) => {
            crate::log::emit(crate::log::Level::Error, "xrust_reload_json panicked");
            -1
        }
    }
}

/// Returns `1` if the embedded XRUST instance is running, `0` otherwise.
///
/// # Safety
/// `handle` may be null or a valid pointer returned by `xrust_start_*`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xrust_is_running(handle: *const Instance) -> i32 {
    if handle.is_null() {
        return 0;
    }
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        i32::from(unsafe { &*handle }.is_running())
    }))
    .unwrap_or(0)
}

/// Stops and frees an embedded XRUST instance created by `xrust_start_*` (C-ABI).
///
/// # Safety
/// `handle` must be null or a valid pointer returned by `xrust_start_*` and not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn xrust_stop(handle: *mut Instance) {
    if !handle.is_null() {
        let inst = unsafe { Box::from_raw(handle) };
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| inst.stop()));
    }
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
    /// Parses `json` as an Xray/XRUST configuration, binds the given `tun_fd`
    /// to an existing `"tun"` inbound (or injects a default `"tun"` inbound if
    /// none is present), and starts the embedded runtime.
    ///
    /// Designed for Android (`VpnService.Builder.establish().detachFd()`) and
    /// iOS (`NEPacketTunnelProvider` / `utun` fd) to route L3 packets directly
    /// through XRUST without an external Tun2Socks bridge.
    pub fn start_json_with_tun_fd(json: &str, tun_fd: i32) -> Result<Self> {
        anyhow::ensure!(tun_fd >= 0, "invalid tun_fd: {tun_fd}");
        let mut value: serde_json::Value =
            serde_json::from_str(json).context("decode embedded config JSON")?;
        let obj = value
            .as_object_mut()
            .context("embedded config JSON must be an object")?;
        // Go reads `"inbounds": null` as an empty list.
        if obj.get("inbounds").is_some_and(serde_json::Value::is_null) {
            obj.remove("inbounds");
        }
        let inbounds = obj
            .entry("inbounds")
            .or_insert_with(|| serde_json::Value::Array(Vec::new()))
            .as_array_mut()
            .context("config `inbounds` must be an array")?;

        let mut patched = false;
        for inbound in inbounds.iter_mut() {
            if inbound.get("protocol").and_then(|v| v.as_str()) == Some("tun") {
                let settings = inbound
                    .as_object_mut()
                    .context("tun inbound must be an object")?
                    .entry("settings")
                    .or_insert_with(|| serde_json::json!({}))
                    .as_object_mut()
                    .context("tun settings must be an object")?;
                settings.insert("tunFd".into(), serde_json::json!(tun_fd));
                patched = true;
                break;
            }
        }
        if !patched {
            inbounds.push(serde_json::json!({
                "tag": "tun-in",
                "protocol": "tun",
                "settings": {
                    "mtu": 1500,
                    "tunFd": tun_fd
                },
                "sniffing": {
                    "enabled": true,
                    "destOverride": ["http", "tls", "quic", "fakedns"]
                }
            }));
        }
        let merged = serde_json::to_string(&value).context("encode embedded TUN config JSON")?;
        Self::start_json(&merged)
    }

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
                    let reloader = Arc::new(reload::ConfigReloader::new(
                        Vec::new(),
                        cfg.state.clone(),
                        cfg.backend.clone(),
                        cfg.cert_reloader.clone(),
                    ));
                    let start_res: Result<()> = async {
                        Box::pin(reloader.start_initial(&mut cfg)).await?;
                        // The embedded path has no raw profile here; the parsed
                        // views already hold every configured handler.
                        reloader.remember_initial(&serde_json::Value::Null).await;
                        if matches!(cfg.backend.as_ref(), Backend::Native(_)) {
                            services.spawn(balancer::observe_supervise(
                                cfg.backend.clone(),
                                Some(cfg.state.stats.clone()),
                                Some(observatory_refresh.clone()),
                                shutdown_rx.clone(),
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
                        Some(_) = services.join_next() => {}
                        _ = reloader.wait_inbound_failure() => {}
                    }
                    let _ = watch_shutdown_tx.send(true);
                    reloader.stop_all().await;
                    let _ = _net_monitor.await;
                    services.abort_all();
                    running_bg.store(false, Ordering::Release);
                });
            })
            .context("spawn xrust runtime thread")?;

        match ready_rx.recv() {
            Ok(Ok((shutdown, handle, stats, backend, observatory_refresh, reloader))) => {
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
                    reloader,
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

    /// Atomically hot-reloads this embedded instance with a new JSON configuration
    /// without dropping active connections.
    pub fn reload_json(&self, json: &str) -> Result<()> {
        // `Handle::block_on` panics when called from inside a Tokio context (a host
        // callback running on a runtime worker); say so instead of aborting the host.
        anyhow::ensure!(
            tokio::runtime::Handle::try_current().is_err(),
            "reload_json must not be called from inside a Tokio runtime"
        );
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

    /// `NETWORK_HOOKS` is process-wide, so the tests that start an instance must not
    /// overlap: `embedded_instance_starts_serves_and_stops` expects none left after `stop()`.
    static SERIAL: Mutex<()> = Mutex::new(());

    fn serial() -> std::sync::MutexGuard<'static, ()> {
        SERIAL.lock().unwrap_or_else(|e| e.into_inner())
    }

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
        let _serial = serial();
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

    #[cfg(unix)]
    #[test]
    fn embedded_start_with_tun_fd_and_c_abi_lifecycle() -> Result<()> {
        let _serial = serial();
        let mut fds = [0i32; 2];
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
                fds.as_mut_ptr(),
            )
        };
        assert_eq!(rc, 0);
        let cfg = r#"{
            "outbounds": [{
                "tag": "direct",
                "protocol": "freedom"
            }]
        }"#;
        let c_cfg = std::ffi::CString::new(cfg)?;
        let handle = unsafe { xrust_start_with_tun_fd(c_cfg.as_ptr(), fds[1]) };
        assert!(!handle.is_null(), "xrust_start_with_tun_fd should succeed");
        assert_eq!(unsafe { xrust_is_running(handle) }, 1);
        unsafe { xrust_stop(handle) };
        unsafe { libc::close(fds[0]) };
        Ok(())
    }

    #[test]
    fn reload_json_inside_a_tokio_context_is_an_error_not_a_panic() -> Result<()> {
        let _serial = serial();
        let inst =
            Instance::start_json(r#"{"outbounds": [{"tag": "direct", "protocol": "freedom"}]}"#)?;
        let runtime = tokio::runtime::Builder::new_current_thread().build()?;
        let result = runtime.block_on(async { inst.reload_json("{}") });
        assert!(result.is_err());
        inst.stop();
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn tun_fd_start_accepts_null_inbounds() -> Result<()> {
        let _serial = serial();
        let mut fds = [0i32; 2];
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
                fds.as_mut_ptr(),
            )
        };
        assert_eq!(rc, 0);
        let cfg = r#"{"inbounds": null, "outbounds": [{"tag": "direct", "protocol": "freedom"}]}"#;
        let inst = Instance::start_json_with_tun_fd(cfg, fds[1])?;
        inst.stop();
        unsafe { libc::close(fds[0]) };
        Ok(())
    }
}
