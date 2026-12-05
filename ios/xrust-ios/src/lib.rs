//! C FFI bridge exposing XRUST + tun2proxy for iOS `NEPacketTunnelProvider`.
//!
//! Shares a single Tokio runtime between XRUST and `tun2proxy` to stay well
//! below iOS's 50 MB Network Extension memory limit.

use std::ffi::{CStr, CString, c_char};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use tokio_util::sync::CancellationToken;
use xrust::embed;

pub type LogCallback = extern "C" fn(*const c_char, *const c_char);

static LOG_CB: OnceLock<Mutex<Option<LogCallback>>> = OnceLock::new();
static LOGGER_INIT: OnceLock<()> = OnceLock::new();

fn log_cb_lock() -> &'static Mutex<Option<LogCallback>> {
    LOG_CB.get_or_init(|| Mutex::new(None))
}

fn emit_log(level: &str, msg: &str) {
    let cb = {
        let guard = log_cb_lock().lock().unwrap_or_else(|e| e.into_inner());
        *guard
    };
    if let Some(f) = cb
        && let (Ok(c_lvl), Ok(c_msg)) = (CString::new(level), CString::new(msg))
    {
        f(c_lvl.as_ptr(), c_msg.as_ptr());
    }
}

struct BridgeLogger;

impl log::Log for BridgeLogger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= log::Level::Info
    }

    fn log(&self, record: &log::Record<'_>) {
        if self.enabled(record.metadata()) {
            let lvl = match record.level() {
                log::Level::Error => "error",
                log::Level::Warn => "warn",
                log::Level::Info => "info",
                _ => "debug",
            };
            emit_log(lvl, &format!("[{}] {}", record.target(), record.args()));
        }
    }

    fn flush(&self) {}
}

static BRIDGE_LOGGER: BridgeLogger = BridgeLogger;

fn ensure_logger() {
    LOGGER_INIT.get_or_init(|| {
        let _ = log::set_logger(&BRIDGE_LOGGER);
        log::set_max_level(log::LevelFilter::Info);
    });
}

struct ActiveTunnel {
    instance: embed::Instance,
    socks_url: String,
    tun_cancel: Option<CancellationToken>,
    tun_task: Option<tokio::task::JoinHandle<()>>,
    tun_paused: AtomicBool,
}

static STATE: OnceLock<Mutex<Option<ActiveTunnel>>> = OnceLock::new();
static VERSION_CSTR: OnceLock<CString> = OnceLock::new();

fn state_lock() -> &'static Mutex<Option<ActiveTunnel>> {
    STATE.get_or_init(|| Mutex::new(None))
}

unsafe fn write_err(err_buf: *mut c_char, err_buf_len: usize, msg: &str) {
    if err_buf.is_null() || err_buf_len == 0 {
        return;
    }
    let bytes = msg.as_bytes();
    let copy_len = bytes.len().min(err_buf_len - 1);
    // SAFETY: Caller guarantees `err_buf` is valid for `err_buf_len` bytes.
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), err_buf.cast::<u8>(), copy_len);
        *err_buf.add(copy_len) = 0;
    }
}

/// Extracts the local SOCKS5 inbound address (`socks5://host:port`) from Xray JSON.
fn find_socks_url(config_json: &str) -> String {
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(config_json)
        && let Some(inbounds) = val.get("inbounds").and_then(|v| v.as_array())
    {
        for ib in inbounds {
            let proto = ib.get("protocol").and_then(|v| v.as_str()).unwrap_or("");
            if proto.eq_ignore_ascii_case("socks") {
                let host = ib
                    .get("listen")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty() && *s != "0.0.0.0" && *s != "::")
                    .unwrap_or("127.0.0.1");
                if let Some(port) = ib.get("port").and_then(|v| v.as_u64()) {
                    return format!("socks5://{host}:{port}");
                }
            }
        }
    }
    "socks5://127.0.0.1:10808".to_owned()
}

fn spawn_tun2proxy(
    handle: &tokio::runtime::Handle,
    socks_url: &str,
    tun_fd: i32,
    mtu: u16,
    packet_info: bool,
) -> Result<(CancellationToken, tokio::task::JoinHandle<()>), String> {
    if tun_fd < 0 {
        return Err("invalid tun_fd (< 0)".to_owned());
    }
    // Duplicate the fd so `tun2proxy` owns its descriptor independently of NEPacketTunnelFlow.
    // SAFETY: `tun_fd` is a valid open file descriptor provided by PacketTunnelProvider.
    let dup_fd = unsafe { libc::dup(tun_fd) };
    if dup_fd < 0 {
        return Err(format!(
            "dup(tun_fd={tun_fd}) failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    let proxy = tun2proxy::ProxyParameters::try_from(socks_url)
        .map_err(|e| format!("invalid socks URL {socks_url}: {e}"))?;

    let mut args = tun2proxy::Args::default();
    // OverTcp converts UDP port-53 DNS queries into TCP port-53 over SOCKS5,
    // ensuring DNS works reliably on XHTTP/gRPC/WS/REALITY/Hysteria2 without UDP loops.
    args.proxy(proxy)
        .tun_fd(Some(dup_fd))
        .ipv6_enabled(true)
        .dns(tun2proxy::ArgDns::OverTcp);

    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();
    let effective_mtu = if mtu == 0 { 1500 } else { mtu };
    let socks_copy = socks_url.to_owned();

    let task = handle.spawn(async move {
        emit_log(
            "info",
            &format!(
                "tun2proxy starting (dup_fd={dup_fd}, mtu={effective_mtu}, pi={packet_info}, proxy={socks_copy}, dns=over-tcp)"
            ),
        );
        match tun2proxy::general_run_async(args, effective_mtu, packet_info, cancel_bg).await {
            Ok(sessions) => emit_log("info", &format!("tun2proxy exited cleanly (sessions={sessions})")),
            Err(e) => emit_log("error", &format!("tun2proxy exited with error: {e}")),
        }
    });

    Ok((cancel, task))
}

fn stop_tun_only(active: &mut ActiveTunnel) {
    if let Some(cancel) = active.tun_cancel.take() {
        cancel.cancel();
    }
    if let Some(task) = active.tun_task.take() {
        let handle = active.instance.runtime_handle();
        let _ = handle.block_on(async {
            let _ = tokio::time::timeout(Duration::from_millis(500), task).await;
        });
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn xrust_ios_set_log_callback(cb: Option<LogCallback>) {
    ensure_logger();
    let mut guard = log_cb_lock().lock().unwrap_or_else(|e| e.into_inner());
    *guard = cb;
}

#[unsafe(no_mangle)]
pub extern "C" fn xrust_ios_version() -> *const c_char {
    VERSION_CSTR
        .get_or_init(|| {
            CString::new(embed::version())
                .unwrap_or_else(|_| CString::new("XRUST Core").expect("static"))
        })
        .as_ptr()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn xrust_ios_validate_config(
    config_json: *const c_char,
    err_buf: *mut c_char,
    err_buf_len: usize,
) -> i32 {
    if config_json.is_null() {
        unsafe { write_err(err_buf, err_buf_len, "config_json is null") };
        return -1;
    }
    let json_str = match unsafe { CStr::from_ptr(config_json) }.to_str() {
        Ok(s) => s,
        Err(e) => {
            unsafe { write_err(err_buf, err_buf_len, &format!("invalid UTF-8: {e}")) };
            return -1;
        }
    };
    match serde_json::from_str::<serde_json::Value>(json_str) {
        Ok(v) if v.is_object() => 0,
        Ok(_) => {
            unsafe { write_err(err_buf, err_buf_len, "config must be a JSON object") };
            -1
        }
        Err(e) => {
            unsafe { write_err(err_buf, err_buf_len, &format!("invalid JSON: {e}")) };
            -1
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn xrust_ios_start(
    config_json: *const c_char,
    tun_fd: i32,
    mtu: u16,
    packet_info: bool,
    err_buf: *mut c_char,
    err_buf_len: usize,
) -> i32 {
    ensure_logger();
    if config_json.is_null() {
        unsafe { write_err(err_buf, err_buf_len, "config_json is null") };
        return -1;
    }
    let json_str = match unsafe { CStr::from_ptr(config_json) }.to_str() {
        Ok(s) => s,
        Err(e) => {
            unsafe { write_err(err_buf, err_buf_len, &format!("invalid UTF-8: {e}")) };
            return -1;
        }
    };

    // Stop any previous instance cleanly.
    xrust_ios_stop();

    let socks_url = find_socks_url(json_str);
    let instance = match embed::Instance::start_json(json_str) {
        Ok(inst) => inst,
        Err(e) => {
            let msg = format!("xrust start failed: {e:#}");
            emit_log("error", &msg);
            unsafe { write_err(err_buf, err_buf_len, &msg) };
            return -2;
        }
    };

    let (tun_cancel, tun_task) = if tun_fd >= 0 {
        match spawn_tun2proxy(
            &instance.runtime_handle(),
            &socks_url,
            tun_fd,
            mtu,
            packet_info,
        ) {
            Ok((c, t)) => (Some(c), Some(t)),
            Err(e) => {
                instance.stop();
                let msg = format!("tun2proxy failed: {e}");
                emit_log("error", &msg);
                unsafe { write_err(err_buf, err_buf_len, &msg) };
                return -3;
            }
        }
    } else {
        (None, None)
    };

    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    *guard = Some(ActiveTunnel {
        instance,
        socks_url,
        tun_cancel,
        tun_task,
        tun_paused: AtomicBool::new(false),
    });
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn xrust_ios_stop() {
    let prev = {
        let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
        guard.take()
    };
    if let Some(mut active) = prev {
        stop_tun_only(&mut active);
        active.instance.stop();
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn xrust_ios_is_running() -> i32 {
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    match guard.as_ref() {
        Some(active) if active.instance.is_running() => 1,
        _ => 0,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn xrust_ios_pause_tun() {
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(active) = guard.as_mut() {
        stop_tun_only(active);
        active.instance.reset_connections();
        active.tun_paused.store(true, Ordering::Release);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn xrust_ios_resume_tun(
    tun_fd: i32,
    mtu: u16,
    packet_info: bool,
    err_buf: *mut c_char,
    err_buf_len: usize,
) -> i32 {
    let mut guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let Some(active) = guard.as_mut() else {
        unsafe { write_err(err_buf, err_buf_len, "xrust is not running") };
        return -1;
    };
    if active.tun_cancel.is_some() {
        active.tun_paused.store(false, Ordering::Release);
        active.instance.reset_connections();
        return 0;
    }
    active.instance.reset_connections();
    match spawn_tun2proxy(
        &active.instance.runtime_handle(),
        &active.socks_url,
        tun_fd,
        mtu,
        packet_info,
    ) {
        Ok((cancel, task)) => {
            active.tun_cancel = Some(cancel);
            active.tun_task = Some(task);
            active.tun_paused.store(false, Ordering::Release);
            0
        }
        Err(e) => {
            unsafe { write_err(err_buf, err_buf_len, &format!("resume tun2proxy failed: {e}")) };
            -2
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn xrust_ios_is_tun_paused() -> i32 {
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    match guard.as_ref() {
        Some(active) if active.tun_paused.load(Ordering::Acquire) => 1,
        _ => 0,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn xrust_ios_reset_connections() {
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(active) = guard.as_ref() {
        active.instance.reset_connections();
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn xrust_ios_query_stats(
    uplink_out: *mut i64,
    downlink_out: *mut i64,
) -> i32 {
    let guard = state_lock().lock().unwrap_or_else(|e| e.into_inner());
    let Some(active) = guard.as_ref() else {
        return -1;
    };
    let mut uplink: i64 = 0;
    let mut downlink: i64 = 0;
    for (name, val) in active.instance.query_stats(false) {
        if name.starts_with("inbound>>>") {
            if name.ends_with(">>>uplink") {
                uplink = uplink.saturating_add(val);
            } else if name.ends_with(">>>downlink") {
                downlink = downlink.saturating_add(val);
            }
        }
    }
    if !uplink_out.is_null() {
        unsafe { *uplink_out = uplink };
    }
    if !downlink_out.is_null() {
        unsafe { *downlink_out = downlink };
    }
    0
}
