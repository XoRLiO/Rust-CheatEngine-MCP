#![allow(non_snake_case)]

pub mod ce_sdk;
pub mod config;
pub mod error;
pub mod icons;
pub mod jobs;
pub mod journal;
pub mod kb;
pub mod lua_bridge;
pub mod mcp;
pub mod policy;
pub mod self_test;
pub mod state;
pub mod tools;
pub mod web_ui;

use ce_sdk::memory_backend::CeMemoryBackend;
use ce_sdk::{CESDK_VERSION, CeExportedFunctions, PT_MAIN_MENU, PluginType5Init, PluginVersion};
use config::Config;
use lua_bridge::dispatcher::MainThreadLuaDispatcher;
use lua_bridge::{LuaApi, LuaExecutor, MockLuaExecutor, execute_on_lua_state};
use mcp::ToolRegistry;
use state::AppState;
use std::ffi::{c_char, c_int, c_void};
use std::mem::size_of;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;
use tokio::sync::{oneshot, watch};
use windows_sys::Win32::System::Threading::GetCurrentThreadId;

/// Build version sourced from `VERSION` (auto-incremented by `build.rs` on release builds).
pub const APP_VERSION: &str = env!("APP_VERSION");

static PLUGIN_NAME: &[u8] = concat!(
    "Rust-CheatEngine-MCP v",
    env!("APP_VERSION"),
    " - Native MCP Bridge (XoRLiO - https://xorlio.net)\0"
)
.as_bytes();
static MENU_START_STOP: &[u8] = b"MCP: Start / Stop\0";
static MENU_OPEN_DASHBOARD: &[u8] = b"MCP: Open Dashboard\0";
static MENU_COPY_URL: &[u8] = b"MCP: Copy MCP URL\0";
static MENU_RESTART_SERVER: &[u8] = b"MCP: Restart Server\0";
static MENU_TEST_BRIDGE: &[u8] = b"MCP: Test Bridge\0";
static MENU_OPEN_LOGS: &[u8] = b"MCP: Open Logs Folder\0";
static EMPTY_CSTR: &[u8] = b"\0";

struct RunningServer {
    shutdown_tx: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

struct LifecycleWatcher {
    stop_tx: Option<watch::Sender<bool>>,
    thread: Option<JoinHandle<()>>,
}

struct PluginRuntime {
    plugin_id: c_int,
    main_thread_id: u32,
    menu_ids: Vec<c_int>,
    state: Arc<AppState>,
    registry: Arc<ToolRegistry>,
    manually_stopped: AtomicBool,
    self_test_running: AtomicBool,
    server: Mutex<Option<RunningServer>>,
    watcher: Mutex<Option<LifecycleWatcher>>,
}

static RUNTIME: Mutex<Option<Arc<PluginRuntime>>> = Mutex::new(None);

fn current_runtime() -> Option<Arc<PluginRuntime>> {
    RUNTIME.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

pub fn log_line(msg: &str) {
    let path = Config::default_log_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let (_, iso) = state::format_utc_date_and_iso(state::now_unix_ms());
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        use std::io::Write;
        let _ = writeln!(file, "[{iso}] {msg}");
    }
}

/// Binds the loopback MCP HTTP listener on `preferred_port`.
/// Retries `preferred_port` briefly (up to 4 attempts over ~450ms) so quick CE restarts
/// reclaim the primary port cleanly; if still `AddrInUse` and `auto_fallback` is enabled,
/// automatically tries `preferred_port + 1 ..= preferred_port + 30`, then ephemeral port `0`.
pub async fn bind_mcp_listener(
    preferred_port: u16,
    auto_fallback: bool,
) -> Result<(tokio::net::TcpListener, u16, Option<String>), String> {
    let primary_addr = std::net::SocketAddr::from(([127, 0, 0, 1], preferred_port));
    const PRIMARY_RETRIES: usize = 4;
    for attempt in 0..PRIMARY_RETRIES {
        match tokio::net::TcpListener::bind(primary_addr).await {
            Ok(listener) => {
                let actual = listener
                    .local_addr()
                    .map(|a| a.port())
                    .unwrap_or(preferred_port);
                return Ok((listener, actual, None));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                if attempt + 1 < PRIMARY_RETRIES {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    continue;
                }
                if auto_fallback {
                    log_line(&format!(
                        "[WARN] Preferred port {preferred_port} is busy (another process/bridge?); searching for fallback port..."
                    ));
                    break;
                }
                return Err(format!("Failed to bind {primary_addr}: {e}"));
            }
            Err(e) => {
                return Err(format!("Failed to bind {primary_addr}: {e}"));
            }
        }
    }

    for offset in 1u16..=30u16 {
        let Some(candidate) = preferred_port.checked_add(offset) else {
            break;
        };
        if candidate == 0 {
            continue;
        }
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], candidate));
        if let Ok(listener) = tokio::net::TcpListener::bind(addr).await {
            let actual = listener.local_addr().map(|a| a.port()).unwrap_or(candidate);
            let reason = format!(
                "Preferred port {preferred_port} is in use; automatically bound to fallback port {actual}"
            );
            return Ok((listener, actual, Some(reason)));
        }
    }

    // Last resort: OS-assigned ephemeral loopback port
    let ephemeral_addr = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
    match tokio::net::TcpListener::bind(ephemeral_addr).await {
        Ok(listener) => {
            let actual = listener.local_addr().map(|a| a.port()).unwrap_or(0);
            let reason = format!(
                "Ports {preferred_port}..{} are all busy; bound to ephemeral port {actual}",
                preferred_port.saturating_add(30)
            );
            Ok((listener, actual, Some(reason)))
        }
        Err(e) => Err(format!(
            "Preferred port {preferred_port} is busy and fallback bind failed: {e}"
        )),
    }
}

fn call_ui_on_main_thread(rt: &PluginRuntime, method: &str, params_json: &str) {
    // Safety guardrail: NEVER touch CE's lua_State* off CE's main UI thread!
    if unsafe { GetCurrentThreadId() } != rt.main_thread_id {
        return;
    }
    if let Some(ef) = ce_sdk::get_exported()
        && let Some(get_lua_state) = ef.get_lua_state
        && let Ok(api) = LuaApi::load_from_process()
    {
        let l = unsafe { get_lua_state() };
        if !l.is_null() {
            let _ = unsafe { execute_on_lua_state(&api, l, method, params_json) };
        }
    }
}

fn build_ui_install_payload(state: &AppState) -> serde_json::Value {
    serde_json::json!({
        "icons": icons::build_icon_bundle_json(),
        "bmp_icons": icons::build_menu_bmp_bundle_json(),
        "menu_icons": icons::build_menu_png_bundle_json(),
        "status": state.health_snapshot(),
    })
}

fn install_ce_ui(rt: &PluginRuntime) {
    let payload = build_ui_install_payload(&rt.state);
    call_ui_on_main_thread(rt, "ui_install", &payload.to_string());
}

fn sync_ce_ui_on_main_thread(rt: &PluginRuntime) {
    let payload = serde_json::json!({
        "status": rt.state.health_snapshot(),
    });
    call_ui_on_main_thread(rt, "ui_update", &payload.to_string());
}

fn uninstall_ce_ui_on_main_thread(rt: &PluginRuntime) {
    call_ui_on_main_thread(rt, "ui_uninstall", "{}");
}

/// Runs for the entire plugin lifetime (independent of HTTP server start/stop):
/// - Monitors process attach/detach every 500ms and auto-starts MCP when a target process is opened
/// - Self-heals CE UI (status dot + Plugins menu icons) after cold CE startup
/// - Keeps CE status dot tooltip & menu captions synced via the main-thread Lua dispatcher
fn start_lifecycle_watcher(rt: &Arc<PluginRuntime>) {
    let mut guard = rt.watcher.lock().unwrap_or_else(|e| e.into_inner());
    if guard.is_some() {
        return;
    }
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let rt_weak = Arc::downgrade(rt);

    let handle = std::thread::spawn(move || {
        let Ok(tokio_rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };
        tokio_rt.block_on(async move {
            let mut last_ui_key: Option<(bool, u16, Option<u32>, u64, u64)> = None;
            let mut ui_ensured = false;
            let mut ticks: u64 = 0;
            let mut interval = tokio::time::interval(Duration::from_millis(500));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        ticks += 1;
                        let Some(rt) = rt_weak.upgrade() else {
                            break;
                        };
                        let state = &rt.state;

                        // 1. Poll PID change (cancels stale jobs, clears UE/Mono caches, updates server.json)
                        if let Some((_old_pid, new_pid)) = state.poll_pid_change()
                            && let Some(pid) = new_pid
                        {
                            // Attaching to a new process clears any prior manual stop so MCP turns on automatically.
                            rt.manually_stopped.store(false, Ordering::Release);
                            let auto_on_attach = state
                                .config
                                .read()
                                .unwrap_or_else(|e| e.into_inner())
                                .auto_start_on_attach;
                            if auto_on_attach && !state.is_server_running() {
                                log_line(&format!(
                                    "[INFO] Target process attached (PID {pid}); auto-starting MCP server..."
                                ));
                                let rt_start = rt.clone();
                                let _ = tokio::task::spawn_blocking(move || {
                                    start_http_server(&rt_start)
                                })
                                .await;
                            }
                        }

                        // 2. Self-heal CE UI ~1s after cold CE startup in case MainForm wasn't ready during init
                        if !ui_ensured && ticks >= 2 {
                            let payload = build_ui_install_payload(state);
                            if let Ok(resp) = state
                                .lua
                                .call("ui_ensure", payload, Duration::from_secs(2))
                                .await
                                && resp.get("success").and_then(|v| v.as_bool()) == Some(true)
                            {
                                ui_ensured = true;
                            }
                        }

                        // 3. Push CE status dot + menu updates safely on CE's main thread when state changes
                        let key = (
                            state.is_server_running(),
                            state.active_port(),
                            state.memory.attached_pid(),
                            state.request_count.load(Ordering::Relaxed),
                            state.active_sse_clients.load(Ordering::Relaxed),
                        );
                        if last_ui_key.as_ref() != Some(&key) {
                            last_ui_key = Some(key);
                            let payload = serde_json::json!({
                                "status": state.health_snapshot(),
                            });
                            let _ = state.lua.call("ui_update", payload, Duration::from_secs(2)).await;
                        }
                    }
                    res = stop_rx.changed() => {
                        if res.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        });
        tokio_rt.shutdown_timeout(Duration::from_millis(500));
    });

    *guard = Some(LifecycleWatcher {
        stop_tx: Some(stop_tx),
        thread: Some(handle),
    });
}

fn stop_lifecycle_watcher(rt: &PluginRuntime) {
    let watcher = rt.watcher.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(mut w) = watcher {
        if let Some(tx) = w.stop_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(handle) = w.thread.take() {
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = handle.join();
                let _ = done_tx.send(());
            });
            let _ = done_rx.recv_timeout(Duration::from_secs(2));
        }
    }
}

fn start_http_server(rt: &PluginRuntime) -> bool {
    let mut guard = rt.server.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = guard.as_ref() {
        let still_running = existing
            .thread
            .as_ref()
            .is_some_and(|h| !h.is_finished());
        if still_running {
            return true;
        }
        // Previous server thread already exited (e.g. bind error); clear stale handle.
        *guard = None;
    }

    let state = rt.state.clone();
    let registry = rt.registry.clone();
    let (port, auto_fallback) = {
        let cfg = state.config.read().unwrap_or_else(|e| e.into_inner());
        (cfg.port, cfg.auto_port_fallback)
    };
    state.reset_shutdown();
    state.set_last_server_error(None);
    state.set_port_fallback_reason(None);
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<u16, String>>();

    let handle = std::thread::spawn(move || {
        let Ok(tokio_rt) = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
        else {
            let msg = "Failed to create Tokio runtime".to_string();
            state.set_last_server_error(Some(msg.clone()));
            state.write_discovery_file();
            let _ = ready_tx.send(Err(msg.clone()));
            log_line(&format!("[ERROR] {msg}"));
            return;
        };
        tokio_rt.block_on(async move {
            let (listener, actual_port, fallback_reason) =
                match bind_mcp_listener(port, auto_fallback).await {
                    Ok(res) => res,
                    Err(msg) => {
                        state.set_last_server_error(Some(msg.clone()));
                        state.write_discovery_file();
                        log_line(&format!("[ERROR] {msg}"));
                        let _ = ready_tx.send(Err(msg));
                        return;
                    }
                };
            state.bound_port.store(actual_port, Ordering::Release);
            state
                .server_started_at_ms
                .store(state::now_unix_ms(), Ordering::Release);
            state.set_port_fallback_reason(fallback_reason.clone());
            state.set_last_server_error(None);
            *state.server_running.write().unwrap_or_else(|e| e.into_inner()) = true;
            state.write_discovery_file();
            let _ = ready_tx.send(Ok(actual_port));
            if let Some(reason) = fallback_reason {
                log_line(&format!("[WARN] {reason}"));
            }
            log_line(&format!(
                "[INFO] MCP server listening on http://127.0.0.1:{actual_port}/mcp (discovery: {})",
                state.discovery_path.display()
            ));
            let app = mcp::http::build_router(state.clone(), registry);
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await;
            state.jobs.cancel_all();
            *state.server_running.write().unwrap_or_else(|e| e.into_inner()) = false;
            state.write_discovery_file();
            log_line("[INFO] MCP server stopped");
        });
        tokio_rt.shutdown_timeout(Duration::from_secs(1));
    });

    match ready_rx.recv_timeout(Duration::from_secs(3)) {
        Ok(Ok(_bound_port)) => {
            *guard = Some(RunningServer {
                shutdown_tx: Some(shutdown_tx),
                thread: Some(handle),
            });
            drop(guard);
            sync_ce_ui_on_main_thread(rt);
            true
        }
        Ok(Err(_)) => {
            let _ = handle.join();
            *rt.state.server_running.write().unwrap_or_else(|e| e.into_inner()) = false;
            rt.state.write_discovery_file();
            drop(guard);
            sync_ce_ui_on_main_thread(rt);
            false
        }
        Err(_) => {
            // Still starting up; retain handle so stop_http_server can always tear it down.
            *guard = Some(RunningServer {
                shutdown_tx: Some(shutdown_tx),
                thread: Some(handle),
            });
            drop(guard);
            sync_ce_ui_on_main_thread(rt);
            true
        }
    }
}

fn stop_http_server(rt: &PluginRuntime) {
    // Signal active SSE streams (/mcp GET, /sse, /ui/events) to close immediately so
    // axum graceful shutdown does not hang waiting for infinite event streams.
    rt.state.signal_shutdown();
    let server = rt.server.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(mut s) = server {
        if let Some(tx) = s.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = s.thread.take() {
            // Bounded wait (<= 3s) so CE never hangs on unload.
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = handle.join();
                let _ = done_tx.send(());
            });
            let _ = done_rx.recv_timeout(Duration::from_secs(3));
        }
    }
    *rt.state.server_running.write().unwrap_or_else(|e| e.into_inner()) = false;
    rt.state.write_discovery_file();
    sync_ce_ui_on_main_thread(rt);
}

fn teardown_runtime(rt: &PluginRuntime) {
    stop_lifecycle_watcher(rt);
    rt.state.jobs.cancel_all();
    // Clean up any active MCP breakpoints and resume halted target BEFORE stopping Lua/server.
    let (bp_addrs, should_continue) = rt.state.debug.clear_tracking_and_cancel_watchdogs();
    if (!bp_addrs.is_empty() || should_continue)
        && let Some(ef) = ce_sdk::get_exported()
        && let Some(get_lua_state) = ef.get_lua_state
        && let Ok(api) = LuaApi::load_from_process()
    {
        let l = unsafe { get_lua_state() };
        for addr in bp_addrs {
            let p = format!(r#"{{"address":"0x{addr:X}"}}"#);
            let _ = unsafe { execute_on_lua_state(&api, l, "debug_removeBreakpoint", &p) };
        }
        if should_continue {
            let _ = unsafe {
                execute_on_lua_state(&api, l, "debug_continue", r#"{"option":"run"}"#)
            };
        }
    }
    stop_http_server(rt);
    uninstall_ce_ui_on_main_thread(rt);
    rt.state.lua.shutdown();
    if let Some(ef) = ce_sdk::get_exported()
        && let Some(unregister) = ef.unregister_function
    {
        for fid in &rt.menu_ids {
            unsafe { unregister(rt.plugin_id, *fid) };
        }
    }
}

fn copy_to_clipboard_utf16(text: &str) {
    use windows_sys::Win32::Foundation::GlobalFree;
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
    const CF_UNICODETEXT: u32 = 13;

    let mut wide: Vec<u16> = text.encode_utf16().collect();
    wide.push(0);
    let byte_len = wide.len() * std::mem::size_of::<u16>();

    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return;
        }
        EmptyClipboard();
        let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
        if !hmem.is_null() {
            let ptr = GlobalLock(hmem) as *mut u16;
            if !ptr.is_null() {
                std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
                GlobalUnlock(hmem);
                // Only if SetClipboardData succeeds does Windows take ownership of hmem.
                if SetClipboardData(CF_UNICODETEXT, hmem).is_null() {
                    GlobalFree(hmem);
                }
            } else {
                GlobalFree(hmem);
            }
        }
        CloseClipboard();
    }
}

fn open_url_in_browser(url: &str) {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let op: Vec<u16> = "open\0".encode_utf16().collect();
    let target: Vec<u16> = format!("{url}\0").encode_utf16().collect();
    unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            op.as_ptr(),
            target.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        );
    }
}

unsafe extern "system" fn menu_toggle_server() {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Some(rt) = current_runtime() {
            if *rt.state.server_running.read().unwrap_or_else(|e| e.into_inner()) {
                rt.manually_stopped.store(true, Ordering::Release);
                stop_http_server(&rt);
            } else {
                rt.manually_stopped.store(false, Ordering::Release);
                start_http_server(&rt);
            }
        }
    }));
}

unsafe extern "system" fn menu_open_dashboard() {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Some(rt) = current_runtime() {
            let running = *rt.state.server_running.read().unwrap_or_else(|e| e.into_inner());
            if running || start_http_server(&rt) {
                rt.manually_stopped.store(false, Ordering::Release);
                open_url_in_browser(&rt.state.dashboard_url());
            }
        }
    }));
}

unsafe extern "system" fn menu_copy_url() {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Some(rt) = current_runtime() {
            copy_to_clipboard_utf16(&rt.state.mcp_url());
        }
    }));
}

unsafe extern "system" fn menu_restart_server() {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Some(rt) = current_runtime() {
            rt.manually_stopped.store(false, Ordering::Release);
            stop_http_server(&rt);
            start_http_server(&rt);
        }
    }));
}

unsafe extern "system" fn menu_test_bridge() {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Some(rt) = current_runtime() {
            if rt.self_test_running.swap(true, Ordering::AcqRel) {
                return;
            }
            std::thread::spawn(move || {
                let _ = catch_unwind(AssertUnwindSafe(|| {
                    let report = self_test::run_bridge_self_test(&rt.state);
                    let payload = serde_json::to_value(&report)
                        .unwrap_or_else(|_| serde_json::json!({}));
                    // Dispatch UI dialog creation safely onto CE's main thread
                    if let Ok(mini_rt) = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    {
                        let _ = mini_rt.block_on(rt.state.lua.call(
                            "ui_show_selftest",
                            payload,
                            Duration::from_secs(5),
                        ));
                    }
                }));
                rt.self_test_running.store(false, Ordering::Release);
            });
        }
    }));
}

unsafe extern "system" fn menu_open_logs_folder() {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Some(rt) = current_runtime() {
            let _ = std::fs::create_dir_all(&rt.state.logs_dir);
            open_url_in_browser(&rt.state.data_dir.display().to_string());
        }
    }));
}

/// Cheat Engine SDK v6 plugin version export.
///
/// # Safety
/// `pv` must be null or point to a writable `PluginVersion` struct of at least
/// `sizeof_plugin_version` bytes supplied by Cheat Engine.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn CEPlugin_GetVersion(
    pv: *mut PluginVersion,
    sizeof_plugin_version: c_int,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if pv.is_null() || sizeof_plugin_version < size_of::<PluginVersion>() as c_int {
            return 0;
        }
        unsafe {
            (*pv).version = CESDK_VERSION;
            (*pv).plugin_name = PLUGIN_NAME.as_ptr() as *const c_char;
        }
        1
    }))
    .unwrap_or_else(|_| {
        log_line("[PANIC] CEPlugin_GetVersion panicked");
        0
    })
}

/// Decides whether the MCP HTTP server should start immediately during `CEPlugin_InitializePlugin`.
/// When `auto_start_on_attach` is enabled (default), the server stays stopped on an empty CE launch
/// (`No Process Selected`) and starts automatically as soon as a target process is attached.
pub fn should_auto_start_on_init(
    auto_start: bool,
    auto_start_on_attach: bool,
    attached_pid: Option<u32>,
) -> bool {
    if auto_start_on_attach {
        attached_pid.is_some()
    } else {
        auto_start
    }
}

/// Cheat Engine SDK v6 plugin initialization export.
///
/// # Safety
/// Must be called on Cheat Engine's main thread with `ef` pointing to a valid
/// `CeExportedFunctions` structure whose `sizeof_exported_functions` accurately
/// describes its readable byte length.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn CEPlugin_InitializePlugin(
    ef: *const CeExportedFunctions,
    plugin_id: c_int,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        // Tear down any previous instance cleanly if CE re-initializes without unloading DLL.
        if let Some(prev) = RUNTIME.lock().unwrap_or_else(|e| e.into_inner()).take() {
            teardown_runtime(&prev);
        }

        let copied = match unsafe { ce_sdk::copy_exported_functions(ef) } {
            Ok(c) => c,
            Err(e) => {
                log_line(&format!("[ERROR] CEPlugin_InitializePlugin failed: {e}"));
                return 0;
            }
        };
        ce_sdk::store_exported(copied);

        let config_path = Config::default_config_path();
        let config = Config::load_or_default(&config_path);
        let auto_start = config.auto_start;
        let auto_start_on_attach = config.auto_start_on_attach;

        let memory = Arc::new(CeMemoryBackend::new(copied));
        let lua: Arc<dyn LuaExecutor> = match (LuaApi::load_from_process(), copied.get_lua_state) {
            (Ok(api), Some(get_lua_state)) => {
                let exec = Arc::new(move |method: &str, params_json: &str| {
                    let l = unsafe { get_lua_state() };
                    unsafe { execute_on_lua_state(&api, l, method, params_json) }
                });
                match MainThreadLuaDispatcher::create_on_current_thread(exec) {
                    Ok(d) => Arc::new(d),
                    Err(e) => {
                        log_line(&format!("[WARN] Lua dispatcher init failed: {e}; using fallback"));
                        Arc::new(MockLuaExecutor::new())
                    }
                }
            }
            _ => {
                log_line("[WARN] lua53-64.dll or GetLuaState unavailable; using fallback Lua executor");
                Arc::new(MockLuaExecutor::new())
            }
        };

        let mut menu_ids = Vec::new();
        if let Some(register) = copied.register_function {
            let items: [(&[u8], unsafe extern "system" fn()); 6] = [
                (MENU_START_STOP, menu_toggle_server),
                (MENU_OPEN_DASHBOARD, menu_open_dashboard),
                (MENU_COPY_URL, menu_copy_url),
                (MENU_RESTART_SERVER, menu_restart_server),
                (MENU_TEST_BRIDGE, menu_test_bridge),
                (MENU_OPEN_LOGS, menu_open_logs_folder),
            ];
            for (label, cb) in items {
                let mut init = PluginType5Init {
                    name: label.as_ptr() as *const c_char,
                    callback_routine: Some(cb),
                    shortcut: EMPTY_CSTR.as_ptr() as *const c_char,
                };
                let fid = unsafe {
                    register(
                        plugin_id,
                        PT_MAIN_MENU,
                        (&mut init as *mut PluginType5Init) as *mut c_void,
                    )
                };
                if fid != -1 {
                    menu_ids.push(fid);
                }
            }
        }

        let state = AppState::new(config, config_path, memory, lua);
        let registry = Arc::new(tools::build_all_tools());
        let main_thread_id = unsafe { GetCurrentThreadId() };
        let rt = Arc::new(PluginRuntime {
            plugin_id,
            main_thread_id,
            menu_ids,
            state,
            registry,
            manually_stopped: AtomicBool::new(false),
            self_test_running: AtomicBool::new(false),
            server: Mutex::new(None),
            watcher: Mutex::new(None),
        });
        *RUNTIME.lock().unwrap_or_else(|e| e.into_inner()) = Some(rt.clone());

        let should_start_now = should_auto_start_on_init(
            auto_start,
            auto_start_on_attach,
            rt.state.memory.attached_pid(),
        );
        if should_start_now {
            start_http_server(&rt);
        } else {
            rt.state.write_discovery_file();
        }
        install_ce_ui(&rt);
        start_lifecycle_watcher(&rt);

        log_line("[INFO] Rust-CheatEngine-MCP initialized");
        1
    }))
    .unwrap_or_else(|_| {
        log_line("[PANIC] CEPlugin_InitializePlugin panicked");
        0
    })
}

/// Cheat Engine SDK v6 plugin teardown export.
///
/// # Safety
/// Must be called on Cheat Engine's main thread prior to unloading the plugin DLL.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn CEPlugin_DisablePlugin() -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if let Some(rt) = RUNTIME.lock().unwrap_or_else(|e| e.into_inner()).take() {
            teardown_runtime(&rt);
        }
        ce_sdk::clear_exported();
        log_line("[INFO] Rust-CheatEngine-MCP disabled cleanly");
        1
    }))
    .unwrap_or_else(|_| {
        log_line("[PANIC] CEPlugin_DisablePlugin panicked");
        0
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ce_plugin_get_version_validates_size_and_null() {
        let rc_null = unsafe { CEPlugin_GetVersion(std::ptr::null_mut(), size_of::<PluginVersion>() as c_int) };
        assert_eq!(rc_null, 0);

        let mut pv = PluginVersion {
            version: 0,
            plugin_name: std::ptr::null(),
        };
        let rc_small = unsafe { CEPlugin_GetVersion(&mut pv, 4) };
        assert_eq!(rc_small, 0);
        assert_eq!(pv.version, 0);

        let rc_ok = unsafe { CEPlugin_GetVersion(&mut pv, size_of::<PluginVersion>() as c_int) };
        assert_eq!(rc_ok, 1);
        assert_eq!(pv.version, CESDK_VERSION);
        assert!(!pv.plugin_name.is_null());
        let name = unsafe { std::ffi::CStr::from_ptr(pv.plugin_name) }
            .to_str()
            .unwrap();
        assert!(name.contains("XoRLiO"));
        assert!(name.contains("https://xorlio.net"));
    }

    #[tokio::test]
    async fn test_bind_mcp_listener_falls_back_when_port_is_busy() {
        let blocker = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let busy_port = blocker.local_addr().unwrap().port();

        // With auto_fallback = false, binding the busy port must fail.
        assert!(bind_mcp_listener(busy_port, false).await.is_err());

        // With auto_fallback = true, binding must transparently pick another free port.
        let (listener, actual_port, reason) = bind_mcp_listener(busy_port, true)
            .await
            .expect("should fall back when preferred port is busy");
        assert_ne!(actual_port, busy_port);
        assert!(reason.is_some());
        assert!(reason.unwrap().contains(&busy_port.to_string()));
        drop(listener);
        drop(blocker);
    }

    #[test]
    fn test_should_auto_start_on_init_waits_for_process_attach() {
        // Default mode (auto_start_on_attach = true): wait while no process is selected,
        // even if a legacy config.json still had auto_start = true.
        assert!(!should_auto_start_on_init(false, true, None));
        assert!(!should_auto_start_on_init(true, true, None));
        assert!(should_auto_start_on_init(false, true, Some(4242)));
        assert!(should_auto_start_on_init(true, true, Some(4242)));

        // When auto_start_on_attach = false: fall back to explicit auto_start flag.
        assert!(should_auto_start_on_init(true, false, None));
        assert!(!should_auto_start_on_init(false, false, None));
        assert!(!should_auto_start_on_init(false, false, Some(4242)));
    }

    #[test]
    fn test_app_version_embedded_in_plugin_name() {
        let parts: Vec<u16> = APP_VERSION
            .split('.')
            .map(|p| p.parse::<u16>().expect("numeric semver part"))
            .collect();
        assert_eq!(parts.len(), 3, "APP_VERSION must be MAJOR.MINOR.PATCH");
        assert!(parts[0] >= 1);
        let name = std::ffi::CStr::from_bytes_with_nul(PLUGIN_NAME)
            .expect("NUL-terminated PLUGIN_NAME")
            .to_str()
            .expect("ASCII/UTF-8 PLUGIN_NAME");
        assert!(name.is_ascii(), "CE pluginname PChar should remain pure ASCII");
        assert!(name.contains(&format!("v{APP_VERSION}")));
    }
}
