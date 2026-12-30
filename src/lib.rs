pub mod ce_sdk;
pub mod config;
pub mod error;
pub mod jobs;
pub mod journal;
pub mod kb;
pub mod lua_bridge;
pub mod mcp;
pub mod policy;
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
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;
use tokio::sync::oneshot;

static PLUGIN_NAME: &[u8] = b"Rust-CheatEngine-MCP v0.1.0 (XoRLiO - https://xorlio.net)\0";
static MENU_START_STOP: &[u8] = b"MCP: Start / Stop\0";
static MENU_OPEN_DASHBOARD: &[u8] = b"MCP: Open Dashboard\0";
static MENU_COPY_URL: &[u8] = b"MCP: Copy MCP URL\0";
static EMPTY_CSTR: &[u8] = b"\0";

struct RunningServer {
    shutdown_tx: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

struct PluginRuntime {
    plugin_id: c_int,
    menu_ids: Vec<c_int>,
    state: Arc<AppState>,
    registry: Arc<ToolRegistry>,
    server: Mutex<Option<RunningServer>>,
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
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        use std::io::Write;
        let _ = writeln!(file, "{msg}");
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
    let port = state.configured_port();
    state.reset_shutdown();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<u16, String>>();

    let handle = std::thread::spawn(move || {
        let Ok(tokio_rt) = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
        else {
            let _ = ready_tx.send(Err("Failed to create Tokio runtime".to_string()));
            log_line("[ERROR] Failed to create Tokio runtime");
            return;
        };
        tokio_rt.block_on(async move {
            let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
            let listener = match tokio::net::TcpListener::bind(addr).await {
                Ok(l) => l,
                Err(e) => {
                    let msg = format!("Failed to bind {addr}: {e}");
                    log_line(&format!("[ERROR] {msg}"));
                    let _ = ready_tx.send(Err(msg));
                    return;
                }
            };
            let actual_port = listener.local_addr().map(|a| a.port()).unwrap_or(port);
            state.bound_port.store(actual_port, Ordering::Release);
            *state.server_running.write().unwrap_or_else(|e| e.into_inner()) = true;
            let _ = ready_tx.send(Ok(actual_port));
            log_line(&format!(
                "[INFO] MCP server listening on http://127.0.0.1:{actual_port}/mcp"
            ));
            let _pid_watcher = state.spawn_pid_watcher();
            let app = mcp::http::build_router(state.clone(), registry);
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await;
            state.jobs.cancel_all();
            *state.server_running.write().unwrap_or_else(|e| e.into_inner()) = false;
            log_line("[INFO] MCP server stopped");
        });
        tokio_rt.shutdown_timeout(Duration::from_secs(1));
    });

    match ready_rx.recv_timeout(Duration::from_secs(2)) {
        Ok(Ok(_bound_port)) => {
            *guard = Some(RunningServer {
                shutdown_tx: Some(shutdown_tx),
                thread: Some(handle),
            });
            true
        }
        Ok(Err(_)) => {
            let _ = handle.join();
            *rt.state.server_running.write().unwrap_or_else(|e| e.into_inner()) = false;
            false
        }
        Err(_) => {
            // Still starting up; retain handle so stop_http_server can always tear it down.
            *guard = Some(RunningServer {
                shutdown_tx: Some(shutdown_tx),
                thread: Some(handle),
            });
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
}

fn teardown_runtime(rt: &PluginRuntime) {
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
                stop_http_server(&rt);
            } else {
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
            let items: [(&[u8], unsafe extern "system" fn()); 3] = [
                (MENU_START_STOP, menu_toggle_server),
                (MENU_OPEN_DASHBOARD, menu_open_dashboard),
                (MENU_COPY_URL, menu_copy_url),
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
        let registry = Arc::new(ToolRegistry::build_milestone1());
        let rt = Arc::new(PluginRuntime {
            plugin_id,
            menu_ids,
            state,
            registry,
            server: Mutex::new(None),
        });
        *RUNTIME.lock().unwrap_or_else(|e| e.into_inner()) = Some(rt.clone());

        if auto_start {
            start_http_server(&rt);
        }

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
}
