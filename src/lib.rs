pub mod ce_sdk;
pub mod config;
pub mod error;
pub mod lua_bridge;
pub mod mcp;
pub mod policy;
pub mod state;
pub mod web_ui;

use ce_sdk::memory_backend::CeMemoryBackend;
use ce_sdk::{CESDK_VERSION, CeExportedFunctions, PT_MAIN_MENU, PluginType5Init, PluginVersion};
use config::Config;
use lua_bridge::dispatcher::MainThreadLuaDispatcher;
use lua_bridge::{LuaApi, LuaExecutor, MockLuaExecutor, execute_on_lua_state};
use mcp::ToolRegistry;
use state::AppState;
use std::ffi::{c_char, c_int, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::Duration;
use tokio::sync::oneshot;

static PLUGIN_NAME: &[u8] = b"Rust-CheatEngine-MCP v0.1.0 (XoRLiO - https://xorlio.net)\0";
static MENU_START_STOP: &[u8] = b"MCP: Start / Stop\0";
static MENU_OPEN_DASHBOARD: &[u8] = b"MCP: Open Dashboard\0";
static MENU_COPY_URL: &[u8] = b"MCP: Copy MCP URL\0";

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

static RUNTIME: OnceLock<PluginRuntime> = OnceLock::new();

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

fn start_http_server(rt: &PluginRuntime) {
    let mut guard = rt.server.lock().unwrap();
    if guard.is_some() {
        return;
    }
    let state = rt.state.clone();
    let registry = rt.registry.clone();
    let port = state.current_port();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();

    let handle = std::thread::spawn(move || {
        let Ok(tokio_rt) = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
        else {
            log_line("[ERROR] Failed to create Tokio runtime");
            return;
        };
        tokio_rt.block_on(async move {
            let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
            let listener = match tokio::net::TcpListener::bind(addr).await {
                Ok(l) => l,
                Err(e) => {
                    log_line(&format!("[ERROR] Failed to bind {addr}: {e}"));
                    return;
                }
            };
            *state.server_running.write().unwrap() = true;
            log_line(&format!("[INFO] MCP server listening on http://{addr}/mcp"));
            let app = mcp::http::build_router(state.clone(), registry);
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await;
            *state.server_running.write().unwrap() = false;
            log_line("[INFO] MCP server stopped");
        });
    });

    *guard = Some(RunningServer {
        shutdown_tx: Some(shutdown_tx),
        thread: Some(handle),
    });
}

fn stop_http_server(rt: &PluginRuntime) {
    let server = rt.server.lock().unwrap().take();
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
    *rt.state.server_running.write().unwrap() = false;
}

fn copy_to_clipboard_utf16(text: &str) {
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
                SetClipboardData(CF_UNICODETEXT, hmem);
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
        if let Some(rt) = RUNTIME.get() {
            if *rt.state.server_running.read().unwrap() {
                stop_http_server(rt);
            } else {
                start_http_server(rt);
            }
        }
    }));
}

unsafe extern "system" fn menu_open_dashboard() {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Some(rt) = RUNTIME.get() {
            if !*rt.state.server_running.read().unwrap() {
                start_http_server(rt);
            }
            open_url_in_browser(&rt.state.dashboard_url());
        }
    }));
}

unsafe extern "system" fn menu_copy_url() {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Some(rt) = RUNTIME.get() {
            copy_to_clipboard_utf16(&rt.state.mcp_url());
        }
    }));
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CEPlugin_GetVersion(
    pv: *mut PluginVersion,
    _sizeof_plugin_version: c_int,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if pv.is_null() {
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

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CEPlugin_InitializePlugin(
    ef: *const CeExportedFunctions,
    plugin_id: c_int,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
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
                    shortcut: std::ptr::null(),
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
        let _ = RUNTIME.set(PluginRuntime {
            plugin_id,
            menu_ids,
            state,
            registry,
            server: Mutex::new(None),
        });

        if auto_start {
            if let Some(rt) = RUNTIME.get() {
                start_http_server(rt);
            }
        }

        log_line("[INFO] Rust-CheatEngine-MCP initialized");
        1
    }))
    .unwrap_or_else(|_| {
        log_line("[PANIC] CEPlugin_InitializePlugin panicked");
        0
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CEPlugin_DisablePlugin() -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if let Some(rt) = RUNTIME.get() {
            stop_http_server(rt);
            rt.state.lua.shutdown();
            if let Some(ef) = ce_sdk::get_exported() {
                if let Some(unregister) = ef.unregister_function {
                    for fid in &rt.menu_ids {
                        unsafe { unregister(rt.plugin_id, *fid) };
                    }
                }
            }
        }
        log_line("[INFO] Rust-CheatEngine-MCP disabled cleanly");
        1
    }))
    .unwrap_or_else(|_| {
        log_line("[PANIC] CEPlugin_DisablePlugin panicked");
        0
    })
}
