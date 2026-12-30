use crate::error::{ErrorCode, ToolError, ToolResult};
use crate::lua_bridge::LuaExecutor;
use serde_json::Value;
use std::collections::VecDeque;
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::oneshot;
use windows_sys::Win32::Foundation::{
    ERROR_CLASS_ALREADY_EXISTS, GetLastError, HMODULE, HWND, LPARAM, LRESULT, WPARAM,
};
use windows_sys::Win32::System::LibraryLoader::{
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
    GetModuleHandleExW, GetModuleHandleW,
};
use windows_sys::Win32::System::Threading::GetCurrentThreadId;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, GWLP_USERDATA, GetWindowLongPtrW,
    HWND_MESSAGE, PostMessageW, RegisterClassW, SetWindowLongPtrW, WM_APP, WM_CLOSE,
    WM_NCDESTROY, WNDCLASSW,
};

pub const WM_MCP_LUA_EXEC: u32 = WM_APP + 0x42;
pub const MAX_PENDING_LUA_REQUESTS: usize = 256;

type ExecFn = Arc<dyn Fn(&str, &str) -> ToolResult<Value> + Send + Sync>;

struct LuaRequest {
    method: String,
    params_json: String,
    tx: oneshot::Sender<ToolResult<Value>>,
}

struct DispatcherState {
    queue: Mutex<VecDeque<LuaRequest>>,
    hwnd: AtomicIsize,
    owner_thread_id: u32,
    shutdown: AtomicBool,
    in_dispatch: AtomicBool,
    exec_fn: ExecFn,
}

struct InDispatchGuard<'a>(&'a AtomicBool);
impl Drop for InDispatchGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl DispatcherState {
    fn drain_pending_as_shutdown(&self) {
        let mut q = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        while let Some(req) = q.pop_front() {
            let _ = req.tx.send(Err(ToolError::new(
                ErrorCode::Shutdown,
                "Lua dispatcher is shutting down",
            )));
        }
    }

    fn process_queue(&self) {
        // Prevent re-entrant Lua calls if Lua scripts pump Windows messages (e.g. processMessages).
        // The outer loop will naturally pick up any newly queued requests once the current call finishes.
        if self.in_dispatch.swap(true, Ordering::AcqRel) {
            return;
        }
        let _dispatch_guard = InDispatchGuard(&self.in_dispatch);

        loop {
            let next = {
                let mut q = self.queue.lock().unwrap_or_else(|e| e.into_inner());
                q.pop_front()
            };
            let Some(req) = next else { break };
            if req.tx.is_closed() {
                // Caller already timed out or dropped; skip executing stale request.
                continue;
            }
            if self.shutdown.load(Ordering::Acquire) {
                let _ = req.tx.send(Err(ToolError::new(
                    ErrorCode::Shutdown,
                    "Lua dispatcher is shutting down",
                )));
                continue;
            }
            let result = catch_unwind(AssertUnwindSafe(|| {
                (self.exec_fn)(&req.method, &req.params_json)
            }))
            .unwrap_or_else(|_| {
                Err(ToolError::new(
                    ErrorCode::InternalError,
                    "Panic caught inside main-thread Lua dispatcher",
                ))
            });
            let _ = req.tx.send(result);
        }
    }
}

fn current_dll_hmodule() -> HMODULE {
    let mut hmod: HMODULE = std::ptr::null_mut();
    let ok = unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            wnd_proc as *const u16,
            &mut hmod,
        )
    };
    if ok != 0 && !hmod.is_null() {
        hmod
    } else {
        unsafe { GetModuleHandleW(std::ptr::null()) }
    }
}

fn ensure_window_class() -> ToolResult<(*const u16, HMODULE)> {
    static CLASS_NAME: OnceLock<Vec<u16>> = OnceLock::new();
    static CLASS_INIT: OnceLock<Result<(), u32>> = OnceLock::new();

    // Include `wnd_proc` address so DLL unload + reload at a different base address can never
    // reuse a stale window class registered with a previous unmapped WndProc pointer.
    let class_name = CLASS_NAME.get_or_init(|| {
        let name = format!(
            "RustCeMcpLuaDispatcher_{:X}\0",
            wnd_proc as *const () as usize
        );
        name.encode_utf16().collect()
    });
    let hinstance = current_dll_hmodule();
    let res = CLASS_INIT.get_or_init(|| {
        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: std::ptr::null_mut(),
            hCursor: std::ptr::null_mut(),
            hbrBackground: std::ptr::null_mut(),
            lpszMenuName: std::ptr::null(),
            lpszClassName: class_name.as_ptr(),
        };
        let atom = unsafe { RegisterClassW(&wc) };
        if atom == 0 {
            let err = unsafe { GetLastError() };
            if err != ERROR_CLASS_ALREADY_EXISTS {
                return Err(err);
            }
        }
        Ok(())
    });
    if let Err(err) = res {
        return Err(ToolError::new(
            ErrorCode::InternalError,
            format!("RegisterClassW failed with Win32 error {err}"),
        ));
    }
    Ok((class_name.as_ptr(), hinstance))
}

/// Non-deadlocking main-thread Lua 5.3 dispatcher using a hidden `HWND_MESSAGE` window
/// and `PostMessageW` + `oneshot` timeout queue.
pub struct MainThreadLuaDispatcher {
    state: Arc<DispatcherState>,
}

impl MainThreadLuaDispatcher {
    /// Creates the `HWND_MESSAGE` window on the CURRENT thread (must be CE's main thread).
    pub fn create_on_current_thread(exec_fn: ExecFn) -> ToolResult<Self> {
        let (class_name, hinstance) = ensure_window_class()?;
        let owner_thread_id = unsafe { GetCurrentThreadId() };
        let state = Arc::new(DispatcherState {
            queue: Mutex::new(VecDeque::new()),
            hwnd: AtomicIsize::new(0),
            owner_thread_id,
            shutdown: AtomicBool::new(false),
            in_dispatch: AtomicBool::new(false),
            exec_fn,
        });

        let hwnd = unsafe {
            CreateWindowExW(
                0,
                class_name,
                class_name,
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                std::ptr::null_mut(),
                hinstance,
                std::ptr::null(),
            )
        };
        if hwnd.is_null() {
            let err = unsafe { GetLastError() };
            return Err(ToolError::new(
                ErrorCode::InternalError,
                format!("CreateWindowExW(HWND_MESSAGE) failed with Win32 error {err}"),
            ));
        }

        let raw_state = Arc::into_raw(state.clone()) as isize;
        unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw_state) };
        state.hwnd.store(hwnd as isize, Ordering::Release);

        Ok(Self { state })
    }

    pub fn hwnd(&self) -> HWND {
        self.state.hwnd.load(Ordering::Acquire) as HWND
    }

    pub fn is_shutdown(&self) -> bool {
        self.state.shutdown.load(Ordering::Acquire)
    }
}

impl LuaExecutor for MainThreadLuaDispatcher {
    fn call<'a>(
        &'a self,
        method: &'a str,
        params: Value,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = ToolResult<Value>> + Send + 'a>> {
        let state = self.state.clone();
        let method = method.to_string();
        let params_json = params.to_string();

        Box::pin(async move {
            let (tx, rx) = oneshot::channel();
            let hwnd = {
                let mut q = state.queue.lock().unwrap_or_else(|e| e.into_inner());
                if state.shutdown.load(Ordering::Acquire) {
                    return Err(ToolError::new(
                        ErrorCode::Shutdown,
                        "Lua dispatcher has been shut down",
                    ));
                }
                let hwnd = state.hwnd.load(Ordering::Acquire) as HWND;
                if hwnd.is_null() {
                    return Err(ToolError::new(
                        ErrorCode::Shutdown,
                        "Lua dispatcher window is unavailable",
                    ));
                }
                if q.len() >= MAX_PENDING_LUA_REQUESTS {
                    return Err(ToolError::with_hint(
                        ErrorCode::Busy,
                        format!("Lua dispatcher queue full ({MAX_PENDING_LUA_REQUESTS} pending)"),
                        "Wait for pending Lua operations on CE's main thread to complete",
                    ));
                }
                q.push_back(LuaRequest {
                    method,
                    params_json,
                    tx,
                });
                hwnd
            };

            let posted = unsafe { PostMessageW(hwnd, WM_MCP_LUA_EXEC, 0, 0) };
            if posted == 0 {
                return Err(ToolError::new(
                    ErrorCode::Shutdown,
                    "Failed to post WM_MCP_LUA_EXEC to CE main thread",
                ));
            }

            match tokio::time::timeout(timeout, rx).await {
                Ok(Ok(res)) => res,
                Ok(Err(_closed)) => Err(ToolError::new(
                    ErrorCode::Shutdown,
                    "Lua dispatcher closed before completing request",
                )),
                Err(_elapsed) => Err(ToolError::with_hint(
                    ErrorCode::Timeout,
                    format!("Main-thread Lua call timed out after {} ms", timeout.as_millis()),
                    "CE main thread may be blocked by a modal dialog or long-running script",
                )),
            }
        })
    }

    fn shutdown(&self) {
        {
            let mut q = self.state.queue.lock().unwrap_or_else(|e| e.into_inner());
            if self.state.shutdown.swap(true, Ordering::AcqRel) {
                return;
            }
            while let Some(req) = q.pop_front() {
                let _ = req.tx.send(Err(ToolError::new(
                    ErrorCode::Shutdown,
                    "Lua dispatcher is shutting down",
                )));
            }
        }
        let hwnd = self.state.hwnd.swap(0, Ordering::AcqRel) as HWND;
        if !hwnd.is_null() {
            let current_tid = unsafe { GetCurrentThreadId() };
            if current_tid == self.state.owner_thread_id {
                // On CE's main thread (e.g. CEPlugin_DisablePlugin): destroy synchronously
                // BEFORE returning so FreeLibrary never unmaps `wnd_proc` while HWND is alive.
                unsafe { DestroyWindow(hwnd) };
            } else {
                // Cross-thread shutdown: post WM_CLOSE asynchronously so we never deadlock.
                // Never call PostQuitMessage inside wnd_proc because we share CE's UI thread!
                unsafe { PostMessageW(hwnd, WM_CLOSE, 0, 0) };
            }
        }
    }
}

impl Drop for MainThreadLuaDispatcher {
    fn drop(&mut self) {
        if !self.is_shutdown() {
            self.shutdown();
        }
    }
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let result = catch_unwind(AssertUnwindSafe(|| match msg {
        WM_MCP_LUA_EXEC => {
            let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const DispatcherState;
            if !ptr.is_null() {
                // SAFETY: Clone an owning Arc before calling process_queue so a nested message
                // pump that triggers WM_NCDESTROY cannot free DispatcherState while in use.
                let state = unsafe {
                    Arc::increment_strong_count(ptr);
                    Arc::from_raw(ptr)
                };
                state.process_queue();
            }
            0
        }
        WM_CLOSE => {
            unsafe { DestroyWindow(hwnd) };
            0
        }
        WM_NCDESTROY => {
            let ptr = unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0) } as *const DispatcherState;
            if !ptr.is_null() {
                let state = unsafe { Arc::from_raw(ptr) };
                state.hwnd.store(0, Ordering::Release);
                state.drain_pending_as_shutdown();
                drop(state);
            }
            0
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }));
    result.unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::thread;
    use windows_sys::Win32::System::Threading::GetCurrentThreadId;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        DispatchMessageW, GetMessageW, MSG, PostThreadMessageW, TranslateMessage, WM_QUIT,
    };

    fn spawn_test_dispatcher(
        exec_fn: ExecFn,
    ) -> (Arc<MainThreadLuaDispatcher>, u32, thread::JoinHandle<()>) {
        let (tx, rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            let tid = unsafe { GetCurrentThreadId() };
            let dispatcher = Arc::new(
                MainThreadLuaDispatcher::create_on_current_thread(exec_fn)
                    .expect("create dispatcher"),
            );
            tx.send((dispatcher.clone(), tid)).unwrap();
            let mut msg: MSG = unsafe { std::mem::zeroed() };
            while unsafe { GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) } > 0 {
                unsafe {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
        });
        let (dispatcher, tid) = rx.recv().expect("receive dispatcher");
        (dispatcher, tid, handle)
    }

    fn stop_test_thread(dispatcher: &MainThreadLuaDispatcher, tid: u32, handle: thread::JoinHandle<()>) {
        dispatcher.shutdown();
        unsafe { PostThreadMessageW(tid, WM_QUIT, 0, 0) };
        let _ = handle.join();
    }

    #[tokio::test]
    async fn test_dispatcher_executes_on_owner_thread() {
        let (tx, rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            let owner_tid = thread::current().id();
            let win_tid = unsafe { GetCurrentThreadId() };
            let exec: ExecFn = Arc::new(move |method, params| {
                assert_eq!(thread::current().id(), owner_tid);
                Ok(serde_json::json!({ "success": true, "method": method, "params": params }))
            });
            let d = Arc::new(
                MainThreadLuaDispatcher::create_on_current_thread(exec).expect("create"),
            );
            tx.send((d, win_tid)).unwrap();
            let mut msg: MSG = unsafe { std::mem::zeroed() };
            while unsafe { GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) } > 0 {
                unsafe {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
        });
        let (dispatcher, win_tid) = rx.recv().unwrap();
        let res = dispatcher
            .call("ping", serde_json::json!({"a": 1}), Duration::from_secs(2))
            .await
            .expect("call succeeds");
        assert_eq!(res["method"], "ping");
        stop_test_thread(&dispatcher, win_tid, handle);
    }

    #[tokio::test]
    async fn test_dispatcher_returns_timeout_when_main_thread_blocked() {
        let exec: ExecFn = Arc::new(|_, _| {
            thread::sleep(Duration::from_millis(300));
            Ok(serde_json::json!({ "success": true }))
        });
        let (dispatcher, tid, handle) = spawn_test_dispatcher(exec);

        let err = dispatcher
            .call("ping", serde_json::json!({}), Duration::from_millis(50))
            .await
            .expect_err("must timeout without deadlocking");
        assert_eq!(err.error_code, ErrorCode::Timeout);

        stop_test_thread(&dispatcher, tid, handle);
    }

    #[tokio::test]
    async fn test_dispatcher_returns_shutdown_after_close() {
        let exec: ExecFn = Arc::new(|_, _| Ok(serde_json::json!({ "success": true })));
        let (dispatcher, tid, handle) = spawn_test_dispatcher(exec);

        dispatcher.shutdown();
        let err = dispatcher
            .call("ping", serde_json::json!({}), Duration::from_millis(100))
            .await
            .expect_err("must reject calls after shutdown");
        assert_eq!(err.error_code, ErrorCode::Shutdown);

        unsafe { PostThreadMessageW(tid, WM_QUIT, 0, 0) };
        let _ = handle.join();
    }

    #[test]
    fn test_dispatcher_synchronous_destroy_on_owner_thread() {
        use windows_sys::Win32::UI::WindowsAndMessaging::IsWindow;
        let exec: ExecFn = Arc::new(|_, _| Ok(serde_json::json!({ "success": true })));
        let dispatcher = MainThreadLuaDispatcher::create_on_current_thread(exec).expect("create");
        let hwnd = dispatcher.hwnd();
        assert!(!hwnd.is_null());
        assert_ne!(unsafe { IsWindow(hwnd) }, 0);

        // Shutting down on the owner thread (as CEPlugin_DisablePlugin does) must destroy HWND synchronously
        dispatcher.shutdown();
        assert!(dispatcher.hwnd().is_null());
        assert_eq!(unsafe { IsWindow(hwnd) }, 0);
    }

    #[tokio::test]
    async fn test_dispatcher_enforces_pending_queue_bound() {
        // Create dispatcher on current thread without pumping messages so queue fills up
        let exec: ExecFn = Arc::new(|_, _| Ok(serde_json::json!({ "success": true })));
        let dispatcher = Arc::new(
            MainThreadLuaDispatcher::create_on_current_thread(exec).expect("create"),
        );

        let mut futs = Vec::new();
        for _ in 0..MAX_PENDING_LUA_REQUESTS {
            let d = dispatcher.clone();
            futs.push(tokio::spawn(async move {
                d.call("ping", serde_json::json!({}), Duration::from_secs(5))
                    .await
            }));
        }
        // Wait briefly for all spawned tasks to enqueue
        tokio::time::sleep(Duration::from_millis(50)).await;

        let overflow_err = dispatcher
            .call("ping", serde_json::json!({}), Duration::from_millis(100))
            .await
            .expect_err("must reject when queue exceeds bound");
        assert_eq!(overflow_err.error_code, ErrorCode::Busy);

        dispatcher.shutdown();
        for f in futs {
            let _ = f.await;
        }
    }
}
