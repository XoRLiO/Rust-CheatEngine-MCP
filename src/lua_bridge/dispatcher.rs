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
use windows_sys::Win32::Foundation::{ERROR_CLASS_ALREADY_EXISTS, GetLastError, HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, GWLP_USERDATA, HWND_MESSAGE,
    PostMessageW, RegisterClassW, SetWindowLongPtrW, GetWindowLongPtrW,
    WM_APP, WM_CLOSE, WM_NCDESTROY, WNDCLASSW,
};

pub const WM_MCP_LUA_EXEC: u32 = WM_APP + 0x42;

type ExecFn = Arc<dyn Fn(&str, &str) -> ToolResult<Value> + Send + Sync>;

struct LuaRequest {
    method: String,
    params_json: String,
    tx: oneshot::Sender<ToolResult<Value>>,
}

struct DispatcherState {
    queue: Mutex<VecDeque<LuaRequest>>,
    hwnd: AtomicIsize,
    shutdown: AtomicBool,
    exec_fn: ExecFn,
}

impl DispatcherState {
    fn drain_pending_as_shutdown(&self) {
        let mut q = self.queue.lock().unwrap();
        while let Some(req) = q.pop_front() {
            let _ = req.tx.send(Err(ToolError::new(
                ErrorCode::Shutdown,
                "Lua dispatcher is shutting down",
            )));
        }
    }

    fn process_queue(&self) {
        loop {
            let next = {
                let mut q = self.queue.lock().unwrap();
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

fn ensure_window_class() -> ToolResult<(*const u16, *mut std::ffi::c_void)> {
    static CLASS_INIT: OnceLock<Result<(), u32>> = OnceLock::new();
    // "RustCeMcpLuaDispatcher\0" as UTF-16
    static CLASS_NAME: &[u16] = &[
        b'R' as u16, b'u' as u16, b's' as u16, b't' as u16,
        b'C' as u16, b'e' as u16, b'M' as u16, b'c' as u16,
        b'p' as u16, b'L' as u16, b'u' as u16, b'a' as u16,
        b'D' as u16, b'i' as u16, b's' as u16, b'p' as u16,
        b'a' as u16, b't' as u16, b'c' as u16, b'h' as u16,
        b'e' as u16, b'r' as u16, 0,
    ];
    let hinstance = unsafe { GetModuleHandleW(std::ptr::null()) };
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
            lpszClassName: CLASS_NAME.as_ptr(),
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
    Ok((CLASS_NAME.as_ptr(), hinstance))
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
        let state = Arc::new(DispatcherState {
            queue: Mutex::new(VecDeque::new()),
            hwnd: AtomicIsize::new(0),
            shutdown: AtomicBool::new(false),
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

            let (tx, rx) = oneshot::channel();
            {
                let mut q = state.queue.lock().unwrap();
                q.push_back(LuaRequest {
                    method,
                    params_json,
                    tx,
                });
            }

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
        if self.state.shutdown.swap(true, Ordering::AcqRel) {
            return;
        }
        self.state.drain_pending_as_shutdown();
        let hwnd = self.state.hwnd.swap(0, Ordering::AcqRel) as HWND;
        if !hwnd.is_null() {
            // Post WM_CLOSE asynchronously so shutdown never deadlocks across threads.
            // Never call PostQuitMessage inside wnd_proc because we share CE's UI thread!
            unsafe { PostMessageW(hwnd, WM_CLOSE, 0, 0) };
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
                // SAFETY: Pointer was created via Arc::into_raw and stays valid until WM_NCDESTROY.
                let state = unsafe { &*ptr };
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
}
