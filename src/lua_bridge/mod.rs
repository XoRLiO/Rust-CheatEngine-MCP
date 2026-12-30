pub mod dispatcher;

use crate::error::{ErrorCode, ToolError, ToolResult};
use serde_json::Value;
use std::collections::BTreeMap;
use std::ffi::{CStr, c_char, c_int, c_void};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};

pub const EMBEDDED_HELPER_LUA: &str = include_str!("helper.lua");

pub const LUA_MULTRET: c_int = -1;
pub const LUA_TNIL: c_int = 0;
pub const LUA_TTABLE: c_int = 5;
pub const LUA_TFUNCTION: c_int = 6;
pub const LUA_OK: c_int = 0;

pub trait LuaExecutor: Send + Sync {
    fn call<'a>(
        &'a self,
        method: &'a str,
        params: Value,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = ToolResult<Value>> + Send + 'a>>;

    fn shutdown(&self) {}
}

type LuaGetTopFn = unsafe extern "C" fn(l: *mut c_void) -> c_int;
type LuaSetTopFn = unsafe extern "C" fn(l: *mut c_void, idx: c_int);
type LuaGetGlobalFn = unsafe extern "C" fn(l: *mut c_void, name: *const c_char) -> c_int;
type LuaGetFieldFn = unsafe extern "C" fn(l: *mut c_void, idx: c_int, k: *const c_char) -> c_int;
type LuaPushLStringFn =
    unsafe extern "C" fn(l: *mut c_void, s: *const c_char, len: usize) -> *const c_char;
type LuaToLStringFn =
    unsafe extern "C" fn(l: *mut c_void, idx: c_int, len: *mut usize) -> *const c_char;
type LuaPCallKFn = unsafe extern "C" fn(
    l: *mut c_void,
    nargs: c_int,
    nresults: c_int,
    errfunc: c_int,
    ctx: isize,
    k: *const c_void,
) -> c_int;
type LuaLLoadBufferXFn = unsafe extern "C" fn(
    l: *mut c_void,
    buff: *const c_char,
    sz: usize,
    name: *const c_char,
    mode: *const c_char,
) -> c_int;
type LuaTypeFn = unsafe extern "C" fn(l: *mut c_void, idx: c_int) -> c_int;
type LuaRotateFn = unsafe extern "C" fn(l: *mut c_void, idx: c_int, n: c_int);
type LuaCheckStackFn = unsafe extern "C" fn(l: *mut c_void, n: c_int) -> c_int;

#[derive(Clone, Copy)]
pub struct LuaApi {
    gettop: LuaGetTopFn,
    settop: LuaSetTopFn,
    getglobal: LuaGetGlobalFn,
    getfield: LuaGetFieldFn,
    pushlstring: LuaPushLStringFn,
    tolstring: LuaToLStringFn,
    pcallk: LuaPCallKFn,
    loadbufferx: LuaLLoadBufferXFn,
    lua_type: LuaTypeFn,
    rotate: LuaRotateFn,
    checkstack: LuaCheckStackFn,
}

unsafe impl Send for LuaApi {}
unsafe impl Sync for LuaApi {}

impl LuaApi {
    /// Dynamically resolves required Lua 5.3 exports from Cheat Engine's loaded `lua53-64.dll`.
    pub fn load_from_process() -> ToolResult<Self> {
        let module = find_lua_module()?;
        Ok(Self {
            gettop: get_proc(module, c"lua_gettop")?,
            settop: get_proc(module, c"lua_settop")?,
            getglobal: get_proc(module, c"lua_getglobal")?,
            getfield: get_proc(module, c"lua_getfield")?,
            pushlstring: get_proc(module, c"lua_pushlstring")?,
            tolstring: get_proc(module, c"lua_tolstring")?,
            pcallk: get_proc(module, c"lua_pcallk")?,
            loadbufferx: get_proc(module, c"luaL_loadbufferx")?,
            lua_type: get_proc(module, c"lua_type")?,
            rotate: get_proc(module, c"lua_rotate")?,
            checkstack: get_proc(module, c"lua_checkstack")?,
        })
    }

    #[inline]
    unsafe fn gettop(&self, l: *mut c_void) -> c_int {
        unsafe { (self.gettop)(l) }
    }

    #[inline]
    unsafe fn settop(&self, l: *mut c_void, idx: c_int) {
        unsafe { (self.settop)(l, idx) }
    }

    #[inline]
    unsafe fn read_string_lossy(&self, l: *mut c_void, idx: c_int) -> Option<String> {
        let mut len: usize = 0;
        let ptr = unsafe { (self.tolstring)(l, idx, &mut len) };
        if ptr.is_null() {
            return None;
        }
        let slice = unsafe { std::slice::from_raw_parts(ptr as *const u8, len) };
        Some(String::from_utf8_lossy(slice).into_owned())
    }

    #[inline]
    unsafe fn push_traceback(&self, l: *mut c_void) -> c_int {
        let debug_name = c"debug";
        let tb_name = c"traceback";
        unsafe {
            (self.getglobal)(l, debug_name.as_ptr());
            if (self.lua_type)(l, -1) == LUA_TTABLE {
                (self.getfield)(l, -1, tb_name.as_ptr());
                if (self.lua_type)(l, -1) == LUA_TFUNCTION {
                    // Remove `debug` table beneath `traceback`
                    (self.rotate)(l, -2, -1);
                    (self.settop)(l, -2);
                    return (self.gettop)(l);
                }
                // Pop non-function `debug.traceback` and `debug` table
                (self.settop)(l, -3);
                0
            } else {
                (self.settop)(l, -2);
                0
            }
        }
    }
}

struct LuaStackGuard {
    api: LuaApi,
    state: *mut c_void,
    saved_top: c_int,
}

impl Drop for LuaStackGuard {
    fn drop(&mut self) {
        unsafe {
            self.api.settop(self.state, self.saved_top);
        }
    }
}

/// Ensures `__ce_mcp_internal` is loaded and invokes `__ce_mcp_internal.dispatch(method, params_json)`.
///
/// # Safety
/// MUST only be called on Cheat Engine's main thread with a valid `lua_State*`.
pub unsafe fn execute_on_lua_state(
    api: &LuaApi,
    lua_state: *mut c_void,
    method: &str,
    params_json: &str,
) -> ToolResult<Value> {
    if lua_state.is_null() {
        return Err(ToolError::new(
            ErrorCode::InternalError,
            "CE GetLuaState() returned null",
        ));
    }
    let _guard = LuaStackGuard {
        api: *api,
        state: lua_state,
        saved_top: unsafe { api.gettop(lua_state) },
    };

    if unsafe { (api.checkstack)(lua_state, 8) } == 0 {
        return Err(ToolError::new(
            ErrorCode::LuaError,
            "Insufficient Lua stack space for bridge dispatch",
        ));
    }

    // Ensure embedded helper is loaded into __ce_mcp_internal
    let internal_name = c"__ce_mcp_internal";
    let ty = unsafe { (api.getglobal)(lua_state, internal_name.as_ptr()) };
    if ty != LUA_TTABLE {
        unsafe { api.settop(lua_state, -2) };
        let chunk_name = c"@rust_ce_mcp_helper.lua";
        let mode = c"t";
        let load_rc = unsafe {
            (api.loadbufferx)(
                lua_state,
                EMBEDDED_HELPER_LUA.as_ptr() as *const c_char,
                EMBEDDED_HELPER_LUA.len(),
                chunk_name.as_ptr(),
                mode.as_ptr(),
            )
        };
        if load_rc != LUA_OK {
            let msg = unsafe { api.read_string_lossy(lua_state, -1) }
                .unwrap_or_else(|| "unknown Lua load error".to_string());
            return Err(ToolError::new(
                ErrorCode::LuaError,
                format!("Failed to load embedded helper.lua: {msg}"),
            ));
        }
        let call_rc = unsafe { (api.pcallk)(lua_state, 0, 0, 0, 0, std::ptr::null()) };
        if call_rc != LUA_OK {
            let msg = unsafe { api.read_string_lossy(lua_state, -1) }
                .unwrap_or_else(|| "unknown Lua init error".to_string());
            return Err(ToolError::new(
                ErrorCode::LuaError,
                format!("Failed to initialize embedded helper.lua: {msg}"),
            ));
        }
        let ty_after = unsafe { (api.getglobal)(lua_state, internal_name.as_ptr()) };
        if ty_after != LUA_TTABLE {
            return Err(ToolError::new(
                ErrorCode::LuaError,
                "Embedded helper.lua did not register __ce_mcp_internal table",
            ));
        }
    }

    let dispatch_name = c"dispatch";
    let dispatch_ty = unsafe { (api.getfield)(lua_state, -1, dispatch_name.as_ptr()) };
    if dispatch_ty != LUA_TFUNCTION {
        return Err(ToolError::new(
            ErrorCode::LuaError,
            "__ce_mcp_internal.dispatch is missing or not a function",
        ));
    }
    // Push traceback error handler below function
    let msgh = unsafe { api.push_traceback(lua_state) };
    let func_idx = unsafe { api.gettop(lua_state) } - 1;
    let msgh_idx = if msgh != 0 {
        // Move error handler before the function
        unsafe { (api.rotate)(lua_state, func_idx, 1) };
        func_idx
    } else {
        0
    };

    unsafe {
        (api.pushlstring)(lua_state, method.as_ptr() as *const c_char, method.len());
        (api.pushlstring)(
            lua_state,
            params_json.as_ptr() as *const c_char,
            params_json.len(),
        );
    }

    let rc = unsafe { (api.pcallk)(lua_state, 2, 1, msgh_idx, 0, std::ptr::null()) };
    if rc != LUA_OK {
        let msg = unsafe { api.read_string_lossy(lua_state, -1) }
            .unwrap_or_else(|| "unknown Lua runtime error".to_string());
        return Err(ToolError::new(ErrorCode::LuaError, msg));
    }

    let raw_json = unsafe { api.read_string_lossy(lua_state, -1) }.unwrap_or_default();
    parse_lua_dispatch_response(&raw_json)
}

pub fn parse_lua_dispatch_response(raw_json: &str) -> ToolResult<Value> {
    let val: Value = serde_json::from_str(raw_json).map_err(|e| {
        ToolError::new(
            ErrorCode::LuaError,
            format!("Invalid JSON returned from Lua bridge: {e} (raw: {raw_json})"),
        )
    })?;
    if val.get("success").and_then(Value::as_bool) == Some(false) {
        let code = val
            .get("error_code")
            .and_then(|v| serde_json::from_value::<ErrorCode>(v.clone()).ok())
            .unwrap_or(ErrorCode::LuaError);
        let msg = val
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("Lua error")
            .to_string();
        let hint = val.get("hint").and_then(Value::as_str).map(String::from);
        return Err(ToolError {
            error_code: code,
            message: msg,
            hint,
        });
    }
    Ok(val)
}

#[allow(dead_code)]
fn get_proc<T: Copy>(module: *mut c_void, name: &CStr) -> ToolResult<T> {
    let addr = unsafe { GetProcAddress(module, name.as_ptr() as *const u8) };
    match addr {
        Some(f) => {
            let ptr = f as usize;
            // SAFETY: Caller supplies the exact C function pointer type for the Lua 5.3 export.
            Ok(unsafe { std::mem::transmute_copy::<usize, T>(&ptr) })
        }
        None => Err(ToolError::new(
            ErrorCode::InternalError,
            format!("Missing Lua 5.3 symbol: {}", name.to_string_lossy()),
        )),
    }
}

fn find_lua_module() -> ToolResult<*mut c_void> {
    for name in [c"lua53-64.dll", c"lua53.dll"] {
        let h = unsafe { GetModuleHandleA(name.as_ptr() as *const u8) };
        if !h.is_null() {
            return Ok(h);
        }
    }
    let main_exe = unsafe { GetModuleHandleA(std::ptr::null()) };
    if !main_exe.is_null()
        && unsafe { GetProcAddress(main_exe, c"lua_gettop".as_ptr() as *const u8) }.is_some()
    {
        return Ok(main_exe);
    }
    Err(ToolError::with_hint(
        ErrorCode::InternalError,
        "lua53-64.dll is not loaded in this process",
        "Ensure the plugin is loaded inside 64-bit Cheat Engine 7.5/7.6",
    ))
}

type MockHandler = Arc<dyn Fn(Value) -> ToolResult<Value> + Send + Sync>;

/// Deterministic Lua executor for unit and integration testing without Cheat Engine.
#[derive(Default)]
pub struct MockLuaExecutor {
    handlers: Mutex<BTreeMap<String, MockHandler>>,
    recorded_calls: Mutex<Vec<(String, Value)>>,
}

impl MockLuaExecutor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn on<F>(&self, method: impl Into<String>, handler: F)
    where
        F: Fn(Value) -> ToolResult<Value> + Send + Sync + 'static,
    {
        self.handlers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(method.into(), Arc::new(handler));
    }

    pub fn recorded_calls(&self) -> Vec<(String, Value)> {
        self.recorded_calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl LuaExecutor for MockLuaExecutor {
    fn call<'a>(
        &'a self,
        method: &'a str,
        params: Value,
        _timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = ToolResult<Value>> + Send + 'a>> {
        self.recorded_calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((method.to_string(), params.clone()));
        let handler = self
            .handlers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(method)
            .cloned();
        let res = match handler {
            Some(h) => h(params),
            None => match method {
                "ping" => Ok(serde_json::json!({ "success": true, "lua_version": "Lua 5.3 (mock)" })),
                "evaluate_lua" => Ok(serde_json::json!({ "success": true, "result": "mock_ok" })),
                other => Err(ToolError::new(
                    ErrorCode::NotFound,
                    format!("Unknown mock Lua method: {other}"),
                )),
            },
        };
        Box::pin(async move { res })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_lua_dispatch_response_maps_structured_errors() {
        let ok = parse_lua_dispatch_response(r#"{"success":true,"value":42}"#).unwrap();
        assert_eq!(ok["value"], 42);

        let err = parse_lua_dispatch_response(
            r#"{"success":false,"error_code":"NOT_FOUND","error":"missing","hint":"try again"}"#,
        )
        .unwrap_err();
        assert_eq!(err.error_code, ErrorCode::NotFound);
        assert_eq!(err.message, "missing");
        assert_eq!(err.hint.as_deref(), Some("try again"));
    }

    #[test]
    fn test_embedded_helper_lua_is_isolated() {
        assert!(EMBEDDED_HELPER_LUA.contains("__ce_mcp_internal"));
        assert!(EMBEDDED_HELPER_LUA.contains("function M.dispatch"));
        assert!(EMBEDDED_HELPER_LUA.contains("dbvm_initialized"));
        assert!(EMBEDDED_HELPER_LUA.contains("dbk_initialized"));
        assert!(EMBEDDED_HELPER_LUA.contains("with_no_modal_dialogs"));
        assert!(EMBEDDED_HELPER_LUA.contains("v.symbolname"));
        assert!(EMBEDDED_HELPER_LUA.contains("generateAOBInjectionScript"));
        assert!(EMBEDDED_HELPER_LUA.contains("generateCodeInjectionScript"));
        assert!(EMBEDDED_HELPER_LUA.contains("aa_disable_infos"));
        assert!(EMBEDDED_HELPER_LUA.contains("enableWindowsSymbols"));
        assert!(EMBEDDED_HELPER_LUA.contains("enableKernelSymbols"));
        assert!(EMBEDDED_HELPER_LUA.contains("handlers.ui_install"));
        assert!(EMBEDDED_HELPER_LUA.contains("handlers.ui_update"));
        assert!(EMBEDDED_HELPER_LUA.contains("handlers.ui_uninstall"));
        assert!(EMBEDDED_HELPER_LUA.contains("CeMcpStatusDot"));
    }
}
