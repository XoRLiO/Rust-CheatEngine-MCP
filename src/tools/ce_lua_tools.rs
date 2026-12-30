use crate::error::{ErrorCode, ToolError, ToolResult};
use crate::mcp::{ToolDef, ToolRegistry};
use crate::policy::Tier;
use crate::state::AppState;
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

struct MemScanGuard {
    state: Arc<AppState>,
}

impl MemScanGuard {
    fn acquire(state: Arc<AppState>) -> ToolResult<Self> {
        if state
            .memscan_busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(ToolError::with_hint(
                ErrorCode::Busy,
                "A Cheat Engine MemScan operation is already in progress",
                "Wait for the active MemScan to complete before starting another scan",
            ));
        }
        Ok(Self { state })
    }
}

impl Drop for MemScanGuard {
    fn drop(&mut self) {
        self.state.memscan_busy.store(false, Ordering::Release);
    }
}

pub async fn dispatch_lua_tool(
    state: Arc<AppState>,
    method: &str,
    params: Value,
    timeout_ms: u64,
) -> ToolResult<Value> {
    let clamped = timeout_ms.clamp(100, 120_000);
    state
        .lua
        .call(method, params, Duration::from_millis(clamped))
        .await
}

pub async fn dispatch_memscan_first(state: Arc<AppState>, params: Value) -> ToolResult<Value> {
    let _guard = MemScanGuard::acquire(state.clone())?;
    let timeout_ms = params
        .get("timeout_ms")
        .and_then(Value::as_u64)
        .unwrap_or(60_000);
    dispatch_lua_tool(state, "memscan_first", params, timeout_ms).await
}

pub async fn dispatch_memscan_next(state: Arc<AppState>, params: Value) -> ToolResult<Value> {
    let _guard = MemScanGuard::acquire(state.clone())?;
    let timeout_ms = params
        .get("timeout_ms")
        .and_then(Value::as_u64)
        .unwrap_or(60_000);
    dispatch_lua_tool(state, "memscan_next", params, timeout_ms).await
}

fn reg_lua(
    reg: &mut ToolRegistry,
    name: &'static str,
    group: &'static str,
    tier: Tier,
    description: &'static str,
    input_schema: Value,
    default_timeout_ms: u64,
) {
    reg.register(ToolDef {
        name,
        group,
        tier,
        description,
        input_schema,
        handler: Arc::new(move |state, args| {
            Box::pin(async move {
                let timeout = args
                    .get("timeout_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or(default_timeout_ms);
                dispatch_lua_tool(state, name, args, timeout).await
            })
        }),
    });
}

pub fn register_ce_lua_tools(reg: &mut ToolRegistry) {
    // --- scan (CE MemScan) ---
    reg.register(ToolDef {
        name: "memscan_first",
        group: "scan",
        tier: Tier::Analysis,
        description: "Run CE MemScan first scan (exact, increased, decreased, changed, unchanged, unknown, between).",
        input_schema: json!({
            "type": "object",
            "properties": {
                "scan_id": { "type": "string" },
                "value": { "type": ["string", "number"] },
                "value2": { "type": ["string", "number"] },
                "value_type": { "type": "string", "enum": ["byte", "2bytes", "4bytes", "8bytes", "float", "double", "string", "aob"] },
                "scan_option": { "type": "string", "enum": ["exact", "between", "bigger", "smaller", "unknown"] },
                "hex": { "type": "boolean" },
                "start_address": { "type": "string" },
                "stop_address": { "type": "string" }
            },
            "required": ["value_type"]
        }),
        handler: Arc::new(|state, args| Box::pin(dispatch_memscan_first(state, args))),
    });

    reg.register(ToolDef {
        name: "memscan_next",
        group: "scan",
        tier: Tier::Analysis,
        description: "Run CE MemScan next scan refining previous results.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "scan_id": { "type": "string" },
                "value": { "type": ["string", "number"] },
                "value2": { "type": ["string", "number"] },
                "scan_option": { "type": "string", "enum": ["exact", "between", "increased", "decreased", "changed", "unchanged", "bigger", "smaller"] },
                "hex": { "type": "boolean" }
            },
            "required": ["scan_option"]
        }),
        handler: Arc::new(|state, args| Box::pin(dispatch_memscan_next(state, args))),
    });

    reg_lua(
        reg,
        "memscan_get_results",
        "scan",
        Tier::Readonly,
        "Retrieve paginated addresses and current values from the active or persistent CE MemScan.",
        json!({
            "type": "object",
            "properties": {
                "scan_id": { "type": "string" },
                "offset": { "type": "integer", "minimum": 0 },
                "limit": { "type": "integer", "minimum": 1, "maximum": 1000 }
            }
        }),
        15_000,
    );

    reg_lua(
        reg,
        "memscan_persistent_create",
        "scan",
        Tier::Analysis,
        "Create a named persistent CE MemScan session for multi-step scans.",
        json!({
            "type": "object",
            "properties": { "scan_id": { "type": "string" } }
        }),
        10_000,
    );

    reg_lua(
        reg,
        "memscan_persistent_destroy",
        "scan",
        Tier::Analysis,
        "Destroy a named persistent CE MemScan session and free its FoundList.",
        json!({
            "type": "object",
            "properties": { "scan_id": { "type": "string" } },
            "required": ["scan_id"]
        }),
        10_000,
    );

    // --- symbols ---
    reg_lua(
        reg,
        "get_symbol_address",
        "symbols",
        Tier::Readonly,
        "Resolve a CE symbol expression (e.g. \"game.exe+1234\" or \"kernel32.CreateFileW\") to an address.",
        json!({
            "type": "object",
            "properties": { "symbol": { "type": "string" } },
            "required": ["symbol"]
        }),
        10_000,
    );

    reg_lua(
        reg,
        "get_address_info",
        "symbols",
        Tier::Readonly,
        "Resolve an address back to module+offset or symbolic name.",
        json!({
            "type": "object",
            "properties": { "address": { "type": "string" } },
            "required": ["address"]
        }),
        10_000,
    );

    reg_lua(
        reg,
        "register_symbol",
        "symbols",
        Tier::Analysis,
        "Register a user-defined symbol name in Cheat Engine.",
        json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" },
                "address": { "type": "string" }
            },
            "required": ["name", "address"]
        }),
        10_000,
    );

    reg_lua(
        reg,
        "unregister_symbol",
        "symbols",
        Tier::Analysis,
        "Remove a user-defined symbol from Cheat Engine.",
        json!({
            "type": "object",
            "properties": { "name": { "type": "string" } },
            "required": ["name"]
        }),
        10_000,
    );

    reg_lua(
        reg,
        "enum_registered_symbols",
        "symbols",
        Tier::Readonly,
        "List user-registered symbols in Cheat Engine.",
        json!({ "type": "object", "properties": {} }),
        10_000,
    );

    reg_lua(
        reg,
        "reinitialize_symbols",
        "symbols",
        Tier::Analysis,
        "Reinitialize Cheat Engine's symbol handler and wait for completion.",
        json!({ "type": "object", "properties": {} }),
        30_000,
    );

    reg_lua(
        reg,
        "enable_windows_symbols",
        "symbols",
        Tier::Analysis,
        "Enable or disable Windows PDB symbol downloading in CE.",
        json!({
            "type": "object",
            "properties": { "enable": { "type": "boolean" } }
        }),
        15_000,
    );

    reg_lua(
        reg,
        "enable_kernel_symbols",
        "symbols",
        Tier::Analysis,
        "Enable or disable kernel module symbols in CE.",
        json!({
            "type": "object",
            "properties": { "enable": { "type": "boolean" } }
        }),
        15_000,
    );

    // --- structures ---
    reg_lua(
        reg,
        "create_structure",
        "structures",
        Tier::Analysis,
        "Create a new Cheat Engine Structure and add it to the global structure list.",
        json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" },
                "elements": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "offset": { "type": ["integer", "string"] },
                            "name": { "type": "string" },
                            "vartype": { "type": "string" },
                            "bytesize": { "type": "integer" }
                        },
                        "required": ["offset", "name"]
                    }
                }
            },
            "required": ["name"]
        }),
        10_000,
    );

    reg_lua(
        reg,
        "get_structure_elements",
        "structures",
        Tier::Readonly,
        "List elements of a named Cheat Engine Structure.",
        json!({
            "type": "object",
            "properties": { "name": { "type": "string" } },
            "required": ["name"]
        }),
        10_000,
    );

    reg_lua(
        reg,
        "add_structure_element",
        "structures",
        Tier::Analysis,
        "Add an element to an existing Cheat Engine Structure.",
        json!({
            "type": "object",
            "properties": {
                "structure_name": { "type": "string" },
                "offset": { "type": ["integer", "string"] },
                "name": { "type": "string" },
                "vartype": { "type": "string" },
                "bytesize": { "type": "integer" }
            },
            "required": ["structure_name", "offset", "name"]
        }),
        10_000,
    );

    reg_lua(
        reg,
        "dissect_structure",
        "structures",
        Tier::Analysis,
        "Auto-guess fields of a memory region using CE's structure dissect engine.",
        json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" },
                "address": { "type": "string" },
                "size": { "type": "integer", "minimum": 16, "maximum": 16384 }
            },
            "required": ["name", "address"]
        }),
        15_000,
    );

    reg_lua(
        reg,
        "export_structure_xml",
        "structures",
        Tier::Readonly,
        "Export a Cheat Engine Structure definition as XML.",
        json!({
            "type": "object",
            "properties": { "name": { "type": "string" } },
            "required": ["name"]
        }),
        10_000,
    );

    reg_lua(
        reg,
        "delete_structure",
        "structures",
        Tier::Analysis,
        "Delete a named Cheat Engine Structure.",
        json!({
            "type": "object",
            "properties": { "name": { "type": "string" } },
            "required": ["name"]
        }),
        10_000,
    );

    // --- table (AddressList / Cheat Table) ---
    reg_lua(
        reg,
        "get_address_list",
        "table",
        Tier::Readonly,
        "List Memory Records in the active Cheat Table with pagination.",
        json!({
            "type": "object",
            "properties": {
                "offset": { "type": "integer", "minimum": 0 },
                "limit": { "type": "integer", "minimum": 1, "maximum": 500 }
            }
        }),
        10_000,
    );

    reg_lua(
        reg,
        "create_memory_record",
        "table",
        Tier::Analysis,
        "Create a new Memory Record entry in CE's AddressList.",
        json!({
            "type": "object",
            "properties": {
                "description": { "type": "string" },
                "address": { "type": "string" },
                "type": { "type": "string" },
                "offsets": { "type": "array", "items": { "type": ["integer", "string"] } },
                "script": { "type": "string" }
            },
            "required": ["description"]
        }),
        10_000,
    );

    reg_lua(
        reg,
        "get_memory_record_value",
        "table",
        Tier::Readonly,
        "Read the current value and active state of a Cheat Table Memory Record by ID or description.",
        json!({
            "type": "object",
            "properties": {
                "id": { "type": "integer" },
                "description": { "type": "string" }
            }
        }),
        10_000,
    );

    reg_lua(
        reg,
        "set_memory_record_value",
        "table",
        Tier::Patch,
        "Set the value or active/frozen state of a Cheat Table Memory Record.",
        json!({
            "type": "object",
            "properties": {
                "id": { "type": "integer" },
                "description": { "type": "string" },
                "value": { "type": ["string", "number"] },
                "active": { "type": "boolean" }
            }
        }),
        10_000,
    );

    reg_lua(
        reg,
        "delete_memory_record",
        "table",
        Tier::Analysis,
        "Delete a Memory Record from CE's AddressList.",
        json!({
            "type": "object",
            "properties": {
                "id": { "type": "integer" },
                "description": { "type": "string" }
            }
        }),
        10_000,
    );

    reg_lua(
        reg,
        "load_table",
        "table",
        Tier::Analysis,
        "Load a Cheat Engine .CT table file from disk.",
        json!({
            "type": "object",
            "properties": { "path": { "type": "string" } },
            "required": ["path"]
        }),
        15_000,
    );

    reg_lua(
        reg,
        "save_table",
        "table",
        Tier::Analysis,
        "Save the current Cheat Table to a .CT file on disk.",
        json!({
            "type": "object",
            "properties": { "path": { "type": "string" } },
            "required": ["path"]
        }),
        15_000,
    );

    // --- asm ---
    reg_lua(
        reg,
        "assemble_instruction",
        "asm",
        Tier::Patch,
        "Assemble a single x86/x64 instruction at a target address using CE's assembler.",
        json!({
            "type": "object",
            "properties": {
                "address": { "type": "string" },
                "instruction": { "type": "string" }
            },
            "required": ["address", "instruction"]
        }),
        10_000,
    );

    reg_lua(
        reg,
        "auto_assemble",
        "asm",
        Tier::Patch,
        "Execute a Cheat Engine Auto Assembler script. Returns disable_info_id on [ENABLE]; pass disable=true or disable_info_id to run [DISABLE].",
        json!({
            "type": "object",
            "properties": {
                "script": { "type": "string" },
                "enable": { "type": "boolean", "description": "Set false to execute [DISABLE] section" },
                "disable": { "type": "boolean", "description": "Set true to execute [DISABLE] section" },
                "disable_info_id": { "type": "string", "description": "ID returned by the enabling auto_assemble call" },
                "disable_info": { "type": ["string", "boolean"] },
                "target_self": { "type": "boolean" }
            },
            "required": ["script"]
        }),
        15_000,
    );

    reg_lua(
        reg,
        "auto_assemble_check",
        "asm",
        Tier::Readonly,
        "Validate syntax and symbols of a Cheat Engine Auto Assembler script without applying it.",
        json!({
            "type": "object",
            "properties": {
                "script": { "type": "string" },
                "enable": { "type": "boolean" }
            },
            "required": ["script"]
        }),
        15_000,
    );

    reg.register(ToolDef {
        name: "generate_code_injection_script",
        group: "asm",
        tier: Tier::Readonly,
        description: "Generate a real Auto Assembler code-injection or unique AOB-injection script at a target address using CE's generator with automatic native Rust iced-x86/AOB fallback if CE reports an ERROR.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "address": { "type": "string" },
                "aob": { "type": "boolean", "description": "If true, generates an AOB injection script with real module & unique AOB signature" },
                "symbol_name": { "type": "string", "description": "Symbol name for AOB injection (default: INJECT)" },
                "far_jmp": { "type": "boolean" },
                "comment_radius": { "type": "integer", "minimum": 0, "maximum": 50 }
            },
            "required": ["address"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let lua_res = dispatch_lua_tool(
                    state.clone(),
                    "generate_code_injection_script",
                    args.clone(),
                    10_000,
                )
                .await;

                let needs_fallback = match &lua_res {
                    Ok(v) => {
                        let s = v.get("script").and_then(Value::as_str).unwrap_or("");
                        s.trim().is_empty() || s.to_ascii_uppercase().contains("ERROR:")
                    }
                    Err(_) => true,
                };

                if !needs_fallback {
                    return lua_res;
                }

                // Fallback to native Rust iced-x86 + full-module chunked unique AOB generator
                if let Ok(addr) = crate::mcp::parse_address_arg(&args, "address") {
                    let aob = args.get("aob").and_then(Value::as_bool).unwrap_or(false);
                    let sym = args
                        .get("symbol_name")
                        .and_then(Value::as_str)
                        .unwrap_or("INJECT")
                        .to_string();
                    let far_jmp = args
                        .get("far_jmp")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let mem = state.memory.clone();
                    let pid = mem.attached_pid();
                    let native = tokio::task::spawn_blocking(move || {
                        let mods = pid
                            .map(crate::tools::core::list_modules_win32)
                            .unwrap_or_default();
                        crate::tools::disasm::build_native_code_injection_script(
                            mem.as_ref(),
                            addr,
                            aob,
                            &sym,
                            far_jmp,
                            &mods,
                        )
                    })
                    .await
                    .map_err(|e| {
                        ToolError::new(ErrorCode::InternalError, format!("Join error: {e}"))
                    })?;
                    if native.is_ok() {
                        return native;
                    }
                }
                lua_res
            })
        }),
    });

    reg_lua(
        reg,
        "generate_api_hook_script",
        "asm",
        Tier::Readonly,
        "Generate an Auto Assembler API hook script for an address/symbol.",
        json!({
            "type": "object",
            "properties": {
                "address": { "type": "string" },
                "target_function": { "type": "string" }
            },
            "required": ["address", "target_function"]
        }),
        10_000,
    );

    // --- exec ---
    reg_lua(
        reg,
        "evaluate_lua",
        "exec",
        Tier::Full,
        "Execute Lua 5.3 code on Cheat Engine's main thread and return its result.",
        json!({
            "type": "object",
            "properties": {
                "code": { "type": "string" },
                "timeout_ms": { "type": "integer", "minimum": 100, "maximum": 120000 }
            },
            "required": ["code"]
        }),
        15_000,
    );

    reg_lua(
        reg,
        "execute_code",
        "exec",
        Tier::Full,
        "Execute a native function in the target process via CE executeCodeEx.",
        json!({
            "type": "object",
            "properties": {
                "address": { "type": "string" },
                "call_method": { "type": "integer" },
                "timeout_ms": { "type": "integer" },
                "params": { "type": "array" }
            },
            "required": ["address"]
        }),
        15_000,
    );

    reg.register(ToolDef {
        name: "inject_dll",
        group: "exec",
        tier: Tier::Full,
        description: "Inject a DLL into the target process via Cheat Engine injectDLL.",
        input_schema: json!({
            "type": "object",
            "properties": { "path": { "type": "string" } },
            "required": ["path"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let path = args
                    .get("path")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        ToolError::new(ErrorCode::InvalidParams, "Missing non-empty 'path'")
                    })?;
                if !std::path::Path::new(path).is_file() {
                    return Err(ToolError::with_hint(
                        ErrorCode::NotFound,
                        format!("DLL file not found: {path}"),
                        "Verify the DLL path exists on disk before calling inject_dll",
                    ));
                }
                dispatch_lua_tool(state, "inject_dll", args, 15_000).await
            })
        }),
    });

    reg_lua(
        reg,
        "compile_c_code",
        "exec",
        Tier::Full,
        "Compile C source code into target process memory using CE's embedded TCC compiler.",
        json!({
            "type": "object",
            "properties": {
                "code": { "type": "string" },
                "address": { "type": "string" }
            },
            "required": ["code"]
        }),
        20_000,
    );

    // --- gui ---
    reg_lua(
        reg,
        "show_message",
        "gui",
        Tier::Full,
        "Display a non-blocking notification or message in Cheat Engine's Lua output.",
        json!({
            "type": "object",
            "properties": { "message": { "type": "string" } },
            "required": ["message"]
        }),
        5_000,
    );

    reg_lua(
        reg,
        "get_ce_window_info",
        "gui",
        Tier::Readonly,
        "Return Cheat Engine main form title, version, and UI state.",
        json!({ "type": "object", "properties": {} }),
        5_000,
    );

    reg_lua(
        reg,
        "set_progress_state",
        "gui",
        Tier::Analysis,
        "Update Cheat Engine's taskbar/main progress bar.",
        json!({
            "type": "object",
            "properties": {
                "percent": { "type": "integer", "minimum": 0, "maximum": 100 }
            },
            "required": ["percent"]
        }),
        5_000,
    );

    // --- kernel (DBK / DBVM) ---
    reg_lua(
        reg,
        "dbk_get_cr3",
        "kernel",
        Tier::Readonly,
        "Read the target process CR3 page directory base via Cheat Engine DBK driver.",
        json!({ "type": "object", "properties": {} }),
        10_000,
    );

    reg_lua(
        reg,
        "dbk_get_physical_address",
        "kernel",
        Tier::Readonly,
        "Translate a virtual address to physical address via Cheat Engine DBK driver.",
        json!({
            "type": "object",
            "properties": { "address": { "type": "string" } },
            "required": ["address"]
        }),
        10_000,
    );

    reg_lua(
        reg,
        "dbk_read_physical",
        "kernel",
        Tier::Readonly,
        "Read physical memory bytes via DBK driver.",
        json!({
            "type": "object",
            "properties": {
                "physical_address": { "type": "string" },
                "size": { "type": "integer", "minimum": 1, "maximum": 65536 }
            },
            "required": ["physical_address", "size"]
        }),
        10_000,
    );

    reg_lua(
        reg,
        "dbvm_start_watch",
        "kernel",
        Tier::Analysis,
        "Start a stealth DBVM hypervisor watch (read/write/execute) on an address (requires active DBVM).",
        json!({
            "type": "object",
            "properties": {
                "address": { "type": "string" },
                "is_physical": { "type": "boolean", "description": "Set true if address is already a physical address; otherwise translated via DBK" },
                "mode": { "type": "string", "enum": ["write", "access", "execute"] },
                "max_entries": { "type": "integer", "minimum": 1, "maximum": 4096 }
            },
            "required": ["address"]
        }),
        15_000,
    );

    reg_lua(
        reg,
        "dbvm_poll_watch",
        "kernel",
        Tier::Readonly,
        "Poll captured register/address entries from an active DBVM watch.",
        json!({
            "type": "object",
            "properties": { "watch_id": { "type": "integer" } },
            "required": ["watch_id"]
        }),
        10_000,
    );

    reg_lua(
        reg,
        "dbvm_stop_watch",
        "kernel",
        Tier::Analysis,
        "Stop an active DBVM hypervisor watch.",
        json!({
            "type": "object",
            "properties": { "watch_id": { "type": "integer" } },
            "required": ["watch_id"]
        }),
        10_000,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ce_sdk::memory_backend::MockMemoryBackend;
    use crate::config::Config;
    use crate::lua_bridge::MockLuaExecutor;

    #[tokio::test]
    async fn test_lua_tool_dispatch_passes_params_and_propagates_lua_error() {
        let dir = std::env::temp_dir().join(format!("ce_mcp_lua_t_{}", uuid::Uuid::new_v4()));
        let mem = Arc::new(MockMemoryBackend::new(Some(10), true));
        let lua = Arc::new(MockLuaExecutor::new());
        lua.on("auto_assemble", |p| {
            assert_eq!(p["script"], "[ENABLE]\nnop\n[DISABLE]");
            Ok(json!({ "success": true, "assembled": true }))
        });
        lua.on("evaluate_lua", |_p| {
            Err(ToolError::new(ErrorCode::LuaError, "syntax error near 'end'"))
        });

        let state = AppState::new(Config::default(), dir.join("config.json"), mem, lua.clone());

        let ok = dispatch_lua_tool(
            state.clone(),
            "auto_assemble",
            json!({ "script": "[ENABLE]\nnop\n[DISABLE]" }),
            5000,
        )
        .await
        .expect("auto_assemble ok");
        assert_eq!(ok["assembled"], true);

        let err = dispatch_lua_tool(state, "evaluate_lua", json!({ "code": "end" }), 5000)
            .await
            .expect_err("evaluate_lua must propagate LuaError");
        assert_eq!(err.error_code, ErrorCode::LuaError);

        let calls = lua.recorded_calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, "auto_assemble");
        assert_eq!(calls[1].0, "evaluate_lua");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_memscan_busy_guard_prevents_concurrent_scans() {
        let dir = std::env::temp_dir().join(format!("ce_mcp_scan_busy_{}", uuid::Uuid::new_v4()));
        let mem = Arc::new(MockMemoryBackend::new(Some(10), true));
        let lua = Arc::new(MockLuaExecutor::new());
        lua.on("memscan_first", |_| Ok(json!({ "success": true, "found": 5 })));
        let state = AppState::new(Config::default(), dir.join("config.json"), mem, lua);

        state.memscan_busy.store(true, Ordering::Release);
        let err = dispatch_memscan_first(state.clone(), json!({ "value": 100 }))
            .await
            .expect_err("overlapping scan must return Busy");
        assert_eq!(err.error_code, ErrorCode::Busy);

        state.memscan_busy.store(false, Ordering::Release);
        let ok = dispatch_memscan_first(state.clone(), json!({ "value": 100 }))
            .await
            .expect("scan succeeds when idle");
        assert_eq!(ok["found"], 5);
        assert!(!state.memscan_busy.load(Ordering::Acquire));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
