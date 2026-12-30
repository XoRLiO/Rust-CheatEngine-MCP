pub mod http;

use crate::error::{ErrorCode, ToolError, ToolResult};
use crate::policy::{PolicyEngine, Tier};
use crate::state::{AppState, RequestLogEvent};
use serde_json::{Value, json};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const MAX_BATCH_COMMANDS: usize = 100;
pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

pub type ToolFuture = Pin<Box<dyn Future<Output = ToolResult<Value>> + Send>>;
pub type ToolHandler = Arc<dyn Fn(Arc<AppState>, Value) -> ToolFuture + Send + Sync>;

#[derive(Clone)]
pub struct ToolDef {
    pub name: &'static str,
    pub group: &'static str,
    pub tier: Tier,
    pub description: &'static str,
    pub input_schema: Value,
    pub handler: ToolHandler,
}

#[derive(Clone, Default)]
pub struct ToolRegistry {
    tools: Vec<ToolDef>,
}

impl ToolRegistry {
    pub fn new() -> Self {
        Self { tools: Vec::new() }
    }

    pub fn register(&mut self, tool: ToolDef) {
        self.tools.push(tool);
    }

    pub fn all(&self) -> &[ToolDef] {
        &self.tools
    }

    pub fn find(&self, name: &str) -> Option<&ToolDef> {
        self.tools.iter().find(|t| t.name == name)
    }

    pub fn visible_tools(&self, toolset: &[String]) -> Vec<Value> {
        self.tools
            .iter()
            .filter(|t| PolicyEngine::group_allowed_by_toolset(t.group, toolset))
            .map(|t| {
                json!({
                    "name": t.name,
                    "description": t.description,
                    "inputSchema": t.input_schema
                })
            })
            .collect()
    }

    /// Builds the Milestone 1 core toolset for live CE 7.6 smoke testing.
    pub fn build_milestone1() -> Self {
        let mut reg = Self::new();

        reg.register(ToolDef {
            name: "ping",
            group: "core",
            tier: Tier::Readonly,
            description: "Check MCP bridge responsiveness and attached PID.",
            input_schema: json!({ "type": "object", "properties": {} }),
            handler: Arc::new(|state, _| {
                Box::pin(async move {
                    let lua_ping = state
                        .lua
                        .call("ping", json!({}), Duration::from_secs(5))
                        .await
                        .ok();
                    Ok(json!({
                        "success": true,
                        "server": "Rust-CheatEngine-MCP",
                        "version": env!("CARGO_PKG_VERSION"),
                        "author": "XoRLiO",
                        "website": "https://xorlio.net",
                        "attached_pid": state.memory.attached_pid(),
                        "lua": lua_ping,
                    }))
                })
            }),
        });

        reg.register(ToolDef {
            name: "bridge_status",
            group: "core",
            tier: Tier::Readonly,
            description: "Return bridge status, active profile, toolset, and attached process.",
            input_schema: json!({ "type": "object", "properties": {} }),
            handler: Arc::new(|state, _| {
                Box::pin(async move {
                    let cfg = state.config.read().unwrap().clone();
                    let pid = state.memory.attached_pid();
                    Ok(json!({
                        "success": true,
                        "version": env!("CARGO_PKG_VERSION"),
                        "port": cfg.port,
                        "profile": cfg.profile,
                        "toolset": cfg.toolset,
                        "allow_shell": cfg.allow_shell,
                        "attached_pid": pid,
                        "is_64bit": state.memory.is_64bit(),
                        "mcp_url": format!("http://127.0.0.1:{}/mcp", cfg.port),
                    }))
                })
            }),
        });

        reg.register(ToolDef {
            name: "auto_identify_engine",
            group: "native_re",
            tier: Tier::Readonly,
            description: "Detect target game engine and anti-cheat modules; recommend toolset.",
            input_schema: json!({ "type": "object", "properties": {} }),
            handler: Arc::new(|state, _| {
                Box::pin(async move {
                    let Some(pid) = state.memory.attached_pid() else {
                        return Err(ToolError::with_hint(
                            ErrorCode::NoProcess,
                            "No process attached in Cheat Engine",
                            "Open a target process in CE first",
                        ));
                    };
                    let modules = enumerate_process_modules_win32(pid);
                    let (engine, recommended_toolset, anti_cheat) =
                        classify_engine_from_modules(&modules);
                    Ok(json!({
                        "success": true,
                        "pid": pid,
                        "engine": engine,
                        "recommended_toolset": recommended_toolset,
                        "anti_cheat": anti_cheat,
                        "module_count": modules.len(),
                    }))
                })
            }),
        });

        reg.register(ToolDef {
            name: "read_memory",
            group: "memory",
            tier: Tier::Readonly,
            description: "Read raw bytes from target process memory (hex address, max 16 MiB).",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "address": { "type": "string", "description": "Hex or decimal address (e.g. \"0x140001000\")" },
                    "size": { "type": "integer", "minimum": 1, "maximum": 16777216 }
                },
                "required": ["address", "size"]
            }),
            handler: Arc::new(|state, args| {
                Box::pin(async move {
                    let addr = parse_address_arg(&args, "address")?;
                    let size = args
                        .get("size")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing integer 'size'"))?
                        as usize;
                    let bytes = state.memory.read_bytes(addr, size)?;
                    Ok(json!({
                        "success": true,
                        "address": format!("0x{addr:X}"),
                        "size": bytes.len(),
                        "hex": format_hex_bytes(&bytes),
                    }))
                })
            }),
        });

        reg.register(ToolDef {
            name: "write_memory",
            group: "memory",
            tier: Tier::Patch,
            description: "Write raw hex bytes to target process memory.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "address": { "type": "string" },
                    "hex": { "type": "string", "description": "Hex bytes e.g. \"90 90\" or \"DEADBEEF\"" }
                },
                "required": ["address", "hex"]
            }),
            handler: Arc::new(|state, args| {
                Box::pin(async move {
                    let addr = parse_address_arg(&args, "address")?;
                    let hex_str = args
                        .get("hex")
                        .and_then(Value::as_str)
                        .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing string 'hex'"))?;
                    let data = parse_hex_bytes(hex_str)?;
                    let written = state.memory.write_bytes(addr, &data)?;
                    Ok(json!({
                        "success": true,
                        "address": format!("0x{addr:X}"),
                        "bytes_written": written,
                    }))
                })
            }),
        });

        reg.register(ToolDef {
            name: "evaluate_lua",
            group: "exec",
            tier: Tier::Full,
            description: "Execute Lua 5.3 code on Cheat Engine's main thread and return its result.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "code": { "type": "string" },
                    "timeout_ms": { "type": "integer", "minimum": 100, "maximum": 120000 }
                },
                "required": ["code"]
            }),
            handler: Arc::new(|state, args| {
                Box::pin(async move {
                    let code = args
                        .get("code")
                        .and_then(Value::as_str)
                        .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing string 'code'"))?;
                    let timeout_ms = args
                        .get("timeout_ms")
                        .and_then(Value::as_u64)
                        .unwrap_or(15_000)
                        .clamp(100, 120_000);
                    state
                        .lua
                        .call("evaluate_lua", json!({ "code": code }), Duration::from_millis(timeout_ms))
                        .await
                })
            }),
        });

        reg.register(ToolDef {
            name: "run_command",
            group: "system",
            tier: Tier::Shell,
            description: "Execute a shell command (strictly gated by allow_shell=true).",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "command": { "type": "string" }
                },
                "required": ["command"]
            }),
            handler: Arc::new(|_state, args| {
                Box::pin(async move {
                    let cmd = args
                        .get("command")
                        .and_then(Value::as_str)
                        .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing string 'command'"))?;
                    Ok(json!({
                        "success": true,
                        "note": "Shell execution placeholder for Milestone 1",
                        "command": cmd,
                    }))
                })
            }),
        });

        reg.register(ToolDef {
            name: "batch_commands",
            group: "core",
            tier: Tier::Readonly,
            description: "Execute up to 100 tool calls in a single HTTP round-trip.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "commands": {
                        "type": "array",
                        "maxItems": 100,
                        "items": {
                            "type": "object",
                            "properties": {
                                "tool": { "type": "string" },
                                "arguments": { "type": "object" }
                            },
                            "required": ["tool"]
                        }
                    }
                },
                "required": ["commands"]
            }),
            handler: Arc::new(|_state, _args| {
                Box::pin(async move {
                    Err(ToolError::new(
                        ErrorCode::InternalError,
                        "batch_commands must be dispatched via registry",
                    ))
                })
            }),
        });

        reg
    }
}

pub fn parse_address_arg(args: &Value, key: &str) -> ToolResult<u64> {
    let val = args
        .get(key)
        .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, format!("Missing '{key}'")))?;
    if let Some(n) = val.as_u64() {
        return Ok(n);
    }
    if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        let parsed = if let Some(hex) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
            u64::from_str_radix(hex, 16)
        } else {
            trimmed.parse::<u64>()
        };
        return parsed.map_err(|_| {
            ToolError::with_hint(
                ErrorCode::InvalidAddress,
                format!("Invalid address '{s}'"),
                "Pass a hex string like \"0x140001000\" or integer",
            )
        });
    }
    Err(ToolError::new(
        ErrorCode::InvalidAddress,
        format!("Invalid address type for '{key}'"),
    ))
}

pub fn parse_hex_bytes(input: &str) -> ToolResult<Vec<u8>> {
    let cleaned: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ',' && *c != '-')
        .collect();
    let cleaned = cleaned.strip_prefix("0x").or_else(|| cleaned.strip_prefix("0X")).unwrap_or(&cleaned);
    if cleaned.is_empty() || !cleaned.len().is_multiple_of(2) {
        return Err(ToolError::with_hint(
            ErrorCode::InvalidParams,
            "Hex byte string must have a non-zero even number of hex digits",
            "Example: \"90 90\" or \"DEADBEEF\"",
        ));
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    for chunk in cleaned.as_bytes().chunks_exact(2) {
        let s = std::str::from_utf8(chunk).unwrap();
        let byte = u8::from_str_radix(s, 16).map_err(|_| {
            ToolError::new(ErrorCode::InvalidParams, format!("Invalid hex byte '{s}'"))
        })?;
        out.push(byte);
    }
    Ok(out)
}

pub fn format_hex_bytes(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn enumerate_process_modules_win32(pid: u32) -> Vec<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW, TH32CS_SNAPMODULE,
        TH32CS_SNAPMODULE32,
    };
    let mut names = Vec::new();
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return names;
    }
    let mut entry: MODULEENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;
    if unsafe { Module32FirstW(snap, &mut entry) } != 0 {
        loop {
            let end = entry
                .szModule
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szModule.len());
            names.push(String::from_utf16_lossy(&entry.szModule[..end]));
            if unsafe { Module32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
    }
    unsafe { CloseHandle(snap) };
    names
}

pub fn classify_engine_from_modules(modules: &[String]) -> (&'static str, &'static str, Vec<&'static str>) {
    let lower: Vec<String> = modules.iter().map(|m| m.to_ascii_lowercase()).collect();
    let has = |needle: &str| lower.iter().any(|m| m.contains(needle));

    let mut anti_cheat = Vec::new();
    if has("easyanticheat") || has("eac") { anti_cheat.push("EasyAntiCheat"); }
    if has("battleye") || has("beclient") { anti_cheat.push("BattlEye"); }
    if has("vanguard") || has("vgk") { anti_cheat.push("Vanguard"); }

    if has("gameassembly.dll") {
        ("Unity-IL2CPP", "unity", anti_cheat)
    } else if has("mono-2.0-bdwgc.dll") || has("mono.dll") {
        ("Unity-Mono", "unity", anti_cheat)
    } else if has("ue4") || has("ue5") || has("unrealed") {
        ("UnrealEngine", "unreal", anti_cheat)
    } else if has("coreclr.dll") || has("clr.dll") || has("mscorwks.dll") {
        (".NET", "unity", anti_cheat)
    } else if has("godot") {
        ("Godot", "reverse", anti_cheat)
    } else {
        ("Native", "reverse", anti_cheat)
    }
}

async fn execute_single_tool(
    state: Arc<AppState>,
    registry: Arc<ToolRegistry>,
    name: &str,
    args: Value,
) -> ToolResult<Value> {
    if name == "batch_commands" {
        let cmds = args
            .get("commands")
            .and_then(Value::as_array)
            .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing array 'commands'"))?;
        if cmds.len() > MAX_BATCH_COMMANDS {
            return Err(ToolError::new(
                ErrorCode::InvalidParams,
                format!("batch_commands limit is {MAX_BATCH_COMMANDS}"),
            ));
        }
        let mut results = Vec::with_capacity(cmds.len());
        for item in cmds {
            let sub_name = item
                .get("tool")
                .or_else(|| item.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if sub_name == "batch_commands" {
                results.push(
                    ToolError::new(ErrorCode::InvalidParams, "Nested batch_commands is not allowed")
                        .to_json_value(),
                );
                continue;
            }
            let sub_args = item.get("arguments").cloned().unwrap_or_else(|| json!({}));
            match Box::pin(execute_single_tool(state.clone(), registry.clone(), sub_name, sub_args)).await {
                Ok(v) => results.push(v),
                Err(e) => results.push(e.to_json_value()),
            }
        }
        return Ok(json!({ "success": true, "count": results.len(), "results": results }));
    }

    let tool = registry.find(name).ok_or_else(|| {
        ToolError::with_hint(
            ErrorCode::NotFound,
            format!("Unknown tool '{name}'"),
            "Call tools/list to see available tools",
        )
    })?;

    let cfg = state.config.read().unwrap().clone();
    let start = Instant::now();
    if let Err(err) = PolicyEngine::check(name, tool.tier, &cfg) {
        state.record_tool_log(RequestLogEvent {
            timestamp_ms: now_ms(),
            tool: name.to_string(),
            duration_ms: start.elapsed().as_millis() as u64,
            ok: false,
            error_code: Some(format!("{:?}", err.error_code)),
            message: Some(err.message.clone()),
        });
        return Err(err);
    }

    let res = (tool.handler)(state.clone(), args).await;
    let duration_ms = start.elapsed().as_millis() as u64;
    match &res {
        Ok(_) => state.record_tool_log(RequestLogEvent {
            timestamp_ms: now_ms(),
            tool: name.to_string(),
            duration_ms,
            ok: true,
            error_code: None,
            message: None,
        }),
        Err(err) => state.record_tool_log(RequestLogEvent {
            timestamp_ms: now_ms(),
            tool: name.to_string(),
            duration_ms,
            ok: false,
            error_code: Some(format!("{:?}", err.error_code)),
            message: Some(err.message.clone()),
        }),
    }
    res
}

pub async fn handle_jsonrpc_message(
    state: Arc<AppState>,
    registry: Arc<ToolRegistry>,
    msg: Value,
) -> Option<Value> {
    let id = msg.get("id").cloned();
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

    // Notifications carry no `id` and expect no response body.
    if id.is_none() || method.starts_with("notifications/") {
        return None;
    }
    let id = id.unwrap();

    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {
                "tools": { "listChanged": true }
            },
            "serverInfo": {
                "name": "Rust-CheatEngine-MCP",
                "version": env!("CARGO_PKG_VERSION")
            }
        })),
        "ping" => Ok(json!({})),
        "tools/list" => {
            let toolset = state.config.read().unwrap().toolset.clone();
            Ok(json!({ "tools": registry.visible_tools(&toolset) }))
        }
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            match execute_single_tool(state, registry, name, args).await {
                Ok(val) => Ok(json!({
                    "content": [{ "type": "text", "text": val.to_string() }],
                    "isError": false
                })),
                Err(err) => Ok(json!({
                    "content": [{ "type": "text", "text": err.to_json_value().to_string() }],
                    "isError": true
                })),
            }
        }
        other => Err(json!({
            "code": -32601,
            "message": format!("Method not found: {other}")
        })),
    };

    match result {
        Ok(res) => Some(json!({ "jsonrpc": "2.0", "id": id, "result": res })),
        Err(err) => Some(json!({ "jsonrpc": "2.0", "id": id, "error": err })),
    }
}
