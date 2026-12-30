pub mod http;

use crate::ce_sdk::memory_backend::MAX_SINGLE_READ_BYTES;
use crate::error::{ErrorCode, ToolError, ToolResult};
use crate::policy::{PolicyEngine, Tier};
use crate::state::{AppState, RequestLogEvent};
use serde_json::{Value, json};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const MAX_BATCH_COMMANDS: usize = 100;
pub const MAX_SHELL_OUTPUT_BYTES: usize = 1024 * 1024; // 1 MiB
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
            .filter(|t| PolicyEngine::tool_allowed_by_toolset(t.name, t.group, toolset))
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
                    let cfg = state
                        .config
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone();
                    let pid = state.memory.attached_pid();
                    let active_port = state.active_port();
                    let configured_port = state.configured_port();
                    let port_fallback = state.port_is_fallback();
                    let fallback_reason = state
                        .port_fallback_reason
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone();
                    Ok(json!({
                        "success": true,
                        "version": env!("CARGO_PKG_VERSION"),
                        "port": active_port,
                        "configured_port": configured_port,
                        "port_fallback": port_fallback,
                        "port_fallback_reason": fallback_reason,
                        "profile": cfg.profile,
                        "toolset": cfg.toolset,
                        "allow_shell": cfg.allow_shell,
                        "auto_port_fallback": cfg.auto_port_fallback,
                        "attached_pid": pid,
                        "is_64bit": state.memory.is_64bit(),
                        "mcp_url": format!("http://127.0.0.1:{active_port}/mcp"),
                        "sse_url": format!("http://127.0.0.1:{active_port}/sse"),
                        "health_url": format!("http://127.0.0.1:{active_port}/health"),
                        "discovery_file": state.discovery_path.display().to_string(),
                        "request_count": state.request_count.load(std::sync::atomic::Ordering::Relaxed),
                        "active_sse_clients": state.active_sse_clients.load(std::sync::atomic::Ordering::Relaxed),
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
                    let modules = tokio::task::spawn_blocking(move || {
                        enumerate_process_modules_win32(pid)
                    })
                    .await
                    .unwrap_or_default();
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
                    let size_u64 = args
                        .get("size")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing integer 'size'"))?;
                    if size_u64 == 0 {
                        return Err(ToolError::new(
                            ErrorCode::InvalidParams,
                            "'size' must be at least 1 byte",
                        ));
                    }
                    let size = usize::try_from(size_u64).map_err(|_| {
                        ToolError::new(ErrorCode::InvalidParams, "'size' exceeds addressable range")
                    })?;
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
                    // Prevent excessive allocation before parsing hex string
                    if hex_str.len() > MAX_SINGLE_READ_BYTES * 4 + 64 {
                        return Err(ToolError::with_hint(
                            ErrorCode::InvalidParams,
                            "Hex payload exceeds 16 MiB write cap",
                            "Split large writes into chunks <= 16 MiB",
                        ));
                    }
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
                    "command": { "type": "string" },
                    "timeout_ms": { "type": "integer", "minimum": 100, "maximum": 120000 }
                },
                "required": ["command"]
            }),
            handler: Arc::new(|_state, args| {
                Box::pin(async move {
                    let cmd = args
                        .get("command")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            ToolError::new(ErrorCode::InvalidParams, "Missing non-empty 'command'")
                        })?;
                    let timeout_ms = args
                        .get("timeout_ms")
                        .and_then(Value::as_u64)
                        .unwrap_or(15_000)
                        .clamp(100, 120_000);

                    let mut child = tokio::process::Command::new("cmd");
                    child
                        .args(["/C", cmd])
                        .kill_on_drop(true)
                        .stdin(std::process::Stdio::null())
                        .stdout(std::process::Stdio::piped())
                        .stderr(std::process::Stdio::piped());

                    let output = match tokio::time::timeout(
                        Duration::from_millis(timeout_ms),
                        child.output(),
                    )
                    .await
                    {
                        Ok(Ok(out)) => out,
                        Ok(Err(e)) => {
                            return Err(ToolError::new(
                                ErrorCode::IoError,
                                format!("Failed to spawn shell command: {e}"),
                            ));
                        }
                        Err(_) => {
                            return Err(ToolError::with_hint(
                                ErrorCode::Timeout,
                                format!("Shell command timed out after {timeout_ms} ms"),
                                "Increase timeout_ms or run a faster non-interactive command",
                            ));
                        }
                    };

                    let stdout_trunc = output.stdout.len() > MAX_SHELL_OUTPUT_BYTES;
                    let stderr_trunc = output.stderr.len() > MAX_SHELL_OUTPUT_BYTES;
                    let stdout = String::from_utf8_lossy(
                        &output.stdout[..output.stdout.len().min(MAX_SHELL_OUTPUT_BYTES)],
                    )
                    .into_owned();
                    let stderr = String::from_utf8_lossy(
                        &output.stderr[..output.stderr.len().min(MAX_SHELL_OUTPUT_BYTES)],
                    )
                    .into_owned();
                    Ok(json!({
                        "success": output.status.success(),
                        "exit_code": output.status.code(),
                        "stdout": stdout,
                        "stderr": stderr,
                        "truncated": stdout_trunc || stderr_trunc,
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
    let mut cleaned = String::with_capacity(input.len());
    for token in input.split(|c: char| c.is_whitespace() || c == ',' || c == '-') {
        if token.is_empty() {
            continue;
        }
        let stripped = token
            .strip_prefix("0x")
            .or_else(|| token.strip_prefix("0X"))
            .unwrap_or(token);
        cleaned.push_str(stripped);
    }
    if cleaned.is_empty() || !cleaned.len().is_multiple_of(2) {
        return Err(ToolError::with_hint(
            ErrorCode::InvalidParams,
            "Hex byte string must have a non-zero even number of hex digits",
            "Example: \"90 90\" or \"DEADBEEF\"",
        ));
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    let (chunks, _) = cleaned.as_bytes().as_chunks::<2>();
    for chunk in chunks {
        let s = std::str::from_utf8(chunk)
            .map_err(|_| ToolError::new(ErrorCode::InvalidParams, "Non-ASCII hex input"))?;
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
    let any_match = |pred: fn(&str) -> bool| lower.iter().any(|m| pred(m));

    let mut anti_cheat = Vec::new();
    if any_match(|m| m.contains("easyanticheat") || m.starts_with("eac_") || m == "eac.dll") {
        anti_cheat.push("EasyAntiCheat");
    }
    if any_match(|m| m.contains("battleye") || m.starts_with("beclient")) {
        anti_cheat.push("BattlEye");
    }
    if any_match(|m| m.contains("vanguard") || m == "vgk.sys" || m == "vgc.exe") {
        anti_cheat.push("Vanguard");
    }

    if any_match(|m| m == "gameassembly.dll") {
        ("Unity-IL2CPP", "unity", anti_cheat)
    } else if any_match(|m| m == "mono-2.0-bdwgc.dll" || m == "mono.dll" || m.starts_with("mono-2.0-")) {
        ("Unity-Mono", "unity", anti_cheat)
    } else if any_match(|m| {
        m.starts_with("ue4")
            || m.starts_with("ue5")
            || m.contains("unrealed")
            || m.contains("unrealengine")
            || m.contains("-win64-shipping")
    }) {
        ("UnrealEngine", "unreal", anti_cheat)
    } else if any_match(|m| m == "coreclr.dll" || m == "clr.dll" || m == "mscorwks.dll") {
        (".NET", "unity", anti_cheat)
    } else if any_match(|m| m.contains("godot")) {
        ("Godot", "reverse", anti_cheat)
    } else if any_match(|m| m == "engine2.dll" || m == "tier0.dll" || m == "vstdlib.dll") {
        ("Source", "reverse", anti_cheat)
    } else {
        ("Native", "reverse", anti_cheat)
    }
}

fn truncate_inline(s: &str, max_chars: usize) -> String {
    let clean = s.replace(['\r', '\n'], " ");
    let mut out = String::new();
    let mut count = 0usize;
    for ch in clean.chars() {
        if count >= max_chars {
            out.push('…');
            return out;
        }
        out.push(ch);
        count += 1;
    }
    out
}

fn summarize_tool_call(_tool: &str, args: &Value, res: &Value) -> String {
    let mut in_parts: Vec<String> = Vec::new();
    if let Some(obj) = args.as_object() {
        for key in [
            "module",
            "module_name",
            "address",
            "pattern",
            "aob",
            "class_name",
            "method_name",
            "symbol",
            "name",
            "game_id",
            "kind",
            "path",
            "query",
            "id",
            "type",
            "command",
            "code",
        ] {
            if let Some(v) = obj.get(key) {
                let txt = match v {
                    Value::String(s) if !s.trim().is_empty() => truncate_inline(s.trim(), 120),
                    Value::Number(n) => n.to_string(),
                    _ => continue,
                };
                in_parts.push(txt);
                if in_parts.len() >= 2 {
                    break;
                }
            }
        }
        if let Some(sz) = obj.get("size").and_then(Value::as_u64) {
            in_parts.push(format!("{sz} B"));
        }
    }

    let mut out_parts: Vec<String> = Vec::new();
    if let Some(obj) = res.as_object() {
        if let Some(pid) = obj.get("pid").or_else(|| obj.get("attached_pid")).and_then(Value::as_u64) {
            if let Some(pname) = obj.get("name").or_else(|| obj.get("process_name")).and_then(Value::as_str) {
                out_parts.push(format!("PID {pid} ({})", truncate_inline(pname, 24)));
            } else {
                out_parts.push(format!("PID {pid}"));
            }
        }
        if let Some(eng) = obj.get("engine").and_then(Value::as_str) {
            out_parts.push(eng.to_string());
        }
        for (arr_key, label) in [
            ("matches", "matches"),
            ("hits", "hits"),
            ("results", "results"),
            ("symbols", "symbols"),
            ("modules", "modules"),
            ("regions", "regions"),
            ("instructions", "insns"),
            ("classes", "classes"),
            ("fields", "fields"),
            ("methods", "methods"),
            ("processes", "procs"),
            ("breakpoints", "bps"),
            ("patches", "patches"),
            ("jobs", "jobs"),
        ] {
            if let Some(arr) = obj.get(arr_key).and_then(Value::as_array) {
                out_parts.push(format!("{} {label}", arr.len()));
                break;
            }
        }
        if out_parts.is_empty() {
            if let Some(cnt) = obj.get("count").or_else(|| obj.get("total")).and_then(Value::as_u64) {
                out_parts.push(format!("{cnt} items"));
            } else if let Some(bw) = obj.get("bytes_written").and_then(Value::as_u64) {
                out_parts.push(format!("wrote {bw} B"));
            } else if let Some(sz) = obj.get("size").and_then(Value::as_u64) {
                out_parts.push(format!("{sz} B"));
            }
        }
        if let Some(uniq) = obj.get("unique_in_module").and_then(Value::as_bool) {
            out_parts.push(if uniq { "unique".into() } else { "non-unique".into() });
        }
        if let Some(valid) = obj.get("valid").and_then(Value::as_bool) {
            out_parts.push(if valid { "valid".into() } else { "invalid".into() });
        }
        if let Some(val) = obj.get("value") {
            let vtxt = match val {
                Value::String(s) => truncate_inline(s, 30),
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                _ => String::new(),
            };
            if !vtxt.is_empty() {
                out_parts.push(format!("= {vtxt}"));
            }
        } else if let Some(addr) = obj.get("address").and_then(Value::as_str)
            && !in_parts.iter().any(|p| p.eq_ignore_ascii_case(addr))
        {
            out_parts.push(addr.to_string());
        } else if let Some(note) = obj.get("note").and_then(Value::as_str) {
            out_parts.push(truncate_inline(note, 40));
        }
    }

    let left = in_parts.join(" ");
    let right = out_parts.join(" · ");
    let combined = match (left.is_empty(), right.is_empty()) {
        (false, false) => format!("{left} → {right}"),
        (false, true) => left,
        (true, false) => right,
        (true, true) => "OK".to_string(),
    };
    truncate_inline(&combined, 280)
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

    let cfg = state
        .config
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let start = Instant::now();
    let logged_args = args.clone();
    if let Err(err) = PolicyEngine::check(name, tool.tier, &cfg) {
        let err_json = err.to_json_value();
        state.record_tool_log_with_details(
            RequestLogEvent {
                id: 0,
                timestamp_ms: now_ms(),
                pid: None,
                process_name: None,
                tool: name.to_string(),
                duration_ms: start.elapsed().as_millis() as u64,
                ok: false,
                summary: None,
                error_code: Some(format!("{:?}", err.error_code)),
                message: Some(err.message.clone()),
                arguments: None,
                result: None,
            },
            Some(logged_args),
            Some(err_json),
        );
        return Err(err);
    }

    let res = (tool.handler)(state.clone(), args).await;
    let duration_ms = start.elapsed().as_millis() as u64;
    match &res {
        Ok(val) => {
            let summary = summarize_tool_call(name, &logged_args, val);
            state.record_tool_log_with_details(
                RequestLogEvent {
                    id: 0,
                    timestamp_ms: now_ms(),
                    pid: None,
                    process_name: None,
                    tool: name.to_string(),
                    duration_ms,
                    ok: true,
                    summary: Some(summary),
                    error_code: None,
                    message: None,
                    arguments: None,
                    result: None,
                },
                Some(logged_args),
                Some(val.clone()),
            );
        }
        Err(err) => state.record_tool_log_with_details(
            RequestLogEvent {
                id: 0,
                timestamp_ms: now_ms(),
                pid: None,
                process_name: None,
                tool: name.to_string(),
                duration_ms,
                ok: false,
                summary: None,
                error_code: Some(format!("{:?}", err.error_code)),
                message: Some(err.message.clone()),
                arguments: None,
                result: None,
            },
            Some(logged_args),
            Some(err.to_json_value()),
        ),
    }
    res
}

pub async fn handle_jsonrpc_payload(
    state: Arc<AppState>,
    registry: Arc<ToolRegistry>,
    payload: Value,
    toolset_override: Option<Vec<String>>,
) -> Option<Value> {
    match payload {
        Value::Array(items) => {
            if items.is_empty() {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32600, "message": "Invalid Request: empty batch" }
                }));
            }
            if items.len() > MAX_BATCH_COMMANDS {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32600, "message": format!("Invalid Request: batch exceeds {MAX_BATCH_COMMANDS} items") }
                }));
            }
            let mut responses = Vec::new();
            for item in items {
                if let Some(resp) = handle_jsonrpc_message(
                    state.clone(),
                    registry.clone(),
                    item,
                    toolset_override.clone(),
                )
                .await
                {
                    responses.push(resp);
                }
            }
            if responses.is_empty() {
                None
            } else {
                Some(Value::Array(responses))
            }
        }
        other => handle_jsonrpc_message(state, registry, other, toolset_override).await,
    }
}

pub async fn handle_jsonrpc_message(
    state: Arc<AppState>,
    registry: Arc<ToolRegistry>,
    msg: Value,
    toolset_override: Option<Vec<String>>,
) -> Option<Value> {
    if !msg.is_object() {
        return Some(json!({
            "jsonrpc": "2.0",
            "id": Value::Null,
            "error": { "code": -32600, "message": "Invalid Request: expected JSON object" }
        }));
    }

    let id = msg.get("id").cloned();
    let method_opt = msg.get("method").and_then(Value::as_str);
    let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

    let Some(method) = method_opt else {
        return Some(json!({
            "jsonrpc": "2.0",
            "id": id.unwrap_or(Value::Null),
            "error": { "code": -32600, "message": "Invalid Request: missing string 'method'" }
        }));
    };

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
            let toolset = toolset_override.unwrap_or_else(|| {
                state
                    .config
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .toolset
                    .clone()
            });
            let all_visible = registry.visible_tools(&toolset);
            let total = all_visible.len();
            let offset = params
                .get("cursor")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<usize>().ok())
                .or_else(|| params.get("offset").and_then(Value::as_u64).map(|v| v as usize))
                .unwrap_or(0);
            let limit = params
                .get("limit")
                .and_then(Value::as_u64)
                .map(|v| (v as usize).max(1));

            let page: Vec<Value> = match limit {
                Some(lim) => all_visible.into_iter().skip(offset).take(lim).collect(),
                None => all_visible.into_iter().skip(offset).collect(),
            };
            let next_offset = offset.saturating_add(page.len());
            let mut obj = json!({ "tools": page });
            if next_offset < total {
                obj["nextCursor"] = json!(next_offset.to_string());
            }
            Ok(obj)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_classify_engine_avoids_eac_substring_false_positives() {
        let benign = vec![
            "reach.dll".to_string(),
            "peace.dll".to_string(),
            "react.dll".to_string(),
            "queue4.dll".to_string(),
        ];
        let (engine, toolset, ac) = classify_engine_from_modules(&benign);
        assert_eq!(engine, "Native");
        assert_eq!(toolset, "reverse");
        assert!(ac.is_empty(), "benign DLL names must not trigger anti-cheat false positives");

        let eac = vec![
            "EasyAntiCheat_EOS.dll".to_string(),
            "GameAssembly.dll".to_string(),
        ];
        let (engine, toolset, ac) = classify_engine_from_modules(&eac);
        assert_eq!(engine, "Unity-IL2CPP");
        assert_eq!(toolset, "unity");
        assert_eq!(ac, vec!["EasyAntiCheat"]);
    }

    #[test]
    fn test_parse_hex_bytes_handles_prefixed_tokens_and_rejects_bad() {
        assert_eq!(parse_hex_bytes("90 90").unwrap(), vec![0x90, 0x90]);
        assert_eq!(parse_hex_bytes("0x90 0x90").unwrap(), vec![0x90, 0x90]);
        assert_eq!(parse_hex_bytes("0xDE, 0xAD, 0xBE, 0xEF").unwrap(), vec![0xDE, 0xAD, 0xBE, 0xEF]);
        assert!(parse_hex_bytes("").is_err());
        assert!(parse_hex_bytes("9").is_err());
        assert!(parse_hex_bytes("ZZ").is_err());
    }
}
