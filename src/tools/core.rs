use crate::error::{ErrorCode, ToolError, ToolResult};
use crate::kb::detect_process_fingerprint;
use crate::mcp::{ToolDef, ToolRegistry};
use crate::policy::Tier;
use crate::state::AppState;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

pub async fn handle_bridge_status(state: Arc<AppState>) -> ToolResult<Value> {
    let cfg = state
        .config
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let pid = state.memory.attached_pid();
    let active_port = state.active_port();
    let game_id = state.kb.active_game_id(state.memory.as_ref());
    let kb_data = state.kb.load_game(&game_id).unwrap_or_default();
    let kb_structs_count = kb_data.structs.len();
    let kb_symbols_count = kb_data.symbols.len();
    let kb_notes_count = kb_data.notes.len();
    let kb_hint = if kb_structs_count + kb_symbols_count + kb_notes_count > 0 {
        Some(format!(
            "Knowledge Base has {kb_structs_count} struct(s), {kb_symbols_count} symbol(s), and {kb_notes_count} note(s) for '{game_id}'. Call kb_get_summary or kb_resolve_symbols first."
        ))
    } else {
        None
    };
    let (_, jobs_total) = state.jobs.list_jobs(0, 1);
    let (_, patches_total) = state.journal.list_patches(0, 1);

    Ok(json!({
        "success": true,
        "version": env!("CARGO_PKG_VERSION"),
        "author": "XoRLiO",
        "website": "https://xorlio.net",
        "port": active_port,
        "profile": cfg.profile,
        "toolset": cfg.toolset,
        "allow_shell": cfg.allow_shell,
        "attached_pid": pid,
        "is_64bit": state.memory.is_64bit(),
        "mcp_url": format!("http://127.0.0.1:{active_port}/mcp"),
        "kb_game_id": game_id,
        "kb_structs_count": kb_structs_count,
        "kb_symbols_count": kb_symbols_count,
        "kb_notes_count": kb_notes_count,
        "kb_hint": kb_hint,
        "jobs_count": jobs_total,
        "patches_count": patches_total,
    }))
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ProcessEntry {
    pub pid: u32,
    pub parent_pid: u32,
    pub threads: u32,
    pub name: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ModuleEntry {
    pub name: String,
    pub path: String,
    pub base: u64,
    pub base_hex: String,
    pub size: usize,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ThreadEntry {
    pub tid: u32,
    pub owner_pid: u32,
    pub base_priority: i32,
}

pub fn list_processes_win32() -> Vec<ProcessEntry> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    let mut out = Vec::new();
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return out;
    }
    let mut pe: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    if unsafe { Process32FirstW(snap, &mut pe) } != 0 {
        loop {
            let end = pe
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(pe.szExeFile.len());
            out.push(ProcessEntry {
                pid: pe.th32ProcessID,
                parent_pid: pe.th32ParentProcessID,
                threads: pe.cntThreads,
                name: String::from_utf16_lossy(&pe.szExeFile[..end]),
            });
            if unsafe { Process32NextW(snap, &mut pe) } == 0 {
                break;
            }
        }
    }
    unsafe { CloseHandle(snap) };
    out
}

pub fn list_modules_win32(pid: u32) -> Vec<ModuleEntry> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW, TH32CS_SNAPMODULE,
        TH32CS_SNAPMODULE32,
    };
    let mut out = Vec::new();
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return out;
    }
    let mut me: MODULEENTRY32W = unsafe { std::mem::zeroed() };
    me.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;
    if unsafe { Module32FirstW(snap, &mut me) } != 0 {
        loop {
            let n_end = me
                .szModule
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(me.szModule.len());
            let p_end = me
                .szExePath
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(me.szExePath.len());
            let base = me.modBaseAddr as usize as u64;
            out.push(ModuleEntry {
                name: String::from_utf16_lossy(&me.szModule[..n_end]),
                path: String::from_utf16_lossy(&me.szExePath[..p_end]),
                base,
                base_hex: format!("0x{base:X}"),
                size: me.modBaseSize as usize,
            });
            if unsafe { Module32NextW(snap, &mut me) } == 0 {
                break;
            }
        }
    }
    unsafe { CloseHandle(snap) };
    out
}

pub fn list_threads_win32(pid: u32) -> Vec<ThreadEntry> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
    };
    let mut out = Vec::new();
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return out;
    }
    let mut te: THREADENTRY32 = unsafe { std::mem::zeroed() };
    te.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
    if unsafe { Thread32First(snap, &mut te) } != 0 {
        loop {
            if te.th32OwnerProcessID == pid {
                out.push(ThreadEntry {
                    tid: te.th32ThreadID,
                    owner_pid: te.th32OwnerProcessID,
                    base_priority: te.tpBasePri,
                });
            }
            if unsafe { Thread32Next(snap, &mut te) } == 0 {
                break;
            }
        }
    }
    unsafe { CloseHandle(snap) };
    out
}

pub fn register_core_tools(reg: &mut ToolRegistry) {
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
        description: "Return bridge status, active profile, toolset, attached process, and Game KB hint.",
        input_schema: json!({ "type": "object", "properties": {} }),
        handler: Arc::new(|state, _| Box::pin(handle_bridge_status(state))),
    });

    reg.register(ToolDef {
        name: "policy_info",
        group: "core",
        tier: Tier::Readonly,
        description: "Return active security profile, allow_shell flag, and toolset presets.",
        input_schema: json!({ "type": "object", "properties": {} }),
        handler: Arc::new(|state, _| {
            Box::pin(async move {
                let cfg = state
                    .config
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                Ok(json!({
                    "success": true,
                    "profile": cfg.profile,
                    "allow_shell": cfg.allow_shell,
                    "toolset": cfg.toolset,
                    "auth_enabled": cfg.auth_token.as_deref().is_some_and(|s| !s.is_empty()),
                    "presets": ["minimal", "reverse", "unity", "unreal", "all"],
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "get_process_list",
        group: "core",
        tier: Tier::Readonly,
        description: "List running Windows processes with optional name filter and pagination.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "filter": { "type": "string" },
                "offset": { "type": "integer", "minimum": 0 },
                "limit": { "type": "integer", "minimum": 1, "maximum": 500 }
            }
        }),
        handler: Arc::new(|_state, args| {
            Box::pin(async move {
                let filter = args
                    .get("filter")
                    .and_then(Value::as_str)
                    .map(|s| s.to_ascii_lowercase());
                let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(100)
                    .clamp(1, 500) as usize;

                let mut procs = tokio::task::spawn_blocking(list_processes_win32)
                    .await
                    .unwrap_or_default();
                if let Some(f) = filter {
                    procs.retain(|p| p.name.to_ascii_lowercase().contains(&f));
                }
                let total = procs.len();
                let page: Vec<_> = procs.into_iter().skip(offset).take(limit).collect();
                let returned = page.len();
                Ok(json!({
                    "success": true,
                    "offset": offset,
                    "limit": limit,
                    "total": total,
                    "returned": returned,
                    "processes": page,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "get_process_info",
        group: "core",
        tier: Tier::Readonly,
        description: "Return detailed info (PID, architecture, PE fingerprint, module count) for the attached process.",
        input_schema: json!({ "type": "object", "properties": {} }),
        handler: Arc::new(|state, _| {
            Box::pin(async move {
                let Some(pid) = state.memory.attached_pid() else {
                    return Err(ToolError::with_hint(
                        ErrorCode::NoProcess,
                        "No process attached in Cheat Engine",
                        "Call open_process first",
                    ));
                };
                let is_64 = state.memory.is_64bit();
                let mem = state.memory.clone();
                let (fp, mods) = tokio::task::spawn_blocking(move || {
                    (detect_process_fingerprint(mem.as_ref()), list_modules_win32(pid))
                })
                .await
                .unwrap_or_default();
                let main_module = mods.first().cloned();
                Ok(json!({
                    "success": true,
                    "pid": pid,
                    "is_64bit": is_64,
                    "pointer_size": if is_64 { 8 } else { 4 },
                    "fingerprint": fp,
                    "module_count": mods.len(),
                    "main_module": main_module,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "open_process",
        group: "core",
        tier: Tier::Analysis,
        description: "Attach Cheat Engine to a target process by PID or executable name.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "process": { "type": ["integer", "string"], "description": "PID or executable name (e.g. \"game.exe\")" }
            },
            "required": ["process"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let target = args
                    .get("process")
                    .or_else(|| args.get("pid"))
                    .or_else(|| args.get("name"))
                    .cloned()
                    .ok_or_else(|| {
                        ToolError::new(ErrorCode::InvalidParams, "Missing 'process' parameter")
                    })?;
                let res = state
                    .lua
                    .call("open_process", json!({ "process": target }), Duration::from_secs(15))
                    .await?;
                state.poll_pid_change();
                Ok(res)
            })
        }),
    });

    reg.register(ToolDef {
        name: "enum_modules",
        group: "core",
        tier: Tier::Readonly,
        description: "Enumerate loaded modules of the attached process with optional filter and pagination.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "filter": { "type": "string" },
                "offset": { "type": "integer", "minimum": 0 },
                "limit": { "type": "integer", "minimum": 1, "maximum": 500 }
            }
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let Some(pid) = state.memory.attached_pid() else {
                    return Err(ToolError::with_hint(
                        ErrorCode::NoProcess,
                        "No process attached",
                        "Call open_process first",
                    ));
                };
                let filter = args
                    .get("filter")
                    .and_then(Value::as_str)
                    .map(|s| s.to_ascii_lowercase());
                let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(100)
                    .clamp(1, 500) as usize;

                let mut mods = tokio::task::spawn_blocking(move || list_modules_win32(pid))
                    .await
                    .unwrap_or_default();
                if let Some(f) = filter {
                    mods.retain(|m| m.name.to_ascii_lowercase().contains(&f));
                }
                let total = mods.len();
                let page: Vec<_> = mods.into_iter().skip(offset).take(limit).collect();
                let returned = page.len();
                Ok(json!({
                    "success": true,
                    "pid": pid,
                    "offset": offset,
                    "limit": limit,
                    "total": total,
                    "returned": returned,
                    "modules": page,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "get_thread_list",
        group: "core",
        tier: Tier::Readonly,
        description: "Enumerate threads belonging to the attached process.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "offset": { "type": "integer", "minimum": 0 },
                "limit": { "type": "integer", "minimum": 1, "maximum": 500 }
            }
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let Some(pid) = state.memory.attached_pid() else {
                    return Err(ToolError::with_hint(
                        ErrorCode::NoProcess,
                        "No process attached",
                        "Call open_process first",
                    ));
                };
                let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(100)
                    .clamp(1, 500) as usize;

                let threads = tokio::task::spawn_blocking(move || list_threads_win32(pid))
                    .await
                    .unwrap_or_default();
                let total = threads.len();
                let page: Vec<_> = threads.into_iter().skip(offset).take(limit).collect();
                let returned = page.len();
                Ok(json!({
                    "success": true,
                    "pid": pid,
                    "offset": offset,
                    "limit": limit,
                    "total": total,
                    "returned": returned,
                    "threads": page,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "enum_memory_regions",
        group: "core",
        tier: Tier::Readonly,
        description: "Query virtual memory regions of the attached process with pagination.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "readable_only": { "type": "boolean" },
                "offset": { "type": "integer", "minimum": 0 },
                "limit": { "type": "integer", "minimum": 1, "maximum": 500 }
            }
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let readable_only = args
                    .get("readable_only")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(100)
                    .clamp(1, 500) as usize;

                let regions = if readable_only {
                    state.memory.readable_regions()?
                } else {
                    state.memory.query_regions()?
                };
                let total = regions.len();
                let page: Vec<Value> = regions
                    .into_iter()
                    .skip(offset)
                    .take(limit)
                    .map(|r| {
                        json!({
                            "base": format!("0x{:X}", r.base),
                            "size": r.size,
                            "state": format!("0x{:X}", r.state),
                            "protect": format!("0x{:X}", r.protect),
                            "safe_readable": r.is_safe_readable(),
                        })
                    })
                    .collect();
                let returned = page.len();
                Ok(json!({
                    "success": true,
                    "offset": offset,
                    "limit": limit,
                    "total": total,
                    "returned": returned,
                    "regions": page,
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

    reg.register(ToolDef {
        name: "start_job",
        group: "core",
        tier: Tier::Analysis,
        description: "Start a background async job (supported kinds: aob_scan, aob_scan_module, echo).",
        input_schema: json!({
            "type": "object",
            "properties": {
                "kind": { "type": "string", "enum": ["aob_scan", "aob_scan_module", "echo"] },
                "params": { "type": "object" }
            },
            "required": ["kind"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let kind = args
                    .get("kind")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'kind'"))?
                    .to_string();
                let params = args.get("params").cloned().unwrap_or_else(|| json!({}));
                let pid = state.memory.attached_pid();
                let st = state.clone();
                let kind_c = kind.clone();
                let summary = state.jobs.start_job(kind, pid, move |ctx| async move {
                    match kind_c.as_str() {
                        "aob_scan" => {
                            let pat_str = params
                                .get("pattern")
                                .and_then(Value::as_str)
                                .ok_or_else(|| {
                                    ToolError::new(ErrorCode::InvalidParams, "Missing 'pattern'")
                                })?;
                            let max_hits = params
                                .get("limit")
                                .and_then(Value::as_u64)
                                .unwrap_or(10_000)
                                .clamp(1, 50_000) as usize;
                            let pat = crate::kb::parse_aob_pattern(pat_str)?;
                            let regions = st.memory.readable_regions()?;
                            let total_r = regions.len().max(1);
                            let mut hits: Vec<Value> = Vec::new();
                            for (idx, reg) in regions.iter().enumerate() {
                                if ctx.token.is_cancelled() || hits.len() >= max_hits {
                                    break;
                                }
                                ctx.set_progress(
                                    idx as f32 / total_r as f32,
                                    format!("scanning region {}/{}", idx + 1, total_r),
                                );
                                let rem = max_hits.saturating_sub(hits.len());
                                for va in crate::tools::scanner::scan_range_aob(
                                    st.memory.as_ref(),
                                    reg.base,
                                    reg.size,
                                    &pat,
                                    rem,
                                ) {
                                    hits.push(json!({ "address": format!("0x{va:X}") }));
                                }
                            }
                            let count = hits.len();
                            Ok((hits, Some(json!({ "matches": count }))))
                        }
                        "aob_scan_module" => {
                            let mod_name = params
                                .get("module")
                                .and_then(Value::as_str)
                                .ok_or_else(|| {
                                    ToolError::new(ErrorCode::InvalidParams, "Missing 'module'")
                                })?
                                .to_string();
                            let pat_str = params
                                .get("pattern")
                                .and_then(Value::as_str)
                                .ok_or_else(|| {
                                    ToolError::new(ErrorCode::InvalidParams, "Missing 'pattern'")
                                })?;
                            let max_hits = params
                                .get("limit")
                                .and_then(Value::as_u64)
                                .unwrap_or(10_000)
                                .clamp(1, 50_000) as usize;
                            let pat = crate::kb::parse_aob_pattern(pat_str)?;
                            let Some(cur_pid) = st.memory.attached_pid() else {
                                return Err(ToolError::with_hint(
                                    ErrorCode::NoProcess,
                                    "No process attached",
                                    "Call open_process first",
                                ));
                            };
                            let mods = tokio::task::spawn_blocking(move || list_modules_win32(cur_pid))
                                .await
                                .unwrap_or_default();
                            let want = mod_name.to_ascii_lowercase();
                            let Some(m) = mods
                                .into_iter()
                                .find(|m| m.name.to_ascii_lowercase() == want)
                            else {
                                return Err(ToolError::with_hint(
                                    ErrorCode::NotFound,
                                    format!("Module '{mod_name}' not found"),
                                    "Call enum_modules to list loaded module names",
                                ));
                            };
                            let chunk_size = 4 * 1024 * 1024usize;
                            let overlap = pat.len().saturating_sub(1);
                            let total = m.size.max(1);
                            let mut offset = 0usize;
                            let mut hits: Vec<Value> = Vec::new();
                            while offset < m.size && hits.len() < max_hits {
                                if ctx.token.is_cancelled() {
                                    break;
                                }
                                ctx.set_progress(
                                    (offset as f32 / total as f32).min(0.99),
                                    format!("scanning {} ({}/{} bytes)", m.name, offset, m.size),
                                );
                                let len = (m.size - offset).min(chunk_size);
                                if let Ok(buf) = st.memory.read_bytes(m.base + offset as u64, len) {
                                    let rem = max_hits.saturating_sub(hits.len());
                                    for rel in crate::tools::scanner::aob_scan_buffer(&buf, &pat, rem) {
                                        let va = m.base + offset as u64 + rel as u64;
                                        let rva = va - m.base;
                                        let addr_s = format!("0x{va:X}");
                                        if hits.last().and_then(|v| v.get("address")).and_then(Value::as_str) != Some(addr_s.as_str()) {
                                            hits.push(json!({
                                                "address": addr_s,
                                                "rva": format!("0x{rva:X}"),
                                                "module": m.name,
                                            }));
                                        }
                                    }
                                }
                                if offset + len >= m.size {
                                    break;
                                }
                                offset += len.saturating_sub(overlap).max(1);
                            }
                            let count = hits.len();
                            Ok((
                                hits,
                                Some(json!({
                                    "module": m.name,
                                    "base": format!("0x{:X}", m.base),
                                    "size": m.size,
                                    "matches": count,
                                })),
                            ))
                        }
                        "echo" => {
                            ctx.set_progress(1.0, "done");
                            Ok((vec![params], Some(json!({ "echoed": true }))))
                        }
                        other => Err(ToolError::with_hint(
                            ErrorCode::InvalidParams,
                            format!("Unsupported background job kind '{other}'"),
                            "Use kind 'aob_scan', 'aob_scan_module', or 'echo'",
                        )),
                    }
                })?;
                Ok(json!({ "success": true, "job": summary }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "get_job",
        group: "core",
        tier: Tier::Readonly,
        description: "Get status and progress of an async job by ID.",
        input_schema: json!({
            "type": "object",
            "properties": { "id": { "type": "string" } },
            "required": ["id"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let id = args
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'id'"))?;
                let job = state.jobs.get_job(id)?;
                Ok(json!({ "success": true, "job": job }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "wait_for_job",
        group: "core",
        tier: Tier::Readonly,
        description: "Wait up to timeout_ms for an async job to finish.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "id": { "type": "string" },
                "timeout_ms": { "type": "integer", "minimum": 50, "maximum": 120000 }
            },
            "required": ["id"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let id = args
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'id'"))?;
                let timeout_ms = args
                    .get("timeout_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or(15_000)
                    .clamp(50, 120_000);
                let job = state
                    .jobs
                    .wait_for_job(id, Duration::from_millis(timeout_ms))
                    .await?;
                Ok(json!({ "success": true, "job": job }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "get_job_result",
        group: "core",
        tier: Tier::Readonly,
        description: "Retrieve paginated result items of an async job.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "id": { "type": "string" },
                "offset": { "type": "integer", "minimum": 0 },
                "limit": { "type": "integer", "minimum": 1, "maximum": 1000 }
            },
            "required": ["id"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let id = args
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'id'"))?;
                let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
                let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize;
                let page = state.jobs.get_job_result(id, offset, limit)?;
                Ok(json!({
                    "success": true,
                    "id": page.id,
                    "status": page.status,
                    "offset": page.offset,
                    "limit": page.limit,
                    "total": page.total,
                    "returned": page.returned,
                    "items": page.items,
                    "summary": page.summary,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "cancel_job",
        group: "core",
        tier: Tier::Analysis,
        description: "Cancel a running async job by ID.",
        input_schema: json!({
            "type": "object",
            "properties": { "id": { "type": "string" } },
            "required": ["id"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let id = args
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'id'"))?;
                let job = state.jobs.cancel_job(id)?;
                Ok(json!({ "success": true, "job": job }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "list_jobs",
        group: "core",
        tier: Tier::Readonly,
        description: "List active and recent async jobs with pagination.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "offset": { "type": "integer", "minimum": 0 },
                "limit": { "type": "integer", "minimum": 1, "maximum": 500 }
            }
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
                let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(50) as usize;
                let (items, total) = state.jobs.list_jobs(offset, limit);
                let returned = items.len();
                Ok(json!({
                    "success": true,
                    "offset": offset,
                    "limit": limit,
                    "total": total,
                    "returned": returned,
                    "jobs": items,
                }))
            })
        }),
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ce_sdk::memory_backend::MockMemoryBackend;
    use crate::config::Config;
    use crate::kb::{KbField, KbStruct, KbSymbol};
    use crate::lua_bridge::MockLuaExecutor;

    #[tokio::test]
    async fn test_bridge_status_includes_kb_hint_when_game_known() {
        let dir = std::env::temp_dir().join(format!("ce_mcp_core_{}", uuid::Uuid::new_v4()));
        let mem = Arc::new(MockMemoryBackend::new(Some(777), true));
        let lua = Arc::new(MockLuaExecutor::new());
        let state = AppState::new(Config::default(), dir.join("config.json"), mem, lua);

        state.kb.set_active_game_id(Some("my_rpg".into()));
        state
            .kb
            .save_struct(
                "my_rpg",
                KbStruct {
                    name: "Player".into(),
                    description: None,
                    fields: vec![KbField {
                        name: "hp".into(),
                        field_type: "f32".into(),
                        offset: 0x10,
                        size: None,
                        comment: None,
                    }],
                    updated_ms: 1,
                },
            )
            .unwrap();
        state
            .kb
            .save_symbol(
                "my_rpg",
                KbSymbol {
                    name: "CalcDamage".into(),
                    category: None,
                    module: None,
                    rva: Some(0x1000),
                    aob: None,
                    pointer_chain: vec![],
                    calling_convention: None,
                    note: None,
                    aa_script: None,
                    updated_ms: 1,
                },
            )
            .unwrap();

        let status = handle_bridge_status(state).await.expect("bridge_status");
        assert_eq!(status["kb_game_id"], "my_rpg");
        assert_eq!(status["kb_structs_count"], 1);
        assert_eq!(status["kb_symbols_count"], 1);
        assert!(status["kb_hint"].as_str().unwrap().contains("my_rpg"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
