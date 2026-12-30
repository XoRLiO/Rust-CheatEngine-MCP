use crate::error::{ErrorCode, ToolError, ToolResult};
use crate::jobs::CancellationToken;
use crate::lua_bridge::LuaExecutor;
use crate::mcp::{ToolDef, ToolRegistry, parse_address_arg};
use crate::policy::Tier;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const MAX_HARDWARE_BREAKPOINTS: usize = 4;
pub const DEFAULT_BREAK_WATCHDOG_MS: u64 = 30_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BreakpointMode {
    Trace,
    Break,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BreakpointMethod {
    Hardware,
    Software,
    PageException,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BreakpointSpec {
    pub address: u64,
    pub size: u32,
    pub trigger: String,
    pub mode: BreakpointMode,
    pub method: BreakpointMethod,
    pub watchdog_ms: u64,
}

struct ActiveBreakpoint {
    spec: BreakpointSpec,
    watchdog_cancel: Option<CancellationToken>,
}

#[derive(Default)]
pub struct DebugManager {
    breakpoints: Mutex<BTreeMap<u64, ActiveBreakpoint>>,
    halted: AtomicBool,
}

impl DebugManager {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn mark_halted(&self, halted: bool) {
        self.halted.store(halted, Ordering::Release);
    }

    pub fn is_halted(&self) -> bool {
        self.halted.load(Ordering::Acquire)
    }

    pub fn has_active_or_halted(&self) -> bool {
        self.is_halted()
            || !self
                .breakpoints
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
    }

    pub fn active_addresses(&self) -> Vec<u64> {
        self.breakpoints
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .copied()
            .collect()
    }

    pub fn clear_tracking_and_cancel_watchdogs(&self) -> (Vec<u64>, bool) {
        let mut bps = self.breakpoints.lock().unwrap_or_else(|e| e.into_inner());
        let mut addrs = Vec::with_capacity(bps.len());
        let mut had_break = self.halted.swap(false, Ordering::AcqRel);
        for (addr, entry) in std::mem::take(&mut *bps) {
            if let Some(tok) = entry.watchdog_cancel {
                tok.cancel();
            }
            if entry.spec.mode == BreakpointMode::Break {
                had_break = true;
            }
            addrs.push(addr);
        }
        (addrs, had_break)
    }

    pub fn list_active(&self) -> Vec<BreakpointSpec> {
        self.breakpoints
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|e| e.spec.clone())
            .collect()
    }

    pub async fn set_breakpoint(
        self: &Arc<Self>,
        lua: Arc<dyn LuaExecutor>,
        spec: BreakpointSpec,
    ) -> ToolResult<Value> {
        // Enforce x86/x64 4-slot hardware breakpoint limit (DR0-DR3)
        {
            let bps = self.breakpoints.lock().unwrap_or_else(|e| e.into_inner());
            if spec.method == BreakpointMethod::Hardware && !bps.contains_key(&spec.address) {
                let hw_count = bps
                    .values()
                    .filter(|e| e.spec.method == BreakpointMethod::Hardware)
                    .count();
                if hw_count >= MAX_HARDWARE_BREAKPOINTS {
                    return Err(ToolError::with_hint(
                        ErrorCode::ResourceExhausted,
                        format!(
                            "All {MAX_HARDWARE_BREAKPOINTS} hardware debug register slots (DR0-DR3) are in use"
                        ),
                        "Use method='software' (INT3) or remove an existing hardware breakpoint via remove_breakpoint",
                    ));
                }
            }
        }

        let res = lua
            .call(
                "debug_setBreakpoint",
                json!({
                    "address": format!("0x{:X}", spec.address),
                    "size": spec.size,
                    "trigger": spec.trigger,
                    "mode": spec.mode,
                    "method": spec.method,
                }),
                Duration::from_secs(10),
            )
            .await?;

        let watchdog_cancel = if spec.mode == BreakpointMode::Break {
            let token = CancellationToken::new();
            let tok_c = token.clone();
            let mgr = self.clone();
            let lua_c = lua.clone();
            let addr = spec.address;
            let wd_ms = spec.watchdog_ms.clamp(10, 300_000);

            tokio::spawn(async move {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(wd_ms)) => {
                        // Watchdog triggered: ALWAYS remove breakpoint FIRST, then debug_continue!
                        {
                            let mut bps = mgr.breakpoints.lock().unwrap_or_else(|e| e.into_inner());
                            bps.remove(&addr);
                        }
                        let _ = lua_c
                            .call(
                                "debug_removeBreakpoint",
                                json!({ "address": format!("0x{addr:X}") }),
                                Duration::from_secs(5),
                            )
                            .await;
                        let _ = lua_c
                            .call(
                                "debug_continue",
                                json!({ "option": "run" }),
                                Duration::from_secs(5),
                            )
                            .await;
                        mgr.mark_halted(false);
                    }
                    _ = tok_c.cancelled() => {}
                }
            });
            Some(token)
        } else {
            None
        };

        let mut bps = self.breakpoints.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(prev) = bps.insert(
            spec.address,
            ActiveBreakpoint {
                spec: spec.clone(),
                watchdog_cancel,
            },
        ) && let Some(old_tok) = prev.watchdog_cancel
        {
            old_tok.cancel();
        }

        Ok(json!({
            "success": true,
            "address": format!("0x{:X}", spec.address),
            "mode": spec.mode,
            "method": spec.method,
            "watchdog_ms": if spec.mode == BreakpointMode::Break { Some(spec.watchdog_ms) } else { None },
            "lua": res,
        }))
    }

    pub async fn remove_breakpoint(
        &self,
        lua: Arc<dyn LuaExecutor>,
        address: u64,
    ) -> ToolResult<Value> {
        {
            let mut bps = self.breakpoints.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(prev) = bps.remove(&address)
                && let Some(tok) = prev.watchdog_cancel
            {
                tok.cancel();
            }
        }
        lua.call(
            "debug_removeBreakpoint",
            json!({ "address": format!("0x{address:X}") }),
            Duration::from_secs(10),
        )
        .await
    }

    /// Removes all MCP-managed breakpoints FIRST and then issues `debug_continue` if any
    /// break-mode breakpoint was armed or the target was halted.
    pub async fn cleanup_all(&self, lua: Arc<dyn LuaExecutor>) -> ToolResult<usize> {
        let (addrs, should_continue) = self.clear_tracking_and_cancel_watchdogs();
        let count = addrs.len();
        for addr in addrs {
            let _ = lua
                .call(
                    "debug_removeBreakpoint",
                    json!({ "address": format!("0x{addr:X}") }),
                    Duration::from_secs(5),
                )
                .await;
        }
        if should_continue {
            let _ = lua
                .call(
                    "debug_continue",
                    json!({ "option": "run" }),
                    Duration::from_secs(5),
                )
                .await;
        }
        Ok(count)
    }
}

fn parse_bp_mode(args: &Value) -> BreakpointMode {
    match args
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("trace")
        .to_ascii_lowercase()
        .as_str()
    {
        "break" => BreakpointMode::Break,
        _ => BreakpointMode::Trace,
    }
}

fn parse_bp_method(args: &Value) -> BreakpointMethod {
    match args
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("hardware")
        .to_ascii_lowercase()
        .as_str()
    {
        "software" | "int3" => BreakpointMethod::Software,
        "page" | "page_exception" | "pageexception" => BreakpointMethod::PageException,
        _ => BreakpointMethod::Hardware,
    }
}

pub fn register_debug_tools(reg: &mut ToolRegistry) {
    reg.register(ToolDef {
        name: "debug_process",
        group: "debug",
        tier: Tier::Full,
        description: "Attach Cheat Engine's debugger to the currently opened process.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "interface": { "type": "integer", "description": "0=default, 1=Windows, 2=VEH, 3=Kernel" }
            }
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                state
                    .lua
                    .call("debug_process", args, Duration::from_secs(15))
                    .await
            })
        }),
    });

    reg.register(ToolDef {
        name: "debug_detach",
        group: "debug",
        tier: Tier::Full,
        description: "Safely clear breakpoints, resume if halted, and detach the debugger.",
        input_schema: json!({ "type": "object", "properties": {} }),
        handler: Arc::new(|state, _| {
            Box::pin(async move {
                let removed = state.debug.cleanup_all(state.lua.clone()).await.unwrap_or(0);
                let res = state
                    .lua
                    .call("debug_detach", json!({}), Duration::from_secs(10))
                    .await?;
                Ok(json!({ "success": true, "removed_breakpoints": removed, "lua": res }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "set_breakpoint",
        group: "debug",
        tier: Tier::Full,
        description: "Set an execution breakpoint (mode='trace' never freezes; mode='break' enforces a mandatory auto-resume watchdog).",
        input_schema: json!({
            "type": "object",
            "properties": {
                "address": { "type": "string" },
                "mode": { "type": "string", "enum": ["trace", "break"] },
                "method": { "type": "string", "enum": ["hardware", "software", "page_exception"] },
                "watchdog_ms": { "type": "integer", "minimum": 50, "maximum": 300000 }
            },
            "required": ["address"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let addr = parse_address_arg(&args, "address")?;
                let mode = parse_bp_mode(&args);
                let method = parse_bp_method(&args);
                let watchdog_ms = args
                    .get("watchdog_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or(DEFAULT_BREAK_WATCHDOG_MS);
                state
                    .debug
                    .set_breakpoint(
                        state.lua.clone(),
                        BreakpointSpec {
                            address: addr,
                            size: 1,
                            trigger: "execute".into(),
                            mode,
                            method,
                            watchdog_ms,
                        },
                    )
                    .await
            })
        }),
    });

    reg.register(ToolDef {
        name: "set_data_breakpoint",
        group: "debug",
        tier: Tier::Full,
        description: "Set a hardware data watchpoint (write or access) with DR0-DR3 slot tracking and mandatory break watchdog.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "address": { "type": "string" },
                "size": { "type": "integer", "enum": [1, 2, 4, 8] },
                "trigger": { "type": "string", "enum": ["write", "access"] },
                "mode": { "type": "string", "enum": ["trace", "break"] },
                "watchdog_ms": { "type": "integer", "minimum": 50, "maximum": 300000 }
            },
            "required": ["address"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let addr = parse_address_arg(&args, "address")?;
                let size = args.get("size").and_then(Value::as_u64).unwrap_or(4) as u32;
                let trigger = args
                    .get("trigger")
                    .and_then(Value::as_str)
                    .unwrap_or("write")
                    .to_string();
                let mode = parse_bp_mode(&args);
                let watchdog_ms = args
                    .get("watchdog_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or(DEFAULT_BREAK_WATCHDOG_MS);
                state
                    .debug
                    .set_breakpoint(
                        state.lua.clone(),
                        BreakpointSpec {
                            address: addr,
                            size,
                            trigger,
                            mode,
                            method: BreakpointMethod::Hardware,
                            watchdog_ms,
                        },
                    )
                    .await
            })
        }),
    });

    reg.register(ToolDef {
        name: "remove_breakpoint",
        group: "debug",
        tier: Tier::Full,
        description: "Remove a breakpoint at an address and cancel its watchdog.",
        input_schema: json!({
            "type": "object",
            "properties": { "address": { "type": "string" } },
            "required": ["address"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let addr = parse_address_arg(&args, "address")?;
                state.debug.remove_breakpoint(state.lua.clone(), addr).await
            })
        }),
    });

    reg.register(ToolDef {
        name: "clear_all_breakpoints",
        group: "debug",
        tier: Tier::Full,
        description: "Remove all MCP breakpoints and resume target execution if halted.",
        input_schema: json!({ "type": "object", "properties": {} }),
        handler: Arc::new(|state, _| {
            Box::pin(async move {
                let count = state.debug.cleanup_all(state.lua.clone()).await?;
                Ok(json!({ "success": true, "removed": count }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "list_breakpoints",
        group: "debug",
        tier: Tier::Readonly,
        description: "List active MCP breakpoints and hardware slot usage (DR0-DR3).",
        input_schema: json!({ "type": "object", "properties": {} }),
        handler: Arc::new(|state, _| {
            Box::pin(async move {
                let bps = state.debug.list_active();
                let hw_used = bps
                    .iter()
                    .filter(|b| b.method == BreakpointMethod::Hardware)
                    .count();
                Ok(json!({
                    "success": true,
                    "count": bps.len(),
                    "hardware_slots_used": hw_used,
                    "hardware_slots_max": MAX_HARDWARE_BREAKPOINTS,
                    "breakpoints": bps.into_iter().map(|b| json!({
                        "address": format!("0x{:X}", b.address),
                        "size": b.size,
                        "trigger": b.trigger,
                        "mode": b.mode,
                        "method": b.method,
                        "watchdog_ms": b.watchdog_ms,
                    })).collect::<Vec<_>>(),
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "get_breakpoint_hits",
        group: "debug",
        tier: Tier::Readonly,
        description: "Retrieve recorded hit entries (RIP, registers, count) from trace-mode breakpoints.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "address": { "type": "string" },
                "clear": { "type": "boolean" }
            }
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                state
                    .lua
                    .call("debug_getBreakpointHits", args, Duration::from_secs(10))
                    .await
            })
        }),
    });

    reg.register(ToolDef {
        name: "get_halted_state",
        group: "debug",
        tier: Tier::Readonly,
        description: "Check whether the debugger is currently paused at a breakpoint.",
        input_schema: json!({ "type": "object", "properties": {} }),
        handler: Arc::new(|state, _| {
            Box::pin(async move {
                state
                    .lua
                    .call("debug_getHaltedState", json!({}), Duration::from_secs(5))
                    .await
            })
        }),
    });

    reg.register(ToolDef {
        name: "debug_continue",
        group: "debug",
        tier: Tier::Full,
        description: "Continue or single-step target execution from a halted breakpoint.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "option": { "type": "string", "enum": ["run", "step_into", "step_over", "step_out"] }
            }
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let res = state
                    .lua
                    .call("debug_continue", args, Duration::from_secs(10))
                    .await?;
                state.debug.mark_halted(false);
                Ok(res)
            })
        }),
    });

    reg.register(ToolDef {
        name: "debug_get_context",
        group: "debug",
        tier: Tier::Readonly,
        description: "Read CPU register context (RAX..R15, RIP, RSP, EFLAGS) while halted at a breakpoint.",
        input_schema: json!({ "type": "object", "properties": {} }),
        handler: Arc::new(|state, _| {
            Box::pin(async move {
                state
                    .lua
                    .call("debug_getContext", json!({}), Duration::from_secs(5))
                    .await
            })
        }),
    });

    reg.register(ToolDef {
        name: "debug_set_context",
        group: "debug",
        tier: Tier::Full,
        description: "Modify CPU register values while halted at a breakpoint.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "registers": { "type": "object" }
            },
            "required": ["registers"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                state
                    .lua
                    .call("debug_setContext", args, Duration::from_secs(5))
                    .await
            })
        }),
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lua_bridge::MockLuaExecutor;

    #[tokio::test]
    async fn test_break_mode_watchdog_removes_bp_before_continue() {
        let mgr = DebugManager::new();
        let lua = Arc::new(MockLuaExecutor::new());
        lua.on("debug_setBreakpoint", |_| Ok(json!({ "success": true })));
        lua.on("debug_removeBreakpoint", |_| Ok(json!({ "success": true })));
        lua.on("debug_continue", |_| Ok(json!({ "success": true })));

        mgr.set_breakpoint(
            lua.clone(),
            BreakpointSpec {
                address: 0x0001_4000_1234,
                size: 1,
                trigger: "execute".into(),
                mode: BreakpointMode::Break,
                method: BreakpointMethod::Hardware,
                watchdog_ms: 50,
            },
        )
        .await
        .expect("set_breakpoint");

        tokio::time::sleep(Duration::from_millis(120)).await;

        let calls: Vec<String> = lua.recorded_calls().into_iter().map(|(m, _)| m).collect();
        let rem_pos = calls
            .iter()
            .position(|m| m == "debug_removeBreakpoint")
            .expect("watchdog must call debug_removeBreakpoint");
        let cont_pos = calls
            .iter()
            .position(|m| m == "debug_continue")
            .expect("watchdog must call debug_continue");
        assert!(
            rem_pos < cont_pos,
            "debug_removeBreakpoint MUST run before debug_continue; got {:?}",
            calls
        );
    }

    #[tokio::test]
    async fn test_hw_breakpoint_enforces_4_slot_limit() {
        let mgr = DebugManager::new();
        let lua = Arc::new(MockLuaExecutor::new());
        lua.on("debug_setBreakpoint", |_| Ok(json!({ "success": true })));

        for i in 0..4u64 {
            mgr.set_breakpoint(
                lua.clone(),
                BreakpointSpec {
                    address: 0x1000 + i * 0x10,
                    size: 4,
                    trigger: "write".into(),
                    mode: BreakpointMode::Trace,
                    method: BreakpointMethod::Hardware,
                    watchdog_ms: DEFAULT_BREAK_WATCHDOG_MS,
                },
            )
            .await
            .expect("hw bp slot within 4-slot limit");
        }

        let err = mgr
            .set_breakpoint(
                lua.clone(),
                BreakpointSpec {
                    address: 0x2000,
                    size: 4,
                    trigger: "write".into(),
                    mode: BreakpointMode::Trace,
                    method: BreakpointMethod::Hardware,
                    watchdog_ms: DEFAULT_BREAK_WATCHDOG_MS,
                },
            )
            .await
            .expect_err("5th hardware BP must fail with ResourceExhausted");
        assert_eq!(err.error_code, ErrorCode::ResourceExhausted);
        assert!(
            err.hint
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase()
                .contains("software")
        );
    }

    #[tokio::test]
    async fn test_disable_plugin_cleanup_resumes_halted_target() {
        let mgr = DebugManager::new();
        let lua = Arc::new(MockLuaExecutor::new());
        lua.on("debug_setBreakpoint", |_| Ok(json!({ "success": true })));
        lua.on("debug_removeBreakpoint", |_| Ok(json!({ "success": true })));
        lua.on("debug_continue", |_| Ok(json!({ "success": true })));

        mgr.set_breakpoint(
            lua.clone(),
            BreakpointSpec {
                address: 0x0001_4000_5000,
                size: 1,
                trigger: "execute".into(),
                mode: BreakpointMode::Break,
                method: BreakpointMethod::Hardware,
                watchdog_ms: 30_000,
            },
        )
        .await
        .unwrap();
        mgr.mark_halted(true);

        mgr.cleanup_all(lua.clone()).await.expect("cleanup_all");

        let calls: Vec<String> = lua.recorded_calls().into_iter().map(|(m, _)| m).collect();
        let rem_pos = calls
            .iter()
            .position(|m| m == "debug_removeBreakpoint")
            .unwrap();
        let cont_pos = calls.iter().position(|m| m == "debug_continue").unwrap();
        assert!(rem_pos < cont_pos);
    }
}
