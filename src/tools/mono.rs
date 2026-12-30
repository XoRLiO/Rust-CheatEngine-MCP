use crate::error::{ErrorCode, ToolError, ToolResult};
use crate::mcp::{ToolDef, ToolRegistry};
use crate::policy::Tier;
use crate::state::AppState;
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

async fn ensure_mono_attached(state: &Arc<AppState>) -> ToolResult<()> {
    if state.mono_attached.load(Ordering::Acquire) {
        return Ok(());
    }
    let status = state
        .lua
        .call("mono_status", json!({}), Duration::from_secs(10))
        .await?;
    let valid = status
        .get("mono_valid")
        .or_else(|| status.get("attached"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !valid {
        return Err(ToolError::with_hint(
            ErrorCode::MonoNotAttached,
            "Mono/IL2CPP data collector is not attached to the current process",
            "Call mono_attach first on a Unity/Mono target process",
        ));
    }
    state.mono_attached.store(true, Ordering::Release);
    Ok(())
}

async fn call_mono_checked(
    state: Arc<AppState>,
    method: &str,
    params: Value,
    timeout_ms: u64,
) -> ToolResult<Value> {
    ensure_mono_attached(&state).await?;
    state
        .lua
        .call(method, params, Duration::from_millis(timeout_ms.clamp(500, 60_000)))
        .await
}

pub async fn dispatch_mono_enum_classes(state: Arc<AppState>, params: Value) -> ToolResult<Value> {
    call_mono_checked(state, "mono_enum_classes", params, 20_000).await
}

pub async fn dispatch_unity_find_gameobjects(
    state: Arc<AppState>,
    params: Value,
) -> ToolResult<Value> {
    call_mono_checked(state, "unity_find_gameobjects", params, 20_000).await
}

fn reg_mono_checked(
    reg: &mut ToolRegistry,
    name: &'static str,
    tier: Tier,
    description: &'static str,
    input_schema: Value,
    timeout_ms: u64,
) {
    reg.register(ToolDef {
        name,
        group: "mono",
        tier,
        description,
        input_schema,
        handler: Arc::new(move |state, args| {
            Box::pin(async move {
                let t = args
                    .get("timeout_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or(timeout_ms);
                call_mono_checked(state, name, args, t).await
            })
        }),
    });
}

pub fn register_mono_tools(reg: &mut ToolRegistry) {
    reg.register(ToolDef {
        name: "mono_attach",
        group: "mono",
        tier: Tier::Analysis,
        description: "Safely attach Cheat Engine's Mono/IL2CPP Data Collector after verifying target supports Mono/IL2CPP.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "force": { "type": "boolean", "description": "Bypass module pre-check if using custom Mono runtime name" }
            }
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                if state.memory.attached_pid().is_none() {
                    return Err(ToolError::with_hint(
                        ErrorCode::NoProcess,
                        "No process attached",
                        "Call open_process first",
                    ));
                }
                let res = state
                    .lua
                    .call("mono_attach", args, Duration::from_secs(20))
                    .await?;
                if res.get("attached").and_then(Value::as_bool).unwrap_or(false) {
                    state.mono_attached.store(true, Ordering::Release);
                }
                Ok(res)
            })
        }),
    });

    reg.register(ToolDef {
        name: "mono_status",
        group: "mono",
        tier: Tier::Readonly,
        description: "Check whether Mono/IL2CPP collector is active, DLL version, IL2CPP flag, and domain count.",
        input_schema: json!({ "type": "object", "properties": {} }),
        handler: Arc::new(|state, _| {
            Box::pin(async move {
                let res = state
                    .lua
                    .call("mono_status", json!({}), Duration::from_secs(10))
                    .await?;
                let valid = res
                    .get("mono_valid")
                    .or_else(|| res.get("attached"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                state.mono_attached.store(valid, Ordering::Release);
                Ok(res)
            })
        }),
    });

    reg_mono_checked(
        reg,
        "mono_enum_domains",
        Tier::Readonly,
        "Enumerate active Mono/IL2CPP app domains.",
        json!({ "type": "object", "properties": {} }),
        10_000,
    );

    reg_mono_checked(
        reg,
        "mono_enum_assemblies",
        Tier::Readonly,
        "Enumerate loaded Mono/IL2CPP assemblies and image names with pagination.",
        json!({
            "type": "object",
            "properties": {
                "filter": { "type": "string" },
                "offset": { "type": "integer", "minimum": 0 },
                "limit": { "type": "integer", "minimum": 1, "maximum": 500 }
            }
        }),
        15_000,
    );

    reg.register(ToolDef {
        name: "mono_enum_classes",
        group: "mono",
        tier: Tier::Readonly,
        description: "Enumerate classes in an assembly/image with optional namespace/name filter and pagination.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "assembly": { "type": "string", "description": "Image/assembly name (e.g. \"Assembly-CSharp\")" },
                "filter": { "type": "string" },
                "offset": { "type": "integer", "minimum": 0 },
                "limit": { "type": "integer", "minimum": 1, "maximum": 500 }
            }
        }),
        handler: Arc::new(|state, args| Box::pin(dispatch_mono_enum_classes(state, args))),
    });

    reg_mono_checked(
        reg,
        "mono_find_class",
        Tier::Readonly,
        "Find a Mono/IL2CPP class handle by namespace and class name.",
        json!({
            "type": "object",
            "properties": {
                "namespace": { "type": "string" },
                "class_name": { "type": "string" }
            },
            "required": ["class_name"]
        }),
        15_000,
    );

    reg_mono_checked(
        reg,
        "mono_get_class_fields",
        Tier::Readonly,
        "List fields (name, type, offset, static/const flags) of a Mono/IL2CPP class.",
        json!({
            "type": "object",
            "properties": {
                "class_handle": { "type": ["integer", "string"] },
                "namespace": { "type": "string" },
                "class_name": { "type": "string" }
            }
        }),
        15_000,
    );

    reg_mono_checked(
        reg,
        "mono_get_class_methods",
        Tier::Readonly,
        "List methods (name, handle, signature) of a Mono/IL2CPP class.",
        json!({
            "type": "object",
            "properties": {
                "class_handle": { "type": ["integer", "string"] },
                "namespace": { "type": "string" },
                "class_name": { "type": "string" }
            }
        }),
        15_000,
    );

    reg_mono_checked(
        reg,
        "mono_compile_method",
        Tier::Analysis,
        "JIT-compile or resolve a Mono/IL2CPP method and return its native code address.",
        json!({
            "type": "object",
            "properties": {
                "method_handle": { "type": ["integer", "string"] },
                "namespace": { "type": "string" },
                "class_name": { "type": "string" },
                "method_name": { "type": "string" }
            }
        }),
        15_000,
    );

    reg_mono_checked(
        reg,
        "mono_find_method",
        Tier::Readonly,
        "Find a Mono/IL2CPP method by Class::Method across loaded assemblies.",
        json!({
            "type": "object",
            "properties": {
                "namespace": { "type": "string" },
                "class_name": { "type": "string" },
                "method_name": { "type": "string" }
            },
            "required": ["class_name", "method_name"]
        }),
        15_000,
    );

    reg_mono_checked(
        reg,
        "mono_get_object_class",
        Tier::Readonly,
        "Determine the Mono/IL2CPP class name and handle of a live heap object address.",
        json!({
            "type": "object",
            "properties": { "address": { "type": "string" } },
            "required": ["address"]
        }),
        10_000,
    );

    reg_mono_checked(
        reg,
        "mono_dissect_object",
        Tier::Readonly,
        "Read all instance fields of a live Mono/IL2CPP object using its runtime class metadata.",
        json!({
            "type": "object",
            "properties": {
                "address": { "type": "string" },
                "max_depth": { "type": "integer", "minimum": 1, "maximum": 3 }
            },
            "required": ["address"]
        }),
        15_000,
    );

    reg_mono_checked(
        reg,
        "mono_get_static_field",
        Tier::Readonly,
        "Read the address and value of a static field on a Mono/IL2CPP class.",
        json!({
            "type": "object",
            "properties": {
                "namespace": { "type": "string" },
                "class_name": { "type": "string" },
                "field_name": { "type": "string" }
            },
            "required": ["class_name", "field_name"]
        }),
        10_000,
    );

    reg_mono_checked(
        reg,
        "mono_set_static_field",
        Tier::Patch,
        "Write a primitive value into a static field of a Mono/IL2CPP class.",
        json!({
            "type": "object",
            "properties": {
                "namespace": { "type": "string" },
                "class_name": { "type": "string" },
                "field_name": { "type": "string" },
                "value": {},
                "value_type": { "type": "string" }
            },
            "required": ["class_name", "field_name", "value"]
        }),
        10_000,
    );

    reg_mono_checked(
        reg,
        "mono_invoke_method",
        Tier::Patch,
        "Invoke a Mono/IL2CPP method on an instance or static class (requires patch profile; use caution with Unity main-thread APIs).",
        json!({
            "type": "object",
            "properties": {
                "method_handle": { "type": ["integer", "string"] },
                "namespace": { "type": "string" },
                "class_name": { "type": "string" },
                "method_name": { "type": "string" },
                "instance": { "type": "string" },
                "args": { "type": "array" },
                "timeout_ms": { "type": "integer", "minimum": 500, "maximum": 30000 }
            }
        }),
        15_000,
    );

    reg_mono_checked(
        reg,
        "mono_export_class_to_ce_structure",
        Tier::Analysis,
        "Create a Cheat Engine Structure from a Mono/IL2CPP class definition.",
        json!({
            "type": "object",
            "properties": {
                "namespace": { "type": "string" },
                "class_name": { "type": "string" }
            },
            "required": ["class_name"]
        }),
        15_000,
    );

    reg.register(ToolDef {
        name: "unity_find_gameobjects",
        group: "mono",
        tier: Tier::Readonly,
        description: "Inspect Unity GameObjects via unityscript.lua when available, or safe read-only Mono class fallback.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "class_name": { "type": "string" },
                "filter": { "type": "string" },
                "include_inactive": { "type": "boolean" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 500 }
            }
        }),
        handler: Arc::new(|state, args| Box::pin(dispatch_unity_find_gameobjects(state, args))),
    });

    reg_mono_checked(
        reg,
        "unity_get_components",
        Tier::Readonly,
        "List Unity Components on a GameObject via unityscript.lua or safe read-only Mono inspection fallback.",
        json!({
            "type": "object",
            "properties": { "game_object": { "type": "string" } },
            "required": ["game_object"]
        }),
        15_000,
    );

    reg.register(ToolDef {
        name: "dotnet_enum_classes",
        group: "mono",
        tier: Tier::Readonly,
        description: "Enumerate .NET / CoreCLR classes using Cheat Engine's getDotNetDataCollector().",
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
                state
                    .lua
                    .call("dotnet_enum_classes", args, Duration::from_secs(20))
                    .await
            })
        }),
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ce_sdk::memory_backend::MockMemoryBackend;
    use crate::config::{Config, Profile};
    use crate::lua_bridge::MockLuaExecutor;
    use crate::policy::PolicyEngine;

    #[test]
    fn test_mono_policy_tiers() {
        let mut reg = ToolRegistry::new();
        register_mono_tools(&mut reg);

        let attach = reg.find("mono_attach").expect("mono_attach registered");
        let invoke = reg
            .find("mono_invoke_method")
            .expect("mono_invoke_method registered");
        let set_static = reg
            .find("mono_set_static_field")
            .expect("mono_set_static_field registered");
        let status = reg.find("mono_status").expect("mono_status registered");
        let enum_cls = reg
            .find("mono_enum_classes")
            .expect("mono_enum_classes registered");

        let ro_cfg = Config {
            profile: Profile::Readonly,
            ..Default::default()
        };
        assert!(PolicyEngine::check(status.name, status.tier, &ro_cfg).is_ok());
        assert!(PolicyEngine::check(enum_cls.name, enum_cls.tier, &ro_cfg).is_ok());
        assert!(PolicyEngine::check(attach.name, attach.tier, &ro_cfg).is_err());
        assert!(PolicyEngine::check(invoke.name, invoke.tier, &ro_cfg).is_err());
        assert!(PolicyEngine::check(set_static.name, set_static.tier, &ro_cfg).is_err());

        let analysis_cfg = Config {
            profile: Profile::Analysis,
            ..Default::default()
        };
        assert!(PolicyEngine::check(attach.name, attach.tier, &analysis_cfg).is_ok());
        assert!(PolicyEngine::check(invoke.name, invoke.tier, &analysis_cfg).is_err());
        assert!(PolicyEngine::check(set_static.name, set_static.tier, &analysis_cfg).is_err());

        let patch_cfg = Config {
            profile: Profile::Patch,
            ..Default::default()
        };
        assert!(PolicyEngine::check(invoke.name, invoke.tier, &patch_cfg).is_ok());
        assert!(PolicyEngine::check(set_static.name, set_static.tier, &patch_cfg).is_ok());
    }

    #[tokio::test]
    async fn test_mono_status_returns_not_attached_error_code_before_attach() {
        let dir = std::env::temp_dir().join(format!("ce_mcp_mono_{}", uuid::Uuid::new_v4()));
        let mem = Arc::new(MockMemoryBackend::new(Some(50), true));
        let lua = Arc::new(MockLuaExecutor::new());
        lua.on("mono_status", |_| {
            Ok(json!({ "success": true, "attached": false, "mono_valid": false }))
        });
        let state = AppState::new(Config::default(), dir.join("config.json"), mem, lua);

        let err = dispatch_mono_enum_classes(state, json!({}))
            .await
            .expect_err("must fail with MonoNotAttached before attach");
        assert_eq!(err.error_code, ErrorCode::MonoNotAttached);
        assert!(
            err.hint
                .as_deref()
                .unwrap_or("")
                .contains("Call mono_attach first")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_unity_tools_fallback_cleanly_when_unityscript_absent() {
        let dir = std::env::temp_dir().join(format!("ce_mcp_unity_{}", uuid::Uuid::new_v4()));
        let mem = Arc::new(MockMemoryBackend::new(Some(50), true));
        let lua = Arc::new(MockLuaExecutor::new());
        lua.on("mono_status", |_| {
            Ok(json!({ "success": true, "attached": true, "mono_valid": true }))
        });
        lua.on("unity_find_gameobjects", |_| {
            Ok(json!({
                "success": true,
                "fallback": "mono_readonly",
                "unityscript_available": false,
                "objects": [
                    { "name": "PlayerController", "namespace": "Game" }
                ]
            }))
        });
        let state = AppState::new(Config::default(), dir.join("config.json"), mem, lua);

        let res = dispatch_unity_find_gameobjects(state, json!({ "filter": "Player" }))
            .await
            .expect("unity fallback succeeds cleanly");
        assert_eq!(res["fallback"], "mono_readonly");
        assert_eq!(res["unityscript_available"], false);
        assert_eq!(res["objects"].as_array().unwrap().len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
