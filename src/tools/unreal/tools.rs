use crate::error::{ErrorCode, ToolError, ToolResult};
use crate::mcp::{ToolDef, ToolRegistry, parse_address_arg};
use crate::policy::Tier;
use crate::state::AppState;
use crate::tools::core::list_modules_win32;
use crate::tools::unreal::{UeContext, UeOffsets, detect_unreal_context};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

fn require_ue_ctx(state: &AppState) -> ToolResult<Arc<UeContext>> {
    state
        .ue_context
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .ok_or_else(|| {
            ToolError::with_hint(
                ErrorCode::UeNotInitialized,
                "Unreal Engine reflection context is not initialized",
                "Call ue_detect first (with optional manual gobjects/fname_pool/gworld overrides)",
            )
        })
}

fn parse_opt_addr(args: &Value, key: &str) -> ToolResult<Option<u64>> {
    if args.get(key).is_none() || args[key].is_null() {
        return Ok(None);
    }
    parse_address_arg(args, key).map(Some)
}

fn read_u64_mem(state: &AppState, addr: u64) -> Option<u64> {
    let b = state.memory.read_bytes(addr, 8).ok()?;
    Some(u64::from_le_bytes(b[..8].try_into().ok()?))
}

fn resolve_obj_class(state: &AppState, ctx: &UeContext, args: &Value, obj_addr: u64) -> ToolResult<u64> {
    if let Some(c) = parse_opt_addr(args, "class_address")? {
        return Ok(c);
    }
    read_u64_mem(state, obj_addr + ctx.offsets.uobject_class).ok_or_else(|| {
        ToolError::new(
            ErrorCode::InvalidAddress,
            format!("Failed to read ClassPrivate from UObject 0x{obj_addr:X}"),
        )
    })
}

pub fn register_unreal_tools(reg: &mut ToolRegistry) {
    reg.register(ToolDef {
        name: "ue_detect",
        group: "unreal",
        tier: Tier::Readonly,
        description: "Detect UE 4.25-5.5+ GObjects, FNamePool, GWorld, and LWC mode (supports manual address overrides).",
        input_schema: json!({
            "type": "object",
            "properties": {
                "gobjects": { "type": "string" },
                "fname_pool": { "type": "string" },
                "gworld": { "type": "string" },
                "is_lwc_f64": { "type": "boolean" },
                "ue_version": { "type": "string" },
                "offsets": { "type": "object" }
            }
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let manual_go = parse_opt_addr(&args, "gobjects")?;
                let manual_fn = parse_opt_addr(&args, "fname_pool")?;
                let manual_gw = parse_opt_addr(&args, "gworld")?;
                let manual_lwc = args.get("is_lwc_f64").and_then(Value::as_bool);
                let manual_ver = args
                    .get("ue_version")
                    .and_then(Value::as_str)
                    .map(String::from);
                let offsets: UeOffsets = args
                    .get("offsets")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or_default();

                let pid = state.memory.attached_pid();
                let mem = state.memory.clone();
                let ctx = tokio::task::spawn_blocking(move || {
                    let (base, size) = pid
                        .and_then(|p| list_modules_win32(p).into_iter().next())
                        .map(|m| (m.base, m.size))
                        .unwrap_or((0, 0));
                    detect_unreal_context(
                        mem.as_ref(),
                        base,
                        size,
                        manual_go,
                        manual_fn,
                        manual_gw,
                        manual_lwc,
                        manual_ver,
                        offsets,
                    )
                })
                .await
                .map_err(|e| ToolError::new(ErrorCode::InternalError, format!("Join error: {e}")))??;

                let obj_count = ctx.object_count(state.memory.as_ref());
                let resp = json!({
                    "success": true,
                    "version": ctx.version,
                    "gobjects": format!("0x{:X}", ctx.gobjects),
                    "fname_pool": format!("0x{:X}", ctx.fname_pool),
                    "gworld": format!("0x{:X}", ctx.gworld),
                    "is_lwc_f64": ctx.is_lwc_f64,
                    "object_count": obj_count,
                });
                *state.ue_context.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(ctx));
                Ok(resp)
            })
        }),
    });

    reg.register(ToolDef {
        name: "ue_status",
        group: "unreal",
        tier: Tier::Readonly,
        description: "Return cached Unreal Engine root addresses, version, LWC mode, object count, and FName cache size.",
        input_schema: json!({ "type": "object", "properties": {} }),
        handler: Arc::new(|state, _| {
            Box::pin(async move {
                let guard = state.ue_context.read().unwrap_or_else(|e| e.into_inner());
                let Some(ctx) = guard.as_ref() else {
                    return Ok(json!({
                        "success": true,
                        "initialized": false,
                        "hint": "Call ue_detect first",
                    }));
                };
                let cached_names = ctx
                    .fname_cache
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .len();
                Ok(json!({
                    "success": true,
                    "initialized": true,
                    "version": ctx.version,
                    "gobjects": format!("0x{:X}", ctx.gobjects),
                    "fname_pool": format!("0x{:X}", ctx.fname_pool),
                    "gworld": format!("0x{:X}", ctx.gworld),
                    "is_lwc_f64": ctx.is_lwc_f64,
                    "object_count": ctx.object_count(state.memory.as_ref()),
                    "cached_fnames": cached_names,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "ue_resolve_fname",
        group: "unreal",
        tier: Tier::Readonly,
        description: "Resolve a UE4/UE5 FName ComparisonIndex to its string value via FNamePool.",
        input_schema: json!({
            "type": "object",
            "properties": { "index": { "type": "integer", "minimum": 0 } },
            "required": ["index"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let ctx = require_ue_ctx(&state)?;
                let idx = args
                    .get("index")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing integer 'index'"))?
                    as u32;
                let name = ctx.resolve_fname(state.memory.as_ref(), idx)?;
                Ok(json!({ "success": true, "index": idx, "name": name }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "ue_find_objects",
        group: "unreal",
        tier: Tier::Readonly,
        description: "Search live UObjects in FUObjectArray by name and/or class substring with pagination.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "name_filter": { "type": "string" },
                "class_filter": { "type": "string" },
                "offset": { "type": "integer", "minimum": 0 },
                "limit": { "type": "integer", "minimum": 1, "maximum": 500 }
            }
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let ctx = require_ue_ctx(&state)?;
                let nf = args.get("name_filter").and_then(Value::as_str).map(String::from);
                let cf = args.get("class_filter").and_then(Value::as_str).map(String::from);
                let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(50)
                    .clamp(1, 500) as usize;
                let mem = state.memory.clone();
                let (objects, total) = tokio::task::spawn_blocking(move || {
                    ctx.find_objects(mem.as_ref(), nf.as_deref(), cf.as_deref(), offset, limit)
                })
                .await
                .map_err(|e| ToolError::new(ErrorCode::InternalError, format!("Join error: {e}")))??;
                let returned = objects.len();
                Ok(json!({
                    "success": true,
                    "offset": offset,
                    "limit": limit,
                    "total": total,
                    "returned": returned,
                    "objects": objects,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "ue_get_object",
        group: "unreal",
        tier: Tier::Readonly,
        description: "Inspect a UObject's full Outer path, class, flags, and internal index.",
        input_schema: json!({
            "type": "object",
            "properties": { "address": { "type": "string" } },
            "required": ["address"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let ctx = require_ue_ctx(&state)?;
                let addr = parse_address_arg(&args, "address")?;
                let info = ctx.get_object_info(state.memory.as_ref(), addr)?;
                Ok(json!({ "success": true, "object": info }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "ue_get_class_layout",
        group: "unreal",
        tier: Tier::Readonly,
        description: "Read the complete FField/FProperty layout of a UClass/UStruct including inherited SuperStruct properties.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "class_address": { "type": "string" },
                "object_address": { "type": "string" }
            }
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let ctx = require_ue_ctx(&state)?;
                let cls_addr = if let Some(c) = parse_opt_addr(&args, "class_address")? {
                    c
                } else if let Some(obj) = parse_opt_addr(&args, "object_address")? {
                    resolve_obj_class(&state, &ctx, &args, obj)?
                } else {
                    return Err(ToolError::new(
                        ErrorCode::InvalidParams,
                        "Provide 'class_address' or 'object_address'",
                    ));
                };
                let layout = ctx.get_class_layout(state.memory.as_ref(), cls_addr)?;
                Ok(json!({
                    "success": true,
                    "class_address": format!("0x{:X}", layout.address),
                    "name": layout.name,
                    "super_name": layout.super_name,
                    "properties_size": layout.properties_size,
                    "property_count": layout.properties.len(),
                    "properties": layout.properties,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "ue_read_property",
        group: "unreal",
        tier: Tier::Readonly,
        description: "Read a named UE property from a live UObject (supports primitives, BoolProperty bitmasks, FVector/FRotator, FString, TArray).",
        input_schema: json!({
            "type": "object",
            "properties": {
                "object_address": { "type": "string" },
                "class_address": { "type": "string" },
                "property": { "type": "string" }
            },
            "required": ["object_address", "property"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let ctx = require_ue_ctx(&state)?;
                let obj = parse_address_arg(&args, "object_address")?;
                let cls = resolve_obj_class(&state, &ctx, &args, obj)?;
                let prop = args
                    .get("property")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'property'"))?;
                ctx.read_property(state.memory.as_ref(), obj, cls, prop)
            })
        }),
    });

    reg.register(ToolDef {
        name: "ue_write_property",
        group: "unreal",
        tier: Tier::Patch,
        description: "Safe fixed-size in-place write to a UE property (primitives, BoolProperty bitmask, FVector/FRotator/FQuat, pointers; rejects FString/TArray).",
        input_schema: json!({
            "type": "object",
            "properties": {
                "object_address": { "type": "string" },
                "class_address": { "type": "string" },
                "property": { "type": "string" },
                "value": {}
            },
            "required": ["object_address", "property", "value"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let ctx = require_ue_ctx(&state)?;
                let obj = parse_address_arg(&args, "object_address")?;
                let cls = resolve_obj_class(&state, &ctx, &args, obj)?;
                let prop = args
                    .get("property")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'property'"))?;
                let val = args
                    .get("value")
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'value'"))?;
                ctx.write_property(state.memory.as_ref(), obj, cls, prop, val)
            })
        }),
    });

    reg.register(ToolDef {
        name: "ue_find_functions",
        group: "unreal",
        tier: Tier::Readonly,
        description: "List UFunction entries of a UClass with FunctionFlags and native ExecFunction addresses.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "class_address": { "type": "string" },
                "object_address": { "type": "string" },
                "filter": { "type": "string" }
            }
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let ctx = require_ue_ctx(&state)?;
                let cls = if let Some(c) = parse_opt_addr(&args, "class_address")? {
                    c
                } else if let Some(obj) = parse_opt_addr(&args, "object_address")? {
                    resolve_obj_class(&state, &ctx, &args, obj)?
                } else {
                    return Err(ToolError::new(
                        ErrorCode::InvalidParams,
                        "Provide 'class_address' or 'object_address'",
                    ));
                };
                let mut funcs = ctx.find_functions(state.memory.as_ref(), cls)?;
                if let Some(f) = args.get("filter").and_then(Value::as_str) {
                    let fl = f.to_ascii_lowercase();
                    funcs.retain(|x| x.name.to_ascii_lowercase().contains(&fl));
                }
                Ok(json!({
                    "success": true,
                    "class_address": format!("0x{cls:X}"),
                    "count": funcs.len(),
                    "functions": funcs,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "ue_get_world",
        group: "unreal",
        tier: Tier::Readonly,
        description: "Traverse GWorld -> PersistentLevel, OwningGameInstance, LocalPlayers, PlayerController, and AcknowledgedPawn.",
        input_schema: json!({ "type": "object", "properties": {} }),
        handler: Arc::new(|state, _| {
            Box::pin(async move {
                let ctx = require_ue_ctx(&state)?;
                if ctx.gworld == 0 {
                    return Err(ToolError::with_hint(
                        ErrorCode::UeNotInitialized,
                        "GWorld address is 0",
                        "Pass gworld to ue_detect",
                    ));
                }
                let world_ptr = read_u64_mem(&state, ctx.gworld).unwrap_or(0);
                if world_ptr == 0 {
                    return Ok(json!({
                        "success": true,
                        "gworld_slot": format!("0x{:X}", ctx.gworld),
                        "world": Value::Null,
                    }));
                }
                let world_info = ctx.get_object_info(state.memory.as_ref(), world_ptr).ok();
                let world_cls = world_info.as_ref().map(|w| w.class_address).unwrap_or(0);

                let try_prop_ptr = |obj: u64, cls: u64, prop: &str| -> Option<u64> {
                    if obj == 0 || cls == 0 {
                        return None;
                    }
                    let res = ctx.read_property(state.memory.as_ref(), obj, cls, prop).ok()?;
                    let hex = res["value"].as_str()?;
                    u64::from_str_radix(hex.trim_start_matches("0x"), 16)
                        .ok()
                        .filter(|&p| p != 0)
                };

                let persistent_level = try_prop_ptr(world_ptr, world_cls, "PersistentLevel");
                let game_instance = try_prop_ptr(world_ptr, world_cls, "OwningGameInstance");
                let mut local_player = None;
                let mut player_controller = None;
                let mut pawn = None;

                if let Some(gi) = game_instance
                    && let Ok(gi_info) = ctx.get_object_info(state.memory.as_ref(), gi)
                    && let Ok(lp_arr) =
                        ctx.read_property(state.memory.as_ref(), gi, gi_info.class_address, "LocalPlayers")
                    && let Some(data_hex) = lp_arr["value"]["data_ptr"].as_str()
                    && let Ok(data_ptr) = u64::from_str_radix(data_hex.trim_start_matches("0x"), 16)
                    && data_ptr != 0
                    && lp_arr["value"]["count"].as_i64().unwrap_or(0) > 0
                {
                    local_player = read_u64_mem(&state, data_ptr).filter(|&p| p != 0);
                }

                if let Some(lp) = local_player
                    && let Ok(lp_info) = ctx.get_object_info(state.memory.as_ref(), lp)
                {
                    player_controller = try_prop_ptr(lp, lp_info.class_address, "PlayerController");
                }

                if let Some(pc) = player_controller
                    && let Ok(pc_info) = ctx.get_object_info(state.memory.as_ref(), pc)
                {
                    pawn = try_prop_ptr(pc, pc_info.class_address, "AcknowledgedPawn")
                        .or_else(|| try_prop_ptr(pc, pc_info.class_address, "Pawn"));
                }

                Ok(json!({
                    "success": true,
                    "gworld_slot": format!("0x{:X}", ctx.gworld),
                    "world": format!("0x{world_ptr:X}"),
                    "world_info": world_info,
                    "persistent_level": persistent_level.map(|p| format!("0x{p:X}")),
                    "owning_game_instance": game_instance.map(|p| format!("0x{p:X}")),
                    "local_player": local_player.map(|p| format!("0x{p:X}")),
                    "player_controller": player_controller.map(|p| format!("0x{p:X}")),
                    "acknowledged_pawn": pawn.map(|p| format!("0x{p:X}")),
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "ue_dump_sdk_class",
        group: "unreal",
        tier: Tier::Readonly,
        description: "Generate a compact C++ SDK class header with hex offsets for a UClass/UStruct.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "class_address": { "type": "string" },
                "object_address": { "type": "string" }
            }
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let ctx = require_ue_ctx(&state)?;
                let cls = if let Some(c) = parse_opt_addr(&args, "class_address")? {
                    c
                } else if let Some(obj) = parse_opt_addr(&args, "object_address")? {
                    resolve_obj_class(&state, &ctx, &args, obj)?
                } else {
                    return Err(ToolError::new(
                        ErrorCode::InvalidParams,
                        "Provide 'class_address' or 'object_address'",
                    ));
                };
                let header = ctx.dump_sdk_class(state.memory.as_ref(), cls)?;
                Ok(json!({
                    "success": true,
                    "class_address": format!("0x{cls:X}"),
                    "header": header,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "ue_export_to_ce_structure",
        group: "unreal",
        tier: Tier::Analysis,
        description: "Export a UClass/UStruct property layout directly into a Cheat Engine Structure.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "class_address": { "type": "string" },
                "object_address": { "type": "string" }
            }
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let ctx = require_ue_ctx(&state)?;
                let cls = if let Some(c) = parse_opt_addr(&args, "class_address")? {
                    c
                } else if let Some(obj) = parse_opt_addr(&args, "object_address")? {
                    resolve_obj_class(&state, &ctx, &args, obj)?
                } else {
                    return Err(ToolError::new(
                        ErrorCode::InvalidParams,
                        "Provide 'class_address' or 'object_address'",
                    ));
                };
                let layout = ctx.get_class_layout(state.memory.as_ref(), cls)?;
                let elements: Vec<Value> = layout
                    .properties
                    .iter()
                    .map(|p| {
                        let vt = match p.prop_type.as_str() {
                            "BoolProperty" | "ByteProperty" | "Int8Property" => "byte",
                            "Int16Property" | "UInt16Property" => "2bytes",
                            "IntProperty" | "UInt32Property" => "4bytes",
                            "FloatProperty" => "float",
                            "DoubleProperty" => "double",
                            _ => "8bytes",
                        };
                        json!({
                            "offset": p.offset,
                            "name": p.name,
                            "vartype": vt,
                            "bytesize": p.size.max(1),
                        })
                    })
                    .collect();
                state
                    .lua
                    .call(
                        "create_structure",
                        json!({ "name": layout.name, "elements": elements }),
                        Duration::from_secs(15),
                    )
                    .await
            })
        }),
    });
}
