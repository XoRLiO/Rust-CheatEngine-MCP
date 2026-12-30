use crate::error::{ErrorCode, ToolError};
use crate::kb::{
    KbField, KbNote, KbStruct, KbSymbol, detect_process_fingerprint, enumerate_module_map_win32,
};
use crate::mcp::{ToolDef, ToolRegistry, parse_address_arg};
use crate::policy::Tier;
use crate::state::AppState;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;

fn resolve_game_id(state: &AppState, args: &Value) -> String {
    args.get("game_id")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(String::from)
        .unwrap_or_else(|| state.kb.active_game_id(state.memory.as_ref()))
}

fn parse_u64_opt(v: Option<&Value>) -> Option<u64> {
    let val = v?;
    if let Some(n) = val.as_u64() {
        return Some(n);
    }
    let s = val.as_str()?.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u64>().ok()
    }
}

fn parse_i64_val(val: &Value) -> Option<i64> {
    if let Some(n) = val.as_i64() {
        return Some(n);
    }
    let s = val.as_str()?.trim();
    if let Some(rest) = s.strip_prefix("-0x").or_else(|| s.strip_prefix("-0X")) {
        i64::from_str_radix(rest, 16).ok().map(|x| -x)
    } else if let Some(rest) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        i64::from_str_radix(rest, 16).ok()
    } else {
        s.parse::<i64>().ok()
    }
}

pub fn register_kb_tools(reg: &mut ToolRegistry) {
    reg.register(ToolDef {
        name: "kb_get_summary",
        group: "kb",
        tier: Tier::Readonly,
        description: "Get summary of saved structs, symbols, notes, and PE version match for the game.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "game_id": { "type": "string", "description": "Optional game ID (defaults to attached process)" }
            }
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let game_id = resolve_game_id(&state, &args);
                let live_fp = detect_process_fingerprint(state.memory.as_ref());
                let fp_opt = if live_fp.exe_name.is_empty() {
                    None
                } else {
                    Some(&live_fp)
                };
                state.kb.get_summary(&game_id, fp_opt)
            })
        }),
    });

    reg.register(ToolDef {
        name: "kb_save_struct",
        group: "kb",
        tier: Tier::Analysis,
        description: "Save or update a named struct layout (fields, types, offsets) in the Game KB.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "game_id": { "type": "string" },
                "name": { "type": "string" },
                "description": { "type": "string" },
                "fields": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "name": { "type": "string" },
                            "field_type": { "type": "string" },
                            "offset": { "type": ["integer", "string"] },
                            "size": { "type": "integer" },
                            "comment": { "type": "string" }
                        },
                        "required": ["name", "field_type", "offset"]
                    }
                }
            },
            "required": ["name", "fields"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let game_id = resolve_game_id(&state, &args);
                let name = args
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'name'"))?
                    .to_string();
                let description = args
                    .get("description")
                    .and_then(Value::as_str)
                    .map(String::from);
                let fields_arr = args
                    .get("fields")
                    .and_then(Value::as_array)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing array 'fields'"))?;
                let mut fields = Vec::with_capacity(fields_arr.len());
                for f in fields_arr {
                    let fname = f
                        .get("name")
                        .and_then(Value::as_str)
                        .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Field missing 'name'"))?;
                    let ftype = f
                        .get("field_type")
                        .or_else(|| f.get("type"))
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            ToolError::new(ErrorCode::InvalidParams, "Field missing 'field_type'")
                        })?;
                    let offset = parse_u64_opt(f.get("offset")).ok_or_else(|| {
                        ToolError::new(ErrorCode::InvalidParams, "Field missing valid 'offset'")
                    })?;
                    let size = f.get("size").and_then(Value::as_u64).map(|v| v as usize);
                    let comment = f.get("comment").and_then(Value::as_str).map(String::from);
                    fields.push(KbField {
                        name: fname.to_string(),
                        field_type: ftype.to_string(),
                        offset,
                        size,
                        comment,
                    });
                }
                let saved = state.kb.save_struct(
                    &game_id,
                    KbStruct {
                        name,
                        fields,
                        description,
                        updated_ms: 0,
                    },
                )?;
                Ok(json!({ "success": true, "game_id": game_id, "struct": saved }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "kb_get_struct",
        group: "kb",
        tier: Tier::Readonly,
        description: "Get a saved struct schema by name from the Game KB.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "game_id": { "type": "string" },
                "name": { "type": "string" }
            },
            "required": ["name"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let game_id = resolve_game_id(&state, &args);
                let name = args
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'name'"))?;
                let st = state.kb.get_struct(&game_id, name)?;
                Ok(json!({ "success": true, "game_id": game_id, "struct": st }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "kb_list_structs",
        group: "kb",
        tier: Tier::Readonly,
        description: "List saved structs in the Game KB with pagination.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "game_id": { "type": "string" },
                "offset": { "type": "integer", "minimum": 0 },
                "limit": { "type": "integer", "minimum": 1, "maximum": 500 }
            }
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let game_id = resolve_game_id(&state, &args);
                let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
                let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(50) as usize;
                let (items, total) = state.kb.list_structs(&game_id, offset, limit)?;
                let returned = items.len();
                Ok(json!({
                    "success": true,
                    "game_id": game_id,
                    "offset": offset,
                    "limit": limit,
                    "total": total,
                    "returned": returned,
                    "structs": items,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "kb_read_struct",
        group: "kb",
        tier: Tier::Readonly,
        description: "Read live target memory at an address using a saved Game KB struct schema.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "game_id": { "type": "string" },
                "name": { "type": "string" },
                "address": { "type": "string" }
            },
            "required": ["name", "address"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let game_id = resolve_game_id(&state, &args);
                let name = args
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'name'"))?;
                let addr = parse_address_arg(&args, "address")?;
                state
                    .kb
                    .read_struct(&game_id, name, addr, state.memory.as_ref())
            })
        }),
    });

    reg.register(ToolDef {
        name: "kb_save_symbol",
        group: "kb",
        tier: Tier::Analysis,
        description: "Save a function or global pointer symbol (RVA, AOB, pointer chain, AA script) in Game KB.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "game_id": { "type": "string" },
                "name": { "type": "string" },
                "category": { "type": "string" },
                "module": { "type": "string" },
                "rva": { "type": ["integer", "string"] },
                "aob": { "type": "string" },
                "pointer_chain": { "type": "array", "items": { "type": ["integer", "string"] } },
                "calling_convention": { "type": "string" },
                "note": { "type": "string" },
                "aa_script": { "type": "string" }
            },
            "required": ["name"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let game_id = resolve_game_id(&state, &args);
                let name = args
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'name'"))?
                    .to_string();
                let pointer_chain = args
                    .get("pointer_chain")
                    .and_then(Value::as_array)
                    .map(|arr| arr.iter().filter_map(parse_i64_val).collect())
                    .unwrap_or_default();
                let sym = KbSymbol {
                    name,
                    category: args.get("category").and_then(Value::as_str).map(String::from),
                    module: args.get("module").and_then(Value::as_str).map(String::from),
                    rva: parse_u64_opt(args.get("rva")),
                    aob: args.get("aob").and_then(Value::as_str).map(String::from),
                    pointer_chain,
                    calling_convention: args
                        .get("calling_convention")
                        .and_then(Value::as_str)
                        .map(String::from),
                    note: args.get("note").and_then(Value::as_str).map(String::from),
                    aa_script: args
                        .get("aa_script")
                        .and_then(Value::as_str)
                        .map(String::from),
                    updated_ms: 0,
                };
                let saved = state.kb.save_symbol(&game_id, sym)?;
                Ok(json!({ "success": true, "game_id": game_id, "symbol": saved }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "kb_resolve_symbols",
        group: "kb",
        tier: Tier::Readonly,
        description: "Re-resolve all saved KB symbols (AOB/RVA/pointer chains) against the live process and flag broken ones.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "game_id": { "type": "string" }
            }
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let game_id = resolve_game_id(&state, &args);
                let mods = match state.memory.attached_pid() {
                    Some(pid) => {
                        tokio::task::spawn_blocking(move || enumerate_module_map_win32(pid))
                            .await
                            .unwrap_or_default()
                    }
                    None => BTreeMap::new(),
                };
                let state_c = state.clone();
                let gid = game_id.clone();
                let results = tokio::task::spawn_blocking(move || {
                    state_c.kb.resolve_symbols(&gid, state_c.memory.as_ref(), &mods)
                })
                .await
                .map_err(|e| ToolError::new(ErrorCode::InternalError, format!("Join error: {e}")))??;
                let resolved_count = results.iter().filter(|r| r.resolved).count();
                let broken_count = results.iter().filter(|r| r.broken).count();
                Ok(json!({
                    "success": true,
                    "game_id": game_id,
                    "total": results.len(),
                    "resolved": resolved_count,
                    "broken": broken_count,
                    "symbols": results,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "kb_save_note",
        group: "kb",
        tier: Tier::Analysis,
        description: "Save or update a reverse-engineering note for the game.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "game_id": { "type": "string" },
                "id": { "type": "string" },
                "title": { "type": "string" },
                "body": { "type": "string" },
                "tags": { "type": "array", "items": { "type": "string" } }
            },
            "required": ["title", "body"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let game_id = resolve_game_id(&state, &args);
                let id = args
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let title = args
                    .get("title")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'title'"))?
                    .to_string();
                let body = args
                    .get("body")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'body'"))?
                    .to_string();
                let tags = args
                    .get("tags")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                let saved = state.kb.save_note(
                    &game_id,
                    KbNote {
                        id,
                        title,
                        body,
                        tags,
                        updated_ms: 0,
                    },
                )?;
                Ok(json!({ "success": true, "game_id": game_id, "note": saved }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "kb_search",
        group: "kb",
        tier: Tier::Readonly,
        description: "Full-text search across saved structs, symbols, and notes for the game.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "game_id": { "type": "string" },
                "query": { "type": "string" }
            },
            "required": ["query"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let game_id = resolve_game_id(&state, &args);
                let query = args
                    .get("query")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'query'"))?;
                state.kb.search(&game_id, query)
            })
        }),
    });

    reg.register(ToolDef {
        name: "kb_export_markdown",
        group: "kb",
        tier: Tier::Readonly,
        description: "Export the Game KB as Markdown or JSON backup.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "game_id": { "type": "string" },
                "format": { "type": "string", "enum": ["markdown", "json"] }
            }
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let game_id = resolve_game_id(&state, &args);
                let fmt = args
                    .get("format")
                    .and_then(Value::as_str)
                    .unwrap_or("markdown");
                if fmt.eq_ignore_ascii_case("json") {
                    let data = state.kb.load_game(&game_id)?;
                    Ok(json!({
                        "success": true,
                        "game_id": game_id,
                        "format": "json",
                        "data": data,
                    }))
                } else {
                    let md = state.kb.export_markdown(&game_id)?;
                    Ok(json!({
                        "success": true,
                        "game_id": game_id,
                        "format": "markdown",
                        "markdown": md,
                    }))
                }
            })
        }),
    });
}
