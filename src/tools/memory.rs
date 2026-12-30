use crate::ce_sdk::memory_backend::{MAX_SINGLE_READ_BYTES, MemoryBackend};
use crate::error::{ErrorCode, ToolError, ToolResult};
use crate::kb::read_typed_field;
use crate::mcp::{ToolDef, ToolRegistry, format_hex_bytes, parse_address_arg, parse_hex_bytes};
use crate::policy::Tier;
use crate::state::{AppState, MemorySnapshot};
use md5::{Digest as _, Md5};
use serde_json::{Map, Value, json};
use sha2::Sha256;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn encode_typed_value(ty: &str, val: &Value, is_64bit: bool) -> ToolResult<Vec<u8>> {
    let t = ty.trim().to_ascii_lowercase();
    let parse_u64 = || -> ToolResult<u64> {
        if let Some(n) = val.as_u64() {
            return Ok(n);
        }
        if let Some(s) = val.as_str() {
            let tr = s.trim();
            if let Some(h) = tr.strip_prefix("0x").or_else(|| tr.strip_prefix("0X")) {
                return u64::from_str_radix(h, 16).map_err(|_| {
                    ToolError::new(ErrorCode::InvalidParams, format!("Invalid hex value '{s}'"))
                });
            }
            return tr.parse::<u64>().map_err(|_| {
                ToolError::new(ErrorCode::InvalidParams, format!("Invalid integer value '{s}'"))
            });
        }
        Err(ToolError::new(ErrorCode::InvalidParams, "Expected unsigned integer value"))
    };
    let parse_i64 = || -> ToolResult<i64> {
        val.as_i64()
            .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Expected signed integer value"))
    };
    let parse_f64 = || -> ToolResult<f64> {
        val.as_f64()
            .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Expected numeric float value"))
    };

    match t.as_str() {
        "u8" | "byte" => Ok(vec![u8::try_from(parse_u64()?)
            .map_err(|_| ToolError::new(ErrorCode::InvalidParams, "Value out of u8 range"))?]),
        "i8" | "sbyte" => Ok(vec![i8::try_from(parse_i64()?)
            .map_err(|_| ToolError::new(ErrorCode::InvalidParams, "Value out of i8 range"))?
            as u8]),
        "bool" => {
            let b = val
                .as_bool()
                .or_else(|| val.as_u64().map(|n| n != 0))
                .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Expected boolean value"))?;
            Ok(vec![if b { 1 } else { 0 }])
        }
        "u16" | "word" => Ok(u16::try_from(parse_u64()?)
            .map_err(|_| ToolError::new(ErrorCode::InvalidParams, "Value out of u16 range"))?
            .to_le_bytes()
            .to_vec()),
        "i16" | "short" => Ok(i16::try_from(parse_i64()?)
            .map_err(|_| ToolError::new(ErrorCode::InvalidParams, "Value out of i16 range"))?
            .to_le_bytes()
            .to_vec()),
        "u32" | "dword" => Ok(u32::try_from(parse_u64()?)
            .map_err(|_| ToolError::new(ErrorCode::InvalidParams, "Value out of u32 range"))?
            .to_le_bytes()
            .to_vec()),
        "i32" | "int" => Ok(i32::try_from(parse_i64()?)
            .map_err(|_| ToolError::new(ErrorCode::InvalidParams, "Value out of i32 range"))?
            .to_le_bytes()
            .to_vec()),
        "u64" | "qword" => Ok(parse_u64()?.to_le_bytes().to_vec()),
        "i64" | "long" => Ok(parse_i64()?.to_le_bytes().to_vec()),
        "ptr" | "pointer" => {
            let v = parse_u64()?;
            if is_64bit {
                Ok(v.to_le_bytes().to_vec())
            } else {
                Ok((v as u32).to_le_bytes().to_vec())
            }
        }
        "f32" | "float" => Ok((parse_f64()? as f32).to_le_bytes().to_vec()),
        "f64" | "double" => Ok(parse_f64()?.to_le_bytes().to_vec()),
        other => Err(ToolError::with_hint(
            ErrorCode::InvalidParams,
            format!("Unsupported value type '{other}'"),
            "Supported types: u8, i8, u16, i16, u32, i32, u64, i64, f32, f64, bool, ptr",
        )),
    }
}

pub fn write_typed_value(
    mem: &dyn MemoryBackend,
    addr: u64,
    ty: &str,
    val: &Value,
) -> ToolResult<Vec<u8>> {
    let bytes = encode_typed_value(ty, val, mem.is_64bit())?;
    mem.write_bytes(addr, &bytes)?;
    Ok(bytes)
}

pub fn read_typed_value(mem: &dyn MemoryBackend, addr: u64, ty: &str) -> ToolResult<Value> {
    read_typed_field(mem, addr, ty, None)
}

pub fn write_string_value(
    mem: &dyn MemoryBackend,
    addr: u64,
    text: &str,
    encoding: &str,
    null_terminate: bool,
) -> ToolResult<Vec<u8>> {
    let enc = encoding.trim().to_ascii_lowercase();
    let bytes = match enc.as_str() {
        "utf8" | "ascii" => {
            let mut v = text.as_bytes().to_vec();
            if null_terminate {
                v.push(0);
            }
            v
        }
        "utf16" | "utf16le" | "wide" => {
            let mut v = Vec::with_capacity((text.len() + 1) * 2);
            for u in text.encode_utf16() {
                v.extend_from_slice(&u.to_le_bytes());
            }
            if null_terminate {
                v.extend_from_slice(&[0, 0]);
            }
            v
        }
        other => {
            return Err(ToolError::with_hint(
                ErrorCode::InvalidParams,
                format!("Unsupported string encoding '{other}'"),
                "Use 'utf8' or 'utf16'",
            ));
        }
    };
    mem.write_bytes(addr, &bytes)?;
    Ok(bytes)
}

pub fn read_string_value(
    mem: &dyn MemoryBackend,
    addr: u64,
    max_len: usize,
    encoding: &str,
) -> ToolResult<String> {
    let enc = encoding.trim().to_ascii_lowercase();
    let clamped = max_len.clamp(1, 65536);
    match enc.as_str() {
        "utf8" | "ascii" => {
            let b = mem.read_bytes(addr, clamped)?;
            let nul = b.iter().position(|&c| c == 0).unwrap_or(b.len());
            Ok(String::from_utf8_lossy(&b[..nul]).into_owned())
        }
        "utf16" | "utf16le" | "wide" => {
            let b = mem.read_bytes(addr, clamped * 2)?;
            let mut u16s = Vec::with_capacity(clamped);
            for chunk in b.chunks_exact(2) {
                let code = u16::from_le_bytes([chunk[0], chunk[1]]);
                if code == 0 {
                    break;
                }
                u16s.push(code);
            }
            Ok(String::from_utf16_lossy(&u16s))
        }
        other => Err(ToolError::with_hint(
            ErrorCode::InvalidParams,
            format!("Unsupported string encoding '{other}'"),
            "Use 'utf8' or 'utf16'",
        )),
    }
}

pub fn diff_byte_slices(base_addr: u64, before: &[u8], after: &[u8]) -> Vec<Value> {
    let len = before.len().min(after.len());
    let mut changes = Vec::new();
    let mut i = 0;
    while i < len {
        if before[i] != after[i] {
            let start = i;
            while i < len && before[i] != after[i] {
                i += 1;
            }
            let size = i - start;
            changes.push(json!({
                "offset": start,
                "offset_hex": format!("0x{start:X}"),
                "address": format!("0x{:X}", base_addr.saturating_add(start as u64)),
                "size": size,
                "before_hex": format_hex_bytes(&before[start..i]),
                "after_hex": format_hex_bytes(&after[start..i]),
            }));
        } else {
            i += 1;
        }
    }
    changes
}

pub fn create_snapshot(
    state: &AppState,
    addr: u64,
    size: usize,
    label: Option<String>,
) -> ToolResult<Value> {
    if size == 0 || size > MAX_SINGLE_READ_BYTES {
        return Err(ToolError::new(
            ErrorCode::InvalidParams,
            "Snapshot size must be between 1 byte and 16 MiB",
        ));
    }
    let data = state.memory.read_bytes(addr, size)?;
    let id = format!("snap_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let snap = MemorySnapshot {
        id: id.clone(),
        pid: state.memory.attached_pid(),
        address: addr,
        size: data.len(),
        label: label.clone(),
        created_ms: now_ms(),
        data,
    };
    state
        .snapshots
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(id.clone(), snap);
    Ok(json!({
        "success": true,
        "id": id,
        "address": format!("0x{addr:X}"),
        "size": size,
        "label": label,
    }))
}

pub fn diff_snapshots_impl(
    state: &AppState,
    snap_a_id: &str,
    snap_b_id: Option<&str>,
) -> ToolResult<Value> {
    let (a_addr, a_data) = {
        let snaps = state.snapshots.lock().unwrap_or_else(|e| e.into_inner());
        let a = snaps.get(snap_a_id).ok_or_else(|| {
            ToolError::with_hint(
                ErrorCode::NotFound,
                format!("Snapshot '{snap_a_id}' not found"),
                "Call list_snapshots to inspect existing snapshots",
            )
        })?;
        (a.address, a.data.clone())
    };

    let (b_label, b_data) = match snap_b_id {
        Some(bid) => {
            let snaps = state.snapshots.lock().unwrap_or_else(|e| e.into_inner());
            let b = snaps.get(bid).ok_or_else(|| {
                ToolError::with_hint(
                    ErrorCode::NotFound,
                    format!("Snapshot '{bid}' not found"),
                    "Call list_snapshots to inspect existing snapshots",
                )
            })?;
            (bid.to_string(), b.data.clone())
        }
        None => {
            let live = state.memory.read_bytes(a_addr, a_data.len())?;
            ("live".to_string(), live)
        }
    };

    let changes = diff_byte_slices(a_addr, &a_data, &b_data);
    Ok(json!({
        "success": true,
        "snapshot_a": snap_a_id,
        "snapshot_b": b_label,
        "base_address": format!("0x{a_addr:X}"),
        "compared_bytes": a_data.len().min(b_data.len()),
        "changed_ranges": changes.len(),
        "changes": changes,
    }))
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn write_and_record_patch(
    state: &AppState,
    addr: u64,
    new_bytes: &[u8],
    note: Option<String>,
) -> ToolResult<(usize, Option<String>)> {
    let orig = state.memory.read_bytes(addr, new_bytes.len()).ok();
    let written = state.memory.write_bytes(addr, new_bytes)?;
    let patch_id = if let (Some(pid), Some(orig_bytes)) = (state.memory.attached_pid(), orig) {
        state
            .journal
            .record_patch(pid, addr, &orig_bytes, new_bytes, note)
            .ok()
            .map(|r| r.id)
    } else {
        None
    };
    Ok((written, patch_id))
}

pub fn register_memory_tools(reg: &mut ToolRegistry) {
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
        description: "Write raw hex bytes to target process memory (auto-recorded in Patch Journal).",
        input_schema: json!({
            "type": "object",
            "properties": {
                "address": { "type": "string" },
                "hex": { "type": "string", "description": "Hex bytes e.g. \"90 90\" or \"DEADBEEF\"" },
                "note": { "type": "string" }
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
                if hex_str.len() > MAX_SINGLE_READ_BYTES * 4 + 64 {
                    return Err(ToolError::with_hint(
                        ErrorCode::InvalidParams,
                        "Hex payload exceeds 16 MiB write cap",
                        "Split large writes into chunks <= 16 MiB",
                    ));
                }
                let note = args.get("note").and_then(Value::as_str).map(String::from);
                let data = parse_hex_bytes(hex_str)?;
                let (written, patch_id) = write_and_record_patch(&state, addr, &data, note)?;
                Ok(json!({
                    "success": true,
                    "address": format!("0x{addr:X}"),
                    "bytes_written": written,
                    "patch_id": patch_id,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "read_typed",
        group: "memory",
        tier: Tier::Readonly,
        description: "Read a typed primitive (u8/i8/u16/i16/u32/i32/u64/i64/f32/f64/bool/ptr/vec3/vec3d).",
        input_schema: json!({
            "type": "object",
            "properties": {
                "address": { "type": "string" },
                "value_type": { "type": "string" }
            },
            "required": ["address", "value_type"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let addr = parse_address_arg(&args, "address")?;
                let ty = args
                    .get("value_type")
                    .or_else(|| args.get("type"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'value_type'"))?;
                let val = read_typed_value(state.memory.as_ref(), addr, ty)?;
                Ok(json!({
                    "success": true,
                    "address": format!("0x{addr:X}"),
                    "value_type": ty,
                    "value": val,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "write_typed",
        group: "memory",
        tier: Tier::Patch,
        description: "Write a typed primitive value to memory (auto-recorded in Patch Journal).",
        input_schema: json!({
            "type": "object",
            "properties": {
                "address": { "type": "string" },
                "value_type": { "type": "string" },
                "value": {},
                "note": { "type": "string" }
            },
            "required": ["address", "value_type", "value"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let addr = parse_address_arg(&args, "address")?;
                let ty = args
                    .get("value_type")
                    .or_else(|| args.get("type"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'value_type'"))?;
                let val = args
                    .get("value")
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'value'"))?;
                let note = args.get("note").and_then(Value::as_str).map(String::from);
                let bytes = encode_typed_value(ty, val, state.memory.is_64bit())?;
                let (written, patch_id) = write_and_record_patch(&state, addr, &bytes, note)?;
                Ok(json!({
                    "success": true,
                    "address": format!("0x{addr:X}"),
                    "value_type": ty,
                    "bytes_written": written,
                    "patch_id": patch_id,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "read_string",
        group: "memory",
        tier: Tier::Readonly,
        description: "Read a null-terminated UTF-8 or UTF-16 string from memory.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "address": { "type": "string" },
                "max_length": { "type": "integer", "minimum": 1, "maximum": 65536 },
                "encoding": { "type": "string", "enum": ["utf8", "utf16"] }
            },
            "required": ["address"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let addr = parse_address_arg(&args, "address")?;
                let max_len = args
                    .get("max_length")
                    .and_then(Value::as_u64)
                    .unwrap_or(256) as usize;
                let encoding = args
                    .get("encoding")
                    .and_then(Value::as_str)
                    .unwrap_or("utf8");
                let text = read_string_value(state.memory.as_ref(), addr, max_len, encoding)?;
                Ok(json!({
                    "success": true,
                    "address": format!("0x{addr:X}"),
                    "encoding": encoding,
                    "value": text,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "write_string",
        group: "memory",
        tier: Tier::Patch,
        description: "Write a UTF-8 or UTF-16 string to memory (auto-recorded in Patch Journal).",
        input_schema: json!({
            "type": "object",
            "properties": {
                "address": { "type": "string" },
                "value": { "type": "string" },
                "encoding": { "type": "string", "enum": ["utf8", "utf16"] },
                "null_terminate": { "type": "boolean" },
                "note": { "type": "string" }
            },
            "required": ["address", "value"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let addr = parse_address_arg(&args, "address")?;
                let text = args
                    .get("value")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'value'"))?;
                let encoding = args
                    .get("encoding")
                    .and_then(Value::as_str)
                    .unwrap_or("utf8");
                let null_term = args
                    .get("null_terminate")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let note = args.get("note").and_then(Value::as_str).map(String::from);

                let bytes = match encoding.to_ascii_lowercase().as_str() {
                    "utf8" | "ascii" => {
                        let mut v = text.as_bytes().to_vec();
                        if null_term {
                            v.push(0);
                        }
                        v
                    }
                    "utf16" | "utf16le" | "wide" => {
                        let mut v = Vec::with_capacity((text.len() + 1) * 2);
                        for u in text.encode_utf16() {
                            v.extend_from_slice(&u.to_le_bytes());
                        }
                        if null_term {
                            v.extend_from_slice(&[0, 0]);
                        }
                        v
                    }
                    other => {
                        return Err(ToolError::new(
                            ErrorCode::InvalidParams,
                            format!("Unsupported encoding '{other}'"),
                        ));
                    }
                };
                let (written, patch_id) = write_and_record_patch(&state, addr, &bytes, note)?;
                Ok(json!({
                    "success": true,
                    "address": format!("0x{addr:X}"),
                    "bytes_written": written,
                    "patch_id": patch_id,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "read_struct",
        group: "memory",
        tier: Tier::Readonly,
        description: "Read multiple typed fields at given offsets relative to a base address.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "address": { "type": "string" },
                "fields": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "name": { "type": "string" },
                            "field_type": { "type": "string" },
                            "offset": { "type": ["integer", "string"] },
                            "size": { "type": "integer" }
                        },
                        "required": ["name", "field_type", "offset"]
                    }
                }
            },
            "required": ["address", "fields"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let base = parse_address_arg(&args, "address")?;
                let fields = args
                    .get("fields")
                    .and_then(Value::as_array)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing array 'fields'"))?;
                let mut out = Map::new();
                for f in fields {
                    let name = f
                        .get("name")
                        .and_then(Value::as_str)
                        .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Field missing 'name'"))?;
                    let ftype = f
                        .get("field_type")
                        .or_else(|| f.get("type"))
                        .and_then(Value::as_str)
                        .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Field missing 'field_type'"))?;
                    let off = parse_address_arg(f, "offset")?;
                    let size = f.get("size").and_then(Value::as_u64).map(|v| v as usize);
                    let addr = base.checked_add(off).ok_or_else(|| {
                        ToolError::new(ErrorCode::InvalidAddress, "Field offset overflow")
                    })?;
                    let val = read_typed_field(state.memory.as_ref(), addr, ftype, size)?;
                    out.insert(name.to_string(), val);
                }
                Ok(json!({
                    "success": true,
                    "address": format!("0x{base:X}"),
                    "fields": out,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "compare_memory",
        group: "memory",
        tier: Tier::Readonly,
        description: "Compare two memory ranges of equal size and report differing offsets.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "address_a": { "type": "string" },
                "address_b": { "type": "string" },
                "size": { "type": "integer", "minimum": 1, "maximum": 16777216 }
            },
            "required": ["address_a", "address_b", "size"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let a = parse_address_arg(&args, "address_a")?;
                let b = parse_address_arg(&args, "address_b")?;
                let size = args
                    .get("size")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'size'"))?
                    as usize;
                let ba = state.memory.read_bytes(a, size)?;
                let bb = state.memory.read_bytes(b, size)?;
                let diffs = diff_byte_slices(a, &ba, &bb);
                Ok(json!({
                    "success": true,
                    "equal": diffs.is_empty(),
                    "size": size,
                    "diff_ranges": diffs.len(),
                    "diffs": diffs,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "checksum_memory",
        group: "memory",
        tier: Tier::Readonly,
        description: "Compute CRC32, MD5, and SHA-256 digests of a target memory range.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "address": { "type": "string" },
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
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'size'"))?
                    as usize;
                let data = state.memory.read_bytes(addr, size)?;
                let crc = crc32_ieee(&data);
                let md5_hex = format!("{:x}", Md5::digest(&data));
                let sha256_hex = format!("{:x}", Sha256::digest(&data));
                Ok(json!({
                    "success": true,
                    "address": format!("0x{addr:X}"),
                    "size": data.len(),
                    "crc32": format!("0x{crc:08X}"),
                    "md5": md5_hex,
                    "sha256": sha256_hex,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "snapshot_region",
        group: "memory",
        tier: Tier::Readonly,
        description: "Capture an in-memory snapshot of a region for later diffing.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "address": { "type": "string" },
                "size": { "type": "integer", "minimum": 1, "maximum": 16777216 },
                "label": { "type": "string" }
            },
            "required": ["address", "size"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let addr = parse_address_arg(&args, "address")?;
                let size = args
                    .get("size")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'size'"))?
                    as usize;
                let label = args.get("label").and_then(Value::as_str).map(String::from);
                create_snapshot(&state, addr, size, label)
            })
        }),
    });

    reg.register(ToolDef {
        name: "diff_snapshots",
        group: "memory",
        tier: Tier::Readonly,
        description: "Diff two saved snapshots (or one snapshot against live memory if snapshot_b omitted).",
        input_schema: json!({
            "type": "object",
            "properties": {
                "snapshot_a": { "type": "string" },
                "snapshot_b": { "type": "string" }
            },
            "required": ["snapshot_a"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let a = args
                    .get("snapshot_a")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'snapshot_a'"))?;
                let b = args.get("snapshot_b").and_then(Value::as_str);
                diff_snapshots_impl(&state, a, b)
            })
        }),
    });

    reg.register(ToolDef {
        name: "delete_snapshot",
        group: "memory",
        tier: Tier::Analysis,
        description: "Delete a saved memory snapshot by ID.",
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
                let removed = state
                    .snapshots
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(id)
                    .is_some();
                if !removed {
                    return Err(ToolError::new(
                        ErrorCode::NotFound,
                        format!("Snapshot '{id}' not found"),
                    ));
                }
                Ok(json!({ "success": true, "deleted": id }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "list_snapshots",
        group: "memory",
        tier: Tier::Readonly,
        description: "List saved memory snapshots.",
        input_schema: json!({ "type": "object", "properties": {} }),
        handler: Arc::new(|state, _| {
            Box::pin(async move {
                let snaps = state.snapshots.lock().unwrap_or_else(|e| e.into_inner());
                let items: Vec<Value> = snaps
                    .values()
                    .map(|s| {
                        json!({
                            "id": s.id,
                            "pid": s.pid,
                            "address": format!("0x{:X}", s.address),
                            "size": s.size,
                            "label": s.label,
                            "created_ms": s.created_ms,
                        })
                    })
                    .collect();
                Ok(json!({ "success": true, "total": items.len(), "snapshots": items }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "allocate_memory",
        group: "memory",
        tier: Tier::Patch,
        description: "Allocate RWX/RW memory inside the target process.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "size": { "type": "integer", "minimum": 1, "maximum": 16777216 },
                "near_address": { "type": "string" }
            },
            "required": ["size"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let size = args
                    .get("size")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'size'"))?;
                let near = args.get("near_address").cloned();
                state
                    .lua
                    .call(
                        "allocate_memory",
                        json!({ "size": size, "near_address": near }),
                        Duration::from_secs(10),
                    )
                    .await
            })
        }),
    });

    reg.register(ToolDef {
        name: "free_memory",
        group: "memory",
        tier: Tier::Patch,
        description: "Free previously allocated memory in the target process.",
        input_schema: json!({
            "type": "object",
            "properties": { "address": { "type": "string" } },
            "required": ["address"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let addr = parse_address_arg(&args, "address")?;
                state
                    .lua
                    .call(
                        "free_memory",
                        json!({ "address": format!("0x{addr:X}") }),
                        Duration::from_secs(10),
                    )
                    .await
            })
        }),
    });

    reg.register(ToolDef {
        name: "set_memory_protection",
        group: "memory",
        tier: Tier::Patch,
        description: "Change page protection on a target process memory range (e.g. RW, RX, RWX).",
        input_schema: json!({
            "type": "object",
            "properties": {
                "address": { "type": "string" },
                "size": { "type": "integer", "minimum": 1 },
                "protection": { "type": "string", "enum": ["R", "RW", "RX", "RWX"] }
            },
            "required": ["address", "size", "protection"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let addr = parse_address_arg(&args, "address")?;
                let size = args
                    .get("size")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'size'"))?;
                let prot = args
                    .get("protection")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'protection'"))?;
                state
                    .lua
                    .call(
                        "set_memory_protection",
                        json!({ "address": format!("0x{addr:X}"), "size": size, "protection": prot }),
                        Duration::from_secs(10),
                    )
                    .await
            })
        }),
    });

    reg.register(ToolDef {
        name: "list_patches",
        group: "memory",
        tier: Tier::Readonly,
        description: "List memory patches recorded in the persistent Patch Journal.",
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
                let (items, total) = state.journal.list_patches(offset, limit);
                let returned = items.len();
                Ok(json!({
                    "success": true,
                    "offset": offset,
                    "limit": limit,
                    "total": total,
                    "returned": returned,
                    "patches": items,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "undo_patch",
        group: "memory",
        tier: Tier::Patch,
        description: "Revert a recorded patch by ID, restoring its original bytes in target memory.",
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
                let rec = state.journal.undo_patch(id, state.memory.as_ref())?;
                Ok(json!({ "success": true, "patch": rec }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "drop_patches",
        group: "memory",
        tier: Tier::Patch,
        description: "Clear all recorded entries from the Patch Journal without modifying memory.",
        input_schema: json!({ "type": "object", "properties": {} }),
        handler: Arc::new(|state, _| {
            Box::pin(async move {
                let count = state.journal.drop_patches()?;
                Ok(json!({ "success": true, "dropped": count }))
            })
        }),
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ce_sdk::memory_backend::MockMemoryBackend;
    use crate::config::Config;
    use crate::lua_bridge::MockLuaExecutor;

    #[test]
    fn test_read_write_typed_and_string_utf8_utf16() {
        let mem = MockMemoryBackend::new(Some(101), true);

        write_typed_value(&mem, 0x1000, "i32", &json!(-12345)).unwrap();
        assert_eq!(read_typed_value(&mem, 0x1000, "i32").unwrap(), json!(-12345));

        write_typed_value(&mem, 0x1010, "u64", &json!(0x1122334455667788u64)).unwrap();
        assert_eq!(
            read_typed_value(&mem, 0x1010, "u64").unwrap(),
            json!(0x1122334455667788u64)
        );

        write_typed_value(&mem, 0x1020, "f32", &json!(42.5)).unwrap();
        assert_eq!(read_typed_value(&mem, 0x1020, "f32").unwrap(), json!(42.5));

        write_typed_value(&mem, 0x1030, "f64", &json!(3.1415926535)).unwrap();
        assert_eq!(
            read_typed_value(&mem, 0x1030, "f64").unwrap(),
            json!(3.1415926535)
        );

        write_string_value(&mem, 0x2000, "XoRLiO", "utf8", true).unwrap();
        assert_eq!(read_string_value(&mem, 0x2000, 32, "utf8").unwrap(), "XoRLiO");

        write_string_value(&mem, 0x2100, "HeroUnit", "utf16", true).unwrap();
        assert_eq!(
            read_string_value(&mem, 0x2100, 32, "utf16").unwrap(),
            "HeroUnit"
        );
    }

    #[test]
    fn test_snapshot_and_diff_detects_changed_offsets() {
        let dir = std::env::temp_dir().join(format!("ce_mcp_snap_{}", uuid::Uuid::new_v4()));
        let mem = Arc::new(MockMemoryBackend::new(Some(101), true));
        mem.seed(0x5000, &vec![0xAAu8; 256]);
        let lua = Arc::new(MockLuaExecutor::new());
        let state = AppState::new(Config::default(), dir.join("config.json"), mem.clone(), lua);

        let snap1 = create_snapshot(&state, 0x5000, 256, Some("before".into())).unwrap();
        let id1 = snap1["id"].as_str().unwrap().to_string();

        mem.write_bytes(0x5010, &[1, 2, 3, 4]).unwrap();
        mem.write_bytes(0x5080, &[0xFF, 0xEE]).unwrap();

        let snap2 = create_snapshot(&state, 0x5000, 256, Some("after".into())).unwrap();
        let id2 = snap2["id"].as_str().unwrap().to_string();

        let diff = diff_snapshots_impl(&state, &id1, Some(&id2)).unwrap();
        let ranges = diff["changes"].as_array().expect("changes array");
        assert_eq!(ranges.len(), 2);
        assert_eq!(ranges[0]["offset"], 0x10);
        assert_eq!(ranges[0]["size"], 4);
        assert_eq!(ranges[1]["offset"], 0x80);
        assert_eq!(ranges[1]["size"], 2);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
