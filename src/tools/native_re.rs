use crate::ce_sdk::memory_backend::{MemoryBackend, MemoryRegion};
use crate::error::{ErrorCode, ToolError, ToolResult};
use crate::jobs::CancellationToken;
use crate::kb::{follow_pointer_chain, read_typed_field};
use crate::mcp::{
    ToolDef, ToolRegistry, classify_engine_from_modules, format_hex_bytes, parse_address_arg,
};
use crate::policy::Tier;
use crate::tools::core::list_modules_win32;
use crate::tools::memory::diff_byte_slices;
use crate::tools::pe_analysis::demangle_msvc_rtti_name;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub fn identify_engine_from_module_names(
    modules: &[String],
) -> (&'static str, &'static str, Vec<&'static str>) {
    classify_engine_from_modules(modules)
}

fn is_ptr_in_regions(addr: u64, regions: &[MemoryRegion]) -> bool {
    if addr < 0x10000 {
        return false;
    }
    regions
        .iter()
        .any(|r| addr >= r.base && addr < r.base.saturating_add(r.size as u64))
}

fn try_extract_utf8_string(slice: &[u8]) -> Option<String> {
    let mut len = 0;
    for &b in slice.iter().take(64) {
        if b == 0 {
            break;
        }
        if !(0x20..=0x7E).contains(&b) {
            return None;
        }
        len += 1;
    }
    if len >= 4 && len < slice.len() && slice[len] == 0 {
        Some(String::from_utf8_lossy(&slice[..len]).into_owned())
    } else {
        None
    }
}

fn try_extract_utf16_string(slice: &[u8]) -> Option<String> {
    if slice.len() < 10 {
        return None;
    }
    let mut u16s = Vec::new();
    let mut saw_nul = false;
    for chunk in slice.chunks_exact(2).take(64) {
        let c = u16::from_le_bytes([chunk[0], chunk[1]]);
        if c == 0 {
            saw_nul = true;
            break;
        }
        if !(0x20..=0x7E).contains(&c) {
            return None;
        }
        u16s.push(c);
    }
    if saw_nul && u16s.len() >= 4 {
        Some(String::from_utf16_lossy(&u16s))
    } else {
        None
    }
}

fn try_rtti_at_vtable(mem: &dyn MemoryBackend, vtable: u64) -> Option<String> {
    if vtable < 0x10008 {
        return None;
    }
    let col_ptr_bytes = mem.read_bytes(vtable - 8, 8).ok()?;
    let col_va = u64::from_le_bytes(col_ptr_bytes[..8].try_into().ok()?);
    if col_va < 0x10000 {
        return None;
    }
    let col = mem.read_bytes(col_va, 24).ok()?;
    let sig = u32::from_le_bytes(col[0..4].try_into().ok()?);
    let td_rva = u32::from_le_bytes(col[12..16].try_into().ok()?);
    let self_rva = u32::from_le_bytes(col[20..24].try_into().ok()?);
    if sig != 1 || self_rva == 0 || col_va < self_rva as u64 {
        return None;
    }
    let img_base = col_va - self_rva as u64;
    let nbuf = mem.read_bytes(img_base + td_rva as u64 + 16, 128).ok()?;
    let end = nbuf.iter().position(|&c| c == 0).unwrap_or(nbuf.len());
    let raw = String::from_utf8_lossy(&nbuf[..end]).into_owned();
    if raw.starts_with(".?A") {
        Some(demangle_msvc_rtti_name(&raw))
    } else {
        None
    }
}

/// Heuristically classifies each slot in an unknown struct buffer (vtables+RTTI, pointers,
/// TArray/vector triplets, game floats, UTF-8/UTF-16 strings, and small integers).
pub fn probe_struct_memory(
    mem: &dyn MemoryBackend,
    base: u64,
    size: usize,
) -> ToolResult<Vec<Value>> {
    let clamped = size.clamp(8, 16384);
    let buf = mem.read_bytes(base, clamped)?;
    let regions = mem.readable_regions().unwrap_or_default();
    let is_64 = mem.is_64bit();
    let ptr_sz = if is_64 { 8usize } else { 4usize };

    let mut findings = Vec::new();
    let mut off = 0usize;

    while off + 4 <= buf.len() {
        // 1. Check for inline UTF-8 or UTF-16 string
        if let Some(s) = try_extract_utf8_string(&buf[off..]) {
            let advance = (s.len() + 1).div_ceil(4) * 4;
            findings.push(json!({
                "offset": off,
                "offset_hex": format!("0x{off:X}"),
                "kind": "utf8_string",
                "value": s,
            }));
            off += advance.max(4);
            continue;
        }
        if let Some(s) = try_extract_utf16_string(&buf[off..]) {
            let advance = ((s.len() + 1) * 2).div_ceil(4) * 4;
            findings.push(json!({
                "offset": off,
                "offset_hex": format!("0x{off:X}"),
                "kind": "utf16_string",
                "value": s,
            }));
            off += advance.max(4);
            continue;
        }

        // 2. Pointer / VTable / TArray check on pointer-aligned slots
        if off % ptr_sz == 0 && off + ptr_sz <= buf.len() {
            let ptr_val = if is_64 {
                u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
            } else {
                u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()) as u64
            };

            if is_ptr_in_regions(ptr_val, &regions) {
                // Check TArray<T> triplet: (T* Data, i32 Num, i32 Max)
                if off + ptr_sz + 8 <= buf.len() {
                    let num = i32::from_le_bytes(buf[off + ptr_sz..off + ptr_sz + 4].try_into().unwrap());
                    let max = i32::from_le_bytes(buf[off + ptr_sz + 4..off + ptr_sz + 8].try_into().unwrap());
                    if num > 0 && num <= max && max <= 1_000_000 {
                        findings.push(json!({
                            "offset": off,
                            "offset_hex": format!("0x{off:X}"),
                            "kind": "tarray",
                            "data_ptr": format!("0x{ptr_val:X}"),
                            "count": num,
                            "capacity": max,
                        }));
                        off += ptr_sz + 8;
                        continue;
                    }
                }

                // Check if pointer is a vtable with RTTI
                if is_64
                    && let Some(rtti) = try_rtti_at_vtable(mem, ptr_val)
                {
                    findings.push(json!({
                        "offset": off,
                        "offset_hex": format!("0x{off:X}"),
                        "kind": "vtable",
                        "value": format!("0x{ptr_val:X}"),
                        "rtti_class": rtti,
                    }));
                    off += ptr_sz;
                    continue;
                }

                findings.push(json!({
                    "offset": off,
                    "offset_hex": format!("0x{off:X}"),
                    "kind": "pointer",
                    "value": format!("0x{ptr_val:X}"),
                }));
                off += ptr_sz;
                continue;
            }
        }

        // 3. Game float / Vec3 / i32 check
        let raw_u32 = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
        if raw_u32 != 0 {
            let f = f32::from_bits(raw_u32);
            let abs_f = f.abs();
            let looks_like_game_float = f.is_finite()
                && abs_f >= 1e-4
                && abs_f <= 1e7
                && (raw_u32 & 0x7F80_0000) != 0;
            if looks_like_game_float {
                findings.push(json!({
                    "offset": off,
                    "offset_hex": format!("0x{off:X}"),
                    "kind": "float",
                    "value": f,
                }));
            } else {
                let i = raw_u32 as i32;
                if (-10_000_000..=10_000_000).contains(&i) {
                    findings.push(json!({
                        "offset": off,
                        "offset_hex": format!("0x{off:X}"),
                        "kind": "i32",
                        "value": i,
                    }));
                }
            }
        }
        off += 4;
    }

    Ok(findings)
}

/// Non-invasive high-frequency memory change monitor (no debugger / no breakpoints).
pub async fn watch_memory_diff_impl(
    mem: Arc<dyn MemoryBackend>,
    addr: u64,
    size: usize,
    duration: Duration,
    interval: Duration,
    token: CancellationToken,
) -> ToolResult<Value> {
    let clamped_size = size.clamp(1, 65536);
    let baseline = mem.read_bytes(addr, clamped_size)?;
    let mut prev = baseline.clone();

    struct ByteChange {
        first: u8,
        last: u8,
        mutations: u32,
    }
    let mut mutated: BTreeMap<usize, ByteChange> = BTreeMap::new();
    let start = Instant::now();
    let mut samples: u32 = 0;

    while start.elapsed() < duration && !token.is_cancelled() {
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            _ = token.cancelled() => { break; }
        }
        let Ok(cur) = mem.read_bytes(addr, clamped_size) else {
            break;
        };
        samples += 1;
        for i in 0..cur.len().min(prev.len()) {
            if cur[i] != prev[i] {
                mutated
                    .entry(i)
                    .and_modify(|e| {
                        e.last = cur[i];
                        e.mutations += 1;
                    })
                    .or_insert(ByteChange {
                        first: baseline[i],
                        last: cur[i],
                        mutations: 1,
                    });
            }
        }
        prev = cur;
    }

    let entries: Vec<Value> = mutated
        .into_iter()
        .map(|(off, ch)| {
            json!({
                "offset": off,
                "offset_hex": format!("0x{off:X}"),
                "address": format!("0x{:X}", addr + off as u64),
                "before_hex": format!("{:02X}", ch.first),
                "after_hex": format!("{:02X}", ch.last),
                "mutations": ch.mutations,
            })
        })
        .collect();

    Ok(json!({
        "success": true,
        "address": format!("0x{addr:X}"),
        "size": clamped_size,
        "elapsed_ms": start.elapsed().as_millis() as u64,
        "samples": samples,
        "mutated_count": entries.len(),
        "mutated_offsets": entries,
    }))
}

pub fn register_native_re_tools(reg: &mut ToolRegistry) {
    reg.register(ToolDef {
        name: "auto_identify_engine",
        group: "native_re",
        tier: Tier::Readonly,
        description: "Detect target game engine (Unity Mono/IL2CPP, UE4/5, Godot, Source, .NET, Native) and anti-cheat modules; recommend toolset.",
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
                    list_modules_win32(pid)
                        .into_iter()
                        .map(|m| m.name)
                        .collect::<Vec<_>>()
                })
                .await
                .unwrap_or_default();
                let (engine, recommended_toolset, anti_cheat) =
                    identify_engine_from_module_names(&modules);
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
        name: "smart_struct_probe",
        group: "native_re",
        tier: Tier::Readonly,
        description: "Heuristically classify memory slots at an address: vtables+RTTI, pointers, TArrays, game floats, UTF-8/UTF-16 strings.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "address": { "type": "string" },
                "size": { "type": "integer", "minimum": 8, "maximum": 16384 }
            },
            "required": ["address"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let addr = parse_address_arg(&args, "address")?;
                let size = args
                    .get("size")
                    .and_then(Value::as_u64)
                    .unwrap_or(256)
                    .clamp(8, 16384) as usize;
                let mem = state.memory.clone();
                let findings = tokio::task::spawn_blocking(move || {
                    probe_struct_memory(mem.as_ref(), addr, size)
                })
                .await
                .map_err(|e| ToolError::new(ErrorCode::InternalError, format!("Join error: {e}")))??;
                Ok(json!({
                    "success": true,
                    "address": format!("0x{addr:X}"),
                    "size": size,
                    "finding_count": findings.len(),
                    "findings": findings,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "watch_memory_diff",
        group: "native_re",
        tier: Tier::Readonly,
        description: "High-frequency non-invasive memory change monitor (60-1000 Hz) without breakpoints or debugger.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "address": { "type": "string" },
                "size": { "type": "integer", "minimum": 1, "maximum": 65536 },
                "duration_ms": { "type": "integer", "minimum": 10, "maximum": 10000 },
                "hz": { "type": "integer", "minimum": 10, "maximum": 1000 }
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
                let duration_ms = args
                    .get("duration_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or(1000)
                    .clamp(10, 10_000);
                let hz = args
                    .get("hz")
                    .and_then(Value::as_u64)
                    .unwrap_or(120)
                    .clamp(10, 1000);
                let interval = Duration::from_micros((1_000_000 / hz).max(1000));
                watch_memory_diff_impl(
                    state.memory.clone(),
                    addr,
                    size,
                    Duration::from_millis(duration_ms),
                    interval,
                    CancellationToken::new(),
                )
                .await
            })
        }),
    });

    reg.register(ToolDef {
        name: "diff_memory_snapshots_labeled",
        group: "native_re",
        tier: Tier::Readonly,
        description: "Diff two snapshots (or snapshot vs live memory) and overlay Game KB struct field names onto changed offsets.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "snapshot_a": { "type": "string" },
                "snapshot_b": { "type": "string" },
                "struct_name": { "type": "string" },
                "game_id": { "type": "string" }
            },
            "required": ["snapshot_a", "struct_name"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let snap_a = args
                    .get("snapshot_a")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'snapshot_a'"))?;
                let snap_b = args.get("snapshot_b").and_then(Value::as_str);
                let struct_name = args
                    .get("struct_name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'struct_name'"))?;
                let game_id = args
                    .get("game_id")
                    .and_then(Value::as_str)
                    .map(String::from)
                    .unwrap_or_else(|| state.kb.active_game_id(state.memory.as_ref()));

                let kb_struct = state.kb.get_struct(&game_id, struct_name)?;
                let (base_addr, data_a) = {
                    let snaps = state.snapshots.lock().unwrap_or_else(|e| e.into_inner());
                    let a = snaps.get(snap_a).ok_or_else(|| {
                        ToolError::new(ErrorCode::NotFound, format!("Snapshot '{snap_a}' not found"))
                    })?;
                    (a.address, a.data.clone())
                };
                let data_b = match snap_b {
                    Some(bid) => {
                        let snaps = state.snapshots.lock().unwrap_or_else(|e| e.into_inner());
                        snaps
                            .get(bid)
                            .ok_or_else(|| {
                                ToolError::new(
                                    ErrorCode::NotFound,
                                    format!("Snapshot '{bid}' not found"),
                                )
                            })?
                            .data
                            .clone()
                    }
                    None => state.memory.read_bytes(base_addr, data_a.len())?,
                };

                let raw_changes = diff_byte_slices(base_addr, &data_a, &data_b);
                let labeled: Vec<Value> = raw_changes
                    .into_iter()
                    .map(|mut c| {
                        let off = c["offset"].as_u64().unwrap_or(0);
                        let sz = c["size"].as_u64().unwrap_or(1);
                        let matching_fields: Vec<Value> = kb_struct
                            .fields
                            .iter()
                            .filter(|f| {
                                let f_sz = f.size.unwrap_or(4) as u64;
                                off < f.offset + f_sz && off + sz > f.offset
                            })
                            .map(|f| {
                                json!({
                                    "name": f.name,
                                    "field_type": f.field_type,
                                    "field_offset": format!("0x{:X}", f.offset),
                                })
                            })
                            .collect();
                        c["matching_fields"] = json!(matching_fields);
                        c
                    })
                    .collect();

                Ok(json!({
                    "success": true,
                    "struct_name": struct_name,
                    "game_id": game_id,
                    "base_address": format!("0x{base_addr:X}"),
                    "changed_ranges": labeled.len(),
                    "changes": labeled,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "read_pointer_chain_typed",
        group: "native_re",
        tier: Tier::Readonly,
        description: "Dereference a multi-level pointer chain and decode the final typed value or Game KB struct in 1 call.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "base": { "type": "string" },
                "offsets": { "type": "array", "items": { "type": ["integer", "string"] } },
                "value_type": { "type": "string" },
                "kb_struct": { "type": "string" },
                "game_id": { "type": "string" },
                "size": { "type": "integer" }
            },
            "required": ["base", "offsets"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let base = parse_address_arg(&args, "base")?;
                let offsets: Vec<i64> = args
                    .get("offsets")
                    .and_then(Value::as_array)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing array 'offsets'"))?
                    .iter()
                    .filter_map(|v| {
                        if let Some(n) = v.as_i64() {
                            Some(n)
                        } else if let Some(s) = v.as_str() {
                            let t = s.trim();
                            if let Some(h) = t.strip_prefix("-0x").or_else(|| t.strip_prefix("-0X")) {
                                i64::from_str_radix(h, 16).ok().map(|x| -x)
                            } else if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                                i64::from_str_radix(h, 16).ok()
                            } else {
                                t.parse::<i64>().ok()
                            }
                        } else {
                            None
                        }
                    })
                    .collect();

                let final_addr = follow_pointer_chain(state.memory.as_ref(), base, &offsets)?;
                if let Some(st_name) = args.get("kb_struct").and_then(Value::as_str) {
                    let game_id = args
                        .get("game_id")
                        .and_then(Value::as_str)
                        .map(String::from)
                        .unwrap_or_else(|| state.kb.active_game_id(state.memory.as_ref()));
                    let st_val = state
                        .kb
                        .read_struct(&game_id, st_name, final_addr, state.memory.as_ref())?;
                    return Ok(json!({
                        "success": true,
                        "resolved_address": format!("0x{final_addr:X}"),
                        "struct_data": st_val,
                    }));
                }

                let ty = args
                    .get("value_type")
                    .and_then(Value::as_str)
                    .unwrap_or("bytes");
                let size_hint = args.get("size").and_then(Value::as_u64).map(|v| v as usize);
                let val = if ty == "bytes" {
                    let b = state
                        .memory
                        .read_bytes(final_addr, size_hint.unwrap_or(16).clamp(1, 4096))?;
                    json!(format_hex_bytes(&b))
                } else {
                    read_typed_field(state.memory.as_ref(), final_addr, ty, size_hint)?
                };
                Ok(json!({
                    "success": true,
                    "resolved_address": format!("0x{final_addr:X}"),
                    "value_type": ty,
                    "value": val,
                }))
            })
        }),
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ce_sdk::memory_backend::MockMemoryBackend;
    use windows_sys::Win32::System::Memory::{MEM_COMMIT, PAGE_READWRITE};

    #[test]
    fn test_smart_struct_probe_classifies_float_ptr_and_utf8_string() {
        let mem = MockMemoryBackend::new(Some(100), true);
        let target_ptr = 0x2000_0000u64;
        mem.add_region(MemoryRegion {
            base: target_ptr,
            size: 0x1000,
            state: MEM_COMMIT,
            protect: PAGE_READWRITE,
        });
        mem.seed(target_ptr, &[0x11; 16]);

        let base = 0x1000_0000u64;
        let mut raw = vec![0u8; 64];
        raw[0..8].copy_from_slice(&target_ptr.to_le_bytes());
        raw[0x10..0x14].copy_from_slice(&100.0f32.to_le_bytes());
        raw[0x20..0x25].copy_from_slice(b"Hero\0");
        mem.seed(base, &raw);

        let findings = probe_struct_memory(&mem, base, 64).expect("probe_struct_memory");
        assert!(findings.iter().any(|f| f["offset"] == 0x00 && f["kind"] == "pointer"));
        assert!(
            findings
                .iter()
                .any(|f| f["offset"] == 0x10 && f["kind"] == "float" && f["value"] == 100.0)
        );
        assert!(
            findings
                .iter()
                .any(|f| f["offset"] == 0x20 && f["kind"] == "utf8_string" && f["value"] == "Hero")
        );
    }

    #[tokio::test]
    async fn test_watch_memory_diff_reports_mutated_offsets_without_debugger() {
        let mem = Arc::new(MockMemoryBackend::new(Some(100), true));
        mem.seed(0x8000, &vec![0u8; 32]);

        let mem_bg = mem.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(8)).await;
            let _ = mem_bg.write_bytes(0x8008, &[0xDE, 0xAD, 0xBE, 0xEF]);
        });

        let token = CancellationToken::new();
        let res = watch_memory_diff_impl(
            mem,
            0x8000,
            32,
            Duration::from_millis(40),
            Duration::from_millis(2),
            token,
        )
        .await
        .expect("watch_memory_diff");

        let changes = res["mutated_offsets"].as_array().expect("mutated_offsets");
        assert!(changes.iter().any(|c| c["offset"] == 0x08 && c["after_hex"] == "DE"));
    }

    #[test]
    fn test_auto_identify_engine_detects_unity_and_unreal_modules() {
        let (e1, t1, _) =
            identify_engine_from_module_names(&["Game.exe".into(), "GameAssembly.dll".into()]);
        assert_eq!(e1, "Unity-IL2CPP");
        assert_eq!(t1, "unity");

        let (e2, t2, _) =
            identify_engine_from_module_names(&["Game.exe".into(), "mono-2.0-bdwgc.dll".into()]);
        assert_eq!(e2, "Unity-Mono");
        assert_eq!(t2, "unity");

        let (e3, t3, _) =
            identify_engine_from_module_names(&["MyGame-Win64-Shipping.exe".into()]);
        assert_eq!(e3, "UnrealEngine");
        assert_eq!(t3, "unreal");
    }
}
