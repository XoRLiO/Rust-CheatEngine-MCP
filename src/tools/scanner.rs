use crate::ce_sdk::memory_backend::{MAX_SINGLE_READ_BYTES, MemoryBackend, MemoryRegion};
use crate::error::{ErrorCode, ToolError, ToolResult};
use crate::kb::{follow_pointer_chain, parse_aob_pattern};
use crate::mcp::{ToolDef, ToolRegistry, parse_address_arg};
use crate::policy::Tier;
use crate::tools::core::{ModuleEntry, list_modules_win32};
use crate::tools::pe_analysis::{parse_pe_from_memory, resolve_module_base};
use iced_x86::{Decoder, DecoderOptions, FlowControl};
use rayon::prelude::*;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
unsafe fn sse2_find_anchor_chunk(ptr: *const u8, needle: u8) -> u32 {
    use std::arch::x86_64::{_mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_set1_epi8};
    unsafe {
        let v_needle = _mm_set1_epi8(needle as i8);
        let v_chunk = _mm_loadu_si128(ptr as *const _);
        let cmp = _mm_cmpeq_epi8(v_chunk, v_needle);
        _mm_movemask_epi8(cmp) as u32
    }
}

/// Fast SSE2-accelerated AOB scanner with wildcard support (`None` = `??`).
pub fn aob_scan_buffer(buf: &[u8], pattern: &[Option<u8>], max_results: usize) -> Vec<usize> {
    if pattern.is_empty() || buf.len() < pattern.len() || max_results == 0 {
        return Vec::new();
    }
    let pat_len = pattern.len();
    let max_start = buf.len() - pat_len;

    // Choose a non-wildcard anchor byte (preferring non-0x00/non-0x90/non-0xCC for fewer false hits)
    let anchor_idx = pattern
        .iter()
        .enumerate()
        .filter_map(|(i, b)| b.map(|v| (i, v)))
        .min_by_key(|&(_, v)| match v {
            0x00 => 3u8,
            0x90 | 0xCC | 0xFF => 2,
            0x48 => 1,
            _ => 0,
        })
        .map(|(i, _)| i);

    let Some(a_idx) = anchor_idx else {
        return (0..=max_start).take(max_results).collect();
    };
    let anchor = pattern[a_idx].unwrap();
    let fixed_checks: Vec<(usize, u8)> = pattern
        .iter()
        .enumerate()
        .filter_map(|(i, b)| b.and_then(|v| if i == a_idx { None } else { Some((i, v)) }))
        .collect();

    let mut matches = Vec::new();
    let mut pos = 0usize;

    #[cfg(target_arch = "x86_64")]
    {
        while pos + 16 <= max_start + 1 {
            let mask = unsafe { sse2_find_anchor_chunk(buf.as_ptr().add(pos + a_idx), anchor) };
            let mut m = mask;
            while m != 0 {
                let bit = m.trailing_zeros() as usize;
                let cand = pos + bit;
                if cand <= max_start
                    && fixed_checks.iter().all(|&(j, want)| buf[cand + j] == want)
                {
                    matches.push(cand);
                    if matches.len() >= max_results {
                        return matches;
                    }
                }
                m &= m - 1;
            }
            pos += 16;
        }
    }

    while pos <= max_start {
        if buf[pos + a_idx] == anchor
            && fixed_checks.iter().all(|&(j, want)| buf[pos + j] == want)
        {
            matches.push(pos);
            if matches.len() >= max_results {
                return matches;
            }
        }
        pos += 1;
    }

    matches
}

pub fn scan_range_aob(
    mem: &dyn MemoryBackend,
    base: u64,
    size: usize,
    pat: &[Option<u8>],
    max_results: usize,
) -> Vec<u64> {
    let chunk_max = MAX_SINGLE_READ_BYTES.min(4 * 1024 * 1024);
    let overlap = pat.len().saturating_sub(1);
    let mut out = Vec::new();
    let mut offset = 0usize;

    while offset < size && out.len() < max_results {
        let len = (size - offset).min(chunk_max);
        if let Ok(buf) = mem.read_bytes(base + offset as u64, len) {
            let rem = max_results - out.len();
            for hit in aob_scan_buffer(&buf, pat, rem) {
                let va = base + offset as u64 + hit as u64;
                if out.last() != Some(&va) {
                    out.push(va);
                }
            }
        }
        if len <= overlap {
            break;
        }
        offset += len - overlap;
    }
    out
}

fn parse_offsets_array(val: &Value) -> Vec<i64> {
    val.as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| {
                    if let Some(n) = v.as_i64() {
                        Some(n)
                    } else if let Some(s) = v.as_str() {
                        let t = s.trim();
                        if let Some(h) = t.strip_prefix("-0x").or_else(|| t.strip_prefix("-0X")) {
                            i64::from_str_radix(h, 16).ok().map(|x| -x)
                        } else if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X"))
                        {
                            i64::from_str_radix(h, 16).ok()
                        } else {
                            t.parse::<i64>().ok()
                        }
                    } else {
                        None
                    }
                })
                .collect()
        })
        .unwrap_or_default()
}

fn find_code_xrefs_in_module(
    mem: &dyn MemoryBackend,
    base: u64,
    target: u64,
    limit: usize,
) -> ToolResult<Vec<Value>> {
    let pe = parse_pe_from_memory(mem, base)?;
    let bitness = if pe.is_pe64 { 64 } else { 32 };
    let mut xrefs = Vec::new();

    for sec in &pe.sections {
        if sec.virtual_size == 0 {
            continue;
        }
        let sec_va = base + sec.virtual_address as u64;
        let is_exec = (sec.characteristics & 0x2000_0000) != 0;
        let chunks = crate::tools::disasm::read_range_chunks(
            mem,
            sec_va,
            sec.virtual_size as usize,
            4 * 1024 * 1024,
            if is_exec { 16 } else { 8 },
        );
        let mut seen_va = BTreeSet::new();

        for (chunk_va, buf) in chunks {
            if is_exec {
                let mut dec = Decoder::with_ip(bitness, &buf, chunk_va, DecoderOptions::NONE);
                while dec.can_decode() && xrefs.len() < limit {
                    let instr = dec.decode();
                    if instr.is_invalid() {
                        continue;
                    }
                    let hit_kind = if instr.is_ip_rel_memory_operand()
                        && instr.ip_rel_memory_address() == target
                    {
                        Some("rip_rel")
                    } else if matches!(
                        instr.flow_control(),
                        FlowControl::Call
                            | FlowControl::ConditionalBranch
                            | FlowControl::UnconditionalBranch
                    ) && instr.near_branch_target() == target
                    {
                        Some(if instr.flow_control() == FlowControl::Call {
                            "call"
                        } else {
                            "branch"
                        })
                    } else {
                        None
                    };

                    if let Some(kind) = hit_kind
                        && seen_va.insert(instr.ip())
                    {
                        xrefs.push(json!({
                            "address": format!("0x{:X}", instr.ip()),
                            "rva": format!("0x{:X}", instr.ip() - base),
                            "section": sec.name,
                            "kind": kind,
                        }));
                    }
                }
            } else {
                let ptr_sz = if pe.is_pe64 { 8 } else { 4 };
                let needle: Vec<u8> = if pe.is_pe64 {
                    target.to_le_bytes().to_vec()
                } else {
                    (target as u32).to_le_bytes().to_vec()
                };
                let pat: Vec<Option<u8>> = needle.into_iter().map(Some).collect();
                for off in aob_scan_buffer(&buf, &pat, limit.saturating_sub(xrefs.len())) {
                    let va = chunk_va + off as u64;
                    if ((va - sec_va) as usize).is_multiple_of(ptr_sz) && seen_va.insert(va) {
                        xrefs.push(json!({
                            "address": format!("0x{va:X}"),
                            "rva": format!("0x{:X}", va - base),
                            "section": sec.name,
                            "kind": "data_ptr",
                        }));
                    }
                }
            }
            if xrefs.len() >= limit {
                break;
            }
        }
        if xrefs.len() >= limit {
            break;
        }
    }
    Ok(xrefs)
}

pub fn register_scanner_tools(reg: &mut ToolRegistry) {
    reg.register(ToolDef {
        name: "aob_scan",
        group: "scan",
        tier: Tier::Readonly,
        description: "Parallel SSE2 AOB pattern scan with wildcards (??) across readable memory regions.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "pattern": { "type": "string", "description": "Hex pattern e.g. \"48 8B ?? ?? ?? ?? ?? 48 85 C0\"" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 5000 }
            },
            "required": ["pattern"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let pat_str = args
                    .get("pattern")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'pattern'"))?;
                let pat = parse_aob_pattern(pat_str)?;
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(100)
                    .clamp(1, 5000) as usize;
                let mem = state.memory.clone();
                let hits = tokio::task::spawn_blocking(move || -> ToolResult<Vec<u64>> {
                    let regions: Vec<MemoryRegion> = mem.readable_regions()?;
                    let mut all: Vec<u64> = regions
                        .par_iter()
                        .flat_map(|r| scan_range_aob(mem.as_ref(), r.base, r.size, &pat, limit))
                        .collect();
                    all.sort_unstable();
                    all.dedup();
                    all.truncate(limit);
                    Ok(all)
                })
                .await
                .map_err(|e| ToolError::new(ErrorCode::InternalError, format!("Join error: {e}")))??;

                Ok(json!({
                    "success": true,
                    "pattern": pat_str,
                    "count": hits.len(),
                    "matches": hits.into_iter().map(|a| format!("0x{a:X}")).collect::<Vec<_>>(),
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "aob_scan_module",
        group: "scan",
        tier: Tier::Readonly,
        description: "Fast SSE2 AOB scan restricted to a single loaded module.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "module": { "type": "string" },
                "address": { "type": "string" },
                "pattern": { "type": "string" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 5000 }
            },
            "required": ["pattern"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let pat_str = args
                    .get("pattern")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'pattern'"))?;
                let pat = parse_aob_pattern(pat_str)?;
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(100)
                    .clamp(1, 5000) as usize;
                let (base, mod_info) = resolve_module_base(state.memory.attached_pid(), &args)?;
                let mod_size = mod_info
                    .as_ref()
                    .map(|m| m.size)
                    .or_else(|| {
                        parse_pe_from_memory(state.memory.as_ref(), base)
                            .ok()
                            .map(|p| p.image_size as usize)
                    })
                    .unwrap_or(0x10000);
                let mem = state.memory.clone();
                let hits = tokio::task::spawn_blocking(move || {
                    scan_range_aob(mem.as_ref(), base, mod_size, &pat, limit)
                })
                .await
                .unwrap_or_default();

                Ok(json!({
                    "success": true,
                    "module": mod_info.map(|m| m.name),
                    "base": format!("0x{base:X}"),
                    "count": hits.len(),
                    "matches": hits.into_iter().map(|a| json!({
                        "address": format!("0x{a:X}"),
                        "rva": format!("0x{:X}", a.saturating_sub(base)),
                    })).collect::<Vec<_>>(),
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "aob_scan_all_modules",
        group: "native_re",
        tier: Tier::Readonly,
        description: "Parallel SSE2 AOB scan across every loaded module in the attached process.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "pattern": { "type": "string" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 5000 }
            },
            "required": ["pattern"]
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
                let pat_str = args
                    .get("pattern")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'pattern'"))?;
                let pat = parse_aob_pattern(pat_str)?;
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(200)
                    .clamp(1, 5000) as usize;
                let mem = state.memory.clone();

                let results = tokio::task::spawn_blocking(move || {
                    let mods: Vec<ModuleEntry> = list_modules_win32(pid);
                    let mut found: Vec<(String, u64, u64)> = mods
                        .par_iter()
                        .flat_map(|m| {
                            scan_range_aob(mem.as_ref(), m.base, m.size, &pat, limit)
                                .into_iter()
                                .map(|va| (m.name.clone(), va, va.saturating_sub(m.base)))
                                .collect::<Vec<_>>()
                        })
                        .collect();
                    found.sort_by_key(|x| x.1);
                    found.truncate(limit);
                    found
                })
                .await
                .unwrap_or_default();

                Ok(json!({
                    "success": true,
                    "pattern": pat_str,
                    "count": results.len(),
                    "matches": results.into_iter().map(|(m, va, rva)| json!({
                        "module": m,
                        "address": format!("0x{va:X}"),
                        "rva": format!("0x{rva:X}"),
                    })).collect::<Vec<_>>(),
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "find_xrefs",
        group: "analysis",
        tier: Tier::Readonly,
        description: "Find code (RIP-relative, CALL, JMP) and data pointer cross-references to a target address.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "target": { "type": "string" },
                "module": { "type": "string" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 1000 }
            },
            "required": ["target"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let target = parse_address_arg(&args, "target")?;
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(100)
                    .clamp(1, 1000) as usize;
                let (base, mod_info) = resolve_module_base(state.memory.attached_pid(), &args)?;
                let mem = state.memory.clone();
                let xrefs = tokio::task::spawn_blocking(move || {
                    find_code_xrefs_in_module(mem.as_ref(), base, target, limit)
                })
                .await
                .map_err(|e| ToolError::new(ErrorCode::InternalError, format!("Join error: {e}")))??;

                Ok(json!({
                    "success": true,
                    "target": format!("0x{target:X}"),
                    "module": mod_info.map(|m| m.name),
                    "count": xrefs.len(),
                    "xrefs": xrefs,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "find_string_refs",
        group: "analysis",
        tier: Tier::Readonly,
        description: "Find UTF-8 or UTF-16 string occurrences in a module and locate code xrefs referencing them.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "text": { "type": "string" },
                "encoding": { "type": "string", "enum": ["utf8", "utf16"] },
                "module": { "type": "string" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 200 }
            },
            "required": ["text"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let text = args
                    .get("text")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'text'"))?
                    .to_string();
                let encoding = args
                    .get("encoding")
                    .and_then(Value::as_str)
                    .unwrap_or("utf8")
                    .to_ascii_lowercase();
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(50)
                    .clamp(1, 200) as usize;
                let (base, mod_info) = resolve_module_base(state.memory.attached_pid(), &args)?;
                let mod_size = mod_info.as_ref().map(|m| m.size).unwrap_or(0x100000);
                let mem = state.memory.clone();

                let results = tokio::task::spawn_blocking(move || -> ToolResult<Vec<Value>> {
                    let needle: Vec<u8> = if encoding == "utf16" {
                        text.encode_utf16()
                            .flat_map(|u| u.to_le_bytes())
                            .collect()
                    } else {
                        text.into_bytes()
                    };
                    let pat: Vec<Option<u8>> = needle.into_iter().map(Some).collect();
                    let str_addrs = scan_range_aob(mem.as_ref(), base, mod_size, &pat, limit.min(20));
                    let mut out = Vec::new();
                    for sa in str_addrs {
                        let xrefs = find_code_xrefs_in_module(mem.as_ref(), base, sa, 20)
                            .unwrap_or_default();
                        out.push(json!({
                            "string_address": format!("0x{sa:X}"),
                            "xref_count": xrefs.len(),
                            "xrefs": xrefs,
                        }));
                    }
                    Ok(out)
                })
                .await
                .map_err(|e| ToolError::new(ErrorCode::InternalError, format!("Join error: {e}")))??;

                Ok(json!({
                    "success": true,
                    "module": mod_info.map(|m| m.name),
                    "count": results.len(),
                    "results": results,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "find_code_caves",
        group: "analysis",
        tier: Tier::Readonly,
        description: "Find executable code caves (runs of 0x00, 0xCC, or 0x90) in a module.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "module": { "type": "string" },
                "address": { "type": "string" },
                "min_size": { "type": "integer", "minimum": 8, "maximum": 65536 },
                "limit": { "type": "integer", "minimum": 1, "maximum": 500 }
            }
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let min_size = args
                    .get("min_size")
                    .and_then(Value::as_u64)
                    .unwrap_or(64)
                    .clamp(8, 65536) as usize;
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(50)
                    .clamp(1, 500) as usize;
                let (base, mod_info) = resolve_module_base(state.memory.attached_pid(), &args)?;
                let pe = parse_pe_from_memory(state.memory.as_ref(), base)?;
                let mut caves = Vec::new();

                for sec in &pe.sections {
                    if (sec.characteristics & 0x2000_0000) == 0 || sec.virtual_size == 0 {
                        continue;
                    }
                    let sz = (sec.virtual_size as usize).min(MAX_SINGLE_READ_BYTES);
                    let sec_va = base + sec.virtual_address as u64;
                    let Ok(buf) = state.memory.read_bytes(sec_va, sz) else {
                        continue;
                    };
                    let mut i = 0;
                    while i < buf.len() && caves.len() < limit {
                        let b = buf[i];
                        if matches!(b, 0x00 | 0xCC | 0x90) {
                            let start = i;
                            while i < buf.len() && buf[i] == b {
                                i += 1;
                            }
                            let run_len = i - start;
                            if run_len >= min_size {
                                caves.push(json!({
                                    "address": format!("0x{:X}", sec_va + start as u64),
                                    "size": run_len,
                                    "fill_byte": format!("0x{b:02X}"),
                                    "section": sec.name,
                                }));
                            }
                        } else {
                            i += 1;
                        }
                    }
                }

                Ok(json!({
                    "success": true,
                    "module": mod_info.map(|m| m.name),
                    "count": caves.len(),
                    "caves": caves,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "find_pointer_chains_parallel",
        group: "native_re",
        tier: Tier::Readonly,
        description: "Multi-threaded reverse pointer scanner from static module addresses to a target address.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "target": { "type": "string" },
                "max_depth": { "type": "integer", "minimum": 1, "maximum": 4 },
                "max_offset": { "type": "integer", "minimum": 0, "maximum": 65536 },
                "limit": { "type": "integer", "minimum": 1, "maximum": 500 }
            },
            "required": ["target"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let target = parse_address_arg(&args, "target")?;
                let max_depth = args
                    .get("max_depth")
                    .and_then(Value::as_u64)
                    .unwrap_or(2)
                    .clamp(1, 4) as usize;
                let max_offset = args
                    .get("max_offset")
                    .and_then(Value::as_u64)
                    .unwrap_or(0x400)
                    .clamp(0, 0x10000);
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(100)
                    .clamp(1, 500) as usize;
                let mem = state.memory.clone();
                let pid = mem.attached_pid();
                let is_64 = mem.is_64bit();

                let chains = tokio::task::spawn_blocking(move || -> ToolResult<Vec<Value>> {
                    let mods = pid.map(list_modules_win32).unwrap_or_default();
                    let regions = mem.readable_regions()?;
                    let ptr_sz = if is_64 { 8usize } else { 4usize };

                    // Build map of pointer_slot_addr -> pointed_value across readable regions (capped for speed)
                    let mut ptr_pairs: Vec<(u64, u64)> = regions
                        .par_iter()
                        .take(512)
                        .flat_map(|r| {
                            let len = r.size.min(2 * 1024 * 1024);
                            let Ok(buf) = mem.read_bytes(r.base, len) else {
                                return Vec::new();
                            };
                            let mut local = Vec::new();
                            for off in (0..buf.len().saturating_sub(ptr_sz - 1)).step_by(ptr_sz) {
                                let v = if is_64 {
                                    u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
                                } else {
                                    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()) as u64
                                };
                                if (0x10000..0x0000_7FFF_FFFF_FFFF).contains(&v) {
                                    local.push((r.base + off as u64, v));
                                }
                            }
                            local
                        })
                        .collect();
                    ptr_pairs.sort_unstable_by_key(|p| p.1);

                    let module_of = |addr: u64| -> Option<(&str, u64)> {
                        mods.iter()
                            .find(|m| addr >= m.base && addr < m.base + m.size as u64)
                            .map(|m| (m.name.as_str(), addr - m.base))
                    };

                    // Reverse BFS from target up to max_depth
                    let mut frontier: Vec<(u64, Vec<u64>)> = vec![(target, Vec::new())];
                    let mut found = Vec::new();
                    let mut visited = BTreeSet::new();
                    visited.insert(target);

                    for _depth in 0..max_depth {
                        let mut next_frontier = Vec::new();
                        for (goal, suffix) in &frontier {
                            let low = goal.saturating_sub(max_offset);
                            let start_idx = ptr_pairs.partition_point(|p| p.1 < low);
                            for &(slot, val) in &ptr_pairs[start_idx..] {
                                if val > *goal {
                                    break;
                                }
                                let off = goal - val;
                                let mut path = Vec::with_capacity(suffix.len() + 1);
                                path.push(off);
                                path.extend_from_slice(suffix);

                                if let Some((mname, rva)) = module_of(slot) {
                                    found.push(json!({
                                        "module": mname,
                                        "base_rva": format!("0x{rva:X}"),
                                        "base_address": format!("0x{slot:X}"),
                                        "offsets": path.iter().map(|o| format!("0x{o:X}")).collect::<Vec<_>>(),
                                    }));
                                    if found.len() >= limit {
                                        return Ok(found);
                                    }
                                } else if visited.insert(slot) && next_frontier.len() < 4096 {
                                    next_frontier.push((slot, path));
                                }
                            }
                        }
                        if next_frontier.is_empty() {
                            break;
                        }
                        frontier = next_frontier;
                    }
                    Ok(found)
                })
                .await
                .map_err(|e| ToolError::new(ErrorCode::InternalError, format!("Join error: {e}")))??;

                Ok(json!({
                    "success": true,
                    "target": format!("0x{target:X}"),
                    "count": chains.len(),
                    "chains": chains,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "validate_pointer_chains",
        group: "analysis",
        tier: Tier::Readonly,
        description: "Dereference a batch of candidate pointer chains and report which resolve validly.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "chains": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "base": { "type": "string" },
                            "offsets": { "type": "array", "items": { "type": ["integer", "string"] } }
                        },
                        "required": ["base", "offsets"]
                    }
                },
                "expected_target": { "type": "string" }
            },
            "required": ["chains"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let chains = args
                    .get("chains")
                    .and_then(Value::as_array)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing array 'chains'"))?;
                let expected = if args.get("expected_target").is_some() {
                    Some(parse_address_arg(&args, "expected_target")?)
                } else {
                    None
                };
                let mut results = Vec::with_capacity(chains.len());
                let mut valid_count = 0usize;
                for c in chains {
                    let base = parse_address_arg(c, "base")?;
                    let offsets = c.get("offsets").map(parse_offsets_array).unwrap_or_default();
                    match follow_pointer_chain(state.memory.as_ref(), base, &offsets) {
                        Ok(resolved) => {
                            let matches_expected = expected.is_none_or(|e| e == resolved);
                            if matches_expected {
                                valid_count += 1;
                            }
                            results.push(json!({
                                "base": format!("0x{base:X}"),
                                "valid": matches_expected,
                                "resolved": format!("0x{resolved:X}"),
                            }));
                        }
                        Err(e) => {
                            results.push(json!({
                                "base": format!("0x{base:X}"),
                                "valid": false,
                                "error": e.message,
                            }));
                        }
                    }
                }
                Ok(json!({
                    "success": true,
                    "total": results.len(),
                    "valid_count": valid_count,
                    "results": results,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "compare_pointer_paths",
        group: "analysis",
        tier: Tier::Readonly,
        description: "Intersect two lists of pointer chain strings/objects to find surviving stable paths.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "set_a": { "type": "array" },
                "set_b": { "type": "array" }
            },
            "required": ["set_a", "set_b"]
        }),
        handler: Arc::new(|_state, args| {
            Box::pin(async move {
                let a = args
                    .get("set_a")
                    .and_then(Value::as_array)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing array 'set_a'"))?;
                let b = args
                    .get("set_b")
                    .and_then(Value::as_array)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing array 'set_b'"))?;

                let mut map_a: BTreeMap<String, Value> = BTreeMap::new();
                for item in a {
                    map_a.insert(item.to_string(), item.clone());
                }
                let mut common = Vec::new();
                let mut seen = BTreeSet::new();
                for item in b {
                    let key = item.to_string();
                    if map_a.contains_key(&key) && seen.insert(key) {
                        common.push(item.clone());
                    }
                }
                Ok(json!({
                    "success": true,
                    "set_a_count": a.len(),
                    "set_b_count": b.len(),
                    "common_count": common.len(),
                    "common": common,
                }))
            })
        }),
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aob_scan_with_wildcards_finds_all_matches() {
        let mut buf = vec![0x90u8; 64 * 1024];
        let pat_bytes_1 = [0x48, 0x8B, 0x05, 0x11, 0x22, 0x33, 0x44, 0x48, 0x85, 0xC0];
        let pat_bytes_2 = [0x48, 0x8B, 0x0D, 0xAA, 0xBB, 0xCC, 0xDD, 0x48, 0x85, 0xC0];
        buf[0x1234..0x1234 + 10].copy_from_slice(&pat_bytes_1);
        buf[0xBEEF..0xBEEF + 10].copy_from_slice(&pat_bytes_2);

        let pat = parse_aob_pattern("48 8B ?? ?? ?? ?? ?? 48 85 C0").unwrap();
        let hits = aob_scan_buffer(&buf, &pat, 100);
        assert_eq!(hits, vec![0x1234, 0xBEEF]);
    }
}
