use crate::ce_sdk::memory_backend::MemoryBackend;
use crate::error::{ErrorCode, ToolError, ToolResult};
use crate::kb::parse_aob_pattern;
use crate::mcp::{ToolDef, ToolRegistry, format_hex_bytes, parse_address_arg};
use crate::policy::Tier;
use crate::tools::core::{ModuleEntry, list_modules_win32};
use crate::tools::pe_analysis::{
    demangle_msvc_rtti_name, parse_pdata_functions, parse_pe_from_memory,
};
use iced_x86::{Decoder, DecoderOptions, FlowControl, Formatter, Instruction, IntelFormatter};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CfgEdge {
    pub from: u64,
    pub to: u64,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CfgBlock {
    pub start: u64,
    pub end: u64,
    pub is_loop_header: bool,
    pub instructions: Vec<String>,
    pub calls: Vec<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionCfg {
    pub entry: u64,
    pub blocks: Vec<CfgBlock>,
    pub edges: Vec<CfgEdge>,
}

fn format_instr(formatter: &mut IntelFormatter, instr: &Instruction) -> String {
    let mut s = String::new();
    formatter.format(instr, &mut s);
    s
}

pub fn build_cfg(bytes: &[u8], entry: u64, bitness: u32) -> ToolResult<FunctionCfg> {
    if bytes.is_empty() {
        return Err(ToolError::new(
            ErrorCode::InvalidParams,
            "Empty instruction buffer for CFG",
        ));
    }
    let end_va = entry.saturating_add(bytes.len() as u64);
    let mut decoder = Decoder::with_ip(bitness, bytes, entry, DecoderOptions::NONE);
    let mut instrs: Vec<Instruction> = Vec::new();
    while decoder.can_decode() {
        let instr = decoder.decode();
        if instr.is_invalid() {
            break;
        }
        instrs.push(instr);
    }
    if instrs.is_empty() {
        return Err(ToolError::new(
            ErrorCode::InvalidParams,
            "No valid instructions decoded",
        ));
    }

    // Pass 1: discover block leader addresses
    let mut leaders = BTreeSet::new();
    leaders.insert(entry);
    for instr in &instrs {
        match instr.flow_control() {
            FlowControl::ConditionalBranch => {
                let target = instr.near_branch_target();
                if target >= entry && target < end_va {
                    leaders.insert(target);
                }
                let next = instr.next_ip();
                if next < end_va {
                    leaders.insert(next);
                }
            }
            FlowControl::UnconditionalBranch => {
                let target = instr.near_branch_target();
                if target >= entry && target < end_va {
                    leaders.insert(target);
                }
                let next = instr.next_ip();
                if next < end_va {
                    leaders.insert(next);
                }
            }
            FlowControl::Return | FlowControl::IndirectBranch | FlowControl::Exception => {
                let next = instr.next_ip();
                if next < end_va {
                    leaders.insert(next);
                }
            }
            _ => {}
        }
    }

    // Pass 2: slice instructions into basic blocks
    let mut blocks_map: BTreeMap<u64, CfgBlock> = BTreeMap::new();
    let mut edges: Vec<CfgEdge> = Vec::new();
    let mut loop_headers = BTreeSet::new();
    let mut formatter = IntelFormatter::new();

    let mut cur_start = instrs[0].ip();
    let mut cur_ins: Vec<String> = Vec::new();
    let mut cur_calls: Vec<u64> = Vec::new();

    let flush_block = |blocks_map: &mut BTreeMap<u64, CfgBlock>,
                       start: u64,
                       end: u64,
                       ins: &mut Vec<String>,
                       calls: &mut Vec<u64>| {
        if !ins.is_empty() {
            blocks_map.insert(
                start,
                CfgBlock {
                    start,
                    end,
                    is_loop_header: false,
                    instructions: std::mem::take(ins),
                    calls: std::mem::take(calls),
                },
            );
        }
    };

    for (idx, instr) in instrs.iter().enumerate() {
        let ip = instr.ip();
        if idx > 0 && leaders.contains(&ip) && !cur_ins.is_empty() {
            let prev = &instrs[idx - 1];
            let prev_fc = prev.flow_control();
            flush_block(&mut blocks_map, cur_start, ip, &mut cur_ins, &mut cur_calls);
            if matches!(
                prev_fc,
                FlowControl::Next | FlowControl::Call | FlowControl::IndirectCall
            ) {
                edges.push(CfgEdge {
                    from: cur_start,
                    to: ip,
                    kind: "fallthrough".to_string(),
                });
            }
            cur_start = ip;
        }

        let text = format!("0x{:X}: {}", ip, format_instr(&mut formatter, instr));
        cur_ins.push(text);
        if instr.flow_control() == FlowControl::Call {
            cur_calls.push(instr.near_branch_target());
        }

        let fc = instr.flow_control();
        let ends_block = matches!(
            fc,
            FlowControl::ConditionalBranch
                | FlowControl::UnconditionalBranch
                | FlowControl::Return
                | FlowControl::IndirectBranch
                | FlowControl::Exception
        );
        if ends_block {
            let blk_start = cur_start;
            let next_ip = instr.next_ip();
            flush_block(
                &mut blocks_map,
                blk_start,
                next_ip,
                &mut cur_ins,
                &mut cur_calls,
            );
            match fc {
                FlowControl::ConditionalBranch => {
                    let target = instr.near_branch_target();
                    let is_back = target <= blk_start && target >= entry;
                    if is_back {
                        loop_headers.insert(target);
                    }
                    edges.push(CfgEdge {
                        from: blk_start,
                        to: target,
                        kind: if is_back { "back_edge" } else { "branch" }.to_string(),
                    });
                    if next_ip < end_va {
                        edges.push(CfgEdge {
                            from: blk_start,
                            to: next_ip,
                            kind: "fallthrough".to_string(),
                        });
                    }
                }
                FlowControl::UnconditionalBranch => {
                    let target = instr.near_branch_target();
                    let is_back = target <= blk_start && target >= entry;
                    if is_back {
                        loop_headers.insert(target);
                    }
                    edges.push(CfgEdge {
                        from: blk_start,
                        to: target,
                        kind: if is_back {
                            "back_edge"
                        } else {
                            "unconditional"
                        }
                        .to_string(),
                    });
                }
                _ => {}
            }
            if let Some(next_instr) = instrs.get(idx + 1) {
                cur_start = next_instr.ip();
            }
        }
    }
    if !cur_ins.is_empty() {
        let last_end = instrs.last().map(|i| i.next_ip()).unwrap_or(end_va);
        flush_block(
            &mut blocks_map,
            cur_start,
            last_end,
            &mut cur_ins,
            &mut cur_calls,
        );
    }

    for lh in loop_headers {
        if let Some(b) = blocks_map.get_mut(&lh) {
            b.is_loop_header = true;
        }
    }

    Ok(FunctionCfg {
        entry,
        blocks: blocks_map.into_values().collect(),
        edges,
    })
}

/// Generates an AOB signature by masking RIP-relative displacements, rel32 branch/call targets,
/// and 32/64-bit pointer immediates while keeping opcodes and ModRM bytes intact.
pub fn mask_instruction_bytes_for_aob(
    bytes: &[u8],
    rip: u64,
    bitness: u32,
    max_instructions: usize,
) -> ToolResult<String> {
    if bytes.is_empty() {
        return Err(ToolError::new(ErrorCode::InvalidParams, "Empty bytes"));
    }
    let mut decoder = Decoder::with_ip(bitness, bytes, rip, DecoderOptions::NONE);
    let mut tokens: Vec<String> = Vec::new();
    let mut count = 0usize;

    while decoder.can_decode() && count < max_instructions {
        let start_off = decoder.position();
        let instr = decoder.decode();
        if instr.is_invalid() {
            break;
        }
        let len = instr.len();
        if start_off + len > bytes.len() {
            break;
        }
        let ins_bytes = &bytes[start_off..start_off + len];
        let mut masked = vec![false; len];

        let offsets = decoder.get_constant_offsets(&instr);
        let is_branch_or_call = matches!(
            instr.flow_control(),
            FlowControl::Call | FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch
        );

        // Mask RIP-relative or large (>=4 byte) displacements
        if offsets.has_displacement()
            && (instr.is_ip_rel_memory_operand() || offsets.displacement_size() >= 4)
        {
            let d_off = offsets.displacement_offset();
            let d_sz = offsets.displacement_size();
            for m in masked.iter_mut().skip(d_off).take(d_sz) {
                *m = true;
            }
        }

        // Mask branch/call rel offsets and 4/8-byte immediates
        if offsets.has_immediate() && (is_branch_or_call || offsets.immediate_size() >= 4) {
            let i_off = offsets.immediate_offset();
            let i_sz = offsets.immediate_size();
            for m in masked.iter_mut().skip(i_off).take(i_sz) {
                *m = true;
            }
        }

        // Fallback: if branch/call had no constant_offsets immediate reported (rare short/near encoding),
        // mask trailing rel bytes after opcode.
        if is_branch_or_call && !offsets.has_immediate() && len >= 5 {
            for m in masked.iter_mut().skip(len - 4) {
                *m = true;
            }
        }

        for (b, is_mask) in ins_bytes.iter().zip(masked.iter()) {
            if *is_mask {
                tokens.push("??".to_string());
            } else {
                tokens.push(format!("{b:02X}"));
            }
        }
        count += 1;
    }

    if tokens.is_empty() {
        return Err(ToolError::new(
            ErrorCode::InvalidParams,
            "Failed to decode any instructions for AOB",
        ));
    }
    Ok(tokens.join(" "))
}

fn find_containing_module(mods: &[ModuleEntry], addr: u64) -> Option<&ModuleEntry> {
    mods.iter()
        .find(|m| addr >= m.base && addr < m.base.saturating_add(m.size as u64))
}

/// Reads a large memory range (e.g. an entire 46+ MiB module or executable section)
/// in bounded 4 MiB chunks with overlap so pattern scans never truncate at the 16 MiB
/// single-read cap and skip unreadable guard pages gracefully.
pub(crate) fn read_range_chunks(
    mem: &dyn MemoryBackend,
    base: u64,
    total_size: usize,
    chunk_size: usize,
    overlap: usize,
) -> Vec<(u64, Vec<u8>)> {
    const MAX_SCAN_MODULE_BYTES: usize = 512 * 1024 * 1024;
    let capped = total_size.min(MAX_SCAN_MODULE_BYTES);
    let step_max = chunk_size.max(4096);
    let mut chunks = Vec::new();
    let mut offset = 0usize;
    while offset < capped {
        let len = (capped - offset).min(step_max);
        let va = base.saturating_add(offset as u64);
        if let Ok(buf) = mem.read_bytes(va, len)
            && !buf.is_empty()
        {
            chunks.push((va, buf));
        }
        if offset + len >= capped {
            break;
        }
        offset += len.saturating_sub(overlap).max(1);
    }
    chunks
}

pub(crate) fn count_pattern_matches_in_chunks(
    chunks: &[(u64, Vec<u8>)],
    pat: &[Option<u8>],
    stop_at: usize,
) -> usize {
    if pat.is_empty() || stop_at == 0 {
        return 0;
    }
    let mut seen = BTreeSet::new();
    for (base_va, buf) in chunks {
        let rem = stop_at.saturating_sub(seen.len());
        if rem == 0 {
            break;
        }
        for rel in crate::tools::scanner::aob_scan_buffer(buf, pat, rem + 2) {
            seen.insert(base_va.saturating_add(rel as u64));
            if seen.len() >= stop_at {
                return seen.len();
            }
        }
    }
    seen.len()
}

/// Builds a real Cheat Engine Auto Assembler code/AOB injection script natively using `iced-x86`
/// and full-module chunked unique AOB generation. Used as a reliable fallback when CE's own
/// `generateAOBInjectionScript` emits `ERROR: Could not find unique AOB`.
pub fn build_native_code_injection_script(
    mem: &dyn MemoryBackend,
    addr: u64,
    aob: bool,
    symbol_name: &str,
    far_jmp: bool,
    mods: &[ModuleEntry],
) -> ToolResult<Value> {
    let bitness = if mem.is_64bit() { 64 } else { 32 };
    let bytes = mem.read_bytes(addr, 256)?;
    let min_hook_len = if far_jmp && bitness == 64 { 14 } else { 5 };

    let mut decoder = Decoder::with_ip(bitness, &bytes, addr, DecoderOptions::NONE);
    let mut formatter = IntelFormatter::new();
    let mut stolen_len = 0usize;
    let mut stolen_lines: Vec<String> = Vec::new();
    while decoder.can_decode() && stolen_len < min_hook_len {
        let ins = decoder.decode();
        if ins.is_invalid() {
            break;
        }
        stolen_len += ins.len();
        stolen_lines.push(format!("  {}", format_instr(&mut formatter, &ins)));
    }
    if stolen_len < min_hook_len || stolen_len > bytes.len() {
        return Err(ToolError::new(
            ErrorCode::InvalidParams,
            format!("Unable to decode at least {min_hook_len} bytes of valid instructions at 0x{addr:X}"),
        ));
    }

    let original_hex = format_hex_bytes(&bytes[..stolen_len]);
    let nop_count = stolen_len.saturating_sub(min_hook_len);
    let nop_line = if nop_count == 1 {
        "\n  nop".to_string()
    } else if nop_count > 1 {
        format!("\n  nop {nop_count:X}")
    } else {
        String::new()
    };
    let original_code = stolen_lines.join("\n");
    let sym = if symbol_name.trim().is_empty() {
        "INJECT"
    } else {
        symbol_name.trim()
    };

    let containing_mod = find_containing_module(mods, addr);
    if aob {
        let mut best_aob = mask_instruction_bytes_for_aob(&bytes, addr, bitness, 3)?;
        let mut unique = false;
        let mut mod_name_out: Option<String> = None;

        if let Some(m) = containing_mod {
            mod_name_out = Some(m.name.clone());
            let chunks = read_range_chunks(mem, m.base, m.size, 4 * 1024 * 1024, 256);
            if !chunks.is_empty() {
                for n in 3..=20 {
                    let cand = mask_instruction_bytes_for_aob(&bytes, addr, bitness, n)?;
                    let pat = parse_aob_pattern(&cand)?;
                    let cnt = count_pattern_matches_in_chunks(&chunks, &pat, 2);
                    best_aob = cand;
                    if cnt == 1 {
                        unique = true;
                        break;
                    }
                }
            }
        }

        let scan_line = match &mod_name_out {
            Some(mname) => format!("aobscanmodule({sym},{mname},{best_aob})"),
            None => format!("aobscan({sym},{best_aob})"),
        };
        let script = format!(
            "[ENABLE]\n{scan_line}\nalloc(newmem,$1000,{sym})\n\nlabel(code)\nlabel(return)\n\nnewmem:\n\ncode:\n{original_code}\n  jmp return\n\n{sym}:\n  jmp newmem{nop_line}\nreturn:\nregistersymbol({sym})\n\n[DISABLE]\n\n{sym}:\n  db {original_hex}\n\nunregistersymbol({sym})\ndealloc(newmem)\n"
        );
        return Ok(json!({
            "success": true,
            "address": format!("0x{addr:X}"),
            "module": mod_name_out,
            "aob": true,
            "signature": best_aob,
            "unique_in_module": unique,
            "stolen_bytes": stolen_len,
            "fallback": "native_rust_aob",
            "script": script,
        }));
    }

    let addr_expr = match containing_mod {
        Some(m) => format!("\"{}\"+{:X}", m.name, addr - m.base),
        None => format!("{addr:X}"),
    };
    let script = format!(
        "[ENABLE]\nalloc(newmem,$1000,{addr_expr})\nlabel(returnhere)\nlabel(originalcode)\nlabel(exit)\n\nnewmem:\n\noriginalcode:\n{original_code}\n\nexit:\n  jmp returnhere\n\n{addr_expr}:\n  jmp newmem{nop_line}\nreturnhere:\n\n[DISABLE]\ndealloc(newmem)\n{addr_expr}:\n  db {original_hex}\n"
    );
    Ok(json!({
        "success": true,
        "address": format!("0x{addr:X}"),
        "symbol_expression": addr_expr,
        "aob": false,
        "stolen_bytes": stolen_len,
        "fallback": "native_rust_disasm",
        "script": script,
    }))
}

pub fn resolve_function_bounds(
    mem: &dyn MemoryBackend,
    addr: u64,
    mods: &[ModuleEntry],
) -> ToolResult<(u64, u64, &'static str)> {
    if let Some(m) = find_containing_module(mods, addr)
        && let Ok(pe) = parse_pe_from_memory(mem, m.base)
        && let Ok(funcs) = parse_pdata_functions(mem, &pe)
    {
        for f in funcs {
            if addr >= f.begin_va && addr < f.end_va {
                return Ok((f.begin_va, f.end_va, "pdata"));
            }
        }
    }
    // Heuristic fallback: scan forward up to 4 KiB until `ret` followed by `int3`/`nop` padding
    let bitness = if mem.is_64bit() { 64 } else { 32 };
    let buf = mem.read_bytes(addr, 4096)?;
    let mut decoder = Decoder::with_ip(bitness, &buf, addr, DecoderOptions::NONE);
    let mut end = addr + buf.len() as u64;
    let mut seen_ret = false;
    while decoder.can_decode() {
        let ins = decoder.decode();
        if ins.is_invalid() {
            break;
        }
        if ins.flow_control() == FlowControl::Return {
            end = ins.next_ip();
            seen_ret = true;
            let pos = decoder.position();
            if pos >= buf.len() || buf[pos] == 0xCC || buf[pos] == 0x90 {
                break;
            }
        } else if seen_ret && ins.code() == iced_x86::Code::Int3 {
            break;
        }
    }
    Ok((addr, end, "heuristic"))
}

pub fn register_disasm_tools(reg: &mut ToolRegistry) {
    reg.register(ToolDef {
        name: "disassemble",
        group: "asm",
        tier: Tier::Readonly,
        description: "Disassemble x64/x86 instructions at an address using native iced-x86.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "address": { "type": "string" },
                "count": { "type": "integer", "minimum": 1, "maximum": 500 }
            },
            "required": ["address"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let addr = parse_address_arg(&args, "address")?;
                let count = args
                    .get("count")
                    .and_then(Value::as_u64)
                    .unwrap_or(20)
                    .clamp(1, 500) as usize;
                let bitness = if state.memory.is_64bit() { 64 } else { 32 };
                let bytes = state.memory.read_bytes(addr, (count * 15).min(65536))?;
                let mut decoder = Decoder::with_ip(bitness, &bytes, addr, DecoderOptions::NONE);
                let mut formatter = IntelFormatter::new();
                let mut out = Vec::with_capacity(count);
                while decoder.can_decode() && out.len() < count {
                    let start = decoder.position();
                    let instr = decoder.decode();
                    let len = instr.len();
                    let raw = &bytes[start..(start + len).min(bytes.len())];
                    let target = match instr.flow_control() {
                        FlowControl::Call
                        | FlowControl::ConditionalBranch
                        | FlowControl::UnconditionalBranch => {
                            Some(format!("0x{:X}", instr.near_branch_target()))
                        }
                        _ => None,
                    };
                    out.push(json!({
                        "address": format!("0x{:X}", instr.ip()),
                        "bytes": format_hex_bytes(raw),
                        "size": len,
                        "mnemonic": format_instr(&mut formatter, &instr),
                        "branch_target": target,
                    }));
                }
                Ok(json!({
                    "success": true,
                    "address": format!("0x{addr:X}"),
                    "bitness": bitness,
                    "count": out.len(),
                    "instructions": out,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "find_function_boundaries",
        group: "analysis",
        tier: Tier::Readonly,
        description: "Find function start and end addresses using PE64 .pdata or instruction heuristics.",
        input_schema: json!({
            "type": "object",
            "properties": { "address": { "type": "string" } },
            "required": ["address"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let addr = parse_address_arg(&args, "address")?;
                let mods = state
                    .memory
                    .attached_pid()
                    .map(list_modules_win32)
                    .unwrap_or_default();
                let (start, end, method) =
                    resolve_function_bounds(state.memory.as_ref(), addr, &mods)?;
                Ok(json!({
                    "success": true,
                    "address": format!("0x{addr:X}"),
                    "start": format!("0x{start:X}"),
                    "end": format!("0x{end:X}"),
                    "size": end.saturating_sub(start),
                    "method": method,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "disassemble_function_cfg",
        group: "native_re",
        tier: Tier::Readonly,
        description: "Build Control Flow Graph (basic blocks, edges, loop headers, calls) for a function via iced-x86.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "address": { "type": "string" },
                "max_bytes": { "type": "integer", "minimum": 16, "maximum": 65536 }
            },
            "required": ["address"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let addr = parse_address_arg(&args, "address")?;
                let max_bytes = args
                    .get("max_bytes")
                    .and_then(Value::as_u64)
                    .unwrap_or(4096)
                    .clamp(16, 65536) as usize;
                let mods = state
                    .memory
                    .attached_pid()
                    .map(list_modules_win32)
                    .unwrap_or_default();
                let (start, end, method) =
                    resolve_function_bounds(state.memory.as_ref(), addr, &mods)?;
                let len = (end.saturating_sub(start) as usize).clamp(16, max_bytes);
                let bytes = state.memory.read_bytes(start, len)?;
                let bitness = if state.memory.is_64bit() { 64 } else { 32 };
                let cfg = build_cfg(&bytes, start, bitness)?;
                Ok(json!({
                    "success": true,
                    "entry": format!("0x{:X}", cfg.entry),
                    "bounds_method": method,
                    "block_count": cfg.blocks.len(),
                    "edge_count": cfg.edges.len(),
                    "blocks": cfg.blocks.iter().map(|b| json!({
                        "start": format!("0x{:X}", b.start),
                        "end": format!("0x{:X}", b.end),
                        "is_loop_header": b.is_loop_header,
                        "calls": b.calls.iter().map(|c| format!("0x{c:X}")).collect::<Vec<_>>(),
                        "instructions": b.instructions,
                    })).collect::<Vec<_>>(),
                    "edges": cfg.edges.iter().map(|e| json!({
                        "from": format!("0x{:X}", e.from),
                        "to": format!("0x{:X}", e.to),
                        "kind": e.kind,
                    })).collect::<Vec<_>>(),
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "find_callers_and_callees",
        group: "native_re",
        tier: Tier::Readonly,
        description: "Find direct callees of a function and scan its module .text section for CALL callers.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "address": { "type": "string" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 500 }
            },
            "required": ["address"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let addr = parse_address_arg(&args, "address")?;
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(100)
                    .clamp(1, 500) as usize;
                let mem = state.memory.clone();
                let pid = mem.attached_pid();
                let bitness = if mem.is_64bit() { 64 } else { 32 };

                tokio::task::spawn_blocking(move || {
                    let mods = pid.map(list_modules_win32).unwrap_or_default();
                    let (fn_start, fn_end, _) =
                        resolve_function_bounds(mem.as_ref(), addr, &mods)?;
                    let fn_len = (fn_end.saturating_sub(fn_start) as usize).clamp(16, 65536);
                    let fn_bytes = mem.read_bytes(fn_start, fn_len)?;

                    // 1. Callees inside function
                    let mut callees = BTreeSet::new();
                    let mut dec = Decoder::with_ip(bitness, &fn_bytes, fn_start, DecoderOptions::NONE);
                    while dec.can_decode() {
                        let ins = dec.decode();
                        if ins.is_invalid() {
                            break;
                        }
                        if ins.flow_control() == FlowControl::Call {
                            callees.insert(ins.near_branch_target());
                        }
                    }

                    // 2. Callers in containing module executable sections (E8 rel32 scan across full section)
                    let mut callers = Vec::new();
                    let mut seen_callers = BTreeSet::new();
                    if let Some(m) = find_containing_module(&mods, fn_start)
                        && let Ok(pe) = parse_pe_from_memory(mem.as_ref(), m.base)
                    {
                        for sec in &pe.sections {
                            if (sec.characteristics & 0x2000_0000) == 0 || sec.virtual_size == 0 {
                                continue;
                            }
                            let sec_va = m.base + sec.virtual_address as u64;
                            let chunks = read_range_chunks(
                                mem.as_ref(),
                                sec_va,
                                sec.virtual_size as usize,
                                4 * 1024 * 1024,
                                4,
                            );
                            for (chunk_va, buf) in chunks {
                                for i in 0..buf.len().saturating_sub(5) {
                                    if buf[i] == 0xE8 {
                                        let rel = i32::from_le_bytes(
                                            buf[i + 1..i + 5].try_into().unwrap(),
                                        );
                                        let call_site = chunk_va + i as u64;
                                        let target =
                                            (call_site + 5).wrapping_add(rel as i64 as u64);
                                        if target == fn_start && seen_callers.insert(call_site) {
                                            callers.push(format!("0x{call_site:X}"));
                                            if callers.len() >= limit {
                                                break;
                                            }
                                        }
                                    }
                                }
                                if callers.len() >= limit {
                                    break;
                                }
                            }
                            if callers.len() >= limit {
                                break;
                            }
                        }
                    }

                    Ok(json!({
                        "success": true,
                        "function_start": format!("0x{fn_start:X}"),
                        "function_end": format!("0x{fn_end:X}"),
                        "callees": callees.into_iter().map(|c| format!("0x{c:X}")).collect::<Vec<_>>(),
                        "callers": callers,
                    }))
                })
                .await
                .map_err(|e| ToolError::new(ErrorCode::InternalError, format!("Join error: {e}")))?
            })
        }),
    });

    reg.register(ToolDef {
        name: "generate_stable_aob",
        group: "native_re",
        tier: Tier::Readonly,
        description: "Generate a minimal unique AOB signature around an address by auto-masking RIP-relative/rel32 operands.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "address": { "type": "string" },
                "min_instructions": { "type": "integer", "minimum": 1, "maximum": 32 },
                "max_instructions": { "type": "integer", "minimum": 1, "maximum": 64 }
            },
            "required": ["address"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let addr = parse_address_arg(&args, "address")?;
                let min_ins = args
                    .get("min_instructions")
                    .and_then(Value::as_u64)
                    .unwrap_or(3)
                    .clamp(1, 32) as usize;
                let max_ins = args
                    .get("max_instructions")
                    .and_then(Value::as_u64)
                    .unwrap_or(16)
                    .clamp(min_ins as u64, 64) as usize;
                let bitness = if state.memory.is_64bit() { 64 } else { 32 };
                let bytes = state.memory.read_bytes(addr, 256)?;
                let mem = state.memory.clone();
                let pid = mem.attached_pid();

                tokio::task::spawn_blocking(move || {
                    let mods = pid.map(list_modules_win32).unwrap_or_default();
                    let mod_chunks = find_containing_module(&mods, addr).map(|m| {
                        // Scan the entire module in 4 MiB overlapping chunks (no 16 MiB truncation!)
                        let chunks =
                            read_range_chunks(mem.as_ref(), m.base, m.size, 4 * 1024 * 1024, 256);
                        (m.name.clone(), m.size, chunks)
                    });

                    let mut best = mask_instruction_bytes_for_aob(&bytes, addr, bitness, min_ins)?;
                    let mut unique = false;
                    let mut match_count = 0usize;

                    if let Some((mod_name, mod_size, chunks)) = mod_chunks
                        && !chunks.is_empty()
                    {
                        for n in min_ins..=max_ins {
                            let cand = mask_instruction_bytes_for_aob(&bytes, addr, bitness, n)?;
                            let pat = parse_aob_pattern(&cand)?;
                            let cnt = count_pattern_matches_in_chunks(&chunks, &pat, 2);
                            best = cand;
                            match_count = cnt;
                            if cnt == 1 {
                                unique = true;
                                break;
                            }
                        }
                        return Ok(json!({
                            "success": true,
                            "address": format!("0x{addr:X}"),
                            "module": mod_name,
                            "module_size": mod_size,
                            "aob": best,
                            "unique_in_module": unique,
                            "matches_checked": match_count,
                        }));
                    }

                    Ok(json!({
                        "success": true,
                        "address": format!("0x{addr:X}"),
                        "aob": best,
                        "unique_in_module": Value::Null,
                    }))
                })
                .await
                .map_err(|e| ToolError::new(ErrorCode::InternalError, format!("Join error: {e}")))?
            })
        }),
    });

    reg.register(ToolDef {
        name: "resolve_vtable",
        group: "native_re",
        tier: Tier::Readonly,
        description: "Resolve an object or vtable address: extract MSVC x64 RTTI class name and virtual method list.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "address": { "type": "string" },
                "is_vtable_ptr": { "type": "boolean", "description": "True if address is already the vtable; false (default) dereferences object[0]" },
                "max_methods": { "type": "integer", "minimum": 1, "maximum": 256 }
            },
            "required": ["address"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let addr = parse_address_arg(&args, "address")?;
                let is_vt = args
                    .get("is_vtable_ptr")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let max_methods = args
                    .get("max_methods")
                    .and_then(Value::as_u64)
                    .unwrap_or(64)
                    .clamp(1, 256) as usize;
                let ptr_sz = if state.memory.is_64bit() { 8 } else { 4 };

                let vtable = if is_vt {
                    addr
                } else {
                    let b = state.memory.read_bytes(addr, ptr_sz)?;
                    if ptr_sz == 8 {
                        u64::from_le_bytes(b[..8].try_into().unwrap())
                    } else {
                        u32::from_le_bytes(b[..4].try_into().unwrap()) as u64
                    }
                };
                if vtable == 0 {
                    return Err(ToolError::new(
                        ErrorCode::InvalidAddress,
                        "Null vtable pointer",
                    ));
                }

                let mods = state
                    .memory
                    .attached_pid()
                    .map(list_modules_win32)
                    .unwrap_or_default();

                // Attempt MSVC x64 RTTI lookup at vtable[-1]
                let mut rtti_class: Option<String> = None;
                let mut rtti_mangled: Option<String> = None;
                if ptr_sz == 8
                    && vtable >= 8
                    && let Ok(col_ptr_bytes) = state.memory.read_bytes(vtable - 8, 8)
                {
                    let col_va = u64::from_le_bytes(col_ptr_bytes[..8].try_into().unwrap());
                    if col_va >= 0x10000
                        && let Ok(col) = state.memory.read_bytes(col_va, 24)
                    {
                        let sig = u32::from_le_bytes(col[0..4].try_into().unwrap());
                        let td_rva = u32::from_le_bytes(col[12..16].try_into().unwrap());
                        let self_rva = u32::from_le_bytes(col[20..24].try_into().unwrap());
                        if sig == 1 && self_rva != 0 && col_va >= self_rva as u64 {
                            let img_base = col_va - self_rva as u64;
                            let name_va = img_base + td_rva as u64 + 16;
                            if let Ok(nbuf) = state.memory.read_bytes(name_va, 256) {
                                let end = nbuf.iter().position(|&c| c == 0).unwrap_or(nbuf.len());
                                let raw = String::from_utf8_lossy(&nbuf[..end]).into_owned();
                                if raw.starts_with(".?A") {
                                    rtti_class = Some(demangle_msvc_rtti_name(&raw));
                                    rtti_mangled = Some(raw);
                                }
                            }
                        }
                    }
                }

                // Read virtual function pointers
                let buf = state.memory.read_bytes(vtable, max_methods * ptr_sz)?;
                let mut methods = Vec::new();
                for i in 0..max_methods {
                    let fn_ptr = if ptr_sz == 8 {
                        u64::from_le_bytes(buf[i * 8..i * 8 + 8].try_into().unwrap())
                    } else {
                        u32::from_le_bytes(buf[i * 4..i * 4 + 4].try_into().unwrap()) as u64
                    };
                    if fn_ptr < 0x10000 {
                        break;
                    }
                    let m = find_containing_module(&mods, fn_ptr);
                    if !mods.is_empty() && m.is_none() {
                        break;
                    }
                    methods.push(json!({
                        "index": i,
                        "offset": format!("0x{:X}", i * ptr_sz),
                        "address": format!("0x{fn_ptr:X}"),
                        "module": m.map(|x| x.name.as_str()),
                        "rva": m.map(|x| format!("0x{:X}", fn_ptr - x.base)),
                    }));
                }

                Ok(json!({
                    "success": true,
                    "vtable": format!("0x{vtable:X}"),
                    "rtti_class": rtti_class,
                    "rtti_mangled": rtti_mangled,
                    "method_count": methods.len(),
                    "methods": methods,
                }))
            })
        }),
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_disassemble_function_cfg_builds_blocks_and_edges() {
        let code: [u8; 12] = [
            0x85, 0xC9, // 0x1000: test ecx, ecx
            0x74, 0x07, // 0x1002: je 0x100B
            0xFF, 0xC9, // 0x1004: dec ecx
            0x85, 0xC9, // 0x1006: test ecx, ecx
            0x75, 0xFA, // 0x1008: jne 0x1004
            0x90, // 0x100A: nop
            0xC3, // 0x100B: ret
        ];
        let cfg = build_cfg(&code, 0x1000, 64).expect("build_cfg");
        assert_eq!(cfg.blocks.len(), 4);
        let loop_blk = cfg
            .blocks
            .iter()
            .find(|b| b.start == 0x1004)
            .expect("loop block");
        assert!(loop_blk.is_loop_header);
        assert!(
            cfg.edges
                .iter()
                .any(|e| e.from == 0x1000 && e.to == 0x100B && e.kind == "branch")
        );
        assert!(
            cfg.edges
                .iter()
                .any(|e| e.from == 0x1000 && e.to == 0x1004 && e.kind == "fallthrough")
        );
        assert!(
            cfg.edges
                .iter()
                .any(|e| e.from == 0x1004 && e.to == 0x1004 && e.kind == "back_edge")
        );
    }

    #[test]
    fn test_generate_stable_aob_masks_rip_relative_and_rel32() {
        let code: [u8; 13] = [
            0x48, 0x8B, 0x05, 0x56, 0x34, 0x12, 0x00, // mov rax, [rip+0x123456]
            0xE8, 0x90, 0x78, 0x00, 0x00, // call +0x7890
            0xC3, // ret
        ];
        let pattern = mask_instruction_bytes_for_aob(&code, 0x0001_4000_1000, 64, 3)
            .expect("mask_instruction_bytes_for_aob");
        assert_eq!(pattern, "48 8B 05 ?? ?? ?? ?? E8 ?? ?? ?? ?? C3");
    }

    #[test]
    fn test_chunked_module_scan_finds_unique_aob_beyond_16mib() {
        use crate::ce_sdk::memory_backend::MockMemoryBackend;

        let base = 0x0007_FFE0_0000_0000u64;
        let mod_size = 24 * 1024 * 1024usize; // 24 MiB (> 16 MiB single-read cap)
        let target_rva = 22 * 1024 * 1024usize + 0x1234; // past 16 MiB boundary
        let mem = MockMemoryBackend::new(Some(42), true);
        let mut backing = vec![0x90u8; mod_size];
        let sig = [0x48, 0x89, 0x5C, 0x24, 0x18, 0x57, 0x48, 0x83, 0xEC, 0x40, 0xC3];
        backing[target_rva..target_rva + sig.len()].copy_from_slice(&sig);
        mem.seed(base, &backing);

        let chunks = read_range_chunks(&mem, base, mod_size, 4 * 1024 * 1024, 256);
        assert!(chunks.len() >= 6, "24 MiB module must be read across multiple chunks");
        let pat = parse_aob_pattern("48 89 5C 24 18 57 48 83 EC 40 C3").unwrap();
        let count = count_pattern_matches_in_chunks(&chunks, &pat, 2);
        assert_eq!(count, 1, "unique pattern past 16 MiB must be found exactly once");
    }

    #[test]
    fn test_build_native_code_injection_script_produces_real_aob_and_original_code() {
        use crate::ce_sdk::memory_backend::MockMemoryBackend;

        let base = 0x0007_FFE2_0000_0000u64;
        let target_rva = 0x2000usize;
        let mem = MockMemoryBackend::new(Some(99), true);
        let mut backing = vec![0x90u8; 0x10000];
        // 0F 29 7C 24 70 (movaps [rsp+70h], xmm7) + 48 8B 05 11 22 33 00 + C3
        let sig = [
            0x0F, 0x29, 0x7C, 0x24, 0x70, 0x48, 0x8B, 0x05, 0x11, 0x22, 0x33, 0x00, 0xC3,
        ];
        backing[target_rva..target_rva + sig.len()].copy_from_slice(&sig);
        mem.seed(base, &backing);

        let mods = vec![ModuleEntry {
            name: "GameAssembly.dll".to_string(),
            base,
            base_hex: format!("0x{base:X}"),
            size: backing.len(),
            path: "GameAssembly.dll".to_string(),
        }];

        let res = build_native_code_injection_script(
            &mem,
            base + target_rva as u64,
            true,
            "INJECT_GA",
            false,
            &mods,
        )
        .expect("native fallback injection script");
        assert_eq!(res["success"], true);
        assert_eq!(res["fallback"], "native_rust_aob");
        assert_eq!(res["unique_in_module"], true);
        let script = res["script"].as_str().unwrap();
        assert!(script.contains("aobscanmodule(INJECT_GA,GameAssembly.dll,0F 29 7C 24 70"));
        assert!(script.contains("movaps"));
        assert!(script.contains("db 0F 29 7C 24 70"));
        assert!(!script.contains("ERROR:"));
    }
}
