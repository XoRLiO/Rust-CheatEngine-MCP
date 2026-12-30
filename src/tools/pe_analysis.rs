use crate::ce_sdk::memory_backend::{MAX_SINGLE_READ_BYTES, MemoryBackend};
use crate::error::{ErrorCode, ToolError, ToolResult};
use crate::mcp::{ToolDef, ToolRegistry, parse_address_arg};
use crate::policy::Tier;
use crate::tools::core::{ModuleEntry, list_modules_win32};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::Arc;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeSection {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    pub characteristics: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeFunction {
    pub begin_rva: u32,
    pub end_rva: u32,
    pub unwind_rva: u32,
    pub begin_va: u64,
    pub end_va: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedPe {
    pub base: u64,
    pub is_pe64: bool,
    pub machine: u16,
    pub timestamp: u32,
    pub entry_point_rva: u32,
    pub image_size: u32,
    pub size_of_headers: u32,
    pub sections: Vec<PeSection>,
    pub data_dirs: Vec<(u32, u32)>,
}

fn read_u16(b: &[u8], off: usize) -> Option<u16> {
    b.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64(b: &[u8], off: usize) -> Option<u64> {
    b.get(off..off + 8)
        .map(|s| u64::from_le_bytes(s.try_into().unwrap()))
}

fn read_cstr_mem(mem: &dyn MemoryBackend, addr: u64, max_len: usize) -> Option<String> {
    let buf = mem.read_bytes(addr, max_len.clamp(1, 512)).ok()?;
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf8_lossy(&buf[..end]).into_owned())
}

pub fn parse_pe_from_memory(mem: &dyn MemoryBackend, base: u64) -> ToolResult<ParsedPe> {
    let hdr = mem.read_bytes(base, 0x1000)?;
    if hdr.len() < 0x40 || &hdr[0..2] != b"MZ" {
        return Err(ToolError::with_hint(
            ErrorCode::InvalidAddress,
            format!("No MZ DOS header at 0x{base:X}"),
            "Pass a valid module base address from enum_modules",
        ));
    }
    let e_lfanew = read_u32(&hdr, 0x3C).unwrap_or(0) as usize;
    if e_lfanew + 24 > hdr.len() || &hdr[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return Err(ToolError::new(
            ErrorCode::InvalidAddress,
            format!("Invalid PE signature at 0x{base:X} + 0x{e_lfanew:X}"),
        ));
    }

    let coff = e_lfanew + 4;
    let machine = read_u16(&hdr, coff).unwrap_or(0);
    let num_sections = read_u16(&hdr, coff + 2).unwrap_or(0) as usize;
    let timestamp = read_u32(&hdr, coff + 4).unwrap_or(0);
    let opt_size = read_u16(&hdr, coff + 16).unwrap_or(0) as usize;

    let opt = coff + 20;
    let magic = read_u16(&hdr, opt).unwrap_or(0);
    let is_pe64 = match magic {
        0x020B => true,
        0x010B => false,
        _ => {
            return Err(ToolError::new(
                ErrorCode::InvalidAddress,
                format!("Unsupported PE optional header magic 0x{magic:04X}"),
            ));
        }
    };
    let entry_point_rva = read_u32(&hdr, opt + 16).unwrap_or(0);
    let image_size = read_u32(&hdr, opt + 56).unwrap_or(0);
    let size_of_headers = read_u32(&hdr, opt + 60).unwrap_or(0x1000);

    let dd_count_off = if is_pe64 { opt + 108 } else { opt + 92 };
    let dd_start = dd_count_off + 4;
    let dd_count = (read_u32(&hdr, dd_count_off).unwrap_or(0) as usize).min(16);
    let mut data_dirs = Vec::with_capacity(dd_count);
    for i in 0..dd_count {
        let off = dd_start + i * 8;
        let va = read_u32(&hdr, off).unwrap_or(0);
        let sz = read_u32(&hdr, off + 4).unwrap_or(0);
        data_dirs.push((va, sz));
    }

    let sec_start = opt + opt_size;
    let sec_end = sec_start + num_sections.min(128) * 40;
    let hdr_full = if sec_end > hdr.len() && sec_end <= 0x10000 {
        mem.read_bytes(base, sec_end)?
    } else {
        hdr
    };

    let mut sections = Vec::with_capacity(num_sections.min(128));
    for i in 0..num_sections.min(128) {
        let s = sec_start + i * 40;
        if s + 40 > hdr_full.len() {
            break;
        }
        let raw_name = &hdr_full[s..s + 8];
        let name_end = raw_name.iter().position(|&c| c == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&raw_name[..name_end]).into_owned();
        sections.push(PeSection {
            name,
            virtual_size: read_u32(&hdr_full, s + 8).unwrap_or(0),
            virtual_address: read_u32(&hdr_full, s + 12).unwrap_or(0),
            raw_size: read_u32(&hdr_full, s + 16).unwrap_or(0),
            raw_offset: read_u32(&hdr_full, s + 20).unwrap_or(0),
            characteristics: read_u32(&hdr_full, s + 36).unwrap_or(0),
        });
    }

    Ok(ParsedPe {
        base,
        is_pe64,
        machine,
        timestamp,
        entry_point_rva,
        image_size,
        size_of_headers,
        sections,
        data_dirs,
    })
}

pub fn parse_pdata_functions(
    mem: &dyn MemoryBackend,
    pe: &ParsedPe,
) -> ToolResult<Vec<RuntimeFunction>> {
    let Some(&(rva, size)) = pe.data_dirs.get(3) else {
        return Ok(Vec::new());
    };
    if rva == 0 || size < 12 {
        return Ok(Vec::new());
    }
    let capped = (size as usize).min(MAX_SINGLE_READ_BYTES);
    let buf = mem.read_bytes(pe.base + rva as u64, capped)?;
    let mut out = Vec::with_capacity(buf.len() / 12);
    for chunk in buf.as_chunks::<12>().0 {
        let begin_rva = u32::from_le_bytes(chunk[0..4].try_into().unwrap());
        let end_rva = u32::from_le_bytes(chunk[4..8].try_into().unwrap());
        let unwind_rva = u32::from_le_bytes(chunk[8..12].try_into().unwrap());
        if begin_rva == 0 && end_rva == 0 {
            continue;
        }
        out.push(RuntimeFunction {
            begin_rva,
            end_rva,
            unwind_rva,
            begin_va: pe.base + begin_rva as u64,
            end_va: pe.base + end_rva as u64,
        });
    }
    Ok(out)
}

pub fn parse_pe_exports(mem: &dyn MemoryBackend, pe: &ParsedPe) -> ToolResult<Vec<Value>> {
    let Some(&(exp_rva, exp_size)) = pe.data_dirs.first() else {
        return Ok(Vec::new());
    };
    if exp_rva == 0 || exp_size < 40 {
        return Ok(Vec::new());
    }
    let dir = mem.read_bytes(pe.base + exp_rva as u64, 40)?;
    let ordinal_base = read_u32(&dir, 16).unwrap_or(1);
    let num_funcs = (read_u32(&dir, 20).unwrap_or(0) as usize).min(65536);
    let num_names = (read_u32(&dir, 24).unwrap_or(0) as usize).min(65536);
    let funcs_rva = read_u32(&dir, 28).unwrap_or(0);
    let names_rva = read_u32(&dir, 32).unwrap_or(0);
    let ords_rva = read_u32(&dir, 36).unwrap_or(0);

    if funcs_rva == 0 || num_funcs == 0 {
        return Ok(Vec::new());
    }

    let funcs_buf = mem.read_bytes(pe.base + funcs_rva as u64, num_funcs * 4)?;
    let names_buf = if names_rva != 0 && num_names > 0 {
        mem.read_bytes(pe.base + names_rva as u64, num_names * 4).ok()
    } else {
        None
    };
    let ords_buf = if ords_rva != 0 && num_names > 0 {
        mem.read_bytes(pe.base + ords_rva as u64, num_names * 2).ok()
    } else {
        None
    };

    let mut name_by_idx = std::collections::BTreeMap::<usize, String>::new();
    if let (Some(nb), Some(ob)) = (names_buf, ords_buf) {
        for i in 0..num_names {
            if let (Some(nrva), Some(ord_idx)) = (read_u32(&nb, i * 4), read_u16(&ob, i * 2))
                && nrva != 0
                && let Some(name) = read_cstr_mem(mem, pe.base + nrva as u64, 256)
            {
                name_by_idx.insert(ord_idx as usize, name);
            }
        }
    }

    let mut exports = Vec::with_capacity(num_funcs);
    for i in 0..num_funcs {
        let fn_rva = read_u32(&funcs_buf, i * 4).unwrap_or(0);
        if fn_rva == 0 {
            continue;
        }
        let is_forwarder = fn_rva >= exp_rva && fn_rva < exp_rva.saturating_add(exp_size);
        let forwarder = if is_forwarder {
            read_cstr_mem(mem, pe.base + fn_rva as u64, 256)
        } else {
            None
        };
        exports.push(json!({
            "ordinal": ordinal_base + i as u32,
            "name": name_by_idx.get(&i).cloned(),
            "rva": format!("0x{fn_rva:X}"),
            "address": format!("0x{:X}", pe.base + fn_rva as u64),
            "forwarder": forwarder,
        }));
    }
    Ok(exports)
}

pub fn parse_pe_imports(mem: &dyn MemoryBackend, pe: &ParsedPe) -> ToolResult<Vec<Value>> {
    let Some(&(imp_rva, imp_size)) = pe.data_dirs.get(1) else {
        return Ok(Vec::new());
    };
    if imp_rva == 0 || imp_size < 20 {
        return Ok(Vec::new());
    }
    let capped = (imp_size as usize).min(2 * 1024 * 1024);
    let buf = mem.read_bytes(pe.base + imp_rva as u64, capped)?;
    let entry_size = if pe.is_pe64 { 8usize } else { 4usize };
    let mut out = Vec::new();

    for chunk in buf.as_chunks::<20>().0 {
        let orig_first_thunk = u32::from_le_bytes(chunk[0..4].try_into().unwrap());
        let name_rva = u32::from_le_bytes(chunk[12..16].try_into().unwrap());
        let first_thunk = u32::from_le_bytes(chunk[16..20].try_into().unwrap());
        if orig_first_thunk == 0 && name_rva == 0 && first_thunk == 0 {
            break;
        }
        let dll = read_cstr_mem(mem, pe.base + name_rva as u64, 256).unwrap_or_default();
        let thunk_rva = if orig_first_thunk != 0 {
            orig_first_thunk
        } else {
            first_thunk
        };
        let mut funcs = Vec::new();
        if thunk_rva != 0
            && let Ok(tbuf) = mem.read_bytes(pe.base + thunk_rva as u64, 4096)
        {
            for idx in 0..(tbuf.len() / entry_size) {
                let raw = if pe.is_pe64 {
                    read_u64(&tbuf, idx * 8).unwrap_or(0)
                } else {
                    read_u32(&tbuf, idx * 4).unwrap_or(0) as u64
                };
                if raw == 0 {
                    break;
                }
                let ord_flag = if pe.is_pe64 {
                    1u64 << 63
                } else {
                    1u64 << 31
                };
                let iat_rva = first_thunk + (idx * entry_size) as u32;
                if (raw & ord_flag) != 0 {
                    funcs.push(json!({
                        "ordinal": raw & 0xFFFF,
                        "iat_rva": format!("0x{iat_rva:X}"),
                    }));
                } else if let Some(fn_name) = read_cstr_mem(mem, pe.base + raw + 2, 256) {
                    funcs.push(json!({
                        "name": fn_name,
                        "iat_rva": format!("0x{iat_rva:X}"),
                    }));
                }
            }
        }
        out.push(json!({
            "dll": dll,
            "count": funcs.len(),
            "functions": funcs,
        }));
    }
    Ok(out)
}

pub fn parse_pe_tls_callbacks(mem: &dyn MemoryBackend, pe: &ParsedPe) -> ToolResult<Vec<String>> {
    let Some(&(tls_rva, tls_size)) = pe.data_dirs.get(9) else {
        return Ok(Vec::new());
    };
    if tls_rva == 0 || tls_size < 24 {
        return Ok(Vec::new());
    }
    let dir_len = if pe.is_pe64 { 40 } else { 24 };
    let dir = mem.read_bytes(pe.base + tls_rva as u64, dir_len)?;
    let cb_array_va = if pe.is_pe64 {
        read_u64(&dir, 24).unwrap_or(0)
    } else {
        read_u32(&dir, 12).unwrap_or(0) as u64
    };
    if cb_array_va == 0 {
        return Ok(Vec::new());
    }
    let ptr_sz = if pe.is_pe64 { 8 } else { 4 };
    let buf = mem.read_bytes(cb_array_va, 64 * ptr_sz)?;
    let mut callbacks = Vec::new();
    for i in 0..64 {
        let va = if pe.is_pe64 {
            read_u64(&buf, i * 8).unwrap_or(0)
        } else {
            read_u32(&buf, i * 4).unwrap_or(0) as u64
        };
        if va == 0 {
            break;
        }
        callbacks.push(format!("0x{va:X}"));
    }
    Ok(callbacks)
}

pub fn demangle_msvc_rtti_name(raw: &str) -> String {
    // Converts ".?AVFoo@Bar@@" or ".?AUMyStruct@@" -> "Bar::Foo" / "MyStruct"
    let stripped = raw
        .strip_prefix(".?AV")
        .or_else(|| raw.strip_prefix(".?AU"))
        .or_else(|| raw.strip_prefix(".?AW"))
        .unwrap_or(raw);
    let trimmed = stripped.trim_end_matches("@@");
    let parts: Vec<&str> = trimmed.split('@').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        raw.to_string()
    } else {
        parts.into_iter().rev().collect::<Vec<_>>().join("::")
    }
}

pub fn scan_rtti_in_module(
    mem: &dyn MemoryBackend,
    pe: &ParsedPe,
    filter: Option<&str>,
    max_results: usize,
) -> ToolResult<Vec<Value>> {
    let filter_l = filter.map(|s| s.to_ascii_lowercase());
    let mut results = Vec::new();

    for sec in &pe.sections {
        if sec.virtual_size == 0 || (sec.characteristics & 0x4000_0000) == 0 {
            continue;
        }
        let sec_size = (sec.virtual_size as usize).min(MAX_SINGLE_READ_BYTES);
        let Ok(buf) = mem.read_bytes(pe.base + sec.virtual_address as u64, sec_size) else {
            continue;
        };
        let mut i = 0;
        while i + 6 < buf.len() {
            if buf[i] == b'.' && buf[i + 1] == b'?' && buf[i + 2] == b'A' && (buf[i + 3] == b'V' || buf[i + 3] == b'U') {
                let end = buf[i..(i + 256).min(buf.len())]
                    .iter()
                    .position(|&c| c == 0)
                    .map(|p| i + p)
                    .unwrap_or((i + 256).min(buf.len()));
                let raw = String::from_utf8_lossy(&buf[i..end]).into_owned();
                if raw.ends_with("@@") {
                    let clean = demangle_msvc_rtti_name(&raw);
                    if filter_l
                        .as_deref()
                        .is_none_or(|f| clean.to_ascii_lowercase().contains(f) || raw.to_ascii_lowercase().contains(f))
                    {
                        // TypeDescriptor starts 16 bytes before name on x64 (8 bytes on x86)
                        let td_back = if pe.is_pe64 { 16 } else { 8 };
                        let name_va = pe.base + sec.virtual_address as u64 + i as u64;
                        let td_va = name_va.saturating_sub(td_back);
                        results.push(json!({
                            "class_name": clean,
                            "mangled": raw,
                            "type_descriptor": format!("0x{td_va:X}"),
                            "name_address": format!("0x{name_va:X}"),
                            "section": sec.name,
                        }));
                        if results.len() >= max_results {
                            return Ok(results);
                        }
                    }
                }
                i = end;
            } else {
                i += 1;
            }
        }
    }
    Ok(results)
}

pub fn resolve_module_base(
    pid: Option<u32>,
    args: &Value,
) -> ToolResult<(u64, Option<ModuleEntry>)> {
    if args.get("address").is_some() || args.get("base").is_some() {
        let key = if args.get("address").is_some() {
            "address"
        } else {
            "base"
        };
        return Ok((parse_address_arg(args, key)?, None));
    }
    let Some(pid) = pid else {
        return Err(ToolError::with_hint(
            ErrorCode::NoProcess,
            "No process attached",
            "Call open_process first or pass an explicit base address",
        ));
    };
    let mods = list_modules_win32(pid);
    if let Some(mname) = args.get("module").and_then(Value::as_str) {
        let want = mname.to_ascii_lowercase();
        let found = mods
            .into_iter()
            .find(|m| m.name.to_ascii_lowercase() == want)
            .ok_or_else(|| {
                ToolError::with_hint(
                    ErrorCode::NotFound,
                    format!("Module '{mname}' not found"),
                    "Call enum_modules to list loaded modules",
                )
            })?;
        return Ok((found.base, Some(found)));
    }
    let first = mods.into_iter().next().ok_or_else(|| {
        ToolError::new(ErrorCode::NotFound, "No modules enumerated for process")
    })?;
    Ok((first.base, Some(first)))
}

pub fn dump_module_to_file(
    mem: &dyn MemoryBackend,
    base: u64,
    output_path: &str,
) -> ToolResult<Value> {
    let pe = parse_pe_from_memory(mem, base)?;
    let img_size = (pe.image_size as usize).clamp(0x1000, 256 * 1024 * 1024);
    let mut dump = vec![0u8; img_size];

    // Copy headers
    let hdr_len = (pe.size_of_headers as usize).clamp(0x400, img_size.min(0x10000));
    if let Ok(hdr) = mem.read_bytes(base, hdr_len) {
        let n = hdr.len().min(dump.len());
        dump[..n].copy_from_slice(&hdr[..n]);
    }

    // Copy each section in chunks <= 4 MiB
    let chunk_max = 4 * 1024 * 1024usize;
    for sec in &pe.sections {
        let va = sec.virtual_address as usize;
        let vs = sec.virtual_size.max(sec.raw_size) as usize;
        if va >= dump.len() || vs == 0 {
            continue;
        }
        let max_copy = vs.min(dump.len() - va);
        let mut off = 0;
        while off < max_copy {
            let len = (max_copy - off).min(chunk_max);
            if let Ok(bytes) = mem.read_bytes(base + (va + off) as u64, len) {
                let n = bytes.len().min(max_copy - off);
                dump[va + off..va + off + n].copy_from_slice(&bytes[..n]);
            }
            off += len;
        }
    }

    // Fix PE section table raw offsets/sizes to match virtual layout (unmapped -> mapped)
    if dump.len() >= 0x40 && &dump[0..2] == b"MZ" {
        let e_lfanew = read_u32(&dump, 0x3C).unwrap_or(0) as usize;
        if e_lfanew + 24 <= dump.len() {
            let num_sections = read_u16(&dump, e_lfanew + 6).unwrap_or(0) as usize;
            let opt_size = read_u16(&dump, e_lfanew + 20).unwrap_or(0) as usize;
            let sec_start = e_lfanew + 24 + opt_size;
            for i in 0..num_sections.min(128) {
                let s = sec_start + i * 40;
                if s + 40 > dump.len() {
                    break;
                }
                let vs = read_u32(&dump, s + 8).unwrap_or(0);
                let va = read_u32(&dump, s + 12).unwrap_or(0);
                dump[s + 16..s + 20].copy_from_slice(&vs.to_le_bytes()); // SizeOfRawData = VirtualSize
                dump[s + 20..s + 24].copy_from_slice(&va.to_le_bytes()); // PointerToRawData = VirtualAddress
            }
        }
    }

    if let Some(parent) = std::path::Path::new(output_path).parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| {
            ToolError::new(ErrorCode::IoError, format!("Failed to create output dir: {e}"))
        })?;
    }
    std::fs::write(output_path, &dump).map_err(|e| {
        ToolError::new(ErrorCode::IoError, format!("Failed to write module dump: {e}"))
    })?;

    Ok(json!({
        "success": true,
        "base": format!("0x{base:X}"),
        "output_path": output_path,
        "bytes_written": dump.len(),
        "sections_fixed": pe.sections.len(),
    }))
}

pub fn register_pe_tools(reg: &mut ToolRegistry) {
    reg.register(ToolDef {
        name: "pe_info",
        group: "analysis",
        tier: Tier::Readonly,
        description: "Parse PE32/PE64 headers, entry point, timestamp, and sections from memory.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "module": { "type": "string" },
                "address": { "type": "string" }
            }
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let (base, mod_info) = resolve_module_base(state.memory.attached_pid(), &args)?;
                let pe = parse_pe_from_memory(state.memory.as_ref(), base)?;
                Ok(json!({
                    "success": true,
                    "module": mod_info.map(|m| m.name),
                    "base": format!("0x{:X}", pe.base),
                    "is_pe64": pe.is_pe64,
                    "machine": format!("0x{:04X}", pe.machine),
                    "timestamp": pe.timestamp,
                    "entry_point": format!("0x{:X}", pe.base + pe.entry_point_rva as u64),
                    "entry_point_rva": format!("0x{:X}", pe.entry_point_rva),
                    "image_size": pe.image_size,
                    "sections": pe.sections,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "pe_exports",
        group: "analysis",
        tier: Tier::Readonly,
        description: "Enumerate PE export table symbols with optional filter and pagination.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "module": { "type": "string" },
                "address": { "type": "string" },
                "filter": { "type": "string" },
                "offset": { "type": "integer", "minimum": 0 },
                "limit": { "type": "integer", "minimum": 1, "maximum": 500 }
            }
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let (base, _) = resolve_module_base(state.memory.attached_pid(), &args)?;
                let pe = parse_pe_from_memory(state.memory.as_ref(), base)?;
                let mut exports = parse_pe_exports(state.memory.as_ref(), &pe)?;
                if let Some(f) = args.get("filter").and_then(Value::as_str) {
                    let fl = f.to_ascii_lowercase();
                    exports.retain(|e| {
                        e.get("name")
                            .and_then(Value::as_str)
                            .is_some_and(|n| n.to_ascii_lowercase().contains(&fl))
                    });
                }
                let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(100)
                    .clamp(1, 500) as usize;
                let total = exports.len();
                let page: Vec<_> = exports.into_iter().skip(offset).take(limit).collect();
                let returned = page.len();
                Ok(json!({
                    "success": true,
                    "base": format!("0x{base:X}"),
                    "offset": offset,
                    "limit": limit,
                    "total": total,
                    "returned": returned,
                    "exports": page,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "pe_imports",
        group: "analysis",
        tier: Tier::Readonly,
        description: "Enumerate PE import table DLLs and imported functions.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "module": { "type": "string" },
                "address": { "type": "string" },
                "dll_filter": { "type": "string" },
                "offset": { "type": "integer", "minimum": 0 },
                "limit": { "type": "integer", "minimum": 1, "maximum": 500 }
            }
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let (base, _) = resolve_module_base(state.memory.attached_pid(), &args)?;
                let pe = parse_pe_from_memory(state.memory.as_ref(), base)?;
                let mut imports = parse_pe_imports(state.memory.as_ref(), &pe)?;
                if let Some(f) = args.get("dll_filter").and_then(Value::as_str) {
                    let fl = f.to_ascii_lowercase();
                    imports.retain(|e| {
                        e.get("dll")
                            .and_then(Value::as_str)
                            .is_some_and(|n| n.to_ascii_lowercase().contains(&fl))
                    });
                }
                let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(50)
                    .clamp(1, 500) as usize;
                let total = imports.len();
                let page: Vec<_> = imports.into_iter().skip(offset).take(limit).collect();
                let returned = page.len();
                Ok(json!({
                    "success": true,
                    "base": format!("0x{base:X}"),
                    "offset": offset,
                    "limit": limit,
                    "total": total,
                    "returned": returned,
                    "imports": page,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "pe_functions",
        group: "analysis",
        tier: Tier::Readonly,
        description: "List PE64 .pdata RUNTIME_FUNCTION boundaries with pagination.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "module": { "type": "string" },
                "address": { "type": "string" },
                "offset": { "type": "integer", "minimum": 0 },
                "limit": { "type": "integer", "minimum": 1, "maximum": 500 }
            }
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let (base, _) = resolve_module_base(state.memory.attached_pid(), &args)?;
                let pe = parse_pe_from_memory(state.memory.as_ref(), base)?;
                let funcs = parse_pdata_functions(state.memory.as_ref(), &pe)?;
                let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(100)
                    .clamp(1, 500) as usize;
                let total = funcs.len();
                let page: Vec<Value> = funcs
                    .into_iter()
                    .skip(offset)
                    .take(limit)
                    .map(|f| {
                        json!({
                            "begin": format!("0x{:X}", f.begin_va),
                            "end": format!("0x{:X}", f.end_va),
                            "size": f.end_rva.saturating_sub(f.begin_rva),
                            "begin_rva": format!("0x{:X}", f.begin_rva),
                        })
                    })
                    .collect();
                let returned = page.len();
                Ok(json!({
                    "success": true,
                    "base": format!("0x{base:X}"),
                    "offset": offset,
                    "limit": limit,
                    "total": total,
                    "returned": returned,
                    "functions": page,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "pe_tls_callbacks",
        group: "analysis",
        tier: Tier::Readonly,
        description: "List PE TLS callback addresses for a module.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "module": { "type": "string" },
                "address": { "type": "string" }
            }
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let (base, _) = resolve_module_base(state.memory.attached_pid(), &args)?;
                let pe = parse_pe_from_memory(state.memory.as_ref(), base)?;
                let cbs = parse_pe_tls_callbacks(state.memory.as_ref(), &pe)?;
                Ok(json!({
                    "success": true,
                    "base": format!("0x{base:X}"),
                    "count": cbs.len(),
                    "callbacks": cbs,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "rtti_scan_module",
        group: "analysis",
        tier: Tier::Readonly,
        description: "Scan a loaded module for MSVC RTTI class TypeDescriptors with optional name filter.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "module": { "type": "string" },
                "address": { "type": "string" },
                "filter": { "type": "string" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 1000 }
            }
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let (base, _) = resolve_module_base(state.memory.attached_pid(), &args)?;
                let filter = args.get("filter").and_then(Value::as_str).map(String::from);
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(200)
                    .clamp(1, 1000) as usize;
                let mem = state.memory.clone();
                let classes = tokio::task::spawn_blocking(move || {
                    let pe = parse_pe_from_memory(mem.as_ref(), base)?;
                    scan_rtti_in_module(mem.as_ref(), &pe, filter.as_deref(), limit)
                })
                .await
                .map_err(|e| ToolError::new(ErrorCode::InternalError, format!("Join error: {e}")))??;
                Ok(json!({
                    "success": true,
                    "base": format!("0x{base:X}"),
                    "count": classes.len(),
                    "classes": classes,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "dump_module",
        group: "native_re",
        tier: Tier::Analysis,
        description: "Dump a loaded PE module from target memory to disk with section alignment fixup.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "module": { "type": "string" },
                "address": { "type": "string" },
                "output_path": { "type": "string" }
            },
            "required": ["output_path"]
        }),
        handler: Arc::new(|state, args| {
            Box::pin(async move {
                let (base, _) = resolve_module_base(state.memory.attached_pid(), &args)?;
                let out_path = args
                    .get("output_path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'output_path'"))?
                    .to_string();
                let mem = state.memory.clone();
                tokio::task::spawn_blocking(move || {
                    dump_module_to_file(mem.as_ref(), base, &out_path)
                })
                .await
                .map_err(|e| ToolError::new(ErrorCode::InternalError, format!("Join error: {e}")))?
            })
        }),
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ce_sdk::memory_backend::MockMemoryBackend;

    fn build_synthetic_pe64() -> Vec<u8> {
        let mut img = vec![0u8; 0x3000];
        img[0..2].copy_from_slice(b"MZ");
        img[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        let nt = 0x80;
        img[nt..nt + 4].copy_from_slice(b"PE\0\0");
        img[nt + 4..nt + 6].copy_from_slice(&0x8664u16.to_le_bytes());
        img[nt + 6..nt + 8].copy_from_slice(&2u16.to_le_bytes());
        img[nt + 8..nt + 12].copy_from_slice(&0x6500_1234u32.to_le_bytes());
        img[nt + 20..nt + 22].copy_from_slice(&0xF0u16.to_le_bytes());
        let opt = nt + 24;
        img[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
        img[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        img[opt + 56..opt + 60].copy_from_slice(&0x3000u32.to_le_bytes());
        img[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes());
        img[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        let dd3 = opt + 112 + 3 * 8;
        img[dd3..dd3 + 4].copy_from_slice(&0x2000u32.to_le_bytes());
        img[dd3 + 4..dd3 + 8].copy_from_slice(&24u32.to_le_bytes());

        let sec0 = opt + 0xF0;
        img[sec0..sec0 + 5].copy_from_slice(b".text");
        img[sec0 + 8..sec0 + 12].copy_from_slice(&0x1000u32.to_le_bytes());
        img[sec0 + 12..sec0 + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        img[sec0 + 16..sec0 + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        img[sec0 + 20..sec0 + 24].copy_from_slice(&0x1000u32.to_le_bytes());
        img[sec0 + 36..sec0 + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());

        let sec1 = sec0 + 40;
        img[sec1..sec1 + 6].copy_from_slice(b".pdata");
        img[sec1 + 8..sec1 + 12].copy_from_slice(&0x1000u32.to_le_bytes());
        img[sec1 + 12..sec1 + 16].copy_from_slice(&0x2000u32.to_le_bytes());
        img[sec1 + 16..sec1 + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        img[sec1 + 20..sec1 + 24].copy_from_slice(&0x2000u32.to_le_bytes());
        img[sec1 + 36..sec1 + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());

        let pd = 0x2000;
        img[pd..pd + 4].copy_from_slice(&0x1000u32.to_le_bytes());
        img[pd + 4..pd + 8].copy_from_slice(&0x1040u32.to_le_bytes());
        img[pd + 8..pd + 12].copy_from_slice(&0x2100u32.to_le_bytes());

        img[pd + 12..pd + 16].copy_from_slice(&0x1050u32.to_le_bytes());
        img[pd + 16..pd + 20].copy_from_slice(&0x10B0u32.to_le_bytes());
        img[pd + 20..pd + 24].copy_from_slice(&0x2120u32.to_le_bytes());

        img
    }

    #[test]
    fn test_pe_parser_reads_synthetic_pe64_headers_and_pdata() {
        let mem = MockMemoryBackend::new(Some(42), true);
        let base = 0x0001_4000_0000_u64;
        mem.seed(base, &build_synthetic_pe64());

        let pe = parse_pe_from_memory(&mem, base).expect("parse_pe_from_memory");
        assert!(pe.is_pe64);
        assert_eq!(pe.sections.len(), 2);
        assert_eq!(pe.entry_point_rva, 0x1000);
        assert_eq!(pe.timestamp, 0x6500_1234);

        let funcs = parse_pdata_functions(&mem, &pe).expect("parse_pdata_functions");
        assert_eq!(funcs.len(), 2);
        assert_eq!(funcs[0].begin_rva, 0x1000);
        assert_eq!(funcs[0].end_rva, 0x1040);
        assert_eq!(funcs[1].begin_va, base + 0x1050);
        assert_eq!(funcs[1].end_va, base + 0x10B0);
    }
}
