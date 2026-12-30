pub mod tools;

use crate::ce_sdk::memory_backend::MemoryBackend;
use crate::error::{ErrorCode, ToolError, ToolResult};
use crate::kb::parse_aob_pattern;
use crate::tools::scanner::scan_range_aob;
use iced_x86::{Decoder, DecoderOptions};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::sync::RwLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UeOffsets {
    pub fname_pool_blocks: u64,
    pub fname_stride: u64,
    pub uobject_flags: u64,
    pub uobject_index: u64,
    pub uobject_class: u64,
    pub uobject_name: u64,
    pub uobject_outer: u64,
    pub ustruct_super: u64,
    pub ustruct_children: u64,
    pub ustruct_child_properties: u64,
    pub ustruct_properties_size: u64,
    pub ufield_next: u64,
    pub ufunction_flags: u64,
    pub ufunction_exec: u64,
    pub ffield_class: u64,
    pub ffield_next: u64,
    pub ffield_name: u64,
    pub fprop_array_dim: u64,
    pub fprop_element_size: u64,
    pub fprop_flags: u64,
    pub fprop_offset: u64,
    pub fprop_bool_byte_offset: u64,
    pub fprop_bool_field_mask: u64,
    pub fprop_struct_ptr: u64,
    pub fprop_inner_prop: u64,
    pub fuobject_objects_ptr: u64,
    pub fuobject_num_elements: u64,
    pub fuobject_item_size: u64,
    pub fuobject_chunk_elements: u32,
}

impl Default for UeOffsets {
    fn default() -> Self {
        // Standard UE 4.25 – UE 5.5+ x64 offsets
        Self {
            fname_pool_blocks: 0x10,
            fname_stride: 2,
            uobject_flags: 0x08,
            uobject_index: 0x0C,
            uobject_class: 0x10,
            uobject_name: 0x18,
            uobject_outer: 0x20,
            ustruct_super: 0x40,
            ustruct_children: 0x48,
            ustruct_child_properties: 0x50,
            ustruct_properties_size: 0x58,
            ufield_next: 0x28,
            ufunction_flags: 0xB0,
            ufunction_exec: 0xD8,
            ffield_class: 0x08,
            ffield_next: 0x20,
            ffield_name: 0x28,
            fprop_array_dim: 0x38,
            fprop_element_size: 0x3C,
            fprop_flags: 0x40,
            fprop_offset: 0x4C,
            fprop_bool_byte_offset: 0x79,
            fprop_bool_field_mask: 0x7B,
            fprop_struct_ptr: 0x78,
            fprop_inner_prop: 0x78,
            fuobject_objects_ptr: 0x10,
            fuobject_num_elements: 0x24,
            fuobject_item_size: 24,
            fuobject_chunk_elements: 65536,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UePropertyInfo {
    pub name: String,
    pub prop_type: String,
    pub offset: u32,
    pub size: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bool_byte_offset: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bool_field_mask: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub struct_name: Option<String>,
    pub owner_class: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UeClassLayout {
    pub address: u64,
    pub name: String,
    pub super_name: Option<String>,
    pub properties_size: u32,
    pub properties: Vec<UePropertyInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UeObjectSummary {
    pub address: u64,
    pub address_hex: String,
    pub index: i32,
    pub flags: u32,
    pub name: String,
    pub full_name: String,
    pub class_name: String,
    pub class_address: u64,
    pub outer_address: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UeFunctionInfo {
    pub address: u64,
    pub address_hex: String,
    pub name: String,
    pub owner_class: String,
    pub function_flags: u32,
    pub exec_function: u64,
    pub exec_function_hex: String,
}

pub struct UeContext {
    pub version: String,
    pub gobjects: u64,
    pub fname_pool: u64,
    pub gworld: u64,
    pub is_lwc_f64: bool,
    pub offsets: UeOffsets,
    pub fname_cache: RwLock<HashMap<u32, String>>,
}

fn read_u8(mem: &dyn MemoryBackend, addr: u64) -> ToolResult<u8> {
    Ok(mem.read_bytes(addr, 1)?[0])
}
fn read_u16(mem: &dyn MemoryBackend, addr: u64) -> ToolResult<u16> {
    let b = mem.read_bytes(addr, 2)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}
fn read_u32(mem: &dyn MemoryBackend, addr: u64) -> ToolResult<u32> {
    let b = mem.read_bytes(addr, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}
fn read_i32(mem: &dyn MemoryBackend, addr: u64) -> ToolResult<i32> {
    let b = mem.read_bytes(addr, 4)?;
    Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}
fn read_u64(mem: &dyn MemoryBackend, addr: u64) -> ToolResult<u64> {
    let b = mem.read_bytes(addr, 8)?;
    Ok(u64::from_le_bytes(b[..8].try_into().unwrap()))
}
fn read_i64(mem: &dyn MemoryBackend, addr: u64) -> ToolResult<i64> {
    let b = mem.read_bytes(addr, 8)?;
    Ok(i64::from_le_bytes(b[..8].try_into().unwrap()))
}
fn read_f32(mem: &dyn MemoryBackend, addr: u64) -> ToolResult<f32> {
    let b = mem.read_bytes(addr, 4)?;
    Ok(f32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}
fn read_f64(mem: &dyn MemoryBackend, addr: u64) -> ToolResult<f64> {
    let b = mem.read_bytes(addr, 8)?;
    Ok(f64::from_le_bytes(b[..8].try_into().unwrap()))
}

impl UeContext {
    pub fn new(
        version: impl Into<String>,
        gobjects: u64,
        fname_pool: u64,
        gworld: u64,
        is_lwc_f64: bool,
        offsets: UeOffsets,
    ) -> Self {
        Self {
            version: version.into(),
            gobjects,
            fname_pool,
            gworld,
            is_lwc_f64,
            offsets,
            fname_cache: RwLock::new(HashMap::new()),
        }
    }

    pub fn resolve_fname(&self, mem: &dyn MemoryBackend, name_idx: u32) -> ToolResult<String> {
        if let Some(cached) = self
            .fname_cache
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&name_idx)
            .cloned()
        {
            return Ok(cached);
        }
        if self.fname_pool == 0 {
            return Err(ToolError::with_hint(
                ErrorCode::UeNotInitialized,
                "FNamePool address is 0",
                "Run ue_detect with a valid FNamePool address",
            ));
        }

        let block_idx = (name_idx >> 16) as u64;
        let offset_units = (name_idx & 0xFFFF) as u64;
        let block_ptr_addr = self.fname_pool + self.offsets.fname_pool_blocks + block_idx * 8;
        let block_ptr = read_u64(mem, block_ptr_addr)?;
        if block_ptr == 0 {
            return Err(ToolError::new(
                ErrorCode::InvalidAddress,
                format!("Null FNamePool block pointer for block {block_idx}"),
            ));
        }

        let entry_addr = block_ptr + offset_units * self.offsets.fname_stride;
        let hdr = read_u16(mem, entry_addr)?;
        let is_wide = (hdr & 1) != 0;
        let len = ((hdr >> 6) as usize).min(1024);
        if len == 0 {
            return Ok(String::new());
        }

        let decoded = if is_wide {
            let raw = mem.read_bytes(entry_addr + 2, len * 2)?;
            let u16s: Vec<u16> = raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&u16s)
        } else {
            let raw = mem.read_bytes(entry_addr + 2, len)?;
            String::from_utf8_lossy(&raw).into_owned()
        };

        self.fname_cache
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(name_idx, decoded.clone());
        Ok(decoded)
    }

    pub fn read_object_name(&self, mem: &dyn MemoryBackend, obj_addr: u64) -> ToolResult<String> {
        if obj_addr == 0 {
            return Ok("None".to_string());
        }
        let idx = read_u32(mem, obj_addr + self.offsets.uobject_name)?;
        self.resolve_fname(mem, idx)
    }

    pub fn get_object_info(
        &self,
        mem: &dyn MemoryBackend,
        obj_addr: u64,
    ) -> ToolResult<UeObjectSummary> {
        if obj_addr == 0 {
            return Err(ToolError::new(ErrorCode::InvalidAddress, "Null UObject address"));
        }
        let flags = read_u32(mem, obj_addr + self.offsets.uobject_flags).unwrap_or(0);
        let index = read_i32(mem, obj_addr + self.offsets.uobject_index).unwrap_or(0);
        let class_addr = read_u64(mem, obj_addr + self.offsets.uobject_class).unwrap_or(0);
        let outer_addr = read_u64(mem, obj_addr + self.offsets.uobject_outer).unwrap_or(0);
        let name = self.read_object_name(mem, obj_addr)?;
        let class_name = if class_addr != 0 {
            self.read_object_name(mem, class_addr)
                .unwrap_or_else(|_| "Unknown".into())
        } else {
            "None".into()
        };

        // Walk OuterPrivate chain up to 32 levels
        let mut chain = vec![name.clone()];
        let mut cur_outer = outer_addr;
        let mut seen = HashSet::new();
        seen.insert(obj_addr);
        for _ in 0..32 {
            if cur_outer == 0 || !seen.insert(cur_outer) {
                break;
            }
            if let Ok(oname) = self.read_object_name(mem, cur_outer) {
                chain.push(oname);
            }
            cur_outer = read_u64(mem, cur_outer + self.offsets.uobject_outer).unwrap_or(0);
        }
        chain.reverse();
        let full_name = format!("{class_name} {}", chain.join("."));

        Ok(UeObjectSummary {
            address: obj_addr,
            address_hex: format!("0x{obj_addr:X}"),
            index,
            flags,
            name,
            full_name,
            class_name,
            class_address: class_addr,
            outer_address: outer_addr,
        })
    }

    pub fn object_count(&self, mem: &dyn MemoryBackend) -> usize {
        if self.gobjects == 0 {
            return 0;
        }
        read_i32(mem, self.gobjects + self.offsets.fuobject_num_elements)
            .unwrap_or(0)
            .clamp(0, 10_000_000) as usize
    }

    pub fn find_objects(
        &self,
        mem: &dyn MemoryBackend,
        name_filter: Option<&str>,
        class_filter: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> ToolResult<(Vec<UeObjectSummary>, usize)> {
        if self.gobjects == 0 {
            return Err(ToolError::with_hint(
                ErrorCode::UeNotInitialized,
                "GObjects address is 0",
                "Run ue_detect first",
            ));
        }
        let objects_ptr = read_u64(mem, self.gobjects + self.offsets.fuobject_objects_ptr)?;
        let num = self.object_count(mem).min(2_000_000);
        if objects_ptr == 0 || num == 0 {
            return Ok((Vec::new(), 0));
        }

        let nf = name_filter.map(|s| s.to_ascii_lowercase());
        let cf = class_filter.map(|s| s.to_ascii_lowercase());
        let chunk_elems = self.offsets.fuobject_chunk_elements.max(1) as usize;
        let item_sz = self.offsets.fuobject_item_size as usize;
        let mut matches = Vec::new();
        let mut total = 0usize;

        let num_chunks = num.div_ceil(chunk_elems);
        for cidx in 0..num_chunks {
            let Ok(chunk_ptr) = read_u64(mem, objects_ptr + (cidx * 8) as u64) else {
                break;
            };
            if chunk_ptr == 0 {
                continue;
            }
            let count_in_chunk = (num - cidx * chunk_elems).min(chunk_elems);
            let byte_len = (count_in_chunk * item_sz).min(4 * 1024 * 1024);
            let Ok(buf) = mem.read_bytes(chunk_ptr, byte_len) else {
                continue;
            };
            let items_read = buf.len() / item_sz;
            for i in 0..items_read {
                let obj_addr = u64::from_le_bytes(buf[i * item_sz..i * item_sz + 8].try_into().unwrap());
                if obj_addr < 0x10000 {
                    continue;
                }
                let Ok(obj_name) = self.read_object_name(mem, obj_addr) else {
                    continue;
                };
                if let Some(ref f) = nf
                    && !obj_name.to_ascii_lowercase().contains(f)
                {
                    continue;
                }
                let class_addr = read_u64(mem, obj_addr + self.offsets.uobject_class).unwrap_or(0);
                let class_name = self
                    .read_object_name(mem, class_addr)
                    .unwrap_or_else(|_| "Unknown".into());
                if let Some(ref c) = cf
                    && !class_name.to_ascii_lowercase().contains(c)
                {
                    continue;
                }
                if total >= offset
                    && matches.len() < limit
                    && let Ok(info) = self.get_object_info(mem, obj_addr)
                {
                    matches.push(info);
                }
                total += 1;
            }
        }
        Ok((matches, total))
    }

    pub fn get_class_layout(
        &self,
        mem: &dyn MemoryBackend,
        class_addr: u64,
    ) -> ToolResult<UeClassLayout> {
        if class_addr == 0 {
            return Err(ToolError::new(ErrorCode::InvalidAddress, "Null UClass/UStruct address"));
        }
        let o = &self.offsets;
        let name = self.read_object_name(mem, class_addr)?;
        let super_ptr = read_u64(mem, class_addr + o.ustruct_super).unwrap_or(0);
        let super_name = if super_ptr != 0 {
            self.read_object_name(mem, super_ptr).ok()
        } else {
            None
        };
        let properties_size = read_u32(mem, class_addr + o.ustruct_properties_size).unwrap_or(0);

        let mut props = Vec::new();
        let mut cur_struct = class_addr;
        let mut seen_structs = HashSet::new();

        for _ in 0..32 {
            if cur_struct == 0 || !seen_structs.insert(cur_struct) {
                break;
            }
            let owner_name = self
                .read_object_name(mem, cur_struct)
                .unwrap_or_else(|_| "Unknown".into());
            let mut field_ptr = read_u64(mem, cur_struct + o.ustruct_child_properties).unwrap_or(0);
            let mut seen_fields = HashSet::new();

            while field_ptr != 0 && seen_fields.insert(field_ptr) && seen_fields.len() < 4096 {
                let fclass_ptr = read_u64(mem, field_ptr + o.ffield_class).unwrap_or(0);
                let prop_type = if fclass_ptr != 0 {
                    let type_idx = read_u32(mem, fclass_ptr).unwrap_or(0);
                    self.resolve_fname(mem, type_idx)
                        .unwrap_or_else(|_| "FProperty".into())
                } else {
                    "FProperty".into()
                };
                let fname_idx = read_u32(mem, field_ptr + o.ffield_name).unwrap_or(0);
                let fname = self
                    .resolve_fname(mem, fname_idx)
                    .unwrap_or_else(|_| format!("Field_{field_ptr:X}"));
                let elem_size = read_u32(mem, field_ptr + o.fprop_element_size).unwrap_or(0);
                let prop_off = read_u32(mem, field_ptr + o.fprop_offset).unwrap_or(0);

                let (bool_byte_offset, bool_field_mask) = if prop_type == "BoolProperty" {
                    let bo = read_u8(mem, field_ptr + o.fprop_bool_byte_offset).unwrap_or(0);
                    let fm = read_u8(mem, field_ptr + o.fprop_bool_field_mask).unwrap_or(1);
                    (Some(bo), Some(fm))
                } else {
                    (None, None)
                };

                let struct_name = if prop_type == "StructProperty" {
                    let sp = read_u64(mem, field_ptr + o.fprop_struct_ptr).unwrap_or(0);
                    if sp != 0 {
                        self.read_object_name(mem, sp).ok()
                    } else {
                        None
                    }
                } else {
                    None
                };

                props.push(UePropertyInfo {
                    name: fname,
                    prop_type,
                    offset: prop_off,
                    size: elem_size,
                    bool_byte_offset,
                    bool_field_mask,
                    struct_name,
                    owner_class: owner_name.clone(),
                });

                field_ptr = read_u64(mem, field_ptr + o.ffield_next).unwrap_or(0);
            }

            cur_struct = read_u64(mem, cur_struct + o.ustruct_super).unwrap_or(0);
        }

        props.sort_by_key(|p| (p.offset, p.bool_field_mask.unwrap_or(0)));

        Ok(UeClassLayout {
            address: class_addr,
            name,
            super_name,
            properties_size,
            properties: props,
        })
    }

    pub fn find_functions(
        &self,
        mem: &dyn MemoryBackend,
        class_addr: u64,
    ) -> ToolResult<Vec<UeFunctionInfo>> {
        let o = &self.offsets;
        let mut funcs = Vec::new();
        let mut cur_struct = class_addr;
        let mut seen_structs = HashSet::new();

        for _ in 0..32 {
            if cur_struct == 0 || !seen_structs.insert(cur_struct) {
                break;
            }
            let owner = self
                .read_object_name(mem, cur_struct)
                .unwrap_or_else(|_| "Unknown".into());
            let mut child = read_u64(mem, cur_struct + o.ustruct_children).unwrap_or(0);
            let mut seen_children = HashSet::new();
            while child != 0 && seen_children.insert(child) && seen_children.len() < 2048 {
                let child_cls = read_u64(mem, child + o.uobject_class).unwrap_or(0);
                let child_cls_name = self.read_object_name(mem, child_cls).unwrap_or_default();
                if child_cls_name.contains("Function") {
                    let fname = self
                        .read_object_name(mem, child)
                        .unwrap_or_else(|_| format!("Fn_{child:X}"));
                    let fflags = read_u32(mem, child + o.ufunction_flags).unwrap_or(0);
                    let exec_fn = read_u64(mem, child + o.ufunction_exec).unwrap_or(0);
                    funcs.push(UeFunctionInfo {
                        address: child,
                        address_hex: format!("0x{child:X}"),
                        name: fname,
                        owner_class: owner.clone(),
                        function_flags: fflags,
                        exec_function: exec_fn,
                        exec_function_hex: format!("0x{exec_fn:X}"),
                    });
                }
                child = read_u64(mem, child + o.ufield_next).unwrap_or(0);
            }
            cur_struct = read_u64(mem, cur_struct + o.ustruct_super).unwrap_or(0);
        }
        Ok(funcs)
    }

    pub fn read_property(
        &self,
        mem: &dyn MemoryBackend,
        obj_addr: u64,
        class_addr: u64,
        prop_name: &str,
    ) -> ToolResult<Value> {
        let layout = self.get_class_layout(mem, class_addr)?;
        let prop = layout
            .properties
            .iter()
            .find(|p| p.name == prop_name)
            .ok_or_else(|| {
                ToolError::with_hint(
                    ErrorCode::NotFound,
                    format!("Property '{prop_name}' not found on class '{}'", layout.name),
                    "Call ue_get_class_layout to inspect available properties",
                )
            })?;

        let field_addr = obj_addr + prop.offset as u64;
        let value = match prop.prop_type.as_str() {
            "BoolProperty" => {
                let bo = prop.bool_byte_offset.unwrap_or(0) as u64;
                let mask = prop.bool_field_mask.unwrap_or(1);
                let byte = read_u8(mem, field_addr + bo)?;
                json!((byte & mask) != 0)
            }
            "ByteProperty" => json!(read_u8(mem, field_addr)?),
            "Int8Property" => json!(read_u8(mem, field_addr)? as i8),
            "Int16Property" => json!(read_u16(mem, field_addr)? as i16),
            "UInt16Property" => json!(read_u16(mem, field_addr)?),
            "IntProperty" => json!(read_i32(mem, field_addr)?),
            "UInt32Property" => json!(read_u32(mem, field_addr)?),
            "Int64Property" => json!(read_i64(mem, field_addr)?),
            "UInt64Property" => json!(read_u64(mem, field_addr)?),
            "FloatProperty" => json!(read_f32(mem, field_addr)?),
            "DoubleProperty" => json!(read_f64(mem, field_addr)?),
            "ObjectProperty" | "ClassProperty" | "WeakObjectProperty" => {
                let ptr = read_u64(mem, field_addr)?;
                json!(format!("0x{ptr:X}"))
            }
            "NameProperty" => {
                let idx = read_u32(mem, field_addr)?;
                json!(self.resolve_fname(mem, idx).unwrap_or_default())
            }
            "StrProperty" => {
                // FString = TArray<wchar_t> { wchar_t* Data; i32 Num; i32 Max; } (read-only!)
                let data_ptr = read_u64(mem, field_addr)?;
                let count = read_i32(mem, field_addr + 8)?.clamp(0, 4096) as usize;
                if data_ptr == 0 || count == 0 {
                    json!("")
                } else {
                    let raw = mem.read_bytes(data_ptr, count * 2)?;
                    let mut u16s: Vec<u16> = raw
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .collect();
                    if u16s.last() == Some(&0) {
                        u16s.pop();
                    }
                    json!(String::from_utf16_lossy(&u16s))
                }
            }
            "ArrayProperty" => {
                // TArray = { void* Data; i32 Num; i32 Max; } (read-only!)
                let data_ptr = read_u64(mem, field_addr)?;
                let count = read_i32(mem, field_addr + 8)?;
                let max = read_i32(mem, field_addr + 12)?;
                json!({
                    "data_ptr": format!("0x{data_ptr:X}"),
                    "count": count,
                    "max": max,
                })
            }
            "StructProperty" => {
                let sname = prop.struct_name.as_deref().unwrap_or("");
                if matches!(sname, "Vector" | "FVector" | "Rotator" | "FRotator") {
                    if self.is_lwc_f64 {
                        let x = read_f64(mem, field_addr)?;
                        let y = read_f64(mem, field_addr + 8)?;
                        let z = read_f64(mem, field_addr + 16)?;
                        if sname.contains("Rotator") {
                            json!({ "pitch": x, "yaw": y, "roll": z })
                        } else {
                            json!({ "x": x, "y": y, "z": z })
                        }
                    } else {
                        let x = read_f32(mem, field_addr)?;
                        let y = read_f32(mem, field_addr + 4)?;
                        let z = read_f32(mem, field_addr + 8)?;
                        if sname.contains("Rotator") {
                            json!({ "pitch": x, "yaw": y, "roll": z })
                        } else {
                            json!({ "x": x, "y": y, "z": z })
                        }
                    }
                } else if matches!(sname, "Quat" | "FQuat") {
                    if self.is_lwc_f64 {
                        json!({
                            "x": read_f64(mem, field_addr)?,
                            "y": read_f64(mem, field_addr + 8)?,
                            "z": read_f64(mem, field_addr + 16)?,
                            "w": read_f64(mem, field_addr + 24)?,
                        })
                    } else {
                        json!({
                            "x": read_f32(mem, field_addr)?,
                            "y": read_f32(mem, field_addr + 4)?,
                            "z": read_f32(mem, field_addr + 8)?,
                            "w": read_f32(mem, field_addr + 12)?,
                        })
                    }
                } else {
                    let sz = (prop.size as usize).clamp(1, 256);
                    let raw = mem.read_bytes(field_addr, sz)?;
                    json!({
                        "struct_name": sname,
                        "address": format!("0x{field_addr:X}"),
                        "hex": crate::mcp::format_hex_bytes(&raw),
                    })
                }
            }
            _ => {
                let sz = (prop.size as usize).clamp(1, 64);
                let raw = mem.read_bytes(field_addr, sz)?;
                json!(crate::mcp::format_hex_bytes(&raw))
            }
        };

        Ok(json!({
            "success": true,
            "object": format!("0x{obj_addr:X}"),
            "class": layout.name,
            "property": prop.name,
            "prop_type": prop.prop_type,
            "address": format!("0x{field_addr:X}"),
            "offset": format!("0x{:X}", prop.offset),
            "value": value,
        }))
    }

    /// Fixed-size in-place property write ONLY.
    /// Strictly rejects variable-length heap types (`FString`/`TArray`/`TMap`/`TSet`/`FText`)
    /// with `ErrorCode::UnsafeWrite` to guarantee target game heap integrity.
    pub fn write_property(
        &self,
        mem: &dyn MemoryBackend,
        obj_addr: u64,
        class_addr: u64,
        prop_name: &str,
        value: &Value,
    ) -> ToolResult<Value> {
        let layout = self.get_class_layout(mem, class_addr)?;
        let prop = layout
            .properties
            .iter()
            .find(|p| p.name == prop_name)
            .ok_or_else(|| {
                ToolError::with_hint(
                    ErrorCode::NotFound,
                    format!("Property '{prop_name}' not found on class '{}'", layout.name),
                    "Call ue_get_class_layout to inspect available properties",
                )
            })?;

        // Review Focus #4: strictly reject variable-length heap allocations!
        if matches!(
            prop.prop_type.as_str(),
            "StrProperty"
                | "ArrayProperty"
                | "MapProperty"
                | "SetProperty"
                | "TextProperty"
                | "MulticastDelegateProperty"
                | "MulticastInlineDelegateProperty"
                | "MulticastSparseDelegateProperty"
                | "DelegateProperty"
        ) {
            return Err(ToolError::with_hint(
                ErrorCode::UnsafeWrite,
                format!(
                    "Refusing external write to variable-length heap property '{}' ({})",
                    prop.name, prop.prop_type
                ),
                "ue_write_property only permits fixed-size in-place writes (primitives, BoolProperty bitmasks, FVector/FRotator/FQuat, pointers) to prevent target heap corruption",
            ));
        }

        let field_addr = obj_addr + prop.offset as u64;
        let written = match prop.prop_type.as_str() {
            "BoolProperty" => {
                let b = value
                    .as_bool()
                    .or_else(|| value.as_u64().map(|n| n != 0))
                    .ok_or_else(|| {
                        ToolError::new(ErrorCode::InvalidParams, "Expected boolean value")
                    })?;
                let bo = prop.bool_byte_offset.unwrap_or(0) as u64;
                let mask = prop.bool_field_mask.unwrap_or(1);
                let cur = read_u8(mem, field_addr + bo)?;
                let next = if b { cur | mask } else { cur & !mask };
                mem.write_bytes(field_addr + bo, &[next])?
            }
            "ByteProperty" => {
                let v = value
                    .as_u64()
                    .and_then(|n| u8::try_from(n).ok())
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Expected u8"))?;
                mem.write_bytes(field_addr, &[v])?
            }
            "Int8Property" => {
                let v = value
                    .as_i64()
                    .and_then(|n| i8::try_from(n).ok())
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Expected i8"))?;
                mem.write_bytes(field_addr, &[v as u8])?
            }
            "Int16Property" => {
                let v = value
                    .as_i64()
                    .and_then(|n| i16::try_from(n).ok())
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Expected i16"))?;
                mem.write_bytes(field_addr, &v.to_le_bytes())?
            }
            "UInt16Property" => {
                let v = value
                    .as_u64()
                    .and_then(|n| u16::try_from(n).ok())
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Expected u16"))?;
                mem.write_bytes(field_addr, &v.to_le_bytes())?
            }
            "IntProperty" => {
                let v = value
                    .as_i64()
                    .and_then(|n| i32::try_from(n).ok())
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Expected i32"))?;
                mem.write_bytes(field_addr, &v.to_le_bytes())?
            }
            "UInt32Property" => {
                let v = value
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Expected u32"))?;
                mem.write_bytes(field_addr, &v.to_le_bytes())?
            }
            "Int64Property" => {
                let v = value
                    .as_i64()
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Expected i64"))?;
                mem.write_bytes(field_addr, &v.to_le_bytes())?
            }
            "UInt64Property" | "ObjectProperty" | "ClassProperty" => {
                let v = if let Some(n) = value.as_u64() {
                    n
                } else if let Some(s) = value.as_str() {
                    let tr = s.trim();
                    if let Some(h) = tr.strip_prefix("0x").or_else(|| tr.strip_prefix("0X")) {
                        u64::from_str_radix(h, 16).map_err(|_| {
                            ToolError::new(ErrorCode::InvalidParams, "Invalid hex u64")
                        })?
                    } else {
                        tr.parse::<u64>().map_err(|_| {
                            ToolError::new(ErrorCode::InvalidParams, "Invalid integer u64")
                        })?
                    }
                } else {
                    return Err(ToolError::new(ErrorCode::InvalidParams, "Expected u64 or hex pointer"));
                };
                mem.write_bytes(field_addr, &v.to_le_bytes())?
            }
            "FloatProperty" => {
                let v = value
                    .as_f64()
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Expected f32"))?
                    as f32;
                mem.write_bytes(field_addr, &v.to_le_bytes())?
            }
            "DoubleProperty" => {
                let v = value
                    .as_f64()
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Expected f64"))?;
                mem.write_bytes(field_addr, &v.to_le_bytes())?
            }
            "StructProperty" => {
                let sname = prop.struct_name.as_deref().unwrap_or("");
                if matches!(sname, "Vector" | "FVector" | "Rotator" | "FRotator") {
                    let x = value
                        .get("x")
                        .or_else(|| value.get("pitch"))
                        .and_then(Value::as_f64)
                        .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing x/pitch"))?;
                    let y = value
                        .get("y")
                        .or_else(|| value.get("yaw"))
                        .and_then(Value::as_f64)
                        .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing y/yaw"))?;
                    let z = value
                        .get("z")
                        .or_else(|| value.get("roll"))
                        .and_then(Value::as_f64)
                        .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing z/roll"))?;
                    let mut buf = Vec::with_capacity(24);
                    if self.is_lwc_f64 {
                        buf.extend_from_slice(&x.to_le_bytes());
                        buf.extend_from_slice(&y.to_le_bytes());
                        buf.extend_from_slice(&z.to_le_bytes());
                    } else {
                        buf.extend_from_slice(&(x as f32).to_le_bytes());
                        buf.extend_from_slice(&(y as f32).to_le_bytes());
                        buf.extend_from_slice(&(z as f32).to_le_bytes());
                    }
                    mem.write_bytes(field_addr, &buf)?
                } else if matches!(sname, "Quat" | "FQuat") {
                    let x = value.get("x").and_then(Value::as_f64).ok_or_else(|| {
                        ToolError::new(ErrorCode::InvalidParams, "Missing x")
                    })?;
                    let y = value.get("y").and_then(Value::as_f64).ok_or_else(|| {
                        ToolError::new(ErrorCode::InvalidParams, "Missing y")
                    })?;
                    let z = value.get("z").and_then(Value::as_f64).ok_or_else(|| {
                        ToolError::new(ErrorCode::InvalidParams, "Missing z")
                    })?;
                    let w = value.get("w").and_then(Value::as_f64).ok_or_else(|| {
                        ToolError::new(ErrorCode::InvalidParams, "Missing w")
                    })?;
                    let mut buf = Vec::with_capacity(32);
                    if self.is_lwc_f64 {
                        for c in [x, y, z, w] {
                            buf.extend_from_slice(&c.to_le_bytes());
                        }
                    } else {
                        for c in [x, y, z, w] {
                            buf.extend_from_slice(&(c as f32).to_le_bytes());
                        }
                    }
                    mem.write_bytes(field_addr, &buf)?
                } else {
                    return Err(ToolError::with_hint(
                        ErrorCode::UnsafeWrite,
                        format!("Unsupported StructProperty '{sname}' for direct write"),
                        "Only FVector, FRotator, and FQuat fixed-size structs are supported",
                    ));
                }
            }
            other => {
                return Err(ToolError::with_hint(
                    ErrorCode::UnsafeWrite,
                    format!("Property type '{other}' is not a permitted fixed-size in-place write"),
                    "Only fixed-size primitives, BoolProperty, FVector/FRotator/FQuat, and pointers are writable",
                ));
            }
        };

        Ok(json!({
            "success": true,
            "object": format!("0x{obj_addr:X}"),
            "property": prop.name,
            "prop_type": prop.prop_type,
            "address": format!("0x{field_addr:X}"),
            "bytes_written": written,
        }))
    }

    pub fn dump_sdk_class(&self, mem: &dyn MemoryBackend, class_addr: u64) -> ToolResult<String> {
        let layout = self.get_class_layout(mem, class_addr)?;
        let mut out = String::new();
        out.push_str(&format!(
            "// Generated by Rust-CheatEngine-MCP (XoRLiO - https://xorlio.net)\n// {} | Size: 0x{:X}\n",
            self.version, layout.properties_size
        ));
        if let Some(sup) = &layout.super_name {
            out.push_str(&format!("class {} : public {} {{\npublic:\n", layout.name, sup));
        } else {
            out.push_str(&format!("class {} {{\npublic:\n", layout.name));
        }
        for p in &layout.properties {
            let cpp_ty = match p.prop_type.as_str() {
                "BoolProperty" => "bool",
                "ByteProperty" => "uint8_t",
                "Int8Property" => "int8_t",
                "Int16Property" => "int16_t",
                "UInt16Property" => "uint16_t",
                "IntProperty" => "int32_t",
                "UInt32Property" => "uint32_t",
                "Int64Property" => "int64_t",
                "UInt64Property" => "uint64_t",
                "FloatProperty" => "float",
                "DoubleProperty" => "double",
                "StrProperty" => "FString",
                "NameProperty" => "FName",
                "ArrayProperty" => "TArray<void*>",
                "ObjectProperty" => "UObject*",
                "ClassProperty" => "UClass*",
                "StructProperty" => p.struct_name.as_deref().unwrap_or("FStruct"),
                other => other,
            };
            let mask_note = p
                .bool_field_mask
                .map(|m| format!(" // mask 0x{m:02X}"))
                .unwrap_or_default();
            out.push_str(&format!(
                "    {} {}; // 0x{:04X} (size: 0x{:X}, owner: {}){}\n",
                cpp_ty, p.name, p.offset, p.size, p.owner_class, mask_note
            ));
        }
        out.push_str("};\n");
        Ok(out)
    }
}

/// Resolves the first RIP-relative memory operand target from an instruction hit address.
fn resolve_rip_target(mem: &dyn MemoryBackend, hit_addr: u64, instr_offset: u64) -> Option<u64> {
    let va = hit_addr + instr_offset;
    let buf = mem.read_bytes(va, 16).ok()?;
    let mut dec = Decoder::with_ip(64, &buf, va, DecoderOptions::NONE);
    let instr = dec.decode();
    if instr.is_ip_rel_memory_operand() {
        Some(instr.ip_rel_memory_address())
    } else {
        None
    }
}

/// Attempts dynamic UE 4.25–5.5+ root pointer discovery (FNamePool, GUObjectArray, GWorld)
/// using standard UnrealEngineTools-style signatures, with manual overrides taking precedence.
#[allow(clippy::too_many_arguments)]
pub fn detect_unreal_context(
    mem: &dyn MemoryBackend,
    mod_base: u64,
    mod_size: usize,
    manual_gobjects: Option<u64>,
    manual_fname_pool: Option<u64>,
    manual_gworld: Option<u64>,
    manual_lwc: Option<bool>,
    manual_version: Option<String>,
    offsets: UeOffsets,
) -> ToolResult<UeContext> {
    let fname_pool = if let Some(addr) = manual_fname_pool {
        addr
    } else {
        // Common UE 4.25–5.5 FNamePool LEA signatures
        let sigs = [
            ("48 8D 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? C6 05 ?? ?? ?? ?? 01", 0u64),
            ("74 09 48 8D 15 ?? ?? ?? ?? EB 16", 2u64),
            ("48 8D 05 ?? ?? ?? ?? EB 16", 0u64),
        ];
        let mut found = 0u64;
        for (sig, off) in sigs {
            if let Ok(pat) = parse_aob_pattern(sig) {
                let hits = scan_range_aob(mem, mod_base, mod_size, &pat, 1);
                if let Some(&h) = hits.first()
                    && let Some(target) = resolve_rip_target(mem, h, off)
                {
                    found = target;
                    break;
                }
            }
        }
        found
    };

    let gobjects = if let Some(addr) = manual_gobjects {
        addr
    } else {
        let sigs = [
            ("48 8B 05 ?? ?? ?? ?? 48 8B 0C C8 48 8D 04 D1", 0u64),
            ("48 8B 05 ?? ?? ?? ?? 48 8B 0C C8 4C 8D 04 D1", 0u64),
            ("48 8B 0D ?? ?? ?? ?? 48 8B 0C C1", 0u64),
        ];
        let mut found = 0u64;
        for (sig, off) in sigs {
            if let Ok(pat) = parse_aob_pattern(sig) {
                let hits = scan_range_aob(mem, mod_base, mod_size, &pat, 1);
                if let Some(&h) = hits.first()
                    && let Some(target) = resolve_rip_target(mem, h, off)
                {
                    found = target.saturating_sub(offsets.fuobject_objects_ptr);
                    break;
                }
            }
        }
        found
    };

    let gworld = if let Some(addr) = manual_gworld {
        addr
    } else {
        let sigs = [
            ("48 8B 1D ?? ?? ?? ?? 48 85 DB 74 ?? 41 B0 01", 0u64),
            ("48 8B 05 ?? ?? ?? ?? 48 85 C0 74 ?? 48 8B 88", 0u64),
        ];
        let mut found = 0u64;
        for (sig, off) in sigs {
            if let Ok(pat) = parse_aob_pattern(sig) {
                let hits = scan_range_aob(mem, mod_base, mod_size, &pat, 1);
                if let Some(&h) = hits.first()
                    && let Some(target) = resolve_rip_target(mem, h, off)
                {
                    found = target;
                    break;
                }
            }
        }
        found
    };

    if fname_pool == 0 && gobjects == 0 && gworld == 0 {
        return Err(ToolError::with_hint(
            ErrorCode::UeNotInitialized,
            "Could not auto-detect UE FNamePool/GObjects/GWorld via default signatures",
            "Pass manual overrides (gobjects, fname_pool, gworld) to ue_detect for custom/obfuscated builds",
        ));
    }

    let is_lwc_f64 = manual_lwc.unwrap_or(true);
    let version = manual_version.unwrap_or_else(|| {
        if is_lwc_f64 {
            "UE 5.x (LWC f64)".to_string()
        } else {
            "UE 4.25-4.27 (f32)".to_string()
        }
    });

    Ok(UeContext::new(
        version, gobjects, fname_pool, gworld, is_lwc_f64, offsets,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ce_sdk::memory_backend::MockMemoryBackend;

    struct MockUeWorld {
        mem: MockMemoryBackend,
        ctx: UeContext,
        block0: u64,
        next_name_off: u32,
        names: HashMap<String, u32>,
    }

    impl MockUeWorld {
        fn new(is_lwc_f64: bool) -> Self {
            let mem = MockMemoryBackend::new(Some(99), true);
            let fname_pool = 0x1000_0000u64;
            let block0 = 0x1001_0000u64;
            mem.seed(fname_pool + 0x10, &block0.to_le_bytes());
            let ctx = UeContext::new(
                "UE 5.4",
                0x1002_0000,
                fname_pool,
                0x1003_0000,
                is_lwc_f64,
                UeOffsets::default(),
            );
            Self {
                mem,
                ctx,
                block0,
                next_name_off: 0,
                names: HashMap::new(),
            }
        }

        fn add_ansi_name(&mut self, s: &str) -> u32 {
            let off_units = self.next_name_off;
            let byte_off = (off_units as u64) * 2;
            let hdr: u16 = (s.len() as u16) << 6;
            self.mem.seed(self.block0 + byte_off, &hdr.to_le_bytes());
            self.mem.seed(self.block0 + byte_off + 2, s.as_bytes());
            let total_bytes = (2 + s.len()).div_ceil(2) * 2;
            self.next_name_off += (total_bytes / 2) as u32;
            self.names.insert(s.to_string(), off_units);
            off_units
        }

        fn add_wide_name(&mut self, s: &str) -> u32 {
            let off_units = self.next_name_off;
            let byte_off = (off_units as u64) * 2;
            let u16s: Vec<u16> = s.encode_utf16().collect();
            let hdr: u16 = ((u16s.len() as u16) << 6) | 1;
            self.mem.seed(self.block0 + byte_off, &hdr.to_le_bytes());
            let mut raw = Vec::with_capacity(u16s.len() * 2);
            for c in u16s {
                raw.extend_from_slice(&c.to_le_bytes());
            }
            self.mem.seed(self.block0 + byte_off + 2, &raw);
            let total_bytes = 2 + raw.len();
            self.next_name_off += (total_bytes / 2) as u32;
            self.names.insert(s.to_string(), off_units);
            off_units
        }

        fn build_ffield_class(&mut self, addr: u64, type_name: &str) {
            let idx = *self.names.get(type_name).unwrap_or(&0);
            self.mem.seed(addr, &idx.to_le_bytes());
        }

        #[allow(clippy::too_many_arguments)]
        fn build_fproperty(
            &self,
            addr: u64,
            ffield_class_addr: u64,
            next: u64,
            name_idx: u32,
            elem_size: u32,
            offset: u32,
            bool_mask: Option<(u8, u8)>,
            struct_ptr: Option<u64>,
        ) {
            let o = &self.ctx.offsets;
            self.mem
                .seed(addr + o.ffield_class, &ffield_class_addr.to_le_bytes());
            self.mem.seed(addr + o.ffield_next, &next.to_le_bytes());
            self.mem.seed(addr + o.ffield_name, &name_idx.to_le_bytes());
            self.mem
                .seed(addr + o.fprop_array_dim, &1u32.to_le_bytes());
            self.mem
                .seed(addr + o.fprop_element_size, &elem_size.to_le_bytes());
            self.mem.seed(addr + o.fprop_offset, &offset.to_le_bytes());
            if let Some((boff, mask)) = bool_mask {
                self.mem.seed(addr + o.fprop_bool_byte_offset, &[boff]);
                self.mem.seed(addr + o.fprop_bool_field_mask, &[mask]);
            }
            if let Some(sp) = struct_ptr {
                self.mem
                    .seed(addr + o.fprop_struct_ptr, &sp.to_le_bytes());
            }
        }
    }

    #[test]
    fn test_fname_pool_decodes_ansi_and_wide_entries() {
        let mut w = MockUeWorld::new(true);
        let idx_bp = w.add_ansi_name("BP_PlayerCharacter_C");
        let idx_hp = w.add_ansi_name("Health");
        let idx_wide = w.add_wide_name("WideLabel");

        assert_eq!(
            w.ctx.resolve_fname(&w.mem, idx_bp).unwrap(),
            "BP_PlayerCharacter_C"
        );
        assert_eq!(w.ctx.resolve_fname(&w.mem, idx_hp).unwrap(), "Health");
        assert_eq!(w.ctx.resolve_fname(&w.mem, idx_wide).unwrap(), "WideLabel");
    }

    #[test]
    fn test_ue_class_layout_and_sdk_dump_reads_ffield_chain_and_superstruct() {
        let mut w = MockUeWorld::new(true);
        let n_actor = w.add_ansi_name("AActor");
        let n_player = w.add_ansi_name("BP_PlayerCharacter_C");
        let n_fvec = w.add_ansi_name("Vector");
        let _ = w.add_ansi_name("FloatProperty");
        let _ = w.add_ansi_name("BoolProperty");
        let _ = w.add_ansi_name("StructProperty");
        let n_hp = w.add_ansi_name("Health");
        let n_alive = w.add_ansi_name("bIsAlive");
        let n_loc = w.add_ansi_name("Location");

        let fc_float = 0x2000_0000u64;
        let fc_bool = 0x2000_0100u64;
        let fc_struct = 0x2000_0200u64;
        w.build_ffield_class(fc_float, "FloatProperty");
        w.build_ffield_class(fc_bool, "BoolProperty");
        w.build_ffield_class(fc_struct, "StructProperty");

        let s_vec = 0x2000_1000u64;
        w.mem
            .seed(s_vec + w.ctx.offsets.uobject_name, &n_fvec.to_le_bytes());

        let cls_actor = 0x2000_2000u64;
        let p_loc = 0x2000_3000u64;
        w.build_fproperty(p_loc, fc_struct, 0, n_loc, 24, 0x100, None, Some(s_vec));
        w.mem
            .seed(cls_actor + w.ctx.offsets.uobject_name, &n_actor.to_le_bytes());
        w.mem.seed(
            cls_actor + w.ctx.offsets.ustruct_child_properties,
            &p_loc.to_le_bytes(),
        );
        w.mem.seed(
            cls_actor + w.ctx.offsets.ustruct_properties_size,
            &0x118u32.to_le_bytes(),
        );

        let cls_player = 0x2000_2100u64;
        let p_hp = 0x2000_3100u64;
        let p_alive = 0x2000_3200u64;
        w.build_fproperty(p_hp, fc_float, p_alive, n_hp, 4, 0x200, None, None);
        w.build_fproperty(p_alive, fc_bool, 0, n_alive, 1, 0x204, Some((0, 0x04)), None);

        w.mem.seed(
            cls_player + w.ctx.offsets.uobject_name,
            &n_player.to_le_bytes(),
        );
        w.mem.seed(
            cls_player + w.ctx.offsets.ustruct_super,
            &cls_actor.to_le_bytes(),
        );
        w.mem.seed(
            cls_player + w.ctx.offsets.ustruct_child_properties,
            &p_hp.to_le_bytes(),
        );
        w.mem.seed(
            cls_player + w.ctx.offsets.ustruct_properties_size,
            &0x210u32.to_le_bytes(),
        );

        let layout = w
            .ctx
            .get_class_layout(&w.mem, cls_player)
            .expect("get_class_layout");
        assert_eq!(layout.name, "BP_PlayerCharacter_C");
        assert_eq!(layout.super_name.as_deref(), Some("AActor"));
        assert_eq!(layout.properties.len(), 3);
        let hp = layout.properties.iter().find(|p| p.name == "Health").unwrap();
        assert_eq!(hp.offset, 0x200);
        let alive = layout
            .properties
            .iter()
            .find(|p| p.name == "bIsAlive")
            .unwrap();
        assert_eq!(alive.bool_field_mask, Some(0x04));
        let loc = layout
            .properties
            .iter()
            .find(|p| p.name == "Location")
            .unwrap();
        assert_eq!(loc.offset, 0x100);
        assert_eq!(loc.struct_name.as_deref(), Some("Vector"));

        let sdk = w
            .ctx
            .dump_sdk_class(&w.mem, cls_player)
            .expect("dump_sdk_class");
        assert!(sdk.contains("class BP_PlayerCharacter_C : public AActor"));
        assert!(sdk.contains("Health"));
        assert!(sdk.contains("0x0200") || sdk.contains("0x200"));
        assert!(sdk.contains("bIsAlive"));
        assert!(sdk.contains("Location"));
    }

    #[test]
    fn test_ue_write_property_allows_primitives_and_bool_bitmask_rejects_fstring_and_tarray() {
        let mut w = MockUeWorld::new(true);
        let n_player = w.add_ansi_name("APlayer");
        let _ = w.add_ansi_name("FloatProperty");
        let _ = w.add_ansi_name("BoolProperty");
        let _ = w.add_ansi_name("StrProperty");
        let _ = w.add_ansi_name("ArrayProperty");
        let n_hp = w.add_ansi_name("Health");
        let n_god = w.add_ansi_name("bGodMode");
        let n_name = w.add_ansi_name("PlayerName");
        let n_inv = w.add_ansi_name("Inventory");

        let fc_float = 0x2000_0000u64;
        let fc_bool = 0x2000_0100u64;
        let fc_str = 0x2000_0200u64;
        let fc_arr = 0x2000_0300u64;
        w.build_ffield_class(fc_float, "FloatProperty");
        w.build_ffield_class(fc_bool, "BoolProperty");
        w.build_ffield_class(fc_str, "StrProperty");
        w.build_ffield_class(fc_arr, "ArrayProperty");

        let cls = 0x2000_2000u64;
        let p_hp = 0x2000_3000u64;
        let p_god = 0x2000_3100u64;
        let p_str = 0x2000_3200u64;
        let p_arr = 0x2000_3300u64;
        w.build_fproperty(p_hp, fc_float, p_god, n_hp, 4, 0x40, None, None);
        w.build_fproperty(p_god, fc_bool, p_str, n_god, 1, 0x44, Some((0, 0x04)), None);
        w.build_fproperty(p_str, fc_str, p_arr, n_name, 16, 0x50, None, None);
        w.build_fproperty(p_arr, fc_arr, 0, n_inv, 16, 0x60, None, None);

        w.mem
            .seed(cls + w.ctx.offsets.uobject_name, &n_player.to_le_bytes());
        w.mem.seed(
            cls + w.ctx.offsets.ustruct_child_properties,
            &p_hp.to_le_bytes(),
        );

        let obj = 0x3000_0000u64;
        w.mem.seed(obj + 0x40, &50.0f32.to_le_bytes());
        w.mem.seed(obj + 0x44, &[0x01u8]);

        // 1. FloatProperty write succeeds in-place
        w.ctx
            .write_property(&w.mem, obj, cls, "Health", &json!(999.5))
            .expect("write float");
        assert_eq!(
            w.ctx.read_property(&w.mem, obj, cls, "Health").unwrap()["value"],
            json!(999.5)
        );

        // 2. BoolProperty bitmask preserves sibling bit 0x01 while setting 0x04
        w.ctx
            .write_property(&w.mem, obj, cls, "bGodMode", &json!(true))
            .expect("write bool bitmask");
        assert_eq!(w.mem.read_bytes(obj + 0x44, 1).unwrap()[0], 0x05);
        assert_eq!(
            w.ctx.read_property(&w.mem, obj, cls, "bGodMode").unwrap()["value"],
            json!(true)
        );

        // 3. StrProperty (FString) MUST be rejected with UnsafeWrite
        let err_str = w
            .ctx
            .write_property(&w.mem, obj, cls, "PlayerName", &json!("Hacked"))
            .expect_err("FString write must be rejected");
        assert_eq!(err_str.error_code, ErrorCode::UnsafeWrite);

        // 4. ArrayProperty (TArray) MUST be rejected with UnsafeWrite
        let err_arr = w
            .ctx
            .write_property(&w.mem, obj, cls, "Inventory", &json!([1, 2, 3]))
            .expect_err("TArray write must be rejected");
        assert_eq!(err_arr.error_code, ErrorCode::UnsafeWrite);
    }
}
