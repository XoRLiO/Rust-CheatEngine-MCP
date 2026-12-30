pub mod tools;

use crate::ce_sdk::memory_backend::{MAX_SINGLE_READ_BYTES, MemoryBackend};
use crate::error::{ErrorCode, ToolError, ToolResult};
use crate::mcp::format_hex_bytes;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn sanitize_game_id(raw: &str) -> String {
    let base: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = base.trim_matches('_');
    if trimmed.is_empty() {
        "default_game".to_string()
    } else {
        trimmed.chars().take(96).collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct GameFingerprint {
    pub exe_name: String,
    pub pe_timestamp: u32,
    pub image_size: u32,
}

impl GameFingerprint {
    pub fn game_id(&self) -> String {
        sanitize_game_id(&self.exe_name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KbField {
    pub name: String,
    pub field_type: String,
    pub offset: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KbStruct {
    pub name: String,
    pub fields: Vec<KbField>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub updated_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KbSymbol {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rva: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aob: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pointer_chain: Vec<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub calling_convention: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aa_script: Option<String>,
    pub updated_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KbNote {
    pub id: String,
    pub title: String,
    pub body: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub updated_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GameKbData {
    pub game_id: String,
    pub fingerprint: GameFingerprint,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub structs: BTreeMap<String, KbStruct>,
    #[serde(default)]
    pub symbols: BTreeMap<String, KbSymbol>,
    #[serde(default)]
    pub notes: Vec<KbNote>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedSymbolResult {
    pub name: String,
    pub resolved: bool,
    pub broken: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address_hex: Option<String>,
    pub method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

pub struct GameKbStore {
    games_dir: PathBuf,
    cache: RwLock<BTreeMap<String, GameKbData>>,
    active_override: RwLock<Option<String>>,
}

impl GameKbStore {
    pub fn new(games_dir: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            games_dir,
            cache: RwLock::new(BTreeMap::new()),
            active_override: RwLock::new(None),
        })
    }

    pub fn games_dir(&self) -> &PathBuf {
        &self.games_dir
    }

    fn path_for(&self, game_id: &str) -> PathBuf {
        let safe = sanitize_game_id(game_id);
        self.games_dir.join(format!("{safe}.json"))
    }

    pub fn set_active_game_id(&self, game_id: Option<String>) {
        *self.active_override.write().unwrap_or_else(|e| e.into_inner()) =
            game_id.map(|s| sanitize_game_id(&s));
    }

    pub fn active_game_id(&self, mem: &dyn MemoryBackend) -> String {
        if let Some(id) = self
            .active_override
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            return id;
        }
        let fp = detect_process_fingerprint(mem);
        if !fp.exe_name.is_empty() {
            return fp.game_id();
        }
        "default_game".to_string()
    }

    pub fn list_games(&self) -> Vec<String> {
        let mut ids = std::collections::BTreeSet::new();
        if let Ok(entries) = std::fs::read_dir(&self.games_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.extension().and_then(|e| e.to_str()) == Some("json")
                    && let Some(stem) = p.file_stem().and_then(|s| s.to_str())
                {
                    ids.insert(stem.to_string());
                }
            }
        }
        for k in self.cache.read().unwrap_or_else(|e| e.into_inner()).keys() {
            ids.insert(k.clone());
        }
        ids.into_iter().collect()
    }

    pub fn load_game(&self, game_id: &str) -> ToolResult<GameKbData> {
        let safe_id = sanitize_game_id(game_id);
        if let Some(cached) = self
            .cache
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&safe_id)
            .cloned()
        {
            return Ok(cached);
        }
        let path = self.path_for(&safe_id);
        if !path.exists() {
            let mut empty = GameKbData {
                game_id: safe_id.clone(),
                ..Default::default()
            };
            empty.fingerprint.exe_name = safe_id;
            return Ok(empty);
        }
        let raw = std::fs::read_to_string(&path).map_err(|e| {
            ToolError::new(
                ErrorCode::IoError,
                format!("Failed to read Game KB '{}': {e}", path.display()),
            )
        })?;
        let mut data: GameKbData = serde_json::from_str(&raw).map_err(|e| {
            ToolError::new(
                ErrorCode::IoError,
                format!("Failed to parse Game KB '{}': {e}", path.display()),
            )
        })?;
        if data.game_id.is_empty() {
            data.game_id = safe_id.clone();
        }
        self.cache
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(safe_id, data.clone());
        Ok(data)
    }

    pub fn save_game(&self, data: &GameKbData) -> ToolResult<()> {
        let safe_id = sanitize_game_id(&data.game_id);
        std::fs::create_dir_all(&self.games_dir).map_err(|e| {
            ToolError::new(
                ErrorCode::IoError,
                format!("Failed to create games KB dir: {e}"),
            )
        })?;
        let path = self.path_for(&safe_id);
        let json = serde_json::to_string_pretty(data).map_err(|e| {
            ToolError::new(ErrorCode::InternalError, format!("Failed to serialize KB: {e}"))
        })?;
        let tmp = path.with_file_name(format!(
            "{}.{}.tmp",
            safe_id,
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::write(&tmp, json).map_err(|e| {
            ToolError::new(ErrorCode::IoError, format!("Failed to write temp KB: {e}"))
        })?;
        if let Err(e) = std::fs::rename(&tmp, &path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(ToolError::new(
                ErrorCode::IoError,
                format!("Failed to save Game KB: {e}"),
            ));
        }
        self.cache
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(safe_id, data.clone());
        Ok(())
    }

    pub fn update_fingerprint(&self, game_id: &str, fp: GameFingerprint) -> ToolResult<()> {
        let mut data = self.load_game(game_id)?;
        data.fingerprint = fp;
        self.save_game(&data)
    }

    pub fn get_summary(&self, game_id: &str, live_fp: Option<&GameFingerprint>) -> ToolResult<Value> {
        let data = self.load_game(game_id)?;
        let version_match = match live_fp {
            Some(fp) if fp.pe_timestamp != 0 && data.fingerprint.pe_timestamp != 0 => {
                fp.pe_timestamp == data.fingerprint.pe_timestamp
                    && fp.image_size == data.fingerprint.image_size
            }
            _ => true,
        };
        let struct_names: Vec<&String> = data.structs.keys().collect();
        let symbol_names: Vec<&String> = data.symbols.keys().collect();
        let recent_notes: Vec<Value> = data
            .notes
            .iter()
            .rev()
            .take(5)
            .map(|n| json!({ "id": n.id, "title": n.title, "tags": n.tags }))
            .collect();
        Ok(json!({
            "success": true,
            "game_id": data.game_id,
            "fingerprint": data.fingerprint,
            "pe_version_match": version_match,
            "tags": data.tags,
            "structs_count": data.structs.len(),
            "structs": struct_names,
            "symbols_count": data.symbols.len(),
            "symbols": symbol_names,
            "notes_count": data.notes.len(),
            "recent_notes": recent_notes,
        }))
    }

    pub fn save_struct(&self, game_id: &str, mut st: KbStruct) -> ToolResult<KbStruct> {
        if st.name.trim().is_empty() {
            return Err(ToolError::new(
                ErrorCode::InvalidParams,
                "Struct name cannot be empty",
            ));
        }
        st.updated_ms = now_ms();
        let mut data = self.load_game(game_id)?;
        data.structs.insert(st.name.clone(), st.clone());
        self.save_game(&data)?;
        Ok(st)
    }

    pub fn get_struct(&self, game_id: &str, name: &str) -> ToolResult<KbStruct> {
        let data = self.load_game(game_id)?;
        data.structs.get(name).cloned().ok_or_else(|| {
            ToolError::with_hint(
                ErrorCode::NotFound,
                format!("Struct '{name}' not found in KB for '{}'", data.game_id),
                "Call kb_list_structs to list saved structs",
            )
        })
    }

    pub fn list_structs(&self, game_id: &str, offset: usize, limit: usize) -> ToolResult<(Vec<KbStruct>, usize)> {
        let data = self.load_game(game_id)?;
        let total = data.structs.len();
        let eff_limit = limit.clamp(1, 500);
        let items: Vec<KbStruct> = data
            .structs
            .values()
            .skip(offset)
            .take(eff_limit)
            .cloned()
            .collect();
        Ok((items, total))
    }

    pub fn save_symbol(&self, game_id: &str, mut sym: KbSymbol) -> ToolResult<KbSymbol> {
        if sym.name.trim().is_empty() {
            return Err(ToolError::new(
                ErrorCode::InvalidParams,
                "Symbol name cannot be empty",
            ));
        }
        sym.updated_ms = now_ms();
        let mut data = self.load_game(game_id)?;
        data.symbols.insert(sym.name.clone(), sym.clone());
        self.save_game(&data)?;
        Ok(sym)
    }

    pub fn save_note(&self, game_id: &str, mut note: KbNote) -> ToolResult<KbNote> {
        if note.id.trim().is_empty() {
            note.id = format!("note_{}", &uuid::Uuid::new_v4().simple().to_string()[..10]);
        }
        note.updated_ms = now_ms();
        let mut data = self.load_game(game_id)?;
        if let Some(existing) = data.notes.iter_mut().find(|n| n.id == note.id) {
            *existing = note.clone();
        } else {
            data.notes.push(note.clone());
        }
        self.save_game(&data)?;
        Ok(note)
    }

    pub fn read_struct(
        &self,
        game_id: &str,
        struct_name: &str,
        base_addr: u64,
        mem: &dyn MemoryBackend,
    ) -> ToolResult<Value> {
        let st = self.get_struct(game_id, struct_name)?;
        let mut fields_out = Map::new();
        for f in &st.fields {
            let field_addr = base_addr.checked_add(f.offset).ok_or_else(|| {
                ToolError::new(
                    ErrorCode::InvalidAddress,
                    format!("Overflow computing field '{}' address", f.name),
                )
            })?;
            let val = read_typed_field(mem, field_addr, &f.field_type, f.size)?;
            fields_out.insert(f.name.clone(), val);
        }
        Ok(json!({
            "success": true,
            "game_id": sanitize_game_id(game_id),
            "struct": st.name,
            "base_address": format!("0x{base_addr:X}"),
            "fields": fields_out,
        }))
    }

    pub fn resolve_symbols(
        &self,
        game_id: &str,
        mem: &dyn MemoryBackend,
        module_bases: &BTreeMap<String, (u64, usize)>,
    ) -> ToolResult<Vec<ResolvedSymbolResult>> {
        let data = self.load_game(game_id)?;
        let lower_mods: BTreeMap<String, (u64, usize)> = module_bases
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), *v))
            .collect();
        let mut results = Vec::with_capacity(data.symbols.len());

        for sym in data.symbols.values() {
            let mod_range = sym
                .module
                .as_deref()
                .and_then(|m| lower_mods.get(&m.to_ascii_lowercase()).copied());

            // 1. Prefer AOB signature resolution
            if let Some(aob) = sym.aob.as_deref().filter(|s| !s.trim().is_empty()) {
                match parse_aob_pattern(aob) {
                    Ok(pat) => {
                        let found = find_first_aob(mem, &pat, mod_range);
                        match found {
                            Some(addr) => {
                                let final_addr = if !sym.pointer_chain.is_empty() {
                                    follow_pointer_chain(mem, addr, &sym.pointer_chain).ok()
                                } else {
                                    Some(addr)
                                };
                                if let Some(fa) = final_addr {
                                    results.push(ResolvedSymbolResult {
                                        name: sym.name.clone(),
                                        resolved: true,
                                        broken: false,
                                        address: Some(fa),
                                        address_hex: Some(format!("0x{fa:X}")),
                                        method: "aob".to_string(),
                                        reason: None,
                                    });
                                } else {
                                    results.push(ResolvedSymbolResult {
                                        name: sym.name.clone(),
                                        resolved: false,
                                        broken: true,
                                        address: None,
                                        address_hex: None,
                                        method: "aob+chain".to_string(),
                                        reason: Some("AOB matched but pointer chain failed".into()),
                                    });
                                }
                            }
                            None => {
                                results.push(ResolvedSymbolResult {
                                    name: sym.name.clone(),
                                    resolved: false,
                                    broken: true,
                                    address: None,
                                    address_hex: None,
                                    method: "aob".to_string(),
                                    reason: Some("AOB signature not found in target memory".into()),
                                });
                            }
                        }
                    }
                    Err(e) => {
                        results.push(ResolvedSymbolResult {
                            name: sym.name.clone(),
                            resolved: false,
                            broken: true,
                            address: None,
                            address_hex: None,
                            method: "aob".to_string(),
                            reason: Some(format!("Invalid AOB pattern: {}", e.message)),
                        });
                    }
                }
                continue;
            }

            // 2. Fallback to module base + RVA (+ optional pointer chain)
            if let (Some((base, _)), Some(rva)) = (mod_range, sym.rva) {
                if let Some(raw_addr) = base.checked_add(rva) {
                    if sym.pointer_chain.is_empty() {
                        results.push(ResolvedSymbolResult {
                            name: sym.name.clone(),
                            resolved: true,
                            broken: false,
                            address: Some(raw_addr),
                            address_hex: Some(format!("0x{raw_addr:X}")),
                            method: "rva".to_string(),
                            reason: None,
                        });
                    } else {
                        match follow_pointer_chain(mem, raw_addr, &sym.pointer_chain) {
                            Ok(fa) => results.push(ResolvedSymbolResult {
                                name: sym.name.clone(),
                                resolved: true,
                                broken: false,
                                address: Some(fa),
                                address_hex: Some(format!("0x{fa:X}")),
                                method: "rva+chain".to_string(),
                                reason: None,
                            }),
                            Err(e) => results.push(ResolvedSymbolResult {
                                name: sym.name.clone(),
                                resolved: false,
                                broken: true,
                                address: None,
                                address_hex: None,
                                method: "rva+chain".to_string(),
                                reason: Some(e.message),
                            }),
                        }
                    }
                    continue;
                }
            }

            results.push(ResolvedSymbolResult {
                name: sym.name.clone(),
                resolved: false,
                broken: true,
                address: None,
                address_hex: None,
                method: "none".to_string(),
                reason: Some("No AOB or loaded module+RVA available to resolve symbol".into()),
            });
        }
        Ok(results)
    }

    pub fn search(&self, game_id: &str, query: &str) -> ToolResult<Value> {
        let data = self.load_game(game_id)?;
        let q = query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return Err(ToolError::new(
                ErrorCode::InvalidParams,
                "Search query cannot be empty",
            ));
        }

        let structs: Vec<&KbStruct> = data
            .structs
            .values()
            .filter(|s| {
                s.name.to_ascii_lowercase().contains(&q)
                    || s.description
                        .as_deref()
                        .is_some_and(|d| d.to_ascii_lowercase().contains(&q))
                    || s.fields.iter().any(|f| {
                        f.name.to_ascii_lowercase().contains(&q)
                            || f.field_type.to_ascii_lowercase().contains(&q)
                            || f.comment
                                .as_deref()
                                .is_some_and(|c| c.to_ascii_lowercase().contains(&q))
                    })
            })
            .collect();

        let symbols: Vec<&KbSymbol> = data
            .symbols
            .values()
            .filter(|s| {
                s.name.to_ascii_lowercase().contains(&q)
                    || s.category
                        .as_deref()
                        .is_some_and(|c| c.to_ascii_lowercase().contains(&q))
                    || s.module
                        .as_deref()
                        .is_some_and(|m| m.to_ascii_lowercase().contains(&q))
                    || s.note
                        .as_deref()
                        .is_some_and(|n| n.to_ascii_lowercase().contains(&q))
                    || s.aob
                        .as_deref()
                        .is_some_and(|a| a.to_ascii_lowercase().contains(&q))
            })
            .collect();

        let notes: Vec<&KbNote> = data
            .notes
            .iter()
            .filter(|n| {
                n.title.to_ascii_lowercase().contains(&q)
                    || n.body.to_ascii_lowercase().contains(&q)
                    || n.tags.iter().any(|t| t.to_ascii_lowercase().contains(&q))
            })
            .collect();

        Ok(json!({
            "success": true,
            "game_id": data.game_id,
            "query": query,
            "structs": structs,
            "symbols": symbols,
            "notes": notes,
            "total_matches": structs.len() + symbols.len() + notes.len(),
        }))
    }

    pub fn export_markdown(&self, game_id: &str) -> ToolResult<String> {
        let data = self.load_game(game_id)?;
        let mut md = String::new();
        md.push_str(&format!("# Game Knowledge Base: {}\n\n", data.game_id));
        md.push_str(&format!(
            "- **Executable:** `{}`\n- **PE Timestamp:** `0x{:08X}`\n- **Image Size:** `0x{:X}`\n\n",
            data.fingerprint.exe_name, data.fingerprint.pe_timestamp, data.fingerprint.image_size
        ));

        md.push_str("## Structs\n\n");
        if data.structs.is_empty() {
            md.push_str("_No structs saved._\n\n");
        } else {
            for st in data.structs.values() {
                md.push_str(&format!("### `{}`\n", st.name));
                if let Some(desc) = &st.description {
                    md.push_str(&format!("{desc}\n\n"));
                }
                md.push_str("| Offset | Field | Type | Comment |\n| :--- | :--- | :--- | :--- |\n");
                for f in &st.fields {
                    md.push_str(&format!(
                        "| `0x{:X}` | `{}` | `{}` | {} |\n",
                        f.offset,
                        f.name,
                        f.field_type,
                        f.comment.as_deref().unwrap_or("")
                    ));
                }
                md.push('\n');
            }
        }

        md.push_str("## Symbols\n\n");
        if data.symbols.is_empty() {
            md.push_str("_No symbols saved._\n\n");
        } else {
            for sym in data.symbols.values() {
                md.push_str(&format!("### `{}`\n", sym.name));
                if let Some(cat) = &sym.category {
                    md.push_str(&format!("- **Category:** {cat}\n"));
                }
                if let Some(m) = &sym.module {
                    md.push_str(&format!("- **Module:** `{m}`\n"));
                }
                if let Some(rva) = sym.rva {
                    md.push_str(&format!("- **RVA:** `0x{rva:X}`\n"));
                }
                if let Some(aob) = &sym.aob {
                    md.push_str(&format!("- **AOB:** `{aob}`\n"));
                }
                if !sym.pointer_chain.is_empty() {
                    let chain: Vec<String> =
                        sym.pointer_chain.iter().map(|o| format!("0x{o:X}")).collect();
                    md.push_str(&format!("- **Pointer Chain:** `[{}]`\n", chain.join(" -> ")));
                }
                if let Some(note) = &sym.note {
                    md.push_str(&format!("- **Note:** {note}\n"));
                }
                if let Some(aa) = &sym.aa_script {
                    md.push_str(&format!("\n```cea\n{aa}\n```\n"));
                }
                md.push('\n');
            }
        }

        md.push_str("## Notes\n\n");
        if data.notes.is_empty() {
            md.push_str("_No notes saved._\n");
        } else {
            for n in &data.notes {
                md.push_str(&format!("### {}\n", n.title));
                if !n.tags.is_empty() {
                    md.push_str(&format!("_Tags: {}_\n\n", n.tags.join(", ")));
                }
                md.push_str(&format!("{}\n\n", n.body));
            }
        }
        Ok(md)
    }
}

pub fn read_typed_field(
    mem: &dyn MemoryBackend,
    addr: u64,
    field_type: &str,
    size_hint: Option<usize>,
) -> ToolResult<Value> {
    let ty = field_type.trim().to_ascii_lowercase();
    match ty.as_str() {
        "u8" | "byte" => {
            let b = mem.read_bytes(addr, 1)?;
            Ok(json!(b[0]))
        }
        "i8" | "sbyte" => {
            let b = mem.read_bytes(addr, 1)?;
            Ok(json!(b[0] as i8))
        }
        "bool" => {
            let b = mem.read_bytes(addr, 1)?;
            Ok(json!(b[0] != 0))
        }
        "u16" | "word" => {
            let b = mem.read_bytes(addr, 2)?;
            Ok(json!(u16::from_le_bytes([b[0], b[1]])))
        }
        "i16" | "short" => {
            let b = mem.read_bytes(addr, 2)?;
            Ok(json!(i16::from_le_bytes([b[0], b[1]])))
        }
        "u32" | "dword" => {
            let b = mem.read_bytes(addr, 4)?;
            Ok(json!(u32::from_le_bytes([b[0], b[1], b[2], b[3]])))
        }
        "i32" | "int" => {
            let b = mem.read_bytes(addr, 4)?;
            Ok(json!(i32::from_le_bytes([b[0], b[1], b[2], b[3]])))
        }
        "u64" | "qword" => {
            let b = mem.read_bytes(addr, 8)?;
            let v = u64::from_le_bytes(b[..8].try_into().unwrap());
            Ok(json!(v))
        }
        "i64" | "long" => {
            let b = mem.read_bytes(addr, 8)?;
            let v = i64::from_le_bytes(b[..8].try_into().unwrap());
            Ok(json!(v))
        }
        "ptr" | "pointer" => {
            let ptr_size = if mem.is_64bit() { 8 } else { 4 };
            let b = mem.read_bytes(addr, ptr_size)?;
            let v = if ptr_size == 8 {
                u64::from_le_bytes(b[..8].try_into().unwrap())
            } else {
                u32::from_le_bytes(b[..4].try_into().unwrap()) as u64
            };
            Ok(json!(format!("0x{v:X}")))
        }
        "f32" | "float" => {
            let b = mem.read_bytes(addr, 4)?;
            let v = f32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            Ok(json!(v))
        }
        "f64" | "double" => {
            let b = mem.read_bytes(addr, 8)?;
            let v = f64::from_le_bytes(b[..8].try_into().unwrap());
            Ok(json!(v))
        }
        "vec3" | "fvector3f" => {
            let b = mem.read_bytes(addr, 12)?;
            let x = f32::from_le_bytes(b[0..4].try_into().unwrap());
            let y = f32::from_le_bytes(b[4..8].try_into().unwrap());
            let z = f32::from_le_bytes(b[8..12].try_into().unwrap());
            Ok(json!({ "x": x, "y": y, "z": z }))
        }
        "vec3d" | "fvector3d" => {
            let b = mem.read_bytes(addr, 24)?;
            let x = f64::from_le_bytes(b[0..8].try_into().unwrap());
            let y = f64::from_le_bytes(b[8..16].try_into().unwrap());
            let z = f64::from_le_bytes(b[16..24].try_into().unwrap());
            Ok(json!({ "x": x, "y": y, "z": z }))
        }
        "utf8" | "string" | "ascii" => {
            let len = size_hint.unwrap_or(64).clamp(1, 4096);
            let b = mem.read_bytes(addr, len)?;
            let nul = b.iter().position(|&c| c == 0).unwrap_or(b.len());
            Ok(json!(String::from_utf8_lossy(&b[..nul])))
        }
        "utf16" | "wstring" => {
            let chars = size_hint.unwrap_or(64).clamp(1, 2048);
            let b = mem.read_bytes(addr, chars * 2)?;
            let mut u16s = Vec::with_capacity(chars);
            for chunk in b.chunks_exact(2) {
                let code = u16::from_le_bytes([chunk[0], chunk[1]]);
                if code == 0 {
                    break;
                }
                u16s.push(code);
            }
            Ok(json!(String::from_utf16_lossy(&u16s)))
        }
        "bytes" | "hex" => {
            let len = size_hint.unwrap_or(16).clamp(1, 4096);
            let b = mem.read_bytes(addr, len)?;
            Ok(json!(format_hex_bytes(&b)))
        }
        other => Err(ToolError::with_hint(
            ErrorCode::InvalidParams,
            format!("Unsupported field type '{other}'"),
            "Supported types: u8, i8, u16, i16, u32, i32, u64, i64, f32, f64, bool, ptr, vec3, vec3d, utf8, utf16, bytes",
        )),
    }
}

pub fn parse_aob_pattern(pattern: &str) -> ToolResult<Vec<Option<u8>>> {
    let mut out = Vec::new();
    for tok in pattern.split(|c: char| c.is_whitespace() || c == ',' || c == '-') {
        if tok.is_empty() {
            continue;
        }
        if tok == "?" || tok == "??" || tok == "*" || tok == "**" {
            out.push(None);
        } else {
            let s = tok
                .strip_prefix("0x")
                .or_else(|| tok.strip_prefix("0X"))
                .unwrap_or(tok);
            let b = u8::from_str_radix(s, 16).map_err(|_| {
                ToolError::new(ErrorCode::InvalidParams, format!("Invalid AOB token '{tok}'"))
            })?;
            out.push(Some(b));
        }
    }
    if out.is_empty() {
        return Err(ToolError::new(
            ErrorCode::InvalidParams,
            "AOB pattern cannot be empty",
        ));
    }
    Ok(out)
}

fn find_pattern_in_buf(buf: &[u8], pat: &[Option<u8>]) -> Option<usize> {
    if pat.is_empty() || buf.len() < pat.len() {
        return None;
    }
    let first_fixed = pat.iter().position(|b| b.is_some());
    let limit = buf.len() - pat.len();
    match first_fixed {
        Some(idx) => {
            let anchor = pat[idx].unwrap();
            let mut pos = 0;
            while pos <= limit {
                if buf[pos + idx] == anchor {
                    let mut matched = true;
                    for (j, want) in pat.iter().enumerate() {
                        if let Some(wb) = want
                            && buf[pos + j] != *wb
                        {
                            matched = false;
                            break;
                        }
                    }
                    if matched {
                        return Some(pos);
                    }
                }
                pos += 1;
            }
            None
        }
        None => Some(0),
    }
}

fn find_first_aob(
    mem: &dyn MemoryBackend,
    pat: &[Option<u8>],
    mod_range: Option<(u64, usize)>,
) -> Option<u64> {
    let regions = if let Some((base, size)) = mod_range {
        vec![(base, size)]
    } else {
        mem.readable_regions()
            .ok()?
            .into_iter()
            .map(|r| (r.base, r.size))
            .collect()
    };

    let chunk_max = MAX_SINGLE_READ_BYTES.min(4 * 1024 * 1024);
    let overlap = pat.len().saturating_sub(1);
    for (base, size) in regions {
        let mut offset = 0usize;
        while offset < size {
            let read_len = (size - offset).min(chunk_max);
            if let Ok(buf) = mem.read_bytes(base + offset as u64, read_len)
                && let Some(hit) = find_pattern_in_buf(&buf, pat)
            {
                return Some(base + offset as u64 + hit as u64);
            }
            if read_len <= overlap {
                break;
            }
            offset += read_len - overlap;
        }
    }
    None
}

pub fn follow_pointer_chain(
    mem: &dyn MemoryBackend,
    base: u64,
    offsets: &[i64],
) -> ToolResult<u64> {
    let ptr_size = if mem.is_64bit() { 8 } else { 4 };
    let mut cur = base;
    for (i, &off) in offsets.iter().enumerate() {
        let bytes = mem.read_bytes(cur, ptr_size)?;
        let ptr = if ptr_size == 8 {
            u64::from_le_bytes(bytes[..8].try_into().unwrap())
        } else {
            u32::from_le_bytes(bytes[..4].try_into().unwrap()) as u64
        };
        if ptr == 0 {
            return Err(ToolError::with_hint(
                ErrorCode::InvalidAddress,
                format!("Null pointer dereference at chain step {i} (0x{cur:X})"),
                "Verify pointer chain offsets or that target object is initialized",
            ));
        }
        cur = if off >= 0 {
            ptr.checked_add(off as u64)
        } else {
            ptr.checked_sub(off.unsigned_abs())
        }
        .ok_or_else(|| {
            ToolError::new(
                ErrorCode::InvalidAddress,
                format!("Pointer offset overflow at chain step {i}"),
            )
        })?;
    }
    Ok(cur)
}

pub fn enumerate_module_map_win32(pid: u32) -> BTreeMap<String, (u64, usize)> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW, TH32CS_SNAPMODULE,
        TH32CS_SNAPMODULE32,
    };
    let mut map = BTreeMap::new();
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return map;
    }
    let mut entry: MODULEENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;
    if unsafe { Module32FirstW(snap, &mut entry) } != 0 {
        loop {
            let end = entry
                .szModule
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szModule.len());
            let name = String::from_utf16_lossy(&entry.szModule[..end]);
            map.insert(name, (entry.modBaseAddr as usize as u64, entry.modBaseSize as usize));
            if unsafe { Module32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
    }
    unsafe { CloseHandle(snap) };
    map
}

pub fn detect_process_fingerprint(mem: &dyn MemoryBackend) -> GameFingerprint {
    let Some(pid) = mem.attached_pid() else {
        return GameFingerprint::default();
    };
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, TH32CS_SNAPMODULE,
        TH32CS_SNAPMODULE32,
    };
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return GameFingerprint::default();
    }
    let mut entry: MODULEENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;
    let mut fp = GameFingerprint::default();
    if unsafe { Module32FirstW(snap, &mut entry) } != 0 {
        let end = entry
            .szModule
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szModule.len());
        fp.exe_name = String::from_utf16_lossy(&entry.szModule[..end]);
        fp.image_size = entry.modBaseSize;
        let base = entry.modBaseAddr as usize as u64;
        if let Ok(hdr) = mem.read_bytes(base, 0x400)
            && hdr.len() >= 0x40
            && &hdr[0..2] == b"MZ"
        {
            let e_lfanew = u32::from_le_bytes(hdr[0x3C..0x40].try_into().unwrap()) as usize;
            if e_lfanew + 0x18 <= hdr.len() && &hdr[e_lfanew..e_lfanew + 4] == b"PE\0\0" {
                fp.pe_timestamp = u32::from_le_bytes(
                    hdr[e_lfanew + 8..e_lfanew + 12].try_into().unwrap(),
                );
            }
        }
    }
    unsafe { CloseHandle(snap) };
    fp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ce_sdk::memory_backend::{MemoryRegion, MockMemoryBackend};
    use windows_sys::Win32::System::Memory::{MEM_COMMIT, PAGE_EXECUTE_READ};

    #[test]
    fn test_kb_save_reload_and_read_struct_from_memory() {
        let dir = std::env::temp_dir().join(format!("ce_mcp_kb_{}", uuid::Uuid::new_v4()));
        let store = GameKbStore::new(dir.clone());

        let player_struct = KbStruct {
            name: "Player".into(),
            description: Some("Main player entity".into()),
            fields: vec![
                KbField {
                    name: "hp".into(),
                    field_type: "f32".into(),
                    offset: 0x10,
                    size: None,
                    comment: Some("Current health".into()),
                },
                KbField {
                    name: "ammo".into(),
                    field_type: "i32".into(),
                    offset: 0x14,
                    size: None,
                    comment: None,
                },
            ],
            updated_ms: 1,
        };
        store.save_struct("test_game", player_struct).expect("save_struct");

        // Reload from disk in a fresh store instance
        let reloaded = GameKbStore::new(dir.clone());
        let mem = MockMemoryBackend::new(Some(42), true);
        let base = 0x2000_0000u64;
        mem.seed(base + 0x10, &100.0f32.to_le_bytes());
        mem.seed(base + 0x14, &30i32.to_le_bytes());

        let vals = reloaded
            .read_struct("test_game", "Player", base, &mem)
            .expect("read_struct");
        assert_eq!(vals["fields"]["hp"], 100.0);
        assert_eq!(vals["fields"]["ammo"], 30);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_kb_resolve_symbols_revalidates_aob_and_flags_broken() {
        let dir = std::env::temp_dir().join(format!("ce_mcp_kb_sym_{}", uuid::Uuid::new_v4()));
        let store = GameKbStore::new(dir.clone());

        store
            .save_symbol(
                "test_game",
                KbSymbol {
                    name: "TakeDamage".into(),
                    category: Some("combat".into()),
                    module: Some("game.exe".into()),
                    rva: None,
                    aob: Some("48 89 5C ?? ?? 48 83 EC 20".into()),
                    pointer_chain: vec![],
                    calling_convention: Some("fastcall".into()),
                    note: None,
                    aa_script: None,
                    updated_ms: 1,
                },
            )
            .expect("save good sym");

        store
            .save_symbol(
                "test_game",
                KbSymbol {
                    name: "OldBrokenFn".into(),
                    category: Some("combat".into()),
                    module: Some("game.exe".into()),
                    rva: None,
                    aob: Some("DE AD BE EF CA FE BA BE".into()),
                    pointer_chain: vec![],
                    calling_convention: None,
                    note: None,
                    aa_script: None,
                    updated_ms: 1,
                },
            )
            .expect("save broken sym");

        let mem = MockMemoryBackend::new(Some(42), true);
        let mod_base = 0x14000_0000u64;
        mem.add_region(MemoryRegion {
            base: mod_base,
            size: 0x1000,
            state: MEM_COMMIT,
            protect: PAGE_EXECUTE_READ,
        });
        mem.seed(
            mod_base + 0x120,
            &[0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x83, 0xEC, 0x20],
        );

        let mut mods = BTreeMap::new();
        mods.insert("game.exe".to_string(), (mod_base, 0x1000));

        let resolved = store
            .resolve_symbols("test_game", &mem, &mods)
            .expect("resolve_symbols");
        assert_eq!(resolved.len(), 2);

        let good = resolved.iter().find(|r| r.name == "TakeDamage").unwrap();
        assert!(good.resolved);
        assert!(!good.broken);
        assert_eq!(good.address, Some(mod_base + 0x120));

        let broken = resolved.iter().find(|r| r.name == "OldBrokenFn").unwrap();
        assert!(!broken.resolved);
        assert!(broken.broken);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_kb_search_matches_structs_symbols_and_notes() {
        let dir = std::env::temp_dir().join(format!("ce_mcp_kb_search_{}", uuid::Uuid::new_v4()));
        let store = GameKbStore::new(dir.clone());

        store
            .save_struct(
                "test_game",
                KbStruct {
                    name: "Inventory".into(),
                    description: Some("Tracks gold and stamina".into()),
                    fields: vec![],
                    updated_ms: 1,
                },
            )
            .unwrap();
        store
            .save_symbol(
                "test_game",
                KbSymbol {
                    name: "AddGold".into(),
                    category: None,
                    module: None,
                    rva: Some(0x1234),
                    aob: None,
                    pointer_chain: vec![],
                    calling_convention: None,
                    note: Some("Called when looting gold coins".into()),
                    aa_script: None,
                    updated_ms: 1,
                },
            )
            .unwrap();
        store
            .save_note(
                "test_game",
                KbNote {
                    id: "n1".into(),
                    title: "Economy notes".into(),
                    body: "Gold is encrypted with XOR 0x55".into(),
                    tags: vec!["economy".into()],
                    updated_ms: 1,
                },
            )
            .unwrap();

        let res = store.search("test_game", "gold").expect("search");
        assert_eq!(res["structs"].as_array().unwrap().len(), 1);
        assert_eq!(res["symbols"].as_array().unwrap().len(), 1);
        assert_eq!(res["notes"].as_array().unwrap().len(), 1);

        let md = store.export_markdown("test_game").expect("export_markdown");
        assert!(md.contains("Inventory"));
        assert!(md.contains("AddGold"));
        assert!(md.contains("Economy notes"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
