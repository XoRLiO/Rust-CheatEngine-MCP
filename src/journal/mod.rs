use crate::ce_sdk::memory_backend::MemoryBackend;
use crate::error::{ErrorCode, ToolError, ToolResult};
use crate::mcp::{format_hex_bytes, parse_hex_bytes};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchRecord {
    pub id: String,
    pub pid: u32,
    pub address: u64,
    pub address_hex: String,
    pub original_hex: String,
    pub new_hex: String,
    pub size: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub timestamp_ms: u64,
    pub undone: bool,
}

pub struct PatchJournal {
    path: PathBuf,
    records: Mutex<Vec<PatchRecord>>,
}

impl PatchJournal {
    pub fn load_or_create(path: PathBuf) -> Arc<Self> {
        let mut loaded = Vec::new();
        if let Ok(content) = std::fs::read_to_string(&path) {
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(rec) = serde_json::from_str::<PatchRecord>(trimmed) {
                    if let Some(existing) = loaded.iter_mut().find(|r: &&mut PatchRecord| r.id == rec.id) {
                        *existing = rec;
                    } else {
                        loaded.push(rec);
                    }
                }
            }
        }
        Arc::new(Self {
            path,
            records: Mutex::new(loaded),
        })
    }

    fn rewrite_jsonl(&self, records: &[PatchRecord]) -> ToolResult<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                ToolError::new(
                    ErrorCode::IoError,
                    format!("Failed to create patch journal dir: {e}"),
                )
            })?;
        }
        let tmp_name = format!(
            "{}.{}.tmp",
            self.path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("patch_journal.jsonl"),
            uuid::Uuid::new_v4().simple()
        );
        let tmp = self.path.with_file_name(tmp_name);
        {
            let mut file = std::fs::File::create(&tmp).map_err(|e| {
                ToolError::new(
                    ErrorCode::IoError,
                    format!("Failed to write temporary patch journal: {e}"),
                )
            })?;
            for rec in records {
                let line = serde_json::to_string(rec).map_err(|e| {
                    ToolError::new(ErrorCode::InternalError, format!("Serialize patch failed: {e}"))
                })?;
                writeln!(file, "{line}").map_err(|e| {
                    ToolError::new(ErrorCode::IoError, format!("Write patch line failed: {e}"))
                })?;
            }
        }
        if let Err(e) = std::fs::rename(&tmp, &self.path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(ToolError::new(
                ErrorCode::IoError,
                format!("Failed to persist patch journal: {e}"),
            ));
        }
        Ok(())
    }

    pub fn record_patch(
        &self,
        pid: u32,
        address: u64,
        original_bytes: &[u8],
        new_bytes: &[u8],
        note: Option<String>,
    ) -> ToolResult<PatchRecord> {
        let rec = PatchRecord {
            id: format!("patch_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]),
            pid,
            address,
            address_hex: format!("0x{address:X}"),
            original_hex: format_hex_bytes(original_bytes),
            new_hex: format_hex_bytes(new_bytes),
            size: new_bytes.len(),
            note,
            timestamp_ms: now_ms(),
            undone: false,
        };
        let mut records = self.records.lock().unwrap_or_else(|e| e.into_inner());
        records.push(rec.clone());
        self.rewrite_jsonl(&records)?;
        Ok(rec)
    }

    pub fn list_patches(&self, offset: usize, limit: usize) -> (Vec<PatchRecord>, usize) {
        let records = self.records.lock().unwrap_or_else(|e| e.into_inner());
        let total = records.len();
        let eff_limit = limit.clamp(1, 500);
        let page: Vec<PatchRecord> = records
            .iter()
            .rev()
            .skip(offset)
            .take(eff_limit)
            .cloned()
            .collect();
        (page, total)
    }

    pub fn undo_patch(&self, id: &str, mem: &dyn MemoryBackend) -> ToolResult<PatchRecord> {
        let (addr, pid, orig_bytes) = {
            let records = self.records.lock().unwrap_or_else(|e| e.into_inner());
            let rec = records.iter().find(|r| r.id == id).ok_or_else(|| {
                ToolError::with_hint(
                    ErrorCode::NotFound,
                    format!("Patch '{id}' not found"),
                    "Call list_patches to see recorded patch IDs",
                )
            })?;
            if rec.undone {
                return Err(ToolError::with_hint(
                    ErrorCode::InvalidParams,
                    format!("Patch '{id}' was already undone"),
                    "Choose an active patch with undone=false",
                ));
            }
            let bytes = parse_hex_bytes(&rec.original_hex)?;
            (rec.address, rec.pid, bytes)
        };

        if let Some(current_pid) = mem.attached_pid()
            && current_pid != pid
        {
            return Err(ToolError::with_hint(
                ErrorCode::InvalidParams,
                format!("Patch '{id}' belongs to PID {pid}, but current attached PID is {current_pid}"),
                "Attach to the original process or drop stale patches via drop_patches",
            ));
        }

        mem.write_bytes(addr, &orig_bytes)?;

        let mut records = self.records.lock().unwrap_or_else(|e| e.into_inner());
        let rec = records.iter_mut().find(|r| r.id == id).ok_or_else(|| {
            ToolError::new(ErrorCode::NotFound, format!("Patch '{id}' disappeared"))
        })?;
        rec.undone = true;
        let updated = rec.clone();
        self.rewrite_jsonl(&records)?;
        Ok(updated)
    }

    pub fn drop_patches(&self) -> ToolResult<usize> {
        let mut records = self.records.lock().unwrap_or_else(|e| e.into_inner());
        let count = records.len();
        records.clear();
        self.rewrite_jsonl(&records)?;
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ce_sdk::memory_backend::MockMemoryBackend;

    #[test]
    fn test_patch_journal_records_and_undoes_memory_write() {
        let dir = std::env::temp_dir().join(format!("ce_mcp_journal_{}", uuid::Uuid::new_v4()));
        let path = dir.join("patch_journal.jsonl");
        let mem = MockMemoryBackend::new(Some(500), true);
        mem.seed(0x4000, &[0x48, 0x89, 0x5C, 0x24]);

        let journal = PatchJournal::load_or_create(path.clone());
        let orig = mem.read_bytes(0x4000, 4).unwrap();
        let new_bytes = [0x90, 0x90, 0x90, 0x90];
        mem.write_bytes(0x4000, &new_bytes).unwrap();

        let rec = journal
            .record_patch(500, 0x4000, &orig, &new_bytes, Some("nop health check".into()))
            .expect("record patch");
        assert_eq!(rec.pid, 500);
        assert_eq!(rec.address, 0x4000);
        assert!(!rec.undone);

        // Reload from JSONL on disk and verify persistence
        let reloaded = PatchJournal::load_or_create(path.clone());
        let (items, total) = reloaded.list_patches(0, 50);
        assert_eq!(total, 1);
        assert_eq!(items[0].id, rec.id);
        assert_eq!(items[0].note.as_deref(), Some("nop health check"));

        // Undo must restore original bytes in target memory and persist undone=true
        let undone = reloaded.undo_patch(&rec.id, &mem).expect("undo patch");
        assert!(undone.undone);
        assert_eq!(mem.read_bytes(0x4000, 4).unwrap(), orig);

        let reloaded2 = PatchJournal::load_or_create(path.clone());
        let (items2, _) = reloaded2.list_patches(0, 50);
        assert!(items2[0].undone);

        let dropped = reloaded2.drop_patches().expect("drop_patches");
        assert_eq!(dropped, 1);
        assert_eq!(reloaded2.list_patches(0, 50).1, 0);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
