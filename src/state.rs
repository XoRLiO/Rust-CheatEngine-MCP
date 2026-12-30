use crate::ce_sdk::memory_backend::MemoryBackend;
use crate::config::Config;
use crate::jobs::JobManager;
use crate::journal::PatchJournal;
use crate::kb::GameKbStore;
use crate::lua_bridge::LuaExecutor;
use crate::tools::debug::DebugManager;
use crate::tools::unreal::UeContext;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::sync::{broadcast, watch};

pub type PidChangeHook = Arc<dyn Fn(Option<u32>, Option<u32>) + Send + Sync>;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProcessMeta {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe_path: Option<String>,
    pub arch: String,
    pub engine: String,
    pub recommended_toolset: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anti_cheat: Vec<String>,
    pub module_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_size: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pe_timestamp: Option<u32>,
    pub kb_game_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestLogEvent {
    #[serde(default)]
    pub id: u64,
    pub timestamp_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    pub tool: String,
    pub duration_ms: u64,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arguments: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditSessionHeader {
    pub record_type: String,
    pub timestamp_ms: u64,
    pub time_utc: String,
    pub server: String,
    pub version: String,
    pub process: ProcessMeta,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogRecord {
    pub record_type: String,
    pub id: u64,
    pub timestamp_ms: u64,
    pub time_utc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    pub tool: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arguments: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    pub duration_ms: u64,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedLogFile {
    pub name: String,
    pub size_bytes: u64,
    pub modified_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedLogsHistory {
    pub process_slug: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    pub kb_game_id: String,
    pub files: Vec<String>,
    pub total_found: usize,
    pub truncated: bool,
    pub logs: Vec<RequestLogEvent>,
}

fn matches_process_log_file(filename: &str, slug: &str) -> bool {
    if slug.is_empty() {
        return false;
    }
    let Some(rest) = filename.strip_prefix(slug).and_then(|s| s.strip_prefix('_')) else {
        return false;
    };
    let Some(date_part) = rest.strip_suffix(".jsonl") else {
        return false;
    };
    let b = date_part.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, ch)| i == 4 || i == 7 || ch.is_ascii_digit())
}

/// Converts UNIX epoch milliseconds into `(YYYY-MM-DD, YYYY-MM-DDTHH:MM:SS.sssZ)` in UTC.
pub fn format_utc_date_and_iso(timestamp_ms: u64) -> (String, String) {
    let total_secs = timestamp_ms / 1000;
    let millis = timestamp_ms % 1000;
    let days = (total_secs / 86_400) as i64;
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil-from-days algorithm (UTC, proleptic Gregorian calendar)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    let date = format!("{year:04}-{m:02}-{d:02}");
    let iso = format!("{date}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z");
    (date, iso)
}

fn cap_audit_json(val: serde_json::Value) -> serde_json::Value {
    const MAX_JSON_BYTES: usize = 4096;
    let raw = val.to_string();
    if raw.len() <= MAX_JSON_BYTES {
        val
    } else {
        let mut end = MAX_JSON_BYTES;
        while end > 0 && !raw.is_char_boundary(end) {
            end -= 1;
        }
        serde_json::json!({
            "_truncated": true,
            "_original_bytes": raw.len(),
            "_preview": &raw[..end],
        })
    }
}

pub fn sanitize_log_process_slug(process_name: Option<&str>, pid: Option<u32>) -> String {
    if let Some(name) = process_name {
        let trimmed = name.trim();
        let stem = trimmed
            .strip_suffix(".exe")
            .or_else(|| trimmed.strip_suffix(".EXE"))
            .unwrap_or(trimmed);
        let mut slug = String::with_capacity(stem.len());
        let mut last_sep = false;
        for ch in stem.chars() {
            let c = ch.to_ascii_lowercase();
            if c.is_ascii_alphanumeric() || c == '-' {
                slug.push(c);
                last_sep = false;
            } else if !last_sep && !slug.is_empty() {
                slug.push('_');
                last_sep = true;
            }
            if slug.len() >= 64 {
                break;
            }
        }
        let clean = slug.trim_matches('_');
        if !clean.is_empty() {
            return clean.to_string();
        }
    }
    if let Some(p) = pid {
        format!("pid_{p}")
    } else {
        "no_process".to_string()
    }
}

fn inspect_process_meta(mem: &dyn MemoryBackend, kb_game_id: String) -> ProcessMeta {
    let pid = mem.attached_pid();
    let arch = if mem.is_64bit() { "x64" } else { "x86" }.to_string();
    let Some(pid_val) = pid else {
        return ProcessMeta {
            pid: None,
            process_name: None,
            exe_path: None,
            arch,
            engine: "None".to_string(),
            recommended_toolset: "all".to_string(),
            anti_cheat: Vec::new(),
            module_count: 0,
            base_address: None,
            image_size: None,
            pe_timestamp: None,
            kb_game_id,
        };
    };

    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW, TH32CS_SNAPMODULE,
        TH32CS_SNAPMODULE32,
    };

    let mut process_name = None;
    let mut exe_path = None;
    let mut base_address = None;
    let mut image_size = None;
    let mut pe_timestamp = None;
    let mut modules = Vec::new();

    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid_val) };
    if snap != INVALID_HANDLE_VALUE && !snap.is_null() {
        let mut entry: MODULEENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;
        if unsafe { Module32FirstW(snap, &mut entry) } != 0 {
            let mut first = true;
            loop {
                let name_end = entry
                    .szModule
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szModule.len());
                let name = String::from_utf16_lossy(&entry.szModule[..name_end]);
                if first {
                    first = false;
                    let path_end = entry
                        .szExePath
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExePath.len());
                    let path = String::from_utf16_lossy(&entry.szExePath[..path_end]);
                    let base = entry.modBaseAddr as usize as u64;
                    process_name = Some(name.clone());
                    if !path.is_empty() {
                        exe_path = Some(path);
                    }
                    base_address = Some(format!("0x{base:X}"));
                    image_size = Some(entry.modBaseSize);
                    if let Ok(hdr) = mem.read_bytes(base, 0x400)
                        && hdr.len() >= 0x40
                        && &hdr[0..2] == b"MZ"
                    {
                        let e_lfanew =
                            u32::from_le_bytes(hdr[0x3C..0x40].try_into().unwrap()) as usize;
                        if e_lfanew + 0x18 <= hdr.len() && &hdr[e_lfanew..e_lfanew + 4] == b"PE\0\0"
                        {
                            pe_timestamp = Some(u32::from_le_bytes(
                                hdr[e_lfanew + 8..e_lfanew + 12].try_into().unwrap(),
                            ));
                        }
                    }
                }
                modules.push(name);
                if unsafe { Module32NextW(snap, &mut entry) } == 0 {
                    break;
                }
            }
        }
        unsafe { CloseHandle(snap) };
    }

    let (engine, recommended_toolset, anti_cheat) = if modules.is_empty() {
        ("Unknown", "all", Vec::new())
    } else {
        let (eng, ts, ac) = crate::mcp::classify_engine_from_modules(&modules);
        (eng, ts, ac.into_iter().map(String::from).collect())
    };

    ProcessMeta {
        pid,
        process_name,
        exe_path,
        arch,
        engine: engine.to_string(),
        recommended_toolset: recommended_toolset.to_string(),
        anti_cheat,
        module_count: modules.len(),
        base_address,
        image_size,
        pe_timestamp,
        kb_game_id,
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UiEvent {
    ToolCall(RequestLogEvent),
    ConfigUpdated {
        profile: String,
        toolset: Vec<String>,
        allow_shell: bool,
        auto_save_logs: bool,
    },
    PidChanged {
        old_pid: Option<u32>,
        new_pid: Option<u32>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemorySnapshot {
    pub id: String,
    pub pid: Option<u32>,
    pub address: u64,
    pub size: usize,
    pub label: Option<String>,
    pub created_ms: u64,
    #[serde(skip)]
    pub data: Vec<u8>,
}

pub struct AppState {
    pub config: RwLock<Config>,
    pub config_path: PathBuf,
    pub data_dir: PathBuf,
    pub logs_dir: PathBuf,
    pub discovery_path: PathBuf,
    pub memory: Arc<dyn MemoryBackend>,
    pub lua: Arc<dyn LuaExecutor>,
    pub jobs: Arc<JobManager>,
    pub journal: Arc<PatchJournal>,
    pub kb: Arc<GameKbStore>,
    pub debug: Arc<DebugManager>,
    pub snapshots: Mutex<BTreeMap<String, MemorySnapshot>>,
    pub memscan_busy: AtomicBool,
    pub mono_attached: AtomicBool,
    pub ue_context: RwLock<Option<Arc<UeContext>>>,
    pub session_token: String,
    pub ui_events: broadcast::Sender<UiEvent>,
    pub mcp_notifications: broadcast::Sender<String>,
    pub recent_logs: Mutex<VecDeque<RequestLogEvent>>,
    next_log_id: AtomicU64,
    audit_log_lock: Mutex<()>,
    last_audit_header_key: Mutex<Option<(PathBuf, Option<u32>)>>,
    process_meta_cache: Mutex<Option<(Option<u32>, ProcessMeta)>>,
    pub server_running: RwLock<bool>,
    pub bound_port: AtomicU16,
    pub server_started_at_ms: AtomicU64,
    pub last_server_error: RwLock<Option<String>>,
    pub port_fallback_reason: RwLock<Option<String>>,
    pub request_count: AtomicU64,
    pub active_sse_clients: AtomicU64,
    pub last_request_ms: AtomicU64,
    pub shutdown_tx: watch::Sender<bool>,
    last_pid: Mutex<Option<u32>>,
    pid_change_hooks: Mutex<Vec<PidChangeHook>>,
}

pub fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

impl AppState {
    pub fn new(
        config: Config,
        config_path: PathBuf,
        memory: Arc<dyn MemoryBackend>,
        lua: Arc<dyn LuaExecutor>,
    ) -> Arc<Self> {
        let data_dir = config_path
            .parent()
            .map(PathBuf::from)
            .unwrap_or_else(Config::default_config_dir);
        let journal_path = data_dir.join("patch_journal.jsonl");
        let games_dir = data_dir.join("games");
        let logs_dir = data_dir.join("logs");
        let discovery_path = data_dir.join("server.json");
        let (ui_events, _) = broadcast::channel(256);
        let (mcp_notifications, _) = broadcast::channel(64);
        let (shutdown_tx, _) = watch::channel(false);
        let session_token = uuid::Uuid::new_v4().simple().to_string();
        let initial_port = config.port;
        let initial_pid = memory.attached_pid();
        Arc::new(Self {
            config: RwLock::new(config),
            config_path,
            data_dir,
            logs_dir,
            discovery_path,
            memory,
            lua,
            jobs: JobManager::new(),
            journal: PatchJournal::load_or_create(journal_path),
            kb: GameKbStore::new(games_dir),
            debug: DebugManager::new(),
            snapshots: Mutex::new(BTreeMap::new()),
            memscan_busy: AtomicBool::new(false),
            mono_attached: AtomicBool::new(false),
            ue_context: RwLock::new(None),
            session_token,
            ui_events,
            mcp_notifications,
            recent_logs: Mutex::new(VecDeque::with_capacity(200)),
            next_log_id: AtomicU64::new(1),
            audit_log_lock: Mutex::new(()),
            last_audit_header_key: Mutex::new(None),
            process_meta_cache: Mutex::new(None),
            server_running: RwLock::new(false),
            bound_port: AtomicU16::new(initial_port),
            server_started_at_ms: AtomicU64::new(0),
            last_server_error: RwLock::new(None),
            port_fallback_reason: RwLock::new(None),
            request_count: AtomicU64::new(0),
            active_sse_clients: AtomicU64::new(0),
            last_request_ms: AtomicU64::new(0),
            shutdown_tx,
            last_pid: Mutex::new(initial_pid),
            pid_change_hooks: Mutex::new(Vec::new()),
        })
    }

    pub fn current_process_meta(&self) -> ProcessMeta {
        let pid = self.memory.attached_pid();
        {
            let guard = self
                .process_meta_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some((cached_pid, meta)) = guard.as_ref()
                && *cached_pid == pid
            {
                return meta.clone();
            }
        }
        let kb_game_id = self.kb.active_game_id(self.memory.as_ref());
        let meta = inspect_process_meta(self.memory.as_ref(), kb_game_id);
        *self
            .process_meta_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some((pid, meta.clone()));
        meta
    }

    pub fn record_tool_log(&self, event: RequestLogEvent) {
        self.record_tool_log_with_details(event, None, None);
    }

    pub fn record_tool_log_with_args(
        &self,
        event: RequestLogEvent,
        arguments: Option<serde_json::Value>,
    ) {
        self.record_tool_log_with_details(event, arguments, None);
    }

    pub fn record_tool_log_with_details(
        &self,
        mut event: RequestLogEvent,
        arguments: Option<serde_json::Value>,
        result: Option<serde_json::Value>,
    ) {
        if event.id == 0 {
            event.id = self.next_log_id.fetch_add(1, Ordering::Relaxed);
        }
        let meta = self.current_process_meta();
        if event.pid.is_none() {
            event.pid = meta.pid;
        }
        if event.process_name.is_none() {
            event.process_name = meta.process_name.clone();
        }
        let capped_args = arguments.map(cap_audit_json);
        let capped_result = result.map(cap_audit_json);
        if event.arguments.is_none() {
            event.arguments = capped_args;
        }
        if event.result.is_none() {
            event.result = capped_result;
        }
        {
            let mut logs = self.recent_logs.lock().unwrap_or_else(|e| e.into_inner());
            if logs.len() >= 200 {
                logs.pop_front();
            }
            logs.push_back(event.clone());
        }
        let _ = self.ui_events.send(UiEvent::ToolCall(event.clone()));

        let auto_save = self
            .config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .auto_save_logs;
        if auto_save {
            self.append_persistent_audit_log(&event, &meta);
        }
    }

    /// Appends a permanent JSONL audit entry under `<logs_dir>/<process>_YYYY-MM-DD.jsonl`.
    /// Writes a `session_header` record at the top of each new file or PID change.
    /// Never deletes or truncates existing log files.
    fn append_persistent_audit_log(&self, event: &RequestLogEvent, meta: &ProcessMeta) {
        let (date, time_utc) = format_utc_date_and_iso(event.timestamp_ms);
        let slug = sanitize_log_process_slug(meta.process_name.as_deref(), meta.pid);
        let record = AuditLogRecord {
            record_type: "tool_call".to_string(),
            id: event.id,
            timestamp_ms: event.timestamp_ms,
            time_utc: time_utc.clone(),
            pid: event.pid,
            process_name: event.process_name.clone(),
            tool: event.tool.clone(),
            summary: event.summary.clone(),
            arguments: event.arguments.clone(),
            result: event.result.clone(),
            duration_ms: event.duration_ms,
            ok: event.ok,
            error_code: event.error_code.clone(),
            message: event.message.clone(),
        };
        let Ok(line) = serde_json::to_string(&record) else {
            return;
        };
        let _guard = self.audit_log_lock.lock().unwrap_or_else(|e| e.into_inner());
        if std::fs::create_dir_all(&self.logs_dir).is_err() {
            return;
        }
        let path = self.logs_dir.join(format!("{slug}_{date}.jsonl"));
        let file_is_empty = std::fs::metadata(&path).map(|m| m.len() == 0).unwrap_or(true);
        let needs_header = {
            let last = self
                .last_audit_header_key
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            file_is_empty || last.as_ref() != Some(&(path.clone(), meta.pid))
        };
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
        {
            use std::io::Write;
            if needs_header {
                let hdr = AuditSessionHeader {
                    record_type: "session_header".to_string(),
                    timestamp_ms: event.timestamp_ms,
                    time_utc,
                    server: "Rust-CheatEngine-MCP".to_string(),
                    version: crate::APP_VERSION.to_string(),
                    process: meta.clone(),
                };
                if let Ok(hdr_line) = serde_json::to_string(&hdr) {
                    let _ = writeln!(file, "{hdr_line}");
                }
                *self
                    .last_audit_header_key
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some((path, meta.pid));
            }
            let _ = writeln!(file, "{line}");
        }
    }

    pub fn list_saved_log_files(&self) -> Vec<SavedLogFile> {
        let Ok(rd) = std::fs::read_dir(&self.logs_dir) else {
            return Vec::new();
        };
        let mut files = Vec::new();
        for entry in rd.flatten() {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.ends_with(".jsonl") && !name.ends_with(".log") {
                continue;
            }
            let modified_ms = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            files.push(SavedLogFile {
                name,
                size_bytes: meta.len(),
                modified_ms,
            });
        }
        files.sort_by(|a, b| b.modified_ms.cmp(&a.modified_ms).then_with(|| b.name.cmp(&a.name)));
        files
    }

    pub fn matching_saved_log_files_for_current_process(&self) -> (ProcessMeta, String, Vec<String>) {
        let meta = self.current_process_meta();
        let primary_slug = sanitize_log_process_slug(meta.process_name.as_deref(), meta.pid);
        let mut slugs = vec![primary_slug.clone()];

        if !meta.kb_game_id.is_empty() && meta.kb_game_id != "default_game" {
            let kb_slug = sanitize_log_process_slug(Some(&meta.kb_game_id), None);
            if !slugs.contains(&kb_slug) {
                slugs.push(kb_slug.clone());
            }
            if let Some(stripped) = kb_slug.strip_suffix("_exe")
                && !stripped.is_empty()
                && !slugs.iter().any(|s| s == stripped)
            {
                slugs.push(stripped.to_string());
            }
        }
        if let Some(pid) = meta.pid {
            let pid_slug = format!("pid_{pid}");
            if !slugs.contains(&pid_slug) {
                slugs.push(pid_slug);
            }
        }

        let mut matched = Vec::new();
        if let Ok(rd) = std::fs::read_dir(&self.logs_dir) {
            for entry in rd.flatten() {
                let Ok(fmeta) = entry.metadata() else {
                    continue;
                };
                if !fmeta.is_file() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                if slugs.iter().any(|s| matches_process_log_file(&name, s)) {
                    matched.push(name);
                }
            }
        }
        matched.sort();
        (meta, primary_slug, matched)
    }

    /// Loads all saved `tool_call` log records on disk matching the currently attached process & game.
    /// Keeps up to `max_entries` newest records in chronological order.
    pub fn load_saved_logs_for_current_process(&self, max_entries: usize) -> SavedLogsHistory {
        let cap = max_entries.max(1);
        let (meta, primary_slug, files) = self.matching_saved_log_files_for_current_process();
        let mut buf: VecDeque<RequestLogEvent> = VecDeque::with_capacity(cap.min(1024));
        let mut total_found: usize = 0;

        for name in &files {
            let path = self.logs_dir.join(name);
            let Ok(file) = std::fs::File::open(&path) else {
                continue;
            };
            use std::io::BufRead;
            let reader = std::io::BufReader::new(file);
            for line in reader.lines().map_while(Result::ok) {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
                    continue;
                };
                if let Some(rt) = val.get("record_type").and_then(|v| v.as_str())
                    && rt != "tool_call"
                {
                    continue;
                }
                if val.get("tool").and_then(|v| v.as_str()).is_none() {
                    continue;
                }
                if let Ok(ev) = serde_json::from_value::<RequestLogEvent>(val) {
                    total_found += 1;
                    if buf.len() >= cap {
                        buf.pop_front();
                    }
                    buf.push_back(ev);
                }
            }
        }

        SavedLogsHistory {
            process_slug: primary_slug,
            process_name: meta.process_name,
            kb_game_id: meta.kb_game_id,
            files,
            total_found,
            truncated: total_found > cap,
            logs: buf.into_iter().collect(),
        }
    }

    pub fn notify_tools_list_changed(&self) {
        let msg = serde_json::json!({
            "jsonrpc": "2.0",
            "method": "notifications/tools/list_changed"
        })
        .to_string();
        let _ = self.mcp_notifications.send(msg);
    }

    pub fn configured_port(&self) -> u16 {
        self.config.read().unwrap_or_else(|e| e.into_inner()).port
    }

    pub fn active_port(&self) -> u16 {
        let bp = self.bound_port.load(Ordering::Acquire);
        if bp != 0 { bp } else { self.configured_port() }
    }

    pub fn current_port(&self) -> u16 {
        self.active_port()
    }

    pub fn mcp_url(&self) -> String {
        format!("http://127.0.0.1:{}/mcp", self.active_port())
    }

    pub fn sse_url(&self) -> String {
        format!("http://127.0.0.1:{}/sse", self.active_port())
    }

    pub fn health_url(&self) -> String {
        format!("http://127.0.0.1:{}/health", self.active_port())
    }

    pub fn dashboard_url(&self) -> String {
        format!(
            "http://127.0.0.1:{}/ui?token={}",
            self.active_port(),
            self.session_token
        )
    }

    pub fn is_server_running(&self) -> bool {
        *self.server_running.read().unwrap_or_else(|e| e.into_inner())
    }

    pub fn port_is_fallback(&self) -> bool {
        self.is_server_running() && self.active_port() != self.configured_port()
    }

    pub fn record_http_activity(&self) {
        self.request_count.fetch_add(1, Ordering::Relaxed);
        self.last_request_ms.store(now_unix_ms(), Ordering::Release);
    }

    pub fn set_last_server_error(&self, err: Option<String>) {
        *self.last_server_error.write().unwrap_or_else(|e| e.into_inner()) = err;
    }

    pub fn set_port_fallback_reason(&self, reason: Option<String>) {
        *self.port_fallback_reason.write().unwrap_or_else(|e| e.into_inner()) = reason;
    }

    pub fn health_snapshot(&self) -> serde_json::Value {
        let running = self.is_server_running();
        let active_port = self.active_port();
        let configured_port = self.configured_port();
        let fallback = running && active_port != configured_port;
        let fallback_reason = self
            .port_fallback_reason
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let last_error = self
            .last_server_error
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let started_at_ms = self.server_started_at_ms.load(Ordering::Acquire);
        let now = now_unix_ms();
        let uptime_ms = if running && started_at_ms > 0 {
            now.saturating_sub(started_at_ms)
        } else {
            0
        };
        let proc_meta = self.current_process_meta();
        let req_count = self.request_count.load(Ordering::Relaxed);
        let last_req = self.last_request_ms.load(Ordering::Acquire);
        let sse_clients = self.active_sse_clients.load(Ordering::Relaxed);

        serde_json::json!({
            "ok": running,
            "server": "Rust-CheatEngine-MCP",
            "version": crate::APP_VERSION,
            "running": running,
            "ce_pid": std::process::id(),
            "port": active_port,
            "configured_port": configured_port,
            "port_fallback": fallback,
            "port_fallback_reason": fallback_reason,
            "last_error": last_error,
            "mcp_url": format!("http://127.0.0.1:{active_port}/mcp"),
            "sse_url": format!("http://127.0.0.1:{active_port}/sse"),
            "health_url": format!("http://127.0.0.1:{active_port}/health"),
            "discovery_file": self.discovery_path.display().to_string(),
            "attached_pid": proc_meta.pid,
            "process_name": proc_meta.process_name,
            "request_count": req_count,
            "last_request_ms": last_req,
            "active_sse_clients": sse_clients,
            "started_at_ms": started_at_ms,
            "updated_at_ms": now,
            "uptime_ms": uptime_ms,
        })
    }

    /// Atomically writes `%LOCALAPPDATA%\CE-MCP\server.json` so AI clients and helper
    /// launchers can discover the active port even after automatic port fallback.
    pub fn write_discovery_file(&self) {
        let Some(parent) = self.discovery_path.parent() else {
            return;
        };
        if std::fs::create_dir_all(parent).is_err() {
            return;
        }
        let payload = self.health_snapshot();
        let Ok(json) = serde_json::to_string_pretty(&payload) else {
            return;
        };
        let tmp_name = format!(
            "{}.{}.tmp",
            self.discovery_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("server.json"),
            uuid::Uuid::new_v4().simple()
        );
        let tmp = self.discovery_path.with_file_name(tmp_name);
        if std::fs::write(&tmp, json).is_ok()
            && let Err(_) = std::fs::rename(&tmp, &self.discovery_path)
        {
            let _ = std::fs::remove_file(&tmp);
        }
    }

    pub fn signal_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    pub fn reset_shutdown(&self) {
        let _ = self.shutdown_tx.send(false);
    }

    pub fn register_pid_change_hook<F>(&self, hook: F)
    where
        F: Fn(Option<u32>, Option<u32>) + Send + Sync + 'static,
    {
        self.pid_change_hooks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(Arc::new(hook));
    }

    /// Checks whether the attached PID changed since the last check.
    /// If it changed, cancels jobs bound to the old PID, invokes registered cache-invalidation hooks,
    /// and emits a `UiEvent::PidChanged` event.
    pub fn poll_pid_change(&self) -> Option<(Option<u32>, Option<u32>)> {
        let current = self.memory.attached_pid();
        let old = {
            let mut last = self.last_pid.lock().unwrap_or_else(|e| e.into_inner());
            if *last == current {
                return None;
            }
            let prev = *last;
            *last = current;
            prev
        };

        if let Some(old_pid) = old {
            self.jobs.cancel_all_for_pid(old_pid);
            let _ = self.debug.clear_tracking_and_cancel_watchdogs();
        }
        self.mono_attached.store(false, Ordering::Release);
        *self.ue_context.write().unwrap_or_else(|e| e.into_inner()) = None;
        *self
            .process_meta_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;

        let hooks = self
            .pid_change_hooks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        for hook in hooks {
            hook(old, current);
        }

        let _ = self.ui_events.send(UiEvent::PidChanged {
            old_pid: old,
            new_pid: current,
        });
        if self.is_server_running() {
            self.write_discovery_file();
        }
        Some((old, current))
    }

    /// Spawns a background PID-watcher task polling every 500ms until shutdown is signaled.
    pub fn spawn_pid_watcher(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let state = self.clone();
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(500));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        state.poll_pid_change();
                    }
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ce_sdk::memory_backend::MockMemoryBackend;
    use crate::lua_bridge::MockLuaExecutor;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[tokio::test]
    async fn test_pid_change_cancels_stale_jobs_and_clears_caches() {
        let mem = Arc::new(MockMemoryBackend::new(Some(100), true));
        let lua = Arc::new(MockLuaExecutor::new());
        let dir = std::env::temp_dir().join(format!("ce_mcp_pid_{}", uuid::Uuid::new_v4()));
        let state = AppState::new(Config::default(), dir.join("config.json"), mem.clone(), lua);

        // Start a job bound to PID 100
        let cancelled = Arc::new(AtomicBool::new(false));
        let c_flag = cancelled.clone();
        let job = state
            .jobs
            .start_job("pid_bound_scan", Some(100), move |ctx| async move {
                ctx.token.cancelled().await;
                c_flag.store(true, Ordering::Release);
                Ok((Vec::new(), None))
            })
            .expect("start job");

        // Mark cache dirty and register invalidation hook
        let cache_cleared = Arc::new(AtomicBool::new(false));
        let cc = cache_cleared.clone();
        state.register_pid_change_hook(move |_old, _new| {
            cc.store(true, Ordering::Release);
        });

        // Switch PID 100 -> 200 and trigger poll
        mem.set_pid(Some(200));
        let change = state.poll_pid_change();
        assert_eq!(change, Some((Some(100), Some(200))));
        assert!(cache_cleared.load(Ordering::Acquire));

        let j = state.jobs.get_job(&job.id).expect("get_job");
        assert_eq!(j.status, crate::jobs::JobStatus::Cancelled);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(cancelled.load(Ordering::Acquire));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
