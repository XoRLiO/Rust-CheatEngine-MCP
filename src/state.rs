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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestLogEvent {
    #[serde(default)]
    pub id: u64,
    pub timestamp_ms: u64,
    pub tool: String,
    pub duration_ms: u64,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogRecord {
    pub id: u64,
    pub timestamp_ms: u64,
    pub time_utc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    pub tool: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arguments: Option<serde_json::Value>,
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

fn cap_audit_args(args: serde_json::Value) -> serde_json::Value {
    const MAX_ARG_JSON_BYTES: usize = 4096;
    let raw = args.to_string();
    if raw.len() <= MAX_ARG_JSON_BYTES {
        args
    } else {
        let mut end = MAX_ARG_JSON_BYTES;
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
    pub server_running: RwLock<bool>,
    pub bound_port: AtomicU16,
    pub shutdown_tx: watch::Sender<bool>,
    last_pid: Mutex<Option<u32>>,
    pid_change_hooks: Mutex<Vec<PidChangeHook>>,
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
            server_running: RwLock::new(false),
            bound_port: AtomicU16::new(initial_port),
            shutdown_tx,
            last_pid: Mutex::new(initial_pid),
            pid_change_hooks: Mutex::new(Vec::new()),
        })
    }

    pub fn record_tool_log(&self, event: RequestLogEvent) {
        self.record_tool_log_with_args(event, None);
    }

    pub fn record_tool_log_with_args(
        &self,
        mut event: RequestLogEvent,
        arguments: Option<serde_json::Value>,
    ) {
        if event.id == 0 {
            event.id = self.next_log_id.fetch_add(1, Ordering::Relaxed);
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
            self.append_persistent_audit_log(&event, arguments);
        }
    }

    /// Appends a permanent JSONL audit entry under `<logs_dir>/mcp_calls_YYYY-MM-DD.jsonl`.
    /// Never deletes or truncates existing log files.
    fn append_persistent_audit_log(
        &self,
        event: &RequestLogEvent,
        arguments: Option<serde_json::Value>,
    ) {
        let (date, time_utc) = format_utc_date_and_iso(event.timestamp_ms);
        let record = AuditLogRecord {
            id: event.id,
            timestamp_ms: event.timestamp_ms,
            time_utc,
            pid: self.memory.attached_pid(),
            tool: event.tool.clone(),
            arguments: arguments.map(cap_audit_args),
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
        let path = self.logs_dir.join(format!("mcp_calls_{date}.jsonl"));
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            use std::io::Write;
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

    pub fn dashboard_url(&self) -> String {
        format!(
            "http://127.0.0.1:{}/ui?token={}",
            self.active_port(),
            self.session_token
        )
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
