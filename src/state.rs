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

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UiEvent {
    ToolCall(RequestLogEvent),
    ConfigUpdated {
        profile: String,
        toolset: Vec<String>,
        allow_shell: bool,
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
            server_running: RwLock::new(false),
            bound_port: AtomicU16::new(initial_port),
            shutdown_tx,
            last_pid: Mutex::new(initial_pid),
            pid_change_hooks: Mutex::new(Vec::new()),
        })
    }

    pub fn record_tool_log(&self, mut event: RequestLogEvent) {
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
        let _ = self.ui_events.send(UiEvent::ToolCall(event));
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
