use crate::ce_sdk::memory_backend::MemoryBackend;
use crate::config::Config;
use crate::lua_bridge::LuaExecutor;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::{broadcast, watch};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestLogEvent {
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
    ConfigUpdated { profile: String, toolset: Vec<String>, allow_shell: bool },
}

pub struct AppState {
    pub config: RwLock<Config>,
    pub config_path: PathBuf,
    pub memory: Arc<dyn MemoryBackend>,
    pub lua: Arc<dyn LuaExecutor>,
    pub session_token: String,
    pub ui_events: broadcast::Sender<UiEvent>,
    pub mcp_notifications: broadcast::Sender<String>,
    pub recent_logs: Mutex<VecDeque<RequestLogEvent>>,
    pub server_running: RwLock<bool>,
    pub bound_port: AtomicU16,
    pub shutdown_tx: watch::Sender<bool>,
}

impl AppState {
    pub fn new(
        config: Config,
        config_path: PathBuf,
        memory: Arc<dyn MemoryBackend>,
        lua: Arc<dyn LuaExecutor>,
    ) -> Arc<Self> {
        let (ui_events, _) = broadcast::channel(256);
        let (mcp_notifications, _) = broadcast::channel(64);
        let (shutdown_tx, _) = watch::channel(false);
        let session_token = uuid::Uuid::new_v4().simple().to_string();
        let initial_port = config.port;
        Arc::new(Self {
            config: RwLock::new(config),
            config_path,
            memory,
            lua,
            session_token,
            ui_events,
            mcp_notifications,
            recent_logs: Mutex::new(VecDeque::with_capacity(200)),
            server_running: RwLock::new(false),
            bound_port: AtomicU16::new(initial_port),
            shutdown_tx,
        })
    }

    pub fn record_tool_log(&self, event: RequestLogEvent) {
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
}
