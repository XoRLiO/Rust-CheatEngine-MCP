use crate::config::Profile;
use crate::state::{AppState, UiEvent};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use std::convert::Infallible;
use std::sync::Arc;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;

pub const DASHBOARD_HTML: &str = include_str!("index.html");
pub const SESSION_COOKIE_NAME: &str = "ce_mcp_session";

#[derive(Deserialize)]
struct UiQuery {
    token: Option<String>,
}

#[derive(Deserialize)]
struct ConfigPatch {
    port: Option<u16>,
    auto_start: Option<bool>,
    profile: Option<Profile>,
    toolset: Option<Vec<String>>,
    allow_shell: Option<bool>,
    auth_token: Option<Option<String>>,
}

fn is_allowed_host(host: &str) -> bool {
    let bare = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        host.split(':').next().unwrap_or("")
    };
    matches!(bare, "127.0.0.1" | "localhost" | "::1")
}

fn is_allowed_origin(origin: &str) -> bool {
    let without_scheme = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"));
    let Some(rest) = without_scheme else {
        return false;
    };
    let host_port = rest.split('/').next().unwrap_or("");
    is_allowed_host(host_port)
}

fn check_host_and_origin(headers: &HeaderMap) -> bool {
    if let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
        if !is_allowed_host(host) {
            return false;
        }
    }
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        if !is_allowed_origin(origin) {
            return false;
        }
    }
    true
}

fn has_valid_session_cookie(state: &AppState, headers: &HeaderMap) -> bool {
    let Some(cookie_hdr) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    for part in cookie_hdr.split(';') {
        let mut kv = part.trim().splitn(2, '=');
        if let (Some(k), Some(v)) = (kv.next(), kv.next()) {
            if k == SESSION_COOKIE_NAME && v == state.session_token {
                return true;
            }
        }
    }
    false
}

async fn ui_index(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<UiQuery>,
) -> Response {
    if !check_host_and_origin(&headers) {
        return (StatusCode::FORBIDDEN, "Forbidden host/origin").into_response();
    }
    if let Some(tok) = q.token.as_deref() {
        if tok == state.session_token {
            let cookie = format!(
                "{SESSION_COOKIE_NAME}={}; Path=/; HttpOnly; SameSite=Strict",
                state.session_token
            );
            let mut resp = Html(DASHBOARD_HTML).into_response();
            if let Ok(hv) = HeaderValue::from_str(&cookie) {
                resp.headers_mut().insert(header::SET_COOKIE, hv);
            }
            return resp;
        }
        return (StatusCode::FORBIDDEN, "Invalid dashboard token").into_response();
    }
    if has_valid_session_cookie(&state, &headers) {
        return Html(DASHBOARD_HTML).into_response();
    }
    (
        StatusCode::FORBIDDEN,
        Html("<h1>Session required</h1><p>Open the dashboard via Cheat Engine: <b>Plugins &rarr; MCP: Open Dashboard</b>.</p>"),
    )
        .into_response()
}

async fn ui_status(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_host_and_origin(&headers) || !has_valid_session_cookie(&state, &headers) {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    let cfg = state.config.read().unwrap().clone();
    Json(json!({
        "running": *state.server_running.read().unwrap(),
        "port": cfg.port,
        "mcp_url": format!("http://127.0.0.1:{}/mcp", cfg.port),
        "sse_url": format!("http://127.0.0.1:{}/sse", cfg.port),
        "attached_pid": state.memory.attached_pid(),
        "is_64bit": state.memory.is_64bit(),
        "version": env!("CARGO_PKG_VERSION"),
        "author": "XoRLiO",
        "website": "https://xorlio.net",
        "config": cfg,
    }))
    .into_response()
}

async fn ui_get_config(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_host_and_origin(&headers) || !has_valid_session_cookie(&state, &headers) {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    let cfg = state.config.read().unwrap().clone();
    Json(cfg).into_response()
}

async fn ui_update_config(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(patch): Json<ConfigPatch>,
) -> Response {
    if !check_host_and_origin(&headers) || !has_valid_session_cookie(&state, &headers) {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    let updated = {
        let mut cfg = state.config.write().unwrap();
        if let Some(p) = patch.port { cfg.port = p; }
        if let Some(a) = patch.auto_start { cfg.auto_start = a; }
        if let Some(prof) = patch.profile { cfg.profile = prof; }
        if let Some(ts) = patch.toolset { cfg.toolset = ts; }
        if let Some(sh) = patch.allow_shell { cfg.allow_shell = sh; }
        if let Some(tok) = patch.auth_token { cfg.auth_token = tok; }
        cfg.clone()
    };
    let _ = updated.save(&state.config_path);
    let _ = state.ui_events.send(UiEvent::ConfigUpdated {
        profile: format!("{:?}", updated.profile).to_lowercase(),
        toolset: updated.toolset.clone(),
        allow_shell: updated.allow_shell,
    });
    state.notify_tools_list_changed();
    Json(updated).into_response()
}

async fn ui_logs(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_host_and_origin(&headers) || !has_valid_session_cookie(&state, &headers) {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    let logs: Vec<_> = state.recent_logs.lock().unwrap().iter().cloned().collect();
    Json(logs).into_response()
}

async fn ui_events(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_host_and_origin(&headers) || !has_valid_session_cookie(&state, &headers) {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    let rx = state.ui_events.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|msg| match msg {
        Ok(ev) => serde_json::to_string(&ev)
            .ok()
            .map(|data| Ok::<Event, Infallible>(Event::default().data(data))),
        Err(_) => None,
    });
    Sse::new(stream).keep_alive(KeepAlive::default()).into_response()
}

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/ui", get(ui_index))
        .route("/ui/", get(ui_index))
        .route("/ui/api/status", get(ui_status))
        .route("/ui/api/config", get(ui_get_config).post(ui_update_config))
        .route("/ui/api/logs", get(ui_logs))
        .route("/ui/events", get(ui_events))
}
