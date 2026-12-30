use crate::config::Profile;
use crate::state::{AppState, UiEvent};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;

pub const DASHBOARD_HTML: &str = include_str!("index.html");
pub const SESSION_COOKIE_NAME: &str = "ce_mcp_session";

#[derive(Deserialize)]
struct UiQuery {
    token: Option<String>,
}

#[derive(Deserialize, Default)]
struct KbQuery {
    game_id: Option<String>,
    format: Option<String>,
}

#[derive(Deserialize)]
struct IdActionBody {
    id: String,
}

#[derive(Deserialize)]
struct KbUpdateBody {
    game_id: Option<String>,
    note: Option<crate::kb::KbNote>,
    data: Option<crate::kb::GameKbData>,
}

#[derive(Deserialize)]
struct ConfigPatch {
    port: Option<u16>,
    auto_port_fallback: Option<bool>,
    auto_start: Option<bool>,
    auto_start_on_attach: Option<bool>,
    profile: Option<Profile>,
    toolset: Option<Vec<String>>,
    allow_shell: Option<bool>,
    auto_save_logs: Option<bool>,
    auth_token: Option<Option<String>>,
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(crate) fn is_allowed_host(host: &str) -> bool {
    if host.is_empty()
        || host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || matches!(b, b'@' | b'/' | b'?' | b'#'))
    {
        return false;
    }
    let lower = host.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix('[') {
        let Some((addr, after)) = rest.split_once(']') else {
            return false;
        };
        if addr != "::1" {
            return false;
        }
        return match after {
            "" => true,
            s => s
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.parse::<u16>().is_ok()),
        };
    }
    match lower.split_once(':') {
        Some((h, p)) => {
            matches!(h, "127.0.0.1" | "localhost") && !p.is_empty() && p.parse::<u16>().is_ok()
        }
        None => matches!(lower.as_str(), "127.0.0.1" | "localhost"),
    }
}

pub(crate) fn is_allowed_origin(origin: &str) -> bool {
    let rest = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"));
    let Some(host_port) = rest else {
        return false;
    };
    is_allowed_host(host_port)
}

fn is_allowed_referer(referer: &str) -> bool {
    let rest = referer
        .strip_prefix("http://")
        .or_else(|| referer.strip_prefix("https://"));
    let Some(rest) = rest else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    is_allowed_host(authority)
}

/// Validates `Host` (mandatory, localhost/loopback only) and optional `Origin`
/// to prevent DNS rebinding and cross-origin attacks.
pub(crate) fn check_host_and_origin(headers: &HeaderMap) -> bool {
    let Some(host_val) = headers.get(header::HOST) else {
        return false;
    };
    let Ok(host) = host_val.to_str() else {
        return false;
    };
    if !is_allowed_host(host) {
        return false;
    }
    if let Some(origin_val) = headers.get(header::ORIGIN) {
        let Ok(origin) = origin_val.to_str() else {
            return false;
        };
        if !is_allowed_origin(origin) {
            return false;
        }
    }
    true
}

fn check_state_changing_headers(headers: &HeaderMap) -> bool {
    if !check_host_and_origin(headers) {
        return false;
    }
    if let Some(referer_val) = headers.get(header::REFERER) {
        let Ok(referer) = referer_val.to_str() else {
            return false;
        };
        if !is_allowed_referer(referer) {
            return false;
        }
    }
    if let Some(sfs_val) = headers.get("sec-fetch-site") {
        let Ok(sfs) = sfs_val.to_str() else {
            return false;
        };
        if !matches!(sfs, "same-origin" | "none") {
            return false;
        }
    }
    true
}

fn has_valid_session_cookie(state: &AppState, headers: &HeaderMap) -> bool {
    for hdr_val in headers.get_all(header::COOKIE) {
        let Ok(cookie_hdr) = hdr_val.to_str() else {
            continue;
        };
        for part in cookie_hdr.split(';') {
            let mut kv = part.trim().splitn(2, '=');
            if let (Some(k), Some(v)) = (kv.next(), kv.next())
                && k == SESSION_COOKIE_NAME
                && constant_time_eq(v.as_bytes(), state.session_token.as_bytes())
            {
                return true;
            }
        }
    }
    false
}

fn has_valid_session_token(state: &AppState, token: Option<&str>) -> bool {
    token.is_some_and(|tok| constant_time_eq(tok.as_bytes(), state.session_token.as_bytes()))
}

fn apply_ui_security_headers(resp: &mut Response) {
    let hdrs = resp.headers_mut();
    hdrs.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    hdrs.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    hdrs.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    hdrs.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    hdrs.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; font-src 'self' https://cdn.jsdelivr.net https://fonts.gstatic.com; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
        ),
    );
}

pub(crate) async fn wait_for_shutdown(mut rx: watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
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
        if constant_time_eq(tok.as_bytes(), state.session_token.as_bytes()) {
            let cookie = format!(
                "{SESSION_COOKIE_NAME}={}; Path=/; HttpOnly; SameSite=Strict",
                state.session_token
            );
            let mut resp = Html(DASHBOARD_HTML).into_response();
            if let Ok(hv) = HeaderValue::from_str(&cookie) {
                resp.headers_mut().insert(header::SET_COOKIE, hv);
            }
            apply_ui_security_headers(&mut resp);
            return resp;
        }
        return (StatusCode::FORBIDDEN, "Invalid dashboard token").into_response();
    }
    if has_valid_session_cookie(&state, &headers) {
        let mut resp = Html(DASHBOARD_HTML).into_response();
        apply_ui_security_headers(&mut resp);
        return resp;
    }
    let mut resp = (
        StatusCode::FORBIDDEN,
        Html("<h1>Session required</h1><p>Open the dashboard via Cheat Engine: <b>Plugins &rarr; MCP: Open Dashboard</b>.</p>"),
    )
        .into_response();
    apply_ui_security_headers(&mut resp);
    resp
}

async fn ui_status(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_host_and_origin(&headers) || !has_valid_session_cookie(&state, &headers) {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    let cfg = state.config.read().unwrap_or_else(|e| e.into_inner()).clone();
    let active_port = state.active_port();
    let (_, jobs_count) = state.jobs.list_jobs(0, 1);
    let (_, patches_count) = state.journal.list_patches(0, 1);
    let kb_game_id = state.kb.active_game_id(state.memory.as_ref());
    let ue_initialized = state
        .ue_context
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .is_some();
    let mono_attached = state
        .mono_attached
        .load(std::sync::atomic::Ordering::Acquire);
    let saved_log_files = state.list_saved_log_files().len();
    let (proc_meta, _, proc_log_files) = state.matching_saved_log_files_for_current_process();
    let process_log_files = proc_log_files.len();
    let fallback_reason = state
        .port_fallback_reason
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let last_error = state
        .last_server_error
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    Json(json!({
        "running": state.is_server_running(),
        "port": active_port,
        "configured_port": state.configured_port(),
        "port_fallback": state.port_is_fallback(),
        "port_fallback_reason": fallback_reason,
        "last_error": last_error,
        "discovery_file": state.discovery_path.display().to_string(),
        "request_count": state.request_count.load(std::sync::atomic::Ordering::Relaxed),
        "active_sse_clients": state.active_sse_clients.load(std::sync::atomic::Ordering::Relaxed),
        "mcp_url": format!("http://127.0.0.1:{active_port}/mcp"),
        "sse_url": format!("http://127.0.0.1:{active_port}/sse"),
        "health_url": format!("http://127.0.0.1:{active_port}/health"),
        "attached_pid": proc_meta.pid,
        "process_name": proc_meta.process_name,
        "exe_path": proc_meta.exe_path,
        "engine": proc_meta.engine,
        "anti_cheat": proc_meta.anti_cheat,
        "process": proc_meta,
        "is_64bit": state.memory.is_64bit(),
        "mono_attached": mono_attached,
        "ue_initialized": ue_initialized,
        "jobs_count": jobs_count,
        "patches_count": patches_count,
        "kb_game_id": kb_game_id,
        "logs_dir": state.logs_dir.display().to_string(),
        "saved_log_files": saved_log_files,
        "process_log_files": process_log_files,
        "version": crate::APP_VERSION,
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
    let cfg = state.config.read().unwrap_or_else(|e| e.into_inner()).clone();
    Json(cfg).into_response()
}

async fn ui_update_config(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(patch): Json<ConfigPatch>,
) -> Response {
    if !check_state_changing_headers(&headers) || !has_valid_session_cookie(&state, &headers) {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    if patch.port == Some(0) {
        return (StatusCode::BAD_REQUEST, "Port must be between 1 and 65535").into_response();
    }
    let updated = {
        let mut cfg = state.config.write().unwrap_or_else(|e| e.into_inner());
        if let Some(p) = patch.port {
            cfg.port = p;
        }
        if let Some(fb) = patch.auto_port_fallback {
            cfg.auto_port_fallback = fb;
        }
        if let Some(a) = patch.auto_start {
            cfg.auto_start = a;
        }
        if let Some(aa) = patch.auto_start_on_attach {
            cfg.auto_start_on_attach = aa;
        }
        if let Some(prof) = patch.profile {
            cfg.profile = prof;
        }
        if let Some(ts) = patch.toolset {
            cfg.toolset = ts;
        }
        if let Some(sh) = patch.allow_shell {
            cfg.allow_shell = sh;
        }
        if let Some(asl) = patch.auto_save_logs {
            cfg.auto_save_logs = asl;
        }
        if let Some(tok) = patch.auth_token {
            cfg.auth_token = tok.filter(|s| !s.is_empty());
        }
        cfg.clone()
    };
    if let Err(e) = updated.save(&state.config_path) {
        crate::log_line(&format!("[WARN] Failed to save config: {e}"));
    }
    let _ = state.ui_events.send(UiEvent::ConfigUpdated {
        profile: format!("{:?}", updated.profile).to_lowercase(),
        toolset: updated.toolset.clone(),
        allow_shell: updated.allow_shell,
        auto_save_logs: updated.auto_save_logs,
    });
    state.notify_tools_list_changed();
    Json(updated).into_response()
}

async fn ui_logs(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_host_and_origin(&headers) || !has_valid_session_cookie(&state, &headers) {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    let logs: Vec<_> = state
        .recent_logs
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .cloned()
        .collect();
    Json(logs).into_response()
}

async fn ui_logs_files(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_host_and_origin(&headers) || !has_valid_session_cookie(&state, &headers) {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    let auto_save = state
        .config
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .auto_save_logs;
    let files = state.list_saved_log_files();
    Json(json!({
        "logs_dir": state.logs_dir.display().to_string(),
        "auto_save_logs": auto_save,
        "files": files,
    }))
    .into_response()
}

async fn ui_logs_history(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_host_and_origin(&headers) || !has_valid_session_cookie(&state, &headers) {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    let state_clone = state.clone();
    let history = tokio::task::spawn_blocking(move || {
        state_clone.load_saved_logs_for_current_process(5000)
    })
    .await
    .unwrap_or_else(|_| state.load_saved_logs_for_current_process(5000));
    Json(history).into_response()
}

fn open_folder_in_explorer(dir: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let op: Vec<u16> = "explore\0".encode_utf16().collect();
    let target: Vec<u16> = format!("{}\0", dir.display()).encode_utf16().collect();
    let rc = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            op.as_ptr(),
            target.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    } as isize;
    if rc <= 32 {
        return Err(std::io::Error::other(format!(
            "ShellExecuteW failed with code {rc}"
        )));
    }
    Ok(())
}

async fn ui_logs_open_folder(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_state_changing_headers(&headers) || !has_valid_session_cookie(&state, &headers) {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    let dir = state.logs_dir.clone();
    match open_folder_in_explorer(&dir) {
        Ok(()) => Json(json!({
            "success": true,
            "logs_dir": dir.display().to_string(),
        }))
        .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "success": false,
                "error": format!("Failed to open logs folder: {e}"),
                "logs_dir": dir.display().to_string(),
            })),
        )
            .into_response(),
    }
}

async fn ui_events(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<UiQuery>,
) -> Response {
    if !check_host_and_origin(&headers)
        || (!has_valid_session_cookie(&state, &headers)
            && !has_valid_session_token(&state, q.token.as_deref()))
    {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    let rx = state.ui_events.subscribe();
    let shutdown_rx = state.shutdown_tx.subscribe();
    let initial = tokio_stream::once(Ok::<Event, Infallible>(
        Event::default()
            .event("connected")
            .data(r#"{"type":"connected"}"#),
    ));
    let live = BroadcastStream::new(rx).filter_map(|msg| match msg {
        Ok(ev) => serde_json::to_string(&ev)
            .ok()
            .map(|data| Ok::<Event, Infallible>(Event::default().data(data))),
        Err(_) => None,
    });
    let stream = futures_util::StreamExt::take_until(
        initial.chain(live),
        wait_for_shutdown(shutdown_rx),
    );
    let mut resp = Sse::new(stream)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(10))
                .text("ping"),
        )
        .into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-transform"),
    );
    resp.headers_mut().insert(
        header::HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    resp
}

async fn ui_kb_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<KbQuery>,
) -> Response {
    if !check_host_and_origin(&headers) || !has_valid_session_cookie(&state, &headers) {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    let active = q
        .game_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| state.kb.active_game_id(state.memory.as_ref()));
    let games = state.kb.list_games();
    if q.format.as_deref() == Some("markdown") {
        return match state.kb.export_markdown(&active) {
            Ok(md) => Json(json!({ "game_id": active, "markdown": md })).into_response(),
            Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(e.to_json_value())).into_response(),
        };
    }
    match state.kb.load_game(&active) {
        Ok(data) => Json(json!({
            "active_game_id": active,
            "games": games,
            "kb": data,
        }))
        .into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(e.to_json_value())).into_response(),
    }
}

async fn ui_kb_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<KbUpdateBody>,
) -> Response {
    if !check_state_changing_headers(&headers) || !has_valid_session_cookie(&state, &headers) {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    let game_id = body
        .game_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| state.kb.active_game_id(state.memory.as_ref()));

    if let Some(mut full) = body.data {
        full.game_id = crate::kb::sanitize_game_id(&game_id);
        return match state.kb.save_game(&full) {
            Ok(()) => Json(json!({ "success": true, "kb": full })).into_response(),
            Err(e) => (StatusCode::BAD_REQUEST, Json(e.to_json_value())).into_response(),
        };
    }
    if let Some(note) = body.note {
        return match state.kb.save_note(&game_id, note) {
            Ok(saved) => Json(json!({ "success": true, "note": saved })).into_response(),
            Err(e) => (StatusCode::BAD_REQUEST, Json(e.to_json_value())).into_response(),
        };
    }
    (StatusCode::BAD_REQUEST, "Provide 'note' or 'data'").into_response()
}

async fn ui_jobs_get(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_host_and_origin(&headers) || !has_valid_session_cookie(&state, &headers) {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    let (jobs, total) = state.jobs.list_jobs(0, 100);
    Json(json!({ "total": total, "jobs": jobs })).into_response()
}

async fn ui_jobs_cancel(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<IdActionBody>,
) -> Response {
    if !check_state_changing_headers(&headers) || !has_valid_session_cookie(&state, &headers) {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    match state.jobs.cancel_job(&body.id) {
        Ok(job) => Json(json!({ "success": true, "job": job })).into_response(),
        Err(e) => (StatusCode::NOT_FOUND, Json(e.to_json_value())).into_response(),
    }
}

async fn ui_patches_get(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_host_and_origin(&headers) || !has_valid_session_cookie(&state, &headers) {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    let (patches, total) = state.journal.list_patches(0, 200);
    Json(json!({ "total": total, "patches": patches })).into_response()
}

async fn ui_patches_undo(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<IdActionBody>,
) -> Response {
    if !check_state_changing_headers(&headers) || !has_valid_session_cookie(&state, &headers) {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    match state.journal.undo_patch(&body.id, state.memory.as_ref()) {
        Ok(patch) => Json(json!({ "success": true, "patch": patch })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(e.to_json_value())).into_response(),
    }
}

async fn ui_patches_drop(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_state_changing_headers(&headers) || !has_valid_session_cookie(&state, &headers) {
        return (StatusCode::FORBIDDEN, "Forbidden").into_response();
    }
    match state.journal.drop_patches() {
        Ok(dropped) => Json(json!({ "success": true, "dropped": dropped })).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(e.to_json_value())).into_response(),
    }
}

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/ui", get(ui_index))
        .route("/ui/", get(ui_index))
        .route("/ui/api/status", get(ui_status))
        .route("/ui/api/config", get(ui_get_config).post(ui_update_config))
        .route("/ui/api/logs", get(ui_logs))
        .route("/ui/api/logs/files", get(ui_logs_files))
        .route("/ui/api/logs/history", get(ui_logs_history))
        .route("/ui/api/logs/open-folder", post(ui_logs_open_folder))
        .route("/ui/api/kb", get(ui_kb_get).post(ui_kb_post))
        .route("/ui/api/jobs", get(ui_jobs_get))
        .route("/ui/api/jobs/cancel", post(ui_jobs_cancel))
        .route("/ui/api/patches", get(ui_patches_get))
        .route("/ui/api/patches/undo", post(ui_patches_undo))
        .route("/ui/api/patches/drop", post(ui_patches_drop))
        .route("/ui/events", get(ui_events))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_host_and_origin_validation_blocks_bypasses() {
        assert!(is_allowed_host("127.0.0.1"));
        assert!(is_allowed_host("127.0.0.1:8765"));
        assert!(is_allowed_host("localhost:8765"));
        assert!(is_allowed_host("LOCALHOST"));
        assert!(is_allowed_host("[::1]"));
        assert!(is_allowed_host("[::1]:8765"));

        // Bypass attempts must be rejected
        assert!(!is_allowed_host(""));
        assert!(!is_allowed_host("127.0.0.1.evil.com"));
        assert!(!is_allowed_host("127.0.0.1:80@evil.com"));
        assert!(!is_allowed_host("127.0.0.1:99999"));
        assert!(!is_allowed_host("127.0.0.1:8765:extra"));
        assert!(!is_allowed_host("[::1]evil.com"));
        assert!(!is_allowed_host("[::1]:notaport"));

        assert!(is_allowed_origin("http://127.0.0.1:8765"));
        assert!(is_allowed_origin("https://localhost:8765"));
        assert!(!is_allowed_origin("http://127.0.0.1:80@evil.com"));
        assert!(!is_allowed_origin("http://127.0.0.1:8765/path"));
        assert!(!is_allowed_origin("null"));

        // Missing Host header must be rejected
        let empty = HeaderMap::new();
        assert!(!check_host_and_origin(&empty));
    }
}
