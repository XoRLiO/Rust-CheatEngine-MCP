use crate::mcp::{MCP_PROTOCOL_VERSION, ToolRegistry, handle_jsonrpc_payload};
use crate::state::AppState;
use crate::web_ui::{self, check_host_and_origin, constant_time_eq, wait_for_shutdown};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::stream::Stream;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::{BroadcastStream, ReceiverStream};

static HDR_SERVER_ID: HeaderName = HeaderName::from_static("x-ce-mcp-server");
static HDR_PROTOCOL_VER: HeaderName = HeaderName::from_static("mcp-protocol-version");
static HDR_SESSION_ID: HeaderName = HeaderName::from_static("mcp-session-id");

fn attach_mcp_headers(resp: &mut Response, session_id: Option<&str>) {
    let hdrs = resp.headers_mut();
    hdrs.insert(
        HDR_SERVER_ID.clone(),
        HeaderValue::from_static("Rust-CheatEngine-MCP"),
    );
    hdrs.insert(
        HDR_PROTOCOL_VER.clone(),
        HeaderValue::from_static(MCP_PROTOCOL_VERSION),
    );
    if let Some(sid) = session_id
        && let Ok(hv) = HeaderValue::from_str(sid)
    {
        hdrs.insert(HDR_SESSION_ID.clone(), hv);
    }
}

/// RAII counter tracking live SSE client connections for CE status tooltip / health endpoint.
struct SseClientGuard<S> {
    inner: Pin<Box<S>>,
    counter: Arc<SseCounterHandle>,
}

struct SseCounterHandle {
    state: Arc<AppState>,
    session_cleanup: Option<(String, Arc<Mutex<HashMap<String, mpsc::Sender<String>>>>)>,
}

impl Drop for SseCounterHandle {
    fn drop(&mut self) {
        self.state.active_sse_clients.fetch_sub(1, Ordering::Relaxed);
        if let Some((sid, sessions)) = &self.session_cleanup {
            sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(sid);
        }
    }
}

impl<S: Stream<Item = Result<Event, Infallible>>> Stream for SseClientGuard<S> {
    type Item = Result<Event, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let _ = &self.counter;
        self.inner.as_mut().poll_next(cx)
    }
}

#[derive(Clone)]
pub struct HttpCtx {
    pub state: Arc<AppState>,
    pub registry: Arc<ToolRegistry>,
    pub sse_sessions: Arc<Mutex<HashMap<String, mpsc::Sender<String>>>>,
}

#[derive(Deserialize, Default)]
struct McpQuery {
    toolset: Option<String>,
}

#[derive(Deserialize)]
struct SseMessageQuery {
    #[serde(rename = "sessionId")]
    session_id: String,
    toolset: Option<String>,
}

fn parse_toolset_query(raw: Option<&str>) -> Option<Vec<String>> {
    let s = raw?.trim();
    if s.is_empty() {
        return None;
    }
    let items: Vec<String> = s
        .split(',')
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .collect();
    if items.is_empty() { None } else { Some(items) }
}

fn is_valid_session_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes().all(|b| (0x21..=0x7E).contains(&b))
}

fn check_bearer_auth(state: &AppState, headers: &HeaderMap) -> bool {
    let token = state
        .config
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .auth_token
        .clone();
    let Some(expected) = token.filter(|s| !s.is_empty()) else {
        return true;
    };
    let Some(provided) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
    else {
        return false;
    };
    constant_time_eq(provided.as_bytes(), expected.as_bytes())
}


async fn health_get(State(ctx): State<HttpCtx>, headers: HeaderMap) -> Response {
    if !check_host_and_origin(&headers) {
        return (StatusCode::FORBIDDEN, "Forbidden host/origin").into_response();
    }
    let mut resp = Json(ctx.state.health_snapshot()).into_response();
    attach_mcp_headers(&mut resp, None);
    resp
}

async fn mcp_post(
    State(ctx): State<HttpCtx>,
    headers: HeaderMap,
    Query(q): Query<McpQuery>,
    Json(payload): Json<Value>,
) -> Response {
    if !check_host_and_origin(&headers) {
        return (StatusCode::FORBIDDEN, "Forbidden host/origin").into_response();
    }
    if !check_bearer_auth(&ctx.state, &headers) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }
    ctx.state.record_http_activity();
    // Streamable HTTP is stateless across restarts: accept any valid or stale session ID
    // (or mint a fresh one) so agents recover immediately after CE or client restarts.
    let session_id = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .filter(|s| is_valid_session_id(s))
        .map(String::from)
        .unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string());

    let toolset_override = parse_toolset_query(q.toolset.as_deref());
    let Some(resp_val) =
        handle_jsonrpc_payload(ctx.state, ctx.registry, payload, toolset_override).await
    else {
        let mut resp = StatusCode::ACCEPTED.into_response();
        attach_mcp_headers(&mut resp, Some(&session_id));
        return resp;
    };

    let mut resp = Json(resp_val).into_response();
    attach_mcp_headers(&mut resp, Some(&session_id));
    resp
}

async fn mcp_get_sse(State(ctx): State<HttpCtx>, headers: HeaderMap) -> Response {
    if !check_host_and_origin(&headers) {
        return (StatusCode::FORBIDDEN, "Forbidden host/origin").into_response();
    }
    if !check_bearer_auth(&ctx.state, &headers) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }
    let session_id = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .filter(|s| is_valid_session_id(s))
        .map(String::from)
        .unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string());

    ctx.state.active_sse_clients.fetch_add(1, Ordering::Relaxed);
    let rx = ctx.state.mcp_notifications.subscribe();
    let shutdown_rx = ctx.state.shutdown_tx.subscribe();
    let stream = futures_util::StreamExt::take_until(
        BroadcastStream::new(rx).filter_map(|msg| match msg {
            Ok(data) => Some(Ok::<Event, Infallible>(Event::default().data(data))),
            Err(_) => None,
        }),
        wait_for_shutdown(shutdown_rx),
    );
    let guarded = SseClientGuard {
        inner: Box::pin(stream),
        counter: Arc::new(SseCounterHandle {
            state: ctx.state.clone(),
            session_cleanup: None,
        }),
    };
    let mut resp = Sse::new(guarded)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)).text("ping"))
        .into_response();
    attach_mcp_headers(&mut resp, Some(&session_id));
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-transform"),
    );
    resp.headers_mut().insert(
        HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    resp
}

async fn mcp_delete(State(ctx): State<HttpCtx>, headers: HeaderMap) -> Response {
    if !check_host_and_origin(&headers) {
        return (StatusCode::FORBIDDEN, "Forbidden host/origin").into_response();
    }
    if !check_bearer_auth(&ctx.state, &headers) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }
    let mut resp = StatusCode::NO_CONTENT.into_response();
    attach_mcp_headers(&mut resp, None);
    resp
}

async fn legacy_sse(State(ctx): State<HttpCtx>, headers: HeaderMap) -> Response {
    if !check_host_and_origin(&headers) {
        return (StatusCode::FORBIDDEN, "Forbidden host/origin").into_response();
    }
    if !check_bearer_auth(&ctx.state, &headers) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }
    let session_id = uuid::Uuid::new_v4().simple().to_string();
    let (tx, rx) = mpsc::channel::<String>(64);
    ctx.sse_sessions
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(session_id.clone(), tx);
    ctx.state.active_sse_clients.fetch_add(1, Ordering::Relaxed);

    let endpoint_event = tokio_stream::once(Ok::<Event, Infallible>(
        Event::default()
            .event("endpoint")
            .data(format!("/messages?sessionId={session_id}")),
    ));
    let session_stream = ReceiverStream::new(rx)
        .map(|data| Ok::<Event, Infallible>(Event::default().event("message").data(data)));
    let notif_stream = BroadcastStream::new(ctx.state.mcp_notifications.subscribe())
        .filter_map(|m| m.ok())
        .map(|data| Ok::<Event, Infallible>(Event::default().event("message").data(data)));
    let shutdown_rx = ctx.state.shutdown_tx.subscribe();

    let combined = futures_util::StreamExt::take_until(
        endpoint_event.chain(tokio_stream::StreamExt::merge(session_stream, notif_stream)),
        wait_for_shutdown(shutdown_rx),
    );

    let guarded = SseClientGuard {
        inner: Box::pin(combined),
        counter: Arc::new(SseCounterHandle {
            state: ctx.state.clone(),
            session_cleanup: Some((session_id.clone(), ctx.sse_sessions.clone())),
        }),
    };
    let mut resp = Sse::new(guarded)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)).text("ping"))
        .into_response();
    attach_mcp_headers(&mut resp, Some(&session_id));
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-transform"),
    );
    resp.headers_mut().insert(
        HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    resp
}

async fn legacy_messages(
    State(ctx): State<HttpCtx>,
    headers: HeaderMap,
    Query(q): Query<SseMessageQuery>,
    Json(payload): Json<Value>,
) -> Response {
    if !check_host_and_origin(&headers) {
        return (StatusCode::FORBIDDEN, "Forbidden host/origin").into_response();
    }
    if !check_bearer_auth(&ctx.state, &headers) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }
    ctx.state.record_http_activity();
    let tx = {
        let mut sessions = ctx.sse_sessions.lock().unwrap_or_else(|e| e.into_inner());
        match sessions.get(&q.session_id) {
            Some(tx) if !tx.is_closed() => Some(tx.clone()),
            Some(_) => {
                sessions.remove(&q.session_id);
                None
            }
            None => None,
        }
    };
    let Some(tx) = tx else {
        let mut resp = (
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": "Unknown SSE sessionId",
                "hint": "Reconnect to /sse to obtain a fresh sessionId, or switch client transport to stateless Streamable HTTP at /mcp.",
                "mcp_url": ctx.state.mcp_url(),
                "sse_url": ctx.state.sse_url(),
            })),
        )
            .into_response();
        attach_mcp_headers(&mut resp, None);
        return resp;
    };
    let toolset_override = parse_toolset_query(q.toolset.as_deref());
    if let Some(resp_val) =
        handle_jsonrpc_payload(ctx.state, ctx.registry, payload, toolset_override).await
        && tx.send(resp_val.to_string()).await.is_err()
    {
        ctx.sse_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&q.session_id);
        let mut resp = (StatusCode::GONE, "SSE session closed").into_response();
        attach_mcp_headers(&mut resp, None);
        return resp;
    }
    let mut resp = StatusCode::ACCEPTED.into_response();
    attach_mcp_headers(&mut resp, Some(&q.session_id));
    resp
}

pub fn build_router(state: Arc<AppState>, registry: Arc<ToolRegistry>) -> Router {
    let ctx = HttpCtx {
        state: state.clone(),
        registry,
        sse_sessions: Arc::new(Mutex::new(HashMap::new())),
    };
    let mcp_routes = Router::new()
        .route("/health", get(health_get))
        .route("/mcp", post(mcp_post).get(mcp_get_sse).delete(mcp_delete))
        .route("/sse", get(legacy_sse))
        .route("/messages", post(legacy_messages))
        .with_state(ctx);

    let ui_routes = web_ui::routes().with_state(state);
    mcp_routes.merge(ui_routes)
}
