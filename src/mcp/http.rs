use crate::mcp::{ToolRegistry, handle_jsonrpc_payload};
use crate::state::AppState;
use crate::web_ui::{self, check_host_and_origin, constant_time_eq, wait_for_shutdown};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::stream::Stream;
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::sync::mpsc;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::{BroadcastStream, ReceiverStream};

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

/// Ensures disconnected Legacy SSE sessions are removed from `sse_sessions` on drop.
struct SessionCleanupStream<S> {
    inner: Pin<Box<S>>,
    session_id: String,
    sessions: Arc<Mutex<HashMap<String, mpsc::Sender<String>>>>,
}

impl<S: Stream<Item = Result<Event, Infallible>>> Stream for SessionCleanupStream<S> {
    type Item = Result<Event, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.inner.as_mut().poll_next(cx)
    }
}

impl<S> Drop for SessionCleanupStream<S> {
    fn drop(&mut self) {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.session_id);
    }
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
        return StatusCode::ACCEPTED.into_response();
    };

    let mut resp = Json(resp_val).into_response();
    if let Ok(hv) = HeaderValue::from_str(&session_id) {
        resp.headers_mut().insert("mcp-session-id", hv);
    }
    resp
}

async fn mcp_get_sse(State(ctx): State<HttpCtx>, headers: HeaderMap) -> Response {
    if !check_host_and_origin(&headers) {
        return (StatusCode::FORBIDDEN, "Forbidden host/origin").into_response();
    }
    if !check_bearer_auth(&ctx.state, &headers) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }
    let rx = ctx.state.mcp_notifications.subscribe();
    let shutdown_rx = ctx.state.shutdown_tx.subscribe();
    let stream = futures_util::StreamExt::take_until(
        BroadcastStream::new(rx).filter_map(|msg| match msg {
            Ok(data) => Some(Ok::<Event, Infallible>(Event::default().data(data))),
            Err(_) => None,
        }),
        wait_for_shutdown(shutdown_rx),
    );
    Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response()
}

async fn mcp_delete(State(ctx): State<HttpCtx>, headers: HeaderMap) -> Response {
    if !check_host_and_origin(&headers) {
        return (StatusCode::FORBIDDEN, "Forbidden host/origin").into_response();
    }
    if !check_bearer_auth(&ctx.state, &headers) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }
    StatusCode::NO_CONTENT.into_response()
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

    let guarded = SessionCleanupStream {
        inner: Box::pin(combined),
        session_id,
        sessions: ctx.sse_sessions.clone(),
    };
    Sse::new(guarded)
        .keep_alive(KeepAlive::default())
        .into_response()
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
        return (StatusCode::NOT_FOUND, "Unknown SSE sessionId").into_response();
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
        return (StatusCode::GONE, "SSE session closed").into_response();
    }
    StatusCode::ACCEPTED.into_response()
}

pub fn build_router(state: Arc<AppState>, registry: Arc<ToolRegistry>) -> Router {
    let ctx = HttpCtx {
        state: state.clone(),
        registry,
        sse_sessions: Arc::new(Mutex::new(HashMap::new())),
    };
    let mcp_routes = Router::new()
        .route("/mcp", post(mcp_post).get(mcp_get_sse).delete(mcp_delete))
        .route("/sse", get(legacy_sse))
        .route("/messages", post(legacy_messages))
        .with_state(ctx);

    let ui_routes = web_ui::routes().with_state(state);
    mcp_routes.merge(ui_routes)
}
