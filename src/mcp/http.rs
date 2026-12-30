use crate::mcp::{ToolRegistry, handle_jsonrpc_message};
use crate::state::AppState;
use crate::web_ui;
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
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::{BroadcastStream, ReceiverStream};

#[derive(Clone)]
pub struct HttpCtx {
    pub state: Arc<AppState>,
    pub registry: Arc<ToolRegistry>,
    pub sse_sessions: Arc<Mutex<HashMap<String, mpsc::Sender<String>>>>,
}

#[derive(Deserialize)]
struct SseMessageQuery {
    #[serde(rename = "sessionId")]
    session_id: String,
}

fn check_bearer_auth(state: &AppState, headers: &HeaderMap) -> bool {
    let token = state.config.read().unwrap().auth_token.clone();
    let Some(expected) = token.filter(|s| !s.is_empty()) else {
        return true;
    };
    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));
    provided == Some(expected.as_str())
}

async fn mcp_post(
    State(ctx): State<HttpCtx>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Response {
    if !check_bearer_auth(&ctx.state, &headers) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }
    let session_id = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(String::from)
        .unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string());

    let Some(resp_val) = handle_jsonrpc_message(ctx.state, ctx.registry, payload).await else {
        return StatusCode::ACCEPTED.into_response();
    };

    let mut resp = Json(resp_val).into_response();
    if let Ok(hv) = HeaderValue::from_str(&session_id) {
        resp.headers_mut().insert("mcp-session-id", hv);
    }
    resp
}

async fn mcp_get_sse(
    State(ctx): State<HttpCtx>,
    headers: HeaderMap,
) -> Response {
    if !check_bearer_auth(&ctx.state, &headers) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }
    let rx = ctx.state.mcp_notifications.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|msg| match msg {
        Ok(data) => Some(Ok::<Event, Infallible>(Event::default().data(data))),
        Err(_) => None,
    });
    Sse::new(stream).keep_alive(KeepAlive::default()).into_response()
}

async fn mcp_delete() -> StatusCode {
    StatusCode::NO_CONTENT
}

async fn legacy_sse(
    State(ctx): State<HttpCtx>,
    headers: HeaderMap,
) -> Response {
    if !check_bearer_auth(&ctx.state, &headers) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }
    let session_id = uuid::Uuid::new_v4().simple().to_string();
    let (tx, rx) = mpsc::channel::<String>(64);
    ctx.sse_sessions.lock().unwrap().insert(session_id.clone(), tx);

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

    let merged: std::pin::Pin<Box<dyn Stream<Item = Result<Event, Infallible>> + Send>> =
        Box::pin(endpoint_event.chain(tokio_stream::StreamExt::merge(session_stream, notif_stream)));
    Sse::new(merged).keep_alive(KeepAlive::default()).into_response()
}

async fn legacy_messages(
    State(ctx): State<HttpCtx>,
    headers: HeaderMap,
    Query(q): Query<SseMessageQuery>,
    Json(payload): Json<Value>,
) -> Response {
    if !check_bearer_auth(&ctx.state, &headers) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }
    let tx = ctx.sse_sessions.lock().unwrap().get(&q.session_id).cloned();
    let Some(tx) = tx else {
        return (StatusCode::NOT_FOUND, "Unknown SSE sessionId").into_response();
    };
    if let Some(resp_val) = handle_jsonrpc_message(ctx.state, ctx.registry, payload).await {
        let _ = tx.send(resp_val.to_string()).await;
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
