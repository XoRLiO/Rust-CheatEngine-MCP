use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use rust_ce_mcp::ce_sdk::memory_backend::MockMemoryBackend;
use rust_ce_mcp::config::{Config, Profile};
use rust_ce_mcp::lua_bridge::MockLuaExecutor;
use rust_ce_mcp::mcp::ToolRegistry;
use rust_ce_mcp::mcp::http::build_router;
use rust_ce_mcp::state::AppState;
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

fn test_app(profile: Profile, allow_shell: bool) -> (Arc<AppState>, axum::Router) {
    let cfg = Config {
        port: 8765,
        auto_start: true,
        profile,
        toolset: vec!["all".to_string()],
        allow_shell,
        auth_token: None,
    };
    let mem = Arc::new(MockMemoryBackend::new(Some(1234), true));
    mem.seed(0x1000, &[0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04]);
    let lua = Arc::new(MockLuaExecutor::new());
    let path = std::env::temp_dir()
        .join(format!("ce_mcp_int_{}", uuid::Uuid::new_v4()))
        .join("config.json");
    let state = AppState::new(cfg, path, mem, lua);
    let registry = Arc::new(ToolRegistry::build_milestone1());
    let router = build_router(state.clone(), registry);
    (state, router)
}

async fn send_json(
    router: axum::Router,
    uri: &str,
    payload: Value,
) -> (StatusCode, Value, axum::http::HeaderMap) {
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::HOST, "127.0.0.1:8765")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(payload.to_string()))
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val, headers)
}

#[tokio::test]
async fn test_mcp_initialize_and_tools_list_slim_schema() {
    let (_state, router) = test_app(Profile::Full, false);

    let (status, init_resp, headers) = send_json(
        router.clone(),
        "/mcp",
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "clientInfo": { "name": "test-client", "version": "1.0" },
                "capabilities": {}
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(init_resp["jsonrpc"], "2.0");
    assert_eq!(init_resp["id"], 1);
    assert!(headers.contains_key("mcp-session-id"));

    let (status, list_resp, _) = send_json(
        router,
        "/mcp",
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let tools = list_resp["result"]["tools"].as_array().expect("tools array");
    assert!(!tools.is_empty());
    for tool in tools {
        assert!(tool.get("outputSchema").is_none(), "slim schema must omit outputSchema");
        assert!(tool.get("inputSchema").is_some());
    }
}

#[tokio::test]
async fn test_policy_blocks_patch_in_readonly_and_blocks_shell_by_default() {
    // 1. allow_shell = false denies run_command even in full profile
    let (_state, full_router) = test_app(Profile::Full, false);
    let (status, resp, _) = send_json(
        full_router,
        "/mcp",
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "run_command",
                "arguments": { "command": "echo hi" }
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(resp["result"]["isError"], true);
    let text = resp["result"]["content"][0]["text"].as_str().unwrap();
    let inner: Value = serde_json::from_str(text).unwrap();
    assert_eq!(inner["error_code"], "PERMISSION_DENIED");

    // 2. readonly denies write_memory with PERMISSION_DENIED
    let (_state, ro_router) = test_app(Profile::Readonly, false);
    let (status, resp, _) = send_json(
        ro_router,
        "/mcp",
        json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "write_memory",
                "arguments": { "address": "0x1000", "hex": "90 90" }
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(resp["result"]["isError"], true);
    let text = resp["result"]["content"][0]["text"].as_str().unwrap();
    let inner: Value = serde_json::from_str(text).unwrap();
    assert_eq!(inner["error_code"], "PERMISSION_DENIED");
}

#[tokio::test]
async fn test_web_ui_rejects_csrf_foreign_origin_and_missing_cookie() {
    let (state, router) = test_app(Profile::Full, false);

    // Foreign Origin must be rejected with 403
    let req_evil = Request::builder()
        .method("POST")
        .uri("/ui/api/config")
        .header(header::HOST, "127.0.0.1:8765")
        .header(header::ORIGIN, "https://evil.example")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"allow_shell":true}"#))
        .unwrap();
    let resp_evil = router.clone().oneshot(req_evil).await.unwrap();
    assert_eq!(resp_evil.status(), StatusCode::FORBIDDEN);

    // DNS-rebinding foreign Host must be rejected with 403
    let req_host = Request::builder()
        .method("POST")
        .uri("/ui/api/config")
        .header(header::HOST, "attacker.example:8765")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"allow_shell":true}"#))
        .unwrap();
    let resp_host = router.clone().oneshot(req_host).await.unwrap();
    assert_eq!(resp_host.status(), StatusCode::FORBIDDEN);

    // Missing session cookie must be rejected with 403
    let req_no_cookie = Request::builder()
        .method("POST")
        .uri("/ui/api/config")
        .header(header::HOST, "127.0.0.1:8765")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"profile":"analysis"}"#))
        .unwrap();
    let resp_no_cookie = router.clone().oneshot(req_no_cookie).await.unwrap();
    assert_eq!(resp_no_cookie.status(), StatusCode::FORBIDDEN);

    // Opening /ui?token=<session_token> mints HttpOnly; SameSite=Strict cookie
    let req_ui = Request::builder()
        .method("GET")
        .uri(format!("/ui?token={}", state.session_token))
        .header(header::HOST, "127.0.0.1:8765")
        .body(Body::empty())
        .unwrap();
    let resp_ui = router.clone().oneshot(req_ui).await.unwrap();
    assert_eq!(resp_ui.status(), StatusCode::OK);
    let set_cookie = resp_ui
        .headers()
        .get(header::SET_COOKIE)
        .expect("Set-Cookie header")
        .to_str()
        .unwrap()
        .to_string();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    let cookie_pair = set_cookie.split(';').next().unwrap();

    // Authenticated POST /ui/api/config succeeds
    let req_ok = Request::builder()
        .method("POST")
        .uri("/ui/api/config")
        .header(header::HOST, "127.0.0.1:8765")
        .header(header::ORIGIN, "http://127.0.0.1:8765")
        .header(header::COOKIE, cookie_pair)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"profile":"analysis","allow_shell":false}"#))
        .unwrap();
    let resp_ok = router.oneshot(req_ok).await.unwrap();
    assert_eq!(resp_ok.status(), StatusCode::OK);
    assert_eq!(state.config.read().unwrap().profile, Profile::Analysis);
}

#[tokio::test]
async fn test_batch_commands_executes_multiple_tools_in_one_call() {
    let (_state, router) = test_app(Profile::Full, false);
    let (status, resp, _) = send_json(
        router,
        "/mcp",
        json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": "batch_commands",
                "arguments": {
                    "commands": [
                        { "tool": "ping", "arguments": {} },
                        { "tool": "read_memory", "arguments": { "address": "0x1000", "size": 4 } }
                    ]
                }
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(resp["result"]["isError"], false);
    let text = resp["result"]["content"][0]["text"].as_str().unwrap();
    let inner: Value = serde_json::from_str(text).unwrap();
    let results = inner["results"].as_array().expect("results array");
    assert_eq!(results.len(), 2);
    assert_eq!(results[0]["success"], true);
    assert_eq!(results[1]["success"], true);
    assert_eq!(results[1]["hex"], "DE AD BE EF");
}
