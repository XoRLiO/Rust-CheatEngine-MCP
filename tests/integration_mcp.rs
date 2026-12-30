use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use RCE_MCP_Bridge_x64::ce_sdk::memory_backend::MockMemoryBackend;
use RCE_MCP_Bridge_x64::config::{Config, Profile};
use RCE_MCP_Bridge_x64::lua_bridge::MockLuaExecutor;
use RCE_MCP_Bridge_x64::mcp::http::build_router;
use RCE_MCP_Bridge_x64::state::AppState;
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

fn test_app(profile: Profile, allow_shell: bool) -> (Arc<AppState>, axum::Router) {
    let cfg = Config {
        port: 8765,
        auto_port_fallback: true,
        auto_start: true,
        auto_start_on_attach: true,
        profile,
        toolset: vec!["all".to_string()],
        allow_shell,
        auto_save_logs: true,
        auth_token: None,
    };
    let mem = Arc::new(MockMemoryBackend::new(Some(1234), true));
    mem.seed(0x1000, &[0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04]);
    let lua = Arc::new(MockLuaExecutor::new());
    let path = std::env::temp_dir()
        .join(format!("ce_mcp_int_{}", uuid::Uuid::new_v4()))
        .join("config.json");
    let state = AppState::new(cfg, path, mem, lua);
    let registry = Arc::new(RCE_MCP_Bridge_x64::tools::build_all_tools());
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

#[tokio::test]
async fn test_batch_commands_cannot_bypass_policy_or_allow_shell() {
    let (_state, full_no_shell) = test_app(Profile::Full, false);
    let (status, resp, _) = send_json(
        full_no_shell,
        "/mcp",
        json!({
            "jsonrpc": "2.0",
            "id": 100,
            "method": "tools/call",
            "params": {
                "name": "batch_commands",
                "arguments": {
                    "commands": [
                        { "tool": "run_command", "arguments": { "command": "echo pwned" } },
                        { "tool": "batch_commands", "arguments": { "commands": [] } }
                    ]
                }
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let inner: Value =
        serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let results = inner["results"].as_array().unwrap();
    assert_eq!(results[0]["error_code"], "PERMISSION_DENIED");
    assert_eq!(results[1]["error_code"], "INVALID_PARAMS");
}

#[tokio::test]
async fn test_mcp_rejects_dns_rebinding_foreign_origin_and_enforces_bearer() {
    let (state, router) = test_app(Profile::Full, false);

    // Foreign Host on /mcp must be rejected (DNS rebinding protection)
    let req_host = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::HOST, "rebind.evil.example:8765")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
        .unwrap();
    assert_eq!(
        router.clone().oneshot(req_host).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // Foreign Origin on /mcp must be rejected
    let req_origin = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::HOST, "127.0.0.1:8765")
        .header(header::ORIGIN, "https://evil.example")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
        .unwrap();
    assert_eq!(
        router.clone().oneshot(req_origin).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // Missing Host header must be rejected
    let req_no_host = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
        .unwrap();
    assert_eq!(
        router.clone().oneshot(req_no_host).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // Enable Bearer auth token and verify /mcp requires it
    state.config.write().unwrap().auth_token = Some("top-secret-token".to_string());
    let req_unauth = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::HOST, "127.0.0.1:8765")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
        .unwrap();
    assert_eq!(
        router.clone().oneshot(req_unauth).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    let req_auth = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::HOST, "127.0.0.1:8765")
        .header(header::AUTHORIZATION, "Bearer top-secret-token")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
        .unwrap();
    assert_eq!(
        router.oneshot(req_auth).await.unwrap().status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn test_mcp_toolset_query_pagination_and_jsonrpc_batch() {
    let (_state, router) = test_app(Profile::Full, false);

    // ?toolset=minimal filters tools/list for that request
    let (status, resp, _) = send_json(
        router.clone(),
        "/mcp?toolset=minimal",
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let tools = resp["result"]["tools"].as_array().unwrap();
    assert!(tools.iter().all(|t| t["name"] != "run_command" && t["name"] != "auto_identify_engine"));

    // Pagination via limit + cursor
    let (status, page1, _) = send_json(
        router.clone(),
        "/mcp",
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": { "limit": 2 } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page1["result"]["tools"].as_array().unwrap().len(), 2);
    let cursor = page1["result"]["nextCursor"].as_str().expect("nextCursor");

    let (status, page2, _) = send_json(
        router.clone(),
        "/mcp",
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": { "cursor": cursor, "limit": 2 } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page2["result"]["tools"].as_array().unwrap().len(), 2);

    // JSON-RPC 2.0 batch array
    let (status, batch_resp, _) = send_json(
        router.clone(),
        "/mcp",
        json!([
            { "jsonrpc": "2.0", "id": 10, "method": "ping" },
            { "jsonrpc": "2.0", "method": "notifications/initialized" },
            { "jsonrpc": "2.0", "id": 11, "method": "ping" }
        ]),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let arr = batch_resp.as_array().expect("batch array response");
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0]["id"], 10);
    assert_eq!(arr[1]["id"], 11);

    // read_memory with size 0 must return INVALID_PARAMS
    let (status, zero_resp, _) = send_json(
        router,
        "/mcp",
        json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": { "name": "read_memory", "arguments": { "address": "0x1000", "size": 0 } }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(zero_resp["result"]["isError"], true);
    let inner: Value =
        serde_json::from_str(zero_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(inner["error_code"], "INVALID_PARAMS");
}

#[tokio::test]
async fn test_web_ui_security_headers_port_validation_and_csrf_guards() {
    let (state, router) = test_app(Profile::Full, false);

    // Security headers on /ui
    let req_ui = Request::builder()
        .method("GET")
        .uri(format!("/ui?token={}", state.session_token))
        .header(header::HOST, "127.0.0.1:8765")
        .body(Body::empty())
        .unwrap();
    let resp_ui = router.clone().oneshot(req_ui).await.unwrap();
    assert_eq!(resp_ui.status(), StatusCode::OK);
    assert_eq!(resp_ui.headers().get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
    assert_eq!(resp_ui.headers().get(header::REFERRER_POLICY).unwrap(), "no-referrer");
    assert_eq!(resp_ui.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
    let cookie_pair = resp_ui
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // Cross-site Sec-Fetch-Site must be rejected even with valid cookie
    let req_sfs = Request::builder()
        .method("POST")
        .uri("/ui/api/config")
        .header(header::HOST, "127.0.0.1:8765")
        .header(header::COOKIE, &cookie_pair)
        .header("sec-fetch-site", "cross-site")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"allow_shell":true}"#))
        .unwrap();
    assert_eq!(
        router.clone().oneshot(req_sfs).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // Foreign Referer must be rejected
    let req_ref = Request::builder()
        .method("POST")
        .uri("/ui/api/config")
        .header(header::HOST, "127.0.0.1:8765")
        .header(header::COOKIE, &cookie_pair)
        .header(header::REFERER, "https://evil.example/page")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"allow_shell":true}"#))
        .unwrap();
    assert_eq!(
        router.clone().oneshot(req_ref).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // port = 0 must be rejected with 400 Bad Request
    let req_port0 = Request::builder()
        .method("POST")
        .uri("/ui/api/config")
        .header(header::HOST, "127.0.0.1:8765")
        .header(header::COOKIE, &cookie_pair)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"port":0}"#))
        .unwrap();
    assert_eq!(
        router.oneshot(req_port0).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn test_run_command_executes_when_allow_shell_enabled() {
    let (_state, router) = test_app(Profile::Full, true);
    let (status, resp, _) = send_json(
        router,
        "/mcp",
        json!({
            "jsonrpc": "2.0",
            "id": 200,
            "method": "tools/call",
            "params": {
                "name": "run_command",
                "arguments": { "command": "echo rust_ce_mcp_ok" }
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(resp["result"]["isError"], false);
    let inner: Value =
        serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(inner["success"], true);
    assert_eq!(inner["exit_code"], 0);
    assert!(inner["stdout"].as_str().unwrap().contains("rust_ce_mcp_ok"));
}

#[tokio::test]
async fn test_all_17_groups_registered_and_toolset_presets_filter_correctly() {
    use std::collections::BTreeSet;

    let reg = RCE_MCP_Bridge_x64::tools::build_all_tools();
    let expected_groups: BTreeSet<&str> = [
        "core",
        "memory",
        "scan",
        "analysis",
        "symbols",
        "structures",
        "table",
        "debug",
        "asm",
        "exec",
        "system",
        "gui",
        "kernel",
        "mono",
        "unreal",
        "kb",
        "native_re",
    ]
    .into_iter()
    .collect();

    let mut actual_groups = BTreeSet::new();
    let mut seen_names = BTreeSet::new();
    for t in reg.all() {
        assert!(
            seen_names.insert(t.name),
            "Duplicate tool name registered: {}",
            t.name
        );
        actual_groups.insert(t.group);
    }
    assert_eq!(actual_groups, expected_groups);

    // Preset checks
    let all_tools = reg.visible_tools(&["all".into()]);
    assert_eq!(all_tools.len(), reg.all().len());

    let minimal_tools = reg.visible_tools(&["minimal".into()]);
    assert!(
        minimal_tools.len() <= 30,
        "minimal toolset must stay <= 30 tools, got {}",
        minimal_tools.len()
    );
    assert!(minimal_tools.iter().any(|t| t["name"] == "ping"));
    assert!(minimal_tools.iter().any(|t| t["name"] == "read_memory"));
    assert!(minimal_tools.iter().any(|t| t["name"] == "evaluate_lua"));

    let unity_tools = reg.visible_tools(&["unity".into()]);
    assert!(unity_tools.iter().any(|t| t["name"] == "mono_attach"));
    assert!(unity_tools.iter().any(|t| t["name"] == "kb_get_summary"));
    assert!(unity_tools.iter().any(|t| t["name"] == "smart_struct_probe"));
    assert!(!unity_tools.iter().any(|t| t["name"] == "ue_detect"));

    let unreal_tools = reg.visible_tools(&["unreal".into()]);
    assert!(unreal_tools.iter().any(|t| t["name"] == "ue_detect"));
    assert!(unreal_tools.iter().any(|t| t["name"] == "kb_get_summary"));
    assert!(unreal_tools.iter().any(|t| t["name"] == "smart_struct_probe"));
    assert!(!unreal_tools.iter().any(|t| t["name"] == "mono_attach"));
}

#[tokio::test]
async fn test_web_ui_kb_jobs_and_patches_api_endpoints() {
    let (state, router) = test_app(Profile::Full, false);

    // Authenticate session cookie via /ui?token=...
    let req_ui = Request::builder()
        .method("GET")
        .uri(format!("/ui?token={}", state.session_token))
        .header(header::HOST, "127.0.0.1:8765")
        .body(Body::empty())
        .unwrap();
    let resp_ui = router.clone().oneshot(req_ui).await.unwrap();
    assert_eq!(resp_ui.status(), StatusCode::OK);
    let cookie = resp_ui
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    for path in ["/ui/api/kb", "/ui/api/jobs", "/ui/api/patches"] {
        let req = Request::builder()
            .method("GET")
            .uri(path)
            .header(header::HOST, "127.0.0.1:8765")
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "GET {path} must return 200 OK");
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let val: Value = serde_json::from_slice(&body).expect("valid JSON");
        assert!(val.is_object(), "GET {path} must return JSON object");
    }
}

#[tokio::test]
async fn test_ui_events_sse_flushes_connected_event_and_streams_tool_calls() {
    let (state, router) = test_app(Profile::Full, false);

    // Connect via ?token= fallback (mirrors browser EventSource with token)
    let req_sse = Request::builder()
        .method("GET")
        .uri(format!("/ui/events?token={}", state.session_token))
        .header(header::HOST, "127.0.0.1:8765")
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req_sse).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-cache, no-transform"
    );
    assert_eq!(resp.headers().get("x-accel-buffering").unwrap(), "no");

    let mut body = resp.into_body();
    // First SSE frame must arrive immediately without waiting for keep-alive
    let first_frame = tokio::time::timeout(std::time::Duration::from_secs(2), body.frame())
        .await
        .expect("initial SSE frame must flush immediately")
        .expect("stream yielded item")
        .expect("valid body frame");
    let first_text = String::from_utf8_lossy(first_frame.data_ref().unwrap());
    assert!(first_text.contains("event: connected"));
    assert!(first_text.contains(r#"{"type":"connected"}"#));

    // Trigger a tool call and verify live SSE delivery with monotonic log id
    let (status, _, _) = send_json(
        router,
        "/mcp",
        json!({
            "jsonrpc": "2.0",
            "id": 77,
            "method": "tools/call",
            "params": { "name": "ping", "arguments": {} }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let second_frame = tokio::time::timeout(std::time::Duration::from_secs(2), body.frame())
        .await
        .expect("tool_call SSE event must arrive immediately")
        .expect("stream yielded tool_call")
        .expect("valid body frame");
    let second_text = String::from_utf8_lossy(second_frame.data_ref().unwrap());
    assert!(second_text.contains(r#""type":"tool_call""#));
    assert!(second_text.contains(r#""tool":"ping""#));
    assert!(second_text.contains(r#""id":1"#));
}

#[tokio::test]
async fn test_inject_dll_missing_file_returns_not_found() {
    let (_state, router) = test_app(Profile::Full, false);
    let (status, resp, _) = send_json(
        router,
        "/mcp",
        json!({
            "jsonrpc": "2.0",
            "id": 301,
            "method": "tools/call",
            "params": {
                "name": "inject_dll",
                "arguments": { "path": "C:\\nonexistent_path_12345\\missing.dll" }
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(resp["result"]["isError"], true);
    let inner: Value =
        serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(inner["error_code"], "NOT_FOUND");
}

#[tokio::test]
async fn test_auto_save_audit_logs_persist_every_tool_call_and_list_files() {
    let (state, router) = test_app(Profile::Full, false);

    // Call two MCP tools — both must be automatically persisted to daily JSONL log file
    for id in [401, 402] {
        let (status, _, _) = send_json(
            router.clone(),
            "/mcp",
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {
                    "name": "read_memory",
                    "arguments": { "address": "0x1000", "size": 4 }
                }
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    let files = state.list_saved_log_files();
    assert_eq!(files.len(), 1, "per-process daily JSONL log must be created");
    assert!(files[0].name.starts_with("pid_1234_"));
    assert!(files[0].name.ends_with(".jsonl"));

    let raw = std::fs::read_to_string(state.logs_dir.join(&files[0].name)).unwrap();
    let lines: Vec<Value> = raw
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid JSONL line"))
        .collect();
    assert_eq!(lines.len(), 3, "session_header + 2 tool_call lines expected");
    assert_eq!(lines[0]["record_type"], "session_header");
    assert_eq!(lines[0]["process"]["pid"], 1234);
    assert_eq!(lines[0]["process"]["arch"], "x64");
    assert_eq!(lines[1]["record_type"], "tool_call");
    assert_eq!(lines[1]["tool"], "read_memory");
    assert_eq!(lines[1]["arguments"]["address"], "0x1000");
    assert_eq!(lines[1]["result"]["size"], 4);
    assert!(lines[1]["summary"].as_str().is_some_and(|s| !s.is_empty()));
    assert_eq!(lines[1]["ok"], true);
    assert_eq!(lines[2]["id"], 2);

    // Authenticate dashboard cookie and verify /ui/api/logs/files returns the saved file
    let req_ui = Request::builder()
        .method("GET")
        .uri(format!("/ui?token={}", state.session_token))
        .header(header::HOST, "127.0.0.1:8765")
        .body(Body::empty())
        .unwrap();
    let resp_ui = router.clone().oneshot(req_ui).await.unwrap();
    let cookie = resp_ui
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    let req_files = Request::builder()
        .method("GET")
        .uri("/ui/api/logs/files")
        .header(header::HOST, "127.0.0.1:8765")
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    let resp_files = router.clone().oneshot(req_files).await.unwrap();
    assert_eq!(resp_files.status(), StatusCode::OK);
    let body = resp_files.into_body().collect().await.unwrap().to_bytes();
    let val: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(val["auto_save_logs"], true);
    assert_eq!(val["files"].as_array().unwrap().len(), 1);

    // Seed an earlier day's log for the same process + unrelated game & prefix-colliding PID logs
    std::fs::write(
        state.logs_dir.join("pid_1234_2025-01-01.jsonl"),
        concat!(
            r#"{"record_type":"session_header","timestamp_ms":1735689600000,"time_utc":"2025-01-01T00:00:00.000Z","server":"Rust-CheatEngine-MCP","version":"1.0.0","process":{"pid":1234,"arch":"x64","engine":"Native","recommended_toolset":"all","module_count":0,"kb_game_id":"default_game"}}"#,
            "\n",
            r#"{"record_type":"tool_call","id":1,"timestamp_ms":1735689601000,"time_utc":"2025-01-01T00:00:01.000Z","pid":1234,"tool":"ping","summary":"PID 1234","duration_ms":2,"ok":true}"#,
            "\n"
        ),
    )
    .unwrap();
    std::fs::write(
        state.logs_dir.join("other_game_2025-01-01.jsonl"),
        r#"{"record_type":"tool_call","id":1,"timestamp_ms":1735689602000,"time_utc":"2025-01-01T00:00:02.000Z","pid":9999,"tool":"other_tool","duration_ms":1,"ok":true}"#,
    )
    .unwrap();
    std::fs::write(
        state.logs_dir.join("pid_12345_2025-01-01.jsonl"),
        r#"{"record_type":"tool_call","id":1,"timestamp_ms":1735689603000,"time_utc":"2025-01-01T00:00:03.000Z","pid":12345,"tool":"wrong_pid_tool","duration_ms":1,"ok":true}"#,
    )
    .unwrap();

    // Verify /ui/api/logs/history returns ONLY logs for current process across all dates
    let req_hist = Request::builder()
        .method("GET")
        .uri("/ui/api/logs/history")
        .header(header::HOST, "127.0.0.1:8765")
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    let resp_hist = router.oneshot(req_hist).await.unwrap();
    assert_eq!(resp_hist.status(), StatusCode::OK);
    let hist_body = resp_hist.into_body().collect().await.unwrap().to_bytes();
    let hist: Value = serde_json::from_slice(&hist_body).unwrap();
    assert_eq!(hist["process_slug"], "pid_1234");
    assert_eq!(hist["files"].as_array().unwrap().len(), 2);
    assert_eq!(hist["total_found"], 3);
    assert_eq!(hist["truncated"], false);
    let logs = hist["logs"].as_array().unwrap();
    assert_eq!(logs.len(), 3);
    assert_eq!(logs[0]["tool"], "ping");
    assert_eq!(logs[1]["tool"], "read_memory");
    assert_eq!(logs[2]["tool"], "read_memory");
}

#[tokio::test]
async fn test_generate_code_injection_falls_back_to_native_aob_on_ce_error_marker() {
    let (state, router) = test_app(Profile::Full, false);
    // Seed valid x64 instructions at 0x1000
    // movaps [rsp+70h], xmm7; nop; ret
    let sig = [0x0F, 0x29, 0x7C, 0x24, 0x70, 0x90, 0xC3];
    // Directly verify generate_code_injection_script falls back when MockLuaExecutor doesn't handle it
    // (or returns ERROR:) by writing those bytes at 0x1000
    state.memory.write_bytes(0x1000, &sig).unwrap();

    let (status, resp, _) = send_json(
        router,
        "/mcp",
        json!({
            "jsonrpc": "2.0",
            "id": 501,
            "method": "tools/call",
            "params": {
                "name": "generate_code_injection_script",
                "arguments": { "address": "0x1000", "aob": true, "symbol_name": "INJECT_TEST" }
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(resp["result"]["isError"], false);
    let inner: Value =
        serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(inner["success"], true);
    assert_eq!(inner["fallback"], "native_rust_aob");
    let script = inner["script"].as_str().unwrap();
    assert!(script.contains("aobscan(INJECT_TEST,0F 29 7C 24 70"));
    assert!(script.contains("db 0F 29 7C 24 70"));
    assert!(!script.contains("ERROR:"));
}

#[tokio::test]
async fn test_health_endpoint_discovery_file_and_stale_session_recovery() {
    let (state, router) = test_app(Profile::Full, false);
    *state.server_running.write().unwrap() = true;
    state.bound_port.store(8766, std::sync::atomic::Ordering::Release);
    state.set_port_fallback_reason(Some("Preferred port 8765 busy".to_string()));
    state.write_discovery_file();

    // 1. Discovery file contains fallback port and exact URLs
    let disc_raw = std::fs::read_to_string(&state.discovery_path).expect("server.json written");
    let disc: Value = serde_json::from_str(&disc_raw).unwrap();
    assert_eq!(disc["server"], "Rust-CheatEngine-MCP");
    assert_eq!(disc["running"], true);
    assert_eq!(disc["port"], 8766);
    assert_eq!(disc["configured_port"], 8765);
    assert_eq!(disc["port_fallback"], true);
    assert_eq!(disc["mcp_url"], "http://127.0.0.1:8766/mcp");

    // 2. GET /health returns identity without auth token and sets server header
    let req_health = Request::builder()
        .method("GET")
        .uri("/health")
        .header(header::HOST, "127.0.0.1:8766")
        .body(Body::empty())
        .unwrap();
    let resp_health = router.clone().oneshot(req_health).await.unwrap();
    assert_eq!(resp_health.status(), StatusCode::OK);
    assert_eq!(
        resp_health.headers().get("x-ce-mcp-server").and_then(|v| v.to_str().ok()),
        Some("Rust-CheatEngine-MCP")
    );
    let health_bytes = resp_health.into_body().collect().await.unwrap().to_bytes();
    let health: Value = serde_json::from_slice(&health_bytes).unwrap();
    assert_eq!(health["ok"], true);
    assert_eq!(health["port_fallback"], true);
    assert_eq!(health["port"], 8766);

    // 3. POST /mcp with a stale mcp-session-id recovers seamlessly instead of rejecting
    let req_stale = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::HOST, "127.0.0.1:8766")
        .header(header::CONTENT_TYPE, "application/json")
        .header("mcp-session-id", "stale-session-from-before-restart")
        .body(Body::from(json!({ "jsonrpc": "2.0", "id": 77, "method": "ping" }).to_string()))
        .unwrap();
    let resp_stale = router.clone().oneshot(req_stale).await.unwrap();
    assert_eq!(resp_stale.status(), StatusCode::OK);
    assert_eq!(
        resp_stale.headers().get("mcp-session-id").and_then(|v| v.to_str().ok()),
        Some("stale-session-from-before-restart")
    );
    assert!(state.request_count.load(std::sync::atomic::Ordering::Relaxed) >= 1);

    // 4. POST /messages with an expired legacy SSE sessionId returns 404 with clear reconnect hint
    let req_expired = Request::builder()
        .method("POST")
        .uri("/messages?sessionId=expired-id")
        .header(header::HOST, "127.0.0.1:8766")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "jsonrpc": "2.0", "id": 78, "method": "ping" }).to_string()))
        .unwrap();
    let resp_expired = router.oneshot(req_expired).await.unwrap();
    assert_eq!(resp_expired.status(), StatusCode::NOT_FOUND);
    let exp_bytes = resp_expired.into_body().collect().await.unwrap().to_bytes();
    let exp_val: Value = serde_json::from_slice(&exp_bytes).unwrap();
    assert_eq!(exp_val["error"], "Unknown SSE sessionId");
    assert!(exp_val["hint"].as_str().unwrap().contains("/mcp"));
}
