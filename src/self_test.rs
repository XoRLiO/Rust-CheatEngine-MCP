//! End-to-end loopback self-test for Rust-CheatEngine-MCP.
//! Verifies the exact HTTP + JSON-RPC + Lua bridge path used by AI MCP clients
//! without blocking Cheat Engine's main thread.

use crate::state::AppState;
use serde::Serialize;
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize)]
pub struct SelfTestCheck {
    pub name: String,
    pub ok: bool,
    pub latency_ms: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SelfTestReport {
    pub all_passed: bool,
    pub passed_count: usize,
    pub total_count: usize,
    pub running: bool,
    pub port: u16,
    pub configured_port: u16,
    pub port_fallback: bool,
    pub mcp_url: String,
    pub checks: Vec<SelfTestCheck>,
    pub report_text: String,
    pub agent_prompt: String,
}

struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn decode_chunked_body(raw: &str) -> String {
    let mut out = String::new();
    let mut rest = raw;
    loop {
        let Some((len_line, after_len)) = rest.split_once("\r\n") else {
            break;
        };
        let hex = len_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(hex, 16) else {
            break;
        };
        if chunk_len == 0 {
            break;
        }
        if after_len.len() < chunk_len {
            out.push_str(after_len);
            break;
        }
        out.push_str(&after_len[..chunk_len]);
        rest = after_len[chunk_len..].strip_prefix("\r\n").unwrap_or(&after_len[chunk_len..]);
    }
    out
}

fn http_loopback_request(
    port: u16,
    method: &str,
    path: &str,
    body: Option<&str>,
    auth_token: Option<&str>,
) -> Result<HttpResponse, String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(1500))
        .map_err(|e| format!("TCP connect to 127.0.0.1:{port} failed: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nAccept: application/json\r\n"
    );
    if let Some(tok) = auth_token.filter(|s| !s.is_empty()) {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    if let Some(b) = body {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n\r\n", b.len()));
        req.push_str(b);
    } else {
        req.push_str("\r\n");
    }

    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("TCP write failed: {e}"))?;

    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("TCP read failed: {e}"))?;
    let text = String::from_utf8_lossy(&raw);
    let Some((head, body_part)) = text.split_once("\r\n\r\n") else {
        return Err("Malformed HTTP response (missing header terminator)".to_string());
    };
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("Invalid HTTP status line: {status_line}"))?;

    let mut headers = Vec::new();
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
            headers.push((key, val));
        }
    }

    let decoded_body = if is_chunked {
        decode_chunked_body(body_part)
    } else {
        body_part.to_string()
    };

    Ok(HttpResponse {
        status,
        headers,
        body: decoded_body,
    })
}

pub fn build_agent_test_prompt(
    mcp_url: &str,
    auth_enabled: bool,
    attached_pid: Option<u32>,
    process_name: Option<&str>,
) -> String {
    let mut lines = vec![
        format!("Test my Rust-CheatEngine-MCP bridge at {mcp_url}:"),
        "1. Call `ping` and `bridge_status` on the cheatengine MCP server.".to_string(),
        "2. Report server version, active port, Lua bridge status, and attached process.".to_string(),
    ];
    if let Some(pid) = attached_pid {
        let target = process_name
            .map(|n| format!("{n} (PID {pid})"))
            .unwrap_or_else(|| format!("PID {pid}"));
        lines.push(format!(
            "3. Verify live inspection on {target} by calling `enum_modules` (limit 5) and `auto_identify_engine`."
        ));
    } else {
        lines.push(
            "3. Confirm the server responds cleanly while no process is attached (or call `get_process_list` with limit 5)."
                .to_string(),
        );
    }
    if auth_enabled {
        lines.push("Note: Bearer authentication is enabled in CE-MCP config.".to_string());
    }
    lines.join("\n")
}

/// Runs a complete 6-step end-to-end diagnostic against the live loopback MCP server.
/// Must be called off Cheat Engine's main thread because step 5 invokes the main-thread Lua bridge.
pub fn run_bridge_self_test(state: &AppState) -> SelfTestReport {
    let running = state.is_server_running();
    let port = state.active_port();
    let configured_port = state.configured_port();
    let port_fallback = state.port_is_fallback();
    let mcp_url = state.mcp_url();
    let auth_token = state
        .config
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .auth_token
        .clone();
    let auth_enabled = auth_token.as_deref().is_some_and(|s| !s.is_empty());
    let proc_meta = state.current_process_meta();

    let mut checks = Vec::with_capacity(6);

    // 1. Server runtime state
    if running {
        let detail = if port_fallback {
            format!(
                "Online on 127.0.0.1:{port} (fallback; configured port {configured_port} was busy)"
            )
        } else {
            format!("Online on 127.0.0.1:{port} (preferred port)")
        };
        checks.push(SelfTestCheck {
            name: "1. Server State".to_string(),
            ok: true,
            latency_ms: 0,
            detail,
        });
    } else {
        let last_err = state
            .last_server_error
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let detail = match last_err {
            Some(e) if !e.is_empty() => format!("Stopped (error: {e})"),
            _ if proc_meta.pid.is_none() => {
                "Standby — attach to a process or click Start MCP Server".to_string()
            }
            _ => "Stopped — click Start MCP Server to launch".to_string(),
        };
        checks.push(SelfTestCheck {
            name: "1. Server State".to_string(),
            ok: false,
            latency_ms: 0,
            detail,
        });
    }

    if running {
        // 2. Real TCP GET /health identity check
        let t = Instant::now();
        match http_loopback_request(port, "GET", "/health", None, None) {
            Ok(resp) => {
                let ms = t.elapsed().as_millis() as u64;
                let server_hdr = resp.header("x-ce-mcp-server").unwrap_or("");
                let json_ok = serde_json::from_str::<Value>(&resp.body)
                    .ok()
                    .and_then(|v| v.get("server").and_then(Value::as_str).map(String::from));
                let ok = resp.status == 200
                    && server_hdr == "Rust-CheatEngine-MCP"
                    && json_ok.as_deref() == Some("Rust-CheatEngine-MCP");
                let detail = if ok {
                    format!("200 OK • identity verified ({ms} ms)")
                } else {
                    format!(
                        "HTTP {} • X-CE-MCP-Server='{}' (another service may hold port {port})",
                        resp.status, server_hdr
                    )
                };
                checks.push(SelfTestCheck {
                    name: "2. HTTP /health".to_string(),
                    ok,
                    latency_ms: ms,
                    detail,
                });
            }
            Err(e) => checks.push(SelfTestCheck {
                name: "2. HTTP /health".to_string(),
                ok: false,
                latency_ms: t.elapsed().as_millis() as u64,
                detail: e,
            }),
        }

        // 3. Real MCP POST /mcp initialize handshake
        let t = Instant::now();
        let init_body = json!({
            "jsonrpc": "2.0",
            "id": 9001,
            "method": "initialize",
            "params": {
                "protocolVersion": crate::mcp::MCP_PROTOCOL_VERSION,
                "clientInfo": { "name": "ce-mcp-selftest", "version": env!("CARGO_PKG_VERSION") },
                "capabilities": {}
            }
        })
        .to_string();
        match http_loopback_request(port, "POST", "/mcp", Some(&init_body), auth_token.as_deref()) {
            Ok(resp) => {
                let ms = t.elapsed().as_millis() as u64;
                let sid = resp.header("mcp-session-id").unwrap_or("");
                let parsed = serde_json::from_str::<Value>(&resp.body).ok();
                let proto = parsed
                    .as_ref()
                    .and_then(|v| v["result"]["protocolVersion"].as_str())
                    .unwrap_or("");
                let ok = resp.status == 200 && !sid.is_empty() && !proto.is_empty();
                let detail = if ok {
                    format!("200 OK • protocol {proto} • session minted ({ms} ms)")
                } else {
                    format!("HTTP {} • invalid initialize response", resp.status)
                };
                checks.push(SelfTestCheck {
                    name: "3. MCP initialize".to_string(),
                    ok,
                    latency_ms: ms,
                    detail,
                });
            }
            Err(e) => checks.push(SelfTestCheck {
                name: "3. MCP initialize".to_string(),
                ok: false,
                latency_ms: t.elapsed().as_millis() as u64,
                detail: e,
            }),
        }

        // 4. Real MCP tools/list check
        let t = Instant::now();
        let list_body = json!({
            "jsonrpc": "2.0",
            "id": 9002,
            "method": "tools/list",
            "params": {}
        })
        .to_string();
        match http_loopback_request(port, "POST", "/mcp", Some(&list_body), auth_token.as_deref()) {
            Ok(resp) => {
                let ms = t.elapsed().as_millis() as u64;
                let count = serde_json::from_str::<Value>(&resp.body)
                    .ok()
                    .and_then(|v| v["result"]["tools"].as_array().map(Vec::len));
                let ok = resp.status == 200 && count.unwrap_or(0) > 0;
                let detail = if ok {
                    format!("{} MCP tools ready ({ms} ms)", count.unwrap_or(0))
                } else {
                    format!("HTTP {} • no tools returned", resp.status)
                };
                checks.push(SelfTestCheck {
                    name: "4. MCP tools/list".to_string(),
                    ok,
                    latency_ms: ms,
                    detail,
                });
            }
            Err(e) => checks.push(SelfTestCheck {
                name: "4. MCP tools/list".to_string(),
                ok: false,
                latency_ms: t.elapsed().as_millis() as u64,
                detail: e,
            }),
        }

        // 5. Real MCP tools/call -> ping (validates HTTP -> Tokio -> HWND_MESSAGE -> CE Lua 5.3 roundtrip)
        let t = Instant::now();
        let ping_body = json!({
            "jsonrpc": "2.0",
            "id": 9003,
            "method": "tools/call",
            "params": { "name": "ping", "arguments": {} }
        })
        .to_string();
        match http_loopback_request(port, "POST", "/mcp", Some(&ping_body), auth_token.as_deref()) {
            Ok(resp) => {
                let ms = t.elapsed().as_millis() as u64;
                let parsed = serde_json::from_str::<Value>(&resp.body).ok();
                let inner_txt = parsed
                    .as_ref()
                    .and_then(|v| v["result"]["content"][0]["text"].as_str())
                    .unwrap_or("");
                let inner = serde_json::from_str::<Value>(inner_txt).ok();
                let is_err = parsed
                    .as_ref()
                    .and_then(|v| v["result"]["isError"].as_bool())
                    .unwrap_or(true);
                let lua_ver = inner
                    .as_ref()
                    .and_then(|v| v["lua"]["lua_version"].as_str())
                    .unwrap_or("");
                let ce_ver = inner
                    .as_ref()
                    .and_then(|v| v["lua"]["ce_version"].as_f64());
                let ok = resp.status == 200 && !is_err && !lua_ver.is_empty();
                let detail = if ok {
                    match ce_ver {
                        Some(v) => format!("{lua_ver} • CE {v:.2} roundtrip ok ({ms} ms)"),
                        None => format!("{lua_ver} roundtrip ok ({ms} ms)"),
                    }
                } else {
                    format!("HTTP {} • ping/Lua bridge failed ({ms} ms)", resp.status)
                };
                checks.push(SelfTestCheck {
                    name: "5. Lua Bridge ping".to_string(),
                    ok,
                    latency_ms: ms,
                    detail,
                });
            }
            Err(e) => checks.push(SelfTestCheck {
                name: "5. Lua Bridge ping".to_string(),
                ok: false,
                latency_ms: t.elapsed().as_millis() as u64,
                detail: e,
            }),
        }
    } else {
        for name in ["2. HTTP /health", "3. MCP initialize", "4. MCP tools/list", "5. Lua Bridge ping"] {
            checks.push(SelfTestCheck {
                name: name.to_string(),
                ok: false,
                latency_ms: 0,
                detail: "Skipped (server is not running)".to_string(),
            });
        }
    }

    // 6. Discovery file + attached process summary
    let disc_ok = std::fs::read_to_string(&state.discovery_path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .is_some_and(|v| {
            v["server"].as_str() == Some("Rust-CheatEngine-MCP")
                && v["running"].as_bool() == Some(running)
                && (!running || v["port"].as_u64() == Some(port as u64))
        });
    let proc_desc = match (proc_meta.pid, proc_meta.process_name.as_deref()) {
        (Some(pid), Some(name)) => format!("{name} (PID {pid}, {})", proc_meta.arch),
        (Some(pid), None) => format!("PID {pid} ({})", proc_meta.arch),
        (None, _) => "No Process Selected".to_string(),
    };
    checks.push(SelfTestCheck {
        name: "6. Discovery & Target".to_string(),
        ok: disc_ok,
        latency_ms: 0,
        detail: format!(
            "server.json {} • target: {proc_desc}",
            if disc_ok { "synced" } else { "missing/stale" }
        ),
    });

    let passed_count = checks.iter().filter(|c| c.ok).count();
    let total_count = checks.len();
    let all_passed = passed_count == total_count;

    let mut report_lines = Vec::new();
    report_lines.push(format!(
        "Rust-CheatEngine-MCP v{} — Bridge Self-Test",
        env!("CARGO_PKG_VERSION")
    ));
    report_lines.push(format!(
        "Result   : {} ({passed_count}/{total_count} passed)",
        if all_passed { "ALL CHECKS PASSED" } else { "ATTENTION REQUIRED" }
    ));
    report_lines.push(format!("Endpoint : {mcp_url}"));
    report_lines.push(format!("Discovery: {}", state.discovery_path.display()));
    report_lines.push(String::new());
    for c in &checks {
        let tag = if c.ok { "[PASS]" } else { "[FAIL]" };
        report_lines.push(format!("{tag} {:<22} {}", c.name, c.detail));
    }

    let agent_prompt = build_agent_test_prompt(
        &mcp_url,
        auth_enabled,
        proc_meta.pid,
        proc_meta.process_name.as_deref(),
    );

    SelfTestReport {
        all_passed,
        passed_count,
        total_count,
        running,
        port,
        configured_port,
        port_fallback,
        mcp_url,
        checks,
        report_text: report_lines.join("\r\n"),
        agent_prompt,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ce_sdk::memory_backend::MockMemoryBackend;
    use crate::config::Config;
    use crate::lua_bridge::MockLuaExecutor;
    use crate::mcp::http::build_router;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    #[tokio::test]
    async fn test_run_bridge_self_test_passes_all_six_checks_against_live_loopback() {
        let mem = Arc::new(MockMemoryBackend::new(Some(4242), true));
        let lua = Arc::new(MockLuaExecutor::new());
        let dir = std::env::temp_dir().join(format!("ce_mcp_selftest_{}", uuid::Uuid::new_v4()));
        let state = AppState::new(Config::default(), dir.join("config.json"), mem, lua);
        let registry = Arc::new(crate::tools::build_all_tools());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        state.bound_port.store(port, Ordering::Release);
        *state.server_running.write().unwrap() = true;
        state.write_discovery_file();

        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let app = build_router(state.clone(), registry);
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = rx.await;
                })
                .await;
        });

        let st_clone = state.clone();
        let report = tokio::task::spawn_blocking(move || run_bridge_self_test(&st_clone))
            .await
            .unwrap();

        let _ = tx.send(());
        let _ = srv.await;
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            report.all_passed,
            "expected all 6 self-test checks to pass:\n{}",
            report.report_text
        );
        assert_eq!(report.passed_count, 6);
        assert_eq!(report.total_count, 6);
        assert!(report.agent_prompt.contains(&format!("http://127.0.0.1:{port}/mcp")));
        assert!(report.agent_prompt.contains("ping"));
    }
}
