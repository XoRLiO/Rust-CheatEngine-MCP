# Configuration, Security & Diagnostics

---

## Configuration File (`config.json`)

Located at `%LOCALAPPDATA%\CE-MCP\config.json` and written atomically via temp file + rename. Changes made in the Web Dashboard (**Runtime Policy** tab) take effect immediately and broadcast `notifications/tools/list_changed` to connected MCP clients.

```json
{
  "port": 8765,
  "auto_port_fallback": true,
  "auto_start": false,
  "auto_start_on_attach": true,
  "profile": "full",
  "toolset": ["all"],
  "allow_shell": true,
  "auto_save_logs": true,
  "auth_token": null
}
```

### Field Reference

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `port` | `u16` | `8765` | Preferred loopback TCP port (`127.0.0.1:<port>`). Must be `1..=65535`. |
| `auto_port_fallback` | `bool` | `true` | If `port` is busy after 4 retries, automatically binds `port+1 ..= port+30` (or an ephemeral port) and marks status as **Fallback** (amber dot). |
| `auto_start` | `bool` | `false` | Legacy immediate start on CE launch (used only when `auto_start_on_attach` is `false`). |
| `auto_start_on_attach` | `bool` | `true` | Keeps server in **Standby** when CE opens with `No Process Selected`, and automatically starts the MCP server the moment a process is attached. |
| `profile` | `enum` | `"full"` | Maximum allowed security tier: `"readonly"`, `"analysis"`, `"patch"`, or `"full"`. |
| `toolset` | `string[]` | `["all"]` | Exposed presets, group names, or individual tool names (e.g. `["minimal"]`, `["unreal", "kb"]`). |
| `allow_shell` | `bool` | `true` | Enables or disables `run_command` (`Tier::Shell`). Toggle off in the Web Dashboard for hardened setups. |
| `auto_save_logs` | `bool` | `true` | Persists every MCP tool call (with session headers and capped JSON args/results) to `%LOCALAPPDATA%\CE-MCP\logs\`. |
| `auth_token` | `string \| null` | `null` | Optional Bearer token required on `/mcp`, `/sse`, and `/messages` (`Authorization: Bearer <token>`). Checked with constant-time comparison. |

> [!TIP]
> For maximum safety during untrusted or exploratory sessions, switch `profile` to `"readonly"` or `"analysis"` and disable `allow_shell` in **Plugins → MCP: Open Dashboard → Runtime Policy**.

---

## Security Policy Engine

Every tool declares a `Tier`, and `PolicyEngine::check` enforces permissions on both direct calls and every sub-call inside `batch_commands`:

| Profile | `Readonly` | `Analysis` | `Patch` | `Full` | `Shell` (`allow_shell`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `readonly` | Allow | Deny | Deny | Deny | Only if `allow_shell=true` & `profile=full` |
| `analysis` | Allow | Allow | Deny | Deny | Deny |
| `patch` | Allow | Allow | Allow | Deny | Deny |
| `full` | Allow | Allow | Allow | Allow | Allow only when `allow_shell=true` |

Denied calls fail with `error_code: "PERMISSION_DENIED"` and an actionable `hint` pointing to the required setting.

---

## Network & Web Dashboard Security

The server binds exclusively to loopback (`127.0.0.1`) and enforces layered HTTP defenses:

- **DNS Rebinding Protection:** Every endpoint (including `/health`, `/mcp`, `/sse`, `/messages`, `/ui`) validates the `Host` header against `127.0.0.1`, `localhost`, and `[::1]` (with optional valid port). Missing, malformed, or foreign `Host` headers are rejected with `403 Forbidden`.
- **Origin / Referer / Fetch Metadata Guards:** Requests with foreign `Origin` headers are rejected with `403 Forbidden`. State-changing `/ui/api/*` `POST` endpoints additionally reject foreign `Referer` headers and cross-site `Sec-Fetch-Site` values.
- **Dashboard Session Cookies:** Opening `/ui` directly without authentication returns `403 Forbidden`. Launching via **Plugins → MCP: Open Dashboard** passes a per-run session token (`/ui?token=<token>`) that mints an `HttpOnly; SameSite=Strict` cookie (`ce_mcp_session`).
- **Response Security Headers on `/ui`:** `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, and a restrictive `Content-Security-Policy`.
- **Optional MCP Bearer Auth:** Setting `auth_token` in `config.json` or **Runtime Policy** enforces `Authorization: Bearer <token>` on `/mcp`, `/sse`, and `/messages` using constant-time byte comparison (`constant_time_eq`).
- **No Unauthenticated Control:** `GET /health` only exposes read-only discovery metadata and never leaks `auth_token` or the dashboard `session_token`.

---

## Target Game Safety Guardrails

- **Memory Transfer Cap:** Single reads and writes are capped at **16 MiB** (`16,777,216` bytes) and safely skip `PAGE_GUARD` / `PAGE_NOACCESS` pages.
- **Automatic Patch Journal:** Every memory write (`write_memory`, `write_typed`, `write_string`) records original bytes to `%LOCALAPPDATA%\CE-MCP\patch_journal.jsonl` for 1-click reversion via `undo_patch` or the Web Dashboard **Patch Undo** tab.
- **Mandatory Breakpoint Watchdog:**
  - `mode="trace"` breakpoints collect hits without pausing the target game.
  - `mode="break"` breakpoints and hardware data watchpoints enforce a mandatory auto-resume watchdog (default **30,000 ms**, configurable `50..=300,000 ms`).
  - When the watchdog fires, it **removes the breakpoint first and then calls `debug_continue`** so the game never stays frozen.
  - Hardware debug slots `DR0`–`DR3` are tracked explicitly (4-slot limit).
  - Unloading the plugin removes all active MCP breakpoints and resumes halted execution automatically.
- **Unreal Engine Safe Writes:** `ue_write_property` permits only fixed-size in-place mutations (primitives, `BoolProperty` bitmasks, `FVector`/`FRotator`/`FQuat`, pointers) and rejects variable-length heap containers (`FString`, `TArray`) with `UNSAFE_WRITE`.
- **Mono/Unity Safe Fallback:** `unity_find_gameobjects` and `unity_get_components` fall back gracefully to read-only Mono inspection if `unityscript.lua` is unavailable.
- **Shell Output Cap:** `run_command` kills runaway processes on drop/timeout and caps captured `stdout`/`stderr` at **1 MiB** each (setting `truncated: true`).

---

## Per-Process Audit Logs

When `auto_save_logs` is enabled (default `true`), every MCP tool call is appended to a daily per-process JSONL file under `%LOCALAPPDATA%\CE-MCP\logs\`:

- Filename pattern: `<process_slug>_YYYY-MM-DD.jsonl` (e.g. `pid_1234_...jsonl` when unnamed, or sanitized executable stem when attached).
- Each new file begins with a `session_header` record containing `server`, `version`, UTC timestamp, and full `ProcessMeta` (PID, process name, exe path, arch, detected engine, anti-cheat list, module count, PE base/size/timestamp, KB game ID).
- Subsequent `tool_call` records include monotonic `id`, `duration_ms`, `ok`, human-readable `summary`, `error_code`/`message`, and JSON `arguments`/`result` (each capped at `4096` bytes with `_truncated: true` if larger).
- Clearing the display in the Web Dashboard **never** deletes saved JSONL files on disk.

---

## 6-Step Bridge Self-Test

Click **Plugins → MCP: Test Bridge** inside Cheat Engine to execute an end-to-end loopback diagnostic off CE's main thread (`src/self_test.rs`). It verifies the exact same HTTP + JSON-RPC + Lua bridge path used by AI agents:

| Step | Check | What It Verifies |
| :--- | :--- | :--- |
| 1 | **Server State** | Server is online (reports preferred port vs fallback port, standby, or last error). |
| 2 | **HTTP `/health`** | Real TCP loopback `GET /health` returns `200 OK` with `X-CE-MCP-Server: Rust-CheatEngine-MCP`. |
| 3 | **MCP `initialize`** | Real `POST /mcp` handshake succeeds, returns `protocolVersion` and `Mcp-Session-Id`. |
| 4 | **MCP `tools/list`** | Server returns the active MCP tool catalog (checks tool count > 0). |
| 5 | **Lua Bridge `ping`** | Full round-trip `HTTP → Tokio → HWND_MESSAGE → CE Lua 5.3` succeeds and reports Lua & CE version. |
| 6 | **Discovery & Target** | `%LOCALAPPDATA%\CE-MCP\server.json` matches live server state and displays attached process info. |

The DPI-aware result dialog shows pass/fail badges, per-check latency in milliseconds, a copyable full report, and a ready-to-paste **AI Agent Test Prompt** tailored to your active endpoint and attached process.
