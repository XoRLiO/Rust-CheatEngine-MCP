# Rust-CheatEngine-MCP (`rust_ce_mcp.dll`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` (recommended) or `superpowers:executing-plans` to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a single, zero-dependency Windows x64 Rust `cdylib` plugin (`rust_ce_mcp.dll`) for Cheat Engine 7.5/7.6 that hosts a fast Streamable HTTP + SSE MCP server, an embedded Web UI dashboard (`/ui`), a per-game Knowledge Base (`kb`), native Rust RE accelerators (`native_re` + `unreal`), and an in-process main-thread Lua 5.3 bridge (`mono` + CE-internal tools) with zero CE or target-game crashes.

**Architecture:** Hybrid dual-path engine inside one `cdylib`. Background `tokio`/`axum` server handles MCP (`/mcp`, `/sse`, `/messages`) and Web UI (`/ui`, `/ui/events`). Heavy memory/PE/disasm/AOB/pointer/UE4-5/KB tools run natively in a Rust worker pool via `ExportedFunctions::ReadProcessMemory`/`WriteProcessMemory` and `iced-x86` without blocking CE's UI. CE-internal tools (`MemScan`, `AddressList`, `Structure`, `AutoAssemble`, `debug`, `DBK/DBVM`, `mono`/`dotnet`) execute on CE's main thread via a hidden `HWND_MESSAGE` window (`PostMessageW` + `oneshot` timeout) calling dynamically resolved `lua53-64.dll` with an embedded (`include_str!`) Lua helper.

**Tech Stack:** Rust 2024 (`rustc 1.101.0`, `x86_64-pc-windows-msvc`), `tokio`, `axum`, `serde`/`serde_json`, `windows-sys`, `iced-x86`, `rayon`, `md-5`, `sha2`, `uuid`, `tracing`.

**Spec:** `docs/superpowers/specs/2026-12-30-rust-ce-mcp-dll-design.md`

---

## Global Constraints

- **Target:** Windows x64 (`x86_64-pc-windows-msvc`), Cheat Engine 7.5/7.6 (`cheatengine-x86_64.exe`), single `rust_ce_mcp.dll` (`cdylib` + `rlib` for `cargo test`).
- **Zero external runtime dependencies:** No Python, no Named Pipes, no external `.lua` files on disk, no external CDN in `/ui`.
- **CE Plugin SDK v6:** Export `CEPlugin_GetVersion`, `CEPlugin_InitializePlugin`, `CEPlugin_DisablePlugin` (`extern "system"`). Copy `ExportedFunctions` by value during init (CE passes a transient struct).
- **Zero-crash FFI boundary:** Wrap every `extern "system"` export and callback in `std::panic::catch_unwind`. Never touch `lua_State*` off CE's main thread. Restore `lua_gettop(L)` on every Lua call.
- **Security defaults:** Default profile `full` with `allow_shell = false`. `/ui` enforces `Host` (`127.0.0.1`/`localhost`), `Origin`, and `HttpOnly; SameSite=Strict` session cookie minted via `Open Dashboard` token.
- **Target game safety:** Skip `PAGE_GUARD`/`PAGE_NOACCESS` in scans; cap single read at 16 MiB; `ue_write_property` restricted to fixed-size in-place writes (never mutate `FString`/`TArray` heap allocations); `mode="break"` enables a 30s default watchdog that disables the BP before calling `debug_continue`.
- **Branding:** Author `XoRLiO`, website `https://xorlio.net`. Never reference legacy handles or domains.
- **AI-First API:** Clean-slate unified schema (no v1.2.0 backward-compat baggage). Hex addresses (`"0x..."`), pagination (`offset`/`limit`/`total`/`returned`), structured errors (`error_code`, `hint`), slim tool schemas (no duplicated `outputSchema`).
- **Git Workflow (Mandatory):** After completing and verifying any edit or task, immediately commit with a clear description of what changed AND push to GitHub (`git push`). See `AGENTS.md`.

## Review Focus

1. **Transient `ExportedFunctions` / CE 7.5–7.6 `OpenedProcessID` quirk:** CE may pass a transient `ExportedFunctions` pointer and store PID directly vs. pointer-to-DWORD; must copy by value and resolve PID safely without dereferencing an integer as a pointer. *(Pinned in Task 1)*
2. **Deadlock on CE modal dialog or shutdown during Lua dispatch:** `SendMessageW` deadlocks if CE is blocked on a modal dialog or unloading; `HWND_MESSAGE` + `PostMessageW` + `oneshot` timeout must return `TIMEOUT`/`SHUTDOWN` cleanly. *(Pinned in Task 2)*
3. **CSRF / DNS-rebinding against `/ui` config endpoints:** A malicious webpage sending `POST http://127.0.0.1:8765/ui/api/config` could enable `allow_shell` or weaken profile; `Host` + `Origin` + session cookie guard must reject it with `403`. *(Pinned in Task 3)*
4. **Target game heap corruption via `ue_write_property`:** Writing an `FString` or `TArray` length externally corrupts the game allocator; `ue_write_property` must reject variable-length heap types with `UNSAFE_WRITE` and only allow fixed-size in-place writes. *(Pinned in Task 12)*
5. **Target game left frozen on `mode="break"` after client disconnect or timeout:** Breakpoint watchdog must first disable/remove the temporary BP and then issue `debug_continue`, verified via mock debugger hooks. *(Pinned in Task 10)*

---

## File Structure

```
Cargo.toml                       # cdylib + rlib crate, workspace-free single crate
src/
  lib.rs                         # CEPlugin_* exports, catch_unwind guardrails, menu callbacks, lifecycle
  config.rs                      # Config struct, %LOCALAPPDATA%\CE-MCP\config.json load/save
  error.rs                       # ToolError { error_code, message, hint }, ToolResult
  state.rs                       # Global AppState, PID-watcher, live event broadcast channel
  ce_sdk/
    mod.rs                       # Raw CE SDK v6 FFI structs (ExportedFunctions, PluginVersion, etc.)
    memory_backend.rs            # MemoryReader/Writer trait + CeMemoryBackend + MockMemoryBackend (for tests)
  lua_bridge/
    mod.rs                       # Dynamic lua53-64.dll loader (GetModuleHandleA/GetProcAddress)
    dispatcher.rs                # HWND_MESSAGE window + PostMessageW + oneshot timeout queue
    helper.lua                   # Embedded (include_str!) isolated __ce_mcp_internal Lua bridge
  policy/
    mod.rs                       # Capability profiles (readonly/analysis/patch/full), allow/deny, toolset presets
  jobs/
    mod.rs                       # Async Job Manager (CancellationToken, bounded pool, pagination)
  journal/
    mod.rs                       # Patch Journal (record, undo, drop, JSONL persistence)
  kb/
    mod.rs                       # Per-game Knowledge Base (%LOCALAPPDATA%\CE-MCP\games\<id>.json)
    tools.rs                     # 10 `kb_*` MCP tools (summary, struct, symbol, resolve, note, search, export)
  mcp/
    mod.rs                       # MCP JSON-RPC 2.0 router, slim tool registry, batch_commands
    http.rs                      # Axum router: Streamable HTTP (/mcp), Legacy SSE (/sse, /messages)
  web_ui/
    mod.rs                       # /ui routes, Host/Origin/Cookie CSRF guard, /ui/events SSE, /ui/api/*
    index.html                   # Embedded single-file dark dashboard (Status, Config, Logs, Jobs, Patches, Game KB)
  tools/
    mod.rs                       # ToolRegistry assembling all 17 groups
    core.rs                      # ping, bridge_status, processes, modules, threads, open_process
    memory.rs                    # read/write/typed/string/struct/compare/md5/snapshot/diff/alloc/protect
    pe_analysis.rs               # pe_info, exports, imports, .pdata functions, tls, rtti, dump_module
    disasm.rs                    # iced-x86 disassemble, CFG, callers/callees, generate_stable_aob, resolve_vtable
    scanner.rs                   # Parallel SIMD AOB scan, find_xrefs, find_string_refs, find_code_caves, pointer_chains
    native_re.rs                 # auto_identify_engine, smart_struct_probe, watch_memory_diff, diff_snapshots_labeled, read_pointer_chain_typed
    system.rs                    # WinAPI windows, clipboard, screen, keys, files (with allow_shell gate)
    ce_lua_tools.rs              # MemScan, symbols, structures, table, asm, exec, gui, kernel (via lua_bridge)
    debug.rs                     # Breakpoints + mandatory mode="break" watchdog & auto-resume
    mono.rs                      # 18 Mono/Unity/.NET tools (monoscript.lua, unityscript.lua, dotnet)
    unreal/
      mod.rs                     # UE4.25–UE5.5+ dynamic discovery (GObjects, FNamePool, GWorld, FField, LWC)
      tools.rs                   # 12 `ue_*` MCP tools (detect, status, find_objects, layout, read/write, functions, world, sdk dump)
tests/
  integration_mcp.rs             # End-to-end HTTP/SSE MCP + Policy + Web UI CSRF tests against MockMemoryBackend
```

---

## Milestone 1: DLL Skeleton, Safe FFI, Lua Dispatcher, HTTP/SSE Server & Web UI

### Task 1: Project Scaffold, Error Model, Config & CE SDK v6 FFI

**Files:**
- Create: `Cargo.toml`, `src/error.rs`, `src/config.rs`, `src/ce_sdk/mod.rs`, `src/ce_sdk/memory_backend.rs`, `src/lib.rs`

**Interfaces:**
- Produces:
  - `ToolError { code: ErrorCode, message: String, hint: Option<String> }` (`Serialize`)
  - `Config` (`port: u16`, `auto_start: bool`, `profile: Profile`, `toolset: Vec<String>`, `allow_shell: bool`, `auth_token: Option<String>`) with `Config::load_or_default(path)` / `Config::save(path)`
  - `CeExportedFunctions` (`#[repr(C)]`, exact layout matching `C:\Program Files\Cheat Engine\plugins\cepluginsdk.h`)
  - `resolve_ce_pid(raw_field: usize) -> Option<u32>` (handles CE 7.5/7.6 direct-PID vs pointer-to-DWORD safely)
  - `pub trait MemoryBackend: Send + Sync` (`read_bytes`, `write_bytes`, `query_regions`, `attached_pid`, `is_64bit`) + `MockMemoryBackend` + `CeMemoryBackend`
  - `CEPlugin_GetVersion`, `CEPlugin_InitializePlugin`, `CEPlugin_DisablePlugin` wrapped in `catch_unwind`

- [ ] **Step 1: Initialize git repo and `Cargo.toml`**
  Create `Cargo.toml` with `name = "rust_ce_mcp"`, `crate-type = ["cdylib", "rlib"]`, `edition = "2024"`, metadata author `XoRLiO <https://xorlio.net>`, and core dependencies (`tokio`, `axum`, `serde`, `serde_json`, `windows-sys`, `iced-x86`, `rayon`, `md-5`, `sha2`, `uuid`, `tracing`, `futures-util`, `tokio-stream`).

- [ ] **Step 2: Write failing unit tests for `Config`, `ToolError`, `resolve_ce_pid`, and `MockMemoryBackend`**
  In `src/ce_sdk/mod.rs` and `src/ce_sdk/memory_backend.rs` `#[cfg(test)]`:
  - `test_resolve_ce_pid_direct_value_vs_pointer`: asserts `resolve_ce_pid(0)` is `None`, `resolve_ce_pid(1234)` (small integer `< 0x10000`) returns `Some(1234)` without dereferencing, and a valid stack `&mut u32` address returns `Some(*ptr)`.
  - `test_memory_backend_enforces_16mib_read_cap`: asserts `read_bytes(addr, 17 * 1024 * 1024)` returns `Err(ToolError { code: ErrorCode::InvalidParams, .. })`.
  - `test_memory_backend_skips_guard_and_noaccess_regions`: asserts `readable_regions()` filters out `PAGE_GUARD` and `PAGE_NOACCESS`.
  - `test_config_roundtrip_defaults`: asserts default `profile == Profile::Full`, `allow_shell == false`, `port == 8765`.

- [ ] **Step 3: Run tests to verify failure**
  Run: `cargo test --lib`
  Expected: FAIL (modules/functions not implemented yet).

- [ ] **Step 4: Implement `error.rs`, `config.rs`, `ce_sdk/mod.rs`, `ce_sdk/memory_backend.rs`, and `lib.rs` exports**
  - Match `ExportedFunctions` field-for-field with `cepluginsdk.h` (SDK v6); copy `*ef` by value into `OnceLock<CeExportedFunctions>`.
  - Wrap `CEPlugin_GetVersion`, `CEPlugin_InitializePlugin`, `CEPlugin_DisablePlugin` in `std::panic::catch_unwind`.
  - Enforce 16 MiB single-read cap and `PAGE_GUARD`/`PAGE_NOACCESS` filtering in `MemoryBackend`.

- [ ] **Step 5: Verify build (`cdylib` + unit tests)**
  Run: `cargo test --lib && cargo build --release`
  Expected: All unit tests PASS and `target/release/rust_ce_mcp.dll` compiles cleanly.

- [ ] **Step 6: Commit and push**
  ```bash
  git add Cargo.toml src/
  git commit -m "feat: scaffold rust_ce_mcp cdylib with CE SDK v6 FFI and MemoryBackend"
  git push
  ```

---

### Task 2: Safe Main-Thread Lua 5.3 Dispatcher (`HWND_MESSAGE` + Embedded Helper)

**Files:**
- Create: `src/lua_bridge/mod.rs`, `src/lua_bridge/dispatcher.rs`, `src/lua_bridge/helper.lua`

**Interfaces:**
- Consumes: `ToolError`, `CeExportedFunctions::GetLuaState`
- Produces:
  - `pub trait LuaExecutor: Send + Sync { fn call(&self, func: &str, params: serde_json::Value, timeout: Duration) -> Pin<Box<dyn Future<Output = Result<serde_json::Value, ToolError>> + Send + '_>>; }`
  - `MainThreadLuaDispatcher` (implements `LuaExecutor`, creates `HWND_MESSAGE` on CE main thread, dispatches via `PostMessageW` + `oneshot::channel`, restores `lua_gettop(L)`, runs `lua_pcall` with `debug.traceback`, shuts down cleanly on `shutdown()`)
  - `MockLuaExecutor` (for unit/integration tests without CE)

- [ ] **Step 1: Write failing tests for timeout, shutdown, and queue safety (Review Focus #2)**
  In `src/lua_bridge/dispatcher.rs` `#[cfg(test)]`:
  - `test_dispatcher_returns_timeout_when_main_thread_blocked`: spawns a dummy message-loop thread that intentionally sleeps 500ms; calls `dispatcher.call("ping", json!({}), Duration::from_millis(50))`; asserts `Err(ToolError { code: ErrorCode::Timeout, .. })` without deadlocking.
  - `test_dispatcher_returns_shutdown_after_close`: calls `dispatcher.shutdown()`, then `dispatcher.call(...)`; asserts `Err(ToolError { code: ErrorCode::Shutdown, .. })`.

- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test lua_bridge`
  Expected: FAIL.

- [ ] **Step 3: Implement `lua_bridge/mod.rs`, `lua_bridge/dispatcher.rs`, and `lua_bridge/helper.lua`**
  - Dynamically resolve `lua_gettop`, `lua_settop`, `lua_getglobal`, `lua_getfield`, `lua_pushlstring`, `lua_tolstring`, `lua_pcallk`, `luaL_loadbufferx` from `GetModuleHandleA("lua53-64.dll")`.
  - Embed `helper.lua` via `include_str!("helper.lua")`, initializing an isolated table `__ce_mcp_internal` with JSON encode/decode + `dispatch(method, json_params)` + `evaluate_lua`.
  - Pump requests in `WndProc` on `WM_APP + 0x42`, always restoring `lua_gettop(L)` even on Lua errors.

- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test lua_bridge`
  Expected: PASS.

- [ ] **Step 5: Commit**
  ```bash
  git add src/lua_bridge/
  git commit -m "feat: add non-deadlocking HWND_MESSAGE Lua 5.3 main-thread dispatcher"
  ```

---

### Task 3: MCP HTTP/SSE Transport, Policy Engine & CSRF-Protected Web UI (`/ui`)

**Files:**
- Create: `src/policy/mod.rs`, `src/state.rs`, `src/mcp/mod.rs`, `src/mcp/http.rs`, `src/web_ui/mod.rs`, `src/web_ui/index.html`
- Modify: `src/lib.rs` (wire 3 CE `ptMainMenu` items: `MCP: Start / Stop`, `MCP: Open Dashboard`, `MCP: Copy MCP URL`)
- Test: `tests/integration_mcp.rs`

**Interfaces:**
- Consumes: `Config`, `MemoryBackend`, `LuaExecutor`, `ToolError`
- Produces:
  - `PolicyEngine::check(tool_name, tier, config) -> Result<(), ToolError>` + `filter_tools(tools, toolset)` (presets: `minimal`, `reverse`, `unity`, `unreal`, `all`)
  - `ToolDef` (`name`, `group`, `tier: Tier`, `description`, `input_schema`, `handler`) + `ToolRegistry`
  - `AppState` (shared `Arc<AppState>`: config, policy, memory backend, lua executor, event broadcaster, session token)
  - `build_router(state: Arc<AppState>) -> axum::Router` serving `/mcp` (Streamable HTTP), `/sse` + `/messages` (Legacy SSE), `/ui`, `/ui/events`, `/ui/api/status`, `/ui/api/config`

- [ ] **Step 1: Write failing integration tests (including Review Focus #3)**
  In `tests/integration_mcp.rs`:
  - `test_mcp_initialize_and_tools_list_slim_schema`: sends `initialize` + `tools/list` to `POST /mcp`; asserts HTTP 200, valid JSON-RPC 2.0, and no `outputSchema` bloat.
  - `test_policy_blocks_patch_in_readonly_and_blocks_shell_by_default`: verifies `allow_shell=false` denies `run_command` even in `full` profile; `readonly` denies `write_memory` with `PERMISSION_DENIED`.
  - `test_web_ui_rejects_csrf_foreign_origin_and_missing_cookie`: sends `POST /ui/api/config` with `Origin: https://evil.example` → asserts `403 Forbidden`; sends `POST /ui/api/config` without session cookie → asserts `401/403`; opens `GET /ui?token=<session_token>` → gets `Set-Cookie: HttpOnly; SameSite=Strict` → subsequent `POST /ui/api/config` with cookie and `Host: 127.0.0.1` succeeds `200 OK`.
  - `test_batch_commands_executes_multiple_tools_in_one_call`: calls `batch_commands` with 2 read tools; asserts ordered results array.

- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test --test integration_mcp`
  Expected: FAIL.

- [ ] **Step 3: Implement `policy/mod.rs`, `state.rs`, `mcp/mod.rs`, `mcp/http.rs`, `web_ui/mod.rs`, `web_ui/index.html`, and CE menu wiring in `lib.rs`**
  - Implement Streamable HTTP (`Mcp-Session-Id` header, JSON + SSE responses) and Legacy SSE (`/sse` + `/messages`).
  - Broadcast `notifications/tools/list_changed` to active MCP sessions whenever config/toolset changes in `/ui`.
  - Embed clean, self-contained dark dashboard in `web_ui/index.html` (Status, Copy URL/Client JSON, Settings, Live Request Log via `/ui/events`).

- [ ] **Step 4: Run tests and release build**
  Run: `cargo test && cargo build --release`
  Expected: PASS; `rust_ce_mcp.dll` ready for Milestone 1 live CE smoke test.

- [ ] **Step 5: Commit**
  ```bash
  git add src/ tests/
  git commit -m "feat: add MCP Streamable HTTP/SSE server, policy engine, and CSRF-safe Web UI"
  ```

---

## Milestone 2: Core Infrastructure, Per-Game Knowledge Base (`kb`) & Native Rust Fast-Path

### Task 4: Async Job Manager, Patch Journal & PID-Change Watcher

**Files:**
- Create: `src/jobs/mod.rs`, `src/journal/mod.rs`
- Modify: `src/state.rs` (add `jobs`, `journal`, `PidWatcher`)

**Interfaces:**
- Produces:
  - `JobManager` (`start_job`, `get_job`, `wait_for_job`, `get_job_result(id, offset, limit)`, `cancel_job`, `list_jobs`, `cancel_all_for_pid(old_pid)`)
  - `PatchJournal` (`record_patch(pid, addr, orig_bytes, new_bytes, note)`, `list_patches`, `undo_patch(id, mem)`, `drop_patches`, persisted to `%LOCALAPPDATA%\CE-MCP\patch_journal.jsonl`)
  - `PidWatcher`: polls `MemoryBackend::attached_pid()` every 500ms; on PID change, invalidates UE/Mono caches and calls `jobs.cancel_all_for_pid(old_pid)`.

- [ ] **Step 1: Write failing tests**
  In `src/jobs/mod.rs` and `src/journal/mod.rs`:
  - `test_job_lifecycle_progress_cancel_and_pagination`: starts a job producing 50 items, verifies `get_job_result(id, 10, 5)` returns 5 items with `total=50`; verifies `cancel_job` triggers `CancellationToken`.
  - `test_patch_journal_records_and_undoes_memory_write`: writes bytes via `MockMemoryBackend`, records patch, calls `undo_patch`, asserts original bytes restored and persisted JSONL reloads cleanly.
  - `test_pid_change_cancels_stale_jobs_and_clears_caches`: simulates PID switch `100 -> 200`, asserts job bound to PID 100 is cancelled.

- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test jobs journal`
  Expected: FAIL.

- [ ] **Step 3: Implement `jobs/mod.rs`, `journal/mod.rs`, and `PidWatcher` in `state.rs`**

- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test jobs journal`
  Expected: PASS.

- [ ] **Step 5: Commit**
  ```bash
  git add src/jobs/ src/journal/ src/state.rs
  git commit -m "feat: add async job manager, persistent patch journal, and PID-change watcher"
  ```

---

### Task 5: Per-Game Persistent Knowledge Base (`kb` Group — 10 Tools)

**Files:**
- Create: `src/kb/mod.rs`, `src/kb/tools.rs`
- Modify: `src/web_ui/mod.rs` (expose `/ui/api/kb` read/edit/export endpoints)

**Interfaces:**
- Consumes: `MemoryBackend`, `ToolRegistry`
- Produces:
  - `GameFingerprint { exe_name: String, pe_timestamp: u32, image_size: u32 }` → `game_id` slug
  - `GameKbStore` persisted at `%LOCALAPPDATA%\CE-MCP\games\<game_id>.json` holding `structs: BTreeMap<String, KbStruct>`, `symbols: BTreeMap<String, KbSymbol>` (RVA + AOB + pointer chain + notes + AA script), `notes: Vec<KbNote>`
  - 10 MCP tools: `kb_get_summary`, `kb_save_struct`, `kb_get_struct`, `kb_list_structs`, `kb_read_struct`, `kb_save_symbol`, `kb_resolve_symbols`, `kb_save_note`, `kb_search`, `kb_export_markdown`

- [ ] **Step 1: Write failing tests**
  In `src/kb/mod.rs`:
  - `test_kb_save_reload_and_read_struct_from_memory`: saves `"Player"` struct (`hp: f32 @ 0x10`, `ammo: i32 @ 0x14`), reloads from temp dir, calls `kb_read_struct("Player", base)` against `MockMemoryBackend`, asserts `{ hp: 100.0, ammo: 30 }`.
  - `test_kb_resolve_symbols_revalidates_aob_and_flags_broken`: saves 2 symbols with AOB signatures (one matching mock module bytes, one broken); calls `kb_resolve_symbols`; asserts 1 resolved with fresh address and 1 flagged `broken: true`.
  - `test_kb_search_matches_structs_symbols_and_notes`: asserts full-text search across all 3 collections.

- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test kb`
  Expected: FAIL.

- [ ] **Step 3: Implement `kb/mod.rs`, `kb/tools.rs`, and `/ui/api/kb` routes**

- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test kb`
  Expected: PASS.

- [ ] **Step 5: Commit**
  ```bash
  git add src/kb/ src/web_ui/mod.rs
  git commit -m "feat: add per-game persistent Knowledge Base (kb group, 10 tools)"
  ```

---

### Task 6: Native Core, Memory & System Tools (`core`, `memory`, `system`)

**Files:**
- Create: `src/tools/mod.rs`, `src/tools/core.rs`, `src/tools/memory.rs`, `src/tools/system.rs`

**Interfaces:**
- Consumes: `AppState`, `MemoryBackend`, `PatchJournal`, `JobManager`, `GameKbStore`
- Produces:
  - `core` tools: `ping`, `bridge_status` (includes active Game KB summary hint!), `policy_info`, `get_process_list`, `get_process_info`, `open_process`, `enum_modules`, `get_thread_list`, `enum_memory_regions`, `batch_commands`, `start_job`, `get_job`, `wait_for_job`, `get_job_result`, `cancel_job`, `list_jobs`
  - `memory` tools: `read_memory`, `write_memory` (auto-logs to `PatchJournal`), `read_typed`, `write_typed`, `read_string`, `write_string`, `read_struct`, `compare_memory`, `checksum_memory`, `snapshot_region`, `diff_snapshots`, `delete_snapshot`, `list_snapshots`, `allocate_memory`, `free_memory`, `set_memory_protection`, `list_patches`, `undo_patch`, `drop_patches`
  - `system` tools: WinAPI window/clipboard/screen/key/file helpers + `run_command` (strictly gated by `allow_shell`)

- [ ] **Step 1: Write failing tests**
  In `src/tools/memory.rs` and `src/tools/core.rs`:
  - `test_read_write_typed_and_string_utf8_utf16`: verifies `i32`/`u64`/`f32`/`f64`/UTF-8/UTF-16 roundtrip on `MockMemoryBackend`.
  - `test_snapshot_and_diff_detects_changed_offsets`: snapshots 256 bytes, mutates 2 offsets, asserts `diff_snapshots` returns exact changed ranges.
  - `test_bridge_status_includes_kb_hint_when_game_known`: asserts `bridge_status` reports `kb_structs_count` and `kb_symbols_count`.

- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test tools::core tools::memory`
  Expected: FAIL.

- [ ] **Step 3: Implement `tools/mod.rs`, `tools/core.rs`, `tools/memory.rs`, `tools/system.rs`**

- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test tools::core tools::memory`
  Expected: PASS.

- [ ] **Step 5: Commit**
  ```bash
  git add src/tools/
  git commit -m "feat: implement native core, memory, and system MCP tool groups"
  ```

---

### Task 7: Native PE Analysis, Disassembler (`iced-x86`), CFG & VTable/RTTI

**Files:**
- Create: `src/tools/pe_analysis.rs`, `src/tools/disasm.rs`

**Interfaces:**
- Consumes: `MemoryBackend`
- Produces:
  - PE tools: `pe_info`, `pe_exports`, `pe_imports`, `pe_functions` (`.pdata` `RUNTIME_FUNCTION` bounds), `pe_tls_callbacks`, `rtti_scan_module`, `dump_module` (PE section-alignment fixup to disk)
  - Disasm/CFG tools (`iced-x86`): `disassemble`, `find_function_boundaries`, `disassemble_function_cfg` (basic blocks + branch/call edges + loop detection), `find_callers_and_callees`, `generate_stable_aob` (auto-masks RIP-relative/rel32/immediates + verifies uniqueness in module), `resolve_vtable` (vtable + MSVC x64 RTTI `CompleteObjectLocator` + method list + `.pdata` bounds)

- [ ] **Step 1: Write failing tests**
  In `src/tools/disasm.rs` and `src/tools/pe_analysis.rs`:
  - `test_disassemble_function_cfg_builds_blocks_and_edges`: feeds synthetic x64 function bytes (prolog, `cmp/je` branch, loop `jne`, `ret`) into `build_cfg`; asserts exact block count, fallthrough/jump edges, and `is_loop_header`.
  - `test_generate_stable_aob_masks_rip_relative_and_rel32`: feeds `mov rax, [rip+0x123456]; call +0x7890; ret`; asserts displacement bytes are replaced with `??` while opcodes stay intact.
  - `test_pe_parser_reads_synthetic_pe64_headers_and_pdata`: parses a minimal valid PE64 buffer in `MockMemoryBackend`, asserts section count, entry point, and `.pdata` function ranges.

- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test tools::disasm tools::pe_analysis`
  Expected: FAIL.

- [ ] **Step 3: Implement `tools/pe_analysis.rs` and `tools/disasm.rs`**

- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test tools::disasm tools::pe_analysis`
  Expected: PASS.

- [ ] **Step 5: Commit**
  ```bash
  git add src/tools/pe_analysis.rs src/tools/disasm.rs
  git commit -m "feat: add native PE parser, iced-x86 CFG disassembler, stable AOB, and RTTI/vtable tools"
  ```

---

### Task 8: Parallel SIMD Scanners & AI RE Accelerators (`scanner.rs`, `native_re.rs`)

**Files:**
- Create: `src/tools/scanner.rs`, `src/tools/native_re.rs`

**Interfaces:**
- Consumes: `MemoryBackend`, `GameKbStore`, `JobManager`, `tools::disasm`
- Produces:
  - Parallel scanners (`rayon`): `aob_scan`, `aob_scan_module`, `aob_scan_all_modules`, `find_xrefs`, `find_string_refs`, `find_code_caves`, `find_pointer_chains_parallel`, `validate_pointer_chains`, `compare_pointer_paths`
  - AI RE accelerators: `auto_identify_engine` (detects Unity Mono/IL2CPP, Unreal 4/5, Godot, Source, .NET, Native C++, anti-cheat modules + recommends `toolset`), `smart_struct_probe` (classifies pointers, vtables, game floats, strings, `TArray`/`std::vector` triplets), `watch_memory_diff` (60–1000 Hz non-invasive polling diff with `CancellationToken`), `diff_memory_snapshots_labeled` (overlays `kb` struct field names onto diffs), `read_pointer_chain_typed`

- [ ] **Step 1: Write failing tests**
  In `src/tools/scanner.rs` and `src/tools/native_re.rs`:
  - `test_aob_scan_with_wildcards_finds_all_matches`: scans a 64 KiB buffer with `48 8B ?? ?? ?? ?? ?? 48 85 C0`; asserts exact match offsets.
  - `test_smart_struct_probe_classifies_float_ptr_and_utf8_string`: populates a 64-byte mock struct with a valid pointer, `100.0f`, and `"Hero\0"`; asserts classifier tags each offset accurately.
  - `test_watch_memory_diff_reports_mutated_offsets_without_debugger`: runs a 20ms watch while a background task flips bytes at offset `0x08`; asserts offset `0x08` is reported with before/after values.
  - `test_auto_identify_engine_detects_unity_and_unreal_modules`: feeds mock module lists (`GameAssembly.dll` → `Unity-IL2CPP`, `mono-2.0-bdwgc.dll` → `Unity-Mono`, UE5 module signatures → `UnrealEngine`); asserts engine tag + recommended `toolset`.

- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test tools::scanner tools::native_re`
  Expected: FAIL.

- [ ] **Step 3: Implement `tools/scanner.rs` and `tools/native_re.rs`**

- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test tools::scanner tools::native_re`
  Expected: PASS.

- [ ] **Step 5: Commit**
  ```bash
  git add src/tools/scanner.rs src/tools/native_re.rs
  git commit -m "feat: add parallel SIMD AOB/pointer scanners and AI-first native_re accelerators"
  ```

---

## Milestone 3: Full CE-Internal Lua Tools, Safe Debugger Watchdog & Mono/Unity/.NET

### Task 9: CE-Internal Tools via Embedded Lua 5.3 Bridge (`scan`, `symbols`, `structures`, `table`, `asm`, `exec`, `gui`, `kernel`)

**Files:**
- Create: `src/tools/ce_lua_tools.rs`
- Modify: `src/lua_bridge/helper.lua` (add handlers for MemScan, symbols, structures, table, AutoAssemble, exec, gui, DBK/DBVM)

**Interfaces:**
- Consumes: `LuaExecutor`, `PolicyEngine`, `JobManager`
- Produces:
  - Registers all CE-internal tool groups: `memscan_*` (`first`/`next`/`results`/`persistent`), `symbols` (`resolve`, `register`, `reinitialize`), `structures` (`create`, `dissect`, `export_xml`), `table` (`list`, `create_record`, `set_value`, `load/save_table`), `asm` (`auto_assemble`, `auto_assemble_check`, `generate_code_injection_script`, `generate_api_hook_script`), `exec` (`evaluate_lua`, `execute_code`, `inject_dll`, `compile_c_code`), `gui`, `kernel` (`dbk_*`, `dbvm_*`).

- [ ] **Step 1: Write failing tests**
  In `src/tools/ce_lua_tools.rs`:
  - `test_lua_tool_dispatch_passes_params_and_propagates_lua_error`: uses `MockLuaExecutor` to assert `auto_assemble` and `evaluate_lua` forward exact JSON params and map Lua errors to `ToolError { code: ErrorCode::LuaError, .. }`.
  - `test_memscan_busy_guard_prevents_concurrent_scans`: verifies overlapping `memscan_first` calls return `ErrorCode::Busy`.

- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test tools::ce_lua_tools`
  Expected: FAIL.

- [ ] **Step 3: Implement `tools/ce_lua_tools.rs` and expand `lua_bridge/helper.lua`**

- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test tools::ce_lua_tools`
  Expected: PASS.

- [ ] **Step 5: Commit**
  ```bash
  git add src/tools/ce_lua_tools.rs src/lua_bridge/helper.lua
  git commit -m "feat: implement CE-internal Lua-backed tool groups (MemScan, Table, Structures, AA, Exec, DBK/DBVM)"
  ```

---

### Task 10: Safe Debugger & Mandatory Breakpoint Watchdog (`debug` Group)

**Files:**
- Create: `src/tools/debug.rs`
- Modify: `src/lua_bridge/helper.lua` (add safe breakpoint callback wrapper that always returns `1` in trace mode)
- Modify: `src/lib.rs` (invoke `debug_manager.cleanup_all()` during `CEPlugin_DisablePlugin`)

**Interfaces:**
- Consumes: `LuaExecutor`, `AppState`
- Produces:
  - `DebugManager` tracking active BP slots (`DR0–DR3` limit), `mode="trace"` hit buffers, and mandatory `mode="break"` watchdog (default 30s timeout, configurable)
  - `debug_*` tools: `debug_process`, `debug_detach`, `set_breakpoint`, `set_data_breakpoint`, `remove_breakpoint`, `clear_all_breakpoints`, `list_breakpoints`, `get_breakpoint_hits`, `get_halted_state`, `debug_continue`, `debug_get_context`, `debug_set_context`

- [ ] **Step 1: Write failing tests (Review Focus #5)**
  In `src/tools/debug.rs`:
  - `test_break_mode_watchdog_removes_bp_before_continue`: arms a `mode="break"` BP with 50ms watchdog on `MockLuaExecutor`; waits 100ms; asserts recorded Lua call sequence is `["debug_removeBreakpoint", "debug_continue"]` in that exact order.
  - `test_hw_breakpoint_enforces_4_slot_limit`: sets 4 hardware BPs → OK; 5th returns `ErrorCode::ResourceExhausted` with hint to use software BP or remove a slot.
  - `test_disable_plugin_cleanup_resumes_halted_target`: calls `cleanup_all()` while a target is halted; asserts BP removed and `debug_continue` called.

- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test tools::debug`
  Expected: FAIL.

- [ ] **Step 3: Implement `tools/debug.rs`, Lua trace-safe wrapper, and `CEPlugin_DisablePlugin` cleanup hook**

- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test tools::debug`
  Expected: PASS.

- [ ] **Step 5: Commit**
  ```bash
  git add src/tools/debug.rs src/lua_bridge/helper.lua src/lib.rs
  git commit -m "feat: add safe debugger tools with mandatory mode=break watchdog"
  ```

---

### Task 11: Mono / Unity / .NET Introspection (`mono` Group — 18 Tools)

**Files:**
- Create: `src/tools/mono.rs`
- Modify: `src/lua_bridge/helper.lua` (add safe wrappers over CE's `monoscript.lua`, optional `unityscript.lua`, and `getDotNetDataCollector()`)

**Interfaces:**
- Consumes: `LuaExecutor`, `PolicyEngine`, `MemoryBackend`
- Produces:
  - 18 MCP tools: `mono_attach` (`analysis`), `mono_status`, `mono_enum_domains`, `mono_enum_assemblies`, `mono_enum_classes`, `mono_find_class`, `mono_get_class_fields`, `mono_get_class_methods`, `mono_compile_method`, `mono_find_method`, `mono_get_object_class`, `mono_dissect_object`, `mono_get_static_field`, `mono_set_static_field` (`patch`), `mono_invoke_method` (`patch`, with timeout & warning), `mono_export_class_to_ce_structure`, `unity_find_gameobjects`, `unity_get_components`, `dotnet_enum_classes`

- [ ] **Step 1: Write failing tests**
  In `src/tools/mono.rs`:
  - `test_mono_policy_tiers`: asserts `mono_attach` requires `analysis`+, `mono_invoke_method` and `mono_set_static_field` require `patch`+, and read tools work in `readonly`.
  - `test_mono_status_returns_not_attached_error_code_before_attach`: mocks `mono_isValid() == false`; asserts `mono_enum_classes` returns `ErrorCode::MonoNotAttached` with hint `"Call mono_attach first"`.
  - `test_unity_tools_fallback_cleanly_when_unityscript_absent`: mocks absent `unityscript.lua`; asserts fallback uses Mono class inspection without erroring or calling unsafe foreign-thread Unity APIs.

- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test tools::mono`
  Expected: FAIL.

- [ ] **Step 3: Implement `tools/mono.rs` and Lua wrappers in `helper.lua`**

- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test tools::mono`
  Expected: PASS.

- [ ] **Step 5: Commit**
  ```bash
  git add src/tools/mono.rs src/lua_bridge/helper.lua
  git commit -m "feat: add Mono, Unity, and .NET introspection tools (mono group)"
  ```

---

## Milestone 4: Native Unreal Engine 4/5 Inspector, Web UI Game KB & Release Verification

### Task 12: Native Unreal Engine 4.25–5.5+ Reflection Engine & Tools (`unreal` Group — 12 Tools)

**Files:**
- Create: `src/tools/unreal/mod.rs`, `src/tools/unreal/tools.rs`
- Modify: `src/state.rs` (attach `UeCache` invalidated by `PidWatcher`)

**Interfaces:**
- Consumes: `MemoryBackend`, `LuaExecutor` (only for `ue_export_to_ce_structure`), `tools::scanner`
- Produces:
  - `UeContext` (version info, `gobjects`, `fname_pool`, `gworld`, `is_lwc_f64`, discovered `UObject`/`UStruct`/`FField`/`FProperty` offsets, `FName` cache)
  - 12 MCP tools: `ue_detect` (dynamic discovery modeled on `cheat-engine/UnrealEngineTools` + optional manual address overrides), `ue_status`, `ue_resolve_fname`, `ue_find_objects`, `ue_get_object`, `ue_get_class_layout`, `ue_read_property`, `ue_write_property` (`patch`, fixed-size in-place only), `ue_find_functions`, `ue_get_world`, `ue_dump_sdk_class`, `ue_export_to_ce_structure`

- [ ] **Step 1: Write failing tests (including Review Focus #4)**
  In `src/tools/unreal/mod.rs` and `src/tools/unreal/tools.rs`:
  - `test_fname_pool_decodes_ansi_and_wide_entries`: builds a synthetic UE5 `FNamePool` block in `MockMemoryBackend`; asserts `resolve_fname(idx)` decodes `"BP_PlayerCharacter_C"` and `"Health"`.
  - `test_ue_class_layout_and_sdk_dump_reads_ffield_chain_and_superstruct`: builds mock `UClass` + `SuperStruct` + `FField` (`FloatProperty`, `BoolProperty` with `FieldMask=0x04`, `StructProperty(FVector)` in LWC `f64` mode); asserts `ue_get_class_layout` and `ue_dump_sdk_class` produce accurate offsets and C++ header.
  - `test_ue_write_property_allows_primitives_and_bool_bitmask_rejects_fstring_and_tarray`: verifies `FloatProperty` and `BoolProperty` bitmask write in-place cleanly, while `StrProperty` (`FString`) and `ArrayProperty` (`TArray`) are rejected with `ErrorCode::UnsafeWrite`.

- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test tools::unreal`
  Expected: FAIL.

- [ ] **Step 3: Implement `tools/unreal/mod.rs` and `tools/unreal/tools.rs`**
  - 100% external memory reading via `MemoryBackend` (no DLL injection).
  - Support UE 4.25–5.5+ (`FNamePool` + `FField` + UE5 LWC `f64` auto-detection) with manual override params in `ue_detect`.

- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test tools::unreal`
  Expected: PASS.

- [ ] **Step 5: Commit**
  ```bash
  git add src/tools/unreal/ src/state.rs
  git commit -m "feat: add native UE4.25-5.5+ reflection engine and 12 unreal MCP tools"
  ```

---

### Task 13: Web Dashboard Polish (Game KB, Jobs & Patch Undo Tabs) + Tool Registry Wiring

**Files:**
- Modify: `src/web_ui/index.html`, `src/web_ui/mod.rs`, `src/tools/mod.rs`

**Interfaces:**
- Consumes: All 17 tool groups, `GameKbStore`, `JobManager`, `PatchJournal`
- Produces:
  - Complete `ToolRegistry::build_all(state)` registering all 17 groups (`core`, `memory`, `scan`, `analysis`, `symbols`, `structures`, `table`, `debug`, `asm`, `exec`, `system`, `gui`, `kernel`, `mono`, `unreal`, `kb`, `native_re`) with slim schemas and accurate toolset presets (`minimal`, `reverse`, `unity`, `unreal`, `all`)
  - Full Web Dashboard tabs: Overview/Status, Settings/Profiles/Toolsets, Live AI Request Log, Async Jobs (with Cancel), Patch Journal (with Undo), Game KB (browse/edit/export structs, symbols, notes)

- [ ] **Step 1: Write failing integration test verifying all 17 groups and Web UI API routes**
  In `tests/integration_mcp.rs`:
  - `test_all_17_groups_registered_and_toolset_presets_filter_correctly`: asserts `all` contains every group, `unity` includes `mono` + `kb` + `native_re`, `unreal` includes `unreal` + `kb` + `native_re`, `minimal` stays ≤ 30 tools, and no duplicate tool names exist.
  - `test_web_ui_kb_jobs_and_patches_api_endpoints`: verifies authenticated requests to `/ui/api/kb`, `/ui/api/jobs`, `/ui/api/patches` return `200 OK` JSON.

- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test --test integration_mcp`
  Expected: FAIL.

- [ ] **Step 3: Wire all 17 groups in `src/tools/mod.rs` and complete `web_ui/index.html` + `web_ui/mod.rs`**

- [ ] **Step 4: Run full test suite**
  Run: `cargo test`
  Expected: All unit & integration tests PASS.

- [ ] **Step 5: Commit**
  ```bash
  git add src/tools/mod.rs src/web_ui/ tests/integration_mcp.rs
  git commit -m "feat: wire all 17 MCP tool groups and complete embedded Web UI dashboard"
  ```

---

### Task 14: Release Build, Live Cheat Engine Verification & Packaging

**Files:**
- Create: `README.md` (install instructions, MCP client config snippets, branding `XoRLiO` / `https://xorlio.net`)
- Modify: `Cargo.toml` (release profile: `lto = true`, `codegen-units = 1`, `strip = true`, `opt-level = 3`)

- [ ] **Step 1: Build optimized release DLL and verify exports**
  Run: `cargo build --release` and verify `CEPlugin_GetVersion`, `CEPlugin_InitializePlugin`, `CEPlugin_DisablePlugin` are present in the PE export table of `target/release/rust_ce_mcp.dll` (via `dumpbin /exports` or PowerShell PE check).
  Expected: Exactly the 3 CE plugin exports present; zero runtime DLL dependencies beyond standard Windows system DLLs (`kernel32.dll`, `user32.dll`, `ws2_32.dll`, `advapi32.dll`, `shell32.dll`, `bcrypt.dll`).

- [ ] **Step 2: Run full test suite + clippy**
  Run: `cargo test && cargo clippy --all-targets -- -D warnings`
  Expected: 0 warnings, all tests PASS.

- [ ] **Step 3: Live smoke test in Cheat Engine 7.6**
  Copy `target/release/rust_ce_mcp.dll` to `C:\Program Files\Cheat Engine\plugins\`, enable in CE Settings → Plugins, verify:
  1. Menu items (`MCP: Start / Stop`, `MCP: Open Dashboard`, `MCP: Copy MCP URL`) appear.
  2. `Open Dashboard` opens `/ui` with valid session cookie.
  3. MCP client calls `ping`, `bridge_status`, `auto_identify_engine`, `read_memory`, `evaluate_lua`, `kb_save_note`, `kb_get_summary` without CE lag or crash.
  4. Disabling plugin / closing CE exits cleanly with zero crash dialogs.

- [ ] **Step 4: Commit release configuration and docs**
  ```bash
  git add Cargo.toml README.md
  git commit -m "chore: configure optimized release profile and add documentation"
  ```
