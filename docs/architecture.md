# Architecture & Internals

**Rust-CheatEngine-MCP** (`RCE_MCP_Bridge_x64.dll`) replaces multi-process Lua + Python + Named Pipe bridges with a single self-contained native x64 DLL loaded directly into 64-bit Cheat Engine (`cheatengine-x86_64.exe`).

---

## High-Level Architecture

The plugin uses a **Hybrid Dual-Path Execution Model** combining background native Rust performance with thread-safe in-process Lua 5.3 access to Cheat Engine internals:

```mermaid
flowchart TD
    AI["AI Client (Claude / Cursor / Windsurf / Antigravity)"] -->|"POST /mcp (Streamable HTTP) or /sse"| HTTP["Axum HTTP Server (Tokio Runtime)"]
    Browser["Web Browser"] -->|"GET /ui + SSE /ui/events"| HTTP

    HTTP --> Sec["Security Middleware (Host / Origin / CSRF / Auth)"]
    Sec --> Policy["Policy Engine & Toolset Filter"]
    Policy --> Reg["ToolRegistry (170 tools, 17 groups) + batch_commands + Async Jobs"]

    Reg -->|"Fast-Path (Background Threads)"| Native["Native Rust RE Engine"]
    Reg -->|"CE-Internal Path"| LuaDisp["Main-Thread Lua 5.3 Dispatcher (HWND_MESSAGE + PostMessageW)"]

    Native -->|"ExportedFunctions / WinAPI"| Target["Target Process (x64 / x86)"]
    Native -->|"PE, iced-x86, SSE2 AOB, RTTI, UE 4.25-5.5+, Game KB"| Target

    LuaDisp -->|"CE Main UI Thread (lua_pcall + lua_gettop restore)"| CELua["Embedded helper.lua + CE Lua 5.3"]
    CELua -->|"MemScan, AddressList, Structures, AA, TCC, DBK/DBVM, Mono/.NET"| CE["Cheat Engine Core"]
    CE --> Target
```

### Why Hybrid Dual-Path?

| Execution Path | Used For | Advantages |
| :--- | :--- | :--- |
| **Native Rust Fast-Path** | Memory I/O (respecting CE's DBK/kernel hooks via `ExportedFunctions`), PE32/PE64 + `.pdata` + RTTI parsing, `iced-x86` disassembly & CFG, stable AOB generation, SSE2 + `rayon` parallel AOB/pointer scanning, memory diff watcher, Per-Game Knowledge Base, and external UE 4.25–5.5+ reflection. | Multi-threaded background execution, zero Cheat Engine UI freezes, deterministic memory safety, low latency. |
| **Safe Main-Thread Lua 5.3 Bridge** | CE-exclusive subsystems: `MemScan`, `AddressList` / `.CT` tables, CE `Structure`, `AutoAssemble`, `TCC`, `DBK`/`DBVM`, `monoscript`/`unityscript`, `DotNetDataCollector`, CE debugger APIs, and `evaluate_lua`. | 100% compatibility with Cheat Engine's native GUI, Lua APIs, symbols, and kernel drivers without crashing CE's single-threaded Lua VM. |

---

## Core Subsystems

### 1. Cheat Engine SDK v6 FFI (`src/ce_sdk/`, `src/lib.rs`)

- Exports the three required Win64 ABI (`extern "system"`) symbols:
  - `CEPlugin_GetVersion`
  - `CEPlugin_InitializePlugin`
  - `CEPlugin_DisablePlugin`
- Copies `CeExportedFunctions` **by value** during initialization (validating `sizeof_exported_functions`), because Cheat Engine passes a temporary pointer.
- Wraps **every** `extern "system"` export and menu callback in `std::panic::catch_unwind` so a Rust panic can never unwind across the FFI boundary into Cheat Engine.
- **Process Attachment Safety:** Monitors `OpenedProcessID` / process changes cleanly and clears stale caches (UE context, Mono attachment flag, active jobs) whenever the target PID changes.

### 2. Main-Thread Lua 5.3 Dispatcher (`src/lua_bridge/`)

Cheat Engine's embedded `lua53-64.dll` is strictly single-threaded. Calling `lua_State*` from a Tokio worker thread will corrupt or crash Cheat Engine.

To solve this safely:
1. Symbols are resolved dynamically from the already-loaded `lua53-64.dll` via `GetModuleHandleA` + `GetProcAddress` (zero link-time `.lib` dependency).
2. A hidden `HWND_MESSAGE` message-only window is created on CE's main thread during plugin initialization.
3. Worker threads enqueue requests with a `oneshot` response channel and notify the main thread via `PostMessageW`.
4. Inside the main-thread handler, the embedded `helper.lua` method runs under `lua_pcall` with timeout enforcement and automatic `lua_gettop(L)` stack restoration.
5. On plugin unload (`CEPlugin_DisablePlugin`), active MCP breakpoints are removed, halted targets are resumed, the HTTP server shuts down gracefully (with SSE stream cancellation), and the dispatcher tears down cleanly.

### 3. Lifecycle Watcher (`src/lib.rs`)

A lightweight background loop runs every `500 ms` independently of the HTTP server state:
- **PID Change Detection:** Polls the attached process every tick. On attach/switch, cancels stale async jobs, invalidates cached UE/Mono contexts, and updates `server.json`.
- **Auto-Start on Attach:** When `auto_start_on_attach` is `true` (default), Cheat Engine launches with the MCP server in **Standby** (`No Process Selected`). As soon as a target process is attached, the server automatically starts (clearing any prior manual stop).
- **UI Self-Healing:** Re-applies the CE status dot and menu icons shortly after cold CE startup if `MainForm` was not yet ready during `CEPlugin_InitializePlugin`.
- **Live CE UI Sync:** Pushes status dot color/tooltip and menu header caption updates safely onto CE's main thread whenever server state, bound port, PID, request count, or SSE client count changes.

### 4. Native Cheat Engine UI Integration (`src/icons.rs`, `src/lua_bridge/helper.lua`)

- **Live Status Dot:** Rendered beside Cheat Engine's `ProcessLabel` with a rich multi-line hover tooltip showing server status, endpoint URL, fallback state, attached PID, and active SSE clients:
  - **Green:** Online on configured preferred port.
  - **Amber:** Online on an automatic fallback port (preferred port was busy).
  - **Gray / Dim:** Standby (waiting for process attach) or Stopped.
  - **Red:** Bind/runtime error.
- **Dark-Mode-Safe `Plugins` Menu Icons:** Appends 16×16 icons directly into Cheat Engine's native `MainForm.Menu.Images` (`TImageList`) so icons render cleanly in CE 7.5, 7.6, and 7.7+ dark mode.
- **Registered Menu Actions:**
  1. **MCP: Online / Fallback / Standby / Stopped / Error** — Live status header (kept `Enabled = true` so Windows renders the colored indicator vividly).
  2. **MCP: Start / Stop** — Toggle the HTTP/SSE server manually.
  3. **MCP: Open Dashboard** — Starts the server if needed and opens `/ui?token=<session_token>` in the default browser.
  4. **MCP: Copy MCP URL** — Copies the active `http://127.0.0.1:<port>/mcp` endpoint to the clipboard.
  5. **MCP: Restart Server** — Restarts the server and retries the preferred port.
  6. **MCP: Test Bridge** — Runs the 6-step end-to-end loopback diagnostic and opens a DPI-aware result dialog with a copyable AI agent test prompt.
  7. **MCP: Open Logs Folder** — Opens `%LOCALAPPDATA%\CE-MCP\` in Windows Explorer.

### 5. Resilient Port Binding & Discovery (`src/lib.rs`, `src/state.rs`)

1. Tries `127.0.0.1:<port>` (default `8765`) up to **4 attempts** (~450 ms) so rapid CE restarts reclaim the preferred port cleanly.
2. If still `AddrInUse` and `auto_port_fallback` is `true`, sequentially tries `<port>+1 ..= <port>+30` (`8766..=8795`).
3. If all 30 fallback ports are busy, binds an OS-assigned ephemeral loopback port (`0`).
4. Records the fallback reason, turns the CE status dot **amber**, and writes discovery metadata atomically to `%LOCALAPPDATA%\CE-MCP\server.json`.
5. Exposes unauthenticated localhost identity/status metadata at `GET /health` with header `X-CE-MCP-Server: Rust-CheatEngine-MCP`.

### 6. HTTP Server & MCP Transports (`src/mcp/http.rs`, `src/web_ui/mod.rs`)

| Route | Method | Auth | Purpose |
| :--- | :--- | :--- | :--- |
| `/health` | `GET` | Host/Origin check only | Server identity, version, port, fallback status, attached process, and discovery metadata. |
| `/mcp` | `POST` | Host/Origin + optional Bearer | Primary **Streamable HTTP** MCP JSON-RPC 2.0 endpoint (supports `?toolset=...`, JSON-RPC batch arrays, and stateless restart recovery accepting stale `Mcp-Session-Id`). |
| `/mcp` | `GET` | Host/Origin + optional Bearer | Streamable HTTP server-initiated SSE notification stream (15 s keep-alive). |
| `/mcp` | `DELETE` | Host/Origin + optional Bearer | Streamable HTTP session termination (returns `204 No Content`). |
| `/sse` | `GET` | Host/Origin + optional Bearer | Legacy SSE transport stream emitting `endpoint` event pointing to `/messages?sessionId=<id>`. |
| `/messages` | `POST` | Host/Origin + optional Bearer | Legacy SSE message ingestion (`?sessionId=<id>&toolset=...`). |
| `/ui`, `/ui/` | `GET` | Host/Origin + `?token=` or cookie | Embedded single-file Web Dashboard (mints `HttpOnly; SameSite=Strict` session cookie). |
| `/ui/events` | `GET` | Host/Origin + cookie or `?token=` | Live dashboard SSE stream (immediately flushes `event: connected`, then streams tool calls, config updates, etc.). |
| `/ui/api/status` | `GET` | Host/Origin + cookie | Live telemetry snapshot (server, process, engine, anti-cheat, Mono/UE state, counts, config). |
| `/ui/api/config` | `GET` / `POST` | Host/Origin + CSRF + cookie | Read or atomically update `config.json` live (emits `notifications/tools/list_changed`). |
| `/ui/api/logs` | `GET` | Host/Origin + cookie | Recent in-memory tool call events for the live inspector table. |
| `/ui/api/logs/files` | `GET` | Host/Origin + cookie | Lists persisted per-process daily JSONL audit log files in `logs/`. |
| `/ui/api/logs/open-folder` | `POST` | Host/Origin + CSRF + cookie | Opens `%LOCALAPPDATA%\CE-MCP\logs\` in Windows Explorer. |
| `/ui/api/kb` | `GET` / `POST` | Host/Origin + CSRF (POST) + cookie | Inspect, update, or export (`?format=markdown`) the Per-Game Knowledge Base. |
| `/ui/api/jobs` | `GET` | Host/Origin + cookie | Lists active and recent background async jobs. |
| `/ui/api/jobs/cancel` | `POST` | Host/Origin + CSRF + cookie | Cancels a running background job by ID. |
| `/ui/api/patches` | `GET` | Host/Origin + cookie | Lists recorded memory patches in the Patch Journal. |
| `/ui/api/patches/undo` | `POST` | Host/Origin + CSRF + cookie | Reverts a recorded memory patch by ID. |
| `/ui/api/patches/drop` | `POST` | Host/Origin + CSRF + cookie | Clears Patch Journal entries without modifying memory. |

### 7. Embedded Web Dashboard (`src/web_ui/index.html`)

A modern dark-mode control center embedded directly into the DLL via `include_str!("index.html")`:
- **Connection Panel:** One-click snippets for **Claude / Cursor**, **MCP URL**, and **SSE**.
- **Live Request Log Inspector:** Real-time SSE feed with search filter, pretty-printed JSON payload/response inspector, resizable columns, dark scrollbars, `Auto-save logs` toggle, **Open logs folder**, and display clear.
- **Collapsible Operations & Knowledge Base Panel** with 4 tabs:
  - **Game KB** — Browse saved structs, symbols, and notes, and export Markdown.
  - **Patch Undo** — Inspect memory writes from the Patch Journal and revert them in 1 click.
  - **Async Jobs** — Monitor and cancel long-running background scans.
  - **Runtime Policy** — Switch security profile (`readonly` / `analysis` / `patch` / `full`), toolset preset, `allow_shell`, `auto_port_fallback`, `auto_start_on_attach`, and Bearer token live.

---

## Persistent Data Layout

All runtime data is stored under `%LOCALAPPDATA%\CE-MCP\` (falling back to `%TEMP%\CE-MCP\` if `LOCALAPPDATA` is unset):

```text
%LOCALAPPDATA%\CE-MCP\
├── config.json                  # Persistent plugin & MCP configuration (atomic temp+rename writes)
├── server.json                  # Atomic live discovery file (active port, URLs, running state, PID)
├── plugin.log                   # Timestamped plugin lifecycle, port fallback, and panic/error log
├── patch_journal.jsonl          # Persistent memory write history for 1-click Undo
├── games\
│   └── <game_id>.json           # Per-Game Knowledge Base (structs, symbols, AOBs, notes, PE fingerprint)
└── logs\
    └── <proc_slug>_YYYY-MM-DD.jsonl   # Per-process daily audit logs (session_header + tool_call lines)
```

---

## Source Repository Map

```text
Rust-CheatEngine-MCP/
├── Cargo.toml                   # Crate metadata (Rust 2024 edition, cdylib + rlib -> RCE_MCP_Bridge_x64.dll)
├── build.rs                     # Auto-versioning (+0.0.1, base-100 rollover) & Windows VS_VERSION_INFO embedding
├── build.bat                    # Colored Windows release builder (--test, --no-pause) -> Release\
├── VERSION                      # Single source of truth for build version (e.g. 1.0.x)
├── Release\
│   └── RCE_MCP_Bridge_x64.dll   # Pre-built stripped, LTO-optimized x64 plugin binary
├── docs\                        # Full project documentation
├── tests\
│   └── integration_mcp.rs       # End-to-end Axum/MCP/Security/SSE/Logging/Toolset integration tests
└── src\
    ├── lib.rs                   # CEPlugin_* exports, lifecycle watcher, port fallback, menu callbacks
    ├── config.rs                # Config schema, defaults, atomic load/save
    ├── error.rs                 # Structured ToolError & 15 ErrorCode variants
    ├── state.rs                 # Shared AppState, process metadata, audit logs, discovery file, SSE broadcast
    ├── policy\mod.rs            # Profile/Tier authorization & toolset preset filtering
    ├── jobs\mod.rs              # Background async JobManager
    ├── journal\mod.rs           # Persistent PatchJournal with Undo support
    ├── self_test.rs             # 6-step loopback Bridge Self-Test & AI agent prompt builder
    ├── icons.rs                 # Embedded icons for CE menu & status dot
    ├── ce_sdk\                  # CE SDK v6 structs, safe copy_exported_functions, MemoryBackend (16 MiB cap)
    ├── lua_bridge\              # Dynamic lua53-64.dll loader, HWND_MESSAGE dispatcher, embedded helper.lua
    ├── mcp\                     # ToolRegistry, JSON-RPC 2.0 handler, batch_commands, HTTP/SSE router
    ├── web_ui\                  # Dashboard API routes, CSRF/cookie/Host/Origin security, embedded index.html
    ├── kb\                      # Per-Game Knowledge Base store & 10 kb_* MCP tools
    └── tools\                   # All remaining tool group implementations:
        ├── mod.rs               # build_all_tools() wiring all 17 groups (170 tools)
        ├── core.rs              # core (16)
        ├── memory.rs            # memory (19)
        ├── system.rs            # system (11)
        ├── pe_analysis.rs       # analysis PE/RTTI (6) + native_re dump_module (1)
        ├── disasm.rs            # asm disassemble (1) + analysis boundaries (1) + native_re CFG/AOB/vtable (4)
        ├── scanner.rs           # scan AOB (2) + analysis xrefs/caves/ptrs (5) + native_re all-mod/ptr (2)
        ├── native_re.rs         # native_re engine ID, struct probe, diff watch, labeled diff, typed chain (5)
        ├── ce_lua_tools.rs      # scan MemScan (5), asm CE (5), symbols (8), structures (6), table (7), exec (4), gui (3), kernel (6)
        ├── debug.rs             # debug (12) + mandatory mode="break" watchdog & DR0-DR3 tracking
        ├── mono.rs              # mono / Unity / IL2CPP / .NET (19)
        └── unreal\              # External UE 4.25-5.5+ reflection engine & unreal (12)
```
