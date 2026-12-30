<div align="center">

# Rust-CheatEngine-MCP

**Zero-dependency native Rust x64 plugin for Cheat Engine**  
Embedded **MCP Server** · **Web Dashboard** · **Game Knowledge Base** · **Mono / Unity / .NET** · **External UE 4.25–5.5+ Reflection**

<br/>

[![Platform](https://img.shields.io/badge/Platform-Windows%20x64-0078D4?style=for-the-badge&logo=windows&logoColor=white)](docs/building-and-development.md)
[![Cheat Engine](https://img.shields.io/badge/Cheat%20Engine-7.5%20%7C%207.6%20%7C%207.7%2B-1E3A8A?style=for-the-badge)](docs/architecture.md)
[![Rust](https://img.shields.io/badge/Rust-2024%20Edition-DEA584?style=for-the-badge&logo=rust&logoColor=black)](Cargo.toml)
[![MCP](https://img.shields.io/badge/MCP-2025--03--26-0F766E?style=for-the-badge)](docs/tools-reference.md)
[![Tools](https://img.shields.io/badge/Tools-170%20in%2017%20Groups-6D28D9?style=for-the-badge)](docs/tools-reference.md)
[![License](https://img.shields.io/badge/License-MIT-16A34A?style=for-the-badge)](LICENSE)

<br/>

[Quick Start](#quick-start) · [MCP Clients](#mcp-client-configuration) · [Tool Groups](#tool-groups-17-groups--170-tools) · [Web Dashboard](#embedded-web-dashboard) · [Safety](#safety--reliability) · [Full Documentation](docs/README.md)

</div>

---

## Overview

Drop a **single native `.dll`** (`RCE_MCP_Bridge_x64.dll`) into Cheat Engine and turn it into a high-speed, AI-first reverse-engineering platform. No Python, no virtualenvs, no Named Pipes, and no external `.lua` scripts on disk.

| | Legacy Lua + Python Bridges | **Rust-CheatEngine-MCP** |
| :--- | :--- | :--- |
| **Installation** | Python + venv + packages + Lua script | **1 standalone `.dll`** |
| **Heavy RE Scans** | Single-threaded Lua on CE UI thread | **Multi-threaded native Rust (SSE2 + `rayon`)** |
| **UI Responsiveness** | Freezes during AOB / XRef / pointer scans | **Zero UI freezes (background Tokio runtime)** |
| **Unreal Engine 4/5** | External helper DLLs or manual Lua | **100% external native Rust reflection (UE 4.25–5.5+ LWC)** |
| **Safety Guardrails** | Manual breakpoint / write cleanup | **Auto Patch Journal + `break` watchdog + `catch_unwind`** |
| **Diagnostics** | Manual log inspection | **Built-in Web Dashboard, JSONL Audit Logs & 6-Step Self-Test** |

---

## Architecture at a Glance

```mermaid
flowchart LR
    AI["AI Client<br/>Claude · Cursor · Windsurf · Antigravity"] -->|"POST /mcp · /sse"| HTTP["Embedded Axum<br/>HTTP / SSE Server"]
    UI["Web Browser"] -->|"/ui + /ui/events"| HTTP
    HTTP --> Guard["Security & Policy Engine<br/>Host/Origin · CSRF · Bearer · Toolsets"]
    Guard --> Native["Native Rust Fast-Path<br/>PE · iced-x86 · SSE2 AOB · RTTI · UE4/5 · KB"]
    Guard --> Lua["Main-Thread Lua 5.3 Bridge<br/>HWND_MESSAGE + PostMessageW"]
    Native --> Target["Target Process (x64 / x86)"]
    Lua --> CE["Cheat Engine Core<br/>MemScan · Tables · AA · DBK/DBVM · Mono/.NET"]
    CE --> Target
```

- **Native Rust Fast-Path:** Memory I/O (honoring CE's DBK/kernel hooks via `ExportedFunctions`), PE32/PE64 + `.pdata` + RTTI analysis, `iced-x86` CFG disassembly, stable AOB generation, parallel SSE2 scanning, non-invasive memory diff watching, Per-Game Knowledge Base, and Unreal Engine reflection.
- **Safe Main-Thread Lua 5.3 Bridge:** Dispatches CE-exclusive subsystems (`MemScan`, `AddressList`, `Structure`, `AutoAssemble`, `TCC`, `DBK`/`DBVM`, `monoscript`/`unityscript`, `DotNetDataCollector`) safely onto CE's main thread with timeout enforcement and automatic `lua_gettop(L)` stack restoration.

> Deep dive: [**Architecture & Internals**](docs/architecture.md)

---

## Quick Start

1. **Grab the DLL:** Use the pre-built [`Release/RCE_MCP_Bridge_x64.dll`](Release/RCE_MCP_Bridge_x64.dll) or [build from source](#building-from-source).
2. **Copy to Cheat Engine:** Place `RCE_MCP_Bridge_x64.dll` inside your 64-bit Cheat Engine `plugins\` directory.
3. **Enable the plugin:** Launch `cheatengine-x86_64.exe` → **Edit → Settings → Plugins → Add new** → select `RCE_MCP_Bridge_x64.dll`.
4. **Attach to a process:** By default (`auto_start_on_attach: true`), the server waits in **Standby** until you open a target process, then starts automatically on `127.0.0.1:8765`.

### Cheat Engine `Plugins` Menu & Status Dot

A live colored status dot sits beside Cheat Engine's process label (with a rich hover tooltip showing URL, PID, fallback reason, and active SSE clients), mirrored in the **Plugins** menu using native dark-mode-safe 16×16 icons:

| Indicator | State | Meaning |
| :---: | :--- | :--- |
| 🟢 | **Online** | Listening on the preferred port (default `127.0.0.1:8765`). |
| 🟡 | **Fallback** | Preferred port was busy; auto-bound to `8766..=8795` (or ephemeral). |
| ⚪ | **Standby / Stopped** | Waiting for process attach or manually stopped. |
| 🔴 | **Error** | Listener failed to bind or initialize. |

| Menu Item | Action |
| :--- | :--- |
| **MCP: Start / Stop** | Manually start or stop the embedded HTTP/SSE server. |
| **MCP: Open Dashboard** | Launch the authenticated Web Dashboard (`/ui?token=...`) in your browser. |
| **MCP: Copy MCP URL** | Copy the active `http://127.0.0.1:<port>/mcp` endpoint to the clipboard. |
| **MCP: Restart Server** | Restart the server and retry binding the preferred port. |
| **MCP: Test Bridge** | Run the **6-Step Loopback Self-Test** and view a DPI-aware diagnostic dialog with a copyable AI test prompt. |
| **MCP: Open Logs Folder** | Open `%LOCALAPPDATA%\CE-MCP\` in Windows Explorer. |

---

## MCP Client Configuration

### Streamable HTTP (Recommended)

Works out of the box with **Claude Desktop**, **Cursor**, **Windsurf**, **Antigravity**, and any MCP `2025-03-26` client:

```json
{
  "mcpServers": {
    "cheat-engine": {
      "url": "http://127.0.0.1:8765/mcp"
    }
  }
}
```

### Per-Connection Toolset Presets

Keep AI context windows lean by appending `?toolset=<preset>` (or comma-separated group/tool names) to the endpoint URL:

| Endpoint | Tools | Best For |
| :--- | ---: | :--- |
| `/mcp?toolset=minimal` | **24** | Lightweight memory reading/writing, AOB, disasm, AA, and Lua |
| `/mcp?toolset=unreal` | **91** | Unreal Engine 4.25–5.5+ games (`unreal` + `kb` + `native_re` + core) |
| `/mcp?toolset=unity` | **98** | Unity Mono / IL2CPP & .NET games (`mono` + `kb` + `native_re` + core) |
| `/mcp?toolset=reverse` | **130** | Full native reverse engineering (no GUI/kernel/Mono/UE) |
| `/mcp?toolset=all` | **170** | Everything across all 17 tool groups (default) |

### Legacy SSE Transport & Discovery

- **SSE Stream:** `http://127.0.0.1:8765/sse`
- **Message Endpoint:** `http://127.0.0.1:8765/messages?sessionId=<id>`
- **Health Check:** `GET http://127.0.0.1:8765/health` (unauthenticated localhost identity check returning `X-CE-MCP-Server: Rust-CheatEngine-MCP`)
- **Live Discovery File:** `%LOCALAPPDATA%\CE-MCP\server.json` (atomically updated on every port/state/PID change)
- **Restart Resilient:** Streamable HTTP (`/mcp`) seamlessly accepts stale `Mcp-Session-Id` headers after restarts.

> If `auth_token` is configured in `config.json` or the Web Dashboard, send `Authorization: Bearer <token>` on `/mcp`, `/sse`, and `/messages`.

---

## Tool Groups (17 Groups / 170 Tools)

| Group | # | Path | Highlights |
| :--- | ---: | :--- | :--- |
| `core` | 16 | Native + Lua | `ping`, `bridge_status` (with Game KB hint), `batch_commands` (up to 100 calls), processes/modules/threads/regions, async jobs |
| `memory` | 19 | Native Rust | Raw/typed/string/struct I/O (auto-journaled), compare, CRC32/MD5/SHA-256, snapshots & diffs, alloc/protect, `undo_patch` |
| `scan` | 7 | Hybrid | Parallel SSE2 `aob_scan` / `aob_scan_module` + CE `memscan_first/next/get_results` & persistent sessions |
| `analysis` | 12 | Native Rust | `pe_info/exports/imports/functions/tls_callbacks`, `rtti_scan_module`, `find_xrefs`, `find_string_refs`, code caves, pointer validation |
| `native_re` | 12 | Native Rust | `disassemble_function_cfg`, callers/callees, `generate_stable_aob`, `resolve_vtable`, `auto_identify_engine`, `smart_struct_probe`, `watch_memory_diff`, labeled diffs, `dump_module`, parallel pointer scanner |
| `symbols` | 8 | CE Lua | Symbol resolution & registration, handler reinit, Windows PDB & kernel symbols |
| `structures` | 6 | CE Lua | CE Structures CRUD, `dissect_structure`, XML export |
| `table` | 7 | CE Lua | `AddressList` Memory Records CRUD, `.CT` load/save |
| `debug` | 12 | Lua + Watchdog | `trace` & `break` breakpoints with mandatory auto-resume watchdog, DR0–DR3 watchpoints, register context |
| `asm` | 6 | Hybrid | Native `iced-x86` `disassemble`, `assemble_instruction`, `auto_assemble`, code-injection (with native AOB fallback) & API hook generators |
| `exec` | 4 | CE Lua | `evaluate_lua`, `execute_code`, `inject_dll`, embedded TCC `compile_c_code` |
| `system` | 11 | Native WinAPI | Windows, screen, mouse/keys, clipboard, filesystem, `run_command` (gated by `allow_shell`) |
| `gui` | 3 | CE Lua | `get_ce_window_info`, `set_progress_state`, `show_message` |
| `kernel` | 6 | CE Lua | DBK CR3 / virtual-to-physical / physical reads & stealth DBVM hypervisor watches |
| `mono` | 19 | CE Lua | `mono_attach`, domains/assemblies/classes/fields/methods, JIT compile, object dissection, static fields, invoke, Unity (with safe read-only fallback), `.NET` |
| `unreal` | 12 | Native Rust | UE 4.25–5.5+ `ue_detect` (LWC `f64`), `FNamePool`, `UObject` search, `FField`/`FProperty` layouts, safe read/write, `UFunction`, `GWorld`, C++ SDK dump, CE Structure export |
| `kb` | 10 | Native Rust | Per-game persistent structs, symbols/AOB auto-revalidation (`kb_resolve_symbols`), notes, full-text search, Markdown/JSON export |

> Full tool-by-tool catalog, tiers, and all 15 error codes: [**MCP Tools Reference**](docs/tools-reference.md)

---

## Embedded Web Dashboard

Open **Plugins → MCP: Open Dashboard** to launch the single-file dark-mode dashboard built directly into the DLL:

- **Connection Snippets:** One-click copy tabs for **Claude / Cursor**, **MCP URL**, and **SSE**.
- **Live Request Inspector:** Real-time SSE log feed (`/ui/events`) with search filter, pretty-printed JSON args/results, resizable columns, dark scrollbars, **Auto-save logs** toggle, and **Open logs folder**.
- **Collapsible Operations & Knowledge Base Panel:**
  - **Game KB** — Browse saved structs, symbols, notes, and export Markdown.
  - **Patch Undo** — Inspect memory writes from `patch_journal.jsonl` and revert in 1 click.
  - **Async Jobs** — Monitor progress and cancel background scans.
  - **Runtime Policy** — Live-edit security profile, toolset preset, `allow_shell`, `auto_port_fallback`, `auto_start_on_attach`, and Bearer token.

---

## Safety & Reliability

- **Zero-Crash FFI Boundary:** Every `extern "system"` CE export and callback is wrapped in `std::panic::catch_unwind`.
- **Safe Memory I/O:** Enforces a **16 MiB** per-call transfer cap and skips `PAGE_GUARD` / `PAGE_NOACCESS` pages.
- **Persistent Patch Journal:** Every `write_memory`, `write_typed`, and `write_string` records original bytes to `%LOCALAPPDATA%\CE-MCP\patch_journal.jsonl` for 1-click Undo.
- **Mandatory Breakpoint Watchdog:** `mode="break"` breakpoints and hardware watchpoints default to a **30 s** watchdog that **removes the breakpoint before calling `debug_continue`** so the target game never stays frozen.
- **Safe Unreal Writes:** `ue_write_property` allows only fixed-size in-place writes and rejects `FString`/`TArray` heap mutations with `UNSAFE_WRITE`.
- **Loopback Web Security:** Enforces `Host` (`127.0.0.1`/`localhost`/`[::1]`), `Origin`/`Referer`/`Sec-Fetch-Site` CSRF checks, `HttpOnly; SameSite=Strict` session cookies, CSP headers, and optional constant-time Bearer authentication.
- **Per-Process Audit Logs:** Automatically persists session headers and capped tool call JSONL records to `%LOCALAPPDATA%\CE-MCP\logs\`.

<details>
<summary><b>Default <code>%LOCALAPPDATA%\CE-MCP\config.json</code></b></summary>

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

For stricter sessions, switch `profile` to `"readonly"` or `"analysis"`, set `allow_shell` to `false`, and optionally configure `auth_token`. See [**Configuration, Security & Diagnostics**](docs/configuration-and-security.md) for full details.

</details>

---

## Building from Source

Requires Windows x64 and the Rust `x86_64-pc-windows-msvc` toolchain (Rust **2024** edition):

```bat
build.bat --test
```

This runs the unit and integration test suite, compiles a stripped LTO-optimized DLL, and outputs `Release\RCE_MCP_Bridge_x64.dll` with embedded Windows PE version metadata (`VS_VERSION_INFO`).

### Automatic Versioning

- Tracked in [`VERSION`](VERSION) starting at `1.0.0`.
- Release builds automatically bump `+0.0.1` with base-100 rollover (`1.0.0 → … → 1.0.99 → 1.1.0 → … → 1.99.99 → 2.0.0`).
- Debug builds and `cargo test` do **not** increment `VERSION`. Set `RCE_NO_BUMP=1` to skip bumping on a release build.

---

## Documentation

| Document | Contents |
| :--- | :--- |
| [**docs/README.md**](docs/README.md) | Documentation hub and task-based navigation |
| [**docs/architecture.md**](docs/architecture.md) | Dual-path engine, CE SDK v6 FFI, Lua dispatcher, HTTP routes, storage layout, repo map |
| [**docs/tools-reference.md**](docs/tools-reference.md) | All **170 tools**, presets, tiers, batching, pagination, and all **15 error codes** |
| [**docs/configuration-and-security.md**](docs/configuration-and-security.md) | `config.json`, policy matrix, network/UI security, safety guardrails, audit logs, Self-Test |
| [**docs/building-and-development.md**](docs/building-and-development.md) | Building, versioning, test suite, engineering rules, troubleshooting FAQ |

---

<div align="center">

Built by **[XoRLiO](https://xorlio.net)** · Licensed under **[MIT](LICENSE)**

</div>
