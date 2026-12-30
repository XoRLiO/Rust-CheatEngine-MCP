# Rust-CheatEngine-MCP (`RCE_MCP_Bridge_x64.dll`)

> Zero-dependency native Rust x64 plugin for **Cheat Engine 7.5 / 7.6** hosting an AI-First **MCP Server** (Streamable HTTP + Legacy SSE), embedded **Web Dashboard** (`/ui`), **Per-Game Persistent Knowledge Base**, **Mono / Unity / .NET** introspection, and a **100% external Unreal Engine 4.25–5.5+** reflection engine.

- **Author:** [XoRLiO](https://xorlio.net)
- **Website:** https://xorlio.net
- **License:** MIT

---

## Key Highlights

- **Single Zero-Dependency `.dll`:** Drop `RCE_MCP_Bridge_x64.dll` into `Cheat Engine\plugins\` and enable it in **Edit → Settings → Plugins**. No Python, no virtualenvs, no Named Pipes, no external `.lua` files on disk.
- **Hybrid Dual-Path Architecture:**
  - **Native Rust Fast-Path:** Memory read/write (respecting CE's DBK/kernel hooks via `ExportedFunctions`), PE32/PE64 + `.pdata` + RTTI parser, `iced-x86` CFG disassembler & stable AOB generator, SSE2 + `rayon` parallel AOB/pointer scanners, non-invasive high-frequency memory diff watcher, Per-Game Knowledge Base, and native UE 4.25–5.5+ reflection all run in background threads without freezing CE's UI.
  - **Safe Main-Thread Lua 5.3 Bridge:** CE-internal features (`MemScan`, `AddressList`, `Structure`, `AutoAssemble`, `TCC`, `DBK/DBVM`, `monoscript`/`unityscript`, `DotNetDataCollector`) run on CE's main thread via a hidden `HWND_MESSAGE` + `PostMessageW` + `oneshot` timeout dispatcher with automatic `lua_gettop(L)` stack restoration.
- **Zero-Crash & Target Safety Guardrails:**
  - Every `extern "system"` CE export and menu callback is wrapped in `std::panic::catch_unwind`.
  - Reads/writes enforce a 16 MiB transfer cap and skip `PAGE_GUARD` / `PAGE_NOACCESS` pages.
  - Every memory write is auto-recorded in a persistent **Patch Journal** (`%LOCALAPPDATA%\CE-MCP\patch_journal.jsonl`) with 1-click Undo in MCP and the Web Dashboard.
  - `mode="break"` breakpoints enforce a mandatory auto-resume watchdog (default 30s) that **removes the breakpoint first and then calls `debug_continue`** so the target game never stays frozen.
  - `ue_write_property` is strictly restricted to fixed-size in-place writes (primitives, `BoolProperty` bitmasks, `FVector`/`FRotator`/`FQuat`, pointers) and rejects `FString`/`TArray` heap mutations with `UNSAFE_WRITE`.
  - Local Web Dashboard (`/ui`) enforces `Host` (`127.0.0.1`/`localhost`), `Origin`/`Referer`/`Sec-Fetch-Site` checks, and `HttpOnly; SameSite=Strict` session cookies minted via **Plugins → MCP: Open Dashboard**.

---

## Installation

1. Build or download `RCE_MCP_Bridge_x64.dll` (`Release\RCE_MCP_Bridge_x64.dll`).
2. Copy `RCE_MCP_Bridge_x64.dll` into your 64-bit Cheat Engine `plugins\` directory.
3. Launch 64-bit Cheat Engine (`cheatengine-x86_64.exe`), open **Edit → Settings → Plugins → Add new**, and select `RCE_MCP_Bridge_x64.dll`.
4. Use the **Plugins** menu (decorated with live status indicator and custom icons):
   - **MCP: Online / Fallback / Stopped** — Live server status header matching the glowing dot indicator placed to the left of Cheat Engine's process label.
   - **Start / Stop MCP Server** — Toggle the embedded HTTP/SSE server.
   - **Open Web Dashboard** — Opens the authenticated Web UI at `http://127.0.0.1:<port>/ui?token=...`.
   - **Copy MCP URL** — Copies the active Streamable HTTP endpoint to the clipboard.
   - **Restart MCP Server** — Restarts the server and retries the preferred port (default `8765`).
   - **Open Logs & Config Folder** — Opens `%LOCALAPPDATA%\CE-MCP`.

### Resilient Port Binding & Discovery
- By default, the plugin tries `127.0.0.1:8765`. If another process or legacy bridge holds that port (`auto_port_fallback: true`), it automatically binds to the next free port (`8766..=8795`, or an ephemeral port), turns the CE status dot **amber**, and logs the fallback reason.
- Live discovery metadata is written atomically to `%LOCALAPPDATA%\CE-MCP\server.json` (and served unauthenticated on localhost at `GET /health`).
- Streamable HTTP (`POST /mcp`) is restart-resilient and accepts stale `Mcp-Session-Id` headers seamlessly without returning "No active session".

---

## MCP Client Configuration

### Streamable HTTP (Recommended — Claude Desktop, Cursor, Windsurf, Antigravity)

```json
{
  "mcpServers": {
    "cheat-engine": {
      "url": "http://127.0.0.1:8765/mcp"
    }
  }
}
```

You can also filter the exposed toolset per connection via query parameter:

- `http://127.0.0.1:8765/mcp?toolset=minimal` (~24 essential tools)
- `http://127.0.0.1:8765/mcp?toolset=reverse` (native RE suite)
- `http://127.0.0.1:8765/mcp?toolset=unity` (Unity / Mono / IL2CPP / .NET + KB + native RE)
- `http://127.0.0.1:8765/mcp?toolset=unreal` (Unreal Engine 4/5 + KB + native RE)
- `http://127.0.0.1:8765/mcp?toolset=all` (all 17 tool groups)

### Legacy SSE Transport

- SSE Stream: `http://127.0.0.1:8765/sse`
- Message Endpoint: `http://127.0.0.1:8765/messages?sessionId=<id>`

---

## Tool Groups (17 Groups)

| Group | Execution Path | Highlights |
| :--- | :--- | :--- |
| `core` | Native Rust + Lua | `ping`, `bridge_status` (with Game KB hint), `batch_commands`, processes/modules/threads/regions, Async Jobs (`start/get/wait/cancel/list`) |
| `memory` | Native Rust | Raw/typed/string/struct read & write (auto-logged to Patch Journal), compare, CRC32/MD5/SHA-256, snapshots & diffs, `list/undo/drop_patches` |
| `scan` | Hybrid (SSE2 + Lua) | Parallel SSE2 `aob_scan` / `aob_scan_module` + CE `memscan_first/next/get_results/persistent` with busy guard |
| `analysis` | Native Rust | `pe_info`, `pe_exports`, `pe_imports`, `pe_functions` (`.pdata`), `pe_tls_callbacks`, `rtti_scan_module`, `find_xrefs`, `find_string_refs`, `find_code_caves`, pointer validation |
| `symbols` | CE Main-Thread Lua | `get_symbol_address`, `get_address_info`, `register/unregister_symbol`, `reinitialize_symbols`, Windows/Kernel symbols |
| `structures` | CE Main-Thread Lua | `create_structure`, `get/add_structure_element`, `dissect_structure`, `export_structure_xml`, `delete_structure` |
| `table` | CE Main-Thread Lua | `get_address_list`, `create/delete_memory_record`, `get/set_memory_record_value`, `load/save_table` |
| `debug` | Lua + Rust Watchdog | Breakpoints (`trace`/`break` with mandatory auto-resume watchdog), 4-slot DR0–DR3 tracking, register context |
| `asm` | Hybrid (`iced-x86` + Lua) | Native `disassemble`, `assemble_instruction`, `auto_assemble`, `auto_assemble_check`, injection & API hook templates |
| `exec` | CE Main-Thread Lua | `evaluate_lua`, `execute_code`, `inject_dll`, `compile_c_code` (TCC) |
| `system` | Native WinAPI | Windows, clipboard, screen, cursor, keyboard, files, `run_command` (strictly gated by `allow_shell=true`) |
| `gui` | CE Main-Thread Lua | `show_message`, `get_ce_window_info`, `set_progress_state` |
| `kernel` | CE Main-Thread Lua | `dbk_get_cr3`, `dbk_get_physical_address`, `dbk_read_physical`, `dbvm_start/poll/stop_watch` |
| `mono` | CE Lua (`monoscript`/`unityscript`/`.NET`) | 19 tools: `mono_attach`, domains/assemblies/classes/fields/methods, JIT `mono_compile_method`, object dissection, static fields, `unity_*` with safe read-only fallback, `dotnet_enum_classes` |
| `unreal` | 100% Native Rust | 12 tools: `ue_detect` (UE 4.25–5.5+ LWC `f64`), `ue_resolve_fname`, `ue_find_objects`, `ue_get_class_layout`, `ue_read/write_property`, `ue_find_functions`, `ue_get_world`, `ue_dump_sdk_class`, `ue_export_to_ce_structure` |
| `kb` | 100% Native Rust | 10 tools: per-game persistent structs, symbols/AOB auto-revalidation (`kb_resolve_symbols`), notes, full-text search, Markdown/JSON export |
| `native_re` | 100% Native Rust | 12 tools: `disassemble_function_cfg`, `generate_stable_aob`, `resolve_vtable`, `dump_module`, `aob_scan_all_modules`, `find_pointer_chains_parallel`, `auto_identify_engine`, `smart_struct_probe`, `watch_memory_diff`, `diff_memory_snapshots_labeled`, `read_pointer_chain_typed`, `find_callers_and_callees` |

---

## Building from Source

Requires Rust (`x86_64-pc-windows-msvc` toolchain, Rust 2024 edition):

```bat
build.bat --test
```

This runs the complete unit + integration test suite and outputs the stripped, LTO-optimized DLL to `Release\RCE_MCP_Bridge_x64.dll` with embedded Windows PE version metadata (`VS_VERSION_INFO`).

### Automatic Build Versioning
- The build version is tracked in [`VERSION`](VERSION) starting at `1.0.0`.
- Each release compilation (`cargo build --release` or `build.bat`) automatically increments the version by `+0.0.1` with base-100 rollover (`1.0.0 → 1.0.1 → … → 1.0.99 → 1.1.0 → … → 1.99.99 → 2.0.0`) and embeds it into both the Windows DLL properties (`FileVersion` / `ProductVersion`) and all runtime/MCP/UI endpoints.
- Debug builds and `cargo test` do **not** increment `VERSION`. To run a release build without bumping, set `RCE_NO_BUMP=1`.
