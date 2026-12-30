# Rust-CheatEngine-MCP

A single-file, zero-dependency **native Rust `.dll` plugin** (`rust_ce_mcp.dll`) for **Cheat Engine 7.5 / 7.6 (x64)** that exposes a high-speed, AI-first **Model Context Protocol (MCP)** server directly from inside Cheat Engine — with **no Python, no Named Pipes, and no external runtime dependencies**.

> **Status:** Architecture & implementation plan complete; active development starting.

## Highlights

- **1 File, 0 Dependencies:** Drop `rust_ce_mcp.dll` into `Cheat Engine\plugins\` and enable it in CE Settings.
- **Streamable HTTP (`/mcp`) & Legacy SSE (`/sse`):** Built-in `tokio` + `axum` MCP server plus an embedded, CSRF-protected **Web Dashboard (`/ui`)** for settings, live AI request logs, async jobs, patch undo, and game notes.
- **Hybrid Dual-Path Engine:**
  - **Native Rust Fast-Path (background threads, 10–100x faster):** Memory R/W (via CE's `ExportedFunctions`, automatically respecting DBK/kernel settings), PE & `.pdata` parsing, `iced-x86` CFG disassembler, parallel SIMD AOB scanning, XRefs, RTTI/vtable resolution, multi-threaded pointer scanning, and non-invasive high-frequency `watch_memory_diff`.
  - **Direct In-Process Lua 5.3 Bridge (CE main thread):** Dynamically binds CE's `lua53-64.dll` via a non-deadlocking `HWND_MESSAGE` dispatcher for `MemScan`, `AddressList`, `Structures`, `AutoAssemble`, `DBK/DBVM`, `debug`, and `evaluate_lua`.
- **Game Engine Introspection for AI Agents:**
  - **Mono / Unity / .NET:** Full domain/assembly/class/field/method enumeration, JIT method compilation (`mono_compile_method`), object dissection, and Unity hierarchy helpers.
  - **Native Unreal Engine 4/5 (UE 4.25–5.5+):** 100% external read-only discovery of `GObjects`, `FNamePool`, `GWorld`, `UClass`, `FField`/`FProperty` (including UE5 LWC `f64`), SDK class header dumps, and safe fixed-size property writes.
- **Per-Game Persistent Knowledge Base (`Game KB`):** Automatically saves discovered structures (`Player`, `Enemy`, `Camera`), symbols, AOB signatures, pointer chains, and RE notes per game (`%LOCALAPPDATA%\CE-MCP\games\`) and auto-resolves them across game restarts.
- **Zero-Crash Guardrails:** `catch_unwind` on every FFI boundary, `PostMessageW` + timeout Lua dispatch, mandatory `mode="break"` breakpoint watchdog that removes the BP before resuming, and `PAGE_GUARD`/`PAGE_NOACCESS` scan protection.

## Documentation

- **Architecture & Design Spec:** [`docs/superpowers/specs/2026-12-30-rust-ce-mcp-dll-design.md`](docs/superpowers/specs/2026-12-30-rust-ce-mcp-dll-design.md)
- **Implementation Plan:** [`docs/superpowers/plans/2026-12-30-rust-ce-mcp-dll.md`](docs/superpowers/plans/2026-12-30-rust-ce-mcp-dll.md)

## Author & License

Created by **XoRLiO** ([https://xorlio.net](https://xorlio.net)).  
Licensed under the [MIT License](LICENSE).
