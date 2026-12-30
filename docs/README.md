# Rust-CheatEngine-MCP Documentation

Welcome to the complete technical documentation for **Rust-CheatEngine-MCP** (`RCE_MCP_Bridge_x64.dll`), a zero-dependency native Rust x64 plugin for **Cheat Engine 7.5 / 7.6 / 7.7+** that embeds an AI-first **Model Context Protocol (MCP)** server, a local **Web Dashboard**, a **Per-Game Knowledge Base**, **Mono / Unity / .NET** introspection, and a **100% external Unreal Engine 4.25–5.5+** reflection engine inside Cheat Engine.

- **Author:** [XoRLiO](https://xorlio.net)
- **Repository:** [github.com/XoRLiO/Rust-CheatEngine-MCP](https://github.com/XoRLiO/Rust-CheatEngine-MCP)
- **License:** [MIT](../LICENSE)
- **MCP Protocol Version:** `2025-03-26`

---

## Documentation Index

| Guide | Description |
| :--- | :--- |
| [**Architecture & Internals**](architecture.md) | Hybrid dual-path execution engine, CE SDK v6 FFI safety, main-thread Lua 5.3 dispatcher, lifecycle watcher, port fallback & discovery, Web Dashboard UI, HTTP endpoints, storage layout, and module map. |
| [**MCP Tools Reference**](tools-reference.md) | Complete catalog of all **170 tools across 17 groups**, toolset presets (`minimal`, `reverse`, `unity`, `unreal`, `all`), batching, pagination, compact schemas, and all 15 error codes. |
| [**Configuration, Security & Diagnostics**](configuration-and-security.md) | `config.json` reference, security profiles & tiers, DNS rebinding/CSRF/Bearer/cookie protection, target game safety guardrails (Patch Journal, break watchdog, fixed-size UE writes), per-process JSONL audit logs, and 6-step Bridge Self-Test. |
| [**Building & Development**](building-and-development.md) | Toolchain prerequisites, `build.bat` & Cargo release builds, automatic PE versioning (`VERSION` + `build.rs`), testing, engineering rules, and troubleshooting FAQ. |

---

## Quick Navigation by Task

- **Just installing the plugin?** See the [Quick Start](../README.md#quick-start) in the main README.
- **Connecting Claude Desktop, Cursor, Windsurf, or Antigravity?** See [MCP Client Setup](../README.md#mcp-client-configuration) and [Toolset Presets](tools-reference.md#toolset-presets).
- **Looking up a specific tool name or security tier?** Check the [MCP Tools Reference](tools-reference.md).
- **Hardening security or enabling Bearer authentication?** See [Configuration, Security & Diagnostics](configuration-and-security.md).
- **Compiling from source or contributing?** Read [Building & Development](building-and-development.md).
- **Verifying your live bridge?** Click **Plugins → MCP: Test Bridge** inside Cheat Engine to run the built-in [6-Step Self-Test](configuration-and-security.md#6-step-bridge-self-test).
