# Building & Development

---

## Prerequisites

- **OS:** Windows 10 / 11 (x64)
- **Rust Toolchain:** `x86_64-pc-windows-msvc` (Rust **2024** edition, MSVC build tools installed)
- **Target Host:** 64-bit Cheat Engine 7.5 / 7.6 / 7.7+ (`cheatengine-x86_64.exe` or AVX2 variant)

---

## Building the Release DLL

### Using `build.bat` (Recommended)

```bat
:: Run full unit + integration tests, then build Release\RCE_MCP_Bridge_x64.dll
build.bat --test

:: Non-interactive build for CI/scripts
build.bat --test --no-pause

:: Build without running tests
build.bat
```

`build.bat` performs pre-flight toolchain checks, optionally runs `cargo test`, compiles an LTO-optimized stripped DLL (`opt-level = 3`, `lto = true`, `codegen-units = 1`, `strip = true`), copies it to `Release\RCE_MCP_Bridge_x64.dll`, and prints the embedded PE `ProductVersion`, file size, SHA-256 hash, and elapsed build time.

### Using Cargo Directly

```powershell
# Run all unit & integration tests
cargo test

# Build release DLL (auto-increments VERSION by +0.0.1)
cargo build --release --target x86_64-pc-windows-msvc

# Build release DLL without incrementing VERSION
$env:RCE_NO_BUMP = "1"
cargo build --release --target x86_64-pc-windows-msvc
```

---

## Automatic Build Versioning (`VERSION` + `build.rs`)

- The single source of truth for the build version is the root [`VERSION`](../VERSION) file (starting at `1.0.0`).
- Every **release** build automatically increments `VERSION` by `+0.0.1` using **base-100 rollover**:
  `1.0.0 → 1.0.1 → … → 1.0.99 → 1.1.0 → … → 1.99.99 → 2.0.0`.
- `build.rs` embeds Windows PE `VS_VERSION_INFO` metadata (`FileVersion`, `ProductVersion`, `CompanyName: XoRLiO`, `LegalCopyright`, `FileDescription`) into `RCE_MCP_Bridge_x64.dll` and exports `APP_VERSION` at compile time so Cheat Engine's Plugins list, `ping`, `bridge_status`, `/health`, `server.json`, audit headers, and the Web Dashboard always stay in sync.
- Debug builds (`cargo build`, `cargo check`) and `cargo test` do **not** increment `VERSION`.
- Set `RCE_NO_BUMP=1` to suppress bumping during a release compilation.

---

## Testing Strategy

The repository includes both module-level unit tests and end-to-end integration tests in [`tests/integration_mcp.rs`](../tests/integration_mcp.rs) powered by `MockMemoryBackend` and `MockLuaExecutor` (no live Cheat Engine required):

- MCP `initialize`, `tools/list` slim-schema verification, pagination (`cursor`/`limit`), `?toolset=` query overrides, JSON-RPC batch arrays
- All 17 tool groups registered with zero duplicate names and preset filtering checks (`all`, `minimal`, `unity`, `unreal`)
- Policy enforcement (`readonly` blocks `write_memory`; `allow_shell=false` blocks `run_command`; `batch_commands` cannot bypass policy)
- Security guards (DNS rebinding `Host`, foreign `Origin`/`Referer`, cross-site `Sec-Fetch-Site`, Bearer auth, `HttpOnly; SameSite=Strict` cookies, security headers)
- Web UI APIs (`/ui/api/kb`, `/ui/api/jobs`, `/ui/api/patches`, `/ui/api/logs/files`) and live SSE flush (`/ui/events`)
- Auto-saved per-process JSONL audit logs (session headers + capped tool call lines)
- Live loopback 6-step `run_bridge_self_test` validation
- Native AOB code-injection fallback when CE returns an `ERROR:` marker
- CE FFI safety (`CEPlugin_GetVersion` null/size checks, `APP_VERSION` format, `should_auto_start_on_init`, busy-port fallback)

---

## Engineering & Safety Rules

When contributing or modifying code (see also [`AGENTS.md`](../AGENTS.md)):

1. **Zero-crash FFI boundary:** Wrap every `extern "system"` CE export and callback in `std::panic::catch_unwind`.
2. **Main-thread Lua only:** Never touch `lua_State*` off Cheat Engine's main thread. Always dispatch through `MainThreadLuaDispatcher` (`HWND_MESSAGE` + `PostMessageW` + `oneshot`) and restore `lua_gettop(L)`.
3. **Target game safety:** Never mutate variable-length heap allocations (`FString`/`TArray`) externally. Always enforce the `mode="break"` breakpoint watchdog (remove breakpoint **before** calling `debug_continue`).
4. **Branding:** Use `XoRLiO` and `https://xorlio.net`. Do not introduce legacy handles, local user paths, or old domains into committed code or docs.
5. **Verify before committing:** Run `cargo test` (and `cargo build --release` when modifying FFI/exports).

---

## Troubleshooting

| Symptom | Cause / Fix |
| :--- | :--- |
| **Status dot is amber (`Fallback`)** | Another process (or a second Cheat Engine instance) is holding port `8765`. Click **MCP: Copy MCP URL** or read `%LOCALAPPDATA%\CE-MCP\server.json` / `GET /health` to connect to the active fallback port, or click **MCP: Restart Server** after freeing `8765`. |
| **Status dot is gray (`Standby`)** | `auto_start_on_attach` is enabled and no target process is attached yet. Open a process in Cheat Engine to start the server automatically, or click **MCP: Start / Stop** to force-start it. |
| **Opening `/ui` returns `403 Forbidden`** | Direct access without a session cookie is blocked for security. Always open the dashboard via **Plugins → MCP: Open Dashboard**. |
| **`run_command` returns `PERMISSION_DENIED`** | `allow_shell` is disabled or `profile` is not `full`. Adjust in **Runtime Policy** or `config.json`. |
| **`build.bat` cannot overwrite `Release\RCE_MCP_Bridge_x64.dll`** | Cheat Engine currently has the DLL loaded. Disable the plugin or close Cheat Engine before rebuilding. |
| **`MONO_NOT_ATTACHED` / `UE_NOT_INITIALIZED`** | Call `mono_attach` first on Unity/Mono targets, or `ue_detect` first on Unreal Engine targets. Use `auto_identify_engine` to detect the engine automatically. |
| **`dbk_*` / `dbvm_*` errors** | DBK kernel driver or DBVM hypervisor must be enabled inside Cheat Engine settings first. |
| **MCP client fails after CE restart** | Streamable HTTP (`/mcp`) recovers automatically even with stale `Mcp-Session-Id` headers. Legacy SSE (`/sse`) clients must reconnect to `/sse` to obtain a fresh `sessionId`. |
| **Need to verify everything works end-to-end?** | Click **Plugins → MCP: Test Bridge** to run the 6-step diagnostic and copy the generated AI test prompt. |
