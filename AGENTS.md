# AI Agent Guidelines — Rust-CheatEngine-MCP

## Mandatory Git Workflow (Commit & Push After Every Edit)
- Whenever an AI agent makes **any** edits in this repository (code, docs, config, tests), it **MUST** immediately after completing and verifying the change:
  1. Stage the modified/added files (`git add ...`).
  2. Create a local Git commit with a clear, concise title and description explaining **what was changed and why**.
  3. Immediately push to the remote GitHub repository (`git push`).
- Never leave completed edits uncommitted or unpushed at the end of a task.

## Branding & Attribution
- Author: `XoRLiO`
- Website: `https://xorlio.net`
- Do not include legacy handles, personal local paths, or old domains in committed source code or release documentation.

## Engineering & Safety Rules
- **Zero-crash FFI boundary:** Every `extern "system"` CE plugin export and callback must be wrapped in `std::panic::catch_unwind`.
- **Main-thread Lua only:** Never call `lua_State*` off CE's main thread; always dispatch through the `HWND_MESSAGE` + `PostMessageW` + `oneshot` timeout queue and restore `lua_gettop(L)`.
- **Target game safety:** Never mutate variable-length heap allocations (`FString`/`TArray`) externally; always enforce the `mode="break"` breakpoint watchdog (remove BP before `debug_continue`).
- **Verification before commit:** Run `cargo test` (and `cargo build --release` when touching FFI/exports) before committing and pushing.
