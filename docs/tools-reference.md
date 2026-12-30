# MCP Tools Reference

**Rust-CheatEngine-MCP** registers **170 tools across 17 groups** with zero duplicate names.

---

## Global Conventions

- **Compact ("Slim") Schemas:** `tools/list` intentionally omits `outputSchema` to keep AI context token usage minimal.
- **Unified Address Format:** Pass memory addresses as hex strings (e.g. `"0x140001000"`) or unsigned integers. Responses consistently format addresses as uppercase `"0x..."`.
- **Pagination:** List/search tools accept `offset` / `limit` (or `cursor` / `limit` on `tools/list`) and return paginated subsets.
- **Batching:** `batch_commands` executes up to **100** tool calls in a single HTTP round-trip (nested `batch_commands` is forbidden; every inner call still passes through `PolicyEngine`).
- **JSON-RPC 2.0 Batch Arrays:** `POST /mcp` also supports standard JSON-RPC batch arrays directly.
- **Per-Connection Toolset Filtering:** Append `?toolset=<preset>` (or comma-separated groups/names, e.g. `?toolset=minimal,kb`) to `/mcp` or `/messages`.

---

## Toolset Presets

| Preset | Tools | Included Groups / Tools |
| :--- | ---: | :--- |
| `all` | **170** | All 17 tool groups. |
| `reverse` | **130** | `core`, `memory`, `scan`, `analysis`, `symbols`, `structures`, `table`, `debug`, `asm`, `exec`, `system`, `kb`, `native_re`. |
| `unity` | **98** | `core`, `memory`, `asm`, `exec`, `analysis`, `mono`, `kb`, `native_re`. |
| `unreal` | **91** | `core`, `memory`, `asm`, `exec`, `analysis`, `unreal`, `kb`, `native_re`. |
| `minimal` | **24** | `ping`, `bridge_status`, `policy_info`, `get_process_list`, `get_process_info`, `open_process`, `enum_modules`, `enum_memory_regions`, `batch_commands`, `read_memory`, `write_memory`, `read_typed`, `write_typed`, `read_string`, `write_string`, `read_struct`, `list_patches`, `undo_patch`, `aob_scan`, `aob_scan_module`, `disassemble`, `auto_assemble`, `auto_assemble_check`, `evaluate_lua`. |

---

## Structured Error Codes

Failed tool calls return `isError: true` with a JSON payload containing `success: false`, `error_code`, `error`, and an actionable `hint` for AI self-recovery:

| Error Code | Meaning |
| :--- | :--- |
| `NO_PROCESS` | No target process is attached in Cheat Engine. |
| `INVALID_ADDRESS` | Address string/integer could not be parsed or is invalid. |
| `INVALID_PARAMS` | Missing, out-of-range, or malformed tool argument (e.g. `size: 0`, nested batch). |
| `PERMISSION_DENIED` | Blocked by active `profile` or `allow_shell=false`. |
| `TIMEOUT` | Lua bridge call, shell command, or wait operation timed out. |
| `SHUTDOWN` | Server or plugin is shutting down. |
| `BUSY` | Exclusive subsystem is busy (e.g. concurrent `MemScan`). |
| `NOT_FOUND` | Unknown tool, missing DLL file, missing job/patch/KB entry. |
| `IO_ERROR` | Filesystem, process spawn, or memory access I/O failure. |
| `LUA_ERROR` | Runtime error returned by Cheat Engine's Lua 5.3 VM. |
| `INTERNAL_ERROR` | Unexpected internal error. |
| `RESOURCE_EXHAUSTED` | Limit exceeded (e.g. all 4 hardware DR0–DR3 slots in use). |
| `UNSAFE_WRITE` | Rejected unsafe mutation (e.g. `FString`/`TArray` write in `ue_write_property`). |
| `MONO_NOT_ATTACHED` | Mono/IL2CPP Data Collector not yet attached (`call mono_attach`). |
| `UE_NOT_INITIALIZED` | Unreal Engine reflection context not initialized (`call ue_detect`). |

---

## Group Summary (17 Groups / 170 Tools)

| Group | Count | Primary Execution Path | Focus |
| :--- | ---: | :--- | :--- |
| [`core`](#core-16) | 16 | Native Rust + Lua | Health, process/module/thread/region inspection, batching, async jobs |
| [`memory`](#memory-19) | 19 | Native Rust | Raw/typed/string/struct I/O, hashes, snapshots, allocation, Patch Journal |
| [`scan`](#scan-7) | 7 | Hybrid (SSE2 + CE Lua) | Parallel SSE2 AOB scanning & CE `MemScan` (including persistent scans) |
| [`analysis`](#analysis-12) | 12 | Native Rust | PE32/PE64, `.pdata`, RTTI, XRefs, string refs, code caves, pointer validation |
| [`native_re`](#native_re-12) | 12 | Native Rust | CFG, callers/callees, stable AOB, vtables, engine ID, smart probe, diff watch |
| [`symbols`](#symbols-8) | 8 | CE Main-Thread Lua | Symbol resolution, registration, PDB / kernel symbols |
| [`structures`](#structures-6) | 6 | CE Main-Thread Lua | CE Structures CRUD, dissect, XML export |
| [`table`](#table-7) | 7 | CE Main-Thread Lua | AddressList Memory Records, `.CT` load/save |
| [`debug`](#debug-12) | 12 | CE Lua + Rust Watchdog | Safe breakpoints (`trace`/`break` watchdog), DR0–DR3 watchpoints, registers |
| [`asm`](#asm-6) | 6 | Hybrid (`iced-x86` + Lua) | Disassemble, assemble, Auto Assembler (with native AOB fallback) |
| [`exec`](#exec-4) | 4 | CE Main-Thread Lua | Lua 5.3 eval, DLL injection, `executeCodeEx`, embedded TCC C compiler |
| [`system`](#system-11) | 11 | Native WinAPI | Windows, screen, mouse/keys, clipboard, files, `run_command` |
| [`gui`](#gui-3) | 3 | CE Main-Thread Lua | CE window info, Lua output messages, taskbar progress |
| [`kernel`](#kernel-6) | 6 | CE Main-Thread Lua | DBK CR3 / physical memory & stealth DBVM watches |
| [`mono`](#mono-19) | 19 | CE Lua (`mono`/`unity`/`.NET`) | Domains, assemblies, classes, fields, methods, JIT, static/invoke, Unity, `.NET` |
| [`unreal`](#unreal-12) | 12 | Native Rust (100% external) | UE 4.25–5.5+ LWC detection, FName, UObject, layouts, safe read/write, SDK dump |
| [`kb`](#kb-10) | 10 | Native Rust | Per-game persistent structs, symbols, AOB revalidation, notes, search, export |

---

## Complete Tool Catalog

### `core` (16)

| Tool | Tier | Description |
| :--- | :--- | :--- |
| `ping` | `Readonly` | Check MCP bridge responsiveness and attached PID. |
| `bridge_status` | `Readonly` | Return bridge status, active profile, toolset, attached process, and Game KB hint. |
| `policy_info` | `Readonly` | Return active security profile, `allow_shell` flag, and toolset presets. |
| `get_process_list` | `Readonly` | List running Windows processes with optional name filter and pagination. |
| `get_process_info` | `Readonly` | Return detailed info (PID, architecture, PE fingerprint, module count) for the attached process. |
| `open_process` | `Analysis` | Attach Cheat Engine to a target process by PID or executable name. |
| `enum_modules` | `Readonly` | Enumerate loaded modules of the attached process with optional filter and pagination. |
| `get_thread_list` | `Readonly` | Enumerate threads belonging to the attached process. |
| `enum_memory_regions` | `Readonly` | Query virtual memory regions of the attached process with pagination. |
| `batch_commands` | `Readonly` | Execute up to 100 tool calls in a single HTTP round-trip. |
| `start_job` | `Analysis` | Start a background async job (supported kinds: `aob_scan`, `aob_scan_module`, `echo`). |
| `get_job` | `Readonly` | Get status and progress of an async job by ID. |
| `wait_for_job` | `Readonly` | Wait up to `timeout_ms` for an async job to finish. |
| `get_job_result` | `Readonly` | Retrieve paginated result items of an async job. |
| `cancel_job` | `Analysis` | Cancel a running async job by ID. |
| `list_jobs` | `Readonly` | List active and recent async jobs with pagination. |

### `memory` (19)

| Tool | Tier | Description |
| :--- | :--- | :--- |
| `read_memory` | `Readonly` | Read raw bytes from target process memory (hex address, max 16 MiB). |
| `write_memory` | `Patch` | Write raw hex bytes to target process memory (auto-recorded in Patch Journal). |
| `read_typed` | `Readonly` | Read a typed primitive (`u8`/`i8`/`u16`/`i16`/`u32`/`i32`/`u64`/`i64`/`f32`/`f64`/`bool`/`ptr`/`vec3`/`vec3d`). |
| `write_typed` | `Patch` | Write a typed primitive value to memory (auto-recorded in Patch Journal). |
| `read_string` | `Readonly` | Read a null-terminated UTF-8 or UTF-16 string from memory. |
| `write_string` | `Patch` | Write a UTF-8 or UTF-16 string to memory (auto-recorded in Patch Journal). |
| `read_struct` | `Readonly` | Read multiple typed fields at given offsets relative to a base address. |
| `compare_memory` | `Readonly` | Compare two memory ranges of equal size and report differing offsets. |
| `checksum_memory` | `Readonly` | Compute CRC32, MD5, and SHA-256 digests of a target memory range. |
| `snapshot_region` | `Readonly` | Capture an in-memory snapshot of a region for later diffing. |
| `diff_snapshots` | `Readonly` | Diff two saved snapshots (or one snapshot against live memory if `snapshot_b` omitted). |
| `delete_snapshot` | `Analysis` | Delete a saved memory snapshot by ID. |
| `list_snapshots` | `Readonly` | List saved memory snapshots. |
| `allocate_memory` | `Patch` | Allocate RWX/RW memory inside the target process. |
| `free_memory` | `Patch` | Free previously allocated memory in the target process. |
| `set_memory_protection` | `Patch` | Change page protection on a target process memory range (e.g. RW, RX, RWX). |
| `list_patches` | `Readonly` | List memory patches recorded in the persistent Patch Journal. |
| `undo_patch` | `Patch` | Revert a recorded patch by ID, restoring its original bytes in target memory. |
| `drop_patches` | `Patch` | Clear all recorded entries from the Patch Journal without modifying memory. |

### `scan` (7)

| Tool | Tier | Description |
| :--- | :--- | :--- |
| `aob_scan` | `Readonly` | Parallel SSE2 AOB pattern scan with wildcards (`??`) across readable memory regions. |
| `aob_scan_module` | `Readonly` | Fast SSE2 AOB scan restricted to a single loaded module. |
| `memscan_first` | `Analysis` | Run CE `MemScan` first scan (`exact`, `increased`, `decreased`, `changed`, `unchanged`, `unknown`, `between`). |
| `memscan_next` | `Analysis` | Run CE `MemScan` next scan refining previous results. |
| `memscan_get_results` | `Readonly` | Retrieve paginated addresses and current values from the active or persistent CE `MemScan`. |
| `memscan_persistent_create` | `Analysis` | Create a named persistent CE `MemScan` session for multi-step scans. |
| `memscan_persistent_destroy` | `Analysis` | Destroy a named persistent CE `MemScan` session and free its `FoundList`. |

### `analysis` (12)

| Tool | Tier | Description |
| :--- | :--- | :--- |
| `pe_info` | `Readonly` | Parse PE32/PE64 headers, entry point, timestamp, and sections from memory. |
| `pe_exports` | `Readonly` | Enumerate PE export table symbols with optional filter and pagination. |
| `pe_imports` | `Readonly` | Enumerate PE import table DLLs and imported functions. |
| `pe_functions` | `Readonly` | List PE64 `.pdata` `RUNTIME_FUNCTION` boundaries with pagination. |
| `pe_tls_callbacks` | `Readonly` | List PE TLS callback addresses for a module. |
| `rtti_scan_module` | `Readonly` | Scan a loaded module for MSVC RTTI class `TypeDescriptor`s with optional name filter. |
| `find_function_boundaries` | `Readonly` | Find function start and end addresses using PE64 `.pdata` or instruction heuristics. |
| `find_xrefs` | `Readonly` | Find code (RIP-relative, `CALL`, `JMP`) and data pointer cross-references to a target address. |
| `find_string_refs` | `Readonly` | Find UTF-8 or UTF-16 string occurrences in a module and locate code xrefs referencing them. |
| `find_code_caves` | `Readonly` | Find executable code caves (runs of `0x00`, `0xCC`, or `0x90`) in a module. |
| `validate_pointer_chains` | `Readonly` | Dereference a batch of candidate pointer chains and report which resolve validly. |
| `compare_pointer_paths` | `Readonly` | Intersect two lists of pointer chain strings/objects to find surviving stable paths. |

### `native_re` (12)

| Tool | Tier | Description |
| :--- | :--- | :--- |
| `disassemble_function_cfg` | `Readonly` | Build Control Flow Graph (basic blocks, edges, loop headers, calls) for a function via `iced-x86`. |
| `find_callers_and_callees` | `Readonly` | Find direct callees of a function and scan its module `.text` section for `CALL` callers. |
| `generate_stable_aob` | `Readonly` | Generate a minimal unique AOB signature around an address by auto-masking RIP-relative/rel32 operands. |
| `resolve_vtable` | `Readonly` | Resolve an object or vtable address: extract MSVC x64 RTTI class name and virtual method list. |
| `auto_identify_engine` | `Readonly` | Detect target game engine (Unity Mono/IL2CPP, UE4/5, Godot, Source, .NET, Native) and anti-cheat modules; recommend toolset. |
| `smart_struct_probe` | `Readonly` | Heuristically classify memory slots at an address: vtables+RTTI, pointers, `TArray`s, game floats, UTF-8/UTF-16 strings. |
| `watch_memory_diff` | `Readonly` | High-frequency non-invasive memory change monitor (60–1000 Hz) without breakpoints or debugger. |
| `diff_memory_snapshots_labeled` | `Readonly` | Diff two snapshots (or snapshot vs live memory) and overlay Game KB struct field names onto changed offsets. |
| `read_pointer_chain_typed` | `Readonly` | Dereference a multi-level pointer chain and decode the final typed value or Game KB struct in 1 call. |
| `dump_module` | `Analysis` | Dump a loaded PE module from target memory to disk with section alignment fixup. |
| `aob_scan_all_modules` | `Readonly` | Parallel SSE2 AOB scan across every loaded module in the attached process. |
| `find_pointer_chains_parallel` | `Readonly` | Multi-threaded reverse pointer scanner from static module addresses to a target address. |

### `symbols` (8)

| Tool | Tier | Description |
| :--- | :--- | :--- |
| `get_symbol_address` | `Readonly` | Resolve a CE symbol expression (e.g. `"game.exe+1234"` or `"kernel32.CreateFileW"`) to an address. |
| `get_address_info` | `Readonly` | Resolve an address back to `module+offset` or symbolic name. |
| `register_symbol` | `Analysis` | Register a user-defined symbol name in Cheat Engine. |
| `unregister_symbol` | `Analysis` | Remove a user-defined symbol from Cheat Engine. |
| `enum_registered_symbols` | `Readonly` | List user-registered symbols in Cheat Engine. |
| `reinitialize_symbols` | `Analysis` | Reinitialize Cheat Engine's symbol handler and wait for completion. |
| `enable_windows_symbols` | `Analysis` | Enable or disable Windows PDB symbol downloading in CE. |
| `enable_kernel_symbols` | `Analysis` | Enable or disable kernel module symbols in CE. |

### `structures` (6)

| Tool | Tier | Description |
| :--- | :--- | :--- |
| `create_structure` | `Analysis` | Create a new Cheat Engine Structure and add it to the global structure list. |
| `get_structure_elements` | `Readonly` | List elements of a named Cheat Engine Structure. |
| `add_structure_element` | `Analysis` | Add an element to an existing Cheat Engine Structure. |
| `dissect_structure` | `Analysis` | Auto-guess fields of a memory region using CE's structure dissect engine. |
| `export_structure_xml` | `Readonly` | Export a Cheat Engine Structure definition as XML. |
| `delete_structure` | `Analysis` | Delete a named Cheat Engine Structure. |

### `table` (7)

| Tool | Tier | Description |
| :--- | :--- | :--- |
| `get_address_list` | `Readonly` | List Memory Records in the active Cheat Table with pagination. |
| `create_memory_record` | `Analysis` | Create a new Memory Record entry in CE's `AddressList`. |
| `get_memory_record_value` | `Readonly` | Read the current value and active state of a Cheat Table Memory Record by ID or description. |
| `set_memory_record_value` | `Patch` | Set the value or active/frozen state of a Cheat Table Memory Record. |
| `delete_memory_record` | `Analysis` | Delete a Memory Record from CE's `AddressList`. |
| `load_table` | `Analysis` | Load a Cheat Engine `.CT` table file from disk. |
| `save_table` | `Analysis` | Save the current Cheat Table to a `.CT` file on disk. |

### `debug` (12)

| Tool | Tier | Description |
| :--- | :--- | :--- |
| `debug_process` | `Full` | Attach Cheat Engine's debugger to the currently opened process. |
| `debug_detach` | `Full` | Safely clear breakpoints, resume if halted, and detach the debugger. |
| `set_breakpoint` | `Full` | Set an execution breakpoint (`mode='trace'` never freezes; `mode='break'` enforces a mandatory auto-resume watchdog). |
| `set_data_breakpoint` | `Full` | Set a hardware data watchpoint (write or access) with DR0–DR3 slot tracking and mandatory break watchdog. |
| `remove_breakpoint` | `Full` | Remove a breakpoint at an address and cancel its watchdog. |
| `clear_all_breakpoints` | `Full` | Remove all MCP breakpoints and resume target execution if halted. |
| `list_breakpoints` | `Readonly` | List active MCP breakpoints and hardware slot usage (DR0–DR3). |
| `get_breakpoint_hits` | `Readonly` | Retrieve recorded hit entries (RIP, registers, count) from trace-mode breakpoints. |
| `get_halted_state` | `Readonly` | Check whether the debugger is currently paused at a breakpoint. |
| `debug_continue` | `Full` | Continue or single-step target execution from a halted breakpoint. |
| `debug_get_context` | `Readonly` | Read CPU register context (`RAX..R15`, `RIP`, `RSP`, `EFLAGS`) while halted at a breakpoint. |
| `debug_set_context` | `Full` | Modify CPU register values while halted at a breakpoint. |

### `asm` (6)

| Tool | Tier | Description |
| :--- | :--- | :--- |
| `disassemble` | `Readonly` | Disassemble x64/x86 instructions at an address using native `iced-x86`. |
| `assemble_instruction` | `Patch` | Assemble a single x86/x64 instruction at a target address using CE's assembler. |
| `auto_assemble` | `Patch` | Execute a Cheat Engine Auto Assembler script. Returns `disable_info_id` on `[ENABLE]`; pass `disable=true` or `disable_info_id` to run `[DISABLE]`. |
| `auto_assemble_check` | `Readonly` | Validate syntax and symbols of a Cheat Engine Auto Assembler script without applying it. |
| `generate_code_injection_script` | `Readonly` | Generate an Auto Assembler code-injection or unique AOB-injection script at a target address using CE's generator with automatic native Rust `iced-x86`/AOB fallback if CE reports an `ERROR`. |
| `generate_api_hook_script` | `Readonly` | Generate an Auto Assembler API hook script for an address/symbol. |

### `exec` (4)

| Tool | Tier | Description |
| :--- | :--- | :--- |
| `evaluate_lua` | `Full` | Execute Lua 5.3 code on Cheat Engine's main thread and return its result. |
| `execute_code` | `Full` | Execute a native function in the target process via CE `executeCodeEx`. |
| `inject_dll` | `Full` | Inject a DLL into the target process via Cheat Engine `injectDLL`. |
| `compile_c_code` | `Full` | Compile C source code into target process memory using CE's embedded TCC compiler. |

### `system` (11)

| Tool | Tier | Description |
| :--- | :--- | :--- |
| `find_window` | `Readonly` | Find a top-level Windows window by class name and/or title. |
| `get_foreground_window` | `Readonly` | Get handle, PID, class name, and title of the active foreground window. |
| `get_screen_info` | `Readonly` | Return primary display resolution and virtual desktop dimensions. |
| `get_mouse_pos` | `Readonly` | Return the current cursor screen coordinates. |
| `set_mouse_pos` | `Full` | Move the system mouse cursor to `(x, y)`. |
| `is_key_pressed` | `Readonly` | Check whether a Windows virtual-key code (e.g. `0x20` for Space) is currently pressed. |
| `read_clipboard` | `Readonly` | Read Unicode text from the Windows clipboard. |
| `write_clipboard` | `Full` | Write Unicode text to the Windows clipboard. |
| `file_exists` | `Readonly` | Check if a local file or directory exists and return metadata. |
| `list_directory` | `Readonly` | List files and subdirectories in a local folder with pagination. |
| `run_command` | `Shell` | Execute a shell command (strictly gated by `allow_shell=true`). |

### `gui` (3)

| Tool | Tier | Description |
| :--- | :--- | :--- |
| `get_ce_window_info` | `Readonly` | Return Cheat Engine main form title, version, and UI state. |
| `set_progress_state` | `Analysis` | Update Cheat Engine's taskbar/main progress bar. |
| `show_message` | `Full` | Display a non-blocking notification or message in Cheat Engine's Lua output. |

### `kernel` (6)

| Tool | Tier | Description |
| :--- | :--- | :--- |
| `dbk_get_cr3` | `Readonly` | Read the target process CR3 page directory base via Cheat Engine DBK driver. |
| `dbk_get_physical_address` | `Readonly` | Translate a virtual address to physical address via Cheat Engine DBK driver. |
| `dbk_read_physical` | `Readonly` | Read physical memory bytes via DBK driver. |
| `dbvm_start_watch` | `Analysis` | Start a stealth DBVM hypervisor watch (read/write/execute) on an address (requires active DBVM). |
| `dbvm_poll_watch` | `Readonly` | Poll captured register/address entries from an active DBVM watch. |
| `dbvm_stop_watch` | `Analysis` | Stop an active DBVM hypervisor watch. |

### `mono` (19)

| Tool | Tier | Description |
| :--- | :--- | :--- |
| `mono_attach` | `Analysis` | Safely attach Cheat Engine's Mono/IL2CPP Data Collector after verifying target supports Mono/IL2CPP. |
| `mono_status` | `Readonly` | Check whether Mono/IL2CPP collector is active, DLL version, IL2CPP flag, and domain count. |
| `mono_enum_domains` | `Readonly` | Enumerate active Mono/IL2CPP app domains. |
| `mono_enum_assemblies` | `Readonly` | Enumerate loaded Mono/IL2CPP assemblies and image names with pagination. |
| `mono_enum_classes` | `Readonly` | Enumerate classes in an assembly/image with optional namespace/name filter and pagination. |
| `mono_find_class` | `Readonly` | Find a Mono/IL2CPP class handle by namespace and class name. |
| `mono_get_class_fields` | `Readonly` | List fields (name, type, offset, static/const flags) of a Mono/IL2CPP class. |
| `mono_get_class_methods` | `Readonly` | List methods (name, handle, signature) of a Mono/IL2CPP class. |
| `mono_compile_method` | `Analysis` | JIT-compile or resolve a Mono/IL2CPP method and return its native code address. |
| `mono_find_method` | `Readonly` | Find a Mono/IL2CPP method by `Class::Method` across loaded assemblies. |
| `mono_get_object_class` | `Readonly` | Determine the Mono/IL2CPP class name and handle of a live heap object address. |
| `mono_dissect_object` | `Readonly` | Read all instance fields of a live Mono/IL2CPP object using its runtime class metadata. |
| `mono_get_static_field` | `Readonly` | Read the address and value of a static field on a Mono/IL2CPP class. |
| `mono_set_static_field` | `Patch` | Write a primitive value into a static field of a Mono/IL2CPP class. |
| `mono_invoke_method` | `Patch` | Invoke a Mono/IL2CPP method on an instance or static class (requires `patch` profile; use caution with Unity main-thread APIs). |
| `mono_export_class_to_ce_structure` | `Analysis` | Create a Cheat Engine Structure from a Mono/IL2CPP class definition. |
| `unity_find_gameobjects` | `Readonly` | Inspect Unity `GameObject`s via `unityscript.lua` when available, or safe read-only Mono class fallback. |
| `unity_get_components` | `Readonly` | List Unity `Component`s on a `GameObject` via `unityscript.lua` or safe read-only Mono inspection fallback. |
| `dotnet_enum_classes` | `Readonly` | Enumerate .NET / CoreCLR classes using Cheat Engine's `getDotNetDataCollector()`. |

### `unreal` (12)

| Tool | Tier | Description |
| :--- | :--- | :--- |
| `ue_detect` | `Readonly` | Detect UE 4.25–5.5+ `GObjects`, `FNamePool`, `GWorld`, and LWC mode (supports manual address overrides). |
| `ue_status` | `Readonly` | Return cached Unreal Engine root addresses, version, LWC mode, object count, and `FName` cache size. |
| `ue_resolve_fname` | `Readonly` | Resolve a UE4/UE5 `FName` `ComparisonIndex` to its string value via `FNamePool`. |
| `ue_find_objects` | `Readonly` | Search live `UObject`s in `FUObjectArray` by name and/or class substring with pagination. |
| `ue_get_object` | `Readonly` | Inspect a `UObject`'s full `Outer` path, class, flags, and internal index. |
| `ue_get_class_layout` | `Readonly` | Read the complete `FField`/`FProperty` layout of a `UClass`/`UStruct` including inherited `SuperStruct` properties. |
| `ue_read_property` | `Readonly` | Read a named UE property from a live `UObject` (primitives, `BoolProperty` bitmasks, `FVector`/`FRotator`, `FString`, `TArray`). |
| `ue_write_property` | `Patch` | Safe fixed-size in-place write to a UE property (primitives, `BoolProperty` bitmask, `FVector`/`FRotator`/`FQuat`, pointers; rejects `FString`/`TArray` with `UNSAFE_WRITE`). |
| `ue_find_functions` | `Readonly` | List `UFunction` entries of a `UClass` with `FunctionFlags` and native `ExecFunction` addresses. |
| `ue_get_world` | `Readonly` | Traverse `GWorld` → `PersistentLevel`, `OwningGameInstance`, `LocalPlayers`, `PlayerController`, and `AcknowledgedPawn`. |
| `ue_dump_sdk_class` | `Readonly` | Generate a compact C++ SDK class header with hex offsets for a `UClass`/`UStruct`. |
| `ue_export_to_ce_structure` | `Analysis` | Export a `UClass`/`UStruct` property layout directly into a Cheat Engine Structure. |

### `kb` (10)

| Tool | Tier | Description |
| :--- | :--- | :--- |
| `kb_get_summary` | `Readonly` | Get summary of saved structs, symbols, notes, and PE version match for the game. |
| `kb_save_struct` | `Analysis` | Save or update a named struct layout (fields, types, offsets) in the Game KB. |
| `kb_get_struct` | `Readonly` | Get a saved struct schema by name from the Game KB. |
| `kb_list_structs` | `Readonly` | List saved structs in the Game KB with pagination. |
| `kb_read_struct` | `Readonly` | Read live target memory at an address using a saved Game KB struct schema. |
| `kb_save_symbol` | `Analysis` | Save a function or global pointer symbol (RVA, AOB, pointer chain, AA script) in Game KB. |
| `kb_resolve_symbols` | `Readonly` | Re-resolve all saved KB symbols (AOB/RVA/pointer chains) against the live process and flag broken ones. |
| `kb_save_note` | `Analysis` | Save or update a reverse-engineering note for the game. |
| `kb_search` | `Readonly` | Full-text search across saved structs, symbols, and notes for the game. |
| `kb_export_markdown` | `Readonly` | Export the Game KB as Markdown or JSON backup. |
