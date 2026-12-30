use crate::error::{ErrorCode, ToolError};
use crate::mcp::{MAX_SHELL_OUTPUT_BYTES, ToolDef, ToolRegistry};
use crate::policy::Tier;
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

fn read_clipboard_text_win32() -> Result<String, String> {
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, GetClipboardData, OpenClipboard,
    };
    use windows_sys::Win32::System::Memory::{GlobalLock, GlobalUnlock};
    const CF_UNICODETEXT: u32 = 13;

    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return Err("OpenClipboard failed".into());
        }
        let handle = GetClipboardData(CF_UNICODETEXT);
        if handle.is_null() {
            CloseClipboard();
            return Ok(String::new());
        }
        let ptr = GlobalLock(handle) as *const u16;
        if ptr.is_null() {
            CloseClipboard();
            return Err("GlobalLock failed".into());
        }
        let mut len = 0usize;
        while *ptr.add(len) != 0 && len < 1_048_576 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        let text = String::from_utf16_lossy(slice);
        GlobalUnlock(handle);
        CloseClipboard();
        Ok(text)
    }
}

fn write_clipboard_text_win32(text: &str) -> Result<(), String> {
    use windows_sys::Win32::Foundation::GlobalFree;
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
    const CF_UNICODETEXT: u32 = 13;

    let mut wide: Vec<u16> = text.encode_utf16().collect();
    wide.push(0);
    let byte_len = wide.len() * std::mem::size_of::<u16>();

    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return Err("OpenClipboard failed".into());
        }
        EmptyClipboard();
        let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
        if hmem.is_null() {
            CloseClipboard();
            return Err("GlobalAlloc failed".into());
        }
        let ptr = GlobalLock(hmem) as *mut u16;
        if ptr.is_null() {
            GlobalFree(hmem);
            CloseClipboard();
            return Err("GlobalLock failed".into());
        }
        std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
        GlobalUnlock(hmem);
        if SetClipboardData(CF_UNICODETEXT, hmem).is_null() {
            GlobalFree(hmem);
            CloseClipboard();
            return Err("SetClipboardData failed".into());
        }
        CloseClipboard();
        Ok(())
    }
}

pub fn register_system_tools(reg: &mut ToolRegistry) {
    reg.register(ToolDef {
        name: "find_window",
        group: "system",
        tier: Tier::Readonly,
        description: "Find a top-level Windows window by class name and/or title.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "class_name": { "type": "string" },
                "title": { "type": "string" }
            }
        }),
        handler: Arc::new(|_state, args| {
            Box::pin(async move {
                use windows_sys::Win32::UI::WindowsAndMessaging::{
                    FindWindowW, GetWindowThreadProcessId,
                };
                let class_w: Option<Vec<u16>> = args
                    .get("class_name")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(|s| s.encode_utf16().chain(std::iter::once(0)).collect());
                let title_w: Option<Vec<u16>> = args
                    .get("title")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(|s| s.encode_utf16().chain(std::iter::once(0)).collect());

                let hwnd = unsafe {
                    FindWindowW(
                        class_w.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
                        title_w.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
                    )
                };
                if hwnd.is_null() {
                    return Ok(json!({ "success": true, "found": false }));
                }
                let mut pid: u32 = 0;
                unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
                Ok(json!({
                    "success": true,
                    "found": true,
                    "hwnd": format!("0x{:X}", hwnd as usize),
                    "pid": pid,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "get_foreground_window",
        group: "system",
        tier: Tier::Readonly,
        description: "Get handle, PID, class name, and title of the active foreground window.",
        input_schema: json!({ "type": "object", "properties": {} }),
        handler: Arc::new(|_state, _| {
            Box::pin(async move {
                use windows_sys::Win32::UI::WindowsAndMessaging::{
                    GetClassNameW, GetForegroundWindow, GetWindowTextW, GetWindowThreadProcessId,
                };
                let hwnd = unsafe { GetForegroundWindow() };
                if hwnd.is_null() {
                    return Ok(json!({ "success": true, "hwnd": Value::Null }));
                }
                let mut pid: u32 = 0;
                unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
                let mut title_buf = [0u16; 512];
                let tlen = unsafe { GetWindowTextW(hwnd, title_buf.as_mut_ptr(), 512) }.max(0) as usize;
                let mut class_buf = [0u16; 256];
                let clen = unsafe { GetClassNameW(hwnd, class_buf.as_mut_ptr(), 256) }.max(0) as usize;
                Ok(json!({
                    "success": true,
                    "hwnd": format!("0x{:X}", hwnd as usize),
                    "pid": pid,
                    "title": String::from_utf16_lossy(&title_buf[..tlen]),
                    "class_name": String::from_utf16_lossy(&class_buf[..clen]),
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "get_screen_info",
        group: "system",
        tier: Tier::Readonly,
        description: "Return primary display resolution and virtual desktop dimensions.",
        input_schema: json!({ "type": "object", "properties": {} }),
        handler: Arc::new(|_state, _| {
            Box::pin(async move {
                use windows_sys::Win32::UI::WindowsAndMessaging::{
                    GetSystemMetrics, SM_CXSCREEN, SM_CXVIRTUALSCREEN, SM_CYSCREEN,
                    SM_CYVIRTUALSCREEN,
                };
                let width = unsafe { GetSystemMetrics(SM_CXSCREEN) };
                let height = unsafe { GetSystemMetrics(SM_CYSCREEN) };
                let vwidth = unsafe { GetSystemMetrics(SM_CXVIRTUALSCREEN) };
                let vheight = unsafe { GetSystemMetrics(SM_CYVIRTUALSCREEN) };
                Ok(json!({
                    "success": true,
                    "width": width,
                    "height": height,
                    "virtual_width": vwidth,
                    "virtual_height": vheight,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "get_mouse_pos",
        group: "system",
        tier: Tier::Readonly,
        description: "Return the current cursor screen coordinates.",
        input_schema: json!({ "type": "object", "properties": {} }),
        handler: Arc::new(|_state, _| {
            Box::pin(async move {
                use windows_sys::Win32::Foundation::POINT;
                use windows_sys::Win32::UI::WindowsAndMessaging::GetCursorPos;
                let mut pt = POINT { x: 0, y: 0 };
                let ok = unsafe { GetCursorPos(&mut pt) } != 0;
                Ok(json!({ "success": ok, "x": pt.x, "y": pt.y }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "set_mouse_pos",
        group: "system",
        tier: Tier::Full,
        description: "Move the system mouse cursor to (x, y).",
        input_schema: json!({
            "type": "object",
            "properties": {
                "x": { "type": "integer" },
                "y": { "type": "integer" }
            },
            "required": ["x", "y"]
        }),
        handler: Arc::new(|_state, args| {
            Box::pin(async move {
                use windows_sys::Win32::UI::WindowsAndMessaging::SetCursorPos;
                let x = args
                    .get("x")
                    .and_then(Value::as_i64)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing integer 'x'"))?
                    as i32;
                let y = args
                    .get("y")
                    .and_then(Value::as_i64)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing integer 'y'"))?
                    as i32;
                let ok = unsafe { SetCursorPos(x, y) } != 0;
                Ok(json!({ "success": ok, "x": x, "y": y }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "is_key_pressed",
        group: "system",
        tier: Tier::Readonly,
        description: "Check whether a Windows virtual-key code (e.g. 0x20 for Space) is currently pressed.",
        input_schema: json!({
            "type": "object",
            "properties": { "vk_code": { "type": "integer", "minimum": 0, "maximum": 255 } },
            "required": ["vk_code"]
        }),
        handler: Arc::new(|_state, args| {
            Box::pin(async move {
                use windows_sys::Win32::UI::Input::KeyboardAndMouse::GetAsyncKeyState;
                let vk = args
                    .get("vk_code")
                    .and_then(Value::as_i64)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'vk_code'"))?
                    as i32;
                let state = unsafe { GetAsyncKeyState(vk) };
                Ok(json!({
                    "success": true,
                    "vk_code": vk,
                    "pressed": (state as u16 & 0x8000) != 0,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "read_clipboard",
        group: "system",
        tier: Tier::Readonly,
        description: "Read Unicode text from the Windows clipboard.",
        input_schema: json!({ "type": "object", "properties": {} }),
        handler: Arc::new(|_state, _| {
            Box::pin(async move {
                match read_clipboard_text_win32() {
                    Ok(text) => Ok(json!({ "success": true, "text": text })),
                    Err(e) => Err(ToolError::new(ErrorCode::IoError, e)),
                }
            })
        }),
    });

    reg.register(ToolDef {
        name: "write_clipboard",
        group: "system",
        tier: Tier::Full,
        description: "Write Unicode text to the Windows clipboard.",
        input_schema: json!({
            "type": "object",
            "properties": { "text": { "type": "string" } },
            "required": ["text"]
        }),
        handler: Arc::new(|_state, args| {
            Box::pin(async move {
                let text = args
                    .get("text")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'text'"))?;
                match write_clipboard_text_win32(text) {
                    Ok(()) => Ok(json!({ "success": true, "length": text.len() })),
                    Err(e) => Err(ToolError::new(ErrorCode::IoError, e)),
                }
            })
        }),
    });

    reg.register(ToolDef {
        name: "file_exists",
        group: "system",
        tier: Tier::Readonly,
        description: "Check if a local file or directory exists and return metadata.",
        input_schema: json!({
            "type": "object",
            "properties": { "path": { "type": "string" } },
            "required": ["path"]
        }),
        handler: Arc::new(|_state, args| {
            Box::pin(async move {
                let p = args
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'path'"))?;
                let path = Path::new(p);
                let meta = std::fs::metadata(path).ok();
                Ok(json!({
                    "success": true,
                    "path": p,
                    "exists": meta.is_some(),
                    "is_file": meta.as_ref().is_some_and(|m| m.is_file()),
                    "is_dir": meta.as_ref().is_some_and(|m| m.is_dir()),
                    "size": meta.as_ref().map(|m| m.len()),
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "list_directory",
        group: "system",
        tier: Tier::Readonly,
        description: "List files and subdirectories in a local folder with pagination.",
        input_schema: json!({
            "type": "object",
            "properties": {
                "path": { "type": "string" },
                "offset": { "type": "integer", "minimum": 0 },
                "limit": { "type": "integer", "minimum": 1, "maximum": 500 }
            },
            "required": ["path"]
        }),
        handler: Arc::new(|_state, args| {
            Box::pin(async move {
                let p = args
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ToolError::new(ErrorCode::InvalidParams, "Missing 'path'"))?;
                let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(100)
                    .clamp(1, 500) as usize;
                let rd = std::fs::read_dir(p).map_err(|e| {
                    ToolError::new(ErrorCode::IoError, format!("Failed to read dir '{p}': {e}"))
                })?;
                let mut entries = Vec::new();
                for ent in rd.flatten() {
                    let meta = ent.metadata().ok();
                    entries.push(json!({
                        "name": ent.file_name().to_string_lossy(),
                        "is_dir": meta.as_ref().is_some_and(|m| m.is_dir()),
                        "size": meta.as_ref().map(|m| m.len()).unwrap_or(0),
                    }));
                }
                let total = entries.len();
                let page: Vec<_> = entries.into_iter().skip(offset).take(limit).collect();
                let returned = page.len();
                Ok(json!({
                    "success": true,
                    "path": p,
                    "offset": offset,
                    "limit": limit,
                    "total": total,
                    "returned": returned,
                    "entries": page,
                }))
            })
        }),
    });

    reg.register(ToolDef {
        name: "run_command",
        group: "system",
        tier: Tier::Shell,
        description: "Execute a shell command (strictly gated by allow_shell=true).",
        input_schema: json!({
            "type": "object",
            "properties": {
                "command": { "type": "string" },
                "timeout_ms": { "type": "integer", "minimum": 100, "maximum": 120000 }
            },
            "required": ["command"]
        }),
        handler: Arc::new(|_state, args| {
            Box::pin(async move {
                let cmd = args
                    .get("command")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        ToolError::new(ErrorCode::InvalidParams, "Missing non-empty 'command'")
                    })?;
                let timeout_ms = args
                    .get("timeout_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or(15_000)
                    .clamp(100, 120_000);

                let mut child = tokio::process::Command::new("cmd");
                child
                    .args(["/C", cmd])
                    .kill_on_drop(true)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped());

                let output =
                    match tokio::time::timeout(Duration::from_millis(timeout_ms), child.output())
                        .await
                    {
                        Ok(Ok(out)) => out,
                        Ok(Err(e)) => {
                            return Err(ToolError::new(
                                ErrorCode::IoError,
                                format!("Failed to spawn shell command: {e}"),
                            ));
                        }
                        Err(_) => {
                            return Err(ToolError::with_hint(
                                ErrorCode::Timeout,
                                format!("Shell command timed out after {timeout_ms} ms"),
                                "Increase timeout_ms or run a faster non-interactive command",
                            ));
                        }
                    };

                let stdout_trunc = output.stdout.len() > MAX_SHELL_OUTPUT_BYTES;
                let stderr_trunc = output.stderr.len() > MAX_SHELL_OUTPUT_BYTES;
                let stdout = String::from_utf8_lossy(
                    &output.stdout[..output.stdout.len().min(MAX_SHELL_OUTPUT_BYTES)],
                )
                .into_owned();
                let stderr = String::from_utf8_lossy(
                    &output.stderr[..output.stderr.len().min(MAX_SHELL_OUTPUT_BYTES)],
                )
                .into_owned();
                Ok(json!({
                    "success": output.status.success(),
                    "exit_code": output.status.code(),
                    "stdout": stdout,
                    "stderr": stderr,
                    "truncated": stdout_trunc || stderr_trunc,
                }))
            })
        }),
    });
}
