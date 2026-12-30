pub mod ce_sdk;
pub mod config;
pub mod error;
pub mod lua_bridge;

use ce_sdk::{CESDK_VERSION, CeExportedFunctions, PluginVersion};
use std::ffi::{c_char, c_int};
use std::panic::{AssertUnwindSafe, catch_unwind};

static PLUGIN_NAME: &[u8] = b"Rust-CheatEngine-MCP v0.1.0 (XoRLiO - https://xorlio.net)\0";

pub fn log_line(msg: &str) {
    let path = config::Config::default_log_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        use std::io::Write;
        let _ = writeln!(file, "{msg}");
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CEPlugin_GetVersion(
    pv: *mut PluginVersion,
    _sizeof_plugin_version: c_int,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if pv.is_null() {
            return 0;
        }
        unsafe {
            (*pv).version = CESDK_VERSION;
            (*pv).plugin_name = PLUGIN_NAME.as_ptr() as *const c_char;
        }
        1
    }))
    .unwrap_or_else(|_| {
        log_line("[PANIC] CEPlugin_GetVersion panicked");
        0
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CEPlugin_InitializePlugin(
    ef: *const CeExportedFunctions,
    _plugin_id: c_int,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        let copied = match unsafe { ce_sdk::copy_exported_functions(ef) } {
            Ok(c) => c,
            Err(e) => {
                log_line(&format!("[ERROR] CEPlugin_InitializePlugin failed: {e}"));
                return 0;
            }
        };
        ce_sdk::store_exported(copied);
        log_line("[INFO] Rust-CheatEngine-MCP initialized");
        1
    }))
    .unwrap_or_else(|_| {
        log_line("[PANIC] CEPlugin_InitializePlugin panicked");
        0
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn CEPlugin_DisablePlugin() -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        log_line("[INFO] Rust-CheatEngine-MCP disabled cleanly");
        1
    }))
    .unwrap_or_else(|_| {
        log_line("[PANIC] CEPlugin_DisablePlugin panicked");
        0
    })
}
