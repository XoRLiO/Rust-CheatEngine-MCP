pub mod memory_backend;

use std::ffi::{c_char, c_int, c_void};
use std::mem::{offset_of, size_of};
use std::sync::RwLock;
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
    PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE,
    PAGE_WRITECOPY, VirtualQuery,
};

pub const CESDK_VERSION: u32 = 6;
pub const PT_MAIN_MENU: c_int = 5;

pub type CepShowMessage = Option<unsafe extern "system" fn(message: *const c_char)>;
pub type CepRegisterFunction =
    Option<unsafe extern "system" fn(plugin_id: c_int, function_type: c_int, init: *mut c_void) -> c_int>;
pub type CepUnregisterFunction =
    Option<unsafe extern "system" fn(plugin_id: c_int, function_id: c_int) -> c_int>;
pub type CepGetMainWindowHandle = Option<unsafe extern "system" fn() -> isize>;
pub type CepAutoAssemble = Option<unsafe extern "system" fn(script: *const c_char) -> c_int>;
pub type CepGetLuaState = Option<unsafe extern "system" fn() -> *mut c_void>;
pub type CepMainMenuCallback = Option<unsafe extern "system" fn()>;

pub type WinReadProcessMemoryFn = unsafe extern "system" fn(
    h_process: isize,
    lp_base_address: *const c_void,
    lp_buffer: *mut c_void,
    n_size: usize,
    lp_number_of_bytes_read: *mut usize,
) -> c_int;

pub type WinWriteProcessMemoryFn = unsafe extern "system" fn(
    h_process: isize,
    lp_base_address: *mut c_void,
    lp_buffer: *const c_void,
    n_size: usize,
    lp_number_of_bytes_written: *mut usize,
) -> c_int;

pub type WinVirtualQueryExFn = unsafe extern "system" fn(
    h_process: isize,
    lp_address: *const c_void,
    lp_buffer: *mut windows_sys::Win32::System::Memory::MEMORY_BASIC_INFORMATION,
    dw_length: usize,
) -> usize;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PluginVersion {
    pub version: u32,
    pub plugin_name: *const c_char,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PluginType5Init {
    pub name: *const c_char,
    pub callback_routine: CepMainMenuCallback,
    pub shortcut: *const c_char,
}

/// Exact x64 layout matching Cheat Engine SDK v6 `ExportedFunctions` (159 fields, 1272 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CeExportedFunctions {
    pub sizeof_exported_functions: c_int,
    pub show_message: CepShowMessage,
    pub register_function: CepRegisterFunction,
    pub unregister_function: CepUnregisterFunction,
    pub opened_process_id: *const u32,
    pub opened_process_handle: *const isize,

    pub get_main_window_handle: CepGetMainWindowHandle,
    pub auto_assemble: CepAutoAssemble,
    pub assembler: *const c_void,
    pub disassembler: *const c_void,
    pub change_registers_at_address: *const c_void,
    pub inject_dll: *const c_void,
    pub freeze_mem: *const c_void,
    pub unfreeze_mem: *const c_void,
    pub fix_mem: *const c_void,
    pub process_list: *const c_void,
    pub reload_settings: *const c_void,
    pub get_address_from_pointer: *const c_void,

    // Double pointers to active WinAPI/DBK function pointers (offsets 0x0090..0x0288)
    pub read_process_memory: *const Option<WinReadProcessMemoryFn>,
    pub write_process_memory: *const Option<WinWriteProcessMemoryFn>,
    pub get_thread_context: *const c_void,
    pub set_thread_context: *const c_void,
    pub suspend_thread: *const c_void,
    pub resume_thread: *const c_void,
    pub open_process: *const c_void,
    pub wait_for_debug_event: *const c_void,
    pub continue_debug_event: *const c_void,
    pub debug_active_process: *const c_void,
    pub stop_debugging: *const c_void,
    pub stop_register_change: *const c_void,
    pub virtual_protect: *const c_void,
    pub virtual_protect_ex: *const c_void,
    pub virtual_query_ex: *const Option<WinVirtualQueryExFn>,
    pub virtual_alloc_ex: *const c_void,
    pub create_remote_thread: *const c_void,
    pub open_thread: *const c_void,
    pub get_pe_process: *const c_void,
    pub get_pe_thread: *const c_void,
    pub get_threads_process_offset: *const c_void,
    pub get_thread_list_entry_offset: *const c_void,
    pub get_processname_offset: *const c_void,
    pub get_debugport_offset: *const c_void,
    pub get_physical_address: *const c_void,
    pub protect_me: *const c_void,
    pub get_cr4: *const c_void,
    pub get_cr3: *const c_void,
    pub set_cr3: *const c_void,
    pub get_sdt: *const c_void,
    pub get_sdt_shadow: *const c_void,
    pub set_alternate_debug_method: *const c_void,
    pub get_alternate_debug_method: *const c_void,
    pub debug_process: *const c_void,
    pub change_reg_on_bp: *const c_void,
    pub retrieve_debug_data: *const c_void,
    pub start_process_watch: *const c_void,
    pub wait_for_process_list_data: *const c_void,
    pub get_process_name_from_id: *const c_void,
    pub get_process_name_from_pe_process: *const c_void,
    pub kernel_open_process: *const c_void,
    pub kernel_read_process_memory: *const c_void,
    pub kernel_write_process_memory: *const c_void,
    pub kernel_virtual_alloc_ex: *const c_void,
    pub is_valid_handle: *const c_void,
    pub get_idt_current_thread: *const c_void,
    pub get_idts: *const c_void,
    pub make_writable: *const c_void,
    pub get_loaded_state: *const c_void,
    pub dbk_suspend_thread: *const c_void,
    pub dbk_resume_thread: *const c_void,
    pub dbk_suspend_process: *const c_void,
    pub dbk_resume_process: *const c_void,
    pub kernel_alloc: *const c_void,
    pub get_kproc_address: *const c_void,
    pub create_toolhelp32_snapshot: *const c_void,
    pub process32_first: *const c_void,
    pub process32_next: *const c_void,
    pub thread32_first: *const c_void,
    pub thread32_next: *const c_void,
    pub module32_first: *const c_void,
    pub module32_next: *const c_void,
    pub heap32_list_first: *const c_void,
    pub heap32_list_next: *const c_void,

    pub mainform: *const c_void,
    pub memorybrowser: *const c_void,

    // Plugin v2+
    pub sym_name_to_address: *const c_void,
    pub sym_address_to_name: *const c_void,
    pub sym_generate_api_hook_script: *const c_void,

    // Plugin v3+
    pub load_dbk32: *const c_void,
    pub load_dbvm_if_needed: *const c_void,
    pub previous_opcode: *const c_void,
    pub next_opcode: *const c_void,
    pub disassemble_ex: *const c_void,
    pub load_module: *const c_void,
    pub aa_add_extra_command: *const c_void,
    pub aa_remove_extra_command: *const c_void,

    // Plugin v4 extension (59 fields: createTableEntry .. speedhack_setSpeed)
    pub create_table_entry: *const c_void,
    pub get_table_entry: *const c_void,
    pub memrec_set_description: *const c_void,
    pub memrec_get_description: *const c_void,
    pub memrec_get_address: *const c_void,
    pub memrec_set_address: *const c_void,
    pub memrec_get_type: *const c_void,
    pub memrec_set_type: *const c_void,
    pub memrec_get_value: *const c_void,
    pub memrec_set_value: *const c_void,
    pub memrec_get_script: *const c_void,
    pub memrec_set_script: *const c_void,
    pub memrec_is_frozen: *const c_void,
    pub memrec_freeze: *const c_void,
    pub memrec_unfreeze: *const c_void,
    pub memrec_set_color: *const c_void,
    pub memrec_append_to_entry: *const c_void,
    pub memrec_delete: *const c_void,

    pub get_process_id_from_process_name: *const c_void,
    pub open_process_ex: *const c_void,
    pub debug_process_ex: *const c_void,
    pub pause: *const c_void,
    pub unpause: *const c_void,
    pub debug_set_breakpoint: *const c_void,
    pub debug_remove_breakpoint: *const c_void,
    pub debug_continue_from_breakpoint: *const c_void,

    pub close_ce: *const c_void,
    pub hide_all_ce_windows: *const c_void,
    pub unhide_main_ce_window: *const c_void,
    pub create_form: *const c_void,
    pub form_center_screen: *const c_void,
    pub form_hide: *const c_void,
    pub form_show: *const c_void,
    pub form_on_close: *const c_void,

    pub create_panel: *const c_void,
    pub create_group_box: *const c_void,
    pub create_button: *const c_void,
    pub create_image: *const c_void,
    pub image_load_image_from_file: *const c_void,
    pub image_transparent: *const c_void,
    pub image_stretch: *const c_void,

    pub create_label: *const c_void,
    pub create_edit: *const c_void,
    pub create_memo: *const c_void,
    pub create_timer: *const c_void,
    pub timer_set_interval: *const c_void,
    pub timer_on_timer: *const c_void,
    pub control_set_caption: *const c_void,
    pub control_get_caption: *const c_void,
    pub control_set_position: *const c_void,
    pub control_get_x: *const c_void,
    pub control_get_y: *const c_void,
    pub control_set_size: *const c_void,
    pub control_get_width: *const c_void,
    pub control_get_height: *const c_void,
    pub control_set_align: *const c_void,
    pub control_on_click: *const c_void,

    pub object_destroy: *const c_void,
    pub message_dialog: *const c_void,
    pub speedhack_set_speed: *const c_void,

    // Plugin v5 extension
    pub execute_kernel_code: *const c_void,
    pub userdefined_interrupt_hook: *const c_void,
    pub get_lua_state: CepGetLuaState,
    pub main_thread_call: *const c_void,
}

unsafe impl Send for CeExportedFunctions {}
unsafe impl Sync for CeExportedFunctions {}

const _: () = {
    assert!(size_of::<PluginVersion>() == 16);
    assert!(offset_of!(PluginVersion, version) == 0);
    assert!(offset_of!(PluginVersion, plugin_name) == 8);
    assert!(size_of::<PluginType5Init>() == 24);
    assert!(offset_of!(PluginType5Init, name) == 0);
    assert!(offset_of!(PluginType5Init, callback_routine) == 8);
    assert!(offset_of!(PluginType5Init, shortcut) == 16);

    assert!(size_of::<CeExportedFunctions>() == 1272);
    assert!(offset_of!(CeExportedFunctions, opened_process_id) == 0x0020);
    assert!(offset_of!(CeExportedFunctions, opened_process_handle) == 0x0028);
    assert!(offset_of!(CeExportedFunctions, read_process_memory) == 0x0090);
    assert!(offset_of!(CeExportedFunctions, write_process_memory) == 0x0098);
    assert!(offset_of!(CeExportedFunctions, virtual_query_ex) == 0x0100);
    assert!(offset_of!(CeExportedFunctions, sym_name_to_address) == 0x02A0);
    assert!(offset_of!(CeExportedFunctions, get_lua_state) == 0x04E8);
    assert!(offset_of!(CeExportedFunctions, main_thread_call) == 0x04F0);
};

static EXPORTED_FUNCTIONS: RwLock<Option<CeExportedFunctions>> = RwLock::new(None);

pub fn get_exported() -> Option<CeExportedFunctions> {
    *EXPORTED_FUNCTIONS.read().unwrap_or_else(|e| e.into_inner())
}

pub fn store_exported(ef: CeExportedFunctions) {
    *EXPORTED_FUNCTIONS.write().unwrap_or_else(|e| e.into_inner()) = Some(ef);
}

pub fn clear_exported() {
    *EXPORTED_FUNCTIONS.write().unwrap_or_else(|e| e.into_inner()) = None;
}

/// Safely copies CE's transient `ExportedFunctions` struct by value.
///
/// # Safety
/// `ef` must point to at least `(*ef).sizeof_exported_functions` readable bytes.
pub unsafe fn copy_exported_functions(
    ef: *const CeExportedFunctions,
) -> Result<CeExportedFunctions, &'static str> {
    if ef.is_null() {
        return Err("ExportedFunctions pointer is null");
    }
    let reported_size = unsafe { (*ef).sizeof_exported_functions };
    let min_size = offset_of!(CeExportedFunctions, get_lua_state) + size_of::<CepGetLuaState>();
    if reported_size < min_size as c_int {
        return Err("ExportedFunctions sizeofExportedFunctions is smaller than required CE SDK v5/v6 layout");
    }
    let copy_len = (reported_size as usize).min(size_of::<CeExportedFunctions>());
    let mut dst: CeExportedFunctions = unsafe { std::mem::zeroed() };
    unsafe {
        std::ptr::copy_nonoverlapping(
            ef as *const u8,
            (&mut dst as *mut CeExportedFunctions) as *mut u8,
            copy_len,
        );
    }
    Ok(dst)
}

/// Checks whether `[addr, addr + byte_len)` is committed readable memory in the current process.
fn is_readable_local_ptr(addr: usize, byte_len: usize) -> bool {
    if addr < 0x10000 || byte_len == 0 {
        return false;
    }
    let Some(end) = addr.checked_add(byte_len) else {
        return false;
    };
    let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
    let ret = unsafe {
        VirtualQuery(
            addr as *const c_void,
            &mut mbi,
            size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    if ret == 0 || mbi.State != MEM_COMMIT {
        return false;
    }
    let base = mbi.BaseAddress as usize;
    let Some(region_end) = base.checked_add(mbi.RegionSize) else {
        return false;
    };
    if addr < base || end > region_end {
        return false;
    }
    if (mbi.Protect & PAGE_GUARD) != 0 || (mbi.Protect & PAGE_NOACCESS) != 0 {
        return false;
    }
    let basic_protect = mbi.Protect & 0xFF;
    matches!(
        basic_protect,
        PAGE_READONLY
            | PAGE_READWRITE
            | PAGE_WRITECOPY
            | PAGE_EXECUTE_READ
            | PAGE_EXECUTE_READWRITE
            | PAGE_EXECUTE_WRITECOPY
    )
}

/// Resolves CE's `OpenedProcessID` field safely.
///
/// Some CE 7.5/7.6 builds store the PID directly in the pointer slot while older builds
/// store a pointer to a `ULONG`. We verify readability via `VirtualQuery` before ever
/// dereferencing, so direct PIDs (including Windows PIDs > 65535) never cause an AV crash.
pub fn resolve_ce_pid(raw_field: usize) -> Option<u32> {
    if raw_field == 0 {
        return None;
    }
    if is_readable_local_ptr(raw_field, size_of::<u32>()) {
        // SAFETY: `VirtualQuery` confirmed `raw_field` points to 4 committed readable bytes.
        let val = unsafe { std::ptr::read_unaligned(raw_field as *const u32) };
        return if val == 0 { None } else { Some(val) };
    }
    if raw_field <= u32::MAX as usize {
        Some(raw_field as u32)
    } else {
        None
    }
}

/// Safely reads the currently opened process handle from `ExportedFunctions`.
pub fn resolve_ce_handle(ef: &CeExportedFunctions) -> Option<isize> {
    let raw = ef.opened_process_handle as usize;
    if raw == 0 || raw == usize::MAX {
        return None;
    }
    if is_readable_local_ptr(raw, size_of::<isize>()) {
        // SAFETY: `VirtualQuery` confirmed `raw` points to committed readable bytes.
        let val = unsafe { std::ptr::read_unaligned(ef.opened_process_handle) };
        return if val == 0 || val == -1 {
            None
        } else {
            Some(val)
        };
    }
    if raw < 0x10000 {
        Some(raw as isize)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_exported_functions_abi_size_and_offsets() {
        assert_eq!(size_of::<CeExportedFunctions>(), 1272);
        assert_eq!(offset_of!(CeExportedFunctions, opened_process_id), 0x0020);
        assert_eq!(offset_of!(CeExportedFunctions, opened_process_handle), 0x0028);
        assert_eq!(offset_of!(CeExportedFunctions, read_process_memory), 0x0090);
        assert_eq!(offset_of!(CeExportedFunctions, get_lua_state), 0x04E8);
    }

    #[test]
    fn test_resolve_ce_pid_direct_value_vs_pointer() {
        assert_eq!(resolve_ce_pid(0), None);
        assert_eq!(resolve_ce_pid(1234), Some(1234));
        assert_eq!(resolve_ce_pid(0xFFFF), Some(0xFFFF));
        // Modern Windows PIDs frequently exceed 65535; must not crash by dereferencing!
        assert_eq!(resolve_ce_pid(72412), Some(72412));
        assert_eq!(resolve_ce_pid(148_224), Some(148_224));

        let mut pid: u32 = 4242;
        let ptr = &mut pid as *mut u32 as usize;
        assert!(ptr >= 0x10000);
        assert_eq!(resolve_ce_pid(ptr), Some(4242));

        unsafe { *(ptr as *mut u32) = 0 };
        assert_eq!(resolve_ce_pid(ptr), None);
    }

    #[test]
    fn test_resolve_ce_handle_direct_and_pointer() {
        let mut ef: CeExportedFunctions = unsafe { std::mem::zeroed() };
        assert_eq!(resolve_ce_handle(&ef), None);

        ef.opened_process_handle = 0x240 as *const isize;
        assert_eq!(resolve_ce_handle(&ef), Some(0x240));

        let h: isize = 0x488;
        ef.opened_process_handle = &h as *const isize;
        assert_eq!(resolve_ce_handle(&ef), Some(0x488));

        let h_invalid: isize = -1;
        ef.opened_process_handle = &h_invalid as *const isize;
        assert_eq!(resolve_ce_handle(&ef), None);

        // Unmapped high address must not dereference or crash
        ef.opened_process_handle = 0x0000_7FFF_DEAD_BEEFusize as *const isize;
        assert_eq!(resolve_ce_handle(&ef), None);
    }

    #[test]
    fn test_store_and_clear_exported_supports_reenable() {
        let mut ef: CeExportedFunctions = unsafe { std::mem::zeroed() };
        ef.sizeof_exported_functions = 1272;
        store_exported(ef);
        assert_eq!(get_exported().unwrap().sizeof_exported_functions, 1272);
        clear_exported();
        assert!(get_exported().is_none());
    }

    #[test]
    fn test_copy_exported_functions_rejects_null_and_too_small() {
        let null_res = unsafe { copy_exported_functions(std::ptr::null()) };
        assert!(null_res.is_err());

        let mut ef: CeExportedFunctions = unsafe { std::mem::zeroed() };
        ef.sizeof_exported_functions = 16;
        assert!(unsafe { copy_exported_functions(&ef) }.is_err());

        ef.sizeof_exported_functions = size_of::<CeExportedFunctions>() as c_int;
        assert!(unsafe { copy_exported_functions(&ef) }.is_ok());
    }
}
