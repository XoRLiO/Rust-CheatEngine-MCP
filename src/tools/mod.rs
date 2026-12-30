pub mod ce_lua_tools;
pub mod core;
pub mod debug;
pub mod disasm;
pub mod memory;
pub mod mono;
pub mod native_re;
pub mod pe_analysis;
pub mod scanner;
pub mod system;
pub mod unreal;

use crate::kb::tools::register_kb_tools;
use crate::mcp::ToolRegistry;

/// Builds the complete 17-group MCP ToolRegistry for Rust-CheatEngine-MCP.
pub fn build_all_tools() -> ToolRegistry {
    let mut reg = ToolRegistry::new();
    core::register_core_tools(&mut reg);
    memory::register_memory_tools(&mut reg);
    system::register_system_tools(&mut reg);
    pe_analysis::register_pe_tools(&mut reg);
    disasm::register_disasm_tools(&mut reg);
    scanner::register_scanner_tools(&mut reg);
    native_re::register_native_re_tools(&mut reg);
    ce_lua_tools::register_ce_lua_tools(&mut reg);
    debug::register_debug_tools(&mut reg);
    mono::register_mono_tools(&mut reg);
    unreal::tools::register_unreal_tools(&mut reg);
    register_kb_tools(&mut reg);
    reg
}
