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

use crate::mcp::ToolRegistry;

pub fn register_native_core_memory_system(reg: &mut ToolRegistry) {
    core::register_core_tools(reg);
    memory::register_memory_tools(reg);
    system::register_system_tools(reg);
}
