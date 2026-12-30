pub mod core;
pub mod memory;
pub mod system;

use crate::mcp::ToolRegistry;

pub fn register_native_core_memory_system(reg: &mut ToolRegistry) {
    core::register_core_tools(reg);
    memory::register_memory_tools(reg);
    system::register_system_tools(reg);
}
