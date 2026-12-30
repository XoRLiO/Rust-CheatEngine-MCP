use crate::config::{Config, Profile};
use crate::error::{ErrorCode, ToolError, ToolResult};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    Readonly,
    Analysis,
    Patch,
    Full,
    Shell,
}

impl Tier {
    pub fn required_profile(self) -> Profile {
        match self {
            Tier::Readonly => Profile::Readonly,
            Tier::Analysis => Profile::Analysis,
            Tier::Patch => Profile::Patch,
            Tier::Full | Tier::Shell => Profile::Full,
        }
    }
}

pub struct PolicyEngine;

impl PolicyEngine {
    pub fn check(tool_name: &str, tier: Tier, config: &Config) -> ToolResult<()> {
        if tier == Tier::Shell && !config.allow_shell {
            return Err(ToolError::with_hint(
                ErrorCode::PermissionDenied,
                format!("Tool '{tool_name}' denied: shell execution is disabled (allow_shell=false)"),
                "Enable allow_shell in the Web Dashboard (/ui) to allow shell commands",
            ));
        }
        let required = tier.required_profile();
        if config.profile < required {
            return Err(ToolError::with_hint(
                ErrorCode::PermissionDenied,
                format!(
                    "Tool '{tool_name}' requires profile '{required:?}' but current profile is '{:?}'",
                    config.profile
                ),
                format!("Switch profile to '{required:?}' or higher in the Web Dashboard (/ui)"),
            ));
        }
        Ok(())
    }

    pub fn tool_allowed_by_toolset(tool_name: &str, group: &str, toolset: &[String]) -> bool {
        if toolset.is_empty() {
            return true;
        }
        for entry in toolset {
            let e = entry.trim().to_ascii_lowercase();
            if e == "all" || e == group || e == tool_name {
                return true;
            }
            if e == "minimal" {
                if matches!(
                    tool_name,
                    "ping"
                        | "bridge_status"
                        | "policy_info"
                        | "get_process_list"
                        | "get_process_info"
                        | "open_process"
                        | "enum_modules"
                        | "enum_memory_regions"
                        | "batch_commands"
                        | "read_memory"
                        | "write_memory"
                        | "read_typed"
                        | "write_typed"
                        | "read_string"
                        | "write_string"
                        | "read_struct"
                        | "list_patches"
                        | "undo_patch"
                        | "aob_scan"
                        | "aob_scan_module"
                        | "disassemble"
                        | "auto_assemble"
                        | "auto_assemble_check"
                        | "evaluate_lua"
                ) {
                    return true;
                }
            } else if Self::group_allowed_by_toolset(group, std::slice::from_ref(entry)) {
                return true;
            }
        }
        false
    }

    pub fn group_allowed_by_toolset(group: &str, toolset: &[String]) -> bool {
        if toolset.is_empty() {
            return true;
        }
        for entry in toolset {
            let e = entry.trim().to_ascii_lowercase();
            if e == "all" || e == group {
                return true;
            }
            match e.as_str() {
                "minimal" => {
                    if matches!(group, "core" | "memory" | "asm" | "exec") {
                        return true;
                    }
                }
                "reverse" => {
                    if matches!(
                        group,
                        "core"
                            | "memory"
                            | "scan"
                            | "analysis"
                            | "symbols"
                            | "structures"
                            | "table"
                            | "debug"
                            | "asm"
                            | "exec"
                            | "system"
                            | "kb"
                            | "native_re"
                    ) {
                        return true;
                    }
                }
                "unity" => {
                    if matches!(group, "core" | "memory" | "asm" | "exec" | "analysis" | "mono" | "kb" | "native_re") {
                        return true;
                    }
                }
                "unreal" => {
                    if matches!(group, "core" | "memory" | "asm" | "exec" | "analysis" | "unreal" | "kb" | "native_re") {
                        return true;
                    }
                }
                _ => {}
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_policy_tiers_and_presets() {
        let mut cfg = Config::default();
        assert!(PolicyEngine::check("read_memory", Tier::Readonly, &cfg).is_ok());
        assert!(PolicyEngine::check("run_command", Tier::Shell, &cfg).is_ok());

        cfg.allow_shell = false;
        assert!(PolicyEngine::check("run_command", Tier::Shell, &cfg).is_err());

        cfg.allow_shell = true;
        assert!(PolicyEngine::check("run_command", Tier::Shell, &cfg).is_ok());

        cfg.profile = Profile::Readonly;
        assert!(PolicyEngine::check("write_memory", Tier::Patch, &cfg).is_err());
        assert!(PolicyEngine::check("mono_attach", Tier::Analysis, &cfg).is_err());

        assert!(PolicyEngine::group_allowed_by_toolset("mono", &["unity".into()]));
        assert!(!PolicyEngine::group_allowed_by_toolset("unreal", &["unity".into()]));
        assert!(PolicyEngine::group_allowed_by_toolset("unreal", &["unreal".into()]));
        assert!(PolicyEngine::group_allowed_by_toolset("kb", &["minimal".into(), "kb".into()]));
    }
}
