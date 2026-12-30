use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    Readonly,
    Analysis,
    Patch,
    #[default]
    Full,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub port: u16,
    #[serde(default = "default_true")]
    pub auto_port_fallback: bool,
    pub auto_start: bool,
    #[serde(default = "default_true")]
    pub auto_start_on_attach: bool,
    pub profile: Profile,
    pub toolset: Vec<String>,
    pub allow_shell: bool,
    #[serde(default = "default_true")]
    pub auto_save_logs: bool,
    pub auth_token: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            port: 8765,
            auto_port_fallback: true,
            auto_start: false,
            auto_start_on_attach: true,
            profile: Profile::Full,
            toolset: vec!["all".to_string()],
            allow_shell: true,
            auto_save_logs: true,
            auth_token: None,
        }
    }
}

impl Config {
    pub fn default_config_dir() -> PathBuf {
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        base.join("CE-MCP")
    }

    pub fn default_config_path() -> PathBuf {
        Self::default_config_dir().join("config.json")
    }

    pub fn default_log_path() -> PathBuf {
        Self::default_config_dir().join("plugin.log")
    }

    pub fn default_discovery_path() -> PathBuf {
        Self::default_config_dir().join("server.json")
    }

    pub fn load_or_default(path: &Path) -> Self {
        let Ok(raw) = std::fs::read_to_string(path) else {
            return Self::default();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(std::io::Error::other)?;
        let tmp_name = format!(
            "{}.{}.tmp",
            path.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("config.json"),
            uuid::Uuid::new_v4().simple()
        );
        let tmp = path.with_file_name(tmp_name);
        std::fs::write(&tmp, json)?;
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_roundtrip_defaults() {
        let cfg = Config::default();
        assert_eq!(cfg.profile, Profile::Full);
        assert!(cfg.allow_shell);
        assert!(cfg.auto_port_fallback);
        assert!(!cfg.auto_start);
        assert!(cfg.auto_start_on_attach);
        assert_eq!(cfg.port, 8765);
        assert_eq!(cfg.toolset, vec!["all".to_string()]);

        let dir = std::env::temp_dir().join(format!("ce_mcp_cfg_test_{}", uuid::Uuid::new_v4()));
        let path = dir.join("config.json");

        let custom = Config {
            port: 9123,
            auto_port_fallback: false,
            auto_start: false,
            auto_start_on_attach: false,
            profile: Profile::Analysis,
            toolset: vec!["minimal".to_string(), "unreal".to_string()],
            allow_shell: false,
            auto_save_logs: false,
            auth_token: Some("secret-token".to_string()),
        };
        custom.save(&path).expect("save config");
        let loaded = Config::load_or_default(&path);
        assert_eq!(loaded, custom);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
