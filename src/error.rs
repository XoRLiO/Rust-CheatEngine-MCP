use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    NoProcess,
    InvalidAddress,
    InvalidParams,
    PermissionDenied,
    Timeout,
    Shutdown,
    Busy,
    NotFound,
    IoError,
    LuaError,
    InternalError,
    ResourceExhausted,
    UnsafeWrite,
    MonoNotAttached,
    UeNotInitialized,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolError {
    pub error_code: ErrorCode,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

impl ToolError {
    pub fn new(error_code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            error_code,
            message: message.into(),
            hint: None,
        }
    }

    pub fn with_hint(
        error_code: ErrorCode,
        message: impl Into<String>,
        hint: impl Into<String>,
    ) -> Self {
        Self {
            error_code,
            message: message.into(),
            hint: Some(hint.into()),
        }
    }

    pub fn to_json_value(&self) -> serde_json::Value {
        serde_json::json!({
            "success": false,
            "error_code": self.error_code,
            "error": self.message,
            "hint": self.hint,
        })
    }
}

impl fmt::Display for ToolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.error_code, self.message)
    }
}

impl std::error::Error for ToolError {}

pub type ToolResult<T = serde_json::Value> = Result<T, ToolError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tool_error_serialization_format() {
        let err = ToolError::with_hint(
            ErrorCode::NoProcess,
            "No process attached",
            "Call open_process first",
        );
        let json = err.to_json_value();
        assert_eq!(json["success"], false);
        assert_eq!(json["error_code"], "NO_PROCESS");
        assert_eq!(json["error"], "No process attached");
        assert_eq!(json["hint"], "Call open_process first");
    }
}
