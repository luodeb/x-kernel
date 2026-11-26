// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

use std::io;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const JSONRPC_VERSION: &str = "2.0";
pub const PROTOCOL_VERSION: u32 = 3;

#[derive(Debug, Deserialize)]
pub struct Request {
    pub jsonrpc: String,
    pub id: u64,
    pub method: String,
    pub params: Value,
    pub auth: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Response {
    pub jsonrpc: &'static str,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

impl Response {
    pub fn success(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION,
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn error(id: Value, error: RpcError) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION,
            id,
            result: None,
            error: Some(error),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
    pub data: Option<Value>,
}

impl RpcError {
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    pub fn parse_error(message: impl Into<String>) -> Self {
        Self::new(-32700, message)
    }

    pub fn invalid_request(message: impl Into<String>) -> Self {
        Self::new(-32600, message)
    }

    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self::new(-32602, message)
    }

    pub fn method_not_found(method: &str) -> Self {
        Self::new(-32601, format!("method not found: {method}"))
    }

    pub fn permission_denied(message: impl Into<String>) -> Self {
        Self::from_errno(libc::EACCES, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::from_errno(libc::ENOENT, message)
    }

    pub fn from_errno(errno: i32, message: impl Into<String>) -> Self {
        Self::new(-32000 - i64::from(errno), message)
    }

    pub fn from_io(error: io::Error) -> Self {
        let errno = error.raw_os_error().unwrap_or(libc::EIO);
        Self::from_errno(errno, error.to_string())
    }
}

impl From<io::Error> for RpcError {
    fn from(error: io::Error) -> Self {
        Self::from_io(error)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateSessionParams {
    pub protocol_version: u32,
    pub workspace: String,
    pub tools: Vec<String>,
    pub network: bool,
    pub transaction: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolCallParams {
    pub session_id: String,
    pub tool_call_id: String,
    pub name: String,
    pub arguments: Value,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionParams {
    pub session_id: String,
}

/// What an approver lets one tool call do: paths it may read and write, and
/// how many processes it may run. Rendered into a task spec that the kernel
/// derives from the session task, so it can only ever narrow the session.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GrantSpec {
    #[serde(default)]
    pub read: Vec<String>,
    #[serde(default)]
    pub write: Vec<String>,
    #[serde(default)]
    pub spawn: Option<u32>,
}

/// Upper bound on paths in one grant; a grant is a short, reviewed list.
const MAX_GRANT_PATHS: usize = 32;
/// Process budget of a per-call task when the approver names none.
const DEFAULT_CALL_SPAWN: u32 = 8;
/// Memory budget of a per-call task, matching the session task.
const CALL_MEMORY_BYTES: u64 = 268_435_456;

impl GrantSpec {
    /// Renders the grant as kernel task-spec lines.
    ///
    /// Paths must be absolute and free of control characters: a newline
    /// inside a path would smuggle in a spec line the approver never wrote.
    pub fn render(&self) -> Result<String, RpcError> {
        if self.read.len() + self.write.len() > MAX_GRANT_PATHS {
            return Err(RpcError::invalid_params(format!(
                "a grant may name at most {MAX_GRANT_PATHS} paths"
            )));
        }
        let mut spec = String::new();
        for (kind, paths) in [("fs.read", &self.read), ("fs.write", &self.write)] {
            for path in paths {
                if !path.starts_with('/') {
                    return Err(RpcError::invalid_params(format!(
                        "grant path must be absolute: {path}"
                    )));
                }
                if path.chars().any(char::is_control) {
                    return Err(RpcError::invalid_params(
                        "grant path contains control characters",
                    ));
                }
                spec.push_str(&format!("{kind} {path}\n"));
            }
        }
        let spawn = self.spawn.unwrap_or(DEFAULT_CALL_SPAWN);
        if spawn == 0 {
            return Err(RpcError::invalid_params(
                "grant spawn must be at least 1: the call itself is a process",
            ));
        }
        spec.push_str(&format!("spawn {spawn}\nmem {CALL_MEMORY_BYTES}\n"));
        Ok(spec)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantParams {
    pub session_id: String,
    pub tool_call_id: String,
    pub grant: GrantSpec,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallParams {
    pub session_id: String,
    pub tool_call_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitParams {
    pub session_id: String,
    pub manifest_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ToolResult {
    pub text: String,
    pub details: Value,
    pub is_error: bool,
}

impl ToolResult {
    pub fn success(text: String) -> Self {
        Self {
            text,
            details: json!({"errno": 0}),
            is_error: false,
        }
    }

    pub fn failure(text: String, errno: i32) -> Self {
        Self {
            text,
            details: json!({"errno": errno}),
            is_error: true,
        }
    }
}

pub fn decode<T: for<'de> Deserialize<'de>>(value: Value) -> Result<T, RpcError> {
    serde_json::from_value(value).map_err(|error| RpcError::invalid_params(error.to_string()))
}

pub fn token_matches(expected: &str, supplied: Option<&str>) -> bool {
    let supplied = supplied.unwrap_or("");
    let mut difference = expected.len() ^ supplied.len();
    for (left, right) in expected.bytes().zip(supplied.bytes()) {
        difference |= usize::from(left ^ right);
    }
    difference == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authentication_checks_the_complete_token() {
        assert!(token_matches("secret", Some("secret")));
        assert!(!token_matches("secret", Some("secrex")));
        assert!(!token_matches("secret", Some("secret-longer")));
        assert!(!token_matches("secret", None));
    }

    #[test]
    fn grants_render_as_narrow_task_specs() {
        let grant = GrantSpec {
            read: vec!["/workspace".to_string()],
            write: vec!["/workspace/out".to_string()],
            spawn: Some(4),
        };
        assert_eq!(
            grant.render().expect("render"),
            "fs.read /workspace\nfs.write /workspace/out\nspawn 4\nmem 268435456\n"
        );
        assert!(
            GrantSpec::default()
                .render()
                .expect("empty")
                .starts_with("spawn 8\n")
        );
    }

    #[test]
    fn grants_cannot_smuggle_spec_lines_or_relative_paths() {
        let smuggled = GrantSpec {
            read: vec!["/workspace\nfs.write /etc".to_string()],
            ..GrantSpec::default()
        };
        assert!(smuggled.render().is_err());
        let relative = GrantSpec {
            write: vec!["workspace".to_string()],
            ..GrantSpec::default()
        };
        assert!(relative.render().is_err());
        let no_process = GrantSpec {
            spawn: Some(0),
            ..GrantSpec::default()
        };
        assert!(no_process.render().is_err());
    }

    #[test]
    fn errno_uses_the_documented_json_rpc_range() {
        assert_eq!(RpcError::permission_denied("denied").code, -32013);
        assert_eq!(RpcError::not_found("missing").code, -32002);
    }
}
