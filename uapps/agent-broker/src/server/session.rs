// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

use std::{
    collections::{HashMap, HashSet},
    fs,
    os::unix::net::UnixStream,
    path::PathBuf,
};

use serde_json::{Value, json};

use crate::{
    kernel,
    protocol::{
        CallParams, CommitParams, CreateSessionParams, GrantParams, JSONRPC_VERSION,
        PROTOCOL_VERSION, Request, RpcError, SessionParams, ToolCallParams, ToolResult, decode,
        token_matches,
    },
    worker::{self, Worker},
};

const MAX_SESSIONS: usize = 16;
/// Grants waiting for their tool call. An approver grants just before the
/// call; anything older than this many entries is a grant nobody used.
const MAX_PENDING_GRANTS: usize = 64;
const ALLOWED_TOOLS: &[&str] = &["read", "ls", "grep", "find", "write", "edit", "bash"];

pub struct Broker {
    token: String,
    workspace_root: PathBuf,
    exec_images: Vec<PathBuf>,
    next_session_id: u64,
    sessions: HashMap<String, Session>,
}

impl Broker {
    pub fn new(token: String, workspace_root: PathBuf, exec_images: Vec<PathBuf>) -> Self {
        Self {
            token,
            workspace_root,
            exec_images,
            next_session_id: 1,
            sessions: HashMap::new(),
        }
    }

    pub fn handle(&mut self, request: Request) -> Result<Value, RpcError> {
        if request.jsonrpc != JSONRPC_VERSION {
            return Err(RpcError::invalid_request("jsonrpc must be 2.0"));
        }
        if !token_matches(&self.token, request.auth.as_deref()) {
            return Err(RpcError::permission_denied("authentication failed"));
        }
        match request.method.as_str() {
            "session.create" => self.create_session(decode(request.params)?),
            "tool.call" => {
                let params: ToolCallParams = decode(request.params)?;
                self.session_mut(&params.session_id)?.call_tool(params)
            }
            "session.seal" => {
                let params: SessionParams = decode(request.params)?;
                self.session_mut(&params.session_id)?.seal()
            }
            "session.commit" => {
                let params: CommitParams = decode(request.params)?;
                self.session_mut(&params.session_id)?
                    .commit(&params.manifest_sha256)?;
                Ok(json!({"ok": true}))
            }
            "session.rollback" => {
                let params: SessionParams = decode(request.params)?;
                self.session_mut(&params.session_id)?.rollback()?;
                Ok(json!({"ok": true}))
            }
            "session.revoke" => {
                let params: SessionParams = decode(request.params)?;
                self.session_mut(&params.session_id)?.revoke()?;
                Ok(json!({"ok": true}))
            }
            "session.status" => {
                let params: SessionParams = decode(request.params)?;
                self.session_mut(&params.session_id)?.status()
            }
            "session.audit" => {
                let params: SessionParams = decode(request.params)?;
                self.session_mut(&params.session_id)?.audit()
            }
            "session.grant" => {
                let params: GrantParams = decode(request.params)?;
                let spec = params.grant.render()?;
                self.session_mut(&params.session_id)?
                    .grant(params.tool_call_id, spec)?;
                Ok(json!({"ok": true}))
            }
            "call.revoke" => {
                let params: CallParams = decode(request.params)?;
                self.session_mut(&params.session_id)?
                    .revoke_call(&params.tool_call_id)
            }
            "session.abort" => {
                let params: SessionParams = decode(request.params)?;
                self.session_mut(&params.session_id)?.abort()?;
                Ok(json!({"ok": true}))
            }
            "session.end" => {
                let params: SessionParams = decode(request.params)?;
                let mut session = self.sessions.remove(&params.session_id).ok_or_else(|| {
                    RpcError::not_found(format!("unknown session: {}", params.session_id))
                })?;
                session.end()?;
                Ok(json!({"ok": true}))
            }
            method => Err(RpcError::method_not_found(method)),
        }
    }

    fn create_session(&mut self, params: CreateSessionParams) -> Result<Value, RpcError> {
        if params.protocol_version != PROTOCOL_VERSION {
            return Err(RpcError::invalid_params(format!(
                "unsupported protocol version: {}",
                params.protocol_version
            )));
        }
        if params.network {
            return Err(RpcError::permission_denied(
                "network access is not available",
            ));
        }
        if !params.transaction {
            return Err(RpcError::invalid_params("transaction=true is required"));
        }
        if self.sessions.len() >= MAX_SESSIONS {
            return Err(RpcError::from_errno(libc::EAGAIN, "session limit reached"));
        }
        let tools = validate_tools(params.tools)?;
        let workspace = fs::canonicalize(&params.workspace)?;
        if !workspace.starts_with(&self.workspace_root) {
            return Err(RpcError::permission_denied(
                "workspace is outside the configured root",
            ));
        }
        if !workspace.is_dir() {
            return Err(RpcError::invalid_params("workspace is not a directory"));
        }
        let session_id = format!("session-{}", self.next_session_id);
        self.next_session_id = self.next_session_id.checked_add(1).ok_or_else(|| {
            RpcError::from_errno(libc::EAGAIN, "session identifier space exhausted")
        })?;
        let exec_spec = kernel::exec_spec(&self.exec_images)?;
        let session = Session::create(
            session_id.clone(),
            workspace,
            tools,
            &self.exec_images,
            exec_spec,
        )?;
        let result = json!({
            "session_id": session_id,
            "task_id": session.task_id,
            "transaction_id": session.transaction_id,
        });
        self.sessions.insert(session_id, session);
        Ok(result)
    }

    fn session_mut(&mut self, session_id: &str) -> Result<&mut Session, RpcError> {
        self.sessions
            .get_mut(session_id)
            .ok_or_else(|| RpcError::not_found(format!("unknown session: {session_id}")))
    }
}

fn validate_tools(requested: Vec<String>) -> Result<Vec<String>, RpcError> {
    if requested.is_empty() {
        return Err(RpcError::invalid_params("at least one tool is required"));
    }
    let mut seen = HashSet::new();
    for tool in &requested {
        if !ALLOWED_TOOLS.contains(&tool.as_str()) {
            return Err(RpcError::invalid_params(format!(
                "unsupported tool: {tool}"
            )));
        }
        if !seen.insert(tool.clone()) {
            return Err(RpcError::invalid_params(format!("duplicate tool: {tool}")));
        }
    }
    Ok(requested)
}

struct Session {
    task: kernel::Fd,
    transaction: kernel::Fd,
    worker: Worker,
    task_id: u64,
    transaction_id: u64,
    /// Approver grants keyed by the tool call they were issued for.
    pending_grants: HashMap<String, String>,
    /// Tool call id → the task the call ran in, for calls run under a grant.
    call_tasks: HashMap<String, u64>,
    is_ended: bool,
}

impl Session {
    fn create(
        session_id: String,
        workspace: PathBuf,
        tools: Vec<String>,
        exec_images: &[PathBuf],
        exec_spec: String,
    ) -> Result<Self, RpcError> {
        let task = kernel::create_task(&workspace, exec_images)?;
        let transaction = match kernel::create_transaction(&task, &workspace) {
            Ok(transaction) => transaction,
            Err(error) => {
                let _ = kernel::end_task(&task);
                return Err(error);
            }
        };
        let task_id = match kernel::task_id(&task) {
            Ok(id) => id,
            Err(error) => {
                let _ = kernel::end_task(&task);
                return Err(error);
            }
        };
        let transaction_id = match kernel::transaction_id(&transaction) {
            Ok(id) => id,
            Err(error) => {
                let _ = kernel::end_task(&task);
                return Err(error);
            }
        };
        let (parent_stream, child_stream) = match UnixStream::pair() {
            Ok(pair) => pair,
            Err(error) => {
                let _ = kernel::end_task(&task);
                return Err(error.into());
            }
        };
        let pid = match kernel::agent_fork(&task) {
            Ok(pid) => pid,
            Err(error) => {
                let _ = kernel::end_task(&task);
                return Err(error);
            }
        };
        if pid == 0 {
            drop(parent_stream);
            drop(transaction);
            drop(task);
            worker::run(child_stream, &workspace, tools, &exec_spec, &session_id);
        }
        drop(child_stream);
        let worker = match Worker::new(parent_stream, pid) {
            Ok(worker) => worker,
            Err(error) => {
                let _ = kernel::end_task(&task);
                worker::reap_pid(pid);
                return Err(error);
            }
        };
        Ok(Self {
            task,
            transaction,
            worker,
            task_id,
            transaction_id,
            pending_grants: HashMap::new(),
            call_tasks: HashMap::new(),
            is_ended: false,
        })
    }

    /// Records what the approver lets one upcoming call do.
    fn grant(&mut self, tool_call_id: String, spec: String) -> Result<(), RpcError> {
        if tool_call_id.is_empty() {
            return Err(RpcError::invalid_params("tool_call_id is required"));
        }
        if self.call_tasks.contains_key(&tool_call_id) {
            return Err(RpcError::invalid_params(format!(
                "call {tool_call_id} already ran"
            )));
        }
        if self.pending_grants.len() >= MAX_PENDING_GRANTS
            && !self.pending_grants.contains_key(&tool_call_id)
        {
            return Err(RpcError::from_errno(
                libc::EAGAIN,
                "too many pending grants",
            ));
        }
        self.pending_grants.insert(tool_call_id, spec);
        Ok(())
    }

    fn revoke_call(&mut self, tool_call_id: &str) -> Result<Value, RpcError> {
        let Some(task_id) = self.call_tasks.get(tool_call_id).copied() else {
            return Err(RpcError::not_found(format!(
                "call {tool_call_id} did not run under a grant"
            )));
        };
        let result = self.worker.revoke_call(tool_call_id)?;
        if result.is_error {
            return Err(RpcError::new(-32603, result.text));
        }
        Ok(json!({"ok": true, "call_task_id": task_id}))
    }

    fn call_tool(&mut self, params: ToolCallParams) -> Result<Value, RpcError> {
        let ToolCallParams {
            tool_call_id,
            name,
            arguments,
            ..
        } = params;
        let grant = self.pending_grants.remove(&tool_call_id);
        let result: ToolResult =
            self.worker
                .call(&tool_call_id, &name, &arguments, grant.as_deref())?;
        if let Some(call_task_id) = result.details.get("call_task_id").and_then(Value::as_u64) {
            self.call_tasks.insert(tool_call_id, call_task_id);
        }
        if result.is_error
            && let Ok(audit) = kernel::audit()
        {
            eprintln!("agent-broker-server: audit after tool error:\n{audit}");
        }
        serde_json::to_value(result).map_err(|error| RpcError::new(-32603, error.to_string()))
    }

    fn seal(&mut self) -> Result<Value, RpcError> {
        kernel::seal(&self.transaction)?;
        let status = kernel::transaction_status(&self.transaction)?;
        let state = status_field(&status, "state")?;
        let manifest_sha256 = status_field(&status, "preview")?;
        let change_count = kernel::parse_u64_field(&status, "changes")?;
        if manifest_sha256.len() != 64
            || !manifest_sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(RpcError::new(
                -32603,
                "kernel returned an invalid preview digest",
            ));
        }
        Ok(json!({
            "state": state,
            "manifest": kernel::transaction_manifest(&self.transaction)?,
            "manifest_sha256": manifest_sha256,
            "change_count": change_count,
        }))
    }

    fn commit(&mut self, digest: &str) -> Result<(), RpcError> {
        if !digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(RpcError::invalid_params(
                "manifest digest must be lowercase hexadecimal",
            ));
        }
        kernel::commit(&self.transaction, digest)
    }

    fn rollback(&mut self) -> Result<(), RpcError> {
        kernel::rollback(&self.transaction)
    }

    fn abort(&mut self) -> Result<(), RpcError> {
        kernel::abort(&self.transaction)
    }

    /// Withdraws the task's authority but leaves the worker running and the
    /// transaction open, so a human can still review, commit or abort what
    /// was staged before the revocation.
    fn revoke(&mut self) -> Result<(), RpcError> {
        kernel::revoke_task(&self.task)
    }

    fn status(&mut self) -> Result<Value, RpcError> {
        Ok(json!({ "status": kernel::task_status(&self.task)? }))
    }

    fn audit(&mut self) -> Result<Value, RpcError> {
        let audit = kernel::audit()?;
        let mut task_ids = vec![self.task_id];
        task_ids.extend(self.call_tasks.values().copied());
        Ok(json!({
            "entries": kernel::audit_entries_for(&audit, &task_ids),
            "calls": self.call_tasks,
        }))
    }

    fn end(&mut self) -> Result<(), RpcError> {
        if self.is_ended {
            return Ok(());
        }
        self.worker.close();
        let result = kernel::end_task(&self.task);
        self.worker.reap();
        self.is_ended = true;
        result
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.end();
    }
}

fn status_field<'a>(status: &'a str, field: &str) -> Result<&'a str, RpcError> {
    status
        .lines()
        .find_map(|line| {
            line.strip_prefix(field)
                .and_then(|rest| rest.strip_prefix(' '))
        })
        .ok_or_else(|| RpcError::new(-32603, format!("kernel status has no {field} field")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_registration_rejects_unknown_and_duplicate_capabilities() {
        assert!(validate_tools(vec!["read".to_string(), "write".to_string()]).is_ok());
        assert!(validate_tools(vec!["network".to_string()]).is_err());
        assert!(validate_tools(vec!["read".to_string(), "read".to_string()]).is_err());
    }

    #[test]
    fn sealed_status_uses_the_kernel_preview() {
        let status = "id 9\nowner 7\nstate sealed\nchanges 2\npreview \
                      0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n";
        assert_eq!(status_field(status, "state").expect("state"), "sealed");
        assert_eq!(
            kernel::parse_u64_field(status, "changes").expect("changes"),
            2
        );
    }
}
