// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

use std::{
    collections::VecDeque,
    io::{BufRead, BufReader, Read, Write},
    os::unix::net::UnixStream,
    path::Path,
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    kernel,
    protocol::{RpcError, ToolResult},
    tools,
};

const MAX_IPC_BYTES: usize = 2 * 1024 * 1024;
/// Per-call tasks the worker keeps open for revocation. The oldest is ended
/// when a new one would exceed this, which also reclaims what it left behind.
const MAX_CALL_TASKS: usize = 64;

#[derive(Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Operation {
    #[default]
    Call,
    Revoke,
}

#[derive(Debug, Deserialize)]
struct WorkerRequest {
    #[serde(default)]
    op: Operation,
    tool_call_id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    arguments: Value,
    /// Task-spec lines from the approver; the call runs in a task derived
    /// from the session task with exactly these lines plus the exec images.
    #[serde(default)]
    grant: Option<String>,
}

#[derive(Debug, Serialize)]
struct ParentRequest<'a> {
    op: Operation,
    tool_call_id: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    name: &'a str,
    #[serde(skip_serializing_if = "Value::is_null")]
    arguments: &'a Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    grant: Option<&'a str>,
}

/// A task derived for one tool call, kept so the call can be revoked after
/// it returned: whatever it left running stays inside this task.
struct CallTask {
    tool_call_id: String,
    task: kernel::Fd,
    id: u64,
}

pub struct Worker {
    reader: Option<BufReader<UnixStream>>,
    writer: Option<UnixStream>,
    pid: i32,
}

impl Worker {
    pub fn new(stream: UnixStream, pid: i32) -> Result<Self, RpcError> {
        Ok(Self {
            reader: Some(BufReader::new(stream.try_clone()?)),
            writer: Some(stream),
            pid,
        })
    }

    pub fn call(
        &mut self,
        tool_call_id: &str,
        name: &str,
        arguments: &Value,
        grant: Option<&str>,
    ) -> Result<ToolResult, RpcError> {
        self.request(&ParentRequest {
            op: Operation::Call,
            tool_call_id,
            name,
            arguments,
            grant,
        })
    }

    /// Revokes the task of an earlier call. The worker holds that task, so
    /// the request goes through it; the session task is untouched.
    pub fn revoke_call(&mut self, tool_call_id: &str) -> Result<ToolResult, RpcError> {
        self.request(&ParentRequest {
            op: Operation::Revoke,
            tool_call_id,
            name: "",
            arguments: &Value::Null,
            grant: None,
        })
    }

    fn request(&mut self, request: &ParentRequest<'_>) -> Result<ToolResult, RpcError> {
        let writer = self
            .writer
            .as_mut()
            .ok_or_else(|| RpcError::new(-32603, "worker is closed"))?;
        serde_json::to_writer(&mut *writer, request)
            .map_err(|error| RpcError::new(-32603, error.to_string()))?;
        writer.write_all(b"\n")?;
        writer.flush()?;
        let reader = self
            .reader
            .as_mut()
            .ok_or_else(|| RpcError::new(-32603, "worker is closed"))?;
        let mut line = String::new();
        let read = reader
            .by_ref()
            .take((MAX_IPC_BYTES + 1) as u64)
            .read_line(&mut line)?;
        if read == 0 || read > MAX_IPC_BYTES || !line.ends_with('\n') {
            return Err(RpcError::new(-32603, "worker returned an invalid response"));
        }
        serde_json::from_str(&line).map_err(|error| RpcError::new(-32603, error.to_string()))
    }

    pub fn close(&mut self) {
        self.reader = None;
        self.writer = None;
    }

    pub fn reap(&mut self) {
        if self.pid != 0 {
            reap_pid(self.pid);
            self.pid = 0;
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.close();
        self.reap();
    }
}

pub fn run(
    stream: UnixStream,
    workspace: &Path,
    tools: Vec<String>,
    exec_spec: &str,
    session_id: &str,
) -> ! {
    let reader_stream = match stream.try_clone() {
        Ok(stream) => stream,
        Err(error) => {
            eprintln!("agent-worker[{session_id}]: failed to clone IPC stream: {error}");
            // SAFETY: no broker-owned resources exist in the forked worker.
            unsafe { libc::_exit(1) }
        }
    };
    let mut reader = BufReader::new(reader_stream);
    let mut writer = stream;
    let mut call_tasks: VecDeque<CallTask> = VecDeque::new();
    let exit_code = loop {
        let mut line = String::new();
        let read = reader
            .by_ref()
            .take((MAX_IPC_BYTES + 1) as u64)
            .read_line(&mut line);
        match read {
            Ok(0) => break 0,
            Ok(read) if read <= MAX_IPC_BYTES && line.ends_with('\n') => {}
            Ok(_) => break 1,
            Err(error) => {
                eprintln!("agent-worker[{session_id}]: IPC read failed: {error}");
                break 1;
            }
        }
        let request: WorkerRequest = match serde_json::from_str(&line) {
            Ok(request) => request,
            Err(error) => {
                eprintln!("agent-worker[{session_id}]: invalid IPC request: {error}");
                break 1;
            }
        };
        let result = match request.op {
            Operation::Revoke => revoke_call(&call_tasks, &request.tool_call_id),
            Operation::Call => {
                eprintln!(
                    "agent-worker[{session_id}]: tool={} call={} granted={}",
                    request.name,
                    request.tool_call_id,
                    request.grant.is_some()
                );
                match request.grant.clone() {
                    None => tools::execute(workspace, &tools, &request.name, request.arguments),
                    Some(grant) => {
                        let spec = format!("{grant}{exec_spec}");
                        match run_in_call_task(workspace, &tools, &request, &spec) {
                            Ok((result, call_task)) => {
                                if call_tasks.len() >= MAX_CALL_TASKS
                                    && let Some(oldest) = call_tasks.pop_front()
                                {
                                    let _ = kernel::end_task(&oldest.task);
                                }
                                call_tasks.push_back(call_task);
                                result
                            }
                            Err(error) => ToolResult::failure(
                                format!("per-call task failed: {}", error.message),
                                errno_of(&error),
                            ),
                        }
                    }
                }
            }
        };
        if let Err(error) = serde_json::to_writer(&mut writer, &result)
            .and_then(|()| writer.write_all(b"\n").map_err(serde_json::Error::io))
            .and_then(|()| writer.flush().map_err(serde_json::Error::io))
        {
            eprintln!("agent-worker[{session_id}]: IPC write failed: {error}");
            break 1;
        }
    };
    // Ending a call's task reclaims what that call left running; the session
    // task's own end would not reach a task the worker created.
    for call_task in &call_tasks {
        let _ = kernel::end_task(&call_task.task);
    }
    // SAFETY: the forked worker owns no broker resources and must not run the
    // parent's destructors or flush inherited buffers.
    unsafe { libc::_exit(exit_code) }
}

/// Runs one tool call in a child born into a task derived for this call.
///
/// The child is created by `agent_fork`, so it never runs a single
/// instruction under the session's wider authority; anything it starts in
/// the background stays in the call's task after the call returns.
fn run_in_call_task(
    workspace: &Path,
    tools: &[String],
    request: &WorkerRequest,
    spec: &str,
) -> Result<(ToolResult, CallTask), RpcError> {
    let task = kernel::create_subtask(spec)?;
    let id = kernel::task_id(&task)?;
    let (mut reader, mut writer) = UnixStream::pair()?;
    let pid = kernel::agent_fork(&task)?;
    if pid == 0 {
        drop(reader);
        // The child must not hold its own task's control descriptor.
        drop(task);
        let result = tools::execute(workspace, tools, &request.name, request.arguments.clone());
        let code = match serde_json::to_writer(&mut writer, &result) {
            Ok(()) => 0,
            Err(_) => 1,
        };
        drop(writer);
        // SAFETY: the forked child owns no worker state and must not run its
        // destructors.
        unsafe { libc::_exit(code) }
    }
    drop(writer);
    let mut output = Vec::new();
    let read = Read::by_ref(&mut reader)
        .take((MAX_IPC_BYTES + 1) as u64)
        .read_to_end(&mut output);
    reap_pid(pid);
    read?;
    if output.len() > MAX_IPC_BYTES {
        return Err(RpcError::new(-32603, "per-call result is too large"));
    }
    let mut result: ToolResult = serde_json::from_slice(&output)
        .map_err(|_| RpcError::new(-32603, "per-call child returned no result"))?;
    if let Some(details) = result.details.as_object_mut() {
        details.insert("call_task_id".to_string(), json!(id));
    }
    Ok((
        result,
        CallTask {
            tool_call_id: request.tool_call_id.clone(),
            task,
            id,
        },
    ))
}

fn revoke_call(call_tasks: &VecDeque<CallTask>, tool_call_id: &str) -> ToolResult {
    let Some(call_task) = call_tasks
        .iter()
        .find(|call_task| call_task.tool_call_id == tool_call_id)
    else {
        return ToolResult::failure(format!("no per-call task for {tool_call_id}"), libc::ENOENT);
    };
    match kernel::revoke_task(&call_task.task) {
        Ok(()) => {
            let mut result = ToolResult::success(format!("revoked task {}", call_task.id));
            result.details = json!({"errno": 0, "call_task_id": call_task.id});
            result
        }
        Err(error) => ToolResult::failure(error.message.clone(), errno_of(&error)),
    }
}

/// Recovers the errno a `-32000 - errno` JSON-RPC code was built from. Only
/// the documented `-32001..=-32099` range carries one; anything else is EIO.
fn errno_of(error: &RpcError) -> i32 {
    i32::try_from(-32000 - error.code)
        .ok()
        .filter(|errno| (1..100).contains(errno))
        .unwrap_or(libc::EIO)
}

pub fn reap_pid(pid: i32) {
    let mut status = 0;
    // SAFETY: waitpid writes one status value to a valid pointer and only
    // reaps the worker child owned by the session.
    unsafe {
        libc::waitpid(pid, &mut status, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_calls_keep_the_version_two_wire_shape() {
        let request: WorkerRequest =
            serde_json::from_str(r#"{"tool_call_id":"c1","name":"ls","arguments":{"path":"."}}"#)
                .expect("decode");
        assert_eq!(request.op, Operation::Call);
        assert!(request.grant.is_none());
    }

    #[test]
    fn revoke_requests_carry_only_the_call_identity() {
        let encoded = serde_json::to_value(ParentRequest {
            op: Operation::Revoke,
            tool_call_id: "c1",
            name: "",
            arguments: &Value::Null,
            grant: None,
        })
        .expect("encode");
        assert_eq!(encoded, json!({"op": "revoke", "tool_call_id": "c1"}));
    }

    #[test]
    fn errno_is_recovered_from_the_json_rpc_code() {
        assert_eq!(errno_of(&RpcError::permission_denied("x")), libc::EACCES);
        assert_eq!(errno_of(&RpcError::new(-32603, "x")), libc::EIO);
    }
}
