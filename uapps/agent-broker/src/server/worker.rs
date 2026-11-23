// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

use std::{
    io::{BufRead, BufReader, Read, Write},
    os::unix::net::UnixStream,
    path::Path,
};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    protocol::{RpcError, ToolResult},
    tools,
};

const MAX_IPC_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Deserialize)]
struct WorkerRequest {
    tool_call_id: String,
    name: String,
    arguments: Value,
}

#[derive(Debug, Serialize)]
struct ParentRequest<'a> {
    tool_call_id: &'a str,
    name: &'a str,
    arguments: &'a Value,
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
    ) -> Result<ToolResult, RpcError> {
        let writer = self
            .writer
            .as_mut()
            .ok_or_else(|| RpcError::new(-32603, "worker is closed"))?;
        serde_json::to_writer(
            &mut *writer,
            &ParentRequest {
                tool_call_id,
                name,
                arguments,
            },
        )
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

pub fn run(stream: UnixStream, workspace: &Path, tools: Vec<String>, session_id: &str) -> ! {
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
        eprintln!(
            "agent-worker[{session_id}]: tool={} call={}",
            request.name, request.tool_call_id
        );
        let result = tools::execute(workspace, &tools, &request.name, request.arguments);
        if let Err(error) = serde_json::to_writer(&mut writer, &result)
            .and_then(|()| writer.write_all(b"\n").map_err(serde_json::Error::io))
            .and_then(|()| writer.flush().map_err(serde_json::Error::io))
        {
            eprintln!("agent-worker[{session_id}]: IPC write failed: {error}");
            break 1;
        }
    };
    // SAFETY: the forked worker owns no broker resources and must not run the
    // parent's destructors or flush inherited buffers.
    unsafe { libc::_exit(exit_code) }
}

pub fn reap_pid(pid: i32) {
    let mut status = 0;
    // SAFETY: waitpid writes one status value to a valid pointer and only
    // reaps the worker child owned by the session.
    unsafe {
        libc::waitpid(pid, &mut status, 0);
    }
}
