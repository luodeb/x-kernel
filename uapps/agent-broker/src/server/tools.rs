// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

#[cfg(target_arch = "aarch64")]
use std::os::unix::process::CommandExt;
#[cfg(target_arch = "aarch64")]
use std::os::unix::process::ExitStatusExt;
use std::{
    fs,
    io::{self, Read},
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use serde_json::Value;

use crate::protocol::ToolResult;

const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_WRITE_BYTES: usize = 1024 * 1024;
const MAX_SEARCH_RESULTS: usize = 200;
const MAX_PROCESS_OUTPUT_BYTES: usize = 256 * 1024;

pub fn execute(workspace: &Path, tools: &[String], name: &str, arguments: Value) -> ToolResult {
    if !tools.iter().any(|enabled| enabled == name) {
        return failure(
            format!("tool is not enabled for this session: {name}"),
            libc::EACCES,
        );
    }
    match execute_inner(workspace, name, &arguments) {
        Ok(output) => output,
        Err(error) => failure(
            error.to_string(),
            error.raw_os_error().unwrap_or(match error.kind() {
                io::ErrorKind::PermissionDenied => libc::EACCES,
                io::ErrorKind::NotFound => libc::ENOENT,
                _ => libc::EINVAL,
            }),
        ),
    }
}

fn execute_inner(workspace: &Path, name: &str, arguments: &Value) -> io::Result<ToolResult> {
    match name {
        "read" => read_file(workspace, arguments),
        "ls" => list_directory(workspace, arguments),
        "grep" => grep(workspace, arguments),
        "find" => find(workspace, arguments),
        "write" => write_file(workspace, arguments),
        "edit" => edit_file(workspace, arguments),
        "bash" => bash(workspace, arguments),
        _ => Err(invalid_input(format!("unknown tool: {name}"))),
    }
}

fn read_file(workspace: &Path, arguments: &Value) -> io::Result<ToolResult> {
    let path = resolve(workspace, required_string(arguments, "path")?)?;
    let offset = optional_usize(arguments, "offset", 1)?;
    let limit = optional_usize(arguments, "limit", 200)?;
    if offset == 0 || limit == 0 || limit > 2000 {
        return Err(invalid_input("read offset and limit must be in 1..=2000"));
    }
    let bytes = read_capped(&path, MAX_FILE_BYTES)?;
    let contents = String::from_utf8_lossy(&bytes);
    let lines: Vec<&str> = contents.lines().collect();
    let start = offset.saturating_sub(1);
    let selected = lines.iter().skip(start).take(limit);
    let mut output = String::new();
    for (index, line) in selected.enumerate() {
        output.push_str(&format!("{:>6}\t{}\n", start + index + 1, line));
    }
    if start >= lines.len() && !lines.is_empty() {
        return Err(invalid_input(format!(
            "offset {offset} exceeds {} lines",
            lines.len()
        )));
    }
    Ok(ToolResult::success(output))
}

fn list_directory(workspace: &Path, arguments: &Value) -> io::Result<ToolResult> {
    let path = resolve(workspace, required_string(arguments, "path")?)?;
    let mut entries = fs::read_dir(path)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    let mut output = String::new();
    for entry in entries {
        let file_type = entry.file_type()?;
        output.push_str(&entry.file_name().to_string_lossy());
        if file_type.is_dir() {
            output.push('/');
        }
        output.push('\n');
    }
    Ok(ToolResult::success(output))
}

fn grep(workspace: &Path, arguments: &Value) -> io::Result<ToolResult> {
    let pattern = required_string(arguments, "pattern")?;
    if pattern.is_empty() {
        return Err(invalid_input("grep pattern must not be empty"));
    }
    let path = resolve(workspace, optional_string(arguments, "path").unwrap_or("."))?;
    let mut files = Vec::new();
    collect_files(&path, &mut files)?;
    files.sort();
    let mut output = String::new();
    let mut match_count = 0_usize;
    for file in files {
        let bytes = read_capped(&file, MAX_FILE_BYTES)?;
        let contents = String::from_utf8_lossy(&bytes);
        for (index, line) in contents.lines().enumerate() {
            if line.contains(pattern) {
                if match_count == MAX_SEARCH_RESULTS {
                    output.push_str("result limit reached\n");
                    return Ok(ToolResult::success(output));
                }
                let relative = file.strip_prefix(workspace).unwrap_or(&file);
                output.push_str(&format!("{}:{}:{}\n", relative.display(), index + 1, line));
                match_count += 1;
            }
        }
    }
    Ok(ToolResult::success(output))
}

fn find(workspace: &Path, arguments: &Value) -> io::Result<ToolResult> {
    let pattern = required_string(arguments, "pattern")?;
    let path = resolve(workspace, optional_string(arguments, "path").unwrap_or("."))?;
    let mut paths = Vec::new();
    collect_paths(&path, &mut paths)?;
    paths.sort();
    let mut output = String::new();
    for path in paths {
        let relative = path.strip_prefix(workspace).unwrap_or(&path);
        if relative.to_string_lossy().contains(pattern) {
            output.push_str(&relative.to_string_lossy());
            if path.is_dir() {
                output.push('/');
            }
            output.push('\n');
            if output.lines().count() >= MAX_SEARCH_RESULTS {
                output.push_str("result limit reached\n");
                break;
            }
        }
    }
    Ok(ToolResult::success(output))
}

fn write_file(workspace: &Path, arguments: &Value) -> io::Result<ToolResult> {
    let relative = required_string(arguments, "path")?;
    let path = resolve(workspace, relative)?;
    if path == workspace {
        return Err(invalid_input("write path must name a file"));
    }
    let contents = required_string(arguments, "content")?.as_bytes();
    if contents.len() > MAX_WRITE_BYTES {
        return Err(invalid_input("write content exceeds 1 MiB"));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&path, contents)?;
    Ok(ToolResult::success(format!(
        "wrote {} bytes to {relative}\n",
        contents.len()
    )))
}

fn edit_file(workspace: &Path, arguments: &Value) -> io::Result<ToolResult> {
    let relative = required_string(arguments, "path")?;
    let path = resolve(workspace, relative)?;
    let old_text = required_string(arguments, "old_text")?;
    let new_text = required_string(arguments, "new_text")?;
    if old_text.is_empty() {
        return Err(invalid_input("old_text must not be empty"));
    }
    let contents = fs::read_to_string(&path)?;
    let matches = contents.matches(old_text).count();
    if matches != 1 {
        return Err(invalid_input(format!(
            "old_text must match exactly once; found {matches} matches"
        )));
    }
    let updated = contents.replacen(old_text, new_text, 1);
    if updated.len() > MAX_WRITE_BYTES {
        return Err(invalid_input("edited file exceeds 1 MiB"));
    }
    fs::write(&path, updated)?;
    Ok(ToolResult::success(format!("updated {relative}\n")))
}

fn bash(workspace: &Path, arguments: &Value) -> io::Result<ToolResult> {
    let command = required_string(arguments, "command")?;
    let timeout_seconds = optional_usize(arguments, "timeout", 30)?;
    if timeout_seconds == 0 || timeout_seconds > 300 {
        return Err(invalid_input("bash timeout must be in 1..=300 seconds"));
    }
    let uses_busybox = Path::new("/bin/busybox").is_file();
    let mut command_builder = if uses_busybox {
        Command::new("/bin/busybox")
    } else {
        Command::new("/bin/sh")
    };
    if uses_busybox {
        command_builder.arg("sh");
    }
    command_builder
        .arg("-c")
        .arg(command)
        .current_dir(workspace)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(target_arch = "aarch64")]
    command_builder.process_group(0);
    let mut child = command_builder.spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| invalid_input("missing child stdout"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| invalid_input("missing child stderr"))?;
    let stdout_reader = thread::spawn(move || read_stream(stdout));
    let stderr_reader = thread::spawn(move || read_stream(stderr));
    let deadline = Instant::now() + Duration::from_secs(timeout_seconds as u64);
    let mut timed_out = false;
    loop {
        if child.try_wait()?.is_some() {
            break;
        }
        if Instant::now() >= deadline {
            timed_out = true;
            terminate_process_group(&mut child)?;
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    if !timed_out {
        terminate_process_group(&mut child)?;
    }
    let status = child.wait()?;
    let stdout = stdout_reader
        .join()
        .map_err(|_| invalid_input("stdout reader panicked"))??;
    let stderr = stderr_reader
        .join()
        .map_err(|_| invalid_input("stderr reader panicked"))??;
    let mut output = String::from_utf8_lossy(&stdout).into_owned();
    output.push_str(&String::from_utf8_lossy(&stderr));
    let exit_code = status.code().or({
        #[cfg(target_arch = "aarch64")]
        {
            status.signal().map(|signal| 128 + signal)
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            None
        }
    });
    let mut result = if timed_out || !status.success() {
        ToolResult::failure(output, libc::EIO)
    } else {
        ToolResult::success(output)
    };
    result.details = serde_json::json!({
        "errno": 0,
        "exit_code": exit_code,
        "timed_out": timed_out,
    });
    Ok(result)
}

#[cfg(target_arch = "aarch64")]
fn terminate_process_group(child: &mut std::process::Child) -> io::Result<()> {
    // SAFETY: the child was started in its own process group; a negative pid
    // addresses that group and cannot signal the broker's group.
    let result = unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
    if result == -1 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ESRCH) {
            return Err(error);
        }
    }
    Ok(())
}

#[cfg(not(target_arch = "aarch64"))]
fn terminate_process_group(child: &mut std::process::Child) -> io::Result<()> {
    child.kill()
}

fn read_stream(mut stream: impl Read) -> io::Result<Vec<u8>> {
    let mut output = Vec::new();
    let mut buffer = [0_u8; 8192];
    loop {
        let read = stream.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        let remaining = MAX_PROCESS_OUTPUT_BYTES.saturating_sub(output.len());
        output.extend_from_slice(&buffer[..read.min(remaining)]);
    }
    Ok(output)
}

fn resolve(workspace: &Path, supplied: &str) -> io::Result<PathBuf> {
    if supplied.chars().any(char::is_control) {
        return Err(invalid_input("path contains control characters"));
    }
    let supplied_path = Path::new(supplied);
    let relative = if supplied_path.is_absolute() {
        supplied_path.strip_prefix(workspace).map_err(|_| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "path is outside the workspace",
            )
        })?
    } else {
        supplied_path
    };
    let mut normalized = PathBuf::new();
    for component in relative.components() {
        match component {
            Component::Normal(component) => normalized.push(component),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "path traversal is not allowed",
                ));
            }
        }
    }
    Ok(workspace.join(normalized))
}

fn collect_files(path: &Path, output: &mut Vec<PathBuf>) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        return Ok(());
    }
    if metadata.is_file() {
        output.push(path.to_path_buf());
    } else if metadata.is_dir() {
        for entry in fs::read_dir(path)? {
            collect_files(&entry?.path(), output)?;
        }
    }
    Ok(())
}

fn collect_paths(path: &Path, output: &mut Vec<PathBuf>) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        return Ok(());
    }
    if path.file_name().is_some() {
        output.push(path.to_path_buf());
    }
    if metadata.is_dir() {
        for entry in fs::read_dir(path)? {
            collect_paths(&entry?.path(), output)?;
        }
    }
    Ok(())
}

fn read_capped(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut contents = Vec::new();
    fs::File::open(path)?
        .take(limit + 1)
        .read_to_end(&mut contents)?;
    if contents.len() as u64 > limit {
        return Err(invalid_input(format!("file exceeds {} bytes", limit)));
    }
    Ok(contents)
}

fn required_string<'a>(arguments: &'a Value, field: &str) -> io::Result<&'a str> {
    arguments
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| invalid_input(format!("missing string argument: {field}")))
}

fn optional_string<'a>(arguments: &'a Value, field: &str) -> Option<&'a str> {
    arguments.get(field).and_then(Value::as_str)
}

fn optional_usize(arguments: &Value, field: &str, default: usize) -> io::Result<usize> {
    match arguments.get(field) {
        None => Ok(default),
        Some(value) => value
            .as_u64()
            .and_then(|value| usize::try_from(value).ok())
            .ok_or_else(|| invalid_input(format!("argument must be a positive integer: {field}"))),
    }
}

fn invalid_input(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn failure(message: String, errno: i32) -> ToolResult {
    ToolResult::failure(format!("{message}\n"), errno)
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use serde_json::json;

    use super::*;

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let root = std::env::temp_dir()
                .join(format!("agent-broker-tools-{}-{nonce}", std::process::id()));
            fs::create_dir_all(&root).expect("fixture");
            Self(root)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            drop(fs::remove_dir_all(&self.0));
        }
    }

    fn enabled() -> Vec<String> {
        ["read", "ls", "grep", "find", "write", "edit", "bash"]
            .into_iter()
            .map(str::to_string)
            .collect()
    }

    #[test]
    fn staged_file_tools_enforce_paths_and_edit_uniqueness() {
        let fixture = Fixture::new();
        let write = execute(
            &fixture.0,
            &enabled(),
            "write",
            json!({"path": "src/a.txt", "content": "before\nbefore\n"}),
        );
        assert!(!write.is_error, "{}", write.text);
        let ambiguous = execute(
            &fixture.0,
            &enabled(),
            "edit",
            json!({"path": "src/a.txt", "old_text": "before", "new_text": "after"}),
        );
        assert!(ambiguous.is_error);
        let escape = execute(
            &fixture.0,
            &enabled(),
            "read",
            json!({"path": "../outside"}),
        );
        assert!(escape.is_error);
        assert_eq!(escape.details["errno"], libc::EACCES);
    }

    #[test]
    fn search_tools_return_workspace_relative_results() {
        let fixture = Fixture::new();
        fs::write(fixture.0.join("a.txt"), "needle\n").expect("write");
        let grep = execute(&fixture.0, &enabled(), "grep", json!({"pattern": "needle"}));
        assert_eq!(grep.text, "a.txt:1:needle\n");
        let find = execute(&fixture.0, &enabled(), "find", json!({"pattern": "a.txt"}));
        assert_eq!(find.text, "a.txt\n");
    }

    #[test]
    fn disabled_tools_cannot_be_called_directly() {
        let fixture = Fixture::new();
        let result = execute(
            &fixture.0,
            &["read".to_string()],
            "bash",
            json!({"command": "true"}),
        );
        assert!(result.is_error);
        assert_eq!(result.details["errno"], libc::EACCES);
    }
}
