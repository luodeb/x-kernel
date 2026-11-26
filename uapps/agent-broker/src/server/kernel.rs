// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

use std::{
    ffi::CString,
    fs, io,
    os::fd::RawFd,
    path::{Path, PathBuf},
};

use crate::protocol::RpcError;

/// The one private syscall, `agent_ctl(cmd, attr, size)`; the constants
/// around it are its commands, and arguments travel as a block of `u64`s.
#[cfg(target_arch = "aarch64")]
const SYS_AGENT_CTL: libc::c_long = 244;
const AGENT_TASK_CREATE: usize = 0;
const AGENT_TASK_STATUS: usize = 2;
#[cfg(target_arch = "aarch64")]
const AGENT_TASK_IMAGE_ID: usize = 3;
const AGENT_FORK: usize = 4;
const AGENT_TASK_AUDIT: usize = 6;
const AGENT_TASK_REVOKE: usize = 7;
const AGENT_TASK_END: usize = 8;
#[cfg(target_arch = "aarch64")]
const AGENT_TXN_CREATE: usize = 9;
const AGENT_TXN_CTL: usize = 10;
const AGENT_TXN_READ: usize = 11;
const TXN_SEAL: usize = 0;
const TXN_COMMIT: usize = 1;
const TXN_ABORT: usize = 2;
const TXN_ROLLBACK: usize = 3;
const TXN_STATUS: usize = 0;
const TXN_DIFF: usize = 1;
const CLONE_NEWNS: usize = 0x0002_0000;

pub struct Fd(RawFd);

impl Fd {
    fn new(fd: isize) -> io::Result<Self> {
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(fd as RawFd))
        }
    }

    fn raw(&self) -> usize {
        self.0 as usize
    }
}

impl Drop for Fd {
    fn drop(&mut self) {
        #[cfg(target_arch = "aarch64")]
        // SAFETY: this object uniquely owns the descriptor.
        unsafe {
            libc::close(self.0);
        }
    }
}

pub fn create_task(workspace: &Path, exec_images: &[PathBuf]) -> Result<Fd, RpcError> {
    let workspace = workspace
        .to_str()
        .ok_or_else(|| RpcError::invalid_params("workspace must be UTF-8"))?;
    if workspace.chars().any(char::is_control) {
        return Err(RpcError::invalid_params(
            "workspace contains control characters",
        ));
    }
    let mut spec = format!("fs.read {workspace}\nfs.write {workspace}\nspawn 32\nmem 268435456\n");
    spec.push_str(&exec_spec(exec_images)?);
    let spec =
        CString::new(spec).map_err(|_| RpcError::invalid_params("task spec contains NUL"))?;
    Fd::new(private3(
        AGENT_TASK_CREATE,
        spec.as_ptr() as usize,
        0,
        CLONE_NEWNS,
    )?)
    .map_err(Into::into)
}

/// The lines every task needs just to run programs: the configured program
/// images (`fs.read` + `fs.exec`) and `/dev/null`, which a shell opens for
/// the input of any command it runs in the background. A per-call task needs
/// them too, so they go into both the session's spec and every call's.
pub fn exec_spec(exec_images: &[PathBuf]) -> Result<String, RpcError> {
    let mut spec = String::from("fs.read /dev/null\nfs.write /dev/null\n");
    for image in exec_images {
        match image_identity(image) {
            Ok(identity) => {
                let image = fs::canonicalize(image)?;
                let image = image
                    .to_str()
                    .ok_or_else(|| RpcError::invalid_params("executable path must be UTF-8"))?;
                if image.chars().any(char::is_control) {
                    return Err(RpcError::invalid_params(
                        "executable path contains control characters",
                    ));
                }
                spec.push_str(&format!("fs.read {image}\nfs.exec {identity}\n"));
            }
            Err(error) if error.code == RpcError::from_errno(libc::ENOENT, "").code => {}
            Err(error) => return Err(error),
        }
    }
    Ok(spec)
}

/// Derives a task from the caller's own task.
///
/// The kernel derives from the calling process's task and drops every line
/// the caller's task does not cover, so a worker can only ever create
/// something narrower than its session. The task shares the caller's mount
/// namespace, so it sees the session's staged workspace.
///
/// The descriptor is close-on-exec: commands the worker runs later must not
/// inherit a handle to another call's task.
pub fn create_subtask(spec: &str) -> Result<Fd, RpcError> {
    let spec =
        CString::new(spec).map_err(|_| RpcError::invalid_params("task spec contains NUL"))?;
    let fd = Fd::new(private3(AGENT_TASK_CREATE, spec.as_ptr() as usize, 0, 0)?)?;
    #[cfg(target_arch = "aarch64")]
    // SAFETY: fcntl only updates the flags of a descriptor this object owns.
    unsafe {
        if libc::fcntl(fd.0, libc::F_SETFD, libc::FD_CLOEXEC) < 0 {
            return Err(io::Error::last_os_error().into());
        }
    }
    Ok(fd)
}

pub fn create_transaction(task: &Fd, workspace: &Path) -> Result<Fd, RpcError> {
    let path = CString::new(workspace.as_os_str().as_encoded_bytes())
        .map_err(|_| RpcError::invalid_params("workspace contains NUL"))?;
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: the C string is NUL-terminated and flags request a directory fd.
        let fd = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        let root = Fd::new(fd as isize)?;
        Fd::new(private3(AGENT_TXN_CREATE, task.raw(), root.raw(), 0)?).map_err(Into::into)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let _ = (task, path);
        Err(unsupported())
    }
}

pub fn agent_fork(task: &Fd) -> Result<i32, RpcError> {
    private3(AGENT_FORK, task.raw(), 0, 0).map(|pid| pid as i32)
}

pub fn end_task(task: &Fd) -> Result<(), RpcError> {
    private3(AGENT_TASK_END, task.raw(), 0, 0).map(|_| ())
}

/// Withdraws every grant of the task without killing its processes.
///
/// The kernel also withdraws authority already held through descriptors and
/// shared mappings the task opened, so the worker's next use fails even on
/// objects it reached before the call.
pub fn revoke_task(task: &Fd) -> Result<(), RpcError> {
    private3(AGENT_TASK_REVOKE, task.raw(), 0, 0).map(|_| ())
}

pub fn seal(transaction: &Fd) -> Result<(), RpcError> {
    transaction_control(transaction, TXN_SEAL, 0)
}

pub fn abort(transaction: &Fd) -> Result<(), RpcError> {
    transaction_control(transaction, TXN_ABORT, 0)
}

pub fn rollback(transaction: &Fd) -> Result<(), RpcError> {
    transaction_control(transaction, TXN_ROLLBACK, 0)
}

pub fn commit(transaction: &Fd, encoded_digest: &str) -> Result<(), RpcError> {
    if encoded_digest.len() != 64 {
        return Err(RpcError::invalid_params(
            "manifest digest must contain 64 hexadecimal characters",
        ));
    }
    let mut digest = [0_u8; 32];
    for (index, byte) in digest.iter_mut().enumerate() {
        *byte =
            u8::from_str_radix(&encoded_digest[index * 2..index * 2 + 2], 16).map_err(|_| {
                RpcError::invalid_params("manifest digest is not lowercase hexadecimal")
            })?;
    }
    transaction_control(transaction, TXN_COMMIT, digest.as_ptr() as usize)
}

fn transaction_control(
    transaction: &Fd,
    operation: usize,
    argument: usize,
) -> Result<(), RpcError> {
    private3(AGENT_TXN_CTL, transaction.raw(), operation, argument).map(|_| ())
}

pub fn audit() -> Result<String, RpcError> {
    read_with_buffer(|buffer, length| private3(AGENT_TASK_AUDIT, buffer as usize, length, 0))
}

pub fn task_id(task: &Fd) -> Result<u64, RpcError> {
    let status = task_status(task)?;
    parse_u64_field(&status, "id")
}

pub fn transaction_id(transaction: &Fd) -> Result<u64, RpcError> {
    let status = transaction_status(transaction)?;
    parse_u64_field(&status, "id")
}

pub fn transaction_status(transaction: &Fd) -> Result<String, RpcError> {
    read_transaction_text(transaction, TXN_STATUS)
}

pub fn transaction_manifest(transaction: &Fd) -> Result<String, RpcError> {
    read_transaction_text(transaction, TXN_DIFF)
}

/// Keeps the audit records whose acting task is one of `task_ids`.
///
/// The ring is global; a session must only see what its own task and the
/// per-call tasks derived from it did.
pub fn audit_entries_for(audit: &str, task_ids: &[u64]) -> Vec<String> {
    let actors: Vec<String> = task_ids.iter().map(|id| format!("task={id}")).collect();
    audit
        .lines()
        .filter(|line| {
            line.split_whitespace()
                .nth(1)
                .is_some_and(|actor| actors.iter().any(|wanted| wanted == actor))
        })
        .map(str::to_string)
        .collect()
}

pub fn parse_u64_field(text: &str, field: &str) -> Result<u64, RpcError> {
    text.lines()
        .find_map(|line| {
            line.strip_prefix(field)
                .and_then(|rest| rest.strip_prefix(' '))
        })
        .ok_or_else(|| RpcError::new(-32603, format!("kernel status has no {field} field")))?
        .parse()
        .map_err(|error| RpcError::new(-32603, format!("invalid kernel {field} field: {error}")))
}

fn image_identity(path: &Path) -> Result<String, RpcError> {
    let file = fs::File::open(path)?;
    #[cfg(target_arch = "aarch64")]
    {
        use std::os::fd::AsRawFd;
        read_with_buffer(|buffer, length| {
            private3(
                AGENT_TASK_IMAGE_ID,
                file.as_raw_fd() as usize,
                buffer as usize,
                length,
            )
        })
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let _ = file;
        Err(unsupported())
    }
}

/// The kernel's own description of the task: grants, budget, usage and state.
pub fn task_status(task: &Fd) -> Result<String, RpcError> {
    read_with_buffer(|buffer, length| {
        private3(AGENT_TASK_STATUS, task.raw(), buffer as usize, length)
    })
}

fn read_transaction_text(transaction: &Fd, kind: usize) -> Result<String, RpcError> {
    let mut output = Vec::new();
    let mut offset = 0_usize;
    loop {
        let mut buffer = [0_u8; 4096];
        let total = private5(
            AGENT_TXN_READ,
            transaction.raw(),
            kind,
            offset,
            buffer.as_mut_ptr() as usize,
            buffer.len(),
        )? as usize;
        let written = total.saturating_sub(offset).min(buffer.len());
        output.extend_from_slice(&buffer[..written]);
        offset = offset
            .checked_add(written)
            .ok_or_else(|| RpcError::new(-32603, "read offset overflow"))?;
        if offset >= total {
            break;
        }
        if written == 0 {
            return Err(RpcError::new(
                -32603,
                "kernel transaction read made no progress",
            ));
        }
    }
    String::from_utf8(output).map_err(|error| RpcError::new(-32603, error.to_string()))
}

fn read_with_buffer(
    read: impl FnOnce(*mut u8, usize) -> Result<isize, RpcError>,
) -> Result<String, RpcError> {
    let mut buffer = vec![0_u8; 16 * 1024];
    let total = read(buffer.as_mut_ptr(), buffer.len())? as usize;
    if total > buffer.len() {
        return Err(RpcError::new(
            -32603,
            "kernel text exceeds the userspace buffer",
        ));
    }
    buffer.truncate(total);
    String::from_utf8(buffer).map_err(|error| RpcError::new(-32603, error.to_string()))
}

fn private3(number: usize, a0: usize, a1: usize, a2: usize) -> Result<isize, RpcError> {
    #[cfg(target_arch = "aarch64")]
    {
        let attr = [a0 as u64, a1 as u64, a2 as u64];
        // SAFETY: `attr` outlives the call; its words are scalars or pointers
        // valid for this command.
        check(unsafe {
            libc::syscall(
                SYS_AGENT_CTL,
                number,
                attr.as_ptr(),
                std::mem::size_of_val(&attr),
            )
        } as isize)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let _ = (number, a0, a1, a2);
        Err(unsupported())
    }
}

fn private5(
    number: usize,
    a0: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
) -> Result<isize, RpcError> {
    #[cfg(target_arch = "aarch64")]
    {
        let attr = [a0 as u64, a1 as u64, a2 as u64, a3 as u64, a4 as u64];
        // SAFETY: `attr` outlives the call; its words are scalars or pointers
        // valid for this command.
        check(unsafe {
            libc::syscall(
                SYS_AGENT_CTL,
                number,
                attr.as_ptr(),
                std::mem::size_of_val(&attr),
            )
        } as isize)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let _ = (number, a0, a1, a2, a3, a4);
        Err(unsupported())
    }
}

#[cfg(target_arch = "aarch64")]
fn check(result: isize) -> Result<isize, RpcError> {
    if result == -1 {
        Err(io::Error::last_os_error().into())
    } else if result < 0 {
        Err(io::Error::from_raw_os_error((-result) as i32).into())
    } else {
        Ok(result)
    }
}

#[cfg(not(target_arch = "aarch64"))]
fn unsupported() -> RpcError {
    RpcError::new(
        -32603,
        "kernel Agent Tasks require the aarch64 X-Kernel guest",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_cannot_inject_additional_task_spec_lines() {
        let error = create_task(Path::new("/workspace\nfs.read /etc"), &[])
            .err()
            .expect("control characters must be rejected");
        assert_eq!(error.code, -32602);
    }

    #[test]
    fn audit_entries_are_filtered_by_acting_task() {
        let audit = "1 task=0 uid=0 agent=0 derive 7 allow\n\
                     2 task=7 uid=0 agent=1 open c0 deny\n\
                     3 task=17 uid=0 agent=1 open c0 deny\n\
                     4 task=7 uid=0 agent=1 revoke 0 allow\n";
        let entries = audit_entries_for(audit, &[7]);
        assert_eq!(entries.len(), 2);
        assert!(entries[0].contains("open c0 deny"));
        assert!(entries[1].contains("revoke"));
    }

    #[test]
    fn audit_includes_the_per_call_tasks_of_the_session() {
        let audit = "1 task=7 uid=0 agent=1 open c0 deny
                     2 task=17 uid=0 agent=1 open c0 deny
                     3 task=170 uid=0 agent=1 open c0 deny
";
        let entries = audit_entries_for(audit, &[7, 17]);
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().all(|entry| !entry.contains("task=170")));
    }

    #[test]
    fn kernel_ids_are_read_from_status_not_synthesized() {
        assert_eq!(
            parse_u64_field("id 42\nstate sealed\n", "id").expect("id"),
            42
        );
        assert!(parse_u64_field("state sealed\n", "id").is_err());
    }
}
