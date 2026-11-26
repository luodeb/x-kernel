// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

#[cfg(target_arch = "aarch64")]
use std::{ffi::CString, fs, io, os::fd::RawFd, path::PathBuf};

/// The one private syscall, `agent_ctl(cmd, attr, size)`; the constants
/// around it are its commands, and arguments travel as a block of `u64`s.
#[cfg(target_arch = "aarch64")]
const SYS_AGENT_CTL: libc::c_long = 244;
#[cfg(target_arch = "aarch64")]
const AGENT_TASK_CREATE: usize = 0;
#[cfg(target_arch = "aarch64")]
const AGENT_FORK: usize = 4;
#[cfg(target_arch = "aarch64")]
const AGENT_TASK_END: usize = 8;
#[cfg(target_arch = "aarch64")]
const AGENT_TXN_CREATE: usize = 9;
#[cfg(target_arch = "aarch64")]
const AGENT_TXN_CTL: usize = 10;
#[cfg(target_arch = "aarch64")]
const AGENT_TXN_READ: usize = 11;
#[cfg(target_arch = "aarch64")]
const TXN_SEAL: usize = 0;
#[cfg(target_arch = "aarch64")]
const TXN_COMMIT: usize = 1;
#[cfg(target_arch = "aarch64")]
const TXN_STATUS: usize = 0;
#[cfg(target_arch = "aarch64")]
const TXN_DIFF: usize = 1;
#[cfg(target_arch = "aarch64")]
const CLONE_NEWNS: usize = 0x0002_0000;

pub fn run() -> Result<(), String> {
    #[cfg(not(target_arch = "aarch64"))]
    {
        Err("kernel transaction demo requires aarch64".to_string())
    }
    #[cfg(target_arch = "aarch64")]
    {
        run_aarch64()
    }
}

#[cfg(target_arch = "aarch64")]
fn run_aarch64() -> Result<(), String> {
    let fixture = KernelFixture::new()?;
    let workspace_text = fixture.workspace.to_string_lossy().into_owned();
    let spec =
        format!("fs.read {workspace_text}\nfs.write {workspace_text}\nspawn 4\nmem 67108864\n");
    let spec = CString::new(spec).map_err(|error| error.to_string())?;
    let task = Fd::new(private3(
        AGENT_TASK_CREATE,
        spec.as_ptr() as usize,
        0,
        CLONE_NEWNS,
    )?)?;
    let root_path = CString::new(workspace_text.clone()).map_err(|error| error.to_string())?;
    // SAFETY: the C string is NUL-terminated and flags request a directory fd.
    let root = Fd::new(unsafe {
        libc::open(
            root_path.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        ) as isize
    })?;
    let shared_task = Fd::new(private3(AGENT_TASK_CREATE, spec.as_ptr() as usize, 0, 0)?)?;
    let shared_result = raw_private3(AGENT_TXN_CREATE, shared_task.raw(), root.raw(), 0);
    let shared_errno = io::Error::last_os_error().raw_os_error();
    if shared_result >= 0 {
        // SAFETY: the kernel returned a new descriptor owned by this process.
        unsafe { libc::close(shared_result as RawFd) };
        return Err("transaction accepted a shared mount namespace".to_string());
    }
    if shared_result != -1 || shared_errno != Some(13) {
        return Err(format!(
            "shared namespace rejection mismatch: result={shared_result}, errno={shared_errno:?}"
        ));
    }
    private3(AGENT_TASK_END, shared_task.raw(), 0, 0)?;
    let txn = Fd::new(private3(AGENT_TXN_CREATE, task.raw(), root.raw(), 0)?)?;
    let child = private3(AGENT_FORK, task.raw(), 0, 0)?;
    if child == 0 {
        let write_result = fs::write(fixture.workspace.join("a.txt"), "kernel-after\n");
        if write_result.is_err() {
            // SAFETY: `_exit` terminates only the forked child.
            unsafe { libc::_exit(1) };
        }
        let control_result = raw_private3(AGENT_TXN_CTL, txn.raw(), TXN_SEAL, 0);
        let control_errno = io::Error::last_os_error().raw_os_error();
        // SAFETY: `_exit` terminates only the forked child.
        unsafe {
            libc::_exit(if control_result == -1 && control_errno == Some(13) {
                0
            } else {
                2
            })
        };
    }
    let mut status = 0;
    // SAFETY: waitpid writes one status value to a valid pointer.
    if unsafe { libc::waitpid(child as i32, &mut status, 0) } < 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    if status != 0 {
        return Err(format!("transaction child failed with status {status}"));
    }
    if fs::read_to_string(fixture.workspace.join("a.txt")).map_err(|error| error.to_string())?
        != "kernel-before\n"
    {
        return Err("lower changed before commit".to_string());
    }

    private3(AGENT_TXN_CTL, txn.raw(), TXN_SEAL, 0)?;
    let status = read_text(txn.raw(), TXN_STATUS)?;
    println!("{status}");
    let manifest = read_text(txn.raw(), TXN_DIFF)?;
    println!("manifest:\n{manifest}");
    let digest = parse_preview_digest(&status)?;
    private3(
        AGENT_TXN_CTL,
        txn.raw(),
        TXN_COMMIT,
        digest.as_ptr() as usize,
    )?;
    let committed =
        fs::read_to_string(fixture.workspace.join("a.txt")).map_err(|error| error.to_string())?;
    if committed != "kernel-after\n" {
        return Err(format!("committed content mismatch: {committed:?}"));
    }
    private3(AGENT_TXN_CTL, txn.raw(), 3, 0)?;
    if fs::read_to_string(fixture.workspace.join("a.txt")).map_err(|error| error.to_string())?
        != "kernel-before\n"
    {
        return Err("rollback content mismatch".to_string());
    }
    private3(AGENT_TASK_END, task.raw(), 0, 0)?;
    println!("kernel transaction: all expectations hold");
    Ok(())
}

#[cfg(target_arch = "aarch64")]
fn parse_preview_digest(status: &str) -> Result<[u8; 32], String> {
    let encoded = status
        .lines()
        .find_map(|line| line.strip_prefix("preview "))
        .ok_or("status has no preview digest")?;
    if encoded.len() != 64 {
        return Err("preview digest has wrong length".to_string());
    }
    let mut digest = [0_u8; 32];
    for (index, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&encoded[index * 2..index * 2 + 2], 16)
            .map_err(|error| error.to_string())?;
    }
    Ok(digest)
}

#[cfg(target_arch = "aarch64")]
fn read_text(fd: usize, kind: usize) -> Result<String, String> {
    let mut output = Vec::new();
    let mut offset = 0_usize;
    loop {
        let mut buffer = [0_u8; 4096];
        let total = private5(
            AGENT_TXN_READ,
            fd,
            kind,
            offset,
            buffer.as_mut_ptr() as usize,
            buffer.len(),
        )?;
        let written = (total - offset).min(buffer.len());
        output.extend_from_slice(&buffer[..written]);
        offset = offset.checked_add(written).ok_or("read offset overflow")?;
        if offset >= total {
            break;
        }
        if written == 0 {
            return Err("transaction read made no progress".to_string());
        }
    }
    String::from_utf8(output).map_err(|error| error.to_string())
}

#[cfg(target_arch = "aarch64")]
fn private3(number: usize, a0: usize, a1: usize, a2: usize) -> Result<isize, String> {
    check(raw_private3(number, a0, a1, a2))
}

#[cfg(target_arch = "aarch64")]
fn raw_private3(number: usize, a0: usize, a1: usize, a2: usize) -> isize {
    let attr = [a0 as u64, a1 as u64, a2 as u64];
    // SAFETY: `attr` outlives the call and its words are scalars or pointers
    // valid for the duration of the command; libc hides no clobber.
    (unsafe {
        libc::syscall(
            SYS_AGENT_CTL,
            number,
            attr.as_ptr(),
            std::mem::size_of_val(&attr),
        )
    }) as isize
}

#[cfg(target_arch = "aarch64")]
fn private5(
    number: usize,
    a0: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
) -> Result<usize, String> {
    // SAFETY: same syscall contract as private3; the output buffer remains
    // alive and writable for the complete call.
    let attr = [a0 as u64, a1 as u64, a2 as u64, a3 as u64, a4 as u64];
    let result = unsafe {
        libc::syscall(
            SYS_AGENT_CTL,
            number,
            attr.as_ptr(),
            std::mem::size_of_val(&attr),
        )
    } as isize;
    check(result).map(|value| value as usize)
}

#[cfg(target_arch = "aarch64")]
fn check(result: isize) -> Result<isize, String> {
    if result == -1 {
        Err(io::Error::last_os_error().to_string())
    } else if result < 0 {
        Err(io::Error::from_raw_os_error((-result) as i32).to_string())
    } else {
        Ok(result)
    }
}

#[cfg(target_arch = "aarch64")]
struct Fd(RawFd);

#[cfg(target_arch = "aarch64")]
impl Fd {
    fn new(fd: isize) -> Result<Self, String> {
        if fd < 0 {
            Err(io::Error::last_os_error().to_string())
        } else {
            Ok(Self(fd as RawFd))
        }
    }

    fn raw(&self) -> usize {
        self.0 as usize
    }
}

#[cfg(target_arch = "aarch64")]
impl Drop for Fd {
    fn drop(&mut self) {
        // SAFETY: this object uniquely owns the descriptor.
        unsafe { libc::close(self.0) };
    }
}

#[cfg(target_arch = "aarch64")]
struct KernelFixture {
    root: PathBuf,
    workspace: PathBuf,
}

#[cfg(target_arch = "aarch64")]
impl KernelFixture {
    fn new() -> Result<Self, String> {
        let root = std::env::temp_dir().join(format!("agent-kernel-txn-{}", std::process::id()));
        let workspace = root.join("workspace");
        fs::create_dir_all(&workspace).map_err(|error| error.to_string())?;
        fs::write(workspace.join("a.txt"), "kernel-before\n").map_err(|error| error.to_string())?;
        Ok(Self { root, workspace })
    }
}

#[cfg(target_arch = "aarch64")]
impl Drop for KernelFixture {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.root));
    }
}
