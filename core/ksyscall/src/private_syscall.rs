// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

//! X-Kernel private system calls.
//!
//! Linux reserves a small per-architecture range for syscalls an architecture
//! (or, here, the platform) defines for itself: `__NR_arch_specific_syscall`
//! through `__NR_arch_specific_syscall + 15`, which is `244..=259` on the
//! generic table. That constant is a range base, not a syscall, so it never
//! appears in the generated [`linux_sysno::Sysno`] table -- which is exactly
//! why those numbers are free here.
//!
//! The range is *per architecture*, and this tree already fills it elsewhere:
//! `arm` maps `244..=247` to the `io_*` family and `riscv64` maps `258..=259`
//! to `riscv_hwprobe`/`riscv_flush_icache`. Only `aarch64` and `loongarch64`
//! leave it completely empty, so the private range is claimed on those two
//! architectures alone.
//!
//! Private syscalls are dispatched before the [`linux_sysno::Sysno`] lookup
//! because they are not Linux syscalls, but they run seccomp **first**: a
//! filter that cannot observe a syscall cannot deny it, and a sandbox with a
//! hole is worse than no sandbox. Ordinary unknown numbers keep the existing
//! behaviour of reporting `ENOSYS` before seccomp.

#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
use kerrno::LinuxError;
use khal::uspace::UserContext;
use kprocess::UserThreadRuntimeAction;

#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
use crate::dispatch::evaluate_seccomp;

/// Architectures whose `244..=259` range is unused and therefore claimed here.
///
/// `arm` and `riscv64` already use parts of the same range for their own
/// syscalls, so the constant must not be shared with them.
#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
pub(crate) const PRIVATE_BASE: usize = 244;

/// Number of slots Linux reserves starting at `__NR_arch_specific_syscall`.
#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
pub(crate) const PRIVATE_SLOTS: usize = 16;

/// Returns `true` when `sysno` belongs to the x-kernel private range.
#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
pub(crate) fn is_private(sysno: usize) -> bool {
    (PRIVATE_BASE..PRIVATE_BASE + PRIVATE_SLOTS).contains(&sysno)
}

/// The single private syscall: `agent_ctl(cmd, attr, size)`.
///
/// Every Agent Task operation is a **command** of this one number rather than a
/// number of its own, the shape of `bpf(2)`:
///
/// - `cmd` (arg0) selects the operation. It travels in a register, so a
///   seccomp filter can still allow or deny individual operations;
/// - `attr` (arg1) points to the command's argument block: consecutive
///   little-endian `u64` words, one per field, laid out per command below;
/// - `size` (arg2) is the block's length in bytes, a multiple of 8.
///
/// The block is extensible the way `clone3`/`openat2`/`sched_setattr` blocks
/// are: a caller built against fewer fields passes a smaller `size` and the
/// missing fields read as zero; a caller built against more fields than this
/// kernel knows passes a larger `size`, and the call fails with `E2BIG` unless
/// every unknown byte is zero. New operations are new commands, never new
/// numbers, so the rest of the reserved range stays free.
///
/// Handles are file descriptors: a task fd from `TASK_CREATE`, a transaction
/// fd from `TXN_CREATE`. Return values are unchanged from the per-number ABI
/// this replaces: a new fd, `0`, or the untruncated length of copied-out text.
#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
pub(crate) const AGENT_CTL: usize = PRIVATE_BASE;

/// Fields an argument block may carry in this kernel; larger blocks must be
/// zero beyond this point.
#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
const ATTR_WORDS: usize = 8;

/// Upper bound on `size`, matching the one-page bound Linux puts on extensible
/// argument structs.
#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
const ATTR_SIZE_MAX: usize = 4096;

/// Loads a command's argument block, requiring at least `min_words` fields.
///
/// # Errors
///
/// `EINVAL` for a size that is not a multiple of 8 or carries fewer than
/// `min_words` fields; `E2BIG` for a size above one page or nonzero bytes past
/// the fields this kernel knows; `EFAULT` for an unreadable block.
#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
fn load_attr(attr: usize, size: usize, min_words: usize) -> kerrno::KResult<[u64; ATTR_WORDS]> {
    use kerrno::KError;
    use posix_types::UserConstPtr;

    if !size.is_multiple_of(8) || size < min_words * 8 {
        return Err(KError::InvalidInput);
    }
    if size > ATTR_SIZE_MAX {
        return Err(KError::ArgumentListTooLong);
    }
    let mut words = [0u64; ATTR_WORDS];
    if size == 0 {
        return Ok(words);
    }
    let known = size.min(ATTR_WORDS * 8);
    let bytes = UserConstPtr::<u8>::from(attr).load_vm_vec(known)?;
    for (word, chunk) in words.iter_mut().zip(bytes.chunks_exact(8)) {
        *word = u64::from_le_bytes(chunk.try_into().map_err(|_| KError::InvalidInput)?);
    }
    if size > known {
        let tail = UserConstPtr::<u8>::from(attr + known).load_vm_vec(size - known)?;
        if tail.iter().any(|&byte| byte != 0) {
            return Err(KError::ArgumentListTooLong);
        }
    }
    Ok(words)
}

/// Reads a descriptor field: a non-negative `i32` stored in a `u64` word.
#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
fn fd_field(word: u64) -> kerrno::KResult<i32> {
    i32::try_from(word).map_err(|_| kerrno::KError::BadFileDescriptor)
}

/// Ends the task: revoke it and kill every process it created.
///
/// The difference from `agent_task_revoke` is ownership: revocation takes the
/// authority back, ending also reclaims. The caller is not killed unless it was
/// itself charged to the task, which is why a runtime can end a task from inside
/// one of its own threads.
#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
mod sys_agent_task_end {
    use kerrno::KResult;
    use kprocess::AgentTaskFd;

    pub(super) const CMD: u64 = 8;

    pub(super) fn call(fd: i32) -> KResult<isize> {
        let file = kprocess::current_files().get_file(fd)?;
        let ended = AgentTaskFd::from_file(&file)?.task().end()?;
        Ok(ended as isize)
    }
}

/// Revokes the task named by `fd`.
///
/// The counterpart of "the user takes it back". Denies every later operation,
/// including `fork` and `setns`, without killing anything: ending processes is a
/// resource decision the runtime makes.
#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
mod sys_agent_task_revoke {
    use kerrno::KResult;
    use kprocess::AgentTaskFd;

    pub(super) const CMD: u64 = 7;

    pub(super) fn call(fd: i32) -> KResult<isize> {
        let file = kprocess::current_files().get_file(fd)?;
        AgentTaskFd::from_file(&file)?.task().revoke()?;
        Ok(0)
    }
}

/// Copies the kernel's provenance ring out, oldest entry first.
#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
mod sys_agent_task_audit {
    use core::ffi::c_char;

    use kerrno::{KError, KResult};
    use posix_types::UserPtr;

    pub(super) const CMD: u64 = 6;

    pub(super) fn call(buf: *mut c_char, len: usize) -> KResult<isize> {
        let text = kprocess::agent_task::render_audit();
        let bytes = text.as_bytes();
        let written = bytes.len().min(len);
        UserPtr::<u8>::from(buf)
            .write_vm_slice(&bytes[..written])
            .map_err(|_| KError::BadAddress)?;
        Ok(bytes.len() as isize)
    }
}

/// Forks a child that is **born** with the identity held by `fd`.
///
/// The kernel-side counterpart of `fork` + `agent_task_enter`, minus the
/// window: `enter` narrows a running process, so between the two calls the
/// child exists with its parent's full authority. Here the identity is bound
/// inside `fork_process_runtime`, before the process is published and before
/// any thread can run on it, so there is no instant to exploit.
#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
mod sys_agent_fork {
    use kerrno::{KError, KResult};
    use khal::uspace::UserContext;
    use kprocess::{AgentTaskFd, AsThread};
    use ktask::current;

    use crate::task::clone::{CloneFlags, CloneRequest};

    pub(super) const CMD: u64 = 4;

    pub(super) fn call(fd: i32, uctx: &UserContext) -> KResult<isize> {
        let file = kprocess::current_files().get_file(fd)?;
        let task = AgentTaskFd::from_file(&file)?.task().clone();

        // The check has to happen *now*, while the only identity in scope is
        // the caller's. Once the child is attached to the process tree there is
        // nothing to check it against that would not also risk leaking a
        // half-built child on the error path.
        let process = current().as_thread().process().clone();
        if !process.agent_task().covers(&task) {
            return Err(KError::PermissionDenied);
        }

        let mut request = CloneRequest::new();
        request
            .set_flags(CloneFlags::empty())
            .set_exit_signal(ksignal::Signo::SIGCHLD as u64)
            .set_agent_task(task);
        request.do_clone(uctx)
    }
}

/// Reports the calling process's own task, so a child can see what it was born
/// with rather than being told by its parent.
#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
mod sys_agent_task_self {
    use core::ffi::c_char;

    use kerrno::{KError, KResult};
    use posix_types::UserPtr;

    pub(super) const CMD: u64 = 5;

    pub(super) fn call(buf: *mut c_char, len: usize) -> KResult<isize> {
        let text = kprocess::agent_task::describe_current()?;
        let bytes = text.as_bytes();
        let written = bytes.len().min(len);
        UserPtr::<u8>::from(buf)
            .write_vm_slice(&bytes[..written])
            .map_err(|_| KError::BadAddress)?;
        Ok(bytes.len() as isize)
    }
}

/// Reports the content identity the kernel would use for an opened image.
///
/// A runtime has to build an `fs.exec` entry from something, and the only
/// honest source is the kernel's own answer: hashing in userspace would mean
/// two implementations that can disagree, and the disagreement would be the
/// bypass.
#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
mod sys_agent_task_image_id {
    use core::ffi::c_char;

    use kerrno::{KError, KResult};
    use posix_types::UserPtr;

    pub(super) const CMD: u64 = 3;

    pub(super) fn call(fd: i32, buf: *mut c_char, len: usize) -> KResult<isize> {
        let file = kprocess::current_files().get_file(fd)?;
        let image = kprocess::agent_task::identity_of(&file)?;
        let bytes = image.as_bytes();
        let written = bytes.len().min(len);
        UserPtr::<u8>::from(buf)
            .write_vm_slice(&bytes[..written])
            .map_err(|_| KError::BadAddress)?;
        Ok(bytes.len() as isize)
    }
}

#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
mod sys_agent_task_create {
    use core::ffi::c_char;

    use kerrno::{KError, KResult};
    use kprocess::{AgentTaskFd, AsThread};
    use ktask::current;
    use kuaccess::vm_load_string;

    pub(super) const CMD: u64 = 0;

    /// Derives a child task from the calling process's task and returns an fd.
    ///
    /// Entries the caller does not already hold are dropped rather than
    /// rejected; the returned task is always a subset of what the caller had.
    /// `agent` may be null: a task created without one records no agent.
    ///
    /// `ns_flags` asks for a **fresh** namespace of each named kind for the
    /// child. The child's bundle is prepared here, at creation, so the fork
    /// path only has to install it -- and so a bundle that cannot be prepared
    /// fails before any process exists. Joining an existing namespace is not
    /// offered: that is `setns`, and it is checked against the caller's own
    /// bundle.
    ///
    /// `NEWPID` is rejected: a child's PID namespace has to be chosen before
    /// the fork allocates its identifier, which is earlier than this bundle is
    /// installed.
    pub(super) fn call(spec: *const c_char, agent: *const c_char, ns_flags: u64) -> KResult<isize> {
        let spec = vm_load_string(spec)?;
        let agent = if agent.is_null() {
            None
        } else {
            Some(vm_load_string(agent)?.into_boxed_str())
        };
        let parent = current().as_thread().process().agent_task();
        // The initiator comes from the caller's credentials, never from the
        // spec: an agent that could name its own initiator could name someone
        // else's.
        let initiator = kprocess::current_cred().euid() as u32;
        let namespaces = prepare_namespace_binding(ns_flags)?;
        let derivation = parent.derive_as(&spec, initiator, agent, namespaces)?;
        // Bind each path to the object it names, now, while the caller's
        // filesystem context is the one the spec was written against. After
        // this point enforcement never looks at a path again.
        derivation.task.bind_anchors();
        let file = AgentTaskFd::new_file(derivation.task, kprocess::current_cred())?;
        kprocess::current_files()
            .add_file(file, true)
            .map(|fd| fd as isize)
    }

    /// Builds the child's bundle from the caller's, unsharing the named kinds.
    fn prepare_namespace_binding(
        ns_flags: u64,
    ) -> KResult<Option<kprocess::agent_task::NamespaceBinding>> {
        use kprocess::AsThread;
        use ktask::current;

        if ns_flags == 0 {
            return Ok(None);
        }
        let flags = kns::NamespaceFlags::from_bits(ns_flags).ok_or(KError::InvalidInput)?;
        if flags.is_empty() {
            return Ok(None);
        }
        if flags.contains(kns::NamespaceFlags::NEWPID) {
            // A PID namespace has to be selected before the fork allocates the
            // child's identifier; installing one afterwards would give the
            // child an identifier in a namespace it is not in.
            return Err(KError::InvalidInput);
        }
        let process = current().as_thread().process().clone();
        let fs_context = process.fs_context()?.lock().clone_for_process();
        let prepared = process
            .nsproxy()?
            .prepare_unshare(
                flags,
                kns::UnshareContext {
                    privileged: kprocess::current_cred().has_sys_admin(),
                    fs_shared_with_others: process.fs_is_shared(),
                    unshare_fs: false,
                    unshare_files: false,
                },
                &fs_context,
            )
            .map_err(|_| KError::PermissionDenied)?;
        if flags.contains(kns::NamespaceFlags::NEWNET) {
            knet::netns::ensure_stack(prepared.nsproxy().net_ns())?;
        }
        Ok(Some(kprocess::agent_task::NamespaceBinding::new(
            prepared.nsproxy().clone(),
            prepared.new_fs().map(|fs| fs.clone_for_process()),
        )))
    }
}

#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
mod sys_agent_task_enter {
    use kerrno::KResult;
    use kprocess::{AgentTaskFd, AsThread};
    use ktask::current;

    pub(super) const CMD: u64 = 1;

    /// Installs the identity held by `fd` on the calling process.
    ///
    /// Only allowed when the current identity already covers the target, so
    /// this can narrow a process and never widen it.
    pub(super) fn call(fd: i32) -> KResult<isize> {
        let file = kprocess::current_files().get_file(fd)?;
        let task = AgentTaskFd::from_file(&file)?;
        current()
            .as_thread()
            .process()
            .install_agent_task(task.task().clone())?;
        Ok(0)
    }
}

#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
mod sys_agent_task_status {
    use core::ffi::c_char;

    use kerrno::{KError, KResult};
    use kprocess::AgentTaskFd;
    use posix_types::UserPtr;

    pub(super) const CMD: u64 = 2;

    /// Copies a textual description of the task into `buf`, returning its
    /// length (possibly larger than `len`, in which case it was truncated).
    pub(super) fn call(fd: i32, buf: *mut c_char, len: usize) -> KResult<isize> {
        let file = kprocess::current_files().get_file(fd)?;
        let task = AgentTaskFd::from_file(&file)?;
        let text = task.task().describe();
        let bytes = text.as_bytes();
        let written = bytes.len().min(len);
        UserPtr::<u8>::from(buf)
            .write_vm_slice(&bytes[..written])
            .map_err(|_| KError::BadAddress)?;
        Ok(bytes.len() as isize)
    }
}

#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
mod sys_agent_txn_create {
    use core::sync::atomic::{AtomicU64, Ordering};

    use kerrno::{KError, KResult};
    use kprocess::{AgentTaskFd, AsThread};
    use ktask::current;
    use ktxn::AgentTxnFd;

    pub(super) const CMD: u64 = 9;
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);

    pub(super) fn call(task_fd: i32, root_fd: i32, flags: u64) -> KResult<isize> {
        if flags != 0 {
            return Err(KError::InvalidInput);
        }
        let files = kprocess::current_files();
        let task_file = files.get_file(task_fd)?;
        let task = AgentTaskFd::from_file(&task_file)?.task().clone();
        let caller = current().as_thread().process().agent_task();
        if !caller.covers(&task) {
            return Err(KError::PermissionDenied);
        }
        let root = files.get_file(root_fd)?;
        if !root.is_dir() {
            return Err(KError::NotADirectory);
        }
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let (transaction, current) = koverlay::create_transaction(
            id,
            task.id(),
            caller.id(),
            root.path().clone(),
            kprocess::current_cred(),
        )?;
        task.bind_transaction(transaction.clone())?;
        if let Err(error) = task.mount_transaction(root.path(), &current, &kprocess::current_cred())
        {
            task.unbind_transaction();
            return Err(error);
        }
        let file = AgentTxnFd::new_file(transaction, kprocess::current_cred())?;
        files.add_file(file, true).map(|fd| fd as isize)
    }
}

#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
mod sys_agent_txn_ctl {
    use kerrno::{KError, KResult};
    use kprocess::AsThread;
    use ktask::current;
    use ktxn::AgentTxnFd;
    use posix_types::UserPtr;

    pub(super) const CMD: u64 = 10;
    const SEAL: u64 = 0;
    const COMMIT: u64 = 1;
    const ABORT: u64 = 2;
    const ROLLBACK: u64 = 3;

    pub(super) fn call(fd: i32, operation: u64, argument: usize) -> KResult<isize> {
        let file = kprocess::current_files().get_file(fd)?;
        let transaction = AgentTxnFd::from_file(&file)?.transaction().clone();
        let caller = current().as_thread().process().agent_task();
        if caller.id() != transaction.controller_task_id() {
            return Err(KError::PermissionDenied);
        }
        match operation {
            SEAL => transaction.seal().map(|_| 0),
            COMMIT => {
                let digest = UserPtr::<[u8; 32]>::from(argument as *mut [u8; 32])
                    .read_vm()
                    .map_err(|_| KError::BadAddress)?;
                transaction.commit(&digest).map(|()| 0)
            }
            ABORT => transaction.abort().map(|()| 0),
            ROLLBACK => transaction.rollback().map(|()| 0),
            _ => Err(KError::InvalidInput),
        }
    }
}

#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
mod sys_agent_txn_read {
    use core::ffi::c_char;

    use kerrno::{KError, KResult};
    use kprocess::AsThread;
    use ktask::current;
    use ktxn::AgentTxnFd;
    use posix_types::UserPtr;

    pub(super) const CMD: u64 = 11;
    const STATUS: u64 = 0;
    const DIFF_MANIFEST: u64 = 1;

    pub(super) fn call(
        fd: i32,
        kind: u64,
        offset: u64,
        buf: *mut c_char,
        len: usize,
    ) -> KResult<isize> {
        let file = kprocess::current_files().get_file(fd)?;
        let transaction = AgentTxnFd::from_file(&file)?.transaction().clone();
        let caller = current().as_thread().process().agent_task();
        if caller.id() != transaction.controller_task_id() {
            return Err(KError::PermissionDenied);
        }
        let text = match kind {
            STATUS => transaction.describe(),
            DIFF_MANIFEST => transaction.diff_manifest()?,
            _ => return Err(KError::InvalidInput),
        };
        let bytes = text.as_bytes();
        let offset = usize::try_from(offset).map_err(|_| KError::InvalidInput)?;
        if offset > bytes.len() {
            return Err(KError::InvalidInput);
        }
        let remaining = &bytes[offset..];
        let written = remaining.len().min(len);
        UserPtr::<u8>::from(buf)
            .write_vm_slice(&remaining[..written])
            .map_err(|_| KError::BadAddress)?;
        Ok(bytes.len() as isize)
    }
}

/// Routes one `agent_ctl` command to its handler.
///
/// Field layouts (`u64` words, in order) per command:
///
/// | cmd | name | fields | returns |
/// |---|---|---|---|
/// | 0 | `TASK_CREATE` | spec ptr, agent ptr (0 = none), ns flags | task fd |
/// | 1 | `TASK_ENTER` | task fd | 0 |
/// | 2 | `TASK_STATUS` | task fd, buf, len | text length |
/// | 3 | `IMAGE_ID` | fd, buf, len | text length |
/// | 4 | `TASK_FORK` | task fd | child pid / 0 |
/// | 5 | `TASK_SELF` | buf, len | text length |
/// | 6 | `AUDIT` | buf, len | text length |
/// | 7 | `TASK_REVOKE` | task fd | 0 |
/// | 8 | `TASK_END` | task fd | processes signalled |
/// | 9 | `TXN_CREATE` | task fd, root dir fd, flags | txn fd |
/// | 10 | `TXN_CTL` | txn fd, op, arg | 0 |
/// | 11 | `TXN_READ` | txn fd, kind, offset, buf, len | text length |
///
/// An unknown command is `EINVAL`, as with `bpf(2)`: the syscall exists, the
/// request does not.
#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
fn agent_ctl(cmd: u64, attr: usize, size: usize, uctx: &UserContext) -> kerrno::KResult<isize> {
    use core::ffi::c_char;

    use kerrno::KError;

    let words = |min| load_attr(attr, size, min);
    match cmd {
        sys_agent_task_create::CMD => {
            let a = words(1)?;
            sys_agent_task_create::call(a[0] as *const c_char, a[1] as *const c_char, a[2])
        }
        sys_agent_task_enter::CMD => sys_agent_task_enter::call(fd_field(words(1)?[0])?),
        sys_agent_task_status::CMD => {
            let a = words(3)?;
            sys_agent_task_status::call(fd_field(a[0])?, a[1] as *mut c_char, a[2] as usize)
        }
        sys_agent_task_image_id::CMD => {
            let a = words(3)?;
            sys_agent_task_image_id::call(fd_field(a[0])?, a[1] as *mut c_char, a[2] as usize)
        }
        sys_agent_fork::CMD => sys_agent_fork::call(fd_field(words(1)?[0])?, uctx),
        sys_agent_task_self::CMD => {
            let a = words(2)?;
            sys_agent_task_self::call(a[0] as *mut c_char, a[1] as usize)
        }
        sys_agent_task_audit::CMD => {
            let a = words(2)?;
            sys_agent_task_audit::call(a[0] as *mut c_char, a[1] as usize)
        }
        sys_agent_task_revoke::CMD => sys_agent_task_revoke::call(fd_field(words(1)?[0])?),
        sys_agent_task_end::CMD => sys_agent_task_end::call(fd_field(words(1)?[0])?),
        sys_agent_txn_create::CMD => {
            let a = words(2)?;
            sys_agent_txn_create::call(fd_field(a[0])?, fd_field(a[1])?, a[2])
        }
        sys_agent_txn_ctl::CMD => {
            let a = words(2)?;
            sys_agent_txn_ctl::call(fd_field(a[0])?, a[1], a[2] as usize)
        }
        sys_agent_txn_read::CMD => {
            let a = words(5)?;
            sys_agent_txn_read::call(
                fd_field(a[0])?,
                a[1],
                a[2],
                a[3] as *mut c_char,
                a[4] as usize,
            )
        }
        _ => Err(KError::InvalidInput),
    }
}

/// Dispatches a private syscall, or returns `None` when `uctx` carries an
/// ordinary Linux syscall number.
///
/// Seccomp is evaluated here rather than by the caller so that every private
/// syscall is subject to the same filter chain as a Linux syscall, without
/// changing the order in which unknown numbers are rejected.
pub(crate) fn dispatch(uctx: &mut UserContext) -> Option<UserThreadRuntimeAction> {
    #[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
    {
        if !is_private(uctx.sysno()) {
            return None;
        }

        // Seccomp must observe private syscalls; otherwise a filter could not
        // deny them and every sandbox would have a hole.
        if let Some(action) = evaluate_seccomp(uctx) {
            return Some(action);
        }

        let result = if uctx.sysno() == AGENT_CTL {
            agent_ctl(uctx.arg0() as u64, uctx.arg1(), uctx.arg2(), uctx)
        } else {
            // The rest of the reserved range is unassigned: `ENOSYS`, so a
            // caller can probe for support instead of being told it worked.
            Err(kerrno::KError::Unsupported)
        };
        match result {
            Ok(value) => uctx.set_retval(value as _),
            Err(err) => uctx.set_retval(-LinuxError::from(err).into_raw() as _),
        }
        Some(UserThreadRuntimeAction::Continue)
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "loongarch64")))]
    {
        let _ = uctx;
        None
    }
}
