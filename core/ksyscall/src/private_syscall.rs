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

/// Private syscall slots, relative to [`PRIVATE_BASE`].
///
/// The numbering is local to this kernel: Linux reserves the range but defines
/// nothing in it for `aarch64`/`loongarch64`, so there is no upstream number to
/// match and no ABI to stay bug-compatible with.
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

    pub(super) const NR: usize = 8;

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

    pub(super) const NR: usize = 7;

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

    pub(super) const NR: usize = 6;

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

    pub(super) const NR: usize = 4;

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

    pub(super) const NR: usize = 5;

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

    pub(super) const NR: usize = 3;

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

    pub(super) const NR: usize = 0;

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

    pub(super) const NR: usize = 1;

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

    pub(super) const NR: usize = 2;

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

    pub(super) const NR: usize = 9;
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

    pub(super) const NR: usize = 10;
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

    pub(super) const NR: usize = 11;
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

        let result = match uctx.sysno() - PRIVATE_BASE {
            sys_agent_task_create::NR => sys_agent_task_create::call(
                uctx.arg0() as *const core::ffi::c_char,
                uctx.arg1() as *const core::ffi::c_char,
                uctx.arg2() as u64,
            ),
            sys_agent_txn_create::NR => sys_agent_txn_create::call(
                uctx.arg0() as i32,
                uctx.arg1() as i32,
                uctx.arg2() as u64,
            ),
            sys_agent_txn_ctl::NR => {
                sys_agent_txn_ctl::call(uctx.arg0() as i32, uctx.arg1() as u64, uctx.arg2())
            }
            sys_agent_txn_read::NR => sys_agent_txn_read::call(
                uctx.arg0() as i32,
                uctx.arg1() as u64,
                uctx.arg2() as u64,
                uctx.arg3() as *mut core::ffi::c_char,
                uctx.arg4(),
            ),
            sys_agent_task_enter::NR => sys_agent_task_enter::call(uctx.arg0() as i32),
            sys_agent_fork::NR => sys_agent_fork::call(uctx.arg0() as i32, uctx),
            sys_agent_task_revoke::NR => sys_agent_task_revoke::call(uctx.arg0() as i32),
            sys_agent_task_end::NR => sys_agent_task_end::call(uctx.arg0() as i32),
            sys_agent_task_audit::NR => {
                sys_agent_task_audit::call(uctx.arg0() as *mut core::ffi::c_char, uctx.arg1())
            }
            sys_agent_task_self::NR => {
                sys_agent_task_self::call(uctx.arg0() as *mut core::ffi::c_char, uctx.arg1())
            }
            sys_agent_task_image_id::NR => sys_agent_task_image_id::call(
                uctx.arg0() as i32,
                uctx.arg1() as *mut core::ffi::c_char,
                uctx.arg2(),
            ),
            sys_agent_task_status::NR => sys_agent_task_status::call(
                uctx.arg0() as i32,
                uctx.arg1() as *mut core::ffi::c_char,
                uctx.arg2(),
            ),
            // An unimplemented slot reports `ENOSYS` instead of pretending to
            // succeed, so a caller can probe for support.
            _ => Err(kerrno::KError::Unsupported),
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
