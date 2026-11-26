// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

//! The authority a process runs under.
//!
//! Every [`Process`](crate::Process) carries one [`TaskAuthority`]. The process
//! layer only asks it whether a fork may happen, what to bind into a child,
//! and whether one authority covers another. The enforcement points outside
//! kprocess (exec, connect, socket, setns, mmap) call through the same object,
//! so the policy behind them lives in the crate that implements it (`kagent`),
//! and nothing here names that crate.
//!
//! No method has a default. A hook added here later must be answered by every
//! implementation before the kernel builds again, so a policy can never permit
//! something only because nobody wrote the method for it.
//! [`UnrestrictedAuthority`] answers "allowed" to all of them explicitly: it is
//! the authority the boot task starts with and every process inherits until
//! something narrower is installed.

use alloc::sync::Arc;
use core::{any::Any, net::IpAddr};

use kerrno::KResult;
use ktask::current;

use crate::AsThread;

/// What a process may do on behalf of whoever delegated to it.
///
/// Implementations must be monotone: anything they allow must also be allowed
/// by the authority they were derived from, which is what lets a child inherit
/// its parent's object verbatim. Each `check_*` returns `Ok` to allow; its error
/// is the caller's syscall result, unchanged.
pub trait TaskAuthority: Any + Send + Sync {
    /// Upcasts for implementations that need their concrete type back.
    fn into_any(self: Arc<Self>) -> Arc<dyn Any + Send + Sync>;

    /// Whether `self` already permits everything `other` permits; the one
    /// check that guards installing `other` on a process running under `self`.
    fn covers(&self, other: &dyn TaskAuthority) -> bool;

    /// Charges one new process to `self` before a fork creates anything.
    fn charge_fork(&self) -> KResult<()>;

    /// The cgroup a process bound to `self` must be moved into.
    fn cgroup(&self) -> Option<Arc<kcgroup::Cgroup>>;

    /// The namespace bundle, and the filesystem context that goes with it, a
    /// process created under `self` must start in.
    fn child_namespaces(&self) -> Option<(Arc<kns::NsProxy>, Option<fs_context::FsStruct>)>;

    /// The authority to stamp on a descriptor obtained under `self`, so later
    /// uses re-check it; `None` when there is nothing to re-check.
    fn descriptor_authority(self: Arc<Self>) -> Option<Arc<dyn kvfs::Authority>>;

    /// Judges executing the already-opened `image`.
    fn check_exec(&self, image: &kvfs::VfsFile) -> KResult<()>;

    /// Judges reaching the inet `peer`, by `connect` or an addressed send.
    fn check_connect(&self, peer: (IpAddr, u16)) -> KResult<()>;

    /// Judges creating a socket of `family` and `ty`.
    fn check_socket(&self, family: u32, ty: u32) -> KResult<()>;

    /// Judges reaching the Unix socket file at `path`.
    fn check_unix_path(&self, path: &kvfs::Path) -> KResult<()>;

    /// Judges reaching an abstract Unix socket bound under `binder`.
    fn check_unix_abstract(&self, binder: Option<&dyn TaskAuthority>) -> KResult<()>;

    /// Judges joining the namespace `target` with `setns`.
    fn check_setns(&self, target: &kns::NsFd) -> KResult<()>;

    /// Judges mapping `additional` more bytes.
    fn check_memory(&self, additional: u64) -> KResult<()>;

    /// Judges acting on another process, `target_pid`, that runs under
    /// `target`: sending it a signal, changing its scheduling or resource
    /// limits, moving it to another process group, or copying one of its
    /// descriptors. A process acting on itself is never asked.
    fn check_reach(&self, target: &dyn TaskAuthority, target_pid: u32) -> KResult<()>;

    /// Judges a syscall, `sysno`, that passes none of the hooks above: one the
    /// syscall table classifies as denied to a confined caller or does not
    /// classify at all, or a command whose effect no hook covers (a network
    /// configuration `ioctl`). This is where a hook nobody wrote yet ends up.
    fn check_unhooked(&self, sysno: u32) -> KResult<()>;
}

/// The authority of the boot task: everything is allowed.
pub struct UnrestrictedAuthority;

impl TaskAuthority for UnrestrictedAuthority {
    fn into_any(self: Arc<Self>) -> Arc<dyn Any + Send + Sync> {
        self
    }

    fn covers(&self, _other: &dyn TaskAuthority) -> bool {
        true
    }

    fn charge_fork(&self) -> KResult<()> {
        Ok(())
    }

    fn cgroup(&self) -> Option<Arc<kcgroup::Cgroup>> {
        None
    }

    fn child_namespaces(&self) -> Option<(Arc<kns::NsProxy>, Option<fs_context::FsStruct>)> {
        None
    }

    /// Nothing to re-check: a descriptor obtained here stays as good as the
    /// credentials that opened it.
    fn descriptor_authority(self: Arc<Self>) -> Option<Arc<dyn kvfs::Authority>> {
        None
    }

    fn check_exec(&self, _image: &kvfs::VfsFile) -> KResult<()> {
        Ok(())
    }

    fn check_connect(&self, _peer: (IpAddr, u16)) -> KResult<()> {
        Ok(())
    }

    fn check_socket(&self, _family: u32, _ty: u32) -> KResult<()> {
        Ok(())
    }

    fn check_unix_path(&self, _path: &kvfs::Path) -> KResult<()> {
        Ok(())
    }

    fn check_unix_abstract(&self, _binder: Option<&dyn TaskAuthority>) -> KResult<()> {
        Ok(())
    }

    fn check_setns(&self, _target: &kns::NsFd) -> KResult<()> {
        Ok(())
    }

    fn check_memory(&self, _additional: u64) -> KResult<()> {
        Ok(())
    }

    fn check_reach(&self, _target: &dyn TaskAuthority, _target_pid: u32) -> KResult<()> {
        Ok(())
    }

    fn check_unhooked(&self, _sysno: u32) -> KResult<()> {
        Ok(())
    }
}

/// The calling process's authority, or `None` for a kernel task, which has no
/// process and is never judged.
pub fn current_authority() -> Option<Arc<dyn TaskAuthority>> {
    let task_ref = current();
    let thread = task_ref.try_as_thread()?;
    Some(thread.process().task_authority())
}

/// [`TaskAuthority::check_exec`] for the calling process.
///
/// # Errors
///
/// As the trait method; the `check_*` helpers below follow the same rule.
pub fn check_exec(image: &kvfs::VfsFile) -> KResult<()> {
    current_authority().map_or(Ok(()), |authority| authority.check_exec(image))
}

/// [`TaskAuthority::check_connect`] for the calling process.
pub fn check_connect(peer: (IpAddr, u16)) -> KResult<()> {
    current_authority().map_or(Ok(()), |authority| authority.check_connect(peer))
}

/// [`TaskAuthority::check_socket`] for the calling process.
pub fn check_socket(family: u32, ty: u32) -> KResult<()> {
    current_authority().map_or(Ok(()), |authority| authority.check_socket(family, ty))
}

/// [`TaskAuthority::check_unix_path`] for the calling process.
pub fn check_unix_path(path: &kvfs::Path) -> KResult<()> {
    current_authority().map_or(Ok(()), |authority| authority.check_unix_path(path))
}

/// [`TaskAuthority::check_unix_abstract`] for the calling process.
pub fn check_unix_abstract(binder: Option<&dyn TaskAuthority>) -> KResult<()> {
    current_authority().map_or(Ok(()), |authority| authority.check_unix_abstract(binder))
}

/// [`TaskAuthority::check_reach`] for the calling process acting on `target`.
///
/// A process always reaches itself, so signals a program sends its own threads
/// (`raise`, runtime preemption) cost one pointer comparison.
pub fn check_reach(target: &crate::Process) -> KResult<()> {
    let task_ref = current();
    let Some(thread) = task_ref.try_as_thread() else {
        return Ok(());
    };
    let caller = thread.process();
    if core::ptr::eq(caller.as_ref(), target) {
        return Ok(());
    }
    caller
        .task_authority()
        .check_reach(target.task_authority().as_ref(), target.pid())
}

/// [`TaskAuthority::check_unhooked`] for the calling process.
pub fn check_unhooked(sysno: u32) -> KResult<()> {
    current_authority().map_or(Ok(()), |authority| authority.check_unhooked(sysno))
}

/// [`TaskAuthority::descriptor_authority`] for the calling process.
pub fn current_descriptor_authority() -> Option<Arc<dyn kvfs::Authority>> {
    current_authority()?.descriptor_authority()
}

unittest::path_mod_test!(task_authority_tests, "../ut-tests/task_authority.rs");
