// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

use alloc::sync::Arc;
use core::{any::Any, net::IpAddr};

use kerrno::{KError, KResult};
use unittest::def_test;

use crate::{AsThread, TaskAuthority, UnrestrictedAuthority};

/// An authority that covers nothing but itself and refuses every check.
struct Narrow;

impl TaskAuthority for Narrow {
    fn into_any(self: Arc<Self>) -> Arc<dyn Any + Send + Sync> {
        self
    }

    fn covers(&self, other: &dyn TaskAuthority) -> bool {
        core::ptr::addr_eq(self, other)
    }

    fn charge_fork(&self) -> KResult<()> {
        Err(KError::PermissionDenied)
    }

    fn cgroup(&self) -> Option<Arc<kcgroup::Cgroup>> {
        None
    }

    fn child_namespaces(&self) -> Option<(Arc<kns::NsProxy>, Option<fs_context::FsStruct>)> {
        None
    }

    fn descriptor_authority(self: Arc<Self>) -> Option<Arc<dyn kvfs::Authority>> {
        None
    }

    fn check_exec(&self, _image: &kvfs::VfsFile) -> KResult<()> {
        Err(KError::PermissionDenied)
    }

    fn check_connect(&self, _peer: (IpAddr, u16)) -> KResult<()> {
        Err(KError::PermissionDenied)
    }

    fn check_socket(&self, _family: u32, _ty: u32) -> KResult<()> {
        Err(KError::PermissionDenied)
    }

    fn check_unix_path(&self, _path: &kvfs::Path) -> KResult<()> {
        Err(KError::PermissionDenied)
    }

    fn check_unix_abstract(&self, _binder: Option<&dyn TaskAuthority>) -> KResult<()> {
        Err(KError::PermissionDenied)
    }

    fn check_setns(&self, _target: &kns::NsFd) -> KResult<()> {
        Err(KError::PermissionDenied)
    }

    fn check_memory(&self, _additional: u64) -> KResult<()> {
        Err(KError::NoMemory)
    }

    fn check_reach(&self, _target: &dyn TaskAuthority, _target_pid: u32) -> KResult<()> {
        Err(KError::OperationNotPermitted)
    }

    fn check_unhooked(&self, _sysno: u32) -> KResult<()> {
        Err(KError::OperationNotPermitted)
    }
}

fn fork_config() -> crate::ProcessForkConfig {
    crate::ProcessForkConfig {
        parent: crate::ForkParent::Caller,
        address_space: crate::ForkAddressSpace::Private,
        fs: crate::ForkFs::Private,
        signal_actions: crate::ForkSignalActions::Private,
        fd_table: crate::ForkFdTable::Private,
        namespace_flags: kns::NamespaceFlags::empty(),
        exit_signal: Some(ksignal::Signo::SIGCHLD),
    }
}

/// A child forked with an authority is born holding that object, not its
/// parent's: the binding happens before the child is published, so there is no
/// instant in which it runs with the parent's authority.
#[def_test(serial)]
fn a_forked_child_is_born_with_the_bound_authority() {
    let (parent, parent_task) = crate::tests::build_prepared_test_user_task();
    let bound: Arc<dyn TaskAuthority> = Arc::new(Narrow);
    let prepared = parent_task
        .as_thread()
        .prepare_process_fork_with(fork_config(), Some(bound.clone()))
        .expect("fork with a bound authority");
    assert!(Arc::ptr_eq(&prepared.process().task_authority(), &bound));

    let plain = parent_task
        .as_thread()
        .prepare_process_fork(fork_config())
        .expect("plain fork");
    assert!(Arc::ptr_eq(
        &plain.process().task_authority(),
        &parent.task_authority()
    ));
}

/// Installing narrows and never widens: a process under `Narrow` cannot go
/// back to the unrestricted authority it started from.
#[def_test(serial)]
fn installing_an_authority_cannot_widen_it() {
    let (process, _task) = crate::tests::build_prepared_test_user_task();
    process
        .install_task_authority(Arc::new(Narrow))
        .expect("unrestricted covers everything");
    unittest::assert_eq!(
        process
            .install_task_authority(Arc::new(UnrestrictedAuthority))
            .unwrap_err(),
        kerrno::KError::PermissionDenied
    );
}
