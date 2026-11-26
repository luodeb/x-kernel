// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

use alloc::sync::Arc;
use core::any::Any;

use unittest::def_test;

use crate::{AsThread, TaskAuthority, UnrestrictedAuthority};

/// An authority that covers nothing but itself.
struct Narrow;

impl TaskAuthority for Narrow {
    fn into_any(self: Arc<Self>) -> Arc<dyn Any + Send + Sync> {
        self
    }

    fn covers(&self, other: &dyn TaskAuthority) -> bool {
        core::ptr::addr_eq(self, other)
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
