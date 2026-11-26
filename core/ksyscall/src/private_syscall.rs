// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

//! X-Kernel private system calls, forwarded to `kagent`.
//!
//! The numbers and the commands behind them belong to `kagent`; this module
//! only fixes where they sit in dispatch. They run seccomp **first**: a filter
//! that cannot observe a syscall cannot deny it. Ordinary unknown numbers keep
//! reporting `ENOSYS` before seccomp.

use kerrno::LinuxError;
use khal::uspace::UserContext;
use kprocess::UserThreadRuntimeAction;

use crate::{
    dispatch::evaluate_seccomp,
    task::clone::{CloneFlags, CloneRequest},
};

/// Dispatches a private syscall, or returns `None` when `uctx` carries an
/// ordinary Linux syscall number.
pub(crate) fn dispatch(uctx: &mut UserContext) -> Option<UserThreadRuntimeAction> {
    if !kagent::syscall::is_private(uctx.sysno()) {
        return None;
    }
    if let Some(action) = evaluate_seccomp(uctx) {
        return Some(action);
    }
    let args = [uctx.arg0(), uctx.arg1(), uctx.arg2()];
    let result = kagent::syscall::dispatch(uctx.sysno(), args, |authority| {
        let mut request = CloneRequest::new();
        request
            .set_flags(CloneFlags::empty())
            .set_exit_signal(ksignal::Signo::SIGCHLD as u64)
            .set_task_authority(authority);
        request.do_clone(uctx)
    });
    match result {
        Ok(value) => uctx.set_retval(value as _),
        Err(err) => uctx.set_retval(-LinuxError::from(err).into_raw() as _),
    }
    Some(UserThreadRuntimeAction::Continue)
}
