// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

//! Agent Task: delegated authority as a kernel object.
//!
//! An Agent Task owns a capability set, a resource budget, a namespace bundle
//! and a place in a derivation tree, and it can only ever be narrowed or
//! revoked. This crate holds the object ([`AgentTaskIdentity`]), its
//! enforcement, its provenance ring, and the `agent_ctl` private syscall that
//! creates and controls it.
//!
//! Nothing below this crate depends on it. The mainline crates expose hooks
//! and this crate implements them:
//!
//! - [`kprocess::TaskAuthority`]: the authority every process carries. Fork,
//!   exec, connect, socket, setns and mmap consult it; [`AgentTaskIdentity`]
//!   implements it.
//! - [`kvfs::OpenAccessPolicy`]: opens and namespace changes. Registered here
//!   at boot.
//! - [`kvfs::Authority`]: the authority a descriptor was obtained under,
//!   re-checked on every use of the descriptor.
//!
//! `ksyscall` forwards the private syscall range to [`syscall::dispatch`].

#![no_std]
#![warn(missing_docs)]

extern crate alloc;

#[macro_use]
extern crate klogger;

pub mod syscall;
pub mod task;

pub use task::{AgentTaskFd, AgentTaskIdentity};
