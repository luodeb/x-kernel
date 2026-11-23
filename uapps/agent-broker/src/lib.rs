// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

//! Userspace transaction broker for validating the X-AgentOS control flow.
//!
//! This crate is not a kernel transaction implementation. Multi-file
//! publication is per-file and failure-recovering, not atomically visible.

mod broker;
mod error;
mod snapshot;
mod transaction;

pub use broker::Broker;
pub use error::{BrokerError, Result};
pub use snapshot::FileVersion;
pub use transaction::{Change, ChangeKind, Preview, Transaction};
