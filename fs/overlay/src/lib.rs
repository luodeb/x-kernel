// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

//! Eager memfs staging backend for agent transactions.
//!
//! This backend copies a workspace into private base and current memfs trees.
//! It provides isolation and checked per-file publication, not copy-up,
//! cross-reader atomic visibility, or durable multi-file commit.
#![no_std]

extern crate alloc;

mod backend;
mod snapshot;

use alloc::sync::Arc;

use kcred::Cred;
use kerrno::KResult;
use ktxn::Transaction;
use kvfs::{Path, SuperBlock};

/// Creates an eager staging transaction over a workspace.
///
/// The current memfs tree is returned for attachment to the task's private
/// mount namespace. Base remains private to the backend.
///
/// # Errors
///
/// Returns an error for non-directory roots, unsupported filesystem objects,
/// allocation failures, or snapshot I/O failures.
pub fn create_transaction(
    id: u64,
    owner_task_id: u64,
    controller_task_id: u64,
    lower: Path,
    cred: Arc<Cred>,
) -> KResult<(Arc<Transaction>, Arc<SuperBlock>)> {
    let overlay = backend::Overlay::new(lower, cred)?;
    let current = overlay.current_super_block().clone();
    let transaction = Arc::new(Transaction::new_with_controller(
        id,
        owner_task_id,
        controller_task_id,
        overlay,
    ));
    Ok((transaction, current))
}

unittest::path_mod_test!(tests, "../ut-tests/mod.rs");
