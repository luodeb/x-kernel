// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

//! Agent transaction lifecycle and filesystem commit backend contracts.
//!
//! Backend calls may allocate, perform I/O and sleep. They require a live task
//! execution path and must not run in IRQ or early-boot context. The transaction
//! state machine never holds a spinlock while calling a backend.
#![no_std]

extern crate alloc;

use alloc::{format, string::String, sync::Arc};
use core::sync::atomic::{AtomicU8, Ordering};

use kerrno::{KError, KResult};
use kspin::SpinNoIrq;

/// Immutable identity of a sealed change set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Preview {
    /// SHA-256 of the canonical change manifest.
    pub manifest_sha256: [u8; 32],
    /// Number of filesystem operations in the manifest.
    pub change_count: u32,
    /// Backend generation sealed by this preview.
    pub generation: u64,
}

/// Filesystem-specific execution of a transaction lifecycle.
///
/// `seal` freezes writes and returns their immutable identity. A failed `seal`
/// must restore the active write path. `commit` must not report success before
/// its documented visibility and durability guarantees hold. `abort` discards
/// unpublished changes. `rollback` returns `ResourceBusy` for a post-commit
/// conflict; other errors leave recovery to the backend.
pub trait TxnCommitBackend: Send + Sync + 'static {
    /// Freezes and describes the current change set.
    fn seal(&self) -> KResult<Preview>;

    /// Publishes a sealed change set.
    fn commit(&self, preview: &Preview) -> KResult<()>;

    /// Discards an unpublished change set.
    fn abort(&self) -> KResult<()>;

    /// Restores the state before a committed change set.
    fn rollback(&self, preview: &Preview) -> KResult<()>;

    /// Returns the canonical sealed manifest for the control plane.
    fn diff_manifest(&self) -> KResult<String> {
        Err(KError::Unsupported)
    }

    /// Maps a staged object back to its logical authorization object.
    fn logical_path(&self, _path: &kvfs::Path) -> KResult<Option<kvfs::Path>> {
        Ok(None)
    }
}

/// Externally visible transaction lifecycle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum TransactionState {
    /// Writes are accepted into the staged view.
    Active           = 0,
    /// A backend is freezing the staged view.
    Sealing          = 1,
    /// The staged view and preview are immutable.
    Sealed           = 2,
    /// A backend is publishing the sealed view.
    Committing       = 3,
    /// The sealed view is published and can be rolled back.
    Committed        = 4,
    /// Unpublished changes were discarded.
    Aborted          = 5,
    /// A backend is restoring the pre-commit view.
    RollingBack      = 6,
    /// The pre-commit view was restored.
    RolledBack       = 7,
    /// Automatic recovery could not complete.
    RecoveryRequired = 8,
}

impl TransactionState {
    /// Stable lowercase representation used by the private ABI.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Sealing => "sealing",
            Self::Sealed => "sealed",
            Self::Committing => "committing",
            Self::Committed => "committed",
            Self::Aborted => "aborted",
            Self::RollingBack => "rolling-back",
            Self::RolledBack => "rolled-back",
            Self::RecoveryRequired => "recovery-required",
        }
    }

    fn from_raw(value: u8) -> Self {
        match value {
            0 => Self::Active,
            1 => Self::Sealing,
            2 => Self::Sealed,
            3 => Self::Committing,
            4 => Self::Committed,
            5 => Self::Aborted,
            6 => Self::RollingBack,
            7 => Self::RolledBack,
            _ => Self::RecoveryRequired,
        }
    }
}

/// A task-owned transaction with an atomic lifecycle and an immutable preview.
pub struct Transaction {
    id: u64,
    owner_task_id: u64,
    controller_task_id: u64,
    state: AtomicU8,
    preview: SpinNoIrq<Option<Preview>>,
    backend: Arc<dyn TxnCommitBackend>,
}

impl Transaction {
    /// Creates an active transaction over a filesystem-specific backend.
    pub fn new(id: u64, owner_task_id: u64, backend: Arc<dyn TxnCommitBackend>) -> Self {
        Self {
            id,
            owner_task_id,
            controller_task_id: owner_task_id,
            state: AtomicU8::new(TransactionState::Active as u8),
            preview: SpinNoIrq::new(None),
            backend,
        }
    }

    /// Creates an active transaction whose control fd belongs to a broker task.
    pub fn new_with_controller(
        id: u64,
        owner_task_id: u64,
        controller_task_id: u64,
        backend: Arc<dyn TxnCommitBackend>,
    ) -> Self {
        Self {
            id,
            owner_task_id,
            controller_task_id,
            state: AtomicU8::new(TransactionState::Active as u8),
            preview: SpinNoIrq::new(None),
            backend,
        }
    }

    /// Task allowed to read and mutate the transaction through its control fd.
    pub fn controller_task_id(&self) -> u64 {
        self.controller_task_id
    }

    /// Monotonic transaction identifier supplied by the control plane.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// AgentTask that owns this transaction.
    pub fn owner_task_id(&self) -> u64 {
        self.owner_task_id
    }

    /// Current lifecycle state.
    pub fn state(&self) -> TransactionState {
        TransactionState::from_raw(self.state.load(Ordering::Acquire))
    }

    /// Immutable preview after sealing.
    pub fn preview(&self) -> Option<Preview> {
        *self.preview.lock()
    }

    /// Returns the canonical sealed manifest supplied by the backend.
    ///
    /// # Errors
    ///
    /// Forwards backend errors, including `Unsupported` for backends without a
    /// textual manifest.
    pub fn diff_manifest(&self) -> KResult<String> {
        self.backend.diff_manifest()
    }

    /// Maps a staged object back to its logical authorization object.
    ///
    /// # Errors
    ///
    /// Forwards backend object-resolution errors.
    pub fn logical_path(&self, path: &kvfs::Path) -> KResult<Option<kvfs::Path>> {
        self.backend.logical_path(path)
    }

    /// Renders the transaction state and sealed preview for the private ABI.
    pub fn describe(&self) -> String {
        let mut output = format!(
            "id {}\nowner {}\nstate {}\n",
            self.id,
            self.owner_task_id,
            self.state().as_str()
        );
        if let Some(preview) = self.preview() {
            output.push_str(&format!("changes {}\npreview ", preview.change_count));
            for byte in preview.manifest_sha256 {
                output.push_str(&format!("{byte:02x}"));
            }
            output.push('\n');
        }
        output
    }

    /// Freezes the staged view and returns its preview.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` outside the active state and forwards backend
    /// failures. A failed seal returns to the active state.
    pub fn seal(&self) -> KResult<Preview> {
        self.transition(TransactionState::Active, TransactionState::Sealing)?;
        match self.backend.seal() {
            Ok(preview) => {
                *self.preview.lock() = Some(preview);
                self.state
                    .store(TransactionState::Sealed as u8, Ordering::Release);
                Ok(preview)
            }
            Err(error) => {
                self.state
                    .store(TransactionState::Active as u8, Ordering::Release);
                Err(error)
            }
        }
    }

    /// Publishes the preview approved by the caller.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for a wrong state or digest. `ResourceBusy`
    /// reports a conflict before publication and preserves `Sealed`; other
    /// backend failures leave `RecoveryRequired`, never silently active.
    pub fn commit(&self, confirmed_manifest_sha256: &[u8; 32]) -> KResult<()> {
        let preview = self.preview().ok_or(KError::InvalidInput)?;
        if &preview.manifest_sha256 != confirmed_manifest_sha256 {
            return Err(KError::InvalidInput);
        }
        self.transition(TransactionState::Sealed, TransactionState::Committing)?;
        match self.backend.commit(&preview) {
            Ok(()) => {
                self.state
                    .store(TransactionState::Committed as u8, Ordering::Release);
                Ok(())
            }
            Err(error) => {
                let next = if error == KError::ResourceBusy {
                    TransactionState::Sealed
                } else {
                    TransactionState::RecoveryRequired
                };
                self.state.store(next as u8, Ordering::Release);
                Err(error)
            }
        }
    }

    /// Discards an active or sealed transaction.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` once publication or rollback has begun. Backend
    /// failures leave `RecoveryRequired`.
    pub fn abort(&self) -> KResult<()> {
        let mut observed = self.state.load(Ordering::Acquire);
        loop {
            let state = TransactionState::from_raw(observed);
            if !matches!(state, TransactionState::Active | TransactionState::Sealed) {
                return Err(KError::InvalidInput);
            }
            match self.state.compare_exchange(
                observed,
                TransactionState::Aborted as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => observed = actual,
            }
        }
        if let Err(error) = self.backend.abort() {
            self.state
                .store(TransactionState::RecoveryRequired as u8, Ordering::Release);
            return Err(error);
        }
        Ok(())
    }

    /// Restores the original state of a committed transaction.
    ///
    /// # Errors
    ///
    /// A `ResourceBusy` conflict returns to `Committed`; other backend errors
    /// leave `RecoveryRequired`.
    pub fn rollback(&self) -> KResult<()> {
        let preview = self.preview().ok_or(KError::InvalidInput)?;
        self.transition(TransactionState::Committed, TransactionState::RollingBack)?;
        match self.backend.rollback(&preview) {
            Ok(()) => {
                self.state
                    .store(TransactionState::RolledBack as u8, Ordering::Release);
                Ok(())
            }
            Err(error) => {
                let next = if error == KError::ResourceBusy {
                    TransactionState::Committed
                } else {
                    TransactionState::RecoveryRequired
                };
                self.state.store(next as u8, Ordering::Release);
                Err(error)
            }
        }
    }

    fn transition(&self, expected: TransactionState, next: TransactionState) -> KResult<()> {
        self.state
            .compare_exchange(
                expected as u8,
                next as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map(|_| ())
            .map_err(|_| KError::InvalidInput)
    }
}

/// File descriptor holding a transaction control capability.
pub struct AgentTxnFd {
    transaction: Arc<Transaction>,
}

impl AgentTxnFd {
    /// Wraps a transaction in an anonymous-inode file.
    ///
    /// # Errors
    ///
    /// Forwards anonymous-inode construction errors.
    pub fn new_file(
        transaction: Arc<Transaction>,
        cred: Arc<kcred::Cred>,
    ) -> KResult<Arc<kvfs::VfsFile>> {
        anon_inodefs::AnonInodeFs::global().get_file(
            "[agent_txn]",
            Arc::new(AgentTxnFops),
            Arc::new(Self { transaction }),
            kvfs::FMode::READ | kvfs::FMode::STREAM,
            kvfs::OpenFlags::empty(),
            cred,
        )
    }

    /// Returns the transaction control object attached to a file.
    ///
    /// # Errors
    ///
    /// Returns `BadFileDescriptor` for other file types.
    pub fn from_file(file: &kvfs::VfsFile) -> KResult<Arc<Self>> {
        file.private_data_get::<Self>()
            .ok_or(KError::BadFileDescriptor)
    }

    /// Transaction controlled by this descriptor.
    pub fn transaction(&self) -> &Arc<Transaction> {
        &self.transaction
    }
}

struct AgentTxnFops;

impl kvfs::FileOperations for AgentTxnFops {
    fn release(&self, _inode: &kvfs::VfsInode, _file: &kvfs::VfsFile) -> KResult<()> {
        Ok(())
    }
}

unittest::path_mod_test!(tests, "../ut-tests/mod.rs");
