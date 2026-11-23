// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

use core::sync::atomic::{AtomicUsize, Ordering};

use unittest::def_test;

use super::*;

const DIGEST: [u8; 32] = [7; 32];

struct TestBackend {
    seals: AtomicUsize,
    commits: AtomicUsize,
    aborts: AtomicUsize,
    rollbacks: AtomicUsize,
    failure: SpinNoIrq<Option<&'static str>>,
}

impl TestBackend {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            seals: AtomicUsize::new(0),
            commits: AtomicUsize::new(0),
            aborts: AtomicUsize::new(0),
            rollbacks: AtomicUsize::new(0),
            failure: SpinNoIrq::new(None),
        })
    }

    fn fail(&self, operation: &'static str) {
        *self.failure.lock() = Some(operation);
    }

    fn result(&self, operation: &'static str) -> KResult<()> {
        if *self.failure.lock() == Some(operation) {
            if matches!(operation, "rollback-conflict" | "commit-conflict") {
                return Err(KError::ResourceBusy);
            }
            return Err(KError::Io);
        }
        Ok(())
    }
}

impl TxnCommitBackend for TestBackend {
    fn seal(&self) -> KResult<Preview> {
        self.seals.fetch_add(1, Ordering::Relaxed);
        self.result("seal")?;
        Ok(Preview {
            manifest_sha256: DIGEST,
            change_count: 2,
            generation: 1,
        })
    }

    fn commit(&self, _preview: &Preview) -> KResult<()> {
        self.commits.fetch_add(1, Ordering::Relaxed);
        self.result("commit")
            .and_then(|()| self.result("commit-conflict"))
    }

    fn abort(&self) -> KResult<()> {
        self.aborts.fetch_add(1, Ordering::Relaxed);
        self.result("abort")
    }

    fn rollback(&self, _preview: &Preview) -> KResult<()> {
        self.rollbacks.fetch_add(1, Ordering::Relaxed);
        self.result("rollback")
            .and_then(|()| self.result("rollback-conflict"))
    }
}

fn fixture() -> (Arc<TestBackend>, Arc<Transaction>) {
    let backend = TestBackend::new();
    let transaction = Arc::new(Transaction::new(11, 7, backend.clone()));
    (backend, transaction)
}

#[def_test]
fn seal_commit_and_rollback_drive_the_backend_once() {
    let (backend, transaction) = fixture();
    let preview = transaction.seal().expect("seal");
    unittest::assert_eq!(preview.manifest_sha256, DIGEST);
    transaction.commit(&DIGEST).expect("commit");
    unittest::assert_eq!(transaction.state(), TransactionState::Committed);
    transaction.rollback().expect("rollback");
    unittest::assert_eq!(transaction.state(), TransactionState::RolledBack);
    unittest::assert_eq!(backend.seals.load(Ordering::Relaxed), 1);
    unittest::assert_eq!(backend.commits.load(Ordering::Relaxed), 1);
    unittest::assert_eq!(backend.rollbacks.load(Ordering::Relaxed), 1);
}

#[def_test]
fn wrong_preview_digest_does_not_start_commit() {
    let (backend, transaction) = fixture();
    transaction.seal().expect("seal");
    assert!(transaction.commit(&[0; 32]).is_err());
    unittest::assert_eq!(transaction.state(), TransactionState::Sealed);
    unittest::assert_eq!(backend.commits.load(Ordering::Relaxed), 0);
}

#[def_test]
fn seal_failure_returns_to_active_and_can_be_retried() {
    let (backend, transaction) = fixture();
    backend.fail("seal");
    assert!(transaction.seal().is_err());
    unittest::assert_eq!(transaction.state(), TransactionState::Active);
    *backend.failure.lock() = None;
    transaction.seal().expect("retry seal");
    unittest::assert_eq!(backend.seals.load(Ordering::Relaxed), 2);
}

#[def_test]
fn commit_failure_requires_recovery() {
    let (backend, transaction) = fixture();
    transaction.seal().expect("seal");
    backend.fail("commit");
    assert!(transaction.commit(&DIGEST).is_err());
    unittest::assert_eq!(transaction.state(), TransactionState::RecoveryRequired);
    assert!(transaction.abort().is_err());
}

#[def_test]
fn commit_conflict_returns_to_sealed() {
    let (backend, transaction) = fixture();
    transaction.seal().expect("seal");
    backend.fail("commit-conflict");
    assert!(transaction.commit(&DIGEST).is_err());
    unittest::assert_eq!(transaction.state(), TransactionState::Sealed);
}

#[def_test]
fn active_and_sealed_transactions_can_abort() {
    let (backend, active) = fixture();
    active.abort().expect("abort active");
    unittest::assert_eq!(active.state(), TransactionState::Aborted);

    let (_, sealed) = fixture();
    sealed.seal().expect("seal");
    sealed.abort().expect("abort sealed");
    unittest::assert_eq!(sealed.state(), TransactionState::Aborted);
    unittest::assert_eq!(backend.aborts.load(Ordering::Relaxed), 1);
}

#[def_test]
fn rollback_conflict_returns_to_committed() {
    let (backend, transaction) = fixture();
    transaction.seal().expect("seal");
    transaction.commit(&DIGEST).expect("commit");
    backend.fail("rollback-conflict");
    assert!(transaction.rollback().is_err());
    unittest::assert_eq!(transaction.state(), TransactionState::Committed);
}

#[def_test]
fn rollback_io_failure_requires_recovery() {
    let (backend, transaction) = fixture();
    transaction.seal().expect("seal");
    transaction.commit(&DIGEST).expect("commit");
    backend.fail("rollback");
    assert!(transaction.rollback().is_err());
    unittest::assert_eq!(transaction.state(), TransactionState::RecoveryRequired);
}

#[def_test]
fn lifecycle_operations_cannot_be_repeated() {
    let (_, transaction) = fixture();
    transaction.seal().expect("seal");
    assert!(transaction.seal().is_err());
    transaction.commit(&DIGEST).expect("commit");
    assert!(transaction.commit(&DIGEST).is_err());
    assert!(transaction.abort().is_err());
    transaction.rollback().expect("rollback");
    assert!(transaction.rollback().is_err());
}
