// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

use alloc::{string::String, sync::Arc, vec::Vec};
use kerrno::{KError, KResult};
use ktxn::{Transaction, TransactionState};
use kvfs::{Mount, NodePermission, Path, dentry_open};
use linux_raw_sys::general::{O_RDONLY, O_WRONLY};
use memfs::MemoryFs;
use unittest::def_test;

use super::*;

fn lower_fixture() -> Path {
    let lower_mount = Mount::new_root(&MemoryFs::new().expect("lower memfs"));
    let lower = lower_mount.root_path();
    let cred = kcred::initial_cred();
    lower
        .create(
            "a.txt",
            NodePermission::from_bits_truncate(0o644),
            &cred,
        )
        .expect("create a");
    write(&lower.child("a.txt").expect("a"), b"old-a");
    lower
        .mkdir(
            "dir",
            NodePermission::from_bits_truncate(0o755),
            &cred,
        )
        .expect("mkdir");
    write(
        &lower
            .child("dir")
            .expect("dir")
            .create(
                "b.txt",
                NodePermission::from_bits_truncate(0o644),
                &cred,
            )
            .expect("create b"),
        b"old-b",
    );
    lower
}

fn fixture() -> (Path, Arc<Transaction>, Path) {
    let lower = lower_fixture();
    let cred = kcred::initial_cred();
    let (transaction, current_sb) = create_transaction(1, 7, 0, lower.clone(), cred).expect("overlay");
    let current = Mount::new_root(&current_sb).root_path();
    (lower, transaction, current)
}

fn write(path: &Path, contents: &[u8]) {
    let file = dentry_open(path.clone(), O_WRONLY, kcred::initial_cred()).expect("open write");
    file.truncate(0).expect("truncate");
    let count = file.write(contents).expect("write");
    assert_eq!(count, contents.len());
}

fn read(path: &Path) -> String {
    let file = dentry_open(path.clone(), O_RDONLY, kcred::initial_cred()).expect("open read");
    let mut bytes = Vec::new();
    let mut buffer = [0_u8; 64];
    let mut position = 0_u64;
    loop {
        let count = file.read_from(&mut buffer, &mut position).expect("read");
        if count == 0 {
            break;
        }
        bytes.extend_from_slice(&buffer[..count]);
    }
    String::from_utf8(bytes).expect("utf8")
}

#[def_test]
fn staged_commit_and_rollback_change_only_lower_at_the_expected_times() {
    let (lower, transaction, current) = fixture();
    write(&current.child("a.txt").expect("current a"), b"x");
    unittest::assert_eq!(read(&lower.child("a.txt").expect("lower a")), "old-a");
    let preview = transaction.seal().expect("seal");
    assert!(write_result(&current.child("a.txt").expect("current a"), b"frozen").is_err());
    transaction
        .commit(&preview.manifest_sha256)
        .expect("commit");
    unittest::assert_eq!(read(&lower.child("a.txt").expect("lower a")), "x");
    transaction.rollback().expect("rollback");
    unittest::assert_eq!(read(&lower.child("a.txt").expect("lower a")), "old-a");
    unittest::assert_eq!(transaction.state(), TransactionState::RolledBack);
}

#[def_test]
fn abort_never_publishes_staged_changes() {
    let (lower, transaction, current) = fixture();
    write(&current.child("a.txt").expect("current a"), b"new-a");
    transaction.abort().expect("abort");
    unittest::assert_eq!(read(&lower.child("a.txt").expect("lower a")), "old-a");
}

#[def_test]
fn lower_conflict_before_commit_is_not_overwritten() {
    let (lower, transaction, current) = fixture();
    write(&current.child("a.txt").expect("current a"), b"new-a");
    let preview = transaction.seal().expect("seal");
    write(&lower.child("a.txt").expect("lower a"), b"outside");
    unittest::assert_eq!(
        transaction.commit(&preview.manifest_sha256),
        Err(KError::ResourceBusy)
    );
    unittest::assert_eq!(transaction.state(), TransactionState::Sealed);
    unittest::assert_eq!(read(&lower.child("a.txt").expect("lower a")), "outside");
}

#[def_test]
fn lower_conflict_after_commit_blocks_rollback() {
    let (lower, transaction, current) = fixture();
    write(&current.child("a.txt").expect("current a"), b"new-a");
    let preview = transaction.seal().expect("seal");
    transaction
        .commit(&preview.manifest_sha256)
        .expect("commit");
    write(&lower.child("a.txt").expect("lower a"), b"outside");
    unittest::assert_eq!(transaction.rollback(), Err(KError::ResourceBusy));
    unittest::assert_eq!(transaction.state(), TransactionState::Committed);
    unittest::assert_eq!(read(&lower.child("a.txt").expect("lower a")), "outside");
}

#[def_test]
fn added_and_removed_files_and_directories_are_published() {
    let (lower, transaction, current) = fixture();
    current
        .child("dir")
        .expect("current dir")
        .unlink("b.txt", &kcred::initial_cred())
        .expect("unlink b");
    let added = current
        .create(
            "new.txt",
            NodePermission::from_bits_truncate(0o640),
            &kcred::initial_cred(),
        )
        .expect("create new");
    write(&added, b"new-file");
    let preview = transaction.seal().expect("seal");
    unittest::assert_eq!(preview.change_count, 2);
    transaction
        .commit(&preview.manifest_sha256)
        .expect("commit");
    assert!(lower.child("dir").expect("lower dir").child("b.txt").is_err());
    unittest::assert_eq!(read(&lower.child("new.txt").expect("lower new")), "new-file");
    transaction.rollback().expect("rollback");
    unittest::assert_eq!(
        read(&lower.child("dir").expect("lower dir").child("b.txt").expect("lower b")),
        "old-b"
    );
    assert!(lower.child("new.txt").is_err());
}

#[def_test]
fn rollback_restores_owner_and_permission_bits() {
    let lower = lower_fixture();
    let lower_file = lower.child("a.txt").expect("lower a");
    lower_file
        .chown(Some(123), Some(456), &kcred::initial_cred())
        .expect("chown fixture");
    lower_file
        .chmod(
            NodePermission::from_bits_truncate(0o6750),
            &kcred::initial_cred(),
        )
        .expect("chmod fixture");
    let (transaction, current_sb) = create_transaction(
        2,
        7,
        0,
        lower.clone(),
        kcred::initial_cred(),
    )
    .expect("new overlay after metadata change");
    let current = Mount::new_root(&current_sb).root_path();
    write(&current.child("a.txt").expect("current a"), b"new");
    let preview = transaction.seal().expect("seal");
    transaction
        .commit(&preview.manifest_sha256)
        .expect("commit");
    transaction.rollback().expect("rollback");
    let metadata = lower_file.metadata();
    unittest::assert_eq!(metadata.uid, 123);
    unittest::assert_eq!(metadata.gid, 456);
    unittest::assert_eq!(
        metadata.mode.permission().bits(),
        NodePermission::from_bits_truncate(0o6750).bits()
    );
}

#[def_test]
fn unsupported_nodes_fail_at_snapshot() {
    let lower_mount = Mount::new_root(&MemoryFs::new().expect("lower memfs"));
    let lower = lower_mount.root_path();
    lower
        .symlink("link", "/etc", &kcred::initial_cred())
        .expect("symlink");
    unittest::assert_eq!(
        create_transaction(1, 7, 0, lower, kcred::initial_cred()).err(),
        Some(KError::OperationNotSupported)
    );
}

fn write_result(path: &Path, contents: &[u8]) -> KResult<()> {
    let file = dentry_open(path.clone(), O_WRONLY, kcred::initial_cred())?;
    file.truncate(0)?;
    file.write(contents).map(|_| ())
}
