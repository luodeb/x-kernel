// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use agent_contract::{Plan, RelativePath, TaskId, TransactionId, TransactionState, TypedIntent};
use sha2::{Digest, Sha256};

use crate::{
    BrokerError, Result,
    snapshot::{FileVersion, collect_versions, copy_regular_file, encode_hex, read_version},
};

/// Kind of file change in a transaction preview.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChangeKind {
    /// The file did not exist in the original workspace.
    Added,
    /// The file contents or permissions changed.
    Modified,
    /// The file existed only in the original workspace.
    Removed,
}

impl ChangeKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Added => "add",
            Self::Modified => "modify",
            Self::Removed => "remove",
        }
    }
}

/// One regular-file difference between the original and staged views.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Change {
    /// Workspace-relative path.
    pub path: RelativePath,
    /// Kind of difference.
    pub kind: ChangeKind,
    /// Original version, absent for an added file.
    pub before: Option<FileVersion>,
    /// Staged version, absent for a removed file.
    pub after: Option<FileVersion>,
}

/// Immutable description of a sealed transaction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Preview {
    /// Transaction described by this preview.
    pub transaction_id: TransactionId,
    /// Ordered regular-file changes.
    pub changes: Vec<Change>,
    /// SHA-256 of the canonical text manifest.
    pub digest: String,
}

impl Preview {
    /// Returns the canonical manifest covered by [`Self::digest`].
    pub fn manifest(&self) -> String {
        let mut manifest = String::new();
        for change in &self.changes {
            let before = change.before.as_ref().map_or("-", FileVersion::digest);
            let after = change.after.as_ref().map_or("-", FileVersion::digest);
            manifest.push_str(change.kind.as_str());
            manifest.push(' ');
            manifest.push_str(change.path.as_str());
            manifest.push(' ');
            manifest.push_str(before);
            manifest.push(' ');
            manifest.push_str(after);
            manifest.push('\n');
        }
        manifest
    }

    fn new(transaction_id: TransactionId, changes: Vec<Change>) -> Self {
        let mut preview = Self {
            transaction_id,
            changes,
            digest: String::new(),
        };
        preview.digest = encode_hex(&Sha256::digest(preview.manifest().as_bytes()));
        preview
    }
}

/// A file-only userspace transaction with staged changes and checked rollback.
pub struct Transaction {
    id: TransactionId,
    task_id: TaskId,
    workspace: PathBuf,
    root: PathBuf,
    state: TransactionState,
    preview: Option<Preview>,
}

impl Transaction {
    pub(crate) fn new(
        id: TransactionId,
        task_id: TaskId,
        workspace: PathBuf,
        root: PathBuf,
    ) -> Self {
        Self {
            id,
            task_id,
            workspace,
            root,
            state: TransactionState::Active,
            preview: None,
        }
    }

    /// Transaction identifier.
    pub fn id(&self) -> TransactionId {
        self.id
    }

    /// Current lifecycle state.
    pub fn state(&self) -> TransactionState {
        self.state
    }

    /// Returns the sealed preview, if available.
    pub fn preview(&self) -> Option<&Preview> {
        self.preview.as_ref()
    }

    /// Returns a path in the staged view for runtime integration.
    pub fn staged_path(&self, relative: &RelativePath) -> PathBuf {
        self.current_root().join(relative.as_path())
    }

    /// Applies structured file operations to the staged view.
    ///
    /// Execute and network intents are rejected before any operation is applied.
    /// The workspace itself is never modified by this method.
    ///
    /// # Errors
    ///
    /// Returns an error for a task mismatch, a non-active state, an unsupported
    /// intent, or a filesystem failure.
    pub fn apply_plan(&mut self, plan: &Plan) -> Result<()> {
        self.require_state("apply plan", TransactionState::Active)?;
        if plan.task_id != self.task_id {
            return Err(BrokerError::TaskMismatch);
        }
        for intent in &plan.intents {
            match intent {
                TypedIntent::Execute { .. } => {
                    return Err(BrokerError::UnsupportedIntent("execute"));
                }
                TypedIntent::NetworkRequest { .. } => {
                    return Err(BrokerError::UnsupportedIntent("network request"));
                }
                _ => {}
            }
        }
        for intent in &plan.intents {
            match intent {
                TypedIntent::WriteFile { path, contents } => {
                    let destination = self.staged_path(path);
                    fs::write(&destination, contents).map_err(|error| {
                        BrokerError::io("write staged file", &destination, error)
                    })?;
                }
                TypedIntent::RemoveFile { path } => {
                    let destination = self.staged_path(path);
                    fs::remove_file(&destination).map_err(|error| {
                        BrokerError::io("remove staged file", &destination, error)
                    })?;
                }
                TypedIntent::RenameFile { from, to } => {
                    let source = self.staged_path(from);
                    let destination = self.staged_path(to);
                    let metadata = fs::symlink_metadata(&source)
                        .map_err(|error| BrokerError::io("stat staged file", &source, error))?;
                    if !metadata.is_file() || metadata.file_type().is_symlink() {
                        return Err(BrokerError::UnsupportedFileType(source));
                    }
                    fs::rename(&source, &destination).map_err(|error| {
                        BrokerError::io("rename staged file", &destination, error)
                    })?;
                }
                TypedIntent::Execute { .. } | TypedIntent::NetworkRequest { .. } => {
                    return Err(BrokerError::UnsupportedIntent("external effect"));
                }
            }
        }
        Ok(())
    }

    /// Freezes the staged view and computes its immutable preview.
    ///
    /// # Errors
    ///
    /// Returns an error if the transaction is not active or contains
    /// unsupported filesystem objects.
    pub fn seal(&mut self) -> Result<&Preview> {
        self.require_state("seal", TransactionState::Active)?;
        let before = collect_versions(&self.base_root())?;
        let after = collect_versions(&self.current_root())?;
        let changes = collect_changes(before, after);
        self.preview = Some(Preview::new(self.id, changes));
        self.state = TransactionState::Sealed;
        self.preview.as_ref().ok_or(BrokerError::RecoveryRequired(
            "sealed transaction has no preview".to_string(),
        ))
    }

    /// Discards staged changes without modifying the workspace.
    ///
    /// # Errors
    ///
    /// Returns an error after publication or recovery has begun.
    pub fn abort(&mut self) -> Result<()> {
        match self.state {
            TransactionState::Active | TransactionState::Sealed => {
                self.state = TransactionState::Aborted;
                Ok(())
            }
            actual => Err(BrokerError::InvalidState {
                operation: "abort",
                actual,
            }),
        }
    }

    /// Publishes the sealed changes after checking the preview and workspace.
    ///
    /// This is a userspace, per-file publication protocol. It is not an atomic
    /// multi-file kernel transaction. A publication failure restores earlier
    /// changes when possible and reports whether recovery succeeded.
    ///
    /// # Errors
    ///
    /// Returns an error for a state or digest mismatch, external conflicts, or
    /// a publication failure.
    pub fn commit(&mut self, confirmed_digest: &str) -> Result<()> {
        self.commit_inner(confirmed_digest, None)
    }

    /// Restores the original versions of a committed transaction.
    ///
    /// A file changed after commit produces a conflict instead of being
    /// overwritten. Files are restored in reverse publication order.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid state, conflicts, or a recovery failure.
    pub fn rollback(&mut self) -> Result<()> {
        self.require_state("roll back", TransactionState::Committed)?;
        let preview = self.preview.clone().ok_or_else(|| {
            BrokerError::RecoveryRequired("committed transaction has no preview".to_string())
        })?;
        let conflicts = self.find_conflicts(&preview.changes, VersionSide::After)?;
        if !conflicts.is_empty() {
            return Err(BrokerError::Conflict(conflicts));
        }

        let mut restored = Vec::new();
        for change in preview.changes.iter().rev() {
            if let Err(error) = self.restore_before(change) {
                let recovery = self.restore_committed_versions(&restored);
                self.state = if recovery.is_ok() {
                    TransactionState::Committed
                } else {
                    TransactionState::RecoveryRequired
                };
                return Err(BrokerError::RecoveryRequired(format!(
                    "rollback of {} failed: {error}; committed view restored={}",
                    change.path,
                    recovery.is_ok()
                )));
            }
            restored.push(change);
        }
        self.state = TransactionState::RolledBack;
        Ok(())
    }

    /// Removes staging artifacts after abort or rollback.
    ///
    /// # Errors
    ///
    /// Returns an error for a non-terminal state or a filesystem failure.
    pub fn cleanup(self) -> Result<()> {
        match self.state {
            TransactionState::Aborted | TransactionState::RolledBack => {
                fs::remove_dir_all(&self.root).map_err(|error| {
                    BrokerError::io("remove transaction directory", &self.root, error)
                })?;
                Ok(())
            }
            actual => Err(BrokerError::InvalidState {
                operation: "clean up",
                actual,
            }),
        }
    }

    pub(crate) fn base_root(&self) -> PathBuf {
        self.root.join("base")
    }

    pub(crate) fn current_root(&self) -> PathBuf {
        self.root.join("current")
    }

    fn commit_inner(&mut self, confirmed_digest: &str, fault_at: Option<usize>) -> Result<()> {
        self.require_state("commit", TransactionState::Sealed)?;
        let preview = self.preview.clone().ok_or_else(|| {
            BrokerError::RecoveryRequired("sealed transaction has no preview".to_string())
        })?;
        if confirmed_digest != preview.digest {
            return Err(BrokerError::PreviewDigestMismatch);
        }
        let staged_versions = collect_versions(&self.current_root())?;
        let base_versions = collect_versions(&self.base_root())?;
        if collect_changes(base_versions, staged_versions) != preview.changes {
            return Err(BrokerError::PreviewDigestMismatch);
        }
        let conflicts = self.find_conflicts(&preview.changes, VersionSide::Before)?;
        if !conflicts.is_empty() {
            return Err(BrokerError::Conflict(conflicts));
        }

        let mut published = Vec::new();
        for (index, change) in preview.changes.iter().enumerate() {
            let result = match fault_at {
                Some(fault_index) if fault_index == index => Err(BrokerError::io(
                    "publish injected failure on",
                    change.path.as_path(),
                    io::Error::other("injected publication failure"),
                )),
                _ => self.publish_change(change, index),
            };
            if let Err(error) = result {
                let recovery = self.restore_original_versions(&published);
                let recovered = recovery.is_ok();
                self.state = if recovered {
                    TransactionState::Sealed
                } else {
                    TransactionState::RecoveryRequired
                };
                return Err(BrokerError::PublishFailed {
                    path: change.path.clone(),
                    message: error.to_string(),
                    recovered,
                });
            }
            published.push(change);
        }
        self.state = TransactionState::Committed;
        Ok(())
    }

    fn publish_change(&self, change: &Change, index: usize) -> Result<()> {
        let target = self.workspace.join(change.path.as_path());
        if change.kind == ChangeKind::Removed {
            fs::remove_file(&target)
                .map_err(|error| BrokerError::io("remove workspace file", &target, error))?;
            return Ok(());
        }
        let source = self.current_root().join(change.path.as_path());
        publish_regular_file(&source, &target, self.id, index, "publish")
    }

    fn restore_original_versions(&self, changes: &[&Change]) -> Result<()> {
        for change in changes.iter().rev() {
            self.restore_before(change)?;
        }
        Ok(())
    }

    fn restore_committed_versions(&self, changes: &[&Change]) -> Result<()> {
        for change in changes {
            self.restore_after(change)?;
        }
        Ok(())
    }

    fn restore_before(&self, change: &Change) -> Result<()> {
        self.restore_version(change, VersionSide::Before)
    }

    fn restore_after(&self, change: &Change) -> Result<()> {
        self.restore_version(change, VersionSide::After)
    }

    fn restore_version(&self, change: &Change, side: VersionSide) -> Result<()> {
        let target = self.workspace.join(change.path.as_path());
        let version = match side {
            VersionSide::Before => &change.before,
            VersionSide::After => &change.after,
        };
        if version.is_none() {
            match fs::remove_file(&target) {
                Ok(()) => return Ok(()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(error) => {
                    return Err(BrokerError::io("remove restored file", &target, error));
                }
            }
        }
        let source_root = match side {
            VersionSide::Before => self.base_root(),
            VersionSide::After => self.current_root(),
        };
        let source = source_root.join(change.path.as_path());
        publish_regular_file(&source, &target, self.id, 0, side.temp_prefix())
    }

    fn find_conflicts(&self, changes: &[Change], side: VersionSide) -> Result<Vec<RelativePath>> {
        let mut conflicts = Vec::new();
        for change in changes {
            let expected = match side {
                VersionSide::Before => &change.before,
                VersionSide::After => &change.after,
            };
            let path = self.workspace.join(change.path.as_path());
            match read_version(&path) {
                Ok(actual) if &actual == expected => {}
                Ok(_) | Err(BrokerError::UnsupportedFileType(_)) => {
                    conflicts.push(change.path.clone());
                }
                Err(error) => return Err(error),
            }
        }
        Ok(conflicts)
    }

    fn require_state(&self, operation: &'static str, expected: TransactionState) -> Result<()> {
        if self.state == expected {
            Ok(())
        } else {
            Err(BrokerError::InvalidState {
                operation,
                actual: self.state,
            })
        }
    }
}

#[derive(Clone, Copy)]
enum VersionSide {
    Before,
    After,
}

impl VersionSide {
    fn temp_prefix(self) -> &'static str {
        match self {
            Self::Before => "restore-original",
            Self::After => "restore-committed",
        }
    }
}

fn collect_changes(
    before: std::collections::BTreeMap<RelativePath, FileVersion>,
    after: std::collections::BTreeMap<RelativePath, FileVersion>,
) -> Vec<Change> {
    let mut changes = Vec::new();
    for (path, before_version) in &before {
        match after.get(path) {
            Some(after_version) if after_version != before_version => changes.push(Change {
                path: path.clone(),
                kind: ChangeKind::Modified,
                before: Some(before_version.clone()),
                after: Some(after_version.clone()),
            }),
            Some(_) => {}
            None => changes.push(Change {
                path: path.clone(),
                kind: ChangeKind::Removed,
                before: Some(before_version.clone()),
                after: None,
            }),
        }
    }
    for (path, after_version) in &after {
        if !before.contains_key(path) {
            changes.push(Change {
                path: path.clone(),
                kind: ChangeKind::Added,
                before: None,
                after: Some(after_version.clone()),
            });
        }
    }
    changes.sort_by(|left, right| left.path.cmp(&right.path));
    changes
}

fn publish_regular_file(
    source: &Path,
    target: &Path,
    transaction_id: TransactionId,
    index: usize,
    operation: &str,
) -> Result<()> {
    let parent = target.parent().ok_or_else(|| {
        BrokerError::validation("find parent directory for", target, "path has no parent")
    })?;
    let file_name = target.file_name().ok_or_else(|| {
        BrokerError::validation("find file name for", target, "path has no file name")
    })?;
    let temporary = parent.join(format!(
        ".agent-txn-{}-{operation}-{index}-{:?}",
        transaction_id.0,
        file_name.to_string_lossy()
    ));
    copy_regular_file(source, &temporary)?;
    if let Err(error) = fs::rename(&temporary, target) {
        drop(fs::remove_file(&temporary));
        return Err(BrokerError::io("publish file", target, error));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::Broker;

    static NEXT_FIXTURE_ID: AtomicU64 = AtomicU64::new(1);

    struct Fixture {
        root: PathBuf,
        workspace: PathBuf,
        staging: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let sequence = NEXT_FIXTURE_ID.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "agent-broker-test-{}-{sequence}",
                std::process::id()
            ));
            let workspace = root.join("workspace");
            let staging = root.join("staging");
            fs::create_dir_all(&workspace).unwrap();
            fs::create_dir_all(&staging).unwrap();
            Self {
                root,
                workspace,
                staging,
            }
        }

        fn transaction(&self) -> Transaction {
            let mut broker = Broker::new(&self.staging).unwrap();
            broker
                .create_transaction(TaskId(7), &self.workspace)
                .unwrap()
        }

        fn write_workspace(&self, path: &str, contents: &str) {
            fs::write(self.workspace.join(path), contents).unwrap();
        }

        fn read_workspace(&self, path: &str) -> String {
            fs::read_to_string(self.workspace.join(path)).unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            drop(fs::remove_dir_all(&self.root));
        }
    }

    fn write_plan(path: &str, contents: &str) -> Plan {
        Plan {
            task_id: TaskId(7),
            intents: vec![TypedIntent::WriteFile {
                path: RelativePath::new(path).unwrap(),
                contents: contents.as_bytes().to_vec(),
            }],
        }
    }

    #[test]
    fn preview_digest_covers_canonical_manifest() {
        let path = RelativePath::new("a.txt").unwrap();
        let changes = vec![Change {
            path,
            kind: ChangeKind::Added,
            before: None,
            after: read_version(Path::new("Cargo.toml")).unwrap(),
        }];
        let preview = Preview::new(TransactionId(1), changes);
        assert_eq!(
            preview.digest,
            encode_hex(&Sha256::digest(preview.manifest().as_bytes()))
        );
    }

    #[test]
    fn staged_changes_and_abort_leave_workspace_untouched() {
        let fixture = Fixture::new();
        fixture.write_workspace("a.txt", "original");
        let mut transaction = fixture.transaction();
        transaction
            .apply_plan(&write_plan("a.txt", "staged"))
            .unwrap();
        assert_eq!(fixture.read_workspace("a.txt"), "original");
        assert_eq!(
            fs::read_to_string(transaction.staged_path(&RelativePath::new("a.txt").unwrap()))
                .unwrap(),
            "staged"
        );

        transaction.seal().unwrap();
        transaction.abort().unwrap();
        assert_eq!(transaction.state(), TransactionState::Aborted);
        assert_eq!(fixture.read_workspace("a.txt"), "original");
        transaction.cleanup().unwrap();
    }

    #[test]
    fn sealed_transaction_rejects_changes_and_wrong_confirmation() {
        let fixture = Fixture::new();
        fixture.write_workspace("a.txt", "original");
        let mut transaction = fixture.transaction();
        transaction
            .apply_plan(&write_plan("a.txt", "staged"))
            .unwrap();
        let digest = transaction.seal().unwrap().digest.clone();

        assert!(matches!(
            transaction.apply_plan(&write_plan("a.txt", "later")),
            Err(BrokerError::InvalidState {
                actual: TransactionState::Sealed,
                ..
            })
        ));
        assert!(matches!(
            transaction.commit("wrong-preview"),
            Err(BrokerError::PreviewDigestMismatch)
        ));
        transaction.commit(&digest).unwrap();
        assert_eq!(fixture.read_workspace("a.txt"), "staged");
    }

    #[test]
    fn direct_staging_change_after_seal_invalidates_confirmation() {
        let fixture = Fixture::new();
        fixture.write_workspace("a.txt", "original");
        let mut transaction = fixture.transaction();
        transaction
            .apply_plan(&write_plan("a.txt", "staged"))
            .unwrap();
        let digest = transaction.seal().unwrap().digest.clone();
        fs::write(
            transaction.staged_path(&RelativePath::new("a.txt").unwrap()),
            "changed-after-preview",
        )
        .unwrap();

        assert!(matches!(
            transaction.commit(&digest),
            Err(BrokerError::PreviewDigestMismatch)
        ));
        assert_eq!(transaction.state(), TransactionState::Sealed);
        assert_eq!(fixture.read_workspace("a.txt"), "original");
    }

    #[test]
    fn commit_and_rollback_publish_and_restore_every_file() {
        let fixture = Fixture::new();
        fixture.write_workspace("a.txt", "old-a");
        fixture.write_workspace("b.txt", "old-b");
        let mut transaction = fixture.transaction();
        let plan = Plan {
            task_id: TaskId(7),
            intents: vec![
                TypedIntent::WriteFile {
                    path: RelativePath::new("a.txt").unwrap(),
                    contents: b"new-a".to_vec(),
                },
                TypedIntent::RemoveFile {
                    path: RelativePath::new("b.txt").unwrap(),
                },
                TypedIntent::WriteFile {
                    path: RelativePath::new("c.txt").unwrap(),
                    contents: b"new-c".to_vec(),
                },
            ],
        };
        transaction.apply_plan(&plan).unwrap();
        let preview = transaction.seal().unwrap().clone();
        assert_eq!(preview.changes.len(), 3);
        transaction.commit(&preview.digest).unwrap();
        assert_eq!(fixture.read_workspace("a.txt"), "new-a");
        assert!(!fixture.workspace.join("b.txt").exists());
        assert_eq!(fixture.read_workspace("c.txt"), "new-c");

        transaction.rollback().unwrap();
        assert_eq!(transaction.state(), TransactionState::RolledBack);
        assert_eq!(fixture.read_workspace("a.txt"), "old-a");
        assert_eq!(fixture.read_workspace("b.txt"), "old-b");
        assert!(!fixture.workspace.join("c.txt").exists());
        transaction.cleanup().unwrap();
    }

    #[test]
    fn rename_is_represented_as_remove_and_add() {
        let fixture = Fixture::new();
        fixture.write_workspace("before.txt", "contents");
        let mut transaction = fixture.transaction();
        let plan = Plan {
            task_id: TaskId(7),
            intents: vec![TypedIntent::RenameFile {
                from: RelativePath::new("before.txt").unwrap(),
                to: RelativePath::new("after.txt").unwrap(),
            }],
        };
        transaction.apply_plan(&plan).unwrap();
        let preview = transaction.seal().unwrap().clone();
        assert_eq!(
            preview
                .changes
                .iter()
                .map(|change| change.kind)
                .collect::<Vec<_>>(),
            vec![ChangeKind::Added, ChangeKind::Removed]
        );
        transaction.commit(&preview.digest).unwrap();
        assert_eq!(fixture.read_workspace("after.txt"), "contents");
        assert!(!fixture.workspace.join("before.txt").exists());
        transaction.rollback().unwrap();
        assert_eq!(fixture.read_workspace("before.txt"), "contents");
        assert!(!fixture.workspace.join("after.txt").exists());
    }

    #[test]
    fn external_change_before_commit_is_a_conflict() {
        let fixture = Fixture::new();
        fixture.write_workspace("a.txt", "original");
        let mut transaction = fixture.transaction();
        transaction
            .apply_plan(&write_plan("a.txt", "staged"))
            .unwrap();
        let digest = transaction.seal().unwrap().digest.clone();
        fixture.write_workspace("a.txt", "outside");

        assert!(matches!(
            transaction.commit(&digest),
            Err(BrokerError::Conflict(paths)) if paths.len() == 1
        ));
        assert_eq!(transaction.state(), TransactionState::Sealed);
        assert_eq!(fixture.read_workspace("a.txt"), "outside");
    }

    #[test]
    fn external_change_after_commit_blocks_rollback() {
        let fixture = Fixture::new();
        fixture.write_workspace("a.txt", "original");
        let mut transaction = fixture.transaction();
        transaction
            .apply_plan(&write_plan("a.txt", "staged"))
            .unwrap();
        let digest = transaction.seal().unwrap().digest.clone();
        transaction.commit(&digest).unwrap();
        fixture.write_workspace("a.txt", "outside");

        assert!(matches!(
            transaction.rollback(),
            Err(BrokerError::Conflict(paths)) if paths.len() == 1
        ));
        assert_eq!(transaction.state(), TransactionState::Committed);
        assert_eq!(fixture.read_workspace("a.txt"), "outside");
    }

    #[test]
    fn publication_failure_restores_already_published_files() {
        let fixture = Fixture::new();
        fixture.write_workspace("a.txt", "old-a");
        fixture.write_workspace("b.txt", "old-b");
        let mut transaction = fixture.transaction();
        let plan = Plan {
            task_id: TaskId(7),
            intents: vec![
                TypedIntent::WriteFile {
                    path: RelativePath::new("a.txt").unwrap(),
                    contents: b"new-a".to_vec(),
                },
                TypedIntent::WriteFile {
                    path: RelativePath::new("b.txt").unwrap(),
                    contents: b"new-b".to_vec(),
                },
            ],
        };
        transaction.apply_plan(&plan).unwrap();
        let digest = transaction.seal().unwrap().digest.clone();

        assert!(matches!(
            transaction.commit_inner(&digest, Some(1)),
            Err(BrokerError::PublishFailed {
                recovered: true,
                ..
            })
        ));
        assert_eq!(transaction.state(), TransactionState::Sealed);
        assert_eq!(fixture.read_workspace("a.txt"), "old-a");
        assert_eq!(fixture.read_workspace("b.txt"), "old-b");
        transaction.commit(&digest).unwrap();
        assert_eq!(fixture.read_workspace("a.txt"), "new-a");
        assert_eq!(fixture.read_workspace("b.txt"), "new-b");
    }

    #[test]
    fn external_effect_rejects_the_whole_plan_before_writing() {
        let fixture = Fixture::new();
        fixture.write_workspace("a.txt", "original");
        let mut transaction = fixture.transaction();
        let plan = Plan {
            task_id: TaskId(7),
            intents: vec![
                TypedIntent::WriteFile {
                    path: RelativePath::new("a.txt").unwrap(),
                    contents: b"changed".to_vec(),
                },
                TypedIntent::NetworkRequest {
                    endpoint: "10.0.0.5:443".to_string(),
                },
            ],
        };

        assert!(matches!(
            transaction.apply_plan(&plan),
            Err(BrokerError::UnsupportedIntent("network request"))
        ));
        assert_eq!(
            fs::read_to_string(transaction.staged_path(&RelativePath::new("a.txt").unwrap()))
                .unwrap(),
            "original"
        );
    }

    #[test]
    fn task_mismatch_does_not_modify_staging() {
        let fixture = Fixture::new();
        fixture.write_workspace("a.txt", "original");
        let mut transaction = fixture.transaction();
        let mut plan = write_plan("a.txt", "changed");
        plan.task_id = TaskId(8);
        assert!(matches!(
            transaction.apply_plan(&plan),
            Err(BrokerError::TaskMismatch)
        ));
        assert_eq!(
            fs::read_to_string(transaction.staged_path(&RelativePath::new("a.txt").unwrap()))
                .unwrap(),
            "original"
        );
    }

    #[test]
    fn workspace_symlinks_are_rejected_at_snapshot() {
        use std::os::unix::fs::symlink;

        let fixture = Fixture::new();
        fixture.write_workspace("target.txt", "contents");
        symlink("target.txt", fixture.workspace.join("link.txt")).unwrap();
        let mut broker = Broker::new(&fixture.staging).unwrap();
        assert!(matches!(
            broker.create_transaction(TaskId(7), &fixture.workspace),
            Err(BrokerError::UnsupportedFileType(_))
        ));
    }
}
