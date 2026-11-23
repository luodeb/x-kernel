// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

use std::{
    fs,
    path::{Path, PathBuf},
};

use agent_contract::{TaskId, TransactionId};

use crate::{BrokerError, Result, Transaction, snapshot::copy_tree};

/// Factory and owner of userspace transaction staging areas.
pub struct Broker {
    staging_root: PathBuf,
    next_transaction_id: u64,
}

impl Broker {
    /// Creates a broker rooted at a staging directory outside managed workspaces.
    ///
    /// # Errors
    ///
    /// Returns an error if the staging directory cannot be created or resolved.
    pub fn new(staging_root: impl AsRef<Path>) -> Result<Self> {
        let staging_root = staging_root.as_ref();
        fs::create_dir_all(staging_root)
            .map_err(|error| BrokerError::io("create staging directory", staging_root, error))?;
        let staging_root = fs::canonicalize(staging_root)
            .map_err(|error| BrokerError::io("resolve staging directory", staging_root, error))?;
        Ok(Self {
            staging_root,
            next_transaction_id: 1,
        })
    }

    /// Snapshots a workspace and creates an active transaction.
    ///
    /// Symlinks and special files are rejected. Empty directories are retained
    /// in staging but are not part of the file-change preview.
    ///
    /// # Errors
    ///
    /// Returns an error if the workspace cannot be snapshotted, the staging
    /// directory lies inside the workspace, or transaction storage cannot be created.
    pub fn create_transaction(
        &mut self,
        task_id: TaskId,
        workspace: impl AsRef<Path>,
    ) -> Result<Transaction> {
        let workspace = workspace.as_ref();
        let workspace = fs::canonicalize(workspace)
            .map_err(|error| BrokerError::io("resolve workspace", workspace, error))?;
        if !workspace.is_dir() {
            return Err(BrokerError::UnsupportedFileType(workspace));
        }
        if self.staging_root.starts_with(&workspace) {
            return Err(BrokerError::StagingDirectoryInsideWorkspace);
        }

        let id = TransactionId(self.next_transaction_id);
        self.next_transaction_id = self.next_transaction_id.checked_add(1).ok_or_else(|| {
            BrokerError::RecoveryRequired("transaction identifier space exhausted".to_string())
        })?;
        let root = self.staging_root.join(format!("transaction-{}", id.0));
        fs::create_dir(&root)
            .map_err(|error| BrokerError::io("create transaction directory", &root, error))?;
        let base = root.join("base");
        let current = root.join("current");
        fs::create_dir(&base)
            .map_err(|error| BrokerError::io("create base snapshot", &base, error))?;
        fs::create_dir(&current)
            .map_err(|error| BrokerError::io("create staged snapshot", &current, error))?;
        copy_tree(&workspace, &base)?;
        copy_tree(&workspace, &current)?;
        Ok(Transaction::new(id, task_id, workspace, root))
    }
}
