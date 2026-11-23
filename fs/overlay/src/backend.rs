// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};

use kcred::Cred;
use kerrno::{KError, KResult};
use ksync::Mutex;
use ktxn::{Preview, TxnCommitBackend};
use kvfs::{DeviceId, Filename, Mount, NodePermission, NodeType, Path, SuperBlock, Umode};
use memfs::MemoryFs;
use sha2::{Digest, Sha256};

use crate::snapshot::{
    Version, collect_versions, copy_file_contents, copy_tree, resolve, resolve_optional,
};

pub(crate) struct Overlay {
    lower: Path,
    base: Path,
    current: Path,
    current_super_block: Arc<SuperBlock>,
    cred: Arc<Cred>,
    changes: Mutex<Option<Arc<ChangeSet>>>,
}

impl Overlay {
    pub(crate) fn new(lower: Path, cred: Arc<Cred>) -> KResult<Arc<Self>> {
        if !lower.is_dir() {
            return Err(KError::NotADirectory);
        }
        let base_mount = Mount::new_root(&MemoryFs::new()?);
        let current_mount = Mount::new_root(&MemoryFs::new()?);
        let base = base_mount.root_path();
        let current = current_mount.root_path();
        copy_tree(&lower, &base, &cred)?;
        copy_tree(&lower, &current, &cred)?;
        let current_super_block = current_mount.super_block().clone();
        Ok(Arc::new(Self {
            lower,
            base,
            current,
            current_super_block,
            cred,
            changes: Mutex::new(None),
        }))
    }

    pub(crate) fn current_super_block(&self) -> &Arc<SuperBlock> {
        &self.current_super_block
    }

    fn change_set(&self) -> KResult<Arc<ChangeSet>> {
        self.changes.lock().clone().ok_or(KError::InvalidInput)
    }

    fn check_conflicts(&self, changes: &ChangeSet, side: VersionSide) -> KResult<()> {
        for change in &changes.entries {
            let expected = side.select(change);
            let actual = resolve_optional(&self.lower, &change.path, &self.cred)?
                .map(|path| Version::read(&path, &self.cred))
                .transpose();
            match actual {
                Ok(actual) if actual.as_ref() == expected.as_ref() => {}
                Ok(_) | Err(KError::OperationNotSupported) => {
                    return Err(KError::ResourceBusy);
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn apply_ordered(&self, changes: &ChangeSet, side: VersionSide) -> KResult<()> {
        let ordered = changes.ordered(side);
        let mut applied = Vec::new();
        for change in ordered {
            if let Err(error) = self.apply_change(change, side) {
                self.apply_change(change, side.opposite())?;
                for previous in applied.into_iter().rev() {
                    self.apply_change(previous, side.opposite())?;
                }
                return Err(error);
            }
            applied.push(change);
        }
        Ok(())
    }

    fn apply_change(&self, change: &Change, side: VersionSide) -> KResult<()> {
        let Some(version) = side.select(change) else {
            return self.remove_change(change, side.opposite());
        };
        let source_root = side.source_root(self);
        let source = resolve(source_root, &change.path, &self.cred)?;
        let target = resolve_optional(&self.lower, &change.path, &self.cred)?;
        match version.node_type {
            NodeType::Directory => {
                let target = match target {
                    Some(target) => target,
                    None => Filename::new(change.path.as_str()).mkdir_at(
                        &self.lower,
                        &self.lower,
                        version.mode,
                        NodePermission::empty(),
                        &self.cred,
                    )?,
                };
                target.chown(Some(version.uid), Some(version.gid), &self.cred)?;
                target.chmod(version.mode, &self.cred)
            }
            NodeType::RegularFile => {
                let target = match target {
                    Some(target) => target,
                    None => Filename::new(change.path.as_str()).mknod_at(
                        &self.lower,
                        &self.lower,
                        Umode::new(NodeType::RegularFile, version.mode),
                        DeviceId::default(),
                        NodePermission::empty(),
                        &self.cred,
                    )?,
                };
                copy_file_contents(&source, &target, &self.cred)?;
                target.chown(Some(version.uid), Some(version.gid), &self.cred)?;
                target.chmod(version.mode, &self.cred)
            }
            _ => Err(KError::OperationNotSupported),
        }
    }

    fn remove_change(&self, change: &Change, previous: VersionSide) -> KResult<()> {
        let previous = previous
            .select(change)
            .as_ref()
            .ok_or(KError::InvalidInput)?;
        match previous.node_type {
            NodeType::Directory => {
                Filename::new(change.path.as_str()).rmdir_at(&self.lower, &self.lower, &self.cred)
            }
            NodeType::RegularFile => {
                Filename::new(change.path.as_str()).unlink_at(&self.lower, &self.lower, &self.cred)
            }
            _ => Err(KError::OperationNotSupported),
        }
    }
}

impl TxnCommitBackend for Overlay {
    fn seal(&self) -> KResult<Preview> {
        self.current_super_block.mark_read_only();
        let result = (|| {
            let _writers = self.current_super_block.quiesce_writes();
            let before = collect_versions(&self.base, &self.cred)?;
            let after = collect_versions(&self.current, &self.cred)?;
            let changes = Arc::new(ChangeSet::new(before, after));
            let digest: [u8; 32] = Sha256::digest(changes.manifest().as_bytes()).into();
            *self.changes.lock() = Some(changes.clone());
            Ok(Preview {
                manifest_sha256: digest,
                change_count: changes.entries.len() as u32,
                generation: 1,
            })
        })();
        if result.is_err() {
            self.current_super_block.clear_read_only();
        }
        result
    }

    fn commit(&self, _preview: &Preview) -> KResult<()> {
        let changes = self.change_set()?;
        let before = collect_versions(&self.base, &self.cred)?;
        let current = collect_versions(&self.current, &self.cred)?;
        if ChangeSet::new(before, current) != changes.as_ref().clone() {
            return Err(KError::InvalidInput);
        }
        self.check_conflicts(&changes, VersionSide::Before)?;
        self.apply_ordered(&changes, VersionSide::After)
    }

    fn abort(&self) -> KResult<()> {
        Ok(())
    }

    fn rollback(&self, _preview: &Preview) -> KResult<()> {
        let changes = self.change_set()?;
        self.check_conflicts(&changes, VersionSide::After)?;
        let ordered = changes.ordered(VersionSide::After);
        for change in ordered.into_iter().rev() {
            self.apply_change(change, VersionSide::Before)?;
        }
        Ok(())
    }

    fn diff_manifest(&self) -> KResult<String> {
        Ok(self.change_set()?.manifest())
    }

    fn logical_path(&self, path: &Path) -> KResult<Option<Path>> {
        if !Arc::ptr_eq(path.mount().super_block(), &self.current_super_block) {
            return Ok(None);
        }
        let staged = path.absolute_path()?.to_string();
        let lower_root = self.lower.absolute_path()?.to_string();
        let lower_prefix = if lower_root == "/" {
            lower_root.clone()
        } else {
            format!("{lower_root}/")
        };
        let relative = if staged == lower_root {
            String::new()
        } else if let Some(relative) = staged.strip_prefix(&lower_prefix) {
            String::from(relative)
        } else {
            staged.trim_start_matches('/').to_string()
        };
        let mut logical = self.lower.clone();
        let mut synthetic = false;
        for component in relative
            .split('/')
            .filter(|component| !component.is_empty())
        {
            if !synthetic {
                match logical.child(component) {
                    Ok(child) => {
                        logical = child;
                        continue;
                    }
                    Err(KError::NotFound) => synthetic = true,
                    Err(error) => return Err(error),
                }
            }
            let dentry =
                kvfs::Dentry::new_negative(Some(logical.dentry().clone()), String::from(component));
            logical = Path::new(logical.mount().clone(), dentry);
        }
        Ok(Some(logical))
    }
}

#[derive(Clone, Copy)]
enum VersionSide {
    Before,
    After,
}

impl VersionSide {
    fn select(self, change: &Change) -> &Option<Version> {
        match self {
            Self::Before => &change.before,
            Self::After => &change.after,
        }
    }

    fn opposite(self) -> Self {
        match self {
            Self::Before => Self::After,
            Self::After => Self::Before,
        }
    }

    fn source_root(self, overlay: &Overlay) -> &Path {
        match self {
            Self::Before => &overlay.base,
            Self::After => &overlay.current,
        }
    }
}

#[derive(Clone, Eq, PartialEq)]
struct ChangeSet {
    entries: Vec<Change>,
}

impl ChangeSet {
    fn new(before: BTreeMap<String, Version>, after: BTreeMap<String, Version>) -> Self {
        let mut entries = Vec::new();
        for (path, before_version) in &before {
            match after.get(path) {
                Some(after_version) if after_version != before_version => entries.push(Change {
                    path: path.clone(),
                    before: Some(before_version.clone()),
                    after: Some(after_version.clone()),
                }),
                Some(_) => {}
                None => entries.push(Change {
                    path: path.clone(),
                    before: Some(before_version.clone()),
                    after: None,
                }),
            }
        }
        for (path, after_version) in &after {
            if !before.contains_key(path) {
                entries.push(Change {
                    path: path.clone(),
                    before: None,
                    after: Some(after_version.clone()),
                });
            }
        }
        entries.sort_by(|left, right| left.path.cmp(&right.path));
        Self { entries }
    }

    fn manifest(&self) -> String {
        let mut output = String::new();
        for change in &self.entries {
            output.push_str(&change.path);
            output.push(' ');
            push_version(&mut output, &change.before);
            output.push(' ');
            push_version(&mut output, &change.after);
            output.push('\n');
        }
        output
    }

    fn ordered(&self, side: VersionSide) -> Vec<&Change> {
        let mut ordered: Vec<_> = self.entries.iter().collect();
        ordered.sort_by_key(|change| {
            let target = side.select(change);
            let depth = change.path.matches('/').count();
            match target {
                None => (0, usize::MAX - depth),
                Some(version)
                    if version.node_type == NodeType::Directory
                        && side.opposite().select(change).is_none() =>
                {
                    (1, depth)
                }
                _ => (2, depth),
            }
        });
        ordered
    }
}

#[derive(Clone, Eq, PartialEq)]
struct Change {
    path: String,
    before: Option<Version>,
    after: Option<Version>,
}

fn push_version(output: &mut String, version: &Option<Version>) {
    let Some(version) = version else {
        output.push('-');
        return;
    };
    output.push_str(match version.node_type {
        NodeType::Directory => "d:",
        NodeType::RegularFile => "f:",
        _ => "x:",
    });
    for byte in version.sha256 {
        output.push_str(&format!("{byte:02x}"));
    }
    output.push_str(&format!(
        ":{:o}:{}:{}",
        version.mode.bits(),
        version.uid,
        version.gid
    ));
}
