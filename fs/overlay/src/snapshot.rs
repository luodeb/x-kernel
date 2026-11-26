// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

use alloc::{collections::BTreeMap, string::String, sync::Arc, vec::Vec};

use kcred::Cred;
use kerrno::{KError, KResult};
use kvfs::{
    DirContext, Filename, LookupFlags, LookupIntent, NodePermission, NodeType, Path, VfsFile,
    dentry_open,
};
use linux_raw_sys::general::{O_RDONLY, O_WRONLY};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug)]
pub(crate) struct Version {
    pub(crate) node_type: NodeType,
    pub(crate) mode: NodePermission,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) length_bytes: u64,
    pub(crate) sha256: [u8; 32],
}

impl PartialEq for Version {
    fn eq(&self, other: &Self) -> bool {
        self.node_type == other.node_type
            && self.mode.bits() == other.mode.bits()
            && self.uid == other.uid
            && self.gid == other.gid
            && self.length_bytes == other.length_bytes
            && self.sha256 == other.sha256
    }
}

impl Eq for Version {}

impl Version {
    pub(crate) fn read(path: &Path, cred: &Arc<Cred>) -> KResult<Self> {
        let metadata = path.metadata();
        let node_type = metadata.mode.node_type();
        // A directory's reported size is filesystem-specific (memfs reports its
        // entry count, ext4 its block allocation), so it cannot be compared
        // between the memfs snapshots and the lower workspace. Its contents are
        // already versioned through the entries beneath it.
        let (sha256, length_bytes) = match node_type {
            NodeType::Directory => ([0; 32], 0),
            NodeType::RegularFile => (hash_file(path, cred)?, metadata.size),
            _ => return Err(KError::OperationNotSupported),
        };
        Ok(Self {
            node_type,
            mode: metadata.mode.permission(),
            uid: metadata.uid,
            gid: metadata.gid,
            length_bytes,
            sha256,
        })
    }
}

pub(crate) fn copy_tree(source: &Path, destination: &Path, cred: &Arc<Cred>) -> KResult<()> {
    for (name, node_type) in directory_entries(source, cred)? {
        let source_child = source.child(&name)?;
        match node_type {
            NodeType::Directory => {
                let metadata = source_child.metadata();
                let destination_child =
                    destination.mkdir(&name, metadata.mode.permission(), cred)?;
                copy_tree(&source_child, &destination_child, cred)?;
                destination_child.chown(Some(metadata.uid), Some(metadata.gid), cred)?;
                destination_child.chmod(metadata.mode.permission(), cred)?;
            }
            NodeType::RegularFile => {
                let metadata = source_child.metadata();
                let destination_child =
                    destination.create(&name, metadata.mode.permission(), cred)?;
                copy_file_contents(&source_child, &destination_child, cred)?;
                destination_child.chown(Some(metadata.uid), Some(metadata.gid), cred)?;
                destination_child.chmod(metadata.mode.permission(), cred)?;
            }
            _ => return Err(KError::OperationNotSupported),
        }
    }
    Ok(())
}

pub(crate) fn collect_versions(
    root: &Path,
    cred: &Arc<Cred>,
) -> KResult<BTreeMap<String, Version>> {
    let mut versions = BTreeMap::new();
    collect_directory_versions(root, String::new(), cred, &mut versions)?;
    Ok(versions)
}

pub(crate) fn resolve(root: &Path, path: &str, cred: &Arc<Cred>) -> KResult<Path> {
    Filename::new(path).lookup_at(root, root, LookupIntent::Stat, LookupFlags::empty(), cred)
}

pub(crate) fn resolve_optional(root: &Path, path: &str, cred: &Arc<Cred>) -> KResult<Option<Path>> {
    match resolve(root, path, cred) {
        Ok(path) => Ok(Some(path)),
        Err(KError::NotFound) => Ok(None),
        Err(error) => Err(error),
    }
}

pub(crate) fn copy_file_contents(
    source: &Path,
    destination: &Path,
    cred: &Arc<Cred>,
) -> KResult<()> {
    let input = dentry_open(source.clone(), O_RDONLY, cred.clone())?;
    let output = dentry_open(destination.clone(), O_WRONLY, cred.clone())?;
    output.truncate(0)?;
    let mut buffer = [0_u8; 64 * 1024];
    let mut position = 0_u64;
    loop {
        let count = input.read_from(&mut buffer, &mut position)?;
        if count == 0 {
            break;
        }
        write_all(&output, &buffer[..count])?;
    }
    Ok(())
}

fn collect_directory_versions(
    directory: &Path,
    prefix: String,
    cred: &Arc<Cred>,
    versions: &mut BTreeMap<String, Version>,
) -> KResult<()> {
    for (name, node_type) in directory_entries(directory, cred)? {
        let child = directory.child(&name)?;
        let path = alloc::format!("{prefix}/{name}");
        if !prefix.is_empty() || !path.is_empty() {
            versions.insert(path.clone(), Version::read(&child, cred)?);
        }
        if node_type == NodeType::Directory {
            collect_directory_versions(&child, path, cred, versions)?;
        }
    }
    Ok(())
}

fn directory_entries(directory: &Path, cred: &Arc<Cred>) -> KResult<Vec<(String, NodeType)>> {
    let file = dentry_open(directory.clone(), O_RDONLY, cred.clone())?;
    let mut entries = Vec::new();
    let mut sink = |name: &str, _, node_type, _| {
        if name != "." && name != ".." {
            entries.push((String::from(name), node_type));
        }
        true
    };
    let mut context = DirContext::new(0, &mut sink);
    file.iterate_dir(&mut context)?;
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(entries)
}

fn hash_file(path: &Path, cred: &Arc<Cred>) -> KResult<[u8; 32]> {
    let file = dentry_open(path.clone(), O_RDONLY, cred.clone())?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    let mut position = 0_u64;
    loop {
        let count = file.read_from(&mut buffer, &mut position)?;
        if count == 0 {
            return Ok(hasher.finalize().into());
        }
        hasher.update(&buffer[..count]);
    }
}

fn write_all(file: &VfsFile, mut buffer: &[u8]) -> KResult<()> {
    while !buffer.is_empty() {
        let count = file.write(buffer)?;
        if count == 0 {
            return Err(KError::WriteZero);
        }
        buffer = &buffer[count..];
    }
    Ok(())
}
