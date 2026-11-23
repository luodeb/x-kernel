// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read},
    os::unix::fs::PermissionsExt,
    path::Path,
};

use agent_contract::RelativePath;
use sha2::{Digest, Sha256};

use crate::{BrokerError, Result};

/// Content and permission identity of a regular file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileVersion {
    digest: String,
    length_bytes: u64,
    mode: u32,
}

impl FileVersion {
    /// SHA-256 of the file contents.
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// File length in bytes.
    pub fn length_bytes(&self) -> u64 {
        self.length_bytes
    }

    /// Unix permission bits.
    pub fn mode(&self) -> u32 {
        self.mode
    }
}

pub(crate) fn collect_versions(root: &Path) -> Result<BTreeMap<RelativePath, FileVersion>> {
    let mut versions = BTreeMap::new();
    collect_directory_versions(root, root, &mut versions)?;
    Ok(versions)
}

pub(crate) fn read_version(path: &Path) -> Result<Option<FileVersion>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(BrokerError::io("stat", path, error)),
    };
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(BrokerError::UnsupportedFileType(path.to_path_buf()));
    }
    let mut file = fs::File::open(path).map_err(|error| BrokerError::io("open", path, error))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = file
            .read(&mut buffer)
            .map_err(|error| BrokerError::io("read", path, error))?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(Some(FileVersion {
        digest: encode_hex(&hasher.finalize()),
        length_bytes: metadata.len(),
        mode: metadata.permissions().mode(),
    }))
}

pub(crate) fn copy_tree(source: &Path, destination: &Path) -> Result<()> {
    copy_directory(source, source, destination)
}

pub(crate) fn copy_regular_file(source: &Path, destination: &Path) -> Result<()> {
    fs::copy(source, destination).map_err(|error| BrokerError::io("copy", source, error))?;
    let permissions = fs::metadata(source)
        .map_err(|error| BrokerError::io("stat", source, error))?
        .permissions();
    fs::set_permissions(destination, permissions)
        .map_err(|error| BrokerError::io("set permissions on", destination, error))?;
    Ok(())
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    encoded
}

fn collect_directory_versions(
    root: &Path,
    directory: &Path,
    versions: &mut BTreeMap<RelativePath, FileVersion>,
) -> Result<()> {
    for entry in sorted_entries(directory)? {
        let path = entry.path();
        let metadata =
            fs::symlink_metadata(&path).map_err(|error| BrokerError::io("stat", &path, error))?;
        if metadata.file_type().is_symlink() {
            return Err(BrokerError::UnsupportedFileType(path));
        }
        if metadata.is_dir() {
            collect_directory_versions(root, &path, versions)?;
        } else if metadata.is_file() {
            let relative = path.strip_prefix(root).map_err(|error| {
                BrokerError::validation("compute relative path for", &path, error.to_string())
            })?;
            let relative = RelativePath::new(relative).map_err(|error| {
                BrokerError::validation("validate relative path for", &path, error.to_string())
            })?;
            let version = read_version(&path)?.ok_or_else(|| {
                BrokerError::io(
                    "read disappeared file",
                    &path,
                    io::Error::new(io::ErrorKind::NotFound, "file disappeared"),
                )
            })?;
            versions.insert(relative, version);
        } else {
            return Err(BrokerError::UnsupportedFileType(path));
        }
    }
    Ok(())
}

fn copy_directory(root: &Path, directory: &Path, destination_root: &Path) -> Result<()> {
    for entry in sorted_entries(directory)? {
        let source = entry.path();
        let relative = source.strip_prefix(root).map_err(|error| {
            BrokerError::validation("compute relative path for", &source, error.to_string())
        })?;
        let destination = destination_root.join(relative);
        let metadata = fs::symlink_metadata(&source)
            .map_err(|error| BrokerError::io("stat", &source, error))?;
        if metadata.file_type().is_symlink() {
            return Err(BrokerError::UnsupportedFileType(source));
        }
        if metadata.is_dir() {
            fs::create_dir(&destination)
                .map_err(|error| BrokerError::io("create directory", &destination, error))?;
            copy_directory(root, &source, destination_root)?;
        } else if metadata.is_file() {
            copy_regular_file(&source, &destination)?;
        } else {
            return Err(BrokerError::UnsupportedFileType(source));
        }
    }
    Ok(())
}

fn sorted_entries(directory: &Path) -> Result<Vec<fs::DirEntry>> {
    let entries = fs::read_dir(directory)
        .map_err(|error| BrokerError::io("read directory", directory, error))?;
    let mut sorted = Vec::new();
    for entry in entries {
        sorted.push(
            entry.map_err(|error| BrokerError::io("read directory entry", directory, error))?,
        );
    }
    sorted.sort_by_key(fs::DirEntry::file_name);
    Ok(sorted)
}
