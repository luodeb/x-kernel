// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

//! Typed intents shared by agent runtimes and transaction brokers.

use std::{
    error::Error,
    fmt,
    path::{Component, Path, PathBuf},
};

/// Stable identifier of an agent task within a broker session.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct TaskId(pub u64);

/// Stable identifier of a transaction within a broker session.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct TransactionId(pub u64);

/// Lifecycle of a userspace transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransactionState {
    /// The staged view accepts changes.
    Active,
    /// The staged view and its preview are immutable.
    Sealed,
    /// Changes were published to the workspace and can be rolled back.
    Committed,
    /// Staged changes were discarded without publishing them.
    Aborted,
    /// A committed transaction was restored to its original state.
    RolledBack,
    /// An operation failed and automatic recovery also failed.
    RecoveryRequired,
}

impl fmt::Display for TransactionState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Active => "active",
            Self::Sealed => "sealed",
            Self::Committed => "committed",
            Self::Aborted => "aborted",
            Self::RolledBack => "rolled-back",
            Self::RecoveryRequired => "recovery-required",
        };
        formatter.write_str(name)
    }
}

/// A normalized relative path accepted by the broker contract.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct RelativePath(PathBuf);

impl RelativePath {
    /// Validates a UTF-8 relative path without `.` or `..` components.
    ///
    /// # Errors
    ///
    /// Returns [`PathError`] for absolute, empty, traversing, non-UTF-8, or
    /// control-character-containing paths.
    pub fn new(path: impl AsRef<Path>) -> Result<Self, PathError> {
        let path = path.as_ref();
        if path.as_os_str().is_empty() {
            return Err(PathError::Empty);
        }
        let mut normalized = PathBuf::new();
        for component in path.components() {
            match component {
                Component::Normal(name) => {
                    let text = name.to_str().ok_or(PathError::NotUtf8)?;
                    if text.chars().any(char::is_control) {
                        return Err(PathError::ControlCharacter);
                    }
                    normalized.push(name);
                }
                Component::CurDir => return Err(PathError::NonCanonical),
                Component::ParentDir => return Err(PathError::Traversal),
                Component::RootDir | Component::Prefix(_) => return Err(PathError::Absolute),
            }
        }
        Ok(Self(normalized))
    }

    /// Returns the validated path.
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    /// Returns the validated UTF-8 representation.
    pub fn as_str(&self) -> &str {
        self.0.to_str().unwrap_or("")
    }
}

impl fmt::Display for RelativePath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Reason a path was rejected at the contract boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PathError {
    /// The path contains no component.
    Empty,
    /// The path is absolute.
    Absolute,
    /// The path contains `..`.
    Traversal,
    /// The path contains `.` or another non-canonical component.
    NonCanonical,
    /// A path component is not UTF-8.
    NotUtf8,
    /// A path component contains a control character.
    ControlCharacter,
}

impl fmt::Display for PathError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Empty => "path is empty",
            Self::Absolute => "path must be relative",
            Self::Traversal => "path traversal is not allowed",
            Self::NonCanonical => "path must not contain '.' components",
            Self::NotUtf8 => "path must be UTF-8",
            Self::ControlCharacter => "path must not contain control characters",
        };
        formatter.write_str(message)
    }
}

impl Error for PathError {}

/// A structured request produced by an agent runtime.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TypedIntent {
    /// Creates or replaces a regular file in the staged view.
    WriteFile {
        /// Workspace-relative destination.
        path: RelativePath,
        /// Complete replacement contents.
        contents: Vec<u8>,
    },
    /// Removes a regular file from the staged view.
    RemoveFile {
        /// Workspace-relative destination.
        path: RelativePath,
    },
    /// Renames a regular file within the staged view.
    RenameFile {
        /// Existing workspace-relative path.
        from: RelativePath,
        /// New workspace-relative path.
        to: RelativePath,
    },
    /// Requests execution outside the file-only transaction MVP.
    Execute {
        /// Requested program.
        program: String,
        /// Requested arguments.
        arguments: Vec<String>,
    },
    /// Requests an irreversible network effect.
    NetworkRequest {
        /// Requested endpoint.
        endpoint: String,
    },
}

/// A validated batch of intents belonging to one task.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Plan {
    /// Task that produced the plan.
    pub task_id: TaskId,
    /// Ordered operations requested by the task.
    pub intents: Vec<TypedIntent>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_path_accepts_normal_components() {
        let path = RelativePath::new("src/main.rs").unwrap();
        assert_eq!(path.as_str(), "src/main.rs");
    }

    #[test]
    fn relative_path_rejects_escape_and_absolute_paths() {
        assert_eq!(RelativePath::new("../secret"), Err(PathError::Traversal));
        assert_eq!(RelativePath::new("/etc/passwd"), Err(PathError::Absolute));
        assert_eq!(RelativePath::new("./src"), Err(PathError::NonCanonical));
        assert_eq!(RelativePath::new(""), Err(PathError::Empty));
    }

    #[test]
    fn relative_path_rejects_ambiguous_text_manifest_entries() {
        assert_eq!(
            RelativePath::new("src/bad\nname"),
            Err(PathError::ControlCharacter)
        );
    }
}
