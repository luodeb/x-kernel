// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

use std::{fmt, io, path::PathBuf};

use agent_contract::{RelativePath, TransactionState};

/// Error returned by the userspace broker.
#[derive(Debug)]
pub enum BrokerError {
    /// An operation reached the broker in the wrong state.
    InvalidState {
        /// Attempted operation.
        operation: &'static str,
        /// Actual transaction state.
        actual: TransactionState,
    },
    /// A plan belongs to a different task.
    TaskMismatch,
    /// The confirmation does not match the sealed preview.
    PreviewDigestMismatch,
    /// The workspace changed outside the transaction.
    Conflict(Vec<RelativePath>),
    /// The intent is deliberately outside the file-only MVP.
    UnsupportedIntent(&'static str),
    /// A filesystem object cannot be represented by this MVP.
    UnsupportedFileType(PathBuf),
    /// A staging directory would be recursively included in its workspace.
    StagingDirectoryInsideWorkspace,
    /// A path or filesystem object violates the transaction contract.
    Validation {
        /// Attempted validation.
        action: &'static str,
        /// Object being validated.
        path: PathBuf,
        /// Validation failure.
        message: String,
    },
    /// A filesystem operation failed.
    Io {
        /// Attempted operation.
        action: &'static str,
        /// Object being accessed.
        path: PathBuf,
        /// Operating-system error.
        source: io::Error,
    },
    /// Publishing failed; `recovered` reports whether the original state was restored.
    PublishFailed {
        /// Change that could not be published.
        path: RelativePath,
        /// Original failure.
        message: String,
        /// Whether all earlier changes were restored.
        recovered: bool,
    },
    /// Rollback failed and the transaction requires external recovery.
    RecoveryRequired(String),
}

impl BrokerError {
    pub(crate) fn io(action: &'static str, path: impl Into<PathBuf>, source: io::Error) -> Self {
        Self::Io {
            action,
            path: path.into(),
            source,
        }
    }

    pub(crate) fn validation(
        action: &'static str,
        path: impl Into<PathBuf>,
        message: impl Into<String>,
    ) -> Self {
        Self::Validation {
            action,
            path: path.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for BrokerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidState { operation, actual } => {
                write!(
                    formatter,
                    "cannot {operation} while transaction is {actual}"
                )
            }
            Self::TaskMismatch => formatter.write_str("plan belongs to a different task"),
            Self::PreviewDigestMismatch => {
                formatter.write_str("confirmed preview does not match the sealed preview")
            }
            Self::Conflict(paths) => {
                formatter.write_str("workspace conflicts detected:")?;
                for path in paths {
                    write!(formatter, " {path}")?;
                }
                Ok(())
            }
            Self::UnsupportedIntent(name) => {
                write!(formatter, "{name} requires an external-effect policy")
            }
            Self::UnsupportedFileType(path) => {
                write!(
                    formatter,
                    "unsupported filesystem object: {}",
                    path.display()
                )
            }
            Self::StagingDirectoryInsideWorkspace => {
                formatter.write_str("staging directory must be outside the workspace")
            }
            Self::Validation {
                action,
                path,
                message,
            } => {
                write!(
                    formatter,
                    "failed to {action} {}: {message}",
                    path.display()
                )
            }
            Self::Io {
                action,
                path,
                source,
            } => {
                write!(formatter, "failed to {action} {}: {source}", path.display())
            }
            Self::PublishFailed {
                path,
                message,
                recovered,
            } => write!(
                formatter,
                "failed to publish {path}: {message}; original state recovered={recovered}"
            ),
            Self::RecoveryRequired(message) => {
                write!(
                    formatter,
                    "transaction requires external recovery: {message}"
                )
            }
        }
    }
}

impl std::error::Error for BrokerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Broker result type.
pub type Result<T> = std::result::Result<T, BrokerError>;
