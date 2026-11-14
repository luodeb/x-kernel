// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

//! Open-time access policy.
//!
//! The VFS knows which object an open resolved to; it does not know what the
//! caller is allowed to touch. Enforcement therefore has to be inverted the same
//! way the device-access policy is: kvfs exports a hook, and the crate that owns
//! the authority model registers an implementation.
//!
//! The hook is called with the **resolved** [`Path`], never with the caller's
//! argument, so a policy can decide on the object itself rather than on the name
//! that happened to reach it.

use alloc::sync::Arc;

use bitflags::bitflags;
use kerrno::KResult;
use ksync::static_lock;

use crate::{FMode, OpenFlags, Path, VfsFileBuilder};

bitflags! {
    /// Access kinds an open can request.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct OpenAccess: u8 {
        /// The caller intends to read the object.
        const READ = 1 << 0;
        /// The caller intends to write the object.
        const WRITE = 1 << 1;
    }
}

impl OpenAccess {
    /// Derives the requested access from an open's file mode.
    pub(crate) const fn from_mode(mode: FMode) -> Self {
        let mut access = Self::empty();
        if mode.contains(FMode::READ) {
            access = access.union(Self::READ);
        }
        if mode.contains(FMode::WRITE) {
            access = access.union(Self::WRITE);
        }
        access
    }
}

/// Decides whether the current task may open a resolved object.
pub trait OpenAccessPolicy: Send + Sync {
    /// Checks `access` to `path` for the calling task.
    ///
    /// # Errors
    ///
    /// [`kerrno::KError::PermissionDenied`] when the access is not permitted.
    fn check_open(&self, path: &Path, access: OpenAccess) -> KResult<()>;
}

static_lock! {
static OPEN_ACCESS_POLICY: ksync::RwLock<Option<Arc<dyn OpenAccessPolicy>>> =
    ksync::RwLock::new(None);
}

/// Installs (or removes) the policy consulted by every user open.
///
/// With no policy registered, opens are unrestricted.
///
/// # Errors
///
/// Returns the already-installed policy when one is present.
pub fn register_open_access_policy(
    policy: Option<Arc<dyn OpenAccessPolicy>>,
) -> Result<(), Arc<dyn OpenAccessPolicy>> {
    let mut slot = OPEN_ACCESS_POLICY.write();
    match (&*slot, &policy) {
        (Some(existing), Some(_)) => Err(existing.clone()),
        _ => {
            *slot = policy;
            Ok(())
        }
    }
}

/// Consults the registered open policy, if any.
///
/// # Errors
///
/// Forwards the policy's verdict.
pub fn check_open_access(path: &Path, access: OpenAccess) -> KResult<()> {
    let policy = OPEN_ACCESS_POLICY.read().clone();
    match policy {
        Some(policy) => policy.check_open(path, access),
        None => Ok(()),
    }
}

/// Enforces the registered policy for a builder about to open `path`.
///
/// `O_PATH` descriptors are exempt: they carry no read or write right in
/// Linux, and the object behind one can only be reached through another open,
/// which is checked again.
///
/// # Errors
///
/// Forwards [`check_open_access`].
pub(crate) fn check_builder_open(file: &VfsFileBuilder, path: &Path) -> KResult<()> {
    if file.flags().contains(OpenFlags::PATH) {
        return Ok(());
    }
    let access = OpenAccess::from_mode(file.mode());
    if access.is_empty() {
        return Ok(());
    }
    check_open_access(path, access)
}
