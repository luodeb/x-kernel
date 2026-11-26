// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

//! Path access policy: opens, and the changes that never open anything.
//!
//! The VFS knows which object an open resolved to; it does not know what the
//! caller is allowed to touch. Enforcement therefore has to be inverted the same
//! way the device-access policy is: kvfs exports a hook, and the crate that owns
//! the authority model registers an implementation.
//!
//! The hook is called with the **resolved** [`Path`], never with the caller's
//! argument, so a policy can decide on the object itself rather than on the name
//! that happened to reach it.
//!
//! An open is not the only way to change a file system. Removing, creating,
//! renaming and linking entries, and changing an object's mode, owner, times,
//! length or extended attributes, all bypass it. A policy that judged opens
//! alone would let a task it denies every read and write still delete or
//! rename anything its credentials reach, so each of those changes has its own
//! hook below. Like Linux's `security_path_*` hooks they run on the resolved
//! parent and final name, before the parent's namespace lock is taken.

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

/// The authority under which an open file was obtained.
///
/// An open that a policy permitted is stamped with the authority that permitted
/// it, and every later use of the descriptor asks that authority again. This is
/// what makes revocation reach descriptors that already exist: the check moves
/// from the moment of acquisition to every moment of use, so a descriptor is
/// worth exactly as much as the grant it came from -- through `dup`, through
/// inheritance, and wherever it is passed.
pub trait Authority: Send + Sync {
    /// Whether this authority has been withdrawn.
    fn is_withdrawn(&self) -> bool;

    /// Records that a use of an object (by inode number) was refused because
    /// this authority is withdrawn. Refusals are exactly the events a
    /// compromised runtime would stop logging, so the kernel keeps them.
    fn note_denied_use(&self, object: u64);

    /// Notes that `file`, stamped with this authority, now backs a shared
    /// mapping: memory access does not pass through the descriptor, so a
    /// withdrawal has to reach the mapping's page tables instead. An
    /// implementation that does nothing here cannot revoke such a mapping.
    fn note_shared_mapping(&self, file: &Arc<crate::VfsFile>);
}

/// Decides whether the current task may open a resolved object, or change a
/// path without opening it.
///
/// No method has a default. Each one is a place where a policy that forgot to
/// answer would silently permit, so a hook added here later must be answered
/// by every policy before the kernel builds again.
pub trait OpenAccessPolicy: Send + Sync {
    /// Checks `access` to `path` for the calling task.
    ///
    /// Returns the authority the open was granted under, or `None` when the
    /// caller is unrestricted and nothing needs to be re-checked on use.
    ///
    /// # Errors
    ///
    /// [`kerrno::KError::PermissionDenied`] when the access is not permitted.
    fn check_open(&self, path: &Path, access: OpenAccess) -> KResult<Option<Arc<dyn Authority>>>;

    /// Checks that the calling task may create `name` inside `parent`.
    ///
    /// `O_CREAT` creates the entry during lookup, before [`Self::check_open`]
    /// sees the resolved object, so a refusal there would come too late: the
    /// open fails but the empty file stays. This hook runs before the entry
    /// exists.
    ///
    /// # Errors
    ///
    /// [`kerrno::KError::PermissionDenied`] when the creation is not permitted.
    fn check_create(&self, parent: &Path, name: &str) -> KResult<()>;

    /// Checks that the calling task may remove the entry `name` from `parent`.
    ///
    /// Called for `unlink` and `rmdir`. Removing an entry changes the parent
    /// directory, not the removed object, so the decision is on `parent`.
    ///
    /// # Errors
    ///
    /// [`kerrno::KError::PermissionDenied`] when the removal is not permitted.
    fn check_remove(&self, parent: &Path, name: &str) -> KResult<()>;

    /// Checks that the calling task may move the entry `from_name` in
    /// `from_parent` to `to_name` in `to_parent`, replacing any entry there.
    ///
    /// A rename both removes and creates an entry, and it carries the object
    /// (with everything below it) to a new place. A policy whose grants depend
    /// on where an object sits must therefore also refuse a move that would
    /// leave the object reachable with more authority than it had. An exchange
    /// is checked as two moves, one in each direction.
    ///
    /// # Errors
    ///
    /// [`kerrno::KError::PermissionDenied`] when the move is not permitted.
    fn check_move(
        &self,
        from_parent: &Path,
        from_name: &str,
        to_parent: &Path,
        to_name: &str,
    ) -> KResult<()>;

    /// Checks that the calling task may give the existing object `source` the
    /// additional name `name` in `parent`.
    ///
    /// The new name is a new place to reach the same object from, so this is
    /// the creation check plus the same "no more authority than before" rule
    /// as [`Self::check_move`].
    ///
    /// # Errors
    ///
    /// [`kerrno::KError::PermissionDenied`] when the link is not permitted.
    fn check_link(&self, source: &Path, parent: &Path, name: &str) -> KResult<()>;

    /// Checks that the calling task may change the attributes of `path`
    /// without opening it: mode, owner, timestamps, length by path, and
    /// extended attributes.
    ///
    /// # Errors
    ///
    /// [`kerrno::KError::PermissionDenied`] when the change is not permitted.
    fn check_setattr(&self, path: &Path) -> KResult<()>;
}

static_lock! {
static OPEN_ACCESS_POLICY: ksync::RwLock<Option<Arc<dyn OpenAccessPolicy>>> =
    ksync::RwLock::new(None);
}

/// Installs (or removes) the policy consulted by every user open and every
/// namespace or attribute change.
///
/// With no policy registered, all of them are unrestricted.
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
pub fn check_open_access(path: &Path, access: OpenAccess) -> KResult<Option<Arc<dyn Authority>>> {
    let policy = OPEN_ACCESS_POLICY.read().clone();
    match policy {
        Some(policy) => policy.check_open(path, access),
        None => Ok(None),
    }
}

/// Consults the registered policy before `O_CREAT` creates `name` in `parent`,
/// and before any other entry is created on a user's behalf.
///
/// The by-name creators in `namei` call this themselves. Code outside kvfs
/// that creates an entry through [`Path::mknod`] and friends (a Unix socket
/// bind creates its socket file that way) must call it first.
///
/// # Errors
///
/// Forwards the policy's verdict.
pub fn check_create_access(parent: &Path, name: &str) -> KResult<()> {
    let policy = OPEN_ACCESS_POLICY.read().clone();
    match policy {
        Some(policy) => policy.check_create(parent, name),
        None => Ok(()),
    }
}

/// Consults the registered policy before `name` is removed from `parent`.
///
/// # Errors
///
/// Forwards the policy's verdict.
pub(crate) fn check_remove_access(parent: &Path, name: &str) -> KResult<()> {
    match registered_policy() {
        Some(policy) => policy.check_remove(parent, name),
        None => Ok(()),
    }
}

/// Consults the registered policy before an entry moves, checking an exchange
/// in both directions.
///
/// # Errors
///
/// Forwards the policy's verdict.
pub(crate) fn check_move_access(
    from_parent: &Path,
    from_name: &str,
    to_parent: &Path,
    to_name: &str,
    is_exchange: bool,
) -> KResult<()> {
    let Some(policy) = registered_policy() else {
        return Ok(());
    };
    policy.check_move(from_parent, from_name, to_parent, to_name)?;
    if is_exchange {
        policy.check_move(to_parent, to_name, from_parent, from_name)?;
    }
    Ok(())
}

/// Consults the registered policy before `source` is linked as `name` in
/// `parent`.
///
/// # Errors
///
/// Forwards the policy's verdict.
pub(crate) fn check_link_access(source: &Path, parent: &Path, name: &str) -> KResult<()> {
    match registered_policy() {
        Some(policy) => policy.check_link(source, parent, name),
        None => Ok(()),
    }
}

/// Consults the registered policy before the attributes of `path` change.
///
/// # Errors
///
/// Forwards the policy's verdict.
pub(crate) fn check_setattr_access(path: &Path) -> KResult<()> {
    match registered_policy() {
        Some(policy) => policy.check_setattr(path),
        None => Ok(()),
    }
}

fn registered_policy() -> Option<Arc<dyn OpenAccessPolicy>> {
    OPEN_ACCESS_POLICY.read().clone()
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
pub(crate) fn check_builder_open(
    file: &VfsFileBuilder,
    path: &Path,
) -> KResult<Option<Arc<dyn Authority>>> {
    if file.flags().contains(OpenFlags::PATH) {
        return Ok(None);
    }
    let access = OpenAccess::from_mode(file.mode());
    if access.is_empty() {
        return Ok(None);
    }
    check_open_access(path, access)
}
