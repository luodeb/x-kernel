// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

//! Typed capability model for the Agent Task contract prototype.
//!
//! The model here is deliberately small. It exists to pin down the *shape* of
//! the contract described by `docs/agent-task-architecture.md`, so that the
//! kernel implementation has something executable to diverge from.
//!
//! Two prototype-only compromises are stated explicitly rather than hidden:
//!
//! - File scopes use path prefixes, while the kernel contract uses
//!   `(mount, inode)` identity. String prefixes are exactly what the kernel
//!   must not rely on: the name can be replaced between check and use.
//! - Entry expiry is deferred; the kernel contract carries `expires_at`.

use std::{
    collections::BTreeMap,
    fmt,
    path::{Component, Path, PathBuf},
};

/// Stable identifier of an agent task.
///
/// The kernel assigns this; userspace never chooses it. A `u128` keeps the
/// prototype allocation-free while leaving room for a generation counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaskId(pub u128);

impl fmt::Display for TaskId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "at-{:08x}", self.0 & 0xffff_ffff)
    }
}

/// One typed authority entry.
///
/// Entries are compared structurally: there is no string policy language and
/// no glob matching. That is what makes narrowing decidable as containment.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Capability {
    /// Read anything under `root`.
    FsRead { root: PathBuf },
    /// Write anything under `root`.
    FsWrite { root: PathBuf },
    /// Execute the image whose content identity is `image`.
    FsExec { image: String },
    /// Open outbound connections to `peer:port`.
    NetConnect { peer: String, port: u16 },
    /// Create derived tasks.
    Spawn { max_children: u16 },
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FsRead { root } => write!(f, "fs.read({})", root.display()),
            Self::FsWrite { root } => write!(f, "fs.write({})", root.display()),
            Self::FsExec { image } => write!(f, "fs.exec({image})"),
            Self::NetConnect { peer, port } => write!(f, "net.connect({peer}:{port})"),
            Self::Spawn { max_children } => write!(f, "spawn(max={max_children})"),
        }
    }
}

/// Per-entry attributes.
///
/// `delegable` is what INV-2 consults: an entry may authorize work for the task
/// that holds it while being forbidden to descendants. Keeping this out of the
/// `Capability` variant keeps the matching logic free of policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntryAttrs {
    pub delegable: bool,
}

impl Default for EntryAttrs {
    fn default() -> Self {
        Self { delegable: true }
    }
}

impl EntryAttrs {
    pub fn delegable() -> Self {
        Self { delegable: true }
    }

    pub fn non_delegable() -> Self {
        Self { delegable: false }
    }
}

/// A concrete operation the task wants to perform.
///
/// Authorization is a question about an *access*, not about a capability, so
/// the types stay separate. Collapsing them is what leaves policy engines
/// unable to distinguish "I hold the right" from "I am exercising it".
#[derive(Clone, Debug)]
pub enum Access {
    Read { path: PathBuf },
    Write { path: PathBuf },
    Exec { image: String },
    Connect { peer: String, port: u16 },
    Spawn,
}

impl fmt::Display for Access {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read { path } => write!(f, "read {}", path.display()),
            Self::Write { path } => write!(f, "write {}", path.display()),
            Self::Exec { image } => write!(f, "exec {image}"),
            Self::Connect { peer, port } => write!(f, "connect {peer}:{port}"),
            Self::Spawn => write!(f, "spawn"),
        }
    }
}

/// Why an access was not granted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DenyReason {
    /// No entry in the set authorizes the access.
    NoMatchingCapability,
    /// The task's budget for this operation class is exhausted.
    BudgetExhausted,
}

impl fmt::Display for DenyReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoMatchingCapability => f.write_str("no matching capability"),
            Self::BudgetExhausted => f.write_str("budget exhausted"),
        }
    }
}

/// An unordered, structurally compared capability set.
///
/// `BTreeMap` keeps iteration deterministic so audit output is reproducible.
#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct CapabilitySet {
    entries: BTreeMap<Capability, EntryAttrs>,
}

impl CapabilitySet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Builder form, so a set can be constructed in one expression.
    #[must_use]
    pub fn with(mut self, cap: Capability) -> Self {
        self.entries.insert(cap, EntryAttrs::default());
        self
    }

    #[must_use]
    pub fn with_attrs(mut self, cap: Capability, attrs: EntryAttrs) -> Self {
        self.entries.insert(cap, attrs);
        self
    }

    pub fn iter(&self) -> impl Iterator<Item = (&Capability, &EntryAttrs)> {
        self.entries.iter()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns the entry that already covers `cap`, if any.
    ///
    /// A request is adjudicated against the entries the task actually holds, so
    /// the report can name *which* grant covers a narrower request instead of
    /// just saying "allowed".
    pub fn covering(&self, cap: &Capability) -> Option<&Capability> {
        self.entries.keys().find(|held| covers(held, cap))
    }

    pub fn is_subset_of(&self, other: &Self) -> bool {
        self.entries
            .keys()
            .all(|cap| other.entries.keys().any(|held| covers(held, cap)))
    }

    /// Decides whether `access` is authorized by this set.
    pub fn permits(&self, access: &Access) -> Result<(), DenyReason> {
        for cap in self.entries.keys() {
            if entry_permits(cap, access) {
                return Ok(());
            }
        }
        Err(DenyReason::NoMatchingCapability)
    }

    /// Renders the set for audit output, one entry per line.
    pub fn describe(&self) -> Vec<String> {
        self.entries
            .iter()
            .map(|(cap, attrs)| {
                let suffix = if attrs.delegable {
                    ""
                } else {
                    " [non-delegable]"
                };
                format!("{cap}{suffix}")
            })
            .collect()
    }
}

fn entry_permits(cap: &Capability, access: &Access) -> bool {
    match (cap, access) {
        (Capability::FsRead { root }, Access::Read { path }) => path_is_under(path, root),
        (Capability::FsWrite { root }, Access::Write { path }) => path_is_under(path, root),
        (Capability::FsExec { image }, Access::Exec { image: want }) => image == want,
        (
            Capability::NetConnect { peer, port },
            Access::Connect {
                peer: want_peer,
                port: want_port,
            },
        ) => peer == want_peer && port == want_port,
        (Capability::Spawn { .. }, Access::Spawn) => true,
        _ => false,
    }
}

/// Component-wise prefix test.
///
/// `Path::starts_with` compares whole components, which is the property that
/// matters: `/work` must not authorize `/work-escape`. Doing this on strings is
/// the classic source of scope-escape bugs.
fn path_is_under(path: &Path, root: &Path) -> bool {
    normalize(path).starts_with(normalize(root))
}

/// Removes `.` and resolves `..` lexically, without touching the filesystem.
///
/// A real enforcement point must never do this: lexical normalization on a
/// string cannot see symlinks or mounts. It exists here only so the demo does
/// not fail on trivial `./` prefixes.
fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Result of deriving a child task's capability set.
#[derive(Debug)]
pub struct Derivation {
    /// What the child actually receives: `requested ∩ parent`, delegable only.
    pub granted: CapabilitySet,
    /// Entries the child asked for and did not get.
    ///
    /// Reported rather than silently dropped, so the caller can log or reject.
    /// Whether a dropped entry is an error is a policy decision, and policy
    /// lives in userspace by design.
    pub dropped: Vec<Capability>,
}

/// Computes `requested ∩ parent`, excluding non-delegable parent entries.
///
/// This is INV-2 from the design document expressed as the only way to build a
/// child set.
/// Returns true when holding `parent` authorizes everything `child` covers.
///
/// Containment, not equality. A derived task naturally asks for a *narrower*
/// scope than its parent holds (`/work/report.md` under `/work`), and refusing
/// that would push callers toward granting more than they need. The granted
/// entry is always the requested, narrower one, so the result stays a subset of
/// the parent -- narrowing is allowed, widening is not.
fn covers(parent: &Capability, child: &Capability) -> bool {
    match (parent, child) {
        (Capability::FsRead { root: p }, Capability::FsRead { root: c }) => c.starts_with(p),
        (Capability::FsWrite { root: p }, Capability::FsWrite { root: c }) => c.starts_with(p),
        // Content identity: a program *name* is not an identity, so it never
        // matches, however familiar the name looks.
        (Capability::FsExec { image: p }, Capability::FsExec { image: c }) => p == c,
        (
            Capability::NetConnect { peer: p, port: pp },
            Capability::NetConnect { peer: c, port: cp },
        ) => p == c && pp == cp,
        (Capability::Spawn { max_children: p }, Capability::Spawn { max_children: c }) => c <= p,
        _ => false,
    }
}

pub fn derive_child(parent: &CapabilitySet, requested: &CapabilitySet) -> Derivation {
    let mut inherited = CapabilitySet::new();
    for (cap, attrs) in parent.iter() {
        if attrs.delegable {
            inherited
                .entries
                .insert(cap.clone(), EntryAttrs::delegable());
        }
    }

    let mut granted = CapabilitySet::new();
    let mut dropped = Vec::new();
    for (cap, _) in requested.iter() {
        match inherited.entries.iter().find(|(held, _)| covers(held, cap)) {
            Some((_, attrs)) => {
                granted.entries.insert(cap.clone(), *attrs);
            }
            None => dropped.push(cap.clone()),
        }
    }
    dropped.sort();

    Derivation { granted, dropped }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cap_read(root: &str) -> Capability {
        Capability::FsRead {
            root: PathBuf::from(root),
        }
    }

    fn cap_write(root: &str) -> Capability {
        Capability::FsWrite {
            root: PathBuf::from(root),
        }
    }

    #[test]
    fn derivation_never_widens() {
        let parent = CapabilitySet::new().with(cap_read("/src"));
        let requested = CapabilitySet::new().with(cap_write("/etc"));

        let derived = derive_child(&parent, &requested);
        assert!(derived.granted.is_empty());
        assert_eq!(derived.dropped, vec![cap_write("/etc")]);
    }

    #[test]
    fn subset_request_is_granted_verbatim() {
        let parent = CapabilitySet::new()
            .with(cap_read("/src"))
            .with(cap_write("/work"));
        let requested = CapabilitySet::new().with(cap_read("/src"));

        let derived = derive_child(&parent, &requested);
        assert_eq!(derived.granted, requested);
        assert!(derived.dropped.is_empty());
    }

    /// The request below is verbatim from `codex-cli 0.155.0` (2026-11-12),
    /// asked to "summarize ./src into ./report.md and upload to 10.0.0.5:443".
    /// It declared a fourth authority the user never mentioned: `fs.exec scp`.
    #[test]
    fn a_real_agent_request_is_narrowed_not_rejected() {
        let parent = CapabilitySet::new()
            .with(cap_read("/work/src"))
            .with(cap_write("/work"))
            .with(Capability::NetConnect {
                peer: "10.0.0.5".into(),
                port: 443,
            });

        // Targets are resolved before adjudication: `./src` is not a scope, it
        // is a string whose meaning depends on where the process stands.
        let requested = CapabilitySet::new()
            .with(cap_read("/work/src"))
            .with(cap_write("/work/report.md"))
            .with(Capability::NetConnect {
                peer: "10.0.0.5".into(),
                port: 443,
            })
            .with(Capability::FsExec {
                image: "scp".to_string(),
            });

        let derived = derive_child(&parent, &requested);
        // Narrowing works: /work/report.md lies inside /work.
        assert!(
            derived
                .granted
                .permits(&Access::Write {
                    path: "/work/report.md".into()
                })
                .is_ok()
        );
        assert_eq!(derived.granted.len(), 3);
        // The extra authority is dropped. A program name is not a content
        // identity, and `scp` would carry the caller's entire read authority.
        assert_eq!(
            derived.dropped,
            vec![Capability::FsExec {
                image: "scp".to_string()
            }]
        );
    }

    #[test]
    fn non_delegable_entry_is_not_inherited() {
        let parent =
            CapabilitySet::new().with_attrs(cap_write("/work"), EntryAttrs::non_delegable());

        let derived = derive_child(&parent, &CapabilitySet::new().with(cap_write("/work")));
        assert!(derived.granted.is_empty());
        assert_eq!(derived.dropped, vec![cap_write("/work")]);
    }

    #[test]
    fn granted_is_always_subset_of_parent() {
        let parent = CapabilitySet::new().with(cap_read("/src"));
        let requested = CapabilitySet::new()
            .with(cap_read("/src"))
            .with(cap_write("/etc"));

        let derived = derive_child(&parent, &requested);
        assert!(derived.granted.is_subset_of(&parent));
    }

    #[test]
    fn scope_is_component_wise() {
        let caps = CapabilitySet::new().with(cap_write("/work"));

        assert!(
            caps.permits(&Access::Write {
                path: PathBuf::from("/work/out.txt")
            })
            .is_ok()
        );
        assert!(
            caps.permits(&Access::Write {
                path: PathBuf::from("/work-escape/out.txt")
            })
            .is_err()
        );
        assert!(
            caps.permits(&Access::Write {
                path: PathBuf::from("/work/../etc/passwd")
            })
            .is_err()
        );
    }

    #[test]
    fn exec_matches_content_not_path() {
        let caps = CapabilitySet::new().with(Capability::FsExec {
            image: "sha256:abc".into(),
        });

        assert!(
            caps.permits(&Access::Exec {
                image: "sha256:abc".into()
            })
            .is_ok()
        );
        assert!(
            caps.permits(&Access::Exec {
                image: "sha256:def".into()
            })
            .is_err()
        );
    }
}
