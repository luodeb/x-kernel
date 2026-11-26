// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

//! Agent task identity.
//!
//! This is the object Linux does not have: a task that owns a capability set,
//! knows its parent, and can only ever be narrowed. A process carries it as its
//! [`TaskAuthority`], a **non-optional** field of [`Process`], so a process
//! cannot exist without one and a fork cannot forget to derive it -- the
//! invariant is a property of the type, not of a code review.
//!
//! Capabilities are written as text, one per line, in the same grammar the
//! userspace prototype uses:
//!
//! ```text
//! fs.read     /work/src
//! fs.write    /work
//! net.connect api.internal:443
//! fs.exec     sha256:0f3a...
//! spawn       4
//! ```
//!
//! Text is deliberate. It keeps the ABI debuggable, avoids a packed-struct
//! versioning problem, and lets the same file drive both the prototype and the
//! kernel. The cost is parsing on every create, which is fine: creating a task
//! is not a hot path, and the parsed form is what gets inherited.

use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    any::Any,
    net::IpAddr,
    sync::atomic::{AtomicU8, AtomicU64, Ordering},
};

use kerrno::{KError, KResult};
use kprocess::{AsThread, Process, TaskAuthority};
use kspin::SpinNoIrq;
use ksync::static_lock;
use ktask::current;
use kvfs::{
    Authority, Filename, LookupFlags, LookupIntent, OpenAccess, OpenAccessPolicy, Path as VfsPath,
    SuperBlock, VfsFile,
};
use sha2::{Digest, Sha256};

/// Maximum number of capability entries a task may hold.
///
/// Bounded on purpose: an unbounded set turns every adjudication into a linear
/// scan of attacker-controlled size, and the kernel would rather reject a
/// request than become a parser for one.
pub const MAX_ENTRIES: usize = 32;

/// Maximum length of the text specification accepted by
/// [`AgentTaskIdentity::derive`].
pub const MAX_SPEC_LEN: usize = 4096;

/// Largest image [`identity_of`] will hash.
///
/// Hashing happens on the exec path, so an unbounded read is a denial of
/// service dressed up as a security check: a caller could point `execve` at a
/// huge file and stall a CPU. Beyond this the exec is refused rather than
/// allowed unchecked.
pub const MAX_IMAGE_BYTES: u64 = 256 * 1024 * 1024;

/// Reads `file` and returns its content identity as `sha256:<hex>`.
///
/// The hash is taken from the **already-open** file, using a caller-owned
/// offset so the loader's own position is untouched. That matters beyond
/// tidiness: hashing a separately opened path would leave a window in which the
/// name and the bytes disagree, which is exactly the class of bug this whole
/// design exists to remove.
///
/// # Errors
///
/// Returns `KError::NoMemory` for an image over [`MAX_IMAGE_BYTES`] and
/// forwards read errors.
pub fn identity_of(file: &VfsFile) -> KResult<String> {
    let size = file.size();
    if size > MAX_IMAGE_BYTES {
        return Err(KError::NoMemory);
    }
    let mut hasher = Sha256::new();
    let mut buffer = alloc::vec![0u8; 64 * 1024];
    let mut position = 0u64;
    loop {
        let read = file.read_from(&mut buffer, &mut position)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(7 + digest.len() * 2);
    out.push_str("sha256:");
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    Ok(out)
}

/// Renders the calling process's task for `agent_task_self`.
///
/// # Errors
///
/// Returns `KError::Unsupported` outside a user thread: a kernel task has no
/// agent task to describe.
pub fn describe_current() -> KResult<String> {
    current_task()
        .map(|task| task.describe())
        .ok_or(KError::Unsupported)
}

/// Capacity of the kernel's provenance ring.
pub const AUDIT_CAPACITY: usize = 128;

/// One recorded decision.
///
/// Kept in the kernel rather than in the runtime because the interesting events
/// are exactly the ones a compromised runtime would stop writing down: a
/// derivation, and a refusal.
#[derive(Clone, Copy)]
pub struct AuditEvent {
    /// Monotonic sequence number.
    pub seq: u64,
    /// Task the decision was about.
    pub task: u64,
    /// User the task runs for, so the record does not need the task to exist.
    pub initiator: u32,
    /// Agent label, hashed: the ring is fixed-size and cannot hold strings.
    ///
    /// A hash is enough to tell "same agent" from "different agent"; resolving
    /// it back to a name is the runtime's log's job.
    pub agent: u64,
    /// What was attempted: `derive`, `fork`, `exec`, `open`, `connect`, `setns`.
    pub kind: &'static str,
    /// What it was attempted on: inode, packed peer address, image digest
    /// prefix, child task id. `0` when the operation has no single object.
    pub target: u64,
    /// Whether it was allowed.
    pub allowed: bool,
}

/// FNV-1a, used only to fold an agent label into the ring.
fn label_hash(label: &str) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in label.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100_0000_01b3);
    }
    hash
}

struct AuditRing {
    entries: [Option<AuditEvent>; AUDIT_CAPACITY],
    next: usize,
    seq: u64,
}

impl AuditRing {
    const fn new() -> Self {
        Self {
            entries: [None; AUDIT_CAPACITY],
            next: 0,
            seq: 1,
        }
    }
}

static_lock! {
static AUDIT: ksync::RwLock<AuditRing> = ksync::RwLock::new(AuditRing::new());
}

/// Files obtained under a restricted grant that have been mapped shared.
///
/// Revocation has to reach their page tables, and a task does not know its
/// descendants, so the index runs from file to authority: at revoke time every
/// entry whose authority is now withdrawn is zapped. Weak, so the index never
/// keeps a file open; dead entries are pruned on the next revoke or insert.
static SHARED_MAPPED: SpinNoIrq<Vec<Weak<VfsFile>>> = SpinNoIrq::new(Vec::new());

/// Notes that `file`, stamped with an authority, now backs a shared mapping.
fn track_shared_mapping(file: &Arc<VfsFile>) {
    let mut index = SHARED_MAPPED.lock();
    index.retain(|weak| weak.strong_count() > 0);
    if !index.iter().any(|weak| weak.as_ptr() == Arc::as_ptr(file)) {
        index.push(Arc::downgrade(file));
    }
}

/// Zaps every shared mapping whose file's authority is now withdrawn.
///
/// Returns how many files were zapped. Runs after the revoked state is
/// published, so a fault racing with it re-checks and is refused.
fn zap_withdrawn_mappings() -> usize {
    let withdrawn: Vec<Arc<VfsFile>> = {
        let mut index = SHARED_MAPPED.lock();
        index.retain(|weak| weak.strong_count() > 0);
        index
            .iter()
            .filter_map(Weak::upgrade)
            .filter(|file| file.authority_withdrawn())
            .collect()
    };
    for file in &withdrawn {
        if let Err(err) = file.mapping().zap_mappings() {
            warn!("agent_task: failed to zap a revoked shared mapping: {err:?}");
        }
    }
    withdrawn.len()
}

/// Records one decision.
pub fn record(target: &AgentTaskIdentity, kind: &'static str, object: u64, allowed: bool) {
    let mut ring = AUDIT.write();
    let seq = ring.seq;
    ring.seq = ring.seq.saturating_add(1);
    let next = ring.next;
    ring.entries[next] = Some(AuditEvent {
        seq,
        task: target.id,
        initiator: target.initiator,
        agent: target.agent.as_deref().map_or(0, label_hash),
        kind,
        target: object,
        allowed,
    });
    ring.next = (next + 1) % AUDIT_CAPACITY;
}

/// Renders the ring oldest-first for `agent_task_audit`.
pub fn render_audit() -> String {
    use alloc::fmt::Write;

    let ring = AUDIT.read();
    let mut out = String::new();
    for offset in 0..AUDIT_CAPACITY {
        let index = (ring.next + offset) % AUDIT_CAPACITY;
        if let Some(event) = ring.entries[index] {
            let _ = writeln!(
                out,
                "{} task={} uid={} agent={:016x} {} {:x} {}",
                event.seq,
                event.task,
                event.initiator,
                event.agent,
                event.kind,
                event.target,
                if event.allowed { "allow" } else { "deny" }
            );
        }
    }
    out
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// The object a granted path resolved to when the grant was made.
///
/// Enforcement compares this against the object an `open` actually resolved,
/// never against the path string. That difference is the whole point: a grant
/// on `/work` follows the directory when it is renamed to `/work2`, and stops
/// applying when a *different* directory takes the name `/work`.
///
/// The superblock is held weakly: an anchor must not keep a filesystem alive,
/// and if it is gone the anchor never matches again (deny).
#[derive(Clone)]
pub enum Anchor {
    /// A resolved inode: matches itself and -- for a directory -- every
    /// descendant, which is how a grant on a directory covers its subtree.
    Node {
        /// Superblock the inode belongs to.
        sb: Weak<SuperBlock>,
        /// Inode number within that superblock.
        ino: u64,
    },
    /// A directory entry that did not exist when the grant was made.
    ///
    /// Bound to the parent's inode plus the name, because there is no inode to
    /// bind to yet. That pair is what `lookup` itself compares, so this is not a
    /// weaker check -- it is the same one.
    Entry {
        /// Superblock of the containing directory.
        sb: Weak<SuperBlock>,
        /// Inode number of the containing directory.
        parent_ino: u64,
        /// Name of the entry within that directory.
        name: Box<str>,
    },
}

impl Anchor {
    fn node(path: &VfsPath) -> Self {
        Self::Node {
            sb: super_block_weak(path),
            ino: path.dentry().inode(),
        }
    }

    fn entry(parent: &VfsPath, name: &str) -> Self {
        Self::Entry {
            sb: super_block_weak(parent),
            parent_ino: parent.dentry().inode(),
            name: name.into(),
        }
    }

    /// Whether a new entry `name` directly inside `parent` would be the
    /// anchored object or below it.
    ///
    /// The entry does not exist yet, so it cannot be resolved: a `Node`
    /// anchor covers it when it covers the parent directory, and an `Entry`
    /// anchor when it names exactly this parent and name.
    fn permits_child(&self, parent: &VfsPath, name: &str) -> bool {
        match self {
            Self::Node { .. } => self.permits(parent),
            Self::Entry {
                sb,
                parent_ino,
                name: anchored,
            } => {
                &**anchored == name
                    && inode_number(parent.dentry()) == Some(*parent_ino)
                    && same_super_block(parent.dentry().super_block(), sb)
            }
        }
    }

    /// Whether `path` is the anchored object, or below it.
    fn permits(&self, path: &VfsPath) -> bool {
        match self {
            Self::Node { sb, ino } => {
                let mut current = Some(path.dentry().clone());
                while let Some(dentry) = current {
                    if inode_number(&dentry) == Some(*ino)
                        && same_super_block(dentry.super_block(), sb)
                    {
                        return true;
                    }
                    current = dentry.parent();
                }
                false
            }
            Self::Entry {
                sb,
                parent_ino,
                name,
            } => {
                let dentry = path.dentry();
                dentry.name_snapshot().as_str() == &**name
                    && dentry.parent().is_some_and(|parent| {
                        inode_number(&parent) == Some(*parent_ino)
                            && same_super_block(parent.super_block(), sb)
                    })
            }
        }
    }
}

/// One entry's resolved form: index, filesystem anchor, network peer.
type ResolvedTarget = (usize, Option<Anchor>, Option<(IpAddr, u16)>);

fn inode_number(dentry: &kvfs::Dentry) -> Option<u64> {
    (!dentry.is_negative()).then(|| dentry.inode())
}

fn super_block_weak(path: &VfsPath) -> Weak<SuperBlock> {
    Arc::downgrade(path.mount().super_block())
}

fn same_super_block(current: Option<Arc<SuperBlock>>, anchor: &Weak<SuperBlock>) -> bool {
    match (current, Weak::upgrade(anchor)) {
        (Some(current), Some(anchor)) => Arc::ptr_eq(&current, &anchor),
        _ => false,
    }
}

/// Parses `host:port` into a literal peer.
///
/// Only literals are accepted. A hostname cannot be verified by the kernel
/// without resolving it, and resolving it on the syscall path would put DNS
/// inside the TCB and let a racing resolver decide what the check compares --
/// the same shape of bug that made the path-based checks useless. A task that
/// wants to reach a name resolves it first and derives an entry for the
/// resulting address.
fn parse_peer(target: &str) -> Option<(IpAddr, u16)> {
    let (host, port) = target.rsplit_once(':')?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let ip: IpAddr = host.parse().ok()?;
    let port: u16 = port.parse().ok()?;
    Some((ip, port))
}

/// Resolves `name` against the caller's filesystem context.
///
/// Returns `None` when nothing can be anchored -- a path whose parent does not
/// resolve either. The caller drops such an entry: a grant that cannot be bound
/// to an object would have to be checked by name, which is what this design
/// exists to avoid.
///
/// Inside an active transaction the caller sees the staged copy, but every
/// check maps the object it judges back to the real workspace first
/// (`Transaction::logical_path`). The anchor is mapped the same way, so a task
/// derived by a process already working in the staged copy names the same
/// objects its checks will compare against.
fn resolve_anchor(name: &str, transaction: Option<&Arc<ktxn::Transaction>>) -> Option<Anchor> {
    let logical = |path: VfsPath| match transaction {
        Some(transaction) => transaction
            .logical_path(&path)
            .ok()
            .flatten()
            .unwrap_or(path),
        None => path,
    };
    let fs = kprocess::current_fs_context();
    let cred = kprocess::current_cred();
    let (root, pwd) = {
        let fs = fs.lock();
        (fs.root().clone(), fs.pwd().clone())
    };
    let filename = Filename::new(name);
    if let Ok(path) =
        filename.lookup_at(&root, &pwd, LookupIntent::Open, LookupFlags::empty(), &cred)
    {
        return Some(Anchor::node(&logical(path)));
    }
    // Nothing there yet (`fs.write` on a file that will be created): anchor the
    // containing directory and the final name -- the pair `lookup` compares.
    let found = filename
        .parent_at(&root, &pwd, LookupIntent::Open, &cred)
        .ok()?;
    let parent = logical(found.parent().clone());
    let name = alloc::string::String::from(found.name());
    Some(Anchor::entry(&parent, &name))
}

/// What a capability grants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Read a path subtree.
    FsRead,
    /// Write a path subtree.
    FsWrite,
    /// Execute a specific image, identified by content.
    FsExec,
    /// Open a connection to one peer.
    NetConnect,
    /// Create at most this many descendants.
    Spawn,
    /// Map at most this many bytes across the subtree.
    Memory,
}

/// One grant.
#[derive(Clone)]
pub struct Capability {
    kind: Kind,
    /// Path prefix for `fs.*`, `host:port` for `net.connect`, content identity
    /// for `fs.exec`, and a decimal count for `spawn`.
    target: String,
    /// Peer a `net.connect` entry resolved to.
    ///
    /// `None` for other kinds, and for a target that is not a literal address.
    /// A name cannot be checked by the kernel -- resolving it here would put DNS
    /// on the syscall path and inside the TCB -- so a name grants nothing.
    peer: Option<(IpAddr, u16)>,
    /// Object `target` resolved to, for the kinds that name one.
    ///
    /// `None` means the entry was never bound (a unit-test fixture) or could not
    /// be resolved; enforcement treats that as "grants nothing", never as
    /// "grants everything".
    anchor: Option<Anchor>,
}

impl PartialEq for Capability {
    /// Two entries are the same grant when they grant the same thing to the
    /// same target. How the target happens to be bound is not part of the
    /// entry's identity -- and in a unit-test fixture it is not bound at all.
    fn eq(&self, other: &Self) -> bool {
        self.kind == other.kind && self.target == other.target
    }
}

impl Eq for Capability {}

impl Capability {
    /// What this entry grants.
    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// What the grant applies to: a path prefix, a peer, or a content id.
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Whether `self` already permits everything `other` permits.
    ///
    /// This is the only comparison the contract needs, and it is deliberately
    /// **not** equality: a parent holding `/work` covers a child asking for
    /// `/work/report.md`. Adjudicating by equality would reject every real
    /// request, which is exactly the bug the userspace prototype started with.
    pub fn covers(&self, other: &Self) -> bool {
        if self.kind != other.kind {
            return false;
        }
        match self.kind {
            // Exec is content-addressed: a name never covers anything, not even
            // itself by a different spelling.
            Kind::FsExec => self.target == other.target,
            Kind::NetConnect => self.target == other.target,
            Kind::Spawn => match (self.target.parse::<u32>(), other.target.parse::<u32>()) {
                (Ok(mine), Ok(theirs)) => theirs <= mine,
                _ => false,
            },
            Kind::Memory => match (self.target.parse::<u64>(), other.target.parse::<u64>()) {
                (Ok(mine), Ok(theirs)) => theirs <= mine,
                _ => false,
            },
            Kind::FsRead | Kind::FsWrite => path_covers(&self.target, &other.target),
        }
    }
}

/// Component-wise prefix test.
///
/// `/work` covers `/work/a` but not `/workshop`, and `/` covers everything.
/// Comparing raw strings would let `/work` cover `/workshop`, which is a
/// privilege escalation dressed up as a prefix.
fn path_covers(parent: &str, child: &str) -> bool {
    if parent == "/" {
        return child.starts_with('/');
    }
    if !child.starts_with(parent) {
        return false;
    }
    matches!(child.as_bytes().get(parent.len()), None | Some(b'/'))
}

/// Outcome of a derivation, kept so the caller can report what was dropped
/// instead of silently narrowing.
pub struct Derivation {
    /// The derived child identity.
    pub task: Arc<AgentTaskIdentity>,
    /// How many entries the caller asked for.
    pub requested: usize,
    /// How many the parent covered and the child received.
    pub granted: usize,
    /// How many the parent did not cover and were discarded.
    pub dropped: usize,
}

/// An agent task: identity, lineage, and the authority it may exercise.
pub struct AgentTaskIdentity {
    id: u64,
    parent: Option<Arc<AgentTaskIdentity>>,
    depth: u16,
    /// The user on whose behalf this task runs, as a uid.
    ///
    /// Taken from the caller's credentials at creation, never from the spec: an
    /// agent that could name its own initiator could name someone else's.
    initiator: u32,
    /// Which agent is carrying the task out, e.g. `codex@0.9`.
    ///
    /// A label, not an authority: it exists so the system can answer "which
    /// agent did this" without trusting the agent's own logs.
    agent: Option<Box<str>>,
    /// `None` means unrestricted. Only the boot task is unrestricted; every
    /// derived task carries an explicit set, so "no capabilities" and "all
    /// capabilities" can never be confused.
    ///
    /// This is *authority* -- what the task may touch. Quantities live in
    /// [`Self::budget`]; keeping them apart is what lets a task be granted the
    /// right to spawn without also fixing how many, and the reverse.
    grants: SpinNoIrq<Option<Vec<Capability>>>,
    /// The namespace bundle this task was created in.
    ///
    /// Part of the task's identity, not a cache: `setns` into a namespace
    /// outside this bundle would change *what the task is*, so it is refused.
    /// `unshare` is not, because it creates fresh namespaces and so can only
    /// narrow. `None` for an unrestricted task, and for a task derived outside
    /// a user thread.
    namespaces: SpinNoIrq<Option<NamespaceBinding>>,
    /// Backing cgroup for the process limit, when the hierarchy is active.
    ///
    /// The pids controller counts live **and reserved** tasks, which is exactly
    /// the check-then-create race the derived-usage check cannot close on its
    /// own. When the hierarchy is unavailable this stays `None` and usage falls
    /// back to counting the published process set.
    cgroup: SpinNoIrq<Option<Arc<kcgroup::Cgroup>>>,
    /// Quantities: how many processes may be alive at once, how much memory.
    ///
    /// `None` is the unrestricted system task.
    budget: SpinNoIrq<Option<Budget>>,
    /// Filesystem transaction shared by derived tasks unless they explicitly
    /// create a nested transaction before their first fork.
    active_txn: SpinNoIrq<Option<Arc<ktxn::Transaction>>>,
    state: AtomicU8,
}

/// The namespace bundle a task is bound to, plus the filesystem context that
/// goes with it.
///
/// A fresh mount namespace needs an `fs_struct` re-rooted into it; keeping the
/// two together is what makes "install this bundle" a single, atomic step at
/// process creation rather than a follow-up the caller could skip.
pub struct NamespaceBinding {
    proxy: Arc<kns::NsProxy>,
    fs: Option<fs_context::FsStruct>,
}

impl NamespaceBinding {
    /// Builds a binding from a prepared bundle and its filesystem context.
    pub fn new(proxy: Arc<kns::NsProxy>, fs: Option<fs_context::FsStruct>) -> Self {
        Self { proxy, fs }
    }

    /// The bundle a process under this task must run in.
    pub fn proxy(&self) -> &Arc<kns::NsProxy> {
        &self.proxy
    }

    /// The filesystem context to install with it, when the bundle required one.
    pub fn fs(&self) -> Option<&fs_context::FsStruct> {
        self.fs.as_ref()
    }
}

/// A task's resource allowance.
///
/// `spawn N` in a spec sets [`Self::limit`]; the field is a limit on
/// **concurrently live** processes in this task's subtree, not a lifetime total.
/// A build that runs and reaps a thousand short-lived children stays inside a
/// limit of 8, which is what the resource model in the design document actually
/// claims.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    /// Processes that may be alive at once across this task's subtree.
    pub processes: u32,
    /// Bytes of virtual memory the subtree may have mapped at once.
    pub memory_bytes: u64,
}

const STATE_LIVE: u8 = 0;
const STATE_REVOKED: u8 = 1;

impl AgentTaskIdentity {
    /// The unrestricted identity every process starts from.
    ///
    /// `id == 0` and no parent: this is the boot task, not an agent.
    pub fn system() -> Arc<Self> {
        Arc::new(Self {
            id: 0,
            parent: None,
            depth: 0,
            initiator: 0,
            agent: None,
            grants: SpinNoIrq::new(None),
            namespaces: SpinNoIrq::new(None),
            cgroup: SpinNoIrq::new(None),
            budget: SpinNoIrq::new(None),
            active_txn: SpinNoIrq::new(None),
            state: AtomicU8::new(STATE_LIVE),
        })
    }

    /// Monotonic identity. `0` is the boot task.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// The identity this one was derived from, if any.
    pub fn parent(&self) -> Option<u64> {
        self.parent.as_ref().map(|parent| parent.id)
    }

    /// Whether this task is `ancestor` or was derived from it.
    ///
    /// Ending a task reclaims its whole subtree: a child task's processes are
    /// still work the parent authorised, and leaving them alive would mean
    /// "end" stopped at the first fork.
    pub fn is_within(&self, ancestor: &AgentTaskIdentity) -> bool {
        let mut current = Some(self);
        while let Some(task) = current {
            if task.id == ancestor.id {
                return true;
            }
            current = task.parent.as_deref();
        }
        false
    }

    /// Derivation depth; the boot task is `0`.
    pub fn depth(&self) -> u16 {
        self.depth
    }

    /// Returns the transaction shared by this task and its descendants.
    pub fn active_transaction(&self) -> Option<Arc<ktxn::Transaction>> {
        self.active_txn.lock().clone()
    }

    /// Binds a transaction before the task's namespace bundle is consumed by
    /// its first fork.
    ///
    /// # Errors
    ///
    /// Returns `PermissionDenied` when the transaction names another owner and
    /// `ResourceBusy` when a transaction is already bound or the task has
    /// already started.
    pub fn bind_transaction(&self, transaction: Arc<ktxn::Transaction>) -> KResult<()> {
        if transaction.owner_task_id() != self.id {
            return Err(KError::PermissionDenied);
        }
        let mut active = self.active_txn.lock();
        if active.is_some() {
            return Err(KError::ResourceBusy);
        }
        if self.namespaces.lock().is_none() {
            return Err(KError::ResourceBusy);
        }
        *active = Some(transaction);
        Ok(())
    }

    /// Removes a binding that was installed before a failed mount operation.
    pub fn unbind_transaction(&self) {
        *self.active_txn.lock() = None;
    }

    /// Mounts a transaction's staged filesystem into the task's private mount
    /// namespace at the original workspace mountpoint.
    ///
    /// # Errors
    ///
    /// Returns `PermissionDenied` when the namespace is shared with the caller,
    /// and `OperationNotSupported` when replacing the caller's root or cwd could
    /// leave stale lower-filesystem paths behind.
    pub fn mount_transaction(
        &self,
        lower: &VfsPath,
        current_sb: &Arc<SuperBlock>,
        cred: &kcred::Cred,
    ) -> KResult<()> {
        let process = current().as_thread().process().clone();
        let caller_proxy = process.nsproxy()?;
        let proxy = self
            .namespaces
            .lock()
            .as_ref()
            .map(|binding| binding.proxy.clone())
            .ok_or(KError::ResourceBusy)?;
        if Arc::ptr_eq(caller_proxy.mnt_ns(), proxy.mnt_ns()) {
            return Err(KError::PermissionDenied);
        }
        {
            let fs_context = process.fs_context()?;
            let fs = fs_context.lock();
            let (root, pwd) = fs.root_and_pwd();
            let root_is_lower = root.ptr_eq(lower) || root.path_below(lower).is_ok();
            let pwd_is_lower = pwd.ptr_eq(lower) || pwd.path_below(lower).is_ok();
            if root_is_lower || pwd_is_lower {
                return Err(KError::OperationNotSupported);
            }
        }
        let absolute = lower.absolute_path()?.to_string();
        let namespace_root = proxy.mnt_ns().visible_root_path();
        let mountpoint = Filename::new(absolute).lookup_at(
            &namespace_root,
            &namespace_root,
            LookupIntent::Open,
            LookupFlags::empty(),
            cred,
        )?;
        proxy.mnt_ns().attach(&mountpoint, current_sb)?;
        Ok(())
    }

    /// Whether this task carries no capability set at all.
    pub fn is_unrestricted(&self) -> bool {
        self.grants.lock().is_none()
    }

    /// Revokes the task: every later check refuses, whatever the grants say.
    ///
    /// This is the contract's answer to "take it back". It does **not** kill the
    /// processes: ending them is a resource decision, and the runtime makes it
    /// with `agent_task_kill` semantics it already owns. Revocation is about
    /// authority only.
    ///
    /// # Errors
    ///
    /// Refuses to revoke the boot task: something has to remain able to run.
    pub fn revoke(&self) -> KResult<()> {
        if self.id == 0 {
            return Err(KError::PermissionDenied);
        }
        self.state.store(STATE_REVOKED, Ordering::Release);
        let zapped = zap_withdrawn_mappings();
        record(self, "revoke", zapped as u64, true);
        Ok(())
    }

    /// Ends the task: revoke it, then kill what it created.
    ///
    /// "What it created" is every process whose budget paid for it
    /// (`charged_task`), not every process that currently carries the identity.
    /// The distinction is the difference between ending a task and ending the
    /// process that asked for it: a process that merely *entered* this task
    /// belongs to whoever created it, and survives.
    ///
    /// Returns how many processes the kill was delivered to. Delivery is
    /// asynchronous -- SIGKILL takes effect when the target next returns to user
    /// mode.
    ///
    /// # Errors
    ///
    /// Refuses to end the boot task.
    pub fn end(&self) -> KResult<u64> {
        self.revoke()?;
        if let Some(transaction) = self.active_transaction()
            && transaction.state() == ktxn::TransactionState::Active
        {
            transaction.abort()?;
        }
        let mut targets = 0u64;
        // Ownership for reclamation is the identity the process **runs under**,
        // not the one that paid for it: `agent_fork` charges the parent but
        // binds the child to the task, and it is the child that must die.
        // Descendant tasks are included -- their processes are still work this
        // task authorised.
        for process in kprocess::system_view::published_processes() {
            if !of(&process).is_within(self) {
                continue;
            }
            targets += 1;
            let signal = ksignal::SignalInfo::new_kernel(ksignal::Signo::SIGKILL);
            for task in kprocess::scheduler::process_tasks(process.as_ref()) {
                let _ = kprocess::process_signals::send_to_thread(
                    None,
                    task.as_thread().tid(),
                    Some(signal.clone()),
                );
            }
        }
        record(self, "end", targets, true);
        Ok(targets)
    }

    /// Whether the task has been revoked.
    pub fn is_revoked(&self) -> bool {
        self.state.load(Ordering::Acquire) == STATE_REVOKED
    }

    /// Whether this task or any task it was derived from has been revoked.
    ///
    /// This, not [`Self::is_revoked`], is what every enforcement point asks.
    /// A child's grants are carved out of its parent's, so withdrawing any link
    /// in the chain withdraws everything below it -- new acquisitions, held
    /// descriptors and mappings alike. `is_revoked` only reports this task's
    /// own state, for status and bookkeeping.
    pub fn is_withdrawn_in_chain(&self) -> bool {
        let mut current = Some(self);
        while let Some(task) = current {
            if task.is_revoked() {
                return true;
            }
            current = task.parent.as_deref();
        }
        false
    }

    /// Number of held entries, or `None` when unrestricted.
    ///
    /// `None` and `Some(0)` are different states and must stay distinguishable:
    /// the first means "no limit", the second means "nothing".
    pub fn len(&self) -> Option<usize> {
        self.grants.lock().as_ref().map(Vec::len)
    }

    /// Whether this task holds no entries at all.
    ///
    /// An unrestricted task is **not** empty, so this is `false` for it.
    pub fn is_empty(&self) -> bool {
        matches!(&*self.grants.lock(), Some(entries) if entries.is_empty())
    }

    /// Whether this task holds `capability`.
    pub fn holds(&self, capability: &Capability) -> bool {
        match &*self.grants.lock() {
            None => true,
            Some(grants) => grants.iter().any(|held| held.covers(capability)),
        }
    }

    /// Whether `self` may act as `other`: the monotonicity check.
    ///
    /// A process may only ever install a task whose authority it already has.
    /// This is the single place widening could happen, so it is the single
    /// place that has to be right.
    pub fn covers(&self, other: &Self) -> bool {
        let mine = self.grants.lock();
        let theirs = other.grants.lock();
        match (&*mine, &*theirs) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(mine), Some(theirs)) => theirs
                .iter()
                .all(|wanted| mine.iter().any(|held| held.covers(wanted))),
        }
    }

    /// Derives a child task from `self` by intersecting `spec` with what `self`
    /// already holds.
    ///
    /// Entries the parent does not cover are **dropped, not rejected**: an
    /// agent that asks for more than it may have still gets the part it may
    /// have, and the drop is reported. Rejecting the whole request would make
    /// over-asking fatal instead of merely futile, which pushes agents toward
    /// asking for less than they need.
    pub fn derive(self: &Arc<Self>, spec: &str) -> KResult<Derivation> {
        self.derive_as(spec, self.initiator, self.agent.clone(), None)
    }

    /// Derives a child, stating who it runs for and which agent carries it out.
    ///
    /// The initiator is a parameter rather than a field read from `self` only
    /// because the first restricted task is derived from the boot task, which
    /// has no user. The syscall layer passes the caller's real uid from its
    /// credentials -- an agent must not be able to name its own initiator.
    /// Builds a child task, optionally binding it to `namespaces`.
    ///
    /// `namespaces` is a bundle the caller prepared (a fresh mount namespace,
    /// for instance). When it is `None` the child inherits the caller's set.
    pub fn derive_as(
        self: &Arc<Self>,
        spec: &str,
        initiator: u32,
        agent: Option<Box<str>>,
        namespaces: Option<NamespaceBinding>,
    ) -> KResult<Derivation> {
        if self.is_withdrawn_in_chain() {
            return Err(KError::PermissionDenied);
        }
        if spec.len() > MAX_SPEC_LEN {
            return Err(KError::InvalidInput);
        }
        let mut requested = parse_spec(spec)?;
        let requested_len = requested.len();
        // `spawn` is a quantity, so it is taken out *before* the coverage
        // filter: the filter compares authorities, and a quantity that no
        // longer lives in the grant set would be dropped as uncovered.
        let had_spawn = requested.iter().any(|cap| cap.kind == Kind::Spawn);
        let wanted_memory = requested
            .iter()
            .find(|cap| cap.kind == Kind::Memory)
            .and_then(|cap| cap.target.parse::<u64>().ok())
            .unwrap_or(0);
        requested.retain(|cap| cap.kind != Kind::Memory);
        let wanted = requested
            .iter()
            .find(|cap| cap.kind == Kind::Spawn)
            .and_then(|cap| cap.target.parse::<u32>().ok())
            .unwrap_or(0);
        requested.retain(|cap| cap.kind != Kind::Spawn);
        let parent = self.grants.lock();

        let granted = match &*parent {
            // Unrestricted parent: everything asked for is granted.
            None => requested,
            Some(held) => requested
                .into_iter()
                .filter(|wanted| held.iter().any(|mine| mine.covers(wanted)))
                .collect::<Vec<_>>(),
        };
        if granted.len() > MAX_ENTRIES {
            return Err(KError::NoMemory);
        }
        drop(parent);

        // Its units are carved out of the parent's limit, so the subtree can
        // never exceed what the root was given: a task holding `spawn 4` cannot
        // hand `spawn 4` to every child it will ever create.
        // Limits are quantities, not authorities: they are set on the child, not
        // found in the grant set. A child may not ask for more than its parent
        // has -- the parent's own limit still binds the whole subtree, so the
        // requested value is clamped rather than carved away.
        let parent_processes = self
            .budget
            .lock()
            .as_ref()
            .map_or(u32::MAX, |b| b.processes);
        let parent_memory = self
            .budget
            .lock()
            .as_ref()
            .map_or(u64::MAX, |b| b.memory_bytes);
        let granted_spawn = wanted.min(parent_processes);
        let spawn_granted = had_spawn;
        let granted_total = granted.len() + usize::from(spawn_granted);
        let dropped = requested_len - granted_total;
        let child_id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        // Capture the bundle the caller is in. Everything the child may ever
        // `setns` into is a member of this set; anything else would widen it.
        // An explicit bundle wins; otherwise the child inherits the caller's.
        let namespaces = namespaces.or_else(|| {
            let task_ref = current();
            task_ref
                .try_as_thread()
                .and_then(|thread| thread.process().nsproxy().ok())
                .map(|proxy| NamespaceBinding { proxy, fs: None })
        });
        record(self, "derive", child_id, true);

        Ok(Derivation {
            task: Arc::new(Self {
                id: child_id,
                parent: Some(self.clone()),
                depth: self.depth.saturating_add(1),
                initiator,
                agent,
                grants: SpinNoIrq::new(Some(granted)),
                namespaces: SpinNoIrq::new(namespaces),
                cgroup: SpinNoIrq::new(bind_cgroup(child_id, granted_spawn)),
                budget: SpinNoIrq::new(Some(Budget {
                    processes: granted_spawn,
                    memory_bytes: wanted_memory.min(parent_memory),
                })),
                active_txn: SpinNoIrq::new(self.active_txn.lock().clone()),
                state: AtomicU8::new(STATE_LIVE),
            }),
            requested: requested_len,
            granted: granted_total,
            dropped,
        })
    }

    /// Whether this task may execute an image with the given content identity.
    pub fn permits_exec(&self, image: &str) -> bool {
        self.holds(&Capability {
            kind: Kind::FsExec,
            target: image.to_string(),
            peer: None,
            anchor: None,
        })
    }

    /// Enforces [`Self::permits_exec`] on an image's content identity.
    ///
    /// # Errors
    ///
    /// Returns `KError::PermissionDenied` when the image is not covered.
    pub fn check_image(&self, image: &str) -> KResult<()> {
        if self.permits_exec(image) {
            Ok(())
        } else {
            Err(KError::PermissionDenied)
        }
    }

    /// Renders the task for `agent_task_status`.
    pub fn describe(&self) -> String {
        let grants = self.grants.lock();
        let mut out = format!(
            "id {}\nparent {}\ndepth {}\ninitiator {}\nagent {}\n",
            self.id,
            match self.parent() {
                Some(parent) => format!("{parent}"),
                None => "-".to_string(),
            },
            self.depth,
            self.initiator,
            self.agent.as_deref().unwrap_or("-"),
        );
        if self.is_revoked() {
            out.push_str("revoked\n");
        } else if self.is_withdrawn_in_chain() {
            out.push_str("withdrawn (an ancestor is revoked)\n");
        }
        if let Some(transaction) = self.active_transaction() {
            out.push_str(&format!(
                "transaction {} {}\n",
                transaction.id(),
                transaction.state().as_str()
            ));
        }
        match &*grants {
            None => out.push_str("grants unrestricted\n"),
            Some(entries) => {
                out.push_str(&format!("grants {}\n", entries.len()));
                if let Some(remaining) = self.spawn_remaining() {
                    out.push_str(&format!("spawn remaining {remaining}\n"));
                }
                if self.namespaces.lock().is_some() {
                    out.push_str("namespaces bound\n");
                }
                // Which mechanism is actually enforcing the process limit. The
                // fallback is weaker (it cannot see reservations), so it has to
                // be visible rather than silently assumed.
                out.push_str(if self.cgroup().is_some() {
                    "pids limited by cgroup\n"
                } else {
                    "pids limited by counting\n"
                });
                for entry in entries {
                    out.push_str(&format!("  {} {}\n", kind_name(entry.kind), entry.target));
                }
            }
        }
        out
    }
}

fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::FsRead => "fs.read",
        Kind::FsWrite => "fs.write",
        Kind::FsExec => "fs.exec",
        Kind::NetConnect => "net.connect",
        Kind::Spawn => "spawn",
        Kind::Memory => "mem",
    }
}

/// Parses a capability specification.
///
/// Unknown kinds are an error rather than a silently ignored line: a typo in a
/// policy file must not quietly grant nothing, because "granted nothing" and
/// "granted what you meant" look identical from the outside.
pub fn parse_spec(spec: &str) -> KResult<Vec<Capability>> {
    let mut caps: Vec<Capability> = Vec::new();
    for line in spec.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let kind = fields.next().ok_or(KError::InvalidInput)?;
        let target = fields.next().ok_or(KError::InvalidInput)?;
        if fields.next().is_some() {
            return Err(KError::InvalidInput);
        }
        let kind = match kind {
            "fs.read" => Kind::FsRead,
            "fs.write" => Kind::FsWrite,
            "fs.exec" => Kind::FsExec,
            "net.connect" => Kind::NetConnect,
            "spawn" => Kind::Spawn,
            "mem" => Kind::Memory,
            _ => return Err(KError::InvalidInput),
        };
        if matches!(kind, Kind::Spawn) && target.parse::<u32>().is_err() {
            return Err(KError::InvalidInput);
        }
        if matches!(kind, Kind::Memory) && target.parse::<u64>().is_err() {
            return Err(KError::InvalidInput);
        }
        // A `net.connect` target must be an address the kernel can verify. A
        // hostname is rejected here rather than accepted and bound to nothing:
        // silently granting zero is the worst of the three options, because the
        // spec still *looks* granted while every connect fails.
        if matches!(kind, Kind::NetConnect) && parse_peer(target).is_none() {
            return Err(KError::InvalidInput);
        }
        // Only an already-identical entry is redundant; a narrower one is kept
        // so the report can show what was actually asked for.
        let candidate = Capability {
            kind,
            target: target.to_string(),
            peer: None,
            anchor: None,
        };
        if !caps.contains(&candidate) {
            caps.push(candidate);
        }
        if caps.len() > MAX_ENTRIES {
            return Err(KError::NoMemory);
        }
    }
    Ok(caps)
}

/// File descriptor holding a task identity.
///
/// An fd rather than a raw id, for the same reasons pidfd beats a pid: the
/// descriptor keeps the object alive, can be passed to a child, and cannot be
/// confused with a number that has since been reused.
pub struct AgentTaskFd {
    task: Arc<AgentTaskIdentity>,
}

impl AgentTaskFd {
    /// Wraps `task` in an anonymous-inode file.
    ///
    /// # Errors
    ///
    /// Forwards anonymous-inode file construction errors.
    pub fn new_file(
        task: Arc<AgentTaskIdentity>,
        cred: Arc<kcred::Cred>,
    ) -> KResult<Arc<kvfs::VfsFile>> {
        anon_inodefs::AnonInodeFs::global().get_file(
            "[agent_task]",
            Arc::new(AgentTaskFops),
            Arc::new(Self { task }),
            kvfs::FMode::READ | kvfs::FMode::STREAM,
            kvfs::OpenFlags::empty(),
            cred,
        )
    }

    /// Returns the task attached to an `agent_task` file.
    ///
    /// # Errors
    ///
    /// Returns `KError::BadFileDescriptor` when the file carries no task.
    pub fn from_file(file: &kvfs::VfsFile) -> KResult<Arc<Self>> {
        file.private_data_get::<Self>()
            .ok_or(KError::BadFileDescriptor)
    }

    /// The identity held by this descriptor.
    pub fn task(&self) -> &Arc<AgentTaskIdentity> {
        &self.task
    }
}

struct AgentTaskFops;

impl kvfs::FileOperations for AgentTaskFops {
    fn release(&self, _inode: &kvfs::VfsInode, _file: &kvfs::VfsFile) -> KResult<()> {
        Ok(())
    }
}

impl AgentTaskIdentity {
    /// Charges one live process against this identity.
    ///
    /// # Errors
    ///
    /// `KError::WouldBlock` when the subtree is at its limit. Same answer Linux
    /// gives a fork that hits `RLIMIT_NPROC`: the caller had the authority, it
    /// has no capacity.
    pub fn charge_spawn(&self) -> KResult<()> {
        if self.is_withdrawn_in_chain() {
            return Err(KError::PermissionDenied);
        }
        let (live, _) = self.usage();
        let mut current = Some(self);
        while let Some(task) = current {
            if let Some(limit) = *task.budget.lock()
                && live.saturating_add(1) > limit.processes
            {
                return Err(KError::WouldBlock);
            }
            current = task.parent.as_deref();
        }
        Ok(())
    }

    /// What this task's subtree is using right now.
    ///
    /// Derived from the live process set every time it is asked. There is no
    /// counter to drift: the previous design kept `live` and had to return the
    /// unit on exit, on every failure path, and on every path a future change
    /// might add. Counting is the price of not having that class of bug.
    pub fn usage(&self) -> (u32, u64) {
        // The pids controller is authoritative when it is available: it counts
        // reservations too, so concurrent creations cannot both see room.
        let from_cgroup = self
            .cgroup
            .lock()
            .as_ref()
            .and_then(|cgroup| cgroup.pids_current().ok())
            .map(|count| count as u32);
        let mut processes = 0u32;
        let mut memory = 0u64;
        for process in kprocess::system_view::published_processes() {
            if !of(&process).is_within(self) {
                continue;
            }
            // A zombie has no address space left; it is not using a slot.
            let Some(bytes) = process.virtual_memory_size() else {
                continue;
            };
            processes = processes.saturating_add(1);
            memory = memory.saturating_add(bytes);
        }
        (from_cgroup.unwrap_or(processes), memory)
    }

    /// Remaining capacity: limit minus what is live and what was handed down.
    pub fn spawn_remaining(&self) -> Option<u32> {
        self.budget.lock().as_ref().map(|entry| {
            let (live, _) = self.usage();
            entry.processes.saturating_sub(live)
        })
    }

    /// Bytes the subtree may still map.
    pub fn memory_remaining(&self) -> Option<u64> {
        self.budget.lock().as_ref().map(|entry| {
            let (_, used) = self.usage();
            entry.memory_bytes.saturating_sub(used)
        })
    }

    /// The namespace bundle this task is bound to.
    pub fn namespace_binding(&self) -> Option<Arc<kns::NsProxy>> {
        self.namespaces.lock().as_ref().map(|b| b.proxy.clone())
    }

    /// The full binding, including the filesystem context a fresh mount
    /// namespace needs.
    pub fn take_namespace_binding(&self) -> Option<NamespaceBinding> {
        self.namespaces.lock().as_ref().map(|b| NamespaceBinding {
            proxy: b.proxy.clone(),
            fs: b.fs.as_ref().map(|fs| fs.clone_for_process()),
        })
    }

    /// The user this task runs on behalf of.
    pub fn initiator(&self) -> u32 {
        self.initiator
    }

    /// Which agent is carrying the task out, if one was named.
    pub fn agent(&self) -> Option<&str> {
        self.agent.as_deref()
    }
}

impl AgentTaskIdentity {
    /// Resolves every `fs.read` / `fs.write` entry to the object it names.
    ///
    /// Called once, right after the task is derived, while the caller's
    /// filesystem context is still the one the spec was written against.
    ///
    /// Resolution happens **outside** the grant lock: path lookup allocates and
    /// may take filesystem locks, which must not happen with a `SpinNoIrq` held.
    /// An entry that cannot be resolved keeps `anchor: None`, and an unbound
    /// entry grants nothing.
    pub fn bind_anchors(&self) {
        let pending: Vec<(usize, String)> = {
            let grants = self.grants.lock();
            let Some(list) = grants.as_ref() else {
                return;
            };
            list.iter()
                .enumerate()
                .filter(|(_, cap)| {
                    matches!(cap.kind, Kind::FsRead | Kind::FsWrite | Kind::NetConnect)
                })
                .map(|(index, cap)| (index, cap.target.clone()))
                .collect()
        };
        let transaction = self.active_transaction();
        let resolved: Vec<ResolvedTarget> = pending
            .into_iter()
            .map(|(index, target)| {
                let is_net = !target.contains('/');
                (
                    index,
                    resolve_anchor(&target, transaction.as_ref()),
                    is_net.then(|| parse_peer(&target)).flatten(),
                )
            })
            .collect();
        let mut grants = self.grants.lock();
        if let Some(list) = grants.as_mut() {
            for (index, anchor, peer) in resolved {
                if let Some(cap) = list.get_mut(index) {
                    match cap.kind {
                        Kind::FsRead | Kind::FsWrite => cap.anchor = anchor,
                        Kind::NetConnect => cap.peer = peer,
                        _ => {}
                    }
                }
            }
        }
    }

    /// Whether a connection to `peer` is granted.
    ///
    /// Exact address match: a grant is one endpoint, not a subnet and not a
    /// port range. Anything coarser would need a constraint language, which the
    /// capability shape deliberately does not have yet.
    pub fn permits_connect(&self, peer: (IpAddr, u16)) -> bool {
        let grants = self.grants.lock();
        let Some(list) = grants.as_ref() else {
            return true;
        };
        list.iter()
            .any(|cap| cap.kind == Kind::NetConnect && cap.peer == Some(peer))
    }

    /// Whether `access` to the object at `path` is granted.
    ///
    /// Every requested access kind must be covered by its own entry: holding
    /// `fs.read /work` does not let a task open `/work` for writing, even though
    /// the object is the same.
    pub fn permits_open(&self, path: &VfsPath, access: OpenAccess) -> bool {
        let anchored: Vec<(Kind, Anchor)> = {
            let grants = self.grants.lock();
            let Some(list) = grants.as_ref() else {
                return true;
            };
            list.iter()
                .filter_map(|cap| cap.anchor.clone().map(|anchor| (cap.kind, anchor)))
                .collect()
        };
        let required = [
            (Kind::FsRead, OpenAccess::READ),
            (Kind::FsWrite, OpenAccess::WRITE),
        ];
        for (kind, bit) in required {
            if !access.contains(bit) {
                continue;
            }
            if !anchored
                .iter()
                .any(|(held, anchor)| *held == kind && anchor.permits(path))
            {
                return false;
            }
        }
        true
    }
}

/// The `fs.*` kinds whose grants depend on where an object sits, and so can
/// change when an entry moves or gains a name. `fs.exec` is not one of them: it
/// names content, wherever that content lives.
const PLACE_KINDS: [Kind; 2] = [Kind::FsRead, Kind::FsWrite];

impl AgentTaskIdentity {
    /// Whether an `fs.write` grant covers creating `name` inside `parent`.
    pub fn permits_create(&self, parent: &VfsPath, name: &str) -> bool {
        self.permits_entry(Kind::FsWrite, parent, name)
    }

    /// Whether an `fs.write` grant covers removing `name` from `parent`.
    ///
    /// Removing an entry writes the directory that holds it, exactly as
    /// creating one does; the removed object's own grants are irrelevant.
    pub fn permits_remove(&self, parent: &VfsPath, name: &str) -> bool {
        self.permits_entry(Kind::FsWrite, parent, name)
    }

    /// Whether the entry `from_name` in `from_parent` may move to `to_name`
    /// in `to_parent`.
    ///
    /// Both ends must be writable. On top of that the move must not widen
    /// authority: whatever a grant would allow at the destination, some grant
    /// must already allow at the source, or a task holding `fs.write` on two
    /// directories could carry an object it may not read into one it may read.
    /// This is the rule Landlock enforces with `LANDLOCK_ACCESS_FS_REFER`.
    ///
    /// Both sides are judged by parent and name, never by the inode found
    /// there: a rename does not lock the name before this check runs, and a
    /// decision about one object must not be spent on another.
    pub fn permits_move(
        &self,
        from_parent: &VfsPath,
        from_name: &str,
        to_parent: &VfsPath,
        to_name: &str,
    ) -> bool {
        self.permits_create(from_parent, from_name)
            && self.permits_create(to_parent, to_name)
            && PLACE_KINDS.iter().all(|&kind| {
                !self.permits_entry(kind, to_parent, to_name)
                    || self.permits_entry(kind, from_parent, from_name)
            })
    }

    /// Whether the existing object `source` may gain the name `name` in
    /// `parent`: the new entry must be creatable, and it must not reach the
    /// object with any authority the object does not already have.
    pub fn permits_link(&self, source: &VfsPath, parent: &VfsPath, name: &str) -> bool {
        self.permits_create(parent, name)
            && PLACE_KINDS.iter().all(|&kind| {
                !self.permits_entry(kind, parent, name) || self.permits_object(kind, source)
            })
    }

    /// Whether an `fs.write` grant covers changing the attributes of `path`.
    pub fn permits_setattr(&self, path: &VfsPath) -> bool {
        self.permits_object(Kind::FsWrite, path)
    }

    /// Whether a `kind` grant covers the entry `name` in `parent`, which may
    /// not exist yet.
    fn permits_entry(&self, kind: Kind, parent: &VfsPath, name: &str) -> bool {
        let grants = self.grants.lock();
        let Some(list) = grants.as_ref() else {
            return true;
        };
        list.iter().any(|cap| {
            cap.kind == kind
                && cap
                    .anchor
                    .as_ref()
                    .is_some_and(|anchor| anchor.permits_child(parent, name))
        })
    }

    /// Whether a `kind` grant covers the existing object at `path`.
    fn permits_object(&self, kind: Kind, path: &VfsPath) -> bool {
        let grants = self.grants.lock();
        let Some(list) = grants.as_ref() else {
            return true;
        };
        list.iter().any(|cap| {
            cap.kind == kind
                && cap
                    .anchor
                    .as_ref()
                    .is_some_and(|anchor| anchor.permits(path))
        })
    }
}

impl Authority for AgentTaskIdentity {
    fn is_withdrawn(&self) -> bool {
        self.is_withdrawn_in_chain()
    }

    fn note_denied_use(&self, object: u64) {
        record(self, "use", object, false);
    }

    fn note_shared_mapping(&self, file: &Arc<VfsFile>) {
        track_shared_mapping(file);
    }
}

/// The task a process outside any Agent Task runs under.
///
/// Such a process carries [`kprocess::UnrestrictedAuthority`], which this crate
/// does not own. Every lookup on it yields this one shared object, so tasks
/// derived from unrestricted processes all hang off the same root.
fn system_task() -> Arc<AgentTaskIdentity> {
    static SYSTEM: klazy::Once<Arc<AgentTaskIdentity>> = klazy::Once::new();
    SYSTEM.call_once(AgentTaskIdentity::system).clone()
}

/// The task `authority` stands for: itself when it is one, otherwise the
/// unrestricted system task.
fn task_of(authority: Arc<dyn TaskAuthority>) -> Arc<AgentTaskIdentity> {
    authority
        .into_any()
        .downcast()
        .unwrap_or_else(|_| system_task())
}

/// The task `process` runs under.
pub fn of(process: &Process) -> Arc<AgentTaskIdentity> {
    task_of(process.task_authority())
}

/// The calling process's task, or `None` for a kernel task.
fn current_task() -> Option<Arc<AgentTaskIdentity>> {
    kprocess::task_authority::current_authority().map(task_of)
}

/// Every enforcement point outside kvfs reaches the task through this impl.
/// Each one asks [`AgentTaskIdentity::is_withdrawn_in_chain`] before any grant
/// is consulted, and records every refusal in the provenance ring.
impl TaskAuthority for AgentTaskIdentity {
    fn into_any(self: Arc<Self>) -> Arc<dyn Any + Send + Sync> {
        self
    }

    fn covers(&self, other: &dyn TaskAuthority) -> bool {
        // An authority that is not a task is the unrestricted one.
        match (other as &dyn Any).downcast_ref::<Self>() {
            Some(other) => Self::covers(self, other),
            None => self.is_unrestricted(),
        }
    }

    /// Charges the fork against every limit on the ancestor chain. Running out
    /// is `EAGAIN`, as for `RLIMIT_NPROC`: the caller had the authority, it ran
    /// out of budget.
    fn charge_fork(&self) -> KResult<()> {
        self.charge_spawn()
            .inspect_err(|_| record(self, "fork", 0, false))
    }

    fn cgroup(&self) -> Option<Arc<kcgroup::Cgroup>> {
        self.cgroup.lock().clone()
    }

    fn child_namespaces(&self) -> Option<(Arc<kns::NsProxy>, Option<fs_context::FsStruct>)> {
        self.take_namespace_binding()
            .map(|binding| (binding.proxy, binding.fs))
    }

    /// An unrestricted task stamps nothing: there is nothing to re-check.
    fn descriptor_authority(self: Arc<Self>) -> Option<Arc<dyn Authority>> {
        (!self.is_unrestricted()).then_some(self as Arc<dyn Authority>)
    }

    /// Enforces `fs.exec` on the opened image, not on the path that named it.
    ///
    /// An unrestricted task returns before hashing, so this costs nothing on
    /// the paths that existed before the contract.
    fn check_exec(&self, image: &VfsFile) -> KResult<()> {
        if self.is_unrestricted() {
            return Ok(());
        }
        let image = identity_of(image)?;
        let decision = if self.is_withdrawn_in_chain() {
            Err(KError::PermissionDenied)
        } else {
            self.check_image(&image)
        };
        if decision.is_err() {
            let target = u64::from_str_radix(&image[7..23.min(image.len())], 16).unwrap_or(0);
            record(self, "exec", target, false);
        }
        decision
    }

    /// Enforces `net.connect`: the exact literal address, nothing coarser.
    fn check_connect(&self, peer: (IpAddr, u16)) -> KResult<()> {
        if !self.is_withdrawn_in_chain() && (self.is_unrestricted() || self.permits_connect(peer)) {
            return Ok(());
        }
        record(self, "connect", pack_peer(peer), false);
        Err(KError::PermissionDenied)
    }

    /// Enforces which kinds of socket a restricted task may create at all.
    ///
    /// A task's network authority is `net.connect` to literal addresses, so it
    /// may only hold sockets whose every outbound path names such an address or
    /// a filesystem object: TCP and UDP over IPv4, and Unix sockets. Raw IP,
    /// packet, vsock and netlink sockets reach the network or the host without
    /// passing an address the task was granted. `socketpair` is not judged: its
    /// two ends are connected to each other and to nothing else.
    fn check_socket(&self, family: u32, ty: u32) -> KResult<()> {
        const AF_UNIX: u32 = 1;
        const AF_INET: u32 = 2;
        const SOCK_STREAM: u32 = 1;
        const SOCK_DGRAM: u32 = 2;

        let permitted = !self.is_withdrawn_in_chain()
            && (self.is_unrestricted()
                || family == AF_UNIX
                || (family == AF_INET && (ty == SOCK_STREAM || ty == SOCK_DGRAM)));
        if permitted {
            return Ok(());
        }
        record(
            self,
            "socket",
            (u64::from(family) << 8) | u64::from(ty),
            false,
        );
        Err(KError::PermissionDenied)
    }

    /// Reaching a Unix socket by path needs `fs.write` on the socket file
    /// itself, the same write Linux's DAC check asks for.
    fn check_unix_path(&self, path: &VfsPath) -> KResult<()> {
        self.judge_change("unix", path, |task| {
            Ok(task.permits_object(Kind::FsWrite, &logical_path(task, path)?))
        })
    }

    /// Abstract names live outside the filesystem, so no grant can name them.
    /// A restricted task may reach one only if its own task or a task derived
    /// from it bound it -- the scoping Landlock applies to the same sockets.
    fn check_unix_abstract(&self, binder: Option<&dyn TaskAuthority>) -> KResult<()> {
        if self.is_withdrawn_in_chain() {
            record(self, "unix", 0, false);
            return Err(KError::PermissionDenied);
        }
        if self.is_unrestricted() || self.is_self_or_ancestor_of(binder) {
            return Ok(());
        }
        record(self, "unix", 0, false);
        Err(KError::PermissionDenied)
    }

    /// A restricted task may only join namespaces of the bundle it was created
    /// in: joining anything else would change what the task *is*, not just what
    /// it can see. `unshare` is not gated -- fresh namespaces only narrow.
    fn check_setns(&self, target: &kns::NsFd) -> KResult<()> {
        if !self.is_withdrawn_in_chain()
            && (self.is_unrestricted()
                || self
                    .namespace_binding()
                    .is_some_and(|bundle| bundle.contains(target)))
        {
            return Ok(());
        }
        record(self, "setns", 0, false);
        Err(KError::PermissionDenied)
    }

    /// A restricted task reaches only processes of its own task and of tasks
    /// derived from it: Landlock's signal scope, applied as well to the other
    /// ways one process acts on another (scheduling, limits, process group,
    /// copying a descriptor). Processes outside any task run under the
    /// unrestricted authority, which no restricted task derives, so the Broker
    /// and the rest of the system are out of reach.
    ///
    /// Revocation does not narrow this. Everything it could reach is in the
    /// revoked subtree already, so reaching it gains nothing, and refusing
    /// would leave a revoked shell unable to stop or wait out its own children.
    fn check_reach(&self, target: &dyn TaskAuthority, target_pid: u32) -> KResult<()> {
        if self.is_unrestricted() || self.is_self_or_ancestor_of(Some(target)) {
            return Ok(());
        }
        record(self, "reach", u64::from(target_pid), false);
        warn!("agent task {}: pid {target_pid} is outside its subtree; refused", self.id);
        Err(KError::OperationNotPermitted)
    }

    /// A restricted task is refused every syscall no other hook judges, so an
    /// enforcement point nobody wired yet stays closed instead of open. The
    /// refusal is `EPERM`, the answer Linux gives an unprivileged caller of
    /// most of these (`mount`, `reboot`, `sethostname`, ...).
    fn check_unhooked(&self, sysno: u32) -> KResult<()> {
        if self.is_unrestricted() {
            return Ok(());
        }
        record(self, "syscall", u64::from(sysno), false);
        Err(KError::OperationNotPermitted)
    }

    /// Enforces the memory limit against what the subtree has mapped **right
    /// now**: a counter decremented on every unmap, failure and exit path
    /// drifts, and a drifted limit is worse than none because it looks
    /// enforced. Over a limit is `ENOMEM`, as for `RLIMIT_AS`.
    ///
    /// Revocation deliberately does **not** close this point. Memory is a
    /// budget, not authority over an object: refusing a revoked task's next
    /// allocation would turn revoke into a kill at whatever moment the allocator
    /// next asks. File-backed mappings still need a descriptor, and
    /// `Files::get_file` refuses withdrawn ones.
    fn check_memory(&self, additional: u64) -> KResult<()> {
        if self.is_unrestricted() {
            return Ok(());
        }
        let (_, used) = self.usage();
        let wanted = used.saturating_add(additional);
        let mut current = Some(self);
        while let Some(entry) = current {
            if let Some(limit) = *entry.budget.lock()
                && wanted > limit.memory_bytes
            {
                record(self, "map", additional, false);
                return Err(KError::NoMemory);
            }
            current = entry.parent.as_deref();
        }
        Ok(())
    }
}

/// Enforces [`AgentTaskIdentity::permits_open`] for every user open, and the
/// `permits_*` rules for every change that does not open anything.
struct AgentTaskOpenPolicy;

impl OpenAccessPolicy for AgentTaskOpenPolicy {
    fn check_open(
        &self,
        path: &VfsPath,
        access: OpenAccess,
    ) -> KResult<Option<Arc<dyn Authority>>> {
        // A kernel task has no agent identity; every user open that reaches
        // here on its behalf was already authorised by the syscall layer.
        let Some(task) = current_task() else {
            return Ok(None);
        };
        if task.is_withdrawn_in_chain() {
            record(
                &task,
                "open",
                inode_number(path.dentry()).unwrap_or(0),
                false,
            );
            return Err(KError::PermissionDenied);
        }
        if task.is_unrestricted() {
            return Ok(None);
        }
        let logical_path = match task.active_transaction() {
            Some(transaction) => transaction.logical_path(path)?,
            None => None,
        };
        let authorization_path = logical_path.as_ref().unwrap_or(path);
        if task.permits_open(authorization_path, access) {
            // The descriptor carries the grant with it, so revoking the task
            // later reaches this open too, not only the next one.
            Ok(Some(task as Arc<dyn Authority>))
        } else {
            record(
                &task,
                "open",
                inode_number(path.dentry()).unwrap_or(0),
                false,
            );
            Err(KError::PermissionDenied)
        }
    }

    fn check_create(&self, parent: &VfsPath, name: &str) -> KResult<()> {
        check_change("create", parent, |task| {
            Ok(task.permits_create(&logical_path(task, parent)?, name))
        })
    }

    fn check_remove(&self, parent: &VfsPath, name: &str) -> KResult<()> {
        check_change("remove", parent, |task| {
            Ok(task.permits_remove(&logical_path(task, parent)?, name))
        })
    }

    fn check_move(
        &self,
        from_parent: &VfsPath,
        from_name: &str,
        to_parent: &VfsPath,
        to_name: &str,
    ) -> KResult<()> {
        check_change("rename", from_parent, |task| {
            Ok(task.permits_move(
                &logical_path(task, from_parent)?,
                from_name,
                &logical_path(task, to_parent)?,
                to_name,
            ))
        })
    }

    fn check_link(&self, source: &VfsPath, parent: &VfsPath, name: &str) -> KResult<()> {
        check_change("link", parent, |task| {
            Ok(task.permits_link(
                &logical_path(task, source)?,
                &logical_path(task, parent)?,
                name,
            ))
        })
    }

    fn check_setattr(&self, path: &VfsPath) -> KResult<()> {
        check_change("setattr", path, |task| {
            Ok(task.permits_setattr(&logical_path(task, path)?))
        })
    }
}

/// Where `path` sits for authorization: inside an active transaction the task
/// works on a staged copy, and its grants name the real workspace that copy
/// stands for.
fn logical_path(task: &AgentTaskIdentity, path: &VfsPath) -> KResult<VfsPath> {
    let logical = match task.active_transaction() {
        Some(transaction) => transaction.logical_path(path)?,
        None => None,
    };
    Ok(logical.unwrap_or_else(|| path.clone()))
}

/// Judges one namespace or attribute change by the calling task; a kernel
/// task has no agent identity and is not judged.
fn check_change(
    event: &'static str,
    object: &VfsPath,
    permits: impl FnOnce(&AgentTaskIdentity) -> KResult<bool>,
) -> KResult<()> {
    current_task().map_or(Ok(()), |task| task.judge_change(event, object, permits))
}

impl AgentTaskIdentity {
    /// Whether `other` is this task or a task derived from it. An authority
    /// that is not a task (the unrestricted one) never is.
    fn is_self_or_ancestor_of(&self, other: Option<&dyn TaskAuthority>) -> bool {
        let mut task = other.and_then(|other| (other as &dyn Any).downcast_ref::<Self>());
        while let Some(entry) = task {
            if core::ptr::eq(entry, self) {
                return true;
            }
            task = entry.parent.as_deref();
        }
        false
    }

    /// Judges one change to `object` by this task.
    ///
    /// A withdrawn task is refused everything, before its grants are consulted;
    /// an unrestricted one is not judged at all. Every refusal is audited as
    /// `event` against `object`'s inode, the directory for an entry change.
    fn judge_change(
        &self,
        event: &'static str,
        object: &VfsPath,
        permits: impl FnOnce(&Self) -> KResult<bool>,
    ) -> KResult<()> {
        let target = inode_number(object.dentry()).unwrap_or(0);
        if self.is_withdrawn_in_chain() {
            record(self, event, target, false);
            return Err(KError::PermissionDenied);
        }
        if self.is_unrestricted() || permits(self)? {
            return Ok(());
        }
        record(self, event, target, false);
        Err(KError::PermissionDenied)
    }
}

/// Installs the open policy once, at boot.
#[macros::register_init]
fn install_agent_task_open_policy() {
    let _ = kvfs::register_open_access_policy(Some(Arc::new(AgentTaskOpenPolicy)));
}

unittest::path_mod_test!(task_tests, "../ut-tests/task.rs");

/// Packs a peer address into the ring's single `u64` target slot.
///
/// IPv4 keeps all four octets and the port; IPv6 keeps its first 32 bits. The
/// ring is for "what was refused, for whom", not for replaying bytes.
fn pack_peer((ip, port): (IpAddr, u16)) -> u64 {
    match ip {
        IpAddr::V4(v4) => (u64::from(u32::from(v4)) << 16) | u64::from(port),
        IpAddr::V6(v6) => {
            let head = u32::from_be_bytes(v6.octets()[..4].try_into().unwrap_or([0; 4]));
            (u64::from(head) << 32) | u64::from(port)
        }
    }
}

/// Creates the cgroup that will enforce `limit` for the child task.
///
/// Best effort by design: a guest without an active pids controller still gets a
/// working contract, one check weaker. Failing the whole derivation because the
/// hierarchy is missing would make the mechanism depend on a mount that belongs
/// to the container layer, not to the task model.
fn bind_cgroup(child_id: u64, limit: u32) -> Option<Arc<kcgroup::Cgroup>> {
    if limit == 0 {
        return None;
    }
    let parent = current().try_as_thread()?.cgroup()?;
    let node = parent
        .create_child(&format!("agent-task-{child_id}"))
        .ok()?;
    node.set_pids_max(Some(limit as usize)).ok()?;
    Some(node)
}
