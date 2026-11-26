# kagent — Design

## Scope and crate boundary

`kagent` holds the Agent Task: delegated, revocable authority as a kernel
object. It owns `AgentTaskIdentity`, its enforcement, the provenance ring, the
shared-mapping index used by revocation, and the `agent_ctl` private syscall.
The full argument for the design lives in `docs/agent-task-architecture.md`;
this document records what the crate enforces and where.

Dependency direction: `kagent` → `kprocess`, `kvfs`, `knet`, `kns`, `ktxn`,
`koverlay`. Nothing below it depends on it. The mainline crates expose hooks,
and this crate implements them:

| Hook | Owner | Called from | What `kagent` supplies |
|---|---|---|---|
| `kprocess::TaskAuthority` | kprocess | fork (`charge_fork`, `child_namespaces`, `cgroup`), `install_task_authority`, exec, connect, addressed send, socket, Unix socket reach, setns, mmap | `impl TaskAuthority for AgentTaskIdentity` |
| `kvfs::OpenAccessPolicy` | kvfs | open, create, remove, rename, link, setattr | `AgentTaskOpenPolicy`, registered at boot |
| `kvfs::Authority` | kvfs | every descriptor use (`Files::get_file`, `fcntl` locks), shared-file faults, `mmap` of a stamped file | the task itself, stamped on descriptors it authorised |
| private syscall range | ksyscall | `handle_syscall`, after seccomp | `syscall::dispatch`; ksyscall passes the fork in as a callback |

Every `Process` carries an `Arc<dyn TaskAuthority>`. A process outside any
Agent Task carries `kprocess::UnrestrictedAuthority`; `kagent` maps that to its
own shared system task (id 0), so tasks derived from unrestricted processes all
hang off one root. Getting the concrete task back is a type-id comparison
(`TaskAuthority::into_any`), paid only where a hook needs the task itself; the
per-descriptor check goes through `kvfs::Authority` and never through the
process.

`agent_fork` is the one command that needs the clone machinery, which lives in
`ksyscall`. Rather than reach back up, `syscall::dispatch` takes the fork as a
callback: `ksyscall` builds an ordinary `CloneRequest` with the authority bound,
and `kprocess` binds it inside `fork_process_runtime` before the child is
published.

## Contract object and revocation

`src/task.rs` owns `AgentTaskIdentity`: every `Process` holds a non-`Option`
`TaskAuthority`, and an Agent Task is derived only by narrowing (`derive`) from
its parent's. The
full design and its argument live in `docs/agent-task-architecture.md` at the
repository root; this section records what the crate enforces and where.

- **Enforcement points.** derive, fork, exec (image SHA-256), open
  (`check_open` on the resolved object), creation by `O_CREAT`, `mkdir`,
  `mknod` and `symlink` (`check_create` on the parent and name, before the
  entry exists), removal (`check_remove`), rename and hard link (`check_move`,
  `check_link`), attribute changes (`check_setattr`), socket creation
  (`check_socket`), connect and addressed sends (literal peer), Unix socket
  reach (`check_unix_path`, `check_unix_abstract`), setns (bundle membership),
  mmap (subtree budget), acting on another process (`check_reach`) and every
  syscall no other hook judges (`check_unhooked`). kvfs, knet, posix, kexec
  and ksyscall call
  in through `kvfs::OpenAccessPolicy` or `kprocess::TaskAuthority`; none of
  them names this crate.
- **Namespace and attribute changes.** Creating or removing an entry writes
  its directory, so both need an `fs.write` grant covering the entry
  (`permits_create`, `permits_remove`); changing mode, owner, times, length
  by name or extended attributes needs `fs.write` on the object
  (`permits_setattr`). A rename needs both ends writable, and a rename or link
  must not widen authority: every `fs.read`/`fs.write` grant that would cover
  the destination must already cover the source (`permits_move`,
  `permits_link`), the rule Landlock enforces with
  `LANDLOCK_ACCESS_FS_REFER`. Moves are judged by parent and name, never by
  the inode found there, because the name is not locked when the check runs.
  Inside a transaction every path is first mapped to its logical workspace
  path, as for opens.
- **Sockets.** A restricted task may create only IPv4 TCP and UDP sockets and
  Unix sockets (`check_socket`): raw IP, packet, vsock and netlink sockets reach
  the network or the host without naming an address the task was granted.
  A datagram sent to an explicit inet address is judged like a connect to it.
  A pathname Unix socket needs `fs.write` on the socket file itself, the write
  Linux's DAC check asks for; an abstract name, which no grant can name, is
  reachable only if a process of the caller's task or of a task derived from
  it bound it (the binder's authority, recorded at bind), the scoping Landlock applies to
  the same sockets. knet resolves both kinds of name in one place, so connect
  and `sendto` share the check. Inet and Unix connects bind the descriptor's
  authority, so revoking cuts established flows of both kinds. `socketpair` is
  not judged.
- **Other processes.** A restricted task reaches only processes of its own
  task and of tasks derived from it (`check_reach`): Landlock's signal scope,
  applied to every way one process acts on another. ksyscall asks before
  `kill`, `tkill`, `tgkill`, `rt_sigqueueinfo`, `rt_tgsigqueueinfo` and
  `pidfd_send_signal`, before copying a descriptor out of another process
  (`pidfd_getfd`), and before changing another process's scheduling
  (`setpriority`, `sched_setaffinity`, `sched_setscheduler`, `sched_setparam`,
  `sched_setattr`), its limits (`prlimit64` with a new limit) or its process
  group (`setpgid`). A group or broadcast `kill` signals the members the caller
  reaches and fails with `EPERM` only if it reaches none. Processes outside any
  task, the Broker among them, run under the unrestricted authority and are
  out of reach. Before this hook `kill` had no permission check at all, so a
  task could signal the Broker or `kill(-1)` the system. Revocation does not
  narrow reach: everything reachable is in the revoked subtree already.
- **Default deny.** ksyscall classifies every syscall it dispatches by the
  hook it passes (`core/ksyscall/src/syscall_class.rs`) and asks
  `check_unhooked` for the ones it classifies as denied or not at all; a
  restricted task gets `EPERM`, audited as `syscall` with the number. A
  network-configuration `ioctl` asks the same. So a hook nobody wrote yet, or
  a syscall added without a decision, fails closed for a task instead of open.
- **Revocation is chain-wide.** Every acquisition point asks
  `is_withdrawn_in_chain()`, so revoking a task also withdraws its
  descendants. `is_revoked()` is display-only.
- **Held authority.** The open policy returns the task as the descriptor's
  `kvfs::Authority`; socket connects bind `descriptor_authority()`. Shared file
  mappings of stamped files are indexed in `SHARED_MAPPED` (weak references);
  `revoke()` calls `zap_withdrawn_mappings()`, whose count is recorded in the
  audit entry.
- **Memory is not withdrawn.** `check_memory` keeps enforcing the budget but
  does not refuse a revoked task: memory is a budget, not authority over an
  object, and refusing the next allocation would turn revoke into a kill at
  whatever moment the allocator next asks. Private file mappings are left
  alone for the same reason. A file-backed mapping still needs a descriptor,
  which `Files::get_file` refuses once the authority is withdrawn.
- **Audit.** A fixed 128-entry ring (`record`) keeps derive, revoke, end and
  every refusal (`open`, `create`, `remove`, `rename`, `link`, `setattr`,
  `socket`, `connect`, `unix`, `map`, `use`, `reach` with the target pid,
  `syscall` with the syscall number, ...). It is memory
  only; nothing is persisted.

## Private syscall range

Linux reserves `__NR_arch_specific_syscall ..= __NR_arch_specific_syscall + 15`
(`244..=259` on the generic table) for syscalls an architecture defines for
itself. The constant is a range base, not a syscall, so it never appears in the
generated `linux_sysno::Sysno` table — that absence is why the numbers are free.

The range is per-architecture and this tree already fills it elsewhere: `arm`
maps `244..=247` to the `io_*` family and `riscv64` maps `258..=259` to
`riscv_hwprobe` and `riscv_flush_icache`. Only `aarch64` and `loongarch64` leave
it empty, so `kagent::syscall` claims it on those architectures only.

Two properties matter when reviewing changes here:

- **seccomp runs first.** `ksyscall`'s private dispatch evaluates the filter
  chain before forwarding to `kagent::syscall::dispatch`: a filter that cannot observe a syscall cannot deny it, so
  dispatching ahead of `evaluate_seccomp` would open a hole in every sandbox.
- **unknown numbers keep the old order.** Ordinary unknown syscall numbers still
  report `ENOSYS` before seccomp, so this path does not change their behaviour.
  Unifying the two orders is tracked separately.

### One number: `agent_ctl`

Only **244** is assigned: `long agent_ctl(uint32_t cmd, const void *attr,
size_t size)`. Every Agent Task operation is a *command* of it, the shape of
`bpf(2)`. The per-operation numbers this replaced (244–255, one per call) ran
out of room after twelve operations; a command space does not.

- `cmd` (arg0) selects the operation. It is a register value, so a seccomp
  filter can still allow or deny one operation (`ld [16]` on `args[0]`)
  instead of the whole facility.
- `attr` (arg1) points to an argument block of little-endian `u64` words, one
  per field, in the order the table below lists them. Pointers and file
  descriptors are widened to a word; a descriptor word must fit an `i32`
  (`EBADF` otherwise).
- `size` (arg2) is the block length in bytes and must be a multiple of 8.

The block follows the extensible-struct rules `clone3`, `openat2` and
`sched_setattr` use: a shorter block (down to the command's minimum) reads the
missing fields as zero, and a longer block is accepted only when every byte
past the fields this kernel knows is zero (`E2BIG` otherwise, and for any size
above one page). A new field is therefore an ABI-compatible addition, and a new
operation is a new command, never a new number.

| cmd | name | fields (min) | returns |
|-----|------|--------------|---------|
| 0 | `TASK_CREATE` | spec ptr, agent ptr (0 = none), ns flags (1) | task fd |
| 1 | `TASK_ENTER` | task fd (1) | `0` |
| 2 | `TASK_STATUS` | task fd, buf, len (3) | untruncated length |
| 3 | `IMAGE_ID` | fd, buf, len (3) | untruncated length |
| 4 | `TASK_FORK` | task fd (1) | child pid in the parent, `0` in the child |
| 5 | `TASK_SELF` | buf, len (2) | untruncated length |
| 6 | `AUDIT` | buf, len (2) | untruncated length |
| 7 | `TASK_REVOKE` | task fd (1) | `0` |
| 8 | `TASK_END` | task fd (1) | processes targeted by the kill |
| 9 | `TXN_CREATE` | task fd, root dir fd, flags (2) | txn fd |
| 10 | `TXN_CTL` | txn fd, op, arg (2) | `0` |
| 11 | `TXN_READ` | txn fd, kind, offset, buf, len (5) | untruncated length |

An unknown command is `EINVAL` (the syscall exists, the request does not);
every other number in `245..=259` is `ENOSYS`, so a caller can still probe for
the facility without confusing "not implemented" with "denied".

The text below names operations by their former call names
(`agent_task_create` = `TASK_CREATE`, and so on); the semantics did not change.

`spec` is a NUL-terminated text blob, one capability per line
(`fs.read /work`, `fs.write /work`, `fs.exec sha256:...`, `net.connect host:port`,
`spawn N`). Text is a deliberate ABI choice: it keeps the format debuggable,
avoids a packed-struct versioning problem, and lets the same file drive both the
userspace prototype and the kernel. Parsing happens on `agent_task_create`,
which is not a hot path; the parsed form is what gets inherited.

### Semantics

`agent_task_create` derives a child identity from the caller's identity and
returns an fd that owns it. Entries the caller's identity does not cover are
**dropped, not rejected**: over-asking is futile rather than fatal, because
rejecting the whole request pushes callers toward asking for less than they
need. The returned task is always a subset of the caller's authority.

`agent_task_enter` installs the fd's identity on the calling process, and only
when the current identity already covers it. This is the single place authority
could widen, so it is the single place that checks; it is also the only way to
*narrow* a process, which a runtime needs in order to hand a child less
authority than it holds itself.

`agent_task_status` copies a textual description into the caller's buffer and
returns the untruncated length, so a short buffer truncates rather than fails.

`agent_task_image_id` reports the `sha256:<hex>` identity the kernel itself
would use for an opened file. It exists because a runtime has to build an
`fs.exec` entry from something, and the only honest source is the kernel's own
answer: hashing in userspace would create two implementations that can disagree,
and the disagreement would be the bypass.

### Fork binding

`agent_fork` forks a child that is **born** holding the identity named by `fd`.
It exists because `fork` + `agent_task_enter` has a window: between the two
calls the child is running with its parent's full authority and has merely not
dropped it yet. That is a real interval, not a theoretical one -- the child can
execute anything the parent can during it.

The binding happens inside `fork_process_runtime`, after the child `Process`
exists and before it is published:

```text
fork_with_tree_parent() -> bind_task_authority() -> AttachedForkProcess::new()
                                                            |
                                                    (nothing can run yet)
```

Two consequences worth stating:

- **The coverage check happens before the fork.** Once the child is attached to
  the process tree there is no identity to check it against that would not also
  risk leaking a half-built child on the error path, so `agent_fork` proves
  `caller_task.covers(task)` while only the caller's identity is in scope, and
  the fork path then binds without re-checking (`Process::bind_task_authority`).
- **`agent_task_self` exists because of it.** A child cannot report what it was
  born with unless it can ask; having the parent tell it would be exactly the
  kind of user-space bookkeeping this design removes.

### Enforcement: `fs.read` / `fs.write`

Opens are decided in `VfsFileBuilder::vfs_open` (`fs/kvfs/src/file.rs:680`), on
the **resolved** path, in the same call that binds the descriptor to it. kvfs
cannot know about agent tasks, so the check is inverted like the device policy:
kvfs exports `OpenAccessPolicy`, and `kagent` registers one at boot
(`#[macros::register_init]`). With no policy registered, opens are unrestricted.

What makes this different from a path check is not where the hook sits but what
the grant is bound to. When a task is derived, every `fs.read` / `fs.write` entry
is resolved once (`AgentTaskIdentity::bind_anchors`) into an [`Anchor`]:

| Target at grant time | Anchor | Matches |
|---|---|---|
| an existing inode | `Node { sb, ino }` | that inode, and every descendant if it is a directory |
| a path that does not exist yet | `Entry { sb, parent_ino, name }` | that parent inode plus that name |

Enforcement then compares inodes, never strings.

The consequence is the one worth demonstrating: a grant on `/work` **follows the
directory** when it is renamed, and a different directory that takes the name
`/work` is **not** covered. A path-based rule gives the opposite answer on both
counts, which is exactly how the userspace supervisor was defeated
(`agent-task-demo --kernel-read` reproduces it in the guest).

Four details:

- Inside an active transaction, resolution goes through
  `Transaction::logical_path` first. Every check maps the object it judges
  back to the real workspace before comparing; a task derived by a process
  already working in the staged copy (the Broker worker deriving a per-call
  task) would otherwise bind its anchors to staged objects that no check ever
  compares against, and be denied everything.
- `O_PATH` descriptors are exempt. They carry no read or write right in Linux,
  and the object behind one is only reachable through another open, which is
  checked again.
- An entry that could not be resolved keeps `anchor: None` and grants nothing.
  Failing closed matters here: a grant that cannot be bound to an object would
  have to be checked by name, which is the thing being avoided.
- Resolution runs outside the grant lock. Path lookup allocates and may take
  filesystem locks; doing that under a `SpinNoIrq` would be a deadlock, not a
  performance question.

Pseudo files created by the kernel (`alloc_file_pseudo`) are not checked: they
have no user-supplied path and no backing content.

### Limits and usage

`spawn N` and `mem BYTES` are **limits**, not authorities: they live in
`Budget { processes, memory_bytes }` next to the grant set rather than inside it,
and a child's value is clamped to its parent's.

Usage is not a counter. `AgentTaskIdentity::usage()` counts the live process set
each time it is asked:

```text
usage().processes      = processes whose identity is within this task
usage().memory_bytes   = sum of their mapped bytes
```

That is the whole convergence. The previous design kept a `live` counter and had
to give the unit back on exit, on every failed fork, and on every path a later
change might add; three of those four were already load-bearing. Deriving the
number deletes the class of bug instead of documenting it. What it costs is a
scan of the published process table, only for restricted tasks.

Two enforcement points:

| where | check | errno |
|---|---|---|
| `fork` / `clone` / `agent_fork` | `usage().processes + 1` against every ancestor's `processes` | `EAGAIN` |
| `mmap` | `usage().memory_bytes + length` against every ancestor's `memory_bytes` | `ENOMEM` |

Each walks the ancestor chain, so the root's limit binds the whole subtree and a
child with a larger number is simply clamped.

**Known limitation:** the check is not a reservation. Concurrent forks can each
observe room and overshoot by the number in flight, because a process that does
not exist yet is not counted. Closing that needs the count to live where the
creation is serialised, which is what the cgroup pids controller already does --
the honest fix is to read usage from there rather than to reintroduce a counter.

### Where the process count comes from

`usage().processes` prefers the task's **cgroup**:

- `agent_task_create` creates `agent-task-<id>` under the caller's cgroup and
  sets `pids_max` to the requested limit (best effort).
- `agent_fork` migrates the child into it; `agent_task_enter` migrates the
  calling process, so "runs under the task" and "is counted by the task" cannot
  disagree.
- `pids_current` counts live **and reserved** tasks, which is what closes the
  check-then-create race the derived count cannot see.

The fallback matters and is therefore **visible**: with no active pids
controller, `describe` reports `pids limited by counting` instead of
`pids limited by cgroup`. The guest this was developed against has no active
hierarchy, so the verified path today is the fallback; the cgroup path is
implemented but dormant there.

One semantic point that fell out of the move: **entering a task consumes a
slot.** `spawn 4` bounds four live processes including the one that entered, so
it admits three children. That is what the cgroup would enforce, and the demo
now asserts it instead of assuming the entering process is free.

### Enforcement: `net.connect`

A grant is bound to a **literal address** (`10.0.0.5:443`), and the check runs in
`connect_with_cred`, on the address the kernel is about to dial.

A name cannot be the unit. Verifying `api.internal:443` would require resolving
it inside the kernel, on the syscall path, which puts DNS in the TCB and lets a
racing resolver decide what the check compares -- the same shape of bug that made
path-based checks useless. A hostname in a spec therefore grants **nothing**; a
runtime that wants to reach a name resolves it first and derives an entry for the
resulting address.

Matching is exact: one endpoint, no subnets, no port ranges.

A **hostname is rejected at parse time** (`EINVAL`), not accepted and bound to
nothing. Binding nothing would be the worst of the two: the spec would still
read as granted while every connect failed, and the failure would show up far
from its cause. The rule follows from the layer split -- a name belongs to the
intent the runtime received; an address belongs to the contract the kernel can
verify.

### Identity: initiator and agent

`AgentTaskIdentity` records `initiator: u32` and `agent: Option<Box<str>>`.

- The **initiator** comes from the caller's credentials at creation, never from
  the spec: an agent that could name its own initiator could name someone else's.
- The **agent** is a label passed as the second argument of `agent_task_create`.
  It is not authority; it exists so the system, not the agent's own logs, can
  answer "which agent did this".

### Revocation

`agent_task_revoke(fd)` marks the task revoked; every later check refuses,
whatever the grants say. All six entry points check it before anything else, so
revocation is not "remove the grants" -- the grants stay readable, they simply
stop working. That distinction matters for audit: the record still shows what the
task was allowed, and the revocation shows when that stopped being true.

Revocation denies authority only. It does **not** kill the processes: ending them
is a resource decision, and a contract that silently killed on revoke would make
callers afraid to use it. The boot task cannot be revoked -- something has to
remain able to run.

### Ending a task

`agent_task_end(fd)` is revocation plus reclamation: it marks the task revoked,
then delivers `SIGKILL` to every process **running under it**, and records how
many were targeted.

Two rules decide who dies, and both took a wrong answer to find:

- **Ownership is the identity a process runs under, not the one that paid for
  it.** `agent_fork` charges the parent's budget but binds the child to the
  task; matching on the charge reclaimed nothing at all.
- **The subtree counts.** A child task's processes are still work the parent
  authorised, so `is_within` walks the parent chain. Ending at the root of a
  task tree reclaims the tree.

The caller survives unless it is itself running under the task -- which is what
lets a runtime end a task from one of its own threads.

### Provenance

Denials and derivations are appended to a fixed-size ring in the kernel
(`task::record`), readable with `agent_task_audit`:

```text
1 task=0 uid=0 agent=0000000000000000 derive 1 allow
2 task=1 uid=0 agent=28827a5ac73bed8b revoke 0 allow
3 task=1 uid=0 agent=28827a5ac73bed8b open c0 deny
```

Each record carries the user, the agent label (hashed: the ring is fixed-size),
the task, the operation, and a target -- inode for `open`, packed address for
`connect`, digest prefix for `exec`, child id for `derive`. Without the target the
ring would only answer "which task was refused", never "what was refused".

The events kept are exactly the ones a compromised runtime would stop writing
down. A full audit trail (file contents, arguments, replay) is userspace's job;
this ring answers "what did the kernel refuse, and for which task".

### Enforcement: `fs.exec`

`fs.exec` is enforced in `ExecRequest::prepare` on the **already-opened** file,
after `open_exec_file` and before the `BinPrm` is built
(`process/kexec/src/loader.rs:242`). Three properties make this different from a
path check:

- the identity is computed from the same bytes the loader is about to map, so
  there is no window between decision and use;
- an unrestricted task returns before hashing, so boot and every un-narrowed
  process pay nothing;
- a kernel-task context (`try_as_thread()` is `None`) is allowed through: boot
  spawns init by exec'ing from a kernel task, and that path has no task identity
  to check. Using `as_thread()` here panics, which is how this was found.

Reading uses `VfsFile::read_from` with a caller-owned offset, so hashing does
not disturb the loader's own file position.

### Inheritance

`Process` carries its `TaskAuthority` as a **non-optional** field, and
`Process::prepare_with_task_number` is the only place a process is constructed.
A child therefore cannot exist without an identity, and a new fork path cannot
forget to derive one: both would be compile errors rather than review items.

`core/ksyscall/ut-tests/dispatch/tests.rs` covers the range boundaries and
the seccomp-visibility property; `ut-tests/syscall.rs` the argument block; `ut-tests/task.rs` covers
parsing, covering, narrowing, the drop-not-reject rule, and the non-widening
invariant; `process/kprocess/ut-tests/task_authority.rs` covers fork binding
and that installing never widens.
