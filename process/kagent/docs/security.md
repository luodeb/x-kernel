# kagent — Security and reliability

## Trust boundary

An Agent Task is the authority a delegated piece of work may exercise. The
caller of `agent_ctl` is untrusted: every argument block, spec string and
descriptor is validated here. The tasks themselves are trusted kernel state;
what this crate must guarantee is that authority only ever narrows, that a
refusal cannot be routed around by naming the same object differently, and
that revocation reaches authority already handed out.

This crate sits above the hooks it implements (`kprocess::TaskAuthority`,
`kvfs::OpenAccessPolicy`, `kvfs::Authority`). A hook call site that is missing
is therefore a hole this crate cannot see; the call sites are listed in
`docs/design.md` and covered by the probes in the research repository
(revocation residual, guardscope paths).

## Threats

| ID | Asset / threat | Severity | Trigger | Existing response and residual risk |
|---|---|---|---|---|
| T-01 | `agent_task_enter` installs a wider identity than the caller holds, turning the narrowing API into an escalation API | High | any task holding a task fd it created | `Process::install_task_authority` rejects any target the current identity does not cover, so the only reachable states are equal or narrower; the check lives at the single write site rather than at the syscall, so future callers inherit it |
| T-02 | A restricted task executes an image its `fs.exec` entries do not cover, because the check used a path rather than the bytes | High | `execve`/`execveat` on any path, including a rename or a hardlink of a permitted image | `TaskAuthority::check_exec` hashes the already-open `VfsFile` and compares the `sha256:<hex>` identity with the task's `fs.exec` entries; a name never covers anything, and an image over `MAX_IMAGE_BYTES` is refused rather than allowed unchecked |
| T-03 | A child runs with its parent's full authority between `fork` and `agent_task_enter`, and can act in that interval | High | any fork path that narrows after the fact | `agent_fork` binds the derived identity inside `fork_process_runtime`, after process creation and before publication, so no runnable instant exists; the coverage check runs before the fork because afterwards there is no identity left to check against |
| T-04 | A restricted task reads or writes an object its `fs.read` / `fs.write` entries do not cover, by renaming the target or substituting a directory at the granted path | High | rename, symlink swap, mount namespace games on a path that was already granted | grants are bound to `(superblock, inode)` at derivation time and enforced on the resolved path in `vfs_open`; a name never covers anything, and an entry that cannot be resolved grants nothing |
| T-05 | A task exceeds its resource limits by creating or mapping repeatedly | Medium | `agent_task_create`, `fork`, `clone`, `agent_fork`, `mmap` | limits live in `Budget` and usage is derived from the live process set (`AgentTaskIdentity::usage`); a fork checks the ancestor chain against `processes` and fails `EAGAIN`, an `mmap` checks it against `memory_bytes` and fails `ENOMEM` |
| T-06 | A task reaches a peer its `net.connect` entries do not cover, by using a name whose resolution is attacker-influenced | High | `connect` with a hostname, DNS rebinding, a resolver inside the workload | grants bind to literal addresses and are checked in `connect_with_cred` against the address about to be dialled; a hostname grants nothing, so a spec that uses one fails closed |
| T-07 | A denial leaves no evidence, so an operator cannot tell what the contract actually stopped | Medium | any refused `derive`/`fork`/`exec`/`open`/`connect` | every refusal and derivation is appended to a fixed-size kernel ring, readable with `agent_task_audit`; the runtime cannot suppress an entry it did not write |
| T-08 | A restricted task joins a namespace outside the bundle it was created in, gaining a different `/`, network or process view | High | `setns` via namespace fd or pidfd | the bundle is captured at creation and `check_setns` refuses any target that is not a member, before the proxy is rebuilt; `unshare` stays allowed because it can only narrow |
| T-09 | Authority granted for a task cannot be taken back, so a compromised agent keeps its capabilities for the life of the task | High | any granted task, after the operator notices | `agent_task_revoke` marks the task revoked and every enforcement point checks the ancestor chain first; the grants remain readable but stop working, so the audit record still shows what was allowed and when it stopped |
| T-10 | A denial is recorded without saying what was denied, making the trace useless for attribution | Medium | any refused operation | every record carries user, agent label hash, task, operation and a target (inode, packed peer, digest prefix, child id) |
| T-11 | Ending a task leaves its processes running, so a revoked task keeps consuming resources and can still act through work started before revocation | High | any task whose authority was withdrawn | `agent_task_end` revokes and then kills every process running under the task or a descendant task, delivered as `SIGKILL` through the normal exit path; the count is recorded |
| T-12 | A malformed `agent_ctl` argument block is read past its end, misparsed, or silently truncated so a newer caller's field is ignored | Medium | `attr`/`size` of `agent_ctl` | `load_attr` requires a multiple of 8 and the command's minimum (`EINVAL`), caps `size` at one page and refuses nonzero bytes past the known fields (`E2BIG`), copies through `load_vm_vec` (`EFAULT` on a bad block), and narrows descriptor words with `i32::try_from` (`EBADF`); `ut-tests/syscall.rs` covers each rejection |
| T-13 | Authority survives revocation through objects acquired earlier | High | Enforcement only at acquisition; a revoked task keeps using open descriptors, connected sockets or shared mappings | Descriptors and sockets carry the task as `kvfs::Authority`, re-checked on every `get_file`; shared mappings are zapped on revoke and re-checked on fault; checks walk the ancestor chain. Residual: private file mappings, I/O already blocked in a call, `accept`ed connections, epoll readiness. |
| T-14 | Revocation turns into an uncontrolled kill | Medium | A revoked task is refused memory and dies at its next allocation | `check_memory` enforces only the budget, not revocation; processes stay alive and observable until `end`. |
| T-15 | A task that may not open a file still deletes, renames or re-modes it | High | Only opens were judged; `unlink`, `rmdir`, `rename`, `link`, `symlink`, `mkdir`, `mknod`, `chmod`, `chown`, `utimes`, `setxattr` and `truncate(2)` never open anything, so outside the transaction workspace they changed the real file system unaudited | kvfs calls the policy before each of these changes; entry changes need `fs.write` on the directory, attribute changes `fs.write` on the object, and renames and links must not widen any `fs.read`/`fs.write` grant (Landlock's REFER rule). A withdrawn task is refused all of them and every refusal is audited. Residual: `mount`, `umount`, `pivot_root` and `chroot` are not judged. |
| T-16 | A task with no `net.connect` grant still reaches the network or a local service | High | Only `connect` was judged: a UDP `sendto` with a destination address, a connect or send to a Unix socket (pathname or abstract), and raw IP, packet, vsock or netlink sockets all bypassed the grant | Addressed inet sends are judged as connects; pathname Unix sockets need `fs.write` on the socket file; abstract names are reachable only when bound inside the caller's subtree of tasks; restricted tasks cannot create raw, packet, vsock or netlink sockets. Found by the guardscope path evaluation (experiments/after-approval, E5): 20/20 out-of-grant cases refused afterwards. Residual: `accept`ed connections are not stamped; `socketpair` ends inherited across the task boundary are not judged. |
| T-17 | A task acts on processes outside its own subtree: kills or stops the Broker, `kill(-1)`s the system, renices or re-limits other processes, or copies a descriptor out of an unrestricted process with `pidfd_getfd` and uses it with that process's authority | High | `kill` and the queued-signal calls had no permission check at all; the scheduling, limit and process-group setters checked only credentials, which a root agent passes | `TaskAuthority::check_reach`: a restricted task reaches only its own task and tasks derived from it; group and broadcast signals skip unreachable members. Residual: reading another process's scheduling parameters, limits or ids is not judged. |
| T-18 | A task creates a Unix socket file outside its grants by binding to a path there | High | knet created the socket file with `Path::mknod`, below the by-name creators that ask `check_create` | knet calls `kvfs::check_create_access` on the parent and name before creating the file; an existing name still reports `EADDRINUSE` first. Residual: binding an inet port is not judged, so a task may listen, though it may not connect out. |
| T-19 | A syscall or command that passes no hook lets a task act outside its grants, because nobody wired it | High | a handler added to the dispatch table, or an existing one with an effect no hook judges (`mount`, `mknod`, `sethostname`, System V IPC, network-configuration `ioctl`, ...) | ksyscall classifies every dispatched syscall and asks `check_unhooked` for denied and unclassified ones; kagent refuses them with `EPERM` for a restricted task and records `syscall`. A unit test fails for an unclassified dispatch arm. Residual: reads that do not open the object (`stat`, `access`, `readlink`, `getxattr`, `statfs`, inotify watches) are not judged, as in Landlock. |

## Verification

- `ut-tests/task.rs`: parsing, covering, narrowing, budgets, anchors, revocation
  down the derivation chain, descriptor authority, reach limited to the
  task's own subtree, unhooked syscalls refused only to restricted tasks.
- `core/ksyscall/ut-tests/syscall_class/tests.rs`: every dispatch arm has a
  class and every class has an arm.
- `ut-tests/syscall.rs`: the `agent_ctl` argument block and the unassigned part
  of the range.
- `process/kprocess/ut-tests/task_authority.rs`: fork binding and install
  monotonicity at the hook.
- `core/ksyscall/ut-tests/dispatch/tests.rs`: seccomp observes the range.
