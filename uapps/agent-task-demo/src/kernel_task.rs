// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

//! Exercises the `agent_ctl` private syscall against a running kernel.
//!
//! This exists to prove the object is real, not modelled: the numbers printed
//! here are read back out of the kernel, and the last step asserts that
//! authority cannot be regained. On any other architecture it compiles to a
//! stub, so the host can still run the trace and diff modes.

/// The one private syscall: `agent_ctl(cmd, attr, size)`. Every operation
/// below is a command of it; `attr` is a block of `u64` fields.
pub const SYS_AGENT_CTL: usize = 244;

/// `TASK_CREATE`: derives a task and returns its fd.
pub const NR_CREATE: usize = 0;
/// `TASK_ENTER`: installs an fd's task on the calling process.
pub const NR_ENTER: usize = 1;
/// `TASK_STATUS`: copies a textual description out.
pub const NR_STATUS: usize = 2;
/// `IMAGE_ID`: reports the content identity of an opened image.
pub const NR_IMAGE_ID: usize = 3;
/// `TASK_FORK`: forks a child that is born holding the fd's task.
pub const NR_FORK: usize = 4;
/// `TASK_SELF`: reports the calling process's own task.
pub const NR_SELF: usize = 5;
/// `AUDIT`: copies the kernel's provenance ring out.
pub const NR_AUDIT: usize = 6;
/// `TASK_REVOKE`: takes the task's authority back.
pub const NR_REVOKE: usize = 7;
/// `TASK_END`: revokes the task and reclaims what it created.
pub const NR_END: usize = 8;

/// Issues `agent_ctl(cmd, {a0, a1, a2}, 24)`.
fn agent_ctl(cmd: usize, a0: usize, a1: usize, a2: usize) -> isize {
    let attr = [a0 as u64, a1 as u64, a2 as u64];
    syscall3(
        SYS_AGENT_CTL,
        cmd,
        attr.as_ptr() as usize,
        core::mem::size_of_val(&attr),
    )
}

#[cfg(target_arch = "aarch64")]
fn syscall3(number: usize, a0: usize, a1: usize, a2: usize) -> isize {
    let ret: isize;
    // SAFETY: `svc 0` is the aarch64 syscall entry. The registers are pinned to
    // the kernel ABI (x8 number, x0..x2 arguments, x0 return), and no memory is
    // accessed by the instruction itself.
    unsafe {
        core::arch::asm!(
            "svc 0",
            in("x8") number,
            inout("x0") a0 => ret,
            in("x1") a1,
            in("x2") a2,
            options(nostack),
        );
    }
    ret
}

#[cfg(not(target_arch = "aarch64"))]
fn syscall3(_number: usize, _a0: usize, _a1: usize, _a2: usize) -> isize {
    -38 // ENOSYS: the private range is claimed on aarch64/loongarch64 only.
}

/// Creates a task, optionally recording which agent carries it out.
fn create_as(spec: &str, agent: Option<&str>) -> isize {
    create_with_ns(spec, agent, 0)
}

/// Creates a task that is bound to a **fresh** namespace of each named kind.
fn create_with_ns(spec: &str, agent: Option<&str>, ns_flags: u64) -> isize {
    // `vm_load_string` reads until NUL, so both buffers have to be terminated.
    let mut spec_bytes = spec.as_bytes().to_vec();
    spec_bytes.push(0);
    let mut agent_bytes: Option<Vec<u8>> = agent.map(|name| {
        let mut bytes = name.as_bytes().to_vec();
        bytes.push(0);
        bytes
    });
    // A null pointer means "no agent"; arg1 is a pointer, never a length.
    let agent_ptr = agent_bytes
        .as_mut()
        .map_or(0, |bytes| bytes.as_ptr() as usize);
    agent_ctl(
        NR_CREATE,
        spec_bytes.as_ptr() as usize,
        agent_ptr,
        ns_flags as usize,
    )
}

fn create(spec: &str) -> isize {
    create_as(spec, None)
}

fn enter(fd: isize) -> isize {
    agent_ctl(NR_ENTER, fd as usize, 0, 0)
}

fn status(fd: isize) -> String {
    let mut buf = [0u8; 512];
    let len = agent_ctl(NR_STATUS, fd as usize, buf.as_mut_ptr() as usize, buf.len());
    if len < 0 {
        return format!("<status failed: errno {}>", -len);
    }
    let len = (len as usize).min(buf.len());
    String::from_utf8_lossy(&buf[..len]).into_owned()
}

/// Runs the sequence and returns the exit status: 0 when every expectation held.
pub fn run() -> i32 {
    let mut failures = 0;

    // A child created under A costs one unit of A's budget, so A needs one.
    let first = create("fs.read /work/a\nfs.write /work\nspawn 1\n");
    report(
        "create A (fs.read /work/a, fs.write /work)",
        first >= 0,
        &mut failures,
    );
    if first < 0 {
        return 1;
    }
    print!("{}", status(first));

    let entered = enter(first);
    report("enter A on this process", entered == 0, &mut failures);

    // Derived from A, so `/work/b` is not covered by `/work/a` and is dropped;
    // the write is still covered by the entry A holds.
    let second = create("fs.read /work/b\nfs.write /work/b\n");
    report("create B under A", second >= 0, &mut failures);
    if second < 0 {
        println!("  create B errno {}", -second);
    }
    let description = status(second);
    if second >= 0 {
        print!("{description}");
        report(
            "B dropped the uncovered read",
            description.contains("grants 1"),
            &mut failures,
        );
    }

    report(
        "enter B (narrower, allowed)",
        enter(second) == 0,
        &mut failures,
    );
    // B holds one write entry; A holds a read and a write. A is not covered by
    // B, so this must fail: authority is not regained by holding an older fd.
    let regained = enter(first);
    report(
        "re-entering A is refused (authority never widens)",
        regained < 0,
        &mut failures,
    );
    println!("  re-enter A returned {}", regained);

    if failures == 0 {
        println!("\nkernel task object: all expectations hold");
        0
    } else {
        println!("\nkernel task object: {failures} expectation(s) failed");
        1
    }
}

fn report(what: &str, ok: bool, failures: &mut i32) {
    if ok {
        println!("  [PASS] {what}");
    } else {
        *failures += 1;
        println!("  [FAIL] {what}");
    }
}

fn image_id(fd: isize) -> String {
    let mut buf = [0u8; 128];
    let len = agent_ctl(
        NR_IMAGE_ID,
        fd as usize,
        buf.as_mut_ptr() as usize,
        buf.len(),
    );
    if len < 0 {
        return format!("<image_id failed: errno {}>", -len);
    }
    let len = (len as usize).min(buf.len());
    String::from_utf8_lossy(&buf[..len]).into_owned()
}

/// Enforces `fs.exec` end to end: narrow this process to one image, then try to
/// run something else.
///
/// Nothing here inspects the path. The decision is made on the bytes the loader
/// is about to map, which is why a rename, a hardlink, or a copy of `/bin/sh`
/// cannot change the answer.
pub fn run_exec() -> i32 {
    use std::os::fd::AsRawFd;

    let mut failures = 0;
    let self_exe = std::fs::File::open("/proc/self/exe").expect("/proc/self/exe");
    let identity = image_id(self_exe.as_raw_fd() as isize);
    println!("  this image: {identity}");
    if !identity.starts_with("sha256:") {
        println!("  [FAIL] the kernel did not return a content identity");
        return 1;
    }

    let spec = format!("fs.exec {identity}\nfs.read /\n");
    let task = create(&spec);
    report(
        "create a task that may exec exactly this image",
        task >= 0,
        &mut failures,
    );
    if task < 0 {
        println!("  create errno {}", -task);
        return 1;
    }
    print!("{}", status(task));
    report("enter it", enter(task) == 0, &mut failures);

    // Same task, different bytes: must be refused.
    let denied = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg("echo SHOULD-NOT-RUN")
        .status();
    let denied_errno = denied.as_ref().err().and_then(|e| e.raw_os_error());
    report(
        "exec /bin/sh is refused (EACCES)",
        denied_errno == Some(13),
        &mut failures,
    );
    println!("  /bin/sh -> {:?}", denied.as_ref().err().map(|e| e.kind()));

    // Same bytes, different path: must be allowed. This is the half that proves
    // the check is content-addressed rather than path-addressed.
    let allowed = std::process::Command::new("/proc/self/exe")
        .arg("--kernel-exec-ok")
        .status();
    report(
        "exec the same image through another path is allowed",
        matches!(&allowed, Ok(status) if status.success()),
        &mut failures,
    );

    if failures == 0 {
        println!("\nexec enforcement: all expectations hold");
        0
    } else {
        println!("\nexec enforcement: {failures} expectation(s) failed");
        1
    }
}

fn self_task() -> String {
    let mut buf = [0u8; 512];
    let len = agent_ctl(NR_SELF, buf.as_mut_ptr() as usize, buf.len(), 0);
    if len < 0 {
        return format!("<self failed: errno {}>", -len);
    }
    let len = (len as usize).min(buf.len());
    String::from_utf8_lossy(&buf[..len]).into_owned()
}

/// `agent_fork`: the child is born narrow.
///
/// The observable claim is narrow but exact: at the child's **first** syscall
/// it already holds the derived identity, and nothing in this program ever
/// calls `enter`. There is no line of code between "child exists" and "child is
/// restricted" that could fail, be skipped, or be raced.
pub fn run_fork() -> i32 {
    let mut failures = 0;

    println!("  parent (pid {}):", std::process::id());
    for line in self_task().lines() {
        println!("    {line}");
    }

    // `spawn 1` gives the child one unit to attempt a derivation with.
    let task = create("fs.read /work/a\nspawn 1\n");
    report("create A = fs.read /work/a", task >= 0, &mut failures);
    if task < 0 {
        println!("  create errno {}", -task);
        return 1;
    }

    let _ = std::io::Write::flush(&mut std::io::stdout());
    let pid = agent_ctl(NR_FORK, task as usize, 0, 0);
    if pid < 0 {
        println!("  agent_fork errno {}", -pid);
        return 1;
    }

    if pid == 0 {
        // Child. Deliberately no `enter`: the identity came with the fork.
        println!("  child  (pid {}):", std::process::id());
        let me = self_task();
        for line in me.lines() {
            println!("    {line}");
        }
        report(
            "child was born restricted, without calling enter",
            !me.contains("unrestricted") && me.contains("fs.read /work/a"),
            &mut failures,
        );

        // A restricted task cannot hand out what it does not hold.
        let widened = create("fs.write /evil\n");
        let description = status(widened);
        report(
            "child asking for fs.write /evil is granted nothing",
            description.contains("grants 0"),
            &mut failures,
        );

        let _ = std::io::Write::flush(&mut std::io::stdout());
        std::process::exit(if failures == 0 { 0 } else { 1 });
    }

    // Parent waits; the child's own exit status is the verdict.
    let mut status = 0i32;
    // SAFETY: `pid` is a live child of this process and `status` is a valid
    // out-parameter for waitpid.
    unsafe {
        if libc_waitpid(pid as i32, &mut status) < 0 {
            println!("  waitpid failed");
            return 1;
        }
    }
    let child_ok = status == 0;
    report("child reported success", child_ok, &mut failures);
    println!("  parent is still unrestricted:");
    for line in self_task().lines() {
        println!("    {line}");
    }

    if failures == 0 {
        println!("\nagent_fork: all expectations hold");
        0
    } else {
        println!("\nagent_fork: {failures} expectation(s) failed");
        1
    }
}

/// `waitpid` without a libc dependency.
#[cfg(target_arch = "aarch64")]
unsafe fn libc_waitpid(pid: i32, status: &mut i32) -> isize {
    // SAFETY: the caller passes a live child pid and a valid out-parameter.
    unsafe {
        let ret: isize;
        core::arch::asm!(
            "svc 0",
            in("x8") 260usize, // wait4
            inout("x0") pid as usize => ret,
            in("x1") status as *mut i32 as usize,
            in("x2") 0usize,
            in("x3") 0usize,
            options(nostack),
        );
        ret
    }
}

#[cfg(not(target_arch = "aarch64"))]
unsafe fn libc_waitpid(_pid: i32, _status: &mut i32) -> isize {
    -38
}

/// `fs.read` enforced on the object, not on the path.
///
/// The scenario is built so that the two rules give **opposite** answers on the
/// same path string: the granted directory is renamed away and a different
/// directory takes its name. A path-based check grants the impostor and denies
/// the real thing; an object-based one does the reverse.
pub fn run_read() -> i32 {
    let mut failures = 0;
    let granted = "/work-grant";
    let moved = "/work-moved";

    // Setup happens while the task is still unrestricted.
    let _ = std::fs::remove_dir_all(granted);
    let _ = std::fs::remove_dir_all(moved);
    std::fs::create_dir_all(granted).expect("mkdir granted");
    std::fs::write(format!("{granted}/a"), b"REAL").expect("write real");

    // `new.txt` does not exist yet, so this entry binds to (parent inode, name)
    // -- the pair lookup itself compares -- rather than to an inode.
    let task = create(&format!("fs.read {granted}\nfs.write {granted}/new.txt\n"));
    report(
        "create a task that may read the granted directory",
        task >= 0,
        &mut failures,
    );
    if task < 0 {
        println!("  create errno {}", -task);
        return 1;
    }
    print!("{}", status(task));

    // The grant is bound to the directory inode now. Move it, and let a
    // different directory take the same path.
    std::fs::rename(granted, moved).expect("rename granted away");
    std::fs::create_dir_all(granted).expect("mkdir impostor");
    std::fs::write(format!("{granted}/a"), b"IMPOSTOR").expect("write impostor");

    report("enter the task", enter(task) == 0, &mut failures);

    let real = std::fs::read_to_string(format!("{moved}/a"));
    report(
        "the granted directory is still readable after being renamed",
        matches!(&real, Ok(text) if text == "REAL"),
        &mut failures,
    );

    let impostor = std::fs::read_to_string(format!("{granted}/a"));
    report(
        "a different directory at the same path is refused",
        impostor.as_ref().err().and_then(|e| e.raw_os_error()) == Some(13),
        &mut failures,
    );
    println!(
        "  {granted}/a -> {:?}",
        impostor.as_ref().err().map(|e| e.kind())
    );

    let created = std::fs::write(format!("{moved}/new.txt"), b"WRITTEN");
    report(
        "a file granted before it existed can be created where it was granted",
        created.is_ok(),
        &mut failures,
    );

    let blocked = std::fs::write(format!("{granted}/new.txt"), b"IMPOSTOR");
    report(
        "the same name under a different directory is refused",
        blocked.as_ref().err().and_then(|e| e.raw_os_error()) == Some(13),
        &mut failures,
    );

    let other = std::fs::read_to_string("/etc/passwd");
    report(
        "an unrelated path is refused",
        other.as_ref().err().and_then(|e| e.raw_os_error()) == Some(13),
        &mut failures,
    );

    if failures == 0 {
        println!("\nfs.read enforcement: all expectations hold");
        0
    } else {
        println!("\nfs.read enforcement: {failures} expectation(s) failed");
        1
    }
}

#[cfg(target_arch = "aarch64")]
fn syscall5(number: usize, a0: usize, a1: usize, a2: usize, a3: usize, a4: usize) -> isize {
    let ret: isize;
    // SAFETY: same contract as `syscall3`; the extra two registers are part of
    // the aarch64 syscall ABI (x0..x4).
    unsafe {
        core::arch::asm!(
            "svc 0",
            in("x8") number,
            inout("x0") a0 => ret,
            in("x1") a1,
            in("x2") a2,
            in("x3") a3,
            in("x4") a4,
            options(nostack),
        );
    }
    ret
}

#[cfg(not(target_arch = "aarch64"))]
fn syscall5(_: usize, _: usize, _: usize, _: usize, _: usize, _: usize) -> isize {
    -38
}

/// `fork()` without `exec`: aarch64 has no fork syscall, so this is `clone`
/// with only `SIGCHLD`.
#[cfg(target_arch = "aarch64")]
fn raw_fork() -> isize {
    const SIGCHLD: usize = 17;
    const SYS_CLONE: usize = 220;
    syscall5(SYS_CLONE, SIGCHLD, 0, 0, 0, 0)
}

#[cfg(not(target_arch = "aarch64"))]
fn raw_fork() -> isize {
    -38
}

fn raw_wait(pid: isize) -> isize {
    const SYS_WAIT4: usize = 260;
    let mut status = 0i32;
    syscall3(SYS_WAIT4, pid as usize, &mut status as *mut i32 as usize, 0)
}

/// Exits without running any destructor or flushing an inherited buffer.
#[cfg(target_arch = "aarch64")]
fn raw_exit(code: usize) -> ! {
    const SYS_EXIT_GROUP: usize = 94;
    let _ = syscall3(SYS_EXIT_GROUP, code, 0, 0);
    loop {}
}

/// `spawn`: a limit on **concurrently live** processes, returned on exit.
///
/// The two halves that matter are both here: children that stay alive fill the
/// limit, and a child that exits gives its unit back. A lifetime total would
/// pass the first half and fail the second -- and would break a real build,
/// which spawns and reaps continuously.
pub fn run_spawn() -> i32 {
    let mut failures = 0;
    let children = "/work-spawn";
    let _ = std::fs::remove_dir_all(children);

    // Four units: entering makes **this** process one of the live processes the
    // task bounds, so three children fit. That is the honest reading of "N
    // processes may run under this task", and it is what a cgroup would
    // enforce too.
    let task = create_as("spawn 4\nfs.write /work-spawn\n", Some("demo-agent@1.0"));
    report(
        "create a task that bounds 4 live processes",
        task >= 0,
        &mut failures,
    );
    if task < 0 {
        println!("  create errno {}", -task);
        return 1;
    }
    print!("{}", status(task));
    report("enter it", enter(task) == 0, &mut failures);

    std::fs::create_dir_all(children).expect("mkdir");
    let marker = format!("{children}/alive");

    let mut pids = Vec::new();
    for attempt in 1..=3 {
        let _ = std::io::Write::flush(&mut std::io::stdout());
        let pid = raw_fork();
        if pid == 0 {
            // Stagger the lifetimes so waiting for the first child leaves the
            // other two alive: that is what shows a *single* unit returning,
            // rather than all three at once.
            let _keep = std::fs::File::create(&marker);
            raw_sleep_ms(400 * attempt);
            raw_exit(0);
        }
        report(
            &format!("child {attempt} fits beside the task's own process"),
            pid > 0,
            &mut failures,
        );
        if pid > 0 {
            pids.push(pid);
        }
    }

    let _ = std::io::Write::flush(&mut std::io::stdout());
    let over = raw_fork();
    if over == 0 {
        raw_exit(0);
    }
    report(
        "one more than the limit is refused with EAGAIN",
        over == -11,
        &mut failures,
    );
    println!("  over-limit fork -> {over}");
    print!("  after the limit: {}", self_task().replace('\n', " | "));

    // Wait for one child to exit; its unit must come back -- exactly one, since
    // the other two were given longer lifetimes on purpose.
    if let Some(pid) = pids.first().copied() {
        raw_wait(pid);
    }
    let after_exit = self_task();
    report(
        "only that one unit came back, the others are still live",
        after_exit.contains("spawn remaining 1"),
        &mut failures,
    );
    let _ = std::io::Write::flush(&mut std::io::stdout());
    let again = raw_fork();
    if again == 0 {
        raw_sleep_ms(50);
        raw_exit(0);
    }
    report(
        "a unit is returned when a child exits, so a new fork succeeds",
        again > 0,
        &mut failures,
    );
    if again > 0 {
        raw_wait(again);
    }
    print!("  after one exit: {}", self_task().replace('\n', " | "));

    for pid in pids.into_iter().skip(1) {
        raw_wait(pid);
    }

    println!("\n  recent kernel provenance:");
    for line in audit_log().lines().rev().take(4) {
        println!("    {line}");
    }

    if failures == 0 {
        println!("\nspawn enforcement: all expectations hold");
        0
    } else {
        println!("\nspawn enforcement: {failures} expectation(s) failed");
        1
    }
}

#[cfg(target_arch = "aarch64")]
fn raw_sleep_ms(millis: usize) {
    // `timespec { tv_sec, tv_nsec }`
    let timespec = [millis / 1000, (millis % 1000) * 1_000_000];
    let _ = syscall3(101, timespec.as_ptr() as usize, 0, 0);
}

#[cfg(not(target_arch = "aarch64"))]
fn raw_sleep_ms(_millis: usize) {}

fn audit_log() -> String {
    let mut buf = alloc_vec(4096);
    let len = agent_ctl(NR_AUDIT, buf.as_mut_ptr() as usize, buf.len(), 0);
    if len < 0 {
        return format!("<audit failed: errno {}>", -len);
    }
    let len = (len as usize).min(buf.len());
    String::from_utf8_lossy(&buf[..len]).into_owned()
}

fn alloc_vec(len: usize) -> Vec<u8> {
    vec![0u8; len]
}

/// `setns` containment: a restricted task may not join a namespace outside the
/// bundle it was created in, but may `unshare` (which only narrows).
///
/// The escape this closes is the one that makes every other check advisory: a
/// task that can join the host's mount or network namespace comes back seeing a
/// different `/` and a different network, and nothing else needs to be bypassed.
pub fn run_ns() -> i32 {
    let mut failures = 0;

    // A sibling with a namespace the caller has never been in. Created before
    // the task exists, so it is unrestricted and may unshare.
    let _ = std::io::Write::flush(&mut std::io::stdout());
    let sibling = raw_fork();
    if sibling == 0 {
        let _ = raw_unshare(NEWNET);
        raw_sleep_ms(3000);
        raw_exit(0);
    }
    report("sibling process created", sibling > 0, &mut failures);
    if sibling <= 0 {
        return 1;
    }

    let task = create_as("fs.read /\n", Some("demo-agent@1.0"));
    report("create a restricted task", task >= 0, &mut failures);
    if task < 0 {
        println!("  create errno {}", -task);
        return 1;
    }
    report("enter it", enter(task) == 0, &mut failures);
    println!("  {}", self_task().replace('\n', " | "));

    // 1. Joining the sibling's net namespace must be refused.
    let pidfd = syscall3(SYS_PIDFD_OPEN, sibling as usize, 0, 0);
    report("pidfd_open on the sibling", pidfd >= 0, &mut failures);
    if pidfd >= 0 {
        let joined = syscall3(SYS_SETNS, pidfd as usize, NEWNET as usize, 0);
        report(
            "setns into a namespace outside the bundle is refused",
            joined == -13,
            &mut failures,
        );
        println!("  setns(net) -> {joined}");
    }

    // 2. Creating a fresh namespace is narrowing, so it stays allowed.
    let created = raw_unshare(NEWNS);
    report(
        "unshare(NEWNS) is allowed: it can only narrow",
        created == 0,
        &mut failures,
    );
    println!("  unshare(mnt) -> {created}");

    println!("\n  recent kernel provenance:");
    for line in audit_log().lines().rev().take(3) {
        println!("    {line}");
    }

    let _ = syscall3(SYS_KILL, sibling as usize, 9, 0);
    raw_wait(sibling);

    if failures == 0 {
        println!("\nsetns containment: all expectations hold");
        0
    } else {
        println!("\nsetns containment: {failures} expectation(s) failed");
        1
    }
}

const SYS_SETNS: usize = 268;
const SYS_UNSHARE: usize = 97;
const SYS_PIDFD_OPEN: usize = 434;
const SYS_KILL: usize = 129;
const CLONE_NEWNS: usize = 0x0002_0000;
const CLONE_NEWNET: usize = 0x4000_0000;
const NEWNS: usize = CLONE_NEWNS;
const NEWNET: usize = CLONE_NEWNET;

fn raw_unshare(flags: usize) -> isize {
    syscall3(SYS_UNSHARE, flags, 0, 0)
}

const SYS_GETPPID: usize = 173;

/// Derives a child task bound to its **own** mount namespace.
///
/// The property under test is not "the child has a namespace" -- it is that the
/// child's bundle is *disjoint* from the parent's. If they shared one,
/// `setns` into the parent's would be a no-op and would be allowed; the denial
/// is what proves the bundles are different objects.
pub fn run_ns_derive() -> i32 {
    let mut failures = 0;

    // Fresh mount namespace: the child gets its own cloned mount tree.
    let task = create_with_ns("fs.read /\n", Some("demo-agent@1.0"), NEWNS as u64);
    report(
        "derive a task bound to a fresh mount namespace",
        task >= 0,
        &mut failures,
    );
    if task < 0 {
        println!("  create errno {}", -task);
        return 1;
    }
    print!("{}", status(task));

    let _ = std::io::Write::flush(&mut std::io::stdout());
    let pid = agent_ctl(NR_FORK, task as usize, 0, 0);
    if pid < 0 {
        println!("  agent_fork errno {}", -pid);
        return 1;
    }
    if pid == 0 {
        // Child: born into the task's own mount namespace.
        let mut child_failures = 0;
        let described = self_task();
        report_p(
            "child reports a bound namespace",
            described.contains("namespaces bound"),
            &mut child_failures,
        );

        let ppid = syscall3(SYS_GETPPID, 0, 0, 0);
        let pidfd = syscall3(SYS_PIDFD_OPEN, ppid as usize, 0, 0);
        if pidfd >= 0 {
            let joined = syscall3(SYS_SETNS, pidfd as usize, NEWNS, 0);
            report_p(
                "joining the parent's mount namespace is refused",
                joined == -13,
                &mut child_failures,
            );
            println!("  child setns(mnt) to parent -> {joined}");
        }

        let created = raw_unshare(NEWNS);
        report_p(
            "narrowing further is still allowed",
            created == 0,
            &mut child_failures,
        );
        println!("  child unshare(mnt) -> {created}");

        let _ = std::io::Write::flush(&mut std::io::stdout());
        raw_exit(if child_failures == 0 { 0 } else { 1 });
    }

    let mut status_word = 0i32;
    // SAFETY: `pid` is a live child of this process.
    unsafe {
        if libc_waitpid(pid as i32, &mut status_word) < 0 {
            println!("  waitpid failed");
            return 1;
        }
    }
    report("child reported success", status_word == 0, &mut failures);

    println!("\n  recent kernel provenance:");
    for line in audit_log().lines().rev().take(3) {
        println!("    {line}");
    }

    if failures == 0 {
        println!("\nnamespace derivation: all expectations hold");
        0
    } else {
        println!("\nnamespace derivation: {failures} expectation(s) failed");
        1
    }
}

/// Reports from inside the child, which has no shared counter with the parent.
fn report_p(label: &str, ok: bool, failures: &mut i32) {
    println!("  [{}] {label}", if ok { "PASS" } else { "FAIL" });
    if !ok {
        *failures += 1;
    }
}

fn revoke(fd: isize) -> isize {
    agent_ctl(NR_REVOKE, fd as usize, 0, 0)
}

/// Revocation: the authority can be taken back after it was granted.
///
/// The interesting property is that it overrides the grants rather than editing
/// them: the task still *holds* `fs.read /`, and still cannot use it.
pub fn run_revoke() -> i32 {
    let mut failures = 0;

    let task = create_as("fs.read /\nspawn 1\n", Some("demo-agent@1.0"));
    report(
        "create a task that may read anything",
        task >= 0,
        &mut failures,
    );
    if task < 0 {
        println!("  create errno {}", -task);
        return 1;
    }
    report("enter it", enter(task) == 0, &mut failures);

    let before = std::fs::read_to_string("/etc/passwd");
    report(
        "reading /etc/passwd is allowed by the grant",
        before.is_ok(),
        &mut failures,
    );

    let revoked = revoke(task);
    report("revoke the task", revoked == 0, &mut failures);

    let after = std::fs::read_to_string("/etc/passwd");
    report(
        "the same read is refused after revocation",
        after.as_ref().err().and_then(|e| e.raw_os_error()) == Some(13),
        &mut failures,
    );
    println!(
        "  /etc/passwd after revoke -> {:?}",
        after.as_ref().err().map(|e| e.kind())
    );

    let derived = create("spawn 1\n");
    report(
        "deriving a child is refused after revocation",
        derived < 0,
        &mut failures,
    );

    // The grant is still there -- revocation overrides it, it does not edit it.
    report(
        "the grant is unchanged, only unusable",
        self_task().contains("fs.read /"),
        &mut failures,
    );

    println!("\n  recent kernel provenance:");
    for line in audit_log().lines().rev().take(4) {
        println!("    {line}");
    }

    if failures == 0 {
        println!("\nrevocation: all expectations hold");
        0
    } else {
        println!("\nrevocation: {failures} expectation(s) failed");
        1
    }
}

fn end_task(fd: isize) -> isize {
    agent_ctl(NR_END, fd as usize, 0, 0)
}

/// Ending a task: revoke, then reclaim the processes it created.
///
/// The ownership rule is what makes this usable from inside a task: a process
/// that merely *entered* the task belongs to whoever created it, and survives.
/// Only processes the task paid for are killed.
pub fn run_end() -> i32 {
    let mut failures = 0;

    let task = create_as("spawn 2\nfs.read /\n", Some("demo-agent@1.0"));
    report(
        "create a task with room for two children",
        task >= 0,
        &mut failures,
    );
    if task < 0 {
        println!("  create errno {}", -task);
        return 1;
    }

    // Two children, created *under* the task so it paid for both.
    let mut pids = Vec::new();
    for _ in 0..2 {
        let _ = std::io::Write::flush(&mut std::io::stdout());
        let pid = agent_ctl(NR_FORK, task as usize, 0, 0);
        if pid == 0 {
            raw_sleep_ms(5000);
            raw_exit(0);
        }
        if pid > 0 {
            pids.push(pid);
        }
    }
    report(
        "two children created under the task",
        pids.len() == 2,
        &mut failures,
    );
    print!("  before end: {}", self_task_placeholder());

    let reclaimed = end_task(task);
    report("end the task", reclaimed >= 0, &mut failures);
    report(
        "both children were targeted by the kill",
        reclaimed == 2,
        &mut failures,
    );
    println!("  agent_task_end -> {reclaimed}");

    // The children must actually die, not just be signalled.
    let mut reaped = 0;
    for pid in &pids {
        let mut status = 0i32;
        // SAFETY: `pid` is a live child of this process.
        let waited = unsafe { libc_waitpid(*pid as i32, &mut status) };
        if waited == *pid as isize && status == 9 {
            reaped += 1;
        }
    }
    report(
        "both children are reaped with SIGKILL",
        reaped == 2,
        &mut failures,
    );

    // Ending revokes as part of reclaiming: the task object says so, and
    // nothing that later runs under it would get its grants.
    report(
        "the ended task reports itself revoked",
        status(task).contains("revoked"),
        &mut failures,
    );

    println!("\n  recent kernel provenance:");
    for line in audit_log().lines().rev().take(4) {
        println!("    {line}");
    }

    if failures == 0 {
        println!("\ntask end: all expectations hold");
        0
    } else {
        println!("\ntask end: {failures} expectation(s) failed");
        1
    }
}

/// The caller renders its own task; a helper keeps the call sites short.
fn self_task_placeholder() -> String {
    self_task().replace('\n', " | ")
}

const SYS_MMAP: usize = 222;
const MAP_PRIVATE_ANON: usize = 0x02 | 0x20;

#[cfg(target_arch = "aarch64")]
fn raw_mmap(len: usize) -> isize {
    let ret: isize;
    // SAFETY: anonymous private mapping; the kernel picks the address because
    // the hint is null. No memory is touched by the instruction itself.
    unsafe {
        core::arch::asm!(
            "svc 0",
            inout("x0") 0usize => ret,          // addr
            in("x1") len,
            in("x2") 0x3usize,                  // PROT_READ | PROT_WRITE
            in("x3") MAP_PRIVATE_ANON,
            in("x4") usize::MAX,                // fd = -1
            in("x5") 0usize,                    // offset
            in("x8") SYS_MMAP,
            options(nostack),
        );
    }
    ret
}

#[cfg(not(target_arch = "aarch64"))]
fn raw_mmap(_len: usize) -> isize {
    -38
}

/// A memory limit, enforced where memory is actually taken.
///
/// The limit is checked against the subtree's live mapped bytes, computed from
/// the processes themselves. There is no counter to fall out of step, so a
/// mapping that fails leaves nothing behind and a process that exits frees its
/// share immediately.
pub fn run_mem() -> i32 {
    let mut failures = 0;
    const LIMIT: u64 = 64 * 1024 * 1024;

    let task = create_as(
        &format!("fs.read /\nmem {LIMIT}\nspawn 2\n"),
        Some("demo-agent@1.0"),
    );
    report(
        "create a task with a 64 MiB memory limit",
        task >= 0,
        &mut failures,
    );
    if task < 0 {
        println!("  create errno {}", -task);
        return 1;
    }
    print!("{}", status(task));
    report("enter it", enter(task) == 0, &mut failures);

    let small = raw_mmap(1024 * 1024);
    report(
        "a 1 MiB mapping fits inside the limit",
        small > 0,
        &mut failures,
    );
    println!("  mmap(1 MiB) -> 0x{small:x}");

    let large = raw_mmap(512 * 1024 * 1024);
    report(
        "a 512 MiB mapping is refused with ENOMEM",
        large == -12,
        &mut failures,
    );
    println!("  mmap(512 MiB) -> {large}");

    println!("\n  recent kernel provenance:");
    for line in audit_log().lines().rev().take(3) {
        println!("    {line}");
    }

    if failures == 0 {
        println!("\nmemory limit: all expectations hold");
        0
    } else {
        println!("\nmemory limit: {failures} expectation(s) failed");
        1
    }
}
