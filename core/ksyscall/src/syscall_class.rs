// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

//! Which checked entry every syscall passes, and what a confined task may call.
//!
//! An Agent Task is enforced at hooks: opens and path changes in kvfs, every
//! descriptor use in `Files::get_file`, socket creation and addressing, and
//! fork, exec, setns, mmap and reaching another process through
//! `kprocess::TaskAuthority`. A syscall that has an effect outside the caller
//! without passing one of them is an escape, and a syscall added tomorrow is
//! exactly that until someone wires it to a hook.
//!
//! So every arm of the dispatch table has a class here, and a caller whose
//! authority confines it is refused (`EPERM`) any syscall that is classified
//! [`SyscallClass::Denied`] or not classified at all. Unconfined callers are
//! not affected. The unit test `every_dispatched_syscall_is_classified` reads
//! the dispatch table's source and fails for an arm without a class, so a new
//! syscall cannot land without a decision, and one that somehow does is
//! refused to confined callers instead of open to them.
//!
//! Classes name the checked entry a syscall goes through, not every effect it
//! has. Known effects no hook judges are listed in kagent's `docs/security.md`.

use kerrno::KResult;
use linux_sysno::Sysno;

/// How a syscall reaches anything outside the calling process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SyscallClass {
    /// Resolves a path and opens it through `vfs_open` (`check_open`), or
    /// changes it through a kvfs change hook (`check_create`, `check_remove`,
    /// `check_move`, `check_link`, `check_setattr`).
    Path,
    /// Reaches its object only through a descriptor resolved by
    /// `Files::get_file`, which re-checks the authority the descriptor was
    /// obtained under.
    Descriptor,
    /// Creates a socket or names a peer: `check_socket`, `check_connect`,
    /// `check_unix_path`, `check_unix_abstract`; a Unix socket file is created
    /// through `check_create`.
    Socket,
    /// Creates or replaces a process, changes its namespaces or memory, or acts
    /// on another process: `charge_fork` and the fork binding, `check_exec`,
    /// `check_setns`, `check_memory`, `check_reach`.
    Process,
    /// Changes nothing outside the calling process. Some of these read state
    /// other processes can read too (path metadata through `stat`, `access`,
    /// `readlink`, `getxattr`, `statfs` and inotify watches; process ids;
    /// system information); like Landlock, the Agent Task does not judge reads
    /// that do not open the object.
    NoSideEffect,
    /// Has an effect outside the caller that no hook judges: refused to a
    /// confined caller.
    Denied,
}

/// Refuses `sysno` to a confined caller unless its class names a checked entry
/// or no side effect.
///
/// Admitted classes return before the caller's authority is looked up, so the
/// syscalls a program makes all the time cost one table lookup here.
///
/// # Errors
///
/// [`kerrno::KError::OperationNotPermitted`] when the caller is confined and
/// `sysno` is denied or unclassified.
pub(crate) fn admit(sysno: Sysno) -> KResult<()> {
    match classify(sysno) {
        Some(SyscallClass::Denied) | None => {
            kprocess::task_authority::check_unhooked(sysno.id() as u32).inspect_err(|_| {
                warn!(
                    "syscall {sysno} passes no Agent Task hook; refused to confined tid {}",
                    kprocess::current_user_tid()
                );
            })
        }
        Some(_) => Ok(()),
    }
}

/// The class of `sysno`, or `None` when nobody has decided.
#[expect(
    clippy::too_many_lines,
    reason = "CG-028-focused-functions: one table row per dispatched syscall, grouped by class; \
              splitting it would scatter the decisions the unit test checks for completeness"
)]
pub(crate) const fn classify(sysno: Sysno) -> Option<SyscallClass> {
    use SyscallClass::{Denied, Descriptor, NoSideEffect, Path, Process, Socket};

    Some(match sysno {
        // Opens, and path changes that never open anything.
        Sysno::openat
        | Sysno::mkdirat
        | Sysno::linkat
        | Sysno::symlinkat
        | Sysno::unlinkat
        | Sysno::renameat
        | Sysno::renameat2
        | Sysno::truncate
        | Sysno::fchownat
        | Sysno::fchmodat
        | Sysno::fchmodat2
        | Sysno::utimensat
        | Sysno::setxattr
        | Sysno::lsetxattr
        | Sysno::removexattr
        | Sysno::lremovexattr => Path,
        #[cfg(target_arch = "x86_64")]
        Sysno::open
        | Sysno::mkdir
        | Sysno::link
        | Sysno::rmdir
        | Sysno::unlink
        | Sysno::symlink
        | Sysno::rename
        | Sysno::chown
        | Sysno::lchown
        | Sysno::chmod
        | Sysno::utime
        | Sysno::utimes => Path,

        // Everything that takes a descriptor resolves it through
        // `Files::get_file`; `select` re-checks the files it reads directly.
        Sysno::ioctl
        | Sysno::fcntl
        | Sysno::flock
        | Sysno::read
        | Sysno::readv
        | Sysno::write
        | Sysno::writev
        | Sysno::lseek
        | Sysno::ftruncate
        | Sysno::fallocate
        | Sysno::fsync
        | Sysno::fdatasync
        | Sysno::fadvise64
        | Sysno::pread64
        | Sysno::pwrite64
        | Sysno::preadv
        | Sysno::pwritev
        | Sysno::preadv2
        | Sysno::pwritev2
        | Sysno::sendfile
        | Sysno::copy_file_range
        | Sysno::splice
        | Sysno::getdents64
        | Sysno::fstat
        | Sysno::fstatfs
        | Sysno::fchmod
        | Sysno::fchown
        | Sysno::fchdir
        | Sysno::fgetxattr
        | Sysno::flistxattr
        | Sysno::fsetxattr
        | Sysno::fremovexattr
        | Sysno::syncfs
        | Sysno::ppoll
        | Sysno::pselect6
        | Sysno::epoll_ctl
        | Sysno::epoll_pwait
        | Sysno::epoll_pwait2
        | Sysno::inotify_rm_watch
        | Sysno::signalfd4
        | Sysno::timerfd_settime
        | Sysno::timerfd_gettime
        | Sysno::listen
        | Sysno::accept
        | Sysno::accept4
        | Sysno::shutdown
        | Sysno::getsockname
        | Sysno::getpeername
        | Sysno::getsockopt
        | Sysno::setsockopt
        | Sysno::recvfrom
        | Sysno::recvmsg
        | Sysno::recvmmsg => Descriptor,
        #[cfg(target_arch = "x86_64")]
        Sysno::poll | Sysno::select | Sysno::epoll_wait => Descriptor,

        // Socket creation and every way of naming a peer or a local address.
        // An inet `bind` is not judged: a confined task may listen on a port,
        // it may not reach out to one (kagent `docs/security.md`, T-18).
        Sysno::socket
        | Sysno::bind
        | Sysno::connect
        | Sysno::sendto
        | Sysno::sendmsg
        | Sysno::sendmmsg => Socket,

        // Process creation, image replacement, namespaces, mappings, and
        // acting on another process.
        Sysno::clone
        | Sysno::clone3
        | Sysno::execve
        | Sysno::execveat
        | Sysno::setns
        | Sysno::mmap
        | Sysno::kill
        | Sysno::tkill
        | Sysno::tgkill
        | Sysno::rt_sigqueueinfo
        | Sysno::rt_tgsigqueueinfo
        | Sysno::pidfd_send_signal
        | Sysno::pidfd_getfd
        | Sysno::setpriority
        | Sysno::sched_setaffinity
        | Sysno::sched_setscheduler
        | Sysno::sched_setparam
        | Sysno::sched_setattr
        | Sysno::prlimit64
        | Sysno::setpgid => Process,
        #[cfg(target_arch = "x86_64")]
        Sysno::fork | Sysno::vfork => Process,

        // The caller's own descriptor table, memory, signal state, threads,
        // credentials, timers and namespaces (`unshare` only narrows), and
        // reads that do not open anything.
        Sysno::close
        | Sysno::close_range
        | Sysno::dup
        | Sysno::dup3
        | Sysno::pipe2
        | Sysno::eventfd2
        | Sysno::epoll_create1
        | Sysno::inotify_init1
        | Sysno::inotify_add_watch
        | Sysno::memfd_create
        | Sysno::pidfd_open
        | Sysno::socketpair
        | Sysno::timerfd_create
        | Sysno::chdir
        | Sysno::getcwd
        | Sysno::statx
        | Sysno::faccessat
        | Sysno::faccessat2
        | Sysno::readlinkat
        | Sysno::getxattr
        | Sysno::lgetxattr
        | Sysno::listxattr
        | Sysno::llistxattr
        | Sysno::statfs
        | Sysno::sync
        | Sysno::sync_file_range
        | Sysno::brk
        | Sysno::munmap
        | Sysno::mprotect
        | Sysno::mincore
        | Sysno::mremap
        | Sysno::madvise
        | Sysno::msync
        | Sysno::mlock
        | Sysno::mlock2
        | Sysno::get_mempolicy
        | Sysno::membarrier
        | Sysno::getpid
        | Sysno::getppid
        | Sysno::gettid
        | Sysno::getrusage
        | Sysno::sched_yield
        | Sysno::nanosleep
        | Sysno::clock_nanosleep
        | Sysno::sched_getaffinity
        | Sysno::sched_getscheduler
        | Sysno::sched_getparam
        | Sysno::sched_get_priority_min
        | Sysno::sched_get_priority_max
        | Sysno::sched_rr_get_interval
        | Sysno::sched_getattr
        | Sysno::getcpu
        | Sysno::getpriority
        | Sysno::set_tid_address
        | Sysno::prctl
        | Sysno::getrlimit
        | Sysno::setrlimit
        | Sysno::capget
        | Sysno::capset
        | Sysno::umask
        | Sysno::getuid
        | Sysno::geteuid
        | Sysno::getgid
        | Sysno::getegid
        | Sysno::setuid
        | Sysno::setgid
        | Sysno::setreuid
        | Sysno::setregid
        | Sysno::setresuid
        | Sysno::setresgid
        | Sysno::getresuid
        | Sysno::getresgid
        | Sysno::setfsuid
        | Sysno::setfsgid
        | Sysno::getgroups
        | Sysno::setgroups
        | Sysno::unshare
        | Sysno::exit
        | Sysno::exit_group
        | Sysno::wait4
        | Sysno::waitid
        | Sysno::getsid
        | Sysno::setsid
        | Sysno::getpgid
        | Sysno::rt_sigprocmask
        | Sysno::rt_sigaction
        | Sysno::rt_sigpending
        | Sysno::rt_sigreturn
        | Sysno::rt_sigtimedwait
        | Sysno::rt_sigsuspend
        | Sysno::sigaltstack
        | Sysno::restart_syscall
        | Sysno::futex
        | Sysno::get_robust_list
        | Sysno::set_robust_list
        | Sysno::uname
        | Sysno::sysinfo
        | Sysno::getrandom
        | Sysno::seccomp
        | Sysno::gettimeofday
        | Sysno::times
        | Sysno::clock_gettime
        | Sysno::clock_getres
        | Sysno::getitimer
        | Sysno::setitimer
        | Sysno::timer_create
        | Sysno::timer_gettime
        | Sysno::timer_settime
        | Sysno::timer_delete
        | Sysno::timer_getoverrun
        | Sysno::rseq => NoSideEffect,
        #[cfg(target_arch = "x86_64")]
        Sysno::dup2
        | Sysno::pipe
        | Sysno::epoll_create
        | Sysno::stat
        | Sysno::lstat
        | Sysno::newfstatat
        | Sysno::access
        | Sysno::readlink
        | Sysno::arch_prctl
        | Sysno::getpgrp
        | Sysno::pause
        | Sysno::time
        | Sysno::alarm => NoSideEffect,
        #[cfg(any(target_arch = "x86_64", target_arch = "arm"))]
        Sysno::inotify_init => NoSideEffect,
        #[cfg(not(target_arch = "x86_64"))]
        Sysno::fstatat | Sysno::sched_rr_get_interval_time64 => NoSideEffect,
        #[cfg(target_arch = "riscv64")]
        Sysno::riscv_flush_icache | Sysno::riscv_hwprobe => NoSideEffect,

        // Effects outside the caller that no hook judges.
        //
        // Mounts and the root directory are outside the path rules; a device
        // node in the workspace would open the raw device under a workspace
        // grant; host name, clock, kernel log and quotas are system-wide;
        // System V IPC objects are named by global keys, a channel to any
        // process; eBPF programs run in the kernel. The calls that return a
        // placeholder descriptor (`fanotify_init` and the rest) are refused
        // rather than faked.
        Sysno::mount
        | Sysno::umount2
        | Sysno::pivot_root
        | Sysno::chroot
        | Sysno::mknodat
        | Sysno::quotactl
        | Sysno::quotactl_fd
        | Sysno::sethostname
        | Sysno::reboot
        | Sysno::settimeofday
        | Sysno::clock_settime
        | Sysno::syslog
        | Sysno::msgget
        | Sysno::msgsnd
        | Sysno::msgrcv
        | Sysno::msgctl
        | Sysno::shmget
        | Sysno::shmat
        | Sysno::shmctl
        | Sysno::shmdt
        | Sysno::bpf
        | Sysno::fanotify_init
        | Sysno::userfaultfd
        | Sysno::perf_event_open
        | Sysno::io_uring_setup
        | Sysno::fsopen
        | Sysno::fspick
        | Sysno::open_tree
        | Sysno::memfd_secret => Denied,
        #[cfg(target_arch = "x86_64")]
        Sysno::mknod => Denied,

        _ => return None,
    })
}

unittest::path_mod_test!(tests, "../ut-tests/syscall_class/tests.rs");
