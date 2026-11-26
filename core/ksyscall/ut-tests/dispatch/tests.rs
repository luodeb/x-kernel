// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

use core::mem::size_of;

#[cfg(target_arch = "x86_64")]
use kerrno::KError;
#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
use kerrno::LinuxError;
use khal::uspace::UserContext;
use kprocess::UserThreadRuntimeAction;
use ksignal::{SignalAction, SignalDisposition, SignalInfo, Signo};
use linux_sysno::Sysno;
use osvm::VirtMutPtr;
use posix_types::k_siginfo;
use unittest::{assert_eq, def_test};
use unittest_support::TestUserBuffer;

use super::handle_syscall;

fn write_user_siginfo(buffer: &TestUserBuffer) -> usize {
    let info = SignalInfo::new_user(Signo::SIGUSR1, -1, 0);
    let pointer = buffer.as_user_ptr::<k_siginfo>();
    pointer.write_vm(k_siginfo::from(info)).unwrap();
    pointer as usize
}

fn ignore_sigusr1() {
    let thread = kprocess::current_user_thread();
    thread
        .process()
        .signal_manager()
        .unwrap()
        .set_signal_action(
            Signo::SIGUSR1,
            SignalAction {
                disposition: SignalDisposition::Ignore,
                ..SignalAction::default()
            },
        )
        .expect("install test signal disposition");
}

#[def_test(user, serial)]
fn dispatch_rt_sigqueueinfo_ignores_the_trailing_register() {
    ignore_sigusr1();
    let thread = kprocess::current_user_thread();
    let tgid = thread.process().pid();
    let siginfo = TestUserBuffer::new(size_of::<k_siginfo>()).unwrap();
    let siginfo_address = write_user_siginfo(&siginfo);
    let mut uctx = UserContext::new(0, 0x8000usize.into(), 0);
    uctx.set_sysno(Sysno::rt_sigqueueinfo.id() as usize);
    uctx.set_arg0(tgid as usize);
    uctx.set_arg1(Signo::SIGUSR1 as usize);
    uctx.set_arg2(siginfo_address);
    // This ABI has only three arguments. A stale fourth register must not
    // be interpreted as a signal-set size or the siginfo pointer.
    uctx.set_arg3(usize::MAX);

    assert_eq!(handle_syscall(&mut uctx), UserThreadRuntimeAction::Continue);
    assert_eq!(uctx.retval(), 0);
}

#[def_test(user, serial)]
fn dispatch_rt_tgsigqueueinfo_uses_four_arguments() {
    ignore_sigusr1();
    let thread = kprocess::current_user_thread();
    let tgid = thread.process().pid();
    let tid = thread.pid();
    let siginfo = TestUserBuffer::new(size_of::<k_siginfo>()).unwrap();
    let siginfo_address = write_user_siginfo(&siginfo);
    let mut uctx = UserContext::new(0, 0x8000usize.into(), 0);
    uctx.set_sysno(Sysno::rt_tgsigqueueinfo.id() as usize);
    uctx.set_arg0(tgid as usize);
    uctx.set_arg1(tid as usize);
    uctx.set_arg2(Signo::SIGUSR1 as usize);
    uctx.set_arg3(siginfo_address);
    uctx.set_arg4(usize::MAX);

    assert_eq!(handle_syscall(&mut uctx), UserThreadRuntimeAction::Continue);
    assert_eq!(uctx.retval(), 0);
}

// The legacy epoll entries exist only in the x86_64 syscall table; this pins
// the number-to-handler mapping and the argument order of the wiring.
#[cfg(target_arch = "x86_64")]
#[def_test(user)]
fn dispatch_legacy_epoll_wait_maps_number_and_arguments() {
    let mut uctx = UserContext::new(0, 0x8000usize.into(), 0);
    uctx.set_sysno(Sysno::epoll_wait.id() as usize);
    uctx.set_arg0((-1i32) as usize); // invalid epfd must fail before anything else
    uctx.set_arg1(0);
    uctx.set_arg2(1);
    uctx.set_arg3(0);

    assert_eq!(handle_syscall(&mut uctx), UserThreadRuntimeAction::Continue);
    assert_eq!(
        uctx.retval(),
        KError::BadFileDescriptor.into_syscall_return() as usize
    );
}

// The other half of the legacy wiring: epoll_create(213) must reach the
// size check instead of the ENOSYS fallback.
#[cfg(target_arch = "x86_64")]
#[def_test(user)]
fn dispatch_legacy_epoll_create_maps_number_and_arguments() {
    let mut uctx = UserContext::new(0, 0x8000usize.into(), 0);
    uctx.set_sysno(Sysno::epoll_create.id() as usize);
    uctx.set_arg0(0); // a non-positive size is rejected before any allocation

    assert_eq!(handle_syscall(&mut uctx), UserThreadRuntimeAction::Continue);
    assert_eq!(
        uctx.retval(),
        KError::InvalidInput.into_syscall_return() as usize
    );
}

/// Linux reserves `244..=259` for arch-specific syscalls and `aarch64` leaves
/// the range empty, which is what makes it usable for private syscalls here.
#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
#[def_test(user, serial)]
fn private_syscall_range_is_free_in_the_linux_table() {
    assert!(Sysno::new(PRIVATE_FREE).is_none());
    assert!(Sysno::new(244).is_none(), "244 is assigned to agent_ctl");
    assert!(Sysno::new(PRIVATE_FILTERED).is_none());
    // The range is bounded by real syscalls on both sides.
    assert!(Sysno::new(243).is_some(), "recvmmsg must stay below the range");
    assert!(Sysno::new(260).is_some(), "wait4 must stay above the range");
}

/// A private syscall must be observable by seccomp. If the private dispatcher
/// ran ahead of seccomp, every sandbox would have a hole.
#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
#[def_test(user, serial)]
fn seccomp_observes_private_syscalls() {
    use linux_raw_sys::prctl::PR_SET_SECCOMP;
    use linux_raw_sys::ptrace::{sock_filter, sock_fprog};
    use unittest_support::{TestUserArray, TestUserValue};

    // Classic BPF over `seccomp_data`: deny one private number with EPERM and
    // allow everything else, so the rest of the range stays reachable.
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_MODE_FILTER: usize = 2;
    let denied = LinuxError::EPERM.into_raw() as u32;

    // Unfiltered, a private syscall reaches the dispatcher and reports ENOSYS:
    // it is not mistaken for a Linux syscall.
    assert_eq!(private_call(PRIVATE_FREE), errno_retval(LinuxError::ENOSYS));

    let program = TestUserArray::<sock_filter, 4>::from_array([
        sock_filter { code: 0x20, jt: 0, jf: 0, k: 0 }, // ld  [0]
        sock_filter {
            code: 0x15,
            jt: 0,
            jf: 1,
            k: PRIVATE_FILTERED as u32,
        }, // jeq PRIVATE_FILTERED
        sock_filter {
            code: 0x06,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO | denied,
        }, // ret ERRNO(EPERM)
        sock_filter {
            code: 0x06,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        }, // ret ALLOW
    ])
    .unwrap();
    let fprog = TestUserValue::from_value(sock_fprog {
        len: 4,
        filter: program.as_user_ptr(),
    })
    .unwrap();

    let mut uctx = UserContext::new(0, 0x8000usize.into(), 0);
    uctx.set_sysno(Sysno::prctl.id() as usize);
    uctx.set_arg0(PR_SET_SECCOMP as usize);
    uctx.set_arg1(SECCOMP_MODE_FILTER);
    uctx.set_arg2(fprog.as_user_ptr() as usize);
    assert_eq!(handle_syscall(&mut uctx), UserThreadRuntimeAction::Continue);
    assert_eq!(uctx.retval(), 0);

    // The filter now denies the private number it names.
    assert_eq!(private_call(PRIVATE_FILTERED), errno_retval(LinuxError::EPERM));
    // Other private numbers still reach the dispatcher, so the denial came
    // from seccomp and not from a blanket rejection of the range.
    assert_eq!(private_call(PRIVATE_FREE), errno_retval(LinuxError::ENOSYS));
}

/// `agent_ctl` is the only assigned private number; every other slot in the
/// range, including the ones the per-operation ABI used to occupy, is free.
#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
#[def_test(user, serial)]
fn retired_private_numbers_report_enosys() {
    for sysno in 245..=255 {
        assert_eq!(private_call(sysno), errno_retval(LinuxError::ENOSYS), "slot {sysno}");
    }
}

/// Issues `agent_ctl(cmd, attr, size)` and returns the retval.
#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
fn agent_ctl_call(cmd: usize, attr: usize, size: usize) -> usize {
    let mut uctx = UserContext::new(0, 0x8000usize.into(), 0);
    uctx.set_sysno(244);
    uctx.set_arg0(cmd);
    uctx.set_arg1(attr);
    uctx.set_arg2(size);
    ::core::assert_eq!(handle_syscall(&mut uctx), UserThreadRuntimeAction::Continue);
    uctx.retval()
}

/// The argument block follows the extensible-struct rules: whole `u64` words,
/// a minimum per command, zero beyond what the kernel knows, at most a page.
#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
#[def_test(user, serial)]
fn agent_ctl_validates_the_argument_block() {
    use unittest_support::TestUserArray;

    const AUDIT: usize = 6;
    // `AUDIT` into a small real buffer: a null buffer is EFAULT even at length
    // zero, which would hide the size checks this test is about.
    let out = TestUserArray::<u8, 64>::from_array([0u8; 64]).unwrap();
    let mut words = [0u64; 16];
    words[0] = out.as_user_ptr() as u64;
    words[1] = 64;
    let block = TestUserArray::<u64, 16>::from_array(words).unwrap();
    let ptr = block.as_user_ptr() as usize;

    // Unknown command: the syscall exists, the request does not.
    assert_eq!(agent_ctl_call(99, ptr, 16), errno_retval(LinuxError::EINVAL));
    // Not a whole number of words.
    assert_eq!(agent_ctl_call(AUDIT, ptr, 12), errno_retval(LinuxError::EINVAL));
    // Fewer fields than the command needs.
    assert_eq!(agent_ctl_call(AUDIT, ptr, 8), errno_retval(LinuxError::EINVAL));
    // More than a page.
    assert_eq!(agent_ctl_call(AUDIT, ptr, 8192), errno_retval(LinuxError::E2BIG));
    // A larger block whose unknown tail is zero is accepted.
    assert!((agent_ctl_call(AUDIT, ptr, 128) as isize) >= 0);

    // A nonzero byte past the known fields is a request this kernel cannot
    // honour, so it is refused rather than ignored.
    words[12] = 1;
    let tainted = TestUserArray::<u64, 16>::from_array(words).unwrap();
    assert_eq!(
        agent_ctl_call(AUDIT, tainted.as_user_ptr() as usize, 128),
        errno_retval(LinuxError::E2BIG)
    );
}

/// A slot in the private range with no handler.
///
/// Deliberately *not* `PRIVATE_BASE`: 244 is `agent_ctl`, and an assigned slot
/// reports whatever its handler decides rather than `ENOSYS`. Testing
/// "unimplemented reports ENOSYS" against an implemented slot would silently
/// stop testing anything.
#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
const PRIVATE_FREE: usize = 256;

#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
const PRIVATE_FILTERED: usize = 257;

/// Encodes a negative errno the way the syscall return path does.
#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
fn errno_retval(err: LinuxError) -> usize {
    (-(err.into_raw() as isize)) as usize
}

/// Issues one raw syscall number through the dispatcher and returns the retval.
#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
fn private_call(sysno: usize) -> usize {
    let mut uctx = UserContext::new(0, 0x8000usize.into(), 0);
    uctx.set_sysno(sysno);
    ::core::assert_eq!(handle_syscall(&mut uctx), UserThreadRuntimeAction::Continue);
    uctx.retval()
}
