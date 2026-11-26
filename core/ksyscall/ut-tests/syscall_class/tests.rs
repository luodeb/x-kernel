// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

use alloc::vec::Vec;

use linux_sysno::Sysno;
use unittest::def_test;

use super::{SyscallClass, admit, classify};

/// The dispatch table as written, so the test sees every arm, including the
/// ones compiled only for another architecture.
const DISPATCH_SOURCE: &str = include_str!("../../src/dispatch.rs");

/// The syscall names the arms of `handle_syscall`'s `match sysno` mention, up
/// to its fallback arm.
fn dispatched_names() -> Vec<&'static str> {
    let start = DISPATCH_SOURCE
        .find("let result = match sysno {")
        .expect("handle_syscall's dispatch table");
    let table = &DISPATCH_SOURCE[start..];
    let end = table
        .find("\n        _ => {")
        .expect("the dispatch table's fallback arm");
    let mut rest = &table[..end];
    let mut names = Vec::new();
    while let Some(at) = rest.find("Sysno::") {
        rest = &rest[at + "Sysno::".len()..];
        let length = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(rest.len());
        names.push(&rest[..length]);
        rest = &rest[length..];
    }
    names
}

/// Adding a syscall to the dispatch table without deciding its class fails
/// here. (Forgetting the test would not open the syscall to a confined task:
/// an unclassified syscall is refused to it.)
#[def_test]
fn every_dispatched_syscall_is_classified() {
    let mut on_this_arch = 0usize;
    let mut unclassified = Vec::new();
    for name in dispatched_names() {
        // An arm compiled only for another architecture names a syscall this
        // architecture's table does not have.
        let Ok(sysno) = name.parse::<Sysno>() else {
            continue;
        };
        on_this_arch += 1;
        if classify(sysno).is_none() {
            unclassified.push(name);
        }
    }
    assert!(
        on_this_arch > 200,
        "found only {on_this_arch} dispatch arms; has the table moved?"
    );
    assert!(
        unclassified.is_empty(),
        "dispatched without a class (add each to syscall_class::classify): {unclassified:?}"
    );
}

/// The table classifies only what is dispatched, so it cannot quietly keep a
/// decision about a syscall that no longer has a handler.
#[def_test]
fn every_classified_syscall_is_dispatched() {
    let dispatched = dispatched_names();
    let stale: Vec<_> = Sysno::iter()
        .filter(|sysno| classify(*sysno).is_some())
        .map(|sysno| sysno.name())
        .filter(|name| !dispatched.contains(name))
        .collect();
    assert!(stale.is_empty(), "classified but not dispatched: {stale:?}");
}

/// The syscalls whose effects no hook judges stay refused; moving one out of
/// `Denied` must come with a hook.
#[def_test]
fn system_wide_changes_are_denied() {
    for sysno in [
        Sysno::mount,
        Sysno::umount2,
        Sysno::pivot_root,
        Sysno::chroot,
        Sysno::mknodat,
        Sysno::reboot,
        Sysno::sethostname,
        Sysno::settimeofday,
        Sysno::clock_settime,
        Sysno::syslog,
        Sysno::shmget,
        Sysno::msgget,
        Sysno::bpf,
    ] {
        assert!(
            classify(sysno) == Some(SyscallClass::Denied),
            "{sysno} is not denied"
        );
    }
}

/// Calls with which one process acts on another go through `check_reach`.
#[def_test]
fn acting_on_another_process_is_a_process_hook() {
    for sysno in [
        Sysno::kill,
        Sysno::tgkill,
        Sysno::pidfd_send_signal,
        Sysno::pidfd_getfd,
        Sysno::prlimit64,
        Sysno::setpriority,
    ] {
        assert!(
            classify(sysno) == Some(SyscallClass::Process),
            "{sysno} skips check_reach"
        );
    }
}

/// The test runs unconfined, and an unconfined caller is admitted to every
/// syscall, classified or not.
#[def_test]
fn an_unconfined_caller_is_admitted_to_everything() {
    assert!(admit(Sysno::mount).is_ok());
    assert!(admit(Sysno::getpid).is_ok());
    let unclassified = Sysno::iter()
        .find(|sysno| classify(*sysno).is_none())
        .expect("some syscall has no handler");
    assert!(admit(unclassified).is_ok());
}
