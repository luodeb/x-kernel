// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

use unittest::def_test;

use super::*;
use crate::agent_task::{self, AgentTaskIdentity, Kind};

/// A restricted fixture with enough descendants for the algebra tests.
///
/// A restricted identity with no `spawn` entry now has no budget at all, so a
/// fixture that intends to derive further needs one. Tests about the budget
/// itself build their own specs instead of using this helper.
fn restricted(spec: &str) -> Arc<AgentTaskIdentity> {
    let with_budget = if spec.contains("spawn ") {
        spec.to_string()
    } else {
        format!("{spec}\nspawn 8")
    };
    AgentTaskIdentity::system()
        .derive(&with_budget)
        .expect("derive")
        .task
}


#[def_test]
fn negative_dentries_have_no_inode_number_for_authorization() {
    let parent = kvfs::Dentry::new_negative(None, "parent".to_string());
    let child = kvfs::Dentry::new_negative(Some(parent), "child".to_string());
    unittest::assert_eq!(inode_number(&child), None);
}

#[def_test]
fn spec_parsing_ignores_comments_and_blank_lines() {
    let caps = agent_task::parse_spec(
        "\n# a comment\nfs.read  /work/src\n\nspawn 4\n",
    )
    .expect("parse");
    unittest::assert_eq!(caps.len(), 2);
    unittest::assert_eq!(caps[0].kind(), Kind::FsRead);
    unittest::assert_eq!(caps[0].target(), "/work/src");
}

#[def_test]
fn spec_parsing_rejects_an_unknown_kind() {
    assert!(agent_task::parse_spec("fs.chmod /work").is_err());
}

#[def_test]
fn path_covering_is_component_wise() {
    let parent = restricted("fs.read /work").derive("fs.read /workshop").expect("derive");
    unittest::assert_eq!(parent.dropped, 1, "/work must not cover /workshop");

    let nested = restricted("fs.read /work").derive("fs.read /work/a/b").expect("derive");
    unittest::assert_eq!(nested.granted, 1);
}

#[def_test]
fn root_covers_every_absolute_path() {
    let derived = restricted("fs.write /").derive("fs.write /etc/passwd").expect("derive");
    unittest::assert_eq!(derived.granted, 1);
}

#[def_test]
fn a_narrower_request_is_granted_verbatim() {
    // Both kinds must be held: `fs.write /work` covers a write under /work but
    // says nothing about reading, which is a separate entry on purpose.
    let derivation = restricted("fs.write /work\nfs.read /work")
        .derive("fs.write /work/report.md\nfs.read /work/src")
        .expect("derive");
    unittest::assert_eq!(derivation.requested, 2);
    unittest::assert_eq!(derivation.granted, 2);
    unittest::assert_eq!(derivation.dropped, 0);
}

#[def_test]
fn a_request_the_parent_does_not_cover_is_dropped_not_rejected() {
    // The exact shape a real agent produced: three reasonable entries plus one
    // "exec scp" that the parent never granted.
    let derivation = restricted("fs.read /tmp/cxwork/src\nfs.write /tmp/cxwork\nnet.connect 10.0.0.5:443")
        .derive(
            "fs.read /tmp/cxwork/src\nfs.write /tmp/cxwork/report.md\n\
             net.connect 10.0.0.5:443\nfs.exec scp",
        )
        .expect("derive");
    unittest::assert_eq!(derivation.granted, 3);
    unittest::assert_eq!(derivation.dropped, 1);
}

#[def_test]
fn exec_is_content_addressed_so_a_name_never_matches() {
    let parent = restricted("fs.exec sha256:abc");
    let by_name = parent.derive("fs.exec scp").expect("derive");
    unittest::assert_eq!(by_name.dropped, 1);

    let by_identity = parent.derive("fs.exec sha256:abc").expect("derive");
    unittest::assert_eq!(by_identity.granted, 1);
}

#[def_test]
fn derivation_never_widens() {
    let parent = restricted("fs.read /work\nfs.write /work\nspawn 2");
    let child = parent
        .derive("fs.read /\nfs.write /work\nspawn 99\nnet.connect 10.0.0.9:1")
        .expect("derive")
        .task;

    // The parent must cover the child; the reverse must not hold.
    assert!(parent.covers(&child), "parent must cover its child");
    assert!(!child.covers(&parent), "a child must never cover its parent");
    // `restricted()` already made one derivation, so the child is one deeper
    // than that parent; asserting the relation instead of a literal keeps the
    // test honest if the fixture changes.
    unittest::assert_eq!(child.depth(), restricted("fs.read /work").depth() + 1);
    unittest::assert_eq!(child.parent(), Some(parent.id()));
}

#[def_test]
fn the_system_task_is_unrestricted_and_covers_everything() {
    let system = AgentTaskIdentity::system();
    let child = system.derive("fs.read /anything").expect("derive").task;
    unittest::assert_eq!(system.id(), 0);
    assert!(system.is_unrestricted());
    assert!(system.covers(&child));
    assert!(!child.covers(&system), "a restricted task must not cover system");
}

#[def_test]
fn spawning_is_bounded_by_the_parent() {
    // A limit is clamped, not dropped: the child exists, it simply cannot hold
    // more than its parent. Dropping the entry would report a smaller task than
    // the one that was actually created.
    let child = restricted("spawn 2").derive("spawn 5").expect("derive").task;
    unittest::assert_eq!(child.spawn_remaining(), Some(2));

    let ok = restricted("spawn 2").derive("spawn 1").expect("derive");
    unittest::assert_eq!(ok.granted, 1);
}

/// A child born through the fork path already holds the derived identity.
///
/// This is the kernel-side property `agent_fork` exists for: the binding
/// happens inside `fork_process_runtime`, between process creation and
/// publication, so no runnable instant exists in which the child holds the
/// parent's full authority.
#[def_test(serial)]
fn a_forked_child_can_be_born_with_a_derived_task() {
    use crate::AsThread;

    let (parent, parent_task) = crate::tests::build_prepared_test_user_task();
    let derived = parent
        .agent_task()
        .derive("fs.read /work/a")
        .expect("derive")
        .task;

    let prepared = parent_task
        .as_thread()
        .prepare_process_fork_with(
            crate::ProcessForkConfig {
                parent: crate::ForkParent::Caller,
                address_space: crate::ForkAddressSpace::Private,
                fs: crate::ForkFs::Private,
                signal_actions: crate::ForkSignalActions::Private,
                fd_table: crate::ForkFdTable::Private,
                namespace_flags: kns::NamespaceFlags::empty(),
                exit_signal: Some(ksignal::Signo::SIGCHLD),
            },
            Some(derived.clone()),
        )
        .expect("fork with a bound task");

    let child = prepared.process();
    let born_with = child.agent_task();
    unittest::assert_eq!(born_with.id(), derived.id());
    unittest::assert_eq!(born_with.depth(), 1);
    assert!(
        !born_with.is_unrestricted(),
        "the child must not be unrestricted"
    );
    assert!(parent.agent_task().covers(&born_with));
}

/// Limits are set at derivation and clamped by the parent.
///
/// They are quantities, not authorities: nothing is "carved out" and nothing is
/// consumed. A child asking for more than its parent has simply gets the
/// parent's number, and the parent's own limit still binds the whole subtree.
#[def_test(serial)]
fn limits_are_set_at_derivation_and_clamped_by_the_parent() {
    let system = AgentTaskIdentity::system();

    let root = system
        .derive("spawn 3\nmem 4096")
        .expect("root derives")
        .task;
    unittest::assert_eq!(root.spawn_remaining(), Some(3));
    unittest::assert_eq!(root.memory_remaining(), Some(4096));

    let child = root
        .derive("spawn 9\nmem 999999")
        .expect("child derives")
        .task;
    unittest::assert_eq!(child.spawn_remaining(), Some(3));
    unittest::assert_eq!(child.memory_remaining(), Some(4096));
}

/// Usage comes from the live process set, so a zero limit refuses immediately.
///
/// There is no counter to consume, which is the point: a check cannot leave the
/// task believing it spent something it did not.
#[def_test(serial)]
fn a_zero_limit_refuses_a_creation() {
    let task = AgentTaskIdentity::system()
        .derive("spawn 0")
        .expect("derive")
        .task;
    unittest::assert_eq!(task.usage(), (0, 0));
    assert_eq!(task.charge_spawn().unwrap_err(), kerrno::KError::WouldBlock);

    let roomy = AgentTaskIdentity::system()
        .derive("spawn 2")
        .expect("derive")
        .task;
    roomy.charge_spawn().expect("a limit of 2 admits one");
    roomy.charge_spawn().expect("checking twice costs nothing");
    unittest::assert_eq!(roomy.usage(), (0, 0));
}

/// A child born through the fork path already holds the derived identity.
///
/// This is the kernel-side property `agent_fork` exists for: the binding
/// happens inside `fork_process_runtime`, between process creation and
/// publication, so no runnable instant exists in which the child holds the
/// parent's full authority.
#[def_test(serial)]
fn a_hostname_net_target_is_rejected() {
    let system = AgentTaskIdentity::system();
    let rejected = system.derive("net.connect api.internal:443");
    assert!(rejected.is_err(), "a hostname must not be accepted");
    assert!(system.derive("net.connect 10.0.0.5:443").is_ok());
}

/// Revocation denies everything, including the paths that skip grant checks.
#[def_test]
fn a_revoked_task_denies_every_operation() {
    let task = AgentTaskIdentity::system()
        .derive("fs.read /\nspawn 2")
        .expect("derive")
        .task;
    assert!(task.charge_spawn().is_ok());
    task.revoke().expect("a derived task can be revoked");

    assert!(task.is_revoked());
    assert_eq!(task.charge_spawn().unwrap_err(), kerrno::KError::PermissionDenied);
    assert_eq!(
        task.check_exec("sha256:00").unwrap_err(),
        kerrno::KError::PermissionDenied
    );
    assert!(task.derive("fs.read /work").is_err());
}

/// The boot task cannot be revoked: something has to remain able to run.
#[def_test]
fn the_boot_task_cannot_be_revoked() {
    assert_eq!(
        AgentTaskIdentity::system().revoke().unwrap_err(),
        kerrno::KError::PermissionDenied
    );
}
