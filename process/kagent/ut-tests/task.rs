// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

use unittest::def_test;

use super::*;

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
    let caps = parse_spec(
        "\n# a comment\nfs.read  /work/src\n\nspawn 4\n",
    )
    .expect("parse");
    unittest::assert_eq!(caps.len(), 2);
    unittest::assert_eq!(caps[0].kind(), Kind::FsRead);
    unittest::assert_eq!(caps[0].target(), "/work/src");
}

#[def_test]
fn spec_parsing_rejects_an_unknown_kind() {
    assert!(parse_spec("fs.chmod /work").is_err());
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
        task.check_image("sha256:00").unwrap_err(),
        kerrno::KError::PermissionDenied
    );
    assert!(task.derive("fs.read /work").is_err());
}

/// A descriptor's authority is withdrawn when its own task **or any task it was
/// derived from** is revoked: the grant behind it is only as live as the chain.
#[def_test]
fn descriptor_authority_follows_the_derivation_chain() {
    use kvfs::Authority;

    let parent = AgentTaskIdentity::system()
        .derive("fs.read /\nspawn 2")
        .expect("derive parent")
        .task;
    let child = parent.derive("fs.read /").expect("derive child").task;
    let as_authority: Arc<dyn Authority> = child.clone();

    assert!(!as_authority.is_withdrawn());
    parent.revoke().expect("revoke parent");
    assert!(!child.is_revoked(), "the child's own state is untouched");
    assert!(
        as_authority.is_withdrawn(),
        "a descriptor obtained under the child dies with the parent"
    );
    assert!(!AgentTaskIdentity::system().is_withdrawn());
}

/// Revoking a parent closes every enforcement point of its descendants, not
/// only their descriptors: a child cannot keep acquiring after its parent's
/// grant is gone.
#[def_test]
fn revoking_a_parent_closes_the_childs_enforcement_points() {
    let parent = AgentTaskIdentity::system()
        .derive("fs.read /\nspawn 2")
        .expect("derive parent")
        .task;
    let child = parent.derive("fs.read /\nspawn 1").expect("derive child").task;
    assert!(child.charge_spawn().is_ok());
    parent.revoke().expect("revoke parent");

    assert!(child.is_withdrawn_in_chain());
    assert_eq!(child.charge_spawn().unwrap_err(), kerrno::KError::PermissionDenied);
    assert!(child.derive("fs.read /work").is_err());
    assert!(child.describe().contains("withdrawn (an ancestor is revoked)"));
}

/// The boot task cannot be revoked: something has to remain able to run.
#[def_test]
fn the_boot_task_cannot_be_revoked() {
    assert_eq!(
        AgentTaskIdentity::system().revoke().unwrap_err(),
        kerrno::KError::PermissionDenied
    );
}

/// A restricted task reaches the processes of its own task and of tasks derived
/// from it, never an ancestor's, a sibling's, or one outside every task.
#[def_test]
fn a_task_reaches_only_its_own_subtree() {
    let parent = restricted("fs.read /");
    let child = parent.derive("fs.read /").expect("derive child").task;
    let sibling = restricted("fs.read /");
    let refused = Err(kerrno::KError::OperationNotPermitted);

    assert!(parent.check_reach(&*parent as &dyn TaskAuthority, 7).is_ok());
    assert!(parent.check_reach(&*child as &dyn TaskAuthority, 7).is_ok());
    assert_eq!(child.check_reach(&*parent as &dyn TaskAuthority, 7), refused);
    assert_eq!(parent.check_reach(&*sibling as &dyn TaskAuthority, 7), refused);
    assert_eq!(
        parent.check_reach(&kprocess::UnrestrictedAuthority, 7),
        refused
    );
    assert!(
        AgentTaskIdentity::system()
            .check_reach(&*parent as &dyn TaskAuthority, 7)
            .is_ok()
    );
}

/// Revoking a task does not take its own subtree out of reach: a revoked shell
/// can still stop and wait out its children.
#[def_test]
fn a_revoked_task_still_reaches_its_own_subtree() {
    let parent = restricted("fs.read /");
    let child = parent.derive("fs.read /").expect("derive child").task;
    parent.revoke().expect("revoke");
    assert!(parent.check_reach(&*child as &dyn TaskAuthority, 7).is_ok());
    assert_eq!(
        parent.check_reach(&kprocess::UnrestrictedAuthority, 7),
        Err(kerrno::KError::OperationNotPermitted)
    );
}

/// A syscall no hook judges is refused to a restricted task and only to it.
#[def_test]
fn an_unhooked_syscall_is_refused_only_to_a_restricted_task() {
    let task = restricted("fs.read /");
    assert_eq!(
        task.check_unhooked(40),
        Err(kerrno::KError::OperationNotPermitted)
    );
    assert!(AgentTaskIdentity::system().check_unhooked(40).is_ok());
    assert!(kprocess::UnrestrictedAuthority.check_unhooked(40).is_ok());
}

/// A scratch tree under the kernel root, named by `tag` so tests do not share
/// state and a rerun on the same disk image reuses what is already there:
///
/// ```text
/// /agent-ut-<tag>/work/src/file
/// /agent-ut-<tag>/work/out/
/// /agent-ut-<tag>/secret/key
/// ```
fn scratch_tree(tag: &str) -> (String, kvfs::Path) {
    let cred = kcred::initial_cred();
    let root = kprocess::current_fs_context().lock().root().clone();
    let dir = |parent: &kvfs::Path, name: &str| {
        parent.child(name).or_else(|_| {
            parent.mkdir(name, kvfs::NodePermission::from_bits_truncate(0o755), &cred)
        })
    };
    let file = |parent: &kvfs::Path, name: &str| {
        parent.child(name).or_else(|_| {
            parent.create(name, kvfs::NodePermission::from_bits_truncate(0o644), &cred)
        })
    };
    let name = format!("agent-ut-{tag}");
    let base = dir(&root, &name).expect("scratch base");
    let work = dir(&base, "work").expect("work");
    file(&dir(&work, "src").expect("src"), "file").expect("file");
    dir(&work, "out").expect("out");
    file(&dir(&base, "secret").expect("secret"), "key").expect("key");
    (format!("/{name}"), base)
}

/// A restricted task whose `fs.*` entries are bound to the scratch tree.
///
/// `bind_anchors` resolves targets with the caller's credentials, which a
/// kernel test thread does not have, so the entries are bound here directly,
/// to the same `Node` anchors it would produce for existing paths.
fn bound(base: &kvfs::Path, prefix: &str, spec: &str) -> Arc<AgentTaskIdentity> {
    let task = restricted(spec);
    if let Some(list) = task.grants.lock().as_mut() {
        for cap in list.iter_mut() {
            if matches!(cap.kind, Kind::FsRead | Kind::FsWrite) {
                let relative = cap
                    .target
                    .strip_prefix(prefix)
                    .expect("scratch target")
                    .trim_start_matches('/');
                cap.anchor = Some(Anchor::node(&at(base, relative)));
            }
        }
    }
    task
}

fn at(base: &kvfs::Path, relative: &str) -> kvfs::Path {
    relative
        .split('/')
        .filter(|name| !name.is_empty())
        .fold(base.clone(), |path, name| path.child(name).expect("scratch path"))
}

/// Removing an entry writes the directory that holds it, so it needs
/// `fs.write` there; reading the directory is not enough.
#[def_test]
fn removing_an_entry_needs_fs_write_on_its_directory() {
    let (prefix, base) = scratch_tree("remove");
    let task = bound(&base, &prefix, &format!("fs.read {prefix}/work\nfs.write {prefix}/work/out"));

    assert!(task.permits_remove(&at(&base, "work/out"), "result"));
    assert!(!task.permits_remove(&at(&base, "work/src"), "file"));
    assert!(!task.permits_remove(&at(&base, "secret"), "key"));
}

/// A move needs `fs.write` at both ends and must not carry an object to a
/// place where it can be read when it could not be read where it was.
#[def_test]
fn a_move_never_widens_what_the_task_can_do_with_the_object() {
    let (prefix, base) = scratch_tree("move");
    let task = bound(&base, &prefix, &format!(
        "fs.read {prefix}/work\nfs.write {prefix}/work\nfs.write {prefix}/secret"
    ));
    let work = at(&base, "work");
    let secret = at(&base, "secret");

    assert!(
        !task.permits_move(&secret, "key", &work, "key"),
        "write access to both ends must not become read access to the key"
    );
    assert!(task.permits_move(&at(&base, "work/src"), "file", &at(&base, "work/out"), "file"));
    assert!(
        task.permits_move(&work, "draft", &secret, "draft"),
        "moving to a place with less authority narrows, which is allowed"
    );
    assert!(!task.permits_move(&work, "draft", &base, "draft"), "the target needs fs.write");
}

/// A hard link is a second way to reach the same object, so it follows the
/// move rule: no grant may reach the object through the new name that does
/// not already reach it through the old one.
#[def_test]
fn a_link_never_reaches_the_object_with_more_authority() {
    let (prefix, base) = scratch_tree("link");
    let task = bound(&base, &prefix, &format!(
        "fs.read {prefix}/work\nfs.write {prefix}/work\nfs.write {prefix}/secret"
    ));

    assert!(!task.permits_link(&at(&base, "secret/key"), &at(&base, "work"), "key"));
    assert!(task.permits_link(&at(&base, "work/src/file"), &at(&base, "work/out"), "file"));
}

/// Mode, owner, times, length by path and extended attributes change the
/// object itself, so they need `fs.write` on the object.
#[def_test]
fn changing_attributes_needs_fs_write_on_the_object() {
    let (prefix, base) = scratch_tree("setattr");
    let task = bound(&base, &prefix, &format!("fs.read {prefix}/work\nfs.write {prefix}/work/out"));

    assert!(task.permits_setattr(&at(&base, "work/out")));
    assert!(!task.permits_setattr(&at(&base, "work/src/file")));
    assert!(!task.permits_setattr(&at(&base, "secret/key")));
    assert!(AgentTaskIdentity::system().permits_setattr(&at(&base, "secret/key")));
}
