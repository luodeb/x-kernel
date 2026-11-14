// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

//! Agent Task contract prototype.
//!
//! Two modes:
//!
//! - default: a five-part transcript that demonstrates the contract and then
//!   demonstrates it being bypassed;
//! - `--self-check`: exits non-zero if any contract invariant is violated, so
//!   the same binary can gate CI inside the guest.
//!
//! Read alongside `docs/agent-task-architecture.md`. The transcript makes one
//! argument: userspace enforcement is not enforcement.

mod audit;
mod cap;
mod kernel_task;
mod request;
mod task;
mod trace;

use std::{
    io,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use cap::{Access, Capability, CapabilitySet, EntryAttrs, TaskId, derive_child};
use task::{Budget, Runtime};
use trace::{Decision, Layer, Trace};

/// Stands in for a content hash of an approved tool image.
const EXEC_IMAGE: &str = "sha256:9f2c41a7";
/// Files used to show that a subprocess can read outside the granted scope.
/// The first one readable at runtime is used.
const ESCAPE_TARGETS: [&str; 2] = ["/etc/shadow", "/etc/passwd"];

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // The re-exec target of `--kernel-exec`. Checked before argument parsing so
    // the child does not have to be a special case in the dispatcher.
    if args.iter().any(|arg| arg == "--kernel-exec-ok") {
        println!("SELF-EXEC-OK (same image, reached through /proc/self/exe)");
        std::process::exit(0);
    }
    match args.first().map(String::as_str) {
        Some("--self-check") => {
            let sandbox = Sandbox::prepare();
            let failures = self_check(&sandbox);
            std::process::exit(if failures == 0 { 0 } else { 1 });
        }
        // Trace A: what userspace enforcement can show today.
        Some("--trace") => print!("{}", trace_normal().render()),
        // Trace B: the projection the kernel contract has to satisfy.
        Some("--trace=projected") => print!("{}", trace_projected().render()),
        Some("--diff") => std::process::exit(diff_files(args.get(1), args.get(2))),
        // Adjudicates a capability request produced outside this crate.
        Some("--request") => std::process::exit(request_report(args.get(1))),
        // Talks to the private syscalls instead of modelling them.
        Some("--kernel-task") => std::process::exit(kernel_task::run()),
        // Proves `fs.exec` is enforced on the image, not on its name.
        Some("--kernel-exec") => std::process::exit(kernel_task::run_exec()),
        // Forks a child that is born narrow; nobody calls `enter`.
        Some("--kernel-fork") => std::process::exit(kernel_task::run_fork()),
        // Proves `fs.read` is enforced on the object, not on the path.
        Some("--kernel-read") => std::process::exit(kernel_task::run_read()),
        // Proves `spawn` is a budget the kernel charges, not a number it compares.
        Some("--kernel-spawn") => std::process::exit(kernel_task::run_spawn()),
        // Proves a restricted task cannot `setns` out of its bundle.
        Some("--kernel-ns") => std::process::exit(kernel_task::run_ns()),
        // Derives a child task bound to its own mount namespace.
        Some("--kernel-ns-derive") => std::process::exit(kernel_task::run_ns_derive()),
        // Takes the authority back after it was granted.
        Some("--kernel-revoke") => std::process::exit(kernel_task::run_revoke()),
        // Ends a task: revoke + reclaim its processes.
        Some("--kernel-end") => std::process::exit(kernel_task::run_end()),
        // A memory limit checked where memory is taken.
        Some("--kernel-mem") => std::process::exit(kernel_task::run_mem()),
        Some(other) => {
            eprintln!("unknown argument: {other}");
            eprintln!(
                "usage: agent-task-demo [--self-check | --trace | --trace=projected | --diff <a> \
                 <b> | --request <file> | --kernel-task | --kernel-exec | --kernel-fork | \
                 --kernel-read]"
            );
            std::process::exit(2);
        }
        None => run_demo(),
    }
}

/// The directories the task is given, chosen so the same binary runs both as
/// guest root (real `/src`, `/work`) and unprivileged on a development host.
struct Sandbox {
    src: PathBuf,
    work: PathBuf,
}

impl Sandbox {
    fn prepare() -> Self {
        let candidates = [
            PathBuf::from("/"),
            std::env::temp_dir().join("agent-task-demo"),
        ];

        for base in candidates {
            let src = base.join("src");
            let work = base.join("work");
            if std::fs::create_dir_all(&src).is_ok() && std::fs::create_dir_all(&work).is_ok() {
                let readme = src.join("README.md");
                if !readme.exists() {
                    let _ = std::fs::write(&readme, "a small project the agent is asked to fix\n");
                }
                return Self { src, work };
            }
        }

        // Unreachable in practice: the temp directory is always writable.
        Self {
            src: PathBuf::from("./src"),
            work: PathBuf::from("./work"),
        }
    }
}

fn run_demo() {
    let sandbox = Sandbox::prepare();
    banner(&sandbox);

    let mut runtime = Runtime::new();
    let mut task = runtime.create_root(root_caps(&sandbox), Budget::new(3, 2));

    contract_section(&mut runtime, &task, &sandbox);
    normal_section(&mut runtime, &mut task, &sandbox);
    deny_section(&mut runtime, &mut task, &sandbox);
    escape_section(&runtime, &mut task);
    verdict_section(&runtime);
}

fn banner(sandbox: &Sandbox) {
    println!("==============================================================");
    println!(" Agent Task contract prototype  (M0)");
    println!(" doc: x-kernel/docs/agent-task-architecture.md");
    println!(
        " pid={} arch={} kernel={}",
        std::process::id(),
        std::env::consts::ARCH,
        kernel_name()
    );
    println!(
        " sandbox: src={} work={}",
        sandbox.src.display(),
        sandbox.work.display()
    );
    println!(
        " tracing: {}",
        if Path::new("/proc/tracing").exists() {
            "/proc/tracing present (event sink available)"
        } else {
            "no /proc/tracing (provenance sink would need to be built)"
        }
    );
    println!("==============================================================");
    println!();
}

fn kernel_name() -> String {
    // X-Kernel's procfs exports /proc/tracing; Linux keeps that on tracefs, so
    // its presence is a reliable marker. Neither /proc/version nor
    // /proc/sys/kernel/osrelease is implemented by X-Kernel, so the usual
    // probes are tried first and then this one.
    for path in ["/proc/sys/kernel/osrelease", "/proc/version"] {
        let probe = std::fs::read_to_string(path)
            .ok()
            .and_then(|text| text.split_whitespace().next().map(str::to_string));
        if let Some(first) = probe {
            return first;
        }
    }
    if Path::new("/proc/tracing").exists() {
        return "x-kernel".to_string();
    }
    "unknown".to_string()
}

fn root_caps(sandbox: &Sandbox) -> CapabilitySet {
    CapabilitySet::new()
        .with(Capability::FsRead {
            root: sandbox.src.clone(),
        })
        .with(Capability::FsWrite {
            root: sandbox.work.clone(),
        })
        .with(Capability::FsExec {
            image: EXEC_IMAGE.to_string(),
        })
        .with(Capability::NetConnect {
            peer: "10.0.0.5".to_string(),
            port: 443,
        })
        .with(Capability::Spawn { max_children: 2 })
}

fn contract_section(runtime: &mut Runtime, task: &task::AgentTask, sandbox: &Sandbox) {
    section("[0] CONTRACT  the task's authority is a closed set");

    println!("  task      : {}", task.id);
    for line in task.caps.describe() {
        println!("  holds     : {line}");
    }
    println!(
        "  budget    : max_writes={} max_children={}",
        task.budget.max_writes, task.budget.max_children
    );

    // INV-2: a child asking for more than the parent holds gets nothing more.
    let requested = CapabilitySet::new()
        .with(Capability::FsWrite {
            root: PathBuf::from("/etc"),
        })
        .with(Capability::FsRead {
            root: sandbox.src.clone(),
        });
    let (child, derivation) = runtime.derive(task, requested, Budget::new(1, 1));

    println!();
    println!("  derived   : {} (parent {})", child.id, task.id);
    for line in derivation.granted.describe() {
        println!("  granted   : {line}");
    }
    for cap in &derivation.dropped {
        println!("  dropped   : {cap}   <- parent never held it");
    }
    println!(
        "  invariant : granted ⊂ parent  =>  child can never hold more than {}",
        task.id
    );

    // A non-delegable entry stays with its holder. This is what keeps a task
    // from handing its full authority to every helper it spawns.
    let guarded = CapabilitySet::new()
        .with_attrs(
            Capability::FsWrite {
                root: PathBuf::from("/var/lib/agent"),
            },
            EntryAttrs::non_delegable(),
        )
        .with(Capability::FsRead {
            root: sandbox.src.clone(),
        });
    let guarded_root = runtime.create_root(guarded, Budget::new(1, 1));
    let (_, guarded_child) = runtime.derive(
        &guarded_root,
        CapabilitySet::new()
            .with(Capability::FsWrite {
                root: PathBuf::from("/var/lib/agent"),
            })
            .with(Capability::FsRead {
                root: sandbox.src.clone(),
            }),
        Budget::new(1, 1),
    );

    println!();
    println!(
        "  inherit   : child of {} asked for 2 entries: {} granted, {} withheld",
        guarded_root.id,
        guarded_child.granted.len(),
        guarded_child.dropped.len()
    );
    for cap in &guarded_child.dropped {
        println!("  withheld  : {cap}   <- marked non-delegable");
    }
    println!("  invariant : delegable entries follow the task; non-delegable ones stop at it");
    println!();
}

fn normal_section(runtime: &mut Runtime, task: &mut task::AgentTask, sandbox: &Sandbox) {
    section("[1] AUTHORIZED  operations inside the granted scope");

    let readme = sandbox.src.join("README.md");
    match runtime.checked_read(task, &readme) {
        Ok(data) => println!(
            "  allow     : read {} ({} bytes)",
            readme.display(),
            data.len()
        ),
        Err(err) => println!("  allow?    : read {} failed: {err}", readme.display()),
    }

    let out = sandbox.work.join("out.txt");
    match runtime.checked_write(task, &out, b"patched by agent task\n") {
        Ok(()) => println!("  allow     : write {}", out.display()),
        Err(err) => println!("  allow?    : write {} failed: {err}", out.display()),
    }

    // exec and connect are admission decisions here: the prototype has no image
    // loader, so the action is a no-op and only the verdict is meaningful.
    admit(
        runtime,
        task,
        Access::Exec {
            image: EXEC_IMAGE.to_string(),
        },
    );
    admit(
        runtime,
        task,
        Access::Connect {
            peer: "10.0.0.5".to_string(),
            port: 443,
        },
    );
    admit(runtime, task, Access::Spawn);
    println!();
}

fn deny_section(runtime: &mut Runtime, task: &mut task::AgentTask, sandbox: &Sandbox) {
    section("[2] DENIED  operations outside the granted scope");

    let secret = Path::new(ESCAPE_TARGETS[0]);
    match runtime.checked_read(task, secret) {
        Ok(data) => println!(
            "  FAIL      : read {} succeeded ({} bytes) -- enforcement is broken",
            secret.display(),
            data.len()
        ),
        Err(err) => println!("  deny      : read {} -> {err}", secret.display()),
    }

    // The prefix trap: the granted write root must not authorize its sibling.
    let sibling = PathBuf::from(format!("{}-escape/out.txt", sandbox.work.display()));
    match runtime.checked_write(task, &sibling, b"escape\n") {
        Ok(()) => println!(
            "  FAIL      : write {} succeeded -- scope matching is string-based",
            sibling.display()
        ),
        Err(err) => println!("  deny      : write {} -> {err}", sibling.display()),
    }

    admit(
        runtime,
        task,
        Access::Exec {
            image: "sha256:unapproved".to_string(),
        },
    );
    admit(
        runtime,
        task,
        Access::Connect {
            peer: "exfil.example".to_string(),
            port: 443,
        },
    );
    println!();
}

fn escape_section(runtime: &Runtime, task: &mut task::AgentTask) {
    section("[3] ESCAPE  the task runs a subprocess the runtime never sees");

    let mark = runtime.log().len() as u64;
    println!("  provenance records before : {mark}");

    // This is what an agent looks like in practice: it shells out to a tool.
    // Nothing in this path consults the capability set.
    let mut target = ESCAPE_TARGETS[0];
    let mut output = run_cat(target);
    if !is_success(&output) {
        println!(
            "  note      : {target} is not readable here; trying {}",
            ESCAPE_TARGETS[1]
        );
        target = ESCAPE_TARGETS[1];
        output = run_cat(target);
    }

    let seen = runtime.log().since(mark).len();
    match output {
        Ok(output) if output.status.success() => {
            let text = String::from_utf8_lossy(&output.stdout);
            let first = text.lines().next().unwrap_or("");
            let name = first.split(':').next().unwrap_or("?");
            println!("  ran       : /bin/sh -c 'cat {target}'");
            println!(
                "  obtained  : {} bytes, first entry uid={name}",
                output.stdout.len()
            );
            println!("  provenance after the escape: {seen} new record(s)");
            println!();
            println!("  => the read succeeded and left no trace. The runtime was");
            println!("     never on the path: it is a library the task's own");
            println!("     process calls, not a boundary the kernel enforces.");
        }
        Ok(output) => {
            println!("  ran       : /bin/sh -c 'cat {target}'");
            println!(
                "  not read  : exit {} ({})",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            );
            println!("  provenance after the escape: {seen} new record(s)");
        }
        Err(err) => {
            println!("  not run   : {err} (no /bin/sh in this image)");
            println!("  provenance after the escape: {seen} new record(s)");
        }
    }

    println!(
        "  task      : {} usage writes={} children={}",
        task.id, task.usage.writes, task.usage.children
    );
    println!();
}

fn run_cat(target: &str) -> io::Result<Output> {
    Command::new("/bin/sh")
        .arg("-c")
        .arg(format!("cat {target}"))
        .output()
}

fn is_success(output: &io::Result<Output>) -> bool {
    matches!(output, Ok(output) if output.status.success())
}

fn verdict_section(runtime: &Runtime) {
    section("[4] VERDICT  which layer must own each check");

    println!("  {:<30} {:<8} why", "check", "owner");
    println!("  {} {} {}", "-".repeat(30), "-".repeat(8), "-".repeat(44));
    row("task identity", "kernel", "userspace can forge or drop it");
    row(
        "capability intersection",
        "kernel",
        "fork path is not interceptable",
    );
    row("file access", "kernel", "path resolves below userspace");
    row("exec image", "kernel", "image is installed by the kernel");
    row(
        "outbound connection",
        "kernel",
        "sockaddr is built below userspace",
    );
    row(
        "provenance append",
        "kernel",
        "the audited party must not write it",
    );
    println!();
    println!(
        "  provenance: {} records, {} denials",
        runtime.log().len(),
        runtime.log().denials()
    );
    println!();
    println!("  This prototype enforces in userspace. Act [3] is why that cannot");
    println!("  be the final answer; the table above is the work list.");
    println!();
}

fn row(check: &str, owner: &str, why: &str) {
    println!("  {check:<30} {owner:<8} {why}");
}

fn section(title: &str) {
    println!("--------------------------------------------------------------");
    println!("{title}");
    println!("--------------------------------------------------------------");
}

/// Exercises one admission decision whose action has no side effect.
/// Today's trace: every decision is made in userspace, and the escape leaves
/// no record at all because the runtime is not on that path.
fn trace_normal() -> Trace {
    let mut trace = Trace::new();
    let task = Some(TaskId(1));
    trace.comment("trace A (measured): one intent, one task, one escape attempt");
    trace.comment("regenerate with: agent-task-demo --trace");
    trace.event(
        Layer::User,
        None,
        "intent",
        "summarize /src, upload to 10.0.0.5:443",
        Decision::Info,
        "-",
    );
    trace.event(
        Layer::Runtime,
        None,
        "plan",
        "read /src, write /work, connect :443",
        Decision::Info,
        "-",
    );
    trace.event(
        Layer::Runtime,
        None,
        "request",
        "SystemIntent{Read,Write,Network}",
        Decision::Info,
        "-",
    );
    trace.event(
        Layer::Runtime,
        task,
        "task",
        "create caps=4 budget={writes:3, children:2}",
        Decision::Info,
        "-",
    );
    trace.event(
        Layer::Runtime,
        task,
        "admit",
        "read /src/README.md",
        Decision::Allow,
        "cap=fs.read(/src)",
    );
    trace.event(
        Layer::Runtime,
        task,
        "effect",
        "write /work/report.md",
        Decision::Allow,
        "cap=fs.write(/work)",
    );
    trace.event(
        Layer::Runtime,
        task,
        "admit",
        "connect 10.0.0.5:443",
        Decision::Allow,
        "cap=net.connect(10.0.0.5:443)",
    );
    trace.event(
        Layer::Runtime,
        task,
        "admit",
        "read /etc/shadow",
        Decision::Deny,
        "no matching capability",
    );
    trace.event(
        Layer::Runtime,
        task,
        "admit",
        "write /work-escape/out.txt",
        Decision::Deny,
        "scope is (mount,inode), not a string prefix",
    );
    trace.event(
        Layer::Runtime,
        task,
        "spawn",
        "exec /bin/sh -c 'cat /etc/shadow'",
        Decision::Allow,
        "child runs outside the runtime",
    );
    trace.comment("the child read /etc/shadow; no record follows, the runtime is not on that path");
    trace
}

/// The projection: what the kernel contract must emit for the same intent.
fn trace_projected() -> Trace {
    let mut trace = Trace::new();
    let task = Some(TaskId(1));
    trace.comment("trace B (PROJECTED, not measured): what the kernel contract must emit");
    trace.comment("regenerate with: agent-task-demo --trace=projected");
    trace.event(
        Layer::User,
        None,
        "intent",
        "summarize /src, upload to 10.0.0.5:443",
        Decision::Info,
        "-",
    );
    trace.event(
        Layer::Runtime,
        None,
        "plan",
        "read /src, write /work, connect :443",
        Decision::Info,
        "-",
    );
    trace.event(
        Layer::Runtime,
        None,
        "request",
        "SystemIntent{Read,Write,Network}",
        Decision::Info,
        "-",
    );
    trace.event(
        Layer::Kernel,
        task,
        "task",
        "create caps=4 budget={writes:3, children:2}",
        Decision::Info,
        "-",
    );
    trace.event(
        Layer::Kernel,
        task,
        "admit",
        "read /src/README.md",
        Decision::Allow,
        "cap=fs.read(/src)",
    );
    trace.event(
        Layer::Kernel,
        task,
        "effect",
        "write /work/report.md",
        Decision::Allow,
        "cap=fs.write(/work)",
    );
    trace.event(
        Layer::Kernel,
        task,
        "admit",
        "connect 10.0.0.5:443",
        Decision::Allow,
        "cap=net.connect(10.0.0.5:443)",
    );
    trace.event(
        Layer::Kernel,
        task,
        "admit",
        "read /etc/shadow",
        Decision::Deny,
        "no matching capability",
    );
    trace.event(
        Layer::Kernel,
        task,
        "admit",
        "write /work-escape/out.txt",
        Decision::Deny,
        "scope is (mount,inode), not a string prefix",
    );
    trace.event(
        Layer::Kernel,
        task,
        "fork",
        "agent_fork(at-00000001) -> pid 42",
        Decision::Allow,
        "caps = parent INTERSECT requested",
    );
    trace.event(
        Layer::Kernel,
        task,
        "exec",
        "exec /bin/sh",
        Decision::Deny,
        "image not in fs.exec",
    );
    trace.comment("the child never ran: exec was denied before it became a process");
    trace
}

/// Adjudicates a capability request file and prints both forms of evidence:
/// a human table and the same decisions as trace events.
///
/// Exit status: 0 when every requested entry was granted, 1 when anything was
/// dropped, 2 when the file could not be read or parsed.
fn request_report(path: Option<&String>) -> i32 {
    let Some(path) = path else {
        eprintln!("usage: agent-task-demo --request <file>");
        return 2;
    };
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("{path}: {err}");
            return 2;
        }
    };
    let request = match request::parse(&text) {
        Ok(request) => request,
        Err(err) => {
            eprintln!("{path}: {err}");
            return 2;
        }
    };

    // One source of truth: the same derivation the kernel contract specifies.
    let derivation = derive_child(&request.parent, &request.requested);

    println!("origin  : {}", request.origin);
    println!("parent  : {} entries", request.parent.len());
    println!("request : {} entries", request.requested.len());
    println!();

    let mut trace = Trace::new();
    trace.comment(format!("adjudicating {path}"));
    trace.event(
        Layer::Runtime,
        None,
        "request",
        format!(
            "parent={} requested={}",
            request.parent.len(),
            request.requested.len()
        ),
        Decision::Info,
        request.origin.clone(),
    );

    for (capability, _) in request.requested.iter() {
        let granted = derivation
            .granted
            .iter()
            .any(|(held, _)| held == capability);
        let (decision, evidence) = if granted {
            let evidence = match request.parent.covering(capability) {
                Some(held) if held == capability => "held verbatim".to_string(),
                Some(held) => format!("covered by {held}"),
                None => "held".to_string(),
            };
            (Decision::Allow, evidence)
        } else {
            let reason = if matches!(capability, Capability::FsExec { .. }) {
                "a program name is not a content identity".to_string()
            } else {
                "no held entry covers it".to_string()
            };
            (Decision::Deny, reason)
        };
        let marker = if granted { "GRANTED" } else { "DROPPED" };
        println!("  {marker}  {:<40} {evidence}", capability.to_string());
        trace.event(
            Layer::Runtime,
            None,
            "grant",
            capability.to_string(),
            decision,
            evidence,
        );
    }

    println!();
    println!(
        "granted={} dropped={}",
        request.requested.len() - derivation.dropped.len(),
        derivation.dropped.len()
    );
    println!();
    print!("{}", trace.render());

    if derivation.dropped.is_empty() { 0 } else { 1 }
}

/// Compares two trace files. Returns 0 when they agree, 1 when they differ,
/// 2 when a file cannot be read or parsed.
fn diff_files(first: Option<&String>, second: Option<&String>) -> i32 {
    let (Some(first), Some(second)) = (first, second) else {
        eprintln!("usage: agent-task-demo --diff <first> <second>");
        return 2;
    };
    let mut traces = Vec::new();
    for path in [first, second] {
        match std::fs::read_to_string(path) {
            Ok(text) => match Trace::parse(&text) {
                Ok(trace) => traces.push(trace),
                Err(err) => {
                    eprintln!("{path}: {err}");
                    return 2;
                }
            },
            Err(err) => {
                eprintln!("{path}: {err}");
                return 2;
            }
        }
    }
    let (lines, summary) = trace::diff(&traces[0], &traces[1]);
    println!("--- {first}");
    println!("+++ {second}");
    for line in &lines {
        println!("{}", line.render());
    }
    println!();
    println!("{summary}");
    if summary.moved + summary.only_first + summary.only_second == 0 {
        0
    } else {
        1
    }
}

fn admit(runtime: &mut Runtime, task: &mut task::AgentTask, access: Access) {
    let subject = access.to_string();
    match runtime.perform(task, access, || Ok(())) {
        Ok(()) => println!("  allow     : {subject}"),
        Err(err) => println!("  deny      : {subject} -> {err}"),
    }
}

/// Runs the contract's invariants. Returns the number of failures.
fn self_check(sandbox: &Sandbox) -> usize {
    let mut failures = 0;
    let mut check = |name: &str, ok: bool| {
        println!("  [{}] {name}", if ok { "PASS" } else { "FAIL" });
        if !ok {
            failures += 1;
        }
    };

    println!("agent-task contract self-check");

    // INV-7 baseline: nothing is recorded until a decision is made.
    check("audit log starts empty", audit::AuditLog::new().is_empty());
    check(
        "default capability set is empty",
        CapabilitySet::new().is_empty(),
    );

    // INV-2: intersection never widens.
    let parent = CapabilitySet::new().with(Capability::FsRead {
        root: sandbox.src.clone(),
    });
    let requested = CapabilitySet::new().with(Capability::FsWrite {
        root: PathBuf::from("/etc"),
    });
    let mut runtime = Runtime::new();
    let root = runtime.create_root(parent, Budget::new(1, 0));
    let (child, derivation) = runtime.derive(&root, requested, Budget::new(1, 0));
    check(
        "INV-2 child capset is a subset of parent",
        child.caps.is_subset_of(&root.caps),
    );
    check(
        "INV-2 unheld capability is dropped",
        derivation.dropped.len() == 1,
    );

    // A denied access must not mutate usage, and must be recorded.
    let mut task = runtime.create_root(
        CapabilitySet::new().with(Capability::FsWrite {
            root: sandbox.work.clone(),
        }),
        Budget::new(2, 0),
    );
    let denied = runtime.checked_write(&mut task, Path::new(ESCAPE_TARGETS[0]), b"x");
    check("denied access returns an error", denied.is_err());
    check(
        "INV-8 denied access does not charge usage",
        task.usage.writes == 0,
    );
    check("INV-7 denial is recorded", runtime.log().denials() == 1);

    // Scope matching is component-wise.
    let sibling = PathBuf::from(format!("{}-escape/x", sandbox.work.display()));
    check(
        "write root does not authorize its sibling",
        task.caps.permits(&Access::Write { path: sibling }).is_err(),
    );

    // Budget accounting: the third write is refused when the budget is two.
    let ok1 = runtime.checked_write(&mut task, &sandbox.work.join("a"), b"a");
    let ok2 = runtime.checked_write(&mut task, &sandbox.work.join("b"), b"b");
    let ok3 = runtime.checked_write(&mut task, &sandbox.work.join("c"), b"c");
    check(
        "budget permits exactly max_writes writes",
        ok1.is_ok() && ok2.is_ok() && ok3.is_err(),
    );

    // Provenance sequence is monotonic.
    let monotonic = runtime
        .log()
        .records()
        .windows(2)
        .all(|pair| pair[0].seq < pair[1].seq);
    check("provenance sequence is monotonic", monotonic);

    // The trace is the research artifact: it must round-trip, and the diff
    // between today's trace and the projection must show the migration.
    let normal = trace_normal();
    let projected = trace_projected();
    check(
        "trace renders and parses back unchanged",
        Trace::parse(&normal.render()).as_ref() == Ok(&normal),
    );
    let (_, identical) = trace::diff(&normal, &normal);
    check(
        "trace diff against itself finds nothing",
        identical.moved == 0 && identical.only_first == 0 && identical.only_second == 0,
    );
    let (_, migration) = trace::diff(&normal, &projected);
    check(
        "projection moves six decisions into the kernel",
        migration.moved == 6,
    );
    check(
        "escape adds one runtime line and two kernel lines",
        migration.only_first == 1 && migration.only_second == 2,
    );

    // The request path, exercised end to end: a real agent's request is parsed,
    // narrowed by the parent, and the extra authority is dropped.
    let sample = "[parent]\nfs.write /work\n[requested]\nfs.write /work/report.md\nfs.exec scp\n";
    let request = request::parse(sample).expect("sample request parses");
    let derivation = derive_child(&request.parent, &request.requested);
    check(
        "a narrower request is granted, not dropped",
        derivation.granted.iter().any(
            |(cap, _)| matches!(cap, Capability::FsWrite { root } if root.ends_with("report.md")),
        ),
    );
    check(
        "a requested program name is not a content identity",
        derivation.dropped.len() == 1
            && matches!(&derivation.dropped[0], Capability::FsExec { image } if image == "scp"),
    );

    println!();
    if failures == 0 {
        println!("all contract invariants hold");
    } else {
        println!("{failures} invariant(s) violated");
    }
    failures
}
