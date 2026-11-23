// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 KylinSoft Co., Ltd. <https://www.kylinos.cn/>
// See LICENSES for license details.

use std::{
    error::Error,
    fs,
    path::PathBuf,
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};

use agent_broker::Broker;
use agent_contract::{Plan, RelativePath, TaskId, TransactionState, TypedIntent};

mod kernel;

fn main() -> ExitCode {
    let kernel_mode = std::env::args().nth(1).as_deref() == Some("--kernel-transaction");
    let result = if kernel_mode {
        kernel::run().map_err(Into::into)
    } else {
        run()
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("agent-transaction-demo: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let fixture = DemoDirectory::new()?;
    let workspace = fixture.root.join("workspace");
    let staging = fixture.root.join("staging");
    fs::create_dir(&workspace)?;
    fs::create_dir(&staging)?;
    fs::write(workspace.join("README.md"), "before\n")?;

    let mut broker = Broker::new(&staging)?;
    let mut transaction = broker.create_transaction(TaskId(1), &workspace)?;
    let plan = Plan {
        task_id: TaskId(1),
        intents: vec![
            TypedIntent::WriteFile {
                path: RelativePath::new("README.md")?,
                contents: b"after\n".to_vec(),
            },
            TypedIntent::WriteFile {
                path: RelativePath::new("report.txt")?,
                contents: b"transaction result\n".to_vec(),
            },
        ],
    };
    transaction.apply_plan(&plan)?;
    assert_eq!(fs::read_to_string(workspace.join("README.md"))?, "before\n");

    let preview = transaction.seal()?.clone();
    println!("scope: userspace staging; publication is not kernel-atomic");
    println!("transaction {} sealed", transaction.id().0);
    print!("{}", preview.manifest());
    println!("preview sha256:{}", preview.digest);

    transaction.commit(&preview.digest)?;
    assert_eq!(transaction.state(), TransactionState::Committed);
    assert_eq!(fs::read_to_string(workspace.join("README.md"))?, "after\n");
    assert_eq!(
        fs::read_to_string(workspace.join("report.txt"))?,
        "transaction result\n"
    );
    println!("commit: workspace updated");

    transaction.rollback()?;
    assert_eq!(transaction.state(), TransactionState::RolledBack);
    assert_eq!(fs::read_to_string(workspace.join("README.md"))?, "before\n");
    assert!(!workspace.join("report.txt").exists());
    println!("rollback: original workspace restored");
    transaction.cleanup()?;
    println!("all expectations hold");
    Ok(())
}

struct DemoDirectory {
    root: PathBuf,
}

impl DemoDirectory {
    fn new() -> Result<Self, Box<dyn Error>> {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let root = std::env::temp_dir().join(format!(
            "agent-transaction-demo-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&root)?;
        Ok(Self { root })
    }
}

impl Drop for DemoDirectory {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.root));
    }
}
