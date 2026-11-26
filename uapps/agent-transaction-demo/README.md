# Agent Transaction 用户态 MVP

这个程序验证 `Typed Intent → staged changes → sealed preview → confirmed commit → checked rollback`
的控制流。它由三个 crate 组成：

- `agent-contract`：任务、事务、结构化意图和规范化相对路径；
- `agent-broker`：快照、暂存、预览、提交、冲突检测与回滚；
- `agent-transaction-demo`：端到端演示。

## 保证边界

这是**用户态事务原型，不是内核原子事务**：

- Active 和 Sealed 阶段只修改独立暂存区，原工作区不变；
- Sealed 预览带 SHA-256，提交必须提供相同摘要；
- 提交前检查外部修改，回滚前检查提交后的外部修改；
- 多文件逐个发布，不是原子可见；发布失败会尽力恢复已发布文件；
- Execute 和网络请求目前被拒绝，不能伪装成可回滚事务；
- 暂存只支持普通文件和目录，拒绝符号链接与特殊文件；空目录不进入 diff；
- 路径检查不能消除并发工作区中的全部用户态 TOCTOU 风险，不能替代内核对象检查。

## 运行

```bash
cargo run --manifest-path uapps/agent-transaction-demo/Cargo.toml
cargo test --manifest-path uapps/agent-contract/Cargo.toml
cargo test --manifest-path uapps/agent-broker/Cargo.toml
```

成功时最后输出：

```text
rollback: original workspace restored
all expectations hold
```

安装到 guest：

```bash
make uapps UAPPS=agent-transaction-demo
# guest 中执行，不设自动启动：
agent-transaction-demo
agent-transaction-demo --kernel-transaction
```

## 内核暂存后端

`--kernel-transaction` 使用私有 syscall `agent_ctl`（244）的命令 `TASK_CREATE`、`TASK_FORK`、`TASK_END`、`TXN_CREATE`、`TXN_CTL`、`TXN_READ`：

- Broker 创建带 NEWNS 的 AgentTask 和 eager memfs Transaction；
- 未请求 NEWNS 的共享 mount namespace 会被拒绝，避免替换 Broker 的宿主视图；
- 子任务在 current mount 中写入，提交前 lower 保持不变；
- 子任务继承 txn fd 也不能执行 Seal，因为 controller task id 不匹配；
- Broker 读取状态和规范 manifest，按预览 SHA-256 提交；
- 提交后 lower 更新，Rollback 从 base 恢复原内容。

这是**内核对象 + memfs eager staging + 逐文件发布**，不是 copy-up overlayfs，也不是原子持久事务。多文件发布、共享 mmap 冻结和掉电恢复仍属于后续工作。
