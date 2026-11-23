# ktxn — 设计文档

## 定位

`ktxn` 拥有 Agent Transaction 的生命周期，不拥有文件系统布局、Agent 能力或用户确认业务。
`kprocess::AgentTaskIdentity` 可以持有一个 `Arc<ktxn::Transaction>`；派生任务默认共享父事务。
具体文件系统通过 `TxnCommitBackend` 提供 seal、commit、abort 和 rollback。

## 范围

- `src/lib.rs`：预览、后端接口、事务对象和原子状态机；
- `ut-tests/mod.rs`：后端故障注入和生命周期回归测试。

`fs/overlay` 提供 eager memfs 后端，`kprocess` 负责任务挂载，`AgentTxnFd` 和私有 syscall 253–255 提供控制面。没有后端时不能创建有实际文件效果的事务。

## 调用约束 / 执行上下文

后端调用可以分配、睡眠和进行 I/O，只能在具有 live task 执行路径的上下文运行，不得用于 IRQ、早期启动或自旋/关中断/关抢占临界区。状态机只在短临界区持有 `SpinNoIrq`，不在锁内调用后端。

## 状态机

```text
Active -> Sealing -> Sealed -> Committing -> Committed -> RollingBack -> RolledBack
   \        |          |           |
    \       v          v           v
     \    Active      Aborted   RecoveryRequired
      \                 |
       +--------------> Aborted

Committed -> RollingBack -> Committed   (ResourceBusy conflict)
RecoveryRequired 是所有非冲突后端失败后的显式终态。
```

状态转换使用 CAS。Seal 先把预览写入短自旋锁保护的槽，再以 Release 发布 `Sealed`；读取方以 Acquire 获取状态。
错误摘要不会触发后端 commit。提交冲突返回 `Sealed`，回滚冲突返回 `Committed`；其他提交/回滚错误进入 `RecoveryRequired`。

## 并发模型

同一事务的 seal、commit、abort 和 rollback 通过状态 CAS 互斥。后端负责冻结其写路径，并保证 Seal 后预览不会变化；`ktxn` 不尝试用全局锁保护文件系统。
事务 id 由控制面分配，crate 不维护全局 id 注册表。

## 设计决策

- 事务与 AgentTask 分离：任务可以顺序拥有多个事务，commit 不等于 end。
- 后端接口倒置依赖：`ktxn` 不依赖 ext4，未来 ext4/JBD2 实现后端。
- 提交失败不返回 Active，避免调用者在不确定已发布程度时继续写入。
- fd close 不能隐式 commit；自动提交不存在于状态机中。

## Drop / 资源释放

`Transaction` 只拥有后端 `Arc`。后端拥有 overlay、租约和 undo 资源；资源回收协议由后端实现。当前没有 `Drop` 隐式 I/O。
