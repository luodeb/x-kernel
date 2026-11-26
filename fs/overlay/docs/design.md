# koverlay — 设计文档

## 定位

`koverlay` 是 `ktxn::TxnCommitBackend` 的 eager memfs 实现。它把 lower 工作区复制到私有 base/current 两棵 memfs 树，current 挂载到 AgentTask 的独立 mount namespace，base 只由后端持有。

它是可运行的暂存事务后端，不是 copy-up overlayfs，也不是 ext4/JBD2 原子持久事务。

## 架构

```text
lower workspace <---- conflict check / publish / rollback ---- Overlay
     |                                                       ├── base memfs
     |                                                       └── current memfs
     |                                                              |
     +---------- logical authorization object <----------------------+
                                                                        |
AgentTask -> private mount namespace -> current path -> ordinary VFS syscalls
```

`kprocess` 将 current 对象映射回 lower 做能力检查。已有对象映射到 lower inode；新对象映射为最近 lower 祖先下的负 dentry 链，保持目录授权和 Entry 授权有效。

## 生命周期

- Create 复制普通文件和目录，拒绝符号链接与特殊文件。
- Seal 将 current superblock 标记只读，排空普通 VFS writer，比较 base/current，保存 ChangeSet 和 SHA-256。
- Commit 重新核对 current diff 和 lower before 版本，按目录深度逐文件发布。
- Abort 不触碰 lower；Active 事务随 `agent_task_end` 自动放弃，Sealed 保留给 Broker 决定。
- Rollback 核对 lower after 版本，逆序从 base 恢复。

每个 Version 包含对象类型、mode、uid/gid、长度和内容 SHA-256。目录的长度固定记为 0、SHA-256 记为全 0：各文件系统报告的目录大小含义不同（memfs 是目录项个数，ext4 是分配的块大小），base/current 是 memfs，lower 通常是 ext4，直接比较会把每个目录都判成冲突。目录内容由其下各项自己的 Version 表达。ChangeSet 同时记录目录，支持新增和删除空目录。

## 发布与恢复

删除按深度降序，新增目录按深度升序，然后处理其他对象。发布失败恢复当前操作和已经完成的前缀；恢复失败向 `ktxn` 返回错误并进入 RecoveryRequired。

`Transaction` 记录 owner_task_id 和 controller_task_id。只有 controller 对应的 AgentTask 能通过 txn fd 调用 read/ctl；agent_fork 即使继承 fd 也不能自行 Seal/Commit/Rollback。

## 调用约束

快照、hash、挂载和发布会分配、睡眠和进行文件 I/O，只能在任务上下文执行，不能在 IRQ、早期启动或自旋/关中断锁内调用。Seal 只在 current superblock writer admission 临界区内读取，不持有 kprocess 锁。

## 明确限制

- 多文件逐文件发布，不保证跨读者原子可见，也不使用 ext4 journal 提供崩溃原子性。
- 当前只支持普通文件和目录，不支持符号链接、硬链接、特殊文件和跨 mount 事务。
- 只读 superblock 阻止普通 VFS 写入；可写共享 mmap 的冻结尚未形成完整契约。
- eager 双快照的内存和时间成本与工作区总大小成正比，不是 copy-up。
- 后端故障恢复不是持久恢复；QEMU 强制掉电后的状态不在当前保证内。
