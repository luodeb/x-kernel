# koverlay — 安全与可靠性分析

## 信任模型

Broker 持有 controller txn fd；Agent 只看到 current mount。lower 可能被其他任务并发修改，因此提交和回滚都按 Version 检查冲突。`kprocess` 仍负责能力授权，koverlay 不提供绕过入口。

## 主要攻击面

- upper/lower 对象映射错误导致越权；新对象用负 dentry 链映射到 lower 祖先。
- 共享 mount namespace 导致宿主视图被替换；`mount_transaction` 明确拒绝共享 namespace。
- caller root/cwd 位于 lower 内可能保留旧路径；当前直接拒绝这种创建场景。
- Agent 继承控制 fd 后自行提交；ctl/read 强制当前 task id 等于 controller_task_id。
- Seal 后普通 fd 写入；current superblock 只读并排空 writer。
- 外部修改被提交或回滚覆盖；before/after 双向冲突检查返回 EBUSY。
- 冲突检查误报：Version 若包含文件系统相关的字段（如目录大小），memfs 快照与 ext4 lower 永远不相等，凡是目录本身出现在变更里(删除或新建目录)的 Commit/Rollback 都返回 EBUSY，误删目录后无法通过 Commit/Rollback 闭环。目录 Version 只比较类型、mode、uid/gid。

## 故障管理

不支持的节点在 Create 返回 EOPNOTSUPP。版本冲突返回 EBUSY。发布失败尝试恢复当前操作和前缀，任何恢复错误都进入 RecoveryRequired，不能返回 Active 或假装 Committed。

## 隐私与资源

base/current 都包含完整工作区副本，可能包含敏感文件。事务内存没有独立容量预算，创建大工作区可能耗尽内核内存；当前调用者必须限制工作区大小，后续应接入任务写入配额。

## 已知限制

没有持久审计、持久 undo、崩溃恢复、原子多文件发布、共享 mmap 冻结、符号链接和特殊文件支持。现有单元测试的 lower 也是 memfs，测不出跨文件系统的字段差异（上面的目录大小误报就是在 ext4 guest 端到端场景里发现的）；单元测试覆盖 memfs lower 的行为，ext4 guest 端到端场景覆盖跨文件系统，但未覆盖故障注入、并发读者和掉电。
