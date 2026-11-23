# agent-contract — 设计

`agent-contract` 是 Runtime 与 Broker 共享的 typed intent 边界。它包含 TaskId、TransactionId、事务状态、规范化相对路径和 Plan，不包含文件 I/O。

`RelativePath` 只接受 UTF-8、非空、无绝对前缀、无 `.`/`..` 和控制字符的路径。当前文件操作是完整写入、删除和普通文件 rename；Execute 与 NetworkRequest 用于显式表达外部副作用，由 Broker 拒绝，而不是静默执行。

事务状态同时描述用户态 MVP 的 `RecoveryRequired`，防止恢复失败后继续按正常状态操作。
