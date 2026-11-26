# agent-broker — 安全与可靠性

## Kernel server 信任模型

模型、Pi、JSON-RPC 请求和 Worker 都不可信。Broker 是控制器，但真正强制边界是内核的 Agent Task
对象、open/exec/connect 执行点和事务状态机。用户态路径检查用于提供清晰错误，不被当成最终授权。

- workspace 必须位于配置的 root 下，路径和 task spec 拒绝控制字符；
- Worker 出生在独立任务和私有 mount namespace，不继承 task/txn 控制 fd；
- spec 不包含 `net.connect`，因此即使 shell 直接发起系统调用也不能联网；
- `fs.exec` 绑定内核计算的内容摘要，shell 和常见工具按显式镜像列表授予；
- Commit 必须重放内核 Seal 返回的 32 字节摘要，错误摘要不会发布；
- End 只撤销和回收，不隐式 Commit；Drop 也走关闭 IPC、结束任务和回收 Worker 的路径；
- Revoke 只由控制器经 task fd 发起，Worker 没有 task fd，不能撤销或恢复自己；撤销不回收进程，
  需要回收仍要 End；
- `session.audit` 按行为主体过滤：一个会话只能读到自己任务的记录，不能借此观察其他会话；
- 工具业务拒绝与协议错误分离，errno 使用 `-32000 - errno` 映射。

真实 QEMU 已验证 `/etc/passwd` 读取和向 `10.0.2.2:80` 的连接均在内核返回 `EACCES`，审计环中
分别留下 `open ... deny` 和 `connect ... deny`。

## 传输与部署

TCP token 是开发期共享秘密，不是生产认证方案。默认 `development-token` 只适用于本机 QEMU。
token 比较覆盖完整字节串并避免提前返回，但传输没有加密、双向身份认证或重放保护。生产部署应
改用带双方认证的 vsock 或等价通道，并使用每会话凭据。

服务串行接受请求，限制 16 个会话和 2 MiB 请求，但仍没有完整的磁盘配额、持久会话恢复、公平调度
或崩溃后的 TCP 状态恢复。Broker 进程退出会终止其控制面；不要把演示服务描述成高可用组件。

## 用户态 library 边界

用户态 `Broker` 信任调用者提供独立的 staging root，并把工作区视为可能被外部并发修改的输入。
暂存路径校验和快照类型检查不能抵抗所有恶意进程竞态；该 library 本身不是安全沙箱。

- 相对路径在 contract 入口规范化；
- 快照和 rename 拒绝符号链接、目录文件混淆及特殊文件；
- 发布和回滚按前后 FileVersion 检测冲突；
- Seal 后直接修改 current 会使 Commit 重新计算 diff 失败；
- 多文件发布没有原子可见性或崩溃持久化承诺。

## 故障管理与隐私

I/O 错误保留 operation、path 和 source。发布失败返回 `PublishFailed { recovered }`；只有已发布
文件全部恢复才保持 Sealed，否则进入 RecoveryRequired。回滚冲突保持 Committed，不覆盖外部版本。
暂存区包含工作区完整副本和原始版本，可能包含敏感数据。调用者负责 staging 权限、容量限制和清理。

用户态 library 不支持空目录 diff、目录 rename、硬链接、特殊文件、共享 mmap、跨设备原子事务和
外部副作用回滚。Kernel server 的限制以其内核后端文档为准。
