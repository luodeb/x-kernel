# agent-broker — 设计

## 定位与组成

本 crate 保留两层实现：

1. `agent_broker` library 是用户态 Transaction MVP。`Broker` 分配事务 id 并创建 base/current
   两份工作区快照；`Transaction` 执行 typed file intents、生成预览、发布和回滚。
2. `agent-broker-server` 是实际网络控制面，调用私有 syscall `agent_ctl`（244，按命令分发），让 Worker 在内核
   Agent Task 中运行，并使用内核 eager overlay Transaction。两层不能混为一谈：网络服务
   不依赖用户态快照事务来提供强制边界。

## Kernel server 架构

```text
xagent-pi --TCP/JSON-RPC--> broker accept loop --> Session
                                                     |
                              task fd + txn fd ------┴------ UnixStream IPC
                              (controller only)               |
                                                               v
                                                    agent_fork born Worker
                                                    private mount namespace
                                                    staged workspace + tools
```

`session.create` 校验协议版本、固定 `network=false`、`transaction=true`，并把 workspace 限制在
配置的 root 下。随后创建 Agent Task、私有 mount namespace 和 eager transaction。Broker 从
`agent_task_status` / `agent_txn_read` 读取真实 id，不自行合成。

Worker 通过 `agent_fork` 出生即绑定任务。fork 后 Worker 关闭 task fd 和 txn fd，只保留 UnixStream
的工具 IPC，因此 Worker 即使被命令注入控制，也不能调用 Seal、Commit、Abort、Rollback 或 End。

`session.revoke` 对 task fd 调 `TASK_REVOKE`：Worker 不被杀死，transaction 仍归 Broker 控制，
所以撤销前暂存的修改仍可 Seal、Commit 或 Abort；内核随后拒绝 Worker 的新获取和对已持有描述符、
共享映射的使用。`session.status` 原样返回 `TASK_STATUS` 文本；`session.audit` 读全局审计环，只保留
行为主体等于本会话 task id 的记录，避免一个会话看到另一个会话的活动。

### 每次调用的任务（协议 0.3）

`session.grant` 先为某个 `tool_call_id` 记下审批层给的清单；同一 id 的 `tool.call` 到来时，Broker 把清单随
IPC 请求交给 Worker。Worker 用 `AGENT_TASK_CREATE`（不带 `CLONE_NEWNS`，共享会话的暂存视图）从
**自己所在的会话任务**派生一个任务，清单是审批的行加上会话的程序映像行；会话没有的条目由内核丢掉，
所以只能更窄。Worker 再用 `agent_fork` 让一个子进程出生在这个任务里执行这一次工具调用，结果经
socketpair 回传；这次调用留在后台的进程也都留在这个任务里。

Worker 持有这些任务 fd（`FD_CLOEXEC`，之后执行的命令拿不到），以便 `call.revoke` 时对它
`TASK_REVOKE`：只收回这一次调用，会话任务不变。最多保留 64 个，更早的被 `TASK_END` 连同进程回收；
Worker 退出时结束全部。`session.audit` 同时保留会话任务和这些任务的审计记录，并返回
`tool_call_id → 任务号` 的映射。

Broker 的 accept loop 当前串行处理连接。客户端可以并发连接，但请求会逐个完成；每个 Worker 也
串行执行自己的工具。这是有意的演示期简化，避免多线程进程中 fork 的锁继承问题。

## 工具执行

- 文件工具直接在 Worker 中实现，路径限制在 workspace，最终对象授权仍由内核 open hook 决定。
- `bash` 优先使用 rootfs 的静态 BusyBox，避免为了动态加载器扩大只读授权；进程在独立 process
  group 中运行，正常退出、超时和错误路径都会回收该组，后台进程不作为协议能力提供；用 `setsid` 脱离进程组的进程会留下，它们留在执行这次调用的任务里。
- 可执行权限通过 `agent_task_image_id` 从内核取得摘要，同时授予对应镜像的读取权限；用户态
  不维护第二套哈希算法。
- 请求和 IPC 都以 2 MiB 为界；写工具限制 1 MiB，读取/搜索限制 4 MiB，shell 输出保留前 256 KiB。

## 用户态 library 生命周期

Active 只修改 current；Seal 比较 base/current 并生成规范 manifest 和 SHA-256；Commit 要求调用者
提供同一摘要，重新计算 current diff，再核对 workspace 仍等于 base。

发布逐文件进行，因此不是原子多文件事务。中途失败按逆序恢复已经发布的文件；恢复失败进入
`RecoveryRequired`。Committed 回滚先核对 workspace 等于预览 after，再从 base 逆序恢复。

## 文件语义

支持普通文件的新增、修改、删除和 rename。快照保留 Unix 权限，SHA-256 覆盖内容；FileVersion
同时包含长度和 mode。空目录被复制但不进入 diff。符号链接和特殊文件在快照入口被拒绝。
Execute 与 NetworkRequest 在任何文件操作前拒绝，避免部分执行外部副作用计划。

## 并发与失败

用户态 `Broker` 用 `&mut self` 分配 id；单个 `Transaction` 的可变操作也要求 `&mut self`。工作区和
current 仍可被其他进程修改，因此 Commit 会重新验证两者，但不能把用户态检查升级为内核原子性。
Kernel server 的事务生命周期和冲突检测由 `ktxn` / `koverlay` 状态机负责。
