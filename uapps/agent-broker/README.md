# agent-broker

`agent-broker` 包含两部分：

- `agent_broker` library：早期用户态 base/current 快照事务，用于验证生命周期和冲突恢复；
- `agent-broker-server`：实际 X-AgentOS JSON-RPC 服务，使用内核 Agent Task、私有 mount namespace 和 Agent Transaction。

## 构建并安装到 guest

在 `x-kernel` 根目录执行：

```bash
make uapps UAPPS=agent-broker
make run HOSTFWD_PORT=61005
```

安装器把服务放到 `/usr/local/bin/agent-broker-server` 并配置后台启动。QEMU 把主机
`127.0.0.1:61005` 转发到 guest 的 `0.0.0.0:5555`。

服务默认参数：

```text
--listen 0.0.0.0:5555
--workspace-root /workspace
--token development-token       # 也可用 XAGENT_BROKER_TOKEN 覆盖
--exec /path/to/program         # 可重复，追加允许执行的镜像
```

开发 token 只用于本机 QEMU 演示。不要把该端口直接暴露到不受信网络。

## 连接 xagent-pi

在主机仓库根目录：

```bash
export XAGENT_BROKER=127.0.0.1:61005
export XAGENT_BROKER_TOKEN=development-token
export XAGENT_API_KEY='...'

./xagent-pi/target/debug/xagent-pi \
  --workspace /workspace \
  --provider anthropic \
  --model "$ANTHROPIC_MODEL" \
  '在 /workspace 创建 README.md，写一句 X-AgentOS'
```

Agent 结束后，`xagent-pi` 打印 Seal manifest 和 SHA-256，默认等待人工确认再 Commit。
`--yes --rollback` 可用于自动提交并立即恢复的演示。

## 协议与工具

实现 `xagent-pi/docs/protocol.md` 的全部方法：

- `session.create / seal / commit / rollback / abort / end`；
- 协议 0.2 新增 `session.revoke / status / audit`：不杀进程地收回任务权限，读出内核状态和本任务审计；
- 协议 0.3 新增 `session.grant / call.revoke`：审批层为一次工具调用给一份更窄的清单，这次调用在会话任务派生出的任务里执行，事后可以只收回这一次；
- `tool.call`：`read / ls / grep / find / write / edit / bash`；
- 换行分隔 JSON-RPC 2.0，一次 TCP 连接一个请求；
- `network=false` 和 `transaction=true` 强制检查；
- 错误映射到 `-32000 - errno`，工具业务失败返回 `is_error=true`。

`grep` 是文本子串搜索，`find` 是路径子串搜索，都不是正则表达式。`bash` 默认 30 秒超时，
允许 `1..=300` 秒；进程组在退出或超时后回收，不支持后台任务。

## 验证

```bash
cargo test --manifest-path uapps/agent-broker/Cargo.toml
cargo clippy --manifest-path uapps/agent-broker/Cargo.toml --all-targets -- -D warnings
```

真实 QEMU 验证覆盖：创建任务、全部文件工具、BusyBox shell、Seal、错误摘要拒绝、Commit、
Rollback、Abort、End、错误 token、`/etc/passwd` 越界读取拒绝和网络连接拒绝。
