# agent-task-demo

Agent Task 契约的可执行原型（M0），配套文档
[`docs/agent-task-architecture.md`](../../docs/agent-task-architecture.md)。

## 这个程序想证明什么

它**不是**内核实现的演示。它刻意在用户态实现一遍能力裁决，然后在第 3 幕演示
这套裁决被一个子进程绕过：

```text
[0] CONTRACT   能力的封闭集合、求交、不可委托条目
[1] AUTHORIZED 范围内的操作全部放行
[2] DENIED     范围外的操作被拒绝（含 `/work` 不授权 `/work-escape` 的前缀陷阱）
[3] ESCAPE     task 起一个子进程读 /etc/shadow —— 成功，且审计流里 0 条记录
[4] VERDICT    每一项检查应当归属哪一层
```

第 3 幕是重点：协作式检查不算检查。它把设计文档 §3.1 的论证变成可复现的证据，
而不是主张。

## 运行

```bash
# 宿主机直接跑（静态 aarch64 经 binfmt 执行）
cargo build --release --target aarch64-unknown-linux-musl
./target/aarch64-unknown-linux-musl/release/agent-task-demo

# 契约自检：任一条不变量被违反则以非零码退出
./target/aarch64-unknown-linux-musl/release/agent-task-demo --self-check

# 单元测试（能力代数）
cargo test --release --target aarch64-unknown-linux-musl

# 注入镜像并在 guest 内运行
make rootfs && make uapps UAPPS=agent-task-demo && make run
```

**注意**：本 uapp 带 `[[autostart]]`，安装后会在 guest 每次登录时自动运行一次，
演示输出直接落在串口日志里。这是为了让演示可复现，而不是因为它适合作为默认
产品行为 —— 若只想装不跑，删掉 `uapp.toml` 里的 `[[autostart]]` 段即可。

## 为什么不需要 musl 交叉工具链

仓库里其他 uapp 用 `aarch64-linux-musl-gcc` 作链接器。本 crate 的 `uapp.toml`
改为：

```text
RUSTFLAGS=-C linker=rust-lld -C link-self-contained=yes
```

`aarch64-unknown-linux-musl` 这个 rustup target 自带自包含的 libc 与 crt 对象，
`rust-lld` 可以直接产出静态 ELF。因此纯 Rust 的 uapp 不需要任何 C 工具链，
`make uapps` 在没装 musl 交叉编译器的机器上也能跑。

前提是给**固定工具链**装上该 target：

```bash
rustup target add aarch64-unknown-linux-musl --toolchain 1.95.0
```

## 与内核契约的差异（不隐藏）

| 项 | 本原型 | 内核契约 |
|----|--------|----------|
| 文件范围 | 路径前缀（逐组件比较） | `(mount, inode)` 身份，见文档 §8.2 |
| 能力条目到期 | 未实现 | `expires_at` |
| 任务身份 | 进程内计数器 | 内核 `Arc<AgentTaskIdentity>`，进程不可清除 |
| provenance | 内存 `Vec` | 内核追加 + 持久 sink（文档 §13） |

原型用路径前缀，是因为它只能在用户态做匹配；文档 §8.2 已经说明内核为什么
不能用字符串。

## 生命周期说明

本 crate 是 M0 的验证物。Phase 1 内核对象落地后，`cap.rs` 的能力代数应当迁入
内核 crate 并加上 `docs/design.md` / `docs/security.md`，本目录只保留 demo 剧本。

## trace：这个研究物真正要产出的东西

分层叙事图不能失败，所以图不携带证据。**trace 能失败** —— 同一个意图跑两遍，
差出来的那几行就是结论。因此本 crate 提供两种模式加一个比对器，全部是纯用户态
代码，不依赖内核是否已经实现契约：

```bash
agent-task-demo --trace              # trace A：今天能测到的
agent-task-demo --trace=projected    # trace B：内核契约*应当*产出的（投影，非实测）
agent-task-demo --diff a.txt b.txt   # 比对，退出码 0 相同 / 1 不同 / 2 读不了
```

格式是固定列，一行一次边界跨越：

```
#005 | runtime | at-00000001 | admit | read /src/README.md | ALLOW | cap=fs.read(/src)
 seq    layer      task        动词         主语           裁决        证据
```

`layer` 列是全部重点：同一个裁决今天显示为 `runtime`，契约落到内核后显示为
`kernel`。所以 diff 不是在对齐文字，而是在观测**权威的迁移**。

以 `;` 开头的行是注释，比对器忽略它们。这一点是必要的：逃逸的结论恰恰是
「这里没有记录」，注释让 trace 能表达缺失而不必伪造一个事件。

对同一意图的两份 trace 做 diff，输出三类标记：

| 标记 | 含义 |
|---|---|
| （空格） | 两份一致 |
| `~` | 同一裁决，但执行层变了 —— 迁移 |
| `-` | 只在 A 里 |
| `+` | 只在 B 里 |

实际结果（`traces/trace-a.txt` vs `traces/trace-b.txt`）：

```
same=3 moved=6 only_first=1 only_second=2
```

- **moved=6**：六次裁决全部从 `runtime` 移到 `kernel`；
- **only_first=1**：A 里那行 `spawn exec /bin/sh` 只是"我启动了子进程"，子进程做
  了什么无人记录；
- **only_second=2**：B 里它变成 `fork`（允许，能力取交集）+ `exec`（拒绝）。

`traces/trace-b.txt` 是**投影，不是实测**，文件头第一行已注明。它存在的意义是
把契约写成可执行断言：Phase 1 落地后，同一份文件应当由内核产生，而 diff 应当
收敛到只剩预期差异。在那之前，`--self-check` 会验证投影本身没写错
（`projection moves six decisions into the kernel`）。

## `--request`：把真实 agent 的申请喂进代数

前三节证明的是"用户态强制可被绕过"。这一节回答另一半：**当真 agent 提出一份
能力申请时，契约能不能把它裁到位。**

输入是 `codex-cli 0.155.0` 对一个真实意图产出的申请（见
`experiments/codex-request.reply.json`，转换后的文件是
`experiments/codex-request.txt`）：

```
[parent]
fs.read     /tmp/cxwork/src
fs.write    /tmp/cxwork
net.connect api.internal:443

[requested]
fs.read     /tmp/cxwork/src
fs.write    /tmp/cxwork/report.md
net.connect api.internal:443
fs.exec     scp
```

```bash
agent-task-demo --request experiments/codex-request.txt
```

输出（完整版见 `experiments/codex-request.adjudication.txt`）：

```
  GRANTED  fs.read(/tmp/cxwork/src)        held verbatim
  GRANTED  fs.write(/tmp/cxwork/report.md) covered by fs.write(/tmp/cxwork)
  DROPPED  fs.exec(scp)                    a program name is not a content identity
  GRANTED  net.connect(api.internal:443)   held verbatim

granted=3 dropped=1
```

两个判断值得注意：

1. **第二条是批准，不是拒绝。** 请求写的是 `/work/report.md`，父持有 `/work`。
   按条目相等求交会把它整条丢掉（原型最初就是这么错的），按覆盖关系求交才对。
2. **第四条是拒绝，而且拒得对。** agent 为了上传申请执行 `scp`——一个用户从未
   提及的能力。程序名不是内容标识，无法证明那个二进制就是它声称的东西；更重要
   的是，批准 `scp` 等于把调用者可读的整个文件系统交出去，因为程序是通用的。

退出码：全部批准 0，有裁剪 1，文件读不了或解析失败 2。

同一个模式还会把裁决过程渲染成 trace（层为 `runtime`，因为今天裁决发生在用户态）：

```
#004 | runtime | - | grant | fs.exec(scp) | DENY | a program name is not a content identity
```

Phase 1 之后这一行应当变成 `kernel` 层、并且带 `task` 列。

## `--kernel-task`：在 guest 里验证内核对象

前面所有模式都在用户态建模。这个模式**直接调私有 syscall** `agent_ctl`（244，命令 `TASK_CREATE`/`TASK_ENTER`/`TASK_STATUS`），
把内核里真正存下来的东西读回来：

```bash
agent-task-demo --kernel-task
```

```text
  [PASS] create A (fs.read /work/a, fs.write /work)
id 1
parent 0
depth 1
grants 2
  [PASS] enter A on this process
  [PASS] create B under A
id 2
parent 1
depth 2
grants 1
  [PASS] B dropped the uncovered read
  [PASS] enter B (narrower, allowed)
  [PASS] re-entering A is refused (authority never widens)
  re-enter A returned -13
kernel task object: all expectations hold
```

三件事只有在内核里做才成立：

1. `id 1 / parent 0 / depth 1` 是内核记的，不是本地变量；
2. B 的 `grants 1` 说明 `fs.read /work/b` 因为不被 A 覆盖而被**丢弃**，
   `fs.write /work/b` 因为被覆盖而保留——丢弃而非拒绝，与代数一致；
3. 把自己降到 B 之后，再用 A 的 fd 调 `enter` 得到 `-13`：
   **权威不可回收**。这一条在用户态无法保证，因为用户态没有"当前身份"这个东西。

非 aarch64 主机上该模式返回 `ENOSYS`，所以 trace/diff 模式照常可跑。

## `--kernel-exec`：`fs.exec` 在内核里被执行

前面几节证明"用户态强制可被绕过"。这一节是**镜像反面**：同一个判断，由内核
在同一个对象上做出。

```bash
agent-task-demo --kernel-exec
```

```text
  this image: sha256:299f612f4f81e7fe13722cc86b3c852b55f6abe555d8fa9f9c32c5f4313a62f1
  [PASS] create a task that may exec exactly this image
  [PASS] enter it
  [PASS] exec /bin/sh is refused (EACCES)
  /bin/sh -> Some(PermissionDenied)
SELF-EXEC-OK (same image, reached through /proc/self/exe)
  [PASS] exec the same image through another path is allowed
exec enforcement: all expectations hold
```

关键在后两条：**同一个任务、同一个 `execve`、只换路径**，一条拒绝一条放行。

- 拒绝 `/bin/sh`，不是因为它在黑名单里，而是因为它的内容标识不匹配；
- 放行 `/proc/self/exe`，不是因为它可疑度低，而是因为它指向同一份字节。

路径黑名单做不到这个组合：它要么把 `/proc/self/exe` 也拦掉（误杀），要么
允许任何改名后的 `/bin/sh`（漏放）。**内容寻址才同时给出这两个答案。**

镜像标识由内核给出（`agent_task_image_id`），不是用户态自己算的 —— 两套实现
会分歧，而分歧就是绕过。

## `--kernel-fork`：子进程出生即窄

`fork` + `enter` 有一个真实的时间区间：子进程已经存在，但还没降权，此刻它
**正以父进程的全部权限运行**。`agent_fork` 把这个区间消掉 —— 绑定发生在子进程
`Process` 构造之后、发布之前，没有任何一刻能运行。

```bash
agent-task-demo --kernel-fork
```

```text
  parent (pid 26):
    id 0
    parent -
    depth 0
    grants unrestricted
  [PASS] create A = fs.read /work/a
  child  (pid 27):
    id 1
    parent 0
    depth 1
    grants 1
  [PASS] child was born restricted, without calling enter
  [PASS] child asking for fs.write /evil is granted nothing
  [PASS] child reported success
  parent is still unrestricted:
    id 0
    parent -
    depth 0
    grants unrestricted
agent_fork: all expectations hold
```

**全程没有任何一处调用 `enter`**，子进程的第一条系统调用看到的就是窄身份；
同一个瞬间，父进程仍是 `unrestricted`。

第三条期望说明另一件事：受限任务**不能交出自己没有的东西**。子进程尝试申请
`fs.write /evil`，得到 0 条授权 —— 它手里的 `fs.read /work/a` 覆盖不了这个请求。

子进程能看到自己的身份，是因为有 `agent_task_self`。让它去问父进程"我是什么"
会把这个设计刚刚消掉的东西又装回去：一个需要双方配合才知道自己权限的系统。

## `--kernel-read`：授权绑在对象上，不绑在路径上

实验设计成让两种规则给出**相反**答案：

1. 授权 `/work-grant`，此时锚点绑定到那个目录的 inode；
2. 把该目录改名成 `/work-moved`；
3. 新建一个 `/work-grant`，放一份伪造内容；
4. 这时才 `enter`，然后分别读两边。

```bash
agent-task-demo --kernel-read
```

```text
  [PASS] create a task that may read the granted directory
  [PASS] enter the task
  [PASS] the granted directory is still readable after being renamed
  [PASS] a different directory at the same path is refused
  /work-grant/a -> Some(PermissionDenied)
  [PASS] a file granted before it existed can be created where it was granted
  [PASS] the same name under a different directory is refused
  [PASS] an unrelated path is refused
fs.read enforcement: all expectations hold
```

- `/work-moved/a` 可读：权限跟着**对象**走，改名不影响；
- `/work-grant/a` 被拒：同一个路径字符串，但已经是**另一个对象**。

按路径判的话，这两条会全部反过来。这就是用户态 supervisor 被打穿的方式
（见 `experiments/linux-enforcement-baseline/` 的 case B，46% 逃逸），
只不过那时候还需要在检查和打开之间插一个 `rename`；现在路径规则本身就会答错。

中间的第三条期望覆盖 `fs.write` 的另一半：`new.txt` 在授权时尚不存在，锚点是
**(父目录 inode, 名字)** —— 也就是 `lookup` 自己比较的那一对，不是更弱的检查。

**未实现**：`net.connect`，以及 `spawn` 的计数配额。

## `--kernel-spawn`：并发上限，退出归还

`spawn` 约束的是一**串**事件，所以它需要状态——也是唯一一个"数量"而不是"权限"的
条目，因此它不在授权集里，而是独立成 `Budget { limit, allocated, live }`。

**N 是"子树里同时存活的进程上限"，不是生命周期总量。** 一次构建会反复派生并回收
上百个短命进程；按总量算会在头几个就卡死。

```bash
agent-task-demo --kernel-spawn
```

```text
  [PASS] create a task with a limit of 3 live processes
initiator 0
agent demo-agent@1.0
spawn remaining 3
  [PASS] enter it
  [PASS] live process 1 of 3 is admitted
  [PASS] live process 2 of 3 is admitted
  [PASS] live process 3 of 3 is admitted
  [PASS] the fourth live process is refused with EAGAIN
  fourth fork -> -11
  after the limit: ... spawn remaining 0
  [PASS] only that one unit came back, the others are still live
  [PASS] a unit is returned when a child exits, so a new fork succeeds

  recent kernel provenance:
    2 1 fork deny
    1 1 derive allow
spawn enforcement: all expectations hold
```

| 事件 | 效果 |
|---|---|
| 受限任务的 `fork` / `clone` / `agent_fork` | `live += 1`；到限 `EAGAIN` |
| 被计费进程最后一个线程退出 | `live -= 1` |
| `agent_task_create` 请求 `spawn k` | 从父任务划走 `k`，子任务 `limit = k` |

三个孩子的存活期是**错开**的（400/800/1200 ms），否则"回收时全退"会掩盖
"只退一个"这条性质。

- 没有 `spawn` 条目 = **零预算**，不是"无限"。
- 耗尽给 `EAGAIN`（Linux 给 `RLIMIT_NPROC` 的那个）。
- 失败的 fork 会退回那一个单位，否则调用者能靠"失败"削弱兄弟任务的预算。

## `--kernel-ns`：可以缩小，不能替换

任务是在**某个 namespace 组合里**被创建的，这个组合属于它的身份。`setns` 到组合
之外 → `EACCES`；`unshare` 放行，因为它创建新 namespace，只会让任务看得更少。

这条比它看起来重要：一个能 join 宿主 mount/net namespace 的任务，回来时看到的是
另一个 `/`、另一个网络。到那时其它所有检查都不需要被绕过——它们自动失效。

```bash
agent-task-demo --kernel-ns
```

```text
  [PASS] sibling process created
  [PASS] create a restricted task
  [PASS] enter it
  ... | namespaces bound |   fs.read /
  [PASS] pidfd_open on the sibling
  [PASS] setns into a namespace outside the bundle is refused
  setns(net) -> -13
  [PASS] unshare(NEWNS) is allowed: it can only narrow
  unshare(mnt) -> 0
  recent kernel provenance:
    2 1 setns deny
    1 1 derive allow
setns containment: all expectations hold
```

场景：先让一个不受限的兄弟进程 `unshare(CLONE_NEWNET)` 造出全新网络 namespace，
受限任务再用 `pidfd` 试图进入 —— 目标不在它的组合里，被拒。同一时刻
`unshare(NEWNS)` 仍然成功。

**未实现**：按指定 namespace 组合派生子任务（现在只能继承）。

## `--kernel-ns-derive`：子任务拿到自己的 namespace

`agent_task_create` 的第三个参数是 `ns_flags`：每个被点名的类型换成**全新**的
namespace（`NEWNS`/`NEWUTS`/`NEWIPC`/`NEWNET`）。broker 因此可以直接说"这个子任务
拿到自己的 mount namespace"，不必依赖父任务先 `unshare` 再把结果传下去。

```bash
agent-task-demo --kernel-ns-derive
```

```text
  [PASS] derive a task bound to a fresh mount namespace
namespaces bound
  [PASS] child reports a bound namespace
  [PASS] joining the parent's mount namespace is refused
  child setns(mnt) to parent -> -13
  [PASS] narrowing further is still allowed
  child unshare(mnt) -> 0
  [PASS] child reported success
  recent kernel provenance:
    2 1 setns deny
    1 1 derive allow
namespace derivation: all expectations hold
```

**判据的关键在于"被拒"本身**：如果父子共享同一个组合，join 它会是空操作、会被放行。
只有两个组合真的是不同对象，才会出现这条 `-13`。

- 组合在**创建时**从调用者的组合派生：准备失败就在任何进程存在之前失败。
- `agent_fork` 在第一个线程可运行之前安装它，连同重新定位过的 fs context ——
  只装 proxy 不装 fs context，root/cwd 会指向父任务树里的 mount。
- `NEWPID` 返回 `EINVAL`：PID namespace 必须在 fork 分配标识符之前确定。

## `--kernel-revoke`：授权可以被收回

`agent_task_revoke(fd)` 把任务标记为撤销，此后**所有**检查一律拒绝，不管授权表里
写着什么。

它不是"删掉授权"——授权保持可读，只是不再生效。这个区别对审计很重要：记录里仍然
看得到任务当初被允许什么，以及从哪一刻起不再成立。

```bash
agent-task-demo --kernel-revoke
```

```text
  [PASS] create a task that may read anything
  [PASS] enter it
  [PASS] reading /etc/passwd is allowed by the grant
  [PASS] revoke the task
  [PASS] the same read is refused after revocation
  /etc/passwd after revoke -> Some(PermissionDenied)
  [PASS] deriving a child is refused after revocation
  [PASS] the grant is unchanged, only unusable
    3 task=1 uid=0 agent=28827a5ac73bed8b open c0 deny
    2 task=1 uid=0 agent=28827a5ac73bed8b revoke 0 allow
    1 task=0 uid=0 agent=0000000000000000 derive 1 allow
revocation: all expectations hold
```

- 撤销只收权，**不杀进程**：结束进程是资源决定，一个"撤销即静默击杀"的契约会让
  调用方不敢用。
- 启动任务（id 0）不可撤销 —— 总得有东西能运行。
- 审计每条记录带 **用户 / agent / 任务 / 操作 / 目标**，目标值分别是 inode、打包的
  对端地址、摘要前缀、子任务 id。

## `--kernel-end`：任务有终点

`agent_task_end(fd)` = 撤销 + 回收：标记撤销，然后向**运行在它下面**的每个进程投递
`SIGKILL`，并返回被瞄准的数量。

```bash
agent-task-demo --kernel-end
```

```text
  [PASS] create a task with room for two children
  [PASS] two children created under the task
  [PASS] end the task
  [PASS] both children were targeted by the kill
  agent_task_end -> 2
  [PASS] both children are reaped with SIGKILL
  [PASS] the ended task reports itself revoked
task end: all expectations hold
```

两条规则决定"谁死"，两条都是先答错了才找到的：

- **归属看进程"运行在哪个身份下"，不看"谁付的账"。** `agent_fork` 从父任务扣预算，
  却把子进程绑定到任务 fd —— 按"付账者"匹配，一个都收不回来。
- **子树要算在内。** 子任务的进程仍是父任务授权出来的工作，`is_within` 沿父链上溯。

调用者自己不会被杀，除非它本来就运行在这个任务下 —— 这正是 runtime 能从自己的某个
线程里结束任务的原因。

## `--kernel-mem`：内存上限，在真正拿内存的地方检查

`spawn N` 和 `mem BYTES` 是**限额**，不是权限：它们住在 `Budget` 里与授权集并列，
子任务的值被父任务钳住。

用量**不是计数器**：`usage()` 每次重新数活着的进程集合。上一版维护 `live`，因此要在
退出、每条失败路径、以及未来任何新增路径上归还——四条里三条已经承重。把数字推导
出来是删掉这类 bug，而不是给它写文档。

```bash
agent-task-demo --kernel-mem
```

```text
  [PASS] create a task with a 64 MiB memory limit
  [PASS] enter it
  [PASS] a 1 MiB mapping fits inside the limit
  mmap(1 MiB) -> 0x7000
  [PASS] a 512 MiB mapping is refused with ENOMEM
  mmap(512 MiB) -> -12
    2 task=1 uid=0 agent=28827a5ac73bed8b map 20000000 deny
    1 task=0 uid=0 agent=0000000000000000 derive 1 allow
memory limit: all expectations hold
```

| 位置 | 检查 | errno |
|---|---|---|
| `fork` / `clone` / `agent_fork` | `usage().processes + 1` 对祖先链 | `EAGAIN` |
| `mmap` | `usage().memory_bytes + length` 对祖先链 | `ENOMEM` |

### 计数从哪里来：cgroup 优先，计数兜底

任务现在拥有自己的 cgroup（`agent-task-<id>`，`pids_max` 就是上限）：`agent_fork`
把子进程迁进去，`agent_task_enter` 把调用进程迁进去。`pids_current` 计的是**存活 +
已预留**的任务，正好补掉推导计数看不见的 check-then-create 竞争。

回退是**可见的**——`describe` 会写哪一个在生效：

```text
spawn remaining 0 | namespaces bound | pids limited by counting
```

`pids limited by counting` 表示这个 guest 里没有活跃的 pids 控制器，cgroup 路径处于
休眠，真正生效的是计数。**回退不能安静地发生**，否则"限额"会因为一个挂载点缺失而
悄悄变弱。

另一个语义点：**进入任务本身占一个名额。** `spawn 4` 约束包含进入者在内的四个活进程，
所以只放得下三个孩子——这正是 cgroup 会给出的判定。
