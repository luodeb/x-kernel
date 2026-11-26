# X-Kernel Agent Task 执行上下文与能力检查设计

## 1. 文档状态

本文定义 X-Kernel 中 **Agent Task** 执行上下文的领域模型、能力裁决机制与继承
规则。目标是让一组进程共享一个内核拥有、进程无法自我解除的执行约束。

本文是跨子系统设计，不等同于任何 crate 的现状说明。各阶段实现落地时必须同步
更新受影响 crate 的 `docs/design.md`、`docs/security.md` 和公共 API rustdoc
（见 `docs/ai/skills/module-docs/SKILL.md`）。

文中的集成点标注了 `文件:行` 与函数名，均已在 `6335cbe71` 上核对。行号会随
重构漂移，评审时以函数名为准。

与既有文档的关系：

- `docs/container-architecture.md` 定义 namespace 与资源域（cgroup v2 语义）。
  本文定义**执行上下文与能力裁决**，两者正交。Agent Task 不复制 namespace
  或 resource domain 对象，只持有引用。
- `docs/ai/skills/code-guidelines/SKILL.md` 是本文所述代码变动的评审依据。

状态：设计草案，尚未实现。§15 给出分阶段落地顺序。

### 1.1 术语

| 术语 | 含义 |
|------|------|
| Agent Task | 内核拥有的执行上下文对象，是能力、预算和因果记录的归属点 |
| Task 域（domain） | 绑定了同一个 Agent Task 的进程集合 |
| Unassigned | 不属于任何任务的进程所持的**显式**占位身份，不是 `None` |
| Capability | 类型化的能力条目，描述"允许对哪类对象做什么"，不带字符串路径 |
| 预算（budget） | 用户态设定的配额；内核负责计量，用户态负责决策 |
| Provenance | 内核追加、不可改写的事件流，记录执行点裁决与任务派生关系 |
| POSIX capability | `process/kcred` 已有的 `CAP_*` 权限集，表达系统级特权 |
| TaskIdentityToken | `process/kidentity` 已有的稳定任务号，跨 exec 不变、永不复用 |

**命名警告。** `process/kidentity` 已被 PID/TID 号分配占用
（`process/kidentity/src/lib.rs:5`），其模块文档明确"它拥有的是数字，不是授权
身份"。`process/kcred/src/namespace.rs:35` 进一步写明 *"An ID is not an
authorization token"*。本文的新类型不得命名为 `kidentity` 或裸 `…Identity`。

---

## 2. 背景与问题

X-Kernel 已具备以**进程**为中心的一整套约束机制：namespace 表达可见性，
resource domain（cgroup v2）表达资源归属，`kcred` 表达 POSIX 特权，
`kseccomp` 表达 syscall 形状过滤。这些机制都假设"约束的载体是一个进程"。

AI Agent 类负载打破了这个假设。一个 agent 任务通常是**一个外部编排器驱动的
一组进程**：它会 fork 出工具进程、后台化、exec 成别的程序、按需创建子任务。
系统因此无法回答五个问题：

| 问题 | 现有机制为何答不上来 |
|------|----------------------|
| 归属：哪些进程属于同一个任务？ | 进程树不等于任务树：double-fork、`setsid`、`daemon(3)` 都会脱离父进程 |
| 授权：它为什么能访问这个对象？ | UID 是全局身份，无法表达"任务 T 的实例只读访问 `/src`" |
| 计量：这个任务消耗了多少？ | cgroup 能聚合，但 membership 是**事后写入**的，存在无约束窗口 |
| 因果：这个改动是谁造成的？ | 日志是各进程自愿写的，可以伪造、也可以丢失 |
| 撤销：这次任务能不能回滚？ | 没有面向任务的事务边界 |

五个问题的共同根源是：**进程创建与 exec 会丢失任务身份**。fork 之后只剩 uid，
exec 之后再叠加 namespace，任务这一层语义在系统里不存在。

本文引入的机制就是在这一层补一个内核对象，并把裁决放到进程**无法绕开**的位置。

---

## 3. 范围：什么必须由内核拥有

范围划分是本文最重要的设计决定。判断标准只有一条：

> 用户态能否在**不配合**的前提下表达并强制这条不变量？
> 能，就不进内核；不能，才进内核。

### 3.1 必须由内核拥有

| 机制 | 为什么用户态做不到 | 实测 |
|------|--------------------|------|
| 任务身份与派生关系 | 环境变量、pid 文件、父进程关系都可被修改或脱离；内核外没有可信来源 | C |
| 能力集的单调性 | 过滤器**确实**会被继承，子进程也确实"经过"拦截器；但通知里只有调用者 tid，没有"这个 pid 属于哪个任务"，单调性无处比较 | C |
| 执行点裁决 | 用户态只能拿到路径**字符串**，拿不到 `(mount, inode)`；且检查与内核的使用不原子 | B |
| 因果追加 | 未被拦截的路径**不产生任何记录**，一次成功的逃逸与一次从未发生的访问无法区分 | A |

上表的"实测"列对应 §15.5 的对照组实验。**注意第 2、3 行的措辞不是"用户态不在路径上"**
—— seccomp 过滤器是继承的，子进程确实会经过拦截器。失败的原因更具体：它不知道调用者
是谁、拿不到对象句柄、且检查与使用之间有窗口。这个区别很重要：说"不在路径上"会被
`seccomp user-notif` 直接反驳，说"在路径上也没用"才是实测结论。

### 3.2 明确不进内核

| 机制 | 归属 | 理由 |
|------|------|------|
| 意图解析、规划、模型路由 | Agent Runtime（用户态） | 内核里不应有 LLM，也不应理解自然语言 |
| 能力**策略**（谁批、批多少） | Agent Broker（用户态） | 这是产品与合规决策，会频繁变化 |
| 预算**配额值** | 用户态 | 但预算**计量**必须在内核，否则被约束方可虚报 |
| 事务的**业务语义** | 用户态 | 内核只提供"写入暂不生效"的执行边界 |
| 用户确认界面 | 上层 | 内核只提供不可绕过的拒绝，不提供交互 |
| 审计存储、查询、保留策略 | 用户态 | 内核只保证追加语义与不丢失 |

这条边界是对 X-AgentOS 设计文档 `x-agentos-rust-meetup.md`（位于本仓库之外的工作区
根目录）§10「不要把 LLM 放进内核」的直接落实。
**契约的价值在于它足够小**：内核新增的是一个对象、一条继承规则、若干执行点。

---

## 4. 设计原则

**P1 单一事实来源。** 能力集只有 `AgentTask` 一个 owner，进程只持有
`Arc<AgentTaskIdentity>` 引用。

**P2 单调不增。** 一切继承与派生操作只能收紧能力：`child.caps ⊆ parent.caps`。

**P3 不可绕过优先于便利。** 域内进程没有任何进程级操作可以解除绑定。
需要脱离约束的负载应当不被放进域。

**P4 复用既有 ownership。** 不新建 namespace、资源域、凭据概念。Task 只持有
`kns`、`kcgroup` 已有对象的引用，避免第二个事实来源。

**P5 倒置而非侵入。** `kvfs`、`knet`、`kexec` 不需要知道 Agent Task 的存在，
只调用一个策略接口。这让核心子系统保持可独立测试，也让 review 面收敛。

**P6 拒绝必须可观测。** 每一次拒绝都要产生一条 provenance 记录。

**P7 与 POSIX capability 正交。** 两者**取交集**：一个操作被允许，当且仅当
POSIX capability 允许**且**任务能力允许。本文机制不能替代、也不能放宽
`kcred` 的既有判定。

**P8 遗漏必须是编译错误。** 本内核**没有**"复制进程结构"的函数：
`Process::prepare_with_task_number`（`process/kprocess/src/process.rs:437`）把每个
字段都重新构造，继承是逐处手写的。已有 `rlimits` 就在
`ProcessResources::new`（`process/kprocess/src/process_runtime/mod.rs:301`）里被
静默重置。因此新字段必须是**非 `Option`** 且作为构造函数参数传入，让"忘记继承"
无法通过编译。

---

## 5. 领域对象

### 5.1 AgentTaskIdentity

```rust
/// 一个内核拥有的执行上下文，是能力、预算与因果记录的归属点。
///
/// 与 `process/kprocess` 的进程对象是 1:N 关系：一个任务可包含多个进程。
/// 该类型的所有字段私有，不提供可用于比较等值的数字 id 访问器
/// （`process/kcred/src/namespace.rs:35`：An ID is not an authorization token）。
pub struct AgentTaskIdentity {
    /// 内核分配的稳定标识，只用于展示与审计关联；判定用对象身份，不用它。
    token: TaskToken,
    /// 派生关系。`Weak` 避免父任务被子任务引用链拖住无法回收。
    parent: Option<Weak<AgentTaskIdentity>>,
    /// 任务代表谁、由什么创建。与 `kcred` 的 uid 正交。
    origin: TaskOrigin,
    /// 能力集。创建后只减不增，写入者是内核。
    caps: CapabilitySet,
    /// 预算配额与内核维护的消耗计数。
    budget: Budget,
    usage: UsageCounters,
    /// 复用既有对象，不复制语义。
    env: TaskEnv,
    state: TaskState,
    /// provenance 起点序号，用于界定"本次任务产生的事件"。
    first_seq: u64,
}

/// 不属于任何任务的进程持有的占位身份。
///
/// 用显式值而不是 `Option::None`，是为了让"忘记继承"变成类型错误而不是
/// 静默放行；同时让 `unassigned` 成为一个可审计、可计数的状态。
pub static UNASSIGNED: AgentTaskIdentity = /* 无能力、无预算、无父任务 */;
```

设计说明：

- **槽位放在 `Process`，不放在 `Thread`。** `Thread` 持有 `Arc<Process>`
  （`process/kprocess/src/thread/core.rs:172`），`CLONE_THREAD` 直接共享
  `Arc<Process>`（同文件 `:379`），因此放在 `Process` 上线程自动一致，没有第二处
  需要继承。若放在 `Thread`，每次 `CLONE_THREAD` 都要复制一次，就多了一个可能
  遗漏的点。
- **槽位非 `Option`。** 见 P8。声明在 `Process` 的
  `process/kprocess/src/process.rs:113`，初始化在唯一的构造点
  `:461` 的结构体字面量里。
- **不提供不做检查的 setter。**（实现后修正：原稿写的是"不提供 setter"，
  过强了。）任务必须能被**收窄**——运行时 fork 出子进程后、exec agent 之前，
  要把子进程从父身份降到一条更窄的身份，否则"运行时自己也需要全部权限"这件
  事会被迫传染给 agent。因此 `install_agent_task()` 存在，但它是唯一写入口，
  并且第一行就是 `current.covers(&task)`，不满足就 `EPERM`。规则的正确形式
  不是"没有 setter"，而是"**没有不做覆盖检查的写入口**"。
  `NsProxy` 的
  `RwLock<Option<Arc<NsProxy>>>` 加 `set_nsproxy`
  （`process/kprocess/src/process_runtime/mod.rs:437`）配合公开的
  `apply_setns`（`process/kprocess/src/process/runtime_access.rs:443`）是正确的
  namespace 语义，但对身份是**必须避免**的形状：可替换即可被替换掉。
- **判定用对象身份。** 比较用 `Arc::ptr_eq` 或 `TaskToken`，绝不用 PID/TID。
  `Thread.task_number` 会在 exec leader takeover 时移动
  （`process/kprocess/src/thread/core.rs:164-168`），而 `identity_token`
  （`process/kidentity/src/lib.rs:211`）才是"跨 exec 不变、永不复用"的那个。

`TaskEnv` 只持引用：

```rust
pub struct TaskEnv {
    ns: Arc<NsProxy>,                  // 复用 process/kns
    domain: Arc<kcgroup::Cgroup>,      // 复用 process/kcgroup
}
```

### 5.2 Capability

能力是**类型化**的，不是字符串策略。字符串策略（AppArmor 式路径 glob）把解析
责任推给策略引擎，并且难以与路径解析的 TOCTOU 窗口对齐。

```rust
pub enum Capability {
    FsRead { scope: FsScope },
    FsWrite { scope: FsScope },
    /// 按内容身份匹配，不按路径。
    FsExec { images: ImageSet },
    NetConnect { peers: PeerSet },
    NetListen { ports: PortRange },
    Device { ids: DeviceScope },
    Spawn { max_children: u16 },
}

pub struct CapabilityEntry {
    cap: Capability,
    /// 为 `false` 时子任务不继承该条。
    delegable: bool,
    /// 到期时间，按单调时钟判定。
    expires_at: Option<KTime>,
}
```

三条关键约束：

1. **`FsExec` 按内容身份匹配。** 路径可以被替换：写一个同名文件、bind mount
   覆盖、或者 rename 交换。按路径授权等于按"当前那个名字"授权。
2. **`FsScope` 是（mount 身份, inode 前缀）而不是字符串。** 见 §8.2。
3. **能力条目带到期时间。** 长期有效的能力不应当存在。

### 5.3 Budget

配额与计量必须分离：

| 项 | 谁拥有 | 说明 |
|----|--------|------|
| 配额值 | 用户态写入 `AgentTaskIdentity` | 仅创建时设定，之后只能收紧 |
| 消耗计数 | 内核 | 否则被约束方可虚报 |
| 超限动作 | 内核 | 拒绝新操作或终止任务 |

第一阶段计数项：CPU 时间、常驻内存峰值、派生任务数、写入字节数、出站连接数。
这五项都能接在既有子系统已有的记账点上。

### 5.4 Provenance

```rust
pub struct ProvenanceRecord {
    seq: u64,                    // 全局单调，内核分配
    task: TaskToken,             // Unassigned 也是一个值
    parent: Option<TaskToken>,
    /// 稳定的任务关联键：TaskIdentityToken，不是 PID/TID。
    task_identity: u64,
    pid: Pid, tid: Tid,          // 仅用于与既有 tracepoint 对齐，不可作判定
    point: Point,
    decision: Decision,          // Allowed / Denied(reason) / BudgetExhausted
    subject: SubjectRef,
    at: KTime,
}
```

**关联键必须是 `TaskIdentityToken`。** `ktracing` 现在记录的是
`Task::trace_id()`（`task/ktask/src/task.rs:60`），也就是数字 TID：进程退出后会被
复用，exec leader takeover 时还会移动。用它做因果链会串错事件。

---

## 6. 不变量

| 编号 | 不变量 | 违反后果 | 强制位置 |
|------|--------|----------|----------|
| INV-1 | 域内进程的 `caps` 永远是其 task 的 `caps` 的子集 | 可越权 | 裁决只读 task，无进程级副本 |
| INV-2 | `child.caps ⊆ parent.caps` | fork 放大能力，核心威胁 | 创建时求交（§7.1、§7.2） |
| INV-3 | 除任务终止外，没有任何操作能清除进程的 task 绑定 | 约束可自我解除 | 无 setter、无清除 ABI（§5.1、§7.1） |
| INV-4 | 能力集只由内核写入，且只能收紧 | 被约束方自我授权 | 控制面为特权接口，写入路径唯一 |
| INV-5 | 父任务终止后，子任务不得再派生新任务 | 孤儿链无限派生 | 派生时校验 `parent.upgrade()` |
| INV-6 | exec 不得新增能力，也不得抬高 POSIX 特权 | 通过 exec 逃逸 | 与 `kcred` 判定合并（§7.3、§8.4） |
| INV-7 | 每次拒绝产生一条 provenance 记录 | 不可观测、不可审计 | 裁决函数内联记录 |
| INV-8 | 预算计量单调增加且不可回退 | 配额被规避 | 计量点只增不减，终止时封存 |
| INV-9 | 身份判定用对象身份或 `TaskToken`，从不用数字 id | 数字可复用、可预测 | 比较必须 `Arc::ptr_eq` |
| INV-10 | 子进程的身份来自**创建者**，不是来自父关系 | `CLONE_PARENT` 越权（§11.2） | 只在 `fork_process_runtime` 取源 |

INV-3 是"不可绕过"的全部重量所在：

> 域内进程**没有**任何 syscall、flag 或文件接口可以退出域。
> 这是有意为之的限制，而不是尚未实现的功能。

### 6.1 与 container-architecture 的非目标对齐

`docs/container-architecture.md` §3.2 明确：未完成的机制必须返回
`ENOSYS`/`EOPNOTSUPP` 而不是假装生效。本文遵循同一原则：上表中任何一条未实现
的阶段，对应执行点必须**显式拒绝**，不得静默放行。

---

## 7. 关键事务：创建、继承、exec、终止

### 7.1 创建：一个特权、一次性的动作

**问题**：如果先创建进程、再把它"加入"任务，两者之间存在一个无约束窗口。
在这个窗口里进程可以执行任意 syscall，并且可以 fork 出更多进程。
事后绑定（写一个 pid 文件式的接口）无法消除这个窗口。

**方案：独立的私有 syscall，不扩展 `clone3`。** 三条理由，按强度排序：

1. **`clone_args` 不是本仓库的结构体。**
   `core/ksyscall/src/task/clone3.rs:16` 直接 `use linux_raw_sys::general::clone_args`。
   加字段意味着 vendor 或 patch 一个第三方 crate，并从此与 Linux UAPI 分叉。
2. **`size` 兼容路径本身就是一个合法的"未绑定"入口。**
   `core/ksyscall/src/task/clone3.rs:46` 的 `read_size = min(size, size_of::<clone_args>())` 意味着传旧
   `size` 的子进程必然未绑定。把它写成"向后兼容"等于把绕过写成特性：安全路径里
   不应存在"忘记传就静默降级"的分支。
3. **`clone3` 的 flag 矩阵会全部变成死问题。** `CLONE_THREAD`、`CLONE_PARENT`、
   `CLONE_NEWPID` 与任务绑定组合起来要么无意义要么非法（§7.2 已证明
   `CLONE_PARENT` 是越权陷阱）。窄接口从构造上排除这些组合，比事后校验可靠。

附带收益：legacy `clone` 用 `from_bits_truncate` 静默丢弃未知位
（`core/ksyscall/src/task/clone.rs:521`）这个坑，在这条路上直接不存在 —— 没有
flag 可丢。

**ABI 草案**

```text
sys_agent_fork(task_fd) -> child_tid

  EINVAL   task_fd 不是 AgentTask 句柄，或保留参数非零
  EBADF    task_fd 无效
  EPERM    无 spawn 权限，或该任务已耗尽派生预算
  ESRCH    任务已终止

处理顺序：
  1. 校验 fd 指向 AgentTask 对象且调用者有投放权
  2. 计算 child_caps = requested ∩ task.caps，仅保留 delegable 条目
  3. 在 Process 构造时写入 Arc<AgentTaskIdentity>
  4. 子进程首次进入用户态前绑定已生效
失败时：不得留下"已创建未绑定"的进程（沿用 AttachedForkProcess 的回滚惯例，
        process/kprocess/src/process_runtime/mod.rs:142，Drop 在 :202）
```

三条硬约束：

1. **窄。** 不复制 `clone3` 的参数面，不接受任何 `CLONE_*`。语义固定为"私有地址
   空间的新进程，已绑定任务"。需要 `CLONE_THREAD` 时不走这里 —— 线程共享
   `Arc<Process>`，本就不需要重新绑定（§7.2）。
2. **无回退。** 不存在"不传 task_fd"的模式。没有 legacy 入口，就没有未绑定的
   合法路径。
3. **对 seccomp 可见。** `evaluate_seccomp` 用原始 sysno
   （`core/ksyscall/src/dispatch.rs:1000`），但 `Sysno::new` 失败会在 seccomp
   **之前**返回 `ENOSYS`（`core/ksyscall/src/dispatch.rs:94-98`），所以私有号必须进入 seccomp
   路径；否则 seccomp 沙箱拦不住它，那是一个新增的绕过面。

**编号与分发。** 遵循 Linux 自己的约定：`include/uapi/asm-generic/unistd.h` 以
`__NR_arch_specific_syscall = 244` 起划出 **16 个槽位（244–259）** 供架构/OS 私有
syscall 使用（原文："Architectures may provide up to 16 syscalls of their own
starting with this value"）。本仓库依赖的 `linux-raw-sys 0.11` **不导出**该基址常量
—— 它只导出真实 syscall（aarch64 侧 323 个，其中 `__NR_recvmmsg = 243`、
`__NR_wait4 = 260` 相邻），这恰好解释了为什么生成的 `Sysno` 表在 244 是空洞：
范围基址不是 syscall，生成器不会输出它。因此 244 需要在本仓库自行定义并注明
出处。

**现状（2026-11-23 修订）**：最初每个操作各占一个号，12 个操作用满了 244–255。现在收拢为
**一个**号：244 = `agent_ctl(cmd, attr, size)`，形同 `bpf(2)`。`cmd` 在寄存器里，seccomp
仍可按操作过滤；`attr` 是若干 `u64` 字段，按 `clone3`/`openat2` 的可扩展结构体规则处理
（短块缺省为零，长块未知部分必须为零，否则 `E2BIG`）。新操作只加命令，不再占号；
245–259 全部空出。命令表见 `core/ksyscall/docs/design.md`。

**不取 260 以上的号**：那是 Linux 通用表正在增长的区间，占用会与未来的 Linux
syscall 冲突；244–259 则是 Linux 明确留给"别人"的。

`api/linux_sysno/src/arch/*.rs` 的文件头写明 `This file is automatically generated.
Do not edit!`，私有号不得手改该表。分发放在 `handle_syscall` 最前面（`Sysno::new`
之前），但私有分支内部**先**调用 `evaluate_seccomp`：

```rust
let raw = uctx.sysno();
if let Some(action) = crate::task::agent::dispatch_if_private(uctx, raw) {
    return action; // 私有分支内部已先过 seccomp
}
let Some(sysno) = Sysno::new(raw) else { /* 既有 ENOSYS 分支 */ };
```

这样未知号的行为完全不变（仍是 seccomp 之前返回 `ENOSYS`），而私有号对 seccomp
可见 —— 爆炸半径最小。

**状态**：该分发路径已落地：`core/ksyscall/src/private_syscall.rs` 在 seccomp 之后把整个私有号段转给 `process/kagent/src/syscall.rs`。244–259 内的
syscall 目前统一返回 `ENOSYS`，`core/ksyscall/ut-tests/dispatch/tests.rs` 覆盖
范围边界与 seccomp 可见性两条性质。

用 **fd 而不是数字 id** 作为句柄，有三个好处：句柄自身带生命周期与权限检查、
天然不可猜测、且不需要新的 id 命名空间。fd 通过 `anon_inodefs` 提供，与既有匿名
对象一致。

**是否提供事后绑定？** 第一阶段不提供（INV-3）。它需要一个独立的授权规则
（谁能把陌生进程拉进任务），见 §18 开放问题 2。

### 7.1.1 已落地的内核对象（M0）

`agent_task_create` / `agent_task_enter` / `agent_task_status` 三个调用已经实现，
集中在独立的 `process/kagent` crate：`src/task.rs`（对象与代数）与
`src/syscall.rs`（`agent_ctl` 的编号与命令）。主线 crate 只留钩子：`kprocess`
定义 `TaskAuthority` trait，`kvfs` 定义 `OpenAccessPolicy` 与 `Authority`，
`ksyscall` 在 seccomp 之后转发私有号段。

对象形态是本文的关键主张的**类型化版本**：

```rust
pub struct Process {
    // ...
    /// **Never `None`.**
    task_authority: SpinNoIrq<Arc<dyn TaskAuthority>>,
}
```

`TaskAuthority` 定义在 `kprocess`，`AgentTaskIdentity` 在 `kagent` 里实现它；
不在任何任务里的进程持有 `UnrestrictedAuthority`。

字段非可选，因此"进程没有任务身份"不是一个运行时状态，而是一个编译错误；
`prepare_with_task_number()` 是唯一的构造点，子进程在那里继承父任务，
所以"fork 忘了派生"也不可能发生。Linux 的 `task_struct` 里放一个指针，
默认值是 NULL，`copy_process` 的每条路径都要靠人复查——这是两种不同的保证方式。

派生语义与用户态原型一致，且**丢弃而非拒绝**：

```text
fs.read /work + 请求 fs.read /work/a      -> 授予（覆盖关系）
fs.write /work + 请求 fs.write /work/a    -> 授予
fs.exec sha256:abc + 请求 fs.exec scp     -> 丢弃（名字不是内容标识）
spawn 2 + 请求 spawn 5                    -> 丢弃（子不能超过父）
```

`agent_task_enter` 是唯一可能放宽权力的地方，因此是唯一做检查的地方：
当前身份必须覆盖目标身份，否则 `EPERM`。这条检查覆盖了所有路径——包括
进程自己刚创建的任务（创建时已经收窄，因此不可能更宽）。

**`agent_fork` 消掉了 `fork` + `enter` 之间的窗口。** 先 fork 再收窄，意味着
子进程在两者之间**正以父进程的全部权限运行**，只是还没来得及降权——这是一个
真实的时间区间，不是一个理论上的竞态。`agent_fork(fd)` 让子进程**出生即窄**：
绑定发生在 `fork_process_runtime` 里，在子进程 `Process` 构造之后、发布之前。

```text
fork_with_tree_parent() -> bind_task_authority() -> AttachedForkProcess::new()
                                                            |
                                                    此刻之前没有任何东西能运行
```

覆盖检查放在 fork **之前**，因为子进程挂上进程树之后，已经没有"可对照的身份"
了——再检查就只能失败，而失败会泄漏一个半成品子进程。所以 `agent_fork` 在只有
调用者身份在作用域内时证明 `caller.covers(task)`，fork 路径随后直接绑定
（`Process::bind_task_authority`），不重复检查。

Guest 实测（`agent-task-demo --kernel-fork`，全程没有任何一处调用 `enter`）：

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

同一份二进制、同一个瞬间：父进程仍是 `unrestricted`，子进程已经是 `grants 1`。
这个组合在用户态做不到——用户态要么让子进程先继承全部权限再收紧（窗口），
要么根本不知道父进程的权限是什么（没有对象）。

**Guest 实测**（`agent-task-demo --kernel-task`，2026-11-12，`make run`）：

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
grants 1                 <- `fs.read /work/b` 被丢弃，`fs.write /work/b` 保留
[PASS] B dropped the uncovered read
[PASS] enter B (narrower, allowed)
[PASS] re-entering A is refused (authority never widens)
  re-enter A returned -13
kernel task object: all expectations hold
```

最后一个 `-13`（`EACCES`）是整段输出里最重要的一行：进程拿着 A 的 fd，
在把自己降到 B 之后，**无法用那个 fd 把权限要回来**。这不是策略，是
`install_task_authority` 的第一行检查；也不是"通常不会发生"，而是唯一写入口
的结构性后果。

**第一个执行点已落地（`fs.exec`）**：`ExecRequest::prepare` 在
`open_exec_file` 之后、`BinPrm` 构造之前调用 `kprocess::task_authority::check_exec(&executable)`
（`process/kexec/src/loader.rs:242`）。三个细节是刻意的：

1. **在被打开的对象上算，不在名字上算。** `identity_of()` 用
   `VfsFile::read_from`（调用者自带偏移，不扰动 `f_pos`）分块读并算
   `sha256:<hex>`。查的是"loader 马上要映射的那份字节"，所以 rename、硬链接、
   复制一份 `/bin/sh` 都改变不了答案。
2. **不受限的任务直接返回，不算哈希。** 启动路径和所有未被收窄的任务零成本，
   契约不给出厂系统加税。
3. **内核任务上下文直接放行。** 启动时 init 是内核任务通过 exec 拉起来的，
   它没有 thread runtime，也就没有任务身份；用 `as_thread()` 会 panic，
   必须走 `try_as_thread()`——这一条是第一次启动崩掉之后才补上的。

Guest 实测（`agent-task-demo --kernel-exec`）：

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

第二、三条要一起看：**同一个任务、同一个调用、只换路径**，一条拒一条放。
这不是路径黑名单能做到的，因为它根本不在比较路径。

**`fs.read` / `fs.write` 也已落地，但换了一个问题的问法。** 原来担心的是"要改四个
入口"（`namei`、`dentry_open`、`alloc_file_pseudo`、`Path::permission`）。真正的
分界线不是入口数量，而是**裁决的对象是什么**：只要按字符串判，改几个入口都是白改
（对照组实验里 46% 的逃逸率就是这么来的）；只要按对象判，一个入口就够。

入口只有一个：`VfsFileBuilder::vfs_open`（`fs/kvfs/src/file.rs:680`），在解析出
`Path` 之后、绑定 fd 之前。kvfs 不知道 agent task 是什么，所以钩子照 `DeviceAccessPolicy`
的做法反过来：kvfs 暴露 `OpenAccessPolicy`，`kagent` 在启动时注册
（`#[macros::register_init]`）。没注册策略时一切照旧。

关键是**授权的绑定**。任务派生时，每条 `fs.read` / `fs.write` 被解析一次
（`AgentTaskIdentity::bind_anchors`）成一个锚点：

| 授权时的目标 | 锚点 | 匹配什么 |
|---|---|---|
| 已存在的 inode | `Node { sb, ino }` | 该 inode；若是目录，还包括其整棵子树 |
| 尚不存在的路径 | `Entry { sb, parent_ino, name }` | 该父目录 inode + 该名字 |

此后裁决只比较 inode，不再比较字符串。

**"入口只有一个"只对读写内容成立。** 删除、改名、硬链接、软链接、建目录、`mknod`、
`chmod`、`chown`、`utimes`、`setxattr` 和按名字的 `truncate(2)` 都不经过 open。
只拦 open 时，一个连 `/etc` 都打不开的任务仍然能 `rm /etc/passwd`，而且工作区外
没有暂存区，改动直接落盘（2026-11-23 在 QEMU 里实测复现）。所以 kvfs 给每类变更
各开一个钩子，规则照 Landlock：

| 变更 | 需要 |
|---|---|
| 新建、删除一个条目 | 覆盖该条目的 `fs.write`（写的是父目录） |
| 改名 | 两端都要 `fs.write`，并且不能扩权：目标处任何 `fs.read`/`fs.write` 授权，源处必须已经有 |
| 硬链接 | 新条目要 `fs.write`，同样不能扩权 |
| 改属性（mode、属主、时间、按名截断、xattr） | 覆盖对象本身的 `fs.write` |

撤销之后这些变更一律拒绝，并写进审计。

**这个差别可以证伪，而且我在 guest 里证了**（`agent-task-demo --kernel-read`）：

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

实验设计是这样的：授权 `/work-grant` → **把该目录改名成 `/work-moved`** → 再新建
一个 `/work-grant` 放一份伪造内容 → 然后才 `enter`。于是：

- `/work-moved/a` 可读（权限跟着对象走，改名不影响）
- `/work-grant/a` 被拒（同一个路径字符串，但已经是另一个对象）

**同一个路径、两个相反答案。** 按字符串判的话这两条会全部反过来——这正是用户态
supervisor 被打穿的方式，只是那时候中间还隔着一次 `rename` 的时间差；现在连时间差
都不需要，路径规则本身就会给出错误答案。

三个细节：

1. **`O_PATH` 豁免。** 它在 Linux 里不带读写权，指向的对象只能通过再一次 open 到达，
   而那一次会被检查。
2. **解析不出来的授权等于零授权**（`anchor: None`）。失败必须关死：绑不到对象的授权
   就只能按名字检查，而那正是要消灭的东西。
3. **解析在锁外做。** 路径解析会分配、会取文件系统锁；拿着 `SpinNoIrq` 做这些是死锁，
   不是性能问题。

内核自己用 `alloc_file_pseudo` 造的伪文件不检查：它们没有用户给的路径，也没有内容。

### 7.1.2 identity：发起者与 agent

对象上多了两个字段，因为"这个任务代表谁、由谁执行"是系统必须能自己回答的问题：

```rust
initiator: u32,                  // 从调用者凭据取，不从 spec 取
agent: Option<Box<str>>,         // 调用方给的标签，如 codex@0.9
```

`initiator` **只能**来自调用者的 `Cred`。让 agent 在 spec 里写自己的发起人，等于让它
冒用别人的身份——这一条在实现时是硬性的。

`agent` 不是权限，只是标签：它的价值在于系统能回答"这件事是哪个 agent 做的"，
而不必相信 agent 自己的日志。

### 7.1.3 限额与用量：把计数器拿掉

`spawn N` 和 `mem BYTES` 是**限额**，不是权限：它们住在 `Budget { processes,
memory_bytes }` 里，与授权集并列，子任务的值被父任务钳住。

用量**不是一个计数器**。`usage()` 每次被问到时重新数：

```text
usage().processes    = 身份落在本任务子树内的进程数
usage().memory_bytes = 它们已映射字节之和
```

这就是"收敛"的全部内容。上一版维护 `live` 计数器，因此必须在退出路径、每一条 fork
失败路径、以及未来任何新增路径上把单位还回去——四条里有三条已经是承重的。把数字
推导出来，是**删掉这一类 bug**，而不是给它写文档。代价是扫描一次已发布的进程表，
且只对受限任务发生。

两个执行点：

| 位置 | 检查 | errno |
|---|---|---|
| `fork` / `clone` / `agent_fork` | `usage().processes + 1` 对祖先链上每个 `processes` | `EAGAIN` |
| `mmap` | `usage().memory_bytes + length` 对祖先链上每个 `memory_bytes` | `ENOMEM` |

`spawn 5` 从持有 `spawn 2` 的父任务派生，不会被"丢弃"，而是被**钳到 2**——
丢弃会让报告出来的任务比实际创建的小。

Guest 实测（`agent-task-demo --kernel-mem`）：

```text
  [PASS] create a task with a 64 MiB memory limit
  [PASS] enter it
  [PASS] a 1 MiB mapping fits inside the limit
  mmap(1 MiB) -> 0x7000
  [PASS] a 512 MiB mapping is refused with ENOMEM
  mmap(512 MiB) -> -12
  recent kernel provenance:
    2 task=1 uid=0 agent=28827a5ac73bed8b map 20000000 deny
    1 task=0 uid=0 agent=0000000000000000 derive 1 allow
memory limit: all expectations hold
```

审计里的 `map 20000000` 就是被拒的那次请求的字节数（512 MiB）。

**明确写出的局限：这是检查，不是预留。** 并发 fork 可以各自看到"还有空位"，从而
超出在途数量——因为还不存在的进程不会被数到。要关掉它，计数必须与创建串行化在同一处，
而 cgroup 的 pids 控制器已经在那儿做了。**诚实的修法是去那里取用量，而不是把计数器
装回来。**

### 7.1.3.1 进程数从哪里来：cgroup 优先，计数兜底

`usage().processes` 优先读任务自己的 **cgroup**：

- `agent_task_create` 在调用者的 cgroup 下建 `agent-task-<id>`，把 `pids_max`
  设成请求的上限（尽力而为）。
- `agent_fork` 把子进程迁进去；`agent_task_enter` 把调用进程迁进去——否则
  "在任务下运行"和"被任务计数"就是两套。
- `pids_current` 计的是**存活 + 已预留**的任务，这正好补掉推导计数看不见的
  check-then-create 竞争。

回退必须**可见**：没有活跃的 pids 控制器时，`describe` 会写 `pids limited by
counting` 而不是 `pids limited by cgroup`。开发用的这个 guest 里层级不活跃，
所以**今天真正被验证的是回退路径**；cgroup 路径已实现但在该环境下处于休眠。

迁过来之后浮出一个语义点：**进入任务本身占一个名额。** `spawn 4` 约束的是包含
进入者在内的四个活进程，因此只放得下三个孩子。这正是 cgroup 会给出的判定，演示现在
按这个断言，而不是假设"进入者免费"。

### 7.1.4 `net.connect`：只能按地址

授权绑定到**字面地址**（`10.0.0.5:443`），检查点在 `connect_with_cred`，比较的是
内核**即将拨号**的那个地址。

名字不能作为单位：要验证 `api.internal:443`，就得在内核里解析它，等于把 DNS 放进
TCB，而且让一个可被竞态的解析器决定检查比较的是什么——这和路径检查失效是同一类
错误。因此 spec 里的主机名**什么都授予不了**；想要按名字连的 runtime 先自己解析，
再按解析出来的地址派生一条授权。

匹配是精确的：一个端点，不做子网，不做端口段。

**域名在解析阶段就被拒绝（`EINVAL`）**，不是"接受但绑不到东西"。后者是两者中更糟的
一个：spec 仍然读起来像已授予，而每次 connect 都失败，且失败点离原因很远。这条规则
来自分层——名字属于 runtime 收到的意图，地址属于内核能验证的契约。用户态原型里
同样的条目也一并改成字面地址，让两套实现接受**同一个集合**，而不只是"语法看起来一样"。

### 7.1.5 namespaces：可变宽，不可换

任务是在**某个 namespace 组合里**被创建的，这个组合属于它的身份：
`AgentTaskIdentity::namespaces` 保存调用者当时的 `NsProxy`。

`setns` 到组合之外的 namespace → `EACCES`，两条通道（nsfd 与 pidfd）都拦，
且检查发生在重建 proxy **之前**，不会出现"先装上再回滚"。

**为什么这条比它看起来重要：** 一个能 join 宿主 mount/net namespace 的任务，
回来时看到的是另一个 `/`、另一个网络。到那时，本文档里所有其它检查都不再需要
被绕过——它们自动失效。

`unshare` **故意不拦**。它创建全新 namespace，只会让任务看得更少；拦掉它既会破坏
正常的沙箱，又什么都没换来。规则因此是："可以缩小，不能替换"。

Guest 实测（`agent-task-demo --kernel-ns`）：

```text
  [PASS] sibling process created
  [PASS] create a restricted task
  [PASS] enter it
  id 1 | parent 0 | depth 1 | initiator 0 | agent demo-agent@1.0 | grants 1 |
    spawn remaining 0 | namespaces bound |   fs.read /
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

场景是先让一个**不受限**的兄弟进程 `unshare(CLONE_NEWNET)` 造出全新的网络
namespace，再让受限任务试图用 `pidfd` 进去——目标不在它的组合里，所以被拒。
第二条期望是反面：同一时刻 `unshare(NEWNS)` 仍然成功。

**已实现：按指定组合派生子任务。** `agent_task_create` 的第三个参数是 `ns_flags`：
每个被点名的类型换成**全新**的 namespace（`NEWNS`/`NEWUTS`/`NEWIPC`/`NEWNET`）。
broker 因此可以说"这个子任务拿到自己的 mount namespace"，而不必依赖父任务先
`unshare` 再把结果传下去。

两个性质让它和契约的其余部分一致：

1. **组合在创建时准备**（从调用者的组合派生）。准备失败的话，在任何进程存在之前就失败；
   而且子任务记录下来的组合，就是它真正运行的那个。
2. **`agent_fork` 在第一个线程可运行之前安装它**，连同新 mount namespace 必须的、
   被重新定位的 fs context。只装 proxy 不装 fs context，root 和 cwd 就会指向父任务
   树里的 mount——那是一个比没装更糟的状态。

`NEWPID` 直接返回 `EINVAL`：子进程的 PID namespace 必须在 fork 分配标识符之前确定，
而那一步早于这里安装组合。在这里接受它，会让子进程拿到一个"不属于它的 namespace 里
的标识符"。

Guest 实测（`agent-task-demo --kernel-ns-derive`）：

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

注意判据：**被拒本身就是证据**。如果父子共享同一个组合，join 它会是空操作、会被
放行；只有两个组合真的是不同对象，才会出现这条 `-13`。

### 7.1.6 provenance：内核侧的那个环

拒绝、派生与撤销被追加进内核里一个定长环（`kagent::task::record`），通过
`agent_task_audit` 读出。留的正是"被攻破的 runtime 会停止记录"的那些事件。

每条记录带**用户、agent（标签哈希）、任务、操作、目标**：

```text
1 task=0 uid=0 agent=0000000000000000 derive 1 allow
2 task=1 uid=0 agent=28827a5ac73bed8b revoke 0 allow
3 task=1 uid=0 agent=28827a5ac73bed8b open c0 deny
```

没有最后一列的话，这个环只能回答"哪个任务被拒"，永远答不出"拒的是什么"——上一版
就是这样，是一件被自己发现的缺陷。目标值是 inode（`open`）、打包后的对端地址
（`connect`）、摘要前缀（`exec`）、子任务 id（`derive`）。

完整审计（文件内容、参数、重放）属于用户态；这个环只回答一件事：**内核拒绝了什么，
对哪个任务。**

### 7.1.7 任务结束：撤销 + 回收

`agent_task_end(fd)` = 撤销 + 收回。它把任务标记为撤销，然后向**运行在它下面**的
每个进程投递 `SIGKILL`，并记录被瞄准的数量。

两条规则决定"谁死"，两条都是先答错了才找到的：

1. **归属看进程"运行在哪个身份下"，不看"谁付的账"。** `agent_fork` 从父任务扣预算，
   却把子进程绑定到任务 fd——按"付账者"匹配一个都收不回来（第一次实现返回 0）。
2. **子树要算在内。** 子任务的进程仍然是父任务授权出来的工作，`is_within` 沿父链
   上溯。在任务树的根上结束，回收的是整棵树。

调用者自己不会被杀——除非它本来就运行在这个任务下。这正是"runtime 能从自己的某个
线程里结束任务"的原因。

Guest 实测（`agent-task-demo --kernel-end`）：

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

最后一条是"任务有终点"的落点：结束之后任务对象自己报告 `revoked`，此后任何在它下面
运行的东西都拿不到授权。

### 7.1.8 撤销：只收权，不杀进程

`agent_task_revoke(fd)` 把任务标记为撤销，此后**所有**检查一律拒绝，不管授权表里
写着什么。六个执行点都在最前面查这一条。

它**不是**"删掉授权"——授权保持可读，只是不再生效。这个区别对审计很重要：记录里
仍然看得到这个任务当初被允许什么，以及从哪一刻起不再成立。

撤销只收权，**不杀进程**。结束进程是资源决定，一个"撤销即静默击杀"的契约会让调用方
不敢用它。启动任务（id 0）不可撤销——总得有东西能运行。

Guest 实测（`agent-task-demo --kernel-revoke`）：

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

倒数第二条期望是这一节的要害：**授权还在，只是用不了了**。

### 7.2 fork / clone / clone3 继承

只有一个取源点：`fork_process_runtime`
（`process/kprocess/src/process_runtime/mod.rs:607`，调用 `Process::prepare_with_task_number`
在 `:627`）。它从**创建者** `parent.process()` 克隆 `Arc`，作为新增参数传给
`Process::prepare_with_task_number`（`process/kprocess/src/process.rs:437`）和
`Process::fork_with_tree_parent`（`process/kprocess/src/process/tree.rs:229`）。

**`CLONE_PARENT` 陷阱（INV-10）。** 完整链条是：`CloneFlags::PARENT` 在
`core/ksyscall/src/task/clone.rs:333` 被映射成 `ForkParent::CallerParent`，其含义是
"把子进程挂到调用者的等待父进程下"（`process/kprocess/src/process_runtime/mod.rs:78-83`）；
`fork_with_tree_parent`（`process/kprocess/src/process/tree.rs:235-241`）于是取
`self.parent_relation.snapshot()`，也就是**祖父进程**。如果身份从那个 `parent`
参数推导，一个 `CLONE_PARENT` 克隆就会继承到任务**之上**的身份 —— 直接的越权。
因此身份必须来自 `process/kprocess/src/process_runtime/mod.rs:627` 的创建者，不能来自 `prepare_with_task_number`
的 `parent` 入参（`process/kprocess/src/process.rs:437`）。

**求交必须按覆盖关系，不能按条目相等（INV-2 的正确读法）。**

```
granted = { r ∈ requested | ∃ p ∈ parent : p ⊒ r }
```

授予的永远是**更窄的 `r`**，所以 `granted ⊆ parent` 仍然成立，但子任务请求
`/work/report.md` 而父持有 `/work` 时会得到批准，而不是被整条丢弃。这个区别不是
理论洁癖：`codex-cli 0.155.0` 对"把 `./src` 汇总到 `./report.md` 并上传"这一意图
实际申请的就是 `fs.write ./report.md` 这种更窄的范围（§10.4 最后一行）。

覆盖关系按类型定义：`FsRead`/`FsWrite` 用路径逐组件前缀（与 `:permission` 的匹配
一致）；`FsExec` 用内容标识**相等**（程序名不是身份）；`NetConnect` 用
`(peer, port)` 相等；`Spawn` 用 `child.max ≤ parent.max`。

同一个真实请求还带出第二个结论：它额外申请了 `fs.exec scp` —— 用户从未提过这个
能力。批准 `scp` 等于把调用者可读的整个文件系统交给任务，因为程序本身是通用的。
这正是「`FsExec` 必须按内容标识匹配、且参数面要另行约束」的现实依据，而不是
假想威胁。

其余要点：

1. **求交而不是直接共享。** 若子任务请求少于父任务的能力，建立子 task 对象；
   若完全一致，共享同一个 `Arc`，避免对象爆炸。
2. **不继承 `delegable = false` 的条目。**
3. **`CLONE_THREAD` 不需要任何处理**：它共享 `Arc<Process>`
   （`process/kprocess/src/thread/core.rs:394`），身份随进程一起共享。

### 7.3 exec

exec 是"逃逸"的主要入口，因为它可能加载新代码。

**当前事实**：本内核**不实现** setuid/setgid exec，也没有文件 capability ——
`process/kcred/src/credentials/model.rs:828-830` 明确记载。因此"setuid 二进制
提权"这条经典逃逸路径**当前不存在**。这一点必须写清楚，否则设计会防御一个不存在
的威胁，同时漏掉真正的威胁：**能力集在 exec 后是否仍然成立**。

规则：

- **保留**绑定，不因 exec 清除（INV-3）。
- **不新增**能力：exec 后的能力集是 exec 前能力集的子集（INV-6）。
- **不要动两张 exec 重置表**。它们是"什么在 exec 时被清掉"的权威清单：
  `Thread::reset_user_state_after_exec`（`process/kprocess/src/thread/core.rs:474`）
  与 `Process::apply_exec_update`（`process/kprocess/src/process/runtime_access.rs:886`）。
  往里面加东西等于主动丢弃身份。
- **与 `kcred` 的降权判定合并**。`Credentials::apply_exec(no_new_privs,
  fs_shared_with_other_process)`（`process/kcred/src/credentials/model.rs:867`）已实现 Linux 的 setuid-exec
  安全规则；Agent Task 的判定必须在同点执行，不能各写一套。
- 域内进程在创建时即置 `no_new_privs`（`core/ksyscall/src/task/ctl.rs:302` 已支持），
  使上述钳制路径无条件生效。

### 7.4 终止

终止是唯一能解除绑定的操作：

1. 扇出终止域内全部进程（不可拒绝的终止，不是"请求退出"）。
2. 封存 `usage`，产生一条终止记录，之后不再接受该 task 的派生。
3. 释放必须在最后一个线程的收尾序列里，紧邻 `exit_namespaces`
   （`posix/process/src/runtime.rs:616`，位于 `is_last_thread` 块内），
   这样生命周期与 `Arc<NsProxy>` 一致。

子任务在父任务终止后可以存活（`parent` 用 `Weak`），但失去派生能力（INV-5）。

---

## 8. 执行点集成

### 8.1 策略注册：复用既有倒置惯例

本内核**没有** LSM 框架、没有 `security_hook_heads`、没有 BPF-LSM 执行路径
（`BPF_PROG_TYPE_LSM` 只是 uapi 常量，唯一实现的 attach 类型是
`BPF_CGROUP_DEVICE`）。唯一的策略注册先例是设备访问策略：

```rust
// fs/kvfs/src/node/device.rs:224
pub trait DeviceAccessPolicy: Send + Sync {
    fn check_device_access(&self, device: DeviceId, access: DeviceAccess) -> VfsResult<()>;
}
// :255  单槽：Option<Arc<dyn DeviceAccessPolicy>>
// :261  register_device_access_policy(policy: Option<Arc<dyn ...>>)
// :275  check_device_access(...) -> VfsResult<()>
```

它的注释写明了理由：**"kvfs cannot know about controllers, so the policy is
inverted"**。这对本文是可直接复用的先例 —— 说明"策略倒置"在本仓库不是新发明。

**限制**：单槽只允许一个策略，且 `bpffs` 已经在初始化时占用了它
（`fs/filesystems/bpffs/src/device.rs:208`）。Agent Task 无法再注册。

**建议的演进**：把单槽改为**有序策略链**，全部放行才放行（与 Linux LSM 叠加语义
一致，任一 `deny` 即拒绝）：

```rust
pub fn register_access_policy(policy: Arc<dyn AccessPolicy>);

fn check_access(req: &AccessRequest) -> VfsResult<()> {
    // 取快照后释放锁再调用：策略实现可能睡眠或重入。
    for policy in policy_snapshot() {
        policy.check(req)?;
    }
    Ok(())
}
```

只注册一个策略时语义等价于现状，因此这是一处**独立、可单独合入**的改动。
建议作为 Phase 1 的预备 PR，便于评审聚焦。

### 8.2 文件访问

**不能检查字符串路径**：TOCTOU、bind mount 绕过、且无法表达"这个 inode 及其子
树"。检查对象必须是 `(mount 身份, inode 身份)`。

**落地时的选择与最初的设想不同，值得记下来。** 最初打算把检查点放在
`Path::permission`（`fs/kvfs/src/mount.rs:1042`）——它确实是唯一同时拿到完整
`Path`、`Permission` 意图位和 `&Cred` 的函数，open/create/unlink/rename/truncate/
chdir/xattr/exec 全部经过它。但真正实现时发现两件事：

1. **`permission` 的意图位表达的是 DAC 语义，不是"这次 open 要读还是写"。**
   `MAY_OPEN` 在 `O_PATH`、`O_RDONLY`、`O_WRONLY` 下都一样，而契约要区分读写。
   要在这里裁决，就得把 `FMode` 也传进来，等于绕一圈。
2. **`permission` 被所有元数据操作共用**（unlink、rename、truncate、chmod），
   在那里做"能不能读这个文件"的裁决，会让 `chmod` 变成读操作。

**最终检查点是 `VfsFileBuilder::vfs_open`**（`fs/kvfs/src/file.rs:680`）：它在路径
解析之后、fd 绑定之前，手里有解析完成的 `Path`、`FMode` 和 `OpenFlags`。三个原本
需要单独兜底的入口都汇到这里：

| 入口 | 实际走向 |
|------|----------|
| `namei` 的 `open_path` | → `file.vfs_open(path)` |
| `do_o_path`（`O_PATH`） | → `file.vfs_open(path)`，在钩子里按 `OpenFlags::PATH` 豁免 |
| `dentry_open`（`fs/kvfs/src/namei.rs:867`） | → `VfsFileBuilder::allocate(...)?.vfs_open(path)` |

也就是说"要补三个绕过点"这个判断是**错的**——它们在 `vfs_open` 上是一个点。
`O_PATH` 不需要兜底检查，因为它不带读写权，指向的对象只能通过再一次 open 拿到，
而那一次会被检查。

剩下的真绕过点是 `Mount::alloc_file_pseudo`（`fs/kvfs/src/mount.rs:719`）造的匿名
文件（socket/eventfd/pipe/伪文件）：它们没有用户给的路径，也没有内容，因此不检查。
这是有意的豁免，不是遗漏。

**`may_open`（`fs/kvfs/src/namei.rs:578`）仍然不能用**：它在 `O_PATH` 和
`dentry_open` 上都不被调用。

### 8.3 网络

检查点必须覆盖三条路径，缺一即可被绕过：

| 操作 | 位置 | 说明 |
|------|------|------|
| `connect` | `net/knet/src/socket/mod.rs:499` `connect_with_cred` | 已同时拿到解析后的 `SocketAddrEx` 与 `&Cred` |
| `bind` | 同文件 `:487` `bind_with_cred` | 服务端可达性 |
| `sendto` | `posix/net/src/io.rs:343` `send_impl_resolved` | 无连接 UDP 的目的地在 `SendOptions.to` |

**关键警告**：现有的 `*_with_cred` 系列**不是通用门禁** —— 除 netlink 和 unix
外，它们都直接落回普通 `SocketOps::bind/connect/send`
（`mod.rs:490/507/529`）。也就是说，"凭据已经在参数里"并不等于"已经检查"。
本文的检查必须在这些函数内**无条件**执行，不能假设既有凭据传递链已经做了裁决。

`sendto` 这一条容易被遗漏，但它正是"用 UDP 绕过 TCP 策略"的标准做法。

### 8.4 exec

检查点在 `ExecSource::resolve`（`process/kexec/src/loader.rs:78`）。它是路径、
`/proc/self/fd` 形式、`AT_EMPTY_PATH` 以及**每一层 `#!` 解释器**的唯一入口
（脚本递归重新进入 `ExecRequest::from_path`，`process/kexec/src/loader.rs:786`；
递归深度上限 `SCRIPT_RECURSION_MAX = 4`，同文件 `:28`）。

现行代码在 `process/kexec/src/loader.rs:90/97/109` 调用 `location.permission(Permission::MAY_EXEC,
cred)` —— 这正是 DAC 检查，也正是本文要在这里加内容身份检查的位置：

1. 解析目标文件并取得内容身份（内容哈希或稳定的 inode 版本）；
2. 与 `FsExec.images` 匹配；
3. 与 `kcred::apply_exec` 的降权判定合并（§7.3）；
4. 通过后才安装新镜像。

按内容而非路径匹配，使"替换一个同名二进制"这一攻击失效。

### 8.5 裁决顺序

多个策略同时存在时顺序必须固定且可审计：

```text
1. POSIX capability / kcred 既有判定     （系统级特权，最先）
2. Agent Task 能力裁决                   （任务级授权）
3. cgroup device 等既有控制器策略         （资源类策略）
4. 文件系统自身的权限位检查               （最终兜底）
```

原则：**前序拒绝即短路**，每次拒绝都记录 provenance（INV-7）。

---

## 9. 与现有子系统的关系

| 子系统 | 关系 | 说明 |
|--------|------|------|
| `process/kprocess` | **扩展** | `Process` 增加非 `Option` 的 `Arc<dyn TaskAuthority>`（trait 在 kprocess，实现在 `process/kagent`）；这是唯一必须改的核心结构 |
| `process/kns` | 复用 | `TaskEnv` 持有 `Arc<NsProxy>`，不新增 namespace 类型 |
| `process/kcgroup` | 复用 | 资源域成员关系仍由 `kcgroup` 拥有 |
| `process/kcred` | **协作** | 能力正交（P7）；exec 判定与 `apply_exec` 合并 |
| `process/kidentity` | 复用 | 用 `TaskIdentityToken` 做 provenance 关联键 |
| `process/kexec` | **扩展** | 镜像安装前插入内容身份检查（§8.4） |
| `core/kseccomp` | 互补 | seccomp 过滤 syscall 形状，本文裁决对象；可同时启用 |
| `core/ktracing` | **部分复用** | 复用 tracepoint 发射机制，但它不能充当审计日志（§14） |
| `fs/kvfs` | **扩展** | 策略链 + `Path::permission` 检查 + `do_dentry_open` 兜底 |
| `net/knet` | **扩展** | connect/bind/sendto 检查点（§8.3） |
| `core/ksyscall` | **扩展** | `clone3` 扩展与权限 ABI（§7.1） |
| `core/kbpf` | 不复用 | 上下文过窄（设备号、sockaddr），无 verifier；见 §17 |
| `net/knet/netfilter` | 不可用 | 该目录是 `pub(crate)` 且 `#[expect(dead_code)]`（`net/knet/src/netfilter/mod.rs:10`），包路径上没有任何强制执行 |

**依赖方向**：`AgentTaskIdentity` 类型应放在 `process/` 下、与 `kprocess` 平级的
新 crate（形如 `process/kcred` 定义 `Cred`、由 `Thread` 仅以 `Arc<Cred>` 持有），
`kvfs`/`knet` 只依赖它的抽象接口而非实现。这是 P5 在依赖图上的要求，也符合
`AGENTS.md` 对 ownership 边界的规定。

**已落地**：`process/kagent`。`kprocess` 只定义 `TaskAuthority` trait 和默认的
`UnrestrictedAuthority`，fork、exec、connect、socket、setns、mmap 的钩子都经由
进程持有的这个对象调用；`kvfs` 的 `OpenAccessPolicy` 由 `kagent` 在启动时注册。

---

## 10. 安全模型

### 10.1 威胁

| 威胁 | 描述 |
|------|------|
| T1 恶意 agent | 主动尝试越权：读未授权路径、连外部地址、执行任意二进制 |
| T2 被攻陷 agent | 通过内存破坏或依赖投毒取得代码执行，行为同 T1 |
| T3 能力放大 | fork/exec 后获得比父任务更大的能力 |
| T4 自我解除 | 通过 unshare、setsid、double-fork、`CLONE_PARENT` 脱离约束 |
| T5 路径替换 | 授权后替换同名文件，使检查与使用指向不同对象（TOCTOU） |
| T6 审计篡改 | 修改或丢弃日志以掩盖行为 |
| T7 资源耗尽 | 绕过预算，使宿主失去可用性 |

### 10.2 不可绕过性论证

- **T1/T2**：裁决在 syscall 路径内，不依赖被约束方配合。
- **T3**：INV-2 在创建点求交。
- **T4**：INV-3 不提供解除入口；INV-10 关闭 `CLONE_PARENT` 越权。
- **T5**：检查对象是 inode 身份而非字符串（§8.2）。
- **T6**：provenance 由内核追加，写入者不是被审计者。
- **T7**：计量在内核（§5.3）。

### 10.3 明确无法防御的情况

诚实地列出，避免安全承诺被过度解读：

1. **混淆代理（confused deputy）**：域内进程可以请求一个**无域**服务
   （系统 D-Bus、特权守护进程）代它完成操作。内核无法区分"这个服务在为自己
   做事"和"在替某个任务做事"，除非 IPC 层传递调用者身份。这是用户态 broker
   的职责，也是 `x-agentos-rust-meetup.md` §5.4 typed intent 要解决的问题。
2. **侧信道**：执行时间、缓存占用、文件存在性差异都会泄露信息。本文不声称
   抵御侧信道；errno 选择只做"不放大泄露"。
3. **硬件与固件层**：设备 DMA、固件行为不在范围内。
4. **任务内的合法能力滥用**：被授权写 `/work` 就可以写满 `/work`。这是预算要
   解决的问题，不是能力模型要解决的问题。

### 10.4 已确认的实现陷阱

这些是评审时必须逐条确认的，均已在本仓库中找到现实依据：

| 陷阱 | 现实依据 | 防御 |
|------|----------|------|
| `clone_args` 属于外部 crate | `core/ksyscall/src/task/clone3.rs:16` 的 `use linux_raw_sys` | §7.1：改用私有 syscall |
| `size` 兼容路径 = 合法的未绑定入口 | `core/ksyscall/src/task/clone3.rs:46` 的 `min(size, …)` | §7.1：不提供无 `task_fd` 的模式 |
| 新字段忘记继承，子进程静默变成 `UNASSIGNED` | `rlimits` 就是如此：`ProcessResources::new`（`process/kprocess/src/process_runtime/mod.rs:301`）不复制父表 | P8：非 `Option` + 构造函数参数 |
| `CLONE_PARENT` 继承到祖父的身份 | `CloneFlags::PARENT` → `ForkParent::CallerParent`（`core/ksyscall/src/task/clone.rs:318`），再由 `fork_with_tree_parent` 取 `parent_relation`（`process/kprocess/src/process/tree.rs:235`） | INV-10：从创建者取源 |
| legacy `clone` 静默丢弃新 flag | `from_bits_truncate`（`core/ksyscall/src/task/clone.rs:521`） | §7.1：改用私有 syscall，无 flag 可丢 |
| 用 type-erased `Any` 槽存身份 | `tee_runtime_private`（`process/kprocess/src/process_runtime/mod.rs:133`）在 fork 置 `None`、exec 与 exit 清除 | 不用该槽。`TaskAuthority` 是 `Process` 上独立的非 `Option` 字段，fork 原样继承、不在 exec 重置表里；`Any` 只用于 `kagent` 取回具体类型 |
| exec 时被重置表清掉 | `reset_user_state_after_exec`（`process/kprocess/src/thread/core.rs:459`）、`apply_exec_update`（`process/kprocess/src/process/runtime_access.rs:886`） | 不加进这两张表，并加回归测试 |
| 按「条目相等」而不是「覆盖关系」求交 | `codex-cli 0.155.0` 在 2026-11-12 对「把 `./src` 汇总到 `./report.md` 并上传」这一意图申请了 `fs.write ./report.md`，而父授权是 `/work`；条目相等会把这次合法收窄整条丢掉（原型 `derive_child` 原实现即如此） | §7.2：`granted = { r ∈ requested | ∃ p ∈ parent, p ⊒ r }`，授予的是**更窄的** `r`，因此仍是 `⊆`；回归见 `uapps/agent-task-demo/src/cap.rs` 的 `a_real_agent_request_is_narrowed_not_rejected` |
| 用可替换槽存身份 | `NsProxy` 的 `RwLock` + 公开 `apply_setns`（`process/kprocess/src/process/runtime_access.rs:443`） | 无 setter，`Arc` 定值 |
| 用数字 id 做判定 | `process/kcred/src/namespace.rs:35`；TID 会被复用 | INV-9：`Arc::ptr_eq` |

### 10.5 与既有机制的分工

```text
seccomp      : 允许哪些 syscall 形状      （不看对象）
Agent Task   : 允许对哪些对象做什么        （看对象，不看 syscall 序号）
POSIX cap    : 系统级特权                 （全局，与任务无关）
namespace    : 可见性                     （看见什么）
resource dom : 资源归属与上限              （用多少）
```

五者正交，缺一不可。

---

## 11. 失败处理

### 11.1 错误映射

| 情形 | errno | 理由 |
|------|-------|------|
| 能力集不含该操作 | `EACCES` | 与文件权限位拒绝一致 |
| 对象存在性敏感 | `ENOENT` | 防止用 errno 探测未授权路径是否存在 |
| 预算耗尽 | `EDQUOT` | 与磁盘配额一致，可区分于权限问题 |
| 任务已终止 | `ESRCH` | 与进程不存在一致 |
| 机制未实现（分阶段期间） | `ENOSYS` | 遵循 §6.1 的"不得伪隔离"原则 |

### 11.2 原则

1. **保守拒绝**：无法确定时拒绝。
2. **不泄露结构**：errno 不得比必要信息更细。
3. **记录先于返回**：provenance 在错误返回前完成。
4. **幂等**：重复拒绝不改变状态。

---

## 12. 并发与生命周期

| 关注点 | 决定 |
|--------|------|
| `caps` 读写 | 创建后不可变；派生时构造新对象，读路径无需加锁 |
| `usage` 计数 | 原子递增，读侧容忍最终一致 |
| 取当前任务 | 走 `current()`：单条寄存器读（`arch/kcpu/src/*/current.rs`），然后 `current_user_thread().process()`；**不要**经由 `runtime_ref()`，后者取 `SpinNoIrq` + 两次原子操作，且进程变 zombie 后会返回 `NoSuchProcess` |
| 策略注册 | 启动期一次性完成；运行期只读，快照 + clone-out 再调用 |
| 回调内不得持锁 | 策略实现可能重入或睡眠；先取快照再调用 |
| 热路径 | `handle_syscall`（`core/ksyscall/src/dispatch.rs:86`）是内核最热的函数之一；绑定步骤必须是**无锁读**，不能取 `RwLock` |
| 分配失败的回滚 | 身份在 `finish_thread`（`process/kprocess/src/process_runtime/mod.rs:652`）之前挂上，沿用 `AttachedForkProcess` 的 `Drop` 回滚惯例 |
| 释放顺序 | 最后一个线程的收尾序列，紧邻 `exit_namespaces`（`posix/process/src/runtime.rs:616`） |

能力集查找应当是**编译期确定的类型分派 + 每类的小规模有序集合**，而不是
"遍历所有条目做字符串匹配"（对应 CG 规则"避免热路径上的随意原子操作与线性扫描"）。

---

## 13. 可观测性

`core/ktracing` 现状：`TRACE_RECORD_CAPACITY = 4096`、单条记录 64 字节
（`core/ktracing/src/lib.rs:27-28`），存于 `SpinNoIrq<VecDeque>`，仅通过
`/proc/tracing` 导出快照。**它是观测设施，不是审计设施**：有界、有损、
每次 open 各自持一份快照，且没有持久 sink。

因此分两层：

1. **事件发射**：复用 `ktracepoint::define_event_trace!` 在
   `core/ktracing/src/lib.rs:191` 旁定义 `agent` 子系统事件，字段包含
   `task_token`、`access`、`ts`。现有事件占用 24–40 字节，加两个 `u64` 仍在 64
   字节上限内。这样 `/proc/tracing/trace` 与
   `/proc/tracing/events/agent/<event>/` 自动可用，不需要新 ABI。
2. **持久 sink**：provenance 的"不可丢失"要求**必须**另建 sink（或至少明确
   接受有损语义）。在 sink 落地前，文档与演示都不得宣称"完整审计"。

另需每类拒绝一个计数器，避免拒绝风暴打爆日志（与
`docs/container-architecture.md` §13.4 一致）。

### 13.1 跨层 trace：研究物的表示形式

上面两层都是内核侧设施。但研究要回答的不是"有没有日志"，而是"同一次意图，在
约束前和约束后，哪一行会消失"。分层架构图不能失败，所以图不携带证据；能失败的
只有 trace。M0 原型因此定义了跨层 trace（`uapps/agent-task-demo/src/trace.rs`）：

```
#005 | runtime | at-00000001 | admit | read /src/README.md | ALLOW | cap=fs.read(/src)
 seq    layer      task        动词         主语           裁决        证据
```

`layer` 列是判据：同一裁决在用户态强制时记为 `runtime`，契约落到内核后记为
`kernel`。两份 trace 的 diff 度量的是**权威迁移**，不是文本差异。比对按
`（task, 动词, 主语, 裁决）` 匹配而非按行号，插入事件不会把后续行全算成差异；
结果分四类：一致、迁移（`~`）、仅前者（`-`）、仅后者（`+`）。

以 `;` 开头的注释行不参与比对。这条规则不是装饰：逃逸的结论恰恰是"此处无记录"，
注释让 trace 能表达缺失而不必伪造事件。

**它反过来约束内核实现**：`agent_fork`、exec 裁决、文件裁决都必须能发射
`task_token` 与裁决结果，否则 Phase 1 产不出 trace B。见 §15.4。

---

## 14. 分阶段实施

### Phase 0：契约与用户态基线（M0，约 1 周）

不修改内核，验证抽象是否成立：

- 本文档 + 能力/预算的机器可读 schema；
- 用户态 task 上下文、能力集与裁决器；
- 用现有 `kns` + `kcgroup` + `kseccomp` 组合"任务环境"；
- 构建与部署链路：静态 aarch64 程序 → 注入镜像 → guest 运行。

交付判据：同一份用户态二进制可在宿主机直接运行（快速迭代），也可在 guest 内
运行（真机演示）。已在本仓库验证：`rust-lld` + 自包含 musl 可产出静态 aarch64
ELF，无需 C 交叉工具链。

### Phase 1：内核对象与三个执行点（M1，约 2 周）

- `Process` 上的身份槽与继承（§7.2、§7.3）；
- `clone3` 扩展（§7.1）；
- 文件、网络、exec 三个检查点（§8.2–§8.4）；
- 拒绝记录（INV-7）；
- **预备改动**：策略单槽 → 有序策略链（§8.1），建议先单独提交。

交付判据：demo 三幕可复现（§15.3）。

### Phase 2：委托与 provenance sink

- 能力委托（`delegable`）；
- 持久 sink 与可回放；
- 预算五个计数项接入。

### Phase 3：事务边界

已开始，当前交付的是 eager memfs 暂存后端，而不是 overlayfs：

- `fs/transaction` 提供事务对象、状态机和后端契约；
- `fs/overlay` 提供 base/current 双 memfs 快照、逐文件发布和冲突检查回滚；
- `agent_ctl` 的 `TXN_CREATE`/`TXN_READ`/`TXN_CTL` 命令提供 create/read/ctl，txn fd 绑定 controller task id；
- 这仍不是跨读者原子、崩溃持久的事务。copy-up 和 ext4/JBD2 后端尚未完成。

---

## 15. 验证

### 15.1 单元测试

每个执行点覆盖：允许、拒绝、拒绝且有记录、未实现返回 `ENOSYS`。
能力求交覆盖：子集、超集（必须裁剪）、`delegable = false`、到期。

### 15.2 Guest 回归

沿用 `docs/ai/skills/test-harness` 流程，补充四类用例：

1. fork 后子进程尝试越权 → 拒绝，记录中 `parent` 正确；
2. `CLONE_PARENT` 派生后尝试越权 → 拒绝（INV-10）；
3. exec 未授权镜像 → 拒绝；exec 后身份与能力不变（§7.3 两张重置表的回归）；
4. 父任务终止后子任务派生 → 拒绝（INV-5）。

### 15.3 演示剧本（三幕）

| 幕 | 动作 | 期望 |
|----|------|------|
| 1 正常 | 任务读 `/src`、写 `/work`、连授权地址 | 全部成功，provenance 显示因果链 |
| 2 越界 | 任务读 `/etc/shadow` | 拒绝，终端出现带 task 标识的拒绝记录 |
| 3 逃逸 | 任务 fork 子进程 → double-fork → 子进程再试 | **仍然拒绝**，记录里能看到派生链 |

第三幕是全篇的验收核心：它通过，机制成立；它失败，其他都不用谈。

> 事务回滚（第四幕）属于 Phase 3。当前演示使用 eager memfs 暂存，不是 overlayfs；
> 任何"回滚"展示都必须说明这一层及逐文件恢复边界，不能暗示持久原子事务。


### 15.4 trace 收敛判据

`uapps/agent-task-demo --diff` 给出可执行的验收标准：

- **今天**：`trace-a.txt`（用户态实测）对 `trace-b.txt`（投影）为
  `same=3 moved=6 only_first=1 only_second=2` —— 六次裁决全在用户态，逃逸只留下
  一行"我启动了子进程"。
- **Phase 1 完成时**：把 `trace-b.txt` 换成内核实测产出的同一份 trace，diff 应为
  `moved=0 only_first=0 only_second=0`，退出码 0。

判据的价值在于它无法被话术绕过：只要还有一次裁决记在 `runtime` 层，`moved`
就不会归零。投影文件在 §16 原型中标注为 PROJECTED，不得当作实测结果引用。

### 15.5 对照组：Linux 用户态强制的实测上限

"必须由内核强制"这个主张很容易被反驳：Linux 已经有 seccomp、Landlock、
namespace。因此我们写了一个**尽力而为**的 supervisor（`seccomp user-notif`
标准形态：子进程装载 `SECCOMP_RET_USER_NOTIF` 过滤器并把 listener 交给父进程，
父进程读子进程内存拿路径、`realpath` 后裁决），然后用三组对抗输入打它。

代码与日志在仓库之外的工作区：`experiments/linux-enforcement-baseline/`。

| 用例 | 机制 | 实测结果 | 性质 |
|---|---|---|---|
| A | 过滤器只列 `openat`，程序改用 `openat2` | 逃逸；42 条通知中**提到该文件的记录为 0** | 可修，但无界 |
| B | 检查后 `CONTINUE`，另一进程用 `rename(2)` 切换符号链接 | 20000 次尝试：拒绝 8714，**允许的 11286 次里 5204 次落在 secret 上（≈46%）** | 结构性 |
| C | 双 fork 后父进程退出，孙进程 reparent 到 pid 1 | 默认拒绝 → 误杀；默认放行 → **直接读到 secret** | 结构性 |

三条失败的性质**不同**，混为一谈会毁掉整篇文档的可信度：

- **A 是配置缺口。** 把 `openat2` 加进列表即可修复。但这类修复没有终点：
  `open/openat/openat2/creat/open_by_handle_at`，以及未来每一个新 syscall。
  漏一个不是"这次没管住"，而是该路径上**全部策略同时失效**（BPF 默认动作是
  `ALLOW`）。它真正说明的是：seccomp 看到的是 syscall 的**形状**，不是操作的
  **语义**。
- **B 是接口性质。** `SECCOMP_USER_NOTIF_FLAG_CONTINUE` 的检查与使用不原子，
  seccomp(2) 手册页明确写着不要对带路径参数的系统调用使用它。46% 是这句话的
  量化版本。正确替代是 `NOTIF_ADDFD`（supervisor 自己 open 后注入 fd），但那要求
  supervisor 复现内核的路径解析语义，且反查子进程 dirfd 仍有窗口。**本实验未实现
  ADDFD**，所以 B 的准确结论是"CONTINUE 路线实测失败"，不是"所有路线都失败"。
- **C 是接口性质。** 通知永远不返回 `fork`/`clone` 的结果，supervisor 只能事后扫
  `/proc` 猜 ppid；父进程一死，`ppid=1`，猜不出来。缓解手段是给每个任务一个
  PID namespace + subreaper —— 但这一步恰恰是**用 namespace 充当"任务对象"**，
  等于承认 Linux 缺的正是这个东西。

因此 §3.1 的主张应准确表述为：**Linux 能做强制的部分很多，缺的是一个跨进程、
可撤销、带派生链与预算的任务对象。** 没有它，"父任务终止后不得再派生"（INV-5）
无法表达，路径级裁决只能在"可能被 race"和"再套一层 namespace"之间二选一。

---

## 16. 已交付的 M0 原型

`uapps/agent-task-demo/` 是本文的可执行对照物。下列文件名均相对于
`uapps/agent-task-demo/src/`：

- `cap.rs`：能力代数（结构比较、求交、逐组件路径前缀、按内容匹配 exec）；
- `task.rs`：task 对象与**协作式**裁决层；
- `audit.rs`：追加式 provenance 与单调序号；
- `trace.rs`：跨层 trace 的渲染、解析与 diff（§13.1）；
- `request.rs`：能力申请文件的解析（两段式、无策略语言），以及把解析结果交给
  同一份 `derive_child` 裁决的入口；
- `main.rs`：`[0]`–`[4]` 五段输出（契约 / 放行 / 拒绝 / 逃逸 / 结论）+
  `--self-check`（16 项）、`--trace`、`--trace=projected`、`--diff a b`、
  `--request <file>`；
- `traces/trace-a.txt` 实测、`traces/trace-b.txt` 投影（§15.4）；
- `experiments/codex-request.{txt,reply.json,adjudication.txt}`：`codex-cli
  0.155.0` 对真实意图产出的申请，及其裁决结果（`granted=3 dropped=1`）。

它刻意在用户态实现裁决，然后在第 3 幕**演示这套裁决被一个子进程绕过**。这个
"自我否证"是原型的目的：把 §3.1 的论证变成可复现的证据，而不是主张。

注：原型的文件范围用路径前缀，内核契约用 `(mount, inode)`（§8.2）。这个差异在
原型里显式标注，不隐藏。

---

## 17. 已拒绝的替代方案

| 方案 | 拒绝理由 |
|------|----------|
| 用 cgroup v2 BPF 程序表达能力策略 | 程序上下文过窄（设备号、sockaddr、cgroup 身份），拿不到 inode 级信息与任务派生链；`core/kbpf` 没有 verifier |
| 用 seccomp 表达授权 | 只看 syscall 序号与参数**形状**，无法在路径解析完成后判定对象 |
| 用 AppArmor 式路径字符串策略 | TOCTOU 与 bind mount 绕过（§8.2） |
| 用环境变量 / pid 文件传身份 | 可伪造、可丢失 |
| 把 Agent Task 合并进 cgroup 对象 | 职责混淆；`docs/container-architecture.md` 已确立"隔离、资源、安全正交" |
| 用 rlimit 代替任务预算 | 进程级、不能跨进程聚合；且 rlimits 在本内核 fork 时根本不继承 |
| 用 `netfilter` 做网络策略 | 该子系统是死代码（`net/knet/src/netfilter/mod.rs:10` 的 `#[expect(dead_code)]`），包路径上无强制执行 |
| 新增 `kagent` 大而全 crate | 违反 `AGENTS.md` ownership 边界：应按"数据、状态、不变量、生命周期"聚合 |
| 扩展 `clone3` 增加 `agent_task_fd` | `clone_args` 属外部 crate `linux_raw_sys`（§7.1）；`size` 兼容路径留下合法的未绑定入口；flag 矩阵组合非法 |
| 给 legacy `clone` 加 flag | `from_bits_truncate` 静默丢弃未知位（§7.1） |
| 用数字 id 做授权判定 | `process/kcred/src/namespace.rs:35`；TID 复用与 exec 迁移 |

---

## 18. 开放问题

1. **能力集的表达力边界**：`FsScope` 用子树是否足够？是否需要"仅这些 inode"
   的白名单形式？过早泛化会让实现无法收敛。
2. **事后绑定**是否需要一个受限版本（仅特权调用者、且产生记录）？
   §7.1 暂时拒绝，但真实运维可能需要接管已运行的进程。
3. **与 TEE 的关系**：仓库有 `tee/` 子系统。任务的能力集能否被远程证明？
   这可能是相对 Linux 的真实差异点，但 Phase 1 不应触碰。
4. **`AgentTaskIdentity` 的 id 是否要 namespace 化**？若需要，会与
   `process/kidentity` 的 PID namespace 设计耦合。
5. **provenance 的持久化与隐私**：全量记录会包含敏感路径。谁有权读、保留多久、
   能否被任务自己读？
6. **未知 sysno 与 seccomp 的顺序**：当前未知号在 seccomp **之前**返回 `ENOSYS`
   （`core/ksyscall/src/dispatch.rs:94-98`），而 Linux 先过 seccomp 再查表。私有
   syscall 走的是"先 seccomp"的分支，于是两种顺序会共存；是否统一为 Linux 的
   顺序？这是一个独立、可单独验证的行为差异。
7. **策略链的注册顺序是否该由 Kconfig 固定**，而不是初始化顺序决定？
   初始化顺序会随链接顺序变化，可能让"谁先拒绝"不可复现。

---

## 19. 与 X-AgentOS 设计文档的对应关系

本文只落实该文档中**必须进入内核**的部分：

| meetup 文档 | 本文对应 | 归属 |
|-------------|----------|------|
| §5.1 Agent Task | §5.1、§7 | 内核 |
| §5.2 Agent Identity | §5.1 `origin`、§18 第 3 条 | 内核（身份）+ 用户态（证明） |
| §5.3 Capability-based Execution | §5.2、§8 | 内核 |
| §5.4 Typed System Intent | 不入内核 | 用户态 broker |
| §5.5 Resource Governance | §5.3、§9 | 内核计量 + 用户态配额 |
| §5.6 Transaction & Undo | Phase 3，eager memfs 原型 | 部分实现；copy-up/持久提交暂缺 |
| §5.7 Provenance & Audit | §5.4、§13 | 内核追加 + 用户态 sink |
| §7 Compositor | 不入内核 | 用户态 Wayland |

这张表本身就是范围控制的工具：**任何不在此表"内核"列的功能，都不应出现在
内核 patch 里**。
