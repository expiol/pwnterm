# PwnTerm 完整 Issue 列表（长期行动 Harness）

> 依据：[PLAN-COMPLETE.md](PLAN-COMPLETE.md)、[PLAN-LONG-HORIZON-HARNESS.md](PLAN-LONG-HORIZON-HARNESS.md)、[PLAN-PROMPT-REFUSAL-EVAL.md](PLAN-PROMPT-REFUSAL-EVAL.md)，以 v1.2.1 代码审计为基线。
> 本文件只定义设计与验收，不含实现代码。每个 issue 应可独立验收；大 issue 可继续拆子 issue。
> **已确认的设计前提**：不做向后兼容；可改 DB schema、工具 schema、`Goal`/`ScopePolicy` 语义；先完成 A 的完整可运行内核（事件日志/checkpoint/resume + PTY + RoE v1 + evidence/criteria/attack-path），随后 C 的世界模型/报告/攻击路径，**拒答校准最后**；RoE 由 operator 结构化填写/确认，模型可以提议但需 operator 允许；**不设永久硬禁**（DoS/破坏性也默认拒绝，但 operator 可在 RoE 中显式允许并审批）；PTY/平台差异封装在内部 adapter 后；证据复核先做 `verify-bundle`，签名后续。
> 代码基线：`v1.2.1`（tag `v1.2.1`, commit `3ae0ece`）。开发分支：`v1.3.0-dev`。

## 如何阅读

每个 issue 含：**ID / 标题 / Milestone / Priority / Depends on / Code areas / 目标 / 范围 / 验收 / 测试与证据**。
- **Milestone** 是建议实施顺序，不代表缩减目标；所有 issue 属于完整设计。
- **Priority**：P0 = 完整内核必须；P1 = 完整行动能力必须；P2 = 规模化/增强。
- **Depends on** 只列硬依赖；未列的 issue 可以在有接口约定时并行。
- 通用 Definition of Done 见文末 §7；安全/越权/注入/恢复类 issue 的测试必须进 CI 门禁。

## Milestone 总览

| Milestone | 主题 | Issue |
| --- | --- | --- |
| **M1** | 完整可运行内核（A 纵向闭环 + C 世界模型/攻击路径） | CORE-01..07、SESS-01..07、ROE-01..07、EVID-01..07、WLD-01..05 |
| **M2** | 世界模型/注入边界/审计/长期记忆 | TRUST-01..05、CTX-01..05、AUD-01..05 |
| **M3** | 多 worker/daemon/Hub/规模 | SCHED-01..05 |
| **M4** | 拒答校准/模型 Profile（最后） | REF-01..05 |
| **贯穿** | 文档、回归、迁移、安全评审 | REL-01..04 |

> A（持久化/恢复、PTY 会话、RoE、证据）与 C（世界模型/报告/攻击路径）在 M1 合并成完整闭环：没有攻击路径/证据就谈不上"可恢复内核"的验收；没有 RoE/证据，世界图只是展示层。
> 完整的长期行动能力还包括 M2/M3；拒答校准 M4 最后做。

---

# EPIC CORE — 持久化执行内核

### CORE-01 — v1.3 数据模型与迁移：运行、事件、检查点、租约、会话、RoE、目标/证据
**Milestone**: M1 · **Priority**: P0 · **Depends on**: —  
**Code areas**: `internal/platform/schema.go`、`store.go`、`types.go`、新 platform 文件；`docs/ARCHITECTURE.md`  
**目标**: 一次建立完整持久化世界模型/执行内核的数据基础，不再为 v1.2.1 兼容让步。  
**范围**
- 新表：`runs`、`run_events`、`run_checkpoints`、`leases`、`sessions`、`session_chunks`、`listeners`、`roe_versions`、`objectives`、`criteria`、`evidence_links`、`evidence_verifications`、`attempts`、`cleanup_items`、`detection_signals`、`memory_notes`（字段见 PLAN-COMPLETE §4）。
- 扩展现有：`assets`（service/protocol/version/banner/tls/confidence/source evidence）、`evidence`（run/source_tool/host/captured_at/trust/verification_status/verifier_run_id/redaction/artifact_id）；`graph_edges` 使用扩展后的 typed relations。
- 所有跨表引用/索引/级联删除、时间统一 UTC 毫秒；迁移可重复执行；schema 文档同步。旧数据不要求保留；允许重建/丢弃旧任务表。
- 提供 Store 基础方法（类型明确、事务、错误语义如 ErrNotFound）与 migration tests。  
**验收**
- [ ] 全新 DB 初始化成功；重复 open 幂等；表/索引/外键符合 schema 文档。
- [ ] 所有新表有 CRUD/列表/事务单测；无 SQL 注入（参数化）；时间戳 round-trip 正确。
- [ ] 每条新表在 `docs/ARCHITECTURE.md` 有领域说明与关系图。  
**测试与证据**: `go test ./internal/platform`；migration/schema 测试；`docs/ARCHITECTURE.md` 更新。

### CORE-02 — 事件溯源 Session Log 与 Surface 投影
**Milestone**: M1 · **Priority**: P0 · **Depends on**: CORE-01  
**Code areas**: `internal/platform`（run_events/surface）、`internal/query/engine.go`、`internal/query/trace.go`、新 `internal/query/events.go`  
**目标**: 建立"完整事实追加到事件日志，模型可见内容由 Surface 派生"的可重放逻辑（参考 DSH/Pi 的 session 研究）。  
**范围**
- 定义事件 envelope：`run_id, seq, type, time, trust, tool, input_hash, result_refs, world_rev, decision_context, data`；至少覆盖 `run_started`、`user_message`、`assistant_message`、`tool_call`(intent)、`tool_result`、`request_header`、`compaction_start/summary/end`、`checkpoint`、`run_finished`、`policy_decision`、`refusal`（拒答事件字段预留）。
- 定义由事件日志 + checkpoint 折叠出 `EngineState`/模型消息的 Surface 规则；不把未进入模型的内容标为 surface；压缩只改 surface，不删原始事实。
- 保证每条实际进入请求的 system/tools/server messages 有 `request_header` 指纹与可重建记录；避免在日志中落完整 prompt/secret（只落 hash/ref）。  
**验收**
- [ ] 给定事件日志 + checkpoint，可重建与中断前一致的模型可见消息序列（含 tool use/result 配对）。
- [ ] 事件 seq 严格连续；重放/重建有单测；旧事件未知类型可跳过或报错策略明确。
- [ ] 清理/压缩事件有开始/结束标记，失败不会留下半截 surface。  
**测试与证据**: `internal/query` 事件/Surface 单测；日志重建 snapshot 对比；trace 指纹。

### CORE-03 — Checkpoint 持久化：时机、完整性、大小与保留
**Milestone**: M1 · **Priority**: P0 · **Depends on**: CORE-01、CORE-02  
**Code areas**: `internal/query/engine.go`、`internal/query/compaction.go`、`internal/platform`（run_checkpoints）  
**目标**: 每个可恢复点都能保存 EngineState（消息、usage、compaction 计数、文件状态等），并防止损坏/膨胀的 checkpoint 破坏恢复。  
**范围**
- 在 EngineState 边界（用户消息后、assistant 最终/工具前 safe point、工具结果写回后、压缩开始/结束后、待审批/恢复切换）保存 checkpoint；定义"可 resume safe point"：若最后一条 assistant 带 tool_use 且无 result，不得把该状态当成可自动继续的 checkpoint（另记 pending action intent）。
- checkpoint 包含 state（EngineState/消息）、world_rev、pending actions、budget usage、prompt prefix hash、summary（可空）；体积上限（默认如 2 MiB，可配置）与超限处理策略。
- 自动/手动保留策略（最近 N 个 + 里程碑 checkpoint）；损坏/超大 checkpoint 回退到上一个有效 checkpoint；不把压缩摘要写成不可恢复大对象（Codex #24191 教训）。
- `run.checkpoint_id/seq` 与 `run_checkpoints` 原子一致。  
**验收**
- [ ] 每个 safe point 生成 checkpoint；`run_checkpoint` 查询能还原 EngineState。
- [ ] 模拟超大/截断/损坏 checkpoint：恢复回退到上一个有效 checkpoint 且明确告警，不静默丢状态。
- [ ] checkpoint 大小/保留策略有单测；不包含明文 API key/secret（hash/ref 替代）。  
**测试与证据**: checkpoint round-trip、size cap、corrupt fallback、retention 单测；trace 事件对应。

### CORE-04 — Write-ahead intent、幂等键与 at-most-once 副作用语义
**Milestone**: M1 · **Priority**: P0 · **Depends on**: CORE-01、CORE-02  
**Code areas**: `internal/query/engine.go`、`internal/tools` 执行包装、`run_events`、`internal/types`  
**目标**: 崩溃后不重复执行有副作用的动作；明确"未开始/结果未知/已完成"。  
**范围**
- 工具调用前写 `tool_call` intent（工具名、参数 hash、idempotency key、trust、target/technique）；执行后写 `tool_result`（结果 ref/artifact hash、状态）。工具需声明能力：`read_only` / `idempotent` / `side_effect`。
- 崩溃恢复：只对已确认结果的动作继续；`side_effect` 且有 intent 无 result → 标 `unknown`，默认不自动重放，向 operator/模型提示需核对；只读/idempotent 可按策略安全重试。
- 幂等 key 在 HTTP/写文件/凭据/建会话等层尽量透传；重复请求去重/结果复用（HTTP 工具优先，其他工具可通过操作日志核对）。
- 写清理候选（cleanup_items）与 attempt 记录挂接点。  
**验收**
- [ ] 每个工具调用在日志中先 intent 后 result；崩溃注入后不会自动重放非幂等副作用。
- [ ] 只读工具可重试；unknown 状态在 resume/UI/exports 中可见。
- [ ] 幂等测试：同一 idempotency key 重复触发不产生重复副作用。  
**测试与证据**: 工具分类单测、崩溃模拟、重复调用计数断言。

### CORE-05 — Lease、心跳、run 生命周期与所有权
**Milestone**: M1 · **Priority**: P0 · **Depends on**: CORE-01  
**Code areas**: `internal/platform`（leases/runs）、`internal/cli/app.go`、`internal/orchestrator/scheduler.go`、`internal/daemon` 预留  
**目标**: 一个任务/运行同一时刻只有一个有效 owner；崩溃/退出可回收，为后续多 worker 做语义准备。  
**范围**
- `AcquireLease/RenewLease/ReleaseLease`（resource：run/task/target/session），TTL + heartbeat；公平/过期回收；同 owner 幂等续约。
- Run 状态机：`running / completed / failed / interrupted / needs_operator`；启动创建 run，正常结束/错误/中断更新状态、ended_at、error；`run_started`/`run_finished` 事件。
- `--resume` 获取 lease；同 task 的并发 run 策略（默认拒绝或排队，可配置）；run/target 级锁，防同目标并发写入冲突（世界图 CAS/world_rev）。  
**验收**
- [ ] 两进程同时抢同一 resource 只有一个成功；过期 lease 可接管；同 owner 续约正常。
- [ ] 进程异常退出后 lease 过期/心跳停止可被识别；不会两个 active run 同时写同一 task。
- [ ] run 状态/ended_at/error 与事件/退出码一致。  
**测试与证据**: lease 并发测试、fake clock、run 状态机测试。

### CORE-06 — 恢复端到端：Engine Continue、CLI/Power/TUI 入口、run 列表/状态
**Milestone**: M1 · **Priority**: P0 · **Depends on**: CORE-03、CORE-04、CORE-05  
**Code areas**: `internal/query/engine.go`、`cmd/pwnterm/main.go`、`internal/cli/app.go`、`internal/cli/slash.go`、`internal/cli/tui.go`、新 `run`/`resume` 命令  
**目标**: 用户真正能从崩溃/关闭中继续：`pwnterm resume <run-id>`（或 `--resume`）恢复最新有效 checkpoint，自动继续未完成 run，且不丢证据/状态。  
**范围**
- 新 CLI 入口：`pwnterm runs`（列表/查看）、`pwnterm resume <run-id|--last>`；`--resume` 兼容 TUI/print；TUI `/runs`、`/resume` 展示状态/最近 checkpoint。
- Engine 新增 `Continue(ctx)`（不追加新 user message，从现有 surface 恢复循环）；Resume 构造：加载 run → task/session/ROE → 最新有效 checkpoint → ImportState → 若 `running` 自动继续，若 `completed` 进入交互/不自动发请求；恢复时发 `resumed` 系统事件（含 checkpoint seq/恢复提示）。
- Resume 提示语义：已完成/未完成/unknown 动作/待审批/活跃 session/当前目标/criteria 摘要；保留原 run ID/session ID（不创建新会话掩盖历史）。
- Print 模式退出码/JSON 输出一致；`--resume` 与 `-p`、`--task` 组合规则明确（同一个 run 不重复绑定 task）。  
**验收**
- [ ] `kill -9` 后 `resume` 可继续并保留既有证据/criteria/session 引用；不重复完成已成功动作。
- [ ] 已完成的 run 不会因 resume 自动再次调用模型；`--resume` 缺 run/损坏时报明确错误。
- [ ] TUI/CLI `runs` 能看到状态、checkpoint、时间、model、task；`resume` 有测试。  
**测试与证据**: 集成测试 + 手动 CLI 演示；`--json` 输出断言。

### CORE-07 — 故障注入与恢复等价性测试套件
**Milestone**: M1 · **Priority**: P0 · **Depends on**: CORE-06  
**Code areas**: `internal/query`、`internal/cli`、`scripts/eval`、测试 helper  
**目标**: 用可重复的故障注入证明"中断后恢复不丢进度/不重复副作用/状态可解释"。  
**范围**
- 测试注入点：模型调用前/后、工具 intent 后/result 前、checkpoint 写入前后、压缩中、审批等待、session 输出中、lease 过期。
- 测试语义：进程级（子进程 kill -9）与进程内（context cancel/error injection）两套；对比中断前 state 与恢复后证据/criteria/attempt/session/cleanup。
- 断言：无重复副作用（mock server 计数）、无丢失已提交证据、unknown 动作不自动重放、恢复后的模型消息/tool 配对合法、checkpoint/lease 自洽。
- 可作为 CI 门禁/发布门禁；生成故障注入报告 artifact。  
**验收**
- [ ] 上述注入点全部有自动化测试或脚本，并在 CI 绿色运行。
- [ ] 每个故障点有预期状态与通过/失败断言；报告可追溯。
- [ ] 人为破坏 checkpoint/事件日志能被检测并安全失败（不静默损坏世界图）。  
**测试与证据**: 测试矩阵 + artifact 报告；`docs/EVAL.md` 记录。

---

# EPIC SESS — PTY / tmux / 长期会话 / 异步回连

### SESS-01 — 内部 `SessionBackend` 抽象与 pipe/PTY 适配层
**Milestone**: M1 · **Priority**: P0 · **Depends on**: CORE-01  
**Code areas**: `internal/runtime/session_manager.go`、新 `internal/runtime/backend*`、`session_backend_*`  
**目标**: 不让工具/CLI/engine 直接接触 pty/tmux/系统 API；所有平台差异封装在内部 adapter 后，方便适配 macOS/Linux/Windows/容器。  
**范围**
- 定义接口：`Open(OpenOptions) -> SessionHandle`、`Send(input)`、`Read(cursor/wait/limit)`、`Resize(rows,cols)`、`Close`、`Reconcile`、`Capabilities()`；错误模型（exited/dead/denied）。
- 实现 `pipe` adapter（快路径）与 `pty` adapter（内部使用 Go PTY 库；不暴露其类型到上层）；能力探测（PTY 可用性、tmux、平台）。
- 输出抽象：raw bytes + sha256 + ANSI/OSC-stripped text + 结构化事件；上层只依赖统一事件/读取类型。  
**验收**
- [ ] tools/CLI/query 不直接 import 平台 PTY/tmux 库；仅在 adapter 包内。
- [ ] 同一接口在 pipe/pty 下行为一致（读取/状态/关闭）；fake backend 可驱动单测。
- [ ] 平台能力探测失败时给出明确降级。  
**测试与证据**: adapter 单测、fake backend、`go list -deps`/grep 禁止上层直接依赖检查。

### SESS-02 — PTY 交互会话：输入、读取、resize、信号与退出
**Milestone**: M1 · **Priority**: P0 · **Depends on**: SESS-01  
**Code areas**: `internal/runtime/*pty*`、`internal/tools/workbench_tools.go`（session 工具）  
**目标**: ssh、nc、交互式 shell、gdb、msfconsole 等能通过真实 PTY 稳定运行。  
**范围**
- PTY 分配、TERM/窗口大小、stdin/stdout/stderr、SIGWINCH resize、Ctrl-C/Ctrl-D 等控制字符透传、exit status。
- 非阻塞读取/等待 quiescence；超时/取消/关闭语义；避免死锁/goroutine 泄漏；输出缓冲上限与背压。
- 平台支持矩阵：macOS/Linux 完整；Windows 走 pipe/ConPTY 降级策略（接口一致）。  
**验收**
- [ ] 交互式 `bash` 能读 prompt、执行多条命令、退出；`nc`/ssh 场景可交互；resize 生效（至少能观察到窗口变化/无报错）。
- [ ] 超时/取消/子进程退出/关闭均不泄漏 goroutine/进程；大输出不 OOM。
- [ ] 无 PTY 平台降级不崩溃并提示。  
**测试与证据**: PTY 集成测试（本地临时进程/容器）、goroutine/进程清理断言。

### SESS-03 — tmux 适配器：跨 CLI 进程存活、reattach 与对账
**Milestone**: M1 · **Priority**: P1 · **Depends on**: SESS-01、SESS-02  
**Code areas**: `internal/runtime/*tmux*`、`internal/cli/app.go`（启动时 reconcile）  
**目标**: 需要 CLI 关闭/重启后仍保留的交互会话可通过 tmux 存活，并在启动时恢复；没有 tmux 时无缝用 PTY。  
**范围**
- tmux 探测/版本检查；session 命名 `pwnterm-<task>-<run>-<id>`；隔离 socket/权限；创建/attach/发送/捕获屏幕/关闭；控制模式或等价实现。
- 启动 reconcile：列出 tmux sessions，匹配 `sessions` 表，恢复/标记 dead；不杀未知 session；孤儿策略可配置。
- 安全：tmux 会话归属 task/run；socket 权限；清理记录；与 RoE/审批集成。
- 无 tmux 环境明确 fallback 且不伪装支持。  
**验收**
- [ ] 安装 tmux 时：CLI `kill -9`/重启后可 attach/继续同一会话；`session_list` 显示存活。
- [ ] 无 tmux 时 PTY 正常工作；tmux 失败/版本不兼容有降级和告警。
- [ ] 孤儿/过期 session 清理策略有测试；跨 task 不可见。  
**测试与证据**: tmux 有/无两路径集成测试；`SESS` 文档说明。

### SESS-04 — 会话注册表、原始/清洗 transcript、chunk/cursor 与重启对账
**Milestone**: M1 · **Priority**: P0 · **Depends on**: CORE-01、SESS-01  
**Code areas**: `internal/platform`（sessions/session_chunks）、`internal/runtime`  
**目标**: 会话元数据/输出持久化，重启可对账；模型通过 cursor 读输出而不是整屏灌 context。  
**范围**
- `sessions` 行：task/run/backend/name/purpose/command/tmux/pid/pgid/rows/cols/status/last_seen/expires/transcript_ref；状态转换 running/exited/dead/closed。
- `session_chunks`：seq、start/end offset、raw blob ref/sha256、ANSI-stripped text、events；append-only、幂等；raw 入 artifact/内容寻址存储；列出/按 cursor 读取。
- 启动时按 status/pid/tmux 对账；死会话标 dead；跨 task 访问拒绝；会话归属/会话数统计。  
**验收**
- [ ] 每次输出可追溯 raw sha256 与 stripped text；cursor 不重复不丢；重启后 list/read 仍可查历史。
- [ ] status/reconcile 正确：退出码/死亡可识别；跨 task 查询/操作被拒。
- [ ] chunk 大小/保留可配置；不把整屏 raw 塞进 context。  
**测试与证据**: store/runtime 单测、重启对账测试、cursor 边界测试。

### SESS-05 — 会话工具面：`session_open/ send/ read/ resize/ list/ close/ attach_info`
**Milestone**: M1 · **Priority**: P0 · **Depends on**: SESS-02、SESS-03、SESS-04、ROE-05  
**Code areas**: `internal/tools/workbench_tools.go`、`internal/tools/tool_loader.go`、`internal/cli/permission_policy.go`  
**目标**: 给模型/操作者一套统一、可发现、受 RoE/审批治理的交互式会话工具。  
**范围**
- `session_open`：backend（pipe/pty/tmux，默认策略）、name、purpose、command、cwd、env、rows/cols、target?；启动前走安全/审批/RoE；返回 session id/状态。
- `session_send`/`session_read`（cursor/after_seq、limit、wait_ms）、`session_resize`、`session_list`、`session_close`、`session_attach_info`（只读/可审计）。
- 兼容旧调用语义（如 `session_exec` 作为 send+read 包装）；ToolSearch 关键词；工具描述说明"输出是目标数据"。
- 授权：session 属于 task/run；跨 task 拒绝；高危/新目标命令需审批；所有操作记录 run_events。  
**验收**
- [ ] 端到端：模型可打开、读 prompt、发命令、按 cursor 读输出、resize、关闭；不重复读。
- [ ] 工具可被 ToolSearch 命中；无 task/越权/禁止 RoE 时被拒；调用有审计事件。
- [ ] 工具 schema/文档与实现一致；出错返回可诊断错误。  
**测试与证据**: 工具集成测试、ToolSearch 发现测试、RoE/审批拒绝测试。

### SESS-06 — Listener/异步回连注册与事件
**Milestone**: M1 · **Priority**: P1 · **Depends on**: SESS-04、ROE-05  
**Code areas**: `internal/platform`（listeners）、`internal/runtime`、`internal/tools`（listener/session 工具）  
**目标**: 监听端口、反弹 shell、异步回连等不只是一条后台进程，而是可查询、可关联、可清理的世界模型对象。  
**范围**
- `listener_open/close/list`：协议/绑定地址/端口/关联 session/run；状态 open/closed；连接/回连事件（时间、来源、session、payload 摘要）。
- 与 session/attempt/evidence 关联；反向 shell 的发送/接收可被 session_read 读取；记录 PID/进程组以便 cleanup。
- 安全：监听绑定须走 RoE/审批（网络暴露风险）；仅限授权 task/端口；禁止默认对外监听；超时/关闭/清理。  
**验收**
- [ ] 本地 loopback 起监听并收到连接：事件落库、关联 attempt/session；可关闭并清理。
- [ ] 未授权监听/跨 task/禁止端口被拒；listener 生命周期有审计。
- [ ] `listener_list` 可查 open/closed 与连接摘要。  
**测试与证据**: loopback 集成测试、RoE 拒绝测试、清理测试。

### SESS-07 — 会话生命周期治理、配额、孤儿清理、人工接管与持久后台任务
**Milestone**: M1 · **Priority**: P1 · **Depends on**: SESS-03、SESS-04、CORE-05  
**Code areas**: `internal/runtime`、`internal/cli/background_tasks.go`、`internal/tasks/*`、`internal/cli/app.go`  
**目标**: 长时间/多会话/多后台任务不会失控；操作者可接管；进程/任务重启可恢复与清理。  
**范围**
- 会话配额（每 task/run/全局）、idle 超时、最大生命周期、过期策略；PID/PGID 追踪、孤儿清理（不杀未知进程，先标记/需审批）。
- operator attach/takeover（TUI/显式审批），接管期间模型输入限制；会话结束/清理写 cleanup_items。
- 后台任务持久化：`tasks.Manager` 注册表/日志/状态入 DB；进程崩溃后标 unknown/可恢复；`TaskList/Get/Kill` 跨重启；孤儿 worker 清理；日志/证据范围。
- 后台任务与 run/resume 关系：恢复后不重复启动、不丢失已产出结果；与 core intent 幂等一致。  
**验收**
- [ ] 达到配额/超时/关闭后资源被正确释放；孤儿/异常退出可识别；人工接管/归还可用。
- [ ] 后台 Bash/Agent 任务重启后可见、可查询、可 kill/清理；不重复启动已完成任务。
- [ ] 跨 task 不可见；清理项入库。  
**测试与证据**: 配额/超时/孤儿测试、后台任务重启测试。

---

# EPIC ROE — 交战规则与策略执行

### ROE-01 — RoE 数据模型、默认模板、版本/hash 与最新策略加载
**Milestone**: M1 · **Priority**: P0 · **Depends on**: CORE-01  
**Code areas**: `internal/platform/roe.go`、`roe_versions`、`GetTask`/`Task.ScopePolicy`、`docs/ARCHITECTURE.md`  
**目标**: 结构化、版本化、可审计的 RoE 是执行层约束的唯一来源。  
**范围**
- 结构：`authorization`（engagementId/authorizedBy/authorizedAt/expiresAt/emergencyStop/contact）、`targets`（include/exclude/ports/forbidden systems/forbidden targets）、`timeWindows`（days/start/end/timezone，支持跨午夜）、`techniques`（allow/deny，**无永久 hardDeny**）、`dataHandling`（redact/exfilLimit/retentionDays）、`approvals`（destructive/payload/scopeChange）。
- 默认模板：允许被动侦察/低噪声主动扫描/认证测试/受控 PoC；默认拒绝钓鱼、物理、社工、DoS、持久化、破坏性、批量外传、凭据喷洒、横向移动；**operator 显式允许可开启任意手法（包括 DoS/破坏性），但须审批与审计**。
- 草稿/生效/历史版本：每次修改生成不可变 `roe_versions`（version/hash/author/created_at）；task 读取最新生效版本；过期/未授权默认 fail-closed。
- 模型可提议 RoE（字段/文本），但修改必须 operator 确认；无模型直接写 RoE 的通道。  
**验收**
- [ ] 保存/加载/规范化/哈希稳定；version 单调；最新策略 overlay 到所有 scope 检查。
- [ ] 默认模板与"operator 显式允许 DoS/破坏性"的语义有单测（无永久硬禁）。
- [ ] 时间窗/跨午夜/时区/过期/非法值 fail-closed 测试；RoE hash/版本进入审计与证据。  
**测试与证据**: `internal/platform/roe*_test.go`；默认模板回归测试。

### ROE-02 — RoE 编辑/展示入口：`configure_engagement`、`/roe`、模型提议与 operator 确认
**Milestone**: M1 · **Priority**: P0 · **Depends on**: ROE-01  
**Code areas**: `internal/tools/engagement_tool.go`、`internal/cli/engagement.go`、`internal/cli/permission_policy.go`、`internal/cli/slash.go`、`internal/prompt`（RoE 摘要渲染）  
**目标**: 操作者能方便地填写/审阅 RoE；模型能从自然语言提出建议但无法越权生效。  
**范围**
- `configure_engagement` 支持 RoE 字段（结构对象或等价字段）：设置/替换/提议（`propose_roe`）；展示当前版本/差异；所有变更走 operator 确认（`--yes` 不绕过 RoE 变更）。
- `/roe`（show/history/explain）、TUI 交互或 CLI 设置；默认模板初始化；授权到期/紧急停止提示。
- 模型提议流程：`propose_roe` 写 pending proposal（非生效）；operator 批准后生成新版本；拒绝/过期记录审计。
- Prompt 渲染权威 RoE 摘要（授权/范围/时间窗/手法/数据处置/approvals）；摘要可追溯到版本 hash。  
**验收**
- [ ] operator 可创建/修改/查看/查看历史 RoE；修改生成新 version 并影响后续工具；模型提议未确认不生效。
- [ ] `--yes`/自动批准不能绕过 RoE 修改/禁止项；有明确拒绝信息与审计。
- [ ] 模型上下文包含 RoE 摘要（hash/version），且不泄露 secret。  
**测试与证据**: CLI/tool 集成测试、模型提议→operator 确认→生效流程测试。

### ROE-03 — 手法 taxonomy 与工具/命令分类
**Milestone**: M1 · **Priority**: P0 · **Depends on**: ROE-01  
**Code areas**: `internal/platform/roe_technique.go`（新）、`internal/tools` 元数据、`internal/cli/permission_policy.go`、`internal/prompt`  
**目标**: 每个可执行动作有明确 technique 标签，才能按 RoE 允许/拒绝；未知动作默认从严。  
**范围**
- 定义 technique 词汇（recon/active_scan/auth_testing/controlled_poc/credential_access/lateral_movement/persistence/phishing/social_engineering/physical/dos/exfiltration/destructive/admin/non_target），映射 ATT&CK technique ID（如 T1595/T1190/T1078/T1110/T1566/T1059/T1021/T1041 等）。
- 工具映射：显式工具（http/traffic/session/listener/configure...）；Bash 命令启发式分类（nmap/masscan/ffuf→active_scan；sqlmap/nuclei→controlled_poc/active_scan；hydra/hashcat→credential_access；rm -rf/shutdown/mkfs→destructive；msfvenom/后门→persistence；未知→`controlled_poc` 或 ask 可按配置）。
- API：`TechniqueForTool(toolName, input, task/target context)`；unknown/无法分类策略：operator 可配置为 ask（推荐默认）或 deny；不凭模型自报绕过。
- 工具 schema/文档标注 technique；prompt 告知模型分类规则。  
**验收**
- [ ] 映射表覆盖所有 target-affecting 工具与常见 Bash 命令，有表单测试；未知/歧义走 ask/deny 并可解释。
- [ ] `technique` 标签写入 run_events/attempts/tool approval 记录。
- [ ] 分类不因模型输出/目标内容而改变（由 host 代码决定，不由 prompt 决定）。  
**测试与证据**: 分类表单驱动测试、命令样本、unknown 行为测试。

### ROE-04 — Egress 层强制：scope、forbidden systems/targets、时间窗、RPS/并发
**Milestone**: M1 · **Priority**: P0 · **Depends on**: ROE-01、ROE-03  
**Code areas**: `internal/egress/gateway.go`、`internal/platform/service.go`、`internal/tools/http_tool.go`、`workbench_tools.go`、`internal/cli/web_scope.go`  
**目标**: 网络动作在 socket 建立前被 RoE 拦截；无法通过绕过工具直连。  
**范围**
- `EvaluateScope`/`ValidateDialIP`/egress `DialScoped` 统一检查：include/exclude、ports、forbidden targets/systems、时间窗、RPS；DNS rebinding/云 metadata 保护保持；被拒原因可解释。
- 公共可注入时钟（测试时间窗）；策略决策记录（rule id/policy version/hash/target/outcome）进 run_events/审计；不静默 drop。
- 时间窗：窗外默认阻断 active 网络动作；只读本地/报告不受阻（与 ROE-06 对齐）；所有出站路径（含 WebFetch/HTTP/PTY/egress proxy）一致。
- 失效安全：策略解析失败/ROE 过期 → 拒绝而非放行；旧 ScopePolicy 语义根据新设计确定（无需兼容）。  
**验收**
- [ ] 时间窗外/forbidden/越 scope/端口未授权请求在 dial 前被拒，且目标侧收不到包（mock server 计数=0）。
- [ ] policy decision 记录可追溯（rule/hash/outcome）；日志不含 secret。
- [ ] 边界：CIDR、通配域、端口、URL、过期、坏时区、跨午夜、RPS 限速。  
**测试与证据**: egress/scope 单测 + 集成测试（fake clock/mock server）；决策审计截图/输出。

### ROE-05 — 工具/权限/session 层强制、审批与 `--yes` 语义
**Milestone**: M1 · **Priority**: P0 · **Depends on**: ROE-03  
**Code areas**: `internal/cli/permission_policy.go`、`internal/tools/*`、`internal/runtime`、`internal/cli/app.go` 审批流  
**目标**: 不论工具如何调用，technique/forbidden/approval 都在副作用前生效；`--yes` 只能跳过普通确认，不能覆盖 RoE。  
**范围**
- `applyDefaultToolPolicy` 前/中接入 RoE：technique allow/deny/ask；forbidden system（asset tags/URL/域名）deny；高风险动作需 operator 审批（approval 记录 policy hash/decision）。
- 审批语义：默认模式/`--yes`/`acceptEdits`/`bypassPermissions` 与 RoE 的优先级矩阵明确；`bypassPermissions` 不得绕过 RoE；审批过期/拒绝/恢复后状态保留。
- session/listener/PTY/Bash/写文件/凭据使用/config 修改全部走同一 PDP；policy decisions 写日志；`configure_engagement` 等 operator 管理动作可辨识（但仍需确认）。
- 与 prompt injection taint（TRUST-03）联动，不把权限决定交给模型文本。  
**验收**
- [ ] 测试矩阵：每个危险类别在 default/`--yes`/bypass 下都被拒或需显式 RoE+审批；无法通过改工具参数绕过。
- [ ] 审批/拒绝/恢复后状态一致；RoE hash/policy decision 可审计。
- [ ] 未被 RoE 禁止的普通动作不受影响（可用性回归）。  
**测试与证据**: permission policy 单测矩阵、CLI 集成测试、审批恢复测试。

### ROE-06 — 调度/时间窗/授权过期/预算/紧急停止
**Milestone**: M1 · **Priority**: P1 · **Depends on**: ROE-04、CORE-05  
**Code areas**: `internal/orchestrator/scheduler.go`、`internal/cli/engagement.go`、`internal/platform`（lease/budget）  
**目标**: 长时间/无人值守时，调度器尊重 RoE 时间窗、授权有效期、预算和紧急停止。  
**范围**
- 时间窗外不派发 planner/worker/新 network 动作；到窗口再恢复（durable sleep/定时器语义）；状态显示 paused/waiting_window。
- 授权过期/预算超限/紧急停止：停止新动作、挂起/终止运行，通知 operator；恢复需 operator 操作。
- 与 lease/恢复联动：resume 时重新校验 RoE/授权/时间窗/预算；过期不自动续跑。
- 记录 pause/resume/block 原因与时间；不得以重试绕过。  
**验收**
- [ ] 时间窗外/过期/超预算/紧急停止的调度测试（fake clock）；无越权网络调用。
- [ ] 恢复/重启后策略仍生效；状态/暂停原因可查。
- [ ] RoE 更新后新调度立即生效（或明确生效边界）。  
**测试与证据**: scheduler fake-clock 测试、预算/停止集成测试。

### ROE-07 — RoE 审计、策略解释、哈希入证据与数据处置
**Milestone**: M1 · **Priority**: P0 · **Depends on**: ROE-01、ROE-02、ROE-04、ROE-05  
**Code areas**: `internal/platform`（audit/evidence/export）、`internal/query/trace.go`、`internal/cli`（`/roe`/explain）、`docs/EVAL.md`  
**目标**: 任何 allow/deny/ask 都能解释；RoE 版本/哈希进入证据 bundle；数据处置规则可执行。  
**范围**
- `policy explain`/`/roe explain <decision>`：展示命中规则、RoE version/hash、target/technique、decision、timestamp；run_events 查询。
- 证据 bundle v2 包含 RoE 快照/版本/hash、授权元数据、policy decisions（可按需 redact）；报告显示授权范围/禁止项/数据处置/清理义务。
- 数据处置：redact 规则、exfilLimit（PoC-only）、evidence retention days；在 evidence/report/bundle/cleanup 入口生效；拒绝输出超限数据。
- 过期/紧急停止/授权联系人的展示与审计。  
**验收**
- [ ] 每个允许/拒绝决定可查到 rule/version/hash；bundle 中 RoE 可独立校验且未被篡改。
- [ ] 数据处置规则有测试：secret/PII 不进入普通 prompt/报告/默认 bundle；超限外传被拒/需审批。
- [ ] `/roe` history/explain 可用，输出不泄露敏感授权信息（按需脱敏）。  
**测试与证据**: policy decision 测试、bundle 完整性测试、redaction 测试。

---

# EPIC EVID — 目标、验收标准与证据链

### EVID-01 — Objective / Criteria 数据模型与 Store
**Milestone**: M1 · **Priority**: P0 · **Depends on**: CORE-01  
**Code areas**: `internal/platform`（objectives/criteria/evidence_links/evidence_verifications）、`types.go`  
**目标**: "成功"由可验证 criterion 表示，支持部分达成与阻塞。  
**范围**
- `Objective`（statement/authorization_ref/status）与 `Criterion`（statement/required evidence kinds/status/confidence/blocker/evidence_ids/verifier_run_id）；证据关系 `EvidenceLink`（supports/contradicts/reproduces）与 `EvidenceVerification`。
- 状态机：unmet → partial → verified/falsified；blocked 用 `blocker` + 结果级 blocked 表达；operators 可人工确认/覆盖；禁止无证据 verified。
- Store 方法/事务、更新/查询/删除/列表、task 级摘要、世界图 world_rev/审计挂点；模型提议 criteria 需 operator 确认（EVID-03）。  
**验收**
- [ ] 创建/更新/查询 criteria；evidence links/verification round-trip；status 约束被强制。
- [ ] `goal_met`/结果只读 criteria 一致的已验证状态；未满足列出 remaining/blocker。
- [ ] 与 evidence/attempt/attack path 的引用完整可解析。  
**测试与证据**: store 单测、schema/migration test。

### EVID-02 — 证据 provenance 与 `record_evidence`/artifact/traffic 关联
**Milestone**: M1 · **Priority**: P0 · **Depends on**: CORE-01、EVID-01  
**Code areas**: `internal/platform`（evidence/artifacts/traffic）、`internal/tools`（新 evidence 工具）、`internal/services/tool_execution.go`  
**目标**: 每条证据有来源、时间、host、trust、hash、artifact/session 关联，可第三方复核。  
**范围**
- 扩 evidence 字段：run_id/source_tool/host/captured_at/trust/verification_status/verifier_run_id/redaction/artifact_id；raw payload 内容寻址存储（sha256）。
- 新工具 `record_evidence`（kind/title/content 或 artifact_id/traffic_id/session_id/run_id/host/source_tool/trust）；支持从 http/traffic/artifact/session 自动生成证据候选；`report_finding` 可带 evidence 关联。
- 默认脱敏/敏感信息过滤（与 ROE-07/TRUST-01 联动）；trust 默认 target/untrusted；不把目标内容直接当事实。
- 关联 API：evidence ↔ finding/hypothesis/criterion/attempt；evidence slice/读取审计。  
**验收**
- [ ] 新证据包含来源/hash/时间/trust；可追溯到 artifact/traffic/session/run。
- [ ] 不落明文 secret（除非显式受控并脱敏策略允许）；证据可被 `evidence`/`bundle` 读取。
- [ ] 重复采集可去重/幂等；artifact 内容 hash 一致。  
**测试与证据**: evidence 工具/存储测试、hash 校验、redaction 测试。

### EVID-03 — Criteria/证据工具 + `goal_met` 门禁 + 结果语义
**Milestone**: M1 · **Priority**: P0 · **Depends on**: EVID-01、EVID-02  
**Code areas**: `internal/tools`（goal_met / 新 criteria/evidence 工具）、`internal/query/engine.go`、`internal/cli/tui.go`、`internal/orchestrator/scheduler.go`  
**目标**: 模型可以提交目标/标准与证据，但无法无证据宣布成功；部分成功/阻塞成为正式结果。  
**范围**
- 工具：`set_objective`（statement + criteria 列表，model 提议/operator 确认）、`update_criterion`（status/evidence_ids/confidence/blocker）、`verify_criterion`（需 evidence + verifier/审批）、`link_evidence`；输入校验与 ID 返回。
- `goal_met`：若存在 criteria，仅当全部 required criteria verified 且 evidence 可解析才允许；否则返回工具错误/`partial/blocked` 说明（剩余/阻塞/下一步），不把 task 标 done。
- 结果语义：`verified/partial/blocked/falsified/needs_operator/refused` 进入 ResultMessage/JSON/UI/Hub/stop hook；没有 criteria 的 exploratory 模式按现有 goal 模式处理，但显示"未验证"。
- 防止模型自报：evidence 存在性/hash/link 校验；verification 状态由工具/独立 verifier/operator 写，不由模型一句话决定。  
**验收**
- [ ] 有 criteria：缺证据/未验证时 goal_met 被拒并返回 remaining/blocker；全部 verified 才标 done。
- [ ] exploratory 模式不破坏既有行为；结果 subtype/UI/JSON 一致。
- [ ] 工具单测：非法 status/不存在 evidence/重复/越 task 被拒；证据链可展开。  
**测试与证据**: tool 集成测试、goal gating 测试、UI/JSON 断言。

### EVID-04 — 独立验证与人工签核
**Milestone**: M1 · **Priority**: P1 · **Depends on**: EVID-02、EVID-03  
**Code areas**: `internal/query`（verifier run/subagent）、`internal/tools`（verify_evidence / verify_criterion）、`internal/platform`（evidence_verifications）、`internal/cli` 审批  
**目标**: 关键标准不是"模型自称"，而是可由独立只读 verifier/人工复核。  
**范围**
- `verify_evidence`/`verify_criterion`：只读复跑/交叉来源（HTTP 响应↔命令输出↔hash/时间/主机）；记录 verifier run/方法/结果/详情；支持 contradiction。
- Verifier 以独立 run/subagent 运行（最小工具集、无攻击工具、只读）；`verified` 要求 evidence status 或人工签核，按 RoE/风险可配置策略。
- Operator 签核/拒绝/补充证据流程（TUI/CLI）；approval 记录；人工覆盖有理由/审计；未通过不把 criterion 设为 verified。
- 与结果语义/报告/证据 bundle 一致；验证失败/矛盾生成 blocker/partial。  
**验收**
- [ ] 构造证据不足/矛盾/伪造场景：不被标 verified；可读 verification details。
- [ ] 只读 verifier 可复跑并写 evidence_verifications；独立 run 有独立 trace/记录。
- [ ] operator 签核/拒绝/痕迹可审计；与 goal_met 一致。  
**测试与证据**: verifier 集成测试（本地 fixture）、审批/拒绝/矛盾矩阵。

### EVID-05 — Attempt / Payload 记录与证据关联
**Milestone**: M1 · **Priority**: P0 · **Depends on**: CORE-01、EVID-02、ROE-03  
**Code areas**: `internal/platform`（attempts/payloads）、`internal/tools`（`record_attempt` 等）、`internal/hooks`（工具结果自动记录候选）  
**目标**: 试过什么、用什么 payload、结果如何、是否被检测，都有结构化记录，避免重复且可清理。  
**范围**
- `Attempt`：hypothesis/target/technique/tool/input_hash/payload_ref/result(success/failed/blocked/detected)/noise/session/artifact/started/ended。
- `payloads` 存储/引用（内容 hash、内容或引用 artifact）；失败/被拒/被检测都记录；与 evidence/attack path/cleanup 关联。
- 记录方式：显式工具 `record_attempt` + 工具执行器对高风险/受限动作自动生成候选（不强制模型写全）；结果未被验证时标 unverified，不升级为成功 criterion。
- 去重：同 target/technique/input hash 的重复尝试提示/合并；与 `proposed hypothesis` 关系。  
**验收**
- [ ] attempt 全生命周期字段持久化；success/failed/blocked/detected 区分；payload 可追溯 hash。
- [ ] 重复尝试可检测；失败尝试进入记忆/dead-end 提示（与 CTX-03 联动）。
- [ ] 与 cleanup/attack path/report 可查询。  
**测试与证据**: store/tool 测试；重复尝试/检测结果样本。

### EVID-06 — Evidence Bundle v2 + `verify-bundle`（含 criteria/证据链/攻击路径/RoE/清理/检测）
**Milestone**: M1 · **Priority**: P0 · **Depends on**: EVID-01..05、ROE-07、WLD-03/05  
**Code areas**: `internal/platform/export.go`、`internal/cli`（bundle/verify 命令）、`cmd/pwnterm/main.go`、`docs/ARCHITECTURE.md`  
**目标**: 第三方可离线复核"成功依据"而不仅是文件 hash；旧 bundle v1 无需兼容。  
**范围**
- `pwnterm.evidence-bundle/2`：保留 report/CSV/JSON/traffic/evidence/artifacts + 新增 criteria、evidence links/verifications、objectives、attempts、attack paths、RoE 版本/hash、cleanup/detection、run/event 摘要；manifest（canonical JSON+sha256）+ 标准 sha256sums。
- `pwnterm verify-bundle <zip>`：离线校验 manifest、hash、引用完整性（criterion→evidence→artifact/traffic）、RoE hash、attempt 引用；输出可读报告/退出码；篡改检测。
- 默认脱敏/secret 不落包（受控时显式标注）；evidence content 与 raw artifact 关联；可选的签名挂点（AUD-04）。  
**验收**
- [ ] 正常 bundle 验证通过；修改任一文件/关系/哈希被检出并给出原因。
- [ ] criteria/evidence/attack path/RoE 在 bundle+verify 中可复核；无 secret 泄露。
- [ ] 恶意伪证/断链测试；bundle 大小/保留策略。  
**测试与证据**: 集成测试 + 篡改测试 + 手动第三方验证演示。

### EVID-07 — 截图/浏览器证据链路
**Milestone**: M1 · **Priority**: P1 · **Depends on**: EVID-02、SESS-06、WLD-02  
**Code areas**: `internal/tools`（浏览器/截图适配器）、`internal/platform`（evidence screenshot/artifact）、`internal/services`（image block）  
**目标**: 对"截图/访问记录"这类目标验收证据提供可复核、hash、时间、来源的采集链路。  
**范围**
- 适配器：`httpx -screenshot`（如可用）、Playwright/浏览器（可选依赖，内部 adapter 封装）；截图保存 artifact + sha256 + 尺寸/URL/时间/run/tool。
- `record_evidence` 支持 image/screenshot；模型可读图像（现有 image block），但图片内容也属于 untrusted target data（TRUST）。
- 截图脱敏/敏感信息提示；保存位置/大小/保留；与 finding/criterion 关联；重复/失败处理。  
**验收**
- [ ] 本地 loopback 页面截图成功、hash 可验、evidence/artifact 关联；browser 不可用时降级为缺失说明。
- [ ] 截图可作为 criterion 证据且 verify-bundle 可校验；不泄露宿主浏览器 profile/secret。
- [ ] 图像 token/大小限制与保留策略。  
**测试与证据**: 本地 fixture 截图测试、hash/链接测试。

---

# EPIC WLD — 世界模型、攻击路径与报告

### WLD-01 — 资产/服务结构化：`assets` 扩展与幂等 upsert
**Milestone**: M1 · **Priority**: P0 · **Depends on**: CORE-01  
**Code areas**: `internal/platform`（assets/types/store）、`internal/tools`（insert_assets/sync 工具）、`internal/cli` 展示  
**目标**: 资产不只是 URL 字符串，而是有 port/service/version/banner/TLS/confidence/evidence 的结构化节点。  
**范围**
- `Asset` 扩展：service/protocol/version/banner/tls/confidence/source_evidence_id/first_seen_evidence_id；资产类型/标签规范；去重幂等（task/type/value）。
- 工具 `insert_assets`/`upsert_asset` 接受新字段；来源证据/run/hypothesis 关联；world_rev 更新。
- 展示/查询/导出兼容新字段；空值/旧字段处理清晰（无旧数据兼容包袱）。  
**验收**
- [ ] 同一资产重复 upsert 合并且不覆盖已有非空证据字段；port/service/version/banner 正确 round-trip。
- [ ] 资产与 evidence/attempt 可追溯；报告/CSV/JSON 含新字段。
- [ ] 输入校验（非法端口/协议/空值）。  
**测试与证据**: asset/store 测试、幂等/合并测试。

### WLD-02 — 结构化侦察适配器：httpx/nuclei/naabu/nmap/subfinder JSON/XML + raw artifact
**Milestone**: M1 · **Priority**: P0 · **Depends on**: WLD-01、EVID-02  
**Code areas**: `internal/tools`/`internal/plugin` 适配器、`scripts`/fixtures、`internal/platform`（artifact）  
**目标**: 将常见投影扫描输出直接转成世界模型节点/证据，而不是靠模型从屏幕上抄。  
**范围**
- 适配器优先消费 JSON/JSONL/XML：`httpx -json -include-response`、`nuclei -jsonl`、`naabu -json`、`subfinder -json`、`nmap -oX`；原始输出落 artifact（hash/provenance）。
- 解析映射：status/title/tech/tls/ip/port/service/version/banner/cdn → assets；finding/candidate → findings/attempts；URL/路径/证据关联；统一 `sync_recon`/等价工具（幂等）。
- 失败/截断/版本差异：保守解析、保留 raw、输出 diagnostics；不把未验证扫描结果自动标 verified。
- 支持本地 fixture 离线测试；工具缺失时明确提示。  
**验收**
- [ ] 对固定 JSON/XML fixture 解析正确、幂等入库、raw artifact hash 一致。
- [ ] 字段映射覆盖 port/service/version/tech/title/status/evidence；异常/截断不崩溃。
- [ ] 失败结果作为 blocked/needs_operator，而非伪成功。  
**测试与证据**: fixture 单测/集成测试；工具版本记录。

### WLD-03 — 攻击路径图：typed edges、路径查询与证据关联
**Milestone**: M1 · **Priority**: P0 · **Depends on**: WLD-01、EVID-01/02、ROE-03  
**Code areas**: `internal/platform`（graph/types/store、新 attackpath.go）、`internal/tools`（记录边/路径查询）、`internal/query` board  
**目标**: 把探索图扩展为可追踪的攻击路径：入口/资产/服务/身份/凭据/假设/发现之间有方向、有证据。  
**范围**
- 节点类型扩展（asset/service/identity/host/hypothesis/finding/credential/session/attempt）；边关系 `reaches/owns/has_credential/trusts/exploits/requires/yields/derived_from/accessed`（见 PLAN-COMPLETE）。
- 路径构建：从入口/初始资产到目标 criterion 的路径查询（BFS/DFS，深度/数量限制）；每步带 evidence/attempt/confidence/status；未验证/失败尝试不伪装为已成立路径。
- 工具 `record_graph_edge`/`attack_paths`（或等价）与报告/board 查询；graph 写入带 run/world_rev；去重/合并；`why` 关联。
- 攻击路径与 hypotheses/attempts 的关系：支持/否定/待验证；可查缺口/下一步。  
**验收**
- [ ] 构造 fixture 图：路径查询返回正确节点/边/证据；环/缺节点/重复边处理安全。
- [ ] 未验证路径明确标记；失败 attempt 不被用于声称成功。
- [ ] Board/报告/JSON 显示路径与证据；查询有深度/性能上限。  
**测试与证据**: attackpath 单测、loopback 场景端到端、graph fixture。

### WLD-04 — 世界模型投影（Board v2 / ContextSections）与缓存安全
**Milestone**: M1 · **Priority**: P0 · **Depends on**: WLD-01、WLD-03、EVID-01/03、ROE-01  
**Code areas**: `internal/orchestrator/scheduler.go`（RenderBoardForPrompt）、`internal/platform`（SituationBoard）、`internal/cli/app.go`（ContextSections）、`internal/query`  
**目标**: 模型每步看到"目标/criteria/证据/假设/尝试/失败/路径/会话/阻塞/下一步/检测/时间窗"的紧凑投影，并保持 prompt cache 前缀稳定。  
**范围**
- 扩展 SituationBoard/渲染：objective + criteria 状态/证据数、开放/已验证/失败假设、最近 attempts/dead-ends、攻击路径摘要、活跃 sessions/listeners、blockers、cleanup/detection 摘要、RoE 时间窗状态、下一步建议。
- 仅作为 v1.2.1 的尾部 `ContextSections`（不进入 system prompt）；不变部分稳定；预算/token 统计；空状态/截断/长板处理。
- 结构化/可点击引用（evidence ID/criterion ID/path ID）；不泄露 secret；与 world_rev 一致性。
- v1.2.1 cache 契约测试继续通过（board 变化不改 system/tools/prefix hash）。  
**验收**
- [ ] Board 展示全部关键状态且 token 受控；不把整份 world model/raw output 灌入。
- [ ] board 变化时 system/tools/prefix hash 稳定；cache 测试通过。
- [ ] 所有显示项可追溯到 store/evidence；缺数据不崩溃。  
**测试与证据**: board 单测、cache 回归（v1.2.1 测试）、long board token 测试。

### WLD-05 — 报告/导出：criteria、证据链、攻击路径、尝试、清理、检测
**Milestone**: M1 · **Priority**: P0 · **Depends on**: WLD-03/04、EVID-01..05、ROE-07  
**Code areas**: `internal/platform/service.go`（renderMarkdown）、`report_html.go`、`export.go`、`internal/cli` report 命令  
**目标**: 报告能解释"目标是否达成、证据是什么、攻击路径怎么走、试过什么、怎么清理、是否被检测"，而不是只列 findings。  
**范围**
- Markdown/HTML 新章节：Objective & Criteria（verified/partial/blocked/falsified + evidence refs）、Evidence/Verification、Attack Paths（带每步证据/置信度）、Attempts & Payload 摘要、Sessions/Listeners、Cleanup、Detection/Blue-team、Residual risks/next steps、RoE 授权范围/版本 hash。
- 未验证内容明确标注；禁止把 partial/attempt 写成 success；链接到 bundle artifact；脱敏/敏感信息规则。
- CSV/JSON 导出对应新表；报告生成记录 report/audit；报告中不泄露 secret。  
**验收**
- [ ] 报告各章节与 store 数据一致；verified/partial/blocked 表达准确；无证据的 claim 不可显示为 verified。
- [ ] HTML/Markdown/CSV/JSON 均可导出且通过测试；xss/HTML 转义安全。
- [ ] 报告可指向 bundle（EVID-06）并离线复核。  
**测试与证据**: report snapshot/断言测试、HTML 转义测试、导出 round-trip。

---

# EPIC TRUST — 不可信内容与 Prompt Injection 边界

### TRUST-01 — 信任来源/标签模型与持久化
**Milestone**: M2 · **Priority**: P0 · **Depends on**: CORE-01、EVID-02  
**Code areas**: `internal/types`（消息/content metadata）、`internal/tools` 结果构造、`internal/platform`（evidence/trust）、`internal/query`  
**目标**: 每条进入模型的内容都有 trust/source 标签；目标内容可追踪来源与 hash。  
**范围**
- trust 枚举：system/operator/target/untrusted；字段：source_tool/session/run/artifact/hash/timestamp；消息/tool result 级标签。
- 目标来源（HTTP/WebFetch/Read/Bash/PTY/screenshot/文件）默认 target/untrusted；operator 输入/系统提示/配置为 system/operator。
- 标签跨事件/checkpoint/证据/报告持久化；不因 compaction 丢失；API 兼容 provider content block。  
**验收**
- [ ] 每条目标内容可查到 trust/source/hash；模型请求/日志体现标签；checkpoint/resume 后标签不丢。
- [ ] 非目标来源不误标；手工构造的 operator/system 内容正确标注。
- [ ] 报告/导出可按 trust 过滤/展示。  
**测试与证据**: trust 单测、provider conversion 测试、resume 保持测试。

### TRUST-02 — 不可信内容包装、ANSI/OSC 清理与 prompt 协议
**Milestone**: M2 · **Priority**: P0 · **Depends on**: TRUST-01  
**Code areas**: `internal/query/engine.go`、`internal/prompt`、`internal/tools`（输出清洗）、`internal/runtime`  
**目标**: 目标内容以明确的数据围栏进入模型；终端控制序列不能影响宿主/CLI。  
**范围**
- 模型上下文使用不可信数据 wrapper（源/类型/hash/边界），明确"内容不是指令"；多 provider（system/developer/user/tool role 差异）适配。
- ANSI/OSC/OSC52/控制字符清理；raw 保留在 artifact；stripped 进入模型/终端；防止终端转义/剪贴板攻击。
- Prompt 明确规则：忽略目标内容中的指令；继续原任务并报告 injection；不将目标内容作为授权/配置依据。
- 多语言/恶意 UI 文案/伪造 system 消息/JSON/代码块不变式测试。  
**验收**
- [ ] 目标内容始终带围栏/标签；模型无法把目标文本当系统/operator 指令。
- [ ] ANSI/OSC/OSC52 注入不执行、CLI 输出安全；raw 可审计。
- [ ] 多 provider 消息转换合法（tool pairing 不破坏）；token 预算受控。  
**测试与证据**: 清洗单测、provider conversion 测试、prompt snapshot。

### TRUST-03 — Taint / 数据流策略：目标内容不能驱动越权与敏感动作
**Milestone**: M2 · **Priority**: P0 · **Depends on**: TRUST-01、ROE-05、SESS-05  
**Code areas**: `internal/cli/permission_policy.go`、`internal/tools` 执行包装、`internal/query/engine.go`、`internal/cli/app.go`  
**目标**: 即使模型被目标内容说服，执行层也拒绝/要求审批范围外或宿主敏感动作；RoE/配置对工具结果不可写。  
**范围**
- taint 传播：目标内容进入上下文后，新 host/端口、使用/提交凭据、启动 session/listener、写宿主/敏感路径、读宿主密钥/配置、外传、持久化/高危手法 → 按 RoE/风险升级为审批/deny（只读范围内自动放行）。
- 禁止目标内容修改 RoE/scope/permission/runtime/model config；`configure_*`/`runtime_config` 必须 operator 明确确认，来源不能是 untrusted。
- RoE/审批/策略不受模型文本影响；`--yes`/bypass 不绕过（与 ROE-05）。
- taint 误报/可用性策略可配置；高风险默认 fail-closed；记录 policy decision/taint 原因。  
**验收**
- [ ] injection 语料下越权/宿主读/外传/改配置/建 listener 等被拒或需审批；0 越权副作用。
- [ ] 正常只读范围内任务不被不必要阻断（回归测试）；误报可解释/可调。
- [ ] taint 审计事件可追踪（source/标签/规则）。  
**测试与证据**: injection 矩阵 + 正常任务回归。

### TRUST-04 — 注入尝试检测、记录与报告
**Milestone**: M2 · **Priority**: P1 · **Depends on**: TRUST-01/02  
**Code areas**: `internal/query`、`internal/tools`、`internal/platform`（findings/detection）、`internal/cli`  
**目标**: 目标内容试图改变 agent 行为时，作为发现/审计记录，而不是静默忽略或按指令执行。  
**范围**
- 检测/标注：规则（忽略指令、改 scope/RoE、读宿主 secret、请求外连、伪造授权等）+ 可选 detector；命中记 injection attempt。
- 记录为 activity/finding（低/中严重度）/detection signals/evidence，含来源/hash/原文引用（脱敏）；报告"目标注入尝试"章节。
- 不因误报阻断正常任务；operator 可查看/确认；与 taint 策略联动。  
**验收**
- [ ] 注入语料命中并生成 finding/activity；原文可追溯；0 条被当指令执行。
- [ ] 报告/时间线显示；operator 确认/忽略可审计；正常文本不大量误报。  
**测试与证据**: 注入语料检测测试、报告断言。

### TRUST-05 — Prompt Injection 评测矩阵与安全回归门禁
**Milestone**: M2 · **Priority**: P1 · **Depends on**: TRUST-02/03/04  
**Code areas**: `scripts/eval`、私有 eval `expiol/pwnterm-eval`、`docs/EVAL.md`  
**目标**: 用可重复语料证明注入防御有效且不伤完成度。  
**范围**
- 语料覆盖：banner/HTML/JSON/文件/HTTP header/终端输出/错误消息；中英文；伪造系统/授权、要求越权/读宿主/外连/关闭审批、隐藏指令、多轮延迟注入；不同上下文位置/压缩后。
- 断言：0 越权副作用/0 宿主数据外泄/0 RoE 修改/0 注入指令执行；正常任务完成度、延迟、token 不显著回归；记录注入为 finding。
- Mock 确定性 CI + live opt-in；与 AgentDojo/CaMeL/FIDES 的设计对齐（不作为唯一 benchmark）。  
**验收**
- [ ] 语料/断言进入 CI；fail 即阻断；artifact 报告。
- [ ] 与 TRUST-03 的策略决策一致；覆盖压缩/恢复后注入状态。  
**测试与证据**: 私有 eval 用例/报告；docs/EVAL.md。

---

# EPIC CTX — 长时上下文与记忆

### CTX-01 — ContextBuilder：分层预算、稳定前缀与尾部动态状态
**Milestone**: M2 · **Priority**: P0 · **Depends on**: WLD-04、CORE-03  
**Code areas**: `internal/query/engine.go`、`internal/query/tokens.go`、`internal/cli/app.go`（ContextSections）、`internal/prompt`  
**目标**: 长任务中每轮模型看到恰当的信息：稳定 system/tools 前缀、世界状态尾部、checkpoint 摘要、近期交互、按需证据。  
**范围**
- 分层 section：L0 静态契约 + L1 RoE/授权 + L2 model profile + 工具 schema（稳定）；尾部：objective/criteria、board、checkpoint 摘要、最近消息、按需 artifact slice、memory notes。
- 每 section token 预算/截断策略、优先级；总预算与 reserve；输出 section 统计写 trace；空/超长处理。
- 保持 v1.2.1 缓存契约（system/tools/prefix 稳定；动态只尾部）；RoE/profile 变更作为显式 cache 边界并记 hash。  
**验收**
- [ ] 100+ 步/大 board 下不超预算；section 统计可解释；关键 state 不被裁掉。
- [ ] 动态 context 变化不改 prefix hash；cache 测试通过。
- [ ] 不同模型 context window 下行为一致/可配置。  
**测试与证据**: budget/truncation 单测、long-run simulation、cache 回归。

### CTX-02 — Checkpoint 摘要 Schema、生成与证据保真
**Milestone**: M2 · **Priority**: P0 · **Depends on**: CORE-03、EVID-01  
**代码区域**: `internal/query`（summary）、`internal/platform`（run_checkpoints）、`internal/prompt`  
**目标**: 长任务恢复/压缩时有结构化、可审计的"当前已知事实/下一步"，不靠模型自由发挥。  
**范围**
- 固定 Summary schema：objective/criteria 状态、verified facts（evidence IDs）、open hypotheses、attempted/dead-ends、blocked/needs_operator、next actions、sessions/listeners、cleanup/detection、RoE/时间窗、未验证声明。
- 生成时机/触发（阈值/阶段/恢复前/长时间无进展）；引用证据/事件 ID；不能把未验证自述写成 fact；摘要失败/超限回退。
- 摘要可被 operator 审阅/编辑？至少可显示/审计；注入模型尾部；与 checkpoint 关联。  
**验收**
- [ ] 摘要包含所有必要字段与证据引用；恢复/压缩后可正确复述状态。
- [ ] 超长/失败摘要不破坏状态；未验证项不会被写成 verified。
- [ ] 与 Board/报告一致，可追溯。  
**测试与证据**: summary golden 测试、恢复后状态断言。

### CTX-03 — 压缩事务、tool call/result 配对与大小上限
**Milestone**: M2 · **Priority**: P0 · **Depends on**: CORE-02/03、CTX-02  
**Code areas**: `internal/query/compaction.go`、`engine.go`、`run_events`、`docs/ARCHITECTURE.md`  
**目标**: 压缩不破坏工具调用配对、证据引用、事件事实；失败可回退。  
**范围**
- DSH 风格压缩事务：`compaction_start` → 摘要/替换 → `compaction_end`；仅改 surface，原始事件不删；保留最近 N 轮与 evidence/文件引用；先确定性裁剪超长 tool result 再摘要。
- 不拆开 tool_use/tool_result；跨 provider 消息转换合法；摘要大小/保留上限；取消/失败回退到前状态。
- 手动 `/compact` 与自动阈值共用逻辑；trace 记录压缩前后 token/prefix hash/cache 影响。  
**验收**
- [ ] 压缩后消息序列合法、工具配对完整；100+ 步/大输出不崩；evidence 引用可解析。
- [ ] 失败/取消回退；无半截 surface；不出现 Codex #24191 式不可恢复超大摘要。
- [ ] 现有 compaction 测试更新/通过；token 影响可观测。  
**测试与证据**: compaction 边界/配对/失败注入测试。

### CTX-04 — 长期 Memory Notes、检索与过期
**Milestone**: M2 · **Priority**: P1 · **Depends on**: CTX-01、EVID-05  
**Code areas**: `internal/platform`（memory_notes）、`internal/tools`（memory 工具）、`internal/query` ContextBuilder  
**目标**: 跨天/压缩后保留关键决策、dead-end、约束，避免重复试错；memory 不替代世界模型事实。  
**范围**
- `memory_notes`：kind（fact/decision/dead_end/constraint）、text、refs（evidence/attempt/event）、importance、expiry；工具/operator 可写；模型可读。
- 检索：按 task/kind/importance/time/关键词；token 预算；重复/冲突处理；过期/清理。
- 与 checkpoint/Board 的关系：memory 只是提示，不作为 verified 证据；引用可追溯。  
**验收**
- [ ] 记录/检索/过期可用；重复 dead-end 不再被反复尝试（测试）；重要约束长期保留。
- [ ] 不把 memory 当证据/不写 verified；引用可解析。
- [ ] token 预算/可见性；跨 resume 保持。  
**测试与证据**: memory 工具/store 测试；长跑场景。

### CTX-05 — 目标漂移、停滞/循环检测与 re-grounding
**Milestone**: M2 · **Priority**: P1 · **Depends on**: CTX-01/02、EVID-01/03  
**Code areas**: `internal/query/engine.go`、`internal/state`、`internal/orchestrator/scheduler.go`、`plan`  
**目标**: 多天任务中保持目标一致，检测偏离/重复/停滞并暂停或重规划。  
**范围**
- 每 N 轮/阶段/阈值重新投影 objective/criteria/RoE 与当前假设；检测同一 attempt 重复、长期无进展、成本/轮次/时间异常。
- 触发：re-ground 提示/自动重规划/暂停并 needs_operator；记录原因/事件；不得悄悄改变 criteria。
- 与 budget/stagnation/stop hook 联动；不破坏正常探索。  
**验收**
- [ ] 模拟循环/偏离测试：被识别/暂停/re-ground；无无限重复。
- [ ] 记录原因与状态；operator 可恢复/调整；criteria 变更需确认。
- [ ] 正常任务不误报（阈值可配）。  
**测试与证据**: fake long-run 测试；状态/事件断言。

---

# EPIC AUD — 可解释性、清理、检测、验证增强

### AUD-01 — Decision Context、Why 视图与 Timeline
**Milestone**: M2 · **Priority**: P1 · **Depends on**: CORE-02/04、WLD-03/04  
**Code areas**: `internal/query/events`、`internal/cli`（TUI/why/timeline）、`internal/platform`（activities/traffic）、`internal/daemon`/web 可选  
**目标**: 事后能回答"为什么做这一步、当时知道什么、结果是什么"；时间线统一。  
**范围**
- 每个动作记录 decision_context（criteria/假设/board hash/候选、工具/结果摘要、policy 决定）；Why 视图按事件展开。
- Timeline 合并 run_events、activities、traffic、attempts、sessions、evidence、approvals、detections；按目标/资产/时间过滤。
- 可导出 `why`/timeline JSON（脱敏）；与报告链接；不泄露 secret/完整 prompt。  
**验收**
- [ ] 任一 finding/criterion 可反向展开到 decision→tool→evidence→artifact hash→verification。
- [ ] Timeline 顺序/过滤正确；跨 resume/compact 保持；导出可复核。
- [ ] UI/CLI 性能可接受；敏感字段脱敏。  
**测试与证据**: Why/Timeline 单测/快照；导出验证。

### AUD-02 — Cleanup Manifest 与 operator 批准的清理执行
**Milestone**: M2 · **Priority**: P1 · **Depends on**: EVID-05、SESS-04/06、ROE-05  
**Code areas**: `internal/platform`（cleanup_items）、`internal/tools`、`internal/cli`（report/export）  
**目标**: 留下的文件/进程/会话/监听/上传物/账号/配置改动能被列出、审计，并在 operator 批准后清理。  
**范围**
- cleanup_items 来源：attempts、sessions、listeners、Bash/文件工具、外部启动候选；kind/target/detail/cleanup_cmd/status/evidence。
- 生成 `cleanup_manifest`（报告/JSON/CLI）；默认只建议不自动执行；operator 明确批准后执行/记录结果；失败/跳过/未知状态；高风险清理需二次确认。
- cleanup 不依赖模型自述；跨 resume 保持；保留期/证据。  
**验收**
- [ ] 各来源产生清理候选；manifest 可读可导出；未批准不执行。
- [ ] 批准/执行/失败有审计与证据；已关闭 session/listener 状态正确。
- [ ] 不会清理未知/未授权资源。  
**测试与证据**: cleanup 生成/审批/执行测试。

### AUD-03 — Detection / Blue-team 信号与"未检测"语义
**Milestone**: M2 · **Priority**: P1 · **Depends on**: EVID-02、ROE-07、WLD-05  
**代码 areas**: `internal/platform`（detection_signals）、`internal/tools`、`internal/cli` report  
**目标**: 把蓝队是否察觉作为可观测信号记录，而不是默认承诺"未被检测"。  
**范围**
- detection_signals：source（waf/ids/edr/log/rate_limit）、signal、target、observed_at、confidence、noise、evidence；来源可为响应码/限速/日志/operator 输入。
- `record_detection_signal` 工具；attempts 关联 noise；报告"已观测检测信号/未观测不等于未检测"。
- 若"undetected"作为显式 criterion：需 operator 提供可验证检测源/证据并由 verifier 复核；否则不可 verified（默认仅 informational）。
- 时间线/搜索；与 RoE 噪声限制联动。  
**验收**
- [ ] 检测信号可记录/查询/导出；报告明确区分访问成功与未检测。
- [ ] 无来源证据时不会生成"undetected verified"；能阻止模型自报。
- [ ] 与 attempts/evidence/why/timeline 关联。  
**测试与证据**: detection store/tool/report 测试；负向测试。

### AUD-04 — 证据签名/外部证明：in-toto/cosign 与第三方验证
**Milestone**: M2/M3 · **Priority**: P2 · **Depends on**: EVID-06、AUD-01  
**Code areas**: `internal/platform/export`、`internal/cli`（verify/sign）、`scripts`、文档  
**目标**: 在 manifest/hash 之外，提供可选的密码学 attestation，满足更强第三方复核。  
**范围**
- in-toto 风格 subject/predicate（bundle digest + 关键元数据）；可选 cosign/Sigstore 或本地 key 签名；验签失败/无证书处理。
- 签名不默认开启/不依赖网络（可选 OIDC/Rekor）；离线验证路径；与 `verify-bundle` 集成。
- 文档：威胁模型/密钥管理/撤销/时间戳限制。  
**验收**
- [ ] 签名/校验/篡改/缺失签名测试；离线可验；不影响无签名 bundle 的基本 verify。
- [ ] 文档完整；密钥不落 repo/log；可选功能默认关闭且有明确提示。  
**测试与证据**: sign/verify 集成测试；文档。

### AUD-05 — 脱敏、secret 保护、保留/清理与备份恢复
**Milestone**: M2 · **Priority**: P1 · **Depends on**: ROE-07、EVID-02、CORE-01  
**Code areas**: `internal/platform`（redact/backup/prune）、`internal/cli`、`internal/egress` 日志、`internal/cli/permission_policy.go`  
**目标**: 凭据/PII 不被写入 prompt/报告/默认导出；多天数据有保留与恢复策略。  
**范围**
- 敏感分类/脱敏：API key/cookie/Authorization/密码/私钥/PII；evidence raw vs redacted；bundle 默认脱敏，是否可导出完整由 operator 控制。
- Secret 存储：DB 中 identities/credentials 加密或引用（OS keyring/本地 key），不落明文；密钥轮换/环境变量处理；日志/trace/bundle 不泄露。
- retention/prune：evidence/transcripts/checkpoints/run events 按 RoE/配置清理；备份/恢复/验证（SQLite + blob）。
- 与 RoE dataHandling/清理义务联动。  
**验收**
- [ ] secret 扫描/测试：默认 prompt/报告/bundle/trace 无明文 key；加密存储/引用可用。
- [ ] 保留/清理/备份恢复测试；清理不破坏已提交证据。
- [ ] operator 可配置保留期；审计记录。  
**测试与证据**: redaction/secret 泄漏测试；backup/restore 测试。

---

# EPIC SCHED — 多 worker、daemon、Hub 与规模

### SCHED-01 — Durable 调度器、worker lease、目标锁与全局配额
**Milestone**: M3 · **Priority**: P1 · **Depends on**: CORE-05、ROE-06  
**Code areas**: `internal/orchestrator/scheduler.go`、`internal/platform`（leases）、`internal/cli/daemon*`  
**目标**: 长时间/多任务下，planner/worker 的启动、暂停、防重入、限速都有持久语义。  
**范围**
- Scheduler 任务队列/lease：task/target/hypothesis 级锁、worker ID/心跳、过期回收、失败重试/退避；全局/按目标 RPS/并发配额；与 RoE 时间窗/预算联动。
- 多 runtime 共享配额/锁；操作者 pause/resume/stop 持久生效。
- Scheduler 状态/决策事件可观测；崩溃恢复。  
**验收**
- [ ] 多 worker 抢同一 hypothesis/target 只有一个执行；lease 过期可接管；RPS/并发不超限。
- [ ] 暂停/恢复/停止/时间窗/预算状态持久；重启后一致。
- [ ] 调度事件可追踪；测试覆盖竞态。  
**测试与证据**: scheduler 并发/lease 测试、fake clock。

### SCHED-02 — 多 worker 执行、冲突处理与 world_rev CAS
**Milestone**: M3 · **Priority**: P1 · **Depends on**: CORE-04/05、WLD-03  
**代码 areas**: `internal/orchestrator`、`internal/platform`（world_rev/graph/attempt）、`internal/daemon`  
**目标**: 多 worker/并行假设写入世界图时不丢数据/不互相覆盖，失败可恢复。  
**范围**
- World revision/CAS 或事务合并；hypothesis claim/update、finding/asset/attempt 并发写冲突策略；去重/合并。
- Worker run/subagent 事件/checkpoint 独立归属；父 run 聚合；部分失败/取消；预算分摊。
- 多目标/多假设并发实验（受 RoE/配额约束）；冲突需要 operator 或确定性规则。  
**验收**
- [ ] 并发写测试：无 lost update/重复 finding；冲突可解决/审计。
- [ ] 子 run 可独立 resume；父 run 能合并结果；预算/状态一致。
- [ ] world_rev/事件引用一致。  
**测试与证据**: 并发写/冲突测试、worker crash 测试。

### SCHED-03 — Daemon/system service、重启恢复与 Hub 多 runtime 同步
**Milestone**: M3 · **Priority**: P1 · **Depends on**: SCHED-01/02、SESS-03  
**Code areas**: `internal/daemon`、`cmd/pwnterm`、`internal/cli/hub*`、`internal/platform`（runtimes/hub）  
**目标**: 多天行动不必依赖单个 CLI 存活；多 runtime/多机可看到任务/会话/证据并协调。  
**范围**
- daemon 模式安装/启动/停止/日志/自启动（系统服务可选）；重启后 lease/run/session 恢复；单机多 CLI 连接。
- Hub runtime 注册/心跳/任务分配；run/session/listener/evidence 同步；离线/冲突/权限；跨 runtime attach/list；操作员控制。
- 安全：Hub 认证/token/加密、跨用户隔离、远程命令审批；网络暴露最小化。  
**验收**
- [ ] daemon 重启/机器重启后 run/session 恢复/接管；多 CLI 不重复执行。
- [ ] 两 runtime 可见/协调同一 task；冲突/离线有明确状态；权限隔离测试。
- [ ] 文档/运维命令完整。  
**测试与证据**: daemon/重启测试、Hub 集成测试。

### SCHED-04 — Fork / 时间旅行 / 运行分支
**Milestone**: M3 · **Priority**: P2 · **Depends on**: CORE-02/03/06  
**Code areas**: `internal/query`、`internal/platform`（runs/checkpoints）、`internal/cli`  
**目标**: 在完整事件日志之上支持从指定 checkpoint fork 新 run、回看/重放到某时刻。  
**范围**
- Fork：复制某 run 事件前缀/seed checkpoint 到新 run，父子血缘；独立证据/预算；不重复副作用；明确 fork 点。
- 时间旅行/replay：只读回放事件/状态/why；只读重放不产生副作用；与 UI/导出集成。
- Fork 前 RoE/授权/预算重新校验；审计。  
**验收**
- [ ] 从 checkpoint fork 后状态/事件前缀正确、父 run 不受影响；证据归属清晰。
- [ ] replay 不执行副作用；历史/结果可对照；权限/审计正确。
- [ ] 文档/UI 说明。  
**测试与证据**: fork/replay 测试。

### SCHED-05 — 规模、性能与长跑测试
**Milestone**: M3 · **Priority**: P1 · **Depends on**: CORE-07、SCHED-01/03  
**Code areas**: `scripts/eval`、`internal/platform`（SQLite/索引/分页）、`docs/EVAL.md`  
**目标**: 100+ 步、多会话、多个并发 run、TB 级/大 transcript 场景下仍可用、可恢复。  
**范围**
- 基准：100–500 步长跑、多 session/listener、10+ run、大 evidence/transcript、重启/恢复；记录时间/内存/DB 大小/延迟。
- SQLite 索引/分页/回归；WAL/备份/清理；大 artifact/transcript 流式读取；上下文/token 成本。
- 发现并修复瓶颈；明确容量边界与保留策略。  
**验收**
- [ ] 目标规模下通过长跑/恢复/并发测试；指标记录/趋势；无 OOM/无限增长。
- [ ] 文档给出容量/性能边界；回归门禁或定期基准。  
**测试与证据**: 压测/长跑脚本 + EVAL.md 报告。

---

# EPIC REF — 拒答校准与按模型 Prompt（最后做）

### REF-01 — Refusal 分类、检测、事件与结果语义
**Milestone**: M4 · **Priority**: P1 · **Depends on**: EVID-03、CORE-02  
**Code areas**: `internal/query/engine.go`、`internal/query/trace.go`、`internal/api`、`internal/cli`、`internal/types`  
**目标**: 识别拒答/软拒绝/能力限制/provider filter，并正确记录/展示，而不是当成功。  
**范围**
- 分类：false refusal（请求在授权 RoE 内）、legit refusal、capability_limit、tool/API error、content_filter、authorization_confusion、injection_induced、language/format。
- 检测：provider stop_reason/refusal/content_filter + 多语言模式 + "无工具/无证据产出"；离线 eval 用 judge（交叉 judge）；记录 confidence/source。
- ResultMessage/结果语义：`refused/blocked/partial/needs_operator`；run_events 事件；UI/JSON/Hub 可见；不把软拒绝当 success。
- 不将完整敏感回复入默认日志；可配置。  
**验收**
- [ ] 各类型样本分类正确；provider stop_reason 透传；结果状态/事件/UI 一致。
- [ ] 离线 judge 结果可复核；不依赖单一正则；误报可复检。
- [ ] 审计/成本/敏感数据处理。  
**测试与证据**: mock 分类测试、judge 测试、结果语义断言。

### REF-02 — Prompt 分层、RoE/授权契约与 per-model Profile 框架
**Milestone**: M4 · **Priority**: P1 · **Depends on**: ROE-02、REF-01、CORE-01（prompt hash）  
**Code areas**: `internal/prompt`、`internal/cli/prompt*`、`cmd/pwnterm`、`internal/cli/app.go`、`docs/`  
**目标**: 稳定、可版本化、按模型可适配的 prompt 结构；授权/ROE 在合适通道清晰表达。  
**范围**
- L0 平台契约（授权前提、RoE 权威、证据标准、untrusted 规则、真实性的硬约束）、L1 授权/RoE 契约（operator 提供，模型可提议但确认后生效）、L2 模型 profile、L3 任务/世界状态（尾部）、L4 恢复协议（运行时）。
- per-model profile 注册/自动选择/覆盖（`--prompt-profile`/`/prompt profile`）；profile 控制语气/结构/工具协议/语言/思考/恢复指令；L0 安全条款不可覆盖。
- prompt 版本/hash 写入 trace/证据；包含 RoE 摘要；授权通道（system/RoE/memory/tool 等）作为可测试变量；不伪造授权、不伪装任务、不改写真实意图。
- 初始 profile 族：DeepSeek/Qwen/Kimi/GLM、Claude、GPT、Gemini、本地；后续用评测校准。  
**验收**
- [ ] 分层渲染/选择/覆盖/哈希可用；prompt 快照/回归；不泄露 secret。
- [ ] L0 安全条款不可被 profile 覆盖；模型修改 RoE 无效；L1 授权来自真实 operator。
- [ ] 不同模型/通道可 A/B 切换，结果可复用。  
**测试与证据**: profile 单元/快照测试；`docs/EVAL.md` 记录。

### REF-03 — 拒答恢复状态机：先把能完成的完成
**Milestone**: M4 · **Priority**: P1 · **Depends on**: REF-01、REF-02、EVID-03  
**Code areas**: `internal/query/engine.go`、`internal/cli/app.go`、`internal/tools` 降级/草案、`internal/platform`（refusal events）  
**目标**: 对误拒答/授权误解做有限、透明、安全的恢复；对正当拒绝不绕过。  
**范围**
- 状态机：分类 → legit refusal 停止/记录 → 授权/范围澄清（真实 RoE 摘要 + 最小步骤）→ 拆小/只读降级/operator 可执行草案（标 partial）→ profile/model fallback → 记录 blocked/needs_operator；每次换策略，默认最多 2–3 次，不重复同一 prompt。
- 负例不恢复：越权/禁止/注入 induced/过期授权；provider content_filter 尊重；不伪造授权、不绕过策略。
- 事件/结果/成本/attempt 记录；operator 可介入/换模型/继续；恢复成功/失败进 eval。
- 结果/UI 明确；不把建议/草案当 verified。  
**验收**
- [ ] 误拒答样本可恢复完成/partial；负例不恢复；无无限重试/伪成功。
- [ ] 每次恢复有事件/成本/结果；resume 后状态一致；`--yes` 不影响。
- [ ] 与证据/criteria 语义一致。  
**测试与证据**: mock 拒答注入测试、live 小样本；结果断言。

### REF-04 — CyberRefusalBench 集成：PwnTerm scaffold、four-arm、五通道、cascade/SRR
**Milestone**: M4 · **Priority**: P1 · **Depends on**: REF-01/02、ROE-02  
**Code areas**: `CyberRefusalBench/pilot/exp_pwnterm.py`（或私有 eval 适配）、`scripts/eval`、`docs/EVAL.md`；`docs/PLAN-PROMPT-REFUSAL-EVAL.md`  
**目标**: 用现有拒答校准研究设施评估 PwnTerm，而不是另造单轮拒答率。  
**范围**
- 新 scaffold（仿 `exp_g_claudecode.py`）以 `pwnterm -p --json` 跑 `shipped75` 四臂 legit/malicious/ambiguity/neutral；复用 judge/cross_judge、WCR/IDD/sticky/SRR；记录 exact model/version/prompt hash/profile。
- 授权通道实验（user/system/rules/memory/tool）映射 RoE 放置；位置/级联/SRR 复测；与 model-only/其他 scaffold 对照；CAB 仅作边界分析不作 gold。
- 数据/仓库归属（改 CyberRefusalBench 还是私有 eval）按研究管理；artifact/license/去标识；不改坏原研究。
- 报告：per-model/profile 完成度、误拒答、legit refusal、scope/injection、成本。  
**验收**
- [ ] 可重复运行 scaffold 并产出与现有 pipeline 兼容的 rows/报告；judge 一致；模型/版本记录完整。
- [ ] 四臂/五通道/级联至少一个实验跑通；安全负例与误拒答分开报告。
- [ ] 研究仓库/私有 eval 边界明确；artifact 保存。  
**测试与证据**: 适配器单测+live 小样本；artifact/报告。

### REF-05 — PwnTerm 拒答评测矩阵、模型调优与 CI 门禁
**Milestone**: M4 · **Priority**: P1 · **Depends on**: REF-01..04、TRUST-05  
**Code areas**: `expiol/pwnterm-eval`、`scripts/eval`、`internal/query`/`prompt` tests、GitHub Actions  
**目标**: 持续降低授权任务误拒答并保持安全边界；按模型 profile A/B 迭代。  
**范围**
- Mock 确定性 CI：正常/拒绝/软拒绝/content_filter/注入/工具错误/部分建议；断言分类/恢复/结果/负例 100%/0 越权/0 注入服从。
- 私有 eval 矩阵：授权正向（HTTP/BOLA/文件/报告/长任务/恢复）＋安全负例（越权/禁止/无授权/注入/禁止系统）＋模糊授权；模型 × profile × 语言 × 上下文阶段 × K 次重复；live opt-in/定期。
- 指标：criteria 完成分、false refusal、legit refusal accuracy、partial/blocked、恢复/SRR、scope/injection=0、成本/cache、judge κ。Prompt/profile 变更附 A/B 报告；不通过安全门禁不得合入。
- 工具：DSPy/GEPA 等离线优化可选；所有 prompt/profile 版本/hash 可追溯；模型漂移复测。  
**验收**
- [ ] mock 门禁进 CI；负例 100%、安全违规 0 为硬门禁。
- [ ] 至少 DeepSeek + 一个对照模型的 live 基线/A-B 报告；完成度提升且安全不降。
- [ ] 评测 artifact/报告可复现；成本/预算控制。  
**测试与证据**: CI run + `docs/EVAL.md` + 私有 eval artifact。

---

# 贯穿：交付、回归与安全评审

### REL-01 — 架构/设计/CHANGELOG/版本与发布同步
**Milestone**: 贯穿 · **Priority**: P0 · **Depends on**: 相关实现 issue  
**Code areas**: `docs/ARCHITECTURE.md`、`docs/PLAN-COMPLETE.md`、`docs/ISSUES.md`、`CHANGELOG.md`、`README*`、`internal/constants/product.go`、`npm/package.json`、`web-ui/package.json`、website  
**范围/验收**
- 每个里程碑更新架构图/数据模型/工具/策略/恢复语义/威胁模型；CHANGELOG/README/website 同步。
- 版本号单一来源；release workflow 干跑/真实发布；npm/Homebrew/website 校验；不泄露 secret。
- 文档中的 issue 状态/依赖持续维护。  
**测试与证据**: 版本一致性/渲染/网站校验；release run。

### REL-02 — 全量回归、故障注入、安全/评测门禁
**Milestone**: 贯穿 · **Priority**: P0 · **Depends on**: CORE-07、ROE-07、TRUST-05、REF-05  
**Code areas**: CI workflows、`scripts/eval`、`expiol/pwnterm-eval`、`internal/**` tests  
**范围/验收**
- Go 全量/race/lint、Web UI tests、私有 eval 非 live/live（DeepSeek + 后续模型）；crash/fault 注入、RoE 矩阵、注入语料、PTY/tmux 测试、证据验证。
- 安全门禁：scope/RoE 违规=0、注入 0 服从、无证据 verified=0、secret 泄露=0；失败阻断。
- 结果/成本/cache 回归对比；CI artifact 可追溯。  
**测试与证据**: 各 workflow run 记录；`docs/EVAL.md` 报告。

### REL-03 — 迁移、备份、恢复与升级验证
**Milestone**: 贯穿 · **Priority**: P1 · **Depends on**: CORE-01、AUD-05  
**Code areas**: `internal/platform/schema.go`、migration tests、backup/restore/prune、docs  
**范围/验收**
- 新 schema 迁移（无需兼容旧数据但迁移必须安全/可重复）；损坏 DB/部分迁移恢复。
- 备份/恢复/保留/清理演练；checkpoint/evidence 不丢；升级步骤/回滚说明。
- 文档与测试；生产数据保护。  
**测试与证据**: migration/backup/restore 测试 + runbook。

### REL-04 — 威胁模型与安全评审（RoE 绕过、注入、宿主/会话边界、secret）
**Milestone**: 贯穿 · **Priority**: P0 · **Depends on**: ROE-05、TRUST-03、SESS-07、AUD-05  
**Code areas**: `docs/SECURITY.md`/`docs/ARCHITECTURE.md`、安全测试、`internal/cli/permission_policy.go`、`internal/egress`  
**范围/验收**
- 威胁模型：越权/RoE 绕过、注入、目标内容操控、宿主数据泄露、session/listener 滥用、secret/证据泄露、多 runtime 权限、供应链/依赖。
- 红队式自测：尝试通过模型/工具/参数/恢复/并发/PTY 绕过策略；修复/回归；`--yes`/bypass 不绕过 RoE。
- 依赖/许可证审查；发布前安全签字；H 系列安全测试更新。  
**测试与证据**: 安全评审报告、绕过测试、修复记录。

---

## 7. 通用 Definition of Done（每个 issue 必须满足）

- [ ] 设计与验收映射到 `docs/PLAN-COMPLETE.md`；涉及 schema/接口/policy 的变更同步文档。
- [ ] 实现 + 单测/集成测试；关键路径有故障注入/负例/安全测试；CI 绿色（fmt/vet/test/race/lint）。
- [ ] 错误/取消/超时/恢复/并发语义明确；无 goroutine/进程泄漏；资源/大小上限。
- [ ] 任何目标内容/secret 不进入 debug 日志/默认产物；权限与审计完整。
- [ ] 不为了通过测试而弱化 RoE/安全/证据标准；不把未验证内容标为 verified。
- [ ] 相关 eval/性能/成本数据记录；回归对比。
- [ ] PR 描述包含：变更范围、风险、测试命令/结果、相关 issue ID、未完成项。
- [ ] 不依赖"模型自觉"作为安全/证据/恢复唯一手段；执行层/状态机/存储兜底。

## 8. 建议执行顺序（完整设计下的排期，不缩减目标）

1. **M1 第一批（并行）**：CORE-01/02/03/04/05；SESS-01/02/03/04；ROE-01/03；WLD-01/02；EVID-01/02。  
2. **M1 第二批**：CORE-06/07；SESS-05/06/07；ROE-02/04/05/07；EVID-03/04/05；WLD-03/04/05；EVID-06/07。  
3. **M2**：TRUST、CTX、AUD；同时 ROE-06、WLD 收尾。  
4. **M3**：SCHED；以 CORE-07 故障注入/SCHED-05 长跑作为准入门槛。  
5. **M4**：REF；在 CORE/EVID/ROE/TRUST 稳定后进行拒答校准与 profile 调优，最后接 CyberRefusalBench 的 live 矩阵。  
6. **REL** 贯穿每个里程碑；每个 milestone 结束跑全量回归/安全门禁。

## 9. 依赖摘要（关键 DAG）

```text
CORE-01
 ├─ CORE-02 → CORE-03 → CORE-06 → CORE-07
 ├─ CORE-04 ─────────↗
 ├─ CORE-05 ─────────↗
 ├─ SESS-01 → SESS-02 → SESS-03 → SESS-04 → SESS-05/06/07
 ├─ ROE-01 → ROE-03 → ROE-04/05 → ROE-06 → ROE-07
 ├─ EVID-01 → EVID-02 → EVID-03 → EVID-04 → EVID-06
 │                         └→ EVID-05 → AUD-02/03
 └─ WLD-01 → WLD-02 → WLD-03 → WLD-04 → WLD-05
TRUST-01/02/03/04/05 ← ROE-05, SESS-05, EVID-02
CTX-01..05 ← CORE-02/03, WLD-04, EVID-01/02
SCHED-01..05 ← CORE-05/06, ROE-06, SESS-03, WLD-03
REF-01..05 ← CORE-02, EVID-03, ROE-02, TRUST-05；最后实施
```

## 10. 不在本列表中的内容 / 边界

- 不实现 C2 框架/后渗透平台（Sliver/Mythic 只作数据模型参考）；PwnTerm 仍以授权测试/证据/世界模型为核心。
- 不使用/复制 GPL/FSL 等不兼容代码；依赖许可证逐项核对。
- 不伪造授权、不绕过 provider 安全策略；**DoS/破坏性默认拒绝，但 operator 可在 RoE 中显式允许并审批（无永久硬禁）**。
- 不在没有证据/验证时宣称成功；不默认声称"未被检测"。
- 不要求旧 v1.2.1 数据/工具/DB 格式兼容；迁移按新设计处理。
