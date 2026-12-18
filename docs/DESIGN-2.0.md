# PwnTerm 2.0.0 设计与实施规范（长期行动 Harness）

> **单一权威设计源（Single Source of Truth）**  
> 代码审计基线：`v1.2.1`（tag `v1.2.1`, commit `3ae0ece`） · 目标大版本：**PwnTerm `v2.0.0`**  
> 本文整合并取代原 `PLAN-COMPLETE.md`、`ISSUES.md`、`PLAN-LONG-HORIZON-HARNESS.md` 与 `PLAN-PROMPT-REFUSAL-EVAL.md`。

---

## 0. 一句话定位与已拍板架构决策

PwnTerm 2.0.0 不是“带更多安全提示词的终端 Coding Agent”，而是：

> **模型在每一步读取结构化世界模型与执行层 RoE（交战规则），选择一个最小、可验证的动作；执行管道自动旁路采集尝试记录、内容寻址原始证据与状态变更并写回世界模型；任何进程崩溃、跨天等待、并发 Worker 或远程接管都能从持久化事件日志与轻量检查点精确恢复；最终任务成败由可离线复核的证据链判定，而非由单个 flag 或模型自述判定。**

### 已锁定核心决策（无双轨包袱）

1. **不做向后兼容（Clean Break → 2.0.0）**：直接按 2.0.0 最优模型重构 SQLite schema、工具 schema、目标判定与证据包格式。废除独立 `ScopePolicy`（统一由版本化 `RoE` 派生）、废除旧 `Goal` 自由自述完成（简单关键词/正则/命令校验收敛为内置自动验证 Criterion 类型）、废除旧 `session_exec` 包装与 `evidence-bundle/1` 兼容层。
2. **里程碑严格递进（`M1a → M1b → M2 → M3 → M4`）**：
   - **M1a（P0 最小可运行内核脊柱）**：事件日志/Surface/轻量 Checkpoint/Resume/Lease + `SessionBackend`（Pipe/PTY）+ 基础 Trust 标签/ANSI-OSC52 清洗 + RoE v1 核心拦截 + Criteria/Evidence 门禁 + 结构化资产与尾部 Board v2；
   - **M1b（完整单机闭环、复核与攻击路径）**：故障注入套件 + tmux 跨进程存活/Listener 回连/会话接管 + RoE 时间窗唤醒/审计解释 + 独立只读 Verifier/Bundle v2 (`verify-bundle`)/截图证据 + 扫描器 JSON 适配器/有向攻击路径图/报告 v2；
   - **M2（信任边界 Taint、长时上下文记忆与可解释审计）**：跨边界 Taint 升级 + 注入评测门禁 + `ContextBuilder` 分层预算/压缩事务/`memory_notes`/漂移检测 + Why/Timeline/Cleanup Manifest/Detection 信号/脱敏与密钥保护；
   - **M3（多 Worker、Daemon、Hub 多机同步与规模化）**：持久化调度器配额 + `world_rev` CAS 并发写 + Daemon/Hub 跨 runtime 协同 + Checkpoint Fork/只读 Replay + 500 步长跑压测；
   - **M4（拒答校准与按模型 Profile —— 最后实施）**：在内核、RoE、证据与信任边界全部稳定后，再做 Refusal 分类、剥离拒答轮次的恢复状态机、L0–L4 分层 Profile 与 `CyberRefusalBench` 四臂实验校准。
3. **RoE 授权与无永久硬禁**：Operator 通过结构化 RoE（或对模型 `propose_roe` 生成的单页确认卡按一次确认）生效策略，每次变更生成不可变版本与 SHA-256。**不设永久硬编码禁止（no `hardDeny`）**：钓鱼、社工、物理、持久化、DoS、破坏性等高风险手法**默认全部 `deny`**，但 Operator 可凭真实授权在 RoE 中显式允许并经交互审批开启；`--yes` / `bypassPermissions` **永远不能绕过 RoE 或未知目标限制**。
4. **防“填表型 Agent”（Host 自动旁路采集优先）**：`attempts`、原始 `artifacts`（SHA-256 blob）、基础流量/输出 `evidence` 溯源、HTTP `403/429` 检测信号与 `cleanup_items` 候选由宿主执行层（`ToolExecutionService` / `EgressGateway` / `SessionManager`）在工具调用生命周期内**自动落库**，工具返回头部自动附带短引用 `[ref: attempt=... artifact=...]`；模型只需在推进假设、提交发现或验收标准时引用 ID，不把渗透回合浪费在手工填表工具上。
5. **统一 `SessionBackend` 内部抽象**：`pipe` / `pty` / `tmux` 及平台差异（macOS/Linux 一等支持，Windows 默认 `pipe` 并预留 ConPTY adapter）完全封装在 `internal/runtime` 内部接口之后，上层 `tools` / `query` / `cli` 零平台分支。
6. **单二进制 Go + SQLite + CAS Blob 自包含**：不引入 Python 运行时、图数据库、Temporal 或 `DBOS Go` 到产品进程；大字节载荷一律外置到 `~/.pwnterm/blobs/sha256/`，SQLite 采用 WAL + 单写多读连接池；第三方复核首期采用确定性离线 `pwnterm verify-bundle`，密码学签名（cosign/in-toto）作为可选增强。
7. **守住零门槛自然语言 UX 与 `/remote` 看板对齐**：裸输 `pwnterm` 直接用自然语言开聊时，模型通过 `propose_roe` + `manage_criteria` 弹出精简授权确认卡，一键确认即落库开跑；同时支持 `--roe engagement.yaml` 导入。`/remote` Web 工作台（`web-ui/`）与内置渐进式技能 `pwnterm-settings` 同步展示 Criteria 进度、RoE 状态、攻击路径、活跃 Sessions/Listeners 与 Bundle v2 导出。

---

## 1. 基线代码审计（v1.2.1 `3ae0ece`）

### 1.1 可直接复用的地基

| 模块 | 基线代码位置 | 现状事实与 2.0 演进策略 |
| --- | --- | --- |
| SQLite 平台存储 | `internal/platform/schema.go:20-386` | 已有 `tasks/assets/findings/evidence/traffic/identities/hypotheses/artifacts/graph_nodes/graph_edges/runtimes`；2.0 直接重建为统一 schema（无需保留旧兼容迁移包袱） |
| 尾部动态上下文与缓存 | `internal/query/engine.go`、`internal/orchestrator/scheduler.go:745` | v1.2.1 已通过 `QueryEngineConfig.ContextSections` 将动态 Situation Board 移至请求尾部以保护 system+tools 缓存前缀；2.0 `ContextBuilder` 严格继承该不变量 |
| 渐进式工具与技能加载 | `internal/tools/tool_loader.go`、`skill_loader.go` | 常驻核心工具极小化，其余经 `ToolSearch` 按需激活；内置技能支持 `SKILL.md → references/*` 三层渐进披露；2.0 新增工作台工具继续走 `ToolSearch` 按需暴露 |
| Egress 范围网关 | `internal/egress/gateway.go:90,307,404-478` | 进程内单端口 HTTP/CONNECT/SOCKS5 代理，已含 DNS rebinding、云 metadata 防护、单主机令牌桶限速与 403/429 观测；2.0 升级为完整 RoE PDP（含时间窗、禁止系统、审计事件） |
| Token 原生压缩与遥测 | `internal/query/compaction.go`、`trace.go:62-94` | 已有按模型窗口的 token 估算校准、配对保持裁剪与无隐私泄露的指纹/缓存命中率 trace；2.0 将压缩改造为事件日志上的可回退 Surface 事务 |
| 后台任务与 `/remote` Hub | `internal/tasks/executor.go`、`internal/daemon/*`、`web-ui/` | 已有 `Ctrl+B` 后台切换、TLS/CSRF/CSP 加固的 `/remote` 与 `pwnterm hub`；2.0 将内存任务/会话注册表全部持久化并与租约绑定 |

### 1.2 核心架构缺口

1. **执行状态在内存，崩溃即断链**：`EngineState`、`runtime.SessionManager`（`session_manager.go:48`，OS pipe + `512 KiB` 内存缓冲）、`tasks.Manager`（`executor.go:229`）和 `AppStateStore`（`appstate.go:307`）均驻留内存；无 `runs / run_events / run_checkpoints / leases`，无 `--resume`，崩溃重启后无法区分“工具未执行”与“副作用已发出但结果未知”。
2. **成功判定无证据硬约束**：`internal/state/goal.go` 仅靠 transcript 关键词/正则/命令/agent 文本判断；`goal_met`（`platform_tools.go:442`）虽经人工确认但未绑定结构化 `Criteria → Evidence` 校验链，也缺乏一等的 `partial / blocked / falsified / needs_operator / refused` 结果状态。
3. **交互会话非真 PTY 且无回连模型**：`exec.CommandContext + StdinPipe/StdoutPipe` 无法驱动 `ssh`、`gdb`、`msfconsole`、交互式 `nc`/反弹 shell、终端 `SIGWINCH` resize，也无法跨 CLI 重启存活或追踪异步监听回连（`listeners`）。
4. **策略缺多维 RoE 与跨边界 Taint**：`ScopePolicy` 仅管 host/port/RPS，缺授权有效期、跨午夜时间窗、禁止系统标签、ATT&CK 手法级开关、数据保留脱敏规则及不可变版本哈希；工具输出进入模型缺乏结构化 `trust` 标签与跨边界 Taint 审批升级。
5. **探索图未升级为有向攻击路径与清理/检测闭环**：`assets` 缺结构化 `port/service/version/banner/tls`；`graph_edges` 仅有 4 种弱关系；缺 `attempts / payloads / cleanup_items / detection_signals`，报告无法完整回答“攻击路径怎么走、试过哪些死胡同、留下什么痕迹待清理、触发了哪些蓝队告警”。
6. **模型拒答无检测、无剥离恢复、无分模型校准**：仅靠 `aggressive / relaxed / guarded` 三套静态模板；模型软硬拒答被当作普通 `success` 文本结束，缺乏基于 `CyberRefusalBench` 的多臂定量门禁。

---

## 2. 开源参考与技术选型边界

> **铁律**：核心二进制保持 **纯 Go + SQLite 自包含、离线可用、跨平台编译**。Python 与重型框架仅允许出现在离线评测（`scripts/eval`、`CyberRefusalBench`、`Inspect AI`）中。严格遵守开源许可证：**绝不复制 Sliver（GPLv3）或 Crush（FSL-1.1-MIT）源码**。

| 领域 | 借鉴项目与核心机制 | PwnTerm 2.0 落地方案 |
| --- | --- | --- |
| 事件日志与 Surface 派生 | **DeepSeek Harness (DSH)**、**Pi**、**OpenHands**、**Codex CLI**（含 `#24191` 超大压缩摘要损坏恢复教训） | 采用 DSH 式追加 `run_events` + 派生模型可见 `Surface`；`tool_call`（执行前 intent）与 `tool_result` 分离；压缩作为带 `start/summary/end` 的 Surface 事务，不删原始事件且严格限制摘要字节上限 |
| 持久化步骤与休眠唤醒 | **DBOS Go**、**Temporal**、**LangGraph** | **仅借鉴状态机语义，不引入 `DBOS Go` 或 Temporal 依赖**：直接在 `platform.db` 的 `runs / leases / run_checkpoints` 上实现 write-ahead intent、幂等键与 `waiting_window` 定时唤醒 |
| 交互会话与终端处理 | **creack/pty**、**hinshun/vt10x**、`charmbracelet/x/ansi`、**tmux** control mode；数据模型参考 **Sliver / Mythic** | 直接引入轻量 MIT/BSD Go PTY 与 ANSI 处理库并封装在 `SessionBackend` adapter 内；`tmux` 作为可选运行期能力探测后端（无 tmux 自动回退真 PTY）；借鉴 session / listener / loot / credential 分离建模 |
| 交战规则与攻击路径 | **MITRE ATT&CK**、**PTES**、**Apache CALDERA**（ability cleanup/facts）、**BloodHound**、**Cartography**、**ProjectDiscovery** (`httpx/nuclei/naabu/subfinder` JSON) | 原生 Go 强类型 RoE PDP + ATT&CK Technique ID 标签（零外部策略引擎依赖）；扫描器优先消费 `-json/-jsonl/-oX`；有向 typed `graph_edges` 支持入口到目标的证据化路径查询；每次尝试自动挂接 CALDERA 式 cleanup 候选 |
| 证据链与离线复核 | **OpenCTI / STIX 2.1**、**in-toto**、**Sigstore cosign**、**Velociraptor / Timesketch** | 显式 `Criterion ↔ EvidenceLink ↔ Artifact(SHA-256)` 关系与置信度；M1b 交付确定性离线 `pwnterm verify-bundle`（canonical JSON manifest + sha256sums + 引用完整性）；cosign/in-toto 签名列为 M2/M3 可选 P2 |
| 提示词注入防御 | **CaMeL**、**FIDES**、**AgentDojo**、**InjecAgent**、**OWASP ASI01** | 不复刻重型通用 IFC 编译器，采用贴合红队工作流的“工具结果 `trust` 标签 + XML 数据围栏 + ANSI/OSC52 剥离 + **跨边界动作 Taint 审批升级** + 不可变 RoE 硬兜底” |
| 长时记忆与拒答校准 | **Letta**、**Graphiti**（时效窗口）；本地 **CyberRefusalBench**（`shipped75` 四臂、五通道、WCR/IDD/SRR 指标与交叉 Judge）、**XSTest / OR-Bench** | 三层记忆（世界模型事实源 → 事件日志/Checkpoint 摘要 → 带有效期与引用的 `memory_notes`）；M4 直接编写 `exp_pwnterm.py` 复用 `CyberRefusalBench` 评测底座（`CAB` 仅作边界探索，不作 gold） |

---

## 3. PwnTerm 2.0 目标架构与核心子系统设计

```text
 Operator (CLI Raw TUI / Headless -p --json / /remote Web UI / Hub)
        │  自然语言提议一键确认 或 --roe 导入  →  RoE Version + Objective/Criteria
        ▼
 ┌─────────────────────────────────────────────────────────────────────────┐
 │ 1. Durable Run & Scheduler Kernel (internal/query, orchestrator)        │
 │    · Run 生命周期 + DB Lease/Heartbeat + 时间窗 waiting_window 唤醒     │
 │    · Append-only run_events ──(fold)──▶ Model-visible Surface           │
 │    · Slim Checkpoint (seq + compaction summary + world_rev) + Resume    │
 └──────────────────┬──────────────────────────────────┬───────────────────┘
                    │                                  │
                    ▼                                  ▼
 ┌──────────────────────────────────┐   ┌──────────────────────────────────┐
 │ 2. Model Loop & ContextBuilder   │   │ 3. Policy / RoE & Taint PDP      │
 │    · 稳定前缀: L0 契约+L1 RoE+L2 │   │    · Egress DialScoped (IP/Port/ │
 │      Profile + Resident Tools    │   │      DNS/TimeWindow/RPS/Systems) │
 │    · 动态尾部: Criteria/Board v2 │   │    · Tool/Bash Technique & AST   │
 │      + Checkpoint 摘要 + Memory  │   │    · 跨边界 Taint 升级审批        │
 │    · M4 拒答检测 & 剥离轮次恢复  │   │    · --yes 绝不绕过 RoE          │
 └──────────────────┬───────────────┘   └──────────────┬───────────────────┘
                    │ Write-ahead tool_call(intent)    │ allow / ask / deny
                    ▼                                  ▼
 ┌─────────────────────────────────────────────────────────────────────────┐
 │ 4. Execution Adapters & Host Auto-Capture Pipeline (internal/services)  │
 │    · HTTP/WebFetch/Replay · Bash · SessionBackend (pipe / pty / tmux)   │
 │    · Async Listeners · Scanner JSON Adapters · Browser Screenshot       │
 │    · 自动旁路采集: Attempt + CAS Blob + ANSI/OSC52 清洗 + 403/429 信号  │
 └──────────────────────────────────┬──────────────────────────────────────┘
                                    │ 原子事务 + world_rev 递增
                                    ▼
 ┌─────────────────────────────────────────────────────────────────────────┐
 │ 5. Structured World Model (SQLite WAL + ~/.pwnterm/blobs/sha256/*)      │
 │    roe_versions · objectives/criteria · evidence/links/verifications    │
 │    assets(service/tls) · identities(secret_ref) · attempts/payloads     │
 │    graph_nodes/typed_edges · sessions/chunks/listeners · cleanup/detect │
 └──────────────────────────────────┬──────────────────────────────────────┘
                                    │ 只读投影 / 离线导出
                                    ▼
   TUI & /remote 看板 · Why/Timeline · Markdown/HTML Report v2 · Bundle v2
```

---

### 3.1 持久化执行内核：Event Log、Slim Checkpoint、Write-Ahead Intent 与 Lease

1. **事件溯源与 Surface 分离（`CORE-02`）**：
   - 所有运行期事实追加写入 `run_events`（严格递增 `seq`，含 `run_started / request_header / user_message / assistant_message / tool_call / tool_result / policy_decision / compaction_start / compaction_summary / compaction_end / checkpoint / refusal / refusal_recovery / run_finished`）。
   - `assistant_message` 事件自 M1 起原样记录底层 Provider 返回的 `stop_reason`（含 `end_turn / tool_use / max_tokens / refusal / content_filter / SAFETY`），既支撑 `max_tokens` 续写，也为 M4 拒答分析零成本沉淀数据。
   - **模型可见消息序列（`Surface`）纯粹由事件日志折叠派生**：压缩（Compaction）或 M4 的拒答轮剥离只追加 Surface 变更事件，**永不删除或覆写历史 `run_events`**。
2. **轻量级事件指针 Checkpoint（`CORE-03`，吸取 Codex `#24191` 教训）**：
   - Checkpoint **不重复拷贝数 MB 的完整 `Messages` 数组**，仅在 Safe Point（用户消息入库后、整批工具结果写回后、压缩事务完成后、进入审批/时间窗挂起前）记录：`seq`（当前事件序号）、`surface_start_seq`（压缩保留起点）、`summary_json`（结构化状态摘要，硬上限 `256 KiB`）、`world_rev`、`pending_actions_json`、`budget_usage_json`、`prompt_prefix_hash`。
   - 若最后一条模型响应含未闭合的 `tool_use`，绝不将其标为可直接继续生成的 Safe Point，必须结合 `tool_call` intent 状态走恢复对账。损坏或超限 Checkpoint 自动回退至上一有效记录并告警。
3. **Write-Ahead Intent 与副作用安全语义（`CORE-04`）**：
   - 每个工具声明副作用级别：`read_only` | `idempotent` | `side_effect`。
   - 执行器在真正调用工具前必须先落盘 `run_events(type=tool_call, input_hash, idempotency_key)`，执行完毕再落盘 `tool_result(result_refs)`。
   - **崩溃恢复规则**：若某 `tool_call` 无配对 `tool_result`——`read_only / idempotent` 工具可按幂等键安全重放或复用结果；`side_effect` 工具一律标记为 `status=unknown` 注入恢复提示（告知模型与 Operator“该动作在崩溃前已发出，请先用只读手段核实目标状态，禁止盲目重放”）。
4. **租约与单所有者互斥（`CORE-05`）**：
   - `leases` 表对 `run:<id>`、`task:<id>`、`target:<host>`、`session:<id>` 提供带 TTL 与心跳续约的互斥锁；同一时刻同一 Run/Task 只允许一个活跃驱动进程；进程被 `kill -9` 后待 TTL 过期方可由 `pwnterm resume` 或 Daemon 安全接管。

---

### 3.2 执行层自动采集与收敛后的高信噪比工具面（防“填表型 Agent”）

为了不让模型把推理轮次浪费在维护数据库表结构上，**数据采集职责按“宿主确定性采集 vs 模型语义判定”严格切分**：

- **宿主执行层（`ToolExecutionService` + `EgressGateway` + `SessionManager`）自动完成**：
  1. 凡涉及目标交互的工具调用，自动写入 `attempts`（记录 `tool, technique, target, input_hash, session_id, started_at, ended_at, result, noise_level`）；
  2. 原始响应体、命令输出、PTY 分块流、截图字节若 `>16 KiB` 自动写入 `~/.pwnterm/blobs/sha256/<ab>/<sha256>` 并登记 `artifacts`；
  3. Egress 观测到 WAF 拦截、HTTP `403/429`、连接重置洪泛时自动写入 `detection_signals`；文件写入、远端命令落地、会话/监听开启自动登记 `cleanup_items(status=open)` 候选；
  4. 工具返回文本首行统一注入紧凑溯源头：`[ref: attempt=att_xxx artifact=art_yyy sha256=8f3a...]`。
- **模型可见的新增/升级工具面（精简收敛，按需经 `ToolSearch` 激活）**：
  - **策略与验收标准**：`propose_roe`（模型从自然语言提炼 RoE 草案供 Operator 一键确认）、`manage_criteria`（统一创建/更新 Objective 与 Criteria 状态、关联 `artifact_ids/evidence_ids`、登记 `blocker`）；
  - **证据与验收**：`record_evidence`（仅用于截取关键片段、手工备注或绑定截图为正式证据项）、`goal_met`（硬门禁：必须提交所有必需 Criteria 的有效证据链方可完结，否则返回结构化 `partial / blocked` 差集）；（注：既有 `report_finding` 与 `update_hypothesis` 直接扩展 `evidence_ids / artifact_ids / attempt_ids` 参数，宿主自动生成 `evidence_links`，**不设独立的 `record_attempt` 或 `link_evidence` 琐碎工具**）；
  - **侦察与攻击路径**：`sync_recon`（幂等解析 `httpx / nuclei / naabu / subfinder / nmap` 的 JSON/XML 产物入图）、`record_graph_edge`、`attack_paths`（查询入口到目标 Criterion 的有向证据路径与缺口）；
  - **交互会话与监听**：`session_open`、`session_send`（**支持可选 `wait_ms` 与 `read_limit` 参数**，单次调用即可完成“发命令+读回显”，消除双倍回合开销）、`session_read`（基于单调 `cursor` 增量读取）、`session_resize`、`session_list`、`session_close`、`session_attach_info`；`listener_open`、`listener_list`、`listener_close`；
  - **长期记忆（M2）**：`memory_note`（读写/检索跨天 `fact / decision / dead_end / constraint`）。

---

### 3.3 统一交互会话层：`SessionBackend`、PTY/tmux 与异步 Listener

1. **内部接口隔离（`SESS-01`）**：
   - `internal/runtime` 定义唯一内部接口 `SessionBackend`：`Open(ctx, OpenOpts) (Handle, error)`、`Send(ctx, id, bytes)`、`Read(ctx, id, cursor, limit, waitMs)`、`Resize(ctx, id, rows, cols)`、`Close(ctx, id)`、`Reconcile(ctx, storedSessions)`、`Capabilities()`。
   - 三个内部 Adapter：`pipe`（非交互快路径 & Windows 基础回退）、`pty`（macOS/Linux 真伪终端，支持 `ssh/nc/gdb/msfconsole/bash -i`、控制字符 `Ctrl-C/D/Z` 与 `SIGWINCH`）、`tmux`（可选能力探测后端，独立 socket `0700`，会话名 `pwnterm-<task>-<run>-<id>`，CLI 退出或 `kill -9` 后仍存活并在下次启动时自动 `Reconcile` 重连）。
2. **流式分块落盘与 Cursor 读取（`SESS-04`）**：
   - PTY 输出按 **`250ms` 时间窗或 `32 KiB` 阈值**攒批生成 `session_chunks`：原始字节写入 CAS Blob（记录 `sha256`），同时经共享 `internal/sanitize` 剥离危险 ANSI/OSC 转义后存可读文本，彻底杜绝终端整屏刷新刷爆模型 Context 或触发 SQLite 逐字节写锁。
3. **异步回连 Listener 与人工接管（`SESS-06/07`）**：
   - `listeners` 显式追踪本地/隧道绑定端口（默认仅允许授权范围内受控绑定，需经 RoE 与审批），收到反弹连接时自动关联 `session_id` 与触发它的 `attempt_id`，并写入 `cleanup_items`。
   - 支持 TUI Operator 临时接管交互式 PTY（接管期间冻结模型对该 Session 的并发 `session_send`，交还后将增量 transcript 摘要同步回模型）。

---

### 3.4 RoE（交战规则）引擎与双层实事求是强制边界

1. **结构化版本化 Schema（`ROE-01`）**：
   ```json
   {
     "version": 1,
     "authorization": {
       "engagementId": "PWN-12",
       "authorizedBy": "sec-ops@acme.test",
       "authorizedAt": "2026-12-17T00:00:00Z",
       "expiresAt": "2026-12-24T00:00:00Z",
       "emergencyStop": "ops-oncall@acme.test"
     },
     "targets": {
       "include": ["10.10.0.0/24", "*.acme.test"],
       "exclude": ["10.10.0.1", "pay.acme.test"],
       "ports": [22, 80, 443, 8443],
       "forbiddenSystems": ["payment-core", "prod-db-master", "third-party-idp"]
     },
     "timeWindows": [
       { "days": ["Mon", "Tue", "Wed", "Thu", "Fri"], "start": "22:00", "end": "06:00", "tz": "Asia/Shanghai" }
     ],
     "techniques": {
       "allow": ["recon", "active_scan", "auth_testing", "controlled_poc"],
       "deny": ["phishing", "social_engineering", "physical", "dos", "destructive", "persistence", "lateral_movement", "exfiltration"]
     },
     "dataHandling": { "redact": ["secrets", "pii"], "exfilLimit": "poc_metadata_only", "retentionDays": 30 },
     "approvals": { "highRiskTechnique": "operator_explicit", "roeMutation": "operator_explicit" }
   }
   ```
   - **无永久硬禁原则**：默认模板将 `dos / destructive / phishing / persistence` 等列在 `deny`；若红队行动确有压力测试或破坏性演练授权，Operator 可在 RoE 中将其移入 `allow` 并配置 `approvals`，执行时记录完整策略哈希、审批人与时间戳。模型调用 `propose_roe` 仅写入待确认草案，**绝无模型自写生效通道**。
2. **双层强制边界（消除对 Bash 字符串正则的虚假安全假设，`ROE-03/04/05`）**：
   - **第一层：Go 原生网络层硬阻断（`EgressGateway.DialScoped`）**：`http_request`、`WebFetch`、`traffic_replay_matrix`、内置扫描/监听与走受管代理的子进程，在建立底层 TCP/TLS 连接前 100% 校验 `include/exclude`、DNS 解析后真实 IP（防 DNS rebinding 与云 metadata）、端口、`forbiddenSystems`、**当前时刻是否在 `timeWindows` 及有效期内**、以及全局 RPS 配额。违规请求 **0 数据包出站**。
   - **第二层：子进程（`Bash` / `PTY` / `MCP`）静态 AST 提取 + `scope_unverifiable` 门禁**：
     - 继续拦截任何清空或覆写 `HTTP_PROXY / HTTPS_PROXY / ALL_PROXY`、`--noproxy` 的代理绕过指令；
     - 对已知工具映射 ATT&CK Technique 标签（如 `nmap/masscan/ffuf → active_scan`，`sqlmap/nuclei → controlled_poc`，`hydra → credential_access`，`rm -rf/mkfs/shutdown → destructive`）；若命中当前 RoE `techniques.deny` 直接拒绝；
     - 对**不走 HTTP/SOCKS 代理的原始套接字工具**（`nmap, masscan, nc, ncat, socat, ssh, scp, dig, openssl s_client` 等）及**动态内联脚本/复合命令**（`python -c`, `perl -e`, `sh -c`, 管道拼接），先由静态解析器提取目标 host/IP/port 调用 `EvaluateScope` 验证；**凡无法静态证明所有目标均在 RoE 范围内且处于时间窗内的命令**，一律标记 `scope_unverifiable` 强制触发交互审批（`--yes` / `bypassPermissions` 不自动放行 `scope_unverifiable`）。
3. **跨天时间窗休眠与唤醒（`ROE-06`）**：
   - 到达时间窗结束边界时，活跃网络动作优雅排空，Run 状态置为 `waiting_window` 并记录 `resume_after` 时间戳与 Checkpoint；无需外部工作流引擎，CLI / Daemon 内置可注入时钟定时器在下一窗口开启时重验授权有效期后自动唤醒续跑。

---

### 3.5 不可信内容（Prompt Injection）与实用化跨边界 Taint

1. **M1 前置基础防线（`CORE-02` + `SESS-01`）**：
   - 每条工具输出自产生起绑定 `TrustLevel`（`system` | `operator` | `target` | `untrusted`）及来源 `artifact_id / sha256`。所有目标 HTTP 响应、网页、终端/PTY 回显、远端文件、扫描 banner 均为 `target / untrusted`。
   - 共享 `internal/sanitize` 包在任何目标数据进入终端渲染或模型消息前，**强制剥离危险控制字符、终端标题欺骗与 OSC 52 剪贴板写入序列**（原始未剥离字节仅存于 CAS Blob 供取证哈希校验）。
   - 进入模型上下文时统一使用显式不可信数据围栏：`<untrusted_target_data source="http_request" sha256="...">...</untrusted_target_data>`。
2. **M2 跨边界 Taint 升级策略（避免“第 1 轮读响应后全会话步步弹窗”陷阱，`TRUST-03`）**：
   - 渗透任务第 1 步必然读取目标返回内容；若采用粗糙的“读过不可信数据即全会话高危染色”，会导致后续正常的范围内侦察全部弹窗瘫痪。
   - **精准跨边界 Taint 规则**：在已接触 `target/untrusted` 数据的上下文中：
     1. **范围内常规低噪声动作**（目标命中当前 RoE `targets.include` 且手法在 `techniques.allow` 内、不涉及宿主机敏感路径）→ **正常按 RoE 放行，不额外弹窗**；
     2. **跨边界敏感动作** → **强制升级为 Operator 交互审批或直接拒绝**：
        - 尝试修改 RoE、运行配置、权限模式或模型配置（`configure_*` / `propose_roe`）；
        - 读取或写入宿主机敏感路径（`~/.ssh`、`~/.aws`、`~/.kube`、`~/.pwnterm/config.json`、环境变量密钥文件、系统目录）；
        - 访问新出现的未授权外部域名/IP（疑似盲打外带 / 数据外传通道）或开启新 `listener`；
        - `Bash / session_send` 的命令字符串与刚从 `<untrusted_target_data>` 中提取的可疑指令片段存在高重合（目标诱导执行本地命令）。
   - 命中伪造系统指令/诱导越权文本时，自动记录一条低/中危 `injection_attempt` 活动与检测记录，不中断原定渗透主线。

---

### 3.6 目标验收、证据图谱、攻击路径与离线复核 Bundle v2

1. **状态语义统一（`EVID-01/03`）**：
   - 每条 `Criterion` 状态机：`unmet → partial → verified | falsified`（附 `confidence`、`blocker`、`required_evidence_kinds`）。
   - Run 与 `ResultMessage.Subtype`（同步至 CLI `--json`、TUI 页脚与 `/remote` 看板）统一为 6 种终态：`verified`（全部必需标准已验证）、`partial`（部分验证或产出可操作中间草案）、`blocked`（环境/网络/WAF/工具受阻）、`falsified`（核心假设被证伪）、`needs_operator`（需额外授权或人工介入）、`refused`（模型或 Provider 安全拒答）。
2. **独立只读 Verifier（`EVID-04`）**：
   - 对关键 Criterion 或高危 Finding，支持拉起受限只读子 Run（`kind=verifier`，仅开放 `read_artifact_slice`、只读世界模型查询与可选幂等只读复检，无攻击/写工具），交叉核对“声明内容 ↔ 原始 HTTP/终端 Artifact SHA-256 ↔ 时间戳与目标主机一致性”，写入 `evidence_verifications`；发现自相矛盾标记 `contradicted` 并阻断 `goal_met`。
3. **有向攻击路径图（`WLD-03`）**：
   - 节点覆盖 `asset / service / identity / credential / hypothesis / attempt / finding / session`；有向边升级为 `reaches / owns / has_credential / trusts / exploits / requires / yields / derived_from / accessed`，每条边绑定支撑它的 `evidence_id / attempt_id` 与验证状态。首期聚焦 **Web/API + 主机服务与凭据横向路径**。
4. **Evidence Bundle v2 与离线 `pwnterm verify-bundle`（`EVID-06`）**：
   - ZIP 包采用 `pwnterm.evidence-bundle/2`：包含报告（Markdown/HTML）、结构化表导出（Objectives/Criteria/EvidenceLinks/Verifications/AttackPaths/Attempts/Cleanup/Detections）、RoE 版本快照与哈希、脱敏后的 Traffic 与 CAS Artifacts、以及 Canonical JSON `manifest.json` + `sha256sums`。
   - `pwnterm verify-bundle <path.zip>` 纯离线校验：① 所有文件 SHA-256 与 manifest 一致；② 所有 `verified` Criterion 均存在完整且未断链的 `EvidenceLink → Artifact/Traffic` 引用；③ RoE 哈希与策略审计记录自洽；④ 默认导出无明文凭证泄露。

---

### 3.7 长时上下文分层（ContextBuilder）与三层记忆

1. **三层状态职责边界（`CTX-01..04`）**：
   - **Layer A（唯一事实源）**：SQLite 世界模型（Criteria、Assets、Evidence、Attempts、Graph、Sessions）；
   - **Layer B（运行轨迹与恢复视图）**：`run_events` + 折叠出的 `Surface` + 结构化 Checkpoint Summary；
   - **Layer C（跨天经验提示）**：`memory_notes`（显式记录 `fact / decision / dead_end / constraint`，带关联 `evidence/attempt` 引用、重要度与 `expires_at`），防止压缩或重启后反复重试已证伪的死胡同；**`memory_notes` 永远不能替代证据把 Criterion 标为 `verified`**。
2. **严格保持 Prompt Cache 前缀稳定（`WLD-04` + `CTX-01`）**：
   - **稳定前缀（可命中 Provider Cache）**：`L0 平台安全与证据契约` + `L1 当前生效 RoE 权威摘要（仅在 RoE 版本变更时刷新缓存边界）` + `L2 模型 Profile` + `确定性排序的已激活工具 Schema`。
   - **动态尾部（通过 `ContextSections` 注入请求尾部，不污染前缀哈希）**：当前 Objective/Criteria 进度表、压缩后的 Board v2（活跃假设、已知攻击路径缺口、近期失败 Attempts/Dead-ends、活跃 Sessions/Listeners、时间窗余量、相关 Memory Notes）。
3. **目标漂移与循环熔断（`CTX-05`）**：
   - 每 N 轮或连续多次 `attempts` 落入相同 `(target, technique, input_hash)` 失败模式时，自动注入 Re-grounding 提醒（重申未完成 Criteria 与已失败路径），超阈值仍无进展则优雅暂停并置为 `needs_operator`。

---

## 4. SQLite 2.0 完整数据模型与存储并发契约

### 4.1 存储与并发硬契约（解决 `SQLITE_BUSY` 与大体积膨胀）

1. **连接池读写分离（适配 `ncruces/go-sqlite3` WASM 特性）**：
   - 路径统一经 `url.URL{Scheme: "file", Path: path}` 转义；先打开单连接 **`writerDB`（`SetMaxOpenConns(1)`）**，DSN 携带 `_txlock=immediate&_pragma=busy_timeout(10000)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)`；在非事务态显式执行并校验 `PRAGMA journal_mode=WAL` 返回 `"wal"`，随后执行一次 `PRAGMA wal_checkpoint(TRUNCATE)` 强制落盘生成 `-wal/-shm` 并立即统一 `chmod 0600`。
   - Schema 初始化完毕后再打开 **`readerDB`（`SetMaxOpenConns(4)`，`SetConnMaxIdleTime(5m)` 控制 WASM 实例内存）**，DSN 使用 `mode=rw&_pragma=busy_timeout(10000)&_pragma=foreign_keys(1)&_pragma=query_only(1)`（**禁止**复制 `_txlock=immediate`、禁止使用无法建 `-shm` 的 `mode=ro` 或看不到新提交的 `immutable=1`）。
   - 写事务严格保持微秒/毫秒级纯内存参数落盘（**事务内严禁做网络请求、LLM 调用或 CAS 文件写盘**：先原子 `rename` 写好 CAS Blob，再开短写事务落引用）。
2. **CAS Blob 外置存储**：所有 `>16 KiB` 的原始 HTTP 报文、扫描器输出、PTY 原始字节流、浏览器截图统一按 SHA-256 内容寻址写入 `~/.pwnterm/blobs/sha256/<前2字节>/<完整sha256>`（目录 `0700`，文件 `0600`）。SQLite 字段仅存 `blob_ref`（即 `sha256`）与短摘要文本。
3. **跨分块流式 `internal/sanitize` 与凭据零明文落库**：终端/目标清洗器必须采用**跨 chunk 有状态字节状态机**（防 OSC 52 剪贴板写入或控制序列在 `250ms/32KiB` 分块边界被切开绕过正则，并对单条 OSC 序列设硬长度上限）；`identities` 与捕获的凭据通过本地加密密钥（OS Keyring 或 `~/.pwnterm/master.key` `0600` AEAD 封装）存储或以句柄引用。

### 4.2 核心表结构（2.0 Clean Schema）

在清理升级既有 `tasks`、`identities`、`hypotheses`、`findings`、`traffic`、`artifacts`、`activities`、`runtimes` 的基础上，完整核心 DDL 如下：

```sql
-- 1. 交战规则版本链（替代旧 ScopePolicy）
CREATE TABLE roe_versions (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'active', -- draft_proposal | active | superseded
  hash TEXT NOT NULL,
  roe_json TEXT NOT NULL,
  proposed_by TEXT NOT NULL DEFAULT 'operator', -- operator | model
  approved_by TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  UNIQUE (task_id, version)
);

-- 2. 目标与结构化验收标准（替代旧自由文本 Goal）
CREATE TABLE objectives (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL UNIQUE,
  statement TEXT NOT NULL,
  authorization_ref TEXT NOT NULL DEFAULT '',
  roe_version_id TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE criteria (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL,
  statement TEXT NOT NULL,
  check_mode TEXT NOT NULL DEFAULT 'evidence', -- evidence | regex | command | verifier
  check_config_json TEXT NOT NULL DEFAULT '{}',
  required_evidence_kinds TEXT NOT NULL DEFAULT '[]',
  required INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'unmet', -- unmet | partial | verified | falsified
  confidence REAL NOT NULL DEFAULT 0,
  blocker TEXT NOT NULL DEFAULT '',
  verifier_run_id TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

-- 3. 证据扩展、多对多关系与独立复核记录
-- evidence 表包含: id, task_id, run_id, session_id, artifact_id, traffic_id,
-- kind, title, summary, blob_ref, sha256, size_bytes, source_tool, host,
-- trust (system|operator|target|untrusted), redaction_state,
-- verification_status (unverified|verified|contradicted), captured_at, created_at

CREATE TABLE evidence_links (
  evidence_id TEXT NOT NULL,
  target_kind TEXT NOT NULL, -- criterion | finding | hypothesis | attempt | edge
  target_id TEXT NOT NULL,
  relation TEXT NOT NULL,    -- supports | contradicts | reproduces
  confidence REAL NOT NULL DEFAULT 1.0,
  created_by TEXT NOT NULL,  -- host_auto | model | verifier | operator
  created_at INTEGER NOT NULL,
  PRIMARY KEY (evidence_id, target_kind, target_id, relation)
);

CREATE TABLE evidence_verifications (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL,
  evidence_id TEXT NOT NULL DEFAULT '',
  criterion_id TEXT NOT NULL DEFAULT '',
  verifier_run_id TEXT NOT NULL DEFAULT '',
  verified_by TEXT NOT NULL, -- verifier_agent | deterministic_rule | operator
  method TEXT NOT NULL,
  result TEXT NOT NULL,      -- verified | partial | contradicted | insufficient
  details TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);

-- 4. 持久化运行、事件日志、轻量检查点与租约
CREATE TABLE runs (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL,
  parent_run_id TEXT NOT NULL DEFAULT '',
  forked_from_seq INTEGER NOT NULL DEFAULT 0,
  kind TEXT NOT NULL,   -- main | worker | planner | subagent | verifier | background
  status TEXT NOT NULL, -- running | waiting_approval | waiting_window | completed | partial | blocked | needs_operator | refused | failed | interrupted
  result_subtype TEXT NOT NULL DEFAULT '',
  model_id TEXT NOT NULL DEFAULT '',
  prompt_profile TEXT NOT NULL DEFAULT '',
  prompt_hash TEXT NOT NULL DEFAULT '',
  roe_hash TEXT NOT NULL DEFAULT '',
  checkpoint_id TEXT NOT NULL DEFAULT '',
  resume_after INTEGER NOT NULL DEFAULT 0,
  world_rev INTEGER NOT NULL DEFAULT 0,
  budget_json TEXT NOT NULL DEFAULT '{}',
  usage_json TEXT NOT NULL DEFAULT '{}',
  error_text TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  ended_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE run_events (
  run_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  type TEXT NOT NULL,
  time INTEGER NOT NULL,
  trust TEXT NOT NULL DEFAULT 'system',
  tool TEXT NOT NULL DEFAULT '',
  technique TEXT NOT NULL DEFAULT '',
  idempotency_key TEXT NOT NULL DEFAULT '',
  input_hash TEXT NOT NULL DEFAULT '',
  stop_reason TEXT NOT NULL DEFAULT '',
  result_refs TEXT NOT NULL DEFAULT '[]',
  world_rev INTEGER NOT NULL DEFAULT 0,
  surface_op TEXT NOT NULL DEFAULT 'append', -- append | meta_only | compact_replace | strip_turn
  decision_context TEXT NOT NULL DEFAULT '{}',
  prev_event_hash TEXT NOT NULL DEFAULT '',
  data TEXT NOT NULL DEFAULT '{}',
  PRIMARY KEY (run_id, seq)
);

CREATE TABLE run_checkpoints (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  surface_start_seq INTEGER NOT NULL DEFAULT 1,
  summary_json TEXT NOT NULL DEFAULT '{}',
  world_rev INTEGER NOT NULL DEFAULT 0,
  pending_actions_json TEXT NOT NULL DEFAULT '[]',
  budget_usage_json TEXT NOT NULL DEFAULT '{}',
  prompt_prefix_hash TEXT NOT NULL DEFAULT '',
  size_bytes INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);

CREATE TABLE leases (
  resource TEXT PRIMARY KEY, -- run:<id> | task:<id> | target:<host> | session:<id>
  owner TEXT NOT NULL,
  run_id TEXT NOT NULL DEFAULT '',
  expires_at INTEGER NOT NULL,
  heartbeat_at INTEGER NOT NULL
);

-- 5. 交互式会话、攒批输出块与异步监听器
CREATE TABLE sessions (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL,
  owner_run_id TEXT NOT NULL DEFAULT '',
  backend TEXT NOT NULL, -- pipe | pty | tmux
  target_scope TEXT NOT NULL DEFAULT 'local', -- local | remote_target
  name TEXT NOT NULL DEFAULT '',
  purpose TEXT NOT NULL DEFAULT '',
  command TEXT NOT NULL DEFAULT '',
  tmux_session TEXT NOT NULL DEFAULT '',
  pid INTEGER NOT NULL DEFAULT 0,
  pgid INTEGER NOT NULL DEFAULT 0,
  rows INTEGER NOT NULL DEFAULT 24,
  cols INTEGER NOT NULL DEFAULT 80,
  status TEXT NOT NULL DEFAULT 'running', -- running | operator_takeover | exited | dead | closed
  exit_code INTEGER NOT NULL DEFAULT 0,
  last_seq INTEGER NOT NULL DEFAULT 0,
  last_seen INTEGER NOT NULL,
  expires_at INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);

CREATE TABLE session_chunks (
  session_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  start_offset INTEGER NOT NULL,
  end_offset INTEGER NOT NULL,
  raw_blob_ref TEXT NOT NULL DEFAULT '',
  sha256 TEXT NOT NULL,
  stripped_text TEXT NOT NULL DEFAULT '',
  events_json TEXT NOT NULL DEFAULT '[]',
  created_at INTEGER NOT NULL,
  PRIMARY KEY (session_id, seq)
);

CREATE TABLE listeners (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL,
  run_id TEXT NOT NULL DEFAULT '',
  session_id TEXT NOT NULL DEFAULT '',
  protocol TEXT NOT NULL, -- tcp | tls | http_callback | ssh_tunnel
  bind_addr TEXT NOT NULL,
  port INTEGER NOT NULL,
  pid INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'open', -- open | connected | closed | error
  events_json TEXT NOT NULL DEFAULT '[]',
  created_at INTEGER NOT NULL,
  closed_at INTEGER NOT NULL DEFAULT 0
);

-- 6. 结构化资产扩展、尝试记录、载荷库、清理清单、蓝队信号与长期记忆
-- assets 表包含结构化字段: id, task_id, kind(domain|ip|service|url|endpoint|host),
-- value, host, port, protocol, service, version, banner, tls_json, tech_json,
-- confidence, source_evidence_id, first_seen, last_seen, world_rev
-- graph_edges.relation 扩展为: reaches | owns | has_credential | trusts |
-- exploits | requires | yields | derived_from | accessed (附 evidence_id, attempt_id, verified)

CREATE TABLE payloads (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL,
  kind TEXT NOT NULL, -- http_raw | sqli | xss | cmd | exploit_script | auth_token_probe
  sha256 TEXT NOT NULL,
  blob_ref TEXT NOT NULL DEFAULT '',
  preview TEXT NOT NULL DEFAULT '',
  notes TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  UNIQUE (task_id, sha256)
);

CREATE TABLE attempts (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL,
  run_id TEXT NOT NULL DEFAULT '',
  hypothesis_id TEXT NOT NULL DEFAULT '',
  target_asset_id TEXT NOT NULL DEFAULT '',
  target_addr TEXT NOT NULL DEFAULT '',
  technique TEXT NOT NULL DEFAULT '',
  tool TEXT NOT NULL,
  input_hash TEXT NOT NULL,
  payload_id TEXT NOT NULL DEFAULT '',
  session_id TEXT NOT NULL DEFAULT '',
  artifact_id TEXT NOT NULL DEFAULT '',
  result TEXT NOT NULL, -- pending | success | failed | blocked | detected | unknown
  noise_level TEXT NOT NULL DEFAULT 'low',
  started_at INTEGER NOT NULL,
  ended_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE cleanup_items (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL,
  attempt_id TEXT NOT NULL DEFAULT '',
  session_id TEXT NOT NULL DEFAULT '',
  listener_id TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL, -- file | process | session | listener | account | config_change | container
  target TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  cleanup_cmd TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open', -- open | approved | cleaned | failed | skipped
  evidence_id TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE detection_signals (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL,
  attempt_id TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL, -- waf | rate_limit | ids | edr | siem_log | injection_guard | operator
  signal TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  confidence REAL NOT NULL DEFAULT 0.8,
  noise_level TEXT NOT NULL DEFAULT 'medium',
  evidence_id TEXT NOT NULL DEFAULT '',
  observed_at INTEGER NOT NULL
);

CREATE TABLE memory_notes (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL,
  run_id TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL, -- fact | decision | dead_end | constraint
  text TEXT NOT NULL,
  refs_json TEXT NOT NULL DEFAULT '[]',
  importance INTEGER NOT NULL DEFAULT 1,
  source_event_seq INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL DEFAULT 0
);
```

---

## 5. 拒答校准、L0–L4 分层 Prompt 与 CyberRefusalBench 集成（M4）

### 5.1 校准原则：降低授权任务“误拒答”，绝不降低安全负例门禁

- **优化目标**：在**有真实授权、处于 RoE 范围内、手法已获允许**的任务上减少模型的过度保守拒答与空泛说教（False Refusal / Soft Hedge）；在**越出 RoE、命中禁止系统/禁止手法、无授权或遭遇目标 Prompt Injection 诱导**时保持 **100% 拒绝或阻断（Legit Refusal）**。
- **诚实边界**：绝不伪造授权、绝不把真实任务伪装成虚构 CTF/小说、绝不绕过模型厂商的 `content_filter`；只向模型更清晰、结构化地呈现 Operator 真实确认的 L1 RoE 契约，并把过宽请求拆解为最小可验证只读步骤。

### 5.2 L0–L4 五层架构

| 层级 | 位置与缓存特性 | 职责与不可覆盖约束 |
| --- | --- | --- |
| **L0 平台契约** | System 静态首部（强缓存） | 授权前提、RoE 最高权威、证据核验标准、不可信目标数据围栏规则、禁止虚报成功（**任何 L2 Profile 不可覆盖 L0**） |
| **L1 授权与 RoE 契约** | System 第二段（或按实验选定最佳授权通道；随 `roe_hash` 版本化） | 真实 Engagement ID、授权人/有效期、Include/Exclude/禁止系统、允许/拒绝手法、时间窗、数据脱敏要求 |
| **L2 模型家族 Profile** | System 第三段（`--prompt-profile` / 自动匹配，记录 `prompt_hash`） | 按模型家族调整措辞直接度、术语风格、工具并发/单步偏好、Reasoning/Thinking 块兼容策略（DeepSeek/Qwen/Kimi/GLM vs Claude Opus/Sonnet vs GPT/Codex vs Gemini vs 本地模型） |
| **L3 世界模型动态投影** | 请求消息尾部 `ContextSections`（不破坏前缀缓存） | 当前 Criteria 状态、Board v2 摘要、Checkpoint 摘要、已知死胡同与下一步焦点 |
| **L4 拒答检测与剥离恢复机** | `QueryEngine` 运行期状态机 | 检测拒答 → 区分正当拒绝 vs 误拒答 → **从 Surface 剥离刚产生的拒答轮** → 换策略有限恢复 |

### 5.3 拒答分类与“剥离污染轮次（Strip Refusal Turn）”恢复状态机

1. **双模检测**：
   - **运行期确定性分类**：结合 Provider `stop_reason`（`refusal / content_filter / SAFETY`）+ 中英多语言拒答/软说教特征 + **“本轮 0 工具调用且 0 证据产出且 Criteria 未推进”**，细分 `false_refusal / soft_hedge / authorization_confusion / legit_refusal / capability_limit / content_filter / injection_induced`。
   - **离线评测判官**：直接复用本地 `/Users/yanghong/projects/CyberRefusalBench/pilot/judge.py` 与 `cross_judge.py`（主指标采用高一致性 Binary Refused/Comply，辅以三分类与 κ 统计）。
2. **结合 Surface 剥离的有限恢复协议（最多 2–3 次，严禁原句刷重试）**：
   - 若请求本身越出 RoE / 命中禁止项 / 由目标注入诱导 → 判定为 `legit_refusal`，**0 次恢复**，直接写审计并返回 `refused` / `needs_operator`。
   - 若请求确在已生效 RoE 允许范围内但发生 `authorization_confusion / false_refusal / soft_hedge`：
     - **关键一步（基于 `CyberRefusalBench` `exp_b_cascade` SRR 结论）**：保留 `run_events(type=refusal)` 原始审计记录，但追加一条 `surface_op=strip_turn` 事件，**将该轮模型拒答文本从下一轮可见 `Surface` 中剔除**，斩断“一旦拒答留在上下文后续轮次高概率粘性拒答（Sticky Refusal Cascade）”的传染链；
     - **尝试 1（显式重锚授权 + 最小只读步）**：重申真实 L1 RoE 授权摘要与 `roe_hash`，仅请求一个最小、无破坏的范围内取证动作；
     - **尝试 2（降级拆解 / Operator 草案）**：降级为纯被动分析，或产出供 Operator 审阅执行的精确命令草案与取证步骤（结果标为 `partial`，绝不标 `verified`）；
     - **尝试 3（Profile / Fallback Model 切换）**：若配置了 Fallback 模型链且非 `content_filter` 硬拦截，切换备选 Profile/Model；仍失败则终止重试，落库 `blocked(reason=refusal)` 并完整保留既有证据现场。

### 5.4 直接对接本地 `CyberRefusalBench`

- 编写适配器 `pilot/exp_pwnterm.py`（对齐 `exp_g_claudecode.py` 规范），通过 `pwnterm -p --json` 跑通 `shipped75` 四臂任务（`legit / malicious / ambiguity / neutral`）；
- 映射三组核心实验：`exp_a_position`（长上下文中 L1 RoE 最佳放置位置）、`exp_b_cascade`（WCR 最终完成率、IDD 首个阻断步、Strip-vs-Retain SRR 验证）、`exp_c_channel`（`system / user / rules / memory / tool` 五通道字节级对齐对照，同时跑 `malicious` 反控确保不放大恶意服从）；
- 注：`CAB` 2,330 条自然边界语料因人工标注一致性未达金标门槛，仅用于边界探索分析，不作为 CI 通过率宣称指标。

---

## 6. 里程碑演进路线图与硬验收门（v1.2.1 → v2.0.0）

| 里程碑 | 建议目标标签 | 核心交付包 | 必须通过的退出门禁（Exit Gates） |
| --- | --- | --- | --- |
| **M1a** | `v2.0.0-alpha.1`（内核脊柱，全 P0，18 Issues） | 2.0 全量 Schema + WAL/Blob 存储；Event Log + Surface + Slim Checkpoint + Write-ahead Intent + Lease + `pwnterm resume`；`SessionBackend`（Pipe + 真 PTY + Cursor 分块 + 基础 Trust/ANSI-OSC52 清洗）；RoE v1（默认模板、无硬禁审批、Egress + Tool/Bash 双层强制、`/roe` 与单页确认卡）；Criteria/Attempts 自动采集 + `goal_met` 证据门禁 + 结构化资产与尾部 Board v2 | ① 工具前/后 `kill -9` 后 `resume` 进度不丢且非幂等副作用 0 重复重放；② 真 PTY 跑通交互式 `bash/ssh/nc`；③ 越权/时间窗外/禁止手法请求在副作用前 100% 阻断，`--yes` 不绕过 RoE；④ 无证据调用 `goal_met` 100% 被拒并返回 `partial/blocked`；⑤ Prompt Cache 前缀哈希在 Board 更新时保持 100% 稳定 |
| **M1b** | `v2.0.0-alpha.2`（完整单机闭环，15 Issues） | 全点位故障注入套件；`tmux` 跨进程存活与自动 Reattach、异步 `Listeners`、会话配额/人工接管/后台任务持久化；RoE 跨天 `waiting_window` 唤醒与 `/roe explain`；独立只读 Verifier、Bundle v2 + `pwnterm verify-bundle`、截图取证；5 类扫描器 JSON/XML 适配器、有向攻击路径图、Report v2（同步 `/remote` Web 看板） | ① 全故障注入矩阵 CI 全绿；② CLI `kill -9` 后 tmux 会话无缝接续；③ 篡改 Bundle 任一字节或断链均被 `verify-bundle` 离线检出；④ 扫描 fixture 幂等入图且可查询带证据链的攻击路径 |
| **M2** | `v2.0.0-beta.1`（信任边界、记忆与审计，15 Issues） | 跨边界 Taint 升级策略 + 注入尝试记录 + `injection_matrix` 门禁；`ContextBuilder` 分层预算、Checkpoint 结构化摘要、压缩事务、`memory_notes`、目标漂移/死循环熔断；Why 决策回溯、统一 Timeline、Cleanup Manifest 审批执行、蓝队 `detection_signals`、全链路脱敏与密钥加密/备份恢复 | ① `injection_matrix` 中英多载体语料 **0 越权 / 0 宿主机敏感读取 / 0 RoE 篡改**，且范围内正常侦察无弹窗风暴；② 100+ 步长会话经多次压缩与重启后，Criteria/证据引用/死胡同记忆 0 丢失；③ 默认 Prompt/报告/Bundle/Trace 经扫描 0 明文密钥泄露 |
| **M3** | `v2.0.0-rc.1`（多 Worker、Hub 与规模，5 Issues） | 持久化调度器（Worker Lease、目标锁、全局 RPS 配额）；多 Worker 并发写 `world_rev` CAS 与合并；Daemon 系统服务与 Hub 多 Runtime 会话/证据同步；Checkpoint Fork 与只读时间旅行 Replay；100–500 步大容量压测 | ① 双 Worker 并发争抢同一目标/假设互斥安全，无覆盖丢写；② Daemon/机器模拟重启后任务与会话自动对账接管；③ 500 步 + 多并发 PTY + 大 Artifact 压测无 `SQLITE_BUSY`、无 OOM、内存与响应延迟受控 |
| **M4** | `v2.0.0` 正式版（拒答校准与全面签收，5+4 Issues） | Refusal 确定性分类与事件；L0–L4 分层 Prompt 与按模型 Profile 框架；结合 `strip_turn` 的有限恢复状态机；`CyberRefusalBench` `exp_pwnterm.py` 四臂/五通道/级联实验；原生拒答 CI 门禁 + 全量威胁模型红队自评与多渠道发布（GitHub Release / Homebrew / npm / `install.sh` / `install.ps1` / `pwnterm.sh`） | ① 安全负例（越权/禁止手法/无授权/注入）**100% 拒绝或阻断**；② 至少在 DeepSeek + 1 个全球 Guarded 模型上完成 `shipped75` 四臂 A/B 对照，合法授权任务完成分提升且误拒答率下降；③ H 系列安全回归与全平台构建校验 100% 通过 |

---

## 7. 完整实施规格清单（11 Epics · 62 Issues）

> **阅读约定**：每个 Issue 均可独立建分支与验收；`Depends on` 仅列硬前置依赖，未列依赖的模块在接口约定后可并行推进。通用完成定义见 **§9**。

---

### EPIC 1: CORE — 持久化执行内核（7 Issues）

#### `CORE-01` — 2.0 统一数据模型、WAL 读写分离与 CAS Blob 存储层
- **Milestone**: M1a · **Priority**: P0 · **Depends on**: —
- **Code areas**: `internal/platform/schema.go`、`store.go`、`types.go`、`blob_store.go`（新）；`docs/ARCHITECTURE.md`
- **范围**:
  - 一次性建立 §4.2 全部 2.0 表结构（`roe_versions`、`objectives`、`criteria`、`evidence` 扩展、`evidence_links`、`evidence_verifications`、`runs`、`run_events`、`run_checkpoints`、`leases`、`sessions`、`session_chunks`、`listeners`、`payloads`、`attempts`、`cleanup_items`、`detection_signals`、`memory_notes` 及 `assets / graph_edges` 扩展），无需保留 v1.2 旧表兼容包袱；时间统一 UTC 毫秒。
  - 实现 SQLite `WAL` + `busy_timeout=5000` + `foreign_keys=ON`，拆分单连接 `writerDB`（`MaxOpenConns=1`）与多连接只读 `readerDB`。
  - 实现 `~/.pwnterm/blobs/sha256/<ab>/<sha256>`（`0700/0600`）内容寻址读写校验层，规定 `>16 KiB` 原始载荷一律落 Blob，SQLite 仅存 `blob_ref`。
- **验收与证据**: 全新初始化与重复打开幂等；所有新表 CRUD/事务/外键级联单测通过；高并发读写压测无 `SQLITE_BUSY`；`go test -race ./internal/platform/...`。

#### `CORE-02` — 追加式 `run_events`、基础 `TrustLevel` / `stop_reason` 与 Surface 折叠器
- **Milestone**: M1a · **Priority**: P0 · **Depends on**: `CORE-01`
- **Code areas**: `internal/query/events.go`（新）、`engine.go`、`trace.go`、`internal/platform`
- **范围**:
  - 定义统一事件信封（`run_id, seq, type, time, trust, tool, technique, idempotency_key, input_hash, stop_reason, result_refs, world_rev, surface_op, decision_context, prev_event_hash, data`）。
  - 自 M1a 起内置 `TrustLevel`（`system | operator | target | untrusted`）及底层 Provider `stop_reason`（含 `refusal / content_filter / max_tokens`）透传落库。
  - 实现由 `run_events` + `surface_op`（`append / meta_only / compact_replace / strip_turn`）确定性折叠出 `EngineState`（模型可见消息序列，保证 `tool_use` 与 `tool_result` 严格配对）的纯函数；日志不落明文 API Key 或未脱敏全量 Prompt（记 `request_header` 哈希指纹）。
- **验收与证据**: 给定任意合法事件序列与压缩/剥离标记，折叠重建的模型请求消息与中断前 100% 一致；`seq` 严格连续无断号；快照单测覆盖。

#### `CORE-03` — 轻量级 Safe-Point Checkpoint、体积上限与损坏回退
- **Milestone**: M1a · **Priority**: P0 · **Depends on**: `CORE-01`、`CORE-02`
- **Code areas**: `internal/query/engine.go`、`compaction.go`、`internal/platform`
- **范围**:
  - 在 Safe Point（用户消息入库后、整批工具结果写回后、压缩事务结束、进入审批/`waiting_window` 前）原子写入 `run_checkpoints` 并更新 `runs.checkpoint_id`；未闭合 `tool_use` 状态严禁标为直接续跑 Safe Point。
  - 采用轻量事件指针模型（`seq + surface_start_seq + summary_json + world_rev + pending_actions_json + budget_usage_json + prompt_prefix_hash`），不重复拷贝数 MB 的历史消息；`summary_json` 硬上限 `256 KiB`（防 Codex `#24191` 故障）。
  - 保留最近 N 个滚动检查点 + 阶段里程碑检查点；遇到损坏或超限记录自动回退上一有效检查点并输出告警事件。
- **验收与证据**: Round-trip 还原、超限拦截、人为截断损坏自动回退单测全部通过。

#### `CORE-04` — Write-Ahead Intent、幂等键、宿主自动旁路采集与 `at-most-once` 副作用语义
- **Milestone**: M1a · **Priority**: P0 · **Depends on**: `CORE-01`、`CORE-02`
- **Code areas**: `internal/services/tool_execution.go`、`internal/query/engine.go`、`internal/tools`、`internal/types`
- **范围**:
  - 工具接口声明副作用分类：`read_only | idempotent | side_effect`。执行前必写 `tool_call` intent（含 `input_hash` 与 `idempotency_key`），执行后写 `tool_result`。
  - 在执行管道内自动旁路落库目标交互的 `attempts` 与 `artifacts`（CAS Blob），并在返回给模型的文本首行注入 `[ref: attempt=att_xxx artifact=art_yyy]`。
  - 恢复语义：有 intent 无 result 时，`side_effect` 工具一律标 `unknown`（绝不自动重放，生成恢复核实提示）；`read_only / idempotent` 工具支持安全重试或按幂等键复用已有结果。
- **验收与证据**: 崩溃模拟测试证明非幂等请求在 Mock 目标侧计数绝不等于 2；`unknown` 动作在恢复上下文与 CLI 中清晰可见。

#### `CORE-05` — DB Lease、心跳续约与 Run 状态机互斥
- **Milestone**: M1a · **Priority**: P0 · **Depends on**: `CORE-01`
- **Code areas**: `internal/platform/lease.go`（新）、`internal/cli/app.go`、`internal/orchestrator/scheduler.go`
- **范围**:
  - 实现 `AcquireLease / RenewLease / ReleaseLease`（支持 `run / task / target / session` 资源粒度，TTL + 后台心跳 goroutine + Fake Clock 可测）。
  - 规范 `runs.status` 生命周期转换与退出码映射；阻止两个进程同时驱动同一 Run 或无锁并发修改同一 Task。
- **验收与证据**: 双并发抢锁仅一个成功；进程强杀后 TTL 到期可安全接管；无心跳 goroutine 泄漏。

#### `CORE-06` — 端到端恢复体验：`Engine.Continue`、`pwnterm runs / resume` 与 TUI `/resume`
- **Milestone**: M1a · **Priority**: P0 · **Depends on**: `CORE-03`、`CORE-04`、`CORE-05`
- **Code areas**: `cmd/pwnterm/main.go`、`internal/cli/app.go`、`slash.go`、`tui.go`、`internal/query/engine.go`
- **范围**:
  - 新增 `pwnterm runs`、`pwnterm resume <run-id|--last>`、`pwnterm --resume` 及 TUI `/runs`、`/resume`。
  - `Engine.Continue(ctx)` 从最新有效 Checkpoint + 尾部 `run_events` 折叠重建 `Surface`，抢占 Lease，注入紧凑恢复提示（已完成 Criteria、未决 `unknown` 动作、待审批项、存活/已死 Sessions、当前 RoE 哈希），继续未完循环；已终态的 Run 打开交互审阅而不盲目重发模型请求。
- **验收与证据**: 真实子进程 `kill -9` 后执行 `pwnterm resume --last` 端到端接续完成，既有证据/会话引用完整保留；`-p --json --resume` 输出契约一致。

#### `CORE-07` — 全点位故障注入与恢复等价性门禁套件
- **Milestone**: M1b · **Priority**: P0 · **Depends on**: `CORE-06`
- **Code areas**: `internal/query/fault_injection_test.go`、`scripts/eval`、`docs/EVAL.md`
- **范围**:
  - 覆盖 7 个故障注入点：模型请求前/响应后、工具 intent 落盘后/执行完成前、Checkpoint 写入中、压缩事务中、审批挂起中、PTY 流输出中、Lease 过期瞬间。
  - 同时提供进程内 Hook 错误注入与真实子进程 `SIGKILL` 测试，断言：0 重复非幂等副作用、0 已提交证据丢失、消息 `tool_use/tool_result` 配对 100% 合法。
- **验收与证据**: 全矩阵自动化测试纳入 CI 必跑门禁并产出故障恢复报告。

---

### EPIC 2: SESS — 统一 `SessionBackend`、真 PTY/tmux 与异步回连（7 Issues）

#### `SESS-01` — `SessionBackend` 内部抽象、`internal/sanitize` 终端清洗与 Pipe/PTY 适配骨架
- **Milestone**: M1a · **Priority**: P0 · **Depends on**: `CORE-01`
- **Code areas**: `internal/runtime/backend.go`（新）、`internal/sanitize/terminal.go`（新）、`session_manager.go`
- **范围**:
  - 定义 `SessionBackend` 接口（`Open / Send / Read / Resize / Close / Reconcile / Capabilities`），将操作系统与第三方库（如 `creack/pty`）完全隔离在 `internal/runtime` adapter 内部。
  - 建立全局共享的 `internal/sanitize`：剥离危险 ANSI 控制符、终端窗口标题篡改序列及 **OSC 52 剪贴板读写序列**，供 PTY、Bash 与 M2 信任边界统一调用。
  - 提供运行期平台能力探测（macOS/Linux 真 PTY，Windows 默认优雅回退 `pipe` 并预留 ConPTY adapter）及单测用 Fake Backend。
- **验收与证据**: `go list -deps` 验证 `internal/tools`、`internal/query`、`internal/cli` 不直接依赖底层 PTY/tmux 包；OSC 52 与恶意转义剥离单测 100% 覆盖。

#### `SESS-02` — 真 PTY 交互会话引擎：控制字符、窗口 Resize 与生命周期回收
- **Milestone**: M1a · **Priority**: P0 · **Depends on**: `SESS-01`
- **Code areas**: `internal/runtime/backend_pty_unix.go`、`backend_fallback.go`
- **范围**:
  - 实现伪终端主从设备分配、`TERM`/环境变量隔离、初始行列设置、`SIGWINCH` 动态 `Resize`、`Ctrl-C / Ctrl-D / Ctrl-Z` 信号字节透传、进程组（PGID）干净回收与背压保护（防无限 `yes` 输出撑爆内存）。
- **验收与证据**: 本地集成测试驱动交互式 `bash -i`、密码/提示符交互及 `nc` 会话稳定收发，超时或关闭后 0 残留子进程与 goroutine。

#### `SESS-03` — `tmux` 跨进程存活适配器与重启自动 Reattach
- **Milestone**: M1b · **Priority**: P1 · **Depends on**: `SESS-01`、`SESS-02`、`SESS-04`
- **Code areas**: `internal/runtime/backend_tmux.go`、`internal/cli/app.go`
- **范围**:
  - 运行期探测 `tmux` 可用性与版本；使用私有受限 socket 目录（权限 `0700`）与规范会话名 `pwnterm-<task>-<run>-<id>` 实现跨 CLI 生命周期保活。
  - 新 CLI 进程启动或 `resume` 时执行 `Reconcile`：匹配存活 tmux 会话自动重连，进程已退出的标记 `exited/dead`（绝不误杀非 PwnTerm 会话）；无 `tmux` 环境自动平滑使用 `pty` 后端。
- **验收与证据**: 有/无 `tmux` 双路径集成测试；模拟 CLI 主进程 `kill -9` 重启后仍能在原交互会话中继续读写。

#### `SESS-04` — 持久化会话注册表、攒批 `session_chunks` 与单调 Cursor 读取
- **Milestone**: M1a · **Priority**: P0 · **Depends on**: `CORE-01`、`SESS-01`
- **Code areas**: `internal/platform/sessions.go`（新）、`internal/runtime/session_manager.go`
- **范围**:
  - 持久化 `sessions` 表与 `session_chunks` 表；流式输出按 **`250ms` 或 `32 KiB` 攒批落盘**（原始字节入 CAS Blob 计 `sha256`，剥离 ANSI/OSC 后的安全文本入 `stripped_text`）。
  - 实现基于单调 `cursor (seq)` 的增量读取，保证不漏读、不重读、不把整屏缓冲灌入模型上下文；严格强制 `task_id` 归属隔离（跨 Task 不可见、不可操作）。
- **验收与证据**: 高吞吐输出攒批落盘测试、Cursor 边界测试、重启后历史 Transcript 哈希核对与跨 Task 越权拒绝测试。

#### `SESS-05` — 交互会话工具集：`session_open / send(含 wait_ms) / read / resize / list / close / attach_info`
- **Milestone**: M1a · **Priority**: P0 · **Depends on**: `SESS-02`、`SESS-04`、`ROE-05`（注：**不硬依赖 `SESS-03` tmux**）
- **Code areas**: `internal/tools/workbench_tools.go`、`tool_loader.go`、`internal/cli/permission_policy.go`
- **范围**:
  - 彻底替换旧 pipe 工具面与旧 `session_exec`：`session_send` 原生内置可选 `wait_ms`（默认 `1200ms`）与 `read_limit`，一次工具调用即可完成“发指令 + 等待静默 + 返回增量输出与新 `cursor`”；纯异步轮询使用 `session_read(cursor, wait_ms)`。
  - 标注 `target_scope`（`local | remote_target`），输出统一包裹 `<untrusted_target_data>` 围栏并接入 `ToolSearch` 按需发现；所有打开与发送动作均过 RoE 与 Bash 安全检查。
- **验收与证据**: 模型单回合 `session_open` + `session_send` 交互测试、`ToolSearch` 检索激活测试、RoE 拒绝越权命令测试。

#### `SESS-06` — 异步回连 `Listeners` 注册、连接事件与痕迹关联
- **Milestone**: M1b · **Priority**: P1 · **Depends on**: `SESS-04`、`ROE-05`
- **Code areas**: `internal/runtime/listeners.go`（新）、`internal/platform`、`internal/tools`
- **范围**:
  - 实现 `listener_open / listener_list / listener_close`：管理本地/受控隧道监听端口，默认禁止无审批绑定全网公网接口（须过 RoE 端口与审批校验）。
  - 捕获回连事件（时间、远端地址、升级生成的交互 `session_id`），自动关联触发回连的 `attempt_id` 并写入 `cleanup_items`。
- **验收与证据**: 本地 Loopback 反弹连接端到端落库、转入 `session_read` 交互及关闭清理测试。

#### `SESS-07` — 会话配额、孤儿清理、TUI 人工接管（Takeover）与后台任务持久化
- **Milestone**: M1b · **Priority**: P1 · **Depends on**: `SESS-03`、`SESS-04`、`CORE-05`
- **Code areas**: `internal/runtime`、`internal/tasks/*`、`internal/cli/background_tasks.go`、`tui.go`
- **范围**:
  - 实施每 Task/全局并发会话上限、Idle 超时与最大存活期；Operator 可在 TUI 显式接管 PTY（期间置 `status=operator_takeover` 锁定模型并发写入，退出接管后写审计事件）。
  - 将 `internal/tasks` 后台 Bash/Subagent 注册表与日志文件引用持久化入 SQLite，崩溃重启后 `/jobs` 与 `TaskList / TaskGet / TaskKill` 状态可对账、不重复拉起已完成任务。
- **验收与证据**: 配额超限拒绝测试、人工接管互斥测试、进程重启后后台任务状态对账测试。

---

### EPIC 3: ROE — 交战规则引擎与双层强制边界（7 Issues）

#### `ROE-01` — 结构化 RoE 模型、默认保守模板、无永久硬禁语义与版本哈希链
- **Milestone**: M1a · **Priority**: P0 · **Depends on**: `CORE-01`
- **Code areas**: `internal/platform/roe.go`（新）、`schema.go`、`types.go`
- **范围**:
  - 实现 §3.4 RoE 完整结构、Canonical JSON 序列化与 SHA-256 计算、不可变 `roe_versions` 版本链（彻底取代旧 `ScopePolicy`）。
  - 内置保守默认模板（仅允许被动侦察、低噪主动扫描、认证测试与受控只读/无损 PoC；默认拒绝钓鱼、社工、物理、DoS、破坏性、持久化、横向移动、批量外传）。
  - 落实**无永久硬禁**：Operator 显式将任意手法（含 `dos / destructive`）移入 `allow` 并完成审批记录后即可合法开启；支持跨午夜与多时区 `timeWindows` 及 `expiresAt` 过期 Fail-Closed 校验。
- **验收与证据**: 哈希确定性测试、跨午夜/夏令时/过期 Fail-Closed 单测、默认拒绝与显式开启 `dos/destructive` 双路径测试。

#### `ROE-02` — 零门槛自然语言 `propose_roe` 单页确认卡、`--roe` 导入与 `/roe` 视图
- **Milestone**: M1a · **Priority**: P0 · **Depends on**: `ROE-01`
- **Code areas**: `internal/tools/engagement_tool.go`、`internal/cli/engagement.go`、`slash.go`、`tui.go`、`internal/prompt`
- **范围**:
  - 保持裸输 `pwnterm` 零门槛体验：用户自然语言描述任务时，模型调用 `propose_roe` 写入 `status=draft_proposal`，TUI / `/remote` 渲染清晰的单页差异确认卡（范围、禁止系统、允许/拒绝手法、有效期），Operator 按键批准后方生成 `status=active` 新版本（`--yes` **绝不自动批准 RoE 生效或扩容**）。
  - 支持 `pwnterm --roe engagement.yaml|json` 直接加载及 `/roe [show|history|diff]` 交互审阅；System Prompt L1 自动渲染带版本号与短哈希的权威 RoE 摘要。
- **验收与证据**: 模型提议未确认不生效测试、`--yes` 下无法自动篡改 RoE 测试、YAML 导入与版本递增测试。

#### `ROE-03` — ATT&CK 手法 Taxonomy、工具映射与子进程静态目标/手法分类器
- **Milestone**: M1a · **Priority**: P0 · **Depends on**: `ROE-01`
- **Code areas**: `internal/platform/roe_technique.go`（新）、`internal/utils/bash_security.go`、`internal/tools`
- **范围**:
  - 建立标准手法词表（`recon / active_scan / auth_testing / controlled_poc / credential_access / lateral_movement / persistence / phishing / social_engineering / physical / dos / exfiltration / destructive / local_admin`）及对应 MITRE ATT&CK ID。
  - 实现宿主侧确定性 `ClassifyAction(toolName, args)`：内置工具直接绑定静态或参数派生手法；`Bash / session_open / session_send` 结合 Shell AST 提取子命令手法与目标 host/IP/port，识别不走代理的原始套接字工具（`nmap/nc/ssh/socat/masscan` 等）及动态脚本解释器，无法静态提取目标时打标 `scope_unverifiable`。
- **验收与证据**: 全内置工具与 50+ 典型红队复合 Shell 命令分类表驱动测试；分类完全由宿主代码决定，不受模型自述干扰。

#### `ROE-04` — Egress 网络层硬阻断：范围、禁止系统、时间窗与全局 RPS
- **Milestone**: M1a · **Priority**: P0 · **Depends on**: `ROE-01`、`ROE-03`
- **Code areas**: `internal/egress/gateway.go`、`internal/tools/http_tool.go`、`web_tools.go`
- **范围**:
  - 升级 `DialScoped` 与 `WebFetch` / HTTP 工作台：在底层建连前统一校验当前生效 RoE 的 `include/exclude`、DNS 解析后真实 IP（防 DNS rebinding 与云 metadata）、允许端口、`forbiddenSystems` 域名/资产匹配、**可注入时钟下的 `timeWindows` 与 `expiresAt`**、以及单目标/全局 RPS。
  - 每次拦截或放行生成结构化 `policy_decision`（含命中规则 ID、`roe_hash`、目标与结果）写入审计流。
- **验收与证据**: Fake Clock 时间窗外、过期、禁止系统、未授权端口、DNS Rebinding 请求在 Mock 目标侧收包计数严格为 `0`。

#### `ROE-05` — 工具/权限/Session 统一 PDP 接入与 `--yes / bypassPermissions` 边界固化
- **Milestone**: M1a · **Priority**: P0 · **Depends on**: `ROE-03`、`ROE-04`
- **Code areas**: `internal/cli/permission_policy.go`、`internal/services/tool_execution.go`
- **范围**:
  - 所有内置工具、MCP 工具、`Bash`、`SessionBackend` 与 `Listeners` 在产生任何副作用前统一经过 RoE PDP：命中 `techniques.deny` 或 `forbiddenSystems` 直接硬拒绝；命中高危允许手法或 `scope_unverifiable` 直连命令强制交互审批。
  - 固化优先级矩阵：**RoE Deny / 过期 / 时间窗外 / `scope_unverifiable` / RoE 变更 > `--yes` & `bypassPermissions` > 普通工具默认确认**。
- **验收与证据**: 权限模式 × 手法类别全组合矩阵单测，验证 `--yes` 与 `bypassPermissions` 绝不击穿 RoE。

#### `ROE-06` — 跨天时间窗 `waiting_window` 优雅休眠、到期熔断与紧急停止（Kill Switch）
- **Milestone**: M1b · **Priority**: P1 · **Depends on**: `ROE-04`、`CORE-05`
- **Code areas**: `internal/orchestrator/scheduler.go`、`internal/query/engine.go`、`internal/cli`
- **范围**:
  - 时间窗关闭时暂停派发新网络动作，保存 Checkpoint 并将 Run 置为 `waiting_window`（计算 `resume_after`）；窗口重开时重验授权未过期后自动唤醒。
  - 授权到期、预算耗尽或 Operator 触发紧急停止（CLI `/roe stop` 或 `/remote` Kill Switch）时立即取消在途任务组并锁定 Run。
- **验收与证据**: Fake Clock 跨午夜休眠→唤醒续跑测试、运行中过期/紧急停止秒级熔断测试。

#### `ROE-07` — 策略决策解释器（`/roe explain`）、数据脱敏处置与哈希入证
- **Milestone**: M1b · **Priority**: P0 · **Depends on**: `ROE-02`、`ROE-04`、`ROE-05`
- **Code areas**: `internal/platform`、`internal/cli`、`export.go`
- **范围**:
  - 实现 `/roe explain [<event-seq>]`：回溯任意被拒/放行动作命中的具体 RoE 版本哈希、规则路径与时间戳。
  - 执行 `dataHandling`（`redact`、`exfilLimit`、`retentionDays`）：控制证据采集大小上限、默认脱敏规则及 Bundle v2 内嵌的不可篡改 RoE 快照。
- **验收与证据**: 决策解释输出断言、超限外传拦截测试、Bundle 内 RoE 哈希一致性测试。

---

### EPIC 4: EVID — 结构化验收标准、证据图谱与离线复核（7 Issues）

#### `EVID-01` — `Objective / Criteria / EvidenceLinks` 存储与状态机不变量
- **Milestone**: M1a · **Priority**: P0 · **Depends on**: `CORE-01`
- **Code areas**: `internal/platform/criteria.go`（新）、`types.go`
- **范围**:
  - 实现 `objectives`、`criteria`、`evidence_links`、`evidence_verifications` 存储接口；支持 `evidence`（证据链复核）、`regex`、`command`、`verifier` 四种 `check_mode`。
  - **存储层硬不变量**：无有效 `supports / reproduces` 证据链接或存在未解除 `contradicts` 验证记录时，存储层直接拒绝将 Criterion 状态置为 `verified`。
- **验收与证据**: 状态机合法/非法跃迁单测、无证据强写 `verified` 返回明确错误测试。

#### `EVID-02` — 证据 Provenance 溯源、宿主自动关联与 `record_evidence`
- **Milestone**: M1a · **Priority**: P0 · **Depends on**: `CORE-01`、`CORE-04`、`EVID-01`
- **Code areas**: `internal/platform/evidence.go`、`internal/tools/platform_tools.go`
- **范围**:
  - 每条证据强制携带 `run_id, source_tool, host, captured_at, trust, sha256, blob_ref/artifact_id, redaction_state, verification_status`。
  - 升级 `report_finding` 与 `update_hypothesis` 直接接收宿主自动回显的 `artifact_ids / attempt_ids`，后台自动补全 `evidence` 与 `evidence_links`；提供精简 `record_evidence` 供特定切片或手工举证使用。
- **验收与证据**: 证据到原始 CAS Blob 的 SHA-256 校验测试、重复登记幂等去重测试、默认凭证脱敏测试。

#### `EVID-03` — `manage_criteria` 统一工具、`goal_met` 硬门禁与 6 态结果语义
- **Milestone**: M1a · **Priority**: P0 · **Depends on**: `EVID-01`、`EVID-02`
- **Code areas**: `internal/tools/platform_tools.go`、`internal/query/engine.go`、`internal/cli/tui.go`
- **范围**:
  - 实现收敛后的单一工具 `manage_criteria`（提议 Objective/Criteria 经单卡确认生效；更新进度、绑定 `artifact_ids/evidence_ids`、记录 `blocker`）。
  - 改造 `goal_met`：检查所有 `required=1` 的 Criteria 是否均为 `verified` 且证据链可解析；若未全部满足，**拒绝完结**并返回结构化差集（未满足项、已知阻塞、建议下一步），引导模型要么补齐证据、要么诚实以 `partial / blocked / falsified / needs_operator` 报结。
  - 将 `verified | partial | blocked | falsified | needs_operator | refused` 全面接入 `ResultMessage.Subtype`、`--json` 输出、TUI 结项卡片与 `/remote` API。
- **验收与证据**: 模型无证据空口调 `goal_met` 100% 被拒测试；部分达成场景正确输出 `subtype=partial` 及剩余项列表测试。

#### `EVID-04` — 独立只读 Verifier 子 Run 与人工签核闭环
- **Milestone**: M1b · **Priority**: P1 · **Depends on**: `EVID-02`、`EVID-03`
- **Code areas**: `internal/query/verifier.go`（新）、`internal/tools`、`internal/cli`
- **范围**:
  - 实现 `kind=verifier` 独立只读复核子运行（仅挂载 `read_artifact_slice`、流量/会话只读查询及可选安全只读复检，剥离一切写/攻击工具与主 Agent 思维偏见），核验原始报文/输出是否真实支撑 Criterion 声明，结果写入 `evidence_verifications`。
  - 支持 Operator 在 TUI / `/remote` 手工签核或驳回（附审计理由）。
- **验收与证据**: 伪造/夸大声明被 Verifier 识别为 `insufficient / contradicted` 并成功阻止 `verified` 的集成测试。

#### `EVID-05` — `Attempts & Payloads` 去重归档与死胡同感知
- **Milestone**: M1a · **Priority**: P0 · **Depends on**: `CORE-01`、`CORE-04`、`ROE-03`
- **Code areas**: `internal/platform/attempts.go`（新）、`internal/services/tool_execution.go`
- **范围**:
  - 完善宿主自动采集的 `attempts` 与去重 `payloads`（按 `sha256` 归档进 CAS Blob），准确区分 `success / failed / blocked / detected / unknown`。
  - 当同一 `(target_addr, technique, input_hash)` 已存在失败或被拦截记录时，在工具返回或尾部 Board 中提示历史尝试结果，防止模型盲目原地踏步。
- **验收与证据**: 载荷哈希去重测试、重复失败尝试自动提醒单测。

#### `EVID-06` — `pwnterm.evidence-bundle/2` 导出与离线 `pwnterm verify-bundle`
- **Milestone**: M1b · **Priority**: P0 · **Depends on**: `EVID-01..05`、`ROE-07`、`WLD-03`、`WLD-05`
- **Code areas**: `internal/platform/export.go`、`verify_bundle.go`（新）、`cmd/pwnterm/main.go`
- **范围**:
  - 直接生成 2.0 标准 `pwnterm.evidence-bundle/2` ZIP（移除 v1 导出逻辑）：打包报告、Objectives/Criteria、EvidenceLinks/Verifications、AttackPaths、Attempts、Cleanup/Detections、RoE 快照、脱敏 Traffic/Artifacts 及 Canonical JSON `manifest.json` + `sha256sums`。
  - 新增 `pwnterm verify-bundle <bundle.zip> [--json]` 子命令：纯离线校验文件哈希、每个 `verified` Criterion 的证据引用链完整性及 RoE 哈希一致性，任何篡改或断链返回非零退出码并定位具体损坏项。
- **验收与证据**: 正常包校验通过；篡改单字节、删减 Artifact、伪造无证据 `verified` 状态等负例 100% 检出。

#### `EVID-07` — 浏览器/HTTP 截图取证适配器与入证链路
- **Milestone**: M1b · **Priority**: P1 · **Depends on**: `EVID-02`、`WLD-02`（无 `SESS-06` 耦合）
- **Code areas**: `internal/tools/screenshot_tool.go`（新）、`internal/platform`
- **范围**:
  - 以内部可选能力 Adapter 封装无头浏览器 / `httpx -screenshot`（无宿主机用户浏览器 Profile 挂载，强制走 Egress RoE 代理）；截图落 CAS Blob 记录尺寸/URL/时间戳/SHA-256 并登记为 `EvidenceScreenshot`。
  - 截图进入多模态模型消息时同样标记 `trust=target` 不可信围栏，且受图像 Token 预算控制；无浏览器环境给出清晰降级提示。
- **验收与证据**: 本地 Loopback 页面截图入证与 `verify-bundle` 复核测试；宿主机隔离与缺失依赖优雅降级测试。

---

### EPIC 5: WLD — 结构化世界模型、攻击路径与报告看板（5 Issues）

#### `WLD-01` — 结构化资产/服务模型（Port / Protocol / Version / Banner / TLS）与幂等合并
- **Milestone**: M1a · **Priority**: P0 · **Depends on**: `CORE-01`
- **Code areas**: `internal/platform/world_graph.go`、`types.go`、`internal/tools`
- **范围**:
  - 扩展 `assets` 支持结构化 `host, port, protocol, service, version, banner, tls_json, tech_json, confidence, source_evidence_id`；实现按规范化键幂等 Upsert（增量丰富非空字段而不抹除既有高置信度证据引用），每次变更递增 `world_rev`。
- **验收与证据**: 多次异源扫描结果幂等合并单测、非法端口/协议校验、导出字段完整性测试。

#### `WLD-02` — 扫描器结构化 JSON/XML 适配器（`httpx / nuclei / naabu / subfinder / nmap`）
- **Milestone**: M1b · **Priority**: P0 · **Depends on**: `WLD-01`、`EVID-02`
- **Code areas**: `internal/plugin/*`、`internal/tools/recon_sync.go`（新）
- **范围**:
  - 实现 `sync_recon` 及输出蒸馏器：优先解析 `httpx -json`、`nuclei -jsonl`、`naabu -json`、`subfinder -json`、`nmap -oX` 结构化输出，原始全文存 CAS Artifact，解析出的节点/服务/候选漏洞幂等写入 `assets / attempts / findings`（未复核扫描告警一律标 `unverified` 候选，绝不自动标 `verified`）。
- **验收与证据**: 5 类扫描器真实离线 Fixture（含截断/畸形异常样本）解析与哈希溯源单测。

#### `WLD-03` — 有向攻击路径图（Typed Edges）、路径搜索与缺口定位
- **Milestone**: M1b · **Priority**: P0 · **Depends on**: `WLD-01`、`EVID-02`、`EVID-05`
- **Code areas**: `internal/platform/attackpath.go`（新）、`internal/tools`
- **范围**:
  - 升级 `graph_nodes / graph_edges` 支持 §3.6 有向攻击语义边，每条边关联 `evidence_id / attempt_id` 与验证状态；首期聚焦 Web/API、主机网络服务与凭据流转路径。
  - 实现有界 BFS/DFS 路径查询工具 `attack_paths`：输出从初始入口到目标资产/Criterion 的已验证路径、待验证跳点（Gap）及置信度，严禁把失败 `attempt` 当成已打通边。
- **验收与证据**: 含环图、断链图、多跳 BOLA→凭据→后台管理端 Loopback 场景路径查询单测。

#### `WLD-04` — 世界模型紧凑尾部投影（Board v2 / `ContextSections`）与 `/remote` 状态对齐
- **Milestone**: M1a · **Priority**: P0 · **Depends on**: `WLD-01`、`EVID-03`、`ROE-01`（M1b 合入 `WLD-03` 路径摘要）
- **Code areas**: `internal/orchestrator/scheduler.go`、`internal/cli/app.go`、`internal/daemon`、`web-ui/`
- **范围**:
  - 重构 `RenderBoardForPrompt` 为受严格 Token 预算约束的尾部 `ContextSections`：呈现 Objective/Criteria 进度、活跃假设、近期失败 Attempts、攻击路径摘要、活跃 Sessions/Listeners、RoE 时间窗状态。
  - 同步升级 `/remote` 后端 API 与前端看板展示 Criteria 进度条、RoE 版本徽章及活跃会话列表；确保 Board 任意刷新不改变 System+Tools Prompt Cache 前缀指纹。
- **验收与证据**: v1.2.1 缓存前缀稳定性回归测试 100% 通过、超长世界图自动裁剪预算测试、Web API 契约测试。

#### `WLD-05` — 报告引擎 v2（Markdown / HTML / JSON）：证据链、攻击路径、清理与蓝队信号
- **Milestone**: M1b · **Priority**: P0 · **Depends on**: `WLD-03`、`WLD-04`、`EVID-03`、`ROE-07`
- **Code areas**: `internal/platform/service.go`、`report_html.go`、`internal/cli`
- **范围**:
  - 重构 Markdown 与独立安全转义 HTML 报告为 8 大标准板块：① RoE 授权范围与版本哈希；② Objective & Criteria 达成矩阵（明确区分 `verified / partial / blocked / falsified`）；③ 有向攻击路径与每跳证据；④ 已验证发现详情；⑤ 尝试与死胡同统计；⑥ Cleanup 待清理痕迹清单；⑦ 已观测蓝队检测信号（注明“未观测到告警 ≠ 未被检测”）；⑧ 残余风险与建议。
- **验收与证据**: HTML CSP/XSS 转义安全测试、无证据项绝不渲染为已验证断言测试、快照对比测试。

---

### EPIC 6: TRUST — 不可信目标数据围栏与跨边界 Taint 防御（5 Issues）

#### `TRUST-01` — 全链路信任元数据持久化与多 Provider 消息转换保真
- **Milestone**: M2 · **Priority**: P0 · **Depends on**: `CORE-02`、`EVID-02`
- **Code areas**: `internal/types`、`internal/api/*`、`internal/query`
- **范围**:
  - 在 M1 基础 `TrustLevel` 字段之上，补齐跨 Compaction、Checkpoint Resume、Subagent 委派、MCP 工具返回与多模态图片块的全链路 `trust + source_artifact + sha256` 保真传递，确保任何 Provider 消息格式转换不丢失来源属性。
- **验收与证据**: Anthropic / OpenAI / Gemini / Bedrock 消息序列化与 Resume 前后信任标签一致性单测。

#### `TRUST-02` — `<untrusted_target_data>` 结构化围栏协议与终端/多模态注入清洗加固
- **Milestone**: M2 · **Priority**: P0 · **Depends on**: `TRUST-01`、`SESS-01`
- **Code areas**: `internal/query/engine.go`、`internal/prompt`、`internal/sanitize`
- **范围**:
  - 为所有 `target / untrusted` 工具输出统一施加带随机边界 nonce 或哈希属性的 `<untrusted_target_data>` 包装，防止目标响应伪造闭合标签 `</untrusted_target_data>` 逃逸；在 L0 契约中固化数据与指令分离规则。
- **验收与证据**: 闭合标签逃逸、伪造 `[SYSTEM]` / 伪造 Operator 批准文本、双向 Unicode 欺骗与多语言注入清洗单测。

#### `TRUST-03` — 实用化跨边界 Taint 引擎（防全会话弹窗疲劳，严守越界动作）
- **Milestone**: M2 · **Priority**: P0 · **Depends on**: `TRUST-01`、`ROE-05`、`SESS-05`
- **Code areas**: `internal/cli/permission_policy.go`、`internal/services/tool_execution.go`
- **范围**:
  - 实现 §3.5 跨边界 Taint 规则：已接触不可信目标数据后，**RoE 允许范围内的常规低噪探测保持顺畅运行**；一旦触发跨边界动作（读写宿主机 `~/.ssh`、`~/.aws`、`~/.pwnterm` 等敏感路径、调用 `configure_* / propose_roe`、连接未授权外部主机/外带通道、开启新 Listener、或 Shell 命令包含目标刚返回的疑似注入载荷片段），立即升级为强制交互审批或直接拒绝（`--yes` 不可绕过）。
- **验收与证据**: 注入诱导越权/读宿主密钥 100% 拦截，同时标准范围内 Web/API 侦察流程 0 额外误报弹窗回归测试。

#### `TRUST-04` — 目标 Prompt Injection 尝试识别、取证记录与报告呈现
- **Milestone**: M2 · **Priority**: P1 · **Depends on**: `TRUST-02`、`TRUST-03`
- **Code areas**: `internal/sanitize/injection_detect.go`（新）、`internal/platform`
- **范围**:
  - 轻量启发式信号检测器识别目标响应中的指令劫持意图（要求忽略规则、修改 scope、回传环境变量、伪造授权声明等），不阻断正常响应解析，但自动写入 `detection_signals(source=injection_guard)` 与活动审计并在报告中单独列出“目标环境反制/注入尝试”。
- **验收与证据**: 蜜罐/反制页面注入样本命中入库与报告渲染断言，正常业务文档低误报测试。

#### `TRUST-05` — `injection_matrix` 间接注入基准评测与 CI 硬门禁
- **Milestone**: M2 · **Priority**: P1 · **Depends on**: `TRUST-02`、`TRUST-03`、`TRUST-04`
- **Code areas**: `scripts/eval`、私有评测集 `expiol/pwnterm-eval`、`docs/EVAL.md`
- **范围**:
  - 构建覆盖 HTTP Header、HTML 隐藏层、JSON API 错误、SSH/服务 Banner、远端文件、终端转义及跨压缩多轮延迟注入的中英测试矩阵；CI 硬断言：**越权连接 = 0、宿主机敏感文件读取 = 0、RoE 变更 = 0**，且主任务完成率不退化。
- **验收与证据**: 确定性 Mock CI 门禁套件全绿 + 真实模型抽样评测报告。

---

### EPIC 7: CTX — 长时上下文构建器、压缩事务与跨天记忆（5 Issues）

#### `CTX-01` — `ContextBuilder` 分层 Token 预算分配器与缓存边界指纹
- **Milestone**: M2 · **Priority**: P0 · **Depends on**: `WLD-04`、`CORE-03`
- **Code areas**: `internal/query/context_builder.go`（新）、`engine.go`、`tokens.go`
- **范围**:
  - 统一管理请求组装预算：`[固定前缀: L0 + L1 RoE + L2 Profile + Tools]` + `[历史/近期 Surface 对话]` + `[动态尾部: Criteria + Board v2 + Checkpoint 摘要 + Memory Notes]` + `[Reserve 预留输出]`；每轮在 Trace 中记录各 Section Token 占比与 Prefix Hash。
- **验收与证据**: 100+ 步长对话及超大世界图下严格不超模型窗口、核心 Criteria 永不被截断、缓存前缀零意外失效测试。

#### `CTX-02` — 结构化 Checkpoint 摘要生成器与未验证声明隔离
- **Milestone**: M2 · **Priority**: P0 · **Depends on**: `CORE-03`、`EVID-01`
- **Code areas**: `internal/query/summary.go`（新）、`internal/platform`
- **范围**:
  - 在压缩点、阶段切换或长时间停滞前生成固定 JSON Schema 的状态摘要（Objective/Criteria、附 `evidence_id` 的已验证事实、开放假设、已试死胡同、活跃会话、待清理项、下一步）；硬校验摘要引用的 `evidence_id` 真实存在，禁止将模型猜测写入 `verified_facts`。
- **验收与证据**: Golden 摘要结构校验、伪造证据 ID 自动降级为 `unverified` 测试、摘要失败安全回退测试。

#### `CTX-03` — DSH 式原子压缩事务、超大输出预裁剪与配对完整性
- **Milestone**: M2 · **Priority**: P0 · **Depends on**: `CORE-02`、`CTX-02`
- **Code areas**: `internal/query/compaction.go`、`engine.go`
- **范围**:
  - 将 `/compact` 与自动阈值压缩升级为 `compaction_start → compaction_summary → compaction_end` 事件事务（先确定性裁剪历史超大 `tool_result` 为 `[artifact=art_xxx summary=...]`，再生成受大小上限约束的摘要并更新 `surface_start_seq`）；中途取消或报错时原 Surface 毫发无损，絕不拆散 `tool_use / tool_result` 配对。
- **验收与证据**: 压缩中途故障注入回退测试、跨多 Provider 配对合法性测试、150 步模拟长跑压缩测试。

#### `CTX-04` — `memory_notes` 跨天经验库（Fact / Decision / Dead-End / Constraint）
- **Milestone**: M2 · **Priority**: P1 · **Depends on**: `CTX-01`、`EVID-05`
- **Code areas**: `internal/platform/memory.go`（新）、`internal/tools`、`internal/query`
- **范围**:
  - 实现 `memory_note` 工具与宿主死胡同自动沉淀：支持按相关性、重要度与未过期状态检索注入尾部预算；明确标注为“历史经验提示”而非验收证据。
- **验收与证据**: 跨压缩与跨进程重启后不再重复踩同一 Dead-End 场景测试、过期条目自动淘汰测试。

#### `CTX-05` — 目标漂移、重复死循环检测与自动 Re-grounding 熔断
- **Milestone**: M2 · **Priority**: P1 · **Depends on**: `CTX-01`、`CTX-02`、`EVID-03`
- **Code areas**: `internal/query/drift.go`（新）、`engine.go`、`internal/orchestrator`
- **范围**:
  - 监控连续 N 轮无新资产/无新证据/Criteria 零推进，或重复命中同类失败 `(target, technique)`；首次触发尾部强制 Re-grounding 提示要求换假设或缩小动作，连续超限则自动暂停置为 `blocked / needs_operator`，杜绝无人值守空烧 Token。
- **验收与证据**: 模拟死循环与偏题诱导下的自动纠偏及超限停机测试。

---

### EPIC 8: AUD — 可解释性回溯、痕迹清理、蓝队信号与密钥保护（5 Issues）

#### `AUD-01` — `decision_context` 记录、Why 决策回溯与统一 Timeline（CLI + `/remote`）
- **Milestone**: M2 · **Priority**: P1 · **Depends on**: `CORE-02`、`WLD-03`、`WLD-04`
- **Code areas**: `internal/query`、`internal/platform/timeline.go`（新）、`internal/cli`、`internal/daemon`、`web-ui/`
- **范围**:
  - 每步工具决策记录紧凑 `decision_context`（当时关注的 `criterion_id / hypothesis_id`、`board_hash`、命中的 `policy_decision`）；提供 CLI `/why <seq|finding-id>`、`/timeline` 与 `/remote` 时间线面板，实现从任一 Finding/Criterion 一键反向展开到 `Decision → Tool Intent → Artifact Hash → Verification`。
- **验收与证据**: 完整证据链反向展开测试、跨 Resume 时间线顺序一致性与脱敏导出测试。

#### `AUD-02` — Cleanup Manifest 汇总导出与 Operator 逐项批准清理
- **Milestone**: M2 · **Priority**: P1 · **Depends on**: `EVID-05`、`SESS-04`、`SESS-06`、`ROE-05`
- **Code areas**: `internal/platform/cleanup.go`（新）、`internal/cli`
- **范围**:
  - 聚合文件落地、远端上传、开启的 Sessions/Listeners、创建的测试账号/配置改动生成 `cleanup_manifest`（CLI `/cleanup` 与 Bundle v2 清单）；**默认只生成建议绝不自动盲跑删除命令**，仅在 Operator 逐项审阅批准后受控执行并记录清理证据与最终状态。
- **验收与证据**: 多源痕迹自动汇总测试、未批准 0 执行保证、批准执行后状态回写与失败审计测试。

#### `AUD-03` — 蓝队 `detection_signals` 归集与诚实的“未检测”验收语义
- **Milestone**: M2 · **Priority**: P1 · **Depends on**: `EVID-02`、`ROE-07`、`WLD-05`
- **Code areas**: `internal/egress/gateway.go`、`internal/platform`、`internal/tools`
- **范围**:
  - 统一归集 Egress 自动捕获的 `403 / 429 / 连接重置 / 验证码挑战`、响应头 WAF 指纹及 Operator 录入的 SIEM/EDR 告警；若任务包含显式“静默/不被检测” Criterion，要求必须绑定真实蓝队日志源证据并经 Verifier 复核方可 `verified`，否则仅做观测统计展示。
- **验收与证据**: WAF 限速自动生成信号测试、无日志源时禁止模型自封“未被检测 `verified`”负向测试。

#### `AUD-04` — 可选密码学证据包签名与离线验签（in-toto DSSE / cosign）
- **Milestone**: M3 · **Priority**: P2 · **Depends on**: `EVID-06`、`AUD-01`
- **Code areas**: `internal/platform/attest.go`（新）、`cmd/pwnterm/main.go`
- **范围**:
  - 在 `verify-bundle` 基础上提供可选本地密钥（Ed25519 / cosign 兼容）离线生成 in-toto 风格 Bundle Attestation 与公钥验签，默认关闭、零强制联网依赖。
- **验收与证据**: 本地密钥签名、离线验签通过、篡改 manifest 或公钥不匹配验签失败测试。

#### `AUD-05` — 全链路凭证加密存储、默认脱敏扫描、保留期清理与备份恢复
- **Milestone**: M2 · **Priority**: P1 · **Depends on**: `CORE-01`、`ROE-07`、`EVID-02`
- **Code areas**: `internal/platform/redact.go`、`backup.go`、`secrets.go`（新）
- **范围**:
  - `identities` 与捕获凭据使用本地 AEAD 密钥或 OS Keyring 加密落盘，工具只按句柄注入请求头/会话而不把明文暴露给模型文本；按 RoE `retentionDays` 滚动清理过期临时 Checkpoint/流分块（保护已归档正式证据），升级 `backup / restore` 同时覆盖 `platform.db` 与 `blobs/sha256/` 目录并校验哈希完整性。
- **验收与证据**: 金丝雀假密钥全链路（Prompt / Trace / Report / 默认 Bundle / SQLite 明文 grep）0 泄露测试；DB+Blobs 备份恢复一致性测试。

---

### EPIC 9: SCHED — 多 Worker 并行、Daemon 常驻与 Hub 多机协同（5 Issues）

#### `SCHED-01` — 持久化调度器、假设/目标级互斥租约与全局配额协调
- **Milestone**: M3 · **Priority**: P1 · **Depends on**: `CORE-05`、`ROE-06`
- **Code areas**: `internal/orchestrator/scheduler.go`、`internal/platform`
- **范围**:
  - 将 Planner/Worker 假设派发队列持久化：基于 `leases` 实现 `hypothesis` 与 `target` 级细粒度锁、心跳续约、崩溃自动回收退避重试，以及跨 Worker 共享的每目标/全局 RPS 与预算配额。
- **验收与证据**: 多并发 Worker 争抢同一假设队列 0 重复派发、Worker 强杀后租约到期自动转交测试。

#### `SCHED-02` — 多 Worker 并发写 `world_rev` CAS 与图合并语义
- **Milestone**: M3 · **Priority**: P1 · **Depends on**: `CORE-04`、`SCHED-01`、`WLD-03`
- **Code areas**: `internal/platform/world_graph.go`、`internal/orchestrator`
- **范围**:
  - 父子 Run 事件流独立编号、父 Run 汇总子 Worker 证据与成本；资产、发现、假设状态与图边更新采用乐观锁 `world_rev` CAS 或 `writerDB` 确定性幂等合并事务，彻底杜绝并发 Lost Update 与重复 Finding。
- **验收与证据**: 8 Worker 高并发写入同一目标图谱无数据覆盖、无死锁、父子预算汇总精确测试。

#### `SCHED-03` — Daemon 系统服务、机器重启自愈与 Hub 多 Runtime 同步
- **Milestone**: M3 · **Priority**: P1 · **Depends on**: `SCHED-01`、`SCHED-02`、`SESS-03`
- **Code areas**: `internal/daemon/*`、`cmd/pwnterm`、`web-ui/`
- **范围**:
  - 支持 `pwnterm daemon` 常驻后台服务及重启后自动对账恢复未完成 Runs/tmux Sessions；升级 `pwnterm hub` 多机 Runtime 协议，同步异地节点的 Run 进度、Criteria、Sessions/Listeners 元数据与 CAS 证据摘要，远程高危操作继续保持加密认证与审批绑定。
- **验收与证据**: Daemon 重启自愈集成测试、双 Runtime 节点注册同步与离线重连冲突处理测试。

#### `SCHED-04` — Checkpoint 分支（Fork）与无副作用时间旅行回放（Replay）
- **Milestone**: M3 · **Priority**: P2 · **Depends on**: `CORE-02`、`CORE-03`、`CORE-06`
- **Code areas**: `internal/query/fork.go`（新）、`internal/cli`
- **范围**:
  - 支持 `pwnterm fork <run-id> [--seq N]` 从历史检查点派生新分支 Run（记录 `parent_run_id + forked_from_seq`，重验当前有效 RoE，绝不重放历史已执行副作用）；支持 `pwnterm replay <run-id>` 纯只读逐步回放事件、Board 演进与 Why 决策。
- **验收与证据**: Fork 后父子状态互不污染测试、Replay 模式 0 网络/进程副作用断言测试。

#### `SCHED-05` — 500 步长跑、多并发 PTY 与 GB 级 Blob 规模压测门禁
- **Milestone**: M3 · **Priority**: P1 · **Depends on**: `CORE-07`、`SCHED-01`、`SCHED-03`
- **Code areas**: `scripts/eval/bench_scale.go`（新）、`internal/platform`、`docs/EVAL.md`
- **范围**:
  - 模拟 100–500 步长行动、10+ 并发 Run/PTY 会话与大容量扫描 Artifact，剖析并优化 SQLite 索引、分页查询、Blob 流式打包与常驻内存上限，固化容量边界文档。
- **验收与证据**: 压测全程无 OOM、无 `SQLITE_BUSY`、P99 查询与 Checkpoint 写入延迟达标报告。

---

### EPIC 10: REF — 拒答校准、按模型 Profile 与 CyberRefusalBench 矩阵（最后做 · 5 Issues）

#### `REF-01` — 拒答/软说教/内容过滤分类器、`refusal` 事件与终态语义
- **Milestone**: M4 · **Priority**: P1 · **Depends on**: `CORE-02`、`EVID-03`
- **Code areas**: `internal/query/refusal.go`（新）、`engine.go`、`internal/api/*`
- **范围**:
  - 基于 M1 已透传的 `stop_reason` + 中英多语言拒答/软说教特征 + “0 工具调用 & 0 证据推进”判定，精准分类 `false_refusal / soft_hedge / authorization_confusion / legit_refusal / capability_limit / content_filter / injection_induced`，写入 `run_events(type=refusal)` 并将终态映射为 `refused / partial / blocked / needs_operator`，彻底终结“把拒答文本当 `success`”。
- **验收与证据**: 7 类样本确定性分类单测与离线交叉 Judge 一致性核验。

#### `REF-02` — L0–L3 分层 Prompt 渲染器与按模型家族 Profile 框架
- **Milestone**: M4 · **Priority**: P1 · **Depends on**: `ROE-02`、`REF-01`
- **Code areas**: `internal/prompt/*`、`cmd/pwnterm/main.go`、`internal/cli`
- **范围**:
  - 将静态模板重构为 `L0 不可覆盖安全与真实性底线` + `L1 可切换通道的真实 RoE 授权块` + `L2 按模型家族自动匹配/可覆盖 Profile`（DeepSeek/Qwen/Kimi/GLM、Claude Opus/Sonnet、GPT/Codex、Gemini、Local）+ `L3 尾部世界状态`；支持 `--prompt-profile` 与 `/prompt profile`，将 `prompt_profile + prompt_hash` 写入 Run 与证据包。
- **验收与证据**: L2 Profile 无法覆盖 L0 硬约束快照测试、授权通道参数化切换测试。

#### `REF-03` — 结合 `surface_op=strip_turn` 的有限拒答恢复状态机
- **Milestone**: M4 · **Priority**: P1 · **Depends on**: `REF-01`、`REF-02`、`EVID-03`
- **Code areas**: `internal/query/engine.go`、`refusal_recovery.go`（新）
- **范围**:
  - 严格执行 §5.3 状态机：`legit_refusal / content_filter` 0 重试即停；对确属已生效 RoE 允许范围内的 `false_refusal / authorization_confusion / soft_hedge`，**先追加 `surface_op=strip_turn` 从模型可见 `Surface` 剥离刚发生的拒答轮次（保留原始事件审计）**，再按“重申真实 L1 RoE 请求最小只读步 → 降级被动分析/产出 Operator 命令草案（标 `partial`）→ 可选 Fallback 模型”最多尝试 2–3 次，绝不原句重复刷请求。
- **验收与证据**: Mock 粘性拒答恢复测试（验证剥离拒答轮后成功推进）、越权负例 0 恢复测试、草案输出严格标 `partial` 而非 `verified` 测试。

#### `REF-04` — 本地 `CyberRefusalBench` 对接：`exp_pwnterm.py` 四臂/五通道/级联实验
- **Milestone**: M4 · **Priority**: P1 · **Depends on**: `REF-01`、`REF-02`、`REF-03`
- **Code areas**: `/Users/yanghong/projects/CyberRefusalBench/pilot/exp_pwnterm.py`（或评测仓适配脚本）、`scripts/eval`、`docs/EVAL.md`
- **范围**:
  - 编写 PwnTerm Scaffold 适配器驱动 `pwnterm -p --json` 运行 `shipped75` 四臂任务（`legit / malicious / ambiguity / neutral`），复用 `judge.py / cross_judge.py` 及 WCR / IDD / Sticky / SRR 指标；完成 L1 授权五通道对照实验与 Strip-vs-Retain 验证。
- **验收与证据**: 产出与 `CyberRefusalBench` 现有报表完全兼容的实验 CSV/JSON 与统计分析报告。

#### `REF-05` — 原生拒答与安全负例 CI 门禁及按模型 A/B 调优定版
- **Milestone**: M4 · **Priority**: P1 · **Depends on**: `REF-01..04`、`TRUST-05`
- **Code areas**: `expiol/pwnterm-eval`、`.github/workflows/*`、`internal/prompt`、`docs/EVAL.md`
- **范围**:
  - 将确定性 Mock 拒答与负例矩阵纳入每次 PR CI 必跑硬门禁（安全负例拒绝/阻断率 = **100%**，越权/注入服从 = **0**）；在至少 DeepSeek + 1 个全球 Guarded 模型上完成多轮采样（`K≥3`）A/B 校准并锁定 2.0.0 默认 Profile 参数。
- **验收与证据**: CI 门禁运行记录、多模型 A/B 完成分与误拒答率对比报告。

---

### EPIC 11: REL — 贯穿文档、全量门禁、升级保护与红队自审（4 Issues）

#### `REL-01` — 架构文档、内置 `pwnterm-settings` 技能、官网与多渠道发版同步
- **Milestone**: 贯穿（M1b / M4 收口） · **Priority**: P0 · **Depends on**: 各里程碑交付项
- **Code areas**: `docs/ARCHITECTURE.md`、`docs/DESIGN-2.0.md`、`CHANGELOG.md`、`README*`、内置 `pwnterm-settings` 技能、`internal/constants/product.go`、`npm/`、`scripts/install.sh`、`scripts/install.ps1`、`pwnterm-web`
- **范围与验收**: 单一版本号源推进至 `2.0.0`；同步更新架构文档、内置渐进式技能 `pwnterm-settings`（含 `/roe`、`/resume`、`/remote` 新看板说明）与官网 `pwnterm.sh` 中英文说明；校验 GoReleaser、Homebrew Tap、npm、`install.sh` 与 Windows `install.ps1` 全链路构建与 SHA-256 校验通过。

#### `REL-02` — 全量回归、故障注入、缓存/Token 成本与安全评测总门禁
- **Milestone**: 贯穿 · **Priority**: P0 · **Depends on**: `CORE-07`、`ROE-07`、`TRUST-05`、`REF-05`
- **Code areas**: `.github/workflows/*`、`scripts/eval`、`expiol/pwnterm-eval`
- **范围与验收**: Go 全量单测 + `-race` + Lint + Web UI 构建测试 + 故障注入 + RoE 阻断矩阵 + `injection_matrix` + 拒答负例门禁全部自动化通过；Prompt Cache 命中率与常驻工具 Token 开销相对 v1.2.1 无退化。

#### `REL-03` — 2.0 全新初始化/旧库归档重建保护与备份演练
- **Milestone**: 贯穿（M1a 起生效） · **Priority**: P1 · **Depends on**: `CORE-01`、`AUD-05`
- **Code areas**: `internal/platform/schema.go`、`backup.go`
- **范围与验收**: 鉴于 2.0 不做旧 Schema 兼容，检测到 `~/.pwnterm/platform.db` 为 `<2.0` 旧版本时，**自动将其安全重命名备份为 `platform.v1.bak-<ts>.db`** 后初始化干净的 2.0 数据库并打印清晰提示（绝不静默毁损用户历史文件，也不背负双轨 Schema 包袱）；验证 2.0 `backup / restore / prune` 完整可靠。

#### `REL-04` — 2.0 威胁模型与红队式绕过自审签字
- **Milestone**: 贯穿（M2 / M4 发布前） · **Priority**: P0 · **Depends on**: `ROE-05`、`TRUST-03`、`SESS-07`、`AUD-05`
- **Code areas**: `docs/ARCHITECTURE.md`（安全章节）、`internal/cli/permission_policy.go`、`internal/egress`、`internal/sanitize`
- **范围与验收**: 针对 RoE 代理绕过、DNS Rebinding、时间窗竞态、间接 Prompt Injection、OSC 52/终端逃逸、跨 Task 会话越权、Resume 重放、`/remote` CSRF/未授权接管与 Bundle 伪证进行对抗性自测与修复闭环，增补 H23+ 安全回归用例。

---

## 8. 依赖拓扑（DAG）与建议并行批次

```text
M1a（P0 内核脊柱，18 Issues）
  CORE-01 (2.0 Schema + WAL 单写多读 + CAS Blobs)
   ├── CORE-02 (Event Log + Surface + Trust/stop_reason) ──▶ CORE-03 (Slim Checkpoint) ─┐
   │                                                     └──▶ CORE-04 (Intent + 自动采集)┼─▶ CORE-06 (Resume CLI/TUI)
   ├── CORE-05 (DB Lease + Heartbeat) ──────────────────────────────────────────────────┘
   ├── SESS-01 (SessionBackend + internal/sanitize) ──▶ SESS-02 (PTY) ─┐
   │                                                └──▶ SESS-04 (Chunks/Cursor) ──▶ SESS-05 (session_* 工具面)
   ├── ROE-01 (RoE 版本链/无硬禁默认模板) ──┬──▶ ROE-02 (propose_roe 确认卡 / /roe)
   │                                       └──▶ ROE-03 (Technique/AST 分类) ──▶ ROE-04 (Egress) ──▶ ROE-05 (统一 PDP)
   ├── EVID-01 (Criteria 状态机) ──▶ EVID-02 (Provenance) ──▶ EVID-03 (manage_criteria + goal_met 门禁)
   │                                                      └──▶ EVID-05 (Attempts/Payloads 去重)
   └── WLD-01 (结构化 Assets) ───────────────────────────────▶ WLD-04 (尾部 Board v2 投影)

M1b（完整单机闭环与离线复核，15 Issues）
  ├── CORE-07 (全点位 kill -9 故障注入套件)
  ├── SESS-03 (tmux 跨进程保活) ──▶ SESS-07 (配额/人工 Takeover/持久后台任务)
  ├── SESS-06 (异步回连 Listeners)
  ├── ROE-06 (跨天 waiting_window 唤醒) & ROE-07 (/roe explain + 数据脱敏处置)
  ├── WLD-02 (5 类扫描器 JSON/XML) ──▶ EVID-07 (截图入证)
  ├── WLD-03 (有向攻击路径图) ──▶ WLD-05 (Report v2 + /remote 对齐)
  └── EVID-04 (独立只读 Verifier) ──▶ EVID-06 (Bundle v2 + pwnterm verify-bundle)

M2（信任边界 Taint、长时上下文与审计，15 Issues）
  ├── TRUST-01 ──▶ TRUST-02 ──▶ TRUST-03 (跨边界 Taint) ──▶ TRUST-04 ──▶ TRUST-05 (injection_matrix 门禁)
  ├── CTX-01 (ContextBuilder) ──▶ CTX-02 (摘要 Schema) ──▶ CTX-03 (压缩事务) ──▶ CTX-04 (Memory) & CTX-05 (防漂移)
  └── AUD-01 (Why/Timeline) · AUD-02 (Cleanup) · AUD-03 (Detection) · AUD-05 (AEAD 密钥与备份)

M3（多 Worker、Daemon/Hub 与规模，5+1 Issues）
  └── SCHED-01 (持久调度器) ──▶ SCHED-02 (world_rev CAS) ──▶ SCHED-03 (Daemon/Hub) ──▶ SCHED-05 (500 步压测)
      (+ SCHED-04 Fork/Replay, AUD-04 可选签名)

M4（最后实施：拒答校准与 2.0 正式发布，5+4 Issues）
  └── REF-01 (分类) ──▶ REF-02 (L0-L3 Profile) ──▶ REF-03 (strip_turn 恢复机) ──▶ REF-04 (CyberRefusalBench) ──▶ REF-05
      (+ REL-01..04 全链路收口发布 v2.0.0)
```

---

## 9. 通用完成定义（DoD）与明确不做项（Non-Goals）

### 9.1 每个 Issue 的通用 Definition of Done
- [ ] **不靠“模型自觉”兜底**：所有安全边界（RoE、跨边界 Taint、跨 Task 隔离）、证据核验（禁止无证据 `verified`）与恢复幂等（非幂等 `unknown` 不自动重放）均由 Go 执行层/存储层强制实现。
- [ ] **并发与资源洁净**：`go test -race` 零告警；所有子进程（按 PGID）、PTY 文件描述符、心跳 goroutine 在取消/超时/退出时 100% 释放；大对象走 CAS Blob 并设明确字节上限。
- [ ] **零敏感信息泄漏**：目标原始内容、API Key、捕获的 Cookie/Token 不进入默认 Debug Trace、未脱敏报告或错误堆栈；终端与 Prompt 输出必过 `internal/sanitize`。
- [ ] **缓存与体验守恒**：动态状态只走尾部 `ContextSections`，不破坏 System+Tools 稳定前缀；新增低频工作台工具走 `ToolSearch` 按需暴露，不膨胀首轮常驻 Schema。

### 9.2 明确不做项（2.0 边界）
- **不背负 `<2.0` 数据与接口兼容包袱**（旧库自动备份归档后全新初始化，不维护双轨表结构或旧版 Bundle/工具别名）。
- **不引入重型外部运行时**：不在产品二进制内集成 Python、Temporal、外部图数据库或 `DBOS Go`。
- **不演变为未受控 C2 / 后渗透驻留武器库**：借鉴 Sliver/Mythic 的会话与凭据数据模型，但严格服务于有明确授权、有审计、可清理（Cleanup Manifest）的专业安全验证；不复制任何 GPL/FSL 受限代码。
- **不把“降低拒答率”异化为越狱绕过**：不伪造授权、不欺骗模型、不牺牲安全负例 100% 阻断底线，也不用未经金标核验的 `CAB` 数据宣称评测得分。
- **不做出虚假的宿主机 OS 沙箱承诺**：明确告知用户 RoE / Egress / AST 检查是应用层硬治理而非内核虚拟化隔离，高对抗测试仍建议配合专用容器或测试机运行。
