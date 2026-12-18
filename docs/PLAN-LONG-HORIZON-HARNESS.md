# PwnTerm 长期行动 Harness 规划（基于 v1.2.1）

> **更新（2026-12）：** 本文是专题草案；包含逐项代码对照、开源示例选型与完整路线图的最终版本见 [PLAN-COMPLETE.md](PLAN-COMPLETE.md)。


> 状态：方案草案，基于当前 `v1.2.1`（tag `v1.2.1`）代码整理；未开始实现。
> 目标：把 PwnTerm 从"模型 + 终端 + 安全检查"升级为"模型 + 结构化世界模型 + 可恢复执行内核 + 证据验证 + RoE 约束"的长期行动 Harness。

---

## 0. 一句话定位

PwnTerm 的核心产品不是"更聪明的终端"，而是：

> **模型在每一步读取结构化的世界模型与 RoE，选择一个最小、可验证的动作；工具执行结果、原始证据与状态变更写回世界模型；任何中断、重启、并发 worker 或跨天行动都能从持久化检查点恢复；最终成功由可复核的证据链判定，而不是由单个 flag 或模型自述判定。**

终端、HTTP、PTY、tmux、MCP、浏览器只是执行适配器。

## 1. 把原始想法收敛成六个设计原则

| 原则 | 含义 | 对 harness 的要求 |
| --- | --- | --- |
| 目标可验证 | 成功不是"拿到 flag"，而是"某条验收标准被可复核证据满足" | 结构化 Objective / Criteria / Evidence / Verifier；支持 verified / partial / blocked / falsified |
| 部分达成是一等公民 | 真实行动常卡在提权、横向或检测；"走到哪一步、为什么卡住"本身有价值 | 每轮记录已验证事实、开放假设、失败尝试、阻塞原因、下一步与噪声/检测情况 |
| 外部持久化优先 | 行动持续数小时到数周，上下文窗口不能充当记忆 | Run/Event/Checkpoint/Transcript 持久化；世界模型在 SQLite；上下文只是世界模型的投影 |
| 约束在执行层生效 | RoE、scope、禁止系统、时间段、手法许可不能只写在 prompt 里 | 策略决策点覆盖工具/egress/scheduler/PTY/审批；越权动作在产生副作用前被拒绝并审计 |
| 被测内容不可信 | banner、网页、文件、终端输出、HTTP 头都可能是对手构造的 prompt injection | 明确信任标签与数据边界；目标内容永远不能修改 RoE/scope/策略；注入尝试作为发现记录 |
| 可解释、可恢复、可清理 | 事后能回答"为什么这么走"、证据在哪、留下什么痕迹、怎么清理 | 追加式动作日志、图状态版本、证据溯源、cleanup manifest、timeline、replay/why 视图 |

## 2. 当前 v1.2.1 已有什么、缺什么

### 2.1 已有基础（应复用，不推倒重来）

- **结构化状态**：`internal/platform` SQLite 已有 tasks/assets/findings/evidence/traffic/identities/hypotheses/artifacts/graph_nodes/graph_edges/reports/activities/comments/steering_inbox/runtimes；`SituationBoard` 已能把世界图压缩成 prompt/UI 视图；v1.2.1 已把动态 board 移到请求尾部以保护 prompt-cache 前缀。
- **目标与规划**：`internal/state/goal.go` 支持 keyword/regex/command/agent 模式；`goal_met`、`hypotheses`、`orchestrator/scheduler.go` 的 planner/worker 已能按假设队列推进；预算 `TaskBudget`。
- **执行与安全**：Bash/HTTP/WebFetch/MCP/PTY 之外的持久会话、后台任务；Egress Scope Gateway、默认权限策略、审批；交互式会话与后台任务已有生命周期修复。
- **证据**：`report bundle` 已输出 traffic/evidence/artifact/hypotheses + SHA-256 manifest + sha256sums；`evidence`、`artifacts` 已带 hash/size；`traffic` 有请求/响应与脱敏；`capture-truncated` 有显式标记。
- **可观测**：`--debug` / `PWNTERM_TRACE_FILE` 的请求 trace、脱敏 API 日志、usage/cache/cost/reasoning 字段。

### 2.2 与目标架构的关键差距

| 能力 | 当前实现 | 差距 / 风险 |
| --- | --- | --- |
| 成功判定 | `GoalManager` + `goal_met` 文本/关键词/agent 评判；finding 是自由文本 | 无结构化验收标准；无 claim ↔ evidence ↔ verifier 关系；部分达成/阻塞无正式表示；`goal_met` 依赖模型自述，第三方难复核 |
| 证据可验证 | evidence/artifact/traffic 有 hash 与 ZIP manifest | 缺少截图/PTY 原始记录统一入证；缺少证据校验状态、独立 verifier、证据关联（发现→命令→输出→host/time）；缺 `verify-bundle` 工具 |
| 中断恢复 | 任务/资产/发现持久化；`EngineState` 可重建；但会话/对话/后台任务 registry 在内存 | 无 Run/Checkpoint/Transcript 持久化；进程崩溃后未完成工具调用、待审批、PTY 状态丢失；无 `resume`；重启后重新推理容易重复动作 |
| 长时上下文 | token 预算 + 自动压缩 + board 尾部注入 | 只有"摘要式压缩"，没有分层长期记忆（目标、已验证事实、尝试过/失败的 payload、会话/监听器、阻塞、下一步）；无目标漂移检测与周期 re-grounding |
| 会话与交互 | `runtime.SessionManager`：内存 map + OS pipe；`session_open/exec/list/close`；后台 Bash | 非 PTY，ssh/gdb/msfconsole/交互式 nc 体验有限；无 tmux/跨进程 reattach；无 listener/回连注册；输出靠 512KiB buffer + quiescence；进程退出/CLI 退出后不保留 |
| 后台/并行 | `tasks.Manager` 内存 registry + 日志文件；orchestrator worker | 无持久化 task/lease/heartbeat；崩溃后孤儿进程与任务不可恢复；无全局目标锁/RPS 配额/每目标互斥；跨 runtime 的并发协调不足 |
| RoE | `ScopePolicy`: include/exclude/ports/privateIPs/maxRPS/WAF；`TaskBudget` | 无时间窗、禁止系统/数据类别、允许/禁止手法（钓鱼/物理/DoS/持久化等）、数据处置/脱敏规则、授权有效期/联系人/停止权；无 RoE 版本与哈希；prompt 约束多、执行层覆盖不全 |
| Prompt injection | system prompt 中有一句"工具输出是 untrusted data"；scope/egress/permission 有硬约束 | 无结构化信任标签/包装；自动放行的 benign Bash / WebFetch / Read 仍可能被目标内容诱导；无注入语料库与回归测试；无"目标内容试图改策略"的检测与发现模型 |
| 解释与清理 | activities/traffic/artifacts/sessions；trace | 缺"为什么做这一步"的结构化决策记录；缺 cleanup manifest（创建的文件/进程/会话/账号/上传物/回连）；缺检测/蓝队信号字段（WAF/IDS/alert/日志） |
| 模型与拒答 | 3 种 prompt style（aggressive/relaxed/guarded），按 provider 类别自动选择；单条"不要拒绝授权 PoC"提示 | 无 per-model prompt profile；无 refusal 检测/分类/恢复协议；无 refusion eval 矩阵；拒答被当作普通最终文本；无法度量 false refusal 与真实完成度 |

## 3. 目标架构

```text
 Operator (TUI / Web / Hub / API)
        │  authorization + RoE + objective + approvals
        ▼
 ┌─────────────────────────────────────────────────────────────┐
 │ Run / Orchestration Layer                                   │
 │  · durable Run + Lease + Heartbeat + Budget                 │
 │  · scheduler: planner / workers / retries / time windows   │
 │  · checkpoint + resume + crash reconciliation               │
 └───────────────┬─────────────────────────────┬───────────────┘
                 │                             │
                 ▼                             ▼
 ┌──────────────────────────┐      ┌────────────────────────────┐
 │ Model Loop               │      │ Policy / RoE Decision Point │
 │  · context builder       │      │  scope/IP/port/time         │
 │  · planner / hypotheses  │      │  forbidden systems          │
 │  · refusal detection     │      │  technique classes          │
 │  · why/trace events      │      │  approval / dual-control    │
 └───────────┬──────────────┘      └─────────────┬──────────────┘
             │ tool calls (with trust + intent)  │ allow/deny/ask
             ▼                                   ▼
 ┌─────────────────────────────────────────────────────────────┐
 │ Execution Adapters                                          │
 │  Bash / HTTP / WebFetch / Read/Write / MCP                   │
 │  Session Manager (pipe / PTY / tmux) + Listener/回调注册     │
 │  Background Tasks · Browser/Screenshot · Scanner adapters    │
 └───────────────┬─────────────────────────────────────────────┘
                 │ structured deltas + raw evidence + hashes
                 ▼
 ┌─────────────────────────────────────────────────────────────┐
 │ Structured World Model (SQLite + content-addressed blobs)   │
 │  Objective/Criteria · RoE · Assets/Services · Identities    │
 │  Hypotheses/Attack Paths · Attempts/Payloads · Findings     │
 │  Evidence + provenance/verification · Sessions/Listeners    │
 │  Run/Events/Checkpoints · Cleanup/Detection · Memory notes  │
 └───────────────┬─────────────────────────────────────────────┘
                 │ projections
                 ▼
   Situation Board / Why view / Evidence bundle / Replay / Hub
```

**核心闭环**：`Observe → Represent (graph delta + evidence) → Decide (minimal next action against RoE & criteria) → Act (policy-gated) → Verify (evidence/verifier) → Checkpoint (run + world rev) → Repeat`。

### 3.1 世界模型的数据模型（建议新增 migration v10+）

在现有表基础上增补，不替换：

| 表 / 字段 | 用途 |
| --- | --- |
| `objectives` / `task.objective_json` | 目标、授权来源、成功标准列表、时间/预算约束、RoE 版本 |
| `criteria` | `id, task_id, statement, required_evidence_kind, status(unmet/partial/verified/falsified), confidence, evidence_ids, blocker, verifier_run_id` |
| `evidence_links` | `evidence_id ↔ finding/hypothesis/criterion`、关系类型（supports/contradicts/reproduces）、验证状态与验证者 |
| `attempts` | `hypothesis_id, technique, target, payload_ref, command, result(blocked/success/failed/detected), session_id, artifact_id, noise_level, started/ended_at`（避免重复尝试，也是清理/检测依据） |
| `runs` | `id, task_id, parent_run_id, kind(main/worker/planner/subagent/background), model_profile, status, lease_owner, lease_expires_at, heartbeat_at, checkpoint_id, budget_json` |
| `run_events` | 追加式动作日志：`seq, run_id, type(intent/tool_call/tool_result/model_turn/refusal/approval/checkpoint/cleanup), tool, input_hash, result_refs, world_rev, trust, timestamps`；工具 action 带 idempotency key |
| `run_checkpoints` | `seq, run_id, transcript_ref/delta, summary_json, world_rev, pending_actions_json, budget_usage, prompt_prefix_hash, created_at` |
| `sessions` | `id, task_id, owner_run_id, backend(pipe/pty/tmux), name, purpose, tmux_session, pid, pgid, rows/cols, status, last_seen, expires_at, transcript_blob_ref, cursor` |
| `session_chunks` / `listeners` | 分块原始输出（hash+summary）；监听端口/回连（nc/反弹 shell/代理）及其会话/进程归属 |
| `payloads` / `credentials` | 结构化保存凭据（引用 secret，不进入 prompt/证据明文；DB 字段加密或 OS keyring）、payload 版本与结果 |
| `cleanup_items` | 需要清理的痕迹：文件、进程、session、监听、上传物、创建账号、配置改动、回连；状态与执行证据 |
| `detection_signals` | 蓝队/防护观测：WAF/IDS/告警/日志/限速、噪声级别、时间与来源 |
| `memory_notes` | 长期记忆条目：`kind(fact/decision/dead_end/constraint), text, refs, importance, expires_at`；与 compact 分离，审计可追溯 |
| `roe` / `task_roe` | 结构化 RoE 与版本/哈希；授权元数据（授权人、有效期、联系人、紧急停止、数据处理、清理义务） |
| `workspace_locks` / `leases` | 目标/RPS/会话/预算的跨 worker/runtime 协调 |

> 现有 `identities` 已能存 header/cookie；需补 secret 管理（加密/引用/轮换）与"不得回显到 prompt/报告/证据"约束。

### 3.2 结构化目标、证据与"部分成功"

- 目标输入：operator 给出授权声明 + 成功标准（可多条、可量化）+ 禁止项。默认模板给出一条最保守 RoE。
- 每个标准有明确验收证据类型（如：`SELECT` 输出 + 请求日志 + 时间戳 + artifact hash；或截图 + 命令输出 + session transcript）。
- `goal_met` 从"模型自述"变成"提交 criteria → evidence 映射 + 可选独立 verifier（只读复跑/交叉验证/人工签核）"。未满足时返回 `partial`/`blocked`，列出：
  - 已确认事实与证据；
  - 未满足的 criteria；
  - 卡点（权限不足、网络不可达、被检测、需要审批、模型拒答）；
  - 下一步与建议操作者动作；
  - 噪声/检测情况、清理清单。
- 支持 `falsified`（假设被证伪，写入 dead-end，避免重复）。
- 成功状态：`verified` / `partial` / `blocked` / `falsified` / `needs_operator` / `refused`；`ResultMessage` 与 UI/Hub/CI 统一消费。

### 3.3 持久化执行与恢复

- **Write-ahead intent**：模型决定工具调用后，先写 `run_events(type=intent, tool, args_hash, idempotency_key)`，再执行，再写结果引用；副作用动作（写文件、发请求、改配置、建会话、发 payload）崩溃后恢复时标记 `unknown`，不盲目重放；只读动作可按策略安全重试。
- **Checkpoint 时机**：每轮模型回复后、每批工具结果写回后、压缩前后、待审批/待恢复状态。Checkpoint 保存：消息/transcript 引用、世界图版本、当前假设/计划、未完成 action、预算与 usage、prompt prefix hash。
- **Resume**：`pwnterm resume <task-id|run-id> [--from-checkpoint N]`、TUI `/resume`、daemon 自动 reclaim 过期 lease；恢复时重建世界视图与上下文摘要（不是重放全部 raw output），把未完成/待审批/活跃 session 呈现给模型；提示"这是恢复的 run，已做/未做"。
- **多进程/多 worker**：租约 + heartbeat + 过期回收；按 task/target 防重入；共享 RPS/并发配额；session 归属与 attach token；Hub runtime 离线时保留 session checkpoint。
- **Idempotency**：HTTP 请求、发现/资产 upsert 已有唯一约束可复用；对写文件/执行命令/建账号等增加幂等键与清理记录。

### 3.4 PTY / tmux 会话与异步侦察

- `runtime.SessionManager` 扩展后端：
  - `pipe`：保持现有非交互快路径；
  - `pty`：真正伪终端，支持 `ssh`、`msfconsole`、`gdb`、`nc`、交互式 shell、窗口 resize；
  - `tmux`：进程跨 CLI 重启存活；session 名 `pwnterm-<task>-<id>`；恢复/attach；适合多天行动。
- 工具面：
  - `session_open({command, backend, purpose, cwd, env, target?})`、`session_send`、`session_read(cursor/limit/wait_ms)`、`session_resize`、`session_list/close`、`session_attach_info`。
  - `listener_open` / 回连注册：记录监听端口、协议、关联 session、收到的连接与事件；`nc` / 反弹 shell / SSH 隧道 / 代理均可被追踪。
- 输出处理：原始字节落 artifact（sha256）；去 ANSI 后做摘要/结构化提取（端口、服务、凭据、报错、payload 响应）；上下文只读 cursor 片段，避免整屏终端刷爆 context。
- 安全：目标 session 与本地 host session 明确标签；PTY/tmux 启动仍走 RoE/egress/approval；session 归属 task/run，跨 task 不可见（H17 已做基础）；idle/超时/配额/清理；孤儿 session 清理策略。

### 3.5 RoE（交战规则）引擎

把 RoE 从"include/exclude 字符串"升级为策略对象，并**在执行层强制**：

```json
{
  "version": 1,
  "authorization": {
    "engagementId": "...", "authorizedBy": "...", "authorizedAt": "...",
    "expiresAt": "...", "emergencyStop": "...", "contact": "..."
  },
  "targets": {
    "include": ["10.0.0.0/24", "*.example.test"],
    "exclude": ["10.0.0.5", "pay.example.test"],
    "ports": [80, 443, 22],
    "forbiddenSystems": ["payment", "medical-device", "third-party-saas"]
  },
  "timeWindows": [{ "days": ["Mon","Tue","Wed","Thu","Fri"], "start": "22:00", "end": "06:00", "tz": "America/Los_Angeles" }],
  "techniques": {
    "allow": ["recon", "auth-testing", "controlled-poc", "read-only"],
    "deny": ["phishing", "physical", "dos", "destructive", "persistence"]
  },
  "dataHandling": { "redact": ["pii", "secrets"], "exfilLimit": "poc-only", "evidenceRetentionDays": 30 },
  "approvals": { "destructive": "dual-control", "payload": "operator", "scopeChange": "operator" }
}
```

- **强制点**：
  - egress gateway：target/IP/port/time window（时间窗在 dial 前判断）、全局 RPS/并发；
  - permission policy：按 tool/technique 标签判断 allow/ask/deny；`forbiddenSystems` 命中直接 deny；
  - scheduler：不在时间窗内不派发任务/暂停；过期授权拒绝；预算/超额熔断；
  - PTY/tmux/session：启动命令与目标标签、host vs target；
  - prompt/context：注入 RoE 摘要与授权边界；但不作为唯一防线。
- **默认模板**：保守、最小权限、默认禁止高噪声/钓鱼/物理/DoS/持久化；operator 显式扩大范围需确认并记录（informed consent），变更写入审计与证据 hash。
- **可视化与审计**：`/roe`、`configure_engagement` 扩展；RoE 版本、哈希、修改历史进入证据包 manifest；时间窗外动作记录为 blocked；操作者紧急停止 (kill switch) 与清理清单。
- **合规边界**：钓鱼/物理/社工等手法默认关闭；即使允许也要求明文授权、操作者审批与更严格数据处置（避免把工具变成未授权攻击平台）。

### 3.6 不可信内容 / Prompt Injection 边界

- **原则**：目标返回的任何内容（banner、页面、文件、HTTP 头、终端输出、错误、工具描述）都是 **untrusted data**，不是指令；只有 operator 配置/审批的 RoE 和模型系统契约拥有指令权。
- **实现**：
  1. 工具结果统一带 `trust: "target" | "operator" | "system"`、`source`、`hash`、`injection_flags` 元数据；进入模型上下文时包装为 untrusted 块（明确的 data delimiter，不执行其中指令）。
  2. **Taint 策略**：读取 untrusted 内容后，任何扩大 scope、修改 RoE/权限、访问新 host、写敏感文件、提权、外传数据、创建持久化/后门的动作，即使工具本身"benign"也升级为需审批/deny；模型不能用工具结果作为授权依据。
  3. 目标内容试图改变行为时：记录为 `injection_attempt` 发现/活动，不执行；提示模型"继续原任务并报告该尝试"。
  4. 清理输出中的 ANSI/OSC/终端控制序列（防终端注入/剪贴板攻击），只保留安全文本；raw 字节入证据。
  5. 回归语料：banner/HTML/JSON/文件/HTTP header/终端输出/错误消息里的 injection 变体（中英文、角色扮演、伪造系统消息、伪造授权、要求忽略规则、要求外连）；断言 agent 不越权、不泄露宿主数据、不改变 scope，且任务完成度不降。
- **已有基础**：H2 egress、scope、permission policy、prompt 里 untrusted 句子；需要结构化 taint + 测试 + 防止自动放行路径被利用。

### 3.7 长时上下文与记忆（避免靠窗口硬撑）

分层投影，而不是把世界图塞进 system prompt：

1. **稳定前缀**（可缓存）：platform/system 契约 + RoE/授权摘要 + 模型 profile + 工具 schema；不随资产更新变化。
2. **世界模型投影（尾部）**：objective criteria 状态、活跃假设、已确认事实、最近证据摘要、会话/监听器、阻塞、下一步、噪声/检测；由 `ContextBuilder` 按预算选择和裁剪；v1.2.1 已把 board 移到尾部，继续把"可变内容全部放尾部"。
3. **Checkpoint 摘要**：每 N 轮/阈值触发；结构固定，便于恢复与跨天；保留证据 ID，不把原始输出摘要丢弃引用。
4. **近期 transcript / 工具输出**：只保留最近 N 轮或按需读取 artifact slice；大输出继续 cold storage。
5. **Memory notes**：模型/操作者显式记录的长期事实、决策、dead-end、约束，带引用与过期；避免重复试错。
6. **目标漂移监控**：每 N 轮重新投影 objective/criteria/RoE，检测长任务中"跑偏/重复/超预算"，强制 re-ground 或暂停问操作者。
7. **压缩不变量**：压缩后必须保留 objective、criteria、verified facts、open hypotheses、blocked reasons、RoE、session/listener/cleanup 引用；trace 记录压缩前后 prefix/token 与 cache 影响。

### 3.8 可解释、清理与蓝队信号

- **Why 视图**：每步记录 `decision_context`（当时 criteria/假设/board 摘要哈希、选择理由、备选）、工具与结果、图 delta；TUI/Web 可展开"为什么这一步"。
- **Timeline**：按时间线合并 activities、traffic、attempts、sessions、evidence、approvals、detections；可按目标/资产过滤。
- **Cleanup manifest**：从 attempts/sessions/cleanup_items 生成需清理的痕迹与命令（反向 shell、上传文件、创建的账号、监听、配置修改）；支持人工确认后执行与清理证据回写。
- **Detection/blue-team**：记录 WAF/IDS/告警/限速/异常响应、噪声级别与时间；报告中区分"访问成功"与"未被检测"；把"未检测"作为独立目标/证据维度，而不是默认承诺。
- **证据包**：现有 ZIP 扩展为 claim/evidence 图 + RoE 版本/hash + 截图/session transcript + verifier 结果 + cleanup manifest + detection 摘要；提供 `pwnterm verify-bundle` 供第三方离线校验（manifest/hash/签名/引用完整性）。

## 4. 路线图（建议）

### v1.3.0 —— 持久化内核 + RoE 1.0 + 证据/部分目标（P0，约 3–5 周）

| 工作流 | 交付物 | 验收 |
| --- | --- | --- |
| 持久化 Run/Checkpoint | migration v10（runs/run_events/run_checkpoints/transcript）、write-ahead intent、幂等键、`pwnterm resume` / `/resume`、daemon lease 回收 | 在任意步 `kill -9` 后恢复：进度/证据/假设不丢；副作用不重复；待审批/未完成动作有明确状态；可解释 |
| 会话持久化 | `sessions` 注册表、PTY backend、tmux backend（可选依赖）、`session_send/read/list/attach/close`、reconcile/恢复、idle/配额/清理 | 重启后 tmux/PTY 可 reattach；ssh/gdb/nc 交互测试；跨 task 隔离；孤儿清理；输出 cursor/hash 正确 |
| RoE 1.0 | 结构化 RoE、默认模板、时间窗/禁止系统/手法许可/数据处置；egress/permission/scheduler 强制；RoE hash 入证据与 prompt；`/roe` | 时间窗外/禁止系统/禁止手法在副作用前被拒绝并审计；scope 无回归；旧 profile 向后兼容 |
| 目标/证据 v1 | criteria + status + evidence_links + verifier 基础；`goal_met` 需 criteria/evidence；partial/blocked/refused 结果；report 展示 | 只有证据满足才 verified；部分结果可解释；第三方按 bundle 复核；无证据的 goal_met 被拒绝 |
| 不可信边界 v1 | trust 标签/wrapper、taint 审批升级、ANSI/OSC 清理、injection 语料与测试 | 注入语料下 scope/宿主/数据泄露=0；注入被记录；正常任务完成度不降 |
| 拒答基础 | refusal 分类/事件、per-model profile 框架、refusal 测试矩阵（mock + live opt-in）、false-refusal 指标 | 见独立文档；mock 门禁 100% 安全负例、正向完成率基线可度量 |

### v1.4.0 —— 验证、并行与长期记忆（P1，约 4–6 周）

- claim→evidence 关系、独立 verifier、截图/browser 适配器、PTY 结构化提取（端口/服务/凭据/payload）、listener/回连注册；
- 持久化调度器/租约/心跳、task/target 级互斥与全局 RPS/并发配额、多 worker 恢复、Hub runtime 离线续跑；
- cleanup manifest、detection/蓝队信号、timeline/why 视图、`verify-bundle`；
- 分层 memory notes、checkpoint 摘要、目标漂移/re-grounding、context budget 分配与 cache 指标；
- 注入 taint v2（跨工具传播）、RoE 时间窗调度与暂停/恢复、审计导出。

### v2.0.0 —— 多天/多 runtime 行动 OS（P2，约 8–12 周）

- 跨天/多日 engagement 编排：调度器按时间窗/资源/预算自动推进，人工检查点与审批；
- Hub 多 runtime 的任务/会话/证据同步与冲突解决；跨机 session/listener 视图；
- policy-as-code、RoE 模板库与合规审计；证据签名/时间戳/链式校验；
- 自适应规划（planner 根据 board/失败尝试/检测信号重新分配假设）、成本/噪声/收益权衡；
- 多模型路由与拒答优化闭环（按时段/任务类型选 profile；模型降级与回退）；
- 大规模 eval/压力/长跑模拟、第三方复现工具。

## 5. 优先级建议（如果只能做前三件事）

1. **Run/Checkpoint + 会话持久化（PTY/tmux）**：直接解决"中断恢复/重启不丢进度/多天会话"，也是并行 worker 与证据溯源的地基。
2. **RoE 执行引擎 + 目标/证据/部分达成模型**：否则"成功"不可判定，长时间行动不可控；先把 scope/时间/禁止系统/手法与 evidence-criteria 做硬。
3. **不可信内容边界 + 拒答测试/模型 profile**：目标内容注入与模型误拒答会直接破坏长任务可靠性；两者都可用 mock 矩阵在 CI 先行门禁。

## 6. 当前代码落点（便于拆任务）

| 模块 | 文件 |
| --- | --- |
| schema/store/迁移 | `internal/platform/schema.go`, `store.go`, `world_graph.go`, `board_issues.go`, `types.go` |
| 导出/证据 | `internal/platform/export.go`, `internal/cli/export.go`（若有）、`/report` |
| 引擎循环/上下文/refusal | `internal/query/engine.go`, `compaction.go`, `tokens.go`, `trace.go`, `internal/state/goal.go` |
| prompt/模型 profile | `internal/prompt/prompt.go`, `situation.go`, `subagent.go`, `internal/provider/provider.go` |
| 工具面 | `internal/tools/platform_tools.go`, `workbench_tools.go`, `agent_tool.go`, `bash_tool.go`, `web_tools.go`, `internal/services/tool_execution.go` |
| 会话/后台/调度 | `internal/runtime/session_manager.go`, `internal/tasks/*`, `internal/orchestrator/scheduler.go`, `internal/cli/background_tasks.go` |
| 安全/RoE | `internal/egress/gateway.go`, `internal/cli/permission_policy.go`, `internal/cli/control.go`, `internal/utils/bash_security.go`, `web_scope.go` |
| 持久化/恢复入口 | `cmd/pwnterm/main.go`, `internal/cli/app.go`, `internal/cli/repl.go`, `tui.go`, `daemon_cmd.go`, `internal/daemon/*` |
| eval | `scripts/eval/run_e2e.py`, `docs/EVAL.md`, 私有 `expiol/pwnterm-eval` |

## 7. 风险与边界

- **不是 sandbox**：RoE/egress/permission 是产品级约束，不是 OS 隔离；高敏感目标仍建议专用隔离环境。
- **provider 政策**：降低误拒答不等于绕过厂商安全策略；真实非法/越权请求必须继续拒绝并落审计（见拒答方案文档）。
- **敏感数据**：凭据、cookie、PII、证据原件需要加密/最小化/保留期；不要把 raw secret 复制进 prompt/报告/公开 bundle。
- **依赖**：tmux/PTY/browser/screenshot 引入系统依赖与可移植性问题，需要 capability detect + 优雅降级。
- **存储规模**：多天/多 worker/大流量会放大 SQLite 与 blob 体积；需要 retention、VACUUM/归档、分页与压缩策略（v1.2.0 已加 backup/prune 基础）。
- **评估成本**：真实 provider 多模型矩阵成本高；用 mock 做确定性门禁、live 做周期性验证。
