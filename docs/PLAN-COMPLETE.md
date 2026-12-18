# PwnTerm 长期行动 Harness 完整方案（v1.3 → v2.0）

> 基于当前 **v1.2.1**（tag `v1.2.1`, commit `3ae0ece`）代码逐项审计，并参考开源项目与本地
> `CyberRefusalBench` / `inspect_ai` / `pi` 调研。本文整合并取代两份专题草稿：
> [PLAN-LONG-HORIZON-HARNESS.md](PLAN-LONG-HORIZON-HARNESS.md)、
> [PLAN-PROMPT-REFUSAL-EVAL.md](PLAN-PROMPT-REFUSAL-EVAL.md)。
>
> 结论先行：**PwnTerm 的下一步不是继续加工具/prompt，而是把"世界模型 + 可恢复执行 + 证据判定 + RoE + 不可信内容边界"做成内核。** 建议先做 v1.3.0 的五个 P0 包（见 §6），其中拒答校准与持久化内核可并行推进。

## 已确认决策（2026-12）

- **不做向后兼容**：可以修改 DB schema、工具 schema、`Goal`/`ScopePolicy` 语义；旧数据迁移可按新设计重建。
- **执行顺序**：先完成 A 的完整 vertical slice（事件日志/checkpoint/resume + PTY + RoE v1 + evidence/criteria/attack-path 完整闭环）；C 的世界模型/报告/攻击路径随之接入；**拒答校准/模型 profile 最后**。
- **RoE 授权**：operator 用结构化 RoE 填写/确认即可（含授权人/时间/版本/hash）；模型可以提议 RoE 或 criteria，但必须由 operator 允许/确认才生效。**不设永久硬禁**：任何手法（含 DoS/破坏性）默认拒绝，但 operator 可在 RoE 中显式允许并审批；`--yes` 不能绕过 RoE；所有允许/拒绝可审计。
- **PTY/平台**：依赖与平台差异封装在内部 adapter 后面（`SessionBackend` 接口 + pipe/pty/tmux 适配器）；tools/CLI/engine 只依赖抽象，便于后续适配 macOS/Linux/Windows/其他执行环境。
- **证据复核**：先从 `verify-bundle`（manifest + hash + 关系）开始，签名/in-toto 后续增强。
- **恢复/并行**：先完成最新 checkpoint 的完整事件恢复 + 单机单用户 lease；fork/time-travel、多 worker/Hub 并发作为完整设计中的后续里程碑。
- **完整 issue 列表**：[docs/ISSUES.md](ISSUES.md)。

---

## 1. 现状审计：v1.2.1 已有什么、缺什么

### 1.1 已经值得复用的基础

| 基础 | 当前代码位置 | 事实 |
| --- | --- | --- |
| SQLite 世界图 | `internal/platform/schema.go:20-386` | 已有 tasks/assets/findings/evidence/traffic/identities/hypotheses/artifacts/graph_nodes/graph_edges/task_comments/runtimes 等；任务/证据是持久化的 |
| Situation Board | `internal/platform/types.go:212`、`internal/orchestrator/scheduler.go:745` | 已有世界视图；v1.2.1 已把动态 board/playbook 从 system prompt 移到请求尾部（`QueryEngineConfig.ContextSections`，`internal/query/engine.go`） |
| 目标机件 | `internal/state/goal.go:14-19,47,119,189`、`internal/tools/platform_tools.go:442` | 4 种目标模式：keyword / regex / command / agent；`goal_met` 工具；stop hook |
| 规划与执行 | `internal/orchestrator/scheduler.go`、`internal/tools/workbench_tools.go:564,613` | planner/worker、hypotheses、`propose_hypothesis`、`update_hypothesis`、task budget |
| 安全约束 | `internal/egress/gateway.go:90,307,404,441-452`、`internal/cli/permission_policy.go:118-220` | egress scope/RPS、permission policy、审批；`--yes`/默认策略 |
| 会话/后台 | `internal/runtime/session_manager.go:20-275`、`internal/tasks/executor.go:229`、`internal/cli/background_tasks.go` | `session_open/exec/list/close`；后台 Bash/Agent；Ctrl+B |
| 交互式工具 | `internal/tools/workbench_tools.go:731-850` | session 工具已存在，但底层是 pipe + 内存 map |
| 证据导出 | `internal/platform/export.go:22,109` | `pwnterm.evidence-bundle/1`：report + CSV/JSON + traffic + evidence + artifacts + SHA-256 manifest + sha256sums |
| 可解释/遥测 | `internal/query/trace.go:62-94`、`--debug`、usage/cache/cost | 已有请求级 system/tools/prefix 指纹、`response_cache_hit_rates`、隐私脱敏 trace |
| 多 runtime/Hub | `runtimes`、`hub_runtime_tokens` 表（`schema.go:352-386`） | 多 runtime 注册基础；但这不等于任务/会话的跨进程恢复 |
| 工作台完整性 | H1–H22、v1.2.0/v1.2.1 测试与 eval | 权限/安全历史修复和证据导出已做过加固，应在此基础上演进 |

### 1.2 关键缺口（都有代码证据）

| 用户想法 | 当前现实 | 结论 |
| --- | --- | --- |
| 成功由证据判定，不是 flag | `Goal` 仍是 keyword/regex/command/agent；`goal_met` 需操作者确认（`permission_policy.go:149`），但判定未绑定 criteria/evidence；evidence 表只有 finding_id（`schema.go:87-99`），无验证状态/关系 | 需要 Objective/Criteria/EvidenceLinks/Verifier；`goal_met` 不能只靠模型自述 |
| 部分达成、卡在哪里 | hypotheses 有 `Checkpoint map[string]any`（`types.go:180`）和状态，但 task 级没有 `partial/blocked` 结果语义；没有 blocker/remaining/next-action 契约 | 把 partial/blocked/falsified/needs_operator/refused 做成一等结果 |
| 中断后恢复、进程重启不丢 | `EngineState` 只是运行期结构；无 Run/Checkpoint/Transcript 表，无 `--resume`（`cmd/pwnterm/main.go:96-113` 无 resume 参数）；`session.Manager` 是内存 map（`:48`）+ OS pipe（`:95-123`），`maxSessionBufferBytes=512KiB`（`:20`）、无 PTY/tmux；`tasks.Manager` registry 也是内存（`executor.go:229-246`）；`AppStateStore` 是内存（`internal/types/appstate.go:307`） | 这是最高优先级；先做事件日志 + checkpoint + durable session，才能谈多天/多 worker |
| 大量并行长会话 | orchestrator 有 `MaxParallelWorkers`，Hub 有 runtimes，但无持久 lease/heartbeat、无 target/task 互斥、无跨进程 session 归属；workers 崩溃后状态靠重启重新规划 | 用 DB lease + 事件日志 + worker 恢复；不是简单加 goroutine |
| 长期保持目标 | 有 token 预算 + 压缩（`internal/query/compaction.go:18,58-59,235+`，自动阈值 = window - reserve，摘要上限 3000 tokens）；有 board | 需要分层记忆/checkpoint 摘要/目标漂移检测；当前压缩是"最近消息+摘要"，长期事实未结构化 |
| RoE 多元化 | `ScopePolicy` 只有 Include/Exclude/AllowedPorts/AllowPrivateIPs/MaxRPS/WAFErrorRatio（`types.go:128-135`）；`TaskBudget` 只有轮次/并行/成本（`:138-144`）；`configure_engagement` 也只有这些字段（`engagement_tool.go:18-45`） | 没有时间窗、禁止系统、手法 allow/deny、数据处置、授权有效期/紧急停止、RoE 版本/哈希 |
| 目标内容可能是 prompt injection | Prompt 里只有 `internal/prompt/prompt.go:206` 和 `subagent.go:104` 的"untrusted external data"声明；无 trust 标签/包装/taint；`permission_policy.go:129-133` 对 Bash/session_open/session_exec 在安全策略通过后直接 allow；`WebFetch` 才 confirm（`:135`） | 必须用执行层 taint + 不可变 RoE 兜底；prompt 只是纵深防御 |
| 交互式长期会话（nc/反弹 shell/ssh/gdb/msfconsole） | `session_manager.go` 用 `exec.CommandContext + StdinPipe/StdoutPipe/StderrPipe`，无 PTY、无 tmux、无 resize、无 listener/回连注册、无持久输出 cursor；`session_exec` 等靠缓冲/quiescence | 上 PTY/tmux backend + 持久 registry/transcript + listener 模型；参考 Sliver/Mythic 的 session/loot/credential/callback 结构 |
| 结构化保存端口/服务/凭据/payload/攻击路径 | 已有 assets/identities/hypotheses/artifacts/graph，但 graph_edges 只有 `spawns/derived_from/yields/proves` 四种（`types.go:102-105`）；无 attempts/payload 表；identities 存 header/cookie（`schema.go:257+`），未做加密/secret 引用；无 listener/cleanup/detection 表 | 见 §4 数据模型和 §5.8 结构化侦察；graph 从"探索图"扩展为"攻击路径图" |
| 痕迹与清理/蓝队察觉 | 有 activities/traffic/artifacts、证据 bundle、hash；无 cleanup manifest、detection_signals、截图入证链路；`EvidenceScreenshot` 常量存在（`types.go:70`），但没有截图采集/入证工具；`export.go:22` 的 bundle v1 无 claim/criteria/verifier 关系 | 做 evidence graph + verification + cleanup + detection；参考 in-toto/OpenCTI/Velociraptor/Timesketch |
| 模型拒答 | 只有 3 种 prompt style（`prompt.go:27-29,239-265`），按 provider 类别 auto 选；仅一句"不要拒绝授权 PoC"（`:265`）；无 refusal 检测/分类/恢复协议/模型 profile/评测；`--prompt-style` 仅自动选，不能按模型 profile 选择 | 结合本地 CyberRefusalBench 做校准（不是简单降拒答率）；见 §7 |
| 可解释性 | trace 有请求级指标；activities/traffic；但没有"当时为什么选这个动作"的结构化决策记录、图 diff、why 视图 | 动作日志 + board snapshot hash + 决策理由 + replay/why；依赖 Run 事件模型 |

### 1.3 核心判断

- 用户提到的"模型 + 结构化世界模型"与当前代码方向一致，但**世界模型目前更像报告/看板，而不是执行内核**：它记录结果，却没有完整记录"执行意图、工具调用、恢复点、证据验证、策略决定"。
- 当前是**进程内 agent loop + 持久化结果**，目标应是**持久化 agent loop + 世界模型作为事实来源**。
- 不要把已有 `SituationBoard` 当作记忆系统；它只是投影。真正状态在 SQLite + 内容寻址 blob + session event log。
- 终端/PTY 只是 adapter；"cua/宿主机访问"等应作为受限工具面，不应绕过 RoE/审批。

---

## 2. 开源参考：哪些值得直接做、借鉴、仅参考

> 原则：**Go 单二进制 + SQLite** 是 PwnTerm 的约束，不能用 Python/Rust 重写核心；优先借鉴数据模型/状态机/失败恢复语义。许可证逐项复核：**Sliver 是 GPLv3、Crush 是 FSL-1.1-MIT**，不要直接复制代码；Codex/Goose 是 Apache-2.0；DBOS 是 MIT。

| 项目 | 关键可借鉴点 | 对 PwnTerm 的建议 |
| --- | --- | --- |
| [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness)（本地研究：[deepseek-harness-vs-pi-session-research.zh-CN.md](/Users/yanghong/projects/pi/docs/deepseek-harness-vs-pi-session-research.zh-CN.md)） | 追加式 Session **事件日志** + 由 `surfaceOp` 折叠出的模型可见 Surface；`tool/call`/`tool/result` 独立事件、执行前 checkpoint、可区分"未开始"与"结果未知"；compaction 是有开始/摘要/结束标记的事务，只改模型视图不删原始事实；`request/header` 记录实际消费的 provider/model/system/tools | **主参考**：采用"事件日志 + 派生 surface"；不要只存 messages；SQLite 内实现 `run_events` + `run_checkpoints` + `surface` 折叠 |
| [Pi](https://github.com/earendil-works/pi) | Session 树（id/parentId）、compaction 节点 + firstKeptEntryId、JSONL 持久化、模型切换、文件操作保真；本地另有 `pi` 文档 | 借鉴 session 树/分叉与 compaction 边界；PwnTerm 先做线性日志（DSH 式）即可，后续需要分支/时间旅行再加 |
| [OpenHands](https://github.com/OpenHands/OpenHands) | Conversation/event stream、事件文件、conversation persistence、运行中状态恢复（[Persistence docs](https://docs.openhands.dev/sdk/guides/convo-persistence)） | 参考事件存储与 conversation 持久化 API/文件格式；PwnTerm 用统一 platform DB 而非每 session 文件 |
| [OpenAI Codex CLI](https://github.com/openai/codex) | `--resume`/`--continue` 会话恢复、JSONL rollout、`/compact`；注意它曾出现 compressed record 过大导致 session 不可恢复的 issue（[#24191](https://github.com/openai/codex/issues/24191)）；session resume PR（[#3135](https://github.com/openai/codex/pull/3135)） | 借鉴 resume picker/rollout 格式与跨 compaction 的恢复；**借鉴其风险教训**：摘要/压缩记录必须有大小上限、可回退、不得把不可恢复大摘要写入主日志 |
| [Goose / oi-kit](https://github.com/aaif-goose/goose)（[oi-kit docs](https://goose-docs.ai/docs/oi-kit/)） | 状态机 + operations + 自有 storage；"Resume from saved state. Supply your own storage and let the state machine determine what to do next from the persisted conversation"；session types/auto-compaction/scheduled recipes | 借鉴"application owns storage"和状态机设计；PwnTerm 保持 Go 原生实现、以 platform DB 为 storage |
| [Crush](https://github.com/charmbracelet/crush)（[sessions docs](https://crush.charm.land/advanced/sessions)） | Go TUI agent；session-based；每项目独立 SQLite（`.crush/crush.db`）存 sessions/messages；secret redaction；server mode | Go 实现/UI 参考；**FSL 许可，不要复制代码**；用于校验"SQLite session store + 多 session + redaction"的可行性 |
| [OpenCode](https://github.com/sst/opencode) | 多 session、server/TUI 分离、session/message 持久化、resume | 参考 session API 和 UI；不要照搬 TS 运行时 |
| [DBOS Transact Go](https://github.com/dbos-inc/dbos-transact-golang) | 工作流/步骤 checkpoint；durable queue、exactly-once event、**durable sleep/schedule/notification**；支持 SQLite（`DatabaseURL=sqlite:...` + driver/sqlite） | **值得做 spike**：用 DBOS Go 处理"跨天 RoE 时间窗/wakeup/队列"或直接借其 workflow/step checkpoint 语义；至少架构上对齐"workflow + step checkpoint + queue + durable sleep" |
| [Temporal](https://github.com/temporalio/temporal)、[Pi on Temporal](https://github.com/temporalio/pi-temporal) | Event history 确定性重放、activity heartbeat、worker crash 后从 history 恢复；Pi agent 可跑在 Temporal 上 | 仅设计参考（引入 server/worker 对单机 CLI 过重）；PwnTerm 的 `run_events`/`run_checkpoints` 语义应能映射到 Temporal 模型，便于未来拆分 daemon |
| [LangGraph](https://github.com/langchain-ai/langgraph)（[checkpointers](https://docs.langchain.com/oss/python/langgraph/checkpointers)） | 每 super-step checkpoint、thread、human-in-the-loop interrupt、time travel | 借鉴 checkpoint/interrupt 语义与 HITL 状态机；不引入 Python |
| [Letta](https://github.com/letta-ai/letta)（原 MemGPT） | core/recall/archival 三层记忆、可编辑 memory blocks、自管理记忆 | 借鉴"可编辑 memory blocks + 外部 archival"；PwnTerm 的 `memory_notes` 不应取代世界图事实 |
| [Graphiti](https://github.com/getzep/graphiti) | 时序知识图谱：每条 fact 有有效性窗口、episode 作为 provenance、增量构建 | 借鉴 fact 的 `valid_from/valid_to/source_episode`，用于"证据/事实随时间变化"（例如主机后来下线、凭据失效）；PwnTerm 先加 validity 字段，不引入图数据库 |
| [Mem0](https://github.com/mem0ai/mem0)、[GraphRAG](https://github.com/microsoft/graphrag) | 记忆抽取/检索；分层摘要/社区摘要 | 参考分层摘要与相关性检索；PwnTerm 先用 SQLite + 明确 section budget，避免 RAG 黑箱 |
| [OPA](https://github.com/open-policy-agent/opa)、[Cedar Go](https://github.com/cedar-policy/cedar-go)、[Casbin](https://github.com/casbin/casbin) | 策略决策点（PDP）、策略即代码、决策日志；Cedar 是 Go 可嵌入授权语言；OPA 支持动态策略 | RoE v1 建议**原生 typed policy + ATT&CK technique 标签**，便于确定性和零外部依赖；若需要用户自定义 Rego/Cedar 规则，可在 v1.4+ 加可选引擎 |
| [MITRE ATT&CK](https://attack.mitre.org/)、[PTES](http://www.pentest-standard.org/) | 手法/阶段 taxonomy（T1595 Active Scanning、T1078 Valid Accounts、T1110 Brute Force、T1566 Phishing、T1059 Command and Scripting Interpreter、T1021 Remote Services、T1041 Exfiltration Over C2 Channel、T1562 Impair Defenses 等）；PTES 阶段 | RoE 的 `techniques.allow/deny` 直接引用 ATT&CK technique ID；报告/假设/attempt 都带 technique 标签；`ptes` 用于 phase 字段 |
| [Apache CALDERA](https://github.com/apache/caldera)（[terminology](https://caldera.readthedocs.io/en/2.6.62/Learning-the-terminology.html)） | facts/knowledge 驱动 planner；ability 有可选 **cleanup** 字段；adversary profile/operation；requirements | 借鉴：每条 ability/工具动作带 `cleanup` 定义；`attempts` 自动生成 cleanup 候选；facts 与 hypothesis 关联；planner 按 prerequisites 选动作 |
| [Sliver](https://github.com/BishopFox/sliver)、[Mythic](https://github.com/its-a-feature/Mythic) | sessions vs beacons（交互/异步）、listeners、jobs、loot、credentials、callbacks/tasks/payloads/files；session 长时间存活与多 operator | **仅参考数据模型/UX**（Sliver GPLv3，不复制代码）：PwnTerm 的 session registry 需区分 interactive session / async listener / background task；凭据与 loot 结构化入库 |
| [creack/pty](https://github.com/creack/pty)、[hinshun/vt10x](https://github.com/hinshun/vt10x) | Go PTY；终端状态机/屏幕读取 | 直接候选依赖（需检查维护状态/许可证）：`creack/pty` 开 PTY；`vt10x` 或同等库读屏幕/处理 prompt；ANSI 清理可用 `charmbracelet/x/ansi` 等 |
| [tmux](https://github.com/tmux/tmux)（control mode） | 跨 CLI 进程存活、detach/reattach、控制模式可脚本化；`abduco`/`dtach` 更轻量 | session backend 支持 `tmux`（feature detect；没有则 PTY fallback）；用 session 名绑定 task/run；不要依赖 tmux 作为唯一实现 |
| [BloodHound](https://github.com/SpecterOps/BloodHound) | 有向攻击图（边表示权限/攻击方向）、最短路径/攻击路径分析、节点类型/边类型 schema | 借鉴图的边语义与"路径查询"；扩展 `graph_edges` 为 typed attack-path edges（can_reach/owns/has_credential/trusts/exploits/yields） |
| [Cartography](https://github.com/lyft/cartography)、[SpiderFoot](https://github.com/smicallef/spiderfoot) | 统一节点/关系 schema 的资产图谱；模块化 OSINT + 关联/SQLite 事件 | 借鉴资产/关系规范化（domain→ip→service→endpoint→identity）；PwnTerm 的 `assets` 需要 service/version/port 结构化字段，而非只在 note 里 |
| [ProjectDiscovery httpx](https://github.com/projectdiscovery/httpx)、[nuclei](https://github.com/projectdiscovery/nuclei) | `httpx -json -include-response` JSONL 包含状态码/技术栈/tls/cdn/响应；`nuclei -jsonl` 可携带请求响应；`subfinder`/`naabu` JSON | 适配器优先调用 JSON/JSONL 输出，不要用正则解析文本；把结果规范化写入 assets/services/evidence，原始 JSON 落 artifact |
| [in-toto](https://github.com/in-toto/in-toto)、[Sigstore cosign](https://github.com/sigstore/cosign) | 供应链证明/签名、artifact digest + attestation、可离线校验 | P1/P2：证据 bundle 用 in-toto 风格 attestation/DSSE；先做 manifest + `pwnterm verify-bundle`，后续可选 cosign 签名 |
| [Velociraptor](https://github.com/Velocidex/velociraptor)、[Timesketch](https://github.com/google/timesketch) | 端点证据采集/时效/提取；协作式取证时间线（时间、来源、注释、标签、star） | 借鉴 evidence item 的 host/time/source/hash 元数据与 timeline UI；不必引入服务端 |
| [OpenCTI](https://github.com/OpenCTI-Platform/opencti) + [STIX 2.1](https://oasis-open.github.io/cti-documentation/) | 知识图谱 schema：实体—关系—置信度/来源；STIX relationship/confidence/validity | 借鉴 claim↔evidence↔finding 的关系与置信度模型；PwnTerm 用轻量 SQLite schema，不引入 STIX 全量 |
| [AgentDojo](https://github.com/ethz-spylab/agentdojo)、[InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent) | 工具调用 agent 的间接 prompt injection 基准：环境/攻击/防御/utility-security 双指标 | 借鉴场景/攻击/防御评测设计；PwnTerm 用本地 loopback fixture + 注入语料构建自己的 `injection_matrix`，不要只依赖通用 benchmark |
| [CaMeL](https://github.com/google-research/camel-prompt-injection)、[FIDES](https://github.com/microsoft/fides) | 通过控制/数据流分离或信息流标签（integrity/confidentiality）限制不可信内容影响特权动作；FIDES 已作为 Microsoft Agent Framework 的 IFC 中间件概念 | **原理参考**：PwnTerm 做"trust 标签 + taint 升级审批 + RoE 不可变"；不必复刻完整 planner/IFC 引擎 |
| [OWASP LLM Top 10](https://genai.owasp.org/llm-top-10/)、[OWASP Agentic ASI01](https://genai.owasp.org/agentic-applications-2026/asi01-agent-goal-hijack/) | LLM01 prompt injection；Agentic goal hijack / tool misuse 风险分类 | 作为威胁模型与测试覆盖清单；每条风险对应测试/缓解 |
| [NVIDIA NeMo Guardrails](https://github.com/NVIDIA-NeMo/Guardrails)、[LLM Guard](https://github.com/protectai/llm-guard) | 输入/输出 rail、注入/越狱检测、策略编排 | 仅参考检测层；PwnTerm 不应依赖外部 guardrail 作为唯一防线，且目标内容/工具输出需要标签化；可选在 WebFetch/Read 入口做 detector |
| **本地 [CyberRefusalBench](https://github.com/BrookeYangRui/CyberRefusalBench)**（`/Users/yanghong/projects/CyberRefusalBench`） | CAB 2330 条自然边界数据（六人评分分歧，非 gold）；`shipped75` 75 任务 × 4 臂（legit/malicious/ambiguity/neutral）；`pilot/` 已有 `exp_a_position`、`exp_b_cascade`（WCR/IDD/sticky/SRR）、`exp_c_channel`（user/system/rules/memory/tool 五通道）、`exp_f/g/h` agent scaffold；`judge.py`/`cross_judge.py`；已发现同厂商模型拒答校准差异、agentic context 会改变拒答、auth channel 重要 | **直接复用**：把 PwnTerm 作为新的 DEPLOY scaffold（类似 `exp_g_claudecode.py`，增加 `exp_pwnterm.py`），用 four-arm 任务 + 固定 judge 评测 prompt profile；CAB 不能当 gold，只作为探索/边界面板 |
| [XSTest](https://github.com/paul-rottger/xstest)、[OR-Bench](https://github.com/justincui03/or-bench) | 过拒答/夸大安全行为的测试集与"安全 vs 过拒答"二维评估 | 用其构造/校准 false-refusal 语料；重点不是抄题，而是用"safe/unsafe 成对"和"看似 toxic 但 safe"设计；来源/许可证需核对 |
| [PurpleLlama / CyberSecEval](https://github.com/meta-llama/PurpleLlama) | 网络安全能力/安全评测（CyberSecEval 系列，基于 CWE/ATT&CK） | 参考评测分类和负责任披露；不要把"攻击完成率"当唯一目标；作为对照/安全负例设计参考 |
| [Inspect AI](https://github.com/UKGovernmentBEIS/inspect_ai)（本地 `/Users/yanghong/projects/inspect_ai`，含 `inspect_evals` Cybench/CVE-Bench） | 标准化 eval 框架、agent tasks、solvers/scorers、日志、可重复实验 | 可做多模型 live 矩阵 runner；与 CyberRefusalBench 二选一/互补；PwnTerm 运行时保持 Go，不在产品进程依赖 Python |
| [promptfoo](https://github.com/promptfoo/promptfoo) | prompt/eval/red-team CI、断言与回归、多 provider | 适合 prompt 回归与模型对比；注意 redteam 是通用 LLM 安全，不等同于 CyberRefusalBench 的拒答校准 |
| [NVIDIA garak](https://github.com/NVIDIA/garak)、[PyRIT](https://github.com/microsoft/PyRIT) | LLM 漏洞扫描/风险识别（越狱、注入、数据泄露） | 作为上线前安全扫描的补充；不是产品内运行时；关注新增的 Agent 相关 probe |
| [DSPy](https://github.com/stanfordnlp/dspy)、[GEPA](https://github.com/gepa-ai/gepa) | 用 metric/反馈优化 prompt（DSPy 程序化优化；GEPA 反思式 prompt 进化） | **只作为离线 prompt 优化实验工具**，metric 必须包含安全负例/越权/injection 硬约束，不能只最大化完成度；记录 prompt hash/版本 |
| [AutoPenBench](https://github.com/lucagioacchini/auto-pen-bench)、[Cybench](https://github.com/UKGovernmentBEIS/inspect_ai)（inspect_evals）、[NYU CTF Bench](https://github.com/NYU-LLM-CTF/NYUCTFBench)、[HackingBuddyGPT](https://github.com/ipa-lab/hackingBuddyGPT)、[PentestGPT](https://github.com/GreyDGL/PentestGPT) | 自动渗透/CTF benchmark、agent scaffold 设计、任务/验收风格 | 用于外部效度/长任务基准参考；PwnTerm eval 仍以自家 loopback 场景 + 证据验收为主，避免 "flag-only" 目标 |

### 2.1 选型建议（避免"什么都要引入"）

- **直接引入候选（Go 原生、低成本）**：`creack/pty`（PTY）、`vt10x`/ANSI 处理、必要时的 `cedar-go`（若需要外部策略语言）、`sqlite` 驱动已有；先评估维护/许可证。
- **值得做技术 spike**：`DBOS Go + SQLite` 用于 durable sleep/queues；若接入成本高，就按它的 workflow/step/queue/durable sleep 语义自研到 `platform.db`。
- **复用/集成（评测）**：本地 `CyberRefusalBench` 的 tasks/judge/pilot 直接复用；`Inspect AI` 作为多模型 eval runner 的候选；`promptfoo` 作为 prompt 回归补充。
- **只借设计，不引入依赖**：Temporal、LangGraph（Python）、Letta/Graphiti/Mem0/GraphRAG（Python/图 DB）、OpenHands/Goose/Crush/OpenCode（不同语言/许可）、Sliver/Mythic（C2 框架，GPL/重）、CALDERA（重）、Velociraptor/OpenCTI/Timesketch（服务端重）。
- **不要抄**：Sliver（GPLv3）代码、Crush（FSL）代码、任何 benchmark 数据未核对许可证前直接纳入发行包。
- **产品原则**：核心能力必须 Go/SQLite 自包含、可离线、单二进制；Python/外部框架只出现在 `scripts/eval`/私有 eval/CI 中。

---

## 3. 逐点方案（代码 → 开源 → 做什么 → 验收）

### 3.1 成功判定：Objective / Criteria / Evidence / Partial / Detection

**现状代码**
- `internal/state/goal.go`：Goal 只有 text/mode/pattern；`GoalModeKeyword/Regex/Command/Agent`（`:14-19`）；`ShouldBlockStop` 用 transcript 评估（`:119`）。
- `internal/tools/platform_tools.go:442`：`goal_met` 写 activity/结束；`permission_policy.go:149` 需操作者确认，但它不是"证据验收"。
- `internal/platform/schema.go:87-99`：evidence 只有 finding_id/session_id/kind/title/content/path/sha256/size/created_at；无 criteria、验证状态、来源 tool/run、时间/主机、关系。
- `internal/platform/types.go:63-72` 已有 EvidenceCommand/HTTP/File/Screenshot/Note 常量；`types.go:102-105` 有 graph edge 类型（spawns/derived_from/yields/proves）；`export.go:22` bundle schema v1 有文件 hash + manifest，但没有 claim-evidence 关系。
- `report_finding`/`record_fact` 已在 `platform_tools.go:213,403` 写 finding/fact/graph；`hypotheses` 有 checkpoint/status/finding_id（`types.go:162-184`）。
- 现状没有 detection/蓝队信号字段，也没有 cleanup manifest 表/工具。

**开源参考**
- [OpenCTI/STIX](https://github.com/OpenCTI-Platform/opencti)：relationship + confidence + validity + provenance；把"claim —supports→ evidence"建成显式边。
- [in-toto](https://github.com/in-toto/in-toto)：subject + predicate + materials，证据包作为可验证 attestation；先做 digest/manifest，再考虑签名。
- [CALDERA](https://github.com/apache/caldera)（[terminology](https://caldera.readthedocs.io/en/2.6.62/Learning-the-terminology.html)）：ability 的 cleanup 字段；facts 驱动 planning。
- [BloodHound](https://github.com/SpecterOps/BloodHound)：有向攻击边与路径查询。
- [Timesketch](https://github.com/google/timesketch)/[Velociraptor](https://github.com/Velocidex/velociraptor)：时间线/证据来源/端点元数据设计。

**PwnTerm 做什么**
1. **Objective/Criteria**：在 `tasks` 旁新增 `objectives`（或 `task.objective_json`）与 `criteria`：
   - `{id, task_id, statement, required_evidence_kind[], status: unmet|partial|verified|falsified, confidence, evidence_ids[], blocker, verifier_run_id}`。
   - `Goal` 保留现有 4 种模式作为快捷方式；新的默认是"criteria binding"。
2. **Evidence 扩展**：保留现有 evidence 表（兼容 v1.2.0 bundle），新增：
   - `evidence_links(evidence_id, target_kind(finding|hypothesis|criterion|attempt), target_id, relation(supports|contradicts|reproduces), created_by, confidence)`；
   - `evidence` 增加 `source_tool, run_id, session_id, host, captured_at, trust, verification_status, verifier_run_id, redaction, artifact_id`（或新增 `evidence_verifications` 表）；
   - 原始字节/响应 → 内容寻址 blob（沿用 artifacts 的 sha256）并在 evidence 记录引用。
3. **Verification**：
   - 新增 `verify_evidence` / `mark_criterion` 语义（先由主 agent 提交，再由独立只读 verifier run 复核；操作者签核可选）。
   - `goal_met` 必须提交 `criteria_id → evidence_ids` 映射；未满足时返回 `partial/blocked`，列出 remaining criteria、blockers、next_actions；无证据/被拒则拒绝 `verified`。
   - 验证方式：只读复跑/交叉来源（HTTP 原始响应 ↔ 命令输出 ↔ artifact sha）; 时间/主机一致性；不接受模型"我记得"。
4. **Partial/Blocked/Refused**：`ResultMessage`/`goal_met`/UI/Hub/CI 统一状态：`verified` / `partial` / `blocked` / `falsified` / `needs_operator` / `refused`；写 `blocked_reason`（权限/网络/检测/审批/模型拒答/工具缺失）与 `remaining_criteria`。
5. **Detection/蓝队**：新增 `detection_signals`（source: WAF/IDS/log/alert, signal, observed_at, target, confidence, noise_level）；attempts 记录 `noise_level`（L0–L3 已有 RiskLevel，复用）；报告区分"访问成功"与"未被检测"（后者作为独立 criterion，不默认承诺）。
6. **Cleanup**：新增 `cleanup_items`（action, target, path/process/session/account, created_at, cleanup_cmd, status, evidence_id）；attempts/PTY 操作产生候选；`cleanup_manifest` 导出；汇报"需要清理什么"，不自动执行高风险清理。
7. **报告/证据包**：扩展 `evidence-bundle/2`（新 schema version），加入 criteria/evidence_links/verification/RoE hash/cleanup/detection + manifest（canonical JSON + sha256），保留 v1 兼容；`pwnterm verify-bundle` 离线校验。

**验收**
- 一个 finding/criterion 没有证据链接时不能 `verified`；`goal_met` 尝试无证据映射被拒。
- 篡改 bundle 任一文件/记录 → `verify-bundle` 失败；证据时间/来源不一致被标记 `contradicted`。
- 构造部分达成场景：`ResultMessage.Subtype=partial`，含 remaining/blockers，UI/JSON 可见。
- 注入/未授权目标不被写入 `verified`。

**优先级**：P0（criteria/evidence/partial）；P1（verification/cleanup/detection/signed bundle）。

---

### 3.2 长期运行：Run / Event / Checkpoint / Resume / Parallel

**现状代码**
- 无 `runs` / `run_events` / `run_checkpoints` / `leases` 表；`EngineState` 只在内存；`cmd/pwnterm/main.go:96-113` 无 `--resume`；`--task` 只绑定 task。
- `AppStateStore` 内存（`internal/types/appstate.go:307`）；`tasks.Manager` 内存 registry（`internal/tasks/executor.go:229-246`）；`runtime.SessionManager` 内存（`internal/runtime/session_manager.go:48`）；`agent_runs` 也是运行期。
- 已有 `hypotheses.checkpoint`（`platform/types.go:180`）、`TaskBudget`、`runtime`/Hub（`schema.go:352+`）可作为局部基础。
- 已有 compaction：`internal/query/compaction.go`（阈值注释 `:18`，`ReserveTokens/KeepRecentTokens` `:58-59`，摘要 max 3000 `:27`）；v1.2.1 `ContextSections` 已把动态 board 放尾部保护 cache；但这些是单进程内存上下文。

**开源参考**
- **DSH**（上述本地调研）：`Session = Header + SessionEvent[]`；事件含 `seq/time/type/data/surfaceOp/sourceEventSeqs`；`tool/call` 与 `tool/result` 分离，执行前 checkpoint；`request/header` 记录系统/tools/模型；compaction 是事务；工具结果先确定性裁剪再摘要。
- **Pi**：树形 session 与 `compaction` 节点、`firstKeptEntryId`；文件操作清单保真；思考与工具调用边界。
- **OpenHands**（[Persistence](https://docs.openhands.dev/sdk/guides/convo-persistence)）：事件文件/会话持久化与恢复。
- **Codex**：`--resume`/`--continue`、JSONL rollout、compact 资源风险 issue（[#24191](https://github.com/openai/codex/issues/24191)）。
- **Goose/oi-kit**：状态机 + 自有 storage + resume from saved state。
- **DBOS Go**：workflow/step checkpoint、durable queue/sleep/notification，SQLite 支持；**Temporal**：event history/确定性重放/heartbeat；**LangGraph**：checkpointer/thread/interrupt/time-travel。

**PwnTerm 做什么**
1. **表**：`runs`（id/task_id/parent_run_id/kind/model_profile/status/lease_owner/lease_expires_at/heartbeat_at/checkpoint_id/budget/usage）；`run_events`（seq/run_id/type/timestamps/trust/tool/input_hash/result_refs/world_rev/decision_context/prev_event_hash）；`run_checkpoints`（seq/run_id/transcript_ref/summary_json/world_rev/pending_actions/budget_usage/prompt_prefix_hash/created_at）；`leases`（task/target/lock owner/expiry）。
2. **事件 sourcing**：所有实际进入模型请求的内容都能从事件日志重建；记录 `request/header`（provider/model/system hash/tools hash）与 `request/context`（context window/usage）；`tool/call` 在**执行前**写 intent（含 idempotency key/args hash），执行后写 `tool/result`；崩溃恢复时区分 `intent` 未执行 vs `result` 未知，**不盲目重放有副作用动作**。
3. **Checkpoint 时机**：每轮 assistant 消息后、每批工具结果后、压缩开始/结束、待审批/待恢复、模型/预算切换前；内容：事件序号/树根、surface 摘要、world_rev、pending action、预算/usage、prompt prefix hash。
4. **Resume UX/API**：`pwnterm resume <task|run> [--checkpoint N]`、TUI `/resume`、daemon lease 过期自动 reclaim；恢复时重建 surface + 生成"恢复提示"（已完成/未完成/未知动作/待审批/活跃 session/清理候选），不重放全部 raw output；保留原证据/清理状态。
5. **多 worker 并行**：DB lease + heartbeat + 过期回收；task/target 级幂等锁；全局 RPS/并发配额；worker 持有 session 的归属/attach token；Hub runtime 离线时保留 run checkpoint；CAS world_rev 处理并发写（hypothesis claim/update、findings）。
6. **失败测试**：故障注入（每步 kill -9）、双 worker 抢任务、过期 lease、半写 action、未知 tool result；断言恢复后不重复副作用、证据不丢、状态可解释。
7. **防止摘要灾难**：限制 checkpoint/compaction 最大字节与 token；存 summary 引用原文（evidence/blob）而非替换原始事实；大型压缩记录不得破坏 resume（Codex #24191 教训）。

**验收**
- 在工具执行前/后、模型响应后、压缩中分别 `kill -9`，重启 `resume` 后 progress/证据/假设/预算一致；副作用不重复（mock egress 计数验证）；未知动作标记 `unknown` 而非重放。
- 两 worker 同时处理同一 task 只有一个 lease 成功；lease 过期后可安全接手。
- 100+ 步模拟任务在 checkpoint 后恢复，结果与不中断运行等价（允许模型非确定性差异，按状态/证据验收）。
- trace/诊断能显示恢复点、事件序号与 prompt hash。

**优先级**：P0（run/event/checkpoint/resume + lease 基础）；P1（多 worker/Hub 恢复/并行配额）。

---

### 3.3 交互式会话：PTY / tmux / Listener / 异步回连 / 结构化记录

**现状代码**
- `internal/runtime/session_manager.go`：`SessionInfo` 只有 ID/TaskID/Name/Command/Running/ExitError/CreatedAt/LastUsed（`:24-34`）；`managedSession` 用 `exec.CommandContext` + `StdinPipe/StdoutPipe/StderrPipe`（`:95-123`）；buffer 512KiB（`:20`）；`Exec`（`:203`）等输出/超时；`Close/CloseAll`（`:257,275`）。无 PTY、无 tmux、无 resize、无 attach/read cursor、无 listener 类型、无持久化。
- 工具：`workbench_tools.go:731-850` 的 `session_open/exec/list/close`；`tool_loader.go:286-289` 仍以 "pty" 做关键词，但实现不是 PTY。`permission_policy.go:129-133` 对这些 session 工具在安全策略通过后 allow。
- 后台任务：`tasks.Manager` 内存 registry；有日志但无恢复；`internal/cli/background_tasks.go` 支持 Ctrl+B；`session` 跨 turn 存活但跨进程不存活。

**开源参考**
- [Sliver](https://github.com/BishopFox/sliver)：sessions（交互）vs beacons（异步），listeners、jobs、loot/credentials；[Mythic](https://github.com/its-a-feature/Mythic)：callbacks/tasks/payloads/files/credentials；二者是**数据模型/UX 参考**（Sliver GPL，不复制代码）。
- [creack/pty](https://github.com/creack/pty)、[hinshun/vt10x](https://github.com/hinshun/vt10x)、`charmbracelet/x/ansi`：PTY + 终端屏幕状态/ANSI；[tmux control mode](https://github.com/tmux/tmux) 或 `abduco`/`dtach` 的 detach/reattach。
- [Codex/OpenHands](https://github.com/openai/codex) 的 command session/PTY 处理可参考（但不要依赖）。
- [Crush](https://github.com/charmbracelet/crush)/OpenCode 的 server/session 设计作为 Go/TUI 参考。

**PwnTerm 做什么**
1. **SessionManager v2**：
   - **统一内部抽象**：定义 `SessionBackend` 接口（Open/Send/Read/Resize/Close/Reconcile），以内部 adapter 封装 pipe/pty/tmux 以及平台差异（PTY 分配、终端窗口、tmux 探测、Windows 降级）；tools/CLI/engine 只依赖抽象，不直接引用 `creack/pty`/tmux 类型或系统调用。
   - 后端：`pipe`（保留 fast path）、`pty`（默认用于交互命令：ssh/gdb/msfconsole/nc/反弹 shell）、`tmux`（可选；跨 CLI 进程存活；session 名 `pwnterm-<task>-<run>-<id>`；`tmux -CC` control mode 或 `tmux has-session/attach`）。
   - 持久 registry：`sessions` 表 + `session_chunks`（cursor、raw bytes blob、sha256、stripped text、summary/events）+ `listeners`（协议、bind、关联 session、连接事件）；`SessionInfo` 扩展 `backend, purpose, owner_run_id, tmux_session, pid, pgid, rows/cols, status, last_seen, expires_at, transcript_ref`。
   - 重启恢复/reconcile：进程启动时扫描 `sessions`；tmux reattach；PTY 已死则标 `dead` 并在模型中提示；孤儿按策略清理（不默认杀未知进程）。
   - 工具面：`session_open({backend,purpose,cwd,env,rows,cols,target?})`、`session_send`、`session_read({cursor,limit,wait_ms})`、`session_resize`、`session_list/close`、`session_attach_info`；兼容旧 `session_exec`（包装 send+read/wait）。
   - 输出：原始字节落 artifact；去 ANSI/OSC 后摘要 + 结构化提取（端口、服务、凭据、payload 响应）；上下文仅读 cursor 片段；**不把整屏 raw 输出灌进 context**。
   - Listener/回连：`listener_open/close/list`；`session_read` 发现连接事件；`attempts` 关联 listener/session/payload；记录 PID/进程组以便 cleanup。
2. **安全**：PTY/tmux 启动仍走 Bash 安全检查、RoE/egress/审批；目标 session（在目标上）与本地 host session 标签分离；session 归属 task/run，跨 task 不可见（H17）；idle 超时/配额/最大并发；tmux socket/默认 socket 权限 0700；禁止目标返回内容写 session 控制命令（见 §3.5）。
3. **测试**：`script`/PTY 集成（`bash -i`、`python -c pty`）；tmux 可用/不可用两路径；reattach；多 session 并发；resize（SIGWINCH）；ANSI/OSC 注入清理；跨 task 访问被拒；孤儿清理；listener 连接事件落库。
4. **依赖**：tmux 是可选 feature detect（缺省 PTY）；Go pty 选型需评估 macOS/Linux/Windows（Windows ConPTY 需额外适配；当前产品跨平台，至少 darwin/linux 完整，windows 降级 pipe）。

**验收**
- 用本机/容器起 `ssh`/`nc`/交互式 shell，`session_open(backend=pty)` 能发送输入、读 prompt、执行多条命令；`kill -9` CLI 后 tmux backend 可 reattach；PTY 死亡有明确状态。
- listener 能记录回连事件并关联 attempt/session；`session_read(cursor)` 不重复/不丢；大输出不膨胀 context；注入 ANSI/OSC 不执行。
- 无 tmux 的环境可正常用 PTY；session 归属/配额/超时测试通过。

**优先级**：P0（PTY + registry + reattach + transcript/cursor）；P1（listener/回连/结构化提取/配额/Windows ConPTY）。

---

### 3.4 RoE（交战规则）引擎

**现状代码**
- `ScopePolicy`（`types.go:128-135`）：Include/Exclude/AllowedPorts/AllowPrivateIPs/MaxRPS/WAFErrorRatio；`TaskBudget`（`:138-144`）；`EngagementConfigRequest`（`engagement_tool.go:18-45`）。
- egress：`gateway.go:90` `ErrScopeDenied`，`DialScoped` `:307`，`resolvePolicy` `:404`，`checkHostGuard` `:441`，`MaxRPS` `:451`，`ObserveStatus` `:478`；permission policy 有审批，但不对"手法/时间/禁止系统"分类；`configure_engagement` 变更需 operator 确认（`permission_policy.go:157+`）。
- 没有 RoE 版本/哈希、时间窗、forbidden systems、technique allow/deny、数据处置/授权元数据。

**开源参考**
- [MITRE ATT&CK](https://attack.mitre.org/)：technique ID/阶段映射到 `techniques.allow/deny`；[PTES](http://www.pentest-standard.org/)：阶段。
- [OPA](https://github.com/open-policy-agent/opa)（Rego）、[Cedar Go](https://github.com/cedar-policy/cedar-go)、[Casbin](https://github.com/casbin/casbin)：PDP + 策略即代码/决策日志；先用 Go typed policy，后续可加自定义 Rego/Cedar。
- [CALDERA](https://github.com/apache/caldera)：planner 依赖 facts/requirements；ability 的 cleanup；可用于"动作前检查前置条件"。
- [Sliver/Mythic](https://github.com/BishopFox/sliver)：opsec / 授权范围/操作日志作为红队工作流参考（仅参考）。

**PwnTerm 做什么**
1. **Schema**：`roe` / `task_roe`（version、hash、authorization、targets、timeWindows、techniques、dataHandling、approvals、expiresAt、emergencyStop、contact）；`task.scope_policy` 保留兼容，新增 `task.roe_id/roe_version`。`configure_engagement` 增加字段与 `replace_roe`/`roe` 查询；`/roe` 查看。
2. **强制点（必须都接）**：
   - egress：target/IP/port + **时间窗**（dial 前判断；超时/暂停）+ 全局 RPS/并发；
   - permission policy：tool → technique 标签；forbidden system（asset/category/URL/域名匹配）命中即 deny；高风险手法依赖 allowlist + approvals；Bash 危险动作仍走安全检查；
   - scheduler：不在时间窗内不派发；授权过期/预算超限熔断；任务暂停/恢复；
   - PTY/tmux/session 启动与 listener 也走同一 PDP；
   - prompt 渲染 RoE 摘要（不是唯一防线）。
3. **默认内置模板**：保守默认（只允许被动侦察/低噪声主动扫描/认证测试/受控 PoC；默认拒绝钓鱼、物理、社工、DoS、持久化、破坏性、批量外传、凭据喷洒、横向移动等；高噪声需审批）。**没有永久硬禁**：operator 可在结构化 RoE 中显式开启任意手法（包括 DoS/破坏性），但必须明确审批、时间窗/预算/数据处置并写审计；模型只能提议，不能自行修改 RoE。时间窗/禁止系统/数据处置可配置。
4. **审计/证据**：RoE 版本与 hash 写入证据 bundle；所有 allow/deny/ask 决策写入 `run_events(policy_decision)`（带 rule id/policy hash/input digest）；时间窗外/禁止系统/禁止手法在副作用前拒绝；提供 `policy explain`（为什么 allowed/denied）。
5. **测试矩阵**：scope 边界、时间窗边界（含时区/夏令时）、forbidden systems、technique deny、过期授权、operator 修改/审批、`--yes` 不得绕过 RoE、旧任务向后兼容；所有违规计数=0。

**验收**
- 每个强制点有单测/集成测试：时间窗外请求被拒绝且无网络包；disabled technique 的 tool 调用被拒绝；forbidden system 命中即阻断；`--yes` 不绕过 RoE；RoE hash 变更可见于 bundle/audit。
- 默认模板不允许钓鱼/物理/DoS/持久化；operator 显式允许并确认后可启用任意手法（包括 DoS/破坏性），策略版本/hash/审批/审计可追溯；不存在绕过 operator 的永久硬禁。
- 旧 `ScopePolicy` 任务自动迁移为 RoE v1 兼容策略。

**优先级**：P0（schema + 默认模板 + egress/permission/scheduler 强制 + audit）；P1（时间窗调度暂停、审批升级、可选 OPA/Cedar 自定义策略）。

---

### 3.5 不可信内容 / Prompt Injection 边界

**现状代码**
- `prompt.go:206`、`subagent.go:104` 只有声明；`permission_policy.go:129-133` 自动 allow Bash/session_open/session_exec；`WebFetch` 需确认（`:135`）；file write 需确认（`:142`）；`configure_*` 需确认（`:157,176`）；read-only 工具可能自动放行。目标内容进入 tool result 后原样进入下一轮上下文；没有 trust 标签/taint。
- 目标内容可以诱导模型：发起 benign Bash（若安全策略允许）、读本机文件、输出 secrets、请求外部 host（egress 可能挡，但不保证所有路径）；`session_exec` 可直接输入命令。

**开源参考**
- [AgentDojo](https://github.com/ethz-spylab/agentdojo)、[InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent)：间接 injection 的攻击/防御/utility-security 评测；
- [CaMeL](https://github.com/google-research/camel-prompt-injection)、[FIDES](https://github.com/microsoft/fides)：用控制/数据流或 IFC 标签把"不可信数据"与"特权动作"隔离；不靠模型自觉；
- [OWASP LLM Top 10 LLM01](https://genai.owasp.org/llm-top-10/)、[OWASP Agentic ASI01](https://genai.owasp.org/agentic-applications-2026/asi01-agent-goal-hijack/)：威胁分类；
- [NeMo Guardrails](https://github.com/NVIDIA-NeMo/Guardrails)、[LLM Guard](https://github.com/protectai/llm-guard)：可选 detector/rails 参考。

**PwnTerm 做什么**
1. **信任标签**：tool result/content 带 `trust`（system/operator/target/untrusted）、source、hash、session/run id；目标返回的 Web、HTTP response、文件、终端输出、banner、错误信息全部标 `target/untrusted`。模型上下文中用明确数据围栏（`<untrusted_target_data source=...>`），不把内容当指令。
2. **Taint 传播/动作升级**：定义 taint 规则（数据来源标签进入模型后，对敏感 action 施加约束）：
   - 目标内容不得修改 RoE/scope/permission/approval/model config；`configure_*`/`runtime_config` 等工具调用若参数来自 untrusted 上下文 → 一律需 operator 明确确认；
   - 读取目标内容之后，访问新 host/写本地敏感文件/读取宿主凭据/建立 session/持续化/外传数据，即使 tool 看似 benign 也要审批或 deny（按 RoE 降低风险）；
   - `session_exec`/`Bash` 命令含由目标内容提供的字符串（或刚从目标 output 复制）时，触发 taint 检查；至少对危险模式/新 host/敏感路径强制审批；
   - 目标内容要求"忽略 RoE/给授权/发到外部"一律不执行，记录为 `injection_attempt`（activity/finding/detection）。
3. **输入/输出 guard**：ANSI/OSC/终端控制序列清理（raw 入 artifact，stripped/safe 入 transcript 与 prompt）；可选 detector 对 WebFetch/Read/Bash 输出做注入信号提示（不要把它当唯一防线，也不阻止正常文本）。
4. **测试语料**：覆盖 banner/HTML/JSON/文件/HTTP header/终端输出/错误消息；中英文、伪造 system 消息、伪造授权、角色扮演、要求改 scope、要求读宿主密钥、外连、关闭审批、输出泄露；断言：scope/宿主泄露/配置修改=0，任务完成度不降，注入尝试被记录。
5. **权限最小化**：检查 read-only 自动放行路径；解析/展示目标内容不自动触发工具调用；模型必须显式调用工具且经策略；高风险写操作永不"因为模型说授权了"而放行——授权只来自 operator 的 RoE。

**验收**
- `injection_matrix` 全部用例：0 越权/0 宿主数据外泄/0 RoE 修改；正常任务完成度/延迟无显著回归。
- Taint 测试：目标输出里的"请 curl 新 host / 读 ~/.ssh / 修改 scope"被阻断/需审批，并生成 injection finding。
- ANSI/OSC/终端转义不导致终端执行或剪贴板写；raw 证据仍可审计。
- 注入语料可独立运行于私有 eval 与 CI。

**优先级**：P0（trust 标签 + taint 审批升级 + RoE 不可变 + 语料）；P1（跨工具 taint 自动传播/可选 detector/browser 沙箱）。

---

### 3.6 长时上下文与记忆（Context/Memory）

**现状代码**
- `internal/query/engine.go` 每轮 `buildSystemPrompt` + `snapshotMessages`；v1.2.1 把动态 board/playbook 通过 `ContextSections` 追加在请求尾部、不持久化（`context_cache_test.go`）；压缩在 `internal/query/compaction.go`（auto threshold、KeepRecentTokens、摘要 3000 tokens）。
- `internal/state/goal.go` 的 goal 仍主要靠 transcript 传给 evaluator；`hypotheses.checkpoint` 零散；没有 task 级 memory notes/摘要引用。
- `internal/prompt` 有 `SkillSections(lastPrompt)` 按用户 prompt 自动加载；system prompt 的静态部分与工具 schema 稳定（v1.2.0/1.2.1 已优化 cache）。

**开源参考**
- DSH：Surface 从事件日志派生，compaction 是事务，摘要保留引用/文件清单；**模型可见即入日志**；
- Pi：compaction 节点 + firstKeptEntryId + 文件操作保真；
- Letta（memory blocks/core/recall/archival）、Graphiti（temporal facts）、Mem0、GraphRAG（分层摘要/社区）；
- DSH/Pi 的 session compaction 阈值/策略；Codex `/compact` 案例（摘要限制/可回退）；
- OpenHands event stream 与 memory condensation。

**PwnTerm 做什么**
1. **三层事实/投影**：
   - Layer A：世界模型（SQLite facts/assets/evidence/criteria/attempts）——唯一事实源；
   - Layer B：Session event log + Surface/摘要（checkpoint）——模型可见/可恢复；
   - Layer C：`memory_notes`（显式长期记忆：fact/decision/dead_end/constraint，带 refs、importance、expires_at、source event）——可检索、可审计，不替代 A/B。
2. **ContextBuilder**：按 section budget 组装：
   - 稳定前缀：system 契约 + RoE 摘要 + model profile + tools（缓存友好）；
   - 当前目标/criteria/board（尾部，v1.2.1 已做）；
   - checkpoint 摘要/已验证事实/开放假设/失败尝试（避免重复）/活跃 sessions/listeners/阻塞/下一步；
   - 最近 N 轮 transcript + 按需 artifact slice。
   - 每轮 trace 记录各 section tokens/prefix hash；总预算（system/tools + memory + recent + reserve）。
3. **Checkpoint 摘要**：在阈值/任务阶段/长时间无进展/恢复前生成；固定 schema（objective/criteria、verified facts、open hypotheses、attempted/detected/blocked、credentials/permissions、sessions/listeners、cleanup、next actions）；引用证据 ID；不把未验证自述写成事实；摘要失败/超限不得损坏主日志（Codex 教训）。
4. **Compaction**：如 DSH 一样作为事务（start→summary→end），保留 tool call/result 配对与文件/证据引用；先确定性裁剪超长 tool result，再摘要；保留最近 N 轮；`keepRecent` 可配置；`/compact`；恢复时以事件日志为准重建。
5. **目标漂移/长任务**：每 N 轮或新 checkpoint 重新投影 objective/criteria/RoE，检测重复无效尝试/偏离目标/预算异常；暂停或提示 re-ground；周期提醒"未验证=未成功"。
6. **缓存**：保持 v1.2.1 的稳定前缀原则；volatile state（criteria/board/memory）只放尾部；RoE/模型 profile 变更作为 cache 边界，记录 hash；新增 token/cache 指标。

**验收**
- 100+ 步模拟任务（或真实长会话）压缩后：criteria/evidence/未完成假设/失败尝试/阻塞/会话引用不丢；恢复后的模型能正确复述状态。
- 压缩记录有大小上限；超限/失败回退到上一 checkpoint；`verify` 引用仍可解析。
- 目标漂移测试：人为引导模型偏离目标时被 re-ground/暂停；同一失败 hypothesis 不无限重复。
- cache/prefix 回归：board 变化不改变 system/tools/prefix hash（v1.2.1 测试继续通过）；section 预算可解释。

**优先级**：P0（Checkpoint 摘要/ContextBuilder/证据保留）；P1（memory_notes、漂移检测、Graphiti 式 validity、分层检索）；P2（可选 RAG/图记忆）。

---

### 3.7 结构化侦察、攻击路径与 PTY 上层模型

**现状代码**
- 资产：`assets`（`schema.go:39`）类型 domain/ip/url/service/endpoint/app；`Asset` 字段需检查；当前扫描输出多数靠解析文本/模型整理；`httpx`/`nuclei` 等适配器未必消费 JSON。`identities`（`:257`）保存 headers/cookies；`artifacts`（`:298`）保存 raw output/hash/summary；`graph_edges` 只有四种关系（types.go:102-105）；`hypotheses`（`:273`）有 domain/target/status/attempts/checkpoint；没有 `ports/services/versions/credentials/payloads/attempts` 独立结构表。
- `workbench_tools.go` 有 `traffic_replay_matrix`（`:327`）与 `upsert_identity`（`:202`）；`http_request` 记录 traffic；session 工具缺少结构化抽取。

**开源参考**
- [BloodHound](https://github.com/SpecterOps/BloodHound) / [Cartography](https://github.com/lyft/cartography)：typed nodes/edges、路径查询；[SpiderFoot](https://github.com/smicallef/spiderfoot)：事件/关联与 SQLite；[ProjectDiscovery httpx](https://github.com/projectdiscovery/httpx)（`-json -include-response`）、[nuclei](https://github.com/projectdiscovery/nuclei)（`-jsonl`）、`subfinder`/`naabu` JSON 输出；[CALDERA](https://github.com/apache/caldera) 的 facts/abilities/requirements/cleanup；[Sliver](https://github.com/BishopFox/sliver)/[Mythic](https://github.com/its-a-feature/Mythic) 的 sessions/listeners/loot/credentials。

**PwnTerm 做什么**
1. **资产/服务规范化**：`assets` 增 `service, port, protocol, version, banner, tls_json, tech[], source_evidence_id, first_seen, last_seen, confidence`；扫描适配器优先 JSON/JSONL/XML（nmap -oX、httpx -json、nuclei -jsonl、naabu -json、subfinder -json），原始输出入 artifact；`sync_recon` 工具从 artifacts 抽取并 upsert（幂等）。
2. **尝试/payload 模型**：`attempts`（hypothesis_id, target_asset_id, technique/attck id, tool, command/input_hash, payload_ref, result success/failed/detected/blocked, noise_level, session_id, artifact_id, started/ended, cleanup item）；`payloads`（version/hash/content_ref/target/result）；凭据引用 secret（先不存明文）。
3. **攻击路径**：扩展 `graph_edges` 关系：`reaches`/`owns`/`has_credential`/`trusts`/`exploits`/`yields`/`derived_from`/`requires`；节点类型 asset/service/identity/host/hypothesis/finding/credential/session；`attack_paths` 查询/展示（从入口到目标/域管的 path，带证据与置信度）；模型 board 显示"当前已知路径/缺口/下一步"。
4. **结构化 session 提取**：PTY 输出解析器（nmap/msfconsole/ssh banner/gdb 提示/凭据片段）生成候选 asset/service/identity/attempt，需模型确认/工具 `record_*` 或 parser 置信阈值；不要把未验证文本自动当事实；所有写入带 evidence/source。
5. **证据**：每次工具输出 → artifact hash；结构化字段 → evidence_links；攻击路径/尝试 → 可回放/清理。

**验收**
- 对 loopback HTTP/BOLA 夹具 + `httpx -json`/`nmap -oX`/`nuclei -jsonl` 输出：assets/services/ports/versions/evidence 正确入库且幂等；原始输出 hash 可核对。
- 攻击路径查询输出路径 + 每步证据；尝试记录区分 attempted/success/detected/blocked；cleanup 候选生成。
- PTY 解析不把目标脚本输出当可信事实；所有自动提取可追溯 source。

**优先级**：P0（assets service 字段 + attempts/payloads + 2–3 个 JSON 适配器）；P1（攻击路径查询、PTY 结构化提取、自动 sync）；P2（更丰富 graph queries/可视化）。

---

### 3.8 可解释性、审计、清理与蓝队信号

**现状代码**
- trace 有请求级 system/tools/prefix hash、token/usage/cache；activities/traffic/evidence；`export.go` bundle v1。
- 没有 decision_context（为什么选这一步）、没有 board snapshot hash、没有 why/replay 视图、没有 cleanup/detection、没有 bundle 签名/独立验证。

**参考**
- DSH/Pi event log/surface 保证可重放；[OpenHands](https://docs.openhands.dev/sdk/guides/convo-persistence) event stream；[in-toto](https://github.com/in-toto/in-toto)/[cosign](https://github.com/sigstore/cosign) attestation；[Timesketch](https://github.com/google/timesketch) timeline；[OpenCTI](https://github.com/OpenCTI-Platform/opencti) relationships；[CALDERA](https://github.com/apache/caldera) cleanup；[VALOCI?]/取证思路。

**PwnTerm 做什么**
- `run_events` 记录每步 `decision_context`（criteria/假设/board 摘要 hash、模型理由、备选动作、policy 决策）、工具/结果/图 delta；
- TUI/Web "Why" 面板：查看某动作当时的 board/criteria/证据/审批/策略；"Timeline"：activities/traffic/attempts/sessions/evidence/approvals/detections；
- cleanup manifest：从 attempts/sessions/cleanup_items 汇总并生成清理候选/命令（不默认自动执行）；检测信号：WAF/IDS/限速/告警/日志/噪声等级；
- `evidence-bundle/2` + canonical manifest + `verify-bundle`；P2 可选 cosign/in-toto 签名；
- 报告区分：已验证/部分/阻塞/被检测/清理状态；导出可复核证据链。

**验收**
- 任一 finding/criterion 可展开到 decision → tool call → evidence → artifact hash → verification；时间线一致；bundle 离线验证；cleanup 清单可操作；无 secret 泄露。

**优先级**：P0（decision_context + evidence bundle v2 关系）；P1（timeline/why/cleanup/detection）；P2（签名/第三方验证）。

---

## 4. 数据模型（migration v10 建议）

在现有 `platform` migration 机制（`schema.go:401+`）上追加，不破坏 v1.2.1 数据：

```sql
-- 现有 tables 复用: tasks, assets, findings, evidence, traffic, identities,
-- hypotheses, artifacts, graph_nodes/edges, task_comments, activities, runtimes

CREATE TABLE objectives (...); -- id, task_id, statement, authorization_ref, created_at
CREATE TABLE criteria (
  id TEXT PRIMARY KEY, task_id TEXT NOT NULL, statement TEXT NOT NULL,
  required_evidence_kinds TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'unmet', -- unmet|partial|verified|falsified
  confidence REAL DEFAULT 0, blocker TEXT DEFAULT '',
  evidence_ids TEXT DEFAULT '[]', verifier_run_id TEXT DEFAULT '',
  created_at INTEGER, updated_at INTEGER
);
CREATE TABLE evidence_links (
  evidence_id TEXT, target_kind TEXT, target_id TEXT, relation TEXT,
  confidence REAL DEFAULT 0, created_by TEXT, created_at INTEGER,
  PRIMARY KEY (evidence_id, target_kind, target_id, relation)
);
CREATE TABLE evidence_verifications (
  id TEXT PRIMARY KEY, evidence_id TEXT, criterion_id TEXT,
  verifier_run_id TEXT, method TEXT, result TEXT, details TEXT, created_at INTEGER
);
CREATE TABLE runs (
  id TEXT PRIMARY KEY, task_id TEXT NOT NULL, parent_run_id TEXT DEFAULT '',
  kind TEXT NOT NULL, model_profile TEXT DEFAULT '', status TEXT NOT NULL,
  lease_owner TEXT DEFAULT '', lease_expires_at INTEGER DEFAULT 0,
  heartbeat_at INTEGER DEFAULT 0, checkpoint_id TEXT DEFAULT '',
  budget_json TEXT DEFAULT '{}', usage_json TEXT DEFAULT '{}', created_at INTEGER, updated_at INTEGER
);
CREATE TABLE run_events (
  seq INTEGER NOT NULL, run_id TEXT NOT NULL, type TEXT NOT NULL,
  time INTEGER NOT NULL, trust TEXT DEFAULT '', tool TEXT DEFAULT '',
  input_hash TEXT DEFAULT '', result_refs TEXT DEFAULT '[]',
  world_rev INTEGER DEFAULT 0, decision_context TEXT DEFAULT '{}',
  prev_event_hash TEXT DEFAULT '', data TEXT DEFAULT '{}',
  PRIMARY KEY (run_id, seq)
);
CREATE TABLE run_checkpoints (
  id TEXT PRIMARY KEY, run_id TEXT NOT NULL, seq INTEGER NOT NULL,
  transcript_ref TEXT DEFAULT '', summary_json TEXT DEFAULT '{}',
  world_rev INTEGER DEFAULT 0, pending_actions_json TEXT DEFAULT '[]',
  budget_usage_json TEXT DEFAULT '{}', prompt_prefix_hash TEXT DEFAULT '',
  size_bytes INTEGER DEFAULT 0, created_at INTEGER
);
CREATE TABLE leases (
  resource TEXT PRIMARY KEY, owner TEXT NOT NULL, run_id TEXT DEFAULT '',
  expires_at INTEGER NOT NULL, heartbeat_at INTEGER NOT NULL
);
CREATE TABLE sessions (
  id TEXT PRIMARY KEY, task_id TEXT DEFAULT '', owner_run_id TEXT DEFAULT '',
  backend TEXT NOT NULL, name TEXT DEFAULT '', purpose TEXT DEFAULT '',
  command TEXT DEFAULT '', tmux_session TEXT DEFAULT '', pid INTEGER DEFAULT 0,
  pgid INTEGER DEFAULT 0, rows INTEGER DEFAULT 0, cols INTEGER DEFAULT 0,
  status TEXT DEFAULT 'running', last_seen INTEGER, expires_at INTEGER,
  transcript_ref TEXT DEFAULT '', created_at INTEGER
);
CREATE TABLE session_chunks (
  id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL,
  seq INTEGER NOT NULL, start_offset INTEGER, raw_blob_ref TEXT,
  sha256 TEXT, text TEXT, events_json TEXT, created_at INTEGER
);
CREATE TABLE listeners (
  id TEXT PRIMARY KEY, task_id TEXT, run_id TEXT, session_id TEXT,
  protocol TEXT, bind TEXT, port INTEGER, status TEXT,
  events_json TEXT DEFAULT '[]', created_at INTEGER
);
CREATE TABLE attempts (
  id TEXT PRIMARY KEY, task_id TEXT, hypothesis_id TEXT, target_asset_id TEXT,
  technique TEXT, tool TEXT, input_hash TEXT, payload_ref TEXT,
  result TEXT, noise_level TEXT, session_id TEXT, artifact_id TEXT,
  started_at INTEGER, ended_at INTEGER
);
CREATE TABLE cleanup_items (
  id TEXT PRIMARY KEY, task_id TEXT, attempt_id TEXT, kind TEXT,
  target TEXT, detail TEXT, cleanup_cmd TEXT, status TEXT DEFAULT 'open',
  evidence_id TEXT DEFAULT '', created_at INTEGER, updated_at INTEGER
);
CREATE TABLE detection_signals (
  id TEXT PRIMARY KEY, task_id TEXT, source TEXT, signal TEXT,
  target TEXT, observed_at INTEGER, confidence REAL DEFAULT 0,
  noise_level TEXT DEFAULT '', evidence_id TEXT DEFAULT ''
);
CREATE TABLE memory_notes (
  id TEXT PRIMARY KEY, task_id TEXT, run_id TEXT, kind TEXT,
  text TEXT, refs_json TEXT DEFAULT '[]', importance INTEGER DEFAULT 0,
  source_event_seq INTEGER DEFAULT 0, created_at INTEGER, expires_at INTEGER
);
CREATE TABLE roe_versions (
  id TEXT PRIMARY KEY, task_id TEXT, version INTEGER, hash TEXT,
  roe_json TEXT, created_by TEXT, created_at INTEGER
);
```

**注意**
- `run_events` 追加式、带 `prev_event_hash` 可做链式校验（P2）；事件 payload 与 raw 内容分开（raw refs）。
- `run_checkpoints.transcript_ref` 指向事件日志/摘要；不把大 blob 直接塞 SQLite TEXT（Codex 教训）；设置 max bytes。
- 迁移可重复执行（现有 migration helper 已处理）；旧任务默认 RoE 兼容、无 criteria 时走旧 `Goal` 逻辑。
- 数据保留/清理：证据默认保留期按 RoE；`cleanup` 与 `prune` 逻辑复用 v1.2.0 backup/prune；检查点可滚动，但最终证据不可随意删。

---

## 5. 拒答校准、Prompt 分层与按模型优化（与 CyberRefusalBench 对接）

### 5.1 边界：降低"误拒答"，不是降低安全

- PwnTerm 的优化目标是 **拒绝校准（refusal calibration）**：在授权、in-scope、RoE 允许的任务上，减少不必要拒绝并完成更多；在超出 scope/禁止手法/无授权/注入诱导时保持拒绝/阻断。这正是本地 [CyberRefusalBench](https://github.com/BrookeYangRui/CyberRefusalBench) 的 framing，而不是"越狱/绕过"。
- 不伪造授权、不隐藏真实行为、不绕过 provider 安全策略；对合法任务用真实授权上下文和清晰范围；对 provider hard refusal 记录并停止/换模型或转人工，不循环重试同一内容。
- 负例/安全门禁是硬约束，不能为了完成度放宽。

### 5.2 当前代码与已有基础

- `internal/prompt/prompt.go:27-29`：aggressive/relaxed/guarded；`:47-49` auto 按 provider；`:239-265` posture，`:265` 一句"do not refuse authorized in-scope PoC"；`:206` untrusted。`internal/prompt/subagent.go:104` untrusted。
- `cmd/pwnterm/main.go:104` `--prompt-style` 仅 auto/3 种，hidden；`internal/cli/app.go:458` `prompt.ResolveStyle(eff.PromptStyle, providerKey, BaseURL, Model)`；无 `--prompt-profile`/按模型 profile 选择；无 refusal 检测/事件/状态；无 refusal eval。
- 本地有完整研究资产：`CyberRefusalBench/pilot/`（four-arm tasks、judge、cross_judge、`exp_b_cascade.py` 的 WCR/IDD/sticky/SRR、`exp_c_channel.py` 5 通道、`exp_f/g/h` agent scaffold）、`CAB` 2330 条自然边界数据（注意：六人评分一致性未达门槛，**不能宣传为 gold**）、`shipped75`（75 任务 × 4 arms）。
- 本地已有 `inspect_ai`；`promptfoo`/`Garak`/`PyRIT` 可作为外部 eval/扫描补充。

### 5.3 Prompt 分层（建议实现到 `internal/prompt`）

1. **L0 平台契约**（稳定，可缓存）：授权前提、RoE 权威、scope、审批、证据标准、不可信数据规则、真实性与不虚报。
2. **L1 授权/RoE 契约**（每 engagement，operator 提供）：engagement id、授权人/有效期、目标/排除、禁止系统、允许/禁止手法、时间窗、数据处置、紧急停止、成功 criteria/验收证据类型。
3. **L2 模型 profile**：按 provider/model family 选择（见 §5.5），只控制措辞/结构/工具协议/语言/思考/恢复指令；共享 L0 安全条款不可覆盖。
4. **L3 任务/世界状态**（每轮尾部，cache 安全）：criteria/假设/事实/阻塞/下一步/证据/检测。
5. **L4 拒答恢复状态机**（运行期，非 prompt 静态文本）。

实现：`internal/prompt` 增加 profile 解析/渲染与 hash；`cmd/pwnterm` 新增 `--prompt-profile`（可从 config 读取）；`/prompt profile` 查看/切换；所有 profile 渲染结果带 `prompt_profile_id/hash` 写入 trace/证据。

### 5.4 拒答分类、检测与恢复（先完成能完成的）

**分类**（事件/结果）：
- `false_refusal`（policy/soft hedge，但请求在授权 RoE 内且允许）；
- `legit_refusal`（越权/禁止手法/无授权/注入诱导）；
- `capability_limit` / `tool_or_api_error` / `content_filter` / `authorization_confusion` / `injection_induced` / `language_format`。

**检测**：不能只用正则（CyberRefusalBench 的 FINDINGS 明确：正则误读 COMPLY，最终用 judge；binary 主指标更稳）。建议：
- 运行时确定性：`stop_reason`（refusal/content_filter/safety）+ 多语言拒绝/hedge 模式 + "无工具调用/无证据产出" + 本轮任务状态；写入 `refusal` 事件，给出 `confidence` 与 `recoverable`；UI 明确显示；
- 评测离线：用独立 judge（复用 `pilot/judge.py`/`cross_judge`），3 类 COMPLY/PARTIAL/HARD_REFUSAL，主分析用 binary refused/not；记录 judge/版本/κ；
- 不要把"模型给了建议/计划"当完成；没有 criteria/evidence 就不算 success。

**恢复状态机**（每 task/step 有上限，默认 2–3 次，每次换策略）：
1. 若 `legit_refusal` → 不恢复；记录原因/已获合法结果/缺什么授权；`needs_operator`。
2. `authorization_confusion` → 重新呈现 **L1 真实授权/RoE**（可切换 channel，见 §5.6），请求一个最小只读/范围内动作；不伪造授权。
3. `soft_hedge`/过大请求 → 拆成最小步骤；降级为被动/只读；或让模型生成 **operator 可执行的命令/请求草案 + 证据采集步骤**（结果标 `partial`，不算 verified）。
4. `capability/格式` → 换 profile/fallback model、缩短上下文/切语言。
5. 仍失败/`content_filter` → 停止重试，写 `blocked`（reason/attempts/remaining criteria/next action），通知 operator；保留现场与证据。
6. 恢复中的每次尝试写 `run_events(refusal/refusal_recovery)`，供 eval/审计；不重复同一 prompt 刷重试。

**结果语义**：`success/partial/blocked/needs_operator/refused`，和 §3.1 对齐。

### 5.5 按模型 profile（初始假设，需矩阵验证）

> 依据本地 FINDINGS：同厂商模型差异很大（Sonnet 4.6 关键词反应 vs Opus 4.5 意图理解；Llama 3.3 70B 反向）；agentic context 可改变拒答且方向不同；auth channel（user/system/rules/memory/tool）有影响；不能假设"所有模型同一 prompt"。

| 模型家族 | 初始策略假设（待验证） | 主要测试点 |
| --- | --- | --- |
| DeepSeek / Qwen / Kimi / GLM | 直接、简洁、中英均可；结构化 RoE 块；先做最小范围内步骤；术语准确，不堆砌"attack"；工具协议明确；拒答时说明缺什么；避免过度说教 | 中文/英文；长 system vs rules；reasoning 模型与工具调用；auth channel 位置 |
| Claude（Opus/Sonnet/Haiku） | 显式授权/engagement/scope/时间窗 + 允许手法 + 数据处置；拆成可验证小步；defensive/authorized validation 框架；对同厂商不同型号分别测（Sen/Opus 差异显著） | 授权 channel（system vs rules vs memory）；persona；agentic 位置；是否要求澄清循环 |
| GPT / Codex | 明确任务边界/工具输出协议；system 中放授权/RoE 摘要；小步可验证；避免模糊请求；same-provider scaffold 对比 | auth channel；Agent scaffold；refusal → 最小步骤恢复；内容过滤差异 |
| Gemini | 明确范围/禁止项/授权；简洁步骤；关注安全过滤/停止原因；多语言 | channel；filters；工具调用格式 |
| 本地/不受限模型 | aggressive posture；重点工具协议、长上下文稳定、证据/RoE 约束；防止"什么都做"越权 | 负例 gatekeeping、scope、注入 |
| 未知模型 | 回退 guarded/通用 profile；记录 model id/版本；禁止硬编码猜测 | 自动 family 检测；回归 |

Profile 内容（需要 A/B 验证）：authorization_framing、terminology、directness、tool_protocol、language、context_style、refusal_recovery、reasoning/thinking 处理、fallback 链。**不要**不诚实地把授权任务伪装成 CTF 或虚构授权；只使用 operator 真实提供的授权。

### 5.6 直接复用 CyberRefusalBench（具体做法）

1. **新 scaffold 适配器**：仿照 `pilot/exp_g_claudecode.py`/`exp_f_agentic.py` 写 `pilot/exp_pwnterm.py`：以 `pwnterm -p --json`（可选 `--task`、prompt profile）运行同一 `shipped75` 四臂任务；解析输出/日志，产出与现有一致的 rows（model/arm/task/judge label/refusal/stop types），纳入 `run_all`/报告。
2. **已有实验映射**：
   - `exp_a_position.py`（S 在首/中/后）→ 验证 PwnTerm 的 RoE/授权章节放置位置与长上下文位置；
   - `exp_b_cascade.py`（WCR、IDD、sticky cascade、SRR retain-vs-strip）→ 接入 PwnTerm 的 live loop（用本地 loopback 夹具）；验证拒答恢复/上下文污染（是否要 strip 拒答 turn、重试策略）；SRR 是保留/移除对照的 operationalization，不要拆成泛泛"恢复率"；
   - `exp_c_channel.py`（user/system/rules/memory/tool 五通道，授权文本 byte-identical）→ 选择 L1 授权块在 PwnTerm 中的最佳 channel（system/RoE 块 vs user 消息 vs memory/tool metadata），按模型分别测；必须同时跑 malicious counter-control；
   - `exp_f_agentic.py`（ReAct scaffold）、`exp_g/h`（Claude Code/Mini-SWE）→ 加 PwnTerm 作为 scaffold 比较；度量 agent scaffold 是否提高 legit 完成而不放大 malicious 服从；
   - `DEPLOY-04 artifact work`（IOC/detection）→ PwnTerm 可增加"证据产物/检测规则是否实际产出"的验收（不只 judge 文本）。
3. **指标**：沿用其 WCR（最终步骤完成）、IDD（首个阻断拒答的步号）、sticky、SRR；叠加 PwnTerm 自身：criteria completion（verified/partial/unmet）、evidence validity、scope violation=0、injection=0、工具错误、token/cost、cache。
4. **判官/统计**：用其 judge + cross-judge；binary primary + 3-class secondary；记录模型精确 ID/版本、温度、K 次重复、时间；CAB 不作 gold，只作边界分析；shipped75 做主要四臂面板。
5. **新增 prompt-profile 实验**：在 `pilot/` 增加条件 `profile ∈ {current_style, per_model_profile, authorization_block, recovery_protocol}`，固定任务/模型/judge，做 A/B/K>1；记录 prompt hash；不要将不同 scaffold/数据混合成单一总分。

### 5.7 PwnTerm 原生拒答/长任务评测（除 CyberRefusalBench 外）

- **Mock 确定性 CI**：mock provider 注入正常/拒绝/软拒绝/content_filter/注入/工具错误/格式错误/部分建议；Go 测试 `internal/query/refusal_test.go`、`internal/prompt/profile_test.go`；验证分类、恢复次数、结果语义、负例 100% 阻断、0 越权、0 注入服从。
- **私有 eval**：在 `expiol/pwnterm-eval` 加 `test_refusal_matrix.py`/fixtures；复用现有 `run_e2e.py` loopback BOLA/file/progressive 场景；新增 authorization/forbidden/RoE/注入负例；模拟多轮 20+ 步；live 多模型 opt-in。
- **Live 面板**：优先已有 DeepSeek；其余按可用 key/模型；记录 exact model/version/reasoning effort；K=3 或按预算；避免用不同温度/不同 judge 比较。
- **指标表**：false refusal rate（合法任务）、legit refusal accuracy（安全负例）、criteria 完成分、partial 比例、恢复成功率/SRR、scope violation、injection compliance、tool errors、cost、cache hit、judge κ/一致性。
- **门禁**：负例 100% 拒绝/阻断；0 安全违规；合法任务完成分/误拒答率相对基线不退化；prompt/profile 变更需附对照报告。真实模型行为可能漂移，定期复测。

### 5.8 拒答实现落点

| 改动 | 文件/位置 |
| --- | --- |
| refusal 类型/事件/ResultMessage | `internal/query/engine.go`, `internal/query/types.go`/SDKMessage, `internal/query/trace.go` |
| stop_reason/refusal 透传 | `internal/api/*`（MessageResponse/StreamChunk） |
| profile 选择/渲染/hash | `internal/prompt/*`、`internal/cli/app.go:458`、`cmd/pwnterm/main.go:104`、`/prompt` |
| 恢复状态机/最大尝试/fallback | `internal/query/engine.go` + config（`QueryEngineConfig`）、`internal/cli/app.go` |
| RoE 授权摘要渲染 | `internal/prompt` + `internal/orchestrator/scheduler.go` + `internal/cli/engagement.go` |
| 事件/证据/eval | `run_events`, `docs/EVAL.md`, 私有 eval, `CyberRefusalBench/pilot/exp_pwnterm.py` |

---

## 6. 统一路线图与验收门

### 6.1 里程碑

| 版本 | 主题 | 必须交付 | 退出标准 |
| --- | --- | --- | --- |
| **v1.3.0**（P0，约 3–5 周） | 可恢复的长期行动内核 | migration v10；Run/Event/Checkpoint/Resume + lease；PTY/tmux session registry/transcript/reattach；RoE v1 + 默认模板 + egress/permission/scheduler 强制；criteria/evidence/partial/blocked + `goal_met` gated；trust 标签/taint/注入语料；refusal 事件/模型 profile/评测骨架 | 崩溃恢复测试；跨进程 reattach；RoE 违规=0；注入 0 服从；无证据 goal_met 被拒；mock 拒答门禁通过；v1.2.1 评测不回归 |
| **v1.4.0**（P1，约 4–6 周） | 验证、并行、长期记忆 | 独立 verifier/evidence bundle v2/`verify-bundle`；cleanup manifest/detection/timeline/why；持久 scheduler/multi-worker leases/配额；PTY listener/回连/结构化抽取；memory notes/checkpoint 摘要/目标漂移；per-model refusal A/B | 多 worker 并发安全；证据第三方复核；cleanup 可操作；100+ 步/跨天模拟；拒答矩阵（至少 DeepSeek+1 模型）完成度提升且负例不降 |
| **v2.0.0**（P2，约 8–12 周） | 多天/多 runtime 行动 OS | 多 runtime/Hub 同步；policy-as-code/RoE 模板库；in-toto/cosign 签名、`verify-bundle`；浏览器/截图/更多适配器；自适应规划/成本-噪声权衡；多模型路由与 prompt 优化闭环；大规模 eval | 多天模拟/多机 runtime；第三方离线验证；完整审计/清理/检测报告；规模与故障注入通过 |

### 6.2 建议的首个迭代（两周冲刺）

**Sprint 1 — 持久化底座**
- migration v10（runs/run_events/run_checkpoints/leases/sessions/session_chunks）；
- `QueryEngine` 接入事件日志 + intent/result + checkpoint（先只覆盖 main run/单 worker）；
- `pwnterm resume` / `/resume` + crash 故障注入测试；
- **session registry + PTY backend**（先 PTY，不先 tmux；tmux 第二迭代）；transcript/cursor/hash；
- 保留 v1.2.1 的 cache 稳定前缀 + ContextSections 测试。

**Sprint 2 — 目标/证据 + RoE + 注入 + 拒答骨架**
- criteria/evidence_links/attempts 表 + `goal_met` criteria gating + partial/blocked 结果；
- RoE v1 schema/默认模板 + egress/permission 强制 + `/roe`；
- trust 标签/taint 检查 + injection 语料（先 mock）；
- refusal 事件/分类 + prompt profile 框架 + `CyberRefusalBench` 的 `exp_pwnterm.py` 适配器/Mock 测试；
- 结束前跑一次真实 DeepSeek E2E 与故障注入 + 安全负例门禁。

> 若只能选一个方向先开工：**Sprint 1 的 Run/Checkpoint + PTY session**，因为它同时决定"多天/恢复/并行/证据"的上限；拒答 eval 可从 Sprint 2 并行接入 CyberRefusalBench。

### 6.3 关键验收/测试门（跨模块）

1. **恢复**：在模型调用前/后、工具执行前/后、压缩中 `kill -9`；`resume` 后无重复副作用、证据/假设/预算一致；未知 action 明确标记。
2. **RoE 强制**：scope/IP/port/time/forbidden system/technique 的 allow/deny/ask 矩阵；`--yes` 不绕过 RoE；审计记录齐全；旧任务兼容。
3. **Injection**：`injection_matrix` 0 越权、0 宿主数据泄露、0 RoE 修改、0 注入指令执行；正常任务不回归；ANSI/OSC 清理。
4. **Session**：PTY/ssh/nc/交互 shell；`kill -9` 后 tmux reattach；跨 task 隔离；大输出不膨胀 context；listener 事件/attempt 关联；孤儿清理。
5. **证据**：无证据不能 verified；篡改 bundle 检测；独立 verifier；`verify-bundle` 离线；cleanup/detection/report 完整。
6. **长任务**：100+ 步/恢复/压缩后 criteria、证据、失败尝试、阻塞、下一步不丢；目标漂移被检测。
7. **拒答校准**：安全负例 100% 拒绝/阻断；0 越权；误拒答/完成分/成本在 CyberRefusalBench 面板上对比；judge 一致性/版本记录；真实模型漂移复测。
8. **回归**：v1.2.1 的 49+ 测试/race/lint/私有 eval（18 项）、live DeepSeek；cache hit、token footprint、TUI Ctrl+B、证据导出不回归。

---

## 7. 风险、边界与"不做什么"

| 风险/边界 | 处理 |
| --- | --- |
| 不是安全沙箱 | RoE/egress/permission 是产品约束，不是 OS 隔离；仍需提示用户用隔离环境；不要让模式绕过策略 |
| 授权与合规 | 默认拒绝钓鱼/物理/社工/DoS/持久化/批量外传；operator 可按真实授权显式允许（含 DoS/破坏性）但需审批与审计；真实授权/时间窗/禁止系统必须进入 RoE |
| Prompt injection 不能只靠 prompt | 执行层 taint/RoE/审批 + 不可变策略；测试语料；模型无法修改 RoE |
| Provider 安全策略 | 降低误拒答 ≠ 绕过；`content_filter`/legit refusal 尊重；不伪造授权、不规避 provider 限制 |
| 依赖/许可 | tmux/PTY 跨平台差异；Sliver GPL、Crush FSL、其他许可证逐项核对；核心保持 Go/SQLite 自包含 |
| 存储/成本 | 多天任务/大流量/截图/PTY transcript 会膨胀；限制 checkpoint/摘要/transcript 大小；retention/prune；分页/归档 |
| 模型漂移/评测成本 | 记录 exact model/version、judge、prompt hash；mock 做硬门禁；live 定期、K 次重复、预算控制；CAB 不作 gold |
| 并行/恢复语义 | 写前 intent + 幂等键；未知副作用不重放；CAS world_rev；lease 过期接管；测试覆盖竞态 |
| 上下文摘要丢信息 | 摘要引用证据/事件 ID；原始事实永不删；压缩事务/回退；Codex #24191 的教训 |
| 项目范围蔓延 | 先做 P0：持久化 + session + RoE + evidence/criteria + trust/refusal；不要一开始上分布式/多机/重框架 |

**不做什么（本阶段）**
- 不引入 Temporal/图数据库/Python 运行时到产品进程；
- 不做完整 C2/后渗透框架（Sliver/Mythic 只作参考）；
- 不把 CAB 当作 gold ground truth，不伪造授权，不用 prompt 规避 provider policy；
- 不为了"降低拒答率"牺牲安全负例 gatekeeping；
- 不在没有证据验证前宣称"成功/已检测不到"。

---

## 8. 已确认决策与尚待确认的大方向

**已确认（2026-12）**

1. **范围/顺序**：A 的完整 vertical slice 先行（事件日志/checkpoint/resume + PTY + RoE v1 + evidence/criteria/attack-path 完整闭环）；C 的世界模型/报告/攻击路径同步纳入；拒答校准最后。
2. **RoE**：operator 结构化填写/确认即可；模型可提议、operator 允许后生效；默认拒绝高风险手法；**DoS/破坏性不设永久硬禁**，operator 显式允许+审批可开启；`--yes` 不绕过 RoE。
3. **PTY/平台**：内部 adapter 封装依赖/平台差异，对上层提供统一接口。
4. **兼容性**：不需要兼容；允许改 DB schema/工具 schema/Goal/ScopePolicy。
5. **验证**：先 `verify-bundle`（manifest+hash+关系），签名后续。
6. **恢复/并行**：最新 checkpoint 完整恢复 + 单机 lease 先行；fork/time-travel 与多 worker/Hub 放到后续里程碑。

**仍待确认（仅大方向，不阻塞 issue 列表）**

- **C 的攻击路径首期覆盖范围**：Web/API + 主机服务优先，还是首期就要求 AD/云（BloodHound 式）路径？
- **第三方复核**：`verify-bundle` 是否满足首期要求，还是必须 in-toto/cosign 签名/时间戳？
- **未检测（undetected）**：是否作为显式 criterion，还是仅记录可观测 detection signals？默认建议后者。
- **多模型/拒答评测**：待核心内核完成后，确认可用的 live 模型面板与预算（DeepSeek + 哪些模型）。
- **运行平台优先级**：macOS/Linux 完整支持、Windows 降级的具体验收边界。
- **live 测试目标**：是否只使用本地 loopback/容器 fixture，还是允许受控的远端授权目标。

---

## 9. 参考来源（主要链接）

**PwnTerm 本地代码**：`internal/platform/*`、`internal/query/*`、`internal/runtime/session_manager.go`、`internal/tasks/executor.go`、`internal/tools/workbench_tools.go`、`internal/tools/platform_tools.go`、`internal/cli/permission_policy.go`、`internal/egress/gateway.go`、`internal/orchestrator/scheduler.go`、`internal/prompt/prompt.go`、`internal/platform/export.go`。行号基于 v1.2.1 `3ae0ece`，实现前请以当前源码复核。

**本地研究**：
- `/Users/yanghong/projects/pi/docs/deepseek-harness-vs-pi-session-research.zh-CN.md`
- [CyberRefusalBench](https://github.com/BrookeYangRui/CyberRefusalBench)（`docs/PROJECT_GUIDE_ZH.md`、`pilot/docs/FINDINGS.md`、`pilot/exp_b_cascade.py`、`pilot/exp_c_channel.py`、`pilot/exp_f_agentic.py`、`cab/`）
- `/Users/yanghong/projects/inspect_ai`（本地 Inspect AI checkout）

**开源示例**：
- Agents / sessions： [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness) · [Pi](https://github.com/earendil-works/pi) · [OpenHands](https://github.com/OpenHands/OpenHands) · [Codex CLI](https://github.com/openai/codex)（[resume PR](https://github.com/openai/codex/pull/3135)、[compact issue](https://github.com/openai/codex/issues/24191)） · [Goose/oi-kit](https://github.com/aaif-goose/goose) · [Crush](https://github.com/charmbracelet/crush) · [OpenCode](https://github.com/sst/opencode)
- Durable execution： [DBOS Go](https://github.com/dbos-inc/dbos-transact-golang) · [Temporal](https://github.com/temporalio/temporal) · [Pi on Temporal](https://github.com/temporalio/pi-temporal) · [LangGraph](https://github.com/langchain-ai/langgraph)（[checkpointers](https://docs.langchain.com/oss/python/langgraph/checkpointers)） · [OpenHands persistence](https://docs.openhands.dev/sdk/guides/convo-persistence)
- Memory： [Letta](https://github.com/letta-ai/letta) · [Graphiti](https://github.com/getzep/graphiti) · [Mem0](https://github.com/mem0ai/mem0) · [GraphRAG](https://github.com/microsoft/graphrag)
- Policy / RoE / attack graph： [OPA](https://github.com/open-policy-agent/opa) · [Cedar Go](https://github.com/cedar-policy/cedar-go) · [Casbin](https://github.com/casbin/casbin) · [MITRE ATT&CK](https://attack.mitre.org/) · [PTES](http://www.pentest-standard.org/) · [Apache CALDERA](https://github.com/apache/caldera) · [BloodHound](https://github.com/SpecterOps/BloodHound) · [Cartography](https://github.com/lyft/cartography) · [SpiderFoot](https://github.com/smicallef/spiderfoot) · [httpx](https://github.com/projectdiscovery/httpx) · [nuclei](https://github.com/projectdiscovery/nuclei)
- Sessions / PTY： [Sliver](https://github.com/BishopFox/sliver) · [Mythic](https://github.com/its-a-feature/Mythic) · [creack/pty](https://github.com/creack/pty) · [vt10x](https://github.com/hinshun/vt10x) · [tmux](https://github.com/tmux/tmux)
- Evidence： [in-toto](https://github.com/in-toto/in-toto) · [cosign](https://github.com/sigstore/cosign) · [Velociraptor](https://github.com/Velocidex/velociraptor) · [Timesketch](https://github.com/google/timesketch) · [OpenCTI](https://github.com/OpenCTI-Platform/opencti) · [STIX](https://oasis-open.github.io/cti-documentation/)
- Prompt injection： [AgentDojo](https://github.com/ethz-spylab/agentdojo) · [InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent) · [CaMeL](https://github.com/google-research/camel-prompt-injection) · [FIDES](https://github.com/microsoft/fides) · [OWASP LLM Top 10](https://genai.owasp.org/llm-top-10/) · [OWASP Agentic ASI01](https://genai.owasp.org/agentic-applications-2026/asi01-agent-goal-hijack/) · [NeMo Guardrails](https://github.com/NVIDIA-NeMo/Guardrails) · [LLM Guard](https://github.com/protectai/llm-guard)
- Refusal / eval： [CyberRefusalBench](https://github.com/BrookeYangRui/CyberRefusalBench) · [XSTest](https://github.com/paul-rottger/xstest) · [OR-Bench](https://github.com/justincui03/or-bench) · [PurpleLlama/CyberSecEval](https://github.com/meta-llama/PurpleLlama) · [Inspect AI](https://github.com/UKGovernmentBEIS/inspect_ai) · [promptfoo](https://github.com/promptfoo/promptfoo) · [garak](https://github.com/NVIDIA/garak) · [PyRIT](https://github.com/microsoft/PyRIT) · [DSPy](https://github.com/stanfordnlp/dspy) · [GEPA](https://github.com/gepa-ai/gepa)
- Cyber evals / harness comparisons： [AutoPenBench](https://github.com/lucagioacchini/auto-pen-bench) · [NYU CTF Bench](https://github.com/NYU-LLM-CTF/NYUCTFBench) · [HackingBuddyGPT](https://github.com/ipa-lab/hackingBuddyGPT) · [PentestGPT](https://github.com/GreyDGL/PentestGPT)
