# PwnTerm v3.2 — 从 GitHub `red-team` 高星项目吸收什么（计划）

调研快照：2026-12-18 HST / 2026-12-19 UTC，`gh api search/repositories -f q='topic:red-team' -f sort=stars` 前 50 名 + 对 10 个代表项目的 README 细读。Star 数会变；这里只作为“值得研究的信号”，不是质量保证。许可证各不相同（含 AGPL-3.0），**不直接复制代码或整包技能**；先吸收机制、再按 PwnTerm 的 MIT 代码库重写/单独集成。调研原始材料在 `.e2e/round7/research/`（仅本地）。

## 一句话结论

PwnTerm 已有很扎实的“**受控执行 + 证据 + RoE/网关 + 持久化 + Fleet/浏览器**”底座。高星项目最值得补的不是“再写一个扫描器”，而是四类**质量/配置层**：

1. **独立验证 Oracle + 可重放 Proof Capsule**（从“可能是漏洞”到“已验证、可复现、可回归”）
2. **技能/Playbook 库 + 分诊门 + 证据卫生**（把高级研究员的方法变成可装载配置）
3. **攻击链/覆盖台账/目标门**（有计划地穷尽授权面，而不是自由发挥）
4. **更清楚的“已证明 vs 仅模型声称”和“人审在哪里”**

## 高星项目对照（节选）

| 项目（Stars） | 它做对了什么 | 对 PwnTerm 的启发 / 取用方式 |
|---|---:|---|
| [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX)（46,320，Go，AGPL） | 双图（资产图+探索图）、跨 worker 持久 todolist/攻击链、共享 worker trace 搜索；每个 finding 绑定真实请求/响应；拦截审批（按 argv 前缀）、Turbo、目标门；覆盖台账；recording MITM + 扩展捕获 | PwnTerm 已有图/证据/审批/浏览器；优先补 **显式攻击链前置条件**、**跨 worker trace 检索**、**覆盖台账/目标门**。只学设计，不复制 AGPL 代码 |
| [elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter)（39,544，Python） | 87 个 `hunt-*` 技能、17 命令、681 条披露报告模式（按 24 类漏洞）；`triage-validation` 的 7 问门；VRT/CWE 映射；evidence-hygiene；Engagement 脚手架 | PwnTerm 技能/工具目录已有基础；优先做 **精选 bug-hunt playbook 包**（带许可/出处元数据、漏洞类别、检测模式、误报门、修复验证），不是一次塞 800 条；加 **分诊门 + 证据脱敏** |
| [mukul975/Anthropic-Cybersecurity-Skills](https://github.com/mukul975/Anthropic-Cybersecurity-Skills)（37,756，Python） | 818 skills、34 域、6 框架映射（ATT&CK/NIST CSF/ATLAS/D3FEND/AI RMF/F3）；统一 Agent Skills `SKILL.md` 结构、前置条件/工作流/验证 | 给 PwnTerm Skill 增加可选 **框架映射 + 前置条件 + Verification** 字段；建立“可导入/可审计/可禁用”的第三方 skill 安全导入器与版本锁定；质量预检，不追求数量 |
| [samugit83/redamon](https://github.com/samugit83/redamon)（3,845，Python） | Neo4j 攻击面图、6 阶段 recon、每任务审批门、RBAC/多租户/ROE/append-only 审计、双向 MCP、CypherFix 修复 PR、明确 coverage taxonomy（397 类，记录覆盖/缺口/排除） | PwnTerm Hub 可借鉴 **多租户 RBAC + append-only 审计**；评估“修复建议/PR 输出”作为可选插件（不是主线）；coverage taxonomy 可作为 report 的“已测/未测”章节 |
| [Armur-Ai/Pentest-Swarm-AI](https://github.com/Armur-Ai/Pentest-Swarm-AI)（3,705，Go，AGPL） | swarm 黑板上 pheromone 协调；**非 LLM oracle**（OOB / differential / timing）确认 finding；有安全扫描的 PoC 沙箱执行 + receipt；fail-closed scope/egress/authorization/audit | PwnTerm 的 v3.2 重点应是 **Verification Oracle 框架**（不仅靠 LLM 说“已确认”）与 runnable proof；并行 swarm 可后续借鉴，不先做大规模重写 |
| [0xSteph/pentest-ai](https://github.com/0xSteph/pentest-ai)（1,908，Python） | candidate 与 verified 严格分开；named oracle 重放 exploit 并对照 control；finding 必须带请求/响应；**proof capsule** 可离线重放；bounty profile（scope/rate/handle）；CI 退出码 | 最贴合 PwnTerm：把 `evidence_verifications/retests` 提升为 **一等公民**: `verify → oracle → verified|candidate`；加 `proof replay` 命令/JSON capsule + CI gate；报告只从 verified findings 起草 |
| [ASCIT31/Dark-Moon](https://github.com/ASCIT31/Dark-Moon)（1,577，Python） | 攻击路径只能由 server 自己记录提升为 **Evidence-Backed**，否则只叫 **Possible**；模型写的 summary 明标 “not verified by the server”；原始命令/输出随 finding；140+ 工具 MCP；覆盖/修复计划 | PwnTerm 可加 **路径证据等级**（Possible vs Evidence-Backed）和“模型生成的陈述”标签；报告里分开“已验证事实 / 推断 / 未测” |
| [awarexone/Agentic-Bug-Hunter](https://github.com/awarexone/Agentic-Bug-Hunter)（6,349，Python） | recon→find→validate→report 的 SCA 风格流水线；strict validation gate；H1/Bugcrowd 提交格式；MCP/CLI | 适合参考 **输出交付格式与验证门**；PwnTerm 已有多工具/浏览器；可把“报告模板/提交流程”做成可配置输出，而不是内建平台绑定 |
| [microsoft/PyRIT](https://github.com/microsoft/PyRIT)（5,394，Python） | AI 红队：扫描器、自适应多轮攻击、human-led testing、可扩展 Python 框架 | 单独的 **AI/LLM target workflow**（OWASP LLM Top 10），与 Web 渗透主线解耦；可做 v3.3 插件，不在 v3.2 抢主线 |
| [GhostManager/Ghostwriter](https://github.com/GhostManager/Ghostwriter)（1,988，Python） | 报告模板/Jinja、finding templates、证据文件、项目管理/基础设施记录、DOCX/XLSX/PPTX/JSON | PwnTerm 报告目前偏内置 Markdown/HTML/ZIP；可加 **可配置报告模板 + 证据引用/脱敏规则**（无需搬整套平台） |
| [BishopFox/sliver](https://github.com/BishopFox/sliver)（12,569，Go）/ [apache/caldera](https://github.com/apache/caldera)（7,647，Python） | C2 / 对手仿真框架，长期基础设施 | 不是 PwnTerm 主线；作为**可选外部 MCP/工具体系**接入更合适（PwnTerm 保持受控 scope/证据/审批层），不把 C2 内建 |
| [A-poc/RedTeam-Tools](https://github.com/A-poc/RedTeam-Tools)（11,002）/ [infosecn1nja/Red-Teaming-Toolkit](https://github.com/infosecn1nja/Red-Teaming-Toolkit)（10,961） | 高星工具索引 | 用于 **补工具目录** 的覆盖与分类；优先做 provenance/version/许可/运行前置检查，不直接下拉未知二进制 |
| [Pennyw0rth/NetExec](https://github.com/Pennyw0rth/NetExec)（6,139，Python） | 成熟的内网协议工具 | PwnTerm catalog 已含 netexec；重点是把工具输出结构化（finding/asset）并保留原始证据 |

另：`trickest/cve`（8,308）可作为 CVE PoC/索引插件候选；`black-hat-rust`、`nishang` 等是技术资料，不直接纳入运行时。

## PwnTerm 现有强项（不重复造）

- Egress Scope Gateway + RoE/kill-switch + 失败关闭；全工具走网关
- 世界图/资产/身份/假设/findings/evidence/traffic/artifact；resume checkpoint
- Permission modes、审批、argv 安全分类；浏览器隔离/接管/录制；Fleet/远程浏览器
- Skills/ToolSearch/工具目录/MCP/报告/证据包

## 分阶段计划

### P0 — 可信度闭环（先做，1–2 个迭代）

**P0-1 Verification Oracle 框架**
- 定义 `oracle` 合同：`kind`（bola-diff / auth-boundary / backup-exposure / oob / timing / reflected-xss / custom-http）、`positive` 探针、`negative control`、期望状态/差异条件、作用域检查、输出证据结构。
- 由**非 LLM** 执行器重放 exploit 并对照 control；结果写 `evidence_verifications`/`retests`，finding 带 `verification: verified|candidate|failed` 与 oracle id/version/verifier output hash。
- 模型可以建议 oracle 参数，但**只有 oracle 结果能把状态提升为 verified**；默认 `report_finding` 在无 oracle 时仍是 candidate（或显式标记“model-claimed”）。
- 验收：本地 Kestrel 里 BOLA/备份暴露由 oracle 自动复验；错状态/假阳性不给 verified；negative control 失败则拒绝；`go test` 输出可查。
- 参考：pentest-ai、Pentest-Swarm-AI、Dark-Moon、PwnTerm 现有 consistency/verification 代码。

**P0-2 Proof Capsule + replay/CI**
- 每个 verified finding 导出可重放胶囊：target scope、role/token 引用（脱敏/短期）、请求序列、负控、oracle 配置、期望断言、证据 hash；`pwnterm proof replay <capsule>` 通过同一 Egress Gateway/scope 在隔离环境重跑，输出 PASS/FAIL 与 receipt。
- CI 模式：`pwnterm verify --capsule … --fail-on …`；只对已授权目标运行（拒绝非 scope）。
- 验收：同一 capsule 连续 replay ≥2 次一致；scope 外目标被拒；没有证据/不匹配的 finding 不产生 verified。

**P0-3 Bug-hunt playbook + 分诊门**
- 选 8–12 个高价值漏洞类先做：BOLA/IDOR、认证绕过、SQLi、XSS/存储型、SSRF、路径遍历/上传、JWT/会话、信息泄露/备份、CORS/CSP(低)、GraphQL、race/TOCTOU、业务逻辑。
- 每类含：适用信号、探测步骤、payload/绕过表、误报检查、控制项、证据清单、报告模板；元数据：CWE/VRT/ATT&CK、许可/出处、版本、需要工具。
- 技能自动加载（trigger）+ `/skills` 管理；导入第三方 skill 包前做 license/完整性/危险指令/秘密要求预检；**不默认复制 681/818 条**。
- 加 7-question triage gate：资产/角色/声明/实际差异/负控/复现/范围；输出 `findings` 与 `candidates` 分开。
- 验收：至少 3 个 skill 在本地 Kestrel / DVWA 触发并提升报告结构；未触发技能不膨胀常驻 prompt（与 compact recon 兼容）。

### P1 — 计划性与规模（接下来）

**P1-1 攻击链/todolist + 共享 worker trace**（ARTEX）
- `attack_chain`：步骤、前置 fact/资产、状态、负责人/run；只有前置满足才 dispatch 下一步；resume 后可恢复。
- 只读 `search_worker_traces`：对子代理的工具输入/输出做安全摘要索引，允许跨 worker 检索“未成为正式 fact 的观察”；默认不存秘密，可配置保留期。
- 验收：两步链（例如 BOLA→凭据→越权）在 worker 重启后继续；worker 不越权领取未满足的步骤；trace 搜索命中率/隐私测试。

**P1-2 覆盖台账与目标门**（ARTEX/redamon/Dark-Moon）
- 授权范围的 coverage denominator：资产/端点/角色；已测/未测/排除/受阻；工具产出自动合并去重。
- 自动发现的新目标：默认不直接打；`target_gate` 需 operator/target approval（任务级开关）。
- 报告差异：`tested`, `untested`, `out_of_scope_blocked`, `coverage_limitations`；避免把“未测”说成“安全”。
- 验收：Kestrel 9 条路径 × 3 角色 coverage=27 可计算；越界/未批准目标被拦并审计。

**P1-3 证据等级与“模型声称”标签**（Dark-Moon）
- 路径/结论分 `Evidence-Backed`（每步有 server 记录）与 `Possible`（仅模型声明/推断）；报告显式区分。
- 对 LLM 生成的 executive summary 加 provenance 标签；只让它总结已验证事实，不让它提升等级。
- 验收：删掉证据后同一路径自动降级；报告/JSON/Web 展示一致。

### P2 — 平台化与外围（按需）

- **Hub RBAC/多租户 + append-only audit**（redamon）：角色/任务归属/令牌、只追加审计、数据隔离；先在 Hub 做，不阻塞 CLI。
- **报告模板/证据卫生**（Ghostwriter/Claude-BugHunter）：Jinja 风格模板或 JSON 模板；DOCX/XLSX/JSON 导出；PII/secret/cookie 脱敏；发现模板与修复验证。
- **AI/LLM target workflow**（PyRIT）：独立 workflow：prompt injection、越狱、数据泄露、工具滥用、多轮自适应；证据/评分/人工复核；不混进 Web pentest。
- **可选 C2/对手仿真与外部工具**（Sliver/Caldera/NetExec）：工具目录、MCP 或独立 process；PwnTerm 仍负责 scope/审批/证据；不内建 C2。
- **工具目录扩充**（A-poc/RedTeam-Tools 等）：仅引入审核过的工具描述与安全安装前置；版本/许可/来源固定；不影响现有 compact tool 面。

## 配置默认值的建议（“优化配置”）

- `verification.require_oracle_for_verified=true`（默认 true）；`verified` 只由非 LLM 结果写入；缺失即 candidate。
- `report.include_candidates=false`（默认不把 candidate 混入正式 finding）；报告必须带 `verification`/证据引用/未测声明。
- `approval.target_gate=on`（任务有 scope 时默认开）；新发现资产默认需审批；`turbo` 是任务级显式开关且审计 `decided_by`。
- skill 自动加载只按 trigger；常驻 token 预算设上限；未选中的大型 skill 包不注入（延续 compact recon 的 7k 首请求目标）。
- 证据卫生默认开（cookie/Authorization/密码/PII 脱敏），导出前二次扫描。
- 并行 worker 数、每 worker max turns、花费/时间预算按任务；先小规模，先可验证。
- 对外部 skill/工具来源保留 `source/license/commit` 元数据；安装前只做静态预检，不静默执行网络脚本。

## 执行顺序与验收（建议）

| 阶段 | 交付 | 验收 |
|---|---|---|
| v3.2.0 | Oracle 框架 + proof capsule + 8–12 playbooks + triage gate + 配置默认 | Kestrel/DVWA 上 verified/candidate 正确；capsule replay 可重复；本地小规模 benchmark 有数据 |
| v3.2.1 | 攻击链 + trace 检索 + coverage ledger/target gate + evidence grade | 重启后链可继续；coverage 可核对；越界/未批准被拒；报告区分证据等级 |
| v3.3 | Hub RBAC/audit、报告模板/脱敏、AI red-team workflow、可选 C2/工具扩展 | 多租户隔离测试、脱敏测试、LLM 红队 fixture；不破坏 v3.2 的审批/scope |

## 明确不做（本轮）

- 不把 800+ skills 或 140+ 工具一次性全量注入/全量安装。
- 不复制 AGPL/未明确许可项目的代码或整包数据；外部集成用独立进程/MCP 并保留许可。
- 不让模型自称“verified”或让模型把 Possible 路径改成 Evidence-Backed。
- 不绕过 egress/RoE 去使用真实浏览器（见 [`BROWSE-ADAPTER.md`](BROWSE-ADAPTER.md) 的边界）。
- 不做未授权的扫描/批量攻击；所有并行/自动动作仍受 scope、审批和预算约束。
