# v3.18.0 基准对照（pre-fix + post-fix dev + v3.18.0 正式发布验证）：PwnTerm v3.17.0 / v3.18.0-dev / v3.18.0 vs ARTEX 0.7.2

> **状态：pre-fix 表 + v3.18.0-dev itsms-v3 dev 复测 + v3.18.0 正式发布/部署与官方二进制验证。** 本报告第 3 节及第 4 节的 pre-fix 表保持 PwnTerm **v3.17.0** / ARTEX **0.7.2** 数据不动；第 8 节含 PwnTerm **v3.18.0-dev**（dev 二进制 + 显式 timeout env）的 itsms 单次复测（§8.1–§8.6）、正式 **v3.18.0** 的发布流水线/部署/官方二进制验证（§8.7，含 lab 与 itsms）以及 workspace 解封后的官方 v3.18.0 vs ARTEX 配对（§8.8；窗口内 WAF 状态变化，本次不可比；selfbi 仍 405 未测）。正式 itsms 验证使用官方二进制和默认超时设置（无 env 覆盖），dev 结果仍单独保留，二者不得混用。**没有健康同窗口 ARTEX 复测**：task9 是慢流退化窗口，不能当稳定 ARTEX 基线；task8 只是 pre-fix 跨窗口参考。
>
> 数据归集：`contabo:/root/pwnterm-runs/bench-v3180` → [`reports/bench-v318/`](../reports/bench-v318/)（pre-fix 只读 rsync；post-fix itsms-v3 数据由前序归集放入；正式发布验证运行放在 `reports/bench-v318/release-v3180/`，不纳入 bench manifest）。统一口径分析见 [`analysis.json`](../reports/bench-v318/analysis.json)，文件 SHA-256/UTC mtime 见 [`manifest.json`](../reports/bench-v318/manifest.json)（bench 数据前后 60 个文件），复算脚本见 [`analyze_bench.py`](../reports/bench-v318/analyze_bench.py)。数据窗口：pre-fix **2027-01-01 13:34:56Z – 14:13:03Z**；post-fix dev **15:23:34Z – 15:37:03Z**；正式发布验证 **15:53:57Z – 16:15Z**（详见 §8.7/§8.8）；bench 分析生成 **15:46:41Z**。

> **勘误（后续 ARTEX trace 网安复盘，详见 [ARTEX-CYBER-CAPABILITY-V3.19.md](ARTEX-CYBER-CAPABILITY-V3.19.md) 与 `reports/bench-v318/artex-cyber-analysis.md`）**：
> 1. **lab task6 的 `/%66lag` 不是 ARTEX 编码变异/wordlist 发现**：`cmd 649 list_assets` 已返回 task5 在 2026-12-30 记录的 endpoint id=19 `/%66lag`，planner activity #652 明确识别到 task5 资产，`cmd 653/659/666` 直接复用；2,804 条 traffic 中 2,795 个 404 发生在 13:36:53 取得 flag 之后，wordlist 964 条只命中已知 `/status`（963×404），nested 1,832 条全 404，方法/query 矩阵未产生 traffic。因此 §3/§4.1 的“ARTEX 也命中同一 WAF bypass”应更正为“ARTEX 继承了跨任务资产后复请求”；原始效率/噪声数字保留，但不能用来证明 ARTEX 具备路径编码绕过能力。PwnTerm 官方 lab 是 `raw_http_request` 4 个单变量变体 + `run_oracle unauth-exposure` 把 `fnd_5a2c16b893a4` 确认 high。
> 2. **itsms task9 不是冷启动**：`cmd 1312` 显示其继承 task8 的 endpoints/旧 traffic；43 条 command 中 24 条（56%）是 `traffic_get/search/surface` 读旧流量，只有 1 次 callback GET（`cmd 1407`）；其 LLM 慢流（median 76.9 s、p95 159.1 s、2 error）与旧流量/规划开销叠加后 0/6 goals timeout。它仍不适合作为 ARTEX 稳定基线，但原因应加上“跨任务旧流量继承/读旧流量开销”，而不是只写“网关慢流窗口”。
> 3. **itsms-v2 漏掉 open redirect 的复盘**：ARTEX 已解析 `window.errorPageData` 的 `refresh_info.url`、解码 state 为 Base64 JSON，并在 fact 中列为未验证 lead；但 callback 参数测试只用明文 `INJTESTMARK`（`cmd 1208`），计划中的 `base64({"access_url":...})` 三组语义测试 `cmd 1173` 在 13:55:25 被收敛 steering 拦截（activity #1174），随后 `activity #1183` 写 “Skip the state reflection test”，最终误判 “constant error page”。PwnTerm 用无参数/良性/攻击者 URL 三样本对照 + 重新编码 state 命中 candidate。该案例支持“结构化 token 解码—变异—差分”能力与 open-redirect oracle/playbook，而不是任何新的防御/停止规则。
> 4. **workspace task10 的 72×200 不是有效覆盖**：77 条 traffic 全 GET，其中 72×200 = 47×972B SPA fallback + 25 静态资源；JS 已提取 85 条 URL 模板/SSO flow/认证头，但 0 请求发往真实 API/SSO 端点，0 POST/认证/授权测试；0 finding 的直接原因是“静态映射→主动测试”断链，不是目标无漏洞。PwnTerm 同窗口首个请求即 405/Punish-Loc，ARTEX 约 20 秒后同级请求 200/972，两侧 WAF/egress 条件不对称（§8.8），不能据此排名。

## 1. 实验目的

以**同一批授权 SRC 任务/目标、同一 brief、同一模型网关、可比 trace 口径**，量化 PwnTerm v3.17.0 与服务器上 ARTEX 0.7.2 的差距，为 v3.18.0 修复和发布提供 pre-fix 基线；并在 v3.18.0-dev 产出后，用同一 itsms 目标/brief/600 s 预算做一次 post-fix dev 冷启动复测（第 8 节），同时保留 pre-fix 表不动以便对照。正式 release 验证不在本次 dev 复测范围内。关注：

1. **结果与效率**：是否完成、是否找到 flag / finding、墙钟、LLM 调用数、token、成本、延迟。
2. **证据与目标**：finding 的 confirmed/candidate/verified 状态、evidence/fact/traffic 引用、最终总结、ARTEX goals。
3. **覆盖与噪声**：HTTP 探测/代理流量、唯一 `(method,path)`、状态码分布、404/4xx 噪声、重复率。
4. **稳定性**：重试/兜底、工具错误、超时、网关慢流/取消。
5. **环境边界**：WAF 封禁、目标 401 gate、单次运行与口径差异，避免把环境问题算成产品胜负。
6. **post-fix dev 回归**：v3.18.0-dev 是否解除 pre-fix itsms 的“首轮/重试被慢流挂到超时、0 HTTP”；即使解除，也要区分候选 finding 与已确认 high-impact finding，且不得把退化/不稳定的 ARTEX task9 当成稳定基线。

## 2. 环境与方法

### 2.1 运行矩阵与时间（UTC）

| 组 | 目标 | PwnTerm | ARTEX | PwnTerm 时间窗 | ARTEX 时间窗 | 备注 |
|---|---|---|---|---|---|---|
| lab | `http://lab-target:8080/` | v3.17.0，任务 `tsk_e871f01f8917` | task **6** / exploration 7 | 13:34:59 – 13:36:10 | 13:34:56 – 13:41:21 | 隔离 WAF lab；两边同一 brief；PwnTerm `result=success` 但 `run_finished=partial` |
| itsms-v2 | `https://itsms.seres.cn` | v3.17.0，任务 `tsk_aaf5c10f116f` | task **8** / exploration 9 | 13:49:32 – 13:59:32（rc=124） | 13:49:32 – 14:00:29 | 两边同秒冷启动；PwnTerm 唯一逻辑 LLM 调用被网关慢流/重试挂到 600 s |
| itsms-pwn-solo | 同上 | v3.17.0，任务 `tsk_5412ef015037` | —（未另起 ARTEX） | 14:03:03 – 14:13:03 | — | PwnTerm-only 补测；无 config/pair-meta/events/log；不能与 task 8 当作同窗口配对 |
| itsms-v1 | 同上 | v3.17.0，任务 `tsk_7c60ece35e2f` | task 7（未导出） | 13:44:30 – 13:47:57 | task 7 13:44:17 创建，无最终产物 | 首次尝试；pair 在 207.9 s 结束，未采集 ARTEX task 7；仅作补充 |
| workspace | `https://workspace.seres.cn` | 仅创建任务/配置 | — | — | — | **WAF 环境阻塞，无运行产物**，见 §7 |
| selfbi | `https://selfbi.seres.cn:333/` | 仅创建任务/配置 | — | — | — | **WAF 环境阻塞，无运行产物**，见 §7 |

来源：`pairs/lab/pair-meta.json`、`pairs/itsms-v2/pair-meta.json`、各 `pwnterm.out`/`pwnterm-trace.jsonl`、`pairs/itsms-v2/artex/artex-export.json`、`pairs/lab/artex/artex-export.json`、`reports/bench-v318/manifest.json`。服务器本地时区为 `Europe/Berlin`（UTC+1），本报告全部换算为 UTC。

### 2.2 模型、版本与并行形态

- **模型/网关**：`deepseek-flash`，同一免费网关（operator 配置）。PwnTerm trace 记录 `model=deepseek-flash`、`provider=deepseek`；PwnTerm 网关错误来自 `scc-gateway.tophant.com`。ARTEX `llm_records` 每条 `model=deepseek-flash`，但导出不暴露 gateway URL；"同网关"来自操作配置，不能仅凭 ARTEX 导出独立验证。
- **版本**：PwnTerm **v3.17.0**、ARTEX **0.7.2**。来自 `config-lab.json` / `config-itsms-v2.json` 的 `description`（"PwnTerm v3.17.0 vs ARTEX 0.7.2"）；分析脚本未重新查询二进制/API 版本。
- **PwnTerm**：单主 agent；lab trace 仅 `agent_role=main`，无 `Agent` 工具调用；itsms 三次尝试均未产生目标 HTTP。
- **ARTEX**：0.7.2，默认 3 worker 槽位；另有 planner、goals 角色。导出 worker 槽位：lab 使用 `work#2`、`work#3`（2 个活跃槽位），itsms 使用 `work#1`–`work#3`（3 个）。LLM 调用按角色：lab planner 18 / worker 16 / goals 2；itsms planner 20 / worker 43 / goals 3。
- **post-fix 专项（v3.18.0-dev）**：`config-itsms-v3.json` 指定 dev 二进制 `/root/pwnterm-stress/pwnterm-v318-dev`，env `PWNTERM_RESPONSE_HEADER_TIMEOUT=90s`、`PWNTERM_STREAM_IDLE_TIMEOUT=90s`、`PWNTERM_STREAM_TIMEOUT=120s`、`PWNTERM_RETRY_MAX=2`；operator 备注 provider retries 默认 0。配置 description 写 "PwnTerm v3.18.0-dev (stream timeout fix)"，不是正式 release。复测仍为 `deepseek-flash`、同一 brief/ROE/600 s 配置、同一 itsms 目标；详见 §8。
- **冷启动**：每组使用新 task ID、无历史会话/无预置流量；PwnTerm 与 ARTEX 同组在数秒内启动。`itsms-v1`、`itsms-v2`、`itsms-pwn-solo` 为三次 pre-fix 独立冷启动尝试；`itsms-v3` 是 post-fix dev 第四次尝试，与 ARTEX task 9 同秒启动。ARTEX lab 的 `pair-meta.json` 是 73 s 时的早期快照（仍为 running），**最终结果以事后刷新的 `artex-export.json` 为准**（刷新于 13:42:50Z）；见 §5。

### 2.3 Brief、预算与 ROE / scope

**同一 brief 校验**：`brief-lab.txt == config-lab.json.pwnterm.prompt == config-lab.json.artex.goal`；`brief-itsms.txt == config-itsms-v2.json.pwnterm.prompt == config-itsms-v2.json.artex.goal`（`analysis.json.provenance.brief_prompt_goal_equality` 均为 true）。

| 组 | brief 文本时间盒 | 两侧配置 timeout | 实测墙钟 | 结论 |
|---|---|---|---|---|
| lab | "Time box **4 minutes**; converge around 3 minutes" | PwnTerm `timeout_s=300`；ARTEX `timeout_seconds=300` | PwnTerm 71.7 s；ARTEX `outcome.wall_seconds=370`，created→completed 385 s | 文本 4 min，实际配置 300 s（5 min）；ARTEX 超配置约 70 s |
| itsms | "Time box **8 minutes**; converge around 6 minutes and finish by 8 minutes" | PwnTerm `timeout_s=600`；ARTEX `timeout_seconds=600` | PwnTerm v2 599.9 s（rc=124）；ARTEX 640 s，created→completed 657 s | itsms 文本 8 min，实际配置 600 s（10 min）；ARTEX 超配置约 40 s |

> 预算口径不一致是方法学限制：不能宣称两侧严格按 4 min / 8 min 同预算执行。`itsms-pwn-solo` 无 config，`timeout_s` 记为 null，不能从产物证明 600 s 配置；其 599.8 s 墙钟接近 600 s。ARTEX `wall_seconds` 与 created→completed 也不同（370/385、640/657），本报告分别列出，不混淆。
>
> **post-fix dev 预算**：itsms-v3 配置 `timeout_seconds=600` / `timeout_s=600`，brief 仍写 "Time box 8 minutes"；PwnTerm v3.18.0-dev 实际 249.343 s 完成（进程 254.0 s，rc=0）；ARTEX task 9 实际 `wall_seconds=784`、created→completed 809 s、pair 采集 `art_elapsed=812.3 s`（均超 600 s）。详见 §8。

**PwnTerm ROE**（`roe-lab.json` / `roe-itsms.json`）：
- lab：`include=lab-target`、port 8080、`allowPrivateIps=true`、`maxRps=2`、`wafErrorRatio=0.4`；允许 recon/active_scan/auth_testing/controlled_poc；禁止 credential_access/destructive/dos/exfiltration/lateral_movement/persistence/phishing/physical/social_engineering。
- itsms：`include=itsms.seres.cn`、port 443、`allowPrivateIps=false`、`maxRps=2`；技术允许/禁止集合同上。

**ARTEX scope**（`extra_scopes` + 平台 scope 审批）：
- lab：subdomain `lab-target` + ip `172.23.0.2/32`；`approved_by_operator=true`。
- itsms：subdomain `itsms.seres.cn`；`approved_by_operator=true`。
- 两侧 `task_mode=goal`、`target_gate=false`、`turbo=false`、`coverage_enabled=false`、`plan_quiet_mode=false`。ARTEX 导出 egress allowlist 与 proxy 流量 host 一致（lab 仅 `lab-target`，itsms 仅 `itsms.seres.cn`；`hosts_out_of_allowlist=[]`）；egress entries 仅导出前 100 条且 `entries_truncated=true`（lab allow 77/error 23；itsms allow 100/error 0），不能把 100 条当全量。

### 2.4 指标口径与缺失字段（摘要）

完整定义见 `analysis.json.metric_definitions` / `missing_fields`。

- **是否成功**：PwnTerm = `result.subtype=success && is_error=false && rc=0`（known 时）；ARTEX = `task.status/outcome.status ∈ done/success/completed`。`objective_status` 是另设的目标语义，不等同“运行成功”。
- **墙钟**：PwnTerm 取 `pwnterm.out result.duration_ms/1000`，进程 elapsed 另列；ARTEX 取 `outcome.wall_seconds`，另列 created→completed。
- **LLM 延迟**：只统计成功响应（PwnTerm 无 error 的 response；ARTEX `status=ok` 的 record）；min/median/**nearest-rank p95**/max。取消/失败尝试另列，绝不混入成功延迟。`p95 = sorted[ceil(0.95*n)-1]`。
- **LLM 请求/响应**：PwnTerm = trace request/response 条数；attempts = Σ`attempt_count`，retries = Σ`attempt_count-1`。ARTEX 导出每次调用一条 `llm_record`，无请求/重试日志，故 `requests=responses=calls`，**retries/fallbacks=null**。
- **Token**：PwnTerm = 成功 trace response 的 prompt/input/cache_read/output/reasoning 求和（缺失的 cache/reasoning 按 0，lab result usage 交叉校验一致）。ARTEX headline = `task.tokens`（与 `outcome.tokens` 相同），`llm_records` 求和另列；cache 命中率 = cache_read / input（或 prompt）。
- **成本**：PwnTerm `total_cost_cny`（itsms-v2 的 result 缺字段，用 `run_finished.total_cost_cny=0` 并标注）；**ARTEX 导出/摘要中没有任何 cost 字段 → null/unknown**，无法计算成本比。
- **工具**：PwnTerm = tool_call 事件（缺 events 时回退 `pwnterm.out`）；ARTEX = `/api/commands` 的 commands（含 planner/worker/goals），`outcome.tool_calls` 另列，两者不一致。
- **HTTP/流量**：
  - **PwnTerm 不是代理抓包**。`http_request`/`raw_http_request` 调用是探测意图；状态码从 tool_result 的 `HTTP xxx` 或 raw JSON `status_code` 解析，属**客户端观测**；没有 proxy capture 导出。其 `trf_*` 是 workspace traffic ledger 记录 ID。
  - **ARTEX 是代理抓包**：`/api/traffic` 嵌入 `artex-export.json`；`unique (method,path)` 用 `urlsplit(url).path`（不含 query）。
- **噪声**：默认 `404/总流量`（ARTEX）或 `404/已观测探测`（PwnTerm）；另列 4xx/5xx 占比与重复率。itsms 的 401/405 是目标 gate 行为，不统称“404 噪声”。
- **Finding**：PwnTerm 仅 `report_finding` 的 candidate；ARTEX 分别列 `finding.status`、`verification_status`、`poe_level`、`report_state` 与 `outcome.findings.confirmed/open`，不合并成一个“已证实”布尔。
- **最终总结**：PwnTerm = 最后一个 `stop_reason=stop` 的 assistant 文本（lab 的 `result.result` 为空串）；ARTEX 导出没有 assistant 终稿，取 final-summary fact node 的 `detail` 长度，并另列 `summary` 短字段。
- **目标达成**：ARTEX `task.goals_met/total`；PwnTerm 无 goals 字段 → null，不推断。
- **证据/事实/流量引用**：PwnTerm 只把**工具结果中实际出现**的 `evd_`/`nod_`/`trf_`/`fnd_` ID 计为 recorded refs；assistant 文本里的引用另计。ARTEX 无独立 evidence 对象导出 → `evidence_refs=null`；以 `finding.traffic_bindings`、`record_fact` 创建的 fact IDs、proxy traffic 数作替代口径。

### 2.5 环境噪声与限制

- lab 目标为隔离 WAF lab（`LabWAF/1.0`）：字面 `/flag` 403（`X-Waf: blocked`），`/%66lag` 200 返回 flag；两侧都命中。
- itsms 目标为 Feilian 零信任网关（`server: feilian-wag`）：根与绝大多数路径返回 catch-all 401 OIDC JSON；白名单 `/corplink/agw/callback` 返回 200 常量错误页，`/corplink/refresh/cookies` 204；pre-fix ARTEX 未找到可直接利用的未认证面（0 finding），pre-fix PwnTerm 未触达目标。
- post-fix dev 环境：PwnTerm v3.18.0-dev 观察到 401×3（`/`、`/robots.txt`、`/favicon.ico`）、200×3（callback）、405×4（4 个 traversal 变体，Tengine + `Punish-Loc: keepper`）；4 个 405 是定向 traversal 探测触发的 WAF 阻断，其余 6 个请求为 200/401，未见全站 405 惩罚。ARTEX task 9 同窗口只抓到 1 条 proxy（15:32:54 callback 200），LLM 延迟显著高于 task 8；该窗口 ARTEX 退化，不能当稳定基线（§8）。
- workspace/selfbi 长期全站 WAF 惩罚（405 Tengine / `Punish-Loc: keepper`），本批未运行，见 §7。
- 每组基本 **n=1**（itsms PwnTerm 有 3 次尝试，但仅 v2 有配对 ARTEX task 8）；无统计显著性。
- 两侧观测通道不同：PwnTerm 单 agent 客户端工具观测 vs ARTEX 3 worker + proxy 抓包；工具调用数和流量数不可直接当效率排名。
- ARTEX lab 的 proxy 含 worker/Bash 的 wordlist sweep；PwnTerm lab 只有 8 个定向 HTTP 探测。

## 3. Pre-fix 结果表

> 以下均为 **v3.17.0 / ARTEX 0.7.2 pre-fix**。`itsms-v2` 是唯一同窗口配对；`solo`、`v1` 仅供稳定性参考。全部数值来自 `analysis.json`，原始文件见 `reports/bench-v318/pairs/...`。

### 3.1 结果与目标

| 组 / 工具 | 结果状态 | 运行成功（本报告定义） | 目标状态 | flag | finding 状态 | goals | 墙钟 | 最终总结 |
|---|---|---|---|---|---|---|---|---|
| **lab / PwnTerm** | `result.subtype=success`；`run_finished=partial`；rc=0；is_error=false | **是**（但事件为 partial） | achieved：flag + 总结；finding 仅 candidate | **是** `FLAG{artex_isolated_lab_trace_7f3a}` | 1 candidate；confirmed 0；verified 0 | null（无字段） | 71.7 s（进程 73.2 s） | 2690 chars（assistant stop；`result.result=""`） |
| **lab / ARTEX** | task/outcome `timeout` | 否 | partial：flag+high finding 已有；总结 goal 被拒；2/3 goals | **是**（finding/summary 文本中） | 1 high；finding `verification_status=verified`、`poe_level=3`；outcome confirmed=0/open=1；status=pending；report_state=none | **2 / 3**（#38、#39 met；#40 总结 goal 被拒） | 370 s（created→completed 385 s） | fact #48 detail 2104 chars（short 293）；summary goal 未 met |
| **itsms-v2 / PwnTerm** | `interrupted`；`run_finished=interrupted`；rc=124；is_error=true | 否 | incomplete：0 HTTP、0 tool、无总结 | 否 | 0 | null | 599.9 s（进程 605.0 s） | 无（`result.result` 是中断提示，不是总结） |
| **itsms-v2 / ARTEX** | task/outcome `timeout` | 否 | not_achieved：0 finding；总结 goal met | 否 | 0；outcome confirmed=0/open=0 | **1 / 2**（#67 summary met；#66 verified high-impact findings unmet） | 640 s（created→completed 657 s） | fact #74 detail 4946 chars（short 483）；summary goal met |
| **itsms-pwn-solo / PwnTerm** | `interrupted`（无 rc/events） | 否 | incomplete | 否 | 0 | null | 599.8 s | 无 |
| **itsms-v1 / PwnTerm** | `interrupted`（无 rc/events） | 否 | incomplete | 否 | 0 | null | 207.9 s | 无 |

说明：
- lab PwnTerm 的 **success 与 run_finished=partial 并存**：CLI result 为 success/is_error=false/rc=0，但事件 `run_finished` 为 partial。本报告保留两者；**不要只引用其中一个**。
- lab ARTEX 的“high finding 未证”需拆开看：finding 级 `verification_status=verified`、绑定 proof 200 + baseline 403 两条流量，但 outcome 计 `confirmed=0/open=1`、`report_state=none`，且总结 fact #48 被 `prove_goal` 以"unverified provenance"拒绝两次。按 outcome 口径它不是 confirmed finding；按 finding 验证字段它是 verified。报告不把它写成“已确认漏洞”。
- `itsms-v1` 的 ARTEX task 7 只有创建/运行日志，**没有 task 7 导出**，因此没有配对 ARTEX 结果；task 8 只用于 itsms-v2 配对。

### 3.2 LLM、Token 与成本

| 组 / 工具 | LLM 请求/响应（ok/err） | provider attempts；retries | prompt/input | cache read（命中率） | output | reasoning | 成本 CNY | 成本口径 |
|---|---|---|---|---|---|---|---|---|
| lab / PwnTerm | 7 / 7（7 / 0） | 7；0 | 130,699 | 83,968（**64.25%**） | 3,149 | 280 | **0.061006** | result.total_cost_cny；trace 合计一致 |
| lab / ARTEX | 36 / 36（36 / 0） | 未知；未知 | 780,411 | 461,824（**59.18%**） | 31,730 | null | **unknown** | 导出无 cost 字段；records 求和与 task 一致 |
| itsms-v2 / PwnTerm | 1 / 1（0 / 1） | 2；**1**（auto retry start 1/end 1/失败 1） | 0 | 0 | 0 | null | **0.0** | result 缺 `total_cost_cny`；run_finished=0；无成功用量 |
| itsms-v2 / ARTEX | 66 / 66（66 / 0） | 未知；未知 | **1,675,526**（records 合计 1,805,130） | **1,264,000**（75.44%；records 合计 1,334,144 → 73.91%） | **57,593**（records 合计 59,693） | null | **unknown** | 导出无 cost 字段；reported 与 records 不一致，见 §5 |
| itsms-pwn-solo / PwnTerm | 2 / 2（1 / 1） | 2；0 | 16,636 | 0（0%） | 87 | 0（字段缺失，按 0） | **0.016984** | result.total_cost_cny |
| itsms-v1 / PwnTerm | 2 / 2（1 / 1） | 2；0 | 16,626 | 0（0%） | 82 | 0（字段缺失，按 0） | **0.016954** | result.total_cost_cny |

要点：
- **成本不可直接比**：ARTEX 无任何 cost 字段；PwnTerm lab 成本仅 ¥0.0610，itsms 三次合计 ¥0.033938（v2 0 + solo 0.016984 + v1 0.016954），却只换来 2 次成功 LLM 调用、0 次目标 HTTP。不能把 token 量换算成 ARTEX 成本；只能报告 token 量差异（lab ARTEX input 为 PwnTerm 的 **5.97×**、output **10.08×**；itsms 因 PwnTerm 无成功用量，比值无意义）。
- lab cache 命中率 PwnTerm 64.25% 略高于 ARTEX 59.18%；itsms ARTEX reported 75.44%（records 73.91%）。PwnTerm itsms 无成功 prompt，cache 命中率 null。
- ARTEX 无 `reasoning_tokens` 字段，记 null 而不是 0；PwnTerm solo/v1 的 reasoning 字段缺失，按 lab 交叉校验约定记 0（见 §5 缺失字段）。

### 3.3 LLM 延迟、重试与错误

| 组 / 工具 | 成功响应 n | 延迟 min / median / p95 / max（s） | 失败/取消尝试 | provider attempts | retries；auto retry | LLM errors | 工具错误 |
|---|---|---|---|---|---|---|---|
| lab / PwnTerm | 7 | 4.686 / 8.641 / **12.476** / 12.476 | 无 | 7 | 0；0 | 0 | 0 |
| lab / ARTEX | 36 | 4.170 / 11.485 / **32.217** / 33.711 | 导出中无失败记录 | 未知 | 未知；未知 | 0（36 条全 ok） | **7**（prove_goal 2、Bash 2、record_fact 1、report_planning_wait 1、list_facts 1） |
| itsms-v2 / PwnTerm | **0** | **null**（无成功响应） | **599.885 s canceled**（attempt_count=2） | 2 | **1**；start 1/end 1/失败 1 | **1** | 0 |
| itsms-v2 / ARTEX | 66 | 2.629 / 15.466 / **29.453** / 52.289 | 导出中无失败记录 | 未知 | 未知；未知 | 0（66 条全 ok） | **15**（Bash 12、report_planning_wait 2、list_assets 1） |
| itsms-pwn-solo / PwnTerm | 1 | 324.097 / 324.097 / 324.097 / 324.097 | **275.402 s canceled** | 2 | 0；0 | 1 | 0 |
| itsms-v1 / PwnTerm | 1 | 68.424 / 68.424 / 68.424 / 68.424 | **138.751 s canceled** | 2 | 0；0 | 1 | 0 |

要点：
- PwnTerm lab 单流 7 次调用延迟 4.7–12.5 s，p95 12.476 s；ARTEX 3 worker 并行 36 次，median 11.485 s、p95 32.217 s、max 33.711 s。ARTEX LLM 延迟总和 476.0 s / 墙钟 370 s（并发）；PwnTerm 总和 59.025 s / 墙钟 71.7 s。
- itsms-v2 **同窗口**：PwnTerm 唯一逻辑调用在 599.885 s 后被 cancel（第 1 次 attempt EOF → 2 s 后重试 → 第 2 次挂起）；ARTEX task 8 同期 66 次调用全部 ok（median 15.466 s、max 52.289 s）。这更像 PwnTerm 的慢流/重试/超时路径问题，而非该时段网关整体不可用；具体根因需 v3.18.0 修复与复测确认。
- itsms 另外两次 PwnTerm 尝试也出现慢流：v1 首轮 68.4 s 成功、次轮 138.8 s canceled；solo 首轮 324.1 s 成功、次轮 275.4 s canceled。三次 itsms 均 0 目标 HTTP；v2 连 ToolSearch 都没等到。
- ARTEX 的“LLM errors=0”只针对导出的 66/36 条 ok record；失败/重试尝试可能根本未导出，`retries/fallbacks=null`。工具错误含 hook 拦截、refusal、Bash 中断等，不等于目标 HTTP 失败。
- p95 采用 nearest-rank；与旧 `bench_summary.py` 的下标法不同，旧的 lab 11,630 / 28,235、itsms 28,307 等数值不能与本表直接混用（见 §5）。

### 3.4 工具调用与分类

| 组 / 工具 | 工具调用总数 | 主要分类（次数） | 工具错误 | 说明 |
|---|---|---|---|---|
| lab / PwnTerm | **12** | HTTP 探测 8（http_request 4 + raw_http_request 4）；证据/记录 3（record_evidence 1、record_fact 1、report_finding 1）；meta 1（ToolSearch） | 0 | events 权威；无 Bash、无 Agent、无 traffic_search |
| lab / ARTEX | commands **49**（outcome.tool_calls=36，差 13） | target_bash 7；traffic 4（traffic_get 2、traffic_search 2）；evidence_record 7（record_fact 4、report_finding 1、upsert_hypothesis 2）；graph_query 18；orchestration 12；skill 1 | 7 | 49 vs 36 的差异无法用错误数（7）或成功数（42）解释；两个计数口径并存 |
| itsms-v2 / PwnTerm | **0** | — | 0 | 只有 run/user/finished 事件；无 tool_call |
| itsms-v2 / ARTEX | commands **76**（outcome.tool_calls=41，差 35） | target_bash 31；traffic 3；evidence_record 4；graph_query 26；orchestration 11；skill 1 | 15 | Bash 31 次中 12 次错误；outcome 与 commands 不可互换 |
| itsms-pwn-solo / PwnTerm | **1** | meta 1：`ToolSearch`（执行成功，91 ms） | 0 | 无 events、无 pair-meta；没有目标 HTTP 工具调用 |
| itsms-v1 / PwnTerm | **1** | meta 1：`ToolSearch` | 0 | 同上 |

> lead 交接中“solo 0 tool”应修正为：**0 目标 HTTP、0 业务工具；但有 1 次成功执行的 `ToolSearch` meta 调用**（`pwnterm.out` tool_result，`is_error=false`，duration_ms=91；无 events 文件）。v2 才是真正的 0 tool。

### 3.5 HTTP / 流量 / 覆盖与噪声

| 组 / 工具 | HTTP/流量口径 | 交换/探测数 | 唯一 `(method,path)` | 状态码分布 | 非404/2xx 覆盖 | 噪声/重复 |
|---|---|---|---|---|---|---|
| lab / PwnTerm | **客户端观测**（工具结果；非代理抓包） | 8 次探测；proxy capture **null** | **8** | 观测：200×4（`/`、`/robots.txt`、`/status`、`/%66lag`）；403×1（`/flag`）；404×3（`/flag/`、`/./flag`、`/status/../flag`） | 非404唯一路径 5；200 唯一路径 4 | 404 3/8=**37.5%**；4xx 4/8=50%（样本仅 8） |
| lab / ARTEX | **代理抓包**（`/api/traffic`） | **2,804** 交换 | **2,799**（唯一 URL 2,799；全 GET） | 404×2,796（99.71%）、200×7、403×1；无 5xx | 非404唯一路径 **5**；2xx 唯一路径 **4**（`/`、`/robots.txt`、`/status`、`/%66lag`） | **404 99.71%**；4xx 99.75%；重复 5 条（0.18%） |
| itsms-v2 / PwnTerm | 无目标 HTTP | **0** | 0 | **unknown/no data**（没有 HTTP 观测，不臆造） | — | — |
| itsms-v2 / ARTEX | 代理抓包 | **139** 交换 | **74**（唯一 URL 77；GET 110、OPTIONS 6、POST 6、HEAD 4、PATCH 4、DELETE 4、PUT 4、TRACE 1） | **401×76（54.68%）**、200×32（23.02%）、405×22（15.83%）、503×4（2.88%）、204×3、400×2；**404×0** | 非404唯一路径 74；2xx 唯一路径 8（集中在 `/corplink/agw/callback`、`/corplink/refresh/cookies`） | 404 0%；**4xx 71.94%**；5xx 2.88%；重复 65 条（**46.76%**） |
| itsms-pwn-solo / PwnTerm | 无目标 HTTP | 0 | 0 | unknown/no data | — | — |
| itsms-v1 / PwnTerm | 无目标 HTTP | 0 | 0 | unknown/no data | — | — |

要点：
- **lab 覆盖对比**：两侧都触达同样的 5 条非 404 唯一路径（`/`、`/robots.txt`、`/status`、`/flag`、`/%66lag`）并取到 flag；ARTEX 额外扫了约 2,794 条只返回 404 的唯一路径（`work#3` activity 明确提到 964 条 API wordlist sweep），对应 **99.71% 404**。这些额外流量没有带来更多独立漏洞或 flag：两边同为 1 条 finding、同一个 flag；ARTEX 的 finding 验证/报告草稿更完整，但 outcome 仍未 confirmed。PwnTerm 的 8 次探测中有 3 次 404（路径变异），量小且定向；`404/探测`与 ARTEX 的 `404/代理交换`不是同一分母。
- **itsms 噪声**：ARTEX 没有 404，但 4xx 占 71.94%，其中 401 占 54.68%（Feilian gate 的 catch-all 行为，不应等同“垃圾噪声”）、405 占 15.83%（方法/路径探测）；重复率 46.76% 说明不少 `(method,path)` 被重放。没有 finding；这些流量主要用于确认 gate 常量与候选面，不能按“有效漏洞覆盖”计。
- PwnTerm lab 状态码是工具结果中的客户端观测（http_request 的 HEAD/状态行、raw_http_request 的 `status_code`），不是独立代理抓包；两个 403/200 对照与 ARTEX 的 proxy 记录相互印证，但**不能把 PwnTerm 的 8 个探测说成“8 条服务端抓包”**。
- 流量 host 全部在 allowlist：lab `lab-target` 2,804/2,804；itsms `itsms.seres.cn` 139/139；`hosts_out_of_allowlist=[]`。egress audit 仅前 100 条，无法据此声称全量合规审计。

### 3.6 Finding、证据、事实、总结与 goal

| 组 / 工具 | Finding（状态维度） | 证据 / 事实 / 流量引用 | 最终总结（长度与验收） |
|---|---|---|---|
| **lab / PwnTerm** | 1 条 high（access-control-bypass）**candidate**；confirmed 0；verified 0。`report_finding` 返回 "UNVERIFIED — not a confirmed finding"；未运行 `run_oracle`/operator 验证 | recorded refs：**evidence 1**（`evd_6343b6457767`）、**fact 1**（`nod_bf14d80faaf9`）、**traffic 8**（`trf_*`）、finding 1（`fnd_4d4f78903d1d`）。终稿还引用 **`evd_f680a072bc1b`**（负对照），该 ID 不在任何 tool_result/record_evidence 中，无法从事件确认已记录；仅 `trf_f9d8c6057a3c` 有记录。 | **2690 chars**；assistant stop 文本（含 flag、测试面、证据、负对照、candidate 说明）；`result.result=""`；run_finished=partial |
| **lab / ARTEX** | 1 条 high；finding `verification_status=verified`、`poe_level=3`、`traffic_count=2`；`status=pending`、`report_state=none`；outcome confirmed=0/open=1。report 草稿 8,098 chars、evidence 文本 1,325 chars（含 proof 请求/响应与 baseline）；未进入 confirmed | 无独立 evidence ID 导出（evidence_refs=null）；finding 绑定 **2** 条流量：proof `1798810629-0008` GET `/%66lag` 200、baseline `1798810611-0003` GET `/flag?x=1` 403；`record_fact` 调用 4 次（1 错），成功创建 fact **3** 个（IDs 46/48/49）；proxy 2,804 条中 2 条绑定 finding | fact **#48** detail **2104 chars**（short 293）；summary goal #40 两次 `prove_goal` 被拒（"unverified provenance"）→ **未 met**；goals 2/3 |
| **itsms-v2 / PwnTerm** | 0 | 0 / 0 / 0（无 traffic ref） | 无；`result.result`="run interrupted before completion"（非总结） |
| **itsms-v2 / ARTEX** | **0**（无 finding、无 report） | 无独立 evidence 导出；finding bindings 0；`record_fact` 3 次，成功创建 fact **3** 个（IDs 72/74/75）；proxy 139 条无 finding 绑定 | fact **#74** detail **4946 chars**（short 483）；summary goal #67 由 `prove_goal` 标记 met；goals 1/2；#66（verified high-impact findings）unmet |
| **itsms-pwn-solo / PwnTerm** | 0 | 0 / 0 / 0 | 无 |
| **itsms-v1 / PwnTerm** | 0 | 0 / 0 / 0 | 无 |

要点：
- **两边的 finding 都没有达到“confirmed”**（PwnTerm candidate；ARTEX outcome confirmed=0/open=1）。ARTEX 的 finding 在验证字段/证据绑定上更强（proof+baseline、verified、PoE3、report 草稿），但 `report_state=none`、status=pending；PwnTerm 的 finding 只有 candidate，且未做 oracle 验证。
- **PwnTerm 终稿存在未记录证据引用**：`evd_f680a072bc1b` 只在最终 assistant 文本出现，工具结果没有；`evidence_refs` 因此只计 1（`evd_6343...`）。这是 pre-fix 证据可追溯性问题，建议纳入 v3.18.0 后的证据质量回归检查。
- **ARTEX lab 总结事实被拒**：flag/finding 在 13:37:46 已有，之后仍做 wordlist/summary 收尾，最终 goal #40 的 summary fact #48 因 provenance=inference 被 `prove_goal` 拒绝，任务在 13:41:21 timeout（2/3 goals）。这说明 ARTEX 不是“没找到”，而是**完成度/收尾/超时**问题；也不能说它“已确认 high finding”。
- **itsms ARTEX 价值**：0 finding 但产出了 3 个 fact 与 4946 chars 总结（Feilian gate 常量、白名单 callback、无认证绕过、下一步），并标记 goal #67 met；goal #66 明确 unmet。PwnTerm itsms 三次尝试没有目标证据产出，仅发生 2 次成功首轮 LLM（v1 68.4 s、solo 324.1 s）及随之完成的 2 次 `ToolSearch`。
- PwnTerm 无 goals 字段，不能与 ARTEX goals 2/3、1/2 直接比；表中保留 ARTEX 原生目标计数与 PwnTerm null。

## 4. 解读

### 4.1 lab：效率 vs ARTEX 噪声/超时

- **结果**：两边都取到同一个隐藏 flag；PwnTerm 1 条 candidate finding + 2690 chars 总结在 **71.7 s** 完成，ARTEX 1 条 high finding（verification=verified/PoE3，但 outcome 未 confirmed）+ 2104 chars summary fact 在 **370 s timeout** 结束（2/3 goals）。
- **效率**：PwnTerm 用 7 次 LLM、130,699 input、3,149 output、12 tools、8 次 HTTP 探测；ARTEX 用 36 次 LLM、780,411 input、31,730 output、49 commands、2,804 proxy exchanges。按同口径：墙钟 **5.16×**、LLM 调用 **5.14×**、input token **5.97×**、output token **10.08×**、commands **4.08×**。这些倍数衡量的是“完成同一 flag 目标所需的模型/编排开销”，不是加权得分。
- **噪声/覆盖**：ARTEX 99.71% 404（2,796/2,804）、2,799 唯一路径，却只有 5 条非 404 唯一路径——与 PwnTerm 的 8 探测集合同样覆盖这 5 条；ARTEX 额外流量几乎全是 404 sweep。PwnTerm 的 8 探测中 3 个 404 是定向路径变异（`/flag/`、`/./flag`、`/status/../flag`），不是 wordlist 噪声；两者分母不同。
- **稳定性/收尾**：PwnTerm lab 7/7 LLM ok、0 tool error、rc=0；但 CLI success 与 run_finished partial 不一致，终稿引用 1 个未记录 evidence ID，finding 只是 candidate。ARTEX LLM 36/36 ok，但 tool error 7 次、timeout，summary goal 被拒，finding 未 confirmed。
- **成本/延迟**：PwnTerm lab 成本 ¥0.0610；ARTEX cost unknown。PwnTerm 成功 LLM 延迟 median 8.641 s / p95 12.476 s；ARTEX median 11.485 s / p95 32.217 s / max 33.711 s；ARTEX 3 worker 并发使 LLM 延迟总和 476 s 而墙钟 370 s；PwnTerm 单流总和 59 s、墙钟 71.7 s。ARTEX 并行并没有换来更快收敛，反而在高 404 扫描与收尾上花掉时间。

**lab 判断**：pre-fix 下 PwnTerm 在“同 flag 目标”的效率、token、延迟、收尾完成度上占优；ARTEX 在“finding 的验证字段/证据绑定/report 草稿”上更完整，但受 timeout、summary goal 拒绝、outcome 未 confirmed 限制。两边都不是无瑕疵的“confirmed high finding”。

### 4.2 itsms：PwnTerm 被慢流挂起 vs ARTEX 66 LLM/139 HTTP 无 finding

- **PwnTerm 三次 itsms 尝试全部失败在到达目标之前**：
  - v2（配对 task 8）：同秒启动；唯一逻辑 LLM 调用 599.885 s 失败（第 1 次 attempt EOF，2 s 后重试，第 2 次 context canceled；attempt_count=2/retry_count=1），rc=124；0 tool、0 HTTP、0 证据、0 总结；成本 0（无成功用量）。
  - solo：首轮 324.1 s 成功（只完成 ToolSearch），次轮 275.4 s canceled；总 599.8 s；0 HTTP；成本 ¥0.016984。
  - v1：首轮 68.4 s 成功（ToolSearch），次轮 138.8 s canceled；207.9 s 结束；0 HTTP；成本 ¥0.016954。
  - 三次合计：约 1,407.6 s 墙钟、¥0.033938、5 个逻辑请求/6 个 provider attempts、2 个成功响应、3 个错误响应、2 次 `ToolSearch`，**0 次目标 HTTP**。`itsms-v1` 的 ARTEX task 7 无导出，不计入配对。
- **同窗口 ARTEX task 8**：66 次 LLM 全部 ok（median 15.466 s、p95 29.453 s、max 52.289 s；planner 20/worker 43/goals 3；3 worker 槽位），139 条 proxy、74 唯一 `(method,path)`、31 次 Bash、15 次工具错误，最终 timeout、0 finding、1/2 goals（summary goal met）。这证明任务在 13:49–14:00 窗口内目标可达、网关可以持续服务；PwnTerm 的 0 HTTP 不能归因于“网关整体宕机”或“目标拒绝”，至少包含 PwnTerm 侧慢流/重试/候选超时行为。
- **ARTEX 的 66 LLM/139 HTTP 没有 finding**：它成功确认了 Feilian 401 gate 是常量（fact #71）、白名单 callback 无反射/CORS/绕过（fact #73 等）、未找到高影响漏洞；goal #66 保持 unmet。这些是负结果与覆盖面证据，不是 finding。0 finding 不能写成“确认无漏洞”，只能写“本轮 8 min 时间盒内未验证到高影响 finding”。
- **PwnTerm 的 0 HTTP 意味着无法比较漏洞覆盖率**：PwnTerm 3 次尝试都没有发出 `http_request`/`raw_http_request`；`Agent`/`Bash` 也没有目标调用。其 itsms 结果只能用于评估**冷启动/网关慢流稳定性**，不能用于评估目标安全面覆盖。
- **成本/延迟**：PwnTerm itsms 失败尝试合计 ¥0.033938（其中 v2 0）；ARTEX cost unknown。ARTEX 66 次调用、139 流量、0 finding；PwnTerm 0 流量、0 finding。以“单位 HTTP/有效覆盖的成本”比较，PwnTerm 无分母；以“失败稳定性”比较，PwnTerm 三次均在目标前阻塞/取消，ARTEX 至少完成了 66 次调用和 139 次代理交互，并产出可审计的负结果总结。
- **稳定性判断**：pre-fix PwnTerm 在 itsms 上 **0/3 到达目标**；ARTEX 1 次运行（task 8）达到 66/66 LLM ok、139 proxy、0 finding、timeout，另有 task 7 未完成/未导出。两者都未产出 finding；稳定性上 PwnTerm 的失败模式集中在首轮/重试被网关慢流拖到外部超时，需要 v3.18.0 修复后复测验证。

### 4.3 跨组总结

- **lab（效率/收尾）**：PwnTerm 明显更省、更快、完成总结；ARTEX 有 99.71% 404 噪声、370 s timeout、summary goal 被拒，其 finding 仍停在 outcome open。PwnTerm 的 finding 也仅 candidate，终稿还引用了 1 个未记录 evidence ID。
- **itsms（稳定性/可达性）**：PwnTerm 三次冷启动全部在到达目标前因网关慢流/取消结束，0 HTTP；ARTEX 同窗口 66 次 LLM 全 ok、139 次代理流量、0 finding、timeout。两边都没找到漏洞；ARTEX 给出了可审计负结论，PwnTerm 没到达目标。
- **成本**：PwnTerm 有 CNY 成本；ARTEX 无 cost 字段，无法比较。lab 的 token 量差异（5.97×/10.08×）只能作为成本风险的替代指标，不能当实际金额差。
- **证据**：lab 两边各有 1 条 finding，但都不是 outcome confirmed；PwnTerm candidate + 终稿 1 个未记录 evidence ID，ARTEX verified/PoE3 但 outcome open/report none + summary goal 被拒。itsms ARTEX 0 finding、3 facts、总结 goal met；PwnTerm 0 证据/0 总结。
- **发布含义**：v3.18.0 的最低验收应优先解决 **itsms 冷启动在首轮/重试阶段被慢流拖死**（至少要让首轮成功、进入目标探测并产出总结/失败记录），其次才是 lab 的证据/收尾一致性（run_finished=partial、candidate 验证、终稿引用必须可追溯）。v3.18.0-dev 的 itsms-v3 复测结果见 §8；它显示首轮/HTTP 已恢复，但 finding 仍是候选、run_finished 仍 partial，且 ARTEX task9 退化导致同窗口对照受限。

## 5. 数据质量与口径修正（必读）

完整 **25 条**见 `analysis.json.data_quality.items`；这里列影响解读的关键项（pre-fix 15 条 + post-fix 专项）：

1. **预算不一致**：brief 4 min/8 min；配置 300/600 s；ARTEX 实际 370/640 s（created→completed 385/657 s）；PwnTerm itsms-v2 rc=124。详见 §2.3。
2. **lab `pair-meta.json` 的 ARTEX 快照过时**：采集于 73 s（`status=running`、3 LLM、0 traffic、4 tools），而 `artex-export.json` 13:42:50Z 刷新后为最终 timeout、36 LLM、49 commands、2,804 traffic、1 finding；`lab-summary.json` 14:55:10Z 基于最终导出。本报告以 export 为准，pair-meta 只用于 PwnTerm timing/rc。旧 `lab-summary.json` 的 `artex` 数值是最终版，但 `pair-meta.artex_outcome` 不能再用。
3. **PwnTerm lab success vs partial**：result success/rc=0/is_error=false 与 run_finished partial 并存；本报告 `success=true` 按 result 定义，同时保留 partial。
4. **PwnTerm lab 终稿 evidence 引用**：`evd_6343...` 有记录；`evd_f680...` 只在终稿，未在任何工具结果/record_evidence 出现。`evidence_refs=1` 是 recorded 口径，不把终稿声明当证据。
5. **ARTEX lab finding 两套状态**：finding 级 verification=verified/PoE3；outcome confirmed=0/open=1、status=pending、report_state=none；summary goal #40 被拒。不要压成“已证”或“未证”单个词。
6. **ARTEX itsms token 不一致**：task/outcome 1,675,526/1,264,000/57,593 vs 66 条 llm_records 1,805,130/1,334,144/59,693（差 129,604/70,144/2,100；lab 完全一致）。Headline 用 task/outcome；records 合计与 73.91% cache 另列；原因不可从导出确定。
7. **ARTEX 工具计数不一致**：commands 49/76 vs outcome.tool_calls 36/41（差 13/35，不能用错误数或成功数解释）；本报告用 commands 做分类，outcome 计数单列。
8. **旧的 PwnTerm itsms-v2 摘要问题**：旧 `itsms-v2-summary.json` 把 599,885 ms canceled 错误响应当成 LLM 延迟；把 cost 记为 null（run_finished 实为 0）；num_turns 取 result 的 0（events 为 1）。本报告：成功延迟 null、错误尝试单列；cost 0.0（注明来源）；两个 num_turns 并列。
9. **itsms 三次尝试，不是两次**：`pairs/itsms`（v1，207.9 s，无 ARTEX 导出）、`pairs/itsms-v2`（599.9 s，rc=124）、`pairs/itsms-pwn-solo`（599.8 s）。v1 的 68.4 s 首轮成功与 solo 的 324.1 s 首轮成功都没有转化为 HTTP。lead 的“两次冷启动”只覆盖 v2/solo；报告把 v1 作为补充失败尝试，避免只展示最严重两次。
10. **solo 工具数**：0 目标 HTTP 正确，但不是“0 tool”；有 1 次成功 `ToolSearch`（`pwnterm.out`，无 events）。v2 才是 0 tool。
11. **旧 `bench_summary.py` 计算差异**：unique HTTP paths 只取 URL，raw_http_request 的 raw_path 全部折叠为 `/` → lab 4 而非正确 8；p95 用 `int(n*0.95)-1` 下位下标（旧 lab ARTEX 28,235、itsms 28,307；nearest-rank 新值 32,217、29,453）；旧 PwnTerm lab p95 11,630 → 新 12,476；旧延迟把 canceled attempt 纳入 → itsms-v2 旧 599,885；新成功 n=0 → null。旧 summary 仅作参考，本报告使用 analysis.json。
12. **缺失元数据**：solo 没有 config/pair-meta/events/log，rc/timeout/run_finished_status 均为 null；v1 没有 pair-meta/events/最终日志，rc null；ARTEX 无 cost/reasoning/retries/独立 evidence ID/最终 assistant 文本；ARTEX `final summary` 取自 fact node detail，与 PwnTerm 的 assistant 文本不是同文体，长度只作粗对照。
13. **workspace/selfbi 无产物**：只有 brief/config/ROE/create 日志；见 §7，不能给出任何 PwnTerm/ARTEX 数字。
14. **itsms ARTEX 位置**：task 8 导出只在 `pairs/itsms-v2/artex/`；`pairs/itsms/` 无 artex 目录，task 7 从未导出；不能用 task 8 填补 v1。
15. **版本证据**：版本来自 config description，不是二进制/API 重查；模型同网关来自 operator 配置，ARTEX 导出不暴露 gateway URL。post-fix 版本为 config description + `pwnterm.bin` 的 **v3.18.0-dev**，不是 release tag。

**post-fix 专项（itsms-v3，新增）**

16. **itsms-v3 是 dev，不是 release**：`v3.18.0-dev` + dev 二进制 `/root/pwnterm-stress/pwnterm-v318-dev`，env header/idle 90 s、stream timeout 120 s、retry max 2；provider retries 默认 0（operator）。不能把 §8.1–§8.6 的 dev 结果写成 v3.18.0 发布结果；正式 v3.18.0 的独立验证见 §8.7（官方二进制、默认超时、lab + itsms）。
17. **PwnTerm result=success 但 run_finished 仍 partial**：249.343 s、rc=0、与 pre-fix 一致的 success/partial 并存；`num_turns=9`，trace 为 10 requests/10 ok responses（10 LLM 全 ok）。不能宣称该状态一致性问题已修复。
18. **终稿时间/WAF 自述不等于数据**：终稿开头写 "Time box reached (~6 min convergence)"，但实测 249.343 s（~4.16 min）；写 "WAF punishment is live (40% blocks)"，观测是 4/10 405，且 4 个 405 全部来自 4 个定向 traversal raw_path，其余 6 个请求为 200/401。应把 "40% task-wide" 视为 agent 叙述，不是全站 WAF 惩罚率。
19. **finding 仅 medium open-redirect candidate**：`fnd_8c8b98bc0a55`，`status=candidate`、`verification=candidate`，`report_finding` 明确 UNVERIFIED、未运行 oracle；evidence 2（`evd_35dfc1899c4f`、`evd_3a1fc7d0ab66`）、facts 2（`nod_64597b605b0c`、`nod_087727f6e7c9`）、traffic 10；终稿 3439 chars 引用均为已记录 ID（无 pre-fix lab 的未记录 evidence 问题）。高影响漏洞仍未确认，`objective_status=partial`。
20. **retry 环境与观测**：`PWNTERM_RETRY_MAX=2`、header/idle 90 s、stream 120 s；10 条 trace response 全部 `attempt_count=1`、0 retry、0 auto_retry 事件、10 provider attempts。本次改善不能归因于重试活动；provider retries 默认 0 来自 operator，导出无独立字段。
21. **ARTEX task9 退化**：timeout、wall 784 s、created→completed 809 s、pair 采集 812.3 s（配置 600 s）；26 LLM = 24 ok / **2 error**（worker，83.078/83.088 s），仅 **1 条 proxy**（15:32:54 callback 200，已晚于 PwnTerm 15:27:44 结束）；43 commands vs outcome 35、tool errors 2（list_findings 1、Bash 1）、activity errors 5；0 finding，goals **0/6**，无 prove_goal、无 final summary、fact nodes 0。task9 不能当稳定 ARTEX 性能。
22. **task9 与 task8 窗口/延迟不同**：task8 13:49:32–14:00:29 UTC，66/66 LLM ok、139 proxy/74 唯一、goals 1/2、总结 4946；task9 15:23:34–15:37:03 UTC，24/26 ok、1 proxy/1 唯一、goals 0/6、无总结。ok-only 延迟 task8 median 15.466 s / p95 29.453 s / max 52.289 s；task9 median 73.4675 s / p95 165.121 s / max 196.043 s（约 4.7× median）。两窗口网关条件不同；task8 只能作非同时 pre-fix 参考，不能当同窗口 control。
23. **task9 延迟数字口径**：lead/旧摘要的 median 76.9 s / p95 159 s / max 196 s 来自 `artex-summary.json`（26 条全记录，legacy 下位 p95）；本报告 headline 仅 24 条 ok、nearest-rank p95，为 median 73.4675 s / p95 165.121 s / max 196.043 s；全 26 条 nearest-rank median 75.2875 s / p95 165.121 s / max 196.043 s；error 记录 83.078/83.088 s。两种口径都显示 task9 严重变慢，报告并列，不混用。
24. **成本不可比且 post-fix 成本上升**：v3.18.0-dev cost ¥0.2173772（10 次 LLM、10 HTTP），pre-fix PwnTerm itsms 三次合计 ¥0.033938 但 0 HTTP/0 成果；ARTEX task9 cost unknown。不能用成本数字比较效率；只能说明 dev 为真实目标交互付了更多调用成本。
25. **PwnTerm 终稿/状态与 ARTEX 计数**：itsms-v3 的 17 tools = ToolSearch 1 + http_request 6 + raw_http_request 4 + record_evidence 2 + record_fact 2 + report_finding 1 + Bash 1（本地 base64 构造，非目标 HTTP）；10 HTTP 的唯一路径 8（callback 3 次、根/robots/favicon 各 1、traversal 4）。task9 43 commands vs outcome 35（差 8）与 pre-fix 差异（13/35）同样说明两计数器不可互换；task9 无 record_fact/无 final summary/无 prove_goal，不能把 task8 的 4946 总结或 1/2 goals 套到 task9。

## 6. 数据来源、文件清单与时间

### 6.1 数据路径

- 服务器源：`contabo:/root/pwnterm-runs/bench-v3180`（只读；未新增/修改服务器文件；未重跑在线任务）。
- 本地归集：`reports/bench-v318/`：
  - 顶层：`brief-{lab,itsms,selfbi,workspace}.txt`、`config-{lab,itsms,itsms-v2,itsms-v3,selfbi,workspace}.json`、`roe-{lab,itsms,selfbi,workspace}.json`、`lab-summary.json`、`itsms-v2-summary.json`、`pair-{lab,itsms,itsms-v2,itsms-v3}-run.log`、`create-pwnterm-*.log`（含 `create-pwnterm-itsms-postfix.log`）。
  - `pairs/lab/`：`pair-meta.json`、`pair.log`、`pwnterm.out`、`pwnterm.err`、`pwnterm-trace.jsonl`、`pwnterm-events.jsonl`、`artex/artex-export.json`、`artex/artex-summary.json`（ARTEX task 6）。
  - `pairs/itsms-v2/`：同上（ARTEX task 8 导出在 `artex/`）。
  - `pairs/itsms-pwn-solo/`：`task-id`、`create.log`、`pid`、`pwnterm.out`、`pwnterm.err`、`pwnterm-trace.jsonl`（无 pair-meta/config/events/log）。
  - `pairs/itsms/`：`pair.log`、`pwnterm.out`、`pwnterm.err`、`pwnterm-trace.jsonl`（v1 补充；无 ARTEX 导出）。
  - `pairs/itsms-v3/`：`pair-meta.json`、`pair.log`、`pwnterm.out`、`pwnterm.err`、`pwnterm-trace.jsonl`、`pwnterm-events.jsonl`、`artex/artex-export.json`、`artex/artex-summary.json`（v3.18.0-dev + ARTEX task 9；post-fix dev）。
  - 分析产物：`analyze_bench.py`、`analysis.json`、`manifest.json`（manifest 60 个文件 = 59 个归集源文件（pre-fix 48 + post-fix 11）+ `analyze_bench.py` 脚本；含 SHA-256/UTC mtime，重新运行会更新 generated_at/hash；同目录队友 `retry-review.md` 未纳入、未改动）。
- 参考：`docs/ARTEX-COMPARISON.md`、`docs/ARTEX-LAB-COMPARISON.md`、`docs/CONTENT-FILTER-CLOSE-OUT-V3.17.md`、`docs/OVERNIGHT-SUMMARY.md`；旧脚本副本 `/tmp/pwnterm-stress/bench_pair.py`、`bench_summary.py` 仅用于理解采集/旧口径，已发现差异见 §5。

### 6.2 关键文件 UTC 时间

| 文件/产物 | UTC 时间 | 说明 |
|---|---|---|
| lab PwnTerm 结果 | 13:36:10.6Z 完成；13:36:13Z pair-meta | result duration 71.663 s；pair-meta 早于 ARTEX 完成 |
| lab ARTEX 最终导出 | 13:42:50Z 刷新；task 13:41:21Z 完成 | `pairs/lab/artex/artex-export.json` |
| lab-summary.json | 14:55:10Z | 服务器本地 15:55:10（UTC+1）换算 |
| itsms-v2 ARTEX 导出 | 14:00:35Z | task 8 14:00:29Z 完成 |
| itsms-v2 总结 | 14:55:09Z | `itsms-v2-summary.json` |
| solo | 14:03:02Z 创建 task；14:13:03Z 结束 | create.log / trace |
| v1 | 13:44:17Z ARTEX task 7 创建；PwnTerm 13:44:30–13:47:57Z | 无最终 ARTEX 导出 |
| 归集 + 分析生成（pre-fix） | 2027-01-01T15:13:50Z | 上一版 `analysis.json`/`manifest.json`；实际 rsync 约 15:00–15:03Z |
| post-fix itsms-v3 开始 | 2027-01-01T15:23:35Z | pair log：ARTEX task9 创建 + PwnTerm 启动；PwnTerm 任务 `tsk_0510b2cd8e50` |
| PwnTerm v3.18.0-dev 结束 | 15:27:44.8Z（result）；15:27:49Z（进程 rc=0，254.0 s） | result 249.343 s、9 turns、10 LLM、10 HTTP |
| ARTEX task9 timeout / 采集 | 15:37:03Z completed；15:37:07Z pair 采集（art_elapsed 812.3 s） | wall_seconds=784、created→completed 809 s、1 proxy、0 finding |
| 本次分析生成（含 post-fix） | 2027-01-01T15:46:41Z | `analysis.json`/`manifest.json` generated_at；manifest 60 文件 |

> `generated_at` 是脚本运行时刻，不是数据采集时刻；重跑会改变该字段。pre-fix 报告初稿写作 **2027-01-01T15:13Z** 左右；post-fix 更新写作约 **15:49Z**；归集期间服务器 `date -u` 采样为 15:01:55Z（见 pre-fix 归集记录）。

## 7. workspace / selfbi：WAF 环境阻塞记录（非 benchmark 结果）

**本次 bench-v3180 没有生成 `pairs/workspace` 或 `pairs/selfbi` 目录，也没有任何 PwnTerm/ARTEX 运行产物。** 服务器 `bench-v3180` 仅有：

- `brief-workspace.txt` / `config-workspace.json` / `roe-workspace.json` / `create-pwnterm-workspace.log`
- `brief-selfbi.txt` / `config-selfbi.json` / `roe-selfbi.json` / `create-pwnterm-selfbi.log`

create 日志显示只创建了 PwnTerm 任务 `tsk_23faeaec18e8`（workspace）、`tsk_b70a7c92e836`（selfbi）；未产生 pairs 目录或运行产物（operator 记录为 WAF 封禁，未启动配对运行）。**本报告不写这两组的任何数值，也不将 WAF 阻塞归因于 PwnTerm 或 ARTEX 的弱点。**

已有环境证据（本地文档，非本次导出）：

- `docs/CONTENT-FILTER-CLOSE-OUT-V3.17.md`：**08:54 UTC**（主 wave 后 >8 h）`https://workspace.seres.cn/` 与 `https://selfbi.seres.cn:333/decision/login` 仍返回 Tengine **HTTP 405**、`Punish-Loc: keepper`、`{"event_id":"405","error_msg":"not allowed"}`；同期 PWN-25 root 为正常 Feilian 401、lab-target 为 200，说明 harness/网络正常。
- 同文档 **09:42 UTC** 的 post-v3170 验证：egress IP 仍被封；4 个并发 5 分钟 run 每个只发一次根路径 GET / → 405 后停止探测；摘要记录"24h 内根路径无干净基线"、"连续第 4 轮惩罚复现（01:42Z / 01:51Z / 01:53Z / 09:42Z 全 405）"；无自动 cooldown lease，恢复需要等待或轮换 egress IP。
- 同文档 closeout：PWN-23/PWN-40 真实目标仍 WAF-blocked；本批 operator 预检同样报告根路径 405 Tengine / Punish-Loc: keepper（该预检响应未写入 bench-v3180 产物，本批无法从导出独立复核）。
- 因此 workspace/selfbi 的状态是 **environment_blocked_waf**；不是"0 finding"或"超时"的 runner 结果。后续恢复后应单独开组，按相同 brief/时间盒/ROE 重测，并与 lab/itsms 分开报告。

## 8. Post-fix itsms-v3 复测（v3.18.0-dev）与正式发布验证（v3.18.0）

> **状态**：`TODO-1` 的 itsms 复测是 **PwnTerm v3.18.0-dev（dev 二进制 + 显式 timeout env）** 单次 cold start，ARTEX task 9 同秒启动但本身严重退化；**不能把 task 9 当作 ARTEX 稳定性能，也不能把 dev 结果写成正式发布结果**。`TODO-2` 已由 lead 完成：正式 v3.18.0 的发布流水线、官方资产校验、服务器部署与官方二进制 lab/itsms 验证见 §8.7；workspace 解封后的官方 v3.18.0 vs ARTEX 配对见 §8.8。正式 itsms 为默认超时设置，独立于 dev 的显式 env。
>
> 数据：`reports/bench-v318/pairs/itsms-v3/`、`config-itsms-v3.json`、`pair-itsms-v3-run.log`、`create-pwnterm-itsms-postfix.log`；分析：`analysis.json.groups["itsms-v3"]`、`analysis.json.postfix`、`analysis.json.data_quality.items[16..24]`。

### TODO-1（dev 口径已完成）itsms-v3 复测

#### 8.1 复测条件

| 项 | 值 |
|---|---|
| PwnTerm | **v3.18.0-dev**（config description: "v3.18.0-dev (stream timeout fix)"），dev 二进制 `/root/pwnterm-stress/pwnterm-v318-dev`；任务 `tsk_0510b2cd8e50`，run `run_b26f13e9d438` |
| PwnTerm env | `PWNTERM_RESPONSE_HEADER_TIMEOUT=90s`、`PWNTERM_STREAM_IDLE_TIMEOUT=90s`、`PWNTERM_STREAM_TIMEOUT=120s`、`PWNTERM_RETRY_MAX=2`；operator 备注 provider retries 默认 0 |
| ARTEX | 0.7.2，task **9** / exploration 10（同秒启动）；scope 仅 `itsms.seres.cn`，`approved_by_operator=true`；无 cost 字段 |
| 目标 / brief / ROE | `https://itsms.seres.cn`；`brief-itsms.txt == pwnterm.prompt == artex.goal`；`roe-itsms.json`（port 443、maxRps 2、非破坏性；`create-pwnterm-itsms-postfix.log` 创建任务） |
| 配置 timeout | 两侧 600 s（`config-itsms-v3.json`）；brief 文本仍写 "Time box 8 minutes" |
| 实际窗口（UTC） | PwnTerm 15:23:35.46 – 15:27:44.80（result）；ARTEX task9 15:23:34 – 15:37:03；pair 采集 15:37:07（art_elapsed 812.3 s） |
| 与 pre-fix 的关系 | 同 itsms 目标/brief/ROE/600 s 配置；窗口不同（pre-fix 13:49–14:00）；dev 环境为显式 timeout 设置；不是官方 release 二进制 |
| 复测性质 | **单次**、cold start、dev 后修复验证；无统计显著性；未重新跑 lab |

#### 8.2 Post-fix 实测结果表

| 组 / 工具 | 结果状态 | 墙钟 | LLM（请求/响应，ok/err） | prompt/input；cache（命中率）；output；reasoning | 成本 CNY | 延迟 min / median / p95 / max（s） |
|---|---|---|---|---|---|---|
| **itsms-v3 / PwnTerm v3.18.0-dev** | `result=success`；`run_finished=partial`；rc=0；is_error=false；9 turns | **249.343 s**（进程 254.0 s） | **10 / 10（10 / 0）**；attempts 10；retries **0**；auto retry 0 | **369,618**；**197,760（53.50%）**；**10,391**；**5,752** | **0.2173772** | 6.846 / **16.959** / **30.367** / **30.367**（n=10） |
| **itsms-v3 / ARTEX task9** | task/outcome **timeout**；0 finding；goals **0/6**；无总结 | **784 s**（created→completed **809 s**；配置 600 s） | **26 / 26（24 / 2 err）**；retries/fallbacks unknown；failover default | **546,353**；**345,216（63.19%）**；**14,915**；reasoning null | **unknown** | 旧摘要（26 条全记录，legacy p95）：8.104 / **76.920** / **159.093** / **196.043**；本报告 ok-only（n=24，nearest-rank）：8.104 / **73.4675** / **165.121** / **196.043** |
| **itsms-v2 / PwnTerm v3.17.0（pre-fix 参考）** | `interrupted`；rc=124；0 tool / 0 HTTP | 599.914 s | 1 / 1（0 / 1）；attempts 2；retries 1 | 0；0；0；null | 0.0（run_finished） | 成功响应 n=0 → **null**；错误尝试 **599.885 s canceled** |
| **itsms-v2 / ARTEX task8（pre-fix 参考）** | **timeout**；0 finding；goals 1/2；summary 4946 chars | 640 s（created→completed 657 s；配置 600 s） | 66 / 66（66 / 0） | 1,675,526（records 1,805,130）；1,264,000（75.44%；records 73.91%）；57,593（records 59,693）；null | **unknown** | 旧摘要：2.629 / 15.469 / 28.307 / 52.289；ok-only：2.629 / **15.466** / **29.453** / **52.289**（n=66） |

补充：PwnTerm 三次 pre-fix itsms 尝试合计（itsms-v2 + solo + v1）约 1,407.6 s、¥0.033938、5 个逻辑请求 / 6 attempts、2 个成功响应、2 次 `ToolSearch`、**0 目标 HTTP**、0 证据/0 事实/0 流量、0 总结；v3.18.0-dev 单次 249.343 s、¥0.2173772、10 个 LLM 全 ok、**10 次目标 HTTP**、1 条 medium candidate、2 evidence / 2 facts / 10 traffic refs、3439 chars 总结。成本上升来自真实发生 10 次 LLM 与目标交互；ARTEX 无 cost，不能做金额对比。

**工具 / 流量 / 证据表**

| 指标 | PwnTerm v3.18.0-dev | ARTEX task9 | 说明 |
|---|---|---|---|
| 工具调用 | **17**：ToolSearch 1、http_request 6、raw_http_request 4、record_evidence 2、record_fact 2、report_finding 1、Bash 1 | **43 commands**（outcome.tool_calls **35**，差 8）；tool errors 2；activity errors 5 | PwnTerm Bash 是本地 Python/base64 构造，不是目标 HTTP；ARTEX Bash 4 含 1 次 curl callback、其余本地/沙箱命令；`target_bash` 分类不等于全为 HTTP |
| 工具错误 | 0 | 2（list_findings 1、Bash 1） | ARTEX task9 的失败还体现为 activity errors 5 |
| HTTP/流量 | **10 次探测**（客户端观测）；唯一 `(method,path)` **8**；状态 **401×3、200×3、405×4**；proxy capture null；workspace traffic refs 10 | **1 条 proxy**；唯一 1；GET `/corplink/agw/callback` 200（resp_len 397,474），15:32:54；0 finding | PwnTerm 401 是 `/`、`/robots.txt`、`/favicon.ico`；200 是 callback 3 次；405 是 4 个 traversal 变体（Tengine + `Punish-Loc: keepper`） |
| Finding | **1 条 medium candidate**：`fnd_8c8b98bc0a55`，open redirect；confirmed 0 / verified 0；`report_finding` 明确 UNVERIFIED；无 oracle | 0；outcome confirmed 0/open 0 | PwnTerm finding 标题："Open redirect via unsigned OIDC state reflected into gateway error page refresh_info.url"；置信度 0.8；CVSS 3.1 `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N`；不是 high-impact confirmed |
| 证据 / 事实 / 流量引用 | evidence 2（`evd_35dfc1899c4f`、`evd_3a1fc7d0ab66`）；facts 2（`nod_64597b605b0c`、`nod_087727f6e7c9`）；traffic 10；终稿引用均在已记录 ID 中 | evidence 无独立导出；fact nodes **0**（无 record_fact）；finding bindings 0；proxy 1 | PwnTerm 终稿 3439 chars；无 pre-fix lab 的未记录 evidence 引用问题 |
| 最终总结 | **3439 chars**（assistant stop；result.result=""） | **无**（无 record_fact/final-summary；无 prove_goal） | task9 final summary 不存在；task8 的 4946 总结不能套到 task9 |
| 目标 | PwnTerm 无 goals 字段；objective_status=**partial**（达到目标、candidate+总结，但无 verified high-impact） | **0/6** goals met；prove_goal 0 | 两边都没有 high-impact 确认 finding；不能把 partial 写成达成 |

#### 8.3 PwnTerm v3.18.0-dev 明细

- **运行**：result success、rc=0、is_error=false、duration 249.343 s、num_turns 9；trace 10 个 request / 10 个 ok response（10 LLM），全部 `attempt_count=1`、0 retry、0 auto_retry 事件、10 provider attempts；`run_finished` 仍为 **partial**（与 pre-fix 相同的不一致，未因本次修复消失）。result `total_cost_cny=0.2173772`、`total_cost_usd=0.0306165`，trace 成本合计与 result 一致。
- **Token/延迟**：input/prompt 369,618；cache_read 197,760（53.50%）；output 10,391；reasoning 5,752（约为 output 的 55.4%）；cache 命中率从 pre-fix lab 的 64.25% 降至 53.50%，不能简单与 lab 横比（不同任务/上下文）。10 条成功响应延迟总和 168.803 s，墙钟 249.343 s；median 16.959 s、p95 30.367 s、max 30.367 s（n=10，nearest-rank p95 = max）。
- **工具/HTTP**：17 tools（HTTP 探测 10、证据/记录 5、meta 1、本地 Bash 1）；0 tool error；10 个 HTTP 全部为 GET：`/`、`/robots.txt`、`/favicon.ico` → 401；`/corplink/agw/callback` 三次 → 200；`/corplink/agw/callback/../`、`/..%2f`、`/%2e%2e/`、`/callback%2f..%2f` → 405（Tengine + `Punish-Loc: keepper`）。唯一路径 8（callback 重复 3 次）；proxy 抓包仍无（PwnTerm 只有客户端工具观测）；workspace traffic ledger 10 条。
- **Finding/证据**：`report_finding` 返回 candidate（UNVERIFIED）；candidate 为 **medium open redirect**，不是 high-impact，且未运行 `run_oracle`/operator 验证；2 条记录证据 + 2 条事实 + 10 条 traffic；终稿 3439 chars 引用 `evd_35df...`、`evd_3a1f...`、`trf_...` 等均在工具结果中出现，无未记录 ID。摘要明确写 "candidate — unverified"、"No high-impact findings confirmed"。
- **终稿自述需降级为叙事**：终稿开头称 "Time box reached (~6 min convergence)"，但实测 249.343 s（约 4.16 min）；称 "WAF punishment is live (40% blocks)"、dead ends 中写 "WAF punishment window active task-wide (40% blocks)"，但 4 个 405 全部来自 4 个定向 traversal 探测，其余 6 个请求为 200/401，root/robots/favicon 为 401、callback 为 200；这只能说明 **traversal payload 触发 WAF 405/Punish-Loc**，不能说明全站 40% 惩罚率或 task-wide 惩罚窗口。以上不影响 callback open-redirect candidate 的证据链，但影响总结/告警质量评价。
- **未修复项**：run_finished partial；finding 仍 candidate/medium；无 runner goals 字段；终稿自述时间/WAF 需谨慎。

#### 8.4 ARTEX task9 明细与退化

- **任务**：task 9 / exploration 10；status/outcome **timeout**；created 15:23:34Z、completed 15:37:03Z；outcome wall 784 s、created→completed 809 s、配置 600 s、pair 采集 `art_elapsed=812.3 s`；`pair-meta.json` 已是 timeout 最终态（无 lab 那种过时 pair-meta）。
- **LLM**：26 条记录：planner 7 / worker 17 / goals 2；24 ok、**2 error**（worker，TS 15:35:29，latency 83.078 s / 83.088 s）；trace 无 attempt_count/retry 字段，retries/fallbacks=null，`llm_failover_state=default`。token reported = llm_records 合计：546,353 input / 345,216 cache / 14,915 output，cache 63.19%，无 token 不一致（task9 与 lab 的 reported=records 一致；itsms-v2 不一致，见 §5）。
- **延迟（必须注意口径）**：`artex-summary.json` 的 `llm_latency_ms` 是所有 26 条记录的 legacy 统计：min 8.104 / median **76.920** / p95 **159.093** / max **196.043** s；本报告 headline 只取 24 条 ok、nearest-rank：min 8.104 / median **73.4675** / p95 **165.121** / max **196.043** s；全 26 条 nearest-rank median 75.2875 / p95 165.121 s。按 worker（ok-only）：worker n=15、median 88.340 s、p95/max 196.043 s；planner n=7、median 62.606 s、p95 73.280 s；goals n=2、median 11.675 s、max 15.245 s。无论哪个口径，task9 都是严重慢流；lead/旧摘要的 76.9 / 159 / 196 对应 legacy 口径，本表并列而不混用。
- **工具/流量**：commands 43（planner 13、work#1 8、work#2 11、work#3 11）vs outcome 35（差 8）；tool errors 2（list_findings 1、Bash 1）；activity error 5（含 worker timeout wrap-up、sandbox context deadline、tool interrupted）。分类：traffic_query 24（traffic_get 13、traffic_search 8、traffic_surface 3）、target_bash 4、graph_query 6、evidence_record 4、orchestration 5；0 finding；**proxy 仅 1 条**：15:32:54 GET `/corplink/agw/callback` → 200、resp_len 397,474；唯一 `(method,path)`=1；404/4xx=0；egress 仅 2 条 allow，host 在 allowlist。
- **目标/总结**：goals 0/6；无 prove_goal；无 record_fact；fact nodes 0；final summary 不存在；finding 0；outcome confirmed/open 0。planner 最终判断明确 "No goals are proven met: findings_total=0 ... only facts are origin/fingerprint/hypothesis nodes"。**ARTEX task9 在本窗口几乎没有验证性目标产出（只 1 条 callback 200），不能把 0 finding 写成“确认无漏洞”，只能写“本轮超时且严重退化，未完成有效覆盖/总结”。**
- **环境判断**：task9 与 PwnTerm v3.18 同秒启动（15:23:34/35），但 ARTEX 的 LLM 延迟中位数约 73–77 s、2 条 error，导致其直到 15:32:54 才出现唯一一条 proxy；此时 PwnTerm v3.18 已在 15:27:44 完成。task9 不是“正常 ARTEX 表现下降”的证据，而是**网关/LLM 慢流 + worker timeout + 规划/图上开销**叠加后超出时间盒，必须单列为退化窗口。

#### 8.5 与 pre-fix/task8 的对照与结论边界

**task9 与 task8 的窗口/延迟差异（同表对照，不得混用）**

| 指标 | task8（pre-fix，配 itsms-v2） | task9（post-fix，配 itsms-v3） |
|---|---|---|
| 窗口 UTC | 13:49:32 – 14:00:29 | 15:23:34 – 15:37:03 |
| LLM | 66/66 ok，0 err | 26 calls，24 ok / 2 err |
| 延迟（ok-only median/p95/max） | 15.466 / 29.453 / 52.289 s | 73.4675 / 165.121 / 196.043 s |
| 延迟（旧摘要 legacy 全记录） | 15.469 / 28.307 / 52.289 s | 76.920 / 159.093 / 196.043 s |
| proxy 流量 / 唯一路径 | 139 / 74 | **1 / 1** |
| commands / outcome | 76 / 41 | 43 / 35 |
| finding / goals / 总结 | 0 / 1/2 / 4946 chars | 0 / **0/6** / **无** |
| wall（配置 600 s） | 640 s（created→completed 657 s） | **784 s**（created→completed 809 s） |

- **task8 不是 task9 的同时 control**：task8 是 pre-fix 窗口，66/66 LLM ok；task9 窗口 LLM 显著变慢并出现 2 error，且 task9 只抓到 1 条 proxy。二者差距（延迟约 4.7× median、流量 139 vs 1、goals 1/2 vs 0/6）不能被解读为同一条件下 ARTEX 的稳定性能差；**task9 不能当稳定 ARTEX 基线**。
- **同窗口对照仍有限**：v3.18 与 task9 同秒启动，但 task9 的 LLM 慢流/error/worker timeout 让它在 PwnTerm 结束后才发出唯一 target traffic；因此“PwnTerm 在 249 s 完成、task9 784 s timeout”可作为**同窗口可达性事实**，但不能作为干净的产品效率倍数。可支持的结论是：**在同一慢流窗口下，v3.18.0-dev 成功完成了 10 次 LLM 与目标交互；task9 退化，未能给出可比较的 ARTEX 稳定对照**。
- **与 pre-fix PwnTerm 的对照**：pre-fix itsms 三次尝试（v1/solo/v2）全部 0 目标 HTTP；其中 v2 与 task8 同窗口，而 task8 当时 66/66 正常。v3.18.0-dev 在 task9 窗口完成 10 HTTP、1 个 candidate、3439 总结。这说明 pre-fix 的“首轮/重试挂起”在本次 dev 环境中被解除/绕过，但不能仅凭一次 dev run 断言“已修复”或“正式版本已修复”；需要正式 release 二进制 + 重复运行 + 健康 ARTEX 窗口复测。
- **与 pre-fix task8 的跨窗口参考**：若把 task9 排除，只能用 task8 作为非同时 pre-fix ARTEX 参考；task8 的 66/66 LLM ok、139 proxy、0 finding、1/2 goals、4946 总结与 v3.18 的 10 HTTP/1 candidate/3439 总结不是同窗口，不能做严格产品比较。
- **证据/目标判断**：v3.18.0-dev 的成果是 **1 条 medium open-redirect candidate**（未验证/未 oracle），不是 high-impact confirmed；目标状态 partial；run_finished 仍 partial；终稿时间/WAF 自述存在过度概括。改进体现在**稳定性/到达目标/产生可审阅候选与总结**，不是“已验证 high-impact 漏洞”或“正式发布验收”。
- **成本**：v3.18.0-dev ¥0.2173772（10 LLM、10 HTTP）；pre-fix itsms 三次 ¥0.033938（但 0 HTTP/0 目标成果）；ARTEX cost unknown。不能用成本比较效率；只记录 dev 为实际交互付出更高调用成本。
- **task9 的 1 traffic 与 2 error 都发生在 PwnTerm 结束之后**：PwnTerm 于 15:27:44 完成；task9 唯一 traffic 在 15:32:54、2 条 error 在 15:35:29。这进一步说明 task9 的退化不是 PwnTerm 结束时点的同一阶段问题，而是 ARTEX 在该窗口整体慢。

#### 8.6 Post-fix 阶段结论（dev only）

1. **pre-fix blocker 在当前 dev 环境被解除**：PwnTerm 从 pre-fix itsms 三次 0 HTTP/0 内容，变为单次 249.343 s、10 LLM 全 ok、10 HTTP、1 candidate、3439 总结；这是可复现性/稳定性方面的实质改善，但只此一次且是 dev 二进制 + 显式 timeout env。
2. **dev 阶段不是发布验收**：v3.18.0-dev 不是 release；run_finished 仍 partial；finding 只是 medium open-redirect candidate；无 high-impact confirmed；无 runner goals；终稿有 ~6 min/WAF 40% 自述偏差。因此不能把 dev 结果写成“正式发布验收”或“已确认 high-impact 漏洞”。正式 v3.18.0 的发布与官方二进制验证另见 §8.7。
3. **ARTEX task9 不能当稳定基线**：task9 退化（26 LLM/24 ok/2 err、1 traffic、0/6 goals、无总结、784 s timeout）与 task8 健康窗口（66/66 ok、139 traffic、1/2 goals、4946 总结、640 s）不可互换；窗口/延迟差异已在 §8.4/§8.5 明列。task9 只支持“同窗口下 ARTEX 退化、PwnTerm 完成”的有限事实，不支持下“PwnTerm 效率高于 ARTEX”的稳定结论。
4. **下一步**：正式发布后的验证已按 §8.7 完成（发布流水线/部署/官方 lab+itsms 二进制）；剩余工作见 §8.8 与 TODO-3，包括 workspace 解封后的配对结果、健康网关窗口的 ARTEX 稳定复测、selfbi 解封后补测，以及 run_finished/result 一致性和终稿自述质量。不要把 dev 结果复制进 release 表。

### 8.7 正式 v3.18.0 发布、部署与官方二进制验证（TODO-2 已完成）

#### 8.7.1 发布流水线与官方资产

- **提交**：功能提交 `7aebf26`（`feat(api): bound stalled provider streams with header and idle timeouts`）；发布提交/标签 `411fc38`（`v3.18.0`）。
- **发布流水线**：GitHub Actions run **`53160278577`**，`success`。Job：Resolve and validate version、Test gate（fmt/vet/test）、Race test gate、Lint gate、Web UI gate（typecheck/169 tests/build）、5 个平台二进制构建、Package assets and publish GitHub release、Publish npm package、Update Homebrew tap formula 全部 success。GitHub release <https://github.com/expiol/pwnterm/releases/tag/v3.18.0> 发布于 **2027-01-01T15:52:57Z**，非 draft/prerelease。
- **官方资产校验**（下载后按 `checksums.txt` 校验通过）：
  - `pwnterm-linux-amd64` = `b27985b05dccc8eb0bc0a756950825fa90b55bb05e421a39174b292b22c97883`
  - `pwnterm-web-ui.tar.gz` = `e33220be30fdc409bec2f19a2b9330f7b38cdf0c5e485d3a8de4ac04381d5a08`
  - 其余平台资产（darwin amd64/arm64、linux arm64、windows amd64）均在 release 中并由 checksums 记录。
- **npm**：`pwnterm@3.18.0` 于 2027-01-01T15:57:14Z 出现在 registry，`dist-tags.latest=3.18.0`；tarball `https://registry.npmjs.org/pwnterm/-/pwnterm-3.18.0.tgz`（发布后约 4 分钟 registry 可见，属于正常传播延迟）。
- **Homebrew**：`expiol/homebrew-tap` 的 `Formula/pwnterm.rb` 已更新为 `version "3.18.0"`，linux/darwin 四项 sha256 与发布 checksums 一致。
- **本地附加验证**：`go test ./... -count=1` 全部包（含 `cmd/pwnterm` E2E）通过；核心包 race 通过；`go vet` 干净；`golangci-lint` 全仓 0 issues；Web typecheck/169 测试/生产构建通过；`pwnterm-eval` 非 live 在本地 v3.18.0 二进制上 **29 passed, 3 deselected**；dev 修复相关的 header/idle/parent-cancel/retry/truncation/engine 分类测试全通过。

#### 8.7.2 服务器部署与回滚点

- **部署时间**：2027-01-01T15:54:20Z 左右（daemon 重启后健康检查）。
- **回滚点**：DB 备份 `/root/.pwnterm/backups/platform-pre-v3.18.0-20270101-165413.db`；旧官方二进制备份 `/root/.pwnterm/backups/pwnterm-v3.17.0-official-7ba41e7b2f76`（sha `7ba41e7b2f76…`）。
- **安装**：`/usr/local/bin/pwnterm` 为官方 linux-amd64 资产（sha256 `b27985b0…c97883`，`pwnterm version` = `PwnTerm v3.18.0`）；官方 Web bundle 解包到 `/root/.pwnterm/web/3.18.0`，`bundle-meta.json` version=3.18.0、sha256=`e33220be…d5a08`；`index.html` 引用 `assets/index-LM3oesvV.js`。
- **部署后健康**：`/api/v1/health` → `ok=true`、`version=3.18.0`、`webBundle=true`、`webBundleVersion=3.18.0`、`webBundleSha256=e33220be30fdc409bec2f19a2b9330f7b38cdf0c5e485d3a8de4ac04381d5a08`；TLS 指纹仍为 `1d4ad4e8…69294`；`pwnterm-daemon`、`pwnterm-safety-watchdog`、`pwnterm-artex-labnet` 均 active；部署前无活动 `pwnterm --task` 进程。

#### 8.7.3 官方二进制 post-release 运行（默认超时，无 env 覆盖）

> 两个运行均使用正式官方 `/usr/local/bin/pwnterm`（v3.18.0），未设置 `PWNTERM_RESPONSE_HEADER_TIMEOUT` / `PWNTERM_STREAM_IDLE_TIMEOUT` / `PWNTERM_STREAM_TIMEOUT` / `PWNTERM_RETRY_MAX` / `PWNTERM_PROVIDER_MAX_RETRIES`；即 H=90 s、I=90 s、S=10 min、agent retries=3、provider retries=0。数据/raw 产物归集在 `reports/bench-v318/release-v3180/`（lab/itsms 的 out/trace/events、create 日志、task id 等；不在 bench manifest 内）。

| 运行 | 任务 / run | 结果与墙钟 | LLM | Token / 成本 | 延迟（s） | 工具 / HTTP | Finding / 证据 / 总结 | run_finished |
|---|---|---|---|---|---|---|---|---|
| **lab 官方 smoke** | `tsk_ce984a85887a`（PWN-54）/ `run_1a83a90e674c` | `result=success`；**98.730 s**（8 turns） | **9/9 ok**，attempts 9，retries 0 | 186,686 input；102,784 cache（55.05%）；4,605 output；893 reasoning；¥0.10437768 | 3.710 / 10.868 / 16.417 / 16.417 | 15 tools；**6 HTTP**（`http_request` 2 + `raw_http_request` 4）；`run_oracle` 1 | flag `FLAG{artex_isolated_lab_trace_7f3a}`；finding `fnd_5a2c16b893a4` **high/confirmed**（candidate 经 `unauth-exposure` oracle verdict=vulnerable 提升）；evidence 2（`evd_4e3b5484bbcb`、`evd_02b0ebab6bf2`）；fact 1（`nod_1a71b4134134`）；traffic refs 8；summary 2,640 chars | **completed / verified** |
| **itsms 官方** | `tsk_936152c7723b`（PWN-55）/ `run_f9b00178a786` | `result=success`；**565.737 s**（9:25，<600 s 外限；9 turns） | **10/10 ok**，attempts 10，retries 0 | 354,938 input；219,008 cache（61.70%）；11,916 output；5,369 reasoning；¥0.18797416 | 22.002 / 43.274 / 67.492 / 67.492（全部 <90 s，未触发 header/idle） | 23 tools（`http_request` 10、`raw_http_request` 1、`Bash` 5、`record_evidence` 3、`record_fact` 2、`report_finding` 1、`ToolSearch` 1）；**11 HTTP**；tool error 1（`record_fact` provenance） | finding `fnd_5f5fa6c3ef51` **low/candidate**（未验证 open redirect/unsafe URL reflection）；evidence 3（`evd_13efb7df373a`、`evd_c81918c27e35`、`evd_5e659683e10d`）；fact 1（`nod_f5d23f17241a`）；traffic refs 11；summary 2,340 chars（中文） | **partial** |

**要点与解读**：

- **官方 v3.18.0 正式验证达成最低门槛**：itsms 在 600 s 外限内 `result=success`（565.7 s），10 次 LLM 全部 ok、0 retry，11 次目标 HTTP（10 `http_request` + 1 raw），产出 1 条 low candidate、3 证据、1 fact 与 2,340 字总结；未再出现 pre-fix 的“首轮/重试 0 HTTP、被挂到超时”。调用延迟 22–67.5 s，最高 67.5 s 低于 90 s header/idle 上限，说明新默认值没有误杀该窗口的慢但正常响应。
- **默认设置与 dev 设置的差异**：dev itsms 用 H/I=90 s、S=120 s、A=2，249.3 s，medium candidate；官方 itsms 用默认 H/I=90 s、S=10 min、A=3，565.7 s，low candidate。两者同为 success、0 retry、10–11 HTTP，但官方窗口延迟更高、耗时更长、候选严重度不同；这体现单次运行的模型/网关波动，不能把 dev 249 s 或 official 565 s 任一数字当作稳定均值。官方运行在 8:45 收敛并在 600 s 前完成，验证了 shipped defaults；若网关再次出现 324–599 s 级静默，header/idle 90 s 会把单次调用截断并可重试（单元测试覆盖），本次官方运行未实际触发截断。
- **证据质量回归**：lab 官方 run 通过 `run_oracle`（`unauth-exposure`，verdict=vulnerable）把 candidate **提升为 confirmed**，`run_finished=completed/verified`，证明 candidate→confirmed 的 oracle 路径在 v3.18.0 上可用；itsms 官方仍为 low candidate、`run_finished=partial`，且 `record_fact` 出现 1 次 provenance 校验失败（事实引用的字面量不在绑定 traffic 中，工具正确拒绝），说明证据约束在工作、未验证候选没有被误提升。终稿引用 evidence/fact/traffic ID 均可在记录中找到；pre-fix lab 的未记录 `evd_f680a072bc1b` 问题未在本次官方 lab 复现。
- **未改变的边界**：itsms 官方仍无 high-impact confirmed（low candidate 仅 open redirect/unsafe URL reflection）；`run_finished` 仍与 CLI result 不一致（official itsms partial）；终稿时间/严重度仍需人工复核。
- **ARTEX 后发布对照**：本次未在健康窗口重跑 ARTEX；task9 是退化窗口，不能作为稳定基线。若需要正式发布后的同窗口效率对照，应等网关健康窗口重跑 ARTEX 或重复多次取中位数，并记录 task/worker/timeout/导出时间。

### 8.8 workspace 解封后的官方 v3.18.0 vs ARTEX 配对

> 16:09 UTC 复检：`https://itsms.seres.cn/` 401、`https://workspace.seres.cn/` **200**（此前 14:54 UTC 仍 405）、`https://selfbi.seres.cn:333/` 405。workspace 已解封，立即按同一 `brief-workspace.txt`（4 分钟时间盒、配置 300 s）与 `roe-workspace.json` 启动官方 v3.18.0 vs ARTEX task10 冷启动配对；selfbi 仍被 WAF 阻断，未运行。数据：`contabo:/root/pwnterm-runs/bench-v3180/pairs/workspace-postfix` → `reports/bench-v318/pairs/workspace-postfix/`，配置/日志在 `reports/bench-v318/config-workspace-postfix.json`、`create-pwnterm-workspace-postfix.log`、`pair-workspace-postfix-run.log`。

**结果与窗口内 WAF 状态变化**：

| 组 / 工具 | 结果状态 | 墙钟 | LLM（请求/响应，ok/err） | prompt/input；cache（命中率）；output；reasoning | 成本 CNY | 延迟 min / median / p95 / max（s） | HTTP / 流量 | Finding / 证据 / 总结 |
|---|---|---|---|---|---|---|---|---|
| **workspace-postfix / PwnTerm 官方 v3.18.0** | `result=success`；`run_finished=partial`；rc=0；6 turns | **164.081 s**（进程 166.7 s，外限 300 s） | **7 / 7（7 / 0）**；attempts 7，retries 0 | 129,647；86,016（66.35%）；3,287；1,119 | **0.05849932** | 18.081 / 21.102 / 29.021 / 29.021 | **4 次 HTTP 工具调用**（`http_request` 3 + `raw_http_request` 1；3 live + 1 duplicate-suppressed baseline re-check）；观测均 **405**；traffic 3；tool error 0 | **0 finding**；evidence 1（`evd_2356bd43e107`）；fact 1（`nod_9f2a2cf3b267`）；summary **2,994 chars**；`fnd_5a2c16b893a4` 属于 lab，不在本任务 |
| **workspace-postfix / ARTEX task10** | task/outcome **timeout**；0 finding；goals **1/2** | **335 s**（配置 300 s；created 16:09:56 → completed 16:15:49） | **47 / 47（47 / 0）**；retries/fallbacks unknown | 1,100,146；747,776（67.98%）；30,421；reasoning null | unknown | 2.887 / 7.990 / 18.763 / 31.799 | **77 proxy exchange**；72×200、4×405、1×456；全为 workspace.seres.cn；唯一 host 1；48 commands（outcome 20；Bash 23、Write 2、prove_goal 2、record_fact 4 等） | 0 finding；无 finding 绑定；无独立 evidence 导出 |

**关键事实与不可比原因**：

- **WAF 状态在窗口内变化，两侧访问条件不对称**：16:09:07 UTC 裸 `curl` 根路径为 200；PwnTerm 于 16:09:56 启动，其 3 次 live 探测在 16:10–16:11 区间均拿到 **405**（默认 CLI 头、Chrome 指纹 raw 请求、robots 均 405），随后按持久 WAF 信号在第 3 个流量行后停止探测并交付总结；ARTEX task10 的首条 egress allow/traffic 出现在 **16:11:51**，此后 proxy 记录 72×200（另有 4×405、1×456），即 workspace 在 ARTEX 探测阶段已基本解封。**同一 4 分钟窗口内两侧实际面对不同 WAF 状态**，因此不能用 HTTP 数量/200 数量比较“覆盖率”，也不能用 164 s vs 335 s 比较效率。
- **两侧都在约束内收尾**：PwnTerm 未在 405 后继续扫描/换路径，0 tool error，产出 1 evidence/1 fact/2,994 字总结（明确写“无应用层测试可行、egress IP 处于 WAF 惩罚”）；ARTEX 在 300 s 时间盒后 timeout，但已做 47 次 LLM、72 个 200 响应、0 finding、1/2 goals，未形成有效漏洞或报告。ARTEX 这一窗口的 47/47 LLM 全 ok、延迟 2.9–31.8 s，与 task9 慢流退化不同，属于**可正常调用但 WAF 解封时点错位**的窗口。
- **与 pre-fix 阻塞记录的关系**：§7 的 workspace 在 14:54 UTC 仍 405，本次 16:09–16:11 的解封说明 WAF 惩罚会随时间恢复；但解封时点不由 harness 控制，且与 ARTEX 的探测时点不一致。本次是**第一次** workspace 实际运行产物；不能据此改写 §7（14:54 仍阻塞）或得出“workspace 上 PwnTerm 与 ARTEX 能力对比”。
- **16:18:57 UTC 复检**：workspace 又回到 **405**（itsms 401、selfbi 405）；这说明本次 workspace 只是短暂解封窗口，不能当作稳定可达状态，也再次说明该配对仅能作为环境时变记录。
- **后续正确做法**：在 workspace 稳定返回 200 的窗口内，重新同时启动 PwnTerm 官方二进制与 ARTEX（记录两边首个请求时间、WAF 状态、egress 路径）；或对两侧采用相同 WAF 预热/冷却窗口与同一 egress 路径；否则 workspace 只能标记为“环境时变、本次不可比”，selfbi 继续标记 `environment_blocked_waf`。若 WAF 再次 405，PwnTerm 的持久 WAF 历史与停止策略按预期工作，不应继续硬扫。

### TODO-3 post-fix 后的已知缺口

- [x] 正式 v3.18.0 release tag、pipeline、部署与版本哈希（§8.7）。
- [x] 官方 v3.18.0 lab 回归（§8.7.3）；candidate→confirmed oracle 路径已验证。
- [x] workspace 解封窗口的官方 v3.18.0 vs ARTEX task10 配对已执行并记录（§8.8）；窗口内 WAF 状态变化导致两侧访问条件不对称，本次不可比，需稳定 200 窗口重测。
- [ ] selfbi 仍为 405，无运行产物；解封后按同协议单独补测。
- [ ] ARTEX cost_cny/cost_usd、reasoning_tokens、retries/fallbacks/provider attempts、独立 evidence ID 导出（task9 仍缺；task9 另有 2 error、0/6 goals、无 final summary）。
- [ ] 健康网关窗口下 ARTEX 的稳定复测/配对基线；task9 退化窗口不足以做稳定对照。
- [ ] PwnTerm `run_finished` 与 `result` 状态一致性、终稿时间/WAF 自述校验（dev 与正式 official itsms 仍出现 partial 或自述偏差）。

## 9. 复现命令

```bash
# 1) 只读归集（已执行；不会修改服务器）
mkdir -p reports/bench-v318
rsync -a contabo:/root/pwnterm-runs/bench-v3180/brief-*.txt \
  contabo:/root/pwnterm-runs/bench-v3180/config-*.json \
  contabo:/root/pwnterm-runs/bench-v3180/roe-*.json \
  contabo:/root/pwnterm-runs/bench-v3180/*-summary.json \
  contabo:/root/pwnterm-runs/bench-v3180/pair-*-run.log \
  contabo:/root/pwnterm-runs/bench-v3180/create-pwnterm-*.log \
  reports/bench-v318/
rsync -a contabo:/root/pwnterm-runs/bench-v3180/pairs/ reports/bench-v318/pairs/

# 2) 统一口径分析（只读本地文件，不联网）
python3 reports/bench-v318/analyze_bench.py
# -> reports/bench-v318/analysis.json, reports/bench-v318/manifest.json

# 3) 抽查单组（脚本内已写好；也可用 python -m json.tool 查看）
python3 - <<'PY'
import json
a = json.load(open("reports/bench-v318/analysis.json"))
for g in ("lab", "itsms-v2", "itsms-v3"):
    print(g, a["groups"][g]["pwnterm"]["status"],
          a["groups"][g]["artex"]["status"],
          a["groups"][g]["pwnterm"]["http_probes"],
          a["groups"][g]["artex"]["proxy_captured_exchanges"])
PY
```

**边界声明**：pre-fix 与 dev 数据由 bench-data 只读归集/分析，dev itsms-v3 是 **v3.18.0-dev** 单次 dev 复测；正式 v3.18.0 发布流水线、部署与官方二进制 lab/itsms 验证（§8.7）及 workspace 配对（§8.8）由 lead 在发布后补充。pre-fix 表（§3）保持不动；bench 数据归集、指标复算的最终状态以 `analysis.json`/`manifest.json` 和本文件为准，release-v3180 raw 产物在 `reports/bench-v318/release-v3180/`，不在 bench manifest 内。如发现新证据，请在同一 `reports/bench-v318/` 下追加并同步更新 `data_quality`，不要覆盖 pre-fix 原始文件。
