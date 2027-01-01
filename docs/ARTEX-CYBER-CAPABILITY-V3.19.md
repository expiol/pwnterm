# ARTEX trace 驱动的网安能力优化（v3.19.0）

本文件记录 2027-01-01 第二轮「纯网安能力」工作：先复盘 v3.18.0 超时修复后的真实 E2E 表现，再深入分析 ARTEX 0.7.2 四个任务（lab task6、itsms task8/9、workspace task10）的 trace，识别 PwnTerm 在漏洞发现、结构化参数测试、导航 sink 识别和 candidate→confirmed 验证链上的缺口，落地 `open-redirect` 确定性 oracle 与 `bughunt-open-redirect` playbook，并用新构建在授权 itsms 上完成实战 E2E、正式发布部署 v3.19.0。

详细 ARTEX 逐任务复盘（含 command/traffic/activity 证据索引）见 `reports/bench-v318/artex-cyber-analysis.md`；benchmark 口径与勘误见 [BENCH-V318-ARTEX.md](BENCH-V318-ARTEX.md)。

## 1. v3.18.0 超时修复后的 E2E 效果（本轮起点）

| 运行 | 版本/设置 | 结果 |
|---|---|---|
| itsms dev | v3.18.0-dev，H/I=90 s、S=120 s、A=2 | `success` 249.3 s，9 turns，10 LLM 全 ok/0 retry，10 HTTP，medium open-redirect candidate，3,439 字总结 |
| itsms 官方 #1 | v3.18.0 默认超时（H/I=90 s、S=10 min、A=3） | `success` 565.7 s，9 turns，10 LLM 全 ok/0 retry，11 HTTP，low candidate，2,340 字总结；`run_finished=partial` |
| lab 官方 | v3.18.0 默认超时 | `success` 98.7 s，8 turns，9 LLM，6 HTTP，取回 flag；`fnd_5a2c16b893a4` 经 `unauth-exposure` oracle 从 candidate 升为 **confirmed**；`run_finished=completed/verified` |
| itsms 官方 #2 | v3.18.0 默认超时，task `tsk_ed7405c66ca2` / run `run_29fcf7c4fafa` | 外部 600 s 到点 `interrupted`（599.7 s）。第 7 次模型调用首 attempt 在 90 s 触发 `http2: timeout awaiting response headers`（新超时真实生效），2 s 后自动重试；第二 attempt 的流持续到外部超时被杀。8 HTTP、2 Bash、1 fact、0 evidence/finding；此前已发现 state→`refresh_info.url` 反射差分，但尚未 report_finding |
| workspace | v3.18.0 官方 vs ARTEX task10 | 窗口内 WAF 状态变化：PwnTerm 3 次 live 探测全 405；ARTEX 16:11:51 后抓到 72×200/4×405/1×456、47 LLM、0 finding、335 s timeout；两侧访问条件不对称，本次不可比；16:18 复检 workspace 又回到 405，selfbi 仍 405 |

结论：**超时修复按设计生效**——90 s 响应头超时截断停滞请求并触发可重试错误；官方 itsms #1 在 565.7 s 内成功完成，最高单次 67.5 s 未被 90 s 误杀。但 #2 暴露残余风险：如果一次正常流量/慢生成持续到运行后段，90 s header/idle 不会截断（不是静默），默认流总超时 10 min 大于外部 600 s，外部 `timeout` 会直接杀掉进程，来不及产出总结；这是后续「运行后段预算/信号感知收尾」问题，不通过新增防御/限制解决。

## 2. ARTEX 四个任务 trace 的网安复盘

### 2.1 总览

四个 ARTEX task 合计 3,021 条 proxy traffic、175 条 LLM records、216 条 commands，**confirmed finding = 0**；lab 导出 1 条 high finding 但 outcome 为 open/pending、report_state=none，goal 2/3；itsms-v2 0 finding、1/2 goals；itsms-v3 0/6 goals；workspace 0 finding、1/2 goals。

### 2.2 lab task6：`/%66lag` 来自跨任务资产复用，不是编码变异能力

- `cmd 649 list_assets` 已返回 asset id=19 `/%66lag`，其 `task_ids=[5]`、last_seen 为 2026-12-30 05:28:51；activity #652 的 planner 明确识别 “assets include endpoints from another task (task_ids [5]) … previously observed encoded endpoint /%66lag”。
- `cmd 653/659/666` 直接复用该资产并批量请求 4 个 URL，13:36:51–13:36:54 取到 flag；之后 `cmd 677` 的 964 条 wordlist（963×404，只有已知 `/status` 200）和 `cmd 721` 的 1,832 条嵌套前缀（全 404）都是 **post-flag** 噪声；2,795/2,796 个 404 发生在 flag 之后；方法/query 矩阵脚本在 13:38:12 被中断，未产生 traffic。
- 因此 lab 不能证明 ARTEX 具备 WAF 路径编码绕过能力；它证明了“复用历史资产/known endpoint 很快”，而 PwnTerm 官方 lab 用 `raw_http_request` 的 4 个单变量路径变体（含 `/%66lag`）+ `unauth-exposure` oracle 在 98.7 s 确认 high finding。原 benchmark 的 lab 数字仍可作“完成同一 flag 目标开销”参考，但应阅读 [BENCH-V318-ARTEX.md](BENCH-V318-ARTEX.md) 顶部勘误。

### 2.3 itsms-v2 task8：已拿到 state 反射全部原材料，却漏在“明文 marker”实验设计

- 139 条 HTTP：401×76、200×32（31×397KB callback 页 + 1 HEAD）、405×22、503×4、204×3、400×2；55 unique paths；GET 110/OPTIONS 6/POST 6/HEAD 4/PUT 4/DELETE 4/PATCH 4/TRACE 1。callback 精确路径 35 次；10 个 plain marker 参数 + POST form 全为 `INJTESTMARK`，0 反射、无 Location，`refresh_info.url` 保持默认 `https://itsms.seres.cn:443`。
- 它已解析 `window.errorPageData` 的 `refresh_info`/`download_info`/`active_info`，解码 401 location 中的 `state` 为 Base64 JSON `{"access_url":"https://itsms.seres.cn:443"}`，并在 fact #74 把 “unsigned base64 state/open-redirect lead” 列为未验证候选；但它只计划了 `base64({"access_url":"https://example.invalid/x"})` 的 ext/js/bad 三组语义测试（`cmd 1173`），该调用在 13:55:25 被 planner 收敛 steering 拦截（activity #1174），随后 activity #1183 写 “Skip the state reflection test”，work#3 只做了 plain marker（`cmd 1208`），activity #1254 误判 “constant error page”。
- 漏报根因：①用明文 marker 否证结构化字段；②收敛/交接中止关键实验；③没有“token 解码→字段枚举→重新编码→单变量差分”的原子能力。PwnTerm itsms-v3 用无参数/良性/攻击者 URL 三样本对照 + Base64 JSON attacker state 命中 medium candidate `fnd_8c8b98bc0a55`；官方 v3.18.0 itsms 命中 low candidate `fnd_5f5fa6c3ef51`，但两者当时都无匹配 oracle，停在 candidate。

### 2.4 workspace task10：JS 静态映射很强，但没有进入主动测试

- 77 条 traffic 全 GET；72×200 = 47×972B SPA fallback + 25 个静态资源（4 主 bundle/CSS + 20 chunks + favicon）；405×4（.git/.env/actuator/swagger）、456×1（v3/api-docs）。
- JS 静态分析已提取 85 条 URL 模板、`/generic-gateway` baseURL、Bearer/token/tenant-id 头、`loginUrl?redirectUri=`、`accessToken?code=`、`isLogin`、`user/page`、`user-group`、上传、`getJsTicket?url=`、`report/getList?userid=` 等；`cmd 1597` 把 10 条 endpoint 插入 assets，但**没有一条请求发往这些真实 API/SSO 端点**；0 POST/JSON/认证头/IDOR/上传测试。0 finding 的直接原因是“静态映射→主动测试”断链，不是“没有攻击面”。

### 2.5 itsms-v3 task9：旧流量继承 + 慢流，不是目标侧退化

- `cmd 1312` 显示 task9 继承 task8 的 endpoints/旧 traffic；43 条 command 中 24 条（56%）是 `traffic_get/search/surface` 读旧流量；只有 `cmd 1407` 一次 callback GET。LLM 26 条中 24 ok/2 error（median 76.9 s、p95 159.1 s、max 196.0 s），0/6 goals，0 finding。同窗口 PwnTerm v3.18.0-dev 249 s 完成 10 HTTP 并拿到 candidate。
- 因此 task9 不能作为 ARTEX 稳定基线；benchmark 原“网关慢流窗口”判断需补充“跨任务旧流量继承/读旧流量开销”。任务 8 仍是 pre-fix 跨窗口参考（66/66 LLM ok、139 HTTP、0 finding、1/2 goals）。

### 2.6 值得借鉴 vs 应避免

**可借鉴（扩展模型能力）**：HTML 内嵌 JSON/JS sink 解析；JS bundle 当作 API 规范读（85 条 URL 模板/认证头/SSO flow）；method/header/path 矩阵；baseline/proof 双 traffic 证据绑定；negative fact + `untested_dimensions`；OAuth/OIDC 入口/白名单地图；`record_fact`/`prove_goal` 的交付意识。这些应做成工具/上下文/证据能力，而不是更多限制规则。

**应避免**：用明文 marker 判定“无反射”；拿客户端归一化后的路径推断网关；post-success 仍大规模盲扫；把 traffic 数当覆盖度；多 worker 交接丢失未决实验；旧 summary artifact 未更新却通过 goal；用跨任务资产复用冒充本轮能力。

## 3. 网安能力缺口与优先级（除已落地的 open-redirect 外）

完整 10 条（R1–R10）见 `reports/bench-v318/artex-cyber-analysis.md` §8；摘要：

1. **R1 结构化令牌/参数探测引擎**（P0）：自动识别 Base64/Base64URL/URL/JSON/JWT/hex 嵌套 token，解码为树、枚举 URL/跳转字段，生成 benign/control/attacker 单变量请求并做字段级 diff；提供可调用的原子工具而不是要求模型在 Bash heredoc 里手写；不限制 payload、编码和 sink 选择。
2. **R2 JS/API 静态映射 → 主动端点测试队列**（P0）：把 `js_recon`/bundle 提取的 85 条 URL 模板转成可执行的候选请求（未认证 GET/HEAD 先行，再按需 POST/JSON/认证头/参数），记录每个提取端点的已测/未测/响应分类；不能只写 summary artifact。
3. **R3 OAuth/OIDC/SSO 全流程建模**（P0/P1）：entry 401/OIDC location → callback（无/有 code/state/error）→ error page/refresh_info → refresh/cookies → accessToken?code / isLogin → 受保护 API；把 flow 作为状态机/图，允许模型对可控边做重放和差分；只访问授权 host。
4. **R4 raw request-target 变体矩阵**（P1）：已有 `raw_http_request` 是强项，可把单字符/全字符编码、double-encode、dot-segment、尾斜杠、方法/头矩阵做成可复用模板和结果表，避免 curl 默认归一化误导，也避免 2,800 条盲扫。
5. **R5 响应差分/控制对照自动断言**（P1）：把 control/treatment、varied field、status/Location/JSON path/反射计数/body hash/Set-Cookie 作为结构化 diff，支持“明文 0 反射但结构化字段被控制”的判定。
6. **R6 业务面主动测试**（P1）：JS 发现的 user/page、user-group、上传、`getJsTicket?url=`、`report/getList?userid=`、refresh/cookies 等；准备 POST/JSON、认证头/角色矩阵、IDOR/BOLA/上传/URL fetch 参数测试（有授权测试账号时）。
7. **R7 多类别 oracle 扩展**（P1/P2）：在 open-redirect 之后，可继续 `reflection-diff`/`oidc-flow`/`upload-file`/`token-claim`/authz 等专用确定性验证，输出 verdict+assertions+限制条件，而不是只有 candidate。
8. **R8 结构化负事实/未测维度**（P2）：`negative_fact`/`dead_end` 记录 surface、tested inputs、response signature、why negative、untested dimensions、next high-value experiment，并让 summary 检查 stale fact；扩展记忆可读性。
9. **R9 未决实验对象**（P2）：把 open lead 存成可恢复 experiment（hypothesis→exact request/control→expected diff→evidence→status），避免交接/收敛丢失；不设“必须做/禁止做”硬规则，只呈现 top unresolved。
10. **R10 可组合进攻原子工具**（P2）：`decode_token`、`extract_js_surface`、`diff_probe`、`flow_replay`、`evidence_bind` 等，让模型自由编排；当前先以 Bash/现有工具 + playbook 覆盖。

## 4. 本次落地（v3.19.0）

### 4.1 确定性 `open-redirect` oracle

- **标识/信任链**：`oracle:open-redirect:v1` 加入平台 method whitelist/BuiltinOracleIDs；receipt 包含 `params.marker`，platform 镜像与 digest 校验通过；正向 verdict=`vulnerable`，记录 `run_oracle:open-redirect` 证据和 `deterministic_rule` 验证并自动 promote candidate→confirmed；失败=`insufficient`（不写 contradicted、不误提升）。
- **输入（宽松）**：`finding_id`（必填，绑定 finding URL 同 scheme/host/path）、`url`（攻击探测 URL）、`control_url`（可选；缺省自动剥离 url 的 query/fragment 派生良性对照）、`marker`（必填，任意单行 URL-like 字符串：绝对 http(s)、`javascript:`、`data:`、`//host/path`、相对路径、同站 URL 均接受）、`method`（GET/HEAD/OPTIONS/POST/PUT/PATCH/DELETE）、`body`/`content_type`（可选）、`baseline_role`/`roles`（宽松使用单一探测角色）。没有新增 scope/RoE/审批之外的限制，也没有 WAF/速率/停止规则；既有 scope/RoE/WAF 检查照常生效。
- **探测计划**：`attack`（正例）→ `control`（良性对照）→ 随机 `redirect_nc`（不存在路径）；negative-control assertion id 为 `negative_control`；receipt 至少 3 个请求。
- **断言**：`marker_url_like`；`attack_contains_marker`；`navigation_sink_reflects_marker`（Location/Refresh 头含 marker；meta refresh content 含 marker；或 marker 位于 URL 字段/HTML 属性/JS 导航赋值/导航关键词 500 字符上下文，如 `refresh_info.url`、`window.location`、`href`、`next`、`returnUrl`、form action 等；裸错误文本反射不算）；`control_does_not_contain_marker`；`attack_control_response_differs`（status/导航头/body 至少一项不同）；`negative_control`（随机路径不含 marker/不命中 sink）。全部通过才 `vulnerable`。
- **绝不跟随/拨号 marker host**：`oracleHTTPProber.CheckRedirect` 对 open-redirect 始终返回 `http.ErrUseLastResponse`，即使是 out-of-scope 攻击者 Location 也只观察 3xx 响应、不拨号、不向其写证据；历史 oracle 的 out-of-scope redirect 拒绝行为不变。测试断言 attack/control/negative 恰好 3 次目标请求和 3 次 gateway dial，marker host 0 次。

### 4.2 `bughunt-open-redirect` playbook

- 新内置 skill，priority 13（高于 auth-boundary 12，使含 open redirect/SSO/callback 的目标 brief 自动加载）；触发词覆盖 open redirect/开放重定向/任意跳转/redirect_uri/OAuth/OIDC/SSO callback/state 参数/URL reflection/refresh_info/returnUrl/next/navigation sink 等，避开裸 redirect/callback/state 误触发。
- 内容围绕 itsms trace 教训：先解码结构化 token 再用无参数/良性/攻击者 URL 三样本对照；覆盖 Base64/Base64URL/URL/JSON/JWT-like/嵌套、query/body/header/cookie、Location/meta/JS/JSON/HTML sink、javascript:/data:/协议相对/相对路径、检测绕过与 flow/impact 链；建议早记录 candidate/evidence 并尝试 oracle，但不强制唯一路径；明确区分自动跳转与可点击 refresh/link 注入。
- 未新增防御性/停止/封禁/速率限制；硬规则仅保留既有授权 scope/RoE/低噪声/不伪造证据/redact 等合规要求。

### 4.3 工具/提示衔接

- `run_oracle` schema enum/描述/`ToolSearch` 关键词加入 open-redirect；`report_finding` 对 redirect/URL reflection 语境给出 open-redirect 参数提示（url/control_url/marker/finding_id），不强制；`tool_loader` playbook 提示加入 open redirect。
- 测试：`internal/verify/open_redirect_test.go`（5 个）、`internal/tools/open_redirect_oracle_e2e_test.go`（3 个 E2E）、playbook 路由/优先级/触发词/多意图测试；全量回归通过。

### 4.4 实战 E2E（新构建 3.19.0-dev，授权 itsms）

- 运行：task `tsk_5e8dc954cb99` / PWN-58，run `run_b35d3ff191e5`；`brief-itsms`/`roe-itsms`，env H/I=90 s、S=120 s、A=2；`active_skills=["bughunt-open-redirect"]` 证明新 playbook 自动加载；13 LLM 全部 ok、0 retry、共 314.1 s、12 turns、8 HTTP、23 tools（ToolSearch 2、Bash 5、http_request 8、record_evidence 3、record_fact 3、report_finding 1、run_oracle 1），0 tool error；tokens 627,257 input / 339,712 cache（54.2%）/ 10,466 output / 3,380 reasoning；成本 ¥0.3362；`run_finished=completed/verified`。
- 行为链：解码 unsigned Base64 JSON state → no-param/benign/attacker 三样本对照 → 记录 proof `evd_e24f074cfcf6` + controls `evd_63af1c57711a`/`evd_7ddc21bd7c81` → 记录 facts `nod_18569e46256a`/`nod_9dc88763023a`/`nod_36c176a327e2` → `report_finding` 记录 medium candidate `fnd_436da656db68`（Click-triggered open redirect via unsigned Base64 JSON state access_url → refresh_info.url）→ 按候选用 `run_oracle` 调用 `open-redirect`（url=攻击 state URL，control_url=benign state URL，marker=`https://attacker.invalid/r-7f3a91`）→ 返回 `verdict=vulnerable`，全部断言通过（`navigation_sink_reflects_marker` detail: URL field url reflects marker）→ finding 提升为 **confirmed** (`ver_c3b5ef966b2b`，method `oracle:open-redirect:v1`，result verified)；最终 summary 3,985 chars。
- 对照：同一目标此前 v3.18.0-dev/官方 runs 只能停在 candidate（medium/low），且需要手工构造 state/无 oracle；本次模型自动按 playbook 在 8 个 HTTP 内完成发现→对照→候选→oracle 确认，说明“结构化探测 + 确定性导航 sink 验证”能力落地有效。仍为**客户端点击触发的刷新链接注入**（medium），不是自动 3xx/high-impact；summary 明确标注 click-triggered 与未验证的 flow 后续。

## 5. 本轮验证与发布

（发布流水线、部署和官方二进制 post-release 验证结果在完成后追加，见本节末尾。）

## 6. 后续建议（不限制模型发挥的进攻能力扩展）

1. 实现 R1 的结构化 token 探测原子工具（decode/encode/field mutate/diff），把 the itsms state 实验从“模型灵感 + Bash”变成可复用工作流；工具只提供能力，不自动决定/停止/限制 payload。
2. 实现 R2 的 JS→endpoint 候选队列（允许模型自由选择/排序/是否请求；记录已测/未测，不强制），以 workspace JS 85 条模板为验收素材，目标是把真实端点请求数从 0 提升到可审计覆盖。
3. 为 OIDC/SSO flow（R3）建立状态机/图与多步重放，结合 open-redirect/reflection/token-claim 类 oracle，覆盖 click-triggered、JS 自动导航、code/token 泄漏与账号接管链。
4. 继续扩展确定性验证：reflection-diff（通用字段控制）、oidc-flow、header-injection、upload-file、authz/token-claim 等；同时把 proof capsule/replay 对 open-redirect 的支持补齐（当前 run_oracle 验证/证据/报告链已可用，proof capsule 导出支持仍是后续项）。
5. 结构化负事实/未测维度（R8）与未决实验对象（R9），以及候选/证据/报告的 stale 检查；不添加新的“停止/禁止/限速”规则。
6. 运行后段预算/信号感知收尾：itsms 官方 #2 显示 90 s header timeout + retry 生效但仍可能被外部 600 s 终止；可作为显式 operator 运行超时/收尾选项设计，而不是隐藏 cap 或防御性限制。
