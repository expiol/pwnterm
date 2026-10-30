# 重构状态（M1 完成）

日期：2026-10-30 · 分支 `refactor/artex-desktop` · 基线 `pre-artex-refactor-20261030`

## 已完成

### 领域与存储（`internal/platform`）
- `tasks / assets / findings / evidence / approvals / traffic / reports / activities / graph_nodes / graph_edges`
  全部落在 `~/.autopentest-go/platform.db`（SQLite，WAL，单写连接，版本化迁移）。
- 任务生命周期 `queued → running ⇄ paused → done|stopped|failed`，开始/完成时间与统计汇总。
- 资产按 `(task_id,type,value)` 去重；发现按严重级别排序；报告由发现+资产渲染 Markdown/HTML；
  活动流 `seq` 单调递增，可作为时间线回放；探索图 `goal/intent/fact/finding/hint` + 边。
- 单元测试覆盖：任务生命周期、资产去重、发现/图联动、审批单次决策、流量、报告、活动顺序、级联删除。

### 桌面接线（`internal/desktop`）
- `Service.platform` 与 `platform.db` 生命周期；数据库不可用时降级到临时目录，应用仍可启动。
- 任务操作直连现有 turn 引擎：启动 = 建会话 + 注入任务提示词 + 提交一轮；暂停/继续/停止/完成。
- 工具审批双写：内存中的权限提示 + `approvals` 表；审批页决策会回传实时权限请求。
- 聊天事件投影到任务时间线（`tool_call` / `tool` / `text` / `error`），工具输出落为
  内容寻址证据（SHA-256），供「证据」页与报告引用。
- Wails 绑定 32 个方法（任务/资产/发现/证据/审批/流量/报告/活动/图/统计）。

### 智能体工具（`internal/tools/platform_tools.go`）
- `report_finding`、`insert_assets`、`list_findings`、`list_assets`、`record_fact`；
  以会话→任务解析上下文，支持显式 `task_id`；写库同时补图节点/边与活动流。

### 前端（Vue 3 + Vite，替代丢失源码的压缩 bundle）
- 页面：总览、任务、任务详情（概览/活动/发现/资产/流量/审批/报告/证据 + 探索图）、
  发现、资产、流量、审批、报告、对话、设置。
- 设计系统 `style.css`（深色安全控制台）、`bridge.js` 单点适配 Wails + Mock（浏览器可独立预览）、
  `bus.js` 事件总线、`format.js`（Markdown 渲染 + DOMPurify 消毒）。
- `npm run build` 产物由 `go:embed` 打进单二进制。

### CLI
- `autopentest workspace task list|create|show`、`finding list`、`asset list`、
  `report generate`、`stats`，直接读写工作区，无需启动 GUI。

## 验证

```bash
go build ./...
go test ./internal/platform/ ./internal/tools/ ./internal/desktop/
cd frontend && npm run build
wails build          # 产出 build/bin/autopentest-go.app
```

### 流量录制与重放（M2）
- `internal/capture`：本地 MITM 录制代理（go-mitmproxy），自动生成并持久化 CA，
  监听地址可配；`SslInsecure` 容忍自签上游；gzip/deflate 解压；二进制体 base64。
- 录制结果写入 `traffic`（source=`proxy`），支持按任务绑定；`RequestError` / WebSocket
  握手也会记录；录制上限防止超大响应撑爆数据库。
- Bash/PowerShell 子进程自动注入 `HTTP_PROXY/HTTPS_PROXY/ALL_PROXY/NO_PROXY`（工具层 hook，
  不影响进程内的模型 API 调用）；任务启动时会把代理地址与 CA 路径写进提示词。
- 重放：`ReplayTraffic` 支持编辑方法/URL/头/体，默认不跟随重定向、跳过上游证书校验，
  结果以 `source=replay` 入表；流量页内嵌「重放请求」编辑器。
- 单元测试：HTTP 录制、HTTPS 中间人（信任 CA）、环境注入、重放落库、桌面生命周期。

### 自主任务循环（M3）
- 新增 `goal_met` 工具：智能体判定目标达成时结束任务、关闭自动推进并写入结论。
- 任务新增 `auto_run` / `auto_turns`（schema v3）。`StartTask` 开启自动推进，
  每个回合结束后自动提交下一轮（上限 8 轮），达到上限自动暂停并提示。
- 只有任务级启动/恢复会开启自动推进；用户在对话里手动提问不会触发续跑。
- 用户停止当前回合（关闭窗口中的停止/暂停）会同步暂停任务，避免刚停就被自动拉起。
- 任务详情展示「自动推进 N 轮」并可随时开关；创建/启动流程不变。
- 测试：自动推进判定、上限收敛（1 次启动 + 8 次续跑后暂停）、goal_met 结束任务、
  停止会话会暂停任务、schema 迁移与列表扫描。

### LLM 模型档案（M4）
- 新增 `llm_profiles` 表（schema v4）：名称、provider、Base URL、API Key、模型、默认标记；
  默认档案互斥（事务内清空旧标记）。
- 解析顺序：任务显式档案 → 默认档案 → 应用设置。`runStreamTurn` 在回合开始时叠加，
  provider / baseURL / apiKey / model 四个字段独立覆盖；档案删除后自动回退。
- 桌面绑定：列表/保存/删除/设默认/测试连接/生效信息查询；新增「模型」页面管理档案。
- 创建任务时可选择模型档案；测试连接复用现有 API 客户端（32 token ping）。
- 测试：档案 CRUD 与默认互斥、任务引用持久化、会话解析优先级、删除回退。

注意：API Key 以明文保存在本机 `platform.db`（目录权限 0600），这是单用户桌面应用的
本地存储取舍；不要把该数据库提交或共享。

### 报告导出与模型切换（M5）
- `FindingsCSV` / `AssetsCSV`：UTF-8 BOM、RFC 4180，公式注入（`= + - @`）自动加前缀中和。
- `ExportBundle`：ZIP 内含 `report.md`、`findings.csv`、`assets.csv`、`task.json`、`activity.json`；
  文件名清洗非法字符；桌面端通过保存对话框导出，CLI 用 `workspace report bundle <id> --out x.zip`。
- 报告页新增「导出发现 CSV」「导出任务包 ZIP」；任务详情可直接切换模型档案（默认档案 / 指定档案）。
- 测试：CSV 解析与注入中和、ZIP 内容清单、报告包含发现、桌面导出落盘与活动记录、CLI 冒烟。

### 探索意图与 HTML 报告（M6）
- 新增 `add_intent` / `update_intent` 工具：在探索图中登记具体验证意图（open/running/done/blocked），
  goal→intent 自动建边；提示词要求在动手前登记、结束或受阻后更新。
- 探索图按状态渲染：done 降低不透明度、blocked 红圈、open 虚线；图例与 tooltip 保留状态。
- HTML 报告改为结构化模板（自包含 CSS、风险 KPI、资产表、发现分区、请求/响应代码块，
  全部内容转义、可打印）；`report.html` 同时加入 ZIP 任务包。
- 版本 2.2.0。

### 授权范围与原生请求（M7，红队方向）
- 新增 `http_request` 工具：Go 原生请求，默认不跟随重定向、默认跳过 TLS 校验，
  自动写 `traffic`（source=tool）和活动流，返回状态/头/正文与 traffic id。
- **范围强制**：任务未配置 scope 时拒绝一切请求；目标不在 scope（域名后缀、通配、IP、CIDR、URL）
  时拒绝并提示申请扩展——不再依赖提示词自觉。
- 新增 `add_task_scope` 工具：智能体申请扩展范围，走标准审批（高风险），批准后写回任务 scope
  并记录活动；任务详情新增「编辑授权范围」弹窗供操作者直接维护。
- 权限分级：`http_request` 中风险、`add_task_scope` 高风险，均进入审批/审计链路。
- 测试：范围内请求落库、范围外拒绝、无范围拒绝、范围扩展的批准/拒绝/去重。
- 版本 2.3.0。

### 发现复测与归并（M8，红队方向）
- 复测：`finding_retests` 表（schema v5），记录 `still_vulnerable|fixed|inconclusive` 与说明/流量引用；
  自动联动发现状态（open/fixed/retest）并累计次数与最近复测时间。
  入口：发现详情面板、「记录复测」、智能体工具 `record_retest`（跨任务发现会被拒绝）。
- 归并：`merge_findings` 能力（当前由操作者触发）把重复发现标记为 `duplicate` + `mergedInto`，
  证据迁到主发现；统计、任务计数、报告与 ZIP 导出自动排除重复项。
- 重复检测：`report_finding` 写入后返回可能重复的 id/等级/标题；发现详情展示「可能重复」并可一键合并。
- 测试：相似发现匹配、合并（状态/证据迁移/统计/过滤）、复测状态机与历史排序、工具跨任务防护。
- 版本 2.4.0。

### 代理主机规则（M9，红队方向）
- `capture_rules` 表（schema v6）：精确主机、`*.domain`、CIDR 三种模式，`allow` / `block` 两种动作；
  block 优先，一旦存在 allow 规则则只录制命中的主机。
- 录制代理在落库前过滤（普通请求、错误、WebSocket 握手一致）；规则增删即时生效，无需重启代理。
- 桌面绑定与流量页「主机规则」弹窗；测试覆盖匹配逻辑与真实代理过滤。

### 通知通道（M10，红队方向）
- `notify_channels` / `notify_deliveries`（schema v7）：通用 Webhook 与飞书自定义机器人；
  订阅 `all / approval_requested / finding / report_generated / task_done`，可启停。
- 飞书签名：`HMAC-SHA256(key=timestamp+"\n"+secret, data="")` + base64，时间戳随消息发送。
- 事件接入：工具审批（异步，不阻塞审批弹窗）、发现写入（UI 与 agent 路径）、报告生成、任务完成/`goal_met`。
- 投递失败自动重试一次（300ms），每次结果落 `notify_deliveries`；设置页可增删改、测试、查看最近投递。
- 测试：Webhook 载荷、飞书签名载荷、5xx/非法 URL/未知类型、订阅匹配、通道 CRUD、真实发现事件端到端投递。
- 版本 2.6.0。

### 资产覆盖与未测视图（M11，红队方向）
- `TaskCoverage`：以任务资产为分母，有流量或发现记录即视为已触达；域名支持父子包含关系，
  IP 精确匹配；返回已测/未测数量、比例与未测列表。
- 智能体工具 `list_untested_assets`：输出覆盖率摘要与未触达资产清单，提示词用于规划下一步，
  避免重复测试已覆盖目标。
- 任务概览新增「资产覆盖」卡片：进度条、已测/未测/总数、前 5 个未触达候选。
- 测试：覆盖计算（父域/子域/URL/IP/空任务）、主机归一化、工具输出不含已测资产。

## 仍可继续（非本次目标）

1. **多智能体**：planner/worker 并发槽（当前为单会话串行推进 + intent 自登记）。
2. **打磨**：探索图同层角度优化、Dashboard 快捷操作、键盘流、i18n。
