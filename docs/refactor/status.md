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

## 下一阶段（M4）

1. **LLM 档案与故障转移**：多 profile、任务级链、token 记录页（`llm_usage`）。
2. **报告打磨**：HTML 模板、CSV/JSON 导出、按任务打包 ZIP。
3. **多智能体**：planner/worker 并发槽与 intent 队列（当前为单会话串行推进）。
4. **打磨**：探索图布局（同层角度分散）、Dashboard 快速操作、键盘流、i18n。
