# AutoPentest Go — ARTEX 式单机平台重构计划

> 状态：执行中 · 分支 `refactor/artex-desktop` · 基线 tag `pre-artex-refactor-20261030`
> 参考：ARTEX（github.com/RuoJi6/ARTEX）的领域模型与交互组织方式；
> 目标形态：**单机桌面应用**（Wails 单二进制，无独立 Web 平台），CLI 保留。

## 1. 决策

| 议题 | 结论 |
| --- | --- |
| 形态 | Wails 桌面为唯一 GUI；前端构建产物 `go:embed` 进二进制；不跑 HTTP 服务 |
| 引擎 | 保留并迁移现有 `internal/agentloop`、`tools`、`memory`、`api`、`services`、`tasks` |
| 产品层 | 按 ARTEX 领域重写：任务/资产/发现/证据/审批/流量/报告/活动流/探索图 |
| 存储 | SQLite 单文件 `platform.db`，与 `usage.db` 并列；沿用 `ncruces/go-sqlite3` 驱动 |
| 前端 | Vue 3 + Vite + 原生 CSS（无重型 UI 框架），ARTEX 式侧边栏 + 页面 |
| 破坏性 | 允许；旧 `frontend/src/main.js`（压缩产物，源码已丢失）整体替换 |

## 2. 目标模块

```
cmd/cli/                    CLI（保留，新增 task/finding/report 子命令）
app.go, main.go             Wails 入口与绑定
internal/
  platform/                 ★ 新增：平台域
    types.go                领域类型（Task/Asset/Finding/Evidence/Approval/Traffic/Report/Activity/Graph）
    schema.go               SQLite DDL + 迁移
    store.go                仓储（CRUD、统计、图查询）
    service.go              领域服务（任务生命周期、报告生成、活动记录）
  desktop/                  扩展：平台服务注入、事件桥接、审批落库
  agentloop/ tools/ memory/ api/ services/ tasks/   引擎（迁移，保持行为）
frontend/                   ★ 重写：Vue 3 + Vite 源码
  src/main.js, App.vue
  src/pages/{Dashboard,Tasks,TaskDetail,Findings,Assets,Traffic,Approvals,Reports,Chat,Settings}.vue
  src/lib/{api.js,bridge.js,format.js}
docs/refactor/              本目录：ARTEX 架构分析、现状分析、计划、API 契约
```

## 3. 领域模型（简化自 ARTEX）

- **Task**：一次授权评估。`goal`、`scope[]`、`status(queued|running|paused|done|failed|stopped)`、
  关联 `sessionId`、分类、LLM profile。
- **Asset**：`domain|ip|url|service|app|endpoint`，去重键 `(task_id,type,value)`。
- **Finding**：标题/等级/置信度/状态/CVSS/CVE/复现/影响/修复/请求响应/证据链。
- **Evidence**：命令输出、HTTP 报文、文件、截图；记录 SHA-256 便于溯源。
- **Approval**：工具调用审批（ARTEX 的 intercept approval 的桌面等价物），落库并可回放。
- **Traffic**：HTTP 录制记录（MCP/Bash 代理与后续 MITM 代理共用表）。
- **Report**：由发现与资产生成的 Markdown/HTML 报告。
- **Activity**：追加式时间线（seq 单调），驱动任务详情页实时消息。
- **Graph**：`nodes(goal|intent|fact|finding|hint)` + `edges(spawns|derived_from|yields|proves)`，
  用于「探索链路」视图。

## 4. 迁移阶段

- **M0 基线**：打 tag、分支、清理无关产物、`go` 指令降到 1.26（本机 1.26.3 可编译）。✅
- **M1 平台骨架**：`internal/platform` 类型/存储/服务 + 单元测试；桌面绑定；
  Dashboard/Tasks/Findings/Assets/Approvals/Traffic/Reports 页面；任务启动复用现有 turn 管线。
- **M2 引擎接线**：把会话事件映射为 activity；审批请求落库并可决策；证据→发现；
  Agent 工具 `report_finding` / `insert_assets` / `list_findings` / `record_fact`。
- **M3 流量与拦截**：本地 HTTP 录制代理（可选启用）+ 审批规则；请求重放。
- **M4 报告与打磨**：报告模板、导出、图表、搜索、键盘流。

## 5. 验收

1. `make build`（或 `go build ./...`）通过；`go test ./internal/platform/... ./internal/desktop/...` 通过。
2. `wails build` 产出单二进制，UI 可完成：建任务 → 运行 → 看活动流 → 看发现/证据 → 生成报告。
3. 旧 CLI 行为不回退；新增 `autopentest task|finding|report` 子命令可用。

## 6. 风险

- Wails 绑定方法签名变化 → 前端 `bridge.js` 单点适配，禁止散落 `window.go` 调用。
- 事件风暴（token 级流式）→ activity 只在消息/工具/状态粒度落库，token 流仍走 chat 事件。
- SQLite 单写者 → 与 memory 一样 `MaxOpenConns(1)` + WAL + busy_timeout。
