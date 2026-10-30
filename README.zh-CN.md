<div align="center">

# AutoPentest Go

**面向攻防安全、红队作业与安全工程的智能体工作台。**

在同一套「可调用工具的 LLM 运行时」之上，同时提供 Wails 桌面应用与 Cobra CLI —— 智能体可以检查代码、运行本地工具、保全证据、协调后台智能体，并在本地权限模型约束下生成技术结论。

[English](README.md)&nbsp;·&nbsp;[简体中文](README.zh-CN.md)

[![CI](https://github.com/expiol/autopentest-go/actions/workflows/ci.yml/badge.svg)](https://github.com/expiol/autopentest-go/actions/workflows/ci.yml)
![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)
![Interface](https://img.shields.io/badge/界面-桌面端%20%2B%20CLI-6f42c1)
![Platform](https://img.shields.io/badge/平台-macOS%20·%20Windows%20·%20Linux-555)

<img src="docs/images/desktop-timeline.png" alt="AutoPentest Go 桌面端 —— 交互式安全验证时间线" width="880" />

</div>

> [!WARNING]
> AutoPentest Go 会对真实系统执行命令与工具。使用方式与是否符合相关法律法规，由使用者自行负责。

---

## 目录

- [核心能力](#核心能力)
- [运行截图](#运行截图)
- [使用入口](#使用入口)
- [架构](#架构)
- [安装](#安装)
- [配置](#配置)
- [工具模型](#工具模型)
- [开发](#开发)
- [项目结构](#项目结构)
- [使用说明](#使用说明)

## 核心能力

- **侦察编排** —— 驱动本地 CLI 与 MCP 工具，完成资产发现、服务验证、爬取与截图流程。
- **攻击面验证** —— 把命令输出、Web 上下文、文件内容与 LSP 数据汇入同一条交互式评估循环。
- **安全代码审查** —— 读取与修改仓库文件、搜索符号、追踪实现路径，并总结安全影响。
- **事件分诊** —— 收集上下文、保全证据、运行可复现检查，并跨轮次维护调查状态。
- **报告撰写** —— 基于会话上下文与证据生成清晰的技术发现。
- **受控执行** —— 每一次编辑、外部访问与工具调用都经过本地权限模型、沙箱策略与审计日志。
- **评估工作区** —— 任务、资产、发现、证据、审批、流量与报告落在同一个本地工作区，跨会话可追溯。
- **流量录制与重放** —— 内置 MITM 录制代理，自动注入工具子进程代理环境，支持编辑后重放请求。
- **自主推进** —— 任务启动后按回合自动续跑（有上限），目标达成时由智能体调用 `goal_met` 收尾。
- **授权范围约束** —— `http_request` 强制只请求 scope 内目标，范围外需智能体申请、人工审批。
- **发现复测与归并** —— 复测历史驱动状态流转，重复发现可归并并自动从统计/报告中排除。
- **资产覆盖** —— 按任务统计已触达/未触达资产，智能体可据此选择下一步目标。
- **可扩展设计** —— 从 `~/.autopentest-go/skills/` 加载全局技能、连接 MCP server、管理本地工具仓库。

## 评估工作区

桌面端围绕「任务（一次授权评估）」组织全部产出，页面与数据一一对应：

| 页面 | 作用 |
| --- | --- |
| 总览 | 任务/资产/发现/待审批计数、风险分布、最近任务与发现 |
| 任务 | 任务列表与创建；启动、暂停、继续、停止；进入任务工作台 |
| 任务详情 | 概览、活动流、探索图、发现、资产、流量、审批、报告、证据 |
| 发现 | 跨任务筛选、编辑、导出；按严重级别与状态管理 |
| 资产 | 已发现的域名/IP/URL/服务，去重并可追溯 |
| 流量 | 本地录制代理（HTTP/HTTPS MITM）、主机允许/阻断规则、请求重放 |
| 审批 | 高风险工具调用的人工决策队列（允许/拒绝） |
| 报告 | 一键生成 Markdown / HTML 评估报告 |
| 对话 | 与智能体的实时会话：流式文本、工具卡片、审批卡片 |
| 模型 | 模型档案（provider / endpoint / model）管理，任务可绑定专用档案 |

智能体通过内置工具 `report_finding`、`insert_assets`、`list_findings`、`list_assets`、`record_fact`
把结果写回工作区，而不是只停留在聊天记录里；`add_intent` / `update_intent` 会把每一步验证意图
登记到探索图，`goal_met` 在目标达成时收尾。

<table>
  <tr>
    <td width="50%"><img src="docs/images/refactor/dashboard.png" alt="总览" /><br /><sub><b>总览</b> —— 任务/资产/发现/审批与风险分布。</sub></td>
    <td width="50%"><img src="docs/images/refactor/task-detail.png" alt="任务详情" /><br /><sub><b>任务详情</b> —— 活动流、探索图与风险分布。</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/images/refactor/findings.png" alt="发现" /><br /><sub><b>发现</b> —— 跨任务筛选、编辑与导出。</sub></td>
    <td width="50%"><img src="docs/images/refactor/approvals.png" alt="审批" /><br /><sub><b>审批</b> —— 高风险工具调用的人工决策。</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/images/refactor/traffic.png" alt="流量" /><br /><sub><b>流量</b> —— MITM 录制、代理状态与请求重放。</sub></td>
    <td width="50%"><img src="docs/images/refactor/chat.png" alt="对话" /><br /><sub><b>对话</b> —— 流式回复、工具卡片与审批卡片。</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/images/refactor/models.png" alt="模型" /><br /><sub><b>模型</b> —— 模型档案、默认端点与连接测试。</sub></td>
    <td width="50%"></td>
  </tr>
</table>

## 运行截图

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/images/desktop-chat.png" alt="会话工作台" /><br />
      <sub><b>会话工作台</b> —— slash 命令工作流、流式响应与会话历史。</sub>
    </td>
    <td width="50%" valign="top">
      <img src="docs/images/desktop-evidence.png" alt="证据抽屉" /><br />
      <sub><b>证据抽屉</b> —— 运行过程中实时捕获的发现，附带严重级别、来源与置信度。</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/images/desktop-permissions.png" alt="权限与沙箱模式" /><br />
      <sub><b>权限与沙箱控制</b> —— 审批模式、沙箱范围与高危操作二次确认。</sub>
    </td>
    <td width="50%" valign="top">
      <img src="docs/images/desktop-mcp.png" alt="MCP server 管理" /><br />
      <sub><b>MCP server</b> —— 连接 Model Context Protocol server，向每个会话注入工具。</sub>
    </td>
  </tr>
</table>

## 使用入口

AutoPentest Go 在同一套运行时之上提供两个前端，因此无论使用窗口还是终端，行为、权限与持久化都保持一致。

### 桌面应用

使用 [Wails](https://wails.io/) 构建，前端为 Vite 打包的原生 TypeScript/JS（不依赖 UI 框架）。支持持久化会话、流式响应、附件、权限确认、证据捕获、记忆管理、token 用量视图、cron 任务、MCP server 与工具仓库管理。

```bash
# 开发模式（热重载）
cd frontend && npm install && cd ..
wails dev            # 或：make desktop-dev

# 生产构建
wails build          # 或：make desktop-build
```

### CLI

CLI 位于 `cmd/cli`，支持交互模式与非交互（`--print`）模式。

```bash
make cli
./autopentest-go --help
```

```text
Usage:
  autopentest [flags] [prompt]
  autopentest [command]

Available Commands:
  completion  Generate the autocompletion script for the specified shell
  help        Help about any command
  mcp         MCP server management
  version     Print version information

Flags:
  -d, --debug                    Enable debug mode
  -m, --model string             Model to use (e.g., claude-sonnet-4-20250514 or gpt-4o)
      --permission-mode string   Permission mode (default, acceptEdits, bypassPermissions)
  -p, --print                    Print mode (non-interactive)
      --provider string          API provider to use (anthropic, openai)
  -v, --verbose                  Enable verbose output
```

示例：

```bash
# 启动交互式会话
./autopentest-go

# 单次提示并输出结果
./autopentest-go -p "Review this repository for command-injection risks"

# 指定 provider 与 model
./autopentest-go --provider openai --model gpt-4o -p "Summarize the exposed attack surface"

# 查看已配置的 MCP server
./autopentest-go mcp list

# 工作区：无头查看与生成报告
./autopentest-go workspace task list
./autopentest-go workspace task create --goal "评估 example.com 外部攻击面" --scope example.com
./autopentest-go workspace finding list --task tsk_xxx
./autopentest-go workspace report generate tsk_xxx --format markdown --out report.md
./autopentest-go workspace report bundle tsk_xxx --out task.zip
./autopentest-go workspace report findings-csv tsk_xxx --out findings.csv
```

## 架构

agent loop 将模型交互与工具执行解耦。桌面端与 CLI 负责界面与会话体验，共享服务负责权限、压缩、MCP、插件、worktree、通知与持久化。

```text
             桌面 UI (Wails)              CLI / headless (Cobra)
                      \                    /
                       \                  /
                    ┌────────────────────────┐
                    │   internal/agentloop    │  模型调用 · 流式输出 ·
                    │      共享回合引擎        │  工具调用提取 ·
                    └────────────────────────┘  schema 转换 · stop hook
                                 │
      ┌───────────────┬──────────┼───────────┬────────────────┐
      ▼               ▼          ▼           ▼                ▼
 internal/api    internal/tools  internal/  internal/desktop  internal/memory
 Anthropic 与    Bash · 文件 ·   services   会话 · 设置 ·      SQLite/FTS/vector
 OpenAI-compat   搜索 · Web ·    执行 · 压缩 权限 · 记忆 ·     记忆 · 证据 ·
 client          LSP · 技能 ·    · MCP ·    事件              脱敏
                 任务            插件 ·
                                 cron · OAuth
```

## 安装

### 环境要求

- **Go** 1.26+
- **Node.js**（桌面构建需要）
- **Wails CLI**（桌面构建需要）—— `go install github.com/wailsapp/wails/v2/cmd/wails@latest`
- **Anthropic** 或 **OpenAI-compatible** API key

### 从源码构建

```bash
git clone https://github.com/expiol/autopentest-go.git
cd autopentest-go
make cli
```

不构建直接运行：

```bash
go run ./cmd/cli --help
```

## 配置

运行时可通过桌面设置界面、环境变量或项目级配置指定。桌面端的 **Model access** 面板把 provider、endpoint、model 与工具轮次策略集中在一处。

<div align="center">
  <img src="docs/images/desktop-provider.png" alt="Model access / LLM provider 设置" width="820" />
</div>

### 环境变量

| 变量 | 用途 |
| --- | --- |
| `ANTHROPIC_API_KEY` | Anthropic API key |
| `ANTHROPIC_BASE_URL` | 自定义 Anthropic-compatible endpoint |
| `OPENAI_API_KEY` | OpenAI 或 OpenAI-compatible API key |
| `OPENAI_BASE_URL` | OpenAI-compatible endpoint |
| `OPENAI_MODEL` | 默认 OpenAI-compatible model |
| `AUTOPENTEST_MODEL` | 默认模型覆盖 |
| `API_PROVIDER`、`LLM_PROVIDER`、`AI_PROVIDER` | provider 选择 |
| `AUTOPENTEST_PERMISSION_MODE` | 工具权限模式 |
| `AUTOPENTEST_VERBOSE`、`AUTOPENTEST_DEBUG` | 运行诊断输出 |
| `AUTOPENTEST_HOME` | 统一应用目录覆盖；默认 `~/.autopentest-go` |

### 项目级覆盖

运行 `/init` 后，项目级覆盖写入
`~/.autopentest-go/projects/<project-id>/project.json`，不会在当前项目目录创建运行时文件：

```json
{
  "model": "claude-sonnet-4-20250514",
  "permissionMode": "default",
  "allowedTools": ["Read", "Grep", "Glob", "Bash", "WebFetch"],
  "ignorePatterns": ["frontend/node_modules", "frontend/dist"]
}
```

所有应用自有状态统一存放在 `~/.autopentest-go/`：

```text
~/.autopentest-go/
├── settings.json                 桌面设置
├── config.json                   CLI / API 配置
├── usage.db                      会话、记忆与证据数据库
├── platform.db                   工作区：任务/资产/发现/审批/流量/报告/活动流
├── audit.log                     审计日志
├── skills/                       已启用的全局 Skills
├── disabled-skills/              已停用的 Skills
├── tool-repos/                   安全工具仓库
├── plugins/                      全局插件
├── plugin-cache/                 插件缓存
├── tasks/                        后台任务输出
├── rules/global.md               全局规则
├── projects/<project-id>/        项目配置、MCP、规则与插件
├── worktrees/<project-id>/       受管 Git worktrees
└── legacy/                       迁移后保留的旧数据
```

旧的 XDG/macOS 路径以及项目中的 `.autopentest-go/`、`.autopentest/`、
`.agents/skills/`、`.agents/tool-repos/`、`.mcp.json` 和
`.claude/worktrees/` 会在启动时迁移到统一目录。

## 工具模型

AutoPentest Go 不是单一扫描器，而是一个受控的智能体运行时，可组合多种安全与工程工具。

内置工具包括：

- 通过 `Bash` 执行 shell 命令
- 文件读取、写入、编辑、glob 与 grep
- Web fetch 与上下文获取
- 基于 LSP 的符号与诊断能力
- todo、task、后台智能体与 cron 工具
- 技能发现与执行
- 以 `mcp__*` 暴露的 MCP 工具

技能位于 `~/.autopentest-go/skills/`。工具仓库统一位于
`~/.autopentest-go/tool-repos/`，可以安装并转换成跨项目复用的本地技能。

## 开发

根目录的 Wails package 会嵌入 `frontend/dist`，因此 fresh clone 后可先运行不依赖桌面前端产物的后端检查：

```bash
make build     # 构建 Go CLI/library package
make test      # 运行不依赖 frontend/dist 的测试
make check     # fmt-check + vet + lint + test（完整本地校验门）
```

如需验证包括根目录桌面 package 在内的所有 Go package，先构建前端产物：

```bash
make test-all  # 先 frontend-build，再 go test ./...
```

CI 会在每次 push 与 pull request 上运行构建、测试（含覆盖率）、race 检测与 `golangci-lint`。

## 项目结构

```text
app.go, main.go        Wails 桌面入口
cmd/cli/               Cobra CLI 入口
internal/platform/     工作区领域（任务/资产/发现/证据/审批/流量/报告/活动流/探索图）
frontend/src/pages/     Vue 3 页面（总览/任务/发现/资产/流量/审批/报告/对话/设置）
internal/agentloop/    共享回合引擎
internal/api/          模型 provider client
internal/tools/        内置工具实现
internal/services/     执行、MCP、插件、cron、OAuth、worktree
internal/desktop/      桌面服务层
internal/query/        CLI/headless 会话循环
internal/memory/       记忆、证据、检索、脱敏
frontend/              Wails/Vite 桌面前端
frontend/wailsjs/      生成的 Wails 绑定
.agents/               可选技能与工具元数据
```

## 使用说明

AutoPentest Go 定位为红队 / 进攻性安全工作台：攻击面验证、渗透测试、防御工程、代码审查与事件响应。除非你完全清楚关闭后的影响，否则请保持权限模型与沙箱开启，并将审计日志作为作业记录的一部分留存。
