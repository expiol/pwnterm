# AutoPentest Go

[English](README.md) | [简体中文](README.zh-CN.md)

AutoPentest Go 是面向授权攻防安全与安全工程的智能体工作台。

项目在同一套可调用工具的 LLM 运行时之上，提供 Wails 桌面应用和 Cobra CLI。智能体可以检查代码库、运行本地工具、管理证据、协调后台智能体，并在本地权限模型下生成技术结论。

> 仅在你拥有或明确获得授权的资产上使用 AutoPentest Go。

## 能做什么

- **侦察编排**：驱动本地 CLI 与 MCP 工具，完成资产发现、服务验证、爬取和截图流程。
- **攻击面验证**：把命令输出、Web 上下文、文件内容和 LSP 数据整合进交互式评估循环。
- **安全代码审查**：读取和修改仓库文件，搜索符号，追踪实现路径，并总结安全影响。
- **事件分诊**：收集上下文，保留证据，运行可复现检查，并维护调查状态。
- **报告撰写**：基于会话上下文与证据生成清晰的技术发现。
- **能力扩展**：从 `.agents/skills/` 加载技能，连接 MCP server，并管理本地工具仓库。

## 使用入口

### 桌面应用

桌面应用使用 Wails 构建，前端为 Vite 打包的原生 TypeScript/JS（不依赖 UI 框架）。

它支持持久化会话、流式响应、附件、权限确认、证据捕获、记忆管理、token 用量视图、cron 任务、MCP server 与工具仓库管理。

```bash
cd frontend && npm install && cd ..
wails dev
```

也可以使用 Makefile 封装：

```bash
make desktop-dev
```

构建生产桌面包：

```bash
wails build
```

或：

```bash
make desktop-build
```

### CLI

CLI 位于 `cmd/cli`，支持交互模式与 print 模式。

```bash
make cli
./autopentest-go --help
```

示例：

```bash
# 启动交互式会话
./autopentest-go

# 单次提示并输出结果
./autopentest-go -p "Review this repository for command-injection risks"

# 指定 provider 和 model
./autopentest-go --provider openai --model gpt-4o -p "Summarize the exposed attack surface"

# 查看已配置的 MCP server
./autopentest-go mcp list
```

## 工作原理

```text
Desktop UI / CLI
       │
       ▼
internal/agentloop
  模型调用 · 流式输出 · 工具调用提取 · schema 转换 · stop hook
       │
       ├── internal/api       Anthropic 与 OpenAI-compatible client
       ├── internal/tools     Bash、文件、搜索、Web、LSP、技能、任务
       ├── internal/services  执行、压缩、MCP、插件、cron、OAuth
       ├── internal/desktop   会话、设置、权限、记忆、事件
       ├── internal/query     CLI 与 headless 会话引擎
       └── internal/memory    SQLite/FTS/vector 记忆、证据、脱敏
```

agent loop 将模型交互与工具执行解耦。桌面端和 CLI 负责界面与会话体验，共享服务负责权限、压缩、MCP、插件、worktree、通知与持久化。

## 安装

### 环境要求

- Go 1.26+
- Node.js
- 桌面构建所需 Wails CLI
- Anthropic 或 OpenAI-compatible API key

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

### 开发检查

根目录的 Wails package 会嵌入 `frontend/dist`，因此 fresh clone 后可以先运行不依赖桌面前端产物的后端检查：

```bash
make build
make test
```

如需验证包括根目录桌面 package 在内的所有 Go package，先构建前端产物：

```bash
make test-all
```

## 配置

运行时可通过桌面设置界面、环境变量或项目级配置指定。

| 变量 | 用途 |
| --- | --- |
| `ANTHROPIC_API_KEY` | Anthropic API key |
| `ANTHROPIC_BASE_URL` | 自定义 Anthropic-compatible endpoint |
| `OPENAI_API_KEY` | OpenAI 或 OpenAI-compatible API key |
| `OPENAI_BASE_URL` | OpenAI-compatible endpoint |
| `OPENAI_MODEL` | 默认 OpenAI-compatible model |
| `AUTOPENTEST_MODEL` | 默认模型覆盖 |
| `API_PROVIDER`, `LLM_PROVIDER`, `AI_PROVIDER` | provider 选择 |
| `AUTOPENTEST_PERMISSION_MODE` | 工具权限模式 |
| `AUTOPENTEST_VERBOSE`, `AUTOPENTEST_DEBUG` | 运行诊断输出 |

项目级覆盖可写入 `.autopentest/project.json`：

```json
{
  "model": "claude-sonnet-4-20250514",
  "permissionMode": "default",
  "allowedTools": ["Read", "Grep", "Glob", "Bash", "WebFetch"],
  "ignorePatterns": ["frontend/node_modules", "frontend/dist"]
}
```

应用状态存放在 `.autopentest-go/`，包括本地设置、会话、审计日志、记忆与证据导出。

## 工具模型

AutoPentest Go 不是单一扫描器，而是一个受控的智能体运行时，可组合多种安全与工程工具。

内置工具包括：

- 通过 `Bash` 执行 shell 命令
- 文件读取、写入、编辑、glob 与 grep
- Web fetch 与上下文获取
- 基于 LSP 的符号和诊断能力
- todo、task、后台智能体与 cron 工具
- 技能发现与执行
- 以 `mcp__*` 暴露的 MCP 工具

技能位于 `.agents/skills/`。工具仓库可以安装并转换成本地技能，用于复用稳定流程。

## 项目结构

```text
app.go, main.go        Wails 桌面入口
cmd/cli/               Cobra CLI 入口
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
