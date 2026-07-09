# AutoPentest Go

[English](README.md) | [简体中文](README.zh-CN.md)

AutoPentest Go 是一个面向**授权**攻防安全与安全工程工作流的智能体助手，适用于侦察、攻击面验证、安全代码审查、事件分诊与报告撰写等场景。

它提供两种宿主形态，并共享同一套智能体核心：

- **Wails 桌面应用**（`app.go` + `main.go`，界面位于 `frontend/`）
- **Cobra CLI**（`cmd/cli`）

智能体通过 LLM 工具调用循环工作。它可以执行本地工具、编辑文件、获取网页内容、使用 LSP 上下文、管理 todo、调用 `.agents/skills/` 中的技能，并在显式权限与 Bash 命令安全层之后协调后台/子智能体任务。

> 仅在你明确获得授权的系统上使用本工具。

## 功能亮点

- 桌面端、CLI 与 headless/子智能体运行共享同一套 agent loop。
- 支持 OpenAI-compatible 与 Anthropic Provider。
- 针对 shell 命令与文件/工具执行提供本地权限模型。
- 桌面端支持会话持久化、证据捕获、记忆系统与 token 用量视图。
- 内置 MCP、插件、工具仓库、cron、worktree 与后台任务相关能力。
- 开发门禁覆盖格式检查、`go vet`、测试、race 测试、覆盖率与 lint。

## 架构

```text
                       ┌───────────────────────────────┐
                       │   internal/agentloop           │
                       │  共享回合引擎：                │
                       │  模型调用、流式输出、          │
                       │  工具调用提取、                │
                       │  工具 schema 转换、            │
                       │  stop-hook 评估                │
                       └───────────────┬───────────────┘
              ┌────────────────────────┼────────────────────────┐
              │                        │                        │
   internal/cli + internal/ui   internal/desktop       sub-agents / tool-repo
   Cobra + Bubble Tea           Wails service,         installers
   via internal/query           sessions, memory,
                                streaming UI events
              │                        │
              └──────────── internal/services: tool execution, compaction,
                            cron, worktrees, MCP, plugins, OAuth, API helpers ┘
```

核心包说明：

- `internal/agentloop` - 桌面端和 CLI 共同使用的回合执行机制。
- `internal/api` - 面向 Anthropic 与 OpenAI-compatible API 的 provider-neutral LLM 客户端。
- `internal/query` - CLI/headless 会话循环。
- `internal/desktop` - 不依赖 Wails 的桌面服务层：设置、会话、权限、MCP、流式回合、工具仓库、后台智能体与记忆。
- `internal/tools` - 内置 LLM 工具：Bash、文件读取/写入/编辑/多编辑、glob、grep、web fetch、todo、task-get、LSP、skill 与工具注册表。
- `internal/services` - 工具执行、会话压缩、cron、worktree、插件、通知、MCP、OAuth 与 API 支撑包。
- `internal/memory` - 桌面端持久化聊天与长期记忆（SQLite/FTS/vector）、上下文构建、证据提取与敏感信息脱敏。
- `internal/utils` - Bash 解析、命令安全分析、权限、Git 与文件系统工具。
- `internal/constants`、`internal/types`、`internal/hooks`、`internal/state`、`internal/tasks`、`internal/vim`、`internal/commands` - 领域类型、提示词/配置、生命周期状态、目标模式、任务管理与终端 UI 行为等支撑模块。

## 环境要求

- Go 1.26+
- 用于桌面前端的 Node.js
- 用于桌面开发/构建的 Wails CLI
- 可选：`golangci-lint`，用于 `make lint` / `make check`

## 快速开始

```bash
# CLI
make cli
./autopentest-go --help

# 或直接运行
go run ./cmd/cli --help

# 桌面开发
cd frontend && npm install && cd ..
wails dev

# 桌面生产构建
wails build
```

## 配置

运行时设置可以通过桌面设置界面、本地配置或环境变量提供。常用环境变量：

- `ANTHROPIC_API_KEY`, `ANTHROPIC_BASE_URL`
- `OPENAI_API_KEY`, `OPENAI_BASE_URL`, `OPENAI_MODEL`
- `API_PROVIDER` / `LLM_PROVIDER`

本地运行状态保存在 `.autopentest-go/` 下，并被 Git 有意忽略，因为其中可能包含 API key、本地审计日志、聊天历史与机器相关设置。

## 开发流程

```bash
make check    # fmt-check + vet + lint + test
make build    # go build ./...
make test     # go test ./...
make race     # go test -race ./...
make cover    # 生成覆盖率 profile 与 HTML 报告
make lint     # golangci-lint
make fmt      # gofmt / go fmt
make tools    # 安装 golangci-lint
make clean    # 删除本地构建/覆盖率产物
```

CI（`.github/workflows/ci.yml`）会在 push 和 pull request 上运行格式检查、`go vet`、构建、带覆盖率的测试、race 测试与 `golangci-lint`。

### Linting

Linting 使用 `.golangci.yml` 配置的 `golangci-lint`：`errcheck`、`govet`、`ineffassign`、`staticcheck`、`unused`、`revive`、`gosec`、`misspell`、`bodyclose` 与 `errorlint`。对于授权本地安全工具天然会触发的 `gosec` 规则，配置文件中用注释说明后统一排除，而不是在代码里分散隐藏。

## 仓库卫生

仓库目标是保留源码、测试、生成的 Wails 绑定与构建元数据，同时排除机器本地状态和生成产物。

已忽略示例：

- `.autopentest-go/` - 本地设置、API key、审计日志、历史记录、记忆。
- `.agents/tool-repos/` 以及大多数 `.agents/skills/` 安装内容 - 在 Go module 之外管理的本地工具/技能 clone。
- `frontend/node_modules/`、`frontend/dist/` - 前端依赖与构建产物。
- `build/bin/`、根目录二进制、覆盖率文件与扫描结果 JSON。
- `.DS_Store`、编辑器文件、`.env*`、密钥、日志与临时文件。

发布或打 tag 前建议检查：

```bash
git status --short --ignored
git grep -I -n -E 'sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}' -- .
```

## 项目结构

```text
app.go, main.go        Wails 桌面入口
cmd/cli/               CLI 入口
internal/              应用代码与测试
frontend/              Wails/Vite 桌面 UI
frontend/wailsjs/      供 UI 使用的 Wails JS/TS 生成绑定，纳入版本控制
.agents/               可选智能体技能/工具元数据；本地 clone 被忽略
build/                 Wails 应用图标与平台元数据
.github/workflows/     CI 配置
```
