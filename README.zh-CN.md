# AutoPentest Go

**纯 CLI 的红队自动化攻击代理：驱动真实安全工具、用本地工作区持久化整个攻防过程，并内置常见红队工具的适配目录。**

[English](README.md) · [简体中文](README.zh-CN.md)

[![Release](https://img.shields.io/github/v/release/expiol/autopentest-go?style=flat-square)](https://github.com/expiol/autopentest-go/releases/latest)
[![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?style=flat-square&logo=go)](https://go.dev/)
[![Interface](https://img.shields.io/badge/interface-pure%20CLI-1e1e2e?style=flat-square)](#)
[![MCP](https://img.shields.io/badge/MCP-tools%20bridge-6c5ce7?style=flat-square)](#)
[![Tests](https://img.shields.io/badge/tests-go%20test%20.%2F...-2ea043?style=flat-square)](#开发)

> [!WARNING]
> AutoPentest Go 会对真实系统执行真实命令和工具。请只测试你有授权的目标，并在任务中记录授权范围（scope）。

![AutoPentest Go 交互式 CLI 演示](docs/assets/autopentest-demo.gif)

## 为什么选择 AutoPentest Go

多数 Agent CLI 是为写代码设计的；AutoPentest Go 围绕真实红队项目的流程构建：

- **任务级作用域执行**：每个项目是一张任务，保存目标、授权范围、资产、发现、证据、流量、报告和探测图谱，全部落在本地 SQLite。
- **驱动真实工具**：Agent 直接执行 shell 命令、HTTP 请求和已安装的安全工具，并通过工作区工具沉淀可复现的发现。
- **内置工具适配目录**：收录 40 个常见红队工具包，包含使用说明、安装配方、验证命令和安全使用模式；可手工选装，也可在对话中让模型推荐并安装。
- **两套 Prompt 模板**：`aggressive` 面向本地/无限制模型，`guarded` 面向在线商用模型，按端点和模型自动选择。
- **面向长任务**：默认 30 万字符上下文预算，自动压缩并保留完整 `tool_use`/`tool_result` 配对、摘要锚点和人工 `/compact`。
- **操作者可控**：权限模式、Bash 安全策略、高风险操作确认、scope 扩展确认、Plan 模式。
- **可扩展**：MCP server 工具桥接、OpenAI 兼容服务商、内置 Skill、渐进式 Skill 加载、子代理与 Goal 模式。

## 效果演示

### 两套 Prompt 模板

`prompt-style=auto` 会在本地端点/自托管模型（Ollama、vLLM、LM Studio、llama.cpp 等）上选择 `aggressive`，在 Anthropic、OpenAI、DeepSeek、Moonshot、Groq、Mistral、Bedrock、Vertex 等在线商用端点上选择 `guarded`。

![Prompt 模板](docs/assets/prompt-templates.svg)

### 内置工具目录

```bash
autopentest tools list web
autopentest tools show nuclei
autopentest tools install nuclei httpx ffuf
autopentest tools install nuclei --run --yes   # 执行包管理器安装配方
autopentest tools ai "外部 Web 评估：子域、存活主机、漏洞验证" --limit 5
```

![工具目录](docs/assets/tool-catalog.svg)

## 安装

源码构建需要 **Go 1.26+**。Release 提供 macOS、Linux、Windows 的预构建二进制。

```bash
git clone https://github.com/expiol/autopentest-go.git
cd autopentest-go
make cli            # 生成 ./autopentest
# 或
go install ./cmd/cli
```

也可以从 [GitHub Releases](https://github.com/expiol/autopentest-go/releases/latest) 下载对应平台二进制：

```bash
# 以 macOS Apple Silicon 为例，其他平台请替换资产名
curl -L -o autopentest \
  https://github.com/expiol/autopentest-go/releases/latest/download/autopentest-darwin-arm64
chmod +x autopentest
./autopentest version
```

## 快速开始

```bash
# 1. 配置服务商 Profile
# 本地/自托管（auto 会自动选择 aggressive 模板）
autopentest config set --profile local \
  --provider openai --base-url http://127.0.0.1:11434/v1 \
  --model qwen2.5-coder --prompt-style auto --default

# 在线商用示例（DeepSeek 官方 OpenAI 兼容 API）
autopentest config set --profile deepseek \
  --provider openai --base-url https://api.deepseek.com/v1 \
  --api-key "$DEEPSEEK_API_KEY" --model deepseek-flash \
  --prompt-style auto --default

# 2. 浏览并安装工具适配
autopentest tools list --category recon
autopentest tools show nuclei
autopentest tools install nuclei httpx ffuf

# 3. 创建授权任务并进入交互会话
autopentest task create \
  --goal "评估 example.com 的外部攻击面" \
  --scope example.com
autopentest --task tsk_xxx

# 4. 或非交互运行（--json 输出可用于自动化的事件流）
autopentest -p --json --task tsk_xxx --yes \
  "枚举子域和存活的 Web 主机，然后验证高价值问题"

# 5. 导出交付物
autopentest report generate tsk_xxx --format markdown --out report.md
autopentest report generate tsk_xxx --format html --out report.html
autopentest report bundle tsk_xxx --out task.zip
```

交互式 REPL 内：

```text
> /tools list recon
> /tools install nuclei
> /task create '评估 example.com 外部安全' scope=example.com
> /goal 用已验证的证据完成本次项目
> /context
> /compact
> /report markdown
> /stats
```

## 更新提醒

AutoPentest Go 每 24 小时检查一次 GitHub Releases 是否有新版本；有更新时会在 **stderr** 打印提示，不污染 JSON stdout，也不阻塞任务执行：

```text
Update available: v3.0.4 (current v3.0.3)
Release: https://github.com/expiol/autopentest-go/releases/tag/v3.0.4
```

- 检查结果缓存在 `~/.autopentest-go/update-check.json`；网络失败静默忽略。
- 设置 `AUTOPENTEST_NO_UPDATE_CHECK=1`（或 `AUTOPENTEST_UPDATE_CHECK=0`）可完全关闭检查与提醒。

## 核心概念

| 概念 | 作用 |
| --- | --- |
| **Task** | 一次授权项目，包含目标、范围、分类、状态和工作区统计。 |
| **Workspace** | 本地 SQLite（`~/.autopentest-go/platform.db`），保存任务、资产、发现、复测、流量、证据、报告、活动和探测图谱。 |
| **Tool adapter** | 目录中的工具包会渲染为 `~/.autopentest-go/skills/<name>/SKILL.md`，包含安装配方与使用说明。 |
| **Prompt template** | `aggressive` / `guarded` 两种工作姿态；显式配置优先于自动选择。 |
| **Context budget** | 按字符计算的上下文预算（默认 300,000），支持自动压缩和手动 `/compact`。 |
| **Permission model** | 工具权限模式（`default`、`acceptEdits`、`bypassPermissions`、`plan`）、Bash 安全检查与确认提示。 |
| **MCP bridge** | 会话启动时连接已配置的 MCP server，把远端工具暴露为 `mcp__<server>__<tool>`。 |
| **Goal mode** | Stop-guard 循环：模型评估器判定未完成时自动续跑，直到目标完成或阻塞。 |

## Prompt 模板

```bash
autopentest prompt styles                       # 查看模板说明与自动选择规则
autopentest prompt show --style aggressive      # 预览本地/无限制模板
autopentest prompt show --style guarded         # 预览在线模型保护模板
autopentest --prompt-style guarded -p "..."     # 单次运行覆盖
```

自动选择（`prompt-style=auto`）：

| 条件 | 模板 |
| --- | --- |
| `localhost` / `127.0.0.1` / `ollama` / `vllm` / LM Studio / `.local` 端点 | `aggressive` |
| 未知的自定义 OpenAI 兼容端点 | `aggressive` |
| Anthropic / OpenAI / DeepSeek / Moonshot / Groq / Mistral / 硅基流动 / DashScope / OpenRouter 等托管端点 | `guarded` |
| 显式 `--prompt-style` 或配置中保存的值 | 以显式值为准 |

`guarded` 模板保持同样的攻击目标，但补充授权语境、范围约束、保守速率、证据留存、敏感信息脱敏和修复建议；同时明确要求模型不要因为“怕出错”而用重复确认问题拖延已授权范围内的 PoC 验证。

## 支持的服务商

| 服务商 | 配置方式 |
| --- | --- |
| Anthropic | `--provider anthropic --model claude-...` |
| OpenAI / OpenAI 兼容 | `--provider openai --base-url <endpoint>/v1 --model <id>` |
| DeepSeek 官方 API | `--provider openai --base-url https://api.deepseek.com/v1 --model deepseek-flash`（或 `deepseek-v4-pro`） |
| 本地 Ollama / vLLM / LM Studio / llama.cpp | `--provider openai --base-url http://127.0.0.1:<port>/v1 --model <local-model>` |
| Bedrock / Vertex / Foundry | `--provider bedrock|vertex|foundry`（配合各自环境变量/凭证） |

也可以通过环境变量提供凭证（`ANTHROPIC_API_KEY`、`OPENAI_API_KEY`、`OPENAI_BASE_URL`、`OPENAI_MODEL` 等）。API Key 以 `0600` 权限保存于 `config.json`，`config show` 会做掩码显示。

## CLI 命令

| 命令 | 用途 |
| --- | --- |
| `autopentest [prompt]` | 交互式 REPL（可带初始 prompt） |
| `autopentest -p "..."` | 非交互单次运行；`--json` 输出 JSON 事件流 |
| `autopentest config show/set/use/profiles/delete-profile` | 管理配置和服务商 Profile |
| `autopentest tools list/search/show/install/uninstall/ai` | 浏览、查看、安装工具适配 |
| `autopentest task list/create/show/scope` | 管理任务与授权范围 |
| `autopentest finding list` / `asset list` | 查看发现与资产 |
| `autopentest report generate/bundle/findings-csv` | 生成 Markdown/HTML 报告、CSV、ZIP 包 |
| `autopentest stats` | 工作区统计 |
| `autopentest prompt show/styles` | 查看 Prompt 模板与自动选择 |
| `autopentest doctor` | 检查配置、工作区、目录、适配器和二进制 |
| `autopentest mcp list/tools` | 查看 MCP server 和可用工具 |
| `autopentest version` | 输出版本 |

### 常用参数

`--profile`、`--provider`、`--base-url`、`--api-key`、`--model`、`--prompt-style`、`--workflow`、`--permission-mode`、`--max-turns`、`--context-chars`、`--task`、`--session-id`、`--cwd`、`--yes`、`-p/--print`、`--json`、`-d/--debug`、`-v/--verbose`。

### REPL Slash 命令

`/help`、`/status`、`/model`、`/profile`、`/prompt`、`/mode`、`/permissions`、`/tools`、`/task`、`/finding`、`/report`、`/goal`、`/stats`、`/context [set <chars>]`、`/compact`、`/doctor`、`/clear`、`/exit`。

工作流快捷命令：`/attack`、`/recon`、`/audit`、`/analysis`、`/report [prompt]`。

## 配置与目录布局

```text
~/.autopentest-go/
├── config.json           服务商 Profile 和配置（0600）
├── platform.db           工作区：任务/资产/发现/证据/流量/报告/活动
├── settings.json         兼容旧版设置（保留迁移兼容）
├── update-check.json     缓存的版本检查结果（0600）
├── skills/               已安装工具适配 SKILL.md
├── tools/installed.json  适配安装状态
├── tools/catalog.d/      自定义适配包（可选 *.json）
├── mcp.json              MCP server 配置（可选）
└── scratchpad/           受管临时目录
```

环境变量：`ANTHROPIC_API_KEY`、`ANTHROPIC_BASE_URL`、`OPENAI_API_KEY`、`OPENAI_BASE_URL`、`OPENAI_MODEL`、`AUTOPENTEST_MODEL`、`AUTOPENTEST_PROMPT_STYLE`、`AUTOPENTEST_CONTEXT_CHARS`、`AUTOPENTEST_HOME`、`AUTOPENTEST_NO_UPDATE_CHECK`、`AUTOPENTEST_MCP_CONFIG`。

上下文预算默认 `300000` 字符，可用 `autopentest config set --context-chars <n>`、`--context-chars`、`AUTOPENTEST_CONTEXT_CHARS` 或 `/context set <n>` 调整。接近预算时旧消息会压缩成摘要，同时保留最新的完整工具调用序列；`/context` 查看用量，`/compact` 立即触发半预算压缩。会话中途切换模型、Prompt、工作流或上下文预算不会丢失对话状态。

## 架构

```text
cmd/cli/                 Cobra 入口与子命令（config/tools/task/report/prompt/doctor/mcp）
internal/
  cli/                   REPL、print 模式、权限确认、Slash 命令、诊断
  prompt/                两套 Prompt 模板与自动选择
  catalog/               内置适配目录、安装状态与 SKILL.md 渲染
  query/                 模型 <-> 工具循环与上下文压缩
  agentloop/             单轮模型调用与 stop hook
  api/                   Anthropic / OpenAI 兼容客户端
  tools/                 内置工具、工作区工具、目录工具、MCP 桥接
  platform/              工作区领域模型（任务/资产/发现/证据/报告/图谱）
  settings/              config.json 与服务商 Profile
  services/              工具执行、结果截断、MCP 客户端/管理器
  state/ hooks/ tasks/   Goal stop-guard、Hook、后台子任务
  update/                GitHub Release 更新检查（缓存 + 关闭开关）
  utils/ storage/ types/ 权限、Shell 安全、目录布局、共享类型
docs/ARCHITECTURE.md     设计决策与开源项目参考
docs/TOOL-CATALOG.md     适配目录说明与清单
```

设计参考了 ARTEX、PentAGI、HexStrike AI、ProjectDiscovery 工具链、pi-mono / pi coding agent、Shannon、CAI、OpenAI Codex CLI、opencode、Crush/Cline 和 GoReleaser。详见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。

## 开发

```bash
make build      # 编译全部包
make test       # 全量测试
make check      # fmt-check + vet + test
make race       # Race 检测
make lint       # golangci-lint
make dist       # 交叉编译 5 个平台到 dist/ 并生成 checksums.txt
```

测试套件包含黑盒 CLI E2E：配置/Prompt/doctor、工具目录安装与自定义配方、工作区/报告导出、scope 约束、Bash 权限确认、长任务多次压缩、max-turns 失败、子代理、Plan 模式、MCP 工具、Skill 加载与更新提醒。
