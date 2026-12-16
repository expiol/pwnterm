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
- **三档 Provider Prompt 模板**：`aggressive` 面向本地/无限制模型，`relaxed` 面向国产/区域服务商（DeepSeek/Kimi/Qwen/GLM/...），`guarded` 面向 GPT/Claude 等全球托管模型，按 provider 自动选择。
- **开箱引导、重试与回退**：`autopentest setup` 首次运行向导、pi 风格重试/退避（`Retry-After`、`x-should-retry`、指数退避）、配额/鉴权/模型错误按 profile 顺序回退，以及 provider 级 HTTP 重试。
- **面向长任务**：默认 30 万字符上下文预算，自动压缩并保留完整 `tool_use`/`tool_result` 配对、摘要锚点和人工 `/compact`。
- **操作者可控**：权限模式、Bash 安全策略、高风险操作确认、scope 扩展确认、Plan 模式。
- **可扩展**：MCP server 工具桥接、OpenAI 兼容服务商、内置 Skill、渐进式 Skill 加载、子代理与 Goal 模式。

## 效果演示

### 按 Provider 分档的 Prompt 模板

`prompt-style=auto` 在本地端点/自托管模型（Ollama、vLLM、LM Studio、llama.cpp 等）上选择 `aggressive`；在国产/区域服务商与模型家族（DeepSeek、Moonshot/Kimi、DashScope/Qwen、智谱/GLM、硅基流动、MiniMax、百川，以及经由网关的 Qwen/DeepSeek）上选择 `relaxed`；在 GPT/Claude/Gemini/Groq/Mistral/Bedrock/Vertex 等全球托管模型上选择 `guarded`。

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

一键安装（macOS / Linux；下载对应 release 二进制并校验 SHA-256）：

```bash
curl -fsSL https://raw.githubusercontent.com/expiol/autopentest-go/main/scripts/install.sh | sh
```

Homebrew tap：

```bash
brew tap expiol/tap
brew install autopentest-go
```

npm 包（postinstall 下载并校验平台二进制）：

```bash
npm install -g autopentest-go
```

源码构建需要 **Go 1.26+**，也可以直接下载 [GitHub Releases](https://github.com/expiol/autopentest-go/releases/latest) 资产：

```bash
go install ./cmd/cli
# 或 make cli
```

三种分发方式都暴露同一个裸命令：`autopentest`。首次运行且未配置时会自动进入服务商引导向导（`autopentest setup`），不会再因为缺少 API Key 直接报错。

## 快速开始

```bash
# 1. 首次引导：交互选择本地 / 国产 / 全球服务商并填写 Key
autopentest setup
# 非交互示例：
autopentest setup --provider deepseek --api-key "$DEEPSEEK_API_KEY" --yes
autopentest setup --provider ollama --profile local --yes
autopentest setup --list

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

## 内置 Agent 工具

AutoPentest Go 提供 **31 个内置 Agent 工具**（外加动态连接的 MCP 工具）以及 **40 个内置适配器包**。`autopentest tools builtin` 列出当前 Agent 工具面与元数据（`--json` 机器可读）；`autopentest tools list` 浏览适配器目录。

| 分类 | 工具 |
| --- | --- |
| Shell / 文件 | `Bash`、`Read`、`Write`、`Edit`、`MultiEdit`、`Glob`、`Grep`、`WebFetch` |
| 计划 / 委派 | `TodoWrite`、`TaskGet`、`Agent`、`AskUserQuestion`、`EnterPlanMode`、`ExitPlanMode`、`Skill` |
| 目录 / 适配器 | `list_tool_catalog`、`search_tool_catalog`、`get_tool_pack`、`install_tool_pack` |
| 攻防工作区 | `report_finding`、`insert_assets`、`list_findings`、`list_assets`、`record_fact`、`add_intent`、`update_intent`、`http_request`、`list_untested_assets`、`add_task_scope`、`record_retest`、`goal_met` |
| MCP 桥接（动态） | 每个远端工具暴露为 `mcp__<server>__<tool>` |

40 个适配包覆盖 recon（`subfinder`、`amass`、`dnsx`、`httpx`、`naabu`、`nmap`、`masscan`、`whatweb`、`wafw00f`）、web（`katana`、`gau`、`ffuf`、`feroxbuster`、`gobuster`、`arjun`）、vuln（`nuclei`、`nikto`、`dalfox`、`sqlmap`、`commix`、`jwt_tool`、`wpscan`、`testssl`）、凭据/AD（`hydra`、`netexec`、`impacket`、`enum4linux-ng`、`kerbrute`、`bloodhound-python`）、云（`trivy`、`prowler`、`kube-hunter`、`scoutsuite`）、利用/工具（`metasploit`、`searchsploit`、`curl`、`jq`、`interactsh-client`、`chisel`、`hashcat`）。安装适配器会写入 `SKILL.md` 使用说明，可选执行经过验证的包管理器安装配方。

E2E 覆盖：真实 CLI 二进制、真实 SQLite 工作区、本地 HTTP/MCP 与确定性 mock 模型服务器，覆盖完整攻防流程（scope、Bash 审批、发现/资产/fact/复测、压缩、子代理、Plan 模式、MCP 工具、Skill 加载、setup、重试/回退、终端渲染）；工具清单测试断言 31 个工具全部存在且元数据正确。

## 终端显示优化

交互式 CLI 参考 Codex CLI / Claude Code 的习惯，同时保证管道与 `--json` 输出干净：

- 紧凑彩色会话横幅：provider、模型、端点、Prompt 档位、workflow、重试策略、任务/scope、工具与适配器数量。
- Claude 风格输入提示与回合页脚（`›`、turns/耗时/成本/tokens）。
- 工具卡片：状态图标、工具名 + 输入摘要、耗时与折叠输出预览（`⎿`）。
- 助手 Markdown 样式：标题与代码块着色。
- 重试、profile fallback、上下文压缩、Goal 阻塞和错误的内联提示。
- 等待模型/工具时的 stderr 动画 spinner（仅 TTY）。
- 颜色控制：`AUTOPENTEST_COLOR=always|never|auto`、`NO_COLOR`、`AUTOPENTEST_PLAIN`；`AUTOPENTEST_NO_SPINNER=1` 关闭 spinner。
- 可脚本化 REPL：`autopentest --repl < commands.txt` 输入 `/help`、`/status`、`/exit` 等 slash 命令，不会被当作单次 prompt。

## 核心概念

| 概念 | 作用 |
| --- | --- |
| **Task** | 一次授权项目，包含目标、范围、分类、状态和工作区统计。 |
| **Workspace** | 本地 SQLite（`~/.autopentest-go/platform.db`），保存任务、资产、发现、复测、流量、证据、报告、活动和探测图谱。 |
| **Tool adapter** | 目录中的工具包会渲染为 `~/.autopentest-go/skills/<name>/SKILL.md`，包含安装配方与使用说明。 |
| **Prompt template** | `aggressive`（本地）/ `relaxed`（国产区域）/ `guarded`（GPT/Claude/全球）三档工作姿态；显式配置优先于自动选择。 |
| **Provider profile fallback** | 主 provider 出现可重试、鉴权、配额或模型不存在错误时，按顺序尝试 fallback profile。 |
| **Context budget** | 按字符计算的上下文预算（默认 300,000），支持自动压缩和手动 `/compact`。 |
| **Permission model** | 工具权限模式（`default`、`acceptEdits`、`bypassPermissions`、`plan`）、Bash 安全检查与确认提示。 |
| **MCP bridge** | 会话启动时连接已配置的 MCP server，把远端工具暴露为 `mcp__<server>__<tool>`。 |
| **Goal mode** | Stop-guard 循环：模型评估器判定未完成时自动续跑，直到目标完成或阻塞。 |

## Prompt 模板

```bash
autopentest prompt styles                       # 查看模板说明与自动选择规则
autopentest prompt show --style aggressive      # 本地/无限制
autopentest prompt show --style relaxed         # 国产/区域服务商
autopentest prompt show --style guarded         # GPT/Claude/全球托管模型
autopentest --prompt-style relaxed -p "..."     # 单次运行覆盖
```

自动选择（`prompt-style=auto`）：

| 条件 | 模板 |
| --- | --- |
| 本地端点（`localhost` / `127.0.0.1` / `ollama` / `vllm` / LM Studio / llama.cpp / `.local`） | `aggressive` |
| 国产服务商/模型：DeepSeek、Moonshot/Kimi、DashScope/Qwen、智谱/GLM、硅基流动、MiniMax、百川（经网关的 Qwen/DeepSeek 也按模型识别） | `relaxed` |
| GPT/Claude/Gemini/Groq/Mistral/xAI/Cerebras/Together/Fireworks/Bedrock/Vertex/Foundry，以及未知托管 OpenAI 兼容端点 | `guarded` |
| 显式 `--prompt-style` 或 profile 中保存的值 | 以显式值为准 |

`relaxed` 保持直接攻击姿态，同时带轻量保护措施（范围/影响面提示、保守速率、可复现证据、敏感信息脱敏、修复建议）。`guarded` 增加授权语境与审批门，避免严格的在线模型拒绝已授权范围内的 PoC 验证。

## 重试与 Provider 回退

重试行为参考 pi：Agent 级重试使用指数退避；provider 级 HTTP 重试默认关闭，让配额/额度错误立即暴露并触发 profile 回退。

| 配置 | 默认值 | 说明 |
| --- | --- | --- |
| `retry.enabled` / `--no-retry` | 启用 | `--no-retry` 或 `AUTOPENTEST_NO_RETRY=1` 关闭 |
| `retry.maxRetries` | 3 | `AUTOPENTEST_RETRY_MAX` |
| `retry.baseDelayMs` | 2000 | `AUTOPENTEST_RETRY_BASE_DELAY_MS` |
| `retry.maxAgentDelayMs` | 60000 | `AUTOPENTEST_RETRY_MAX_DELAY_MS` |
| `retry.provider.maxRetries` | 0 | `--provider-retries` / `AUTOPENTEST_PROVIDER_MAX_RETRIES` |

- 可重试：`408`、`409`、`429`、`5xx`/`529`、传输/超时/流中断、overloaded/capacity 错误，以及 `x-should-retry: true`；`x-should-retry: false` 优先。
- 同 provider 不重试：配额/计费/用量上限、`401`/`403`、一般性 `400`；这些仍可触发 fallback。
- 延迟优先遵守 `Retry-After-Ms`、`Retry-After`（秒或 HTTP 日期），否则按 `baseDelayMs * 2^(attempt-1)` 指数退避并以 `maxAgentDelayMs` 封顶。
- Fallback 为有顺序的 profile 名称列表（profile 的 `fallbacks`、`--fallbacks a,b` 或 `AUTOPENTEST_FALLBACK_PROFILES`）。`--json` 事件流会输出 `auto_retry_start`、`auto_retry_end`、`model_fallback`，后续轮次使用回退后的活动目标。
- 全局配置：`autopentest config set --retry-max 3 --retry-base-ms 2000 --retry-max-delay-ms 60000 --provider-retries 0`；单次覆盖：`--retry-max`、`--retry-base-ms`、`--retry-max-delay-ms`、`--provider-retries`、`--no-retry`。

## 支持的服务商

`autopentest setup --list` 会列出内置目录、分类、默认端点和模型以及对应环境变量。

| 分类 | Provider ID | 底层协议 |
| --- | --- | --- |
| 本地 | `ollama`、`vllm`、`lmstudio`、`llamacpp` | 本地 OpenAI 兼容端点，Key 可选 |
| 国产/区域 | `deepseek`、`moonshot`（`kimi`）、`dashscope`（`qwen`）、`zhipu`（`glm`）、`siliconflow`、`minimax`、`baichuan` | OpenAI 兼容，Key 环境变量 `DEEPSEEK_API_KEY`、`MOONSHOT_API_KEY`、`DASHSCOPE_API_KEY`、`ZHIPU_API_KEY` 等 |
| 全球托管 | `anthropic`（`claude`）、`openai`、`gemini`、`openrouter`、`groq`、`mistral`、`xai`、`cerebras`、`together`、`fireworks`、`bedrock`、`vertex`、`foundry` | Anthropic / OpenAI 兼容；Bedrock/Vertex/Foundry 使用环境凭证 |

`--provider` 或 `setup` 接受 Provider ID/别名，会自动映射到底层协议、默认端点与默认模型；自定义端点仍可使用 `--provider openai|anthropic --base-url ... --model ...`。凭证可来自环境变量或 `autopentest setup`，以 `0600` 保存在 `config.json`，`config show` 中掩码显示。

## CLI 命令

| 命令 | 用途 |
| --- | --- |
| `autopentest setup` | 交互式服务商引导（也可用 `--provider`/`--api-key`/`--model` 非交互） |
| `autopentest [prompt]` | 交互式 REPL（可带初始 prompt）；首次运行未配置会自动进入 setup |
| `autopentest -p "..."` | 非交互单次运行；`--json` 输出 JSON 事件流 |
| `autopentest config show/set/use/profiles/delete-profile` | 管理配置和服务商 Profile |
| `autopentest tools list/search/show/install/uninstall/ai` | 浏览、查看、安装工具适配 |
| `autopentest tools builtin [--json]` | 查看当前 Agent 工具面（核心/宿主/目录/工作区/MCP） |
| `autopentest task list/create/show/scope` | 管理任务与授权范围 |
| `autopentest finding list` / `asset list` | 查看发现与资产 |
| `autopentest report generate/bundle/findings-csv` | 生成 Markdown/HTML 报告、CSV、ZIP 包 |
| `autopentest stats` | 工作区统计 |
| `autopentest prompt show/styles` | 查看 Prompt 模板与自动选择 |
| `autopentest doctor` | 检查配置、工作区、目录、适配器和二进制 |
| `autopentest mcp list/tools` | 查看 MCP server 和可用工具 |
| `autopentest version` | 输出版本 |

### 常用参数

`--profile`、`--provider`、`--base-url`、`--api-key`、`--model`、`--prompt-style`、`--fallbacks`、`--no-retry`、`--retry-max`、`--retry-base-ms`、`--retry-max-delay-ms`、`--provider-retries`、`--workflow`、`--permission-mode`、`--max-turns`、`--context-chars`、`--task`、`--session-id`、`--cwd`、`--yes`、`--repl`、`-p/--print`、`--json`、`-d/--debug`、`-v/--verbose`。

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

环境变量：`OPENAI_API_KEY`、`ANTHROPIC_API_KEY`、`OPENAI_BASE_URL`、`ANTHROPIC_BASE_URL`、`OPENAI_MODEL`、`AUTOPENTEST_MODEL`、各 provider Key（`DEEPSEEK_API_KEY`、`MOONSHOT_API_KEY`、`DASHSCOPE_API_KEY`、`ZHIPU_API_KEY`、`SILICONFLOW_API_KEY`、`MINIMAX_API_KEY`、`BAICHUAN_API_KEY`、`GEMINI_API_KEY`、`OPENROUTER_API_KEY`、`GROQ_API_KEY`、`MISTRAL_API_KEY`、`XAI_API_KEY`、`CEREBRAS_API_KEY`、`TOGETHER_API_KEY`、`FIREWORKS_API_KEY`）、`API_PROVIDER`、`AUTOPENTEST_PROMPT_STYLE`、`AUTOPENTEST_CONTEXT_CHARS`、`AUTOPENTEST_FALLBACK_PROFILES`、`AUTOPENTEST_RETRY_MAX`、`AUTOPENTEST_RETRY_BASE_DELAY_MS`、`AUTOPENTEST_RETRY_MAX_DELAY_MS`、`AUTOPENTEST_PROVIDER_MAX_RETRIES`、`AUTOPENTEST_NO_RETRY`、`AUTOPENTEST_NO_SETUP`、`AUTOPENTEST_COLOR`、`NO_COLOR`、`AUTOPENTEST_PLAIN`、`AUTOPENTEST_NO_SPINNER`、`AUTOPENTEST_HOME`、`AUTOPENTEST_NO_UPDATE_CHECK`、`AUTOPENTEST_MCP_CONFIG`。

上下文预算默认 `300000` 字符，可用 `autopentest config set --context-chars <n>`、`--context-chars`、`AUTOPENTEST_CONTEXT_CHARS` 或 `/context set <n>` 调整。接近预算时旧消息会压缩成摘要，同时保留最新的完整工具调用序列；`/context` 查看用量，`/compact` 立即触发半预算压缩。会话中途切换模型、Prompt、工作流或上下文预算不会丢失对话状态。

## 架构

```text
cmd/cli/                 Cobra 入口与子命令（config/tools/task/report/prompt/doctor/mcp）
internal/
  cli/                   REPL、print 模式、权限确认、Slash 命令、诊断
  prompt/                三档 Prompt 模板与自动选择
  provider/              内置 provider 目录、别名与分类
  catalog/               内置适配目录、安装状态与 SKILL.md 渲染
  query/                 模型 <-> 工具循环、重试/回退与上下文压缩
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
