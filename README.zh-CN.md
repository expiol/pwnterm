# AutoPentest Go

**纯 CLI 的红队自动化攻击与授权渗透测试智能体。**

AutoPentest Go 用一个可调用工具的 LLM 运行时驱动真实安全工具，围绕「任务（一次授权评估）」沉淀资产、发现、证据与报告；内置工具适配目录，可按需手工选择安装，也可以在对话中让模型根据目标推荐并安装。提供两套系统提示词模板：面向本地/无限制模型的激进模板，以及面向在线商用模型的保护型模板。

[English](README.md) · [简体中文](README.zh-CN.md)

> [!WARNING]
> AutoPentest Go 会对真实系统执行命令与工具。请确保目标已获得授权，并在任务中记录授权范围。

## 核心能力

- **红队自动化** —— 侦察、指纹识别、漏洞验证、凭据/AD 枚举、云与容器审计、报告输出，通过统一工具调用循环编排。
- **内嵌工具适配目录** —— 40 个常用红队工具的适配说明、安装配方、验证命令与安全用法，位于 `internal/catalog/catalog.json`。
  - 手工选装：`autopentest tools list / show / install <name>`
  - AI 对话选装：对话中模型可调用 `search_tool_catalog` / `install_tool_pack` 推荐并安装（需确认）；也可用 `autopentest tools ai "<目标>"` 一次性生成选装建议。
- **两套 Prompt 模板**
  - `aggressive`：面向本地/无限制模型，直接、激进的攻击操作员姿态，不写免责声明套话，持续枚举替代技术。
  - `guarded`：面向在线商用模型（Claude/GPT 等），保留同样目标，但加入授权语境、范围声明、侵入前确认、速率控制、证据保全与敏感信息脱敏等保护措施。
  - `auto` 按 endpoint / model 自动选择，可用 `--prompt-style`、配置或 `/prompt` 覆盖。
- **评估工作区** —— 任务、资产、发现、证据、流量、报告、活动流与探索图落在 `~/.autopentest-go/platform.db`（SQLite）。
- **范围约束** —— `http_request` 拒绝范围外目标；`add_task_scope` 申请扩展范围需人工确认。
- **权限模型与审计** —— 工具权限模式、Bash 安全检查、危险操作二次确认；`/plan` 模式先出计划再执行。
- **报告导出** —— Markdown / HTML 报告、发现 CSV、ZIP 任务包。
- **MCP** —— 连接已配置的 MCP server，把远端工具以 `mcp__<server>__<tool>` 暴露给 Agent，并可检查（`autopentest mcp list|tools`）。
- **内置配置 Skill 与渐进式 Skill 加载** —— 内置 `autopentest-config`（教 AI 如何安全配置）和 `skill-creator`；系统提示只列 Skill 名称与描述，模型按需加载 `SKILL.md`，再通过 `file` 参数或 `Read` 按需读取 `references/` 中的文件。

## 安装

要求 **Go 1.26+** 和 Anthropic / OpenAI-compatible / 本地模型端点。

```bash
git clone https://github.com/expiol/autopentest-go.git
cd autopentest-go
make cli            # 产出 ./autopentest
# 或
go install ./cmd/cli
```

## 快速开始

```bash
# 1. 配置模型档案（Anthropic / OpenAI-compatible / 本地 vLLM、Ollama、LM Studio）
autopentest config set --profile local \
  --provider openai --base-url http://127.0.0.1:11434/v1 \
  --model qwen2.5-coder --prompt-style auto --default
# 在线商用模型示例
autopentest config set --profile cloud \
  --provider anthropic --model claude-sonnet-4-20250514 \
  --api-key "$ANTHROPIC_API_KEY" --default

# 2. 查看/安装工具适配器
autopentest tools list --category web   # 或 autopentest tools list web
autopentest tools show nuclei
autopentest tools install nuclei httpx ffuf
autopentest tools install nuclei --run --yes   # 同时执行包管理器安装

# 3. 创建授权任务并绑定会话
autopentest task create --goal "评估 example.com 外部攻击面" --scope example.com
autopentest --task tsk_xxx                      # 进入交互式红队会话

# 4. 非交互模式
autopentest -p --task tsk_xxx "先枚举子域与 Web 存活面，再验证高价值漏洞"

# 5. AI 推荐选装
autopentest tools ai "对外部 Web 目标做子域、存活、漏洞验证" --limit 5 --run

# 6. 报告
autopentest report generate tsk_xxx --format markdown --out report.md
autopentest report bundle tsk_xxx --out task.zip
```

## Prompt 模板

```bash
autopentest prompt styles                       # 查看两套模板与自动选择规则
autopentest prompt show --style aggressive      # 预览/本地模型模板
autopentest prompt show --style guarded         # 预览在线模型保护型模板
autopentest --prompt-style guarded -p "..."     # 单次覆盖
```

自动选择规则（`prompt-style=auto`）：

| 条件 | 模板 |
| --- | --- |
| `localhost` / `127.0.0.1` / `ollama` / `vllm` / `LM Studio` 等本地端点 | `aggressive` |
| 自定义 OpenAI-compatible 端点 | `aggressive` |
| Anthropic / OpenAI / Bedrock / Vertex 托管模型 | `guarded` |
| 显式 `--prompt-style` 或配置 | 以显式值为准 |

## CLI 命令

| 命令 | 作用 |
| --- | --- |
| `autopentest [prompt]` | 进入交互式 REPL（可带初始 prompt） |
| `autopentest -p "..."` | 非交互单次执行；`--json` 输出 JSON 事件流 |
| `autopentest config show/set/use/profiles` | 查看/管理配置与模型档案 |
| `autopentest tools list [category]/search/show/install/uninstall/ai` | 浏览与安装工具适配器 |
| `autopentest task list/create/show/scope` | 管理授权任务与范围 |
| `autopentest finding list` / `asset list` | 查看发现与资产 |
| `autopentest report generate/bundle/findings-csv` | 生成与导出报告 |
| `autopentest stats` | 工作区统计 |
| `autopentest prompt show/styles` | 查看两套系统提示词模板 |
| `autopentest doctor` | 环境、配置、适配器与二进制检查 |
| `autopentest mcp list/tools` | 检查 MCP server |

### 常用全局参数

`--profile`、`--provider`、`--base-url`、`--api-key`、`--model`、`--prompt-style`、`--workflow`、`--permission-mode`、`--max-turns`、`--task`、`--session-id`、`--yes`、`-p/--print`、`--json`、`-v/--verbose`。

### REPL Slash 命令

`/help`、`/status`、`/model`、`/profile`、`/prompt`、`/mode`、`/permissions`、`/tools`、`/task`、`/finding`、`/report`、`/goal`、`/stats`、`/context [set <chars>]`、`/compact`、`/doctor`、`/clear`、`/exit`。

## 配置与目录

所有运行时数据位于 `~/.autopentest-go/`：

```text
~/.autopentest-go/
├── config.json          模型档案与 CLI 配置（0600）
├── platform.db          评估工作区：任务/资产/发现/证据/流量/报告/活动流
├── settings.json        兼容旧版本设置
├── skills/              已安装的工具适配器 SKILL.md
├── tools/installed.json 适配器安装状态
├── tools/catalog.d/     自定义工具适配器目录（可选 *.json）
└── scratchpad/          受管临时目录
```

环境变量：`ANTHROPIC_API_KEY`、`ANTHROPIC_BASE_URL`、`OPENAI_API_KEY`、`OPENAI_BASE_URL`、`OPENAI_MODEL`、`AUTOPENTEST_MODEL`、`AUTOPENTEST_PROMPT_STYLE`、`AUTOPENTEST_CONTEXT_CHARS`、`AUTOPENTEST_HOME`。

上下文预算：默认 `300000` 字符；可用 `autopentest config set --context-chars 300000`、`--context-chars` 或 `AUTOPENTEST_CONTEXT_CHARS` 调整。接近预算时自动把较早消息压缩为摘要并保留最近完整的工具调用序列；`/context` 查看占用，`/compact` 手动半量压缩。

## 架构

```text
cmd/cli/                 Cobra 入口与子命令（config/tools/task/report/prompt/doctor/mcp）
internal/
  cli/                   REPL、打印模式、权限确认、slash 命令、诊断
  prompt/                两套提示词模板与自动选择
  catalog/               内嵌工具适配目录、安装状态与 SKILL.md 生成
  query/                 模型⇄工具回合循环
  agentloop/             单回合模型调用与 stop hook
  api/                   Anthropic / OpenAI-compatible 等 provider client
  tools/                 内置工具 + 工作区工具 + 工具目录工具
  platform/              评估工作区领域（任务/资产/发现/证据/报告/图）
  settings/              config.json 与模型档案
  services/              工具执行、结果裁剪、MCP
  state/ hooks/ tasks/   目标停止守卫、钩子、后台子任务
  utils/ storage/ types/ 权限、shell 安全、路径布局、共享类型
docs/ARCHITECTURE.md     设计决策与参考开源项目
```

设计参考了 ARTEX（探索图与范围模型）、PentAGI（自主渗透 agent 编排）、HexStrike AI（工具适配目录）、ProjectDiscovery 工具链、pi-mono / pi coding agent（provider-neutral agent loop 与上下文压缩）、Shannon、CAI、OpenAI Codex CLI、opencode、Crush/Cline 等开源项目。完整清单与借鉴点见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。

## 开发

```bash
make build      # go build ./cmd/... ./internal/...
make test       # 全部测试
make check      # fmt-check + vet + test
make race       # race 检测
make dist       # 交叉编译 5 平台发布二进制到 dist/ 并生成 checksums.txt
```
