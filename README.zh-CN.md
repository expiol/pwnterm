# AutoPentest Go

**纯 CLI 红队自动化 Agent：驱动真实安全工具，在本地工作区保存完整攻防状态，并内置常用红队工具适配目录。**

[English](README.md) · [简体中文](README.zh-CN.md)

[![Release](https://img.shields.io/github/v/release/expiol/autopentest-go?style=flat-square)](https://github.com/expiol/autopentest-go/releases/latest)
[![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?style=flat-square&logo=go)](https://go.dev/)
[![Interface](https://img.shields.io/badge/interface-pure%20CLI-1e1e2e?style=flat-square)](#)
[![MCP](https://img.shields.io/badge/MCP-tools%20bridge-6c5ce7?style=flat-square)](#)
[![Tests](https://img.shields.io/badge/tests-go%20test%20.%2F...-2ea043?style=flat-square)](#开发)

> [!WARNING]
> AutoPentest Go 会执行真实命令和工具。请只在获得授权的目标上测试，并在攻防任务中记录授权范围。

![AutoPentest Go 交互式 CLI 演示](docs/assets/autopentest-demo.gif)

## 为什么用 AutoPentest Go

- **Codex / Claude 风格终端会话**：裸命令 `autopentest` 直接进入交互界面；输入 `/` 打开内联命令面板，`/model`、`/provider`、`/prompt`、`/permissions`、`/profile`、`/mode` 打开独立全屏选择页；支持多行输入、回合运行中排队补充消息、Esc/Ctrl+C 中断、输入历史跨会话保留，无需离开会话。
- **任务级作用域**：每次攻防都是一个 task，带目标、授权范围、资产、发现、证据、流量、报告和探索图谱，保存在本地 SQLite。
- **驱动真实工具**：Agent 可直接执行 Shell、HTTP 请求和已安装安全工具，并通过工作区工具沉淀可复现的发现。
- **内置适配目录**：40 个红队工具包，包含安装配方、验证命令和使用说明；可手工安装，也可让模型在对话中推荐并安装。
- **三档 Provider Prompt 模板**：本地/无限制模型使用 `aggressive`，国产/区域模型使用 `relaxed`，GPT/Claude/全球托管模型使用 `guarded`，按 provider 分类自动选择。
- **重试与 Profile 回退**：pi 风格重试分类与退避（`Retry-After`、`x-should-retry`），配额/鉴权/模型错误按有序 profile 回退，可选 provider 级 HTTP 重试。
- **长任务支持**：默认 300k 字符上下文预算，自动压缩并保留工具调用配对，支持 `/compact` 手动压缩。
- **运维可控**：权限模式、Bash 安全检查、审批确认、scope 扩展确认、Plan 模式、MCP 工具桥接与渐进式 Skill 加载。

## 终端显示效果

裸命令 `autopentest` 直接进入交互式会话（不再强制先跑 setup 向导）。带边框的横幅汇总 provider/模型/端点、Prompt 档位、重试策略、任务/scope 和工具适配器；输入框底部常驻快捷提示栏。输入 `/` 打开命令面板，方向键选择，Tab 补全，Enter 执行，Esc 关闭：

```text
╭─ AutoPentest Go v3.4.1 ──────────────────────────────────────────────────────╮
│ model    claude-sonnet-4-20250514 · guarded · workflow attack                │
│ provider anthropic · no profile                                              │
│ endpoint https://api.anthropic.com/v1                                        │
│ task     none (/task create or /task use <id>)                               │
│ runtime  retry 3× 2s→60s (provider 0) · 31 tools · adapters none             │
│ context  0 / 300000 chars (0%) · 0 messages                                  │
│ setup    not configured — /provider to connect · /model to pick a model      │
╰──────────────────────────────────────────────────────────────────────────────╯
  Type / for commands · /provider to configure · /help for help · /exit to quit

───────────────────────────────────────────────────────────────────────────────
❯ /pro
❯ /provider  select provider, API key, endpoint and profile
  /prompt  switch prompt template (auto/aggressive/relaxed/guarded)
  /profile  switch saved provider profiles
───────────────────────────────────────────────────────────────────────────────
↑↓ select · Tab complete · Enter run · Esc close · 1/3
```

`/model`、`/provider`、`/prompt`、`/permissions`、`/profile`、`/mode` 会打开独立的全屏选择页（alternate screen）：直接打字过滤，方向键选择，Enter 确认并恢复原屏幕，Esc 取消。`/provider` 只负责服务商、API Key、端点和 profile（需要密钥或自定义端点时在输入框内联提示并以掩码显示，保存为 `~/.autopentest-go/config.json`，`0600`）；`/model` 只负责为当前 provider 选择模型：目录模型按匹配度排序，未匹配的过滤词会变成自定义模型 ID 选项，回车即可使用（如 `gpt-5` 或本地 tag）。`/task use`、`/task show`、`/task create` 和 `/tools` 仍使用内联面板。

```text
╭─ Model picker ───────────────────────────────────────────────────────────╮
│ Provider  anthropic · global · guarded                                   │
│ Endpoint  https://api.anthropic.com/v1                                   │
│ Profile   no profile (using current effective settings)                  │
│ Scope     model only — use /provider for endpoint, API key and profile   │
├──────────────────────────────────────────────────────────────────────────┤
│ Filter  ▊                                                               │
├──────────────────────────────────────────────────────────────────────────┤
│ ❯ claude-sonnet-4-20250514  anthropic · global · default prompt guarded  │
│   claude-opus-4-20250514  anthropic · global · default prompt guarded    │
╰──────────────────────────────────────────────────────────────────────────╯
 ↑↓ select · Type filter · Enter select · Esc cancel · custom IDs allowed
```

回合运行时输入框保持可用，可直接排队补充消息：

```text
───────────────────────────────────────────────────────────────────────────────
❯ Type a follow-up message (queued) or / commands
  ↳ queued: also verify TLS and rank high-risk findings first
───────────────────────────────────────────────────────────────────────────────
⠹ Working… · Enter queue · Esc interrupt · 1 queued · Alt+Up restore
```

交互行为：

- `Enter`：空闲时发送；回合运行中把补充消息排队并显示在输入框上方，当前回合结束后按顺序执行；`/status`、`/model` 等只读 slash 命令在运行中立即执行。
- `Esc`：中断当前回合（若面板打开则先关闭面板）。`Ctrl+C`：输入框有内容时清空输入，为空且回合运行中时中断回合，空闲且输入为空时正常退出。`Ctrl+D`：空闲时退出。
- `Alt+Up`：把排队消息恢复到输入框，便于修改后重新提交。
- `Up`/`Down`：调用跨会话持久化的输入历史，保存于 `~/.autopentest-go/prompt-history.jsonl`（`0600`；含 `--api-key` 的命令不写入）；`Ctrl+R` 以当前输入为过滤词在历史中反向搜索。
- 多行输入：`Ctrl+J`、`Alt+Enter`（以及 Kitty `13;2u`/`13;3u`）或粘贴内容中的换行会插入换行而不提交；`Enter` 才发送。长输入自动折行并保持续行缩进。`Ctrl+L` 清屏；`Ctrl+U`/`Ctrl+W` 删除整行/单词；bracketed paste 规范化后作为一条消息提交。
- `/provider` 密钥、工具审批、Plan 审批和 `AskUserQuestion` 统一走单读者提示通道，raw-mode TUI 内不会与主输入竞争 stdin。高风险工具调用会显示对齐的审批卡片（Tool / Reason / Detail），输入 `y` 本次允许，输入 `a` 在本会话内记住同一调用。
- 证据脱敏：写入流量记录与 HTTP 工具输出时屏蔽 `Authorization`、`Cookie`/`Set-Cookie` 值、常见密钥头和敏感 query 参数，同时保留结构与响应体作为证据。`max_tokens` 截断会自动续写（最多 2 次）并显示内联提示；HTTP 重定向会重新校验任务 scope。
- 脚本化 slash 输入：`autopentest --repl < commands.txt`；`AUTOPENTEST_NO_TUI=1` 强制普通行读取模式，Ctrl+C 仍可正常退出。
- Claude/Codex 风格工具卡片（`⏺ Name(summary) · duration`、`⎿ preview`）、Markdown 与 diff 代码块增删着色、重试/回退/压缩内联提示、仅 TTY 的 stderr spinner。
- 颜色控制：`AUTOPENTEST_COLOR=always|never|auto`、`NO_COLOR`、`AUTOPENTEST_PLAIN`；`AUTOPENTEST_NO_SPINNER=1` 关闭 spinner。`--json` stdout 保持纯 JSON（无 ANSI、无额外文案）。

## 快速开始

```bash
# 1. 一键安装（也支持 Homebrew / npm，见下方安装）
curl -fsSL https://raw.githubusercontent.com/expiol/autopentest-go/main/scripts/install.sh | sh

# 2. 启动交互会话，在会话内完成配置
autopentest
#   /provider deepseek            # 选择服务商（本地模型用 /provider ollama）
#   /provider custom --base-url https://host/v1 --model my-model --protocol openai
#   /model deepseek-flash
#   /prompt auto

# 3. 浏览并安装工具适配（会话内也可用 /tools）
autopentest tools list web
autopentest tools show nuclei
autopentest tools install nuclei httpx ffuf

# 4. 非交互单次运行（flags 会覆盖已保存 profile）
autopentest -p --json --yes --task tsk_xxx \
  "枚举子域名与存活 Web 主机，并验证高价值漏洞"

# 5. 报告与打包导出
autopentest report generate tsk_xxx --format markdown --out report.md
autopentest report bundle tsk_xxx --out task.zip
```

## 安装

```bash
# 一键安装（macOS/Linux，下载对应 release 并校验 SHA-256）
curl -fsSL https://raw.githubusercontent.com/expiol/autopentest-go/main/scripts/install.sh | sh

# Homebrew
brew tap expiol/tap && brew install autopentest-go

# npm（postinstall 下载并校验平台二进制）
npm install -g autopentest-go

# 源码安装（Go 1.26+）
go install ./cmd/cli    # 或: make cli
```

所有渠道都暴露同一个裸命令 `autopentest`。未配置 provider 时仍会直接进入会话并显示提示，输入 `/provider` 即可选择；API Key 可来自环境变量或在 `/provider` 中输入（本地保存权限 `0600`）。

## 内置 Agent 工具

`autopentest tools builtin [--json]` 查看当前 Agent 工具面：**31 个内置工具** + 动态 MCP 工具。

| 分类 | 工具 |
| --- | --- |
| Shell / 文件 | `Bash`、`Read`、`Write`、`Edit`、`MultiEdit`、`Glob`、`Grep`、`WebFetch` |
| 计划 / 委派 | `TodoWrite`、`TaskGet`、`Agent`、`AskUserQuestion`、`EnterPlanMode`、`ExitPlanMode`、`Skill` |
| 目录 / 适配器 | `list_tool_catalog`、`search_tool_catalog`、`get_tool_pack`、`install_tool_pack` |
| 攻防工作区 | `report_finding`、`insert_assets`、`list_findings`、`list_assets`、`record_fact`、`add_intent`、`update_intent`、`http_request`, `list_untested_assets`、`add_task_scope`、`record_retest`、`goal_met` |
| MCP / 动态 | 每个远端工具暴露为 `mcp__<server>__<tool>` |

40 个适配包覆盖：recon（`subfinder`、`amass`、`dnsx`、`httpx`、`naabu`、`nmap`、`masscan`、`whatweb`、`wafw00f`）、web（`katana`、`gau`、`ffuf`、`feroxbuster`、`gobuster`、`arjun`）、vuln（`nuclei`、`nikto`、`dalfox`、`sqlmap`、`commix`、`jwt_tool`、`wpscan`、`testssl`）、凭据/AD（`hydra`、`netexec`、`impacket`、`enum4linux-ng`、`kerbrute`、`bloodhound-python`）、云（`trivy`、`prowler`、`kube-hunter`、`scoutsuite`）以及利用/工具（`metasploit`、`searchsploit`、`curl`、`jq`、`interactsh-client`、`chisel`、`hashcat`）。安装适配器会写入 `~/.autopentest-go/skills/<name>/SKILL.md`；`--run` 在确认后执行经过验证的安装配方。

## Provider 与 Prompt 模板

支持的 provider ID（括号内为别名）：

| 分类 | Provider ID | Prompt |
| --- | --- | --- |
| 本地 | `ollama`、`vllm`、`lmstudio`、`llamacpp` | `aggressive` |
| 国产/区域 | `deepseek`、`moonshot`（`kimi`）、`dashscope`（`qwen`）、`zhipu`（`glm`）、`siliconflow`、`minimax`、`baichuan` | `relaxed` |
| 全球托管 | `anthropic`（`claude`）、`openai`、`gemini`、`openrouter`、`groq`、`mistral`、`xai`、`cerebras`、`together`、`fireworks`、`bedrock`、`vertex`、`foundry` | `guarded` |

`/provider <id>`（或在面板中选择）会把别名解析为底层协议、默认端点和默认模型。自定义端点使用 `/provider custom --base-url <url> --model <id> [--protocol openai|anthropic]`。凭证可来自 `--api-key`、provider 环境变量（`DEEPSEEK_API_KEY`、`OPENAI_API_KEY`、`ANTHROPIC_API_KEY` 等）或 `/provider` 交互提示。

`auto` 模式会按 provider 分类自动选择 Prompt 模板；显式配置优先，可用 `/prompt auto|aggressive|relaxed|guarded` 或 `--prompt-style` 覆盖。

`relaxed` 保持直接攻击姿态但带轻量保护（scope/blast-radius、保守速率、可复现证据、密钥脱敏、修复建议）；`guarded` 增加授权语境和审批门禁，让严格的在线模型不会拒绝授权范围内的验证。

## 重试与 Profile 回退

重试语义对齐 pi：Agent 级指数退避，provider 级默认不重试，以便配额/用量错误立即暴露并切换到下一个 profile。

| 设置 | 默认 | 说明 |
| --- | --- | --- |
| Agent 重试次数 | 3 | `--retry-max`、`AUTOPENTEST_RETRY_MAX` |
| 初始退避 | 2000 ms | `--retry-base-ms`、`AUTOPENTEST_RETRY_BASE_DELAY_MS` |
| 最大退避 | 60000 ms | `--retry-max-delay-ms`、`AUTOPENTEST_RETRY_MAX_DELAY_MS` |
| Provider HTTP 重试 | 0 | `--provider-retries`、`AUTOPENTEST_PROVIDER_MAX_RETRIES` |
| 关闭 Agent 重试 | 关 | `--no-retry`、`AUTOPENTEST_NO_RETRY` |

- 可重试：`408`、`409`、`429`、`5xx`/`529`、传输/超时/流中断、过载/容量错误、`x-should-retry: true`；`x-should-retry: false` 优先。
- 不重试但可回退：配额/计费/用量限制、`401`/`403`、通用 `400`/模型不存在。
- 延迟优先读 `Retry-After-Ms`、`Retry-After`（秒或 HTTP 日期），否则指数退避并封顶。
- 回退链来自 profile `fallbacks`、`--fallbacks a,b` 或 `AUTOPENTEST_FALLBACK_PROFILES`；`auto_retry_start`、`auto_retry_end`、`model_fallback` 会以 STD 事件、内联提示和 `--json` 事件出现，并更新后续轮次的活动 target。
- 持久化配置：`autopentest config set --retry-max 3 --retry-base-ms 2000 --retry-max-delay-ms 60000 --provider-retries 0`。

## CLI 命令

| 命令 | 用途 |
| --- | --- |
| `autopentest [prompt]` | 交互式会话（`/` 命令面板）；可带初始 prompt |
| `autopentest -p "..."` | 非交互单次运行；`--json` 输出 JSON 事件流 |
| `autopentest --repl` | 强制使用管道/slash 脚本的 REPL |
| `autopentest config show/set/use/profiles/delete-profile` | 管理配置和服务商 Profile |
| `autopentest tools list/search/show/install/uninstall/ai` | 浏览、查看、安装工具适配 |
| `autopentest tools builtin [--json]` | 查看当前 Agent 工具面 |
| `autopentest task list/create/show/scope` | 管理任务与授权范围 |
| `autopentest finding list` / `asset list` | 查看发现与资产 |
| `autopentest report generate/bundle/findings-csv` | 生成报告、CSV、ZIP 包 |
| `autopentest stats` | 工作区统计 |
| `autopentest prompt show/styles` | 查看 Prompt 模板与自动选择 |
| `autopentest doctor` | 环境诊断 |
| `autopentest mcp list/tools` | 查看 MCP server 与远端工具 |
| `autopentest version` | 输出版本 |

常用参数：`--profile`、`--provider`、`--base-url`、`--api-key`、`--model`、`--prompt-style`、`--fallbacks`、`--no-retry`、`--retry-*`、`--workflow`、`--permission-mode`、`--max-turns`、`--context-chars`、`--task`、`--session-id`、`--cwd`、`--yes`、`--repl`、`-p`、`--json`、`-d`、`-v`。

### 会话内 Slash 命令

输入 `/` 打开面板，支持：

`/provider`、`/model`、`/prompt`、`/permissions`、`/mode`、`/profile`、`/task`、`/tools`、`/finding`、`/report`、`/goal`、`/context [set <chars>]`、`/compact`、`/stats`、`/doctor`、`/status`、`/clear`、`/help`、`/exit`。

工作流快捷命令：`/attack`、`/recon`、`/audit`、`/analysis`、`/report [prompt]`。

## 配置与目录布局

```text
~/.autopentest-go/
├── config.json           服务商 Profile 和配置（0600）
├── platform.db           工作区：任务/资产/发现/证据/流量/报告/活动
├── update-check.json     缓存的版本检查结果（0600）
├── skills/               已安装工具适配 SKILL.md
├── tools/installed.json  适配安装状态
├── tools/catalog.d/      自定义适配包（可选 *.json）
├── mcp.json              MCP server 配置（可选）
└── scratchpad/           受管临时目录
```

环境变量：`OPENAI_API_KEY`、`ANTHROPIC_API_KEY`、`OPENAI_BASE_URL`、`ANTHROPIC_BASE_URL`、`OPENAI_MODEL`、`AUTOPENTEST_MODEL`、各 provider Key（`DEEPSEEK_API_KEY`、`MOONSHOT_API_KEY`、`DASHSCOPE_API_KEY`、`ZHIPU_API_KEY`、`SILICONFLOW_API_KEY`、`MINIMAX_API_KEY`、`BAICHUAN_API_KEY`、`GEMINI_API_KEY`、`OPENROUTER_API_KEY`、`GROQ_API_KEY`、`MISTRAL_API_KEY`、`XAI_API_KEY`、`CEREBRAS_API_KEY`、`TOGETHER_API_KEY`、`FIREWORKS_API_KEY`）、`API_PROVIDER`、`AUTOPENTEST_PROMPT_STYLE`、`AUTOPENTEST_CONTEXT_CHARS`、`AUTOPENTEST_FALLBACK_PROFILES`、`AUTOPENTEST_RETRY_*`、`AUTOPENTEST_PROVIDER_MAX_RETRIES`、`AUTOPENTEST_NO_RETRY`、`AUTOPENTEST_COLOR`、`NO_COLOR`、`AUTOPENTEST_PLAIN`、`AUTOPENTEST_NO_SPINNER`、`AUTOPENTEST_NO_TUI`、`AUTOPENTEST_HOME`、`AUTOPENTEST_NO_UPDATE_CHECK`、`AUTOPENTEST_MCP_CONFIG`。

上下文预算默认 `300000` 字符。可用 `/context set <n>`、`--context-chars`、`AUTOPENTEST_CONTEXT_CHARS` 或 `config set --context-chars` 调整；`/context` 查看用量，`/compact` 立即触发半预算压缩，会话中途切换模型、Prompt、工作流或预算不会丢失对话状态。

AutoPentest Go 每 24 小时检查一次 GitHub Release，有更新时只向 stderr 输出非阻塞提示；设置 `AUTOPENTEST_NO_UPDATE_CHECK=1` 可关闭。

## 架构

```text
cmd/cli/                 Cobra 入口与精简子命令（config/tools/task/report/prompt/doctor/mcp）
internal/
  cli/                   REPL 行编辑器 + Slash 面板、渲染、print 模式、权限确认、诊断
  prompt/                三档 Prompt 模板与自动选择
  provider/              内置 provider 目录、别名与分类
  catalog/               内置适配目录、安装状态与 SKILL.md 渲染
  query/                 模型 <-> 工具循环、重试/回退与上下文压缩
  agentloop/             单轮模型调用与 stop hook
  api/                   Anthropic / OpenAI 兼容客户端与重试分类
  tools/                 内置工具、工作区工具、目录工具、MCP 桥接
  platform/              工作区领域模型（任务/资产/发现/证据/报告/图谱）
  settings/              config.json 与服务商 Profile
  services/              工具执行、结果截断、MCP 客户端/管理器
  state/ hooks/ tasks/   Goal stop-guard、Hook、后台子任务
  update/                GitHub Release 更新检查
  utils/ storage/ types/ 权限、Shell 安全、目录布局、共享类型
docs/ARCHITECTURE.md     设计决策与开源项目参考
docs/TOOL-CATALOG.md     适配目录说明与清单
```

设计参考了 ARTEX、PentAGI、HexStrike AI、ProjectDiscovery 工具链、pi-mono、Shannon、CAI、OpenAI Codex CLI、opencode、Crush/Cline 和 GoReleaser。详见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。

## 开发

```bash
make build      # 编译全部包
make cli        # 编译 ./autopentest
make test       # 全量测试
make check      # fmt-check + vet + test
make race       # Race 检测
make lint       # golangci-lint
make dist       # 交叉编译 5 个平台到 dist/ 并生成 checksums.txt
```

测试套件包含黑盒 CLI E2E：会话内 `/provider` 配置（含 raw-mode PTY 密钥提示）、全屏 `/model` 与 `/provider` 选择页、多行输入、会话级 always-allow 审批、配置/Prompt/doctor、工具目录安装与自定义配方、工作区/报告导出、scope 约束与 HTTP 重定向校验、流量脱敏、Bash 审批、`max_tokens` 续写恢复、长任务压缩、重试/回退、子代理、Plan 模式、MCP 工具与 annotations、Skill 加载、PTY 消息排队/中断/Ctrl+C 退出、终端渲染与更新提醒。
