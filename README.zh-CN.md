# AutoPentest Go

**安全原生 CLI 红队自动化 Harness：内置网络层授权范围代理网关（Egress Scope Proxy）、SQLite 攻击图谱世界状态、多身份越权对比矩阵、扫描输出蒸馏器，以及按需挂载的 TLS 1.3 加密 Web 远程看板。**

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

- **Claude Code / Codex 风格终端交互**：裸命令 `autopentest` 直接启动（首次运行自动弹出模型接入引导，`Esc` 可随时跳过）；输入 `/` 打开内联命令面板，统一的 `/model` 全屏选择页一站式完成服务商、模型、API Key（`0600` 本地保存）与多 Profile 切换；支持多行输入、运行中消息排队与 `Esc`/`Ctrl+C` 中断。
- **网络层出口范围网关（Egress Scope Proxy）**：所有 `http_request`、`Bash` 子进程（`curl`、`nuclei`、`ffuf`、Python 脚本）、持久化会话与 `stdio` MCP 工具自动经过内置 HTTP / HTTPS `CONNECT` / `SOCKS5` 网关，强制执行 `ScopePolicy`（`!exclude` 排除规则、DNS 解析后防重绑定与云元数据 `169.254.169.254` 阻断、单域名令牌桶限速、WAF `403/429` 风暴熔断与自动脱敏流量录制）。
- **结构化攻防世界图谱（SQLite v8）**：以 `tasks`、`assets`、`identities`、`hypotheses`、`findings`、`traffic`、`artifacts`、`steering_inbox` 结构化表替代脆弱的长对话上下文；终端内输入 `/board` 即可随时查看实时态势面板。
- **多身份重放矩阵与持久化交互会话**：内置 `upsert_identity` 与 `traffic_replay_matrix`，一次调用即可完成多角色 BOLA/IDOR 越权对比；`session_open` / `session_exec` 维护跨回合有状态交互式会话。
- **确定性输出蒸馏器与 40 个工具适配包**：自动将 `httpx`、`subfinder`、`naabu`、`nuclei` 等高噪输出解析入库，超 8KB 原始输出归档为冷存储制品（`read_artifact_slice` 按需切片读取），并内置 40 个红队工具包与 4 个领域战术包（Domain Packs）。
- **按需挂载的加密 Web 远程看板与通知插件**：默认纯 CLI 零端口暴露；离开电脑时可在会话内执行 `/web start 0.0.0.0:8787 --tls`（或独立运行 `autopentest daemon --tls-auto`），强制 TLS 1.3 加密传输、`HttpOnly` 会话 Cookie、防爆破锁定、CIDR 白名单，并支持 Telegram / 签名 Webhook 远程审批与告警推送。
- **三档 Prompt 模板与重试回退**：本地模型自动选 `aggressive`、国产模型（DeepSeek/Kimi/Qwen/GLM）自动选 `relaxed`、全球模型（Claude/GPT/Gemini）自动选 `guarded`，配合 pi 风格指数退避与多 Profile 故障回退。

## 终端显示效果

首次在未配置凭证的环境运行 `autopentest` 时，会自动打开 **Welcome — Connect a Model** 引导页（直接回车选择推荐模型并粘贴 API Key 即可，`Esc` 可跳过）；配置完成后裸命令直接进入交互会话：

```text
╭─ AutoPentest Go v4.0.0 ──────────────────────────────────────────────────────╮
│ model    deepseek-flash · relaxed · workflow attack                          │
│ provider deepseek (openai) · deepseek                                        │
│ endpoint https://api.deepseek.com/v1                                         │
│ task     tsk_a9ecbdf9 — Verify BOLA/IDOR · scope 127.0.0.1, !*/logout*       │
│ runtime  retry 3× 2s→60s (provider 0) · 43 tools · adapters nuclei, httpx    │
│ context  0 / 300000 chars (0%) · 0 messages                                  │
╰──────────────────────────────────────────────────────────────────────────────╯
  Type / for commands · /model to switch model · /board for situation · /exit to quit
```

`/model`、`/prompt`、`/permissions`、`/mode` 会打开独立全屏选择页（alternate screen）。其中 `/model` 已统一整合模型切换、服务商选择、API Key 录入（掩码输入，保存至 `~/.autopentest-go/config.json`，权限 `0600`）与已保存 Profile 切换——选择 `deepseek/deepseek-flash`、`deepseek/deepseek-v4-pro`、`anthropic/claude-sonnet-4-20250514`、`ollama/qwen2.5-coder` 或 `custom` 即可一步切换，已保存过 Key 的服务商再次切换无需重复输入。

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

# 2. 启动交互会话（首次启动自动引导配置模型与 API Key）
autopentest
#   /model                        # 统一选择/切换模型、服务商、API Key 与 Profile
#   /model deepseek/deepseek-v4-pro
#   /task create "API 授权测试" scope=api.example.com,!*/logout*
#   /board                        # 查看实时攻击图谱态势面板与出口网关拦截统计
#   /web start 0.0.0.0:8787 --tls # 可选：按需挂载 TLS 1.3 加密远程 Web 看板

# 3. 浏览并安装工具适配（会话内也可用 /tools）
autopentest tools list web
autopentest tools install nuclei httpx ffuf

# 4. 非交互单次运行（-m 支持 provider/model 简写）
autopentest -p --json -y -m deepseek/deepseek-flash --task tsk_xxx \
  "枚举存活接口，对比多身份越权访问并记录高价值漏洞"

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

`autopentest tools builtin [--json]` 查看当前 Agent 工具面：**43 个内置工具** + 动态 MCP 工具。

| 分类 | 工具 |
| --- | --- |
| Shell / 文件 | `Bash`、`Read`、`Write`、`Edit`、`MultiEdit`、`Glob`、`Grep`、`WebFetch` |
| 持久化交互会话 | `session_open`、`session_exec`、`session_list`、`session_close` |
| 计划 / 委派 | `TodoWrite`、`TaskGet`、`Agent`、`AskUserQuestion`、`EnterPlanMode`、`ExitPlanMode`、`Skill` |
| 目录 / 适配器 | `list_tool_catalog`、`search_tool_catalog`、`get_tool_pack`、`install_tool_pack` |
| 世界图谱与漏洞发现 | `report_finding`、`insert_assets`、`list_findings`、`list_assets`、`record_fact`、`add_intent`、`update_intent`、`list_untested_assets`、`add_task_scope`、`record_retest`、`goal_met` |
| 多身份 HTTP 工作台与假设验证 | `http_request`、`upsert_identity`、`list_identities`、`traffic_search`、`traffic_replay_matrix`、`propose_hypothesis`、`update_hypothesis`、`list_hypotheses`、`read_artifact_slice` |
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
| `autopentest daemon [--tls-auto]` | 独立运行加密 Web 远程看板与 Hypothesis DAG 后台守护进程 |
| `autopentest notify test` | 测试 Telegram / 签名 Webhook 通知通道 |
| `autopentest version` | 输出版本 |

常用参数：`-m/--model`（支持 `<model>` 或 `<provider>/<model>`）、`--provider`、`--api-key`、`--base-url`、`-p/--print`、`--json`、`--task`、`--workflow`、`--max-turns`、`-y/--yes`、`--cwd`、`-v/--verbose`、`-d/--debug`。

### 会话内 Slash 命令

输入 `/` 打开面板，支持：

`/model`、`/prompt`、`/permissions`、`/mode`、`/task`、`/tools`、`/finding`、`/report`、`/goal`、`/board`、`/web`、`/context [set <chars>]`、`/compact`、`/stats`、`/doctor`、`/status`、`/clear`、`/help`、`/exit`。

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
