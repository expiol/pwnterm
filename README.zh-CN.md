# PwnTerm

**终端里的原生红队 Agent。本地 SQLite 攻击图谱、多身份越权回放、扫描输出蒸馏与断连即锁的出口代理——一个静态 Go 二进制。**

[官网 (pwnterm.sh)](https://pwnterm.sh/zh/) · [English](README.md) · [简体中文](README.zh-CN.md)

[![Website](https://img.shields.io/badge/website-pwnterm.sh-3a49a2?style=flat-square)](https://pwnterm.sh/zh/)
[![Release](https://img.shields.io/github/v/release/expiol/pwnterm?style=flat-square)](https://github.com/expiol/pwnterm/releases/latest)
[![npm](https://img.shields.io/npm/v/pwnterm?style=flat-square)](https://www.npmjs.com/package/pwnterm)
[![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?style=flat-square&logo=go)](https://go.dev/)
[![License](https://img.shields.io/badge/license-MIT-3a49a2?style=flat-square)](LICENSE)

![PwnTerm 终端演示](docs/assets/pwnterm-demo-a74221d768c9.gif)

## 安装与启动

```bash
# macOS / Linux 一键安装
curl -fsSL https://pwnterm.sh/install.sh | sh

# 直接启动
pwnterm
```

```powershell
# Windows (PowerShell) 一键安装
irm https://pwnterm.sh/install.ps1 | iex

# 直接启动
pwnterm
```

也可通过 Homebrew（`brew tap expiol/tap && brew install pwnterm`）、npm（`npm install -g pwnterm`）或 Go（`go install github.com/expiol/pwnterm/cmd/pwnterm@latest`）安装。

首次运行自动打开模型选择页，接入 DeepSeek、Claude、OpenAI、Gemini、本地 Ollama/vLLM 或任意自定义网关后，直接用自然语言对话即可工作。

## 核心特性

- **攻击图谱记忆** — 资产、身份凭证、假设、脱敏流量与漏洞证据持久化在本地 SQLite（`~/.pwnterm/platform.db`），长对话上下文压缩不丢状态，无内部硬编码轮数上限。
- **Token 原生上下文预算（Pi 风格）** — 以 provider 返回的真实 prompt/completion token 为基准，结合按模型族选择的 tokenizer 估算与在线校准，支持 `300k` / `1m` 等 token 窗口配置（`--context-window 1m`、`/context set 300k`、`contextWindow`），并提供 `reserveTokens` / `keepRecentTokens` 压缩与超限自动压缩重试。动态运行时上下文（实时态势看板/playbook）改为附加在请求消息尾部而非 system prompt，保持 system+tools+history 缓存前缀稳定。详见 [docs/TOKEN-ACCOUNTING.md](docs/TOKEN-ACCOUNTING.md)。
- **多身份越权矩阵** — 一次调用（`traffic_replay_matrix`）即可在 `admin`、`user_b`、未登录等多角色间重放请求并对比状态码、长度与 JSON 字段差异。
- **渐进式工具加载** — 常驻工具保持精简；安全工作台、持久会话、MCP 等专用工具通过 `ToolSearch` 按需发现并激活（Claude Code 风格）。配合稳定的工具排序与精简 schema，大幅降低每轮 prompt 开销，同时保留完整红队工具面。
- **更干净的 TUI 与缓存命中率页脚** — 精简启动横幅（模型、上下文进度条、范围、非默认状态），可选的短启动动画，以及 DeepSeek Harness 风格的实时页脚（`↑未缓存输入 ↓输出 · cache <命中率>%`）；支持终端 resize、审批提示不被 spinner 覆盖、`/help` 补全。可用 `PWNTERM_NO_ANIMATION=1` 关闭动画。
- **Claude Code 风格的打断与后台任务** — 前台 Bash 命令或子 Agent 运行时，运行行下方会直接显示上下文提示 `↳ Ctrl+B to run in background · Esc to interrupt`；按 `Esc` 打断当前轮并终止命令进程组；按 `Ctrl+B` 将正在运行的前台命令或子 Agent 原地转入后台（不重启）。模型也可自行用 `run_in_background` 启动 dev server/watcher/fuzzer、长扫描/构建/测试或可并行任务（默认 30 分钟、最长 2 小时，`timeout=0` 用于需常驻的 server），并用 `TaskGet(wait_ms)` 高效等待而非轮询；`TaskGet`/`TaskList`/`TaskKill` 与 `/jobs` 负责查看和停止。后台开始/完成通知与 Grok 风格的空闲提示 `◎ N background task still running · /jobs` 让操作者随时掌握状态；Prompt、工具描述与 `/help` 引导模型何时该后台化、何时不该，禁止用 shell `&` 或 busy-poll。
- **默认 fail-closed 安全策略** — 默认权限模式只自动放行只读/受 scope 约束的工作台工具与安全 shell 命令；写文件、WebFetch、可变 MCP 工具、scope/代理/权限变更及未知工具都需要确认。Bash/session 工具阻断代理绕过参数，raw-socket 工具先询问；WebFetch 经 Egress Scope Gateway 强制 scope；`scope: ["*"]` 不再算作 loopback/RFC1918/云元数据 IP 的显式授权；远程控制面强制 Origin+JSON+审批 prompt 归属校验，loopback 默认生成 token；兜底控制台采用 nonce CSP 且无内联处理器；Web bundle 校验失败即拒绝安装。
- **扫描结果蒸馏** — `subfinder`、`httpx`、`naabu`、`nuclei` 输出自动解析为结构化图谱资产，大体积原始输出归档冷存储，不刷爆上下文。
- **出口代理硬锁定（断连熔断清空）** — 全链路锁定工具、子进程、交互会话与 MCP（可选含大模型 API）走 `socks5` / `socks5h` / `http` / `https` 代理与远端 DNS；一旦代理断连，立即掐断活动连接与子进程、清空临时目录并锁死直连出口，绝不回退本机真实 IP。
- **按需 `/remote` 安全看板、资产面与证据链** — 正常 CLI 启动零端口监听、零前端包体积负担。执行 `/remote` 时按需拉取并 SHA-256 校验 Web 工作台（`~/.pwnterm/web/`）：以 `PWN-1`、`PWN-2` 编号与父子任务管理 7 列看板并在关键节点自动汇报，直观检视**资产覆盖（主机/端口/存活接口）**与**漏洞完整证据链（原始 HTTP 请求/响应对、PoC 命令、SHA-256 证据包）**，同时支持网页双向流式查看与远程操控/审批 CLI（`[y/N/a]`）。顶部会以可忽略的轻量提示显示新版本，`/remote` 不会强制或自动更新。
- **自建云端中控（`pwnterm hub`）** — 支持在任意云服务器上运行带账密鉴权与 TLS 1.3 的中控台（甚至直接在对话中把服务器 SSH 发给 Agent 自动部署并连上）；一键部署时 master token 只留在服务器端，远端铸造绑定本机的可吊销 `pwn_rt_...` 运行时令牌，本机用该令牌 + 证书指纹通过加密反向 WebSocket 主动连入，操作机无需开放任何公网入站端口，也不会把管理员令牌写入 URL 或本地配置。
- **可自校验证据包与数据库维护** — `pwnterm report bundle`（或 `/report zip`）导出 ZIP 证据包，包含 findings/assets/evidence JSON、HTTP 流量、原始 artifact blob、逐文件 SHA-256 的 `manifest.json` 与 `sha256sums.txt`；`pwnterm backup` 先做完整性检查再 `VACUUM INTO` 生成 0600 快照，`pwnterm prune` 安全清理历史终态任务。代理转发完整请求/响应体，仅在流量捕获超限时写入显式截断标记。
- **云厂商协议支持** — 支持 Amazon Bedrock 上的 Anthropic Messages API（SigV4/bearer + body hash）、Google Vertex AI（`rawPredict`/`streamRawPredict` + ADC/服务账号 JWT）与 Azure AI Foundry（`/anthropic/v1/messages`）；缺少凭据/项目/资源时 fail-closed。

## 可选快捷面板

所有操作均支持自然语言；习惯可视化菜单时也可输入 `/` 调出：

- `/model` — 切换模型、API Key 或自定义网关（自动拉取 `/models` 模型列表）
- `/proxy` — 锁定、查看、重连或清除出口代理，切换是否代理大模型请求
- `/remote` — 开启本机看板与证据工作台、手机 TLS 1.3 扫码，或连接/一键部署云端 `pwnterm hub`
- `/board` / `/report` — 查看 `PWN-N` 实时态势看板或导出 Markdown/HTML/ZIP 证据包报告（`/report zip` 含流量与 SHA-256 清单）
- `pwnterm backup` / `pwnterm prune` — 校验并快照工作区数据库，或清理历史终态任务（默认仅 dry-run）

脚本或 CI 单次调用：`pwnterm -p "检查 https://staging.example.com 的暴露接口与响应头"`（支持 `--proxy socks5h://127.0.0.1:1080`）。
启动独立云端中控：`pwnterm hub --listen 0.0.0.0:8787 --admin-user admin --admin-pass "<强密码>"`。

## 开发校验

```bash
make check   # gofmt + go vet + 全量测试
make eval    # 确定性 mock-provider 评测套件（无需 API Key）
make race    # 竞态检测
make lint    # golangci-lint
make web-ui  # 构建按需加载的 React Web 工作台
```

开发环境、必跑检查与 PR 流程见 [CONTRIBUTING.md](CONTRIBUTING.md)。

真实 provider 端到端评测（会消耗 API token；通过临时 `PWNTERM_HOME` 读取配置，不打印、不落盘 API Key）：

```bash
python3 scripts/eval/run_e2e.py --binary ./pwnterm --scenarios all \
  --config ~/.pwnterm/config.json --out /tmp/pwnterm-eval.json
```

使用 `--debug` 或 `PWNTERM_TRACE_FILE=/path/requests.jsonl` 可输出隐私友好的请求 trace（工具数、schema/system 体积、前缀指纹、耗时、缓存命中 token、reasoning token、按模型估算的 prompt token 与真实 prompt/context token；不含 prompt 与凭据）。`--debug` 还会把脱敏的 API query/success/error 日志写入 `~/.pwnterm/logs/pwnterm.log`（可用 `PWNTERM_LOG_FILE` 覆盖）；日志不会包含 prompt、API Key 或 Authorization 头。DeepSeek 与区域模型已接入价格表，`total_cost_usd` 不再恒为 0。上下文 token 计算与配置详见 [docs/TOKEN-ACCOUNTING.md](docs/TOKEN-ACCOUNTING.md)。

## 安全

PwnTerm 仅用于获得授权的安全测试。scope、权限与出口控制默认 fail-closed，但它们由操作者配置，且不构成沙箱——请仔细核对审批提示，并在一次性环境中运行高风险测试。

- **私下报告漏洞：** 请使用 [GitHub 私下漏洞报告](https://github.com/expiol/pwnterm/security/advisories/new)，不要在公开 issue 中披露安全问题。支持版本、报告范围、安全港与使用建议见 [SECURITY.md](SECURITY.md)。
- **安全模型：** 见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) 中的 *Security and safety controls* 一节。

## 许可证

PwnTerm 基于 [MIT 许可证](LICENSE) 发布。

## 参与贡献

欢迎参与贡献——请阅读 [CONTRIBUTING.md](CONTRIBUTING.md)、[CHANGELOG.md](CHANGELOG.md) 以及 issue/PR 模板。

*请仅在获得授权的目标上使用。*
