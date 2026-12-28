<p align="center">
<picture>
<source srcset="https://pwnterm.sh/assets/pwnterm-wordmark-dark.svg" media="(prefers-color-scheme: dark)">
<source srcset="https://pwnterm.sh/assets/pwnterm-wordmark-light.svg" media="(prefers-color-scheme: light)">
<img src="https://pwnterm.sh/assets/pwnterm-wordmark-light.svg" alt="PwnTerm" width="520">
</picture>
</p>

<p align="center">
<strong>终端里的红队与授权安全评估 Agent。</strong><br/>
<sub>默认极简、按需生长 —— 持久 SQLite 攻防记忆、范围拦截与代理断连熔断、免证书 MITM 的受控 Chrome 流量入库，以及 7 大确定性真值验证器。</sub>
</p>

<p align="center">
<a href="./README.md">English</a> •
<a href="https://pwnterm.sh/zh/">官网</a> •
<a href="https://pwnterm.sh/zh/docs/">技术文档</a> •
<a href="https://pwnterm.sh/zh/docs/install-and-first-task/">快速开始</a> •
<a href="https://pwnterm.sh/zh/docs/verification-and-proof/">真值与证据胶囊</a> •
<a href="https://pwnterm.sh/zh/docs/reference-commands-and-tools/">CLI 与 83 个工具</a>
</p>

<p align="center">
<a href="https://github.com/expiol/pwnterm/releases/latest"><img src="https://img.shields.io/github/v/release/expiol/pwnterm?style=flat-square&color=3a49a2" alt="latest release" /></a>
<a href="https://www.npmjs.com/package/pwnterm"><img src="https://img.shields.io/npm/v/pwnterm?style=flat-square&color=2563eb" alt="npm version" /></a>
<a href="https://pwnterm.sh/zh/docs/"><img src="https://img.shields.io/badge/docs-pwnterm.sh%2Fzh%2Fdocs-0f766e?style=flat-square" alt="docs" /></a>
<a href="https://go.dev/"><img src="https://img.shields.io/badge/Go-1.26%2B-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.26+" /></a>
<a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-16a34a?style=flat-square" alt="MIT license" /></a>
</p>

<p align="center">
<img src="https://pwnterm.sh/assets/pwnterm-demo-3444cd35ad2a.gif" alt="PwnTerm 交互式工作流演示" width="100%">
</p>

## 安装

```bash
# macOS / Linux
curl -fsSL https://pwnterm.sh/install.sh | sh

# Windows (PowerShell)
irm https://pwnterm.sh/install.ps1 | iex

# 启动
pwnterm
```

也可通过 Homebrew（`brew tap expiol/tap && brew install pwnterm`）、npm（`npm install -g pwnterm`）或 Go（`go install github.com/expiol/pwnterm/cmd/pwnterm@latest`）安装。

## 核心能力

| 能力 | 解决什么问题 |
| --- | --- |
| **混合式抗压缩攻防记忆** | 主机、接口模板、多角色凭证、测试假设与 FTS5 全文报文由 SQLite（`platform.db`）高速索引，配合 `~/.pwnterm/engagements/<PWN-N>/` 下的 JSONL 运行轨迹、asciinema `.cast` 终端录像与图原生证据包；压缩不丢状态，中断后 `pwnterm resume` 直接续跑。 |
| **默认极简、按需生长** | 初始仅常驻 15 个核心工具；83 个内置原语（`http_race_probe` 单连接 H2 单包竞态、`raw_http_request`、`request_mutator`、`ad_triage`、`cloud_audit`、`bin_triage`、`id_flow_graph`、`code_route_recon` 等）通过 `ToolSearch` 按需挂载，内置双层默认 OPSEC 实战红线（`pwnterm-tradecraft`），缺外部工具或插件时弹真人 `[y/N]` 审批卡安装。 |
| **7 大真值验证器与证据胶囊** | 模型结论默认仅记为候选，须经纯 Go 在线验证器（`bola-diff`、`bfla-write`、`unauth-exposure`、`auth-boundary`、`oast-callback`、`boolean-diff`、`timing-diff`）与 `pwnterm review` 对抗复核，并可导出免凭证 `pwnterm proof` 回归胶囊。 |
| **范围门禁与代理熔断** | 在套接字层强制执行 RoE、通配符新主机 Target Gate、范围漂移告警与命名代理路由；隧道掉线立即断网锁死，绝不回退直连漏真 IP。 |
| **持久终端与免 MITM 浏览器** | 常驻交互式 PTY/tmux 会话；受控 Chrome 原生通过 CDP 直接采集 HTTPS 明文请求响应入库，支持一键同步登录态与 Web 实时接管。 |
| **免密钥多机与内核沙箱** | 默认零监听端口；按需开启 `/remote` 跨 SSH 零端口跳板机（`node` + `via`）协同，签名插件与第三方二进制强制隔离于 Seatbelt / `bubblewrap` 沙箱。 |

## 三步上手

1. **输入 `pwnterm` 启动** — 任选 DeepSeek、Claude、OpenAI、Gemini、本地 Ollama/vLLM 或兼容网关，可先一键挂载出口代理。
2. **自然语言交代目标与范围** — 直接在对话里划定范围与禁区、导入 OpenAPI/GraphQL/gRPC 或白盒源码路由、同步浏览器会话。需要 `ffuf`、`nuclei`、`nmap`、`sqlmap` 等外部 CLI 或 C2/MCP 插件时，Agent 会自动检测本机 `PATH` 并在缺失时弹出交互式 `[y/N]` 审批单按需安装。
3. **验证与交付** — 运行在线验证器与 `pwnterm review`，输出标准版 / 高管版 / 技术版报告、离线可验签 ZIP 证据包或 `pwnterm proof replay` 胶囊；支持 `--readonly` 与 `--disallow-tools` 物理只读复核模式。

## 文档导航

完整双语文档位于 **[pwnterm.sh/zh/docs](https://pwnterm.sh/zh/docs/)**：

- **快速开始**：[安装与首次实战](https://pwnterm.sh/zh/docs/install-and-first-task/) · [工作原理](https://pwnterm.sh/zh/docs/how-it-works/) · [日常使用](https://pwnterm.sh/zh/docs/everyday-use/)
- **核心机制**：[系统架构与世界图](https://pwnterm.sh/zh/docs/architecture/) · [RoE 与代理路由](https://pwnterm.sh/zh/docs/egress-and-proxies/) · [真值验证与证据胶囊](https://pwnterm.sh/zh/docs/verification-and-proof/)
- **工作台与扩展**：[受控浏览器](https://pwnterm.sh/zh/docs/browser-workbench/) · [/remote 与多机集群](https://pwnterm.sh/zh/docs/remote-and-fleet/) · [插件平台](https://pwnterm.sh/zh/docs/plugins-overview/) · [系统内核沙箱](https://pwnterm.sh/zh/docs/os-sandbox/)
- **速查参考**：[路径与配置规范](https://pwnterm.sh/zh/docs/reference-paths-and-config/) · [CLI 与 80 个工具速查](https://pwnterm.sh/zh/docs/reference-commands-and-tools/) · [更新日志](./CHANGELOG.md)

## 开发与安全声明

```bash
make check   # 格式、静态检查与全量测试
make lint    # golangci-lint 检查
make web-ui  # Web 工作台测试与构建
```

PwnTerm 仅用于**获得明确授权的安全测试**。安全漏洞请通过 [GitHub 私下安全报告](https://github.com/expiol/pwnterm/security/advisories/new) 提交（[SECURITY.md](./SECURITY.md) · [CONTRIBUTING.md](./CONTRIBUTING.md)）。
