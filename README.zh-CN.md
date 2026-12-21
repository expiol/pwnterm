<p align="center">
<picture>
<source srcset="https://pwnterm.sh/assets/pwnterm-wordmark-dark.svg" media="(prefers-color-scheme: dark)">
<source srcset="https://pwnterm.sh/assets/pwnterm-wordmark-light.svg" media="(prefers-color-scheme: light)">
<img src="https://pwnterm.sh/assets/pwnterm-wordmark-light.svg" alt="PwnTerm" width="520">
</picture>
</p>

<p align="center">
<strong>开箱即用的终端红队与授权安全评估 Agent。</strong><br/>
<sub>通用编程 Agent 写代码很快，但长对话压缩就会忘掉测过的资产与死路，代理掉线可能漏出真实 IP，报告也常停留在未验证的口头推理。PwnTerm 持久保存整场测试记忆，强制拦截越界目标与代理熔断，原生驱动持久终端与受控浏览器，并用确定性验证器保证每条漏洞都有可复现证据。</sub>
</p>

<p align="center">
<a href="./README.md">English</a> •
<a href="https://pwnterm.sh/zh/">官网</a> •
<a href="https://pwnterm.sh/zh/docs/">技术文档</a> •
<a href="https://pwnterm.sh/zh/docs/install-and-first-task/">快速开始</a> •
<a href="https://pwnterm.sh/zh/docs/verification-and-proof/">真值与证据胶囊</a> •
<a href="https://pwnterm.sh/zh/docs/browser-workbench/">受控浏览器</a> •
<a href="https://pwnterm.sh/zh/docs/remote-and-fleet/">多机集群</a> •
<a href="https://pwnterm.sh/zh/docs/plugins-overview/">插件与系统沙箱</a>
</p>

<p align="center">
<a href="https://github.com/expiol/pwnterm/releases/latest"><img src="https://img.shields.io/github/v/release/expiol/pwnterm?style=flat-square&color=3a49a2" alt="latest release" /></a>
<a href="https://www.npmjs.com/package/pwnterm"><img src="https://img.shields.io/npm/v/pwnterm?style=flat-square&color=2563eb" alt="npm version" /></a>
<a href="https://pwnterm.sh/zh/docs/"><img src="https://img.shields.io/badge/docs-pwnterm.sh%2Fzh%2Fdocs-0f766e?style=flat-square" alt="docs" /></a>
<a href="https://go.dev/"><img src="https://img.shields.io/badge/Go-1.26%2B-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.26+" /></a>
<a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-16a34a?style=flat-square" alt="MIT license" /></a>
</p>

<p align="center">
<img src="https://pwnterm.sh/assets/pwnterm-demo-3444cd35ad2a.gif" alt="PwnTerm v3.5.0 交互式工作流演示" width="100%">
</p>

## 为什么选择 PwnTerm？

| 核心能力 | 带来的改变 |
| --- | --- |
| **抗压缩攻防记忆** | 资产、多角色凭证、测试假设与已排除死路全程持久保存；意外中断后 `pwnterm resume` 直接断点续跑。 |
| **确定性真值验证** | 严格区分“模型候选线索”与“已验证漏洞”——通过内置在线验证器（含随机负对照防误报）与可重放证据胶囊（Proof Capsule）闭环取证。 |
| **范围门禁与代理熔断** | 发包前硬拦截越界目标并审批通配符新主机；支持按任务绑定命名代理配置（Proxy Profiles），隧道一旦掉线立刻切断并锁死直连。 |
| **持久终端与受控浏览器** | 保持交互式 PTY/tmux 会话与回调监听在线；原生驱动走范围网关的 Chrome 工作台，支持网页端实时观看、人工接管、坐标批注与动作回放。 |
| **免密钥 `/remote` 多机协同** | 默认零开放端口；按需开启 `/remote`，在同一网页调度本机、SSH 零端口边缘机与内网跳板机（`node` + `via` 跨机穿透与双端审计）。 |
| **签名与内核沙箱插件** | 支持离线校验的战术 Playbook、报告模板、只读 MCP 适配器与逐次审批的 C2 桥接；第三方二进制强制运行于 macOS Seatbelt / Linux bubblewrap 系统沙箱。 |

## 快速开始

```bash
# macOS / Linux
curl -fsSL https://pwnterm.sh/install.sh | sh

# 启动
pwnterm
```

```powershell
# Windows (PowerShell)
irm https://pwnterm.sh/install.ps1 | iex

# 启动
pwnterm
```

也可通过 Homebrew（`brew tap expiol/tap && brew install pwnterm`）、npm（`npm install -g pwnterm`）或 Go（`go install github.com/expiol/pwnterm/cmd/pwnterm@latest`）安装。

完整配置说明请查阅 [安装与第一场评估任务](https://pwnterm.sh/zh/docs/install-and-first-task/) 与 [授权规则 RoE、目标门禁与命名代理](https://pwnterm.sh/zh/docs/egress-and-proxies/)。

## 使用方式

全程用自然语言驱动，无需记忆冗长参数：

1. **输入 `pwnterm` 启动** — 首次运行在向导中选择任意模型（DeepSeek、Claude、OpenAI、Gemini、本地 Ollama/vLLM 或任意兼容网关）。
2. **用自然语言下达目标** — 直接在对话里划定测试范围、挂载代理配置、导入 OpenAPI 接口定义，或添加远端 SSH 跳板机。
3. **随时打开 `/remote` 可视化管控** — 在单网页查看任务看板、多机分屏实时终端、人工接管受控浏览器，或审阅结构化证据库。
4. **导出可验证交付物** — 一键生成标准版 / 高管摘要版 / 深度技术版报告、离线可校验 ZIP 证据包，或免凭证复测胶囊（`pwnterm proof`）。

## 工作原理

PwnTerm 围绕四阶段闭环运行，把模型推理约束在确定性状态与安全边界内：

1. **定界与路由（Scope & Route）** — 在套接字建连前强制执行授权规则（RoE）、新目标准入门禁（Target Gate）与任务级代理路由。
2. **探测与蒸馏（Explore & Distill）** — 协同 HTTP 探针、多身份重放矩阵、持久终端与受控浏览器；扫描器输出自动蒸馏入库，并按触发条件按需挂载 11 类漏洞狩猎 Playbook（含 LLM 红队测试）。
3. **真值核验（Verify with Oracles）** — 模型上报默认仅记为“候选（Candidate）”，必须经内置实时验证器（自动发负对照请求剔除 SPA 软 200 假阳性）或操作员确认后才晋升为正式漏洞。
4. **交付与复测（Deliver & Replay）** — 自动脱敏导出请求证据、接口×角色覆盖率矩阵，以及可在修复后一键回归验证的 `pwnterm proof replay` 胶囊。

## 插件快速开始（`v3.5.1+`）

PwnTerm 核心功能不需要插件；插件是可选的真实集成：C2（Caldera/Sliver）、只读 MCP、Playbook 与报告模板。

```bash
# 1. 查看有哪些真实集成、各自需要什么
pwnterm plugin catalog

# 2. 真实 C2：配置 + 签名/安装/启用/授权 一步完成
pwnterm plugin setup c2-caldera --url https://caldera.example:8443 --task PWN-1
# 或：pwnterm plugin setup c2-sliver --config ~/sliver.cfg --bridge-url https://bridge.example --task PWN-1

# 3. 随二进制的第一方插件（离线）：只读 CVE MCP / Playbook / 报告模板
pwnterm plugin add mcp-cve-kb --task PWN-1

# 4. 自己的插件：签名、打成单文件、再校验+安装+启用+授权
pwnterm plugin keygen --name team
pwnterm plugin pack ./my-plugin --key team
pwnterm plugin use ./my-plugin.pwnterm-plugin --task PWN-1

# 5. 检查就绪状态并给出下一句命令
pwnterm plugin doctor c2-caldera --task PWN-1
```

`plugin setup` 会询问 Caldera URL 和 API Key；Key 只保存在 `~/.pwnterm/plugin-env/<id>.env`（0600），只注入 Manifest 声明的 env refs——不会写进 manifest、lockfile、audit 或日志（`--no-store` 则不落盘；`/plugin secret set|clear|list` 管理）。

TUI 内：`/plugin` 查看状态与真实接入入口，`/plugin catalog`、`/plugin setup c2-caldera ...`、`/plugin add mcp-cve-kb ...`、`/plugin secret set <id> <VAR>`、`/plugin doctor <id>`。当你的需求核心工具覆盖不了时，agent 可以搜索插件目录（`plugin_search`）并**发起**安装（`plugin_install`）；每次安装都会弹出审批卡（id/版本/签名/权限/网络/task），你确认后才会执行。API Key/Token 只由操作员输入，模型不接触。没有 marketplace、没有自动升级；可执行插件强制签名，第三方二进制只在 OS 沙箱（macOS Seatbelt / Linux bubblewrap）运行，C2 execute/stop 仍需逐次审批。

签名机制、任务级白名单、MCP/C2 协议细节详见 [插件平台总览](https://pwnterm.sh/zh/docs/plugins-overview/)、[开发与打包插件](https://pwnterm.sh/zh/docs/plugins-authoring/) 与 [OS 内核级沙箱](https://pwnterm.sh/zh/docs/os-sandbox/)。

## 文档与资源

| 场景需求 | 直达链接 |
| --- | --- |
| 查阅全部 18 篇架构与操作员手册 | [PwnTerm 技术文档中心 (`pwnterm.sh/zh/docs`)](https://pwnterm.sh/zh/docs/) |
| 了解 SQLite 攻防世界图、扫描蒸馏与抗损压缩 | [系统总体架构与攻防世界图](https://pwnterm.sh/zh/docs/architecture/) |
| 配置 RoE、目标门禁与任务级命名代理路由 | [RoE、目标门禁与命名代理配置](https://pwnterm.sh/zh/docs/egress-and-proxies/) |
| 了解候选线索与在线验证器真值晋升机制 | [服务端真值、在线验证器与证据胶囊](https://pwnterm.sh/zh/docs/verification-and-proof/) |
| 查看 11 套漏洞挖掘 Playbook 与接口覆盖率账本 | [11 套战术 Playbook 与覆盖率矩阵](https://pwnterm.sh/zh/docs/playbooks-and-coverage/) |
| 远程操控受控浏览器或跨跳板机免密钥协同 | [受控浏览器工作台](https://pwnterm.sh/zh/docs/browser-workbench/) · [/remote 与分布式集群](https://pwnterm.sh/zh/docs/remote-and-fleet/) |
| 开发签名插件、只读 MCP、C2 桥接或沙箱二进制 | [自定义插件开发规范](https://pwnterm.sh/zh/docs/plugins-authoring/) · [Seatbelt 与 bubblewrap 沙箱](https://pwnterm.sh/zh/docs/os-sandbox/) |
| 查阅目录字典、配置项、24 个子命令与 65 个内置工具 | [附录 A：路径与配置规范](https://pwnterm.sh/zh/docs/reference-paths-and-config/) · [附录 B：命令与 65 个工具速查](https://pwnterm.sh/zh/docs/reference-commands-and-tools/) |
| 查看版本演进与安全披露策略 | [更新日志 (CHANGELOG)](./CHANGELOG.md) · [安全策略 (SECURITY)](./SECURITY.md) |

## 常见问题

<details>
<summary><strong>和 Claude Code、Codex、Pi 等编程 Agent 有什么本质区别？</strong></summary>

编程 Agent 围绕本地源码修改设计，长对话压缩后容易丢失已探测资产、凭证与死路。PwnTerm 跨压缩持久保存攻防状态图谱，在套接字层强制执行目标范围与代理断连熔断，原生驱动持久终端与走范围网关的浏览器，并通过实时验证器杜绝大模型“口头编造漏洞”。

</details>

<details>
<summary><strong>默认会监听端口、上传遥测或绑定单一模型厂商吗？</strong></summary>

不会。默认零开放端口、零遥测，纯本地单二进制运行；兼容 20+ 主流模型服务商与本地 Ollama/vLLM 网关。`/remote` 网页工作台与分布式 `drone` 边缘节点仅在你需要时按需开启。

</details>

<details>
<summary><strong>远端跳板机和第三方插件如何保证自身安全？</strong></summary>

远端 `pwnterm drone` 节点不存放任何大模型 API Key 与数据库，通过 SSH 零端口管道（`--stdio`）或指纹绑定的反向加密连接接入，并执行双端范围校验。插件强制校验签名与任务级授权，第三方可执行插件只能在 macOS Seatbelt 或 Linux bubblewrap 默认拒绝沙箱中运行。

</details>

<details>
<summary><strong>如何在线升级和离线复核交付包？</strong></summary>

在终端内输入 `/update`（或运行 `pwnterm update`）即可完成遵循当前代理策略的 SHA-256 校验升级。导出的证据包与证据胶囊支持完全离线校验与回归重放（`pwnterm verify-bundle` · `pwnterm proof replay`）。

</details>

## 开发与安全声明

```bash
make check   # 格式、静态检查与全量测试
make lint    # golangci-lint 检查
make web-ui  # Web 工作台测试与构建
```

PwnTerm 仅用于**获得明确授权的安全测试**。如发现本项目安全问题，请通过 [GitHub 私下安全报告](https://github.com/expiol/pwnterm/security/advisories/new) 提交，详见 [SECURITY.md](./SECURITY.md) 与 [CONTRIBUTING.md](./CONTRIBUTING.md)。

<p align="center">
<a href="https://pwnterm.sh/zh/">官网首页</a> •
<a href="https://pwnterm.sh/zh/docs/">技术文档</a> •
<a href="https://github.com/expiol/pwnterm/releases">版本下载</a> •
<a href="./LICENSE">MIT 许可证</a>
</p>
