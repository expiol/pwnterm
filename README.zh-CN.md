# PwnTerm

**终端里的红队 Agent。记住整场测试的资产与凭证，管住代理与边界，每条结论都带真实证据。**

[官网 (pwnterm.sh)](https://pwnterm.sh/zh/) · [English](README.md) · [简体中文](README.zh-CN.md)

[![Website](https://img.shields.io/badge/website-pwnterm.sh-3a49a2?style=flat-square)](https://pwnterm.sh/zh/)
[![Release](https://img.shields.io/github/v/release/expiol/pwnterm?style=flat-square)](https://github.com/expiol/pwnterm/releases/latest)
[![npm](https://img.shields.io/npm/v/pwnterm?style=flat-square)](https://www.npmjs.com/package/pwnterm)
[![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?style=flat-square&logo=go)](https://go.dev/)
[![License](https://img.shields.io/badge/license-MIT-3a49a2?style=flat-square)](LICENSE)

![PwnTerm 终端演示](docs/assets/pwnterm-demo-dd9c50240276.gif)

## 安装

```bash
# macOS / Linux
curl -fsSL https://pwnterm.sh/install.sh | sh
pwnterm
```

```powershell
# Windows (PowerShell)
irm https://pwnterm.sh/install.ps1 | iex
pwnterm
```

也可通过 Homebrew（`brew tap expiol/tap && brew install pwnterm`）、npm（`npm install -g pwnterm`）或 Go（`go install github.com/expiol/pwnterm/cmd/pwnterm@latest`）安装。

首次运行选好模型（支持 DeepSeek、Claude、OpenAI、Gemini、本地 Ollama/vLLM 或任意兼容接口），之后无论是挂代理、划范围还是连接远端机器，直接用自然语言跟它对话即可完成配置。

## 核心功能

- **不会忘的攻防记忆** — 测过的资产、拿到的凭证、验证过的假设与走不通的死路全程保留，不怕长对话压缩，中断后随时接着跑。
- **多身份越权对比** — 一次请求自动在管理员、普通用户与未登录态之间重放对比，快速定位越权差异。
- **持久终端与回调** — 原生保持交互式 Shell、SSH/调试会话和回调监听，常见扫描输出自动提炼进资产列表，不刷爆上下文。
- **受控浏览器工作台** — 用真实 Chrome/Chromium 做无障碍快照、截图、多标签、Cookie、上传下载、JS 对话框与 console/HAR；本地与 Fleet 浏览器流量都走 scope 网关与 kill-switch；在 `/remote` 的 Browser 工作区实时观看、人工接管、批注并逐步回看动作时间线。
- **可选的真实浏览器桥接** — 通过 MCP 连接 [opencode `browse`](https://github.com/anomalyco/browse)，在你接受其边界时驱动已登录的真实浏览器；见 [docs/BROWSE-ADAPTER.md](docs/BROWSE-ADAPTER.md)（它绕过 PwnTerm egress scope/kill-switch，不是受控工作台的替代品）。
- **边界拦截与代理熔断** — 禁测目标在发包前直接拦住；挂上代理后一旦掉线立刻切断连接锁死直连，不漏真实 IP。
- **结论自带真实证据** — 每条结果都附带完整请求响应与一键复现命令，可随时导出证据包复核交付。
- **按需 `/remote` 多机工作台** — 默认零开放端口；需要时打开 `/remote`，一个网页就能查看看板、资产与证据，或同时调度本机、云服务器与内网跳板机。

## 常用命令

```bash
pwnterm                          # 启动交互式终端
pwnterm resume --last            # 恢复上次中断的任务
pwnterm -p "检查目标认证..."      # 单次命令行执行
```

交互模式下随时输入 `/` 可呼出 `/model`、`/remote`、`/resume`、`/report`、`/jobs`。

## 开发

```bash
make check   # 格式检查与测试
make lint    # 静态检查
make web-ui  # 可选网页工作台测试与构建
```

详见 [CONTRIBUTING.md](CONTRIBUTING.md) 与 [CHANGELOG.md](CHANGELOG.md)。

## 安全与许可

PwnTerm 仅用于获得授权的安全测试。安全问题请通过 [GitHub 私下漏洞报告](https://github.com/expiol/pwnterm/security/advisories/new) 提交，详见 [SECURITY.md](SECURITY.md)。基于 [MIT 许可证](LICENSE) 开源。
