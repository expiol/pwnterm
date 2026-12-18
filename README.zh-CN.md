# PwnTerm

**终端里的红队 Agent。持久攻防记忆、交互式 PTY 会话、授权边界与出口代理熔断、可离线校验的证据包——一个静态二进制。**

[官网 (pwnterm.sh)](https://pwnterm.sh/zh/) · [English](README.md) · [简体中文](README.zh-CN.md)

[![Website](https://img.shields.io/badge/website-pwnterm.sh-3a49a2?style=flat-square)](https://pwnterm.sh/zh/)
[![Release](https://img.shields.io/github/v/release/expiol/pwnterm?style=flat-square)](https://github.com/expiol/pwnterm/releases/latest)
[![npm](https://img.shields.io/npm/v/pwnterm?style=flat-square)](https://www.npmjs.com/package/pwnterm)
[![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?style=flat-square&logo=go)](https://go.dev/)
[![License](https://img.shields.io/badge/license-MIT-3a49a2?style=flat-square)](LICENSE)

![PwnTerm 终端演示](docs/assets/pwnterm-demo-640a46c849b9.gif)

## 安装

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

首次运行自动打开模型选择页，接入 DeepSeek、Claude、OpenAI、Gemini、本地 Ollama/vLLM 或任意兼容网关后，直接用自然语言对话即可工作。

## 为什么用 PwnTerm

- **攻防记忆与断点恢复** — 资产、身份、假设与漏洞跨上下文压缩持久保留；中断或崩溃后执行 `pwnterm resume` 即可接续，不重复执行有副作用操作。
- **双层授权边界（RoE）** — 支持自然语言或 `--roe` 指定目标范围、禁测路径与时间窗，越界请求在建连前直接拦截。
- **出口代理断连熔断** — 全链路锁定 `socks5` / `http` 代理与远端 DNS；一旦代理掉线，立即切断连接并锁死直连出口，不漏真实 IP。
- **真实交互终端与回调监听** — 原生驱动持久 PTY/tmux 会话、调试器与本地回调监听，同时自动结构化接收 `subfinder`、`httpx`、`naabu`、`nuclei`、`nmap` 输出。
- **多身份越权回放** — 一次调用在 `admin`、普通用户与未登录态间重放请求，自动对比 BOLA / IDOR 响应差异。
- **交付靠证据而非口头总结** — 漏洞结论与任务完结必须绑定真实报文或输出证据，支持导出并离线校验 ZIP 证据包（`pwnterm report bundle` · `pwnterm verify-bundle`）。
- **不可信目标隔离** — 自动剥离终端控制序列，阻止目标返回内容通过提示注入读取宿主机凭据（如 `~/.ssh`、云密钥）。
- **按需 `/remote` 看板与多机编排** — 默认零开放端口；需要时一键打开 Web 工作台，在同一页面统管本机与多台远端攻击机、内网跳板机和回调机（支持 SSH 免开端口接入或反向加密回连），统一汇总资产面与证据链。

## 常用命令

日常直接用自然语言描述目标即可，脚本或快捷操作可用：

```bash
pwnterm                                  # 交互式终端（Esc 打断 · Ctrl+B 转入后台）
pwnterm --roe roe.yaml                   # 加载显式授权规则文件启动
pwnterm resume --last                    # 恢复最近一次中断的任务运行
pwnterm verify-bundle evidence.zip       # 离线校验导出的证据包完整性
pwnterm -p "检查目标认证响应头..."        # 单次无头执行（--json 适配 CI）
```

交互模式下随时输入 `/` 可呼出 `/model`、`/proxy`、`/roe`、`/resume`、`/report`、`/remote`、`/jobs` 等快捷菜单。

## 开发

```bash
make check   # gofmt + go vet + 全量测试
make race    # 竞态检测
make lint    # golangci-lint
make web-ui  # 可选 Web 工作台测试与构建
```

开发规范与版本记录见 [CONTRIBUTING.md](CONTRIBUTING.md) 与 [CHANGELOG.md](CHANGELOG.md)。

## 安全与许可

PwnTerm 仅用于获得授权的安全测试。安全漏洞请通过 [GitHub 私下漏洞报告](https://github.com/expiol/pwnterm/security/advisories/new) 提交，详见 [SECURITY.md](SECURITY.md)。基于 [MIT 许可证](LICENSE) 开源。
