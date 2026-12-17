# PwnTerm

**终端里的原生红队 Agent。本地 SQLite 攻击图谱、多身份越权回放、扫描输出蒸馏、断连即锁的出口代理——一个静态 Go 二进制。**

[官网 (pwnterm.sh)](https://pwnterm.sh/zh/) · [English](README.md) · [简体中文](README.zh-CN.md)

[![Website](https://img.shields.io/badge/website-pwnterm.sh-3a49a2?style=flat-square)](https://pwnterm.sh/zh/)
[![Release](https://img.shields.io/github/v/release/expiol/pwnterm?style=flat-square)](https://github.com/expiol/pwnterm/releases/latest)
[![npm](https://img.shields.io/npm/v/pwnterm?style=flat-square)](https://www.npmjs.com/package/pwnterm)
[![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?style=flat-square&logo=go)](https://go.dev/)

![PwnTerm 终端演示](docs/assets/pwnterm-demo.gif)

## 安装与启动

```bash
# macOS / Linux 一键安装
curl -fsSL https://pwnterm.sh/install.sh | sh

# 直接启动
pwnterm
```

也可通过 Homebrew（`brew tap expiol/tap && brew install pwnterm`）、npm（`npm install -g pwnterm`）或 Go（`go install github.com/expiol/pwnterm/cmd/pwnterm@latest`）安装。

首次运行自动打开模型选择页，接入 DeepSeek、Claude、OpenAI、Gemini、本地 Ollama/vLLM 或任意自定义网关后，直接用自然语言对话即可工作。

## 核心特性

- **攻击图谱记忆** — 资产、身份凭证、假设、脱敏流量与漏洞证据持久化在本地 SQLite（`~/.pwnterm/platform.db`），长对话上下文压缩不丢状态。
- **多身份越权矩阵** — 一次调用（`traffic_replay_matrix`）即可在 `admin`、`user_b`、未登录等多角色间重放请求并对比状态码、长度与 JSON 字段差异。
- **扫描结果蒸馏** — `subfinder`、`httpx`、`naabu`、`nuclei` 输出自动解析为结构化图谱资产，大体积原始输出归档冷存储，不刷爆上下文。
- **出口代理硬锁定（断连熔断清空）** — 全链路锁定工具、子进程、交互会话与 MCP（可选含大模型 API）走 `socks5` / `socks5h` / `http` / `https` 代理与远端 DNS；一旦代理断连，立即掐断活动连接与子进程、清空临时目录并锁死直连出口，绝不回退本机真实 IP。
- **全自然语言配置 & 顺滑终端交互** — 目标、代理、限速、工具安装、交互会话与 Markdown/HTML/ZIP 报告导出均可直接对话完成。终端内鼠标划选松手即复制，`Cmd`/`Ctrl`+点击（或 `Ctrl+O`）快捷打开链接与报告，运行中按 `Enter` 随时追加排队指令。
- **20+ 模型流式 & 按需 `/remote` 远程看盘** — 默认零端口监听、零遥测。需要离开电脑时执行 `/remote`，即可一键打开本机面板或生成 TLS 1.3 二维码供手机扫码查看与审批。

## 可选快捷面板

所有操作均支持自然语言；习惯可视化菜单时也可输入 `/` 调出：

- `/model` — 切换模型、API Key 或自定义网关（自动拉取 `/models` 模型列表）
- `/proxy` — 锁定、查看、重连或清除出口代理，切换是否代理大模型请求
- `/remote` — 开启本机面板或手机 TLS 1.3 扫码伴侣
- `/board` / `/report` — 查看攻击图谱看板或导出报告

脚本或 CI 单次调用：`pwnterm -p "检查 https://staging.example.com 的暴露接口与响应头"`（支持 `--proxy socks5h://127.0.0.1:1080`）。

## 开发校验

```bash
make check   # gofmt + go vet + 全量测试
make race    # 竞态检测
make lint    # golangci-lint
```

*请仅在获得授权的目标上使用。*
