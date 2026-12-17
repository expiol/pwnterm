# PwnTerm

**安全原生 CLI 红队自动化 Harness。终端直接输入 `pwnterm` 即可开始工作——网络层强制约束测试范围、本地 SQLite 攻击图谱持久化攻防状态、高噪扫描输出自动蒸馏。**

[官网 (pwnterm.sh)](https://pwnterm.sh) · [English](README.md) · [简体中文](README.zh-CN.md)

[![Website](https://img.shields.io/badge/website-pwnterm.sh-0ea5e9?style=flat-square)](https://pwnterm.sh)
[![Release](https://img.shields.io/github/v/release/expiol/pwnterm?style=flat-square)](https://github.com/expiol/pwnterm/releases/latest)
[![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?style=flat-square&logo=go)](https://go.dev/)
[![Interface](https://img.shields.io/badge/interface-CLI--first-1e1e2e?style=flat-square)](#)
[![MCP](https://img.shields.io/badge/MCP-supported-6c5ce7?style=flat-square)](#)

> [!WARNING]
> PwnTerm 会对目标执行真实命令与安全工具。请仅在获得明确授权的目标上使用，并在任务中绑定授权范围（Scope）。

![PwnTerm 交互式 CLI 演示](docs/assets/pwnterm-demo.gif)

## 快速开始

安装后只需输入 **`pwnterm`** 一个命令即可完成全部配置与日常攻防工作，无需记忆繁琐子命令或参数：

```bash
# 一键安装（macOS / Linux）
curl -fsSL https://pwnterm.sh/install.sh | sh
# （或从 GitHub 直装：curl -fsSL https://raw.githubusercontent.com/expiol/pwnterm/main/scripts/install.sh | sh）

# 直接启动
pwnterm
```

也支持 Homebrew（`brew tap expiol/tap && brew install pwnterm`）、npm（`npm install -g pwnterm`）或 Go 安装（`go install github.com/expiol/pwnterm/cmd/pwnterm@latest`）。

### 输入 `pwnterm` 后的完整体验

1. **首次打开自动引导**：自动弹出 **Connect a Model** 全屏选择页——方向键或打字选择 DeepSeek、Claude、GPT、本地 Ollama 或自定义接口，回车粘贴 API Key（全程 `*` 掩码，以 `0600` 权限保存在 `~/.pwnterm/config.json`），一步进入对话。
2. **日常使用零命令门槛**：像正常对话一样直接用自然语言描述目标与禁区（例如 *“帮我对 `api.acme.com` 做认证面与越权测试，不要碰 `/admin` 和 `/logout`”*），Agent 会自动建立任务图谱、在网络层锁定出口范围网关、按需挂载工具并在测试完成后导出报告。终端内**鼠标直接划选任意区域，松开左键即自动复制**（带实时反色高亮，并支持 OSC 52 穿透 SSH）；所有网址与报告支持 Cmd/Ctrl+点击或按 `Ctrl+O` 快捷打开。
3. **极简 `/` 快捷菜单**（需要时输入 `/` 即可方向键选择，无需记参数）：
   - `/model` — 统一切换模型、服务商、API Key，或添加多套自定义 OpenAI/Anthropic 网关（输入地址后自动拉取 `/models` 模型列表供勾选）
   - `/remote` — *（可选外部伴侣，兼容 `/web`）* 零参数图形面板：回车一键在本地浏览器免输密码直开看板，或在终端生成 TLS 1.3 配对二维码供手机扫码远程看盘与审批，用完一键关停
   - `/board` — 随时查看实时攻击图谱态势面板与出口网关放行/拦截统计
   - `/task` / `/tools` / `/report` — 可视化切换历史任务、浏览 40 个内置红队工具包或导出 Markdown/HTML 报告（以上也均可直接用自然语言完成）

Agent 执行过程中输入框始终可用：按 `Enter` 随时追加排队指令，`Alt+Up` 取回编辑，`Esc` 或 `Ctrl+C` 立即中断当前回合。

## 核心能力（与通用 Coding Harness 的区别）

- **网络层出口范围网关（Egress Scope Proxy）**：所有内置 `http_request`、`Bash` 子进程（`curl`、`nuclei`、`ffuf`、Python 脚本）、持久化交互会话与 `stdio` MCP 工具自动经过进程内 HTTP / HTTPS `CONNECT` / `SOCKS5` 网关。越界域名、`!exclude` 危险路径（如 `!*/logout*`）、DNS 重绑定与云元数据（`169.254.169.254`）探测、WAF `403/429` 风暴均在网络层直接阻断，范围内流量自动脱敏入库。
- **SQLite 攻击图谱世界状态（World Graph）**：资产、多角色身份凭证、攻击假设、漏洞证据、脱敏流量与原始制品统一沉淀在本地 `~/.pwnterm/platform.db`，长任务自动上下文压缩不丢关键状态。
- **按场景动态裁剪工具面 + 多身份越权工作台**：39 个零重叠内置工具（含 `configure_engagement` 自然语言范围与任务编排、`upsert_identity` + `traffic_replay_matrix` 多角色越权对比矩阵、`session_open` / `session_exec` 持久化会话、`propose_hypothesis` 假设树、统一 `tool_catalog`），按当前是否绑任务及工作流（未绑任务 17 个 / 报告 16 个 / 代码审计 27 个 / 完整渗透 39 个）动态热挂载，大幅节省每轮 Token 并提升模型调用准确率。
- **确定性扫描输出蒸馏器**：自动解析 `httpx`、`subfinder`、`naabu`、`nuclei` 等工具输出写入资产与事实图谱，超 8KB 原始输出自动归档冷存储（`read_artifact_slice` 按需切片读取），避免刷爆上下文窗口。
- **三档自适应 Prompt 与故障回退**：按服务商自动匹配 `aggressive`（本地模型）、`relaxed`（DeepSeek/Kimi/Qwen/GLM 等国产模型）或 `guarded`（Claude/GPT/Gemini），内置指数退避重试与多配置自动回退。
- **默认纯 CLI、按需扫码远程看盘**：默认零端口监听；通过 `/remote` 开启时支持本地免密直开与手机 TLS 1.3 扫码即登（强制 `HttpOnly` 会话 Cookie、防爆破锁定与 CIDR/Origin 访问控制）。

## 脚本与 CI 单次调用（可选）

仅在自动化流水线或非交互脚本中需要时，可加 `-p` 单次运行：

```bash
pwnterm -p -y -m deepseek/deepseek-flash "检查 https://staging.example.com 的安全响应头与暴露接口"
```

架构说明：[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · 工具适配清单：[docs/TOOL-CATALOG.md](docs/TOOL-CATALOG.md)

## 开发校验

```bash
make check   # gofmt + go vet + 全量测试
make race    # 竞态检测
make lint    # golangci-lint
```
