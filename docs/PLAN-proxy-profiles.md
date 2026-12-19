# 按 task / 单次执行配置代理（Proxy Profiles）— 设计与实施计划

状态：设计草案（待确认决策后进入实现）。当前代码：一个进程级 `egress.Gateway`（本地 HTTP/CONNECT/SOCKS5 范围代理），
所有工具经它出站；`/proxy` 或 `configure_runtime(proxy_url=...)` 设置一个全局上游（固定后失败关闭/熔断），不是 task 级或单次执行级。

## 需求（我理解你说的场景）

同一个 task 里，默认继续用统一代理；但允许用户对**某个 task**或**某一次执行**指定另一条出口，例如：
- 目标只接受某个地区/出口 IP，或需要 sticky 固定出口；
- 某次请求要走 Burp/Caido 拦截，其余继续走 Clash/SOCKS；
- recon / verify 子代理用不同出口，减少关联；某个工具需要临时切换；
- 用户有多个上游代理/出口池，希望按需选用，而不是每次改全局 `/proxy` 把别的工具也带偏。

网络安全场景里这很常见。但**更换代理不能降低 RoE/scope 的执行力**；默认仍应 fail-closed，且可审计。

## 建议的模型：命名 Proxy Profile + 路由优先级

**不要**在 tool 参数里接受任意 proxy URL（模型可被注入，且 URL 可能含凭据）；改为由 operator 预先定义/授权**命名 profile**，模型/工具只选 `proxy_profile` id。

```
Profile definitions (operator-configured, not model-created)
    id, upstream URL/type, scoped to task(s) or global,
    credentials via env/keychain reference (never echoed),
    include_llm (default false), rotate/sticky policy,
    enabled, fail_closed (always true)
```

解析优先级（高 → 低）：

1. **Execution override** — 一次具体 tool call / browser session / subagent run 显式 `proxy_profile`
2. **Task default** — 任务绑定的默认 profile（`configure_engagement` 可设；未设则回退）
3. **Session/global pinned proxy** — 今天的统一 `/proxy`（默认行为完全不变）
4. 无上游 → 经本地 scope gateway 直连（仍受 RoE；仅当没有 pinned 上游）

补充规则：
- 默认 `proxy_profile` 仅影响**网络出口选择**；所有请求仍走本机 PwnTerm Egress Gateway 的 RoE/ScopePolicy、host guard、kill-switch、TrafficStore/audit。
- 一个 profile 仍是一个上游，不是在网络路径上绕过网关；每个 profile 使用独立的 gateway 实例/监听端口（或路由标签），保持 scope 与故障隔离。
- **子代理/worker 继承**父级 profile；子代理不能自行扩大（只能选任务允许列表里的 profile；默认无列表时只能继承，不能更换）。
- **远端 Fleet / drone**：第一切片只做本地 coordinator 的 tool（http_request / replay matrix / WebFetch / Bash / local browser）；远程节点上的 profile 透传放到后续，避免把代理凭据/URL 通过 RPC 发给 drone。需要跨节点出口时先用 Fleet 的 `via`/drone 本地配置。

## 建议的配置与 UX（草案）

- 配置文件（0600，`~/.pwnterm/config.json` 或独立 `proxy-profiles.json`）：
  ```json
  {
    "proxyProfiles": {
      "default-cn": { "url": "socks5h://127.0.0.1:7897", "includeLlm": false },
      "burp": { "url": "http://127.0.0.1:8080", "includeLlm": false, "allowedTasks": ["PWN-1"] },
      "us-exit": { "url": "http://user:${PROXY_US_PASS}@gateway.example:3128", "allowedTasks": ["PWN-1"] }
    },
    "proxyOverrides": {
      "allowTaskDefault": true,
      "allowExecutionOverride": true,
      "allowedProfiles": ["default-cn", "burp", "us-exit"],
      "requireConfirmation": true
    }
  }
  ```
  密码不写明文：支持 `${ENV}` 引用或 macOS keychain/secret store 引用；日志/审计只记录 profile id 与 scheme/host（不含 userinfo）。
- Task 设置：`configure_engagement(proxy_profile="burp", allowed_proxy_profiles=[...])` 或 `/proxy task set ...`；改变 task 默认需确认/审计；`allow_execution_override` 默认 false/或仅允许任务白名单（见待确认）。
- 单次执行：
  - `http_request(..., proxy_profile="us-exit")`
  - `traffic_replay_matrix(..., proxy_profile="burp")`
  - `WebFetch` 加可选参数（或仅通过 profile 环境）
  - `Bash(..., proxy_profile="burp")`（可选参数；子进程 env 指向该 profile 的本地 gateway）
  - `browser open(..., proxy_profile="us-exit")`（session 绑定；后续动作不要求每次传；切换需关闭重开）
  - `Agent(..., proxy_profile="us-exit")`（run 级；子代理继承；子代理 tool call 可再指定允许的 profile）
  - 帮助/错误信息：`unknown proxy profile "x"; available: …`（不把密码/URL 打印）。
- `/proxy profiles` 列出 profile 名称、类型、健康、默认/绑定情况（不显示凭证）；`/proxy profile add`（operator）或 `pwnterm config proxy-profile ...`；模型**不能**创建任意 profile。

## 故障/安全语义（需要明确）

- **不自动回退**：指定 profile 失败 → 这次 call 失败（或整个 run 停止），不回退到默认/直连。只有 operator 明确配置 fallback 时才允许；推荐默认没有 fallback。
- **独立健康/kill-switch**：每个 profile 有自己的上游连接健康/熔断；profile 失效只影响使用它的任务/执行，不污染其他 profile。
- **全局 pinned 锁**：默认 `/proxy` 的 fail-closed 熔断仍是全局安全状态。**建议**：默认锁定时不接受 execution override（除非 operator 显式解除）；否则一个 profile 的失效不应让另一个 profile 的覆盖请求通过。见待确认。
- **代理凭据泄露**：tool 参数只接受 profile id；模型不能收到/传回 URL 中密码；audit 事件、错误、timeline、TrafficStore 元数据都做脱敏；启动/状态只显示 host/scheme。
- **RoE**：profile 更改不改变 target scope 校验；例如 profile 指向另一国家也不能访问未列入 RoE 的主机；越界请求仍 deny/审计（在发送到上游前）。
- **DNS/IP**：仍需 IP guard（私有 IP/禁止系统等）与解析策略；上游代理可能自己解析域名（socks5h），所以 **scope 校验在 coordinator 侧仍先做**，不能依赖上游解析后再判。
- **默认兼容**：没有任何 profile/override 时，行为与 v3.1 完全一致（全局 `/proxy` 与 RoE）。

## 数据模型（草案）

```go
type ProxyProfile struct {
    ID            string
    URL           string            // resolved only in memory; can reference ${ENV}
    AllowedTasks  []string          // empty = any task? decide
    IncludeLLM    bool
    StickyTTL     time.Duration     // for browser sessions / subagents
    Rotate        string            // "" | "per-execution" | "round-robin" (phase 2+)
}
type EgressRoute struct {
    ProfileID string  // "" => task/global default
    Source    string  // "tool:http_request", "browser:br_...", "agent:run_..."
}
```

实现方式建议：`egress.ProfileRouter` 管理每个 profile 的 gateway（惰性启动，Loopback only），共享 RoE resolvers/TrafficStore；
ToolContext/agent run 携带 route；`http_request`/`traffic_replay_matrix`/`WebFetch` 直接用 route 对应的 `HTTPProxyURL()`；Bash 用对应 env；
browser 在 `open` 时选择 profile 并创建 per-session gateway。所有 gateway 仍执行同一份 policy。原有 `egressGateway` 作为默认 route。

## 分阶段实施

### Phase 0 — 合同/威胁模型（先定）
- 冻结 profile id / route 语义 + 配置 schema + 权限与审计事件；明确是否允许 task default / execution override / 远程；写安全测试矩阵。
- 列出“哪些工具支持 override”（Bash、http_request、traffic_replay_matrix、WebFetch、browser、Agent）；不支持的工具明确报错，不悄悄忽略。

### Phase 1 — 本地工具级覆盖（最小可用，1 个迭代）
- `proxyProfiles` 配置/加载/校验/脱敏；`/proxy profiles`、`/proxy profile add`（operator-only）+ status。
- `http_request` / `traffic_replay_matrix` / `WebFetch` 的 `proxy_profile` 参数；每个 profile 独立 gateway；route 接入 ToolContext；权限确认（默认模式）和审计。
- 验收：两个 mock upstream（A/B）——默认全部 A；带 `proxy_profile=B` 的单次调用只走 B；B 失败即失败（不回退）；A 故障锁不因 B 成功而解除；scope 外目标仍 deny；日志无密码。

### Phase 2 — Bash / browser session / subagent
- Bash `proxy_profile`；browser `open(proxy_profile=...)` 绑定会话；`Agent`/子代理 run 级继承与限制。
- 验收：同一 task 中 Bash 与 browser 分别走 A/B；浏览器子资源/重定向仍被 scope gateway 拦；subagent 继承且不能擅自升级 profile；并发/取消/kill-switch 测试。

### Phase 3 — 池/轮换/远程
- `rotate`: per-execution sticky / round-robin / per-request（默认不做 per-request，噪声大）；健康探测；`/proxy` 状态。
- Fleet/drone 是否透传 profile（需要加密/秘密处理）；`via` 与 proxy profile 的组合规则。
- Web UI 展示 route/profile；报告/审计注明出口；benchmark。

## 明确非目标 / 限制

- 不把任意 proxy URL 暴露给模型；不由模型创建 profile；不把密码写进 config 明文或日志。
- 代理替换不是绕过 RoE 的通道；scope 校验永远在本地 gateway 先做。
- 不自动 fallback 到直连或默认代理（除非 operator 显式配置）；不改现有无覆写路径的默认语义。
- 不承诺“换代理=绕过封禁/反爬/法律边界”；仍受授权范围、目标 ToS 与地域法律约束。
- 第一切片不支持 remote Fleet profile 透传；raw socket/忽略 env 的第三方工具即使传 profile 也可能不走 gateway（与现有 egress 限制一致，需要工具适配）。

## 需要你拍板的问题（先给推荐默认）

1. **粒度**：你说的“某次执行”主要是 **单次 tool call**、**某个浏览器 session / 子代理 run**，还是两者都要？推荐：优先级三层都支持（task 默认 → run/session → tool call），第一切片先做 `http_request` + `browser open`。
2. **全局锁定时是否允许覆盖**：默认 `/proxy` 已触发 fail-closed 熔断时，允许显式 profile 单次 override 吗？推荐：**默认不允许**（安全停机会保持），仅 operator 显式解除后允许。
3. **失败策略**：override profile 失败时，是 fail closed 还是回退统一代理？推荐：**fail closed，不回退**；fallback 需 operator 显式配置。
4. **Profile 来源**：只允许 operator 配置命名 profile，模型只选 id（推荐）；还是允许 agent 在对话里临时给 raw URL？推荐前者。
5. **审批**：默认模式下单次 override 要不要每次弹确认？推荐：首次/每次按 `proxyOverrides.requireConfirmation`，并且 task 白名单 + `/yes` 仍不能突破白名单。
6. **是否需要轮换池**：第一期只要“一个执行固定一个 profile（sticky）”，还是就要 round-robin/每请求轮换？推荐：先 sticky per execution，轮换放 Phase 3。
7. **远程**：第一切片只做 coordinator-local 工具是否可接受？推荐：是；Fleet/drone 的代理 profile 作为 Phase 3。

（如果只答 1–4，其余我按推荐默认写进实现。）
