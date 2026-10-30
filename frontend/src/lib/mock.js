// In-memory backend used when the UI runs in a plain browser (vite dev).
// Mirrors the shapes of internal/platform + internal/desktop bindings.

const now = Date.now()
const iso = (offsetMinutes = 0) => new Date(now - offsetMinutes * 60_000).toISOString()

const tasks = [
  {
    id: 'tsk_demo00000001',
    name: 'example.com 外部攻击面评估',
    goal: '评估 example.com 及其子域的外部攻击面，验证可复现的中高危问题。',
    description: '季度例行外部评估，授权窗口 5 个工作日。',
    scope: ['example.com', '*.example.com'],
    status: 'running',
    category: '外部评估',
    priority: 2,
    sessionId: '',
    createdAt: iso(180),
    updatedAt: iso(4),
    startedAt: iso(170),
    autoRun: true,
    autoTurns: 2,
    stats: { assets: 42, findings: 6, critical: 0, high: 2, medium: 3, low: 1, info: 0, turns: 18, tokens: 182400 },
  },
  {
    id: 'tsk_demo00000002',
    name: 'api.example.com 接口安全测试',
    goal: '针对 REST API 做认证、越权与注入类测试。',
    description: '',
    scope: ['api.example.com'],
    status: 'done',
    category: 'API 测试',
    priority: 1,
    createdAt: iso(2880),
    updatedAt: iso(2400),
    completedAt: iso(2400),
    stats: { assets: 18, findings: 4, critical: 1, high: 1, medium: 1, low: 1, info: 0, turns: 31, tokens: 402000 },
  },
  {
    id: 'tsk_demo00000003',
    name: '内网 10.20.0.0/24 横向风险评估',
    goal: '梳理内网主机与服务，验证弱口令与未授权访问。',
    description: '需在变更窗口内执行。',
    scope: ['10.20.0.0/24'],
    status: 'paused',
    category: '内网评估',
    priority: 3,
    createdAt: iso(600),
    updatedAt: iso(60),
    stats: { assets: 9, findings: 2, critical: 0, high: 0, medium: 1, low: 1, info: 0, turns: 6, tokens: 55000 },
  },
]

const findings = [
  {
    id: 'fnd_demo00000001', taskId: 'tsk_demo00000001', title: '管理后台存在反射型 XSS',
    severity: 'high', confidence: 0.9, status: 'confirmed', category: 'XSS',
    target: 'admin.example.com', url: 'https://admin.example.com/login?next=',
    description: 'next 参数未编码直接回显到登录页脚本上下文。',
    impact: '攻击者可构造链接窃取管理员会话。',
    reproduction: '1. 打开构造链接\n2. 触发脚本执行', remediation: '对 next 参数做白名单校验与 HTML 编码。',
    request: 'GET /login?next=javascript:alert(1) HTTP/1.1\nHost: admin.example.com',
    response: 'HTTP/1.1 200 OK\n\n<script>location=...',
    createdAt: iso(120), updatedAt: iso(100),
  },
  {
    id: 'fnd_demo00000002', taskId: 'tsk_demo00000001', title: 'API 未授权访问用户列表',
    severity: 'critical', confidence: 0.95, status: 'open', category: '访问控制',
    target: 'api.example.com', url: 'https://api.example.com/v1/users',
    description: '接口缺少鉴权中间件，匿名可拉取全量用户。',
    impact: '大规模用户数据泄露。', reproduction: 'curl -s https://api.example.com/v1/users', remediation: '补充鉴权并限制分页。',
    createdAt: iso(300), updatedAt: iso(300),
  },
  {
    id: 'fnd_demo00000003', taskId: 'tsk_demo00000002', title: 'JWT 使用弱签名密钥',
    severity: 'high', confidence: 0.8, status: 'retest', category: '认证',
    target: 'api.example.com', description: 'HS256 密钥可被字典爆破。', impact: '可伪造任意用户令牌。',
    createdAt: iso(2500), updatedAt: iso(2450),
  },
  {
    id: 'fnd_demo00000004', taskId: 'tsk_demo00000001', title: '缺少安全响应头',
    severity: 'low', confidence: 0.7, status: 'open', category: '配置',
    target: 'www.example.com', description: '未设置 CSP/HSTS。', createdAt: iso(90), updatedAt: iso(90),
  },
]

const assets = [
  { id: 'ast_1', taskId: 'tsk_demo00000001', type: 'domain', value: 'example.com', url: 'https://example.com', title: 'Example', statusCode: 200, tech: ['nginx'], firstSeenAt: iso(200), lastSeenAt: iso(10) },
  { id: 'ast_2', taskId: 'tsk_demo00000001', type: 'domain', value: 'admin.example.com', url: 'https://admin.example.com', title: '管理后台', statusCode: 302, firstSeenAt: iso(190), lastSeenAt: iso(15) },
  { id: 'ast_3', taskId: 'tsk_demo00000001', type: 'url', value: 'https://api.example.com/v1/users', statusCode: 200, firstSeenAt: iso(180), lastSeenAt: iso(20) },
]

const traffic = [
  { id: 'trf_1', taskId: 'tsk_demo00000001', method: 'GET', url: 'https://api.example.com/v1/users', host: 'api.example.com', path: '/v1/users', statusCode: 200, requestHeaders: 'Authorization: Bearer eyJ...', responseBody: '[{"id":1,"email":"a@example.com"}]', durationMs: 182, source: 'proxy', createdAt: iso(20) },
  { id: 'trf_2', taskId: 'tsk_demo00000001', method: 'POST', url: 'https://example.com/login', host: 'example.com', path: '/login', statusCode: 401, requestBody: '{"user":"admin","pass":"***"}', durationMs: 240, source: 'tool', createdAt: iso(35) },
]

const approvals = [
  { id: 'apv_demo1', taskId: 'tsk_demo00000001', sessionId: 's1', toolName: 'Bash', toolInput: '{"command":"nmap -sV -Pn 10.20.0.0/24"}', riskLevel: 'high', riskReason: '批量端口扫描', status: 'pending', createdAt: iso(3) },
  { id: 'apv_demo2', taskId: 'tsk_demo00000001', sessionId: 's1', toolName: 'Write', toolInput: '{"file_path":"/tmp/poc.py"}', riskLevel: 'medium', status: 'approved', decision: 'approved', decidedBy: 'operator', decidedAt: iso(30), createdAt: iso(32) },
]

const reports = []
const llmProfiles = [
  { id: 'llm_demo1', name: 'Anthropic 官方', provider: 'anthropic', baseUrl: '', apiKey: 'sk-ant-***', model: 'claude-sonnet', isDefault: true, createdAt: iso(10000), updatedAt: iso(120) },
  { id: 'llm_demo2', name: '本地网关', provider: 'openai', baseUrl: 'http://127.0.0.1:8765/v1', apiKey: '', model: 'local-model', isDefault: false, createdAt: iso(5000), updatedAt: iso(600) },
]

const captureRules = [
  { id: 'cpr_demo1', pattern: '*.cdn.example.com', action: 'block', note: '静态资源噪声', createdAt: iso(400) },
]

const notifyChannels = []
const notifyDeliveries = []
const capture = { running: false, addr: '', caCertPath: '', recorded: 0, taskId: '', error: '' }
const activities = [
  { seq: 1, taskId: 'tsk_demo00000001', kind: 'task', title: '任务开始执行', createdAt: iso(170) },
  { seq: 2, taskId: 'tsk_demo00000001', kind: 'asset', title: '发现资产：admin.example.com', createdAt: iso(160) },
  { seq: 3, taskId: 'tsk_demo00000001', kind: 'finding', title: '新增发现：管理后台存在反射型 XSS', createdAt: iso(120) },
  { seq: 4, taskId: 'tsk_demo00000001', kind: 'approval', title: '审批：Bash', detail: 'pending', createdAt: iso(3) },
]

const graph = {
  nodes: [
    { id: 'g1', kind: 'goal', title: '评估 example.com 外部攻击面', status: 'open' },
    { id: 'g2', kind: 'intent', title: '枚举子域与服务', status: 'done' },
    { id: 'g3', kind: 'finding', title: '反射型 XSS', status: 'confirmed' },
    { id: 'g4', kind: 'intent', title: 'API 鉴权测试', status: 'running' },
  ],
  edges: [
    { src: 'g1', dst: 'g2', rel: 'spawns' },
    { src: 'g2', dst: 'g3', rel: 'yields' },
    { src: 'g1', dst: 'g4', rel: 'spawns' },
  ],
}

export function createMock() {
  let seq = activities.length
  const taskById = (id) => tasks.find((t) => t.id === id)
  const withStats = (t) => ({ ...t })

  return {
    PlatformStatus: async () => ({ available: true, path: 'mock' }),
    GetWorkspaceStats: async () => ({
      tasks: tasks.length,
      activeTasks: tasks.filter((t) => ['queued', 'running', 'paused'].includes(t.status)).length,
      completed: tasks.filter((t) => t.status === 'done').length,
      assets: assets.length,
      findings: findings.length,
      critical: findings.filter((f) => f.severity === 'critical').length,
      high: findings.filter((f) => f.severity === 'high').length,
      medium: findings.filter((f) => f.severity === 'medium').length,
      low: findings.filter((f) => f.severity === 'low').length,
      info: 0,
      traffic: traffic.length,
      pendingApprovals: approvals.filter((a) => a.status === 'pending').length,
      tokens: tasks.reduce((sum, t) => sum + (t.stats?.tokens || 0), 0),
      byStatus: Object.fromEntries(tasks.map((t) => [t.status, tasks.filter((x) => x.status === t.status).length])),
      recentTasks: tasks.slice(0, 5),
      recentFindings: findings.slice(0, 5),
      lastActivity: iso(3),
    }),
    ListTasks: async (filter = {}) => {
      let out = tasks.map(withStats)
      if (filter.status && filter.status !== 'all') out = out.filter((t) => t.status === filter.status)
      if (filter.query) {
        const q = filter.query.toLowerCase()
        out = out.filter((t) => `${t.name} ${t.goal} ${t.description}`.toLowerCase().includes(q))
      }
      return out
    },
    CreateTask: async (input) => {
      const task = {
        id: `tsk_${Math.random().toString(16).slice(2, 14)}`,
        name: input.name || input.goal.slice(0, 40),
        goal: input.goal,
        description: input.description || '',
        scope: input.scope || [],
        status: 'queued',
        category: input.category || '',
        priority: input.priority || 0,
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
        stats: { assets: 0, findings: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0, turns: 0, tokens: 0 },
      }
      tasks.unshift(task)
      activities.push({ seq: ++seq, taskId: task.id, kind: 'task', title: '任务已创建', createdAt: new Date().toISOString() })
      return task
    },
    GetTask: async (id) => taskById(id),
    GetTaskDetail: async (id) => ({
      task: taskById(id),
      assets: assets.filter((a) => a.taskId === id),
      findings: findings.filter((f) => f.taskId === id),
      activity: activities.filter((a) => a.taskId === id),
      graph: id === 'tsk_demo00000001' ? graph : { nodes: [], edges: [] },
      approvals: approvals.filter((a) => a.taskId === id),
      traffic: traffic.filter((t) => t.taskId === id),
      reports: reports.filter((r) => r.taskId === id),
      evidence: [],
    }),
    UpdateTask: async (id, input) => {
      const task = taskById(id)
      Object.assign(task, input, { updatedAt: new Date().toISOString() })
      return task
    },
    DeleteTask: async (id) => {
      const i = tasks.findIndex((t) => t.id === id)
      if (i >= 0) tasks.splice(i, 1)
    },
    StartTask: async (id) => {
      const task = taskById(id)
      task.status = 'running'
      task.startedAt = new Date().toISOString()
      task.autoRun = true
      task.autoTurns = 0
      return task
    },
    PauseTask: async (id) => {
      const task = taskById(id)
      task.status = 'paused'
      return task
    },
    ResumeTask: async (id) => {
      const task = taskById(id)
      task.status = 'running'
      return task
    },
    StopTask: async (id) => {
      const task = taskById(id)
      task.status = 'stopped'
      return task
    },
    ListAssets: async (taskId, query) => assets.filter((a) => !taskId || a.taskId === taskId).filter((a) => !query || a.value.includes(query)),
    UpsertAsset: async (asset) => {
      const existing = assets.find((a) => a.taskId === asset.taskId && a.type === asset.type && a.value === asset.value)
      if (existing) Object.assign(existing, asset)
      else assets.unshift({ ...asset, id: `ast_${Math.random().toString(16).slice(2, 10)}`, firstSeenAt: new Date().toISOString(), lastSeenAt: new Date().toISOString() })
      return existing || assets[0]
    },
    DeleteAsset: async (id) => {
      const i = assets.findIndex((a) => a.id === id)
      if (i >= 0) assets.splice(i, 1)
    },
    ListFindings: async (filter = {}) => {
      let out = findings
      if (filter.taskId) out = out.filter((f) => f.taskId === filter.taskId)
      if (filter.severity && filter.severity !== 'all') out = out.filter((f) => f.severity === filter.severity)
      if (filter.status && filter.status !== 'all') out = out.filter((f) => f.status === filter.status)
      if (filter.query) out = out.filter((f) => `${f.title} ${f.target}`.includes(filter.query))
      return out
    },
    GetFinding: async (id) => findings.find((f) => f.id === id),
    CreateFinding: async (finding) => {
      const created = {
        ...finding,
        id: `fnd_${Math.random().toString(16).slice(2, 12)}`,
        status: finding.status || 'open',
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      }
      findings.unshift(created)
      return created
    },
    UpdateFinding: async (finding) => {
      const i = findings.findIndex((f) => f.id === finding.id)
      if (i >= 0) findings[i] = { ...findings[i], ...finding, updatedAt: new Date().toISOString() }
      return findings[i]
    },
    DeleteFinding: async (id) => {
      const i = findings.findIndex((f) => f.id === id)
      if (i >= 0) findings.splice(i, 1)
    },
    ListTaskEvidence: async () => [],
    ListFindingRetests: async () => [],
    RecordFindingRetest: async (findingId, status, note) => {
      const finding = findings.find((f) => f.id === findingId)
      if (!finding) throw new Error('finding not found')
      finding.retestCount = (finding.retestCount || 0) + 1
      finding.lastRetestedAt = new Date().toISOString()
      finding.status = status === 'fixed' ? 'fixed' : status === 'still_vulnerable' ? 'open' : 'retest'
      finding.retests = [{ id: `rts_${Date.now()}`, status, note, createdAt: new Date().toISOString() }, ...(finding.retests || [])]
      return finding
    },
    FindSimilarFindings: async (findingId) => {
      const finding = findings.find((f) => f.id === findingId)
      if (!finding) return []
      return findings.filter((f) => f.id !== findingId && f.status !== 'duplicate' && f.target && f.target === finding.target).slice(0, 5)
    },
    MergeFindings: async (primaryId, duplicateIds) => {
      const primary = findings.find((f) => f.id === primaryId)
      let merged = 0
      for (const id of duplicateIds) {
        const duplicate = findings.find((f) => f.id === id)
        if (duplicate && duplicate.id !== primaryId) {
          duplicate.status = 'duplicate'
          duplicate.mergedInto = primaryId
          merged += 1
        }
      }
      return { finding: primary, merged }
    },
    AddTaskEvidence: async (e) => e,
    ListApprovals: async (taskId, status) =>
      approvals.filter((a) => (!taskId || a.taskId === taskId) && (!status || status === 'all' || a.status === status)),
    RespondApproval: async (id, decision, feedback) => {
      const approval = approvals.find((a) => a.id === id)
      approval.status = decision
      approval.decision = decision
      approval.feedback = feedback
      approval.decidedBy = 'operator'
      approval.decidedAt = new Date().toISOString()
      return approval
    },
    ListTraffic: async (filter = {}) =>
      traffic.filter((t) => (!filter.taskId || t.taskId === filter.taskId) && (!filter.host || t.host === filter.host)),
    GetTraffic: async (id) => traffic.find((t) => t.id === id),
    DeleteTraffic: async (id) => {
      const i = traffic.findIndex((t) => t.id === id)
      if (i >= 0) traffic.splice(i, 1)
    },
    GenerateReport: async (taskId, format) => {
      const task = taskById(taskId)
      const report = {
        id: `rpt_${Math.random().toString(16).slice(2, 12)}`,
        taskId,
        title: `${task?.name || '任务'} — 渗透测试报告`,
        format: format || 'markdown',
        content: `# ${task?.name}\n\n## 1. 任务概述\n\n${task?.goal || ''}\n\n## 2. 风险概览\n\n| 等级 | 数量 |\n| --- | --- |\n| 高危 | ${findings.filter((f) => f.severity === 'high').length} |\n\n## 3. 漏洞详情\n\n${findings
          .filter((f) => f.taskId === taskId)
          .map((f) => `### ${f.title}\n\n${f.description || ''}\n`)
          .join('\n')}`,
        findingCount: findings.filter((f) => f.taskId === taskId).length,
        createdAt: new Date().toISOString(),
      }
      reports.unshift(report)
      return report
    },
    ListReports: async (taskId) => reports.filter((r) => !taskId || r.taskId === taskId).map((r) => ({ ...r, content: '' })),
    GetReport: async (id) => reports.find((r) => r.id === id),
    DeleteReport: async (id) => {
      const i = reports.findIndex((r) => r.id === id)
      if (i >= 0) reports.splice(i, 1)
    },
    ExportReport: async (id) => `mock://${id}`,
    ExportFindingsCSV: async (taskId) => `mock://findings-${taskId}.csv`,
    ExportTaskBundle: async (taskId) => `mock://bundle-${taskId}.zip`,
    ListTaskActivity: async (taskId) => activities.filter((a) => !taskId || a.taskId === taskId),

    // llm profiles
    ListLLMProfiles: async () => llmProfiles,
    SaveLLMProfile: async (profile) => {
      const index = llmProfiles.findIndex((item) => item.id === profile.id)
      const saved = { ...profile, id: profile.id || `llm_${Math.random().toString(16).slice(2, 10)}`, createdAt: iso(0), updatedAt: new Date().toISOString() }
      if (index >= 0) llmProfiles[index] = saved
      else llmProfiles.unshift(saved)
      if (saved.isDefault) llmProfiles.forEach((item) => { item.isDefault = item.id === saved.id })
      return saved
    },
    DeleteLLMProfile: async (id) => {
      const index = llmProfiles.findIndex((item) => item.id === id)
      if (index >= 0) llmProfiles.splice(index, 1)
    },
    SetDefaultLLMProfile: async (id) => {
      llmProfiles.forEach((item) => { item.isDefault = item.id === id })
    },
    TestLLMProfile: async () => 'pong (mock)',
    GetEffectiveLLM: async () => ({ provider: 'anthropic', model: 'claude-sonnet', source: 'default', profileName: 'Anthropic 官方' }),

    // traffic capture / replay
    CaptureStatus: async () => capture,
    StartCapture: async (taskId, addr) => {
      capture.running = true
      capture.addr = addr || '127.0.0.1:8899'
      capture.taskId = taskId || ''
      capture.recorded = 0
      capture.caCertPath = '~/.autopentest-go/capture/autopentest-ca-cert.pem'
      return { ...capture }
    },
    StopCapture: async () => {
      capture.running = false
      return { ...capture }
    },
    SetCaptureTask: async (taskId) => {
      capture.taskId = taskId || ''
      return { ...capture }
    },
    ListNotifyChannels: async () => notifyChannels,
    SaveNotifyChannel: async (channel) => {
      const saved = { ...channel, id: channel.id || `ntf_${Math.random().toString(16).slice(2, 10)}`, createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() }
      const index = notifyChannels.findIndex((item) => item.id === saved.id)
      if (index >= 0) notifyChannels[index] = saved
      else notifyChannels.unshift(saved)
      return saved
    },
    DeleteNotifyChannel: async (id) => {
      const index = notifyChannels.findIndex((item) => item.id === id)
      if (index >= 0) notifyChannels.splice(index, 1)
    },
    TestNotifyChannel: async () => true,
    ListNotifyDeliveries: async () => notifyDeliveries,
    ListCaptureRules: async () => captureRules,
    SaveCaptureRule: async (rule) => {
      const saved = { ...rule, id: rule.id || `cpr_${Math.random().toString(16).slice(2, 10)}`, createdAt: new Date().toISOString() }
      const index = captureRules.findIndex((item) => item.id === saved.id)
      if (index >= 0) captureRules[index] = saved
      else captureRules.unshift(saved)
      return saved
    },
    DeleteCaptureRule: async (id) => {
      const index = captureRules.findIndex((item) => item.id === id)
      if (index >= 0) captureRules.splice(index, 1)
    },
    ReplayTraffic: async (input) => {
      const original = traffic.find((row) => row.id === input.trafficId) || {}
      const record = {
        ...original,
        id: `trf_${Math.random().toString(16).slice(2, 10)}`,
        method: (input.method || original.method || 'GET').toUpperCase(),
        url: input.url || original.url,
        requestHeaders: input.headers || original.requestHeaders,
        requestBody: input.body || original.requestBody,
        statusCode: 200,
        responseHeaders: 'Content-Type: application/json',
        responseBody: '{"ok":true,"mock":true}',
        durationMs: 42,
        source: 'replay',
        taskId: input.taskId || original.taskId || '',
        createdAt: new Date().toISOString(),
      }
      traffic.unshift(record)
      return record
    },
    GetTaskGraph: async (taskId) => (taskId === 'tsk_demo00000001' ? graph : { nodes: [], edges: [] }),
    GetTaskCoverage: async (taskId) => {
      const taskAssets = assets.filter((asset) => asset.taskId === taskId)
      const tested = Math.min(taskAssets.length, 1)
      return {
        taskId,
        total: taskAssets.length,
        tested,
        untested: Math.max(0, taskAssets.length - tested),
        ratio: taskAssets.length ? tested / taskAssets.length : 0,
        untestedAssets: taskAssets.slice(tested),
      }
    },

    // chat
    StartSession: async () => ({ id: `session-mock-${Date.now()}`, title: '新会话', messages: [] }),
    ListSessions: async () => [
      { id: 'session-mock-1', title: '外部攻击面复盘', updatedAt: new Date().toISOString(), messageCount: 4 },
    ],
    OpenSession: async (id) => ({
      id,
      title: '外部攻击面复盘',
      messages: [
        { type: 'text', role: 'user', content: '帮我看一下 example.com 的登录接口有哪些风险点', id: 'm1' },
        { type: 'text', role: 'assistant', content: '先做一轮被动信息收集与接口枚举：\n\n- 检查 `/login` 的错误回显\n- 观察是否有速率限制\n- 尝试 `next`/`redirect` 参数开放重定向', id: 'm2' },
      ],
    }),
    SubmitSessionTurn: async () => ({ sessionId: 'session-mock-1', turnId: `turn-${Date.now()}`, queued: false }),
    StopSession: async () => {},
    RespondPermission: async () => {},
    GetSettings: async () => ({ provider: 'anthropic', model: 'claude-sonnet', cwd: '~/projects', permissionMode: 'ask' }),
    SaveSettings: async (settings) => settings,
    GetTokenUsageSummary: async () => ({ total: { totalTokens: 640000 }, today: { totalTokens: 12000 }, sessions: 3, turns: 42 }),
  }
}
