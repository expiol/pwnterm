import './style.css';
import * as DesktopApp from '../wailsjs/go/main/DesktopApp';
import { EventsOn, OnFileDrop, OnFileDropOff } from '../wailsjs/runtime/runtime';

const backend = createBackend();

const defaultLanguage = 'zh-CN';

const state = {
  settings: {
    provider: 'openai',
    baseUrl: 'https://api.openai.com/v1',
    apiKey: '',
    model: 'gpt-4o-mini',
    maxTurns: 60,
    maxTurnsMode: 'auto',
    cwd: '',
    language: defaultLanguage,
    permissionMode: 'ask',
    sandboxMode: 'workspace',
    dangerousCommandConfirm: true,
    permissionRules: [],
    toolRepositories: [],
    memory: defaultMemorySettings(),
  },
  messages: [],
  sessions: [],
  sessionUsageById: {},
  permissionRequests: [],
  permissionBusy: false,
  activeSessionId: '',
  runningSessions: {},
  streamingBySession: {},
  queuedTurnsBySession: {},
  activeTab: 'chat',
  settingsPage: 'general',
  tokenUsageSummary: {
    total: { inputTokens: 0, outputTokens: 0, totalTokens: 0, estimated: true },
    today: { inputTokens: 0, outputTokens: 0, totalTokens: 0, estimated: true },
    days: [],
    sessions: 0,
    turns: 0,
    requests: 0,
  },
  activeAgentToolUseId: '',
  agentPanelOpen: false,
  taskNotifications: {},
  planModeActive: false,
  planModeBusy: false,
  goalState: { active: false, text: '', mode: '' },
  goalDraft: '',
  goalEditing: false,
  goalBusy: false,
  cronTasks: [],
  cronDraft: {
    name: '',
    schedule: '',
    command: '',
    agentPrompt: '',
  },
  cronBusy: false,
  cronLoaded: false,
  mcpServers: [],
  mcpServerDraft: {
    name: '',
    transport: 'stdio',
    scope: 'user',
    command: '',
    args: '',
    env: '',
    url: '',
    headers: '',
  },
  mcpBusy: false,
  mcpLoaded: false,
  memories: [],
  evidence: [],
  evidenceLoadedForSession: '',
  evidencePanelOpen: false,
  evidenceUnseenBySession: {},
  memoryFeatureStatus: null,
  humanRules: null,
  memoryAudits: [],
  memoryBusy: false,
  memoryLoaded: false,
  memoryLoading: false,
  status: '',
  composerText: '',
  composerRerun: null,
  composerComposing: false,
  composerCompositionEndAt: 0,
  attachments: [],
  dragActive: false,
  commandMenuOpen: false,
  commandIndex: 0,
  toolRepositoryOperations: {},
  toolRepositoryDraft: {
    name: '',
    repository: '',
  },
  expandedArtifacts: {},
  expandedTools: {},
  memoryCompaction: null,
  scroll: {
    settingsTop: 0,
    messagesTop: 0,
    messagesHeight: 0,
    chatAutoFollow: true,
  },
};

const slashCommands = [
  {
    id: 'analysis',
    command: '/analysis',
    label: '态势分析',
    detail: '从告警、日志、代码和证据链做蓝队研判',
    accent: 'analysis',
  },
  {
    id: 'attack',
    command: '/attack',
    label: '攻击面验证',
    detail: '构造攻击路径和验证清单',
    accent: 'attack',
  },
  {
    id: 'audit',
    command: '/audit',
    label: '代码审计',
    detail: '聚焦入口、数据流、权限边界和漏洞根因',
    accent: 'audit',
  },
  {
    id: 'triage',
    command: '/triage',
    label: '应急研判',
    detail: '快速判断影响范围、处置优先级和下一步取证',
    accent: 'triage',
  },
  {
    id: 'report',
    command: '/report',
    label: '报告输出',
    detail: '整理风险、证据、复现边界和修复建议',
    accent: 'report',
  },
];

const uiText = {
  'zh-CN': {
    app: {
      railLabel: '快捷导航',
      chatRail: '攻防会话',
      settingsRail: '模型接入',
      loadedCredentials: '凭证已装载',
      waitingCredentials: '等待凭证',
      settingsSubtitle: '模型接入配置',
      chatSubtitle: '安全验证工作台',
    },
    nav: {
      main: '主导航',
      chat: '实时会话',
      settingsGroups: '设置分组',
      generalDetail: '工作空间与语言',
      schedule: '定时计划',
      scheduleDetail: (count) => `${count} 个计划任务`,
      toolDetail: (count) => `${count} 个外部工具`,
      mcp: 'MCP 服务',
      mcpDetail: (count) => `${count} 个 MCP 服务`,
      usage: '用量',
      usageDetail: (tokens) => `今日 ${tokens}`,
      memory: '记忆',
      memoryDetail: () => '会话内上下文',
    },
    connection: {
      section: '接入状态',
      current: '当前接入',
      waitingApi: '等待 API 凭证',
      noModel: '未配置模型',
      noEndpoint: 'No endpoint configured',
    },
    history: {
      empty: '暂无历史会话',
      title: '历史会话',
      new: '创建空对话',
      refresh: '刷新历史',
      open: '打开会话',
      untitled: '未命名安全会话',
      itemCount: (count) => `${count} 条`,
      delete: '删除会话',
      justNow: '刚刚',
    },
    chat: {
      title: '交互式安全验证',
      description: '目标线索、文件证据、工具回显与模型研判会实时汇入当前验证链路。',
      new: '新建',
      reset: '清空',
      stop: '停止',
      stopTitle: '停止当前流式任务',
      placeholder: '输入 / 选择任务模式，或直接描述要验证的目标、日志、代码路径...',
      running: '执行中',
      run: '运行',
      queue: '提示',
      queuedTitle: '下一轮提示',
      queuedMeta: '排队中',
      reuseInput: '编辑并重新发送这条输入',
      attach: '添加文件',
      attachmentDrop: '松开上传文件',
      attachmentHint: '拖入文件或点击添加',
      removeAttachment: '移除文件',
      emptyTitle: '启动一条验证链路',
      emptyDescription: '用 slash 命令选择研判模式，再提交资产线索、漏洞现象、日志片段或代码路径。模型推理、工具调用、证据回显和结论边界会进入同一条时间线。',
      roleAssistant: '安全助手',
      roleUser: '操作者',
      roleSystem: '系统',
      commandMenu: '安全任务模式',
      commandLoaded: (label, detail) => `${label}模式已装载：${detail}`,
      planMode: '计划模式',
      planModeTitle: '切换计划模式',
      goalMode: '目标模式',
      goalModeTitle: '设置持续目标（由智能体判断是否真正完成）',
      goalActive: (text) => `目标：${text}`,
      goalPlaceholder: '用自然语言描述目标，智能体会评估任务是否真正达成后才停止',
      goalSet: '启用',
      goalClear: '清除',
      fallbackCommandLabel: '安全研判',
      fallbackCommandDetail: '正在构建证据链与验证路径',
      engineRunning: (label) => `${label}引擎运行中`,
      compactingMemory: '正在压缩记忆',
      compactingMemoryDetail: '整理旧上下文',
      compactingMemoryStep1: '提取关键线索',
      compactingMemoryStep2: '生成连续摘要',
      compactingMemoryStep3: '保留最近消息',
      toolStarted: '工具调用已发起',
      toolRunning: '运行中',
      toolDone: '完成',
      toolFailed: '失败',
      toolViewDetails: '查看详情',
      toolHideDetails: '收起',
      toolInputLabel: '输入',
      toolOutputLabel: '输出',
      toolNoOutput: '（无输出）',
      todoTitle: '任务清单',
      todoStatusPending: '待办',
      todoStatusInProgress: '进行中',
      todoStatusCompleted: '已完成',
      todoStatusCancelled: '已取消',
      expandToolOutput: '展开完整输出',
      toolOutputExpanded: '完整输出已展开',
      toolOutputPreviewMeta: (preview, total) => `预览 ${preview} / 完整 ${total}`,
      toolOutputExpandedMeta: (total) => `完整输出 ${total}`,
      agentPanel: 'Agent 详情',
      agentPanelEmpty: '选择一个 Agent 工具调用查看任务、提示词和输出。',
      closeAgentPanel: '关闭 Agent 详情',
      openAgentPanel: '打开详情',
      agentTask: '子 Agent 任务',
      agentPrompt: 'Prompt',
      agentResult: '输出',
      agentType: '类型',
      agentRunning: '运行中',
      agentBackground: '后台运行中',
      agentComplete: '已完成',
      agentFailed: '失败',
      agentError: '错误',
      agentDescription: '任务',
      sessionTokens: (tokens) => `本会话 ${tokens} tokens`,
    },
    slash: {
      analysis: {
        label: '态势分析',
        detail: '从告警、日志、代码和证据链做蓝队研判',
      },
      attack: {
        label: '攻击面验证',
        detail: '构造攻击路径和验证清单',
      },
      audit: {
        label: '代码审计',
        detail: '聚焦入口、数据流、权限边界和漏洞根因',
      },
      triage: {
        label: '应急研判',
        detail: '快速判断影响范围、处置优先级和下一步取证',
      },
      report: {
        label: '报告输出',
        detail: '整理风险、证据、复现边界和修复建议',
      },
      samples: [
        {
          prompt: '/analysis 分析当前项目中可能的命令执行风险，并说明需要重点查看哪些文件。',
          label: '/analysis 命令执行风险',
        },
        {
          prompt: '/audit 读取最近修改的认证相关代码，检查是否存在鉴权绕过。',
          label: '/audit 鉴权绕过检查',
        },
        {
          prompt: '/attack 帮我梳理这个项目的攻击面，并给出优先验证清单。',
          label: '/attack 攻击面梳理',
        },
      ],
      activitySteps: {
        attack: ['枚举入口', '建立攻击路径', '校验可利用边界'],
        audit: ['追踪数据流', '定位信任边界', '沉淀漏洞证据'],
        triage: ['收敛告警', '评估影响面', '生成处置优先级'],
        report: ['归档证据', '组织风险叙事', '生成修复建议'],
        analysis: ['聚合上下文', '识别风险信号', '规划验证动作'],
      },
    },
    settings: {
      title: '客户端设置',
      description: '把模型接入、工作空间、安全审批和外部安全工具放在同一个可审计的控制面。',
      testConnection: '探测链路',
      generalTitle: '客户端通用',
      generalDescription: '这里控制客户端界面、工作空间和本地执行策略。界面语言只影响客户端显示，不会改变和模型的交互语言。',
      cwd: '工作目录',
      language: '界面语言',
      zh: '中文',
      en: 'English',
      permissionMode: '权限模式',
      permissionModes: {
        ask: {
          title: 'Ask for approval',
          detail: '始终询问编辑、外部文件访问和工具执行',
        },
        approve: {
          title: 'Approve for me',
          detail: '仅在检测到潜在高危动作时询问',
        },
        full: {
          title: 'Full access',
          detail: '允许在工作空间内直接执行，包括高危操作',
        },
      },
      sandboxMode: '沙箱模式',
      sandboxOptions: {
        workspace: '限制到工作空间',
        strict: '严格限制',
        off: '关闭沙箱',
      },
      dangerousConfirm: '高风险命令二次确认',
      providerDescription: '这里保留当前关于大模型、Base URL 和 API Key 的配置。',
      providerType: '服务类型',
      openaiCompatible: 'OpenAI 兼容接口',
      model: '模型标识',
      turnsPolicy: '工具轮次策略',
      turnsAuto: '实时判断',
      turnsFixed: '固定上限',
      turnsFixedLabel: '工具轮次上限',
      turnsAutoLabel: '自动模式安全上限',
      apiKeyPlaceholder: '第三方 token 或 OpenAI/Anthropic key',
      toolsTitle: '安全工具 Skills',
      toolsDescription: '添加 GitHub 或 Git 仓库后，后台 Agent 会读取仓库、尽量安装验证工具，并将可复用 Skill 统一写入 ~/.autopentest-go/skills。',
      toolName: '工具名称',
      toolRepository: '仓库地址',
      addTool: '添加',
      mcpTitle: 'MCP 服务',
      mcpDescription: '配置 Model Context Protocol 服务。已连接的服务会把它们的工具注入到每一次会话中，模型可直接调用。',
      mcpServerName: '服务名称',
      mcpTransport: '传输方式',
      mcpScope: '作用域',
      mcpCommand: '启动命令',
      mcpArgs: '参数（空格分隔）',
      mcpEnv: '环境变量（KEY=VALUE，每行一个）',
      mcpUrl: '服务地址',
      mcpHeaders: '请求头（KEY: VALUE，每行一个）',
      mcpAdd: '添加服务',
      mcpRefresh: '刷新',
      mcpTransportStdio: '本地进程 (stdio)',
      mcpTransportHttp: 'HTTP',
      mcpTransportSse: 'SSE',
      mcpScopeUser: '用户',
      mcpScopeProject: '项目',
      scheduleTitle: '定时计划',
      scheduleDescription: '创建按 cron 表达式触发的命令或后台 Agent 任务。任务会持久化到本机配置目录，并在桌面进程运行时触发。',
      cronName: '任务名称',
      cronSchedule: 'Cron 表达式',
      cronCommand: 'Shell 命令',
      cronAgentPrompt: 'Agent 提示词',
      cronAdd: '添加计划',
      usageTitle: 'Token 用量',
      usageDescription: '按本机保存的会话估算 token 消耗。每个方块代表一天，颜色越深表示当天用量越高。',
      usageToday: '今日',
      usageTotal: '总用量',
      usageInput: '输入',
      usageOutput: '输出',
      usageSessions: '会话',
      usageTurns: '轮次',
      usageRequests: '请求',
      usageEstimated: '估算',
      usageEmpty: '暂无 token 用量',
      usageUpdated: (time) => `更新于 ${time}`,
      memoryTitle: '记忆系统',
      memoryDescription: '记忆仅用于当前会话的上下文优化，不跨会话注入；证据在首页右侧面板查看。',
      memoryEnabled: '启用记忆系统',
      memoryUse: '请求前注入检索记忆',
      memoryAuto: '自动提取会话记忆',
      memoryHumanRules: '加载人工规则',
      memoryHumanRulesEditor: '人工规则内容',
      memoryHumanRulesPlaceholder: '留空则只加载工作区规则文件；可在这里写长期遵循的偏好、约束和流程规则。',
      memoryDisableExternalContext: '外部上下文任务禁写会话记忆',
      memoryVectorBackend: '向量后端',
      memoryVectorSQLite: '本地 SQLite 向量索引',
      memoryVectorQdrant: 'Qdrant',
      memoryQdrantURL: 'Qdrant URL',
      memoryQdrantAPIKey: 'Qdrant API Key',
      memoryEmbeddingProvider: 'Embedding Provider',
      memoryEmbeddingBuiltin: '内置 Hashing Embedding',
      memoryEmbeddingOllama: 'Ollama',
      memoryEmbeddingOpenAI: 'OpenAI 兼容',
      memoryEmbeddingMain: '复用主模型 Provider',
      memoryEmbeddingBaseURL: 'Embedding Base URL',
      memoryEmbeddingAPIKey: 'Embedding API Key',
      memoryEmbeddingModel: 'Embedding 模型',
      memoryEmbeddingDimensions: 'Embedding 维度',
      memoryRerankEnabled: '启用 Rerank',
      memoryRerankProvider: 'Rerank Provider',
      memoryRerankBaseURL: 'Rerank Base URL',
      memoryRerankAPIKey: 'Rerank API Key',
      memoryRerankModel: 'Rerank 模型',
      memorySummarizerProvider: 'Summarizer Provider',
      memorySummarizerModel: 'Summarizer 模型',
      memoryMaxInjectedTokens: '最大注入 Tokens',
      memoryLocalStatus: '本地索引状态',
      memoryActions: '索引操作',
      memoryTest: '测试 Embedding',
      memoryReindex: '重建索引',
      memoryFeatureUnknown: '尚未探测',
      memoryFeatureOk: 'SQLite / FTS5 / 本地向量索引可用',
      memoryFeatureDegraded: (reason) => `降级：${reason}`,
      memoryHumanRulesTitle: 'Human Rules',
      memoryRuleCount: (count) => `${count} 条规则来源`,
      memoryRulesEmpty: '当前工作区未加载人工规则',
      memoryAuditTitle: 'Auto Memory Audit',
      memoryAuditCount: (count) => `${count} 条记录`,
      memoryAuditEmpty: '暂无自动记忆写入记录',
    },
    tools: {
      empty: '尚未添加外部安全工具仓库',
      disable: '关闭工具',
      enable: '启用工具',
      refresh: '刷新 Skill',
      remove: '移除仓库',
      installed: 'Skill 已创建',
      pendingInstall: 'Skill 未创建',
      error: (message) => `异常：${message}`,
    },
    mcp: {
      empty: '尚未配置 MCP 服务',
      remove: '移除服务',
      reconnect: '重新连接',
      toolCount: (count) => `${count} 个工具`,
      statusConnected: '已连接',
      statusFailed: '连接失败',
      statusPending: '待连接',
      statusDisabled: '已禁用',
      statusNeedsAuth: '需要认证',
      missingName: '请输入 MCP 服务名称',
      missingCommand: '请输入 stdio 服务的启动命令',
      missingUrl: '请输入服务地址',
      adding: '正在添加并连接 MCP 服务...',
      added: 'MCP 服务已添加',
      addFailed: (error) => `MCP 服务添加失败：${error}`,
      removed: 'MCP 服务已移除',
      reconnecting: '正在重新连接 MCP 服务...',
      reconnected: 'MCP 服务已重新连接',
      reconnectFailed: (error) => `重新连接失败：${error}`,
    },
    cron: {
      empty: '尚未创建定时计划',
      commandTask: '命令任务',
      agentTask: 'Agent 任务',
      delete: '删除计划',
      lastRun: (time) => `上次运行：${time}`,
      neverRun: '尚未运行',
      error: (message) => `异常：${message}`,
      missingSchedule: '请输入 cron 表达式',
      missingAction: '请输入 Shell 命令或 Agent 提示词',
      creating: '正在添加定时计划...',
      created: '定时计划已添加',
      createFailed: (error) => `定时计划添加失败：${error}`,
      deleted: '定时计划已删除',
    },
    permission: {
      dialogLabel: '工具权限审批',
      title: (toolName) => `${toolName} 请求执行权限`,
      message: '此工具调用需要审批。',
      feedback: '补充信息',
      feedbackPlaceholder: '拒绝时可补充原因或下一步要求，模型会收到这段反馈。',
      allow: 'Yes',
      allowProject: 'Yes，并加入白名单',
      denyWithFeedback: 'No，补充信息后继续',
      riskHigh: '高风险',
      riskMedium: '中风险',
      riskLow: '低风险',
    },
    status: {
      settingsSaved: '配置已保存',
      permissionChanged: '权限模式已切换，保存后生效',
      probing: '正在探测模型链路...',
      probeOk: (result) => `链路正常：${result}`,
      missingToolRepo: '请输入工具仓库地址',
      downloadingToolRepo: '正在创建工具 Skill...',
      cloning: '正在下载或更新工具仓库...',
      readingToolRepo: '正在读取仓库内容...',
      installingToolRepo: '正在安装或验证工具依赖...',
      writingSkill: '正在写入 SKILL.md...',
      validatingSkill: '正在验证工具 Skill...',
      runningToolAgent: '后台 Agent 正在处理工具 Skill...',
      retryingToolAgent: '模型接口临时异常，正在重试工具 Skill Agent...',
      toolDownloadFailed: (error) => `工具 Skill 创建失败：${error}`,
      toolRepoAdded: '工具 Skill 已添加',
      toolRecordedDownloadFailed: (error) => `工具已记录，但 Skill 创建失败：${error}`,
      preparingTool: '准备启用工具 Skill...',
      disablingTool: '正在关闭工具 Skill...',
      toolEnabled: '工具 Skill 已启用',
      toolDisabled: '工具 Skill 已关闭',
      toolInstallFailed: (error) => `工具 Skill 创建失败：${error}`,
      toolEnabledShort: 'Skill 已启用',
      toolDisabledShort: 'Skill 已关闭',
      toolInstallFailedShort: (error) => `Skill 创建失败：${error}`,
      updatingToolRepo: '正在刷新工具 Skill...',
      toolRepoUpdateFailed: (error) => `工具 Skill 刷新失败：${error}`,
      toolRepoUpdated: '工具 Skill 已刷新',
      updateFailed: (error) => `更新失败：${error}`,
      toolRepoRemoved: '工具 Skill 已移除',
      checkingToolRepo: '正在检查工具 Skill 配置...',
      preparingToolDir: '正在准备 Skill 目录...',
      syncingInstalledRepo: '发现已安装仓库，正在同步远端...',
      refreshingToolIcon: '正在刷新工具图标...',
      resolvingDefaultBranch: '正在解析远端默认分支...',
      fetchingToolIcon: '正在获取工具图标...',
      updatingGitRemote: '正在更新 git remote...',
      confirmingDefaultBranch: '正在确认默认分支...',
      fetchingBranch: (branch) => `正在执行 git fetch origin ${branch}...`,
      fastForwarding: '正在快进合并 FETCH_HEAD...',
      savingToolState: '正在保存启用状态...',
      planModeEnabled: '计划模式已开启',
      planModeDisabled: '计划模式已关闭',
      goalSet: '目标模式已开启',
      goalCleared: '目标模式已关闭',
      testingMemory: '正在测试记忆 Embedding...',
      memoryProbeOk: '记忆 Embedding 可用',
      reindexingMemories: '正在重建记忆向量索引...',
      memoriesReindexed: '记忆索引已重建',
      clearingMemories: '正在清空项目记忆...',
      memoriesCleared: '项目记忆已清空',
      exportingMemories: '正在导出记忆...',
      memoriesExported: '记忆 JSON 已写入剪贴板',
      undoingMemory: '正在撤销最近自动写入...',
      memoryUndoDone: (batchID) => `已撤销批次 ${batchID}`,
      evidence: '证据',
      evidenceTitle: '证据',
      evidenceEmpty: '当前会话暂无实质性安全证据',
      evidenceToggle: (count) => `证据 ${count}`,
      evidenceExport: '导出证据（复制为 JSON）',
      evidenceExported: '证据已复制到剪贴板',
      evidenceExportEmpty: '当前会话暂无可导出的证据',
      evidenceDelete: '删除该证据',
    },
    misc: {
      noWorkspace: '未设置工作目录',
      sandboxStrict: '严格沙箱',
      sandboxOff: '沙箱关闭',
      sandboxWorkspace: '工作空间沙箱',
      previewMessage: '这是安全工作台预览：模型判断会逐段流式输出，工具调用和工具结果会进入同一条验证时间线。',
      previewToolCall: '调用 Read',
      previewComplete: '验证完成：1 轮 · 预览',
      previewSession: '预览会话',
    },
    trace: {
      autoTurns: '工具轮次：实时自适应判断，按任务进展决定是否继续调用工具。',
      validationComplete: (turns, reason) => `验证完成：${turns} 轮 · ${reason}`,
      summarized: '，已基于现有结果总结',
      noFinalText: '，模型未返回最终文本',
      limitAuto: '实时自适应安全保护已触发',
      limitFixed: '工具轮次已达上限',
      streamTimeout: '模型流式响应超时，请缩短问题、减少工具轮次或稍后重试',
    },
  },
  'en-US': {
    app: {
      railLabel: 'Quick navigation',
      chatRail: 'Security session',
      settingsRail: 'Model access',
      loadedCredentials: 'Credentials loaded',
      waitingCredentials: 'Waiting for credentials',
      settingsSubtitle: 'Model access settings',
      chatSubtitle: 'Security validation workspace',
    },
    nav: {
      main: 'Main navigation',
      chat: 'Live session',
      settingsGroups: 'Settings groups',
      generalDetail: 'Workspace and language',
      schedule: 'Schedule',
      scheduleDetail: (count) => `${count} scheduled ${count === 1 ? 'task' : 'tasks'}`,
      toolDetail: (count) => `${count} external tools`,
      mcp: 'MCP servers',
      mcpDetail: (count) => `${count} MCP servers`,
      usage: 'Usage',
      usageDetail: (tokens) => `Today ${tokens}`,
      memory: 'Memory',
      memoryDetail: () => 'Session context',
    },
    connection: {
      section: 'Connection',
      current: 'Current endpoint',
      waitingApi: 'Waiting for API credentials',
      noModel: 'No model configured',
      noEndpoint: 'No endpoint configured',
    },
    history: {
      empty: 'No previous sessions',
      title: 'Session history',
      new: 'Create empty conversation',
      refresh: 'Refresh history',
      open: 'Open session',
      untitled: 'Untitled security session',
      itemCount: (count) => `${count} messages`,
      delete: 'Delete session',
      justNow: 'Just now',
    },
    chat: {
      title: 'Interactive Security Validation',
      description: 'Targets, file evidence, tool output, and model analysis flow into the current validation timeline.',
      new: 'New',
      reset: 'Clear',
      stop: 'Stop',
      stopTitle: 'Stop current streaming task',
      placeholder: 'Type / to choose a workflow, or describe the target, logs, code path, or finding to validate...',
      running: 'Running',
      run: 'Run',
      queue: 'Hint',
      queuedTitle: 'Queued hint',
      queuedMeta: 'Queued',
      reuseInput: 'Edit and resend this input',
      attach: 'Attach files',
      attachmentDrop: 'Drop files to attach',
      attachmentHint: 'Drop files here or click attach',
      removeAttachment: 'Remove file',
      emptyTitle: 'Start a validation thread',
      emptyDescription: 'Choose a workflow with slash commands, then submit assets, vulnerability symptoms, logs, or code paths. Model reasoning, tool calls, evidence, and boundaries stay in one timeline.',
      roleAssistant: 'Security assistant',
      roleUser: 'Operator',
      roleSystem: 'System',
      commandMenu: 'Security workflows',
      commandLoaded: (label, detail) => `${label} mode loaded: ${detail}`,
      planMode: 'Plan Mode',
      planModeTitle: 'Toggle plan mode',
      goalMode: 'Goal Mode',
      goalModeTitle: 'Set a persistent goal (an agent judges real completion)',
      goalActive: (text) => `Goal: ${text}`,
      goalPlaceholder: 'Describe the goal in plain language; an agent decides if it is truly done before stopping',
      goalSet: 'Enable',
      goalClear: 'Clear',
      fallbackCommandLabel: 'Security analysis',
      fallbackCommandDetail: 'Building evidence and validation paths',
      engineRunning: (label) => `${label} engine running`,
      compactingMemory: 'Compacting memory',
      compactingMemoryDetail: 'Condensing prior context',
      compactingMemoryStep1: 'Extract signals',
      compactingMemoryStep2: 'Write summary',
      compactingMemoryStep3: 'Keep recent turns',
      toolStarted: 'Tool call started',
      toolRunning: 'Running',
      toolDone: 'Done',
      toolFailed: 'Failed',
      toolViewDetails: 'View details',
      toolHideDetails: 'Hide',
      toolInputLabel: 'Input',
      toolOutputLabel: 'Output',
      toolNoOutput: '(no output)',
      todoTitle: 'Task checklist',
      todoStatusPending: 'To do',
      todoStatusInProgress: 'In progress',
      todoStatusCompleted: 'Done',
      todoStatusCancelled: 'Cancelled',
      expandToolOutput: 'Expand full output',
      toolOutputExpanded: 'Full output expanded',
      toolOutputPreviewMeta: (preview, total) => `Preview ${preview} / full ${total}`,
      toolOutputExpandedMeta: (total) => `Full output ${total}`,
      agentPanel: 'Agent Details',
      agentPanelEmpty: 'Select an Agent tool call to inspect its task, prompt, and output.',
      closeAgentPanel: 'Close Agent details',
      openAgentPanel: 'Open details',
      agentTask: 'Sub-agent task',
      agentPrompt: 'Prompt',
      agentResult: 'Output',
      agentType: 'Type',
      agentRunning: 'Running',
      agentBackground: 'Running in background',
      agentComplete: 'Complete',
      agentIntegrated: 'Integrated into session',
      agentFailed: 'Failed',
      agentError: 'Error',
      agentDescription: 'Task',
      sessionTokens: (tokens) => `session ${tokens} tokens`,
    },
    slash: {
      analysis: {
        label: 'Situational analysis',
        detail: 'Assess alerts, logs, code, and evidence for defensive decisions',
      },
      attack: {
        label: 'Attack surface validation',
        detail: 'Build attack paths and validation checklists',
      },
      audit: {
        label: 'Code audit',
        detail: 'Focus on entry points, data flow, privilege boundaries, and root causes',
      },
      triage: {
        label: 'Incident triage',
        detail: 'Quickly assess scope, response priority, and next evidence to collect',
      },
      report: {
        label: 'Report output',
        detail: 'Organize risks, evidence, reproduction boundaries, and remediation',
      },
      samples: [
        {
          prompt: '/analysis Analyze possible command execution risks in the current project and identify files to inspect first.',
          label: '/analysis Command execution risk',
        },
        {
          prompt: '/audit Read the recently changed authentication code and check for authorization bypasses.',
          label: '/audit Auth bypass check',
        },
        {
          prompt: '/attack Map this project attack surface and produce a prioritized validation checklist.',
          label: '/attack Attack surface map',
        },
      ],
      activitySteps: {
        attack: ['Enumerate entry points', 'Build attack path', 'Validate exploit boundary'],
        audit: ['Trace data flow', 'Locate trust boundary', 'Capture vulnerability evidence'],
        triage: ['Narrow alerts', 'Assess impact', 'Prioritize response'],
        report: ['Archive evidence', 'Shape risk narrative', 'Draft remediation'],
        analysis: ['Collect context', 'Identify risk signals', 'Plan validation'],
      },
    },
    settings: {
      title: 'Client Settings',
      description: 'Keep model access, workspace, security approvals, and external tools in one auditable control plane.',
      testConnection: 'Test Connection',
      generalTitle: 'Client General',
      generalDescription: 'Controls the desktop client UI, workspace, and local execution policy. Interface language only affects the client display and does not change the model interaction language.',
      cwd: 'Working Directory',
      language: 'Interface Language',
      zh: '中文',
      en: 'English',
      permissionMode: 'Permission Mode',
      permissionModes: {
        ask: {
          title: 'Ask for approval',
          detail: 'Always ask before edits, external file access, and tool execution',
        },
        approve: {
          title: 'Approve for me',
          detail: 'Ask only when potentially high-risk actions are detected',
        },
        full: {
          title: 'Full access',
          detail: 'Allow direct execution inside the workspace, including high-risk actions',
        },
      },
      sandboxMode: 'Sandbox Mode',
      sandboxOptions: {
        workspace: 'Limit to workspace',
        strict: 'Strict sandbox',
        off: 'Disable sandbox',
      },
      dangerousConfirm: 'Confirm high-risk commands',
      providerDescription: 'Current model, Base URL, and API Key configuration.',
      providerType: 'Provider',
      openaiCompatible: 'OpenAI-compatible API',
      model: 'Model ID',
      turnsPolicy: 'Tool Turn Policy',
      turnsAuto: 'Adaptive',
      turnsFixed: 'Fixed limit',
      turnsFixedLabel: 'Tool turn limit',
      turnsAutoLabel: 'Adaptive safety limit',
      apiKeyPlaceholder: 'Third-party token or OpenAI/Anthropic key',
      toolsTitle: 'Security Tool Skills',
      toolsDescription: 'Add a GitHub or Git repository so a background agent can inspect it, install or verify the tool, and write a reusable Skill under ~/.autopentest-go/skills.',
      toolName: 'Tool Name',
      toolRepository: 'Repository URL',
      addTool: 'Add',
      mcpTitle: 'MCP Servers',
      mcpDescription: 'Configure Model Context Protocol servers. Connected servers inject their tools into every session for the model to call directly.',
      mcpServerName: 'Server name',
      mcpTransport: 'Transport',
      mcpScope: 'Scope',
      mcpCommand: 'Command',
      mcpArgs: 'Arguments (space separated)',
      mcpEnv: 'Environment (KEY=VALUE, one per line)',
      mcpUrl: 'Server URL',
      mcpHeaders: 'Headers (KEY: VALUE, one per line)',
      mcpAdd: 'Add server',
      mcpRefresh: 'Refresh',
      mcpTransportStdio: 'Local process (stdio)',
      mcpTransportHttp: 'HTTP',
      mcpTransportSse: 'SSE',
      mcpScopeUser: 'User',
      mcpScopeProject: 'Project',
      scheduleTitle: 'Scheduled Tasks',
      scheduleDescription: 'Create cron-triggered shell commands or background agent tasks. Tasks persist locally and run while the desktop process is active.',
      cronName: 'Task name',
      cronSchedule: 'Cron expression',
      cronCommand: 'Shell command',
      cronAgentPrompt: 'Agent prompt',
      cronAdd: 'Add schedule',
      usageTitle: 'Token Usage',
      usageDescription: 'Estimated token consumption from locally saved sessions. Each square is one day; darker means more usage that day.',
      usageToday: 'Today',
      usageTotal: 'Total',
      usageInput: 'Input',
      usageOutput: 'Output',
      usageSessions: 'Sessions',
      usageTurns: 'Turns',
      usageRequests: 'Requests',
      usageEstimated: 'Estimated',
      usageEmpty: 'No token usage yet',
      usageUpdated: (time) => `Updated ${time}`,
      memoryTitle: 'Memory System',
      memoryDescription: 'Memory only optimizes the current session context and is never injected across sessions; evidence appears in the right-side panel.',
      memoryEnabled: 'Enable memory system',
      memoryUse: 'Inject retrieved memories before requests',
      memoryAuto: 'Automatically extract session memory',
      memoryHumanRules: 'Load human rules',
      memoryHumanRulesEditor: 'Human rules',
      memoryHumanRulesPlaceholder: 'Leave empty to only load workspace rule files. Add durable preferences, constraints, and workflow rules here.',
      memoryDisableExternalContext: 'Disable session-memory writes for external context tasks',
      memoryVectorBackend: 'Vector backend',
      memoryVectorSQLite: 'Local SQLite vector index',
      memoryVectorQdrant: 'Qdrant',
      memoryQdrantURL: 'Qdrant URL',
      memoryQdrantAPIKey: 'Qdrant API Key',
      memoryEmbeddingProvider: 'Embedding Provider',
      memoryEmbeddingBuiltin: 'Builtin hashing embedding',
      memoryEmbeddingOllama: 'Ollama',
      memoryEmbeddingOpenAI: 'OpenAI-compatible',
      memoryEmbeddingMain: 'Main provider',
      memoryEmbeddingBaseURL: 'Embedding Base URL',
      memoryEmbeddingAPIKey: 'Embedding API Key',
      memoryEmbeddingModel: 'Embedding model',
      memoryEmbeddingDimensions: 'Embedding dimensions',
      memoryRerankEnabled: 'Enable rerank',
      memoryRerankProvider: 'Rerank Provider',
      memoryRerankBaseURL: 'Rerank Base URL',
      memoryRerankAPIKey: 'Rerank API Key',
      memoryRerankModel: 'Rerank model',
      memorySummarizerProvider: 'Summarizer Provider',
      memorySummarizerModel: 'Summarizer model',
      memoryMaxInjectedTokens: 'Max injected tokens',
      memoryLocalStatus: 'Local index status',
      memoryActions: 'Index actions',
      memoryTest: 'Test Embedding',
      memoryReindex: 'Reindex',
      memoryFeatureUnknown: 'Not probed yet',
      memoryFeatureOk: 'SQLite / FTS5 / local vector index available',
      memoryFeatureDegraded: (reason) => `Degraded: ${reason}`,
      memoryHumanRulesTitle: 'Human Rules',
      memoryRuleCount: (count) => `${count} rule ${count === 1 ? 'source' : 'sources'}`,
      memoryRulesEmpty: 'No human rules loaded for the current workspace',
      memoryAuditTitle: 'Auto Memory Audit',
      memoryAuditCount: (count) => `${count} records`,
      memoryAuditEmpty: 'No automatic memory audit records yet',
    },
    tools: {
      empty: 'No external security tool repositories yet',
      disable: 'Disable tool',
      enable: 'Enable tool',
      refresh: 'Refresh Skill',
      remove: 'Remove repository',
      installed: 'Skill created',
      pendingInstall: 'Skill not created',
      error: (message) => `Error: ${message}`,
    },
    mcp: {
      empty: 'No MCP servers configured yet',
      remove: 'Remove server',
      reconnect: 'Reconnect',
      toolCount: (count) => `${count} tools`,
      statusConnected: 'Connected',
      statusFailed: 'Failed',
      statusPending: 'Pending',
      statusDisabled: 'Disabled',
      statusNeedsAuth: 'Needs auth',
      missingName: 'Enter an MCP server name',
      missingCommand: 'Enter the launch command for a stdio server',
      missingUrl: 'Enter the server URL',
      adding: 'Adding and connecting MCP server...',
      added: 'MCP server added',
      addFailed: (error) => `Failed to add MCP server: ${error}`,
      removed: 'MCP server removed',
      reconnecting: 'Reconnecting MCP server...',
      reconnected: 'MCP server reconnected',
      reconnectFailed: (error) => `Reconnect failed: ${error}`,
    },
    cron: {
      empty: 'No scheduled tasks yet',
      commandTask: 'Command task',
      agentTask: 'Agent task',
      delete: 'Delete schedule',
      lastRun: (time) => `Last run: ${time}`,
      neverRun: 'Not run yet',
      error: (message) => `Error: ${message}`,
      missingSchedule: 'Enter a cron expression',
      missingAction: 'Enter a shell command or agent prompt',
      creating: 'Adding scheduled task...',
      created: 'Scheduled task added',
      createFailed: (error) => `Failed to add scheduled task: ${error}`,
      deleted: 'Scheduled task deleted',
    },
    permission: {
      dialogLabel: 'Tool permission approval',
      title: (toolName) => `${toolName} requests permission`,
      message: 'This tool call requires approval.',
      feedback: 'Additional context',
      feedbackPlaceholder: 'When denying, add a reason or next step. The model will receive this feedback.',
      allow: 'Yes',
      allowProject: 'Yes, add to allowlist',
      denyWithFeedback: 'No, continue with feedback',
      riskHigh: 'High risk',
      riskMedium: 'Medium risk',
      riskLow: 'Low risk',
    },
    status: {
      settingsSaved: 'Settings saved',
      permissionChanged: 'Permission mode changed. Save to apply.',
      probing: 'Testing model connection...',
      probeOk: (result) => `Connection OK: ${result}`,
      missingToolRepo: 'Enter a tool repository URL',
      downloadingToolRepo: 'Creating tool Skill...',
      cloning: 'Downloading or updating tool repository...',
      readingToolRepo: 'Reading repository contents...',
      installingToolRepo: 'Installing or verifying tool dependencies...',
      writingSkill: 'Writing SKILL.md...',
      validatingSkill: 'Validating tool Skill...',
      runningToolAgent: 'Background agent is preparing the tool Skill...',
      retryingToolAgent: 'Temporary model API issue. Retrying tool Skill agent...',
      toolDownloadFailed: (error) => `Tool Skill creation failed: ${error}`,
      toolRepoAdded: 'Tool Skill added',
      toolRecordedDownloadFailed: (error) => `Tool saved, but Skill creation failed: ${error}`,
      preparingTool: 'Preparing tool Skill...',
      disablingTool: 'Disabling tool Skill...',
      toolEnabled: 'Tool Skill enabled',
      toolDisabled: 'Tool Skill disabled',
      toolInstallFailed: (error) => `Tool Skill creation failed: ${error}`,
      toolEnabledShort: 'Skill enabled',
      toolDisabledShort: 'Skill disabled',
      toolInstallFailedShort: (error) => `Skill creation failed: ${error}`,
      updatingToolRepo: 'Refreshing tool Skill...',
      toolRepoUpdateFailed: (error) => `Tool Skill refresh failed: ${error}`,
      toolRepoUpdated: 'Tool Skill refreshed',
      updateFailed: (error) => `Update failed: ${error}`,
      toolRepoRemoved: 'Tool Skill removed',
      checkingToolRepo: 'Checking tool Skill configuration...',
      preparingToolDir: 'Preparing Skill directory...',
      syncingInstalledRepo: 'Installed repository found. Syncing remote...',
      refreshingToolIcon: 'Refreshing tool icon...',
      resolvingDefaultBranch: 'Resolving remote default branch...',
      fetchingToolIcon: 'Fetching tool icon...',
      updatingGitRemote: 'Updating git remote...',
      confirmingDefaultBranch: 'Confirming default branch...',
      fetchingBranch: (branch) => `Running git fetch origin ${branch}...`,
      fastForwarding: 'Fast-forwarding FETCH_HEAD...',
      savingToolState: 'Saving enabled state...',
      planModeEnabled: 'Plan mode enabled',
      planModeDisabled: 'Plan mode disabled',
      goalSet: 'Goal mode enabled',
      goalCleared: 'Goal mode disabled',
      testingMemory: 'Testing memory embedding...',
      memoryProbeOk: 'Memory embedding is available',
      reindexingMemories: 'Rebuilding memory vector index...',
      memoriesReindexed: 'Memory index rebuilt',
      clearingMemories: 'Clearing project memories...',
      memoriesCleared: 'Project memories cleared',
      exportingMemories: 'Exporting memories...',
      memoriesExported: 'Memory JSON copied to clipboard',
      undoingMemory: 'Undoing latest automatic write...',
      memoryUndoDone: (batchID) => `Undid batch ${batchID}`,
      evidence: 'Evidence',
      evidenceTitle: 'Evidence',
      evidenceEmpty: 'No concrete security evidence in this session yet',
      evidenceToggle: (count) => `Evidence ${count}`,
      evidenceExport: 'Export evidence (copy as JSON)',
      evidenceExported: 'Evidence copied to clipboard',
      evidenceExportEmpty: 'No evidence to export in this session',
      evidenceDelete: 'Delete this evidence',
    },
    misc: {
      noWorkspace: 'No working directory set',
      sandboxStrict: 'Strict sandbox',
      sandboxOff: 'Sandbox off',
      sandboxWorkspace: 'Workspace sandbox',
      previewMessage: 'Security workspace preview: model analysis streams in chunks, and tool calls and results join the same validation timeline.',
      previewToolCall: 'Calling Read',
      previewComplete: 'Validation complete: 1 turn · preview',
      previewSession: 'Preview session',
    },
    trace: {
      autoTurns: 'Tool turns: adaptive mode will decide whether to continue based on task progress.',
      validationComplete: (turns, reason) => `Validation complete: ${turns} ${turns === 1 ? 'turn' : 'turns'} · ${reason}`,
      summarized: ', summarized from current results',
      noFinalText: ', model returned no final text',
      limitAuto: 'Adaptive safety limit reached',
      limitFixed: 'Tool turn limit reached',
      streamTimeout: 'Model streaming timed out. Shorten the request, reduce tool turns, or try again later.',
    },
  },
};

const app = document.querySelector('#app');

let renderScheduled = false;
let scheduledStickToBottom = false;
// Tracks which timeline items have already been mounted so entrance animations
// play once per new item rather than on every full re-render.
const seenTimelineKeys = new Set();
// Tracks evidence records already rendered so newly-arrived evidence highlights
// once (during a live run) without re-animating on every re-render.
const seenEvidenceKeys = new Set();
let firstPaintPending = true;
let scrollScheduled = false;
let settingsAutoSaveTimer = 0;
let settingsAutoSaveSequence = 0;
let settingsStatusTimer = 0;
const bottomFollowThreshold = 96;
const maxComposerAttachments = 8;

function currentLanguage() {
  return state.settings.language === 'en-US' ? 'en-US' : defaultLanguage;
}

function getText(path) {
  const parts = String(path || '').split('.');
  let value = uiText[currentLanguage()];
  for (const part of parts) {
    value = value?.[part];
  }
  if (value !== undefined) return value;

  value = uiText[defaultLanguage];
  for (const part of parts) {
    value = value?.[part];
  }
  return value;
}

function t(path, fallback = '') {
  const value = getText(path);
  if (typeof value === 'function') return fallback;
  return value ?? fallback;
}

function tf(path, ...args) {
  const value = getText(path);
  if (typeof value === 'function') return value(...args);
  return value ?? '';
}

function activeSessionRunning() {
  return !!(state.activeSessionId && state.runningSessions[state.activeSessionId]);
}

function streamingMessageIdForActiveSession() {
  return state.activeSessionId ? state.streamingBySession[state.activeSessionId] || '' : '';
}

function setSessionRunning(sessionId, running) {
  const id = String(sessionId || '').trim();
  if (!id) return;
  if (running) {
    state.runningSessions = { ...state.runningSessions, [id]: true };
    return;
  }
  const next = { ...state.runningSessions };
  delete next[id];
  state.runningSessions = next;
}

function setStreamingMessageForSession(sessionId, messageId) {
  const id = String(sessionId || '').trim();
  if (!id) return;
  const next = { ...state.streamingBySession };
  if (messageId) {
    next[id] = messageId;
  } else {
    delete next[id];
  }
  state.streamingBySession = next;
}

function queuedTurnsForSession(sessionId) {
  const id = String(sessionId || '').trim();
  if (!id) return [];
  return state.queuedTurnsBySession[id] || [];
}

function setQueuedTurnsForSession(sessionId, turns) {
  const id = String(sessionId || '').trim();
  if (!id) return;
  const next = { ...state.queuedTurnsBySession };
  const cleanTurns = (turns || []).filter((turn) => turn?.turnId);
  if (cleanTurns.length) {
    next[id] = cleanTurns;
  } else {
    delete next[id];
  }
  state.queuedTurnsBySession = next;
}

function addQueuedTurn(sessionId, turn) {
  if (!turn?.turnId) return;
  setQueuedTurnsForSession(sessionId, [
    ...queuedTurnsForSession(sessionId).filter((item) => item.turnId !== turn.turnId),
    turn,
  ]);
}

function removeQueuedTurn(sessionId, turnId) {
  if (!turnId) return;
  setQueuedTurnsForSession(sessionId, queuedTurnsForSession(sessionId).filter((turn) => turn.turnId !== turnId));
}

function localizedSlashCommand(command) {
  const labels = getText(`slash.${command.id}`) || {};
  return {
    ...command,
    label: labels.label || command.label,
    detail: labels.detail || command.detail,
  };
}

function localizedSlashCommands() {
  return slashCommands.map(localizedSlashCommand);
}

function localizeBackendText(value) {
  const text = String(value || '');
  if (!text) return text;
  const exact = backendTextMap[text];
  if (exact) return exact();
  const fetchMatch = text.match(/^正在执行 git fetch origin (.+)\.\.\.$/);
  if (fetchMatch) return tf('status.fetchingBranch', fetchMatch[1]);
  const retryToolMatch = text.match(/^模型接口临时异常，正在重试工具 Skill Agent（(\d+)\/(\d+)）\.\.\.$/);
  if (retryToolMatch) return `${t('status.retryingToolAgent')} (${retryToolMatch[1]}/${retryToolMatch[2]})`;
  const completeMatch = text.match(/^验证完成：(\d+) 轮 · (.*)$/);
  if (completeMatch) return tf('trace.validationComplete', Number(completeMatch[1]), localizeBackendText(completeMatch[2]));
  return text
    .replaceAll('，已基于现有结果总结', t('trace.summarized'))
    .replaceAll('，模型未返回最终文本', t('trace.noFinalText'))
    .replaceAll('实时自适应安全保护已触发', t('trace.limitAuto'))
    .replaceAll('工具轮次已达上限', t('trace.limitFixed'));
}

const backendTextMap = {
  '工具轮次：实时自适应判断，按任务进展决定是否继续调用工具。': () => t('trace.autoTurns'),
  '模型流式响应超时，请缩短问题、减少工具轮次或稍后重试': () => t('trace.streamTimeout'),
  '准备创建工具 Skill...': () => t('status.downloadingToolRepo'),
  '工具 Skill 创建失败': () => tf('status.toolDownloadFailed', '').replace(/[:：]\s*$/, ''),
  '工具 Skill 已添加': () => t('status.toolRepoAdded'),
  '工具 Skill 已关闭': () => t('status.toolDisabled'),
  '准备启用工具 Skill...': () => t('status.preparingTool'),
  '正在保存启用状态...': () => t('status.savingToolState'),
  '工具 Skill 已启用': () => t('status.toolEnabled'),
  '准备刷新工具 Skill...': () => t('status.updatingToolRepo'),
  '工具 Skill 刷新失败': () => tf('status.toolRepoUpdateFailed', '').replace(/[:：]\s*$/, ''),
  '工具 Skill 已刷新': () => t('status.toolRepoUpdated'),
  '正在检查工具 Skill 配置...': () => t('status.checkingToolRepo'),
  '正在准备 Skill 目录...': () => t('status.preparingToolDir'),
  '正在下载或更新工具仓库...': () => t('status.cloning'),
  '正在读取仓库内容...': () => t('status.readingToolRepo'),
  '正在安装或验证工具依赖...': () => t('status.installingToolRepo'),
  '正在写入 SKILL.md...': () => t('status.writingSkill'),
  '正在验证工具 Skill...': () => t('status.validatingSkill'),
  '模型接口临时异常，正在重试工具 Skill Agent': () => t('status.retryingToolAgent'),
  '实时自适应安全保护已触发': () => t('trace.limitAuto'),
  '工具轮次已达上限': () => t('trace.limitFixed'),
};

function render(options = {}) {
  rememberScrollPositions({ preserveChatFollow: options.stickToBottom === true });
  const focusSnapshot = captureFocusSnapshot();
  applyDocumentLanguage();
  const appEnter = firstPaintPending ? ' app-enter' : '';
  app.innerHTML = `
    <main class="shell${appEnter}">
      <aside class="rail" aria-label="${escapeAttr(t('app.railLabel'))}">
        <div class="traffic-lights" aria-hidden="true">
          <span class="red"></span>
          <span class="yellow"></span>
          <span class="green"></span>
        </div>
        <div class="rail-stack">
          ${railButton('chat', t('app.chatRail'), iconTerminal())}
          ${railButton('settings', t('app.settingsRail'), iconSettings())}
        </div>
        <div class="rail-bottom">
          <span class="rail-status ${state.settings.apiKey ? 'ok' : ''}" title="${escapeAttr(state.settings.apiKey ? t('app.loadedCredentials') : t('app.waitingCredentials'))}"></span>
        </div>
      </aside>
      ${renderSidebar()}
      <section class="workspace ${state.activeTab === 'settings' ? 'settings-workspace' : 'chat-workspace'}">
        ${state.activeTab === 'settings' ? renderSettings() : renderChat()}
      </section>
      ${renderPermissionDialog()}
    </main>
  `;

  firstPaintPending = false;
  bindShellEvents();
  if (state.activeTab === 'settings') {
    bindSettingsEvents();
    restoreSettingsScroll();
  } else {
    bindChatEvents();
    restoreChatScroll(options.stickToBottom);
  }
  restoreFocusSnapshot(focusSnapshot);
}

// timelineEnterClass returns a one-shot entrance class the first time a given
// timeline item is rendered. Because the chat view re-renders by rebuilding
// innerHTML, gating on a stable key keeps the animation from replaying on every
// state change (deltas, tool results, etc.).
function timelineEnterClass(key) {
  if (!key || seenTimelineKeys.has(key)) return '';
  seenTimelineKeys.add(key);
  return ' is-enter';
}

function messageEnterKey(message) {
  if (!message) return '';
  return `${message.type || 'message'}:${message.id || ''}:${message.turnId || ''}:${message.timestamp || ''}`;
}

function captureFocusSnapshot() {
  const element = document.activeElement;
  if (!element || element === document.body) return null;
  const selector = focusSelectorForElement(element);
  if (!selector) return null;
  const hasSelection = typeof element.selectionStart === 'number' && typeof element.selectionEnd === 'number';
  return {
    activeTab: state.activeTab,
    selector,
    selectionStart: hasSelection ? element.selectionStart : null,
    selectionEnd: hasSelection ? element.selectionEnd : null,
  };
}

function restoreFocusSnapshot(snapshot) {
  if (!snapshot || snapshot.activeTab !== state.activeTab) return;
  const element = document.querySelector(snapshot.selector);
  if (!element || element.disabled) return;
  element.focus({ preventScroll: true });
  if (typeof element.setSelectionRange !== 'function') return;
  const length = String(element.value || '').length;
  const start = snapshot.selectionStart === null ? length : Math.min(snapshot.selectionStart, length);
  const end = snapshot.selectionEnd === null ? start : Math.min(snapshot.selectionEnd, length);
  element.setSelectionRange(start, end);
}

function focusSelectorForElement(element) {
  if (element.id) return `#${cssEscapeIdentifier(element.id)}`;
  if (element.name && element.closest('#settings-form')) {
    return `#settings-form [name="${cssString(element.name)}"]`;
  }
  return null;
}

function cssEscapeIdentifier(value) {
  if (window.CSS?.escape) return window.CSS.escape(String(value || ''));
  return String(value || '').replace(/[^a-zA-Z0-9_-]/g, '\\$&');
}

function cssString(value) {
  return String(value || '').replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

function applyDocumentLanguage() {
  document.documentElement.lang = currentLanguage();
}

function scheduleRender(options = {}) {
  scheduledStickToBottom = scheduledStickToBottom || !!options.stickToBottom;
  if (renderScheduled) return;
  renderScheduled = true;
  requestAnimationFrame(() => {
    renderScheduled = false;
    const stickToBottom = scheduledStickToBottom;
    scheduledStickToBottom = false;
    render({ stickToBottom });
  });
}

function navButton(tab, label, icon) {
  return `
    <button class="nav-item ${state.activeTab === tab ? 'active' : ''}" data-tab="${tab}" title="${label}">
      ${icon}<span>${label}</span>
    </button>
  `;
}

function railButton(tab, label, icon) {
  return `
    <button class="rail-item ${state.activeTab === tab ? 'active' : ''}" data-tab="${tab}" title="${label}" aria-label="${label}">
      ${icon}
    </button>
  `;
}

function renderSidebar() {
  return `
    <aside class="sidebar ${state.activeTab === 'settings' ? 'settings-sidebar' : 'chat-sidebar'}">
      <section class="brand">
        <div class="brand-mark">Aegis</div>
        <div class="brand-copy">
          <h1>AutoPentest Go</h1>
          <p>${state.activeTab === 'settings' ? t('app.settingsSubtitle') : t('app.chatSubtitle')}</p>
        </div>
      </section>
      ${state.activeTab === 'settings' ? renderSettingsSidebar() : renderChatSidebar()}
    </aside>
  `;
}

function renderChatSidebar() {
  return `
    <nav class="nav" aria-label="${escapeAttr(t('nav.main'))}">
      ${navButton('chat', t('nav.chat'), iconChat())}
    </nav>
    ${renderHistoryPanel()}
    <section class="connection-card">
      <span class="section-label">${t('connection.section')}</span>
      <div class="connection-row">
        <span class="status-dot ${state.settings.apiKey ? 'ok' : ''}"></span>
        <strong>${state.settings.apiKey ? t('app.loadedCredentials') : t('connection.waitingApi')}</strong>
      </div>
      <p>${escapeHtml(shortUrl(state.settings.baseUrl))}</p>
    </section>
  `;
}

function renderSettingsSidebar() {
  const s = state.settings;
  const usage = normalizedUsage(state.tokenUsageSummary?.today);
  return `
    <nav class="settings-nav" aria-label="${escapeAttr(t('nav.settingsGroups'))}">
      ${settingsNavItem('general', 'General', t('nav.generalDetail'), iconShield())}
      ${settingsNavItem('provider', 'Provider', s.provider === 'anthropic' ? 'Anthropic Messages' : 'OpenAI Compatible', iconPulse())}
      ${settingsNavItem('usage', t('nav.usage'), tf('nav.usageDetail', formatTokenCount(usage.totalTokens)), iconUsage())}
      ${settingsNavItem('memory', t('nav.memory'), tf('nav.memoryDetail'), iconSpark())}
      ${settingsNavItem('schedule', t('nav.schedule'), tf('nav.scheduleDetail', cronTaskCount()), iconCalendar())}
      ${settingsNavItem('tool', 'Tool', tf('nav.toolDetail', toolRepositoryCount()), iconTool())}
      ${settingsNavItem('mcp', t('nav.mcp'), tf('nav.mcpDetail', mcpServerCount()), iconServer())}
    </nav>
    <section class="settings-summary">
      <span class="section-label">${t('connection.current')}</span>
      <strong>${escapeHtml(s.model || t('connection.noModel'))}</strong>
      <p>${escapeHtml(shortUrl(s.baseUrl))}</p>
      <div class="connection-row">
        <span class="status-dot ${s.apiKey ? 'ok' : ''}"></span>
        <span>${s.apiKey ? t('app.loadedCredentials') : t('connection.waitingApi')}</span>
      </div>
      <div class="connection-row summary-row">
        <span class="status-dot ${s.sandboxMode === 'off' ? '' : 'ok'}"></span>
        <span>${escapeHtml(sandboxModeLabel(s.sandboxMode))}</span>
      </div>
    </section>
  `;
}

function settingsNavItem(page, label, detail, icon) {
  const active = state.settingsPage === page;
  return `
    <button class="settings-nav-item ${active ? 'active' : ''}" type="button" data-settings-page="${escapeAttr(page)}" title="${escapeAttr(label)}" aria-current="${active ? 'page' : 'false'}">
      ${icon}
      <span>
        <strong>${escapeHtml(label)}</strong>
        <small>${escapeHtml(detail || '')}</small>
      </span>
    </button>
  `;
}

function mcpServerCount() {
  return Array.isArray(state.mcpServers) ? state.mcpServers.length : 0;
}

function cronTaskCount() {
  return Array.isArray(state.cronTasks) ? state.cronTasks.length : 0;
}

function renderHistoryPanel() {
  const sessions = Array.isArray(state.sessions) ? state.sessions : [];
  const list = sessions.length
    ? sessions.map(renderSessionItem).join('')
    : `<p class="history-empty">${t('history.empty')}</p>`;
  return `
    <section class="history-panel">
      <div class="history-head">
        <span class="section-label">${t('history.title')}</span>
        <div class="history-actions">
          <button class="history-action" id="new-session" title="${escapeAttr(t('history.new'))}" aria-label="${escapeAttr(t('history.new'))}">${iconPlus()}</button>
          <button class="history-action" id="refresh-history" title="${escapeAttr(t('history.refresh'))}">${iconReset()}</button>
        </div>
      </div>
      <div class="history-list">
        ${list}
      </div>
    </section>
  `;
}

function renderSessionItem(session) {
  const active = session.id && session.id === state.activeSessionId;
  const running = !!state.runningSessions[session.id];
  const usage = normalizedUsage(session.usage || state.sessionUsageById[session.id]);
  const usageText = usage.totalTokens > 0 ? ` · ${formatTokenCount(usage.totalTokens)} tokens` : '';
  return `
    <article class="history-item ${active ? 'active' : ''} ${running ? 'running' : ''}" data-session-id="${escapeAttr(session.id)}">
      <button class="history-open" data-open-session="${escapeAttr(session.id)}" title="${escapeAttr(t('history.open'))}">
        <strong>${escapeHtml(session.title || t('history.untitled'))}</strong>
        <span>${running ? `${t('chat.running')} · ` : ''}${formatHistoryTime(session.updatedAt)} · ${escapeHtml(tf('history.itemCount', Number(session.count || 0)))}${escapeHtml(usageText)}</span>
      </button>
      <button class="history-delete" data-delete-session="${escapeAttr(session.id)}" title="${escapeAttr(t('history.delete'))}">${iconTrash()}</button>
    </article>
  `;
}

function renderChat() {
  const busy = activeSessionRunning();
  const activeAgent = activeAgentDetail();
  const showEvidencePanel = state.evidencePanelOpen;
  const showAgentPanel = !showEvidencePanel && state.agentPanelOpen && activeAgent;
  const hasSidePanel = showEvidencePanel || showAgentPanel;
  const evidenceCount = Array.isArray(state.evidence) && state.evidenceLoadedForSession === state.activeSessionId ? state.evidence.length : 0;
  const evidenceUnseen = evidenceUnseenCount(state.activeSessionId);
  const renderedMessages = [
    ...state.messages.map(renderMessage),
    ...queuedTurnsForSession(state.activeSessionId).map(renderQueuedTurn),
    renderMemoryCompactionActivity(),
  ].filter(Boolean).join('');
  return `
    <header class="topbar">
      <div class="topbar-title">
        <span class="eyebrow">Security Operations</span>
        <h2>${t('chat.title')}</h2>
        <p>${t('chat.description')}</p>
      </div>
      <div class="toolbar">
        <button class="ghost-button ${showEvidencePanel ? 'active' : ''} ${!showEvidencePanel && evidenceUnseen > 0 ? 'has-unseen' : ''}" id="toggle-evidence-panel" title="${escapeAttr(t('settings.evidence'))}">${iconEvidence()} ${escapeHtml(tf('settings.evidenceToggle', evidenceCount))}${!showEvidencePanel && evidenceUnseen > 0 ? `<span class="evidence-badge">${evidenceUnseen}</span>` : ''}</button>
        <button class="ghost-button" id="new-chat" title="${escapeAttr(t('history.new'))}">${iconPlus()} ${t('chat.new')}</button>
        <button class="ghost-button" id="reset-chat" title="${escapeAttr(t('chat.reset'))}">${iconReset()} ${t('chat.reset')}</button>
        ${busy ? `<button class="danger-button" id="stop-stream" title="${escapeAttr(t('chat.stopTitle'))}">${iconStop()} ${t('chat.stop')}</button>` : ''}
      </div>
    </header>
    <section class="session-grid ${hasSidePanel ? 'with-side-panel' : ''}">
      <div class="messages" id="messages">
        ${renderedMessages || renderEmptyState()}
      </div>
      ${showEvidencePanel ? renderEvidencePanel() : ''}
      ${showAgentPanel ? renderAgentSidePanel(activeAgent) : ''}
    </section>
    <form class="composer ${state.dragActive ? 'drag-active' : ''}" id="composer" style="--wails-drop-target: drop;">
      <div class="composer-input">
        ${renderComposerModes()}
        <div class="command-menu-slot">${renderCommandMenu()}</div>
        <div class="composer-hint-slot">${renderCommandHint()}</div>
        ${renderAttachmentTray()}
        <textarea id="prompt" rows="2" placeholder="${escapeAttr(t('chat.placeholder'))}">${escapeHtml(state.composerText)}</textarea>
      </div>
      <div class="composer-actions">
        <button class="icon-button attach-button" type="button" id="attach-files" title="${escapeAttr(t('chat.attach'))}" aria-label="${escapeAttr(t('chat.attach'))}">${iconPaperclip()}</button>
        <input class="file-input" id="file-input" type="file" multiple />
        <button class="send-button" type="submit">
          ${busy ? `${iconSend()} ${t('chat.queue')}` : `${iconSend()} ${t('chat.run')}`}
        </button>
      </div>
      ${state.dragActive ? `<div class="drop-overlay">${iconUpload()}<span>${t('chat.attachmentDrop')}</span></div>` : ''}
    </form>
  `;
}

function renderEmptyState() {
  const samples = getText('slash.samples') || [];
  return `
    <section class="empty-state">
      <div class="empty-icon">${iconShield()}</div>
      <h2>${t('chat.emptyTitle')}</h2>
      <p>${t('chat.emptyDescription')}</p>
      <div class="prompt-samples">
        ${samples.map((sample) => `<button type="button" data-sample="${escapeAttr(sample.prompt)}">${escapeHtml(sample.label)}</button>`).join('')}
      </div>
    </section>
  `;
}

function renderMessage(message) {
  const type = message.type || 'message';
  if (type === 'assistant_start') {
    return renderAssistantActivity(message);
  }
  if (type === 'tool_call') {
    return renderToolCall(message);
  }
  if (type === 'tool') {
    return renderToolResult(message);
  }
  if (type === 'result') {
    return renderTrace(message, localizeBackendText(message.content || 'Completed'), traceDetailForResult(message));
  }
  if (type === 'error') {
    return renderTrace(message, localizeBackendText(message.content || 'Error'), 'error');
  }

  const role = message.role || 'system';
  const title = role === 'assistant' ? t('chat.roleAssistant') : role === 'user' ? t('chat.roleUser') : t('chat.roleSystem');
  const content = role === 'system' ? localizeBackendText(message.content || '') : message.content || '';
  const streaming = activeSessionRunning() && message.id === streamingMessageIdForActiveSession();
  const reusable = role === 'user' && String(message.content || '').trim();
  const reuseAttrs = reusable
    ? `data-reuse-prompt="${escapeAttr(message.content || '')}" data-rerun-message-id="${escapeAttr(message.id || '')}" data-rerun-session-id="${escapeAttr(message.sessionId || '')}" role="button" tabindex="0" title="${escapeAttr(t('chat.reuseInput'))}"`
    : '';
  return `
    <article class="message ${escapeHtml(role)} ${reusable ? 'reusable' : ''}${timelineEnterClass(messageEnterKey(message))}" data-message-id="${escapeAttr(message.id || '')}">
      <div class="avatar">${role === 'assistant' ? 'AI' : role === 'user' ? 'OP' : 'SYS'}</div>
      <div class="bubble" ${reuseAttrs}>
        <div class="message-meta">
          <strong>${title}</strong>
          <span>${formatTime(message.timestamp)}</span>
        </div>
        <div class="message-text">${formatContent(content)}${streaming ? '<span class="cursor"></span>' : ''}</div>
      </div>
    </article>
  `;
}

function renderQueuedTurn(turn) {
  const attachments = Array.isArray(turn.attachments) ? turn.attachments : [];
  const attachmentText = attachments.length
    ? ` · ${attachments.map((item) => item.name || shortFileName(item.path)).filter(Boolean).join(', ')}`
    : '';
  return `
    <article class="queued-turn" data-queued-turn="${escapeAttr(turn.turnId)}">
      <span class="queued-turn-icon">${iconSpinner()}</span>
      <div>
        <strong>${escapeHtml(t('chat.queuedTitle'))}</strong>
        <p>${formatContent(turn.prompt || '')}</p>
        <small>${escapeHtml(`${t('chat.queuedMeta')}${attachmentText}`)}</small>
      </div>
    </article>
  `;
}

function renderCommandMenu() {
  const matches = filteredSlashCommands();
  if (!state.commandMenuOpen || !matches.length) return '';
  return `
    <div class="command-menu" role="listbox" aria-label="${escapeAttr(t('chat.commandMenu'))}">
      ${matches.map((command, index) => `
        <button class="command-option ${index === state.commandIndex ? 'active' : ''}" type="button" data-command="${escapeAttr(command.command)}" role="option" aria-selected="${index === state.commandIndex ? 'true' : 'false'}">
          <span class="command-badge ${escapeAttr(command.accent)}">${escapeHtml(command.command)}</span>
          <span class="command-copy">
            <strong>${escapeHtml(command.label)}</strong>
            <small>${escapeHtml(command.detail)}</small>
          </span>
        </button>
      `).join('')}
    </div>
  `;
}

function renderCommandHint() {
  const command = selectedSlashCommand(state.composerText);
  if (!command) {
    return '';
  }
  return `
    <div class="composer-hint active">
      <span class="command-badge ${escapeAttr(command.accent)}">${escapeHtml(command.command)}</span>
      <span>${escapeHtml(tf('chat.commandLoaded', command.label, command.detail))}</span>
    </div>
  `;
}

function renderComposerModes() {
  const goalText = String(state.goalState?.text || '').trim();
  const goalActive = state.goalState?.active === true;
  return `
    <div class="composer-modes">
      <div class="composer-mode-buttons">
        <button class="mode-button ${state.planModeActive ? 'active' : ''}" type="button" id="toggle-plan-mode" title="${escapeAttr(t('chat.planModeTitle'))}" aria-pressed="${state.planModeActive ? 'true' : 'false'}" ${state.planModeBusy ? 'disabled' : ''}>
          ${state.planModeBusy ? iconSpinner() : iconPlan()}
          <span>${t('chat.planMode')}</span>
        </button>
        <button class="mode-button ${goalActive ? 'active' : ''}" type="button" id="toggle-goal-editor" title="${escapeAttr(goalActive && goalText ? tf('chat.goalActive', goalText) : t('chat.goalModeTitle'))}" aria-pressed="${goalActive ? 'true' : 'false'}" ${state.goalBusy ? 'disabled' : ''}>
          ${state.goalBusy ? iconSpinner() : iconTarget()}
          <span>${t('chat.goalMode')}</span>
        </button>
      </div>
      ${goalActive && goalText && !state.goalEditing ? `<span class="goal-summary">${escapeHtml(tf('chat.goalActive', goalText))}</span>` : ''}
    </div>
    ${state.goalEditing ? renderGoalEditor() : ''}
  `;
}

function renderGoalEditor() {
  const draft = state.goalDraft || state.goalState?.text || '';
  const goalActive = state.goalState?.active === true;
  return `
    <div class="goal-editor">
      <input id="goal-input" value="${escapeAttr(draft)}" placeholder="${escapeAttr(t('chat.goalPlaceholder'))}" />
      <button class="ghost-button" type="button" id="set-goal" ${state.goalBusy ? 'disabled' : ''}>${state.goalBusy ? iconSpinner() : iconTarget()} ${t('chat.goalSet')}</button>
      ${goalActive ? `<button class="history-action" type="button" id="clear-goal" title="${escapeAttr(t('chat.goalClear'))}" aria-label="${escapeAttr(t('chat.goalClear'))}" ${state.goalBusy ? 'disabled' : ''}>${iconTrash()}</button>` : ''}
    </div>
  `;
}

function renderAttachmentTray() {
  if (!state.attachments.length) {
    return `<div class="attachment-empty">${iconUpload()}<span>${t('chat.attachmentHint')}</span></div>`;
  }
  return `
    <div class="attachment-tray">
      ${state.attachments.map((attachment) => `
        <span class="attachment-chip ${attachment.error ? 'error' : ''}" title="${escapeAttr(attachment.path || attachment.name || '')}">
          ${iconFile()}
          <span>
            <strong>${escapeHtml(attachment.name || shortFileName(attachment.path))}</strong>
            <small>${escapeHtml(attachment.error || formatFileSize(attachment.size))}</small>
          </span>
          <button type="button" data-remove-attachment="${escapeAttr(attachment.id)}" title="${escapeAttr(t('chat.removeAttachment'))}" aria-label="${escapeAttr(t('chat.removeAttachment'))}">
            ${iconClose()}
          </button>
        </span>
      `).join('')}
    </div>
  `;
}

function renderAssistantActivity(message) {
  const command = slashCommandById(message.mode || '') || slashCommandByPhase(message.phase || '') || {
    label: t('chat.fallbackCommandLabel'),
    command: '/analysis',
    detail: t('chat.fallbackCommandDetail'),
    accent: 'analysis',
  };
  const steps = activityStepsForCommand(command.id);
  return `
    <article class="activity-card ${escapeAttr(command.accent)}${timelineEnterClass(messageEnterKey(message))}">
      <div class="activity-signal" aria-hidden="true">
        <span></span>
        <span></span>
        <span></span>
      </div>
      <div class="activity-body">
        <div class="activity-head">
          <strong>${escapeHtml(tf('chat.engineRunning', command.label))}</strong>
          <span>${escapeHtml(command.command)}</span>
        </div>
        <div class="activity-meter" aria-hidden="true"><span></span></div>
        <div class="activity-steps">
          ${steps.map((step) => `<span>${escapeHtml(step)}</span>`).join('')}
        </div>
      </div>
    </article>
  `;
}

function renderMemoryCompactionActivity() {
  const event = state.memoryCompaction;
  if (!event || event.running !== true) return '';
  const detail = event.beforeTokens
    ? `${t('chat.compactingMemoryDetail')} · ${Math.round(Number(event.beforeTokens) / 1000)}k tokens`
    : t('chat.compactingMemoryDetail');
  const steps = [
    t('chat.compactingMemoryStep1'),
    t('chat.compactingMemoryStep2'),
    t('chat.compactingMemoryStep3'),
  ];
  return `
    <article class="activity-card memory">
      <div class="activity-signal" aria-hidden="true">
        <span></span>
        <span></span>
        <span></span>
      </div>
      <div class="activity-body">
        <div class="activity-head">
          <strong>${escapeHtml(t('chat.compactingMemory'))}</strong>
          <span>${escapeHtml(detail)}</span>
        </div>
        <div class="activity-meter" aria-hidden="true"><span></span></div>
        <div class="activity-steps">
          ${steps.map((step) => `<span>${escapeHtml(step)}</span>`).join('')}
        </div>
      </div>
    </article>
  `;
}

function renderTrace(message, title, detail) {
  return `
    <article class="trace ${message.type === 'error' ? 'error' : ''}${timelineEnterClass(messageEnterKey(message))}">
      <span class="trace-line"></span>
      <span class="trace-dot"></span>
      <div>
        <strong>${escapeHtml(title)}</strong>
        ${detail ? `<span>${escapeHtml(detail)}</span>` : ''}
      </div>
    </article>
  `;
}

function traceDetailForResult(message) {
  const parts = [];
  if (message.duration) {
    parts.push(`${(message.duration / 1000).toFixed(2)}s`);
  }
  const usage = normalizedUsage(message.usage || state.sessionUsageById[message.sessionId || state.activeSessionId]);
  if (usage.totalTokens > 0) {
    parts.push(tf('chat.sessionTokens', formatTokenCount(usage.totalTokens)));
  }
  return parts.join(' · ');
}

function artifactKeyForMessage(message) {
  if (!message?.artifactId) return '';
  return `${message.sessionId || state.activeSessionId || ''}:${message.artifactId}`;
}

function artifactTextForMessage(message) {
  const key = artifactKeyForMessage(message);
  const artifact = key ? state.expandedArtifacts[key] : null;
  if (!artifact) return message.content || '';
  if (typeof artifact.content === 'string') return artifact.content;
  if (typeof artifact.contentJson === 'string' && artifact.contentJson.trim()) return artifact.contentJson;
  return message.content || '';
}

function formatCharacterCount(value) {
  const count = Number(value || 0);
  if (!Number.isFinite(count) || count <= 0) return '0 chars';
  if (count >= 1000000) return `${(count / 1000000).toFixed(count >= 10000000 ? 1 : 2)}M chars`;
  if (count >= 1000) return `${(count / 1000).toFixed(count >= 10000 ? 1 : 2)}K chars`;
  return `${Math.round(count).toLocaleString(currentLanguage())} chars`;
}

function renderToolArtifactControls(message) {
  if (!message?.contentTruncated || !message.artifactId) return '';
  const key = artifactKeyForMessage(message);
  const expanded = key && !!state.expandedArtifacts[key];
  const preview = Number(message.artifactPreviewChars || String(message.content || '').length || 0);
  const total = Number(message.artifactChars || preview);
  const meta = expanded
    ? tf('chat.toolOutputExpandedMeta', formatCharacterCount(total))
    : tf('chat.toolOutputPreviewMeta', formatCharacterCount(preview), formatCharacterCount(total));
  return `
    <div class="tool-artifact-row">
      <span>${escapeHtml(meta)}</span>
      <button class="tool-artifact-button" type="button" data-open-artifact="${escapeAttr(message.artifactId)}" data-artifact-session="${escapeAttr(message.sessionId || state.activeSessionId || '')}" ${expanded ? 'disabled' : ''}>
        ${expanded ? iconCheck() : iconFile()}
        ${escapeHtml(expanded ? t('chat.toolOutputExpanded') : t('chat.expandToolOutput'))}
      </button>
    </div>
  `;
}

function renderToolCall(message) {
  if (isAgentTool(message)) {
    const detail = agentDetailFromCall(message);
    const selected = activeAgentId(message) === state.activeAgentToolUseId;
    return `
      <article class="tool-card pending agent-tool-card ${selected ? 'selected' : ''}${timelineEnterClass(messageEnterKey(message))}">
        <div class="tool-icon">${iconAgent()}</div>
        <button class="tool-body agent-tool-body" type="button" data-agent-tool="${escapeAttr(activeAgentId(message))}" title="${escapeAttr(t('chat.openAgentPanel'))}">
          <div class="tool-header">
            <strong>${escapeHtml(detail.description || t('chat.agentTask'))}</strong>
            <span>${escapeHtml(detail.statusLabel)}</span>
          </div>
          <div class="agent-tool-summary">
            <span>${escapeHtml(t('chat.agentType'))}: ${escapeHtml(detail.subagentType || 'general-agent')}</span>
            ${detail.prompt ? `<small>${escapeHtml(compactText(detail.prompt, 150))}</small>` : ''}
          </div>
        </button>
      </article>
    `;
  }
  if (isTodoTool(message)) {
    const card = renderTodoCard(message);
    if (card) return card;
  }
  // Merge the call with its result (if it has arrived) into a single compact,
  // collapsible line so a run of shell/tool calls does not flood the timeline.
  return renderToolLine(message, toolResultForCall(message));
}

// toolResultForCall finds the tool result message that answers a tool_call,
// matched by tool_use id, so the pair can render as one line.
function toolResultForCall(call) {
  const id = String(call?.toolUseId || '');
  if (!id) return null;
  return state.messages.find((item) => item.type === 'tool' && String(item.toolUseId || '') === id) || null;
}

// toolSummaryText produces the concise one-liner shown on a collapsed tool line
// (the command, path, pattern, etc.) rather than dumping the whole input.
// It reuses the shared parseToolInput helper, which always returns an object.
function toolSummaryText(toolName, toolInput) {
  const input = parseToolInput(toolInput);
  const name = String(toolName || '');
  if (!input || Object.keys(input).length === 0) {
    return String(toolInput || '').replace(/\s+/g, ' ').trim();
  }
  const pick = (...keys) => {
    for (const key of keys) {
      const value = input[key];
      if (typeof value === 'string' && value.trim()) return value.trim();
      if (Array.isArray(value) && value.length) {
        return value.filter((entry) => typeof entry === 'string').join(', ');
      }
    }
    return '';
  };
  switch (name) {
    case 'Bash':
    case 'PowerShell':
      return pick('command');
    case 'Read':
      return pick('target_file', 'file_path', 'path');
    case 'Write':
    case 'Edit':
    case 'MultiEdit':
      return pick('file_path', 'target_file', 'path');
    case 'Grep': {
      const pattern = pick('pattern');
      const scope = pick('path', 'glob', 'target_directory');
      return scope ? `${pattern}  ·  ${scope}` : pattern;
    }
    case 'Glob':
      return pick('glob', 'pattern', 'target_directory');
    case 'WebFetch':
      return pick('url', 'urls');
    case 'LSP':
      return pick('file_path', 'symbol', 'query');
    default:
      return prettyJSON(toolInput).replace(/\s+/g, ' ').trim();
  }
}

// toolIconFor picks a glyph that hints at the kind of tool without needing the
// full name to be read.
function toolIconFor(toolName) {
  switch (String(toolName || '')) {
    case 'Bash':
    case 'PowerShell':
      return iconTerminal();
    case 'Read':
    case 'Write':
    case 'Edit':
    case 'MultiEdit':
      return iconFile();
    default:
      return iconTool();
  }
}

// isToolExpanded reports whether a tool line's detail should be shown. Explicit
// user toggles win; otherwise failed calls open by default so errors are seen.
function isToolExpanded(id, status) {
  if (Object.prototype.hasOwnProperty.call(state.expandedTools, id)) {
    return !!state.expandedTools[id];
  }
  return status === 'error';
}

function toolStatusMeta(status, result) {
  if (status === 'running') return { label: t('chat.toolRunning'), icon: iconSpinner() };
  if (status === 'error') return { label: t('chat.toolFailed'), icon: iconAlert() };
  const duration = result?.duration ? ` · ${(Number(result.duration) / 1000).toFixed(2)}s` : '';
  return { label: t('chat.toolDone') + duration, icon: iconCheck() };
}

// renderToolLine draws one compact, collapsible tool row (Codex/Claude-Code
// style): a single header showing tool + summary + status, with the full input
// and output revealed only when expanded.
function renderToolLine(call, result) {
  const source = call || result;
  if (!source) return '';
  const id = String(call?.toolUseId || result?.toolUseId || source.id || '');
  const toolName = call?.toolName || result?.toolName || 'Tool';
  const status = result ? (result.isError ? 'error' : 'ok') : 'running';
  const expanded = isToolExpanded(id, status);
  const summary = toolSummaryText(toolName, call ? call.toolInput : result?.toolInput);
  const statusMeta = toolStatusMeta(status, result);
  const inputText = call?.toolInput ? prettyJSON(call.toolInput) : '';
  const outputText = result ? artifactTextForMessage(result) : '';
  const detail = expanded
    ? `
      <div class="tool-line-detail">
        ${inputText ? `<div class="tool-line-block"><span class="tool-line-block-label">${escapeHtml(t('chat.toolInputLabel'))}</span><pre>${escapeHtml(inputText)}</pre></div>` : ''}
        ${result ? `<div class="tool-line-block"><span class="tool-line-block-label">${escapeHtml(t('chat.toolOutputLabel'))}</span>${renderToolArtifactControls(result)}<pre>${escapeHtml(outputText || t('chat.toolNoOutput'))}</pre></div>` : ''}
      </div>`
    : '';
  const detailLabel = expanded ? t('chat.toolHideDetails') : t('chat.toolViewDetails');
  return `
    <article class="tool-line status-${status} ${expanded ? 'expanded' : ''}${timelineEnterClass(messageEnterKey(source))}">
      <button class="tool-line-head" type="button" data-toggle-tool="${escapeAttr(id)}" aria-expanded="${expanded ? 'true' : 'false'}" title="${escapeAttr(detailLabel)}">
        <span class="tool-line-caret" aria-hidden="true">${iconCaret()}</span>
        <span class="tool-line-icon">${toolIconFor(toolName)}</span>
        <span class="tool-line-name">${escapeHtml(toolName)}</span>
        <span class="tool-line-summary">${escapeHtml(compactText(summary, 200))}</span>
        <span class="tool-line-status">${statusMeta.icon}<span>${escapeHtml(statusMeta.label)}</span></span>
      </button>
      ${detail}
    </article>
  `;
}

// TodoWrite is rendered as a live checklist rather than raw JSON. The model
// supplies the complete list on every call, so the call card already reflects
// the full state and the (successful) result card is suppressed to avoid a
// duplicate.
function isTodoTool(message) {
  return String(message?.toolName || '') === 'TodoWrite';
}

function parseTodoItems(message) {
  const raw = message?.toolInput;
  if (!raw) return [];
  try {
    const parsed = typeof raw === 'string' ? JSON.parse(raw) : raw;
    const todos = Array.isArray(parsed?.todos) ? parsed.todos : [];
    return todos.filter((item) => item && (item.content || item.id));
  } catch {
    return [];
  }
}

function todoStatusLabel(status) {
  switch (status) {
    case 'in_progress':
      return t('chat.todoStatusInProgress');
    case 'completed':
      return t('chat.todoStatusCompleted');
    case 'cancelled':
      return t('chat.todoStatusCancelled');
    default:
      return t('chat.todoStatusPending');
  }
}

function renderTodoCard(message) {
  const todos = parseTodoItems(message);
  if (!todos.length) return '';
  const done = todos.filter((item) => item.status === 'completed').length;
  const rows = todos.map((todo) => {
    const status = String(todo.status || 'pending');
    return `
      <li class="todo-row ${escapeAttr(status)}">
        <span class="todo-marker" aria-hidden="true"></span>
        <span class="todo-text">${escapeHtml(todo.content || '')}</span>
        <span class="todo-status">${escapeHtml(todoStatusLabel(status))}</span>
      </li>
    `;
  }).join('');
  return `
    <article class="tool-card todo-card${timelineEnterClass(messageEnterKey(message))}">
      <div class="tool-icon">${iconTodo()}</div>
      <div class="tool-body">
        <div class="tool-header">
          <strong>${escapeHtml(t('chat.todoTitle'))}</strong>
          <span>${done}/${todos.length}</span>
        </div>
        <ul class="todo-list">${rows}</ul>
      </div>
    </article>
  `;
}

function renderToolResult(message) {
  if (isTodoTool(message) && !message.isError) {
    const hasCall = state.messages.some((item) => item.type === 'tool_call' && isTodoTool(item) && String(item.toolUseId || '') === String(message.toolUseId || ''));
    if (hasCall) return '';
    const card = renderTodoCard(message);
    if (card) return card;
  }
  if (isAgentTool(message)) {
    const hasCall = state.messages.some((item) => item.type === 'tool_call' && isAgentTool(item) && activeAgentId(item) === activeAgentId(message));
    if (hasCall) {
      return '';
    }
    const detail = agentDetailForMessage(message);
    const selected = activeAgentId(message) === state.activeAgentToolUseId;
    return `
      <article class="tool-card agent-tool-card ${selected ? 'selected' : ''}${timelineEnterClass(messageEnterKey(message))}">
        <div class="tool-icon">${iconAgent()}</div>
        <button class="tool-body agent-tool-body" type="button" data-agent-tool="${escapeAttr(activeAgentId(message))}" title="${escapeAttr(t('chat.openAgentPanel'))}">
          <div class="tool-header">
            <strong>${escapeHtml(detail.description || t('chat.agentTask'))}</strong>
            <span>${escapeHtml(detail.statusLabel)}</span>
          </div>
          <div class="agent-tool-summary">
            <span>${escapeHtml(t('chat.agentType'))}: ${escapeHtml(detail.subagentType || 'general-agent')}</span>
            <small>${escapeHtml(compactText(message.content || '', 180))}</small>
          </div>
        </button>
      </article>
    `;
  }
  // The result is normally merged into its call line (rendered by
  // renderToolCall). Only render standalone when the matching call is absent
  // (e.g. a restored session that lost the call event).
  const hasCall = state.messages.some((item) => item.type === 'tool_call' && String(item.toolUseId || '') === String(message.toolUseId || ''));
  if (hasCall) return '';
  return renderToolLine(null, message);
}

function renderAgentSidePanel(detail) {
  return `
    <aside class="agent-panel" aria-label="${escapeAttr(t('chat.agentPanel'))}">
      <header class="agent-panel-head">
        <div>
          <span class="eyebrow">${escapeHtml(t('chat.agentPanel'))}</span>
          <h3>${escapeHtml(detail.description || t('chat.agentTask'))}</h3>
        </div>
        <button class="history-action" type="button" id="close-agent-panel" title="${escapeAttr(t('chat.closeAgentPanel'))}" aria-label="${escapeAttr(t('chat.closeAgentPanel'))}">${iconClose()}</button>
      </header>
      <div class="agent-panel-meta">
        <span>${escapeHtml(t('chat.agentType'))}: ${escapeHtml(detail.subagentType || 'general-agent')}</span>
        <span>${escapeHtml(detail.statusLabel)}</span>
        ${detail.taskId ? `<span>${escapeHtml(detail.taskId)}</span>` : ''}
      </div>
      ${detail.description ? renderAgentPanelSection(t('chat.agentDescription'), detail.description) : ''}
      ${renderAgentPanelSection(t('chat.agentPrompt'), detail.prompt || prettyJSON(detail.rawInput || ''))}
      ${detail.error ? renderAgentPanelSection(t('chat.agentError'), detail.error) : ''}
      ${renderAgentPanelSection(t('chat.agentResult'), detail.result || '')}
    </aside>
  `;
}

function renderEvidencePanel() {
  const items = state.evidenceLoadedForSession === state.activeSessionId && Array.isArray(state.evidence) ? state.evidence : [];
  return `
    <aside class="agent-panel evidence-panel" aria-label="${escapeAttr(t('settings.evidenceTitle'))}">
      <header class="agent-panel-head">
        <div>
          <span class="eyebrow">${escapeHtml(t('settings.evidence'))}</span>
          <h3>${escapeHtml(t('settings.evidenceTitle'))}</h3>
        </div>
        <div class="evidence-actions">
          ${items.length ? `<button class="history-action" type="button" id="export-evidence" title="${escapeAttr(t('settings.evidenceExport'))}" aria-label="${escapeAttr(t('settings.evidenceExport'))}">${iconCopy()}</button>` : ''}
          <button class="history-action" type="button" id="close-evidence-panel" title="${escapeAttr(t('chat.closeAgentPanel'))}" aria-label="${escapeAttr(t('chat.closeAgentPanel'))}">${iconClose()}</button>
        </div>
      </header>
      <div class="evidence-list">
        ${items.length ? items.map(renderEvidenceItem).join('') : `<p class="evidence-empty">${escapeHtml(t('settings.evidenceEmpty'))}</p>`}
      </div>
    </aside>
  `;
}

function renderEvidenceItem(item) {
  const meta = [
    item.toolName || item.source || '',
    item.severity || '',
    item.target || item.path || '',
    item.confidence ? `${Math.round(Number(item.confidence) * 100)}%` : '',
    item.timestamp ? formatHistoryTime(Number(item.timestamp)) : '',
  ].filter(Boolean).join(' · ');
  const id = String(item.id || '');
  let enterClass = '';
  if (id && !seenEvidenceKeys.has(id)) {
    seenEvidenceKeys.add(id);
    enterClass = ' is-new';
  }
  return `
    <article class="evidence-item${enterClass}">
      <div class="evidence-item-head">
        <strong>${escapeHtml(item.title || 'Evidence')}</strong>
        <div class="evidence-item-tags">
          ${item.severity ? `<em class="${escapeAttr(item.severity)}">${escapeHtml(item.severity)}</em>` : ''}
          <button class="evidence-item-delete" type="button" data-delete-evidence="${escapeAttr(id)}" title="${escapeAttr(t('settings.evidenceDelete'))}" aria-label="${escapeAttr(t('settings.evidenceDelete'))}">${iconTrash()}</button>
        </div>
      </div>
      <p>${escapeHtml(item.evidence || '')}</p>
      <small>${escapeHtml(meta)}</small>
    </article>
  `;
}

function renderAgentPanelSection(title, content) {
  const text = String(content || '').trim();
  if (!text) {
    return `
      <section class="agent-panel-section muted">
        <h4>${escapeHtml(title)}</h4>
        <p>${escapeHtml(t('chat.agentBackground'))}</p>
      </section>
    `;
  }
  return `
    <section class="agent-panel-section">
      <h4>${escapeHtml(title)}</h4>
      <pre>${escapeHtml(text)}</pre>
    </section>
  `;
}

function isAgentTool(message) {
  return String(message?.toolName || '').toLowerCase() === 'agent';
}

function activeAgentId(message) {
  return String(message?.toolUseId || message?.id || '').trim();
}

function activeAgentDetail() {
  const agents = agentDetailsFromMessages();
  if (!agents.length) {
    state.activeAgentToolUseId = '';
    state.agentPanelOpen = false;
    return null;
  }
  const selected = agents.find((agent) => agent.id === state.activeAgentToolUseId);
  if (selected) return selected;
  if (state.agentPanelOpen) {
    const latest = agents[agents.length - 1];
    state.activeAgentToolUseId = latest.id;
    return latest;
  }
  return null;
}

function agentDetailsFromMessages() {
  const calls = state.messages.filter((message) => message.type === 'tool_call' && isAgentTool(message));
  return calls.map(agentDetailFromCall).filter((detail) => detail.id);
}

function agentDetailFromCall(call) {
  const id = activeAgentId(call);
  const parsed = parseToolInput(call.toolInput);
  const notification = taskNotificationForAgent(id);
  const result = state.messages.find((message) => {
    if (message.type !== 'tool' || !isAgentTool(message)) return false;
    const resultId = activeAgentId(message);
    return id && resultId === id;
  });
  const taskIdFromResult = backgroundTaskId(result?.content);
  const isBackground = parsed.run_in_background === true || parsed.runInBackground === true || taskIdFromResult;
  const integrated = String(result?.content || '').includes('后台 Agent') || String(notification?.result || '').trim().length > 0;
  const resultText = String(notification?.result || (isBackground ? '' : result?.content) || '').trim();
  const resultError = result?.isError === true || result?.is_error === true;
  const failed = resultError || notification?.status === 'failed' || notification?.status === 'killed' || String(notification?.error || '').trim();
  return {
    id,
    call,
    resultMessage: result || null,
    description: String(parsed.description || '').trim(),
    prompt: String(parsed.prompt || '').trim(),
    subagentType: String(parsed.subagent_type || parsed.subagentType || '').trim(),
    rawInput: parsed,
    taskId: notification?.taskId || taskIdFromResult,
    result: resultText,
    error: String(notification?.error || (resultError ? result?.content : '') || '').trim(),
    isBackground,
    integrated,
    statusLabel: failed ? t('chat.agentFailed') : integrated && isBackground ? t('chat.agentIntegrated') : resultText && (!isBackground || notification?.status === 'completed') ? t('chat.agentComplete') : isBackground ? t('chat.agentBackground') : t('chat.agentRunning'),
  };
}

function agentDetailForMessage(message) {
  const id = activeAgentId(message);
  const call = state.messages.find((item) => item.type === 'tool_call' && isAgentTool(item) && activeAgentId(item) === id);
  if (call) return agentDetailFromCall(call);
  const parsed = parseToolInput(message.toolInput);
  return {
    id,
    call: null,
    resultMessage: message,
    description: String(parsed.description || '').trim(),
    prompt: String(parsed.prompt || '').trim(),
    subagentType: String(parsed.subagent_type || parsed.subagentType || '').trim(),
    rawInput: parsed,
    result: String(message.content || '').trim(),
    statusLabel: t('chat.agentComplete'),
  };
}

function parseToolInput(value) {
  if (!value) return {};
  if (typeof value === 'object') return value || {};
  try {
    const parsed = JSON.parse(String(value));
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return { prompt: String(value || '') };
  }
}

function backgroundTaskId(content) {
  const match = String(content || '').match(/Task ID:\s*([^\s]+)/i);
  return match ? match[1] : '';
}

function taskNotificationForAgent(toolUseId) {
  const id = String(toolUseId || '').trim();
  if (!id) return null;
  return Object.values(state.taskNotifications || {}).find((notification) => notification.toolUseId === id) || null;
}

function renderSettings() {
  const page = state.settingsPage || 'general';
  const body = page === 'mcp'
    ? renderMCPSettings()
    : page === 'schedule'
    ? renderScheduleSettings()
    : `
      <form class="settings-panel" id="settings-form">
        ${renderSettingsPageSection(page)}
        <footer class="settings-actions">
          <p id="settings-status" aria-live="polite">${escapeHtml(state.status || '')}</p>
        </footer>
      </form>`;
  return `
    <header class="topbar">
      <div class="topbar-title">
        <span class="eyebrow">Desktop Control</span>
        <h2>${t('settings.title')}</h2>
        <p>${t('settings.description')}</p>
      </div>
      <button class="ghost-button" id="test-connection">${iconPulse()} ${t('settings.testConnection')}</button>
    </header>
    <section class="settings-page">
      ${body}
    </section>
  `;
}

function renderSettingsPageSection(page) {
  switch (page) {
    case 'provider':
      return renderProviderSection();
    case 'usage':
      return renderUsageSection();
    case 'memory':
      return renderMemorySection();
    case 'schedule':
      return renderScheduleSection();
    case 'tool':
      return renderToolSection();
    case 'general':
    default:
      return renderGeneralSection();
  }
}

function renderGeneralSection() {
  const s = state.settings;
  const permissionModes = getText('settings.permissionModes') || {};
  return `
    <div class="form-section" id="settings-general">
      <div>
        <h3>${t('settings.generalTitle')}</h3>
        <p>${t('settings.generalDescription')}</p>
      </div>
      <div class="settings-grid">
        <label class="span-2">
          <span>${t('settings.cwd')}</span>
          <input name="cwd" value="${escapeAttr(s.cwd)}" />
        </label>
        <label>
          <span>${t('settings.language')}</span>
          <select name="language">
            <option value="zh-CN" ${s.language !== 'en-US' ? 'selected' : ''}>${t('settings.zh')}</option>
            <option value="en-US" ${s.language === 'en-US' ? 'selected' : ''}>${t('settings.en')}</option>
          </select>
        </label>
        <div class="span-2">
          <span class="field-label">${t('settings.permissionMode')}</span>
          <div class="permission-mode-grid">
            ${renderPermissionModeCard('ask', permissionModes.ask?.title || 'Ask for approval', permissionModes.ask?.detail || '', iconHand())}
            ${renderPermissionModeCard('approve', permissionModes.approve?.title || 'Approve for me', permissionModes.approve?.detail || '', iconSmile())}
            ${renderPermissionModeCard('full', permissionModes.full?.title || 'Full access', permissionModes.full?.detail || '', iconAlert())}
          </div>
        </div>
        <label>
          <span>${t('settings.sandboxMode')}</span>
          <select name="sandboxMode">
            ${sandboxModeOption('workspace', t('settings.sandboxOptions.workspace'))}
            ${sandboxModeOption('strict', t('settings.sandboxOptions.strict'))}
            ${sandboxModeOption('off', t('settings.sandboxOptions.off'))}
          </select>
        </label>
        <label class="toggle-row">
          <input name="dangerousCommandConfirm" type="checkbox" ${s.dangerousCommandConfirm !== false ? 'checked' : ''} />
          <span>${t('settings.dangerousConfirm')}</span>
        </label>
      </div>
    </div>
  `;
}

function renderProviderSection() {
  const s = state.settings;
  return `
    <div class="form-section" id="settings-provider">
      <div>
        <h3>LLM Provider</h3>
        <p>${t('settings.providerDescription')}</p>
      </div>
      <div class="settings-grid">
        <label>
          <span>${t('settings.providerType')}</span>
          <select name="provider">
            <option value="openai" ${s.provider === 'openai' ? 'selected' : ''}>${t('settings.openaiCompatible')}</option>
            <option value="anthropic" ${s.provider === 'anthropic' ? 'selected' : ''}>Anthropic</option>
          </select>
        </label>
        <label>
          <span>${t('settings.model')}</span>
          <input name="model" value="${escapeAttr(s.model)}" placeholder="mimo-v2.5-pro" />
        </label>
        <label>
          <span>${t('settings.turnsPolicy')}</span>
          <select name="maxTurnsMode">
            <option value="auto" ${s.maxTurnsMode !== 'fixed' ? 'selected' : ''}>${t('settings.turnsAuto')}</option>
            <option value="fixed" ${s.maxTurnsMode === 'fixed' ? 'selected' : ''}>${t('settings.turnsFixed')}</option>
          </select>
        </label>
        <label>
          <span data-max-turns-label>${s.maxTurnsMode === 'fixed' ? t('settings.turnsFixedLabel') : t('settings.turnsAutoLabel')}</span>
          <input name="maxTurns" type="number" min="4" max="120" step="1" value="${escapeAttr(normalizeMaxTurns(s.maxTurns))}" />
        </label>
        <label class="span-2">
          <span>Base URL</span>
          <input name="baseUrl" value="${escapeAttr(s.baseUrl)}" placeholder="https://api.openai.com/v1" />
        </label>
        <label class="span-2" id="settings-credentials">
          <span>API Key / Token</span>
          <input name="apiKey" value="${escapeAttr(s.apiKey)}" type="password" autocomplete="off" placeholder="${escapeAttr(t('settings.apiKeyPlaceholder'))}" />
        </label>
      </div>
    </div>
  `;
}

function renderUsageSection() {
  const summary = normalizeUsageSummary(state.tokenUsageSummary);
  const updated = summary.updatedAt ? tf('settings.usageUpdated', formatAbsoluteTime(summary.updatedAt)) : t('settings.usageEstimated');
  return `
    <div class="form-section usage-section" id="settings-usage">
      <div>
        <h3>${t('settings.usageTitle')}</h3>
        <p>${t('settings.usageDescription')}</p>
      </div>
      <div class="usage-settings">
        <div class="usage-metrics">
          ${renderUsageMetric(t('settings.usageToday'), summary.today.totalTokens, iconUsage())}
          ${renderUsageMetric(t('settings.usageTotal'), summary.total.totalTokens, iconPulse())}
          ${renderUsageMetric(t('settings.usageSessions'), summary.sessions, iconChat(), false)}
        </div>
        <div class="usage-split">
          <span>${escapeHtml(t('settings.usageInput'))}: <strong>${escapeHtml(formatTokenCount(summary.total.inputTokens))}</strong></span>
          <span>${escapeHtml(t('settings.usageOutput'))}: <strong>${escapeHtml(formatTokenCount(summary.total.outputTokens))}</strong></span>
          <span>${escapeHtml(t('settings.usageTurns'))}: <strong>${escapeHtml(formatInteger(summary.turns))}</strong></span>
          <span>${escapeHtml(t('settings.usageRequests'))}: <strong>${escapeHtml(formatInteger(summary.requests))}</strong></span>
        </div>
        ${renderUsageHeatmap(summary.days)}
        <div class="usage-footnote">
          <span>${escapeHtml(t('settings.usageEstimated'))}</span>
          <span>${escapeHtml(updated)}</span>
        </div>
      </div>
    </div>
  `;
}

function renderUsageMetric(label, value, icon, tokenValue = true) {
  const display = tokenValue ? formatTokenCount(value) : formatInteger(value);
  return `
    <div class="usage-metric">
      <span>${icon}</span>
      <small>${escapeHtml(label)}</small>
      <strong>${escapeHtml(display)}</strong>
    </div>
  `;
}

function renderUsageHeatmap(days) {
  const cells = usageHeatmapCells(days);
  const hasUsage = cells.some((cell) => cell.totalTokens > 0);
  return `
    <div class="usage-heatmap" aria-label="${escapeAttr(t('settings.usageTitle'))}">
      <div class="usage-heatmap-grid">
        ${cells.map((cell) => `
          <span class="usage-day level-${cell.level}" title="${escapeAttr(usageDayTitle(cell))}" aria-label="${escapeAttr(usageDayTitle(cell))}"></span>
        `).join('')}
      </div>
      ${hasUsage ? '' : `<p>${escapeHtml(t('settings.usageEmpty'))}</p>`}
    </div>
  `;
}

function renderMemorySection() {
  const memory = normalizeMemorySettings(state.settings.memory);
  const status = state.memoryFeatureStatus || {};
  const embeddingProvider = memory.embeddingProvider || 'builtin';
  const summarizerProvider = memory.summarizerProvider || 'main_provider';
  const rerankProvider = memory.rerankProvider || '';
  const vectorBackend = memory.vectorBackend || 'sqlite';
  const showEmbeddingEndpoint = embeddingProvider === 'ollama' || embeddingProvider === 'openai_compatible' || embeddingProvider === 'main_provider' || summarizerProvider === 'ollama' || summarizerProvider === 'openai_compatible';
  const showEmbeddingKey = embeddingProvider === 'openai_compatible' || summarizerProvider === 'openai_compatible';
  const showRerank = memory.rerankEnabled === true;
  return `
    <div class="form-section memory-section" id="settings-memory">
      <div>
        <h3>${t('settings.memoryTitle')}</h3>
        <p>${t('settings.memoryDescription')}</p>
      </div>
      <div class="memory-settings">
        <div class="settings-grid">
          <label class="toggle-row">
            <input name="memory.enabled" type="checkbox" ${memory.enabled !== false ? 'checked' : ''} />
            <span>${t('settings.memoryEnabled')}</span>
          </label>
          <label class="toggle-row">
            <input name="memory.useMemories" type="checkbox" ${memory.useMemories !== false ? 'checked' : ''} />
            <span>${t('settings.memoryUse')}</span>
          </label>
          <label class="toggle-row">
            <input name="memory.autoGenerate" type="checkbox" ${memory.autoGenerate !== false ? 'checked' : ''} />
            <span>${t('settings.memoryAuto')}</span>
          </label>
          <label class="toggle-row">
            <input name="memory.useHumanRules" type="checkbox" ${memory.useHumanRules !== false ? 'checked' : ''} />
            <span>${t('settings.memoryHumanRules')}</span>
          </label>
          <label class="span-2 memory-human-rules-field">
            <span>${t('settings.memoryHumanRulesEditor')}</span>
            <textarea name="memory.humanRules" rows="5" placeholder="${escapeAttr(t('settings.memoryHumanRulesPlaceholder'))}">${escapeHtml(memory.humanRules || '')}</textarea>
          </label>
          <label class="toggle-row">
            <input name="memory.disableDurableMemoryOnExternalContext" type="checkbox" ${memory.disableDurableMemoryOnExternalContext !== false ? 'checked' : ''} />
            <span>${t('settings.memoryDisableExternalContext')}</span>
          </label>
          <label>
            <span>${t('settings.memoryVectorBackend')}</span>
            <select name="memory.vectorBackend">
              <option value="sqlite" ${vectorBackend === 'sqlite' ? 'selected' : ''}>${t('settings.memoryVectorSQLite')}</option>
              <option value="qdrant" ${vectorBackend === 'qdrant' ? 'selected' : ''}>${t('settings.memoryVectorQdrant')}</option>
            </select>
          </label>
          <label>
            <span>${t('settings.memoryEmbeddingProvider')}</span>
            <select name="memory.embeddingProvider">
              <option value="builtin" ${embeddingProvider === 'builtin' ? 'selected' : ''}>${t('settings.memoryEmbeddingBuiltin')}</option>
              <option value="ollama" ${embeddingProvider === 'ollama' ? 'selected' : ''}>${t('settings.memoryEmbeddingOllama')}</option>
              <option value="openai_compatible" ${embeddingProvider === 'openai_compatible' ? 'selected' : ''}>${t('settings.memoryEmbeddingOpenAI')}</option>
              <option value="main_provider" ${embeddingProvider === 'main_provider' ? 'selected' : ''}>${t('settings.memoryEmbeddingMain')}</option>
            </select>
          </label>
          ${vectorBackend === 'qdrant' ? `
          <label>
            <span>${t('settings.memoryQdrantURL')}</span>
            <input name="memory.qdrantURL" value="${escapeAttr(memory.qdrantURL)}" placeholder="http://localhost:6333" />
          </label>
          <label>
            <span>${t('settings.memoryQdrantAPIKey')}</span>
            <input name="memory.qdrantAPIKey" value="${escapeAttr(memory.qdrantAPIKey)}" type="password" autocomplete="off" />
          </label>
          ` : ''}
          ${showEmbeddingEndpoint ? `
          <label>
            <span>${t('settings.memoryEmbeddingBaseURL')}</span>
            <input name="memory.embeddingBaseURL" value="${escapeAttr(memory.embeddingBaseURL)}" placeholder="${embeddingProvider === 'ollama' ? 'http://localhost:11434' : 'https://api.example.com/v1'}" />
          </label>
          <label>
            <span>${t('settings.memoryEmbeddingModel')}</span>
            <input name="memory.embeddingModel" value="${escapeAttr(memory.embeddingModel)}" placeholder="${embeddingProvider === 'ollama' ? 'nomic-embed-text' : 'text-embedding-3-small'}" />
          </label>
          ` : ''}
          ${showEmbeddingKey ? `
          <label class="span-2">
            <span>${t('settings.memoryEmbeddingAPIKey')}</span>
            <input name="memory.embeddingAPIKey" value="${escapeAttr(memory.embeddingAPIKey)}" type="password" autocomplete="off" />
          </label>
          ` : ''}
          <label>
            <span>${t('settings.memoryEmbeddingDimensions')}</span>
            <input name="memory.embeddingDimensions" type="number" min="32" max="4096" step="1" value="${escapeAttr(memory.embeddingDimensions)}" />
          </label>
          <label>
            <span>${t('settings.memoryMaxInjectedTokens')}</span>
            <input name="memory.maxInjectedTokens" type="number" min="500" max="20000" step="100" value="${escapeAttr(memory.maxInjectedTokens)}" />
          </label>
          <label class="toggle-row">
            <input name="memory.rerankEnabled" type="checkbox" ${memory.rerankEnabled === true ? 'checked' : ''} />
            <span>${t('settings.memoryRerankEnabled')}</span>
          </label>
          <label>
            <span>${t('settings.memorySummarizerProvider')}</span>
            <select name="memory.summarizerProvider">
              ${memoryProviderOptions(summarizerProvider)}
            </select>
          </label>
          <label class="span-2">
            <span>${t('settings.memorySummarizerModel')}</span>
            <input name="memory.summarizerModel" value="${escapeAttr(memory.summarizerModel)}" placeholder="${escapeAttr(state.settings.model || '')}" />
          </label>
          ${showRerank ? `
          <label>
            <span>${t('settings.memoryRerankProvider')}</span>
            <select name="memory.rerankProvider">
              ${memoryProviderOptions(rerankProvider || 'ollama')}
            </select>
          </label>
          <label>
            <span>${t('settings.memoryRerankModel')}</span>
            <input name="memory.rerankModel" value="${escapeAttr(memory.rerankModel)}" placeholder="bge-reranker" />
          </label>
          <label>
            <span>${t('settings.memoryRerankBaseURL')}</span>
            <input name="memory.rerankBaseURL" value="${escapeAttr(memory.rerankBaseURL)}" placeholder="http://localhost:11434" />
          </label>
          <label>
            <span>${t('settings.memoryRerankAPIKey')}</span>
            <input name="memory.rerankAPIKey" value="${escapeAttr(memory.rerankAPIKey)}" type="password" autocomplete="off" />
          </label>
          ` : ''}
        </div>
        <div class="memory-status-row">
          <div class="memory-status ${status.degraded ? 'degraded' : status.localVector && status.fts5 ? 'ok' : ''}">
            <strong>${t('settings.memoryLocalStatus')}</strong>
            <span>${escapeHtml(memoryFeatureLabel(status))}</span>
          </div>
          <div class="memory-actions" aria-label="${escapeAttr(t('settings.memoryActions'))}">
            <button class="ghost-button" type="button" id="test-memory-embedding" ${state.memoryBusy ? 'disabled' : ''}>${state.memoryBusy ? iconSpinner() : iconPulse()} ${t('settings.memoryTest')}</button>
            <button class="ghost-button" type="button" id="reindex-memories" ${state.memoryBusy ? 'disabled' : ''}>${iconReset()} ${t('settings.memoryReindex')}</button>
          </div>
        </div>
        <div class="memory-inspector-grid">
          ${renderHumanRulesInspector()}
          ${renderMemoryAuditInspector()}
        </div>
      </div>
    </div>
  `;
}

function renderHumanRulesInspector() {
  const bundle = state.humanRules || {};
  const files = Array.isArray(bundle.files) ? bundle.files : [];
  return `
    <section class="memory-inspector">
      <header>
        <strong>${escapeHtml(t('settings.memoryHumanRulesTitle'))}</strong>
        <span>${escapeHtml(tf('settings.memoryRuleCount', files.length))}</span>
      </header>
      ${files.length === 0 ? `<p>${escapeHtml(t('settings.memoryRulesEmpty'))}</p>` : `
        <ul>
          ${files.map((file) => `
            <li title="${escapeAttr(file.path || '')}">
              <span>${escapeHtml(file.source || 'rule')}</span>
              <strong>${escapeHtml(shortPath(file.path || ''))}</strong>
              <em>${escapeHtml(formatTokenCount(file.tokenEstimate || 0))}</em>
            </li>
          `).join('')}
        </ul>
      `}
      ${bundle.degraded ? `<p class="degraded">${escapeHtml(bundle.reason || t('settings.memoryFeatureUnknown'))}</p>` : ''}
    </section>
  `;
}

function renderMemoryAuditInspector() {
  const audits = Array.isArray(state.memoryAudits) ? state.memoryAudits : [];
  return `
    <section class="memory-inspector">
      <header>
        <strong>${escapeHtml(t('settings.memoryAuditTitle'))}</strong>
        <span>${escapeHtml(tf('settings.memoryAuditCount', audits.length))}</span>
      </header>
      ${audits.length === 0 ? `<p>${escapeHtml(t('settings.memoryAuditEmpty'))}</p>` : `
        <ul>
          ${audits.slice(0, 8).map((item) => `
            <li title="${escapeAttr(item.detail || '')}">
              <span>${escapeHtml(item.action || 'audit')}</span>
              <strong>${escapeHtml(compactAuditDetail(item.detail || item.memoryId || item.batchId || ''))}</strong>
              <em>${escapeHtml(item.createdAt ? formatHistoryTime(item.createdAt) : '')}</em>
            </li>
          `).join('')}
        </ul>
      `}
    </section>
  `;
}

function memoryProviderOptions(selected, options = {}) {
  const allowBuiltin = options.allowBuiltin === true;
  const current = selected || 'main_provider';
  return `
    <option value="main_provider" ${current === 'main_provider' ? 'selected' : ''}>${t('settings.memoryEmbeddingMain')}</option>
    <option value="ollama" ${current === 'ollama' ? 'selected' : ''}>${t('settings.memoryEmbeddingOllama')}</option>
    <option value="openai_compatible" ${current === 'openai_compatible' ? 'selected' : ''}>${t('settings.memoryEmbeddingOpenAI')}</option>
    ${allowBuiltin ? `<option value="builtin" ${current === 'builtin' ? 'selected' : ''}>${t('settings.memoryEmbeddingBuiltin')}</option>` : ''}
  `;
}

function memoryFeatureLabel(status) {
  if (!status || Object.keys(status).length === 0) return t('settings.memoryFeatureUnknown');
  if (status.degraded) return tf('settings.memoryFeatureDegraded', status.degradedReason || 'unknown');
  if (status.localVector && status.fts5) return t('settings.memoryFeatureOk');
  return t('settings.memoryFeatureUnknown');
}

function renderScheduleSettings() {
  return `
    <section class="settings-panel schedule-panel">
      ${renderScheduleSection()}
      <footer class="settings-actions">
        <p id="settings-status" aria-live="polite">${escapeHtml(state.status || '')}</p>
      </footer>
    </section>
  `;
}

function renderScheduleSection() {
  const draft = state.cronDraft || {};
  return `
    <div class="form-section schedule-section" id="settings-schedule">
      <div>
        <h3>${t('settings.scheduleTitle')}</h3>
        <p>${t('settings.scheduleDescription')}</p>
      </div>
      <div class="schedule-settings">
        <div class="schedule-add">
          <div class="settings-grid">
            <label>
              <span>${t('settings.cronName')}</span>
              <input data-cron-field="name" value="${escapeAttr(draft.name || '')}" placeholder="nightly scan" />
            </label>
            <label>
              <span>${t('settings.cronSchedule')}</span>
              <input data-cron-field="schedule" value="${escapeAttr(draft.schedule || '')}" placeholder="0 9 * * 1-5" />
            </label>
            <label class="span-2">
              <span>${t('settings.cronCommand')}</span>
              <input data-cron-field="command" value="${escapeAttr(draft.command || '')}" placeholder="go test ./..." />
            </label>
            <label class="span-2">
              <span>${t('settings.cronAgentPrompt')}</span>
              <textarea data-cron-field="agentPrompt" rows="3" placeholder="/analysis review new findings">${escapeHtml(draft.agentPrompt || '')}</textarea>
            </label>
          </div>
          <button class="ghost-button" type="button" id="add-cron-task" ${state.cronBusy ? 'disabled' : ''}>${state.cronBusy ? iconSpinner() : iconPlus()} ${t('settings.cronAdd')}</button>
        </div>
        <div class="cron-task-list">
          ${renderCronTasks()}
        </div>
      </div>
    </div>
  `;
}

function renderCronTasks() {
  const tasks = Array.isArray(state.cronTasks) ? state.cronTasks : [];
  if (!tasks.length) {
    return `<p class="tool-empty">${t('cron.empty')}</p>`;
  }
  return tasks.map((task) => {
    const title = task.name || task.command || task.agentPrompt || task.schedule || 'Scheduled task';
    const kind = task.agentPrompt ? t('cron.agentTask') : t('cron.commandTask');
    const action = task.agentPrompt || task.command || '';
    const lastRun = task.lastRunUnix ? tf('cron.lastRun', formatAbsoluteTime(task.lastRunUnix * 1000)) : t('cron.neverRun');
    const status = task.lastError ? tf('cron.error', task.lastError) : lastRun;
    return `
      <article class="tool-repo cron-task ${task.enabled === false ? '' : 'enabled'} ${task.lastError ? 'has-error' : ''}">
        <div class="tool-repo-icon">${iconCalendar()}</div>
        <div class="tool-repo-main">
          <div class="tool-repo-title">
            <strong>${escapeHtml(title)}</strong>
            <em>${escapeHtml(kind)}</em>
          </div>
          <span>${escapeHtml(task.schedule || '')}</span>
          <small class="tool-repo-status ${task.lastError ? 'error' : task.enabled === false ? '' : 'complete'}">
            ${task.lastError || task.enabled !== false ? '<i aria-hidden="true"></i>' : ''}
            <span>${escapeHtml(status)}${action ? ` · ${escapeHtml(action)}` : ''}</span>
          </small>
        </div>
        <div class="tool-repo-actions">
          <button class="history-action" type="button" data-cron-delete="${escapeAttr(task.id)}" title="${escapeAttr(t('cron.delete'))}" ${state.cronBusy ? 'disabled' : ''}>${iconTrash()}</button>
        </div>
      </article>
    `;
  }).join('');
}

function renderToolSection() {
  return `
    <div class="form-section tool-section" id="settings-tool">
      <div>
        <h3>${t('settings.toolsTitle')}</h3>
        <p>${t('settings.toolsDescription')}</p>
      </div>
      <div class="tool-settings">
        <div class="tool-add-row">
          <label>
            <span>${t('settings.toolName')}</span>
            <input name="toolName" value="${escapeAttr(state.toolRepositoryDraft.name)}" placeholder="nuclei" />
          </label>
          <label>
            <span>${t('settings.toolRepository')}</span>
            <input name="toolRepository" value="${escapeAttr(state.toolRepositoryDraft.repository)}" placeholder="https://github.com/projectdiscovery/nuclei.git" />
          </label>
          <button class="ghost-button" type="button" id="add-tool-repo">${iconPlus()} ${t('settings.addTool')}</button>
        </div>
        <div class="tool-repo-list">
          ${renderToolRepositories()}
        </div>
      </div>
    </div>
  `;
}

function renderMCPSettings() {
  const draft = state.mcpServerDraft;
  const transport = draft.transport || 'stdio';
  const isStdio = transport === 'stdio';
  return `
    <section class="settings-panel mcp-panel">
      <div class="form-section" id="settings-mcp">
        <div>
          <h3>${t('settings.mcpTitle')}</h3>
          <p>${t('settings.mcpDescription')}</p>
        </div>
        <div class="mcp-add" id="mcp-add-form">
          <div class="settings-grid">
            <label>
              <span>${t('settings.mcpServerName')}</span>
              <input data-mcp-field="name" value="${escapeAttr(draft.name)}" placeholder="filesystem" />
            </label>
            <label>
              <span>${t('settings.mcpTransport')}</span>
              <select data-mcp-field="transport">
                <option value="stdio" ${transport === 'stdio' ? 'selected' : ''}>${t('settings.mcpTransportStdio')}</option>
                <option value="http" ${transport === 'http' ? 'selected' : ''}>${t('settings.mcpTransportHttp')}</option>
                <option value="sse" ${transport === 'sse' ? 'selected' : ''}>${t('settings.mcpTransportSse')}</option>
              </select>
            </label>
            <label>
              <span>${t('settings.mcpScope')}</span>
              <select data-mcp-field="scope">
                <option value="user" ${draft.scope !== 'project' ? 'selected' : ''}>${t('settings.mcpScopeUser')}</option>
                <option value="project" ${draft.scope === 'project' ? 'selected' : ''}>${t('settings.mcpScopeProject')}</option>
              </select>
            </label>
            ${isStdio ? `
            <label class="span-2">
              <span>${t('settings.mcpCommand')}</span>
              <input data-mcp-field="command" value="${escapeAttr(draft.command)}" placeholder="npx" />
            </label>
            <label class="span-2">
              <span>${t('settings.mcpArgs')}</span>
              <input data-mcp-field="args" value="${escapeAttr(draft.args)}" placeholder="-y @modelcontextprotocol/server-filesystem /path" />
            </label>
            <label class="span-2">
              <span>${t('settings.mcpEnv')}</span>
              <textarea data-mcp-field="env" rows="2" placeholder="API_KEY=xxxx">${escapeHtml(draft.env)}</textarea>
            </label>
            ` : `
            <label class="span-2">
              <span>${t('settings.mcpUrl')}</span>
              <input data-mcp-field="url" value="${escapeAttr(draft.url)}" placeholder="https://example.com/mcp" />
            </label>
            <label class="span-2">
              <span>${t('settings.mcpHeaders')}</span>
              <textarea data-mcp-field="headers" rows="2" placeholder="Authorization: Bearer xxxx">${escapeHtml(draft.headers)}</textarea>
            </label>
            `}
          </div>
          <div class="mcp-add-actions">
            <button class="ghost-button" type="button" id="mcp-add" ${state.mcpBusy ? 'disabled' : ''}>${state.mcpBusy ? iconSpinner() : iconPlus()} ${t('settings.mcpAdd')}</button>
            <button class="history-action" type="button" id="mcp-refresh" title="${escapeAttr(t('settings.mcpRefresh'))}" ${state.mcpBusy ? 'disabled' : ''}>${iconReset()}</button>
          </div>
        </div>
        <div class="mcp-server-list">
          ${renderMCPServers()}
        </div>
        <footer class="settings-actions">
          <p id="settings-status" aria-live="polite">${escapeHtml(state.status || '')}</p>
        </footer>
      </div>
    </section>
  `;
}

function renderMCPServers() {
  const servers = Array.isArray(state.mcpServers) ? state.mcpServers : [];
  if (!servers.length) {
    return `<p class="tool-empty">${t('mcp.empty')}</p>`;
  }
  return servers.map((server) => {
    const status = mcpStatusInfo(server.status);
    const endpoint = server.transport === 'stdio'
      ? server.command || ''
      : server.url || '';
    return `
      <article class="tool-repo mcp-server ${status.cls}">
        <div class="tool-repo-icon">${iconServer()}</div>
        <div class="tool-repo-main">
          <div class="tool-repo-title">
            <strong>${escapeHtml(server.name || 'MCP server')}</strong>
            <em>${escapeHtml((server.transport || '').toUpperCase())}</em>
          </div>
          <span>${escapeHtml(endpoint)}</span>
          <small class="tool-repo-status ${status.cls}">
            <i aria-hidden="true"></i>
            <span>${escapeHtml(status.label)} · ${escapeHtml(tf('mcp.toolCount', Number(server.toolCount || 0)))}${server.error ? ` · ${escapeHtml(server.error)}` : ''}</span>
          </small>
        </div>
        <div class="tool-repo-actions">
          <button class="history-action" type="button" data-mcp-reconnect="${escapeAttr(server.name)}" title="${escapeAttr(t('mcp.reconnect'))}" ${state.mcpBusy ? 'disabled' : ''}>${iconReset()}</button>
          <button class="history-action" type="button" data-mcp-remove="${escapeAttr(server.name)}" title="${escapeAttr(t('mcp.remove'))}" ${state.mcpBusy ? 'disabled' : ''}>${iconTrash()}</button>
        </div>
      </article>
    `;
  }).join('');
}

function mcpStatusInfo(status) {
  switch (status) {
    case 'connected':
      return { cls: 'complete', label: t('mcp.statusConnected') };
    case 'failed':
      return { cls: 'error', label: t('mcp.statusFailed') };
    case 'needs-auth':
      return { cls: 'error', label: t('mcp.statusNeedsAuth') };
    case 'disabled':
      return { cls: '', label: t('mcp.statusDisabled') };
    default:
      return { cls: 'running', label: t('mcp.statusPending') };
  }
}

function renderPermissionModeCard(value, title, detail, icon) {
  const active = state.settings.permissionMode === value;
  return `
    <label class="permission-mode-card ${active ? 'active' : ''}" data-permission-mode-card="${escapeAttr(value)}" tabindex="0" role="radio" aria-checked="${active ? 'true' : 'false'}">
      <input type="radio" name="permissionMode" value="${escapeAttr(value)}" ${active ? 'checked' : ''} />
      <span class="permission-mode-icon">${icon}</span>
      <span class="permission-mode-copy">
        <strong>${escapeHtml(title)}</strong>
        <small>${escapeHtml(detail)}</small>
      </span>
      <span class="permission-mode-check">${active ? iconCheck() : ''}</span>
    </label>
  `;
}

function renderToolRepositories() {
  const repos = Array.isArray(state.settings.toolRepositories) ? state.settings.toolRepositories : [];
  if (!repos.length) {
    return `<p class="tool-empty">${t('tools.empty')}</p>`;
  }
  return repos.map((repo) => {
    const operation = state.toolRepositoryOperations[repo.id] || {};
    const isWorking = operation.running === true;
    const operationState = isWorking ? 'running' : operation.error || repo.error ? 'error' : operation.phase === 'complete' ? 'complete' : '';
    const statusText = toolRepositoryStatus(repo, operation);
    return `
    <article class="tool-repo ${repo.enabled ? 'enabled' : ''} ${isWorking ? 'is-working' : ''}">
      <div class="tool-repo-icon">
        ${repo.iconData ? `<img src="${escapeAttr(repo.iconData)}" alt="" />` : defaultToolIcon(repo.name)}
      </div>
      <div class="tool-repo-main">
        <div class="tool-repo-title">
          <strong>${escapeHtml(repo.name || repo.repository || 'Security tool')}</strong>
          ${repo.builtIn ? '<em>Built-in</em>' : ''}
        </div>
        <span>${escapeHtml(repo.description || repo.repository || '')}</span>
        <small class="tool-repo-status ${operationState}">
          ${operationState ? '<i aria-hidden="true"></i>' : ''}
          <span>${escapeHtml(statusText)}</span>
        </small>
      </div>
      <div class="tool-repo-actions">
        <label class="switch ${isWorking ? 'disabled' : ''}" title="${escapeAttr(repo.enabled ? t('tools.disable') : t('tools.enable'))}">
          <input type="checkbox" data-tool-toggle="${escapeAttr(repo.id)}" ${repo.enabled ? 'checked' : ''} ${isWorking ? 'disabled' : ''} />
          <span></span>
        </label>
        <button class="history-action" type="button" data-tool-refresh="${escapeAttr(repo.id)}" title="${escapeAttr(t('tools.refresh'))}" ${isWorking ? 'disabled' : ''}>${isWorking ? iconSpinner() : iconReset()}</button>
        <button class="history-action" type="button" data-tool-remove="${escapeAttr(repo.id)}" title="${escapeAttr(t('tools.remove'))}" ${isWorking ? 'disabled' : ''}>${iconTrash()}</button>
      </div>
    </article>
  `;
  }).join('');
}

function toolRepositoryStatus(repo, operation = {}) {
  const category = repo.category || 'Security tool';
  const path = repo.localPath ? ` · ${shortPath(repo.localPath)}` : '';
  let status = repo.installed ? t('tools.installed') : t('tools.pendingInstall');
  if (repo.error) {
    status = tf('tools.error', repo.error);
  }
  if (operation.message) {
    status = operation.message;
  } else if (operation.error) {
    status = tf('tools.error', operation.error);
  }
  return `${category} · ${status}${path}`;
}

function toolRepositoryStillRunning(repo) {
  return !!repo && repo.enabled !== false && !repo.installed && !repo.error;
}

function setToolRepositoryOperation(id, operation) {
  if (!id) return;
  state.toolRepositoryOperations[id] = {
    ...(state.toolRepositoryOperations[id] || {}),
    ...operation,
  };
}

function updateToolRepositoryState(id, updates) {
  if (!id) return;
  state.settings.toolRepositories = (state.settings.toolRepositories || []).map((repo) => (
    repo.id === id ? { ...repo, ...updates } : repo
  ));
}

function upsertToolRepositoryState(repo) {
  if (!repo?.id) return;
  const repos = [...(state.settings.toolRepositories || [])];
  const index = repos.findIndex((item) => item.id === repo.id);
  if (index >= 0) {
    repos[index] = { ...repos[index], ...repo };
  } else {
    repos.push(repo);
  }
  state.settings.toolRepositories = repos;
}

function renderPermissionDialog() {
  const request = state.permissionRequests[0];
  if (!request) return '';
  const toolName = request.toolName || 'Tool';
  const canPersistRule = request.persistable !== false && request.toolName !== 'ExitPlanMode';
  return `
    <div class="permission-backdrop" role="presentation">
      <section class="permission-dialog" role="dialog" aria-modal="true" aria-label="${escapeAttr(t('permission.dialogLabel'))}">
        <div class="permission-dialog-head">
          <div>
            <span class="eyebrow">${escapeHtml(request.riskLevel || 'RISK')}</span>
            <h3>${escapeHtml(tf('permission.title', toolName))}</h3>
          </div>
          <span class="risk-pill ${riskClass(request.riskLevel)}">${escapeHtml(riskLabel(request.riskLevel))}</span>
        </div>
        <p>${escapeHtml(request.message || request.riskReason || t('permission.message'))}</p>
        <pre>${escapeHtml(prettyJSON(request.toolInput || ''))}</pre>
        <label class="permission-feedback">
          <span>${t('permission.feedback')}</span>
          <textarea id="permission-feedback" rows="3" placeholder="${escapeAttr(t('permission.feedbackPlaceholder'))}"></textarea>
        </label>
        <div class="permission-dialog-actions">
          <button class="ghost-button" type="button" data-permission-decision="allow" data-permission-scope="once" ${state.permissionBusy ? 'disabled' : ''}>${t('permission.allow')}</button>
          ${canPersistRule ? `<button class="send-button" type="button" data-permission-decision="allow" data-permission-scope="project" ${state.permissionBusy ? 'disabled' : ''}>${t('permission.allowProject')}</button>` : ''}
          <button class="danger-button" type="button" data-permission-decision="deny" data-permission-scope="once" data-permission-feedback="true" ${state.permissionBusy ? 'disabled' : ''}>${t('permission.denyWithFeedback')}</button>
        </div>
      </section>
    </div>
  `;
}

function sandboxModeOption(value, label) {
  return `<option value="${escapeAttr(value)}" ${state.settings.sandboxMode === value ? 'selected' : ''}>${escapeHtml(label)}</option>`;
}

function bindShellEvents() {
  document.querySelectorAll('[data-tab]').forEach((button) => {
    button.addEventListener('click', () => {
      state.activeTab = button.dataset.tab;
      render();
    });
  });

  document.querySelectorAll('[data-settings-page]').forEach((button) => {
    button.addEventListener('click', () => {
      const page = button.dataset.settingsPage;
      if (state.settingsPage === page) return;
      state.settingsPage = page;
      render();
      if (page === 'mcp') {
        loadMCPServers();
      } else if (page === 'schedule') {
        loadCronTasks();
      } else if (page === 'usage') {
        refreshTokenUsage().then(() => scheduleRender());
      }
    });
  });

  document.querySelector('#refresh-history')?.addEventListener('click', async () => {
    await refreshSessions();
    render();
  });

  document.querySelector('#new-session')?.addEventListener('click', startEmptyConversation);

  document.querySelectorAll('[data-open-session]').forEach((button) => {
    button.addEventListener('click', async () => {
      const session = await backend.OpenSession(button.dataset.openSession);
      state.activeTab = 'chat';
      state.activeSessionId = session.id || '';
      state.messages = normalizeSessionMessages(session.messages || []);
      if (session.id && session.usage) {
        state.sessionUsageById = { ...state.sessionUsageById, [session.id]: normalizedUsage(session.usage) };
      }
      state.memoryCompaction = null;
      state.activeAgentToolUseId = '';
      state.agentPanelOpen = false;
      state.evidencePanelOpen = false;
      state.composerRerun = null;
      await loadEvidence(session.id || '', true, { silent: true });
      await refreshSessions();
      render({ stickToBottom: true });
    });
  });

  document.querySelectorAll('[data-delete-session]').forEach((button) => {
    button.addEventListener('click', async (event) => {
      event.stopPropagation();
      const id = button.dataset.deleteSession;
      if (state.runningSessions[id]) {
        await backend.StopSession?.(id);
        setSessionRunning(id, false);
        setStreamingMessageForSession(id, '');
      }
      await backend.DeleteSession(id);
      clearEvidenceUnseen(id);
      if (state.activeSessionId === id) {
        state.activeSessionId = '';
        state.messages = [];
        state.memoryCompaction = null;
        state.activeAgentToolUseId = '';
        state.agentPanelOpen = false;
        state.evidence = [];
        state.evidenceLoadedForSession = '';
        state.evidencePanelOpen = false;
        state.composerRerun = null;
        setQueuedTurnsForSession(id, []);
      }
      const nextUsage = { ...state.sessionUsageById };
      delete nextUsage[id];
      state.sessionUsageById = nextUsage;
      await refreshSessions();
      await refreshTokenUsage();
      render({ stickToBottom: true });
    });
  });

  document.querySelectorAll('[data-permission-decision]').forEach((button) => {
    button.addEventListener('click', async () => {
      const request = state.permissionRequests[0];
      if (!request || state.permissionBusy) return;
      state.permissionBusy = true;
      render();
      try {
        const feedbackEl = document.querySelector('#permission-feedback');
        await backend.RespondPermission?.({
          requestId: request.id,
          decision: button.dataset.permissionDecision,
          scope: button.dataset.permissionScope || 'once',
          feedback: button.dataset.permissionFeedback ? String(feedbackEl?.value || '').trim() : '',
        });
      } catch (error) {
        state.status = error?.message || String(error);
      } finally {
        state.permissionRequests = state.permissionRequests.filter((item) => item.id !== request.id);
        state.permissionBusy = false;
        render();
      }
    });
  });
}

function bindChatEvents() {
  document.querySelector('#new-chat')?.addEventListener('click', startEmptyConversation);
  document.querySelector('#reset-chat')?.addEventListener('click', startEmptyConversation);
  document.querySelector('#toggle-evidence-panel')?.addEventListener('click', async () => {
    state.evidencePanelOpen = !state.evidencePanelOpen;
    if (state.evidencePanelOpen) {
      state.agentPanelOpen = false;
      setEvidenceUnseenCount(state.activeSessionId, 0);
      await loadEvidence(state.activeSessionId, true, { silent: true });
    }
    render();
  });
  document.querySelector('#close-evidence-panel')?.addEventListener('click', () => {
    state.evidencePanelOpen = false;
    render();
  });
  document.querySelector('#export-evidence')?.addEventListener('click', async () => {
    try {
      const json = await backend.ExportEvidence?.(state.activeSessionId);
      const items = json ? JSON.parse(json) : [];
      if (!Array.isArray(items) || items.length === 0) {
        state.status = t('settings.evidenceExportEmpty');
        render();
        return;
      }
      await copyTextToClipboard(json);
      state.status = t('settings.evidenceExported');
    } catch (error) {
      state.status = error?.message || String(error);
    }
    render();
  });
  document.querySelectorAll('[data-delete-evidence]').forEach((button) => {
    button.addEventListener('click', async (event) => {
      event.stopPropagation();
      const id = button.getAttribute('data-delete-evidence');
      if (!id) return;
      try {
        await backend.DeleteEvidence?.(state.activeSessionId, id);
      } catch (error) {
        state.status = error?.message || String(error);
        render();
        return;
      }
      state.evidence = (Array.isArray(state.evidence) ? state.evidence : []).filter((item) => String(item.id) !== String(id));
      seenEvidenceKeys.delete(String(id));
      render();
    });
  });

  document.querySelector('#stop-stream')?.addEventListener('click', async () => {
    if (!state.activeSessionId) return;
    const sessionId = state.activeSessionId;
    await backend.StopSession?.(state.activeSessionId);
    setSessionRunning(state.activeSessionId, false);
    setStreamingMessageForSession(state.activeSessionId, '');
    setQueuedTurnsForSession(sessionId, []);
    state.permissionRequests = state.permissionRequests.filter((item) => item.sessionId && item.sessionId !== sessionId);
    render();
  });

  document.querySelector('#composer')?.addEventListener('submit', async (event) => {
    event.preventDefault();
    await sendPrompt();
  });

  bindComposerModeEvents();
  bindAttachmentEvents();

  const promptEl = document.querySelector('#prompt');
  promptEl?.addEventListener('compositionstart', () => {
    state.composerComposing = true;
  });
  promptEl?.addEventListener('compositionend', (event) => {
    state.composerComposing = false;
    state.composerCompositionEndAt = Date.now();
    state.composerText = event.target.value;
    updateCommandState();
    updateComposerAssist();
  });
  promptEl?.addEventListener('blur', () => {
    state.composerComposing = false;
  });
  promptEl?.addEventListener('input', (event) => {
    state.composerText = event.target.value;
    updateCommandState();
    updateComposerAssist();
  });

  promptEl?.addEventListener('keydown', async (event) => {
    if (isComposingInput(event)) {
      return;
    }
    if (handleCommandKeydown(event)) {
      return;
    }
    if (event.key === 'Enter' && !event.shiftKey) {
      event.preventDefault();
      await sendPrompt();
    }
  });

  document.querySelectorAll('[data-command]').forEach((button) => {
    button.addEventListener('mousedown', (event) => {
      event.preventDefault();
    });
    button.addEventListener('click', () => {
      applySlashCommand(button.dataset.command || '');
    });
  });

  document.querySelectorAll('[data-sample]').forEach((button) => {
    button.addEventListener('click', () => {
      const promptEl = document.querySelector('#prompt');
      if (!promptEl) return;
      promptEl.value = button.dataset.sample || '';
      state.composerText = promptEl.value;
      state.composerRerun = null;
      updateCommandState();
      updateComposerAssist();
      promptEl.focus();
    });
  });

  document.querySelectorAll('[data-reuse-prompt]').forEach((bubble) => {
    const reuse = () => reusePromptText(
      bubble.dataset.reusePrompt || '',
      bubble.dataset.rerunMessageId || '',
      bubble.dataset.rerunSessionId || state.activeSessionId || '',
    );
    bubble.addEventListener('click', reuse);
    bubble.addEventListener('keydown', (event) => {
      if (event.key !== 'Enter' && event.key !== ' ') return;
      event.preventDefault();
      reuse();
    });
  });

  document.querySelectorAll('[data-agent-tool]').forEach((button) => {
    button.addEventListener('click', () => {
      state.activeAgentToolUseId = button.dataset.agentTool || '';
      state.agentPanelOpen = true;
      render();
    });
  });

  document.querySelectorAll('[data-open-artifact]').forEach((button) => {
    button.addEventListener('click', async () => {
      await expandMessageArtifact(button.dataset.artifactSession || state.activeSessionId || '', button.dataset.openArtifact || '');
    });
  });

  document.querySelectorAll('[data-toggle-tool]').forEach((button) => {
    button.addEventListener('click', () => {
      const id = button.getAttribute('data-toggle-tool') || '';
      if (!id) return;
      // Preserve the error-open-by-default behaviour on first toggle by reading
      // the current visual state from the row rather than assuming collapsed.
      const line = button.closest('.tool-line');
      const currentlyExpanded = Object.prototype.hasOwnProperty.call(state.expandedTools, id)
        ? !!state.expandedTools[id]
        : !!line?.classList.contains('status-error');
      state.expandedTools[id] = !currentlyExpanded;
      // Do not stick to bottom: expanding an earlier tool must not jump the view.
      render();
    });
  });

  document.querySelector('#close-agent-panel')?.addEventListener('click', () => {
    state.agentPanelOpen = false;
    render();
  });
}

async function expandMessageArtifact(sessionId, artifactId) {
  if (!sessionId || !artifactId || !backend.OpenMessageArtifact) return;
  const key = `${sessionId}:${artifactId}`;
  if (state.expandedArtifacts[key]) return;
  state.expandedArtifacts[key] = { content: t('chat.expandToolOutput') };
  render();
  try {
    state.expandedArtifacts[key] = await backend.OpenMessageArtifact(sessionId, artifactId);
  } catch (error) {
    state.expandedArtifacts[key] = { content: error?.message || String(error) };
  }
  render({ stickToBottom: true });
}

function bindComposerModeEvents() {
  document.querySelector('#toggle-plan-mode')?.addEventListener('click', togglePlanMode);
  document.querySelector('#toggle-goal-editor')?.addEventListener('click', () => {
    state.goalEditing = !state.goalEditing;
    state.goalDraft = state.goalState?.text || state.goalDraft || '';
    render();
    document.querySelector('#goal-input')?.focus();
  });
  const goalInput = document.querySelector('#goal-input');
  goalInput?.addEventListener('input', (event) => {
    state.goalDraft = event.target.value || '';
  });
  goalInput?.addEventListener('keydown', async (event) => {
    if (event.key === 'Enter') {
      event.preventDefault();
      await setGoalFromDraft();
    }
    if (event.key === 'Escape') {
      event.preventDefault();
      state.goalEditing = false;
      render();
    }
  });
  document.querySelector('#set-goal')?.addEventListener('click', setGoalFromDraft);
  document.querySelector('#clear-goal')?.addEventListener('click', clearGoal);
}

async function togglePlanMode() {
  if (state.planModeBusy) return;
  state.planModeBusy = true;
  render();
  try {
    const next = await backend.SetPlanModeEnabled?.(!state.planModeActive);
    state.planModeActive = next?.active === true;
    state.status = state.planModeActive ? t('status.planModeEnabled') : t('status.planModeDisabled');
  } catch (error) {
    state.status = error?.message || String(error);
  }
  state.planModeBusy = false;
  render();
}

async function setGoalFromDraft() {
  const input = document.querySelector('#goal-input');
  const text = String(input?.value || state.goalDraft || '').trim();
  if (!text || state.goalBusy) return;
  state.goalBusy = true;
  state.goalDraft = text;
  render();
  try {
    const next = await backend.SetGoal?.({ text, mode: 'agent' });
    state.goalState = normalizeGoalState(next);
    state.goalDraft = state.goalState.text || text;
    state.goalEditing = false;
    state.status = t('status.goalSet');
  } catch (error) {
    state.status = error?.message || String(error);
  }
  state.goalBusy = false;
  render();
}

async function clearGoal() {
  if (state.goalBusy) return;
  state.goalBusy = true;
  render();
  try {
    const next = await backend.ClearGoal?.();
    state.goalState = normalizeGoalState(next);
    state.goalDraft = '';
    state.goalEditing = false;
    state.status = t('status.goalCleared');
  } catch (error) {
    state.status = error?.message || String(error);
  }
  state.goalBusy = false;
  render();
}

function bindAttachmentEvents() {
  const composer = document.querySelector('#composer');
  const input = document.querySelector('#file-input');

  document.querySelector('#attach-files')?.addEventListener('click', async () => {
    if (backend.PickAttachmentFiles) {
      try {
        addAttachments(await backend.PickAttachmentFiles());
      } catch (error) {
        state.status = error?.message || String(error);
        render();
      }
      return;
    }
    input?.click();
  });

  input?.addEventListener('change', async (event) => {
    const files = Array.from(event.target.files || []);
    addAttachments(files.map(fileToAttachment));
    event.target.value = '';
  });

  document.querySelectorAll('[data-remove-attachment]').forEach((button) => {
    button.addEventListener('click', () => {
      state.attachments = state.attachments.filter((item) => item.id !== button.dataset.removeAttachment);
      render();
    });
  });

  if (!composer) return;
  ['dragenter', 'dragover'].forEach((type) => {
    composer.addEventListener(type, (event) => {
      if (!hasDraggedFiles(event)) return;
      event.preventDefault();
      state.dragActive = true;
      composer.classList.add('drag-active');
    });
  });
  ['dragleave', 'drop'].forEach((type) => {
    composer.addEventListener(type, (event) => {
      if (!hasDraggedFiles(event)) return;
      state.dragActive = false;
      composer.classList.remove('drag-active');
    });
  });
  composer.addEventListener('drop', async (event) => {
    if (!hasDraggedFiles(event)) return;
    event.preventDefault();
    const files = Array.from(event.dataTransfer?.files || []);
    if (files.length && !backend.DescribeAttachmentPaths) {
      addAttachments(files.map(fileToAttachment));
    }
  });
}

async function addDroppedPaths(paths) {
  const cleanPaths = (paths || []).map((path) => String(path || '').trim()).filter(Boolean);
  if (!cleanPaths.length) return;
  if (backend.DescribeAttachmentPaths) {
    try {
      addAttachments(await backend.DescribeAttachmentPaths(cleanPaths));
      return;
    } catch (error) {
      state.status = error?.message || String(error);
    }
  }
  addAttachments(cleanPaths.map((path) => ({
    id: `path-${path}`,
    path,
    name: shortFileName(path),
    size: 0,
    mimeType: '',
  })));
}

function addAttachments(nextAttachments) {
  const merged = [...state.attachments];
  for (const attachment of nextAttachments || []) {
    const normalized = normalizeAttachment(attachment);
    const key = normalized.path || normalized.id;
    if (!key) continue;
    const existing = merged.findIndex((item) => (item.path || item.id) === key);
    if (existing >= 0) {
      merged[existing] = normalized;
    } else if (merged.length < maxComposerAttachments) {
      merged.push(normalized);
    }
  }
  state.attachments = merged;
  state.dragActive = false;
  render();
}

function normalizeAttachment(attachment) {
  const path = String(attachment?.path || '').trim();
  const name = String(attachment?.name || shortFileName(path) || 'file').trim();
  return {
    id: String(attachment?.id || path || `${name}-${Date.now()}-${Math.random()}`),
    path,
    name,
    mimeType: String(attachment?.mimeType || attachment?.type || '').trim(),
    size: Number(attachment?.size || 0),
    error: String(attachment?.error || '').trim(),
  };
}

function fileToAttachment(file) {
  return normalizeAttachment({
    id: `browser-file-${file.name}-${file.size}-${file.lastModified}`,
    path: '',
    name: file.name,
    mimeType: file.type,
    size: file.size,
    error: backend.PickAttachmentFiles ? '' : 'Preview only: desktop runtime is required for file contents',
  });
}

function hasDraggedFiles(event) {
  return Array.from(event.dataTransfer?.types || []).includes('Files');
}

async function startEmptyConversation() {
  const session = await backend.StartSession();
  state.messages = [];
  state.activeSessionId = session?.id || '';
  state.memoryCompaction = null;
  if (state.activeSessionId) {
    setQueuedTurnsForSession(state.activeSessionId, []);
  }
  state.composerText = '';
  state.attachments = [];
  state.dragActive = false;
  state.commandMenuOpen = false;
  state.commandIndex = 0;
  state.activeAgentToolUseId = '';
  state.agentPanelOpen = false;
  state.evidence = [];
  state.evidenceLoadedForSession = state.activeSessionId || '';
  state.evidencePanelOpen = false;
  state.activeTab = 'chat';
  state.composerRerun = null;
  await refreshSessions();
  render({ stickToBottom: true });
}

function reusePromptText(text, messageId = '', sessionId = '') {
  const prompt = String(text || '').trim();
  if (!prompt) return;
  const promptEl = document.querySelector('#prompt');
  if (!promptEl) return;
  state.composerText = prompt;
  const rerunMessageId = String(messageId || '').trim();
  state.composerRerun = rerunMessageId
    ? {
        messageId: rerunMessageId,
        sessionId: String(sessionId || state.activeSessionId || '').trim(),
      }
    : null;
  promptEl.value = prompt;
  updateCommandState();
  updateComposerAssist();
  promptEl.focus();
  const position = promptEl.value.length;
  promptEl.setSelectionRange(position, position);
}

async function sendPrompt() {
  const promptEl = document.querySelector('#prompt');
  if (!promptEl) return;
  const prompt = promptEl.value.trim();
  const attachments = state.attachments.filter((item) => !item.error);
  if (!prompt && !attachments.length) return;
  const submittedAttachments = attachments;
  const sessionId = state.activeSessionId || `session-${Date.now()}-${Math.random().toString(16).slice(2)}`;
  const alreadyRunning = !!state.runningSessions[sessionId];
  const pendingRerun = !alreadyRunning
    && state.composerRerun
    && state.composerRerun.sessionId === sessionId
    && state.composerRerun.messageId
    ? state.composerRerun
    : null;
  const rerunIndex = pendingRerun
    ? state.messages.findIndex((item) => item.id === pendingRerun.messageId && item.role === 'user')
    : -1;
  const rerunDraft = rerunIndex >= 0 ? pendingRerun : null;
  const previousMessages = rerunDraft ? state.messages.slice() : null;

  state.activeSessionId = sessionId;
  if (state.evidenceLoadedForSession !== sessionId) {
    state.evidence = [];
    state.evidenceLoadedForSession = '';
  }
  if (rerunDraft) {
    state.messages = state.messages.slice(0, rerunIndex);
    state.evidence = [];
    state.evidenceLoadedForSession = '';
    setEvidenceUnseenCount(sessionId, 0);
  }
  setSessionRunning(sessionId, true);
  if (!alreadyRunning) {
    setStreamingMessageForSession(sessionId, '');
  }
  state.commandMenuOpen = false;
  state.commandIndex = 0;
  state.composerText = '';
  state.composerRerun = null;
  state.attachments = [];
  state.dragActive = false;
  promptEl.value = '';
  render({ stickToBottom: true });
  try {
    const request = {
      sessionId,
      prompt,
      attachments,
    };
    if (rerunDraft) {
      request.rerunFromMessageId = rerunDraft.messageId;
    }
    const response = await backend.SubmitSessionTurn(request);
    if (response?.sessionId && response.sessionId !== state.activeSessionId) {
      setSessionRunning(sessionId, false);
      setStreamingMessageForSession(sessionId, '');
      state.activeSessionId = response.sessionId;
      setSessionRunning(response.sessionId, true);
    }
    if (response?.queued) {
      addQueuedTurn(response.sessionId || sessionId, {
        turnId: response.turnId,
        prompt,
        attachments: submittedAttachments,
        timestamp: Date.now(),
      });
      render({ stickToBottom: true });
    }
  } catch (error) {
    if (!alreadyRunning) {
      setSessionRunning(sessionId, false);
      setStreamingMessageForSession(sessionId, '');
    }
    if (previousMessages) {
      state.messages = previousMessages;
      state.composerRerun = rerunDraft;
      state.composerText = prompt;
      promptEl.value = prompt;
    }
    state.attachments = submittedAttachments;
    state.messages.push({
      type: 'error',
      role: 'system',
      content: error?.message || String(error),
      timestamp: Date.now(),
    });
    render({ stickToBottom: true });
  }
}

function bindSettingsEvents() {
  document.querySelector('#settings-form')?.addEventListener('submit', async (event) => {
    event.preventDefault();
    scheduleSettingsAutoSave(0);
  });

  document.querySelector('#settings-form')?.addEventListener('input', (event) => {
    if (isToolRepositoryDraftField(event.target)) {
      updateToolRepositoryDraft(event.target);
      return;
    }
    scheduleSettingsAutoSave(700);
  });

  document.querySelector('#settings-form')?.addEventListener('change', (event) => {
    if (isToolRepositoryDraftField(event.target)) {
      updateToolRepositoryDraft(event.target);
      return;
    }
    scheduleSettingsAutoSave(0);
  });

  document.querySelectorAll('[data-permission-mode-card]').forEach((card) => {
    const activate = () => {
      applyPermissionModeSelection(card.dataset.permissionModeCard);
      scheduleSettingsAutoSave(0);
    };
    card.addEventListener('click', activate);
    card.addEventListener('keydown', (event) => {
      if (event.key !== 'Enter' && event.key !== ' ') return;
      event.preventDefault();
      activate();
    });
  });

  document.querySelector('select[name="maxTurnsMode"]')?.addEventListener('change', (event) => {
    const label = document.querySelector('[data-max-turns-label]');
    if (label) {
      label.textContent = event.target.value === 'fixed' ? t('settings.turnsFixedLabel') : t('settings.turnsAutoLabel');
    }
    scheduleSettingsAutoSave(0);
  });

  document.querySelectorAll('select[name="memory.vectorBackend"], select[name="memory.embeddingProvider"], select[name="memory.summarizerProvider"], select[name="memory.rerankProvider"], input[name="memory.rerankEnabled"]').forEach((field) => {
    field.addEventListener('change', () => {
      state.settings = normalizeSettings(readSettingsForm());
      scheduleSettingsAutoSave(0);
      render();
    });
  });

  document.querySelector('#test-connection')?.addEventListener('click', async () => {
    state.status = t('status.probing');
    render();
    try {
      const result = await backend.TestConnection(readSettingsForm());
      state.status = tf('status.probeOk', result);
    } catch (error) {
      state.status = error?.message || String(error);
    }
    render();
  });

  document.querySelector('#add-tool-repo')?.addEventListener('click', async () => {
    syncToolRepositoryDraftFromForm();
    const payload = {
      name: state.toolRepositoryDraft.name.trim(),
      repository: state.toolRepositoryDraft.repository.trim(),
    };
    if (!payload.repository) {
      state.status = t('status.missingToolRepo');
      render();
      return;
    }
    const submittedDraft = { ...state.toolRepositoryDraft };
    state.status = t('status.downloadingToolRepo');
    const pendingId = `pending-${Date.now()}`;
    state.toolRepositoryOperations[pendingId] = {
      running: true,
      phase: 'preparing',
      message: t('status.runningToolAgent'),
    };
    render();
    try {
      const repo = await backend.AddToolRepository?.(payload);
      delete state.toolRepositoryOperations[pendingId];
      upsertToolRepositoryState(repo);
      clearToolRepositoryDraftIfUnchanged(submittedDraft);
      const running = toolRepositoryStillRunning(repo);
      state.toolRepositoryOperations[repo.id] = {
        running,
        phase: repo.error ? 'error' : running ? 'preparing' : 'complete',
        message: repo.error ? tf('status.toolDownloadFailed', repo.error) : running ? t('status.runningToolAgent') : t('status.toolRepoAdded'),
        error: repo.error || '',
      };
      state.status = repo.error ? tf('status.toolRecordedDownloadFailed', repo.error) : running ? t('status.runningToolAgent') : t('status.toolRepoAdded');
    } catch (error) {
      delete state.toolRepositoryOperations[pendingId];
      state.status = error?.message || String(error);
    }
    render();
  });

  document.querySelectorAll('[data-tool-toggle]').forEach((input) => {
    input.addEventListener('change', async () => {
      const id = input.dataset.toolToggle;
      const enabled = input.checked;
      updateToolRepositoryState(id, { enabled });
      setToolRepositoryOperation(id, {
        running: true,
        phase: enabled ? 'prepare' : 'state',
        message: enabled ? t('status.preparingTool') : t('status.disablingTool'),
      });
      input.disabled = true;
      render();
      try {
        const repo = await backend.SetToolRepositoryEnabled?.(id, enabled);
        if (repo) {
          upsertToolRepositoryState(repo);
          const success = !repo.error;
          const running = enabled && toolRepositoryStillRunning(repo);
          setToolRepositoryOperation(repo.id, {
            running,
            phase: success ? running ? 'preparing' : 'complete' : 'error',
            message: success ? running ? t('status.runningToolAgent') : enabled ? t('status.toolEnabled') : t('status.toolDisabled') : tf('status.toolInstallFailed', repo.error),
            error: repo.error || '',
          });
          state.status = success ? running ? t('status.runningToolAgent') : enabled ? t('status.toolEnabledShort') : t('status.toolDisabledShort') : tf('status.toolInstallFailedShort', repo.error);
        } else {
          updateToolRepositoryState(id, { enabled });
          setToolRepositoryOperation(id, {
            running: false,
            phase: 'complete',
            message: enabled ? t('status.toolEnabled') : t('status.toolDisabled'),
          });
          state.status = enabled ? t('status.toolEnabledShort') : t('status.toolDisabledShort');
        }
      } catch (error) {
        updateToolRepositoryState(id, { enabled: !enabled });
        setToolRepositoryOperation(id, {
          running: false,
          phase: 'error',
          message: error?.message || String(error),
          error: error?.message || String(error),
        });
        state.status = error?.message || String(error);
      }
      render();
    });
  });

  document.querySelectorAll('[data-tool-refresh]').forEach((button) => {
    button.addEventListener('click', async () => {
      const id = button.dataset.toolRefresh;
      state.status = t('status.updatingToolRepo');
      setToolRepositoryOperation(id, {
        running: true,
        phase: 'preparing',
        message: t('status.updatingToolRepo'),
      });
      render();
      try {
        const repo = await backend.RefreshToolRepository?.(id);
        upsertToolRepositoryState(repo);
        const running = toolRepositoryStillRunning(repo);
        setToolRepositoryOperation(repo.id, {
          running,
          phase: repo.error ? 'error' : running ? 'preparing' : 'complete',
          message: repo.error ? tf('status.toolRepoUpdateFailed', repo.error) : running ? t('status.runningToolAgent') : t('status.toolRepoUpdated'),
          error: repo.error || '',
        });
        state.status = repo.error ? tf('status.updateFailed', repo.error) : running ? t('status.runningToolAgent') : t('status.toolRepoUpdated');
      } catch (error) {
        setToolRepositoryOperation(id, {
          running: false,
          phase: 'error',
          message: error?.message || String(error),
          error: error?.message || String(error),
        });
        state.status = error?.message || String(error);
      }
      render();
    });
  });

  document.querySelectorAll('[data-tool-remove]').forEach((button) => {
    button.addEventListener('click', async () => {
      try {
        const id = button.dataset.toolRemove;
        const repo = (state.settings.toolRepositories || []).find((item) => item.id === id);
        await backend.RemoveToolRepository?.(id);
        if (repo?.builtIn) {
          updateToolRepositoryState(id, { enabled: false, installed: false, error: '' });
        } else {
          state.settings.toolRepositories = (state.settings.toolRepositories || []).filter((item) => item.id !== id);
        }
        delete state.toolRepositoryOperations[id];
        state.status = t('status.toolRepoRemoved');
      } catch (error) {
        state.status = error?.message || String(error);
      }
      render();
    });
  });

  bindMemoryEvents();
  bindCronEvents();
  bindMCPEvents();
}

function bindMemoryEvents() {
  if (state.settingsPage !== 'memory') return;
  if (!state.memoryLoaded && !state.memoryLoading) {
    loadMemoryPanelData();
  }

  document.querySelector('#test-memory-embedding')?.addEventListener('click', async () => {
    state.memoryBusy = true;
    state.status = t('status.testingMemory');
    render();
    try {
      state.memoryFeatureStatus = await backend.TestMemoryEmbedding?.(readSettingsForm());
      state.memoryLoaded = false;
      state.status = t('status.memoryProbeOk');
    } catch (error) {
      state.status = error?.message || String(error);
    }
    state.memoryBusy = false;
    render();
  });

  document.querySelector('#reindex-memories')?.addEventListener('click', async () => {
    state.memoryBusy = true;
    state.status = t('status.reindexingMemories');
    render();
    try {
      await backend.ReindexMemories?.();
      state.memoryLoaded = false;
      state.status = t('status.memoriesReindexed');
    } catch (error) {
      state.status = error?.message || String(error);
    }
    state.memoryBusy = false;
    render();
  });
}

async function loadMemoryPanelData() {
  state.memoryLoading = true;
  try {
    const [status, rules, audits] = await Promise.all([
      backend.GetMemoryFeatureStatus?.(),
      backend.GetHumanRules?.(),
      backend.ListMemoryAudits?.(),
    ]);
    state.memoryFeatureStatus = status || null;
    state.humanRules = rules || { files: [], text: '', tokenEstimate: 0 };
    state.memoryAudits = Array.isArray(audits) ? audits : [];
    state.memoryLoaded = true;
  } catch {
    state.memoryFeatureStatus = state.memoryFeatureStatus || null;
    state.humanRules = state.humanRules || { files: [], text: '', tokenEstimate: 0 };
    state.memoryAudits = Array.isArray(state.memoryAudits) ? state.memoryAudits : [];
    state.memoryLoaded = true;
  }
  state.memoryLoading = false;
  render();
}

async function loadMemoryFeatureStatus() {
  try {
    state.memoryFeatureStatus = await backend.GetMemoryFeatureStatus?.();
    state.memoryLoaded = true;
    render();
  } catch {
    state.memoryFeatureStatus = null;
  }
}

async function loadHumanRules() {
  try {
    state.humanRules = await backend.GetHumanRules?.();
    state.memoryLoaded = true;
    render();
  } catch {
    state.humanRules = null;
  }
}

async function loadMemoryAudits() {
  try {
    const audits = await backend.ListMemoryAudits?.();
    state.memoryAudits = Array.isArray(audits) ? audits : [];
    state.memoryLoaded = true;
    render();
  } catch {
    state.memoryAudits = [];
  }
}

async function loadEvidence(sessionId = state.activeSessionId, force = false, options = {}) {
  const id = String(sessionId || '').trim();
  if (!id) {
    state.evidence = [];
    state.evidenceLoadedForSession = '';
    if (!options.silent) render();
    return;
  }
  if (!force && state.evidenceLoadedForSession === id) {
    return;
  }
  try {
    const evidence = await backend.ListEvidence?.(id);
    state.evidence = Array.isArray(evidence) ? evidence : [];
    state.evidenceLoadedForSession = id;
    // A bulk restore is not a live arrival: mark these as already seen so they
    // do not replay the highlight animation.
    if (!options.markUnseen) {
      state.evidence.forEach((item) => {
        if (item && item.id) seenEvidenceKeys.add(String(item.id));
      });
    }
    if (!options.silent) render();
  } catch (error) {
    state.status = error?.message || String(error);
    if (!options.silent) render();
  }
}

function evidenceUnseenCount(sessionId = state.activeSessionId) {
  const id = String(sessionId || '').trim();
  if (!id) return 0;
  const count = Number(state.evidenceUnseenBySession?.[id] || 0);
  return Number.isFinite(count) && count > 0 ? Math.floor(count) : 0;
}

function setEvidenceUnseenCount(sessionId, count) {
  const id = String(sessionId || '').trim();
  if (!id) return;
  const normalized = Math.max(0, Math.floor(Number(count) || 0));
  if (normalized === 0) {
    clearEvidenceUnseen(id);
    return;
  }
  state.evidenceUnseenBySession[id] = normalized;
}

function clearEvidenceUnseen(sessionId) {
  const id = String(sessionId || '').trim();
  if (!id) return;
  delete state.evidenceUnseenBySession[id];
}

async function copyTextToClipboard(text) {
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(String(text || ''));
    return;
  }
  const area = document.createElement('textarea');
  area.value = String(text || '');
  area.style.position = 'fixed';
  area.style.opacity = '0';
  document.body.appendChild(area);
  area.select();
  document.execCommand('copy');
  area.remove();
}

function bindCronEvents() {
  if (state.settingsPage !== 'schedule') return;
  if (!state.cronLoaded) {
    loadCronTasks();
  }

  document.querySelectorAll('[data-cron-field]').forEach((field) => {
    field.addEventListener('input', () => {
      state.cronDraft = {
        ...state.cronDraft,
        [field.dataset.cronField]: field.value || '',
      };
    });
  });

  document.querySelector('#add-cron-task')?.addEventListener('click', addCronTask);

  document.querySelectorAll('[data-cron-delete]').forEach((button) => {
    button.addEventListener('click', async () => {
      const id = button.dataset.cronDelete;
      if (!id || state.cronBusy) return;
      state.cronBusy = true;
      render();
      try {
        await backend.DeleteCronTask?.(id);
        state.cronTasks = (state.cronTasks || []).filter((task) => task.id !== id);
        state.status = t('cron.deleted');
      } catch (error) {
        state.status = error?.message || String(error);
      }
      state.cronBusy = false;
      render();
    });
  });
}

async function addCronTask() {
  syncCronDraftFromFields();
  const payload = {
    name: String(state.cronDraft.name || '').trim(),
    schedule: String(state.cronDraft.schedule || '').trim(),
    command: String(state.cronDraft.command || '').trim(),
    agentPrompt: String(state.cronDraft.agentPrompt || '').trim(),
  };
  if (!payload.schedule) {
    state.status = t('cron.missingSchedule');
    render();
    return;
  }
  if (!payload.command && !payload.agentPrompt) {
    state.status = t('cron.missingAction');
    render();
    return;
  }
  state.cronBusy = true;
  state.status = t('cron.creating');
  render();
  try {
    const task = await backend.CreateCronTask?.(payload);
    if (task) {
      state.cronTasks = [...(state.cronTasks || []).filter((item) => item.id !== task.id), task];
    }
    state.cronDraft = { name: '', schedule: '', command: '', agentPrompt: '' };
    state.cronLoaded = true;
    state.status = t('cron.created');
  } catch (error) {
    state.status = tf('cron.createFailed', error?.message || String(error));
  }
  state.cronBusy = false;
  render();
}

function syncCronDraftFromFields() {
  document.querySelectorAll('[data-cron-field]').forEach((field) => {
    state.cronDraft = {
      ...state.cronDraft,
      [field.dataset.cronField]: field.value || '',
    };
  });
}

async function loadCronTasks(force = false) {
  if (state.cronBusy && !force) return;
  try {
    const tasks = await backend.ListCronTasks?.();
    state.cronTasks = Array.isArray(tasks) ? tasks : [];
    state.cronLoaded = true;
    render();
  } catch (error) {
    state.status = error?.message || String(error);
    render();
  }
}

function bindMCPEvents() {
  // Lazily load the server list the first time the MCP page is shown.
  if (state.settingsPage === 'mcp' && !state.mcpLoaded) {
    loadMCPServers();
  }

  document.querySelectorAll('[data-mcp-field]').forEach((field) => {
    const sync = () => {
      state.mcpServerDraft[field.dataset.mcpField] = field.value;
    };
    field.addEventListener('input', sync);
    // Transport switch changes which fields are shown, so re-render.
    if (field.dataset.mcpField === 'transport') {
      field.addEventListener('change', () => {
        sync();
        render();
      });
    }
  });

  document.querySelector('#mcp-refresh')?.addEventListener('click', () => {
    loadMCPServers(true);
  });

  document.querySelector('#mcp-add')?.addEventListener('click', addMCPServer);

  document.querySelectorAll('[data-mcp-reconnect]').forEach((button) => {
    button.addEventListener('click', async () => {
      const name = button.dataset.mcpReconnect;
      state.mcpBusy = true;
      state.status = t('mcp.reconnecting');
      render();
      try {
        const servers = await backend.ReconnectMCPServer?.(name);
        if (Array.isArray(servers)) state.mcpServers = servers;
        state.status = t('mcp.reconnected');
      } catch (error) {
        state.status = tf('mcp.reconnectFailed', error?.message || String(error));
      }
      state.mcpBusy = false;
      render();
    });
  });

  document.querySelectorAll('[data-mcp-remove]').forEach((button) => {
    button.addEventListener('click', async () => {
      const name = button.dataset.mcpRemove;
      state.mcpBusy = true;
      render();
      try {
        const servers = await backend.RemoveMCPServer?.(name);
        if (Array.isArray(servers)) state.mcpServers = servers;
        state.status = t('mcp.removed');
      } catch (error) {
        state.status = error?.message || String(error);
      }
      state.mcpBusy = false;
      render();
    });
  });
}

async function loadMCPServers(force = false) {
  if (state.mcpBusy && !force) return;
  try {
    const servers = await backend.ListMCPServers?.();
    state.mcpServers = Array.isArray(servers) ? servers : [];
    state.mcpLoaded = true;
    render();
  } catch (error) {
    state.status = error?.message || String(error);
    render();
  }
}

function parseMCPArgs(value) {
  return String(value || '').trim().split(/\s+/).filter(Boolean);
}

function parseMCPKeyValues(value, separator) {
  const out = {};
  String(value || '').split('\n').forEach((line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    const idx = trimmed.indexOf(separator);
    if (idx <= 0) return;
    const key = trimmed.slice(0, idx).trim();
    const val = trimmed.slice(idx + separator.length).trim();
    if (key) out[key] = val;
  });
  return out;
}

async function addMCPServer() {
  const draft = state.mcpServerDraft;
  const name = String(draft.name || '').trim();
  if (!name) {
    state.status = t('mcp.missingName');
    render();
    return;
  }
  const transport = draft.transport || 'stdio';
  const input = { name, transport, scope: draft.scope || 'user' };
  if (transport === 'stdio') {
    const command = String(draft.command || '').trim();
    if (!command) {
      state.status = t('mcp.missingCommand');
      render();
      return;
    }
    input.command = command;
    input.args = parseMCPArgs(draft.args);
    input.env = parseMCPKeyValues(draft.env, '=');
  } else {
    const url = String(draft.url || '').trim();
    if (!url) {
      state.status = t('mcp.missingUrl');
      render();
      return;
    }
    input.url = url;
    input.headers = parseMCPKeyValues(draft.headers, ':');
  }

  state.mcpBusy = true;
  state.status = t('mcp.adding');
  render();
  try {
    const servers = await backend.AddMCPServer?.(input);
    if (Array.isArray(servers)) state.mcpServers = servers;
    state.mcpLoaded = true;
    state.mcpServerDraft = {
      name: '', transport: 'stdio', scope: 'user',
      command: '', args: '', env: '', url: '', headers: '',
    };
    state.status = t('mcp.added');
  } catch (error) {
    state.status = tf('mcp.addFailed', error?.message || String(error));
  }
  state.mcpBusy = false;
  render();
}

function applyPermissionModeSelection(value) {
  const mode = normalizePermissionMode(value);
  state.settings.permissionMode = mode;
  document.querySelectorAll('[data-permission-mode-card]').forEach((card) => {
    const active = card.dataset.permissionModeCard === mode;
    card.classList.toggle('active', active);
    card.setAttribute('aria-checked', active ? 'true' : 'false');
    const input = card.querySelector('input[name="permissionMode"]');
    if (input) input.checked = active;
    const check = card.querySelector('.permission-mode-check');
    if (check) check.innerHTML = active ? iconCheck() : '';
  });
  state.status = t('status.permissionChanged');
  const status = document.querySelector('#settings-status');
  if (status) status.textContent = state.status;
}

function scheduleSettingsAutoSave(delay = 500) {
  window.clearTimeout(settingsAutoSaveTimer);
  settingsAutoSaveTimer = window.setTimeout(() => {
    persistSettingsFromForm();
  }, Math.max(0, delay));
}

async function persistSettingsFromForm() {
  const form = document.querySelector('#settings-form');
  if (!form) return;
  const previousLanguage = currentLanguage();
  const settings = readSettingsForm();
  state.settings = normalizeSettings(settings);
  const languageChanged = currentLanguage() !== previousLanguage;
  const sequence = ++settingsAutoSaveSequence;

  if (languageChanged) {
    state.status = t('status.settingsSaved');
    render();
  } else {
    updateSettingsStatus(t('status.settingsSaved'));
  }

  try {
    await backend.SaveSettings(settings);
    if (sequence !== settingsAutoSaveSequence) return;
    state.settings = normalizeSettings(settings);
    updateSettingsStatus(t('status.settingsSaved'), { autoClear: true });
  } catch (error) {
    if (sequence !== settingsAutoSaveSequence) return;
    updateSettingsStatus(error?.message || String(error));
  }
}

function updateSettingsStatus(message, options = {}) {
  window.clearTimeout(settingsStatusTimer);
  state.status = message || '';
  const status = document.querySelector('#settings-status');
  if (status) status.textContent = state.status;
  if (options.autoClear) {
    settingsStatusTimer = window.setTimeout(() => {
      if (state.activeTab !== 'settings') return;
      state.status = '';
      const latestStatus = document.querySelector('#settings-status');
      if (latestStatus) latestStatus.textContent = '';
    }, 1400);
  }
}

function readSettingsForm() {
  const form = document.querySelector('#settings-form');
  const data = form ? new FormData(form) : new FormData();
  const prev = state.settings || {};
  // Only fields present on the currently-rendered page exist in the form; for
  // every other field fall back to the last known value so switching pages
  // never wipes settings that aren't on screen.
  const has = (name) => form && form.elements && form.elements[name] != null;
  const str = (name, fallback) => (has(name) ? String(data.get(name) || '').trim() : (fallback ?? ''));
  return {
    provider: has('provider') ? String(data.get('provider') || 'openai').trim() : (prev.provider || 'openai'),
    baseUrl: str('baseUrl', prev.baseUrl),
    apiKey: str('apiKey', prev.apiKey),
    model: str('model', prev.model),
    maxTurns: has('maxTurns') ? normalizeMaxTurns(data.get('maxTurns')) : normalizeMaxTurns(prev.maxTurns),
    maxTurnsMode: has('maxTurnsMode') ? normalizeMaxTurnsMode(data.get('maxTurnsMode')) : normalizeMaxTurnsMode(prev.maxTurnsMode),
    cwd: str('cwd', prev.cwd),
    language: has('language') ? String(data.get('language') || defaultLanguage).trim() : (prev.language || defaultLanguage),
    permissionMode: has('permissionMode') ? String(data.get('permissionMode') || 'ask').trim() : (prev.permissionMode || 'ask'),
    sandboxMode: has('sandboxMode') ? String(data.get('sandboxMode') || 'workspace').trim() : (prev.sandboxMode || 'workspace'),
    dangerousCommandConfirm: has('dangerousCommandConfirm') ? data.get('dangerousCommandConfirm') === 'on' : prev.dangerousCommandConfirm !== false,
    permissionRules: normalizeUIRules(state.settings.permissionRules || []),
    toolRepositories: state.settings.toolRepositories || [],
    memory: readMemorySettingsForm(prev.memory, form, data, has),
  };
}

function readMemorySettingsForm(previous, form, data, hasField) {
  const prev = normalizeMemorySettings(previous);
  const str = (name, fallback) => (hasField(name) ? String(data.get(name) || '').trim() : (fallback ?? ''));
  const text = (name, fallback) => (hasField(name) ? String(data.get(name) || '').replace(/\r\n?/g, '\n') : (fallback ?? ''));
  const bool = (name, fallback) => (hasField(name) ? data.get(name) === 'on' : fallback !== false);
  return normalizeMemorySettings({
    ...prev,
    enabled: bool('memory.enabled', prev.enabled),
    useMemories: bool('memory.useMemories', prev.useMemories),
    autoGenerate: bool('memory.autoGenerate', prev.autoGenerate),
    useHumanRules: bool('memory.useHumanRules', prev.useHumanRules),
    humanRules: text('memory.humanRules', prev.humanRules),
    disableDurableMemoryOnExternalContext: bool('memory.disableDurableMemoryOnExternalContext', prev.disableDurableMemoryOnExternalContext),
    vectorBackend: hasField('memory.vectorBackend') ? String(data.get('memory.vectorBackend') || 'sqlite').trim() : prev.vectorBackend,
    qdrantURL: str('memory.qdrantURL', prev.qdrantURL),
    qdrantAPIKey: str('memory.qdrantAPIKey', prev.qdrantAPIKey),
    embeddingProvider: hasField('memory.embeddingProvider') ? String(data.get('memory.embeddingProvider') || 'builtin').trim() : prev.embeddingProvider,
    embeddingBaseURL: str('memory.embeddingBaseURL', prev.embeddingBaseURL),
    embeddingAPIKey: str('memory.embeddingAPIKey', prev.embeddingAPIKey),
    embeddingModel: str('memory.embeddingModel', prev.embeddingModel),
    embeddingDimensions: hasField('memory.embeddingDimensions') ? Number(data.get('memory.embeddingDimensions') || 0) : prev.embeddingDimensions,
    rerankEnabled: hasField('memory.rerankEnabled') ? data.get('memory.rerankEnabled') === 'on' : prev.rerankEnabled === true,
    rerankProvider: hasField('memory.rerankProvider') ? String(data.get('memory.rerankProvider') || '').trim() : prev.rerankProvider,
    rerankBaseURL: str('memory.rerankBaseURL', prev.rerankBaseURL),
    rerankAPIKey: str('memory.rerankAPIKey', prev.rerankAPIKey),
    rerankModel: str('memory.rerankModel', prev.rerankModel),
    summarizerProvider: hasField('memory.summarizerProvider') ? String(data.get('memory.summarizerProvider') || 'main_provider').trim() : prev.summarizerProvider,
    summarizerModel: str('memory.summarizerModel', prev.summarizerModel),
    maxInjectedTokens: hasField('memory.maxInjectedTokens') ? Number(data.get('memory.maxInjectedTokens') || 0) : prev.maxInjectedTokens,
  });
}

function isToolRepositoryDraftField(element) {
  return element?.name === 'toolName' || element?.name === 'toolRepository';
}

function updateToolRepositoryDraft(element) {
  if (!isToolRepositoryDraftField(element)) return;
  const key = element.name === 'toolRepository' ? 'repository' : 'name';
  state.toolRepositoryDraft = {
    ...state.toolRepositoryDraft,
    [key]: element.value || '',
  };
}

function syncToolRepositoryDraftFromForm() {
  const form = document.querySelector('#settings-form');
  if (!form) return;
  const data = new FormData(form);
  state.toolRepositoryDraft = {
    name: String(data.get('toolName') || ''),
    repository: String(data.get('toolRepository') || ''),
  };
}

function clearToolRepositoryDraftIfUnchanged(previous) {
  if (!previous) return;
  if (state.toolRepositoryDraft.name !== previous.name || state.toolRepositoryDraft.repository !== previous.repository) {
    return;
  }
  state.toolRepositoryDraft = { name: '', repository: '' };
}

function isComposingInput(event) {
  const justEndedComposition = event.key === 'Enter' && Date.now() - state.composerCompositionEndAt < 120;
  return event.isComposing === true
    || event.key === 'Process'
    || event.keyCode === 229
    || state.composerComposing === true
    || justEndedComposition;
}

function applyChatEvent(message) {
  if (!message) return;
  const eventSession = message.sessionId || state.activeSessionId || '';
  if (eventSession && !state.activeSessionId) {
    state.activeSessionId = eventSession;
  }
  if (eventSession && message.turnId) {
    removeQueuedTurn(eventSession, message.turnId);
  }
  if (eventSession && (message.type === 'message' || message.type === 'assistant_start' || message.type === 'delta' || message.type === 'tool_call')) {
    setSessionRunning(eventSession, true);
  }
  if (eventSession && state.activeSessionId && eventSession !== state.activeSessionId) {
    if (message.type === 'result' || message.type === 'error') {
      setSessionRunning(eventSession, false);
      setStreamingMessageForSession(eventSession, '');
      Promise.all([refreshSessions(), refreshTokenUsage(), loadEvidence(eventSession, true, { silent: true })]).then(() => scheduleRender());
    }
    return;
  }
  if (message.type === 'delta') {
    const id = message.id || streamingMessageIdForActiveSession() || `assistant-${Date.now()}`;
    setStreamingMessageForSession(eventSession, id);
    let current = state.messages.find((item) => item.id === id && item.type === 'message');
    if (!current) {
      current = {
        id,
        type: 'message',
        role: 'assistant',
        content: '',
        timestamp: message.timestamp || Date.now(),
      };
      state.messages.push(current);
    }
    current.content += message.content || '';
    const removedActivity = removeAssistantActivity(id, message.turnId);
    if (updateStreamingMessageElement(id, current.content)) {
      followChatOutputIfNeeded();
      if (!removedActivity) return;
    }
  } else if (message.type === 'assistant_start') {
    setStreamingMessageForSession(eventSession, message.id || '');
    removeAssistantActivity('', message.turnId);
    if (!state.messages.some((item) => item.id === message.id)) {
      state.messages.push(message);
    }
  } else if (message.type === 'message' && message.id) {
    removeAssistantActivity(message.id, message.turnId);
    const existing = state.messages.find((item) => item.id === message.id && item.type === 'message');
    if (existing) {
      existing.content = message.content || existing.content || '';
      existing.timestamp = message.timestamp || existing.timestamp;
      existing.role = message.role || existing.role;
    } else {
      state.messages.push(message);
    }
  } else {
    if (message.type === 'tool_call' || message.type === 'result' || message.type === 'error') {
      removeAssistantActivity('', message.turnId);
    }
    if (message.type === 'tool_call' && isAgentTool(message)) {
      state.activeAgentToolUseId = activeAgentId(message);
      state.agentPanelOpen = true;
    }
    if (eventSession && message.usage) {
      state.sessionUsageById = { ...state.sessionUsageById, [eventSession]: normalizedUsage(message.usage) };
    }
    state.messages.push(message);
    if (message.type === 'result' || message.type === 'error') {
      setSessionRunning(eventSession, false);
      setStreamingMessageForSession(eventSession, '');
      Promise.all([refreshSessions(), refreshTokenUsage()]).then(() => scheduleRender());
    }
  }
  scheduleRender();
}

function applyMemoryCompactEvent(event) {
  if (!event) return;
  const eventSession = event.sessionId || '';
  if (eventSession && state.activeSessionId && eventSession !== state.activeSessionId) {
    return;
  }
  if (eventSession && !state.activeSessionId) {
    state.activeSessionId = eventSession;
  }
  if (event.running === true) {
    state.memoryCompaction = event;
  } else if (!eventSession || !state.memoryCompaction?.sessionId || eventSession === state.memoryCompaction.sessionId) {
    state.memoryCompaction = null;
  }
  scheduleRender();
}

function applyPermissionRequest(request) {
  if (!request || !request.id) return;
  state.permissionRequests = state.permissionRequests
    .filter((item) => item.id !== request.id && (!request.toolUseId || item.toolUseId !== request.toolUseId));
  state.permissionRequests.push(request);
  scheduleRender();
}

// applyEvidenceRecorded surfaces evidence the instant the backend atomically
// saves it during a run, so the user watches findings accumulate live.
function applyEvidenceRecorded(entry) {
  if (!entry || !entry.id) return;
  const eventSession = String(entry.sessionId || state.activeSessionId || '');
  if (eventSession && !state.activeSessionId) {
    state.activeSessionId = eventSession;
  }
  // Keep background-session arrivals isolated while preserving that session's
  // own unread count for when the user returns to it.
  if (eventSession && state.activeSessionId && eventSession !== state.activeSessionId) {
    setEvidenceUnseenCount(eventSession, evidenceUnseenCount(eventSession) + 1);
    scheduleRender();
    return;
  }
  // If this session's evidence has not been loaded yet, pull the full set
  // (which already includes this record) rather than starting a partial list.
  if (state.evidenceLoadedForSession !== state.activeSessionId) {
    loadEvidence(state.activeSessionId, true, { silent: true }).then(() => {
      if (!state.evidencePanelOpen) {
        setEvidenceUnseenCount(eventSession, Array.isArray(state.evidence) ? state.evidence.length : 0);
      }
      scheduleRender();
    });
    return;
  }
  const items = Array.isArray(state.evidence) ? state.evidence : [];
  const identity = evidenceIdentity(entry);
  const duplicate = items.some((item) => item.id === entry.id || evidenceIdentity(item) === identity);
  if (duplicate) return;
  state.evidence = [entry, ...items];
  if (!state.evidencePanelOpen) {
    setEvidenceUnseenCount(eventSession, evidenceUnseenCount(eventSession) + 1);
  }
  scheduleRender();
}

function evidenceIdentity(entry) {
  return `${entry?.target || ''} ${entry?.path || ''} ${entry?.evidence || ''}`
    .toLowerCase()
    .replace(/\s+/g, ' ')
    .trim();
}

function removeAssistantActivity(id = '', turnId = '') {
  const previousLength = state.messages.length;
  state.messages = state.messages.filter((item) => {
    if (item.type !== 'assistant_start') return true;
    if (id && item.id === id) return false;
    if (turnId && item.turnId === turnId) return false;
    return true;
  });
  return state.messages.length !== previousLength;
}

function applyToolRepositoryProgress(event = {}) {
  if (!event.id) return;
  if (event.repository) {
    upsertToolRepositoryState(event.repository);
  }
  setToolRepositoryOperation(event.id, {
    running: event.running === true,
    phase: event.phase || '',
    message: localizeBackendText(event.message || event.error || ''),
    error: event.error || '',
    timestamp: event.timestamp || Date.now(),
  });
  if (event.message || event.error) {
    state.status = localizeBackendText(event.error || event.message);
  }
  scheduleRender();
}

function applyTaskNotification(notification = {}) {
  if (!notification.taskId) return;
  state.taskNotifications = {
    ...(state.taskNotifications || {}),
    [notification.taskId]: notification,
  };
  if (notification.toolUseId) {
    state.activeAgentToolUseId = notification.toolUseId;
    state.agentPanelOpen = true;
  }
  scheduleRender();
}

function rememberScrollPositions(options = {}) {
  const settingsPage = document.querySelector('.settings-page');
  if (settingsPage) {
    state.scroll.settingsTop = settingsPage.scrollTop;
  }
  const messages = document.querySelector('#messages');
  if (messages) {
    state.scroll.messagesTop = messages.scrollTop;
    state.scroll.messagesHeight = messages.scrollHeight;
    if (options.preserveChatFollow) {
      state.scroll.chatAutoFollow = true;
    } else {
      state.scroll.chatAutoFollow = isNearBottom(messages);
    }
  }
}

function restoreSettingsScroll() {
  const settingsPage = document.querySelector('.settings-page');
  if (!settingsPage) return;
  const top = state.scroll.settingsTop || 0;
  settingsPage.scrollTop = Math.min(top, Math.max(0, settingsPage.scrollHeight - settingsPage.clientHeight));
}

function restoreChatScroll(forceBottom = false) {
  const messages = document.querySelector('#messages');
  if (!messages) return;
  bindMessagesScrollState(messages);
  if (forceBottom || state.scroll.chatAutoFollow) {
    setMessagesScrollBottom(messages);
    if (forceBottom) scrollMessagesToBottom();
    return;
  }
  const top = state.scroll.messagesTop || 0;
  messages.scrollTop = Math.min(top, Math.max(0, messages.scrollHeight - messages.clientHeight));
  state.scroll.messagesHeight = messages.scrollHeight;
}

function bindMessagesScrollState(messages) {
  if (!messages || messages.dataset.scrollBound === 'true') return;
  messages.dataset.scrollBound = 'true';
  messages.addEventListener('scroll', () => {
    state.scroll.messagesTop = messages.scrollTop;
    state.scroll.messagesHeight = messages.scrollHeight;
    state.scroll.chatAutoFollow = isNearBottom(messages);
  }, { passive: true });
}

function isNearBottom(element) {
  if (!element) return true;
  return element.scrollHeight - element.scrollTop - element.clientHeight <= bottomFollowThreshold;
}

function followChatOutputIfNeeded() {
  if (!state.scroll.chatAutoFollow) {
    const messages = document.querySelector('#messages');
    if (messages) {
      state.scroll.messagesTop = messages.scrollTop;
      state.scroll.messagesHeight = messages.scrollHeight;
    }
    return;
  }
  const messages = document.querySelector('#messages');
  if (messages) {
    setMessagesScrollBottom(messages);
  }
  scrollMessagesToBottom();
}

function advanceMessagesWithContent() {
  if (scrollScheduled) return;
  scrollScheduled = true;
  requestAnimationFrame(() => {
    const messages = document.querySelector('#messages');
    if (!messages) {
      scrollScheduled = false;
      return;
    }
    const previousHeight = state.scroll.messagesHeight || messages.scrollHeight;
    const heightDelta = Math.max(0, messages.scrollHeight - previousHeight);
    messages.scrollTop = Math.min(
      messages.scrollTop + heightDelta,
      Math.max(0, messages.scrollHeight - messages.clientHeight),
    );
    state.scroll.messagesTop = messages.scrollTop;
    state.scroll.messagesHeight = messages.scrollHeight;
    state.scroll.chatAutoFollow = isNearBottom(messages);
    scrollScheduled = false;
  });
}

function scrollMessagesToBottom() {
  if (scrollScheduled) return;
  scrollScheduled = true;
  requestAnimationFrame(() => {
    const messages = document.querySelector('#messages');
    if (!messages) {
      scrollScheduled = false;
      return;
    }
    setMessagesScrollBottom(messages);
    requestAnimationFrame(() => {
      const latestMessages = document.querySelector('#messages');
      if (latestMessages) {
        setMessagesScrollBottom(latestMessages);
      }
      scrollScheduled = false;
    });
  });
}

function setMessagesScrollBottom(messages) {
  if (!messages) return;
  messages.scrollTop = messages.scrollHeight;
  state.scroll.messagesTop = messages.scrollTop;
  state.scroll.messagesHeight = messages.scrollHeight;
  state.scroll.chatAutoFollow = true;
}

async function refreshSessions() {
  try {
    const sessions = await backend.ListSessions();
    state.sessions = Array.isArray(sessions) ? sessions : [];
    const usageById = { ...state.sessionUsageById };
    state.sessions.forEach((session) => {
      if (session?.id && session.usage) {
        usageById[session.id] = normalizedUsage(session.usage);
      }
    });
    state.sessionUsageById = usageById;
  } catch {
    state.sessions = [];
  }
}

async function refreshTokenUsage() {
  try {
    const summary = await backend.GetTokenUsageSummary?.();
    state.tokenUsageSummary = normalizeUsageSummary(summary);
  } catch {
    state.tokenUsageSummary = normalizeUsageSummary(state.tokenUsageSummary);
  }
}

async function refreshControlState() {
  try {
    const [goal, plan, tasks] = await Promise.all([
      backend.GetGoalState?.(),
      backend.GetPlanModeState?.(),
      backend.ListCronTasks?.(),
    ]);
    state.goalState = normalizeGoalState(goal);
    state.goalDraft = state.goalState.text || state.goalDraft || '';
    state.planModeActive = plan?.active === true;
    state.cronTasks = Array.isArray(tasks) ? tasks : [];
    state.cronLoaded = true;
  } catch {
    state.goalState = normalizeGoalState(state.goalState);
    state.planModeActive = false;
  }
}

function updateStreamingMessageElement(id, content) {
  const messageEl = [...document.querySelectorAll('.message[data-message-id]')]
    .find((item) => item.dataset.messageId === id);
  if (!messageEl) return false;

  const textEl = messageEl.querySelector('.message-text');
  if (!textEl) return false;
  textEl.innerHTML = `${formatContent(content || '')}<span class="cursor"></span>`;
  return true;
}

function handleCommandKeydown(event) {
  if (!state.commandMenuOpen) return false;
  const matches = filteredSlashCommands();
  if (!matches.length) return false;

  if (event.key === 'ArrowDown') {
    event.preventDefault();
    state.commandIndex = (state.commandIndex + 1) % matches.length;
    updateComposerAssist();
    return true;
  }
  if (event.key === 'ArrowUp') {
    event.preventDefault();
    state.commandIndex = (state.commandIndex - 1 + matches.length) % matches.length;
    updateComposerAssist();
    return true;
  }
  if (event.key === 'Tab' || (event.key === 'Enter' && !event.shiftKey)) {
    event.preventDefault();
    applySlashCommand(matches[state.commandIndex]?.command || matches[0].command);
    return true;
  }
  if (event.key === 'Escape') {
    event.preventDefault();
    state.commandMenuOpen = false;
    updateComposerAssist();
    return true;
  }
  return false;
}

function updateCommandState() {
  const query = slashCommandQuery(state.composerText);
  state.commandMenuOpen = query !== null && !selectedSlashCommand(state.composerText);
  const matches = filteredSlashCommands();
  if (state.commandIndex >= matches.length) {
    state.commandIndex = Math.max(0, matches.length - 1);
  }
}

function updateComposerAssist() {
  const menuSlot = document.querySelector('.command-menu-slot');
  if (menuSlot) {
    menuSlot.innerHTML = renderCommandMenu();
    menuSlot.querySelectorAll('[data-command]').forEach((button) => {
      button.addEventListener('mousedown', (event) => {
        event.preventDefault();
      });
      button.addEventListener('click', () => {
        applySlashCommand(button.dataset.command || '');
      });
    });
  }
  const hintSlot = document.querySelector('.composer-hint-slot');
  if (hintSlot) {
    hintSlot.innerHTML = renderCommandHint();
  }
}

function applySlashCommand(commandText) {
  const promptEl = document.querySelector('#prompt');
  if (!promptEl || !commandText) return;
  const current = promptEl.value || '';
  const withoutQuery = current.replace(/^\/[a-z-]*\s*/i, '');
  const next = `${commandText} ${withoutQuery}`.replace(/\s+$/, ' ');
  promptEl.value = next;
  state.composerText = next;
  state.composerRerun = null;
  state.commandMenuOpen = false;
  state.commandIndex = 0;
  updateComposerAssist();
  promptEl.focus();
  const position = promptEl.value.length;
  promptEl.setSelectionRange(position, position);
}

function filteredSlashCommands() {
  const query = slashCommandQuery(state.composerText);
  if (query === null) return [];
  const normalized = query.toLowerCase();
  const commands = localizedSlashCommands();
  const matches = commands.filter((command) => {
    return command.command.slice(1).startsWith(normalized) || command.label.toLowerCase().includes(normalized);
  });
  return matches.length ? matches : commands;
}

function slashCommandQuery(value) {
  const text = String(value || '');
  const match = text.match(/^\/([a-z-]*)$/i);
  return match ? match[1] : null;
}

function selectedSlashCommand(value) {
  const text = String(value || '').trimStart();
  const match = text.match(/^\/([a-z-]+)(?:\s|$)/i);
  if (!match) return null;
  return localizedSlashCommands().find((command) => command.command === `/${match[1].toLowerCase()}`) || null;
}

function slashCommandById(id) {
  const command = slashCommands.find((item) => item.id === id);
  return command ? localizedSlashCommand(command) : null;
}

function slashCommandByPhase(phase) {
  const normalized = String(phase || '').replace(/^mode-/, '');
  return slashCommandById(normalized);
}

function activityStepsForCommand(id) {
  const steps = getText(`slash.activitySteps.${id}`);
  return Array.isArray(steps) ? steps : (getText('slash.activitySteps.analysis') || []);
}

function prettyJSON(value) {
  try {
    return JSON.stringify(JSON.parse(value), null, 2);
  } catch {
    return value;
  }
}

function formatContent(value) {
  return renderMarkdown(String(value || ''));
}

function renderMarkdown(value) {
  const lines = value.replace(/\r\n?/g, '\n').split('\n');
  const html = [];
  let paragraph = [];
  let listType = '';
  let listItems = [];
  let quoteLines = [];
  let inCode = false;
  let codeLang = '';
  let codeLines = [];

  const flushParagraph = () => {
    if (!paragraph.length) return;
    html.push(`<p>${formatInlineMarkdown(paragraph.join('\n'))}</p>`);
    paragraph = [];
  };
  const flushList = () => {
    if (!listType) return;
    html.push(`<${listType}>${listItems.map((item) => `<li>${formatInlineMarkdown(item)}</li>`).join('')}</${listType}>`);
    listType = '';
    listItems = [];
  };
  const flushQuote = () => {
    if (!quoteLines.length) return;
    html.push(`<blockquote>${quoteLines.map((line) => `<p>${formatInlineMarkdown(line)}</p>`).join('')}</blockquote>`);
    quoteLines = [];
  };
  const flushCode = () => {
    const langAttr = codeLang ? ` data-lang="${escapeAttr(codeLang)}"` : '';
    html.push(`<pre class="md-code"><code${langAttr}>${escapeHtml(codeLines.join('\n'))}</code></pre>`);
    inCode = false;
    codeLang = '';
    codeLines = [];
  };

  for (const line of lines) {
    const fence = line.match(/^```([\w.+-]*)\s*$/);
    if (fence) {
      if (inCode) {
        flushCode();
      } else {
        flushParagraph();
        flushList();
        flushQuote();
        inCode = true;
        codeLang = fence[1] || '';
        codeLines = [];
      }
      continue;
    }

    if (inCode) {
      codeLines.push(line);
      continue;
    }

    if (!line.trim()) {
      flushParagraph();
      flushList();
      flushQuote();
      continue;
    }

    const heading = line.match(/^(#{1,6})\s+(.+)$/);
    if (heading) {
      flushParagraph();
      flushList();
      flushQuote();
      const level = Math.min(6, heading[1].length + 2);
      html.push(`<h${level}>${formatInlineMarkdown(heading[2].trim())}</h${level}>`);
      continue;
    }

    const quote = line.match(/^>\s?(.*)$/);
    if (quote) {
      flushParagraph();
      flushList();
      quoteLines.push(quote[1]);
      continue;
    }

    const unordered = line.match(/^\s*[-*+]\s+(.+)$/);
    if (unordered) {
      flushParagraph();
      flushQuote();
      if (listType && listType !== 'ul') flushList();
      listType = 'ul';
      listItems.push(unordered[1]);
      continue;
    }

    const ordered = line.match(/^\s*\d+\.\s+(.+)$/);
    if (ordered) {
      flushParagraph();
      flushQuote();
      if (listType && listType !== 'ol') flushList();
      listType = 'ol';
      listItems.push(ordered[1]);
      continue;
    }

    flushList();
    flushQuote();
    paragraph.push(line.trim());
  }

  if (inCode) flushCode();
  flushParagraph();
  flushList();
  flushQuote();
  return html.join('');
}

function formatInlineMarkdown(value) {
  const tokens = [];
  const stash = (html) => {
    const token = `\u0000MDTOKEN${tokens.length}\u0000`;
    tokens.push(html);
    return token;
  };

  let text = String(value || '');
  text = text.replace(/`([^`\n]+)`/g, (_, code) => stash(`<code>${escapeHtml(code)}</code>`));
  text = text.replace(/\[([^\]\n]+)\]\(([^)\s]+)\)/g, (match, label, url) => {
    const safeUrl = sanitizeMarkdownUrl(url);
    if (!safeUrl) return match;
    return stash(`<a href="${escapeAttr(safeUrl)}" target="_blank" rel="noreferrer">${escapeHtml(label)}</a>`);
  });

  text = escapeHtml(text);
  text = text
    .replace(/\*\*([^*\n][\s\S]*?[^*\n])\*\*/g, '<strong>$1</strong>')
    .replace(/__([^_\n][\s\S]*?[^_\n])__/g, '<strong>$1</strong>')
    .replace(/(^|[\s(])\*([^*\n]+)\*/g, '$1<em>$2</em>')
    .replace(/(^|[\s(])_([^_\n]+)_/g, '$1<em>$2</em>')
    .replace(/\n/g, '<br />');

  tokens.forEach((html, index) => {
    text = text.replaceAll(`\u0000MDTOKEN${index}\u0000`, html);
  });
  return text;
}

function sanitizeMarkdownUrl(url) {
  const trimmed = String(url || '').trim();
  const lower = trimmed.toLowerCase();
  if (
    lower.startsWith('https://') ||
    lower.startsWith('http://') ||
    lower.startsWith('mailto:') ||
    lower.startsWith('#') ||
    lower.startsWith('/') ||
    lower.startsWith('./') ||
    lower.startsWith('../')
  ) {
    return trimmed;
  }
  return '';
}

function formatTime(timestamp) {
  if (!timestamp) return '';
  return new Date(timestamp).toLocaleTimeString(currentLanguage(), { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function formatAbsoluteTime(timestamp) {
  if (!timestamp) return '';
  return new Date(timestamp).toLocaleString(currentLanguage(), {
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function formatHistoryTime(timestamp) {
	if (!timestamp) return t('history.justNow');
	const date = new Date(timestamp);
	const now = new Date();
	if (date.toDateString() === now.toDateString()) {
		return date.toLocaleTimeString(currentLanguage(), { hour: '2-digit', minute: '2-digit' });
	}
	return date.toLocaleDateString(currentLanguage(), { month: '2-digit', day: '2-digit' });
}

function compactAuditDetail(value) {
	let text = String(value || '').trim();
	if (text.startsWith('[') || text.startsWith('{')) {
		try {
			const parsed = JSON.parse(text);
			const first = Array.isArray(parsed) ? parsed[0] : parsed;
			text = first?.text || first?.reason || first?.evidence || text;
		} catch {
			// Keep the original audit detail when it is not valid JSON.
		}
	}
	text = text.replace(/\s+/g, ' ');
	return text.length > 96 ? `${text.slice(0, 96)}...` : text;
}

function shortUrl(value) {
	if (!value) return t('connection.noEndpoint');
	return value.replace(/^https?:\/\//, '').replace(/\/$/, '');
}

function shortFileName(value) {
  const text = String(value || '');
  const parts = text.split(/[\\/]+/);
  return parts[parts.length - 1] || text || 'file';
}

function formatFileSize(value) {
  const size = Number(value || 0);
  if (!Number.isFinite(size) || size <= 0) return '';
  const units = ['B', 'KiB', 'MiB', 'GiB'];
  let current = size;
  let unit = 0;
  while (current >= 1024 && unit < units.length - 1) {
    current /= 1024;
    unit += 1;
  }
  return unit === 0 ? `${current} ${units[unit]}` : `${current.toFixed(1)} ${units[unit]}`;
}

function formatTokenCount(value) {
  const count = Number(value || 0);
  if (!Number.isFinite(count) || count <= 0) return '0';
  if (count >= 1000000) return `${(count / 1000000).toFixed(count >= 10000000 ? 1 : 2)}M`;
  if (count >= 1000) return `${(count / 1000).toFixed(count >= 10000 ? 1 : 2)}K`;
  return formatInteger(count);
}

function formatInteger(value) {
  const count = Number(value || 0);
  if (!Number.isFinite(count)) return '0';
  return Math.round(count).toLocaleString(currentLanguage());
}

function shortPath(value) {
  if (!value) return t('misc.noWorkspace');
  const normalized = String(value).replaceAll('\\', '/');
  const parts = normalized.split('/').filter(Boolean);
  if (parts.length <= 2) return normalized;
  return `.../${parts.slice(-2).join('/')}`;
}

function compactText(value, maxLength = 160) {
  const text = String(value || '').replace(/\s+/g, ' ').trim();
  if (text.length <= maxLength) return text;
  return `${text.slice(0, Math.max(0, maxLength - 1)).trimEnd()}…`;
}

function normalizeSettings(settings) {
  return {
    ...state.settings,
    ...(settings || {}),
    maxTurns: normalizeMaxTurns(settings?.maxTurns),
    maxTurnsMode: normalizeMaxTurnsMode(settings?.maxTurnsMode),
    language: settings?.language || defaultLanguage,
    permissionMode: normalizePermissionMode(settings?.permissionMode || 'ask'),
    sandboxMode: settings?.sandboxMode || 'workspace',
    dangerousCommandConfirm: settings?.dangerousCommandConfirm !== false,
    permissionRules: normalizeUIRules(settings?.permissionRules || []),
    toolRepositories: Array.isArray(settings?.toolRepositories) ? settings.toolRepositories : [],
    memory: normalizeMemorySettings(settings?.memory),
  };
}

function defaultMemorySettings() {
  return {
    enabled: true,
    useMemories: true,
    autoGenerate: true,
    useHumanRules: true,
    humanRules: '',
    vectorBackend: 'sqlite',
    qdrantURL: '',
    qdrantAPIKey: '',
    embeddingProvider: 'builtin',
    embeddingBaseURL: '',
    embeddingAPIKey: '',
    embeddingModel: '',
    embeddingDimensions: 384,
    rerankEnabled: false,
    rerankProvider: '',
    rerankBaseURL: '',
    rerankAPIKey: '',
    rerankModel: '',
    summarizerProvider: 'main_provider',
    summarizerModel: '',
    maxInjectedTokens: 4000,
    disableDurableMemoryOnExternalContext: true,
  };
}

function normalizeMemorySettings(memory) {
  const defaults = defaultMemorySettings();
  const next = { ...defaults, ...(memory || {}) };
  next.vectorBackend = ['sqlite', 'qdrant'].includes(next.vectorBackend) ? next.vectorBackend : defaults.vectorBackend;
  next.embeddingProvider = ['builtin', 'ollama', 'openai_compatible', 'main_provider'].includes(next.embeddingProvider) ? next.embeddingProvider : defaults.embeddingProvider;
  next.summarizerProvider = ['ollama', 'openai_compatible', 'main_provider'].includes(next.summarizerProvider) ? next.summarizerProvider : defaults.summarizerProvider;
  next.rerankProvider = ['ollama', 'openai_compatible', 'main_provider'].includes(next.rerankProvider) ? next.rerankProvider : '';
  next.enabled = next.enabled !== false;
  next.useMemories = next.useMemories !== false;
  next.autoGenerate = next.autoGenerate !== false;
  next.useHumanRules = next.useHumanRules !== false;
  next.humanRules = String(next.humanRules || '');
  next.disableDurableMemoryOnExternalContext = next.disableDurableMemoryOnExternalContext !== false;
  next.rerankEnabled = next.rerankEnabled === true;
  next.embeddingDimensions = clampNumber(next.embeddingDimensions, 32, 4096, defaults.embeddingDimensions);
  next.maxInjectedTokens = clampNumber(next.maxInjectedTokens, 500, 20000, defaults.maxInjectedTokens);
  return next;
}

function clampNumber(value, min, max, fallback) {
  const parsed = Number(value);
  if (!Number.isFinite(parsed)) return fallback;
  return Math.min(max, Math.max(min, Math.round(parsed)));
}

function normalizeMaxTurns(value) {
  const parsed = Number(value || 0);
  if (!Number.isFinite(parsed) || parsed <= 0) return 60;
  return Math.min(120, Math.max(4, Math.round(parsed)));
}

function normalizeMaxTurnsMode(value) {
  return value === 'fixed' ? 'fixed' : 'auto';
}

function normalizeUIRules(rules) {
  return (Array.isArray(rules) ? rules : [])
    .map((rule) => ({
      id: rule.id || `rule-${Date.now()}-${Math.random().toString(16).slice(2)}`,
      source: ['project', 'session', 'user', 'local'].includes(rule.source) ? rule.source : 'project',
      behavior: ['allow', 'ask', 'deny'].includes(rule.behavior) ? rule.behavior : 'ask',
      toolName: String(rule.toolName || '').trim(),
      ruleContent: String(rule.ruleContent || '').trim(),
      createdAt: Number(rule.createdAt || Date.now()),
    }))
    .filter((rule) => rule.toolName);
}

function normalizeSessionMessages(messages) {
  return (Array.isArray(messages) ? messages : []).filter((message) => message?.type !== 'assistant_start');
}

function normalizedUsage(usage) {
  const inputTokens = Math.max(0, Number(usage?.inputTokens || 0));
  const outputTokens = Math.max(0, Number(usage?.outputTokens || 0));
  const totalTokens = Math.max(0, Number(usage?.totalTokens || inputTokens + outputTokens));
  return {
    inputTokens,
    outputTokens,
    totalTokens,
    estimated: usage?.estimated !== false,
    updatedAt: Number(usage?.updatedAt || 0),
  };
}

function normalizeUsageSummary(summary) {
  const days = (Array.isArray(summary?.days) ? summary.days : []).map((day) => ({
    date: String(day?.date || ''),
    inputTokens: Math.max(0, Number(day?.inputTokens || 0)),
    outputTokens: Math.max(0, Number(day?.outputTokens || 0)),
    totalTokens: Math.max(0, Number(day?.totalTokens || 0)),
    sessions: Math.max(0, Number(day?.sessions || 0)),
    turns: Math.max(0, Number(day?.turns || 0)),
    requests: Math.max(0, Number(day?.requests || 0)),
  })).filter((day) => day.date);
  return {
    total: normalizedUsage(summary?.total),
    today: normalizedUsage(summary?.today),
    days,
    sessions: Math.max(0, Number(summary?.sessions || 0)),
    turns: Math.max(0, Number(summary?.turns || 0)),
    requests: Math.max(0, Number(summary?.requests || 0)),
    updatedAt: Number(summary?.updatedAt || 0),
  };
}

function usageHeatmapCells(days) {
  const byDate = new Map((Array.isArray(days) ? days : []).map((day) => [day.date, day]));
  const cells = [];
  const today = startOfLocalDay(new Date());
  const start = new Date(today);
  start.setDate(start.getDate() - 97);
  const maxTokens = Math.max(0, ...(Array.isArray(days) ? days.map((day) => Number(day.totalTokens || 0)) : [0]));
  for (let index = 0; index < 98; index += 1) {
    const date = new Date(start);
    date.setDate(start.getDate() + index);
    const key = localDateKey(date);
    const day = byDate.get(key) || { date: key, totalTokens: 0, inputTokens: 0, outputTokens: 0, sessions: 0, turns: 0, requests: 0 };
    cells.push({
      ...day,
      level: usageHeatmapLevel(day.totalTokens, maxTokens),
    });
  }
  return cells;
}

function usageHeatmapLevel(tokens, maxTokens) {
  const value = Number(tokens || 0);
  if (value <= 0 || maxTokens <= 0) return 0;
  const ratio = value / maxTokens;
  if (ratio >= 0.75) return 4;
  if (ratio >= 0.45) return 3;
  if (ratio >= 0.18) return 2;
  return 1;
}

function usageDayTitle(day) {
  const date = new Date(`${day.date}T00:00:00`);
  const label = Number.isNaN(date.getTime())
    ? day.date
    : date.toLocaleDateString(currentLanguage(), { month: 'short', day: 'numeric' });
  return `${label}: ${formatTokenCount(day.totalTokens)} tokens`;
}

function startOfLocalDay(date) {
  return new Date(date.getFullYear(), date.getMonth(), date.getDate());
}

function localDateKey(date) {
  const year = date.getFullYear();
  const month = String(date.getMonth() + 1).padStart(2, '0');
  const day = String(date.getDate()).padStart(2, '0');
  return `${year}-${month}-${day}`;
}

function normalizeGoalState(goal) {
  const text = String(goal?.text || goal?.pattern || goal?.command || '').trim();
  return {
    active: goal?.active === true && !!text,
    text,
    mode: String(goal?.mode || '').trim(),
    pattern: String(goal?.pattern || '').trim(),
    command: String(goal?.command || '').trim(),
    maxBlocks: Number(goal?.maxBlocks || 0),
  };
}

function normalizePermissionMode(value) {
  if (value === 'full' || value === 'approve' || value === 'ask') return value;
  if (value === 'bypassPermissions') return 'full';
  return 'ask';
}

function toolRepositoryCount() {
  return Array.isArray(state.settings.toolRepositories) ? state.settings.toolRepositories.length : 0;
}

function sandboxModeLabel(value) {
  switch (value) {
    case 'strict':
      return t('misc.sandboxStrict');
    case 'off':
      return t('misc.sandboxOff');
    case 'workspace':
    default:
      return t('misc.sandboxWorkspace');
  }
}

function riskClass(value) {
  const normalized = String(value || '').toLowerCase();
  if (normalized === 'high') return 'high';
  if (normalized === 'medium') return 'medium';
  return 'low';
}

function riskLabel(value) {
  const normalized = String(value || '').toLowerCase();
  if (normalized === 'high') return t('permission.riskHigh');
  if (normalized === 'medium') return t('permission.riskMedium');
  return t('permission.riskLow');
}

function defaultToolIcon(name) {
  const text = String(name || 'T').trim().slice(0, 2).toUpperCase();
  return `<span>${escapeHtml(text || 'T')}</span>`;
}

function escapeHtml(value) {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#039;');
}

function escapeAttr(value) {
  return escapeHtml(value ?? '');
}

function iconChat() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 5.5A3.5 3.5 0 0 1 7.5 2h9A3.5 3.5 0 0 1 20 5.5v7A3.5 3.5 0 0 1 16.5 16H12l-4.8 4v-4A3.3 3.3 0 0 1 4 12.7Z"/></svg>';
}

function iconTerminal() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="m4 7 5 5-5 5-1.4-1.4L6.2 12 2.6 8.4zM10 18h10v2H10z"/></svg>';
}

function iconShield() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2 20 5.5v6.2c0 5-3.4 8.6-8 10.3-4.6-1.7-8-5.3-8-10.3V5.5zm0 2.2L6 6.8v4.9c0 3.8 2.4 6.6 6 8.1 3.6-1.5 6-4.3 6-8.1V6.8z"/></svg>';
}

function iconSettings() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 8a4 4 0 1 1 0 8 4 4 0 0 1 0-8Zm8.5 4a7.6 7.6 0 0 0-.1-1.2l2-1.5-2-3.4-2.4 1a8.6 8.6 0 0 0-2-1.1L15.6 3h-7.2L8 5.8c-.7.3-1.4.7-2 1.1l-2.4-1-2 3.4 2 1.5a7.7 7.7 0 0 0 0 2.4l-2 1.5 2 3.4 2.4-1c.6.5 1.3.8 2 1.1l.4 2.8h7.2l.4-2.8c.7-.3 1.4-.7 2-1.1l2.4 1 2-3.4-2-1.5c.1-.4.1-.8.1-1.2Z"/></svg>';
}

function iconReset() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 12a8 8 0 1 0 2.3-5.7L4 8.6V3H9.6L7.8 4.8A10.3 10.3 0 1 1 2 12Z"/></svg>';
}

function iconPlus() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M11 4h2v7h7v2h-7v7h-2v-7H4v-2h7z"/></svg>';
}

function iconStop() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M7 7h10v10H7z"/></svg>';
}

function iconSend() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="m3 20 18-8L3 4v6l11 2-11 2z"/></svg>';
}

function iconPaperclip() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M7.5 18.5a5 5 0 0 1 0-7.1l6.6-6.6a3.5 3.5 0 0 1 5 5l-7.3 7.3a2 2 0 0 1-2.8-2.8l6.6-6.6 1.4 1.4-6.6 6.6 1.4 1.4 7.3-7.3a1.5 1.5 0 0 0-2.1-2.1l-6.6 6.6a3 3 0 0 0 4.2 4.2l7.4-7.4 1.4 1.4-7.4 7.4a5 5 0 0 1-7.1 0z"/></svg>';
}

function iconUpload() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M11 16V7.8l-3.3 3.3-1.4-1.4L12 4l5.7 5.7-1.4 1.4L13 7.8V16zm-6 2h14v2H5z"/></svg>';
}

function iconFile() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 2h9l5 5v15H6zm8 2v5h4zm-6 0v16h10v-9h-6V4z"/></svg>';
}

function iconClose() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="m6.4 5 5.6 5.6L17.6 5 19 6.4 13.4 12l5.6 5.6-1.4 1.4-5.6-5.6L6.4 19 5 17.6l5.6-5.6L5 6.4z"/></svg>';
}

function iconSpinner() {
  return '<svg class="spin" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2a10 10 0 1 1-9.5 13h3A7 7 0 1 0 12 5z"/></svg>';
}

function iconSpark() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="m12 2 2.2 6.8L21 11l-6.8 2.2L12 20l-2.2-6.8L3 11l6.8-2.2z"/></svg>';
}

function iconTool() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="m14.7 6.3 3 3L9 18H6v-3zM16 5l1.5-1.5a2.1 2.1 0 0 1 3 3L19 8z"/></svg>';
}

function iconAgent() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M11 2h2v3h4a3 3 0 0 1 3 3v8a3 3 0 0 1-3 3H7a3 3 0 0 1-3-3V8a3 3 0 0 1 3-3h4zm-4 5a1 1 0 0 0-1 1v8a1 1 0 0 0 1 1h10a1 1 0 0 0 1-1V8a1 1 0 0 0-1-1zm1.5 4a1.5 1.5 0 1 1 3 0 1.5 1.5 0 0 1-3 0zm4 0a1.5 1.5 0 1 1 3 0 1.5 1.5 0 0 1-3 0zM9 14h6v2H9z"/></svg>';
}

function iconServer() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 4h16a1 1 0 0 1 1 1v5a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V5a1 1 0 0 1 1-1Zm0 9h16a1 1 0 0 1 1 1v5a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-5a1 1 0 0 1 1-1Zm3 1.5v3h2v-3zm0-9v3h2v-3z"/></svg>';
}

function iconCheck() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="m9.5 16.6-4.1-4.1L4 14l5.5 5.5L21 8l-1.4-1.5z"/></svg>';
}

function iconHand() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M7 11V6a2 2 0 0 1 4 0v4h1V5a2 2 0 0 1 4 0v6h1V8a2 2 0 0 1 4 0v5c0 5-3.2 8-8 8h-1.4a7 7 0 0 1-5.1-2.2L2 14.3A2 2 0 0 1 4.8 11L7 13.2z"/></svg>';
}

function iconSmile() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2a10 10 0 1 1 0 20 10 10 0 0 1 0-20ZM8 9h2V7H8zm6 0h2V7h-2zm-6 4a5 5 0 0 0 8 0z"/></svg>';
}

function iconAlert() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2 21 6v6c0 5-3.8 8.4-9 10-5.2-1.6-9-5-9-10V6zm1 5h-2v7h2zm0 9h-2v2h2z"/></svg>';
}

function iconPulse() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 13h4l2-6 4 12 2-6h6v-2h-7.4l-.6 1.8L9 1 5.6 11H3z"/></svg>';
}

function iconPlan() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 3h14v18H5zm2 2v14h10V5zm2 3h6v2H9zm0 4h6v2H9zm0 4h4v2H9z"/></svg>';
}

function iconTarget() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M11 2h2v3.1A7 7 0 0 1 18.9 11H22v2h-3.1A7 7 0 0 1 13 18.9V22h-2v-3.1A7 7 0 0 1 5.1 13H2v-2h3.1A7 7 0 0 1 11 5.1zm1 5a5 5 0 1 0 0 10 5 5 0 0 0 0-10zm0 3a2 2 0 1 1 0 4 2 2 0 0 1 0-4z"/></svg>';
}

function iconCalendar() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M7 2h2v3h6V2h2v3h4v17H3V5h4zm12 8H5v10h14zM5 7v1h14V7z"/></svg>';
}

function iconUsage() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 19h16v2H2V3h2zm2-2V9h3v8zm5 0V5h3v12zm5 0v-6h3v6z"/></svg>';
}

function iconEvidence() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 3h14v18H5zm2 2v14h10V5zm2 3h6v2H9zm0 4h6v2H9zm0 4h3v2H9z"/></svg>';
}

function iconSave() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 3h12l2 2v16H5zm2 2v5h9V5zm2 11v3h6v-3z"/></svg>';
}

function iconTrash() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M8 4h8l1 2h4v2H3V6h4zm-2 6h12l-1 11H7zm4 2v7h2v-7zm4 0v7h2v-7z"/></svg>';
}

function iconCopy() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M9 3h9a2 2 0 0 1 2 2v11h-2V5H9zM5 7h9a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V9a2 2 0 0 1 2-2m0 2v10h9V9z"/></svg>';
}

function iconTodo() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 5h11v2H3zm0 6h11v2H3zm0 6h11v2H3zM19.5 5.6l-2.9 2.9-1.4-1.4-1.1 1.1 2.5 2.5 4-4zM19.5 14.6l-2.9 2.9-1.4-1.4-1.1 1.1 2.5 2.5 4-4z"/></svg>';
}

function iconCaret() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M9 6l6 6-6 6z"/></svg>';
}

async function bootstrap() {
  try {
    state.settings = normalizeSettings(await backend.GetSettings());
    await refreshSessions();
    await refreshTokenUsage();
    await refreshControlState();
  } catch (error) {
    state.messages.push({
      type: 'error',
      role: 'system',
      content: error?.message || String(error),
      timestamp: Date.now(),
    });
  }
  render();
}

bootstrap();
backend.EventsOn?.('chat:event', applyChatEvent);
backend.EventsOn?.('memory:compact', applyMemoryCompactEvent);
backend.EventsOn?.('permission:request', applyPermissionRequest);
backend.EventsOn?.('task:notification', applyTaskNotification);
backend.EventsOn?.('tool-repository:progress', applyToolRepositoryProgress);
backend.EventsOn?.('evidence:recorded', applyEvidenceRecorded);
if (window.go?.main?.DesktopApp) {
  OnFileDrop((x, y, paths) => {
    state.dragActive = false;
    addDroppedPaths(paths);
  }, true);
  window.addEventListener('beforeunload', () => OnFileDropOff());
}

function createBackend() {
  if (window.go?.main?.DesktopApp) {
    return {
      ...DesktopApp,
      EventsOn,
    };
  }

  const storageKey = 'autopentest-go-settings';
  const historyKey = 'autopentest-go-history';
  const memoryKey = 'autopentest-go-memories';
  const evidenceKey = 'autopentest-go-evidence';
  const goalKey = 'autopentest-go-goal';
  const planKey = 'autopentest-go-plan';
  const cronKey = 'autopentest-go-cron';
  const previewRunning = new Set();
  const previewQueues = new Map();
  const previewEvents = {};
  return {
    async GetSettings() {
      const saved = localStorage.getItem(storageKey);
      return saved ? JSON.parse(saved) : {
        ...state.settings,
        toolRepositories: previewToolRepositories(),
      };
    },
    async SaveSettings(settings) {
      localStorage.setItem(storageKey, JSON.stringify(settings));
    },
    async GetGoalState() {
      return JSON.parse(localStorage.getItem(goalKey) || '{"active":false}');
    },
    async SetGoal(input) {
      const goal = normalizeGoalState({ active: true, text: input?.text || '', mode: input?.mode || 'keyword' });
      localStorage.setItem(goalKey, JSON.stringify(goal));
      return goal;
    },
    async ClearGoal() {
      localStorage.removeItem(goalKey);
      return { active: false };
    },
    async GetPlanModeState() {
      return { active: localStorage.getItem(planKey) === 'true', mode: localStorage.getItem(planKey) === 'true' ? 'plan' : 'default' };
    },
    async SetPlanModeEnabled(enabled) {
      localStorage.setItem(planKey, enabled ? 'true' : 'false');
      return { active: enabled === true, mode: enabled ? 'plan' : 'default' };
    },
    async ListCronTasks() {
      return JSON.parse(localStorage.getItem(cronKey) || '[]');
    },
    async CreateCronTask(input) {
      const tasks = JSON.parse(localStorage.getItem(cronKey) || '[]');
      const task = {
        id: `cron-${Date.now()}`,
        name: input?.name || '',
        schedule: input?.schedule || '',
        command: input?.command || '',
        agentPrompt: input?.agentPrompt || '',
        enabled: true,
      };
      tasks.push(task);
      localStorage.setItem(cronKey, JSON.stringify(tasks));
      return task;
    },
    async DeleteCronTask(id) {
      const tasks = JSON.parse(localStorage.getItem(cronKey) || '[]').filter((task) => task.id !== id);
      localStorage.setItem(cronKey, JSON.stringify(tasks));
    },
    async RespondPermission(decision) {
      state.permissionRequests = state.permissionRequests.filter((item) => item.id !== decision.requestId);
    },
    async AddToolRepository(input) {
      const skillName = `autopentest-${String(input.name || shortUrl(input.repository) || 'tool').toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '') || 'tool'}`;
      const repo = {
        id: `tool-${Date.now()}`,
        name: input.name || shortUrl(input.repository),
        repository: input.repository,
        localPath: `~/.autopentest-go/skills/${skillName}`,
        category: 'Custom',
        description: 'User-provided security tool repository',
        enabled: true,
        installed: true,
        lastUpdated: Date.now(),
      };
      const settings = await this.GetSettings();
      settings.toolRepositories = [...(settings.toolRepositories || []), repo];
      await this.SaveSettings(settings);
      return repo;
    },
    async SetToolRepositoryEnabled(id, enabled) {
      const settings = await this.GetSettings();
      await new Promise((resolve) => setTimeout(resolve, 700));
      let updated = null;
      settings.toolRepositories = (settings.toolRepositories || []).map((repo) => {
        if (repo.id !== id) return repo;
        updated = {
          ...repo,
          enabled,
          installed: enabled ? true : repo.installed,
          lastUpdated: enabled ? Date.now() : repo.lastUpdated,
          error: '',
        };
        return updated;
      });
      await this.SaveSettings(settings);
      return updated;
    },
    async RemoveToolRepository(id) {
      const settings = await this.GetSettings();
      settings.toolRepositories = (settings.toolRepositories || []).filter((repo) => repo.id !== id);
      await this.SaveSettings(settings);
    },
    async RefreshToolRepository(id) {
      const settings = await this.GetSettings();
      const repo = (settings.toolRepositories || []).find((item) => item.id === id);
      return { ...repo, installed: true, lastUpdated: Date.now(), error: '' };
    },
    async StartSession() {
      const session = { id: `preview-${Date.now()}`, messages: [], title: t('misc.previewSession'), updatedAt: Date.now(), count: 0 };
      state.activeSessionId = session.id;
      return session;
    },
    async SubmitSessionTurn(request) {
      const prompt = String(request?.prompt || '');
      const attachments = request?.attachments || [];
      const sessionId = request?.sessionId || state.activeSessionId || `preview-${Date.now()}`;
      const turnId = `preview-turn-${Date.now()}`;
      state.activeSessionId = sessionId;
      if (previewRunning.has(sessionId)) {
        previewQueues.set(sessionId, [
          ...(previewQueues.get(sessionId) || []),
          { turnId, prompt, attachments },
        ]);
        return { sessionId, turnId, queued: true };
      }
      previewRunning.add(sessionId);
      runPreviewQueue(sessionId, { turnId, prompt, attachments });
      return { sessionId, turnId, queued: false };
    },
    async StopSession(id) {
      previewRunning.delete(id);
      previewQueues.delete(id);
      setSessionRunning(id, false);
      setStreamingMessageForSession(id, '');
    },
    async ListSessions() {
      return JSON.parse(localStorage.getItem(historyKey) || '[]');
    },
    async GetTokenUsageSummary() {
      const sessions = JSON.parse(localStorage.getItem(historyKey) || '[]');
      const events = sessions.flatMap((session) => (
        Array.isArray(session.tokenEvents)
          ? session.tokenEvents.map((event) => ({ ...event, sessionId: session.id }))
          : []
      ));
      const todayKey = localDateKey(new Date());
      const days = new Map();
      const turns = new Set();
      let total = { inputTokens: 0, outputTokens: 0, totalTokens: 0, estimated: true };
      let today = { inputTokens: 0, outputTokens: 0, totalTokens: 0, estimated: true };
      events.forEach((event) => {
        const inputTokens = Math.max(0, Number(event.inputTokens || 0));
        const outputTokens = Math.max(0, Number(event.outputTokens || 0));
        const totalTokens = Math.max(0, Number(event.totalTokens || inputTokens + outputTokens));
        if (!totalTokens) return;
        const key = localDateKey(new Date(Number(event.timestamp || Date.now())));
        const day = days.get(key) || { date: key, inputTokens: 0, outputTokens: 0, totalTokens: 0, sessions: 0, turns: 0, requests: 0, sessionIds: new Set(), turnIds: new Set() };
        day.inputTokens += inputTokens;
        day.outputTokens += outputTokens;
        day.totalTokens += totalTokens;
        day.requests += 1;
        day.sessionIds.add(event.sessionId || '');
        if (event.turnId) {
          day.turnIds.add(`${event.sessionId || ''}:${event.turnId}`);
          turns.add(`${event.sessionId || ''}:${event.turnId}`);
        }
        days.set(key, day);
        total.inputTokens += inputTokens;
        total.outputTokens += outputTokens;
        total.totalTokens += totalTokens;
        if (key === todayKey) {
          today.inputTokens += inputTokens;
          today.outputTokens += outputTokens;
          today.totalTokens += totalTokens;
        }
      });
      return {
        total,
        today,
        days: [...days.values()].map((day) => ({
          date: day.date,
          inputTokens: day.inputTokens,
          outputTokens: day.outputTokens,
          totalTokens: day.totalTokens,
          sessions: [...day.sessionIds].filter(Boolean).length,
          turns: day.turnIds.size,
          requests: day.requests,
        })),
        sessions: sessions.length,
        turns: turns.size,
        requests: events.length,
        updatedAt: events.reduce((max, event) => Math.max(max, Number(event.timestamp || 0)), 0),
      };
    },
    async OpenSession(id) {
      const sessions = JSON.parse(localStorage.getItem(historyKey) || '[]');
      return sessions.find((item) => item.id === id) || { id, messages: [] };
    },
    async DeleteSession(id) {
      const sessions = JSON.parse(localStorage.getItem(historyKey) || '[]').filter((item) => item.id !== id);
      localStorage.setItem(historyKey, JSON.stringify(sessions));
      localStorage.removeItem(`${evidenceKey}:${id}`);
    },
    async ListEvidence(id) {
      return JSON.parse(localStorage.getItem(`${evidenceKey}:${id}`) || '[]');
    },
    async DeleteEvidence(sessionId, evidenceId) {
      const key = `${evidenceKey}:${sessionId}`;
      const evidence = JSON.parse(localStorage.getItem(key) || '[]').filter((item) => item.id !== evidenceId);
      localStorage.setItem(key, JSON.stringify(evidence));
    },
    async ExportEvidence(sessionId) {
      return JSON.stringify(JSON.parse(localStorage.getItem(`${evidenceKey}:${sessionId}`) || '[]'), null, 2);
    },
    async OpenMessageArtifact(sessionId, artifactId) {
      const sessions = JSON.parse(localStorage.getItem(historyKey) || '[]');
      const session = sessions.find((item) => item.id === sessionId) || {};
      const artifacts = session.artifacts || {};
      const artifact = artifacts[artifactId];
      if (!artifact) throw new Error('message artifact not found');
      return artifact;
    },
    async ListMemories() {
      return JSON.parse(localStorage.getItem(memoryKey) || '[]');
    },
    async DeleteMemory(id) {
      const memories = JSON.parse(localStorage.getItem(memoryKey) || '[]').filter((item) => item.id !== id);
      localStorage.setItem(memoryKey, JSON.stringify(memories));
    },
    async UndoLatestMemoryBatch() {
      const memories = JSON.parse(localStorage.getItem(memoryKey) || '[]');
      const batchID = memories[0]?.batchId || 'preview-batch';
      localStorage.setItem(memoryKey, JSON.stringify(memories.slice(1)));
      return batchID;
    },
    async ClearProjectMemories() {
      localStorage.setItem(memoryKey, '[]');
    },
    async ExportMemories() {
      return JSON.stringify(JSON.parse(localStorage.getItem(memoryKey) || '[]'), null, 2);
    },
    async ReindexMemories() {},
    async TestMemoryEmbedding() {
      return { sqlite: true, sqliteVersion: 'preview', fts5: true, localVector: true, vectorVersion: 'preview' };
    },
    async GetMemoryFeatureStatus() {
      return { sqlite: true, sqliteVersion: 'preview', fts5: true, localVector: true, vectorVersion: 'preview' };
    },
    async GetHumanRules() {
      return { files: [], text: '', tokenEstimate: 0 };
    },
    async ListMemoryAudits() {
      return [];
    },
    async TestConnection(settings) {
      return `${settings.provider || 'provider'} / ${settings.model || 'model'}`;
    },
    async ListMCPServers() {
      return JSON.parse(localStorage.getItem('autopentest-go-mcp') || '[]');
    },
    async AddMCPServer(input) {
      const servers = JSON.parse(localStorage.getItem('autopentest-go-mcp') || '[]');
      const next = servers.filter((item) => item.name !== input.name);
      next.push({
        name: input.name,
        transport: input.transport || 'stdio',
        scope: input.scope || 'user',
        status: 'connected',
        command: input.command || '',
        url: input.url || '',
        toolCount: 0,
        error: '',
      });
      localStorage.setItem('autopentest-go-mcp', JSON.stringify(next));
      return next;
    },
    async RemoveMCPServer(name) {
      const servers = JSON.parse(localStorage.getItem('autopentest-go-mcp') || '[]').filter((item) => item.name !== name);
      localStorage.setItem('autopentest-go-mcp', JSON.stringify(servers));
      return servers;
    },
    async ReconnectMCPServer(name) {
      const servers = JSON.parse(localStorage.getItem('autopentest-go-mcp') || '[]').map((item) => (
        item.name === name ? { ...item, status: 'connected', error: '' } : item
      ));
      localStorage.setItem('autopentest-go-mcp', JSON.stringify(servers));
      return servers;
    },
    EventsOn() {
      const eventName = arguments[0];
      const callback = arguments[1];
      if (typeof eventName !== 'string' || typeof callback !== 'function') {
        return () => {};
      }
      previewEvents[eventName] = [...(previewEvents[eventName] || []), callback];
      return () => {
        previewEvents[eventName] = (previewEvents[eventName] || []).filter((item) => item !== callback);
      };
    },
  };

  function emitPreviewEvent(eventName, payload) {
    (previewEvents[eventName] || []).forEach((callback) => {
      try {
        callback(payload);
      } catch {
        // Preview event listeners should not break the simulated stream.
      }
    });
  }

  // recordPreviewEvidence persists a simulated evidence record and emits the
  // same live event the real backend would, so the evidence panel/badge behave
  // identically in the browser preview.
  function recordPreviewEvidence(sessionId, entry) {
    const record = { sessionId, ...entry };
    const key = `${evidenceKey}:${sessionId}`;
    const existing = JSON.parse(localStorage.getItem(key) || '[]');
    if (existing.some((item) => item.id === record.id)) return;
    localStorage.setItem(key, JSON.stringify([record, ...existing]));
    emitPreviewEvent('evidence:recorded', record);
  }

  async function runPreviewQueue(sessionId, firstTurn) {
    let turn = firstTurn;
    while (turn) {
      await runPreviewTurn(sessionId, turn);
      const queue = previewQueues.get(sessionId) || [];
      turn = queue.shift();
      if (queue.length) {
        previewQueues.set(sessionId, queue);
      } else {
        previewQueues.delete(sessionId);
      }
    }
    previewRunning.delete(sessionId);
  }

  async function runPreviewTurn(sessionId, turn) {
    const attachments = turn.attachments || [];
    const attachmentSummary = attachments.length
      ? `\n\n${attachments.map((item) => `- ${item.name || shortFileName(item.path)}`).join('\n')}`
      : '';
    const assistantId = `${turn.turnId}-assistant`;
    applyChatEvent({ type: 'message', sessionId, turnId: turn.turnId, id: `${turn.turnId}-user`, role: 'user', content: turn.prompt, timestamp: Date.now() });
    applyChatEvent({ type: 'assistant_start', sessionId, turnId: turn.turnId, id: assistantId, role: 'assistant', phase: 'preview', timestamp: Date.now() });
    const text = `${t('misc.previewMessage')}${attachmentSummary}`;
    for (const token of text.split(' ')) {
      if (!previewRunning.has(sessionId)) return;
      await new Promise((resolve) => setTimeout(resolve, 25));
      applyChatEvent({ type: 'delta', sessionId, turnId: turn.turnId, id: assistantId, role: 'assistant', content: `${token} `, timestamp: Date.now() });
    }
    const agentToolUseId = `${turn.turnId}-agent`;
    const agentInput = {
      description: '审查 services 和 memory 层',
      prompt: '审查 internal/services 和 internal/memory 目录下的所有 Go 源文件，重点分析代码质量、错误处理、性能、可读性和重复代码。',
      subagent_type: 'explore',
      run_in_background: true,
    };
    const previewTaskId = `task-${turn.turnId}`;
    applyChatEvent({
      type: 'tool_call',
      sessionId,
      turnId: turn.turnId,
      id: `${turn.turnId}-agent-call`,
      role: 'assistant',
      toolName: 'Agent',
      toolUseId: agentToolUseId,
      toolInput: JSON.stringify(agentInput, null, 2),
      content: 'Calling Agent',
      timestamp: Date.now(),
    });
    await new Promise((resolve) => setTimeout(resolve, 350));
    applyChatEvent({
      type: 'tool',
      sessionId,
      turnId: turn.turnId,
      id: `${turn.turnId}-agent-result`,
      role: 'tool',
      toolName: 'Agent',
      toolUseId: agentToolUseId,
      toolInput: JSON.stringify(agentInput, null, 2),
      content: `Agent task "审查 services 和 memory 层" started in background.\nTask ID: ${previewTaskId}`,
      timestamp: Date.now(),
    });
    window.setTimeout(() => {
      emitPreviewEvent('task:notification', {
        taskId: previewTaskId,
        description: '审查 services 和 memory 层',
        status: 'completed',
        toolUseId: agentToolUseId,
        result: '子 Agent 已完成初步审查：建议优先收敛 services 层的错误包装，并为 memory 持久化路径补充边界测试。',
        timestamp: new Date().toISOString(),
      });
    }, 1100);
    applyChatEvent({
      type: 'tool_call',
      sessionId,
      turnId: turn.turnId,
      id: `${turn.turnId}-todo-call`,
      role: 'assistant',
      toolName: 'TodoWrite',
      toolUseId: `${turn.turnId}-todo`,
      toolInput: JSON.stringify({
        todos: [
          { id: '1', content: '梳理服务层错误处理', status: 'completed' },
          { id: '2', content: '为 memory 持久化补充边界测试', status: 'in_progress' },
          { id: '3', content: '统一 RAG 检索降级策略', status: 'pending' },
        ],
      }),
      content: 'Calling TodoWrite',
      timestamp: Date.now(),
    });
    applyChatEvent({
      type: 'tool_call',
      sessionId,
      turnId: turn.turnId,
      id: `${turn.turnId}-tool-call`,
      role: 'assistant',
      toolName: 'Read',
      toolInput: '{"target_file":"main.go"}',
      content: t('misc.previewToolCall'),
      timestamp: Date.now(),
    });
    applyChatEvent({
      type: 'tool',
      sessionId,
      turnId: turn.turnId,
      id: `${turn.turnId}-tool`,
      role: 'tool',
      toolName: 'Read',
      artifactId: `${turn.turnId}-tool-artifact`,
      artifactChars: 24000,
      artifactPreviewChars: 24,
      contentTruncated: true,
      content: '1|package main\\n2|...',
      timestamp: Date.now(),
    });
    // Simulate evidence being atomically captured mid-run so the live panel and
    // badge can be exercised without a real backend.
    recordPreviewEvidence(sessionId, {
      id: `${turn.turnId}-ev-1`,
      turnId: turn.turnId,
      source: 'tool_result',
      toolName: 'httpx',
      title: 'httpx HTTP 200',
      evidence: 'https://demo.internal/admin returned 200 with an exposed directory listing.',
      severity: 'medium',
      target: 'https://demo.internal',
      path: '/admin',
      confidence: 0.74,
      timestamp: Date.now(),
    });
    recordPreviewEvidence(sessionId, {
      id: `${turn.turnId}-ev-2`,
      turnId: turn.turnId,
      source: 'tool_result',
      toolName: 'naabu',
      title: 'naabu finding',
      evidence: '22/tcp open ssh, 80/tcp open http on demo.internal',
      severity: 'info',
      target: 'port 80',
      path: '',
      confidence: 0.72,
      timestamp: Date.now(),
    });
    savePreviewSession(sessionId);
    applyChatEvent({
      type: 'result',
      sessionId,
      turnId: turn.turnId,
      role: 'system',
      content: t('misc.previewComplete'),
      duration: 1200,
      timestamp: Date.now(),
    });
  }

  function previewToolRepositories() {
    return [
      {
        id: 'builtin-nuclei',
        name: 'Nuclei',
        repository: 'https://github.com/projectdiscovery/nuclei.git',
        category: 'Vulnerability scanning',
        description: 'Template-based vulnerability scanner for modern attack surface validation.',
        enabled: false,
        installed: false,
        builtIn: true,
      },
      {
        id: 'builtin-httpx',
        name: 'HTTPX',
        repository: 'https://github.com/projectdiscovery/httpx.git',
        category: 'HTTP probing',
        description: 'Fast HTTP toolkit for probing live hosts and collecting web metadata.',
        enabled: false,
        installed: false,
        builtIn: true,
      },
      {
        id: 'builtin-ffuf',
        name: 'ffuf',
        repository: 'https://github.com/ffuf/ffuf.git',
        category: 'Fuzzing',
        description: 'Fast web fuzzer for content discovery and parameter testing.',
        enabled: false,
        installed: false,
        builtIn: true,
      },
    ];
  }

  function savePreviewSession(id) {
    const sessions = JSON.parse(localStorage.getItem(historyKey) || '[]').filter((item) => item.id !== id);
    const userMessage = state.messages.find((item) => item.role === 'user')?.content || t('misc.previewSession');
    const existing = JSON.parse(localStorage.getItem(historyKey) || '[]').find((item) => item.id === id);
    const tokenEvents = [...(existing?.tokenEvents || [])];
    const turnIds = new Set(tokenEvents.map((event) => event.turnId).filter(Boolean));
    const latestTurnId = [...state.messages].reverse().find((item) => item.turnId)?.turnId || `preview-turn-${Date.now()}`;
    if (!turnIds.has(latestTurnId)) {
      const inputTokens = estimatePreviewTokens(state.messages.filter((item) => item.turnId === latestTurnId && (item.role === 'user' || item.type === 'tool')));
      const outputTokens = estimatePreviewTokens(state.messages.filter((item) => item.turnId === latestTurnId && item.role === 'assistant'));
      tokenEvents.push({
        timestamp: Date.now(),
        sessionId: id,
        turnId: latestTurnId,
        provider: state.settings.provider,
        model: state.settings.model,
        inputTokens,
        outputTokens,
        totalTokens: inputTokens + outputTokens,
        estimated: true,
      });
    }
    const usage = tokenEvents.reduce((total, event) => ({
      inputTokens: total.inputTokens + Math.max(0, Number(event.inputTokens || 0)),
      outputTokens: total.outputTokens + Math.max(0, Number(event.outputTokens || 0)),
      totalTokens: total.totalTokens + Math.max(0, Number(event.totalTokens || 0)),
      estimated: true,
      updatedAt: Math.max(total.updatedAt || 0, Number(event.timestamp || 0)),
    }), { inputTokens: 0, outputTokens: 0, totalTokens: 0, estimated: true, updatedAt: 0 });
    state.sessionUsageById = { ...state.sessionUsageById, [id]: usage };
    sessions.unshift({
      id,
      title: userMessage.length > 24 ? `${userMessage.slice(0, 24)}...` : userMessage,
      updatedAt: Date.now(),
      count: state.messages.length,
      messages: state.messages,
      artifacts: previewArtifactsForSession(id),
      usage,
      tokenEvents,
    });
    localStorage.setItem(historyKey, JSON.stringify(sessions.slice(0, 50)));
  }

  function previewArtifactsForSession(id) {
    const artifacts = {};
    state.messages.forEach((message) => {
      if (!message.artifactId) return;
      artifacts[message.artifactId] = {
        id: message.artifactId,
        sessionId: id,
        messageId: message.id || '',
        kind: 'chat',
        toolName: message.toolName || '',
        toolUseId: message.toolUseId || '',
        content: [
          '1|package main',
          '2|',
          '3|func main() {',
          '4|  // preview artifact content',
          '5|}',
          '',
          '...完整工具输出预览内容...',
        ].join('\n'),
        originalChars: message.artifactChars || 0,
        previewChars: message.artifactPreviewChars || 0,
        createdAt: Date.now(),
      };
    });
    return artifacts;
  }

  function estimatePreviewTokens(messages) {
    const text = (Array.isArray(messages) ? messages : [])
      .map((message) => `${message.role || message.type || ''} ${message.content || ''} ${message.toolInput || ''}`)
      .join('\n');
    return Math.max(1, Math.round(text.length / 4));
  }
}
