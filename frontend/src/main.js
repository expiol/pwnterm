import './style.css';
import * as DesktopApp from '../wailsjs/go/main/DesktopApp';
import { EventsOn } from '../wailsjs/runtime/runtime';

const backend = createBackend();

const state = {
  settings: {
    provider: 'openai',
    baseUrl: 'https://api.openai.com/v1',
    apiKey: '',
    model: 'gpt-4o-mini',
    cwd: '',
  },
  messages: [],
  sessions: [],
  activeSessionId: '',
  busy: false,
  streamingMessageId: '',
  activeTab: 'chat',
  status: '',
  composerText: '',
  commandMenuOpen: false,
  commandIndex: 0,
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
    detail: '在授权范围内构造攻击路径和验证清单',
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

const app = document.querySelector('#app');

let renderScheduled = false;
let scheduledStickToBottom = false;
let scrollScheduled = false;

function render(options = {}) {
  app.innerHTML = `
    <main class="shell">
      <aside class="rail" aria-label="快捷导航">
        <div class="traffic-lights" aria-hidden="true">
          <span class="red"></span>
          <span class="yellow"></span>
          <span class="green"></span>
        </div>
        <div class="rail-stack">
          ${railButton('chat', '攻防会话', iconTerminal())}
          ${railButton('settings', '模型接入', iconSettings())}
        </div>
        <div class="rail-bottom">
          <span class="rail-status ${state.settings.apiKey ? 'ok' : ''}" title="${state.settings.apiKey ? '凭证已装载' : '等待凭证'}"></span>
        </div>
      </aside>
      ${renderSidebar()}
      <section class="workspace ${state.activeTab === 'settings' ? 'settings-workspace' : 'chat-workspace'}">
        ${state.activeTab === 'settings' ? renderSettings() : renderChat()}
      </section>
    </main>
  `;

  bindShellEvents();
  if (state.activeTab === 'settings') {
    bindSettingsEvents();
  } else {
    bindChatEvents();
    if (options.stickToBottom) {
      scrollMessagesToBottom();
    }
  }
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
          <p>${state.activeTab === 'settings' ? '模型接入配置' : '安全验证工作台'}</p>
        </div>
      </section>
      ${state.activeTab === 'settings' ? renderSettingsSidebar() : renderChatSidebar()}
    </aside>
  `;
}

function renderChatSidebar() {
  return `
    <nav class="nav" aria-label="主导航">
      ${navButton('chat', '实时会话', iconChat())}
    </nav>
    ${renderHistoryPanel()}
    <section class="connection-card">
      <span class="section-label">接入状态</span>
      <div class="connection-row">
        <span class="status-dot ${state.settings.apiKey ? 'ok' : ''}"></span>
        <strong>${state.settings.apiKey ? '凭证已装载' : '等待 API 凭证'}</strong>
      </div>
      <p>${escapeHtml(shortUrl(state.settings.baseUrl))}</p>
    </section>
  `;
}

function renderSettingsSidebar() {
  const s = state.settings;
  return `
    <nav class="settings-nav" aria-label="设置分组">
      ${settingsNavItem('settings-general', 'General', '模型与保存位置', iconShield())}
      ${settingsNavItem('settings-provider', 'Provider', s.provider === 'anthropic' ? 'Anthropic Messages' : 'OpenAI Compatible', iconPulse())}
      ${settingsNavItem('settings-credentials', 'Credentials', s.apiKey ? 'API key configured' : 'Token required', iconSettings())}
      ${settingsNavItem('settings-local', 'Local', shortPath(s.cwd || ''), iconTerminal())}
    </nav>
    <section class="settings-summary">
      <span class="section-label">当前接入</span>
      <strong>${escapeHtml(s.model || '未配置模型')}</strong>
      <p>${escapeHtml(shortUrl(s.baseUrl))}</p>
      <div class="connection-row">
        <span class="status-dot ${s.apiKey ? 'ok' : ''}"></span>
        <span>${s.apiKey ? '凭证已装载' : '等待 API 凭证'}</span>
      </div>
    </section>
  `;
}

function settingsNavItem(target, label, detail, icon) {
  return `
    <button class="settings-nav-item" type="button" data-settings-target="${target}" title="${escapeAttr(label)}">
      ${icon}
      <span>
        <strong>${escapeHtml(label)}</strong>
        <small>${escapeHtml(detail || '')}</small>
      </span>
    </button>
  `;
}

function renderHistoryPanel() {
  const sessions = Array.isArray(state.sessions) ? state.sessions : [];
  const list = sessions.length
    ? sessions.map(renderSessionItem).join('')
    : '<p class="history-empty">暂无历史会话</p>';
  return `
    <section class="history-panel">
      <div class="history-head">
        <span class="section-label">历史会话</span>
        <div class="history-actions">
          <button class="history-action" id="new-session" title="创建空对话" aria-label="创建空对话" ${state.busy ? 'disabled' : ''}>${iconPlus()}</button>
          <button class="history-action" id="refresh-history" title="刷新历史">${iconReset()}</button>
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
  return `
    <article class="history-item ${active ? 'active' : ''}" data-session-id="${escapeAttr(session.id)}">
      <button class="history-open" data-open-session="${escapeAttr(session.id)}" title="打开会话">
        <strong>${escapeHtml(session.title || '未命名安全会话')}</strong>
        <span>${formatHistoryTime(session.updatedAt)} · ${Number(session.count || 0)} 条</span>
      </button>
      <button class="history-delete" data-delete-session="${escapeAttr(session.id)}" title="删除会话">${iconTrash()}</button>
    </article>
  `;
}

function renderChat() {
  return `
    <header class="topbar">
      <div class="topbar-title">
        <span class="eyebrow">Security Operations</span>
        <h2>交互式安全验证</h2>
        <p>目标线索、文件证据、工具回显与模型研判会实时汇入当前验证链路。</p>
      </div>
      <div class="toolbar">
        <button class="ghost-button" id="new-chat" title="创建空对话" ${state.busy ? 'disabled' : ''}>${iconPlus()} 新建</button>
        <button class="ghost-button" id="reset-chat" title="清空当前会话" ${state.busy ? 'disabled' : ''}>${iconReset()} 清空</button>
        ${state.busy ? `<button class="danger-button" id="stop-stream" title="停止当前流式任务">${iconStop()} 停止</button>` : ''}
      </div>
    </header>
    <section class="session-grid">
      <div class="messages" id="messages">
        ${state.messages.length ? state.messages.map(renderMessage).join('') : renderEmptyState()}
      </div>
    </section>
    <form class="composer" id="composer">
      <div class="composer-input">
        <div class="command-menu-slot">${renderCommandMenu()}</div>
        <div class="composer-hint-slot">${renderCommandHint()}</div>
        <textarea id="prompt" rows="2" placeholder="输入 / 选择任务模式，或直接描述要验证的目标、日志、代码路径..." ${state.busy ? 'disabled' : ''}>${escapeHtml(state.composerText)}</textarea>
      </div>
      <button class="send-button" type="submit" ${state.busy ? 'disabled' : ''}>
        ${state.busy ? `${iconSpinner()} 执行中` : `${iconSend()} 运行`}
      </button>
    </form>
  `;
}

function renderEmptyState() {
  return `
    <section class="empty-state">
      <div class="empty-icon">${iconShield()}</div>
      <h2>启动一条验证链路</h2>
      <p>用 slash 命令选择研判模式，再提交资产线索、漏洞现象、日志片段或代码路径。模型推理、工具调用、证据回显和结论边界会进入同一条时间线。</p>
      <div class="prompt-samples">
        <button type="button" data-sample="/analysis 分析当前项目中可能的命令执行风险，并说明需要重点查看哪些文件。">/analysis 命令执行风险</button>
        <button type="button" data-sample="/audit 读取最近修改的认证相关代码，检查是否存在鉴权绕过。">/audit 鉴权绕过检查</button>
        <button type="button" data-sample="/attack 帮我梳理这个项目的攻击面，并给出优先验证清单。">/attack 攻击面梳理</button>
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
    return renderTrace(message, message.content || 'Completed', message.duration ? `${(message.duration / 1000).toFixed(2)}s` : '');
  }
  if (type === 'error') {
    return renderTrace(message, message.content || 'Error', 'error');
  }

  const role = message.role || 'system';
  const title = role === 'assistant' ? '安全助手' : role === 'user' ? '操作者' : '系统';
  const streaming = state.busy && message.id === state.streamingMessageId;
  return `
    <article class="message ${escapeHtml(role)}" data-message-id="${escapeAttr(message.id || '')}">
      <div class="avatar">${role === 'assistant' ? 'AI' : role === 'user' ? 'OP' : 'SYS'}</div>
      <div class="bubble">
        <div class="message-meta">
          <strong>${title}</strong>
          <span>${formatTime(message.timestamp)}</span>
        </div>
        <div class="message-text">${formatContent(message.content || '')}${streaming ? '<span class="cursor"></span>' : ''}</div>
      </div>
    </article>
  `;
}

function renderCommandMenu() {
  const matches = filteredSlashCommands();
  if (!state.commandMenuOpen || state.busy || !matches.length) return '';
  return `
    <div class="command-menu" role="listbox" aria-label="安全任务模式">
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
      <span>${escapeHtml(command.label)}模式已装载：${escapeHtml(command.detail)}</span>
    </div>
  `;
}

function renderAssistantActivity(message) {
  const command = slashCommandById(message.mode || '') || slashCommandByPhase(message.phase || '') || {
    label: '安全研判',
    command: '/analysis',
    detail: '正在构建证据链与验证路径',
    accent: 'analysis',
  };
  const steps = activityStepsForCommand(command.id);
  return `
    <article class="activity-card ${escapeAttr(command.accent)}">
      <div class="activity-signal" aria-hidden="true">
        <span></span>
        <span></span>
        <span></span>
      </div>
      <div class="activity-body">
        <div class="activity-head">
          <strong>${escapeHtml(command.label)}引擎运行中</strong>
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

function renderTrace(message, title, detail) {
  return `
    <article class="trace ${message.type === 'error' ? 'error' : ''}">
      <span class="trace-line"></span>
      <span class="trace-dot"></span>
      <div>
        <strong>${escapeHtml(title)}</strong>
        ${detail ? `<span>${escapeHtml(detail)}</span>` : ''}
      </div>
    </article>
  `;
}

function renderToolCall(message) {
  return `
    <article class="tool-card pending">
      <div class="tool-icon">${iconTool()}</div>
      <div class="tool-body">
        <div class="tool-header">
          <strong>${escapeHtml(message.toolName || 'Tool')}</strong>
          <span>工具调用已发起</span>
        </div>
        ${message.toolInput ? `<pre>${escapeHtml(prettyJSON(message.toolInput))}</pre>` : ''}
      </div>
    </article>
  `;
}

function renderToolResult(message) {
  return `
    <article class="tool-card">
      <div class="tool-icon">${iconCheck()}</div>
      <div class="tool-body">
        <div class="tool-header">
          <strong>${escapeHtml(message.toolName || 'Tool result')}</strong>
          <span>${formatTime(message.timestamp)}</span>
        </div>
        <pre>${escapeHtml(message.content || '')}</pre>
      </div>
    </article>
  `;
}

function renderSettings() {
  const s = state.settings;
  return `
    <header class="topbar">
      <div class="topbar-title">
        <span class="eyebrow">Model Gateway</span>
        <h2>模型网关与凭证</h2>
        <p>接入 OpenAI 兼容、Anthropic 或第三方中转服务，作为安全验证任务的推理后端。</p>
      </div>
      <button class="ghost-button" id="test-connection">${iconPulse()} 探测链路</button>
    </header>
    <section class="settings-page">
      <form class="settings-panel" id="settings-form">
        <div class="form-section" id="settings-general">
          <div>
            <h3>推理链路</h3>
            <p>配置会保存在项目内 <code>.autopentest-go/config.json</code>，便于像安全工具配置一样随项目隔离。</p>
          </div>
          <div class="settings-grid">
            <label id="settings-provider">
              <span>服务类型</span>
              <select name="provider">
                <option value="openai" ${s.provider === 'openai' ? 'selected' : ''}>OpenAI 兼容接口</option>
                <option value="anthropic" ${s.provider === 'anthropic' ? 'selected' : ''}>Anthropic</option>
              </select>
            </label>
            <label>
              <span>模型标识</span>
              <input name="model" value="${escapeAttr(s.model)}" placeholder="mimo-v2.5-pro" />
            </label>
            <label class="span-2">
              <span>Base URL</span>
              <input name="baseUrl" value="${escapeAttr(s.baseUrl)}" placeholder="https://api.example.com/v1" />
            </label>
            <label class="span-2" id="settings-credentials">
              <span>API Key / Token</span>
              <input name="apiKey" value="${escapeAttr(s.apiKey)}" type="password" autocomplete="off" placeholder="第三方 token 或 OpenAI/Anthropic key" />
            </label>
          </div>
        </div>
        <div class="form-section" id="settings-local">
          <div>
            <h3>本地上下文</h3>
            <p>指定本地工具进行文件读取、代码分析时使用的工作目录。</p>
          </div>
          <div class="settings-grid">
            <label class="span-2">
              <span>工作目录</span>
              <input name="cwd" value="${escapeAttr(s.cwd)}" />
            </label>
          </div>
        </div>
        <footer class="settings-actions">
          <button class="send-button" type="submit">${iconSave()} 保存网关</button>
          <p id="settings-status" aria-live="polite">${escapeHtml(state.status || '')}</p>
        </footer>
      </form>
    </section>
  `;
}

function bindShellEvents() {
  document.querySelectorAll('[data-tab]').forEach((button) => {
    button.addEventListener('click', () => {
      state.activeTab = button.dataset.tab;
      render({ stickToBottom: state.activeTab === 'chat' });
    });
  });

  document.querySelectorAll('[data-settings-target]').forEach((button) => {
    button.addEventListener('click', () => {
      document.querySelector(`#${button.dataset.settingsTarget}`)?.scrollIntoView({
        behavior: 'smooth',
        block: 'start',
      });
    });
  });

  document.querySelector('#refresh-history')?.addEventListener('click', async () => {
    await refreshSessions();
    render({ stickToBottom: state.activeTab === 'chat' });
  });

  document.querySelector('#new-session')?.addEventListener('click', startEmptyConversation);

  document.querySelectorAll('[data-open-session]').forEach((button) => {
    button.addEventListener('click', async () => {
      if (state.busy) return;
      const session = await backend.LoadSession(button.dataset.openSession);
      state.activeTab = 'chat';
      state.activeSessionId = session.id || '';
      state.messages = session.messages || [];
      state.streamingMessageId = '';
      await refreshSessions();
      render({ stickToBottom: true });
    });
  });

  document.querySelectorAll('[data-delete-session]').forEach((button) => {
    button.addEventListener('click', async (event) => {
      event.stopPropagation();
      if (state.busy) return;
      const id = button.dataset.deleteSession;
      await backend.DeleteSession(id);
      if (state.activeSessionId === id) {
        state.activeSessionId = '';
        state.messages = [];
        state.streamingMessageId = '';
      }
      await refreshSessions();
      render({ stickToBottom: true });
    });
  });
}

function bindChatEvents() {
  document.querySelector('#new-chat')?.addEventListener('click', startEmptyConversation);
  document.querySelector('#reset-chat')?.addEventListener('click', startEmptyConversation);

  document.querySelector('#stop-stream')?.addEventListener('click', async () => {
    await backend.StopStreaming?.();
    state.busy = false;
    state.streamingMessageId = '';
    render({ stickToBottom: true });
  });

  document.querySelector('#composer')?.addEventListener('submit', async (event) => {
    event.preventDefault();
    await sendPrompt();
  });

  const promptEl = document.querySelector('#prompt');
  promptEl?.addEventListener('input', (event) => {
    state.composerText = event.target.value;
    updateCommandState();
    updateComposerAssist();
  });

  promptEl?.addEventListener('keydown', async (event) => {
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
      if (!promptEl || state.busy) return;
      promptEl.value = button.dataset.sample || '';
      state.composerText = promptEl.value;
      updateCommandState();
      updateComposerAssist();
      promptEl.focus();
    });
  });
}

async function startEmptyConversation() {
  if (state.busy) return;
  await backend.ResetConversation();
  state.messages = [];
  state.activeSessionId = '';
  state.streamingMessageId = '';
  state.composerText = '';
  state.commandMenuOpen = false;
  state.commandIndex = 0;
  state.busy = false;
  state.activeTab = 'chat';
  await refreshSessions();
  render({ stickToBottom: true });
}

async function sendPrompt() {
  const promptEl = document.querySelector('#prompt');
  const prompt = promptEl.value.trim();
  if (!prompt || state.busy) return;

  state.busy = true;
  state.streamingMessageId = '';
  state.commandMenuOpen = false;
  state.commandIndex = 0;
  state.composerText = '';
  promptEl.value = '';
  render({ stickToBottom: true });
  try {
    await backend.SendMessageStream(prompt);
  } catch (error) {
    state.busy = false;
    state.streamingMessageId = '';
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
    const settings = readSettingsForm();
    try {
      await backend.SaveSettings(settings);
      state.settings = settings;
      state.status = '配置已保存';
      render();
      setTimeout(() => {
        state.status = '';
        if (state.activeTab === 'settings') render();
      }, 1800);
    } catch (error) {
      state.status = error?.message || String(error);
      render();
    }
  });

  document.querySelector('#test-connection')?.addEventListener('click', async () => {
    state.status = '正在探测模型链路...';
    render();
    try {
      const result = await backend.TestConnection(readSettingsForm());
      state.status = `链路正常：${result}`;
    } catch (error) {
      state.status = error?.message || String(error);
    }
    render();
  });
}

function readSettingsForm() {
  const form = document.querySelector('#settings-form');
  const data = new FormData(form);
  return {
    provider: String(data.get('provider') || 'openai').trim(),
    baseUrl: String(data.get('baseUrl') || '').trim(),
    apiKey: String(data.get('apiKey') || '').trim(),
    model: String(data.get('model') || '').trim(),
    cwd: String(data.get('cwd') || '').trim(),
  };
}

function applyChatEvent(message) {
  if (!message) return;
  if (message.sessionId) {
    state.activeSessionId = message.sessionId;
  }
  if (message.type === 'delta') {
    const id = message.id || state.streamingMessageId || `assistant-${Date.now()}`;
    state.streamingMessageId = id;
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
    if (updateStreamingMessageElement(id, current.content)) {
      scrollMessagesToBottom();
      return;
    }
  } else if (message.type === 'assistant_start') {
    state.streamingMessageId = message.id || '';
    if (!state.messages.some((item) => item.id === message.id)) {
      state.messages.push(message);
    }
  } else {
    state.messages.push(message);
    if (message.type === 'result' || message.type === 'error') {
      state.busy = false;
      state.streamingMessageId = '';
      refreshSessions().then(() => scheduleRender({ stickToBottom: state.activeTab === 'chat' }));
    }
  }
  scheduleRender({ stickToBottom: state.activeTab === 'chat' });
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
    messages.scrollTop = messages.scrollHeight;
    requestAnimationFrame(() => {
      const latestMessages = document.querySelector('#messages');
      if (latestMessages) {
        latestMessages.scrollTop = latestMessages.scrollHeight;
      }
      scrollScheduled = false;
    });
  });
}

async function refreshSessions() {
  try {
    const sessions = await backend.ListSessions();
    state.sessions = Array.isArray(sessions) ? sessions : [];
  } catch {
    state.sessions = [];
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
  const matches = slashCommands.filter((command) => {
    return command.command.slice(1).startsWith(normalized) || command.label.toLowerCase().includes(normalized);
  });
  return matches.length ? matches : slashCommands;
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
  return slashCommands.find((command) => command.command === `/${match[1].toLowerCase()}`) || null;
}

function slashCommandById(id) {
  return slashCommands.find((command) => command.id === id) || null;
}

function slashCommandByPhase(phase) {
  const normalized = String(phase || '').replace(/^mode-/, '');
  return slashCommandById(normalized);
}

function activityStepsForCommand(id) {
  switch (id) {
    case 'attack':
      return ['枚举入口', '建立攻击路径', '校验可利用边界'];
    case 'audit':
      return ['追踪数据流', '定位信任边界', '沉淀漏洞证据'];
    case 'triage':
      return ['收敛告警', '评估影响面', '生成处置优先级'];
    case 'report':
      return ['归档证据', '组织风险叙事', '生成修复建议'];
    case 'analysis':
    default:
      return ['聚合上下文', '识别风险信号', '规划验证动作'];
  }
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
  return new Date(timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function formatHistoryTime(timestamp) {
  if (!timestamp) return '刚刚';
  const date = new Date(timestamp);
  const now = new Date();
  if (date.toDateString() === now.toDateString()) {
    return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  }
  return date.toLocaleDateString([], { month: '2-digit', day: '2-digit' });
}

function shortUrl(value) {
  if (!value) return 'No endpoint configured';
  return value.replace(/^https?:\/\//, '').replace(/\/$/, '');
}

function shortPath(value) {
  if (!value) return '未设置工作目录';
  const normalized = String(value).replaceAll('\\', '/');
  const parts = normalized.split('/').filter(Boolean);
  if (parts.length <= 2) return normalized;
  return `.../${parts.slice(-2).join('/')}`;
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

function iconSpinner() {
  return '<svg class="spin" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2a10 10 0 1 1-9.5 13h3A7 7 0 1 0 12 5z"/></svg>';
}

function iconSpark() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="m12 2 2.2 6.8L21 11l-6.8 2.2L12 20l-2.2-6.8L3 11l6.8-2.2z"/></svg>';
}

function iconTool() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="m14.7 6.3 3 3L9 18H6v-3zM16 5l1.5-1.5a2.1 2.1 0 0 1 3 3L19 8z"/></svg>';
}

function iconCheck() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="m9.5 16.6-4.1-4.1L4 14l5.5 5.5L21 8l-1.4-1.5z"/></svg>';
}

function iconPulse() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 13h4l2-6 4 12 2-6h6v-2h-7.4l-.6 1.8L9 1 5.6 11H3z"/></svg>';
}

function iconSave() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 3h12l2 2v16H5zm2 2v5h9V5zm2 11v3h6v-3z"/></svg>';
}

function iconTrash() {
  return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M8 4h8l1 2h4v2H3V6h4zm-2 6h12l-1 11H7zm4 2v7h2v-7zm4 0v7h2v-7z"/></svg>';
}

async function bootstrap() {
  try {
    state.settings = await backend.GetSettings();
    await refreshSessions();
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

function createBackend() {
  if (window.go?.main?.DesktopApp) {
    return {
      ...DesktopApp,
      EventsOn,
    };
  }

  const storageKey = 'autopentest-go-settings';
  const historyKey = 'autopentest-go-history';
  return {
    async GetSettings() {
      const saved = localStorage.getItem(storageKey);
      return saved ? JSON.parse(saved) : state.settings;
    },
    async SaveSettings(settings) {
      localStorage.setItem(storageKey, JSON.stringify(settings));
    },
    async SendMessageStream(prompt) {
      const sessionId = state.activeSessionId || `preview-${Date.now()}`;
      state.activeSessionId = sessionId;
      applyChatEvent({ type: 'message', sessionId, id: `preview-user-${Date.now()}`, role: 'user', content: prompt, timestamp: Date.now() });
      applyChatEvent({ type: 'assistant_start', sessionId, id: 'preview-assistant', role: 'assistant', phase: 'preview', timestamp: Date.now() });
      const text = '这是安全工作台预览：模型判断会逐段流式输出，工具调用和工具结果会进入同一条验证时间线。';
      for (const token of text.split(' ')) {
        await new Promise((resolve) => setTimeout(resolve, 25));
        applyChatEvent({ type: 'delta', sessionId, id: 'preview-assistant', role: 'assistant', content: `${token} `, timestamp: Date.now() });
      }
      applyChatEvent({
        type: 'tool_call',
        sessionId,
        id: 'preview-tool-call',
        role: 'assistant',
        toolName: 'Read',
        toolInput: '{"target_file":"main.go"}',
        content: '调用 Read',
        timestamp: Date.now(),
      });
      applyChatEvent({
        type: 'tool',
        sessionId,
        id: 'preview-tool',
        role: 'tool',
        toolName: 'Read',
        content: '1|package main\\n2|...',
        timestamp: Date.now(),
      });
      savePreviewSession(sessionId);
      applyChatEvent({
        type: 'result',
        sessionId,
        role: 'system',
        content: '验证完成：1 轮 · 预览',
        duration: 1200,
        timestamp: Date.now(),
      });
      return 'preview';
    },
    async ResetConversation() {
      state.activeSessionId = '';
    },
    async StopStreaming() {},
    async ListSessions() {
      return JSON.parse(localStorage.getItem(historyKey) || '[]');
    },
    async LoadSession(id) {
      const sessions = JSON.parse(localStorage.getItem(historyKey) || '[]');
      return sessions.find((item) => item.id === id) || { id, messages: [] };
    },
    async DeleteSession(id) {
      const sessions = JSON.parse(localStorage.getItem(historyKey) || '[]').filter((item) => item.id !== id);
      localStorage.setItem(historyKey, JSON.stringify(sessions));
    },
    async TestConnection(settings) {
      return `${settings.provider || 'provider'} / ${settings.model || 'model'}`;
    },
    EventsOn() {
      return () => {};
    },
  };

  function savePreviewSession(id) {
    const sessions = JSON.parse(localStorage.getItem(historyKey) || '[]').filter((item) => item.id !== id);
    const userMessage = state.messages.find((item) => item.role === 'user')?.content || '预览会话';
    sessions.unshift({
      id,
      title: userMessage.length > 24 ? `${userMessage.slice(0, 24)}...` : userMessage,
      updatedAt: Date.now(),
      count: state.messages.length,
      messages: state.messages,
    });
    localStorage.setItem(historyKey, JSON.stringify(sessions.slice(0, 50)));
  }
}
