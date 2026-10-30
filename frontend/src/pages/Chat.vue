<script setup>
import { computed, nextTick, onMounted, onUnmounted, reactive, ref, watch } from 'vue'
import { api, events, isDesktop, onEvent } from '../lib/bridge.js'
import { emit } from '../lib/bus.js'
import { prettyJson, relTime, renderMarkdown, severityOf } from '../lib/format.js'

defineProps({ taskId: { type: String, default: '' } })

const sessions = ref([])
const sessionsLoading = ref(true)
const opening = ref(false)
const sessionId = ref('')
const sessionTitle = ref('')
const messages = ref([])
const streaming = ref(false)
const submitting = ref(false)
const prompt = ref('')
const logRef = ref(null)
const inputRef = ref(null)
const stick = ref(true)
const permissions = ref([])
const feedback = reactive({})

let offs = []
let seq = 0
let sessionTimer = 0

const errText = (err) => (err && err.message ? err.message : String(err || '未知错误'))
const uid = (prefix) => `${prefix}-${Date.now().toString(36)}-${++seq}`
const busy = computed(() => streaming.value || submitting.value)
const currentPermission = computed(() => permissions.value[0] || null)
const pendingPermissionCount = computed(() => permissions.value.length)
const desktop = isDesktop()

function truncateText(value, max) {
  const text = String(value ?? '')
  return text.length > max ? `${text.slice(0, max)}…` : text
}
function parseInput(raw) {
  if (!raw) return null
  if (typeof raw === 'object') return raw
  try {
    return JSON.parse(raw)
  } catch {
    return null
  }
}
function toolSummary(card) {
  const input = parseInput(card.toolInput)
  if (input && typeof input === 'object') {
    const value =
      input.command ||
      input.file_path ||
      input.path ||
      input.url ||
      input.query ||
      input.description ||
      input.pattern
    if (value) return truncateText(String(value), 72)
  }
  const text = String(card.toolInput || '').replace(/\s+/g, ' ').trim()
  return text ? truncateText(text, 72) : card.toolUseId || ''
}
function toolStatusText(card) {
  if (card.result === null || card.result === undefined) return '运行中…'
  return card.isError ? '失败' : '完成'
}
function msgRoleClass(message) {
  if (message.type === 'tool') return 'assistant'
  return message.role === 'user' ? 'user' : 'assistant'
}
function toggleTool(card) {
  card.open = !card.open
}

// ---------------------------------------------------------------------------
// Reducer: history (OpenSession) and live (chat:event) share the same shapes.

function startAssistant(id) {
  // A new assistant_start means the previous streaming bubble belongs to an
  // earlier turn and can be finalised.
  for (let index = 0; index < messages.value.length; index += 1) {
    const item = messages.value[index]
    if (item.type === 'assistant' && item.streaming && item.id !== id) item.streaming = false
  }
  if (id) {
    const existing = messages.value.find((item) => item.type === 'assistant' && item.id === id)
    if (existing) {
      existing.streaming = true
      return existing
    }
  }
  messages.value.push({
    key: uid('assistant'),
    id: id || uid('assistant'),
    type: 'assistant',
    role: 'assistant',
    content: '',
    streaming: true,
  })
  return messages.value[messages.value.length - 1]
}

function findStreamingAssistant(id) {
  for (let index = messages.value.length - 1; index >= 0; index -= 1) {
    const item = messages.value[index]
    if (item.type !== 'assistant' || !item.streaming) continue
    if (!id || item.id === id) return item
  }
  return null
}

function findAssistantById(id) {
  if (!id) return null
  for (let index = messages.value.length - 1; index >= 0; index -= 1) {
    const item = messages.value[index]
    if (item.type === 'assistant' && item.id === id) return item
  }
  return null
}

function findToolCard(toolUseId) {
  if (!toolUseId) return null
  for (let index = messages.value.length - 1; index >= 0; index -= 1) {
    const item = messages.value[index]
    if (item.type === 'tool' && item.toolUseId === toolUseId) return item
  }
  return null
}

function pushText(role, content) {
  messages.value.push({
    key: uid('text'),
    type: 'text',
    role: role || 'assistant',
    content: String(content || ''),
  })
}

function pushNotice(content, level = 'system') {
  if (!String(content || '').trim()) return
  messages.value.push({
    key: uid('notice'),
    type: 'notice',
    level,
    content: String(content),
  })
}

function pushToolCard(message) {
  messages.value.push({
    key: uid('tool'),
    type: 'tool',
    toolName: message.toolName || '工具',
    toolInput: message.toolInput || '',
    toolUseId: message.toolUseId || message.id || '',
    result: null,
    isError: false,
    open: false,
  })
  return messages.value[messages.value.length - 1]
}

function finalizeStreaming() {
  for (let index = 0; index < messages.value.length; index += 1) {
    const item = messages.value[index]
    if (item.type === 'assistant' && item.streaming) item.streaming = false
  }
}

// Applies one ChatMessage. `history` suppresses live-only side effects.
function applyChatMessage(raw, { history = false } = {}) {
  if (!raw || typeof raw !== 'object') return
  const type = String(raw.type || (raw.role ? 'text' : '')).toLowerCase()
  const content = typeof raw.content === 'string' ? raw.content : ''

  switch (type) {
    case 'assistant_start': {
      startAssistant(raw.id)
      if (!history) streaming.value = true
      return
    }
    case 'delta': {
      const target = findStreamingAssistant(raw.id) || startAssistant(raw.id)
      target.content = `${target.content || ''}${content}`
      if (!history) streaming.value = true
      return
    }
    case 'text':
    case 'message': {
      const existing = findAssistantById(raw.id)
      if (existing) {
        if (content) existing.content = content
        existing.streaming = false
        return
      }
      if (!content.trim()) return
      pushText(raw.role || (type === 'text' ? 'assistant' : 'assistant'), content)
      return
    }
    case 'tool_use':
    case 'tool_call': {
      const toolUseId = raw.toolUseId || raw.id || ''
      const duplicate = toolUseId
        ? messages.value.find((item) => item.type === 'tool' && item.toolUseId === toolUseId)
        : null
      if (!duplicate) pushToolCard(raw)
      if (!history) streaming.value = true
      return
    }
    case 'tool_result':
    case 'tool': {
      const toolUseId = raw.toolUseId || ''
      let card = findToolCard(toolUseId)
      if (!card) {
        card = pushToolCard(raw)
      }
      card.result = content
      card.isError = !!raw.isError
      if (raw.toolName) card.toolName = raw.toolName
      if (raw.toolInput) card.toolInput = raw.toolInput
      if (!history) streaming.value = true
      return
    }
    case 'system': {
      pushNotice(content, 'system')
      return
    }
    case 'error': {
      pushNotice(content || '执行出错', 'error')
      finalizeStreaming()
      if (!history) streaming.value = false
      return
    }
    case 'permission_decision': {
      pushNotice(content, 'system')
      return
    }
    case 'result': {
      finalizeStreaming()
      if (!history) streaming.value = false
      return
    }
    default:
      // Unknown event types degrade gracefully: a role + content becomes text.
      if (raw.role && content.trim() && ['user', 'assistant', 'system'].includes(raw.role)) {
        pushText(raw.role, content)
      }
  }
}

// ---------------------------------------------------------------------------
// Sessions

function mapSessionSummary(summary) {
  return {
    ...summary,
    messageCount: summary.messageCount ?? summary.count ?? 0,
  }
}

async function loadSessions(silent = false) {
  if (!silent) sessionsLoading.value = true
  try {
    const list = await api.ListSessions()
    sessions.value = (Array.isArray(list) ? list : []).map(mapSessionSummary)
  } catch (err) {
    emit('toast', { message: `加载会话失败：${errText(err)}`, kind: 'error' })
  } finally {
    if (!silent) sessionsLoading.value = false
  }
}

function scheduleSessionRefresh() {
  window.clearTimeout(sessionTimer)
  sessionTimer = window.setTimeout(() => loadSessions(true), 1200)
}

async function startSession() {
  if (opening.value) return null
  opening.value = true
  try {
    const session = await api.StartSession()
    const id = session?.id || ''
    const summary = mapSessionSummary({
      id,
      title: session?.title || '新会话',
      updatedAt: Date.now(),
      messageCount: 0,
    })
    sessions.value = [summary, ...sessions.value.filter((item) => item.id !== id)]
    sessionId.value = id
    sessionTitle.value = summary.title
    messages.value = []
    permissions.value = []
    streaming.value = false
    stick.value = true
    if (Array.isArray(session?.messages) && session.messages.length) {
      for (const message of session.messages) applyChatMessage(message, { history: true })
      finalizeStreaming()
      for (let index = 0; index < messages.value.length; index += 1) {
        if (messages.value[index].type === 'assistant') messages.value[index].streaming = false
      }
    }
    await nextTick()
    scrollToBottom()
    return session
  } catch (err) {
    emit('toast', { message: `新建会话失败：${errText(err)}`, kind: 'error' })
    return null
  } finally {
    opening.value = false
  }
}

async function openSession(id) {
  if (!id || opening.value) return
  if (id === sessionId.value && messages.value.length) return
  opening.value = true
  try {
    const session = await api.OpenSession(id)
    if (!session) throw new Error('会话不存在')
    sessionId.value = session.id || id
    sessionTitle.value = session.title || '会话'
    messages.value = []
    permissions.value = []
    streaming.value = false
    for (const message of session.messages || []) applyChatMessage(message, { history: true })
    // A persisted turn may end without a result event; never leave a bubble
    // blinking after a reload.
    for (let index = 0; index < messages.value.length; index += 1) {
      if (messages.value[index].type === 'assistant') messages.value[index].streaming = false
    }
    stick.value = true
    const index = sessions.value.findIndex((item) => item.id === sessionId.value)
    if (index >= 0) {
      sessions.value[index] = {
        ...sessions.value[index],
        title: sessionTitle.value,
        messageCount: (session.messages || []).length,
      }
    }
    await nextTick()
    scrollToBottom()
  } catch (err) {
    emit('toast', { message: `打开会话失败：${errText(err)}`, kind: 'error' })
  } finally {
    opening.value = false
  }
}

// ---------------------------------------------------------------------------
// Live events

function handleChatEvent(message) {
  if (!message || typeof message !== 'object') return
  if (!sessionId.value) {
    scheduleSessionRefresh()
    return
  }
  if (message.sessionId && message.sessionId !== sessionId.value) {
    scheduleSessionRefresh()
    return
  }
  applyChatMessage(message)
  if (message.type === 'result' || message.type === 'error') scheduleSessionRefresh()
  if (stick.value) nextTick(() => scrollToBottom())
}

function handlePermissionRequest(request) {
  if (!request || !request.id) return
  if (permissions.value.some((item) => item.id === request.id)) return
  permissions.value = [...permissions.value, request]
}

async function respondPermission(decision, scope) {
  const request = currentPermission.value
  if (!request) return
  try {
    await api.RespondPermission({
      requestId: request.id,
      decision,
      scope,
      feedback: (feedback[request.id] || '').trim(),
    })
    delete feedback[request.id]
    permissions.value = permissions.value.filter((item) => item.id !== request.id)
    pushNotice(
      `${decision === 'allow' ? '已允许' : '已拒绝'}：${request.toolName || '工具'}${
        scope === 'session' ? '（本会话）' : ''
      }`,
      decision === 'allow' ? 'system' : 'error',
    )
    emit('toast', { message: decision === 'allow' ? '已允许该工具调用' : '已拒绝该工具调用' })
  } catch (err) {
    emit('toast', { message: `审批失败：${errText(err)}`, kind: 'error' })
  }
}

// ---------------------------------------------------------------------------
// Composer

function scrollToBottom(force = false) {
  const el = logRef.value
  if (!el) return
  if (force) stick.value = true
  el.scrollTop = el.scrollHeight
}

function onLogScroll() {
  const el = logRef.value
  if (!el) return
  stick.value = el.scrollHeight - el.scrollTop - el.clientHeight < 80
}

function autoResize() {
  const el = inputRef.value
  if (!el) return
  el.style.height = 'auto'
  el.style.height = `${Math.min(el.scrollHeight, 180)}px`
}

async function stopTurn() {
  if (!sessionId.value || !streaming.value) return
  try {
    await api.StopSession(sessionId.value)
  } catch (err) {
    emit('toast', { message: `停止失败：${errText(err)}`, kind: 'error' })
  }
  streaming.value = false
  finalizeStreaming()
  pushNotice('已停止当前回合', 'system')
}

async function send() {
  const text = prompt.value.trim()
  if (!text || busy.value) return
  if (!sessionId.value) {
    const session = await startSession()
    if (!session) return
  }
  prompt.value = ''
  if (inputRef.value) inputRef.value.style.height = 'auto'
  pushText('user', text)
  submitting.value = true
  streaming.value = true
  stick.value = true
  await nextTick()
  scrollToBottom()
  try {
    await api.SubmitSessionTurn({ sessionId: sessionId.value, prompt: text })
    if (!desktop) {
      // Browser preview: the mock has no agent loop, so do not leave the
      // composer locked behind a streaming indicator forever.
      streaming.value = false
      finalizeStreaming()
      pushNotice('浏览器预览模式：未连接桌面后端，智能体不会真正执行。启动 Wails 应用即可获得实时回复。', 'system')
    }
  } catch (err) {
    streaming.value = false
    finalizeStreaming()
    pushNotice(`发送失败：${errText(err)}`, 'error')
    emit('toast', { message: `发送失败：${errText(err)}`, kind: 'error' })
  } finally {
    submitting.value = false
    scheduleSessionRefresh()
  }
}

watch(
  messages,
  () => {
    if (!stick.value) return
    nextTick(() => scrollToBottom())
  },
  { deep: true },
)

onMounted(async () => {
  offs.push(onEvent(events.chat, handleChatEvent))
  offs.push(onEvent(events.permission, handlePermissionRequest))
  await loadSessions()
  if (sessions.value.length) await openSession(sessions.value[0].id)
})

onUnmounted(() => {
  offs.forEach((off) => off && off())
  offs = []
  window.clearTimeout(sessionTimer)
})
</script>

<template>
  <div class="chat-page">
    <div class="chat-shell">
      <aside class="chat-sessions">
        <div class="head">
          <div class="row">
            <strong style="font-size: 13px">会话</strong>
            <div class="spacer" />
            <span class="hint">{{ sessions.length }}</span>
          </div>
          <button class="btn btn-primary btn-sm" style="width: 100%; margin-top: 8px" :disabled="opening" @click="startSession">
            + 新会话
          </button>
        </div>
        <div class="items">
          <div v-if="sessionsLoading" class="hint" style="padding: 10px">加载会话…</div>
          <div v-else-if="!sessions.length" class="hint" style="padding: 10px">还没有会话</div>
          <div
            v-for="item in sessions"
            :key="item.id"
            class="session-item"
            :class="{ active: item.id === sessionId }"
            @click="openSession(item.id)"
          >
            <div style="overflow: hidden; text-overflow: ellipsis; white-space: nowrap">
              {{ item.title || '未命名会话' }}
            </div>
            <div class="meta">{{ item.messageCount || 0 }} 条 · {{ relTime(item.updatedAt) }}</div>
          </div>
        </div>
      </aside>

      <section class="chat-main">
        <div class="chat-head">
          <div style="min-width: 0; flex: 1">
            <div class="chat-title">{{ sessionTitle || '新会话' }}</div>
            <div class="hint">
              {{ messages.length }} 条消息 ·
              <span v-if="busy" class="accent">智能体执行中…</span>
              <span v-else>空闲</span>
            </div>
          </div>
          <button class="btn btn-sm" :disabled="opening" @click="startSession">+ 新会话</button>
          <button class="btn btn-sm" :disabled="!streaming || !sessionId" @click="stopTurn">停止</button>
        </div>

        <div ref="logRef" class="chat-log" @scroll="onLogScroll">
          <div v-if="opening && !messages.length" class="empty" style="margin: auto">
            <span class="big">◌</span>
            <div>正在加载会话…</div>
          </div>

          <div v-else-if="!messages.length" class="empty" style="margin: auto">
            <span class="big">⌁</span>
            <div>{{ sessionId ? '这个会话还没有消息' : '开始一个会话' }}</div>
            <div class="hint" style="max-width: 460px">
              智能体可以执行命令、读写文件、抓取流量；遇到高风险操作时会先在这里申请审批。
              在下方输入目标或下一步计划即可开始。
            </div>
            <button v-if="!sessionId" class="btn btn-primary" style="margin-top: 10px" @click="startSession">
              新会话
            </button>
          </div>

          <template v-for="message in messages" :key="message.key">
            <div v-if="message.type === 'notice'" class="notice" :class="`notice-${message.level}`">
              {{ message.content }}
            </div>

            <div v-else class="msg" :class="msgRoleClass(message)">
              <div class="avatar">{{ message.role === 'user' ? '我' : 'A' }}</div>
              <div class="body">
                <div v-if="message.type === 'tool'" class="tool-card" :class="{ error: message.isError }">
                  <div class="tool-head" @click="toggleTool(message)">
                    <span class="name">{{ message.toolName || '工具' }}</span>
                    <span class="summary">{{ toolSummary(message) }}</span>
                    <div class="spacer" />
                    <span class="hint">{{ toolStatusText(message) }}</span>
                    <span class="hint">{{ message.open ? '▾' : '▸' }}</span>
                  </div>
                  <div v-if="message.open" class="tool-body">
                    <div class="hint">输入</div>
                    <pre>{{ prettyJson(message.toolInput) || '（无参数）' }}</pre>
                    <template v-if="message.result !== null && message.result !== undefined">
                      <div class="hint" style="margin-top: 8px">结果</div>
                      <pre style="white-space: pre-wrap">{{ message.result || '（无输出）' }}</pre>
                    </template>
                  </div>
                </div>

                <div
                  v-else
                  class="bubble"
                  :class="{ streaming: message.type === 'assistant' && message.streaming }"
                >
                  <div v-if="String(message.content || '').trim()" class="markdown" v-html="renderMarkdown(message.content)" />
                  <div v-else class="hint">思考中…</div>
                </div>
              </div>
            </div>
          </template>
        </div>

        <div v-if="currentPermission" class="perm-area">
          <div
            class="perm-card"
            :class="{ danger: currentPermission.dangerous || ['high', 'critical'].includes(currentPermission.riskLevel) }"
          >
            <div class="row wrap" style="gap: 8px">
              <strong style="font-size: 13px">审批请求</strong>
              <span class="mono" style="color: var(--accent)">{{ currentPermission.toolName || '工具' }}</span>
              <span v-if="currentPermission.riskLevel" class="badge" :class="severityOf(currentPermission.riskLevel).cls">
                风险 · {{ severityOf(currentPermission.riskLevel).label }}
              </span>
              <span v-if="currentPermission.dangerous" class="badge sev-critical">危险操作</span>
              <div class="spacer" />
              <span v-if="pendingPermissionCount > 1" class="hint">还有 {{ pendingPermissionCount - 1 }} 个待审批</span>
            </div>
            <div v-if="currentPermission.message" class="hint" style="margin-top: 6px">
              {{ currentPermission.message }}
            </div>
            <div v-if="currentPermission.riskReason" class="hint" style="margin-top: 4px">
              原因：{{ currentPermission.riskReason }}
            </div>
            <pre class="codeblock" style="margin-top: 10px; max-height: 180px">{{ prettyJson(currentPermission.toolInput) || '（无参数）' }}</pre>
            <textarea
              v-model="feedback[currentPermission.id]"
              class="textarea"
              style="min-height: 48px; margin-top: 10px"
              placeholder="可选：告诉智能体你的边界或拒绝原因"
            />
            <div class="row wrap" style="gap: 8px; margin-top: 8px">
              <div class="spacer" />
              <button class="btn btn-primary btn-sm" @click="respondPermission('allow', 'once')">允许一次</button>
              <button class="btn btn-sm" @click="respondPermission('allow', 'session')">本会话允许</button>
              <button class="btn btn-danger btn-sm" @click="respondPermission('deny', 'once')">拒绝</button>
            </div>
          </div>
        </div>

        <div class="composer">
          <textarea
            ref="inputRef"
            v-model="prompt"
            :disabled="busy"
            placeholder="告诉智能体下一步要做什么…（Enter 发送，Shift+Enter 换行）"
            @input="autoResize"
            @keydown.enter.exact.prevent="send"
          />
          <div class="hint">
            <span>{{ busy ? '智能体正在执行，可点击停止中断' : 'Enter 发送 · Shift+Enter 换行' }}</span>
            <span>{{ sessionId ? `会话 ${sessionId.slice(-10)}` : '尚未选择会话' }}</span>
          </div>
          <div class="row" style="justify-content: flex-end; margin-top: 8px">
            <button class="btn btn-primary" :disabled="!prompt.trim() || busy" @click="send">
              {{ busy ? '执行中…' : '发送' }}
            </button>
          </div>
        </div>
      </section>
    </div>
  </div>
</template>

<style scoped>
/* App.vue renders pages inside .content (padding 22px 26px 48px). Cancel that
   padding so the chat shell can own the full height without a page scrollbar. */
.chat-page {
  height: calc(100% + 70px);
  margin: -22px -26px -48px;
  min-height: 420px;
}

.chat-head {
  display: flex;
  align-items: center;
  gap: 8px;
  flex: none;
  padding: 10px 16px;
  border-bottom: 1px solid var(--border);
  background: var(--bg-elevated);
}
.chat-title {
  font-size: 14px;
  font-weight: 600;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.notice {
  max-width: 900px;
  margin: 0 auto;
  padding: 0 8px;
  font-size: 12px;
  color: var(--muted);
  text-align: center;
  white-space: pre-wrap;
}
.notice-error {
  color: var(--danger);
}

.perm-area {
  flex: none;
  max-height: 46vh;
  overflow: auto;
  padding: 10px 16px 0;
  background: var(--bg-elevated);
}

.bubble .markdown {
  font-size: 13.5px;
}

@media (max-width: 900px) {
  .chat-page {
    margin: -22px -18px -48px;
  }
}
</style>
