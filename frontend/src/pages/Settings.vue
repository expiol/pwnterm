<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { api, isDesktop } from '../lib/bridge.js'
import { emit } from '../lib/bus.js'
import { fmtTime, fmtTokens } from '../lib/format.js'

const defaults = {
  provider: 'anthropic',
  baseUrl: '',
  apiKey: '',
  model: '',
  cwd: '',
  language: 'zh-CN',
  permissionMode: 'ask',
  sandboxMode: 'workspace',
  maxTurns: 60,
  dangerousCommandConfirm: true,
}

// Mock 模式的 SaveSettings 不会持久化，这里保留一份页面级缓存，便于浏览器预览。
let previewCache = null

const form = reactive({ ...defaults })
const extra = ref({})
const loading = ref(true)
const saving = ref(false)
const error = ref('')
const usage = ref(null)
const usageLoading = ref(false)
const platform = ref(null)

const permissionModes = [
  { value: 'ask', label: '询问（ask）', desc: '每次需要权限的工具调用都会暂停，等待人工确认。' },
  { value: 'approve', label: '自动批准（approve）', desc: '自动放行中低风险工具调用，高风险操作仍需确认。' },
  { value: 'full', label: '完全放行（full）', desc: '跳过大多数人工确认，仅保留沙箱与危险命令约束。请谨慎使用。' },
]

const sandboxModes = [
  { value: 'workspace', label: '工作区（workspace）', desc: '允许在工作区内读写，越界访问会被拒绝。' },
  { value: 'strict', label: '严格（strict）', desc: '更严格的路径限制，越界命令直接拒绝。' },
  { value: 'off', label: '关闭（off）', desc: '关闭文件沙箱，风险较高，仅建议在隔离环境使用。' },
]

const permissionDesc = computed(() => permissionModes.find((m) => m.value === form.permissionMode)?.desc || '')
const sandboxDesc = computed(() => sandboxModes.find((m) => m.value === form.sandboxMode)?.desc || '')
const isRisky = computed(() => form.permissionMode === 'full' || form.sandboxMode === 'off')
const runMode = computed(() => (isDesktop() ? '桌面端（Wails）' : '浏览器预览（Mock 数据）'))
const baseUrlPlaceholder = computed(() => (
  form.provider === 'openai' ? 'https://api.openai.com/v1' : 'https://api.anthropic.com'
))
const modelPlaceholder = computed(() => (
  form.provider === 'openai' ? 'gpt-4o' : 'claude-sonnet-4-5'
))

function applySettings(settings) {
  Object.assign(form, defaults)
  if (settings && typeof settings === 'object') {
    for (const key of Object.keys(defaults)) {
      if (settings[key] !== undefined && settings[key] !== null) form[key] = settings[key]
    }
  }
  extra.value = settings && typeof settings === 'object' ? { ...settings } : {}
}

async function load(showSpinner = true) {
  if (showSpinner) loading.value = true
  try {
    const [settings, status] = await Promise.all([api.GetSettings(), api.PlatformStatus()])
    applySettings(!isDesktop() && previewCache ? previewCache : settings)
    platform.value = status || null
    error.value = ''
  } catch (err) {
    error.value = err?.message || String(err)
    emit('toast', { message: `加载设置失败：${err}`, kind: 'error' })
  } finally {
    loading.value = false
  }
}

async function loadUsage() {
  usageLoading.value = true
  try {
    usage.value = await api.GetTokenUsageSummary()
  } catch (err) {
    emit('toast', { message: `加载 Token 用量失败：${err}`, kind: 'error' })
  } finally {
    usageLoading.value = false
  }
}

async function save() {
  if (!form.provider) {
    emit('toast', { message: '请选择服务商', kind: 'error' })
    return
  }
  if (!String(form.model || '').trim()) {
    emit('toast', { message: '模型不能为空', kind: 'error' })
    return
  }
  const turns = Number(form.maxTurns)
  if (!Number.isFinite(turns) || turns < 1) {
    emit('toast', { message: '最大轮次需为大于 0 的整数', kind: 'error' })
    return
  }
  saving.value = true
  try {
    const payload = { ...extra.value, ...form, maxTurns: Math.floor(turns) }
    await api.SaveSettings(payload)
    if (!isDesktop()) previewCache = { ...payload }
    extra.value = { ...payload }
    emit('toast', { message: '设置已保存' })
  } catch (err) {
    emit('toast', { message: `保存失败：${err}`, kind: 'error' })
  } finally {
    saving.value = false
  }
}

onMounted(() => {
  load()
  loadNotify()
  loadUsage()
})
const notifyChannels = ref([])
const notifyDeliveries = ref([])
const showNotify = ref(false)
const notifyBusy = ref(false)
const notifyForm = reactive({ id: '', name: '', kind: 'webhook', url: '', secret: '', events: ['all'], enabled: true })

const notifyEvents = [
  { value: 'all', label: '全部事件' },
  { value: 'approval_requested', label: '审批请求' },
  { value: 'finding', label: '新发现' },
  { value: 'report_generated', label: '报告生成' },
  { value: 'task_done', label: '任务完成' },
]

async function loadNotify() {
  try {
    notifyChannels.value = (await api.ListNotifyChannels()) || []
    notifyDeliveries.value = (await api.ListNotifyDeliveries(20)) || []
  } catch {
    notifyChannels.value = []
    notifyDeliveries.value = []
  }
}

function openNotifyEditor(channel = null) {
  if (channel) {
    Object.assign(notifyForm, {
      id: channel.id, name: channel.name, kind: channel.kind || 'webhook', url: channel.url,
      secret: channel.secret || '', events: [...(channel.events || ['all'])], enabled: !!channel.enabled,
    })
  } else {
    Object.assign(notifyForm, { id: '', name: '', kind: 'webhook', url: '', secret: '', events: ['all'], enabled: true })
  }
  showNotify.value = true
}

function toggleNotifyEvent(value) {
  const set = new Set(notifyForm.events)
  if (set.has(value)) set.delete(value)
  else set.add(value)
  if (set.has('all') && value !== 'all') set.delete('all')
  if (set.size === 0) set.add('all')
  notifyForm.events = [...set]
}

async function saveNotify() {
  if (!notifyForm.name.trim() || !notifyForm.url.trim()) {
    emit('toast', { message: '名称与 URL 不能为空', kind: 'error' })
    return
  }
  notifyBusy.value = true
  try {
    await api.SaveNotifyChannel({
      id: notifyForm.id, name: notifyForm.name.trim(), kind: notifyForm.kind,
      url: notifyForm.url.trim(), secret: notifyForm.secret.trim(),
      events: notifyForm.events, enabled: notifyForm.enabled,
    })
    showNotify.value = false
    await loadNotify()
    emit('toast', { message: '通知通道已保存' })
  } catch (err) {
    emit('toast', { message: `保存失败：${err}`, kind: 'error' })
  } finally {
    notifyBusy.value = false
  }
}

async function deleteNotify(channel) {
  if (!window.confirm(`删除通知通道「${channel.name}」？`)) return
  try {
    await api.DeleteNotifyChannel(channel.id)
    await loadNotify()
  } catch (err) {
    emit('toast', { message: `删除失败：${err}`, kind: 'error' })
  }
}

async function testNotify(channel) {
  try {
    await api.TestNotifyChannel(channel)
    emit('toast', { message: '测试消息已发送' })
  } catch (err) {
    emit('toast', { message: `发送失败：${err}`, kind: 'error' })
  }
}

</script>

<template>
  <div>
    <div v-if="loading" class="empty">加载中…</div>

    <template v-else>
      <div v-if="error" class="card" style="border-color: rgba(255, 107, 107, .4); margin-bottom: 14px">
        <strong class="danger">加载出现异常</strong>
        <div class="hint">{{ error }}</div>
      </div>

      <div class="split">
        <div class="grid" style="gap: 14px">
          <div class="card">
            <h3>模型接入</h3>
            <div class="row wrap" style="gap: 12px">
              <div class="field" style="flex: 1; min-width: 180px">
                <label>服务商</label>
                <select v-model="form.provider" class="select">
                  <option value="anthropic">Anthropic</option>
                  <option value="openai">OpenAI</option>
                </select>
              </div>
              <div class="field" style="flex: 1; min-width: 180px">
                <label>模型</label>
                <input v-model="form.model" class="input" :placeholder="modelPlaceholder" />
              </div>
            </div>
            <div class="field">
              <label>API Base URL</label>
              <input v-model="form.baseUrl" class="input" :placeholder="baseUrlPlaceholder" />
              <span class="hint">留空时使用服务商的默认接口地址。</span>
            </div>
            <div class="field" style="margin-bottom: 0">
              <label>API Key</label>
              <input v-model="form.apiKey" type="password" class="input" autocomplete="off" placeholder="sk-…" />
              <span class="hint">仅保存在本机设置文件中，不会写入报告或日志。</span>
            </div>
          </div>

          <div class="card">
            <h3>运行与权限</h3>

            <div v-if="isRisky" class="perm-card danger" style="margin-bottom: 14px">
              <strong>高权限配置</strong>
              <div class="hint">完全放行或关闭沙箱会显著扩大智能体的操作范围，请确认当前环境可以接受该风险。</div>
            </div>

            <div class="field">
              <label>工作目录</label>
              <input v-model="form.cwd" class="input" placeholder="/Users/you/projects/target" />
              <span class="hint">工具执行与相对路径解析的基准目录。</span>
            </div>

            <div class="row wrap" style="gap: 12px">
              <div class="field" style="flex: 1; min-width: 200px">
                <label>权限模式</label>
                <select v-model="form.permissionMode" class="select">
                  <option v-for="mode in permissionModes" :key="mode.value" :value="mode.value">{{ mode.label }}</option>
                </select>
                <span class="hint">{{ permissionDesc }}</span>
              </div>
              <div class="field" style="flex: 1; min-width: 200px">
                <label>沙箱模式</label>
                <select v-model="form.sandboxMode" class="select">
                  <option v-for="mode in sandboxModes" :key="mode.value" :value="mode.value">{{ mode.label }}</option>
                </select>
                <span class="hint">{{ sandboxDesc }}</span>
              </div>
            </div>

            <div class="row wrap" style="gap: 12px">
              <div class="field" style="width: 180px">
                <label>最大工具轮次</label>
                <input v-model="form.maxTurns" type="number" min="1" step="1" class="input" />
                <span class="hint">单轮对话中最多执行多少次工具调用。</span>
              </div>
              <div class="field" style="width: 180px">
                <label>界面语言</label>
                <select v-model="form.language" class="select">
                  <option value="zh-CN">简体中文</option>
                  <option value="en-US">English</option>
                </select>
              </div>
            </div>

            <button
              type="button"
              class="toggle-row"
              role="switch"
              :aria-checked="form.dangerousCommandConfirm"
              @click="form.dangerousCommandConfirm = !form.dangerousCommandConfirm"
            >
              <span class="toggle" :class="{ on: form.dangerousCommandConfirm }"><span class="knob" /></span>
              <span>
                <span class="toggle-title">危险命令二次确认</span>
                <span class="hint" style="display: block">执行高风险命令前强制人工确认，建议保持开启。</span>
              </span>
            </button>
          </div>

          <div class="card tight">
            <div class="row" style="gap: 8px">
              <span class="hint">保存后立即生效，无需重启应用。</span>
              <div class="spacer" />
              <button class="btn" :disabled="saving" @click="load()">重置</button>
              <button class="btn btn-primary" :disabled="saving" @click="save">
                {{ saving ? '保存中…' : '保存设置' }}
              </button>
            </div>
          </div>
        </div>

        <div class="grid" style="gap: 14px">
          <div class="card">
            <div class="row">
              <h3 style="margin: 0">Token 用量</h3>
              <div class="spacer" />
              <button class="btn btn-ghost btn-sm" :disabled="usageLoading" @click="loadUsage">
                {{ usageLoading ? '刷新中…' : '刷新' }}
              </button>
            </div>
            <div class="kpi" style="margin-top: 10px">
              <div class="kpi-label">累计消耗</div>
              <div class="kpi-value" style="font-size: 26px">{{ fmtTokens(usage?.total?.totalTokens) }}</div>
              <div class="kpi-foot">
                今日 {{ fmtTokens(usage?.today?.totalTokens) }} · {{ usage?.turns ?? 0 }} 轮 · {{ usage?.requests ?? 0 }} 请求
              </div>
            </div>
            <div class="list" style="margin-top: 6px">
              <div class="list-item">
                <span class="hint">输入 / 输出</span>
                <div class="spacer" />
                <span class="mono-sm">
                  {{ fmtTokens(usage?.total?.inputTokens) }} / {{ fmtTokens(usage?.total?.outputTokens) }}
                </span>
              </div>
              <div class="list-item">
                <span class="hint">会话数</span>
                <div class="spacer" />
                <span class="mono-sm">{{ usage?.sessions ?? 0 }}</span>
              </div>
            </div>
            <div v-if="!usage && !usageLoading" class="hint" style="margin-top: 8px">暂无 Token 用量数据。</div>
          </div>

          <div class="card">
            <h3>应用信息</h3>
            <div class="list">
              <div class="list-item">
                <span class="hint">产品</span>
                <div class="spacer" />
                <strong>AutoPentest Go</strong>
              </div>
              <div class="list-item">
                <span class="hint">运行模式</span>
                <div class="spacer" />
                <span class="hint">{{ runMode }}</span>
              </div>
              <div class="list-item">
                <span class="hint">平台状态</span>
                <div class="spacer" />
                <span class="hint">
                  <span class="status-dot" :class="{ off: !platform?.available }" />{{ platform?.available ? '工作区可用' : '仅前端模式' }}
                </span>
              </div>
              <div class="list-item" style="align-items: flex-start">
                <span class="hint">工作区数据库</span>
                <div class="spacer" />
                <span class="mono-sm" style="text-align: right; overflow-wrap: anywhere">{{ platform?.path || '—' }}</span>
              </div>
            </div>
            <div class="hint" style="margin-top: 10px">所有任务、资产与发现都保存在本机工作区。</div>
          </div>

        <div class="card" style="margin-top: 14px">
          <div class="row" style="margin-bottom: 10px">
            <h3 style="margin: 0">通知通道</h3>
            <span class="hint">审批请求、新发现、报告与任务完成推送到 Webhook / 飞书</span>
            <div class="spacer" />
            <button class="btn btn-sm" @click="loadNotify">刷新</button>
            <button class="btn btn-sm btn-primary" @click="openNotifyEditor()">+ 添加通道</button>
          </div>
          <div v-if="!notifyChannels.length" class="hint">还没有通知通道。</div>
          <div v-else class="list">
            <div v-for="channel in notifyChannels" :key="channel.id" class="list-item">
              <span class="badge" :class="channel.enabled ? 'st-done' : 'st-open'">{{ channel.enabled ? '启用' : '停用' }}</span>
              <span class="tag">{{ channel.kind }}</span>
              <div style="flex: 1; min-width: 0">
                <div>{{ channel.name }}</div>
                <div class="meta" style="overflow-wrap: anywhere">{{ channel.url }}</div>
                <div class="meta">订阅：{{ (channel.events || []).join(', ') }}</div>
              </div>
              <button class="btn btn-sm" @click="testNotify(channel)">测试</button>
              <button class="btn btn-sm" @click="openNotifyEditor(channel)">编辑</button>
              <button class="btn btn-sm btn-danger" @click="deleteNotify(channel)">删除</button>
            </div>
          </div>
          <div v-if="notifyDeliveries.length" style="margin-top: 12px">
            <div class="hint" style="margin-bottom: 6px">最近投递</div>
            <div class="list">
              <div v-for="delivery in notifyDeliveries" :key="delivery.id" class="list-item">
                <span class="badge" :class="delivery.status === 'delivered' ? 'st-done' : 'sev-high'">
                  {{ delivery.status === 'delivered' ? '成功' : '失败' }}
                </span>
                <div style="flex: 1; min-width: 0">
                  <div class="mono-sm">{{ delivery.event }}</div>
                  <div class="meta">{{ delivery.error || '—' }}</div>
                </div>
                <span class="hint">{{ fmtTime(delivery.createdAt) }}</span>
              </div>
            </div>
          </div>
        </div>

        <div v-if="showNotify" class="modal-backdrop" style="z-index: 60" @click.self="showNotify = false">
          <div class="modal">
            <h2>{{ notifyForm.id ? '编辑通知通道' : '添加通知通道' }}</h2>
            <div class="row" style="gap: 12px">
              <div class="field" style="flex: 1">
                <label>名称 *</label>
                <input v-model="notifyForm.name" class="input" placeholder="安全群机器人" />
              </div>
              <div class="field" style="width: 160px">
                <label>类型</label>
                <select v-model="notifyForm.kind" class="select">
                  <option value="webhook">通用 Webhook</option>
                  <option value="feishu">飞书机器人</option>
                </select>
              </div>
            </div>
            <div class="field">
              <label>Webhook URL *</label>
              <input v-model="notifyForm.url" class="input mono-sm" placeholder="https://open.feishu.cn/open-apis/bot/v2/hook/..." />
            </div>
            <div class="field">
              <label>签名 Secret（可选）</label>
              <input v-model="notifyForm.secret" class="input mono-sm" type="password" placeholder="飞书自定义机器人签名密钥" />
            </div>
            <div class="field">
              <label>订阅事件</label>
              <div class="chips">
                <span
                  v-for="item in notifyEvents"
                  :key="item.value"
                  class="chip"
                  :class="{ active: notifyForm.events.includes(item.value) }"
                  @click="toggleNotifyEvent(item.value)"
                >{{ item.label }}</span>
              </div>
            </div>
            <label class="row" style="gap: 8px">
              <input v-model="notifyForm.enabled" type="checkbox" />
              <span class="hint">启用该通道</span>
            </label>
            <div class="modal-foot">
              <button class="btn" @click="showNotify = false">取消</button>
              <button class="btn btn-primary" :disabled="notifyBusy" @click="saveNotify">{{ notifyBusy ? '保存中…' : '保存' }}</button>
            </div>
          </div>
        </div>
        </div>
      </div>
    </template>
  </div>
</template>

<style scoped>
.toggle-row {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  width: 100%;
  margin-top: 2px;
  padding: 10px 12px;
  border: 1px solid var(--border);
  border-radius: 10px;
  background: var(--bg-elevated);
  color: var(--text);
  cursor: pointer;
  text-align: left;
}
.toggle-row:hover { border-color: var(--border-strong); }

.toggle {
  position: relative;
  flex: none;
  width: 36px;
  height: 20px;
  margin-top: 2px;
  border-radius: 99px;
  background: var(--panel-3);
  transition: background .15s, box-shadow .15s;
}
.toggle .knob {
  position: absolute;
  top: 2px;
  left: 2px;
  width: 16px;
  height: 16px;
  border-radius: 50%;
  background: var(--muted);
  transition: left .15s, background .15s;
}
.toggle.on {
  background: var(--accent-soft);
  box-shadow: inset 0 0 0 1px rgba(99, 230, 190, .35);
}
.toggle.on .knob {
  left: 18px;
  background: var(--accent);
}
.toggle-title {
  font-size: 13px;
  color: var(--text);
}
</style>
