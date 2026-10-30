<script setup>
import { computed, onMounted, onUnmounted, reactive, ref, watch } from 'vue'
import { api, events, isDesktop, onEvent } from '../lib/bridge.js'
import { emit, on } from '../lib/bus.js'
import { fmtTime, relTime } from '../lib/format.js'
import CaptureBar from '../components/CaptureBar.vue'
import ReplayDialog from '../components/ReplayDialog.vue'

const props = defineProps({ taskId: { type: String, default: '' } })

const tasks = ref([])
const traffic = ref([])
const loading = ref(true)
const error = ref('')
const taskFilter = ref(props.taskId || '')
const hostFilter = ref('')
const query = ref('')
const detail = ref(null)
const detailLoading = ref(false)
const clearing = ref(false)
const replayRow = ref(null)
const rules = ref([])
const showRules = ref(false)
const ruleForm = reactive({ pattern: '', action: 'block', note: '' })
const rulesBusy = ref(false)

const taskName = computed(() => Object.fromEntries(tasks.value.map((t) => [t.id, t.name])))

const filtered = computed(() => {
  const host = hostFilter.value.trim().toLowerCase()
  const q = query.value.trim().toLowerCase()
  return traffic.value.filter((row) => {
    if (host && !String(row.host || '').toLowerCase().includes(host)) return false
    if (!q) return true
    const haystack = `${row.method || ''} ${row.url || ''} ${row.host || ''} ${row.path || ''} ${row.statusCode || ''} ${row.source || ''}`
    return haystack.toLowerCase().includes(q)
  })
})

function pathOf(value) {
  try {
    const url = new URL(value)
    return `${url.pathname}${url.search}`
  } catch {
    const raw = String(value || '').replace(/^https?:\/\/[^/]+/i, '')
    return raw || '/'
  }
}

function rowHost(row) {
  if (row.host) return row.host
  try {
    return new URL(row.url).host
  } catch {
    return '—'
  }
}

function rowPath(row) {
  return row.path || pathOf(row.url)
}

function methodClass(method) {
  const key = String(method || 'get').toLowerCase()
  return ['get', 'post', 'put', 'delete', 'patch'].includes(key) ? `m-${key}` : 'm-other'
}

function statusClass(code) {
  const value = Number(code)
  if (!value) return 'sc-none'
  if (value < 300) return 'sc-2xx'
  if (value < 400) return 'sc-3xx'
  if (value < 500) return 'sc-4xx'
  return 'sc-5xx'
}

function byteLength(value) {
  if (!value) return 0
  try {
    return new TextEncoder().encode(String(value)).length
  } catch {
    return String(value).length
  }
}

function rowSize(row) {
  return byteLength(row.responseBody || row.requestBody || '')
}

function fmtSize(bytes) {
  const value = Number(bytes) || 0
  if (!value) return '—'
  if (value >= 1024 * 1024) return `${(value / (1024 * 1024)).toFixed(1)} MB`
  if (value >= 1024) return `${(value / 1024).toFixed(1)} KB`
  return `${value} B`
}

function sourceLabel(source) {
  const map = { proxy: '代理', tool: '工具', browser: '浏览器', replay: '重放' }
  return map[source] || source || '—'
}

function requestText(row) {
  if (!row) return ''
  const lines = [`${row.method || 'GET'} ${rowPath(row)} HTTP/1.1`]
  if (rowHost(row) && rowHost(row) !== '—') lines.push(`Host: ${rowHost(row)}`)
  if (row.requestHeaders) lines.push('', row.requestHeaders)
  if (row.requestBody) lines.push('', row.requestBody)
  return lines.join('\n')
}

function responseText(row) {
  if (!row) return ''
  const lines = [row.statusCode ? `HTTP/1.1 ${row.statusCode}` : 'HTTP/1.1 —']
  if (row.responseHeaders) lines.push('', row.responseHeaders)
  if (row.responseBody) lines.push('', row.responseBody)
  return lines.join('\n')
}

async function loadTasks() {
  try {
    tasks.value = (await api.ListTasks({ status: 'all', query: '' })) || []
  } catch (err) {
    emit('toast', { message: `加载任务列表失败：${err}`, kind: 'error' })
  }
}

async function loadRules() {
  try {
    rules.value = (await api.ListCaptureRules()) || []
  } catch {
    rules.value = []
  }
}

async function saveRule() {
  if (!ruleForm.pattern.trim()) {
    emit('toast', { message: '主机模式不能为空', kind: 'error' })
    return
  }
  rulesBusy.value = true
  try {
    await api.SaveCaptureRule({ pattern: ruleForm.pattern.trim(), action: ruleForm.action, note: ruleForm.note.trim() })
    ruleForm.pattern = ''
    ruleForm.note = ''
    await loadRules()
    emit('toast', { message: '规则已保存' })
  } catch (err) {
    emit('toast', { message: `保存规则失败：${err}`, kind: 'error' })
  } finally {
    rulesBusy.value = false
  }
}

async function deleteRule(rule) {
  if (!window.confirm(`删除规则 ${rule.pattern}？`)) return
  try {
    await api.DeleteCaptureRule(rule.id)
    await loadRules()
  } catch (err) {
    emit('toast', { message: `删除规则失败：${err}`, kind: 'error' })
  }
}

async function load(showSpinner = true) {
  if (showSpinner) loading.value = true
  try {
    traffic.value = (await api.ListTraffic({ taskId: taskFilter.value || '', limit: 1000 })) || []
    error.value = ''
  } catch (err) {
    error.value = err?.message || String(err)
    emit('toast', { message: `加载流量失败：${err}`, kind: 'error' })
  } finally {
    loading.value = false
  }
}

async function openDetail(row) {
  detail.value = row
  detailLoading.value = true
  try {
    const full = await api.GetTraffic(row.id)
    if (full && detail.value && detail.value.id === row.id) {
      detail.value = { ...row, ...full, id: row.id }
    }
  } catch (err) {
    emit('toast', { message: '加载流量详情失败，已展示列表数据', kind: 'error' })
  } finally {
    detailLoading.value = false
  }
}

async function remove(row) {
  if (!row) return
  if (!window.confirm(`删除该条流量记录？\n${row.method || ''} ${row.url || ''}`)) return
  try {
    await api.DeleteTraffic(row.id, row.taskId || '')
    if (detail.value && detail.value.id === row.id) detail.value = null
    emit('toast', { message: '流量记录已删除' })
    await load(false)
  } catch (err) {
    emit('toast', { message: `删除失败：${err}`, kind: 'error' })
  }
}

async function clearTaskTraffic() {
  if (!taskFilter.value) {
    emit('toast', { message: '请先选择一个任务', kind: 'error' })
    return
  }
  const name = taskName.value[taskFilter.value] || taskFilter.value
  if (!window.confirm(`清空任务「${name}」的全部流量记录？此操作不可恢复。`)) return
  clearing.value = true
  try {
    await api.DeleteTraffic('', taskFilter.value)
    // 浏览器 Mock 只实现了按 id 删除；桌面端走上面的批量删除。
    if (!isDesktop()) {
      const rows = traffic.value.filter((row) => row.taskId === taskFilter.value)
      await Promise.all(rows.map((row) => api.DeleteTraffic(row.id, row.taskId)))
    }
    detail.value = null
    emit('toast', { message: '该任务的流量已清空' })
    await load(false)
  } catch (err) {
    emit('toast', { message: `清空失败：${err}`, kind: 'error' })
  } finally {
    clearing.value = false
  }
}

let refreshTimer = 0
function scheduleReload() {
  window.clearTimeout(refreshTimer)
  refreshTimer = window.setTimeout(() => load(false), 500)
}

function openReplay(row) {
  replayRow.value = row
}

async function onReplayed(record) {
  await load(false)
  if (record) await openDetail(record)
  replayRow.value = null
}

let offs = []
onMounted(() => {
  loadTasks()
  load()
  loadRules()
  offs.push(on('refresh', () => load()))
  offs.push(on('activity', () => load(false)))
  offs.push(onEvent(events.capture, scheduleReload))
})
onUnmounted(() => offs.forEach((off) => off && off()))

watch(() => props.taskId, (value) => {
  const next = value || ''
  if (next === taskFilter.value) return
  taskFilter.value = next
  load()
})
</script>

<template>
  <div>
    <CaptureBar :task-id="taskFilter" />
    <div class="toolbar">
      <select v-model="taskFilter" class="select" style="width: 230px" @change="load()">
        <option value="">全部任务</option>
        <option v-for="task in tasks" :key="task.id" :value="task.id">{{ task.name }}</option>
      </select>
      <input v-model="hostFilter" class="input" style="width: 210px" placeholder="主机过滤，如 api.example.com" />
      <input v-model="query" class="input" style="width: 240px" placeholder="搜索 URL / 路径 / 方法 / 状态码" />
      <div class="spacer" />
      <span class="hint">共 {{ filtered.length }} 条</span>
      <button
        class="btn btn-danger"
        :disabled="!taskFilter || clearing"
        :title="taskFilter ? '清空当前任务的全部流量' : '请先选择任务'"
        @click="clearTaskTraffic"
      >{{ clearing ? '清空中…' : '清空该任务流量' }}</button>
      <button class="btn" @click="showRules = true">主机规则</button>
      <button class="btn" :disabled="loading" @click="load()">刷新</button>
    </div>

    <div v-if="error" class="card" style="border-color: rgba(255, 107, 107, .4); margin-bottom: 14px">
      <strong class="danger">加载出现异常</strong>
      <div class="hint">{{ error }}</div>
    </div>

    <div v-if="loading" class="empty">加载中…</div>
    <div v-else-if="!filtered.length" class="empty">
      <span class="big">⇄</span>
      <div>{{ traffic.length ? '没有符合筛选条件的流量记录' : '还没有记录的 HTTP 交互。智能体或代理的请求会出现在这里。' }}</div>
    </div>

    <div v-else class="card" style="padding: 0; overflow: auto">
      <table class="table" style="min-width: 900px">
        <thead>
          <tr>
            <th style="width: 74px">方法</th>
            <th>主机与路径</th>
            <th style="width: 76px">状态</th>
            <th style="width: 84px">大小</th>
            <th style="width: 88px">耗时</th>
            <th style="width: 84px">来源</th>
            <th style="width: 110px">时间</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="row in filtered" :key="row.id" class="clickable" @click="openDetail(row)">
            <td>
              <span class="method" :class="methodClass(row.method)">{{ row.method || 'GET' }}</span>
            </td>
            <td>
              <div class="mono-sm">{{ rowHost(row) }}</div>
              <div class="hint" style="font-family: var(--mono)" :title="row.url">{{ rowPath(row) }}</div>
            </td>
            <td class="nowrap">
              <span :class="statusClass(row.statusCode)" class="mono-sm">{{ row.statusCode || '—' }}</span>
            </td>
            <td class="nowrap hint">{{ fmtSize(rowSize(row)) }}</td>
            <td class="nowrap hint">{{ Number(row.durationMs) || 0 }} ms</td>
            <td><span class="tag">{{ sourceLabel(row.source) }}</span></td>
            <td class="nowrap hint" :title="fmtTime(row.createdAt)">{{ relTime(row.createdAt) }}</td>
          </tr>
        </tbody>
      </table>
    </div>

    <div v-if="detail" class="modal-backdrop" @click.self="detail = null">
      <div class="modal" style="width: min(940px, 100%)">
        <div class="row" style="align-items: flex-start; gap: 10px">
          <span class="method" :class="methodClass(detail.method)">{{ detail.method || 'GET' }}</span>
          <div style="flex: 1; min-width: 0">
            <div class="mono-sm" style="overflow-wrap: anywhere">{{ detail.url || `${rowHost(detail)}${rowPath(detail)}` }}</div>
            <div class="row wrap" style="gap: 6px; margin-top: 6px">
              <span class="badge" :class="statusClass(detail.statusCode)">{{ detail.statusCode || '—' }}</span>
              <span class="tag">{{ taskName[detail.taskId] || detail.taskId || '—' }}</span>
              <span class="tag">来源 {{ sourceLabel(detail.source) }}</span>
              <span class="tag">{{ Number(detail.durationMs) || 0 }} ms</span>
              <span class="tag">{{ fmtTime(detail.createdAt) }}</span>
              <span v-if="detailLoading" class="hint">正在加载完整记录…</span>
            </div>
          </div>
          <button class="btn btn-ghost btn-sm" @click="detail = null">关闭</button>
        </div>

        <h3 style="margin: 18px 0 8px">请求</h3>
        <pre class="codeblock" style="max-height: 260px">{{ requestText(detail) }}</pre>

        <h3 style="margin: 18px 0 8px">响应</h3>
        <pre class="codeblock" style="max-height: 260px">{{ responseText(detail) }}</pre>

        <div class="modal-foot">
          <button class="btn btn-danger" @click="remove(detail)">删除记录</button>
          <div class="spacer" />
          <button class="btn btn-primary" @click="openReplay(detail)">重放请求</button>
          <button class="btn" @click="detail = null">关闭</button>
        </div>
      </div>
    </div>

    <div v-if="showRules" class="modal-backdrop" style="z-index: 60" @click.self="showRules = false">
      <div class="modal" style="width: min(720px, 100%)">
        <h2>录制主机规则</h2>
        <p class="hint">
          存在任意 allow 规则时只录制命中的主机；block 规则优先。支持精确主机、<span class="mono-sm">*.example.com</span> 与 CIDR。
        </p>
        <div class="row wrap" style="gap: 8px; margin: 12px 0">
          <input v-model="ruleForm.pattern" class="input" style="flex: 1; min-width: 200px" placeholder="api.example.com 或 *.cdn.example.com" />
          <select v-model="ruleForm.action" class="select" style="width: 120px">
            <option value="block">阻断</option>
            <option value="allow">允许</option>
          </select>
          <input v-model="ruleForm.note" class="input" style="width: 150px" placeholder="备注（可选）" />
          <button class="btn btn-primary" :disabled="rulesBusy" @click="saveRule">添加</button>
        </div>
        <div v-if="rules.length" class="list">
          <div v-for="rule in rules" :key="rule.id" class="list-item">
            <span class="badge" :class="rule.action === 'block' ? 'sev-high' : 'st-done'">{{ rule.action === 'block' ? '阻断' : '允许' }}</span>
            <div style="flex: 1; min-width: 0">
              <div class="mono-sm">{{ rule.pattern }}</div>
              <div class="meta">{{ rule.note || '—' }}</div>
            </div>
            <button class="btn btn-sm btn-danger" @click="deleteRule(rule)">删除</button>
          </div>
        </div>
        <div v-else class="hint">还没有规则，默认录制全部主机。</div>
        <div class="modal-foot">
          <button class="btn" @click="showRules = false">关闭</button>
        </div>
      </div>
    </div>

    <ReplayDialog
      v-if="replayRow"
      :traffic="replayRow"
      @close="replayRow = null"
      @sent="onReplayed"
    />
  </div>
</template>

<style scoped>
.method {
  display: inline-block;
  padding: 1px 7px;
  border-radius: 6px;
  border: 1px solid transparent;
  font-family: var(--mono);
  font-size: 11.5px;
  font-weight: 650;
  letter-spacing: .03em;
}
.m-get { background: rgba(99, 230, 190, .13); color: var(--accent); border-color: rgba(99, 230, 190, .3); }
.m-post { background: rgba(124, 196, 255, .14); color: var(--blue); border-color: rgba(124, 196, 255, .32); }
.m-put { background: var(--warn-soft); color: var(--warn); border-color: rgba(255, 209, 102, .3); }
.m-delete { background: var(--danger-soft); color: var(--danger); border-color: rgba(255, 107, 107, .35); }
.m-patch { background: rgba(169, 191, 197, .12); color: var(--text-dim); border-color: rgba(169, 191, 197, .25); }
.m-other { background: var(--panel-3); color: var(--muted); }

.sc-2xx { color: var(--accent); }
.sc-3xx { color: var(--blue); }
.sc-4xx { color: var(--warn); }
.sc-5xx { color: var(--danger); }
.sc-none { color: var(--muted); }
</style>
