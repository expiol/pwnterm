<script setup>
import { computed, onMounted, onUnmounted, reactive, ref, watch } from 'vue'
import { api } from '../lib/bridge.js'
import { emit, on } from '../lib/bus.js'
import { fmtTime, relTime, severityOf, statusOf, truncate } from '../lib/format.js'

const props = defineProps({ taskId: { type: String, default: '' } })

const tasks = ref([])
const findings = ref([])
const loading = ref(true)
const error = ref('')

const severityFilter = ref('all')
const statusFilter = ref('all')
const taskFilter = ref(props.taskId || '')
const query = ref('')

const severityFilters = [
  { key: 'all', label: '全部' },
  { key: 'critical', label: '严重' },
  { key: 'high', label: '高危' },
  { key: 'medium', label: '中危' },
  { key: 'low', label: '低危' },
  { key: 'info', label: '信息' },
]

const statusOptions = [
  { key: 'all', label: '全部状态' },
  { key: 'open', label: '待确认' },
  { key: 'confirmed', label: '已确认' },
  { key: 'retest', label: '待复测' },
  { key: 'fixed', label: '已修复' },
  { key: 'false_positive', label: '误报' },
  { key: 'duplicate', label: '重复' },
]

const severityOptions = [
  { key: 'critical', label: '严重' },
  { key: 'high', label: '高危' },
  { key: 'medium', label: '中危' },
  { key: 'low', label: '低危' },
  { key: 'info', label: '信息' },
]

const taskName = computed(() => Object.fromEntries(tasks.value.map((t) => [t.id, t.name])))

const kpis = computed(() => ({
  total: findings.value.length,
  critical: findings.value.filter((f) => f.severity === 'critical').length,
  high: findings.value.filter((f) => f.severity === 'high').length,
  open: findings.value.filter((f) => f.status === 'open').length,
}))

const filtered = computed(() => {
  const q = query.value.trim().toLowerCase()
  return findings.value.filter((f) => {
    if (severityFilter.value !== 'all' && f.severity !== severityFilter.value) return false
    if (statusFilter.value !== 'all' && f.status !== statusFilter.value) return false
    if (!q) return true
    const haystack = `${f.title || ''} ${f.target || ''} ${f.url || ''} ${f.category || ''} ${taskName.value[f.taskId] || ''}`
    return haystack.toLowerCase().includes(q)
  })
})

async function loadTasks() {
  try {
    tasks.value = (await api.ListTasks({ status: 'all', query: '' })) || []
  } catch (err) {
    emit('toast', { message: `加载任务列表失败：${err}`, kind: 'error' })
  }
}

async function load() {
  loading.value = true
  try {
    findings.value = (await api.ListFindings({ taskId: taskFilter.value || '', limit: 1000 })) || []
    error.value = ''
  } catch (err) {
    error.value = err?.message || String(err)
    emit('toast', { message: `加载发现失败：${err}`, kind: 'error' })
  } finally {
    loading.value = false
  }
}

function confidencePct(value) {
  const n = Number(value)
  if (!Number.isFinite(n) || n <= 0) return '—'
  const pct = n <= 1 ? n * 100 : n
  return `${Math.round(pct)}%`
}

// ---------------------------------------------------------------- detail
const selected = ref(null)
const savingDetail = ref(false)
const detailLoading = ref(false)
const detail = reactive({ status: 'open', severity: 'info', remediation: '', description: '' })
const retests = ref([])
const similar = ref([])
const retestForm = reactive({ result: 'still_vulnerable', note: '' })
const retestBusy = ref(false)
const merging = ref(false)

function applyDetail(finding) {
  detail.status = finding.status || 'open'
  detail.severity = finding.severity || 'info'
  detail.remediation = finding.remediation || ''
  detail.description = finding.description || ''
}

async function openDetail(finding) {
  selected.value = finding
  applyDetail(finding)
  detailLoading.value = true
  try {
    const full = await api.GetFinding(finding.id)
    if (full && selected.value && selected.value.id === finding.id) {
      selected.value = { ...finding, ...full }
      applyDetail(selected.value)
    }
  } catch (err) {
    emit('toast', { message: '加载完整发现失败，已展示列表数据', kind: 'error' })
  } finally {
    detailLoading.value = false
  }
  loadWorkflow()
}

const retestLabels = { still_vulnerable: '仍可利用', fixed: '已修复', inconclusive: '无法确定' }

async function loadWorkflow() {
  if (!selected.value) return
  const id = selected.value.id
  try {
    retests.value = (await api.ListFindingRetests(id)) || []
  } catch {
    retests.value = []
  }
  try {
    similar.value = (await api.FindSimilarFindings(id)) || []
  } catch {
    similar.value = []
  }
}

async function recordRetest() {
  if (!selected.value || retestBusy.value) return
  retestBusy.value = true
  try {
    const updated = await api.RecordFindingRetest(selected.value.id, retestForm.result, retestForm.note.trim(), '')
    if (updated) {
      selected.value = { ...selected.value, ...updated }
      const index = findings.value.findIndex((f) => f.id === updated.id)
      if (index >= 0) findings.value[index] = updated
      applyDetail(updated)
    }
    retestForm.note = ''
    emit('toast', { message: '复测已记录' })
    await loadWorkflow()
  } catch (err) {
    emit('toast', { message: `记录复测失败：${err}`, kind: 'error' })
  } finally {
    retestBusy.value = false
  }
}

async function mergeSimilar() {
  if (!selected.value || !similar.value.length || merging.value) return
  if (!window.confirm(`将 ${similar.value.length} 条可能重复的发现合并到「${selected.value.title}」？`)) return
  merging.value = true
  try {
    const result = await api.MergeFindings(selected.value.id, similar.value.map((item) => item.id))
    if (result?.finding) {
      selected.value = { ...selected.value, ...result.finding }
      const index = findings.value.findIndex((f) => f.id === result.finding.id)
      if (index >= 0) findings.value[index] = result.finding
    }
    emit('toast', { message: `已合并 ${result?.merged || 0} 条重复发现` })
    similar.value = []
    await load()
    await loadWorkflow()
  } catch (err) {
    emit('toast', { message: `合并失败：${err}`, kind: 'error' })
  } finally {
    merging.value = false
  }
}

async function saveDetail() {
  if (!selected.value) return
  savingDetail.value = true
  try {
    const updated = await api.UpdateFinding({
      ...selected.value,
      status: detail.status,
      severity: detail.severity,
      remediation: detail.remediation,
      description: detail.description,
    })
    const index = findings.value.findIndex((f) => f.id === selected.value.id)
    if (index >= 0) {
      findings.value[index] = updated || {
        ...findings.value[index],
        status: detail.status,
        severity: detail.severity,
        remediation: detail.remediation,
        description: detail.description,
      }
      selected.value = findings.value[index]
    }
    emit('toast', { message: '发现已保存' })
  } catch (err) {
    emit('toast', { message: `保存失败：${err}`, kind: 'error' })
  } finally {
    savingDetail.value = false
  }
}

async function removeFinding() {
  if (!selected.value) return
  if (!window.confirm(`删除发现「${selected.value.title}」？此操作不可恢复。`)) return
  const target = selected.value
  try {
    await api.DeleteFinding(target.id)
    findings.value = findings.value.filter((f) => f.id !== target.id)
    selected.value = null
    emit('toast', { message: '发现已删除' })
  } catch (err) {
    emit('toast', { message: `删除失败：${err}`, kind: 'error' })
  }
}

// ---------------------------------------------------------------- create
const showCreate = ref(false)
const creating = ref(false)
const createForm = reactive({
  taskId: '',
  title: '',
  severity: 'high',
  status: 'open',
  category: '',
  target: '',
  url: '',
  description: '',
  impact: '',
  reproduction: '',
  remediation: '',
  request: '',
  response: '',
  cve: '',
  cvss: '',
  confidence: 0.8,
})

function openCreate() {
  Object.assign(createForm, {
    taskId: taskFilter.value || tasks.value[0]?.id || '',
    title: '',
    severity: 'high',
    status: 'open',
    category: '',
    target: '',
    url: '',
    description: '',
    impact: '',
    reproduction: '',
    remediation: '',
    request: '',
    response: '',
    cve: '',
    cvss: '',
    confidence: 0.8,
  })
  showCreate.value = true
}

async function createFinding() {
  if (!createForm.taskId) {
    emit('toast', { message: '请选择所属任务', kind: 'error' })
    return
  }
  if (!createForm.title.trim()) {
    emit('toast', { message: '发现标题不能为空', kind: 'error' })
    return
  }
  creating.value = true
  try {
    const created = await api.CreateFinding({
      taskId: createForm.taskId,
      title: createForm.title.trim(),
      severity: createForm.severity,
      status: createForm.status,
      confidence: Number(createForm.confidence) || 0,
      category: createForm.category.trim(),
      target: createForm.target.trim(),
      url: createForm.url.trim(),
      description: createForm.description,
      impact: createForm.impact,
      reproduction: createForm.reproduction,
      remediation: createForm.remediation,
      request: createForm.request,
      response: createForm.response,
      cve: createForm.cve.trim(),
      cvss: Number(createForm.cvss) || 0,
    })
    showCreate.value = false
    emit('toast', { message: '发现已创建' })
    if (created && created.taskId === taskFilter.value) findings.value.unshift(created)
    if (taskFilter.value && taskFilter.value !== createForm.taskId) {
      taskFilter.value = createForm.taskId
    }
    await load()
  } catch (err) {
    emit('toast', { message: `创建失败：${err}`, kind: 'error' })
  } finally {
    creating.value = false
  }
}

let offs = []
onMounted(() => {
  loadTasks()
  load()
  offs.push(on('refresh', load))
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
    <div class="grid cols-4" style="margin-bottom: 14px">
      <div class="card tight kpi">
        <div class="kpi-label">总数</div>
        <div class="kpi-value">{{ kpis.total }}</div>
        <div class="kpi-foot">{{ taskFilter ? '当前任务的发现' : '全部任务的发现' }}</div>
      </div>
      <div class="card tight kpi danger">
        <div class="kpi-label">严重</div>
        <div class="kpi-value">{{ kpis.critical }}</div>
        <div class="kpi-foot">需要优先处置</div>
      </div>
      <div class="card tight kpi">
        <div class="kpi-label">高危</div>
        <div class="kpi-value" style="color: var(--warn)">{{ kpis.high }}</div>
        <div class="kpi-foot">建议尽快修复</div>
      </div>
      <div class="card tight kpi">
        <div class="kpi-label">待确认</div>
        <div class="kpi-value">{{ kpis.open }}</div>
        <div class="kpi-foot">等待人工复核</div>
      </div>
    </div>

    <div class="toolbar">
      <div class="chips">
        <span
          v-for="item in severityFilters"
          :key="item.key"
          class="chip"
          :class="{ active: severityFilter === item.key }"
          @click="severityFilter = item.key"
        >{{ item.label }}</span>
      </div>
      <select v-model="statusFilter" class="select" style="width: 132px">
        <option v-for="item in statusOptions" :key="item.key" :value="item.key">{{ item.label }}</option>
      </select>
      <select v-model="taskFilter" class="select" style="width: 220px" @change="load">
        <option value="">全部任务</option>
        <option v-for="task in tasks" :key="task.id" :value="task.id">{{ task.name }}</option>
      </select>
      <div class="spacer" />
      <input v-model="query" class="input" style="width: 230px" placeholder="搜索标题 / 目标 / URL" />
      <button class="btn btn-primary" @click="openCreate">+ 新增发现</button>
    </div>

    <div v-if="error" class="card" style="border-color: rgba(255, 107, 107, .4); margin-bottom: 14px">
      <strong class="danger">加载出现异常</strong>
      <div class="hint">{{ error }}</div>
    </div>

    <div v-if="loading" class="empty">加载中…</div>
    <div v-else-if="!filtered.length" class="empty">
      <span class="big">⚑</span>
      <div>{{ findings.length ? '没有符合筛选条件的发现' : '还没有发现记录。智能体会把验证结果写入这里。' }}</div>
      <button v-if="!findings.length" class="btn btn-primary" style="margin-top: 8px" @click="openCreate">新增发现</button>
    </div>

    <div v-else class="card" style="padding: 0; overflow: auto">
      <table class="table" style="min-width: 900px">
        <thead>
          <tr>
            <th style="width: 72px">等级</th>
            <th>标题</th>
            <th>目标</th>
            <th style="width: 180px">任务</th>
            <th style="width: 84px">状态</th>
            <th style="width: 70px">置信度</th>
            <th style="width: 110px">发现时间</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="finding in filtered" :key="finding.id" class="clickable" @click="openDetail(finding)">
            <td>
              <span class="badge" :class="severityOf(finding.severity).cls">{{ severityOf(finding.severity).label }}</span>
            </td>
            <td>
              <div style="font-weight: 550">{{ finding.title }}</div>
              <div v-if="finding.category" class="hint">{{ finding.category }}</div>
            </td>
            <td>
              <div class="mono-sm">{{ finding.target || '—' }}</div>
              <div v-if="finding.url" class="hint" :title="finding.url">{{ truncate(finding.url, 52) }}</div>
            </td>
            <td class="hint">{{ taskName[finding.taskId] || finding.taskId || '—' }}</td>
            <td>
              <span class="badge" :class="statusOf(finding.status).cls">{{ statusOf(finding.status).label }}</span>
            </td>
            <td class="nowrap hint">{{ confidencePct(finding.confidence) }}</td>
            <td class="nowrap hint" :title="fmtTime(finding.createdAt)">{{ relTime(finding.createdAt) }}</td>
          </tr>
        </tbody>
      </table>
    </div>

    <!-- 详情与编辑 -->
    <div v-if="selected" class="modal-backdrop" @click.self="selected = null">
      <div class="modal" style="width: min(960px, 100%)">
        <div class="row" style="align-items: flex-start; gap: 12px">
          <div style="min-width: 0">
            <h2 style="margin-bottom: 8px">{{ selected.title }}</h2>
            <div class="row wrap" style="gap: 8px">
              <span class="badge" :class="severityOf(selected.severity).cls">{{ severityOf(selected.severity).label }}</span>
              <span class="badge" :class="statusOf(selected.status).cls">{{ statusOf(selected.status).label }}</span>
              <span v-if="selected.category" class="tag">{{ selected.category }}</span>
              <span class="tag">置信度 {{ confidencePct(selected.confidence) }}</span>
              <span class="hint">{{ fmtTime(selected.createdAt) }}</span>
            </div>
          </div>
          <div class="spacer" />
          <button class="btn btn-ghost btn-sm" @click="selected = null">关闭</button>
        </div>

        <div class="hint" style="margin-top: 8px">
          任务：{{ taskName[selected.taskId] || selected.taskId || '—' }}
          <span v-if="selected.updatedAt"> · 更新于 {{ fmtTime(selected.updatedAt) }}</span>
          <span v-if="detailLoading"> · 正在加载完整记录…</span>
        </div>

        <div v-if="selected.source || selected.tool" class="row wrap" style="gap: 6px; margin-top: 8px">
          <span v-if="selected.source" class="tag">来源 {{ selected.source }}</span>
          <span v-if="selected.tool" class="tag">工具 {{ selected.tool }}</span>
        </div>

        <div class="grid cols-2" style="margin-top: 16px; gap: 14px">
          <div class="field" style="margin-bottom: 0">
            <label>严重等级</label>
            <select v-model="detail.severity" class="select">
              <option v-for="item in severityOptions" :key="item.key" :value="item.key">{{ item.label }}</option>
            </select>
          </div>
          <div class="field" style="margin-bottom: 0">
            <label>处理状态</label>
            <select v-model="detail.status" class="select">
              <option v-for="item in statusOptions.filter((s) => s.key !== 'all')" :key="item.key" :value="item.key">
                {{ item.label }}
              </option>
            </select>
          </div>
        </div>

        <div class="grid cols-2" style="margin-top: 14px; gap: 14px">
          <div class="field" style="margin-bottom: 0">
            <label>目标</label>
            <div class="mono-sm">{{ selected.target || '—' }}</div>
          </div>
          <div class="field" style="margin-bottom: 0">
            <label>URL</label>
            <div class="mono-sm" style="overflow-wrap: anywhere">{{ selected.url || '—' }}</div>
          </div>
        </div>

        <div v-if="selected.cve || selected.cvss" class="row wrap" style="margin-top: 12px; gap: 8px">
          <span v-if="selected.cve" class="tag">CVE {{ selected.cve }}</span>
          <span v-if="selected.cvss" class="tag">CVSS {{ selected.cvss }}</span>
        </div>

        <div class="field" style="margin-top: 16px">
          <label>描述</label>
          <textarea v-model="detail.description" class="textarea" placeholder="漏洞描述…" />
        </div>

        <div v-if="selected.impact" class="field">
          <label>影响</label>
          <div class="hint" style="white-space: pre-wrap">{{ selected.impact }}</div>
        </div>

        <div v-if="selected.reproduction" class="field">
          <label>复现步骤</label>
          <pre class="codeblock">{{ selected.reproduction }}</pre>
        </div>

        <div class="field">
          <label>修复建议</label>
          <textarea v-model="detail.remediation" class="textarea" placeholder="修复方案或加固建议…" />
        </div>

        <div class="grid cols-2" style="gap: 14px">
          <div class="field">
            <label>请求证据</label>
            <pre class="codeblock" style="min-height: 70px">{{ selected.request || '未记录请求' }}</pre>
          </div>
          <div class="field">
            <label>响应证据</label>
            <pre class="codeblock" style="min-height: 70px">{{ selected.response || '未记录响应' }}</pre>
          </div>
        </div>

        <div class="card tight" style="margin-top: 16px">
          <div class="row" style="margin-bottom: 8px">
            <h3 style="margin: 0">复测</h3>
            <span class="hint">已记录 {{ selected.retestCount || 0 }} 次</span>
            <div class="spacer" />
            <span v-if="selected.lastRetestedAt" class="hint">最近 {{ fmtTime(selected.lastRetestedAt) }}</span>
          </div>
          <div v-if="retests.length" class="list" style="margin-bottom: 8px">
            <div v-for="retest in retests" :key="retest.id" class="list-item">
              <span class="badge" :class="retest.status === 'fixed' ? 'st-fixed' : retest.status === 'still_vulnerable' ? 'sev-high' : 'st-open'">
                {{ retestLabels[retest.status] || retest.status }}
              </span>
              <div style="flex: 1; min-width: 0">
                <div class="hint" style="white-space: pre-wrap">{{ retest.note || '（无说明）' }}</div>
                <div class="meta">{{ fmtTime(retest.createdAt) }}</div>
              </div>
            </div>
          </div>
          <div v-else class="hint" style="margin-bottom: 8px">还没有复测记录。</div>
          <div class="row wrap" style="gap: 8px">
            <select v-model="retestForm.result" class="select" style="width: 150px">
              <option value="still_vulnerable">仍可利用</option>
              <option value="fixed">已修复</option>
              <option value="inconclusive">无法确定</option>
            </select>
            <input v-model="retestForm.note" class="input" style="flex: 1; min-width: 180px" placeholder="复测说明（payload、响应差异…）" />
            <button class="btn btn-sm" :disabled="retestBusy" @click="recordRetest">{{ retestBusy ? '记录中…' : '记录复测' }}</button>
          </div>
        </div>

        <div v-if="similar.length" class="card tight" style="margin-top: 12px">
          <div class="row" style="margin-bottom: 8px">
            <h3 style="margin: 0">可能重复</h3>
            <span class="hint">{{ similar.length }} 条</span>
            <div class="spacer" />
            <button class="btn btn-sm" :disabled="merging" @click="mergeSimilar">{{ merging ? '合并中…' : '合并到当前发现' }}</button>
          </div>
          <div class="list">
            <div v-for="item in similar" :key="item.id" class="list-item">
              <span class="badge" :class="severityOf(item.severity).cls">{{ severityOf(item.severity).label }}</span>
              <div style="flex: 1; min-width: 0">
                <div>{{ item.title }}</div>
                <div class="meta">{{ item.target || item.url || '—' }} · {{ fmtTime(item.createdAt) }}</div>
              </div>
              <span class="tag">{{ statusOf(item.status).label }}</span>
            </div>
          </div>
        </div>

        <div class="modal-foot">
          <button class="btn btn-danger" @click="removeFinding">删除</button>
          <div class="spacer" />
          <button class="btn" @click="selected = null">取消</button>
          <button class="btn btn-primary" :disabled="savingDetail" @click="saveDetail">
            {{ savingDetail ? '保存中…' : '保存' }}
          </button>
        </div>
      </div>
    </div>

    <!-- 新增发现 -->
    <div v-if="showCreate" class="modal-backdrop" @click.self="showCreate = false">
      <div class="modal" style="width: min(820px, 100%)">
        <h2>新增发现</h2>
        <div class="field">
          <label>所属任务 *</label>
          <select v-model="createForm.taskId" class="select">
            <option value="" disabled>请选择任务</option>
            <option v-for="task in tasks" :key="task.id" :value="task.id">{{ task.name }}</option>
          </select>
        </div>
        <div class="field">
          <label>标题 *</label>
          <input v-model="createForm.title" class="input" placeholder="例如：管理后台存在反射型 XSS" />
        </div>
        <div class="row wrap" style="gap: 12px">
          <div class="field" style="flex: 1; min-width: 160px">
            <label>严重等级</label>
            <select v-model="createForm.severity" class="select">
              <option v-for="item in severityOptions" :key="item.key" :value="item.key">{{ item.label }}</option>
            </select>
          </div>
          <div class="field" style="flex: 1; min-width: 160px">
            <label>处理状态</label>
            <select v-model="createForm.status" class="select">
              <option v-for="item in statusOptions.filter((s) => s.key !== 'all')" :key="item.key" :value="item.key">
                {{ item.label }}
              </option>
            </select>
          </div>
          <div class="field" style="width: 130px">
            <label>置信度 (0-1)</label>
            <input v-model="createForm.confidence" type="number" min="0" max="1" step="0.05" class="input" />
          </div>
        </div>
        <div class="row wrap" style="gap: 12px">
          <div class="field" style="flex: 1; min-width: 160px">
            <label>分类</label>
            <input v-model="createForm.category" class="input" placeholder="XSS / 访问控制 / 配置…" />
          </div>
          <div class="field" style="flex: 1; min-width: 160px">
            <label>目标</label>
            <input v-model="createForm.target" class="input" placeholder="admin.example.com" />
          </div>
        </div>
        <div class="field">
          <label>URL</label>
          <input v-model="createForm.url" class="input" placeholder="https://admin.example.com/login?next=" />
        </div>
        <div class="field">
          <label>描述</label>
          <textarea v-model="createForm.description" class="textarea" placeholder="漏洞成因与观察到的现象…" />
        </div>
        <div class="field">
          <label>影响</label>
          <textarea v-model="createForm.impact" class="textarea" style="min-height: 64px" placeholder="被利用后的业务影响…" />
        </div>
        <div class="field">
          <label>复现步骤</label>
          <textarea v-model="createForm.reproduction" class="textarea" style="min-height: 64px" placeholder="1. …&#10;2. …" />
        </div>
        <div class="field">
          <label>修复建议</label>
          <textarea v-model="createForm.remediation" class="textarea" style="min-height: 64px" placeholder="加固与修复方案…" />
        </div>
        <div class="grid cols-2" style="gap: 14px">
          <div class="field">
            <label>请求证据</label>
            <textarea v-model="createForm.request" class="textarea" style="font-family: var(--mono); font-size: 12px" placeholder="GET /… HTTP/1.1" />
          </div>
          <div class="field">
            <label>响应证据</label>
            <textarea v-model="createForm.response" class="textarea" style="font-family: var(--mono); font-size: 12px" placeholder="HTTP/1.1 200 OK" />
          </div>
        </div>
        <div class="row wrap" style="gap: 12px">
          <div class="field" style="flex: 1; min-width: 160px">
            <label>CVE</label>
            <input v-model="createForm.cve" class="input" placeholder="CVE-2025-0000（可选）" />
          </div>
          <div class="field" style="width: 150px">
            <label>CVSS</label>
            <input v-model="createForm.cvss" type="number" min="0" max="10" step="0.1" class="input" placeholder="0.0" />
          </div>
        </div>
        <div class="modal-foot">
          <button class="btn" @click="showCreate = false">取消</button>
          <button class="btn btn-primary" :disabled="creating" @click="createFinding">
            {{ creating ? '创建中…' : '创建发现' }}
          </button>
        </div>
      </div>
    </div>
  </div>
</template>
