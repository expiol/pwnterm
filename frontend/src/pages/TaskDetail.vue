<script setup>
import { computed, nextTick, onMounted, onUnmounted, reactive, ref, watch } from 'vue'
import { api } from '../lib/bridge.js'
import { emit, navigate, on } from '../lib/bus.js'
import {
  fmtTime,
  fmtTokens,
  prettyJson,
  relTime,
  renderMarkdown,
  severityOf,
  statusOf,
  taskStatus,
} from '../lib/format.js'
import TaskGraph from '../components/TaskGraph.vue'

const props = defineProps({ taskId: { type: String, default: '' } })

const detail = ref(null)
const profiles = ref([])
const coverage = ref(null)
const scopeEditor = ref(false)
const scopeDraft = ref('')
const scopeBusy = ref(false)
const loading = ref(true)
const error = ref('')
const tab = ref('overview')
const actionBusy = ref('')
const reportBusy = ref('')
const now = ref(Date.now())
const selectedNodeId = ref('')

const findingQuery = ref('')
const findingSeverity = ref('all')
const findingStatus = ref('all')
const assetQuery = ref('')

const editing = ref(null)
const creating = ref(null)
const savingFinding = ref(false)

const trafficDetail = ref(null)
const reportPreview = ref(null)
const previewLoading = ref(false)
const expandedEvidence = ref('')

const approvalFeedback = reactive({})
const approvalBusy = reactive({})

let loadSeq = 0
let reloadTimer = 0
let clock = 0
let offs = []

const errText = (err) => (err && err.message ? err.message : String(err || '未知错误'))

function normalizeDetail(data) {
  const graph = data && typeof data.graph === 'object' && data.graph ? data.graph : {}
  return {
    task: data?.task || null,
    assets: Array.isArray(data?.assets) ? data.assets : [],
    findings: Array.isArray(data?.findings) ? data.findings : [],
    activity: Array.isArray(data?.activity) ? data.activity : [],
    approvals: Array.isArray(data?.approvals) ? data.approvals : [],
    traffic: Array.isArray(data?.traffic) ? data.traffic : [],
    reports: Array.isArray(data?.reports) ? data.reports : [],
    evidence: Array.isArray(data?.evidence) ? data.evidence : [],
    graph: {
      nodes: Array.isArray(graph.nodes) ? graph.nodes : [],
      edges: Array.isArray(graph.edges) ? graph.edges : [],
    },
  }
}

async function load(silent = false) {
  if (!props.taskId) {
    detail.value = null
    loading.value = false
    return
  }
  const seq = ++loadSeq
  if (!silent) loading.value = true
  try {
    const data = await api.GetTaskDetail(props.taskId)
    if (seq !== loadSeq) return
    if (!data || !data.task) throw new Error('任务不存在或已被删除')
    detail.value = normalizeDetail(data)
    api.GetTaskCoverage(props.taskId)
      .then((result) => {
        if (seq === loadSeq) coverage.value = result
      })
      .catch(() => {})
    error.value = ''
  } catch (err) {
    if (seq !== loadSeq) return
    error.value = errText(err)
    if (!silent || !detail.value) {
      emit('toast', { message: `加载任务失败：${error.value}`, kind: 'error' })
    }
  } finally {
    if (seq === loadSeq) loading.value = false
  }
}

function scheduleReload() {
  window.clearTimeout(reloadTimer)
  reloadTimer = window.setTimeout(() => load(true), 600)
}

const task = computed(() => detail.value?.task || null)
const findings = computed(() => detail.value?.findings || [])
const assets = computed(() => detail.value?.assets || [])
const activity = computed(() => detail.value?.activity || [])
const approvals = computed(() => detail.value?.approvals || [])
const traffic = computed(() => detail.value?.traffic || [])
const reports = computed(() => detail.value?.reports || [])
const evidence = computed(() => detail.value?.evidence || [])
const graph = computed(() => detail.value?.graph || { nodes: [], edges: [] })
const stats = computed(() => task.value?.stats || null)

const priorityMeta = ['低', '普通', '高', '紧急']
function priorityLabel(value) {
  return priorityMeta[Number(value)] || '普通'
}

const severityOrder = ['critical', 'high', 'medium', 'low', 'info']
const severityColors = {
  critical: '#ff4c4c',
  high: '#ff8a4c',
  medium: '#ffd166',
  low: '#7cc4ff',
  info: '#7c959c',
}

const severityCounts = computed(() => {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
  for (const finding of findings.value) {
    const key = String(finding?.severity || 'info').toLowerCase()
    counts[key in counts ? key : 'info'] += 1
  }
  return counts
})
const severityTotal = computed(
  () => severityOrder.reduce((sum, key) => sum + (severityCounts.value[key] || 0), 0) || 1,
)
const severitySegments = computed(() =>
  severityOrder.map((key) => ({
    key,
    label: severityOf(key).label,
    value: severityCounts.value[key] || 0,
    color: severityColors[key],
  })),
)

const assetKpi = computed(() => (stats.value ? stats.value.assets ?? 0 : assets.value.length))
const findingKpi = computed(() => (stats.value ? stats.value.findings ?? 0 : findings.value.length))
const criticalHighKpi = computed(() =>
  stats.value
    ? (stats.value.critical || 0) + (stats.value.high || 0)
    : severityCounts.value.critical + severityCounts.value.high,
)

function fmtDuration(ms) {
  const total = Math.max(0, Math.floor(ms / 1000))
  if (total < 60) return `${total} 秒`
  const minutes = Math.floor(total / 60)
  if (minutes < 60) return `${minutes} 分钟`
  const hours = Math.floor(minutes / 60)
  if (hours < 24) {
    const rest = minutes % 60
    return rest ? `${hours} 小时 ${rest} 分` : `${hours} 小时`
  }
  return `${Math.floor(hours / 24)} 天 ${hours % 24} 小时`
}

const runtimeText = computed(() => {
  const started = task.value?.startedAt
  if (!started) return ''
  const start = new Date(started).getTime()
  if (Number.isNaN(start)) return ''
  const ended = task.value?.completedAt ? new Date(task.value.completedAt).getTime() : now.value
  if (Number.isNaN(ended) || ended <= start) return ''
  return fmtDuration(ended - start)
})

const runtimeKpi = computed(() => {
  if (!task.value) return { label: '更新时间', value: '—', foot: '' }
  if (runtimeText.value) {
    return {
      label: '运行时长',
      value: runtimeText.value,
      foot: `更新于 ${relTime(task.value.updatedAt)}`,
    }
  }
  return {
    label: '更新时间',
    value: relTime(task.value.updatedAt),
    foot: fmtTime(task.value.updatedAt),
  }
})

const activityMeta = {
  task: { icon: '▸', label: '任务' },
  message: { icon: '⌁', label: '消息' },
  tool: { icon: '⚙', label: '工具' },
  finding: { icon: '⚑', label: '发现' },
  asset: { icon: '◇', label: '资产' },
  approval: { icon: '⏸', label: '审批' },
  report: { icon: '▦', label: '报告' },
  error: { icon: '⚠', label: '错误' },
}
const activityIcon = (kind) => activityMeta[kind]?.icon || '•'
const kindLabel = (kind) => activityMeta[kind]?.label || kind || '事件'

const nodeKindLabels = { goal: '目标', intent: '意图', fact: '事实', finding: '发现', hint: '提示' }
function kindLabelForNode(kind) {
  return nodeKindLabels[kind] || kind || '节点'
}

const activitySorted = computed(() =>
  [...activity.value].sort((a, b) => {
    const seqA = Number(a?.seq)
    const seqB = Number(b?.seq)
    if (Number.isFinite(seqA) && Number.isFinite(seqB) && seqA !== seqB) return seqA - seqB
    return new Date(a?.createdAt || 0).getTime() - new Date(b?.createdAt || 0).getTime()
  }),
)
const recentActivity = computed(() => activitySorted.value.slice(-8).reverse())
const latestFindings = computed(() =>
  [...findings.value]
    .sort((a, b) => new Date(b?.createdAt || 0).getTime() - new Date(a?.createdAt || 0).getTime())
    .slice(0, 5),
)

const pendingApprovals = computed(() =>
  approvals.value
    .filter((item) => item.status === 'pending')
    .sort((a, b) => new Date(a.createdAt || 0).getTime() - new Date(b.createdAt || 0).getTime()),
)
const historyApprovals = computed(() =>
  approvals.value
    .filter((item) => item.status !== 'pending')
    .sort((a, b) => new Date(b.createdAt || 0).getTime() - new Date(a.createdAt || 0).getTime()),
)

const visibleFindings = computed(() => {
  const query = findingQuery.value.trim().toLowerCase()
  return findings.value
    .filter((finding) => {
      if (findingSeverity.value !== 'all' && finding.severity !== findingSeverity.value) return false
      if (findingStatus.value !== 'all' && finding.status !== findingStatus.value) return false
      if (!query) return true
      return `${finding.title || ''} ${finding.target || ''} ${finding.url || ''} ${finding.category || ''}`
        .toLowerCase()
        .includes(query)
    })
    .sort((a, b) => {
      const rank = severityOf(a.severity).rank - severityOf(b.severity).rank
      if (rank !== 0) return rank
      return new Date(b.createdAt || 0).getTime() - new Date(a.createdAt || 0).getTime()
    })
})

const visibleAssets = computed(() => {
  const query = assetQuery.value.trim().toLowerCase()
  const list = query
    ? assets.value.filter((asset) =>
        `${asset.type || ''} ${asset.value || ''} ${asset.url || ''} ${asset.title || ''}`
          .toLowerCase()
          .includes(query),
      )
    : assets.value
  return [...list].sort(
    (a, b) => new Date(b.lastSeenAt || 0).getTime() - new Date(a.lastSeenAt || 0).getTime(),
  )
})

const trafficSorted = computed(() =>
  [...traffic.value].sort(
    (a, b) => new Date(b.createdAt || 0).getTime() - new Date(a.createdAt || 0).getTime(),
  ),
)
const reportsSorted = computed(() =>
  [...reports.value].sort(
    (a, b) => new Date(b.createdAt || 0).getTime() - new Date(a.createdAt || 0).getTime(),
  ),
)
const evidenceSorted = computed(() =>
  [...evidence.value].sort(
    (a, b) => new Date(b.createdAt || 0).getTime() - new Date(a.createdAt || 0).getTime(),
  ),
)

const selectedNode = computed(
  () => graph.value.nodes.find((node) => node.id === selectedNodeId.value) || null,
)

const tabs = computed(() => [
  { key: 'overview', label: '概览' },
  { key: 'activity', label: '活动', count: activity.value.length },
  { key: 'findings', label: '发现', count: findings.value.length },
  { key: 'assets', label: '资产', count: assets.value.length },
  { key: 'traffic', label: '流量', count: traffic.value.length },
  { key: 'approvals', label: '审批', count: pendingApprovals.value.length },
  { key: 'reports', label: '报告', count: reports.value.length },
  { key: 'evidence', label: '证据', count: evidence.value.length },
])

const activityScroll = ref(null)
function scrollActivityToEnd() {
  const el = activityScroll.value
  if (el) el.scrollTop = el.scrollHeight
}
function setTab(key) {
  tab.value = key
  if (key === 'activity') nextTick(scrollActivityToEnd)
}
watch(activitySorted, () => {
  if (tab.value === 'activity') nextTick(scrollActivityToEnd)
})

const isMarkdownReport = computed(() =>
  String(reportPreview.value?.format || '').toLowerCase().startsWith('mark'),
)
const reportPreviewHtml = computed(() =>
  isMarkdownReport.value ? renderMarkdown(reportPreview.value?.content || '') : '',
)

function confidenceText(value) {
  const number = Number(value)
  if (!Number.isFinite(number) || number <= 0) return '—'
  return `${Math.round(Math.min(number, 1) * 100)}%`
}
function fmtBytes(value) {
  const number = Number(value || 0)
  if (!number) return '—'
  if (number >= 1024 * 1024) return `${(number / (1024 * 1024)).toFixed(1)} MB`
  if (number >= 1024) return `${(number / 1024).toFixed(1)} KB`
  return `${number} B`
}
function shortHash(value) {
  const text = String(value || '')
  if (!text) return '—'
  return text.length > 16 ? `${text.slice(0, 16)}…` : text
}
function formatLabel(value) {
  const format = String(value || '').toLowerCase()
  if (format === 'markdown' || format === 'md') return 'Markdown'
  if (format === 'html') return 'HTML'
  return format || '未知'
}
const riskBadge = (level) => severityOf(level)

const approvalStatusMeta = {
  pending: { label: '待审批', cls: 'st-paused' },
  approved: { label: '已允许', cls: 'st-fixed' },
  denied: { label: '已拒绝', cls: 'st-failed' },
  expired: { label: '已过期', cls: 'st-stopped' },
}
function approvalStatusOf(value) {
  return approvalStatusMeta[value] || { label: value || '未知', cls: 'st-open' }
}

async function control(method, label) {
  if (actionBusy.value) return
  actionBusy.value = method
  try {
    let updated = await api[method](props.taskId)
    if (!updated && method === 'CompleteTask') {
      // Graceful fallback for bridge builds without the binding (browser mock).
      updated = await api.UpdateTask(props.taskId, { status: 'done' })
    }
    if (updated && detail.value) detail.value.task = { ...detail.value.task, ...updated }
    emit('toast', { message: `${label}成功` })
    await load(true)
  } catch (err) {
    emit('toast', { message: `${label}失败：${errText(err)}`, kind: 'error' })
  } finally {
    actionBusy.value = ''
  }
}

async function completeTask() {
  if (!window.confirm('将该任务标记为完成？智能体当前回合会被停止。')) return
  await control('CompleteTask', '标记完成')
}

async function toggleAutoRun() {
  if (!task.value || actionBusy.value) return
  const next = !task.value.autoRun
  actionBusy.value = 'AutoRun'
  try {
    const updated = await api.UpdateTask(props.taskId, { autoRun: next })
    if (updated && detail.value) detail.value.task = { ...detail.value.task, ...updated }
    emit('toast', { message: next ? '已开启自动推进' : '已关闭自动推进' })
  } catch (err) {
    emit('toast', { message: `切换自动推进失败：${errText(err)}`, kind: 'error' })
  } finally {
    actionBusy.value = ''
  }
}

async function removeTask() {
  if (!task.value) return
  if (!window.confirm(`删除任务「${task.value.name}」及其资产、发现与报告？`)) return
  actionBusy.value = 'DeleteTask'
  try {
    await api.DeleteTask(props.taskId)
    emit('toast', { message: '任务已删除' })
    emit('refresh')
    navigate('tasks')
  } catch (err) {
    emit('toast', { message: `删除失败：${errText(err)}`, kind: 'error' })
  } finally {
    actionBusy.value = ''
  }
}

function selectNode(node) {
  selectedNodeId.value = selectedNodeId.value === node.id ? '' : node.id
}

function openFinding(finding) {
  editing.value = { ...finding }
}
function openCreateFinding() {
  creating.value = {
    title: '',
    severity: 'medium',
    target: '',
    description: '',
    reproduction: '',
    remediation: '',
    request: '',
    response: '',
  }
}

async function saveFinding() {
  if (!editing.value || savingFinding.value) return
  savingFinding.value = true
  try {
    const updated = await api.UpdateFinding({ ...editing.value })
    const list = detail.value?.findings || []
    const index = list.findIndex((item) => item.id === updated?.id)
    if (index >= 0) list[index] = { ...list[index], ...updated }
    editing.value = null
    emit('toast', { message: '发现已更新' })
    await load(true)
  } catch (err) {
    emit('toast', { message: `保存失败：${errText(err)}`, kind: 'error' })
  } finally {
    savingFinding.value = false
  }
}

async function deleteFinding() {
  if (!editing.value || savingFinding.value) return
  const finding = editing.value
  if (!window.confirm(`删除发现「${finding.title}」？`)) return
  savingFinding.value = true
  try {
    await api.DeleteFinding(finding.id)
    if (detail.value) detail.value.findings = detail.value.findings.filter((f) => f.id !== finding.id)
    editing.value = null
    emit('toast', { message: '发现已删除' })
    await load(true)
  } catch (err) {
    emit('toast', { message: `删除失败：${errText(err)}`, kind: 'error' })
  } finally {
    savingFinding.value = false
  }
}

async function createFinding() {
  const draft = creating.value
  if (!draft || savingFinding.value) return
  if (!draft.title.trim()) {
    emit('toast', { message: '发现标题不能为空', kind: 'error' })
    return
  }
  savingFinding.value = true
  try {
    const created = await api.CreateFinding({
      taskId: props.taskId,
      title: draft.title.trim(),
      severity: draft.severity,
      status: 'open',
      confidence: 0.5,
      target: draft.target.trim(),
      description: draft.description.trim(),
      reproduction: draft.reproduction.trim(),
      remediation: draft.remediation.trim(),
      request: draft.request.trim(),
      response: draft.response.trim(),
    })
    if (created && detail.value) detail.value.findings.unshift(created)
    creating.value = null
    emit('toast', { message: '发现已创建' })
    await load(true)
  } catch (err) {
    emit('toast', { message: `创建失败：${errText(err)}`, kind: 'error' })
  } finally {
    savingFinding.value = false
  }
}

async function deleteAsset(asset) {
  if (!window.confirm(`删除资产「${asset.value || asset.url || asset.id}」？`)) return
  try {
    await api.DeleteAsset(asset.id)
    if (detail.value) detail.value.assets = detail.value.assets.filter((item) => item.id !== asset.id)
    emit('toast', { message: '资产已删除' })
  } catch (err) {
    emit('toast', { message: `删除资产失败：${errText(err)}`, kind: 'error' })
  }
}

async function openTraffic(row) {
  trafficDetail.value = { ...row }
  try {
    const full = await api.GetTraffic(row.id)
    if (full) trafficDetail.value = { ...row, ...full }
  } catch (err) {
    emit('toast', { message: `加载流量详情失败：${errText(err)}`, kind: 'error' })
  }
}

async function deleteTraffic(row) {
  if (!window.confirm('删除这条流量记录？')) return
  try {
    await api.DeleteTraffic(row.id, props.taskId)
    if (detail.value) detail.value.traffic = detail.value.traffic.filter((item) => item.id !== row.id)
    if (trafficDetail.value?.id === row.id) trafficDetail.value = null
    emit('toast', { message: '流量已删除' })
  } catch (err) {
    emit('toast', { message: `删除失败：${errText(err)}`, kind: 'error' })
  }
}

async function respondApproval(approval, decision) {
  if (!approval || approvalBusy[approval.id]) return
  approvalBusy[approval.id] = true
  try {
    const feedback = (approvalFeedback[approval.id] || '').trim()
    const updated = await api.RespondApproval(approval.id, decision, feedback)
    const list = detail.value?.approvals || []
    const index = list.findIndex((item) => item.id === approval.id)
    if (index >= 0) {
      list[index] = updated
        ? { ...list[index], ...updated }
        : {
            ...list[index],
            status: decision,
            decision,
            feedback,
            decidedBy: 'operator',
            decidedAt: new Date().toISOString(),
          }
    }
    delete approvalFeedback[approval.id]
    emit('toast', { message: decision === 'approved' ? '已批准该工具调用' : '已拒绝该工具调用' })
    await load(true)
  } catch (err) {
    emit('toast', { message: `审批失败：${errText(err)}`, kind: 'error' })
  } finally {
    delete approvalBusy[approval.id]
  }
}

async function generateReport(format) {
  if (reportBusy.value) return
  reportBusy.value = format
  try {
    await api.GenerateReport(props.taskId, format)
    emit('toast', { message: `已生成 ${formatLabel(format)} 报告` })
    tab.value = 'reports'
    await load(true)
  } catch (err) {
    emit('toast', { message: `生成报告失败：${errText(err)}`, kind: 'error' })
  } finally {
    reportBusy.value = ''
  }
}

async function previewReport(report) {
  reportPreview.value = { ...report }
  previewLoading.value = true
  try {
    const full = await api.GetReport(report.id)
    if (full) reportPreview.value = { ...report, ...full }
  } catch (err) {
    emit('toast', { message: `加载报告失败：${errText(err)}`, kind: 'error' })
  } finally {
    previewLoading.value = false
  }
}

async function exportReport(report) {
  if (!report) return
  try {
    const path = await api.ExportReport(report.id)
    if (!path) {
      emit('toast', { message: '导出已取消', kind: 'info' })
      return
    }
    emit('toast', { message: `已导出：${path}` })
  } catch (err) {
    emit('toast', { message: `导出失败：${errText(err)}`, kind: 'error' })
  }
}

async function deleteReport(report) {
  if (!report) return
  if (!window.confirm(`删除报告「${report.title}」？`)) return
  try {
    await api.DeleteReport(report.id)
    if (detail.value) detail.value.reports = detail.value.reports.filter((r) => r.id !== report.id)
    if (reportPreview.value?.id === report.id) reportPreview.value = null
    emit('toast', { message: '报告已删除' })
  } catch (err) {
    emit('toast', { message: `删除失败：${errText(err)}`, kind: 'error' })
  }
}

function toggleEvidence(item) {
  expandedEvidence.value = expandedEvidence.value === item.id ? '' : item.id
}

watch(
  () => props.taskId,
  () => {
    detail.value = null
    error.value = ''
    tab.value = 'overview'
    selectedNodeId.value = ''
    editing.value = null
    creating.value = null
    trafficDetail.value = null
    reportPreview.value = null
    expandedEvidence.value = ''
    findingQuery.value = ''
    findingSeverity.value = 'all'
    findingStatus.value = 'all'
    assetQuery.value = ''
    load()
  },
)

onMounted(() => {
  load()
  loadProfiles()
  offs.push(on('activity', scheduleReload))
  offs.push(on('refresh', () => load(true)))
  clock = window.setInterval(() => {
    now.value = Date.now()
  }, 30_000)
})
onUnmounted(() => {
  offs.forEach((off) => off && off())
  offs = []
  window.clearTimeout(reloadTimer)
  if (clock) window.clearInterval(clock)
})
</script>

<template>
  <div>
    <div v-if="scopeEditor" class="modal-backdrop" style="z-index: 60" @click.self="scopeEditor = false">
      <div class="modal">
        <h2>授权范围</h2>
        <p class="hint">仅这些目标允许被 http_request 直接请求；范围外需要智能体通过 add_task_scope 申请并由你审批。</p>
        <textarea v-model="scopeDraft" class="textarea mono-sm" style="min-height: 140px" placeholder="example.com&#10;*.example.com&#10;10.0.0.0/24" />
        <div class="modal-foot">
          <button class="btn" @click="scopeEditor = false">取消</button>
          <button class="btn btn-primary" :disabled="scopeBusy" @click="saveScope">{{ scopeBusy ? '保存中…' : '保存' }}</button>
        </div>
      </div>
    </div>

    <div class="row" style="margin-bottom: 12px">
      <button class="btn btn-ghost btn-sm" @click="navigate('tasks')">← 返回任务</button>
      <div class="spacer" />
      <span v-if="loading && detail" class="hint">同步中…</span>
    </div>

    <div v-if="!taskId" class="empty">
      <span class="big">▤</span>
      <div>未选择任务</div>
      <button class="btn btn-primary" style="margin-top: 8px" @click="navigate('tasks')">回到任务列表</button>
    </div>

    <div v-else-if="loading && !detail" class="empty">
      <span class="big">◌</span>
      <div>正在加载任务详情…</div>
    </div>

    <div v-else-if="!detail" class="empty">
      <span class="big">⚠</span>
      <div>{{ error || '任务不存在或已被删除' }}</div>
      <button class="btn" style="margin-top: 8px" @click="load()">重试</button>
    </div>

    <template v-else>
      <!-- header -->
      <div class="card" style="margin-bottom: 14px">
        <div class="row wrap" style="gap: 14px; align-items: flex-start">
          <div style="flex: 1; min-width: 240px">
            <div class="row wrap" style="gap: 8px; margin-bottom: 8px">
              <span class="badge" :class="taskStatus(task.status).cls">{{ taskStatus(task.status).label }}</span>
              <span v-if="task.category" class="tag">{{ task.category }}</span>
              <span class="tag">优先级 · {{ priorityLabel(task.priority) }}</span>
              <span class="hint">更新于 {{ relTime(task.updatedAt) }}</span>
            </div>
            <h2 style="margin: 0 0 8px; font-size: 20px; letter-spacing: -0.2px">
              {{ task.name || '未命名任务' }}
            </h2>
            <div style="font-size: 13px; margin-bottom: 8px">
              <span class="hint">目标：</span>{{ task.goal || '—' }}
            </div>
            <div v-if="task.description" class="muted" style="font-size: 13px; margin-bottom: 10px">
              {{ task.description }}
            </div>
            <div class="row wrap" style="gap: 6px">
              <span class="hint">授权范围</span>
              <span v-for="scope in task.scope || []" :key="scope" class="chip">{{ scope }}</span>
              <span v-if="!task.scope || !task.scope.length" class="hint">未填写</span>
            </div>
            <div class="row wrap" style="gap: 14px; margin-top: 10px">
              <span class="hint">创建 {{ fmtTime(task.createdAt) }}</span>
              <span v-if="task.startedAt" class="hint">开始 {{ fmtTime(task.startedAt) }}</span>
              <span v-if="task.completedAt" class="hint">完成 {{ fmtTime(task.completedAt) }}</span>
              <span v-if="task.autoRun" class="badge st-running" :title="'已自动推进 ' + (task.autoTurns || 0) + ' 轮'">
                自动推进 {{ task.autoTurns || 0 }} 轮
              </span>
              <button class="btn btn-ghost btn-sm" @click="openScopeEditor">编辑授权范围</button>
              <label v-if="profiles.length && task.status !== 'done'" class="row hint" style="gap: 6px">
                模型
                <select
                  class="select"
                  style="width: auto; padding: 2px 8px; font-size: 12px"
                  :value="task.llmProfileId || ''"
                  @change="changeProfile($event.target.value)"
                >
                  <option value="">默认档案</option>
                  <option v-for="profile in profiles" :key="profile.id" :value="profile.id">{{ profile.name }}</option>
                </select>
              </label>
            </div>
          </div>

          <div class="row wrap action-bar" style="gap: 6px; justify-content: flex-end">
            <button
              v-if="['queued', 'failed', 'stopped', 'done'].includes(task.status)"
              class="btn btn-primary"
              :disabled="!!actionBusy"
              @click="control('StartTask', '启动')"
            >
              {{ actionBusy === 'StartTask' ? '启动中…' : '启动' }}
            </button>
            <button
              v-if="task.status === 'running'"
              class="btn"
              :disabled="!!actionBusy"
              @click="control('PauseTask', '暂停')"
            >暂停</button>
            <button
              v-if="task.status === 'paused'"
              class="btn btn-primary"
              :disabled="!!actionBusy"
              @click="control('ResumeTask', '继续')"
            >继续</button>
            <button
              v-if="['running', 'paused'].includes(task.status)"
              class="btn"
              :disabled="!!actionBusy"
              @click="completeTask"
            >标记完成</button>
            <button
              v-if="['running', 'paused'].includes(task.status)"
              class="btn"
              :disabled="!!actionBusy"
              @click="control('StopTask', '停止')"
            >停止</button>
            <button
              v-if="['running', 'paused'].includes(task.status)"
              class="btn btn-ghost"
              :disabled="!!actionBusy"
              :title="task.autoRun ? '关闭后当前回合结束即暂停' : '开启后回合结束会自动继续推进（上限 8 轮）'"
              @click="toggleAutoRun"
            >{{ task.autoRun ? '关闭自动推进' : '开启自动推进' }}</button>
            <button class="btn" :disabled="!!reportBusy" @click="generateReport('markdown')">
              {{ reportBusy === 'markdown' ? '生成中…' : '生成报告' }}
            </button>
            <button class="btn btn-danger" :disabled="!!actionBusy" @click="removeTask">删除</button>
          </div>
        </div>
      </div>

      <!-- kpis -->
      <div class="grid kpi-grid" style="margin-bottom: 14px">
        <div class="card tight kpi">
          <div class="kpi-label">资产数</div>
          <div class="kpi-value" style="color: var(--blue)">{{ assetKpi }}</div>
          <div class="kpi-foot">已归档的攻击面条目</div>
        </div>
        <div class="card tight kpi">
          <div class="kpi-label">发现数</div>
          <div class="kpi-value">{{ findingKpi }}</div>
          <div class="kpi-foot">含未确认与误报</div>
        </div>
        <div class="card tight kpi danger">
          <div class="kpi-label">严重 + 高危</div>
          <div class="kpi-value">{{ criticalHighKpi }}</div>
          <div class="kpi-foot">严重 {{ stats?.critical || 0 }} · 高危 {{ stats?.high || 0 }}</div>
        </div>
        <div class="card tight kpi">
          <div class="kpi-label">Token 用量</div>
          <div class="kpi-value">{{ fmtTokens(stats?.tokens) }}</div>
          <div class="kpi-foot">{{ stats?.turns || 0 }} 轮对话</div>
        </div>
        <div class="card tight kpi">
          <div class="kpi-label">{{ runtimeKpi.label }}</div>
          <div class="kpi-value" style="font-size: 21px">{{ runtimeKpi.value }}</div>
          <div class="kpi-foot">{{ runtimeKpi.foot }}</div>
        </div>
      </div>

      <!-- tabs -->
      <div class="tabs">
        <div
          v-for="item in tabs"
          :key="item.key"
          class="tab"
          :class="{ active: tab === item.key }"
          @click="setTab(item.key)"
        >
          {{ item.label }}<span v-if="item.count" class="tab-count">{{ item.count }}</span>
        </div>
      </div>

      <!-- overview -->
      <div v-if="tab === 'overview'" class="grid" style="gap: 14px">
        <div class="card">
          <div class="row" style="margin-bottom: 12px">
            <h3 style="margin: 0">风险分布</h3>
            <div class="spacer" />
            <span class="hint">共 {{ findings.length }} 条发现</span>
          </div>
          <div class="severity-bar">
            <span
              v-for="segment in severitySegments"
              :key="segment.key"
              :style="{ width: `${(segment.value / severityTotal) * 100}%`, background: segment.color }"
              :title="`${segment.label} ${segment.value}`"
            />
          </div>
          <div class="row wrap" style="margin-top: 14px; gap: 18px">
            <div v-for="segment in severitySegments" :key="segment.key" class="row" style="gap: 6px">
              <i
                :style="{
                  width: '8px',
                  height: '8px',
                  borderRadius: '50%',
                  background: segment.color,
                  display: 'inline-block',
                }"
              />
              <span class="hint">{{ segment.label }}</span>
              <strong style="font-variant-numeric: tabular-nums">{{ segment.value }}</strong>
            </div>
          </div>
        </div>

        <div class="card">
          <div class="row" style="margin-bottom: 12px">
            <h3 style="margin: 0">资产覆盖</h3>
            <div class="spacer" />
            <span class="hint" v-if="coverage">
              {{ coverage.tested }}/{{ coverage.total }} 已触达 · {{ Math.round((coverage.ratio || 0) * 100) }}%
            </span>
            <span class="hint" v-else>—</span>
          </div>
          <div class="severity-bar">
            <span :style="{ width: `${Math.round((coverage?.ratio || 0) * 100)}%`, background: 'var(--accent)' }" />
          </div>
          <div class="row wrap" style="margin-top: 12px; gap: 16px">
            <span class="hint">已测试 <strong>{{ coverage?.tested || 0 }}</strong></span>
            <span class="hint">未测试 <strong>{{ coverage?.untested || 0 }}</strong></span>
            <span class="hint">资产总数 <strong>{{ coverage?.total || 0 }}</strong></span>
          </div>
          <div v-if="coverage?.untestedAssets?.length" style="margin-top: 10px">
            <div class="hint" style="margin-bottom: 4px">下一步候选（未触达）</div>
            <div class="list">
              <div v-for="asset in coverage.untestedAssets.slice(0, 5)" :key="asset.id" class="list-item">
                <span class="tag">{{ asset.type }}</span>
                <div style="flex: 1; min-width: 0">
                  <div class="mono-sm" style="overflow-wrap: anywhere">{{ asset.url || asset.value }}</div>
                </div>
                <span class="hint">{{ asset.title || '—' }}</span>
              </div>
            </div>
          </div>
          <div v-else-if="coverage" class="hint" style="margin-top: 10px">
            所有资产都有流量或发现记录。
          </div>
        </div>

        <div class="card">
          <div class="row" style="margin-bottom: 12px">
            <h3 style="margin: 0">探索图谱</h3>
            <div class="spacer" />
            <span class="hint">{{ graph.nodes.length }} 节点 · {{ graph.edges.length }} 关系</span>
          </div>
          <div class="graph-layout" :class="{ 'with-panel': selectedNode }">
            <TaskGraph :graph="graph" :selected-id="selectedNodeId" @select="selectNode" />
            <div v-if="selectedNode" class="card tight node-panel">
              <div class="row" style="gap: 8px; margin-bottom: 8px">
                <strong style="font-size: 13px">{{ selectedNode.title || selectedNode.id }}</strong>
                <div class="spacer" />
                <button class="btn btn-ghost btn-sm" @click="selectedNodeId = ''">✕</button>
              </div>
              <div class="row wrap" style="gap: 6px">
                <span class="badge muted">{{ kindLabelForNode(selectedNode.kind) }}</span>
                <span v-if="selectedNode.status" class="tag">{{ selectedNode.status }}</span>
              </div>
              <div class="hint" style="margin: 10px 0 6px">节点数据</div>
              <pre class="codeblock node-payload">{{ prettyJson(selectedNode.payload) || '（无附加数据）' }}</pre>
            </div>
          </div>
        </div>

        <div class="grid cols-2">
          <div class="card">
            <div class="row" style="margin-bottom: 8px">
              <h3 style="margin: 0">最近活动</h3>
              <div class="spacer" />
              <button class="btn btn-ghost btn-sm" @click="setTab('activity')">全部 →</button>
            </div>
            <div v-if="!recentActivity.length" class="empty">
              <span class="big">▸</span>还没有活动记录
            </div>
            <div v-else class="list">
              <div v-for="item in recentActivity" :key="`${item.seq}-${item.createdAt}`" class="list-item">
                <span class="event-icon" :class="`kind-${item.kind}`">{{ activityIcon(item.kind) }}</span>
                <div style="flex: 1; min-width: 0">
                  <div class="title" style="font-size: 13px">{{ item.title || kindLabel(item.kind) }}</div>
                  <div class="meta">{{ kindLabel(item.kind) }} · {{ relTime(item.createdAt) }}</div>
                </div>
              </div>
            </div>
          </div>

          <div class="card">
            <div class="row" style="margin-bottom: 8px">
              <h3 style="margin: 0">最新发现</h3>
              <div class="spacer" />
              <button class="btn btn-ghost btn-sm" @click="setTab('findings')">全部 →</button>
            </div>
            <div v-if="!latestFindings.length" class="empty">
              <span class="big">⚑</span>还没有发现
            </div>
            <div v-else class="list">
              <div
                v-for="finding in latestFindings"
                :key="finding.id"
                class="list-item"
                style="cursor: pointer"
                @click="openFinding(finding)"
              >
                <span class="badge" :class="severityOf(finding.severity).cls">
                  {{ severityOf(finding.severity).label }}
                </span>
                <div style="flex: 1; min-width: 0">
                  <div class="title" style="font-size: 13px">{{ finding.title }}</div>
                  <div class="meta">
                    {{ finding.target || finding.url || '—' }} · {{ relTime(finding.createdAt) }}
                  </div>
                </div>
                <span class="badge" :class="statusOf(finding.status).cls">
                  {{ statusOf(finding.status).label }}
                </span>
              </div>
            </div>
          </div>
        </div>
      </div>

      <!-- activity -->
      <div v-else-if="tab === 'activity'">
        <div v-if="!activitySorted.length" class="empty">
          <span class="big">▸</span>
          <div>还没有活动记录</div>
          <div class="hint">启动任务后，智能体的每一步都会记录在这里。</div>
        </div>
        <div v-else class="card">
          <div ref="activityScroll" class="timeline">
            <div
              v-for="item in activitySorted"
              :key="`${item.seq}-${item.createdAt}-${item.title}`"
              class="tl-item"
            >
              <div class="tl-rail">
                <span class="tl-dot" :class="`kind-${item.kind}`">{{ activityIcon(item.kind) }}</span>
                <span class="tl-line" />
              </div>
              <div class="tl-body">
                <div class="row wrap" style="gap: 8px">
                  <strong style="font-size: 13px">{{ item.title || kindLabel(item.kind) }}</strong>
                  <span class="tag">{{ kindLabel(item.kind) }}</span>
                  <div class="spacer" />
                  <span class="hint" :title="fmtTime(item.createdAt, true)">{{ relTime(item.createdAt) }}</span>
                </div>
                <div v-if="item.detail" class="hint" style="margin-top: 2px; white-space: pre-wrap">
                  {{ item.detail }}
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>

      <!-- findings -->
      <div v-else-if="tab === 'findings'">
        <div class="toolbar">
          <select v-model="findingSeverity" class="select" style="width: 130px">
            <option value="all">全部等级</option>
            <option value="critical">严重</option>
            <option value="high">高危</option>
            <option value="medium">中危</option>
            <option value="low">低危</option>
            <option value="info">信息</option>
          </select>
          <select v-model="findingStatus" class="select" style="width: 130px">
            <option value="all">全部状态</option>
            <option value="open">待确认</option>
            <option value="confirmed">已确认</option>
            <option value="retest">待复测</option>
            <option value="fixed">已修复</option>
            <option value="false_positive">误报</option>
          </select>
          <input v-model="findingQuery" class="input" style="width: 220px" placeholder="搜索标题 / 目标 / 分类" />
          <div class="spacer" />
          <button class="btn btn-primary" @click="openCreateFinding">+ 新增发现</button>
        </div>

        <div v-if="!visibleFindings.length" class="empty">
          <span class="big">⚑</span>
          <div>{{ findings.length ? '没有符合筛选条件的发现' : '还没有发现' }}</div>
          <div class="hint">智能体验证出问题后会记录在这里，也可以手动新增。</div>
        </div>
        <div v-else class="card table-wrap">
          <table class="table">
            <thead>
              <tr>
                <th>等级</th>
                <th>标题</th>
                <th>目标</th>
                <th>状态</th>
                <th>置信度</th>
                <th>更新</th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="finding in visibleFindings"
                :key="finding.id"
                class="clickable"
                @click="openFinding(finding)"
              >
                <td>
                  <span class="badge" :class="severityOf(finding.severity).cls">
                    {{ severityOf(finding.severity).label }}
                  </span>
                </td>
                <td>
                  <div style="font-weight: 550">{{ finding.title }}</div>
                  <div v-if="finding.category" class="hint">{{ finding.category }}</div>
                </td>
                <td class="mono-sm">{{ finding.target || finding.url || '—' }}</td>
                <td>
                  <span class="badge" :class="statusOf(finding.status).cls">
                    {{ statusOf(finding.status).label }}
                  </span>
                </td>
                <td class="mono-sm">{{ confidenceText(finding.confidence) }}</td>
                <td class="hint nowrap">{{ relTime(finding.updatedAt || finding.createdAt) }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- assets -->
      <div v-else-if="tab === 'assets'">
        <div class="toolbar">
          <input v-model="assetQuery" class="input" style="width: 280px" placeholder="搜索类型 / 域名 / URL / 标题" />
          <div class="spacer" />
          <span class="hint">共 {{ visibleAssets.length }} 条</span>
        </div>
        <div v-if="!visibleAssets.length" class="empty">
          <span class="big">◇</span>
          <div>{{ assets.length ? '没有匹配的资产' : '还没有资产' }}</div>
          <div class="hint">智能体发现的域名、IP、URL 与服务会自动归档。</div>
        </div>
        <div v-else class="card table-wrap">
          <table class="table">
            <thead>
              <tr>
                <th>类型</th>
                <th>地址</th>
                <th>标题</th>
                <th>状态码</th>
                <th>最近发现</th>
                <th />
              </tr>
            </thead>
            <tbody>
              <tr v-for="asset in visibleAssets" :key="asset.id">
                <td><span class="tag">{{ asset.type || 'unknown' }}</span></td>
                <td>
                  <a
                    v-if="asset.url || /^https?:\/\//.test(asset.value || '')"
                    :href="asset.url || asset.value"
                    target="_blank"
                    rel="noreferrer"
                    class="mono-sm"
                    style="overflow-wrap: anywhere"
                  >{{ asset.value || asset.url }}</a>
                  <span v-else class="mono-sm">{{ asset.value || '—' }}</span>
                </td>
                <td>{{ asset.title || '—' }}</td>
                <td>
                  <span class="mono-sm" :class="{ accent: asset.statusCode >= 200 && asset.statusCode < 300 }">
                    {{ asset.statusCode || '—' }}
                  </span>
                </td>
                <td class="hint nowrap">{{ relTime(asset.lastSeenAt) }}</td>
                <td style="text-align: right">
                  <button class="btn btn-sm btn-danger" @click="deleteAsset(asset)">删除</button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- traffic -->
      <div v-else-if="tab === 'traffic'">
        <div v-if="!trafficSorted.length" class="empty">
          <span class="big">⇄</span>
          <div>还没有流量记录</div>
          <div class="hint">工具或代理发出的 HTTP 请求会被记录，方便复核与重放。</div>
        </div>
        <div v-else class="card table-wrap">
          <table class="table">
            <thead>
              <tr>
                <th>方法</th>
                <th>主机 / 路径</th>
                <th>状态</th>
                <th>耗时</th>
                <th>来源</th>
                <th>时间</th>
                <th />
              </tr>
            </thead>
            <tbody>
              <tr v-for="row in trafficSorted" :key="row.id" class="clickable" @click="openTraffic(row)">
                <td><span class="tag">{{ row.method || 'GET' }}</span></td>
                <td>
                  <div class="mono-sm">{{ row.host || '—' }}</div>
                  <div class="hint mono-sm" style="overflow-wrap: anywhere">{{ row.path || row.url || '' }}</div>
                </td>
                <td>
                  <span
                    class="mono-sm"
                    :class="{
                      danger: row.statusCode >= 500,
                      accent: row.statusCode >= 200 && row.statusCode < 300,
                    }"
                  >{{ row.statusCode || '—' }}</span>
                </td>
                <td class="mono-sm">{{ row.durationMs ? `${row.durationMs} ms` : '—' }}</td>
                <td class="hint">{{ row.source || '—' }}</td>
                <td class="hint nowrap">{{ relTime(row.createdAt) }}</td>
                <td style="text-align: right" @click.stop>
                  <button class="btn btn-sm btn-danger" @click="deleteTraffic(row)">删除</button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- approvals -->
      <div v-else-if="tab === 'approvals'" class="grid" style="gap: 14px">
        <div v-if="!approvals.length" class="empty">
          <span class="big">⏸</span>
          <div>还没有审批记录</div>
          <div class="hint">当智能体尝试高风险操作（写文件、执行命令）时会在这里请求确认。</div>
        </div>

        <template v-else>
          <div class="card">
            <div class="row" style="margin-bottom: 12px">
              <h3 style="margin: 0">待审批</h3>
              <div class="spacer" />
              <span class="hint">{{ pendingApprovals.length }} 条待处理</span>
            </div>
            <div v-if="!pendingApprovals.length" class="empty">
              <span class="big">✓</span>没有待审批的工具调用
            </div>
            <div v-else class="grid" style="gap: 12px">
              <div v-for="approval in pendingApprovals" :key="approval.id" class="approval-card">
                <div class="row wrap" style="gap: 8px">
                  <span class="mono" style="color: var(--accent)">{{ approval.toolName || '工具' }}</span>
                  <span class="badge" :class="riskBadge(approval.riskLevel).cls">
                    风险 · {{ riskBadge(approval.riskLevel).label }}
                  </span>
                  <span class="tag">{{ approval.sessionId || '当前会话' }}</span>
                  <div class="spacer" />
                  <span class="hint">{{ relTime(approval.createdAt) }}</span>
                </div>
                <div v-if="approval.riskReason" class="hint" style="margin-top: 6px">
                  风险原因：{{ approval.riskReason }}
                </div>
                <pre class="codeblock" style="margin-top: 10px">{{ prettyJson(approval.toolInput) || '（无参数）' }}</pre>
                <textarea
                  v-model="approvalFeedback[approval.id]"
                  class="textarea"
                  style="min-height: 52px; margin-top: 10px"
                  placeholder="可选：给智能体的反馈（拒绝原因 / 允许的边界）"
                />
                <div class="row" style="margin-top: 8px; gap: 8px">
                  <div class="spacer" />
                  <button
                    class="btn btn-primary btn-sm"
                    :disabled="!!approvalBusy[approval.id]"
                    @click="respondApproval(approval, 'approved')"
                  >允许</button>
                  <button
                    class="btn btn-danger btn-sm"
                    :disabled="!!approvalBusy[approval.id]"
                    @click="respondApproval(approval, 'denied')"
                  >拒绝</button>
                </div>
              </div>
            </div>
          </div>

          <div class="card">
            <div class="row" style="margin-bottom: 8px">
              <h3 style="margin: 0">审批历史</h3>
              <div class="spacer" />
              <span class="hint">{{ historyApprovals.length }} 条</span>
            </div>
            <div v-if="!historyApprovals.length" class="empty">还没有已处理的审批</div>
            <div v-else class="table-wrap">
              <table class="table">
                <thead>
                  <tr>
                    <th>工具</th>
                    <th>风险</th>
                    <th>结果</th>
                    <th>审批人</th>
                    <th>时间</th>
                    <th>反馈</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="approval in historyApprovals" :key="approval.id">
                    <td class="mono-sm">{{ approval.toolName || '—' }}</td>
                    <td>
                      <span class="badge" :class="riskBadge(approval.riskLevel).cls">
                        {{ riskBadge(approval.riskLevel).label }}
                      </span>
                    </td>
                    <td>
                      <span class="badge" :class="approvalStatusOf(approval.status).cls">
                        {{ approvalStatusOf(approval.status).label }}
                      </span>
                    </td>
                    <td class="hint">{{ approval.decidedBy || '—' }}</td>
                    <td class="hint nowrap">{{ relTime(approval.decidedAt || approval.createdAt) }}</td>
                    <td class="hint">{{ approval.feedback || '—' }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        </template>
      </div>

      <!-- reports -->
      <div v-else-if="tab === 'reports'">
        <div class="toolbar">
          <button class="btn btn-primary" :disabled="!!reportBusy" @click="generateReport('markdown')">
            {{ reportBusy === 'markdown' ? '生成中…' : '生成 Markdown' }}
          </button>
          <button class="btn" :disabled="!!reportBusy" @click="generateReport('html')">
            {{ reportBusy === 'html' ? '生成中…' : '生成 HTML' }}
          </button>
          <div class="spacer" />
          <span class="hint">共 {{ reportsSorted.length }} 份报告</span>
        </div>

        <div v-if="!reportsSorted.length" class="empty">
          <span class="big">▦</span>
          <div>还没有报告</div>
          <div class="hint">基于当前资产与发现生成 Markdown 或 HTML 交付物。</div>
        </div>
        <div v-else class="card table-wrap">
          <table class="table">
            <thead>
              <tr>
                <th>标题</th>
                <th>格式</th>
                <th>发现数</th>
                <th>生成时间</th>
                <th />
              </tr>
            </thead>
            <tbody>
              <tr v-for="report in reportsSorted" :key="report.id">
                <td style="font-weight: 550">{{ report.title }}</td>
                <td><span class="tag">{{ formatLabel(report.format) }}</span></td>
                <td class="mono-sm">{{ report.findingCount ?? '—' }}</td>
                <td class="hint nowrap">{{ fmtTime(report.createdAt) }}</td>
                <td style="text-align: right">
                  <div class="row" style="gap: 6px; justify-content: flex-end">
                    <button class="btn btn-sm" @click="previewReport(report)">预览</button>
                    <button class="btn btn-sm" @click="exportReport(report)">导出</button>
                    <button class="btn btn-sm btn-danger" @click="deleteReport(report)">删除</button>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- evidence -->
      <div v-else-if="tab === 'evidence'">
        <div v-if="!evidenceSorted.length" class="empty">
          <span class="big">▧</span>
          <div>还没有证据</div>
          <div class="hint">命令输出、HTTP 交互与截图会作为证据归档，并带有 SHA256 指纹。</div>
        </div>
        <div v-else class="grid" style="gap: 10px">
          <div v-for="item in evidenceSorted" :key="item.id" class="card tight">
            <div class="row wrap" style="gap: 8px">
              <span class="badge muted">{{ item.kind || 'artifact' }}</span>
              <strong style="font-size: 13px">{{ item.title || '未命名证据' }}</strong>
              <div class="spacer" />
              <span class="hint">{{ fmtBytes(item.size) }}</span>
              <span class="hint">{{ relTime(item.createdAt) }}</span>
              <button class="btn btn-ghost btn-sm" @click="toggleEvidence(item)">
                {{ expandedEvidence === item.id ? '收起' : '展开' }}
              </button>
            </div>
            <div class="row wrap" style="gap: 14px; margin-top: 6px">
              <span class="hint mono-sm" :title="item.sha256 || ''">sha256 {{ shortHash(item.sha256) }}</span>
              <span v-if="item.path" class="hint mono-sm" style="overflow-wrap: anywhere">{{ item.path }}</span>
            </div>
            <pre v-if="expandedEvidence === item.id" class="codeblock" style="margin-top: 10px">{{ item.content || '（无内联内容）' }}</pre>
          </div>
        </div>
      </div>
    </template>

    <!-- finding editor -->
    <div v-if="editing" class="modal-backdrop" @click.self="editing = null">
      <div class="modal">
        <h2>编辑发现</h2>
        <div class="row" style="gap: 8px; margin-bottom: 14px">
          <span class="badge" :class="severityOf(editing.severity).cls">
            {{ severityOf(editing.severity).label }}
          </span>
          <span class="badge" :class="statusOf(editing.status).cls">
            {{ statusOf(editing.status).label }}
          </span>
          <div class="spacer" />
          <span class="hint">创建于 {{ fmtTime(editing.createdAt) }}</span>
        </div>
        <div class="field">
          <label>标题</label>
          <input v-model="editing.title" class="input" />
        </div>
        <div class="row" style="gap: 12px">
          <div class="field" style="flex: 1">
            <label>等级</label>
            <select v-model="editing.severity" class="select">
              <option value="critical">严重</option>
              <option value="high">高危</option>
              <option value="medium">中危</option>
              <option value="low">低危</option>
              <option value="info">信息</option>
            </select>
          </div>
          <div class="field" style="flex: 1">
            <label>状态</label>
            <select v-model="editing.status" class="select">
              <option value="open">待确认</option>
              <option value="confirmed">已确认</option>
              <option value="retest">待复测</option>
              <option value="fixed">已修复</option>
              <option value="false_positive">误报</option>
            </select>
          </div>
        </div>
        <div class="field">
          <label>目标</label>
          <input v-model="editing.target" class="input" placeholder="host / URL" />
        </div>
        <div class="field">
          <label>描述</label>
          <textarea v-model="editing.description" class="textarea" />
        </div>
        <div class="field">
          <label>修复建议</label>
          <textarea v-model="editing.remediation" class="textarea" style="min-height: 70px" />
        </div>
        <div v-if="editing.request || editing.response" class="field">
          <label>请求 / 响应</label>
          <pre class="codeblock">{{ [editing.request, editing.response].filter(Boolean).join('\n\n---\n\n') }}</pre>
        </div>
        <div class="modal-foot">
          <button class="btn btn-danger" :disabled="savingFinding" @click="deleteFinding">删除</button>
          <div class="spacer" />
          <button class="btn" @click="editing = null">取消</button>
          <button class="btn btn-primary" :disabled="savingFinding" @click="saveFinding">
            {{ savingFinding ? '保存中…' : '保存' }}
          </button>
        </div>
      </div>
    </div>

    <!-- finding create -->
    <div v-if="creating" class="modal-backdrop" @click.self="creating = null">
      <div class="modal">
        <h2>新增发现</h2>
        <div class="field">
          <label>标题 *</label>
          <input v-model="creating.title" class="input" placeholder="例如：登录接口存在 SQL 注入" />
        </div>
        <div class="row" style="gap: 12px">
          <div class="field" style="flex: 1">
            <label>等级</label>
            <select v-model="creating.severity" class="select">
              <option value="critical">严重</option>
              <option value="high">高危</option>
              <option value="medium">中危</option>
              <option value="low">低危</option>
              <option value="info">信息</option>
            </select>
          </div>
          <div class="field" style="flex: 1">
            <label>目标</label>
            <input v-model="creating.target" class="input" placeholder="host / URL" />
          </div>
        </div>
        <div class="field">
          <label>描述</label>
          <textarea v-model="creating.description" class="textarea" />
        </div>
        <div class="field">
          <label>复现步骤</label>
          <textarea v-model="creating.reproduction" class="textarea" style="min-height: 70px" />
        </div>
        <div class="field">
          <label>修复建议</label>
          <textarea v-model="creating.remediation" class="textarea" style="min-height: 70px" />
        </div>
        <div class="field">
          <label>请求</label>
          <textarea v-model="creating.request" class="textarea mono" style="min-height: 64px" />
        </div>
        <div class="field">
          <label>响应</label>
          <textarea v-model="creating.response" class="textarea mono" style="min-height: 64px" />
        </div>
        <div class="modal-foot">
          <button class="btn" @click="creating = null">取消</button>
          <button class="btn btn-primary" :disabled="savingFinding" @click="createFinding">
            {{ savingFinding ? '创建中…' : '创建发现' }}
          </button>
        </div>
      </div>
    </div>

    <!-- traffic detail -->
    <div v-if="trafficDetail" class="modal-backdrop" @click.self="trafficDetail = null">
      <div class="modal" style="width: min(860px, 100%)">
        <div class="row wrap" style="gap: 8px; margin-bottom: 12px">
          <span class="tag">{{ trafficDetail.method || 'GET' }}</span>
          <span class="badge muted">{{ trafficDetail.statusCode || '—' }}</span>
          <h2 style="margin: 0; font-size: 15px; overflow-wrap: anywhere">
            {{ trafficDetail.url || `${trafficDetail.host || ''}${trafficDetail.path || ''}` }}
          </h2>
          <div class="spacer" />
          <button class="btn btn-ghost btn-sm" @click="trafficDetail = null">✕</button>
        </div>
        <div class="row wrap" style="gap: 14px; margin-bottom: 12px">
          <span class="hint">耗时 {{ trafficDetail.durationMs ? `${trafficDetail.durationMs} ms` : '—' }}</span>
          <span class="hint">来源 {{ trafficDetail.source || '—' }}</span>
          <span class="hint">{{ fmtTime(trafficDetail.createdAt, true) }}</span>
        </div>

        <div class="grid cols-2">
          <div class="field">
            <label>请求头</label>
            <pre class="codeblock">{{ trafficDetail.requestHeaders || '（无）' }}</pre>
          </div>
          <div class="field">
            <label>响应头</label>
            <pre class="codeblock">{{ trafficDetail.responseHeaders || '（无）' }}</pre>
          </div>
        </div>
        <div class="field">
          <label>请求体</label>
          <pre class="codeblock" style="max-height: 240px">{{ trafficDetail.requestBody || '（无）' }}</pre>
        </div>
        <div class="field">
          <label>响应体</label>
          <pre class="codeblock" style="max-height: 320px">{{ trafficDetail.responseBody || '（无）' }}</pre>
        </div>

        <div class="modal-foot">
          <button class="btn btn-danger" @click="deleteTraffic(trafficDetail)">删除</button>
          <div class="spacer" />
          <button class="btn" @click="trafficDetail = null">关闭</button>
        </div>
      </div>
    </div>

    <!-- report preview -->
    <div v-if="reportPreview" class="modal-backdrop" @click.self="reportPreview = null">
      <div class="modal" style="width: min(920px, 100%)">
        <div class="row wrap" style="gap: 8px; margin-bottom: 12px">
          <h2 style="margin: 0; font-size: 16px">{{ reportPreview.title }}</h2>
          <span class="tag">{{ formatLabel(reportPreview.format) }}</span>
          <div class="spacer" />
          <span class="hint">{{ fmtTime(reportPreview.createdAt) }}</span>
          <button class="btn btn-ghost btn-sm" @click="reportPreview = null">✕</button>
        </div>
        <div v-if="previewLoading" class="empty">加载报告内容…</div>
        <div v-else-if="isMarkdownReport" class="markdown" v-html="reportPreviewHtml" />
        <pre v-else class="codeblock" style="max-height: 62vh">{{ reportPreview.content || '（无内容）' }}</pre>
        <div class="modal-foot">
          <button class="btn" @click="exportReport(reportPreview)">导出</button>
          <button class="btn btn-primary" @click="reportPreview = null">关闭</button>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.kpi-grid {
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
}

.action-bar {
  max-width: 460px;
}

.tab-count {
  margin-left: 6px;
  font-size: 11px;
  color: var(--muted);
  font-variant-numeric: tabular-nums;
}

.graph-layout {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 12px;
}
.graph-layout.with-panel {
  grid-template-columns: minmax(0, 1fr) 300px;
}
.node-panel {
  display: flex;
  flex-direction: column;
  min-height: 0;
}
.node-payload {
  margin: 0;
  max-height: 320px;
}

.event-icon {
  width: 26px;
  height: 26px;
  flex: none;
  border-radius: 8px;
  display: grid;
  place-items: center;
  background: var(--panel-3);
  color: var(--accent);
  font-size: 12px;
}
.event-icon.kind-finding,
.tl-dot.kind-finding {
  background: var(--danger-soft);
  color: var(--danger);
}
.event-icon.kind-approval,
.tl-dot.kind-approval {
  background: var(--warn-soft);
  color: var(--warn);
}
.event-icon.kind-error,
.tl-dot.kind-error {
  background: var(--danger-soft);
  color: var(--danger);
}
.event-icon.kind-report,
.tl-dot.kind-report {
  background: rgba(124, 196, 255, 0.12);
  color: var(--blue);
}

.timeline {
  max-height: min(62vh, 680px);
  overflow: auto;
  padding-right: 6px;
}
.tl-item {
  display: flex;
  gap: 12px;
}
.tl-rail {
  display: flex;
  flex-direction: column;
  align-items: center;
}
.tl-dot {
  width: 26px;
  height: 26px;
  flex: none;
  border-radius: 50%;
  display: grid;
  place-items: center;
  background: var(--panel-3);
  color: var(--accent);
  font-size: 12px;
}
.tl-line {
  flex: 1;
  width: 1px;
  min-height: 16px;
  background: var(--border);
  margin: 4px 0;
}
.tl-item:last-child .tl-line {
  visibility: hidden;
}
.tl-body {
  flex: 1;
  min-width: 0;
  padding-bottom: 16px;
}

.approval-card {
  border: 1px solid rgba(255, 209, 102, 0.3);
  background: rgba(255, 209, 102, 0.04);
  border-radius: 10px;
  padding: 12px 14px;
}

.table-wrap {
  overflow: auto;
  max-height: 64vh;
  padding: 4px 12px 8px;
}

@media (max-width: 1100px) {
  .graph-layout.with-panel {
    grid-template-columns: minmax(0, 1fr);
  }
  .action-bar {
    max-width: none;
  }
}
</style>
