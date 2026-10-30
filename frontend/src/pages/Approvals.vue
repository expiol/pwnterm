<script setup>
import { computed, onMounted, onUnmounted, reactive, ref } from 'vue'
import { api } from '../lib/bridge.js'
import { emit, on } from '../lib/bus.js'
import { fmtTime, prettyJson, relTime } from '../lib/format.js'

const tasks = ref([])
const approvals = ref([])
const loading = ref(true)
const error = ref('')
const filter = ref('all')
const feedback = reactive({})
const deciding = reactive({})
let refreshTimer = 0

const riskMeta = {
  critical: { label: '严重风险', cls: 'sev-critical' },
  high: { label: '高风险', cls: 'sev-high' },
  medium: { label: '中风险', cls: 'sev-medium' },
  low: { label: '低风险', cls: 'sev-low' },
  none: { label: '无风险', cls: 'st-open' },
}

function riskOf(value) {
  return riskMeta[String(value || '').toLowerCase()] || { label: value || '未分级', cls: 'st-open' }
}

const approvalStatusMeta = {
  pending: { label: '待处理', cls: 'st-paused' },
  approved: { label: '已允许', cls: 'st-fixed' },
  denied: { label: '已拒绝', cls: 'st-confirmed' },
  expired: { label: '已过期', cls: 'st-stopped' },
}

function approvalStatusOf(value) {
  return approvalStatusMeta[value] || { label: value || '未知', cls: 'st-open' }
}

const taskName = computed(() => Object.fromEntries(tasks.value.map((t) => [t.id, t.name])))
const pending = computed(() => approvals.value.filter((a) => a.status === 'pending'))
const decided = computed(() => approvals.value.filter((a) => a.status !== 'pending'))

function isHighRisk(level) {
  return ['high', 'critical'].includes(String(level || '').toLowerCase())
}

async function loadTasks() {
  try {
    tasks.value = (await api.ListTasks({ status: 'all', query: '' })) || []
  } catch (err) {
    emit('toast', { message: `加载任务列表失败：${err}`, kind: 'error' })
  }
}

async function load(showSpinner = true) {
  if (showSpinner) loading.value = true
  try {
    approvals.value = (await api.ListApprovals('', 'all', 300)) || []
    error.value = ''
  } catch (err) {
    error.value = err?.message || String(err)
    emit('toast', { message: `加载审批失败：${err}`, kind: 'error' })
  } finally {
    loading.value = false
  }
}

function scheduleRefresh() {
  window.clearTimeout(refreshTimer)
  refreshTimer = window.setTimeout(() => load(false), 350)
}

async function decide(approval, decision) {
  if (deciding[approval.id]) return
  deciding[approval.id] = true
  try {
    await api.RespondApproval(approval.id, decision, (feedback[approval.id] || '').trim())
    delete feedback[approval.id]
    emit('toast', { message: decision === 'approved' ? '已允许该工具调用' : '已拒绝该工具调用' })
    await load(false)
  } catch (err) {
    emit('toast', { message: `提交审批失败：${err}`, kind: 'error' })
    await load(false)
  } finally {
    deciding[approval.id] = false
  }
}

let offs = []
onMounted(() => {
  loadTasks()
  load()
  offs.push(on('refresh', () => load()))
  offs.push(on('activity', scheduleRefresh))
})
onUnmounted(() => {
  offs.forEach((off) => off && off())
  window.clearTimeout(refreshTimer)
})
</script>

<template>
  <div>
    <div class="toolbar">
      <div class="chips">
        <span class="chip" :class="{ active: filter === 'pending' }" @click="filter = 'pending'">
          待处理<span v-if="pending.length"> ({{ pending.length }})</span>
        </span>
        <span class="chip" :class="{ active: filter === 'all' }" @click="filter = 'all'">
          全部<span v-if="approvals.length"> ({{ approvals.length }})</span>
        </span>
      </div>
      <div class="spacer" />
      <span class="hint">审批结果会同步给等待中的工具调用</span>
      <button class="btn" :disabled="loading" @click="load()">刷新</button>
    </div>

    <div v-if="error" class="card" style="border-color: rgba(255, 107, 107, .4); margin-bottom: 14px">
      <strong class="danger">加载出现异常</strong>
      <div class="hint">{{ error }}</div>
    </div>

    <div v-if="loading" class="empty">加载中…</div>
    <div v-else-if="!approvals.length" class="empty">
      <span class="big">⏸</span>
      <div>还没有审批记录。高风险工具调用会在这里等待人工确认。</div>
    </div>

    <template v-else>
      <div class="row" style="margin-bottom: 10px">
        <h3 style="margin: 0">待处理审批</h3>
        <span class="badge st-paused">{{ pending.length }}</span>
        <div class="spacer" />
        <span v-if="pending.length" class="hint">请核对待执行命令、目标与风险说明后再决定</span>
      </div>

      <div v-if="pending.length" class="grid cols-2">
        <div
          v-for="approval in pending"
          :key="approval.id"
          class="card"
          :style="isHighRisk(approval.riskLevel) ? 'border-color: rgba(255, 138, 76, .45)' : ''"
        >
          <div class="row wrap" style="gap: 6px">
            <span class="badge" :class="riskOf(approval.riskLevel).cls">{{ riskOf(approval.riskLevel).label }}</span>
            <span class="tag">{{ approval.toolName || '未知工具' }}</span>
            <div class="spacer" />
            <span class="hint" :title="fmtTime(approval.createdAt)">{{ relTime(approval.createdAt) }}</span>
          </div>

          <div style="margin-top: 10px; font-weight: 600">
            {{ approval.toolName || '工具调用' }}
            <span class="hint" style="font-weight: 400">· {{ taskName[approval.taskId] || approval.taskId || '未知任务' }}</span>
          </div>
          <div class="hint" style="margin-top: 2px">
            任务 <span class="mono-sm">{{ approval.taskId || '—' }}</span>
          </div>

          <div class="field" style="margin-top: 12px">
            <label>工具输入</label>
            <pre class="codeblock" style="max-height: 220px">{{ prettyJson(approval.toolInput) || '（无输入）' }}</pre>
          </div>

          <div class="field" style="margin-bottom: 10px">
            <label>风险原因</label>
            <div class="hint" style="white-space: pre-wrap">{{ approval.riskReason || '未提供风险说明' }}</div>
          </div>

          <div class="field">
            <label>反馈（可选）</label>
            <textarea
              v-model="feedback[approval.id]"
              class="textarea"
              style="min-height: 62px"
              placeholder="填写允许或拒绝的理由，会附在审批结果上…"
            />
          </div>

          <div class="row" style="gap: 8px">
            <button class="btn btn-primary" :disabled="deciding[approval.id]" @click="decide(approval, 'approved')">
              {{ deciding[approval.id] ? '提交中…' : '允许' }}
            </button>
            <button class="btn btn-danger" :disabled="deciding[approval.id]" @click="decide(approval, 'denied')">拒绝</button>
            <div class="spacer" />
            <span class="hint">会话 {{ approval.sessionId || '—' }}</span>
          </div>
        </div>
      </div>
      <div v-else class="empty" style="padding: 34px 20px">
        <span class="big">✓</span>
        <div>当前没有待审批的工具调用。</div>
      </div>

      <div v-if="filter === 'all'" class="card" style="padding: 0; overflow: hidden; margin-top: 16px">
        <div class="row" style="padding: 14px 16px">
          <h3 style="margin: 0">历史记录</h3>
          <span class="hint">最近 {{ decided.length }} 条已处理审批</span>
          <div class="spacer" />
          <span class="hint">按创建时间倒序</span>
        </div>
        <div v-if="!decided.length" class="empty" style="padding: 28px 20px">
          <span class="big">▤</span>
          <div>还没有已处理的审批记录。</div>
        </div>
        <div v-else style="overflow: auto">
          <table class="table" style="min-width: 820px">
            <thead>
              <tr>
                <th style="width: 88px">状态</th>
                <th>工具</th>
                <th>任务</th>
                <th>决策人</th>
                <th>反馈</th>
                <th style="width: 160px">决策时间</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="approval in decided" :key="approval.id">
                <td>
                  <span class="badge" :class="approvalStatusOf(approval.status).cls">
                    {{ approvalStatusOf(approval.status).label }}
                  </span>
                </td>
                <td>
                  <div class="mono-sm">{{ approval.toolName || '—' }}</div>
                  <div class="hint">{{ approval.riskReason || '' }}</div>
                </td>
                <td>
                  <div class="hint">{{ taskName[approval.taskId] || '—' }}</div>
                  <div class="mono-sm">{{ approval.taskId || '—' }}</div>
                </td>
                <td class="hint">{{ approval.decidedBy || '—' }}</td>
                <td class="hint" style="max-width: 220px">{{ approval.feedback || '—' }}</td>
                <td class="nowrap hint" :title="fmtTime(approval.decidedAt)">
                  {{ approval.decidedAt ? relTime(approval.decidedAt) : '—' }}
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div v-else class="hint" style="margin-top: 14px">切换到「全部」查看已处理的审批记录。</div>
    </template>
  </div>
</template>
