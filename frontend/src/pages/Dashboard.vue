<script setup>
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { api } from '../lib/bridge.js'
import { emit, navigate, on } from '../lib/bus.js'
import { fmtTokens, relTime, severityOf, taskStatus } from '../lib/format.js'

const stats = ref(null)
const loading = ref(true)
const error = ref('')

const severities = computed(() => {
  const s = stats.value || {}
  return [
    { key: 'critical', label: '严重', value: s.critical || 0, color: '#ff4c4c' },
    { key: 'high', label: '高危', value: s.high || 0, color: '#ff8a4c' },
    { key: 'medium', label: '中危', value: s.medium || 0, color: '#ffd166' },
    { key: 'low', label: '低危', value: s.low || 0, color: '#7cc4ff' },
    { key: 'info', label: '信息', value: s.info || 0, color: '#7c959c' },
  ]
})

const totalSeverity = computed(() => severities.value.reduce((sum, s) => sum + s.value, 0) || 1)

async function load() {
  try {
    stats.value = await api.GetWorkspaceStats()
    error.value = ''
  } catch (err) {
    error.value = err?.message || String(err)
  } finally {
    loading.value = false
  }
}

function openTask(id) {
  navigate('task', id)
}

let offs = []
onMounted(() => {
  load()
  offs.push(on('activity', load))
  offs.push(on('refresh', load))
})
onUnmounted(() => offs.forEach((off) => off?.()))
</script>

<template>
  <div class="grid" style="gap: 16px">
    <div v-if="error" class="card" style="border-color: rgba(255,107,107,.4)">
      <strong class="danger">工作区不可用</strong>
      <div class="hint">{{ error }}</div>
    </div>

    <div class="grid cols-4">
      <div class="card tight kpi">
        <div class="kpi-label">任务</div>
        <div class="kpi-value">{{ stats?.tasks ?? '—' }}</div>
        <div class="kpi-foot">{{ stats?.activeTasks ?? 0 }} 个进行中 · {{ stats?.completed ?? 0 }} 个已完成</div>
      </div>
      <div class="card tight kpi">
        <div class="kpi-label">资产</div>
        <div class="kpi-value" style="color: var(--blue)">{{ stats?.assets ?? '—' }}</div>
        <div class="kpi-foot">已归档的攻击面条目</div>
      </div>
      <div class="card tight kpi danger">
        <div class="kpi-label">发现</div>
        <div class="kpi-value">{{ stats?.findings ?? '—' }}</div>
        <div class="kpi-foot">{{ stats?.critical || 0 }} 严重 · {{ stats?.high || 0 }} 高危</div>
      </div>
      <div class="card tight kpi">
        <div class="kpi-label">待审批</div>
        <div class="kpi-value" :style="{ color: (stats?.pendingApprovals || 0) > 0 ? 'var(--warn)' : undefined }">
          {{ stats?.pendingApprovals ?? 0 }}
        </div>
        <div class="kpi-foot">Token 用量 {{ fmtTokens(stats?.tokens) }}</div>
      </div>
    </div>

    <div class="grid cols-2" style="align-items: start">
      <div class="card">
        <div class="row" style="margin-bottom: 14px">
          <h3 style="margin: 0">风险分布</h3>
          <div class="spacer" />
          <span class="hint">共 {{ stats?.findings || 0 }} 条发现</span>
        </div>
        <div class="severity-bar">
          <span
            v-for="s in severities"
            :key="s.key"
            :style="{ width: `${(s.value / totalSeverity) * 100}%`, background: s.color }"
            :title="`${s.label} ${s.value}`"
          />
        </div>
        <div class="row wrap" style="margin-top: 14px; gap: 18px">
          <div v-for="s in severities" :key="s.key" class="row" style="gap: 6px">
            <i :style="{ width: '8px', height: '8px', borderRadius: '50%', background: s.color, display: 'inline-block' }" />
            <span class="hint">{{ s.label }}</span>
            <strong style="font-variant-numeric: tabular-nums">{{ s.value }}</strong>
          </div>
        </div>
        <div class="row" style="margin-top: 18px; gap: 8px">
          <button class="btn btn-primary btn-sm" @click="navigate('tasks'); emit('new-task')">新建任务</button>
          <button class="btn btn-sm" @click="navigate('findings')">查看全部发现</button>
          <button class="btn btn-sm" @click="navigate('chat')">唤醒智能体</button>
        </div>
      </div>

      <div class="card">
        <div class="row" style="margin-bottom: 8px">
          <h3 style="margin: 0">最近任务</h3>
          <div class="spacer" />
          <button class="btn btn-ghost btn-sm" @click="navigate('tasks')">全部 →</button>
        </div>
        <div v-if="!stats?.recentTasks?.length" class="empty"><span class="big">▤</span>还没有任务</div>
        <div v-else class="list">
          <div v-for="task in stats.recentTasks" :key="task.id" class="list-item" style="cursor: pointer" @click="openTask(task.id)">
            <div style="flex: 1; min-width: 0">
              <div class="title" style="overflow: hidden; text-overflow: ellipsis; white-space: nowrap">{{ task.name }}</div>
              <div class="meta">{{ relTime(task.updatedAt) }} · {{ task.stats?.findings || 0 }} 发现 · {{ task.stats?.assets || 0 }} 资产</div>
            </div>
            <span class="badge" :class="taskStatus(task.status).cls">{{ taskStatus(task.status).label }}</span>
          </div>
        </div>
      </div>
    </div>

    <div class="card">
      <div class="row" style="margin-bottom: 8px">
        <h3 style="margin: 0">最近发现</h3>
        <div class="spacer" />
        <button class="btn btn-ghost btn-sm" @click="navigate('findings')">全部 →</button>
      </div>
      <div v-if="!stats?.recentFindings?.length" class="empty"><span class="big">⚑</span>还没有发现</div>
      <div v-else class="list">
        <div v-for="finding in stats.recentFindings" :key="finding.id" class="list-item" style="cursor: pointer" @click="navigate('findings')">
          <span class="badge" :class="severityOf(finding.severity).cls">{{ severityOf(finding.severity).label }}</span>
          <div style="flex: 1; min-width: 0">
            <div class="title" style="overflow: hidden; text-overflow: ellipsis; white-space: nowrap">{{ finding.title }}</div>
            <div class="meta">{{ finding.target || finding.url || '—' }} · {{ relTime(finding.createdAt) }}</div>
          </div>
          <span class="tag">{{ finding.category || '未分类' }}</span>
        </div>
      </div>
    </div>

    <div v-if="loading" class="hint">正在加载工作区数据…</div>
  </div>
</template>
