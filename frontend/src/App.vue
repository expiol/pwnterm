<script setup>
import { computed, onMounted, onUnmounted, ref } from 'vue'
import Dashboard from './pages/Dashboard.vue'
import Tasks from './pages/Tasks.vue'
import TaskDetail from './pages/TaskDetail.vue'
import Findings from './pages/Findings.vue'
import Assets from './pages/Assets.vue'
import Traffic from './pages/Traffic.vue'
import Approvals from './pages/Approvals.vue'
import Reports from './pages/Reports.vue'
import Chat from './pages/Chat.vue'
import Settings from './pages/Settings.vue'
import Models from './pages/Models.vue'
import { api, events, isDesktop, onEvent } from './lib/bridge.js'
import { emit, navigate, on, readHash, shell } from './lib/bus.js'

const pages = {
  dashboard: Dashboard,
  tasks: Tasks,
  task: TaskDetail,
  findings: Findings,
  assets: Assets,
  traffic: Traffic,
  approvals: Approvals,
  reports: Reports,
  chat: Chat,
  settings: Settings,
  models: Models,
}

const meta = {
  dashboard: { title: '总览', sub: '工作区态势与最近活动' },
  tasks: { title: '任务', sub: '授权评估任务的全生命周期' },
  task: { title: '任务详情', sub: '' },
  findings: { title: '发现', sub: '跨任务的漏洞与风险记录' },
  assets: { title: '资产', sub: '攻击面资产清单' },
  traffic: { title: '流量', sub: '记录的 HTTP 交互与重放素材' },
  approvals: { title: '审批', sub: '需要人工确认的高风险工具调用' },
  reports: { title: '报告', sub: '按任务生成的交付物' },
  chat: { title: '对话', sub: '与智能体的实时会话' },
  settings: { title: '设置', sub: '权限、沙箱与运行环境' },
  models: { title: '模型', sub: '模型档案与默认端点' },
}

const nav = [
  { key: 'dashboard', icon: '◈', label: '总览' },
  { key: 'tasks', icon: '▤', label: '任务', countKey: 'running' },
  { key: 'findings', icon: '⚑', label: '发现' },
  { key: 'assets', icon: '◇', label: '资产' },
  { key: 'traffic', icon: '⇄', label: '流量' },
  { key: 'approvals', icon: '⏸', label: '审批', countKey: 'pending' },
  { key: 'reports', icon: '▦', label: '报告' },
  { key: 'chat', icon: '⌁', label: '对话' },
  { key: 'models', icon: '◍', label: '模型' },
  { key: 'settings', icon: '⚙', label: '设置' },
]

const current = computed(() => pages[shell.page] || Dashboard)
const currentMeta = computed(() => meta[shell.page] || meta.dashboard)
const stats = ref({ runningTasks: 0, pendingApprovals: 0 })
const toasts = ref([])
const online = ref(false)
const collapsed = ref(false)
let offs = []

function toast(message, kind = 'info') {
  const id = Math.random().toString(36).slice(2)
  toasts.value.push({ id, message, kind })
  setTimeout(() => {
    toasts.value = toasts.value.filter((t) => t.id !== id)
  }, 3800)
}

async function refreshBadges() {
  try {
    const s = await api.GetWorkspaceStats()
    stats.value = {
      runningTasks: s?.activeTasks || 0,
      pendingApprovals: s?.pendingApprovals || 0,
    }
    shell.pendingApprovals = stats.value.pendingApprovals
    shell.runningTasks = stats.value.runningTasks
  } catch (err) {
    console.warn('stats failed', err)
  }
}

function countFor(item) {
  if (item.countKey === 'pending') return stats.value.pendingApprovals
  if (item.countKey === 'running') return stats.value.runningTasks
  return 0
}

function go(key, taskId = '') {
  navigate(key, taskId)
  emit('refresh')
}

let badgeTimer = 0
onMounted(async () => {
  const initial = readHash()
  if (initial.page) shell.page = initial.page
  shell.taskId = initial.taskId
  window.addEventListener('hashchange', () => {
    const parsed = readHash()
    shell.page = parsed.page
    shell.taskId = parsed.taskId
  })
  offs.push(on('toast', (payload) => toast(payload.message, payload.kind)))
  offs.push(onEvent(events.activity, () => {
    window.clearTimeout(badgeTimer)
    badgeTimer = window.setTimeout(() => {
      refreshBadges()
      emit('activity')
    }, 400)
  }))
  offs.push(onEvent(events.permission, (request) => {
    emit('permission', request)
    refreshBadges()
  }))
  try {
    const status = await api.PlatformStatus()
    online.value = !!status?.available
  } catch {
    online.value = false
  }
  await refreshBadges()
  setInterval(refreshBadges, 45_000)
})

onUnmounted(() => {
  offs.forEach((off) => off && off())
  offs = []
})
</script>

<template>
  <div class="app-shell" :class="{ collapsed }">
    <aside class="sidebar">
      <div class="brand">
        <div class="brand-mark">A</div>
        <div v-if="!collapsed">
          <div class="brand-name">AutoPentest</div>
          <div class="brand-sub">渗透测试工作台</div>
        </div>
      </div>

      <div class="nav-section">工作区</div>
      <div
        v-for="item in nav.slice(0, 7)"
        :key="item.key"
        class="nav-item"
        :class="{ active: (shell.page === item.key) || (item.key === 'tasks' && shell.page === 'task') }"
        @click="go(item.key)"
      >
        <span class="icon">{{ item.icon }}</span>
        <span v-if="!collapsed" class="label">{{ item.label }}</span>
        <span v-if="countFor(item) > 0" class="count" :class="{ danger: item.countKey === 'pending' }">
          {{ countFor(item) }}
        </span>
      </div>

      <div class="nav-section">智能体</div>
      <div
        v-for="item in nav.slice(7)"
        :key="item.key"
        class="nav-item"
        :class="{ active: shell.page === item.key }"
        @click="go(item.key)"
      >
        <span class="icon">{{ item.icon }}</span>
        <span v-if="!collapsed" class="label">{{ item.label }}</span>
      </div>

      <div class="sidebar-foot">
        <div><span class="status-dot" :class="{ off: !online }" />{{ online ? '工作区已连接' : '仅前端模式' }}</div>
        <div style="margin-top: 8px">
          <button class="btn btn-ghost btn-sm" @click="collapsed = !collapsed">
            {{ collapsed ? '»' : '« 收起' }}
          </button>
        </div>
      </div>
    </aside>

    <section class="main">
      <header class="topbar">
        <div>
          <h1>{{ currentMeta.title }}</h1>
          <div class="sub">{{ currentMeta.sub }}</div>
        </div>
        <div class="spacer" />
        <button v-if="shell.page === 'tasks'" class="btn btn-primary" @click="emit('new-task')">+ 新建任务</button>
        <button class="btn" @click="go('chat')">打开对话</button>
        <button class="btn btn-ghost" title="刷新" @click="go(shell.page, shell.taskId)">⟳</button>
      </header>

      <div class="content" :class="{ narrow: shell.page === 'settings' }">
        <component :is="current" :task-id="shell.taskId" @navigate="go" />
      </div>
    </section>

    <div class="toast-wrap">
      <div v-for="t in toasts" :key="t.id" class="toast" :class="t.kind">{{ t.message }}</div>
    </div>
  </div>
</template>
