<script setup>
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { api } from '../lib/bridge.js'
import { emit, on } from '../lib/bus.js'
import { fmtTime, relTime } from '../lib/format.js'

const props = defineProps({ taskId: { type: String, default: '' } })

const tasks = ref([])
const assets = ref([])
const loading = ref(true)
const error = ref('')
const taskFilter = ref(props.taskId || '')
const query = ref('')

const typeMeta = {
  domain: { label: '域名', cls: 'sev-low' },
  ip: { label: 'IP', cls: 'sev-medium' },
  url: { label: 'URL', cls: 'sev-info' },
  service: { label: '服务', cls: 'sev-high' },
  endpoint: { label: '端点', cls: 'sev-info' },
  app: { label: '应用', cls: 'sev-critical' },
}

function typeOf(value) {
  return typeMeta[String(value || '').toLowerCase()] || { label: value || '未知', cls: 'muted' }
}

const taskName = computed(() => Object.fromEntries(tasks.value.map((t) => [t.id, t.name])))

const kpis = computed(() => ({
  total: assets.value.length,
  domains: assets.value.filter((a) => a.type === 'domain').length,
  ips: assets.value.filter((a) => a.type === 'ip').length,
  services: assets.value.filter((a) => a.type === 'service').length,
}))

const filtered = computed(() => {
  const q = query.value.trim().toLowerCase()
  if (!q) return assets.value
  return assets.value.filter((asset) => {
    const haystack = `${asset.value || ''} ${asset.title || ''} ${asset.rootDomain || ''} ${asset.ip || ''} ${asset.url || ''} ${asset.source || ''} ${taskName.value[asset.taskId] || ''} ${techList(asset).join(' ')} ${tagList(asset).join(' ')}`
    return haystack.toLowerCase().includes(q)
  })
})

function techList(asset) {
  if (Array.isArray(asset.tech)) return asset.tech.filter(Boolean)
  if (typeof asset.tech === 'string' && asset.tech) {
    return asset.tech.split(/[,，\s]+/).filter(Boolean)
  }
  return []
}

function tagList(asset) {
  if (Array.isArray(asset.tags)) return asset.tags.filter(Boolean)
  if (typeof asset.tags === 'string' && asset.tags) {
    return asset.tags.split(/[,，\s]+/).filter(Boolean)
  }
  return []
}

function linkOf(asset) {
  const candidate = asset.url || (asset.type === 'url' ? asset.value : '')
  return /^https?:\/\//i.test(String(candidate || '')) ? candidate : ''
}

function codeClass(code) {
  const value = Number(code)
  if (!value) return 'code-none'
  if (value < 300) return 'code-2xx'
  if (value < 400) return 'code-3xx'
  if (value < 500) return 'code-4xx'
  return 'code-5xx'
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
    assets.value = (await api.ListAssets(taskFilter.value || '', '', 1000)) || []
    error.value = ''
  } catch (err) {
    error.value = err?.message || String(err)
    emit('toast', { message: `加载资产失败：${err}`, kind: 'error' })
  } finally {
    loading.value = false
  }
}

async function remove(asset) {
  if (!window.confirm(`删除资产「${asset.value}」？此操作不可恢复。`)) return
  try {
    await api.DeleteAsset(asset.id)
    assets.value = assets.value.filter((a) => a.id !== asset.id)
    emit('toast', { message: '资产已删除' })
  } catch (err) {
    emit('toast', { message: `删除失败：${err}`, kind: 'error' })
  }
}

let offs = []
onMounted(() => {
  loadTasks()
  load()
  offs.push(on('refresh', () => load()))
  offs.push(on('activity', () => load(false)))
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
        <div class="kpi-label">资产总数</div>
        <div class="kpi-value" style="color: var(--blue)">{{ kpis.total }}</div>
        <div class="kpi-foot">{{ taskFilter ? '当前任务的攻击面' : '全部任务的攻击面' }}</div>
      </div>
      <div class="card tight kpi">
        <div class="kpi-label">域名</div>
        <div class="kpi-value">{{ kpis.domains }}</div>
        <div class="kpi-foot">已归档的域名资产</div>
      </div>
      <div class="card tight kpi">
        <div class="kpi-label">IP</div>
        <div class="kpi-value">{{ kpis.ips }}</div>
        <div class="kpi-foot">主机与网络地址</div>
      </div>
      <div class="card tight kpi">
        <div class="kpi-label">服务</div>
        <div class="kpi-value">{{ kpis.services }}</div>
        <div class="kpi-foot">端口与服务指纹</div>
      </div>
    </div>

    <div class="toolbar">
      <select v-model="taskFilter" class="select" style="width: 240px" @change="load()">
        <option value="">全部任务</option>
        <option v-for="task in tasks" :key="task.id" :value="task.id">{{ task.name }}</option>
      </select>
      <div class="spacer" />
      <input v-model="query" class="input" style="width: 250px" placeholder="搜索资产 / 标题 / IP / 技术栈" />
      <button class="btn" :disabled="loading" @click="load()">刷新</button>
    </div>

    <div v-if="error" class="card" style="border-color: rgba(255, 107, 107, .4); margin-bottom: 14px">
      <strong class="danger">加载出现异常</strong>
      <div class="hint">{{ error }}</div>
    </div>

    <div v-if="loading" class="empty">加载中…</div>
    <div v-else-if="!filtered.length" class="empty">
      <span class="big">◇</span>
      <div>{{ assets.length ? '没有符合筛选条件的资产' : '还没有资产记录。智能体发现的主机、域名与服务会出现在这里。' }}</div>
    </div>

    <div v-else class="card" style="padding: 0; overflow: auto">
      <table class="table" style="min-width: 880px">
        <thead>
          <tr>
            <th style="width: 78px">类型</th>
            <th>资产</th>
            <th style="width: 180px">标题</th>
            <th style="width: 76px">状态码</th>
            <th style="width: 220px">技术栈</th>
            <th style="width: 160px">任务</th>
            <th style="width: 110px">最近发现</th>
            <th style="width: 64px" />
          </tr>
        </thead>
        <tbody>
          <tr v-for="asset in filtered" :key="asset.id">
            <td>
              <span class="badge" :class="typeOf(asset.type).cls">{{ typeOf(asset.type).label }}</span>
            </td>
            <td>
              <a v-if="linkOf(asset)" :href="linkOf(asset)" target="_blank" rel="noreferrer" class="mono-sm">
                {{ asset.value }}
              </a>
              <span v-else class="mono-sm">{{ asset.value || '—' }}</span>
              <div v-if="asset.rootDomain || asset.ip || asset.port" class="hint">
                <span v-if="asset.rootDomain">{{ asset.rootDomain }}</span>
                <span v-if="asset.ip"> · {{ asset.ip }}</span>
                <span v-if="asset.port">:{{ asset.port }}</span>
              </div>
              <div v-if="asset.tags && tagList(asset).length" class="row wrap" style="gap: 4px; margin-top: 4px">
                <span v-for="tag in tagList(asset)" :key="tag" class="tag">{{ tag }}</span>
              </div>
            </td>
            <td class="hint">{{ asset.title || '—' }}</td>
            <td class="nowrap">
              <span :class="codeClass(asset.statusCode)" class="mono-sm">{{ asset.statusCode || '—' }}</span>
            </td>
            <td>
              <div v-if="techList(asset).length" class="row wrap" style="gap: 4px">
                <span v-for="tech in techList(asset)" :key="tech" class="tag">{{ tech }}</span>
              </div>
              <span v-else class="hint">—</span>
            </td>
            <td class="hint">{{ taskName[asset.taskId] || asset.taskId || '—' }}</td>
            <td class="nowrap hint" :title="fmtTime(asset.lastSeenAt)">{{ relTime(asset.lastSeenAt) }}</td>
            <td>
              <button class="btn btn-sm btn-danger" @click="remove(asset)">删除</button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>

<style scoped>
.code-2xx { color: var(--accent); }
.code-3xx { color: var(--blue); }
.code-4xx { color: var(--warn); }
.code-5xx { color: var(--danger); }
.code-none { color: var(--muted); }
</style>
