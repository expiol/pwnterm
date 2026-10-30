<script setup>
import { computed, onMounted, onUnmounted, reactive, ref } from 'vue'
import { api } from '../lib/bridge.js'
import { emit, navigate, on } from '../lib/bus.js'
import { fmtTime, relTime, taskStatus } from '../lib/format.js'

const tasks = ref([])
const loading = ref(true)
const filter = ref('all')
const query = ref('')
const showCreate = ref(false)
const saving = ref(false)

const form = reactive({ name: '', goal: '', description: '', scope: '', category: '', priority: 1, llmProfileId: '' })
const profiles = ref([])

const filters = [
  { key: 'all', label: '全部' },
  { key: 'running', label: '运行中' },
  { key: 'queued', label: '排队' },
  { key: 'paused', label: '暂停' },
  { key: 'done', label: '完成' },
  { key: 'failed', label: '失败' },
]

const visible = computed(() => {
  const q = query.value.trim().toLowerCase()
  if (!q) return tasks.value
  return tasks.value.filter((t) => `${t.name} ${t.goal} ${t.category}`.toLowerCase().includes(q))
})

async function loadProfiles() {
  try {
    profiles.value = (await api.ListLLMProfiles()) || []
  } catch {
    profiles.value = []
  }
}

async function load() {
  loading.value = true
  try {
    tasks.value = await api.ListTasks({ status: filter.value, query: '' })
  } catch (err) {
    emit('toast', { message: `加载任务失败：${err}`, kind: 'error' })
  } finally {
    loading.value = false
  }
}

function openCreate() {
  form.name = ''
  form.goal = ''
  form.description = ''
  form.scope = ''
  form.category = ''
  form.priority = 1
  form.llmProfileId = profiles.value.find((p) => p.isDefault)?.id || ''
  showCreate.value = true
}

async function createTask() {
  if (!form.goal.trim()) {
    emit('toast', { message: '任务目标不能为空', kind: 'error' })
    return
  }
  saving.value = true
  try {
    const scope = form.scope
      .split(/[\n,，;；\s]+/)
      .map((s) => s.trim())
      .filter(Boolean)
    const task = await api.CreateTask({
      name: form.name.trim(),
      goal: form.goal.trim(),
      description: form.description.trim(),
      scope,
      category: form.category.trim(),
      priority: Number(form.priority) || 0,
      llmProfileId: form.llmProfileId,
    })
    showCreate.value = false
    tasks.value.unshift(task)
    emit('toast', { message: '任务已创建' })
  } catch (err) {
    emit('toast', { message: `创建失败：${err}`, kind: 'error' })
  } finally {
    saving.value = false
  }
}

async function control(task, action) {
  try {
    const updated = await api[action](task.id)
    const index = tasks.value.findIndex((t) => t.id === task.id)
    if (index >= 0 && updated) tasks.value[index] = updated
    emit('refresh')
  } catch (err) {
    emit('toast', { message: `操作失败：${err}`, kind: 'error' })
  }
}

async function remove(task) {
  if (!window.confirm(`删除任务「${task.name}」及其资产、发现与报告？`)) return
  try {
    await api.DeleteTask(task.id)
    tasks.value = tasks.value.filter((t) => t.id !== task.id)
  } catch (err) {
    emit('toast', { message: `删除失败：${err}`, kind: 'error' })
  }
}

let offs = []
onMounted(() => {
  load()
  loadProfiles()
  offs.push(on('new-task', openCreate))
  offs.push(on('refresh', load))
  offs.push(on('activity', load))
})
onUnmounted(() => offs.forEach((off) => off?.()))
</script>

<template>
  <div>
    <div class="toolbar">
      <div class="chips">
        <span
          v-for="f in filters"
          :key="f.key"
          class="chip"
          :class="{ active: filter === f.key }"
          @click="filter = f.key; load()"
        >{{ f.label }}</span>
      </div>
      <div class="spacer" />
      <input v-model="query" class="input" style="width: 240px" placeholder="搜索任务名称 / 目标 / 分类" />
      <button class="btn btn-primary" @click="openCreate">+ 新建任务</button>
    </div>

    <div v-if="loading" class="empty">加载中…</div>
    <div v-else-if="!visible.length" class="empty">
      <span class="big">▤</span>
      <div>还没有任务。创建一个授权评估，让智能体开始工作。</div>
      <button class="btn btn-primary" style="margin-top: 8px" @click="openCreate">新建任务</button>
    </div>

    <div v-else class="grid auto">
      <div v-for="task in visible" :key="task.id" class="card" style="cursor: pointer" @click="navigate('task', task.id)">
        <div class="row" style="margin-bottom: 8px">
          <span class="badge" :class="taskStatus(task.status).cls">{{ taskStatus(task.status).label }}</span>
          <span v-if="task.category" class="tag">{{ task.category }}</span>
          <div class="spacer" />
          <span class="hint">{{ relTime(task.updatedAt) }}</span>
        </div>
        <div style="font-weight: 600; margin-bottom: 4px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap">
          {{ task.name }}
        </div>
        <div class="hint clamp-2" style="min-height: 38px">{{ task.goal }}</div>

        <div class="row wrap" style="margin-top: 10px; gap: 6px">
          <span class="tag">资产 {{ task.stats?.assets || 0 }}</span>
          <span class="tag">发现 {{ task.stats?.findings || 0 }}</span>
          <span v-if="task.stats?.critical" class="badge sev-critical">严重 {{ task.stats.critical }}</span>
          <span v-if="task.stats?.high" class="badge sev-high">高危 {{ task.stats.high }}</span>
          <span v-if="task.autoRun" class="badge st-running">自动推进 {{ task.autoTurns || 0 }}</span>
        </div>

        <div class="row" style="margin-top: 12px; gap: 6px" @click.stop>
          <button
            v-if="['queued', 'failed', 'stopped', 'done'].includes(task.status)"
            class="btn btn-sm btn-primary"
            @click="control(task, 'StartTask')"
          >启动</button>
          <button v-if="task.status === 'running'" class="btn btn-sm" @click="control(task, 'PauseTask')">暂停</button>
          <button v-if="task.status === 'paused'" class="btn btn-sm btn-primary" @click="control(task, 'ResumeTask')">继续</button>
          <button v-if="['running', 'paused'].includes(task.status)" class="btn btn-sm" @click="control(task, 'StopTask')">停止</button>
          <div class="spacer" />
          <button class="btn btn-sm btn-danger" @click="remove(task)">删除</button>
        </div>
      </div>
    </div>

    <div v-if="showCreate" class="modal-backdrop" @click.self="showCreate = false">
      <div class="modal">
        <h2>新建评估任务</h2>
        <div class="field">
          <label>任务名称</label>
          <input v-model="form.name" class="input" placeholder="例如：example.com 外部攻击面评估" />
        </div>
        <div class="field">
          <label>任务目标 *</label>
          <textarea v-model="form.goal" class="textarea" placeholder="要验证什么？越具体越好，例如：枚举子域与服务，验证可复现的中高危问题。" />
        </div>
        <div class="field">
          <label>授权范围</label>
          <textarea v-model="form.scope" class="textarea" style="min-height: 64px" placeholder="example.com, *.example.com, 10.0.0.0/24（逗号或换行分隔）" />
          <span class="hint">仅对范围内的目标发起请求；范围会写入任务上下文。</span>
        </div>
        <div class="row" style="gap: 12px">
          <div class="field" style="flex: 1">
            <label>分类</label>
            <input v-model="form.category" class="input" placeholder="外部评估 / API 测试 / 内网评估" />
          </div>
          <div class="field" style="width: 120px">
            <label>优先级</label>
            <select v-model.number="form.priority" class="select">
              <option :value="0">低</option>
              <option :value="1">普通</option>
              <option :value="2">高</option>
              <option :value="3">紧急</option>
            </select>
          </div>
        </div>
        <div class="field" v-if="profiles.length">
          <label>模型档案</label>
          <select v-model="form.llmProfileId" class="select">
            <option value="">使用默认档案</option>
            <option v-for="profile in profiles" :key="profile.id" :value="profile.id">
              {{ profile.name }} · {{ profile.model || profile.provider }}
            </option>
          </select>
        </div>
        <div class="field">
          <label>补充说明</label>
          <input v-model="form.description" class="input" placeholder="授权窗口、限制条件、已知信息…" />
        </div>
        <div class="modal-foot">
          <button class="btn" @click="showCreate = false">取消</button>
          <button class="btn btn-primary" :disabled="saving" @click="createTask">{{ saving ? '创建中…' : '创建任务' }}</button>
        </div>
      </div>
    </div>
  </div>
</template>
