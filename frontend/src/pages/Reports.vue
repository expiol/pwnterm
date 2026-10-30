<script setup>
import { computed, onMounted, onUnmounted, reactive, ref, watch } from 'vue'
import { api } from '../lib/bridge.js'
import { emit, on } from '../lib/bus.js'
import { fmtTime, relTime, renderMarkdown } from '../lib/format.js'

const props = defineProps({ taskId: { type: String, default: '' } })

const tasks = ref([])
const reports = ref([])
const loading = ref(true)
const error = ref('')
const taskFilter = ref(props.taskId || '')
const showGenerate = ref(false)
const generating = ref(false)
const genForm = reactive({ taskId: '', format: 'markdown' })
const preview = ref(null)
const previewLoading = ref(false)
const exporting = ref('')

const formatMeta = {
  markdown: { label: 'Markdown', cls: 'sev-info' },
  html: { label: 'HTML', cls: 'sev-medium' },
}

function formatOf(value) {
  return formatMeta[String(value || '').toLowerCase()] || { label: value || '未知', cls: 'muted' }
}

const taskName = computed(() => Object.fromEntries(tasks.value.map((t) => [t.id, t.name])))
const previewHtml = computed(() => renderMarkdown(preview.value?.content || ''))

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
    reports.value = (await api.ListReports(taskFilter.value || '', 300)) || []
    error.value = ''
  } catch (err) {
    error.value = err?.message || String(err)
    emit('toast', { message: `加载报告失败：${err}`, kind: 'error' })
  } finally {
    loading.value = false
  }
}

function openGenerate() {
  genForm.taskId = taskFilter.value || tasks.value[0]?.id || ''
  genForm.format = 'markdown'
  showGenerate.value = true
}

async function generate() {
  if (!genForm.taskId) {
    emit('toast', { message: '请选择要生成报告的任务', kind: 'error' })
    return
  }
  generating.value = true
  try {
    await api.GenerateReport(genForm.taskId, genForm.format)
    showGenerate.value = false
    emit('toast', { message: '报告已生成' })
    if (taskFilter.value && taskFilter.value !== genForm.taskId) taskFilter.value = genForm.taskId
    await load(false)
  } catch (err) {
    emit('toast', { message: `生成失败：${err}`, kind: 'error' })
  } finally {
    generating.value = false
  }
}

async function openPreview(report) {
  preview.value = { ...report, content: report.content || '' }
  previewLoading.value = true
  try {
    const full = await api.GetReport(report.id)
    if (full && preview.value && preview.value.id === report.id) {
      preview.value = { ...report, ...full }
    }
  } catch (err) {
    emit('toast', { message: `加载报告内容失败：${err}`, kind: 'error' })
  } finally {
    previewLoading.value = false
  }
}

async function exportReport(report) {
  if (exporting.value) return
  exporting.value = report.id
  try {
    const path = await api.ExportReport(report.id)
    if (path === '') {
      emit('toast', { message: '已取消导出' })
    } else if (path) {
      emit('toast', { message: `报告已导出：${path}` })
    } else {
      emit('toast', { message: '导出未完成' })
    }
  } catch (err) {
    emit('toast', { message: `导出失败：${err}`, kind: 'error' })
  } finally {
    exporting.value = ''
  }
}

async function remove(report) {
  if (!window.confirm(`删除报告「${report.title}」？此操作不可恢复。`)) return
  try {
    await api.DeleteReport(report.id)
    reports.value = reports.value.filter((r) => r.id !== report.id)
    if (preview.value && preview.value.id === report.id) preview.value = null
    emit('toast', { message: '报告已删除' })
  } catch (err) {
    emit('toast', { message: `删除失败：${err}`, kind: 'error' })
  }
}

let offs = []
onMounted(() => {
  loadTasks()
  load()
  offs.push(on('refresh', () => load()))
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
    <div class="toolbar">
      <select v-model="taskFilter" class="select" style="width: 240px" @change="load()">
        <option value="">全部任务</option>
        <option v-for="task in tasks" :key="task.id" :value="task.id">{{ task.name }}</option>
      </select>
      <div class="spacer" />
      <span class="hint">共 {{ reports.length }} 份报告</span>
      <button class="btn" :disabled="!taskFilter || exporting === 'csv'" :title="taskFilter ? '' : '先选择一个任务'" @click="exportCSV">
        {{ exporting === 'csv' ? '导出中…' : '导出发现 CSV' }}
      </button>
      <button class="btn" :disabled="!taskFilter || exporting === 'zip'" :title="taskFilter ? '' : '先选择一个任务'" @click="exportBundle">
        {{ exporting === 'zip' ? '导出中…' : '导出任务包 ZIP' }}
      </button>
      <button class="btn btn-primary" @click="openGenerate">+ 生成报告</button>
      <button class="btn" :disabled="loading" @click="load()">刷新</button>
    </div>

    <div v-if="error" class="card" style="border-color: rgba(255, 107, 107, .4); margin-bottom: 14px">
      <strong class="danger">加载出现异常</strong>
      <div class="hint">{{ error }}</div>
    </div>

    <div v-if="loading" class="empty">加载中…</div>
    <div v-else-if="!reports.length" class="empty">
      <span class="big">▦</span>
      <div>{{ taskFilter ? '该任务还没有生成报告' : '还没有报告。生成一份汇总当前任务发现的交付物。' }}</div>
      <button class="btn btn-primary" style="margin-top: 8px" @click="openGenerate">生成报告</button>
    </div>

    <div v-else class="card" style="padding: 0; overflow: auto">
      <table class="table" style="min-width: 820px">
        <thead>
          <tr>
            <th>标题</th>
            <th style="width: 200px">任务</th>
            <th style="width: 110px">格式</th>
            <th style="width: 84px">发现数</th>
            <th style="width: 130px">创建时间</th>
            <th style="width: 200px" />
          </tr>
        </thead>
        <tbody>
          <tr v-for="report in reports" :key="report.id">
            <td>
              <div style="font-weight: 550; cursor: pointer" @click="openPreview(report)">{{ report.title || '未命名报告' }}</div>
              <div class="hint">#{{ report.id }}</div>
            </td>
            <td class="hint">{{ taskName[report.taskId] || report.taskId || '—' }}</td>
            <td>
              <span class="badge" :class="formatOf(report.format).cls">{{ formatOf(report.format).label }}</span>
            </td>
            <td class="hint">{{ report.findingCount ?? 0 }}</td>
            <td class="nowrap hint" :title="fmtTime(report.createdAt)">{{ relTime(report.createdAt) }}</td>
            <td>
              <div class="row" style="gap: 6px; justify-content: flex-end">
                <button class="btn btn-sm" @click="openPreview(report)">预览</button>
                <button class="btn btn-sm" :disabled="exporting === report.id" @click="exportReport(report)">
                  {{ exporting === report.id ? '导出中…' : '导出' }}
                </button>
                <button class="btn btn-sm btn-danger" @click="remove(report)">删除</button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <!-- 生成报告 -->
    <div v-if="showGenerate" class="modal-backdrop" @click.self="showGenerate = false">
      <div class="modal" style="width: min(560px, 100%)">
        <h2>生成报告</h2>
        <div class="field">
          <label>任务 *</label>
          <select v-model="genForm.taskId" class="select">
            <option value="" disabled>请选择任务</option>
            <option v-for="task in tasks" :key="task.id" :value="task.id">{{ task.name }}</option>
          </select>
        </div>
        <div class="field">
          <label>报告格式</label>
          <div class="chips">
            <span class="chip" :class="{ active: genForm.format === 'markdown' }" @click="genForm.format = 'markdown'">Markdown</span>
            <span class="chip" :class="{ active: genForm.format === 'html' }" @click="genForm.format = 'html'">HTML</span>
          </div>
          <span class="hint">
            {{ genForm.format === 'markdown' ? '适合复盘、归档与版本管理。' : '适合直接交付，可导出后在浏览器中打开。' }}
          </span>
        </div>
        <div class="hint">报告会汇总该任务的概况、资产、发现与修复建议。</div>
        <div class="modal-foot">
          <button class="btn" @click="showGenerate = false">取消</button>
          <button class="btn btn-primary" :disabled="generating" @click="generate">
            {{ generating ? '生成中…' : '生成报告' }}
          </button>
        </div>
      </div>
    </div>

    <!-- 报告预览 -->
    <div v-if="preview" class="modal-backdrop" @click.self="preview = null">
      <div class="modal" style="width: min(900px, 100%)">
        <div class="row" style="align-items: flex-start; gap: 10px">
          <div style="min-width: 0">
            <h2 style="margin-bottom: 6px">{{ preview.title || '报告预览' }}</h2>
            <div class="row wrap" style="gap: 6px">
              <span class="badge" :class="formatOf(preview.format).cls">{{ formatOf(preview.format).label }}</span>
              <span class="tag">{{ taskName[preview.taskId] || preview.taskId || '—' }}</span>
              <span class="tag">{{ preview.findingCount ?? 0 }} 条发现</span>
              <span class="hint">{{ fmtTime(preview.createdAt) }}</span>
            </div>
          </div>
          <div class="spacer" />
          <button class="btn btn-ghost btn-sm" @click="preview = null">关闭</button>
        </div>

        <div v-if="previewLoading" class="empty">正在加载报告内容…</div>
        <template v-else>
          <div v-if="preview.format === 'html'" class="card tight" style="margin: 16px 0">
            <div class="row wrap" style="gap: 8px">
              <span class="badge sev-medium">HTML</span>
              <span class="hint">HTML 报告不能在应用内安全渲染，请导出后用浏览器打开；下方为原始内容。</span>
            </div>
          </div>
          <pre v-if="preview.format === 'html'" class="codeblock" style="max-height: 460px; margin-top: 12px">{{ preview.content || '（无内容）' }}</pre>
          <div v-else-if="preview.content" class="markdown" style="margin-top: 16px" v-html="previewHtml" />
          <div v-else class="empty" style="padding: 30px 20px">报告内容为空，请重新生成。</div>
        </template>

        <div class="modal-foot">
          <button class="btn btn-danger" @click="remove(preview)">删除</button>
          <div class="spacer" />
          <button class="btn" @click="preview = null">关闭</button>
          <button class="btn btn-primary" :disabled="exporting === preview.id" @click="exportReport(preview)">
            {{ exporting === preview.id ? '导出中…' : '导出报告' }}
          </button>
        </div>
      </div>
    </div>
  </div>
</template>
