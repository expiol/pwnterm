<script setup>
import { onMounted, ref, watch } from 'vue'
import { api, onEvent, events } from '../lib/bridge.js'
import { emit } from '../lib/bus.js'

const props = defineProps({ taskId: { type: String, default: '' } })

const state = ref({ running: false, addr: '', caCertPath: '', recorded: 0, taskId: '', error: '' })
const addr = ref('127.0.0.1:8899')
const busy = ref(false)
const copied = ref(false)

async function load() {
  try {
    const status = await api.CaptureStatus()
    if (status) state.value = status
  } catch (err) {
    state.value = { ...state.value, error: String(err) }
  }
}

async function toggle() {
  busy.value = true
  try {
    if (state.value.running) {
      await api.StopCapture()
      emit('toast', { message: '流量录制已停止' })
    } else {
      state.value = await api.StartCapture(props.taskId || '', addr.value)
      emit('toast', { message: `流量录制已启动：${state.value.addr}` })
      emit('refresh')
    }
  } catch (err) {
    emit('toast', { message: `操作失败：${err}`, kind: 'error' })
  } finally {
    busy.value = false
    await load()
  }
}

async function copyCA() {
  if (!state.value.caCertPath) return
  try {
    await navigator.clipboard.writeText(state.value.caCertPath)
    copied.value = true
    setTimeout(() => (copied.value = false), 1600)
  } catch {
    emit('toast', { message: state.value.caCertPath })
  }
}

let timer = 0
onMounted(() => {
  load()
  onEvent(events.capture, () => {
    window.clearTimeout(timer)
    timer = window.setTimeout(load, 800)
  })
})

watch(
  () => props.taskId,
  async (taskId) => {
    if (!state.value.running) return
    try {
      state.value = await api.SetCaptureTask(taskId || '')
    } catch (err) {
      emit('toast', { message: `切换录制任务失败：${err}`, kind: 'error' })
    }
  },
)
</script>

<template>
  <div class="card tight" style="margin-bottom: 14px">
    <div class="row wrap" style="gap: 10px">
      <span class="status-dot" :class="{ off: !state.running }" />
      <strong style="font-size: 13px">{{ state.running ? '录制代理运行中' : '录制代理未启动' }}</strong>
      <span v-if="state.running" class="mono-sm">{{ state.addr }}</span>
      <input
        v-if="!state.running"
        v-model="addr"
        class="input"
        style="width: 170px; padding: 5px 9px"
        placeholder="127.0.0.1:8899"
        :disabled="busy"
      />
      <button class="btn btn-sm" :class="state.running ? 'btn-danger' : 'btn-primary'" :disabled="busy" @click="toggle">
        {{ busy ? '处理中…' : state.running ? '停止录制' : '启动录制' }}
      </button>
      <span v-if="state.recorded > 0" class="tag">已记录 {{ state.recorded }}</span>
      <div class="spacer" />
      <template v-if="state.caCertPath">
        <span class="hint mono-sm" style="max-width: 320px; overflow: hidden; text-overflow: ellipsis" :title="state.caCertPath">
          CA：{{ state.caCertPath }}
        </span>
        <button class="btn btn-ghost btn-sm" @click="copyCA">{{ copied ? '已复制' : '复制 CA 路径' }}</button>
      </template>
    </div>
    <div class="hint" style="margin-top: 8px">
      启动后会把 <span class="mono-sm">HTTP_PROXY / HTTPS_PROXY</span> 注入 Bash 工具子进程，并记录经过代理的请求。
      HTTPS 目标需要信任该 CA（或客户端加 <span class="mono-sm">-k</span>）；当前绑定：
      {{ state.taskId ? '指定任务' : '全部任务' }}。
    </div>
    <div v-if="state.error" class="hint danger" style="margin-top: 6px">{{ state.error }}</div>
  </div>
</template>
