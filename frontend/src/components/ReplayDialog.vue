<script setup>
import { reactive, ref } from 'vue'
import { api } from '../lib/bridge.js'
import { emit } from '../lib/bus.js'
import { fmtTime } from '../lib/format.js'

const props = defineProps({ traffic: { type: Object, required: true } })
const emitEvent = defineEmits(['close', 'sent'])

const form = reactive({
  method: props.traffic.method || 'GET',
  url: props.traffic.url || '',
  headers: props.traffic.requestHeaders || '',
  body: props.traffic.requestBody || '',
})
const sending = ref(false)
const result = ref(null)
const error = ref('')

async function send() {
  if (!form.url.trim()) {
    error.value = 'URL 不能为空'
    return
  }
  sending.value = true
  error.value = ''
  try {
    const record = await api.ReplayTraffic({
      trafficId: props.traffic.id,
      taskId: props.traffic.taskId || '',
      method: form.method,
      url: form.url,
      headers: form.headers,
      body: form.body,
    })
    result.value = record
    emit('toast', { message: `已重放：HTTP ${record.statusCode}` })
    emitEvent('sent', record)
  } catch (err) {
    error.value = String(err)
    emit('toast', { message: `重放失败：${err}`, kind: 'error' })
  } finally {
    sending.value = false
  }
}

function close() {
  emitEvent('close')
}
</script>

<template>
  <div class="modal-backdrop" style="z-index: 70" @click.self="close">
    <div class="modal" style="width: min(920px, 100%)">
      <div class="row" style="margin-bottom: 14px">
        <h2 style="margin: 0">重放请求</h2>
        <div class="spacer" />
        <span class="tag">来自 {{ traffic.id }}</span>
      </div>

      <div class="row" style="gap: 10px; align-items: flex-start">
        <div class="field" style="width: 120px; margin-bottom: 0">
          <label>方法</label>
          <select v-model="form.method" class="select">
            <option v-for="m in ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']" :key="m" :value="m">{{ m }}</option>
          </select>
        </div>
        <div class="field" style="flex: 1; margin-bottom: 0">
          <label>URL</label>
          <input v-model="form.url" class="input mono-sm" placeholder="https://target/path" />
        </div>
      </div>

      <div class="field" style="margin-top: 14px">
        <label>请求头（每行 Key: Value）</label>
        <textarea v-model="form.headers" class="textarea mono-sm" style="min-height: 96px" />
      </div>
      <div class="field">
        <label>请求体</label>
        <textarea v-model="form.body" class="textarea mono-sm" style="min-height: 90px" />
      </div>

      <div v-if="error" class="hint danger" style="margin-bottom: 10px">{{ error }}</div>

      <div v-if="result" class="card tight" style="margin-bottom: 12px">
        <div class="row wrap" style="gap: 8px; margin-bottom: 8px">
          <span class="badge" :class="result.statusCode >= 400 ? 'sev-high' : 'st-done'">HTTP {{ result.statusCode }}</span>
          <span class="tag">{{ result.durationMs }} ms</span>
          <span class="tag">来源 {{ result.source }}</span>
          <span class="hint">{{ fmtTime(result.createdAt) }}</span>
          <div class="spacer" />
          <button class="btn btn-sm btn-ghost" @click="emitEvent('sent', result)">在详情中打开</button>
        </div>
        <pre class="codeblock" style="max-height: 200px">{{ result.responseBody || '(空响应体)' }}</pre>
      </div>

      <div class="modal-foot">
        <button class="btn" @click="close">关闭</button>
        <button class="btn btn-primary" :disabled="sending" @click="send">{{ sending ? '发送中…' : '发送' }}</button>
      </div>
    </div>
  </div>
</template>
