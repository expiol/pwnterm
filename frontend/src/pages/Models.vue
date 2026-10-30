<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { api } from '../lib/bridge.js'
import { emit } from '../lib/bus.js'
import { fmtTime } from '../lib/format.js'

const profiles = ref([])
const loading = ref(true)
const error = ref('')
const showEditor = ref(false)
const saving = ref(false)
const editingId = ref('')
const testingId = ref('')
const testingDraft = ref(false)

const form = reactive({
  name: '',
  provider: 'anthropic',
  baseUrl: '',
  apiKey: '',
  model: '',
  isDefault: false,
})

const providers = [
  { value: 'anthropic', label: 'Anthropic' },
  { value: 'openai', label: 'OpenAI 兼容' },
]

const providerLabel = computed(() =>
  Object.fromEntries(providers.map((item) => [item.value, item.label])),
)

async function load() {
  loading.value = true
  try {
    profiles.value = (await api.ListLLMProfiles()) || []
    error.value = ''
  } catch (err) {
    error.value = String(err)
    emit('toast', { message: `加载模型档案失败：${err}`, kind: 'error' })
  } finally {
    loading.value = false
  }
}

function openCreate() {
  editingId.value = ''
  Object.assign(form, { name: '', provider: 'anthropic', baseUrl: '', apiKey: '', model: '', isDefault: false })
  showEditor.value = true
}

function openEdit(profile) {
  editingId.value = profile.id
  Object.assign(form, {
    name: profile.name,
    provider: profile.provider || 'anthropic',
    baseUrl: profile.baseUrl || '',
    apiKey: profile.apiKey || '',
    model: profile.model || '',
    isDefault: !!profile.isDefault,
  })
  showEditor.value = true
}

function payload() {
  return {
    id: editingId.value,
    name: form.name.trim(),
    provider: form.provider,
    baseUrl: form.baseUrl.trim(),
    apiKey: form.apiKey.trim(),
    model: form.model.trim(),
    isDefault: form.isDefault,
  }
}

async function save() {
  if (!form.name.trim()) {
    emit('toast', { message: '档案名称不能为空', kind: 'error' })
    return
  }
  saving.value = true
  try {
    const saved = await api.SaveLLMProfile(payload())
    const index = profiles.value.findIndex((item) => item.id === saved.id)
    if (index >= 0) profiles.value[index] = saved
    else profiles.value.unshift(saved)
    if (saved.isDefault) profiles.value = profiles.value.map((item) => ({ ...item, isDefault: item.id === saved.id }))
    showEditor.value = false
    emit('toast', { message: '模型档案已保存' })
  } catch (err) {
    emit('toast', { message: `保存失败：${err}`, kind: 'error' })
  } finally {
    saving.value = false
  }
}

async function makeDefault(profile) {
  try {
    await api.SetDefaultLLMProfile(profile.id)
    profiles.value = profiles.value.map((item) => ({ ...item, isDefault: item.id === profile.id }))
    emit('toast', { message: `已将「${profile.name}」设为默认` })
  } catch (err) {
    emit('toast', { message: `设置默认失败：${err}`, kind: 'error' })
  }
}

async function remove(profile) {
  if (!window.confirm(`删除模型档案「${profile.name}」？引用该档案的任务会回退到默认档案。`)) return
  try {
    await api.DeleteLLMProfile(profile.id)
    profiles.value = profiles.value.filter((item) => item.id !== profile.id)
    emit('toast', { message: '档案已删除' })
  } catch (err) {
    emit('toast', { message: `删除失败：${err}`, kind: 'error' })
  }
}

async function test(profile) {
  testingId.value = profile.id
  try {
    const reply = await api.TestLLMProfile(profile)
    emit('toast', { message: `连接正常：${reply}` })
  } catch (err) {
    emit('toast', { message: `连接失败：${err}`, kind: 'error' })
  } finally {
    testingId.value = ''
  }
}

async function testDraft() {
  testingDraft.value = true
  try {
    const reply = await api.TestLLMProfile(payload())
    emit('toast', { message: `连接正常：${reply}` })
  } catch (err) {
    emit('toast', { message: `连接失败：${err}`, kind: 'error' })
  } finally {
    testingDraft.value = false
  }
}

onMounted(load)
</script>

<template>
  <div>
    <div class="toolbar">
      <span class="hint">任务可绑定专用模型档案；未绑定时使用默认档案，再回退到应用设置。</span>
      <div class="spacer" />
      <button class="btn" :disabled="loading" @click="load">刷新</button>
      <button class="btn btn-primary" @click="openCreate">+ 新建档案</button>
    </div>

    <div v-if="error" class="card" style="border-color: rgba(255,107,107,.4); margin-bottom: 14px">
      <strong class="danger">无法加载模型档案</strong>
      <div class="hint">{{ error }}</div>
    </div>

    <div v-if="loading" class="empty">加载中…</div>
    <div v-else-if="!profiles.length" class="empty">
      <span class="big">◍</span>
      <div>还没有模型档案。添加一个 Anthropic 或 OpenAI 兼容端点，供任务选择。</div>
      <button class="btn btn-primary" style="margin-top: 8px" @click="openCreate">新建档案</button>
    </div>

    <div v-else class="grid auto">
      <div v-for="profile in profiles" :key="profile.id" class="card">
        <div class="row" style="margin-bottom: 6px">
          <span class="badge st-done">{{ providerLabel[profile.provider] || profile.provider }}</span>
          <span v-if="profile.isDefault" class="badge st-running">默认</span>
          <div class="spacer" />
          <span class="hint">{{ fmtTime(profile.updatedAt) }}</span>
        </div>
        <div style="font-weight: 600; margin-bottom: 2px">{{ profile.name }}</div>
        <div class="mono-sm" style="overflow-wrap: anywhere">{{ profile.model || '（使用服务商默认模型）' }}</div>
        <div class="hint" style="margin-top: 6px; overflow-wrap: anywhere">
          {{ profile.baseUrl || '默认接口地址' }}
        </div>
        <div class="hint" style="margin-top: 4px">API Key：{{ profile.apiKey ? '已配置' : '未配置' }}</div>
        <div class="row wrap" style="margin-top: 12px; gap: 6px">
          <button class="btn btn-sm" :disabled="testingId === profile.id" @click="test(profile)">
            {{ testingId === profile.id ? '测试中…' : '测试连接' }}
          </button>
          <button class="btn btn-sm" @click="openEdit(profile)">编辑</button>
          <button v-if="!profile.isDefault" class="btn btn-sm" @click="makeDefault(profile)">设为默认</button>
          <div class="spacer" />
          <button class="btn btn-sm btn-danger" @click="remove(profile)">删除</button>
        </div>
      </div>
    </div>

    <div v-if="showEditor" class="modal-backdrop" @click.self="showEditor = false">
      <div class="modal">
        <h2>{{ editingId ? '编辑模型档案' : '新建模型档案' }}</h2>
        <div class="field">
          <label>名称 *</label>
          <input v-model="form.name" class="input" placeholder="例如：Anthropic 官方 / 本地网关" />
        </div>
        <div class="row" style="gap: 12px">
          <div class="field" style="flex: 1">
            <label>服务商</label>
            <select v-model="form.provider" class="select">
              <option v-for="item in providers" :key="item.value" :value="item.value">{{ item.label }}</option>
            </select>
          </div>
          <div class="field" style="flex: 2">
            <label>模型</label>
            <input v-model="form.model" class="input" placeholder="claude-sonnet-4 / gpt-4o / 本地模型名" />
          </div>
        </div>
        <div class="field">
          <label>API Base URL</label>
          <input v-model="form.baseUrl" class="input mono-sm" placeholder="https://api.anthropic.com 或 http://127.0.0.1:8765/v1" />
          <span class="hint">留空使用服务商默认地址；本地网关填完整兼容地址。</span>
        </div>
        <div class="field">
          <label>API Key</label>
          <input v-model="form.apiKey" class="input mono-sm" type="password" placeholder="sk-…（仅保存在本机数据库）" />
        </div>
        <label class="row" style="gap: 8px; margin-bottom: 6px">
          <input v-model="form.isDefault" type="checkbox" />
          <span class="hint">设为默认档案（任务未指定时使用）</span>
        </label>
        <div class="modal-foot">
          <button class="btn" :disabled="testingDraft" @click="testDraft">{{ testingDraft ? '测试中…' : '测试连接' }}</button>
          <div class="spacer" />
          <button class="btn" @click="showEditor = false">取消</button>
          <button class="btn btn-primary" :disabled="saving" @click="save">{{ saving ? '保存中…' : '保存' }}</button>
        </div>
      </div>
    </div>
  </div>
</template>
