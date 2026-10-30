import { marked } from 'marked'
import DOMPurify from 'dompurify'

export const severityMeta = {
  critical: { label: '严重', cls: 'sev-critical', rank: 0 },
  high: { label: '高危', cls: 'sev-high', rank: 1 },
  medium: { label: '中危', cls: 'sev-medium', rank: 2 },
  low: { label: '低危', cls: 'sev-low', rank: 3 },
  info: { label: '信息', cls: 'sev-info', rank: 4 },
}

export const findingStatusMeta = {
  open: { label: '待确认', cls: 'st-open' },
  confirmed: { label: '已确认', cls: 'st-confirmed' },
  retest: { label: '待复测', cls: 'st-retest' },
  fixed: { label: '已修复', cls: 'st-fixed' },
  false_positive: { label: '误报', cls: 'st-false' },
  duplicate: { label: '重复', cls: 'st-false' },
}

export const taskStatusMeta = {
  queued: { label: '排队中', cls: 'st-queued' },
  running: { label: '运行中', cls: 'st-running' },
  paused: { label: '已暂停', cls: 'st-paused' },
  done: { label: '已完成', cls: 'st-done' },
  failed: { label: '失败', cls: 'st-failed' },
  stopped: { label: '已停止', cls: 'st-stopped' },
}

export function severityOf(value) {
  return severityMeta[String(value || '').toLowerCase()] || severityMeta.info
}

export function statusOf(value) {
  return findingStatusMeta[value] || { label: value || '未知', cls: 'st-open' }
}

export function taskStatus(value) {
  return taskStatusMeta[value] || { label: value || '未知', cls: 'st-queued' }
}

export function fmtTime(value, withSeconds = false) {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return '—'
  const pad = (n) => String(n).padStart(2, '0')
  const base = `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}`
  return withSeconds ? `${base}:${pad(date.getSeconds())}` : base
}

export function relTime(value) {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return '—'
  const diff = Date.now() - date.getTime()
  if (diff < 60_000) return '刚刚'
  if (diff < 3_600_000) return `${Math.floor(diff / 60_000)} 分钟前`
  if (diff < 86_400_000) return `${Math.floor(diff / 3_600_000)} 小时前`
  if (diff < 7 * 86_400_000) return `${Math.floor(diff / 86_400_000)} 天前`
  return fmtTime(value)
}

export function fmtTokens(n) {
  const value = Number(n || 0)
  if (value >= 1_000_000) return `${(value / 1_000_000).toFixed(2)}M`
  if (value >= 1_000) return `${(value / 1_000).toFixed(1)}k`
  return String(value)
}

export function truncate(text, max = 160) {
  const value = String(text ?? '')
  return value.length > max ? `${value.slice(0, max)}…` : value
}

export function hostOf(url) {
  try {
    return new URL(url).host
  } catch {
    return String(url || '').replace(/^https?:\/\//, '').split('/')[0]
  }
}

export function prettyJson(value) {
  if (!value) return ''
  if (typeof value === 'string') {
    try {
      return JSON.stringify(JSON.parse(value), null, 2)
    } catch {
      return value
    }
  }
  return JSON.stringify(value, null, 2)
}

marked.setOptions({ gfm: true, breaks: true })

export function renderMarkdown(text) {
  if (!text) return ''
  const raw = marked.parse(String(text))
  return DOMPurify.sanitize(raw, { USE_PROFILES: { html: true } })
}

export function downloadText(filename, content, mime = 'text/plain;charset=utf-8') {
  const blob = new Blob([content], { type: mime })
  const url = URL.createObjectURL(blob)
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = filename
  anchor.click()
  URL.revokeObjectURL(url)
}
