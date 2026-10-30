import { reactive } from 'vue'

// Tiny event bus so pages can refresh when the backend pushes activity without
// coupling every page to the app shell.
const listeners = new Map()

export function emit(name, payload) {
  for (const fn of listeners.get(name) || []) {
    try {
      fn(payload)
    } catch (err) {
      console.error(`[bus] ${name}`, err)
    }
  }
}

export function on(name, fn) {
  if (!listeners.has(name)) listeners.set(name, new Set())
  listeners.get(name).add(fn)
  return () => listeners.get(name)?.delete(fn)
}

// Shared shell state: current page, selected task, pending approval counter.
export const shell = reactive({
  page: 'dashboard',
  taskId: '',
  pendingApprovals: 0,
  runningTasks: 0,
  sidebarOpen: true,
})

export function navigate(page, taskId = '') {
  shell.page = page
  shell.taskId = taskId
  if (typeof window !== 'undefined') {
    window.location.hash = taskId ? `${page}/${taskId}` : page
  }
}

export function readHash() {
  if (typeof window === 'undefined') return { page: 'dashboard', taskId: '' }
  const raw = window.location.hash.replace(/^#\/?/, '')
  if (!raw) return { page: 'dashboard', taskId: '' }
  const [page, ...rest] = raw.split('/')
  return { page: page || 'dashboard', taskId: rest.join('/') }
}
