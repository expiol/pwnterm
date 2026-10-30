// Single point of contact with the Go backend.
//
// In Wails the generated bindings live on window.go.main.App.<Method>; in a
// plain browser (vite dev / UI review) we fall back to an in-memory mock so the
// whole interface stays explorable without a desktop runtime.
import { createMock } from './mock.js'

function bindings() {
  if (typeof window === 'undefined') return null
  const go = window.go
  if (!go || !go.main) return null
  return go.main.App || null
}

export function isDesktop() {
  return !!bindings()
}

let mock = null
function mockApi() {
  if (!mock) mock = createMock()
  return mock
}

// api.<Method>(...) resolves through Wails when present, else the mock.
export const api = new Proxy({}, {
  get(target, method) {
    return function (...args) {
      const bridge = bindings()
      if (bridge && typeof bridge[method] === 'function') {
        return Promise.resolve(bridge[method](...args))
      }
      const fn = mockApi()[method]
      if (typeof fn !== 'function') {
        console.warn('[bridge] no mock for ' + String(method))
        return Promise.resolve(null)
      }
      return Promise.resolve(fn(...args))
    }
  },
})

// Subscribe to a Wails runtime event. Returns an unsubscribe function.
export function onEvent(name, handler) {
  const runtime = typeof window !== 'undefined' ? window.runtime : null
  if (!runtime || !runtime.EventsOn) return function () {}
  const off = runtime.EventsOn(name, handler)
  return typeof off === 'function' ? off : function () { runtime.EventsOff && runtime.EventsOff(name) }
}

export const events = {
  chat: 'chat:event',
  permission: 'permission:request',
  activity: 'platform:activity',
  capture: 'capture:traffic',
  evidence: 'evidence:recorded',
  task: 'task:notification',
}
