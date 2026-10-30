import assert from 'node:assert/strict'
import test from 'node:test'

import { createMock } from '../src/lib/mock.js'

// The browser mock mirrors the Wails binding surface, so these assertions catch
// shape drift between the Go bindings and the UI's development fallback.

test('workspace mock exposes the task lifecycle', async () => {
  const api = createMock()
  const initial = await api.ListTasks({})
  assert.ok(initial.length >= 1)
  const created = await api.CreateTask({
    name: '单元测试任务',
    goal: '验证 mock 生命周期',
    scope: ['example.com'],
    llmProfileId: '',
  })
  assert.ok(created.id.startsWith('tsk_'))
  const tasks = await api.ListTasks({ status: 'queued' })
  assert.ok(tasks.some((task) => task.id === created.id))
  const started = await api.StartTask(created.id)
  assert.equal(started.status, 'running')
  assert.equal(started.autoRun, true)
})

test('workspace mock supports coverage, capture and findings', async () => {
  const api = createMock()
  const tasks = await api.ListTasks({})
  const task = tasks[0]
  const coverage = await api.GetTaskCoverage(task.id)
  assert.equal(coverage.total, coverage.tested + coverage.untested)
  assert.ok(coverage.ratio >= 0 && coverage.ratio <= 1)

  const status = await api.StartCapture(task.id, '127.0.0.1:8899')
  assert.equal(status.running, true)
  assert.equal(status.taskId, task.id)
  assert.equal((await api.StopCapture()).running, false)

  const finding = await api.CreateFinding({ taskId: task.id, title: 'Mock XSS', severity: 'high' })
  assert.equal(finding.status, 'open')
  const other = await api.CreateFinding({ taskId: task.id, title: 'Mock XSS duplicate', severity: 'medium', target: finding.target || '' })
  const similar = await api.FindSimilarFindings(finding.id)
  assert.ok(Array.isArray(similar))
  const merged = await api.MergeFindings(finding.id, [other.id])
  assert.equal(merged.merged, 1)
  assert.equal(merged.finding.id, finding.id)
})

test('workspace mock keeps notification rules and profiles editable', async () => {
  const api = createMock()
  const channel = await api.SaveNotifyChannel({
    name: '测试通道', kind: 'webhook', url: 'https://example.com/hook', events: ['finding'], enabled: true,
  })
  assert.ok(channel.id.startsWith('ntf_'))
  assert.equal((await api.ListNotifyChannels()).length, 1)
  const rule = await api.SaveCaptureRule({ pattern: '*.noise.example.com', action: 'block' })
  assert.equal(rule.action, 'block')
  const rules = await api.ListCaptureRules()
  assert.ok(rules.some((item) => item.id === rule.id))
  const profiles = await api.ListLLMProfiles()
  assert.ok(profiles.length >= 1)
})
