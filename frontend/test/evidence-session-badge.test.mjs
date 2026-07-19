import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { access, mkdtemp, rm } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const frontendDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

test('browser test cleanup force-stops a child process tree', {
  skip: process.platform === 'win32',
}, async () => {
  const child = spawn(process.execPath, [
    '-e',
    `
      const { spawn } = require('node:child_process');
      const grandchild = spawn(process.execPath, [
        '-e',
        "process.on('SIGTERM', () => {}); setInterval(() => {}, 1000);",
      ], { stdio: 'ignore' });
      console.log(grandchild.pid);
      process.on('SIGTERM', () => {});
      setInterval(() => {}, 1000);
    `,
  ], {
    detached: true,
    stdio: ['ignore', 'pipe', 'ignore'],
  });
  const grandchildPID = await readChildPID(child);
  try {
    const started = Date.now();
    await stopChild(child, 100);

    assert.ok(
      child.exitCode !== null || child.signalCode !== null,
      'stubborn child should exit after cleanup escalation',
    );
    assert.equal(
      await waitForProcessGone(grandchildPID, 500),
      true,
      'cleanup must stop descendant processes',
    );
    assert.ok(Date.now() - started < 1000, 'cleanup must stay bounded');
  } finally {
    try {
      process.kill(-child.pid, 'SIGKILL');
    } catch {
      // The process group was already removed.
    }
  }
});

test('evidence badges stay scoped to the active conversation', async () => {
  const port = await freePort();
  const debugPort = await freePort();
  const profileDir = await mkdtemp(path.join(tmpdir(), 'autopentest-go-evidence-test-'));
  const chromePath = await findChrome();
  const vite = spawn(
    process.platform === 'win32' ? 'npm.cmd' : 'npm',
    ['run', 'dev', '--', '--host', '127.0.0.1', '--port', String(port), '--strictPort'],
    {
      cwd: frontendDir,
      detached: process.platform !== 'win32',
      stdio: 'ignore',
    },
  );
  const chrome = spawn(chromePath, [
    '--headless=new',
    '--disable-gpu',
    '--no-first-run',
    '--no-default-browser-check',
    `--user-data-dir=${profileDir}`,
    `--remote-debugging-port=${debugPort}`,
    `http://127.0.0.1:${port}/`,
  ], {
    detached: process.platform !== 'win32',
    stdio: 'ignore',
  });

  let cdp;
  try {
    await waitForHTTP(`http://127.0.0.1:${port}/`);
    const target = await waitForPageTarget(debugPort, `http://127.0.0.1:${port}/`);
    cdp = await CDP.connect(target.webSocketDebuggerUrl);
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');

    await waitForExpression(cdp, `document.readyState === 'complete' && !!document.querySelector('#prompt')`);
    await evaluate(cdp, `(() => {
      localStorage.setItem('autopentest-go-history', JSON.stringify([{
        id: 'fixture-empty-session',
        title: '无证据历史会话',
        updatedAt: Date.now() - 1000,
        count: 0,
        messages: []
      }]));
      document.querySelector('#refresh-history').click();
      return true;
    })()`);
    await waitForExpression(cdp, `!!document.querySelector('[data-open-session="fixture-empty-session"]')`);

    await evaluate(cdp, `(() => {
      const prompt = document.querySelector('#prompt');
      prompt.value = '复现证据计数跨会话残留';
      prompt.dispatchEvent(new Event('input', { bubbles: true }));
      document.querySelector('#composer').requestSubmit();
      return true;
    })()`);

    await evaluate(cdp, `document.querySelector('[data-open-session="fixture-empty-session"]').click()`);
    await waitForExpression(
      cdp,
      `document.querySelector('article[data-session-id="fixture-empty-session"]')?.classList.contains('active') === true`,
    );
    await waitForExpression(
      cdp,
      `Object.keys(localStorage).some((key) => key.startsWith('autopentest-go-evidence:') && JSON.parse(localStorage.getItem(key) || '[]').length === 2)`,
    );
    const afterHistorySwitch = await evaluate(
      cdp,
      `document.querySelector('#toggle-evidence-panel .evidence-badge')?.textContent?.trim() || null`,
    );
    assert.equal(afterHistorySwitch, null, 'background evidence must not appear on the active empty session');

    await evaluate(cdp, `document.querySelector('#refresh-history').click()`);
    await waitForExpression(
      cdp,
      `!!document.querySelector('article[data-session-id]:not([data-session-id="fixture-empty-session"])')`,
    );
    await evaluate(
      cdp,
      `document.querySelector('article[data-session-id]:not([data-session-id="fixture-empty-session"]) [data-open-session]').click()`,
    );
    await waitForExpression(
      cdp,
      `document.querySelector('article[data-session-id]:not([data-session-id="fixture-empty-session"])')?.classList.contains('active') === true`,
    );
    const afterReturningToEvidenceSession = await evaluate(
      cdp,
      `document.querySelector('#toggle-evidence-panel .evidence-badge')?.textContent?.trim() || null`,
    );
    assert.equal(
      afterReturningToEvidenceSession,
      '2',
      'returning to the background session should restore its own unseen evidence count',
    );

    await evaluate(cdp, `document.querySelector('[data-open-session="fixture-empty-session"]').click()`);
    await waitForExpression(
      cdp,
      `document.querySelector('article[data-session-id="fixture-empty-session"]')?.classList.contains('active') === true`,
    );

    await evaluate(cdp, `document.querySelector('#new-chat').click()`);
    await waitForExpression(
      cdp,
      `document.querySelector('article[data-session-id="fixture-empty-session"]')?.classList.contains('active') !== true`,
    );

    const afterNew = await evaluate(
      cdp,
      `document.querySelector('#toggle-evidence-panel .evidence-badge')?.textContent?.trim() || null`,
    );
    await evaluate(cdp, `document.querySelector('#toggle-evidence-panel').click()`);
    await waitForExpression(cdp, `!!document.querySelector('.evidence-panel')`);
    const newConversationEvidenceItems = await evaluate(
      cdp,
      `document.querySelectorAll('.evidence-panel .evidence-item').length`,
    );
    assert.equal(
      newConversationEvidenceItems,
      0,
      'the new conversation evidence list should be empty',
    );
    assert.deepEqual(
      {
        afterHistorySwitch,
        afterNew,
      },
      {
        afterHistorySwitch: null,
        afterNew: null,
      },
      'switching or starting a conversation must not inherit another session evidence badge',
    );
  } finally {
    cdp?.close();
    await Promise.allSettled([
      stopChild(chrome),
      stopChild(vite),
    ]);
    await rm(profileDir, { recursive: true, force: true });
  }
});

class CDP {
  static async connect(url) {
    const socket = new WebSocket(url);
    await new Promise((resolve, reject) => {
      socket.addEventListener('open', resolve, { once: true });
      socket.addEventListener('error', reject, { once: true });
    });
    return new CDP(socket);
  }

  constructor(socket) {
    this.socket = socket;
    this.nextID = 1;
    this.pending = new Map();
    socket.addEventListener('message', (event) => {
      const message = JSON.parse(String(event.data));
      if (!message.id) return;
      const pending = this.pending.get(message.id);
      if (!pending) return;
      this.pending.delete(message.id);
      if (message.error) {
        pending.reject(new Error(message.error.message));
      } else {
        pending.resolve(message.result);
      }
    });
    socket.addEventListener('close', () => {
      for (const pending of this.pending.values()) {
        pending.reject(new Error('Chrome DevTools connection closed'));
      }
      this.pending.clear();
    });
  }

  send(method, params = {}) {
    const id = this.nextID++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.socket.send(JSON.stringify({ id, method, params }));
    });
  }

  close() {
    this.socket.close();
  }
}

async function evaluate(cdp, expression) {
  const result = await cdp.send('Runtime.evaluate', {
    expression,
    awaitPromise: true,
    returnByValue: true,
  });
  if (result.exceptionDetails) {
    throw new Error(result.exceptionDetails.exception?.description || result.exceptionDetails.text);
  }
  return result.result.value;
}

async function waitForExpression(cdp, expression, timeoutMs = 8000) {
  const started = Date.now();
  let lastError;
  while (Date.now() - started < timeoutMs) {
    try {
      if (await evaluate(cdp, `Boolean(${expression})`)) return;
    } catch (error) {
      lastError = error;
    }
    await delay(50);
  }
  throw new Error(`Timed out waiting for: ${expression}${lastError ? ` (${lastError.message})` : ''}`);
}

async function waitForHTTP(url, timeoutMs = 8000) {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    try {
      const response = await fetch(url);
      if (response.ok) return;
    } catch {
      // Vite is still starting.
    }
    await delay(50);
  }
  throw new Error(`Timed out waiting for ${url}`);
}

async function waitForPageTarget(debugPort, expectedURL, timeoutMs = 8000) {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    try {
      const response = await fetch(`http://127.0.0.1:${debugPort}/json/list`);
      const targets = await response.json();
      const target = targets.find((item) => item.type === 'page' && item.url.startsWith(expectedURL));
      if (target?.webSocketDebuggerUrl) return target;
    } catch {
      // Chrome DevTools is still starting.
    }
    await delay(50);
  }
  throw new Error('Timed out waiting for the Chrome page target');
}

async function findChrome() {
  const candidates = [
    process.env.CHROME_PATH,
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/Applications/Chromium.app/Contents/MacOS/Chromium',
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
  ].filter(Boolean);
  for (const candidate of candidates) {
    try {
      await access(candidate);
      return candidate;
    } catch {
      // Try the next common installation path.
    }
  }
  throw new Error('Chrome or Chromium was not found; set CHROME_PATH to run this test');
}

async function freePort() {
  const server = createServer();
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const address = server.address();
  const port = typeof address === 'object' && address ? address.port : 0;
  await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  return port;
}

function waitForExit(child) {
  if (child.exitCode !== null || child.signalCode !== null) return Promise.resolve();
  return new Promise((resolve) => child.once('exit', resolve));
}

function readChildPID(child) {
  return new Promise((resolve, reject) => {
    child.once('error', reject);
    child.stdout.once('data', (chunk) => {
      const pid = Number(String(chunk).trim());
      if (!Number.isInteger(pid) || pid <= 0) {
        reject(new Error(`invalid child pid: ${String(chunk)}`));
        return;
      }
      resolve(pid);
    });
  });
}

function isProcessAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

async function stopChild(child, graceMs = 2000) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  signalChildTree(child, 'SIGTERM');
  if (await waitForExitWithin(child, graceMs)) return;
  signalChildTree(child, 'SIGKILL');
  await waitForExitWithin(child, graceMs);
}

function signalChildTree(child, signal) {
  if (process.platform !== 'win32' && Number.isInteger(child.pid) && child.pid > 0) {
    try {
      process.kill(-child.pid, signal);
      return;
    } catch {
      // Fall back to the direct child if it has no dedicated process group.
    }
  }
  child.kill(signal);
}

async function waitForExitWithin(child, timeoutMs) {
  if (child.exitCode !== null || child.signalCode !== null) return true;
  return Promise.race([
    waitForExit(child).then(() => true),
    delay(timeoutMs).then(() => false),
  ]);
}

async function waitForProcessGone(pid, timeoutMs) {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    if (!isProcessAlive(pid)) return true;
    await delay(10);
  }
  return !isProcessAlive(pid);
}

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
