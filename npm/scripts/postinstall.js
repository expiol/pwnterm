#!/usr/bin/env node
'use strict';

const crypto = require('crypto');
const fs = require('fs');
const https = require('https');
const os = require('os');
const path = require('path');

const REPO = 'expiol/autopentest-go';
const pkg = require('../package.json');
const version = (process.env.AUTOPENTEST_NPM_VERSION || pkg.version).replace(/^v/, '');

if (process.env.AUTOPENTEST_SKIP_DOWNLOAD === '1') {
  process.exit(0);
}

const platformMap = { darwin: 'darwin', linux: 'linux', win32: 'windows' };
const archMap = { x64: 'amd64', arm64: 'arm64' };
const platform = platformMap[process.platform];
const arch = archMap[process.arch];
if (!platform || !arch) {
  console.warn(`autopentest: unsupported platform ${process.platform}/${process.arch}; download a release binary from https://github.com/${REPO}/releases`);
  process.exit(0);
}
const ext = platform === 'windows' ? '.exe' : '';
const asset = `autopentest-${platform}-${arch}${ext}`;
const vendorDir = path.join(__dirname, '..', 'vendor');
const target = path.join(vendorDir, `autopentest-${platform}-${arch}${ext}`);

function request(url) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, { headers: { 'User-Agent': `autopentest-npm/${version}` } }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        res.resume();
        request(res.headers.location).then(resolve, reject);
        return;
      }
      if (res.statusCode !== 200) {
        res.resume();
        reject(new Error(`GET ${url} -> HTTP ${res.statusCode}`));
        return;
      }
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve(Buffer.concat(chunks)));
    });
    req.on('error', reject);
    req.setTimeout(120000, () => req.destroy(new Error(`timeout downloading ${url}`)));
  });
}

(async () => {
  if (fs.existsSync(target) && fs.statSync(target).size > 0) {
    fs.chmodSync(target, 0o755);
    return;
  }
  fs.mkdirSync(vendorDir, { recursive: true });
  const base = `https://github.com/${REPO}/releases/download/v${version}`;
  const checksums = (await request(`${base}/checksums.txt`)).toString('utf8');
  const line = checksums.split(/\r?\n/).find((l) => l.trim().endsWith(`  ${asset}`) || l.trim().endsWith(` ${asset}`));
  if (!line) {
    throw new Error(`checksum entry for ${asset} not found in checksums.txt`);
  }
  const expected = line.trim().split(/\s+/)[0];
  const binary = await request(`${base}/${asset}`);
  const actual = crypto.createHash('sha256').update(binary).digest('hex');
  if (actual !== expected) {
    throw new Error(`checksum mismatch for ${asset}: got ${actual}, want ${expected}`);
  }
  const tmp = path.join(os.tmpdir(), `autopentest-${process.pid}-${Date.now()}${ext}`);
  fs.writeFileSync(tmp, binary, { mode: 0o755 });
  fs.renameSync(tmp, target);
  fs.chmodSync(target, 0o755);
  console.log(`autopentest: installed ${asset} v${version}`);
})().catch((err) => {
  console.error(`autopentest postinstall failed: ${err.message}`);
  console.error(`Install manually from https://github.com/${REPO}/releases or via Homebrew: brew install expiol/tap/autopentest-go`);
  process.exit(1);
});
