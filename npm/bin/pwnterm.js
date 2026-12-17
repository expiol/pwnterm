#!/usr/bin/env node
'use strict';

const { spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const platformMap = { darwin: 'darwin', linux: 'linux', win32: 'windows' };
const archMap = { x64: 'amd64', arm64: 'arm64' };
const platform = platformMap[process.platform];
const arch = archMap[process.arch];
if (!platform || !arch) {
  console.error(`pwnterm: unsupported platform ${process.platform}/${process.arch}`);
  process.exit(1);
}
const ext = platform === 'windows' ? '.exe' : '';
const vendorDir = path.join(__dirname, '..', 'vendor');
const binary = path.join(vendorDir, `pwnterm-${platform}-${arch}${ext}`);
if (!fs.existsSync(binary)) {
  const installer = path.join(__dirname, '..', 'scripts', 'postinstall.js');
  const result = spawnSync(process.execPath, [installer], { stdio: 'inherit', env: process.env });
  if (result.status !== 0 || !fs.existsSync(binary)) {
    console.error(`pwnterm: binary missing at ${binary}; reinstall with npm install -g pwnterm`);
    process.exit(1);
  }
}
const child = spawnSync(binary, process.argv.slice(2), { stdio: 'inherit' });
if (child.error) {
  console.error(`pwnterm: ${child.error.message}`);
  process.exit(1);
}
process.exit(child.status === null ? 1 : child.status);
