---
name: pwnterm-dev
description: Developer guide for building, testing, packaging, and releasing PwnTerm itself, including the on-demand /remote Web UI bundle and release automation.
triggers: 重新编译, 重编译, 编译 pwnterm, 编译pwnterm, 构建 pwnterm, 构建pwnterm, pwnterm-dev, make web-ui, make dist, web-ui, web ui, pwnterm-web, web bundle, 前端仓库, 前端工作台, web 工作台, web工作台, 发布版本, 发版, 版本发布, 升级版本, bump version, npm publish, homebrew, brew tap, go build, release workflow
priority: 20
---

# PwnTerm Development & Release Guide

Use this skill when the operator wants to build, rebuild, test, package, or
release PwnTerm itself, or asks about the source of PwnTerm's local `/remote`
Web workspace. For **operating** an already-installed `/remote`, proxy, hub,
MCP or `PWN-N` board, use `pwnterm-settings` instead.

## Progressive Loading Map (Load Only What You Need)

1. **`references/web-ui.md`** — Load when the operator asks to rebuild the
   `/remote` local Web UI, run a local frontend build with `PWNTERM_WEB_DIR`,
   package `pwnterm-web-ui.tar.gz`, or clarify `web-ui` vs `pwnterm-web`.
2. **`references/release.md`** — Load when the operator asks to bump the
   version, run release checks, tag a release, publish to npm/Homebrew, or
   debug the GitHub Actions release workflow.

## Ground Rules

- The local `/remote` Web UI source is **`web-ui/` inside the `expiol/pwnterm`
  repository** (React + Vite). `expiol/pwnterm-web` is the separate
  `pwnterm.sh` marketing website.
- The compiled bundle is served from `~/.pwnterm/web/<version>/` (or
  `~/.pwnterm/web/current`). `PWNTERM_WEB_DIR` overrides that path for local
  development.
- "打开/加载 /remote" is a **runtime** request (`configure_runtime` /
  `/remote local`); "重新编译/构建 web-ui" is a **development** request. Do not
  rebuild the marketing website to update the local `/remote` workspace.
- Version sources: `internal/constants/product.go`, `npm/package.json`,
  `web-ui/package.json`, and the top-level version fields in
  `web-ui/package-lock.json`.
- After source changes, run the relevant checks before claiming success:
  `gofmt`, `go vet ./cmd/... ./internal/...`, Go tests, and
  `npm --prefix web-ui run build` for UI changes.
