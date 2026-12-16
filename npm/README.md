# autopentest-go

Autonomous red-team CLI agent with provider onboarding, three prompt postures
(local/aggressive, China/relaxed, GPT-Claude/guarded), retry and profile fallback.

```bash
npm install -g autopentest-go
autopentest setup
autopentest
```

The npm package downloads the matching platform binary from GitHub Releases
during `postinstall` and verifies its SHA-256 checksum against `checksums.txt`.
Homebrew users can install the same binary with `brew install expiol/tap/autopentest-go`.
