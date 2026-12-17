# pwnterm

Security-native CLI red-team harness with an in-process egress scope proxy, SQLite attack-graph world state, multi-identity replay matrix, output distillers, and an opt-in TLS 1.3 QR-paired remote companion.

Website: [https://pwnterm.sh](https://pwnterm.sh) · GitHub: [expiol/pwnterm](https://github.com/expiol/pwnterm)

```bash
npm install -g pwnterm
pwnterm
```

The npm package downloads the matching platform binary from GitHub Releases during `postinstall` and verifies its SHA-256 checksum against `checksums.txt`. Homebrew users can install the same binary with `brew install expiol/tap/pwnterm`.
