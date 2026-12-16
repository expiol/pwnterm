#!/usr/bin/env sh
# One-line installer for AutoPentest Go (macOS / Linux).
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/expiol/autopentest-go/main/scripts/install.sh | sh
#   AUTOPENTEST_VERSION=3.1.0 AUTOPENTEST_INSTALL_DIR="$HOME/.local/bin" sh scripts/install.sh
set -eu

repo="expiol/autopentest-go"
version="${AUTOPENTEST_VERSION:-latest}"
install_dir="${AUTOPENTEST_INSTALL_DIR:-$HOME/.local/bin}"

os="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$os" in
  darwin) os="darwin" ;;
  linux) os="linux" ;;
  *) echo "unsupported OS: $os (use npm or download a release asset)" >&2; exit 1 ;;
esac
arch="$(uname -m)"
case "$arch" in
  x86_64|amd64) arch="amd64" ;;
  arm64|aarch64) arch="arm64" ;;
  *) echo "unsupported architecture: $arch" >&2; exit 1 ;;
esac

asset="autopentest-${os}-${arch}"
if [ "$version" = "latest" ]; then
  base="https://github.com/${repo}/releases/latest/download"
else
  base="https://github.com/${repo}/releases/download/v${version#v}"
fi

tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT INT TERM
curl -fsSL "$base/$asset" -o "$tmpdir/$asset"
curl -fsSL "$base/checksums.txt" -o "$tmpdir/checksums.txt"

expected="$(grep "  $asset\$" "$tmpdir/checksums.txt" | awk '{print $1}')"
if [ -z "$expected" ]; then
  echo "checksum entry for $asset not found" >&2
  exit 1
fi
if command -v shasum >/dev/null 2>&1; then
  actual="$(shasum -a 256 "$tmpdir/$asset" | awk '{print $1}')"
else
  actual="$(sha256sum "$tmpdir/$asset" | awk '{print $1}')"
fi
if [ "$actual" != "$expected" ]; then
  echo "checksum mismatch for $asset" >&2
  exit 1
fi

mkdir -p "$install_dir"
install -m 0755 "$tmpdir/$asset" "$install_dir/autopentest"
echo "Installed autopentest to $install_dir/autopentest"
case ":$PATH:" in
  *":$install_dir:"*) ;;
  *) echo "Add $install_dir to your PATH: export PATH=\"$install_dir:\$PATH\"" ;;
esac
echo "Run 'autopentest setup' to configure a provider, then 'autopentest'."
