#!/usr/bin/env bash
# Render the Homebrew formula for a GitHub release from checksums.txt.
# Usage: scripts/render-brew-formula.sh <version> <checksums.txt>
set -euo pipefail
if [ "$#" -ne 2 ]; then
  echo "usage: $0 <version> <checksums.txt>" >&2
  exit 1
fi
version="${1#v}"
checksums="$2"
repo="expiol/autopentest-go"
hash_for() {
  local asset="$1"
  local value
  value="$(awk -v a="$asset" '$2==a {print $1}' "$checksums")"
  if [ -z "$value" ]; then
    echo "missing checksum for $asset" >&2
    exit 1
  fi
  printf '%s' "$value"
}
darwin_amd64="$(hash_for autopentest-darwin-amd64)"
darwin_arm64="$(hash_for autopentest-darwin-arm64)"
linux_amd64="$(hash_for autopentest-linux-amd64)"
linux_arm64="$(hash_for autopentest-linux-arm64)"
cat <<FORMULA
class AutopentestGo < Formula
  desc "Autonomous red-team CLI agent with picker pages, fallback, retry and MCP"
  homepage "https://github.com/${repo}"
  version "${version}"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/${repo}/releases/download/v${version}/autopentest-darwin-arm64"
      sha256 "${darwin_arm64}"
    else
      url "https://github.com/${repo}/releases/download/v${version}/autopentest-darwin-amd64"
      sha256 "${darwin_amd64}"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/${repo}/releases/download/v${version}/autopentest-linux-arm64"
      sha256 "${linux_arm64}"
    else
      url "https://github.com/${repo}/releases/download/v${version}/autopentest-linux-amd64"
      sha256 "${linux_amd64}"
    end
  end

  def install
    os = OS.mac? ? "darwin" : "linux"
    arch = Hardware::CPU.intel? ? "amd64" : "arm64"
    bin.install "autopentest-#{os}-#{arch}" => "autopentest"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/autopentest version")
  end
end
FORMULA
