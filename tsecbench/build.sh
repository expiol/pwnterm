#!/usr/bin/env bash
# Build the TSecBench hosted-agent image and export a gzipped docker image
# tarball for upload. Prints compressed/uncompressed sizes and fails if the
# compressed image exceeds the platform's 3 GiB limit.
#
# Usage:
#   tsecbench/build.sh
#   TSEC_OUT=/path/to/out.tar.gz tsecbench/build.sh
#   TSEC_IMAGE=pwnterm-tsecbench:latest TSEC_PLATFORM=linux/amd64 tsecbench/build.sh
#
# Env:
#   TSEC_IMAGE        image tag (default pwnterm-tsecbench:latest)
#   TSEC_PLATFORM     build platform (default linux/amd64)
#   TSEC_OUT          output tar.gz (default tsecbench/pwnterm-tsecbench.tar.gz)
#   TSEC_MAX_BYTES    size limit for compressed tar.gz (default 3221225472 = 3 GiB)
#   TSEC_SKIP_SAVE=1  build only, do not docker save
#   TSEC_WITH_CHROMIUM 1 to include Chromium+browser support (default 1 full offline)
#   TSEC_DEBIAN_MIRROR Debian mirror host for apt (default deb.debian.org;
#                      e.g. mirrors.aliyun.com, mirrors.tuna.tsinghua.edu.cn)
#   TSEC_PIP_INDEX_URL Optional PyPI mirror URL for pip install
#   DOCKER_BUILD_ARGS extra args passed to docker build (e.g. "--no-cache")
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/.." && pwd)"

IMAGE="${TSEC_IMAGE:-pwnterm-tsecbench:latest}"
PLATFORM="${TSEC_PLATFORM:-linux/amd64}"
OUT="${TSEC_OUT:-$HERE/pwnterm-tsecbench.tar.gz}"
MAX_BYTES="${TSEC_MAX_BYTES:-3221225472}"  # 3 GiB
DEBIAN_MIRROR="${TSEC_DEBIAN_MIRROR:-deb.debian.org}"
WITH_CHROMIUM="${TSEC_WITH_CHROMIUM:-1}"
PIP_INDEX_URL="${TSEC_PIP_INDEX_URL:-}"
GOPROXY_URL="${TSEC_GOPROXY:-}"

command -v docker >/dev/null 2>&1 || {
  echo "build.sh: docker CLI not found" >&2
  exit 1
}

echo "==> docker build ($PLATFORM) -f tsecbench/Dockerfile -t $IMAGE $REPO_ROOT"
cd "$REPO_ROOT"
# shellcheck disable=SC2086
# shellcheck disable=SC2086
docker build --platform "$PLATFORM" -f "$HERE/Dockerfile" -t "$IMAGE" \
  --build-arg "DEBIAN_MIRROR=$DEBIAN_MIRROR" \
  --build-arg "TSEC_WITH_CHROMIUM=$WITH_CHROMIUM" \
  --build-arg "PIP_INDEX_URL=$PIP_INDEX_URL" \
  --build-arg "GOPROXY=$GOPROXY_URL" \
  ${DOCKER_BUILD_ARGS:-} "$REPO_ROOT"

if [[ "${TSEC_SKIP_SAVE:-0}" == "1" ]]; then
  echo "==> TSEC_SKIP_SAVE=1: build only; not exporting $OUT"
  exit 0
fi

mkdir -p "$(dirname "$OUT")"
TMP_OUT="${OUT}.tmp.$$"
cleanup() { rm -f "$TMP_OUT"; }
trap cleanup EXIT

echo "==> docker save $IMAGE | gzip -9 > $OUT (this can take a while)"
docker save "$IMAGE" | gzip -9 > "$TMP_OUT"
mv "$TMP_OUT" "$OUT"
trap - EXIT

BYTES="$(wc -c < "$OUT" | tr -d ' ')"
if command -v numfmt >/dev/null 2>&1; then
  HUMAN="$(numfmt --to=iec-i --suffix=B "$BYTES")"
else
  HUMAN="$BYTES bytes"
fi
UNCOMPRESSED="$(docker image inspect --format '{{.Size}}' "$IMAGE" 2>/dev/null || echo unknown)"
echo "==> exported: $OUT"
echo "==> compressed size: $BYTES bytes ($HUMAN)"
echo "==> image size (uncompressed): $UNCOMPRESSED bytes"
echo "==> platform limit: $MAX_BYTES bytes (3 GiB); image tar.gz + platform overhead should stay below it"

if [[ "$BYTES" -gt "$MAX_BYTES" ]]; then
  echo "ERROR: compressed image ($BYTES bytes) exceeds the 3 GiB limit ($MAX_BYTES)" >&2
  exit 1
fi
echo "==> OK: compressed image is under the limit"
