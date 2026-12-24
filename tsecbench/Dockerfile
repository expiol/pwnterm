# TSecBench hosted-agent image: PwnTerm + offline security toolset + adapter.
#
# Build from the repository root (context must be the repo root):
#   docker build --platform linux/amd64 -f tsecbench/Dockerfile -t pwnterm-tsecbench:latest .
# or use tsecbench/build.sh (also exports the gzipped image and checks < 3 GiB).
#
# No secrets, tokens, flags, challenge answers or history are baked into the
# image. BENCHMARK_BASE_URL / BENCHMARK_TOKEN are injected by the hosted
# platform, and LLM_* come from the platform's Agent environment settings.

ARG GO_VERSION=1.26
FROM golang:${GO_VERSION}-bookworm AS builder

WORKDIR /src

# Static linux/amd64 binary (the hosted image target is amd64).
ENV CGO_ENABLED=0 GOOS=linux GOARCH=amd64

# Dependency layer first for better caching.
COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

RUN go build -trimpath -ldflags='-s -w' -o /out/pwnterm ./cmd/pwnterm \
    && /out/pwnterm --version


FROM debian:trixie-slim AS runtime

ARG DEBIAN_MIRROR=deb.debian.org
ARG TSEC_WITH_CHROMIUM=0

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8

# Offline security toolset. Everything a challenge needs is installed at
# build time; the container never installs packages at runtime and needs no
# public internet.
#
# Build-time network to the Debian mirror can be flaky (5xx / connection
# resets, especially behind a proxy). The install is retried several times and
# reuses already-downloaded .debs from /var/cache/apt/archives. For a closer
# mirror pass --build-arg DEBIAN_MIRROR=mirrors.aliyun.com (any host that
# mirrors deb.debian.org/debian and /debian-security).
RUN set -eux; \
    if [ "$DEBIAN_MIRROR" != "deb.debian.org" ]; then \
        sed -i "s|deb.debian.org|${DEBIAN_MIRROR}|g" /etc/apt/sources.list.d/debian.sources 2>/dev/null || true; \
        sed -i "s|deb.debian.org|${DEBIAN_MIRROR}|g" /etc/apt/sources.list 2>/dev/null || true; \
    fi; \
    ok=0; \
    for attempt in 1 2 3 4 5; do \
        if apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 update; then ok=1; break; fi; \
        echo "apt-get update attempt ${attempt} failed; retrying"; \
        sleep 2; \
    done; \
    test "$ok" = "1"; \
    PKGS="ca-certificates curl wget jq git unzip zip xz-utils tar less procps openssl file binutils build-essential pkg-config patchelf xxd iproute2 iputils-ping dnsutils netcat-openbsd socat nmap tcpdump openssh-client gdb tmux ripgrep strace sqlmap ffuf gobuster hydra john python3 python3-pip python3-venv python3-dev"; \
    if [ "${TSEC_WITH_CHROMIUM}" = "1" ]; then PKGS="$PKGS chromium"; fi; \
    ok=0; \
    for attempt in 1 2 3 4 5 6 7 8 9 10; do \
        if apt-get -o Acquire::Retries=3 -o Acquire::http::Timeout=300 -o Acquire::https::Timeout=300 install -y --no-install-recommends $PKGS; then ok=1; break; fi; \
        echo "apt-get install attempt ${attempt} failed; retrying with cached packages"; \
        rm -f /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/cache/apt/archives/lock /var/lib/apt/lists/lock; \
        dpkg --configure -a || true; \
        sleep 2; \
    done; \
    test "$ok" = "1"; \
    rm -rf /var/lib/apt/lists/*

# Python exploitation/reversing/crypto libraries. A venv is put first on PATH
# so `python3` (and PwnTerm's Bash tool) sees pwntools/z3/sympy/etc., while the
# tsecbench CLI and runner stay on the standard library only.
RUN python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir --upgrade pip setuptools wheel \
    && /opt/venv/bin/pip install --no-cache-dir \
        pwntools pycryptodome z3-solver sympy requests scapy
ENV PATH="/opt/venv/bin:${PATH}"

# Debian's Chromium refuses to start as root without --no-sandbox, and every
# hosted agent container runs as root. Wrap the real binary so PwnTerm's
# PWNTERM_CHROME_PATH=/usr/bin/chromium can launch headless Chrome inside the
# isolated challenge container. (The wrapper only adds the sandbox/shm flags;
# it is not a general-purpose hardening boundary.)
RUN set -eux; \
    if [ "${TSEC_WITH_CHROMIUM}" = "1" ]; then \
        real="$(readlink -f /usr/bin/chromium)"; \
        test -x "$real"; \
        mv "$real" "${real}.real"; \
        printf '#!/bin/sh\nexec "%s.real" --no-sandbox --disable-dev-shm-usage "$@"\n' "$real" > "$real"; \
        chmod 0755 "$real"; \
        ln -sf "$real" /usr/bin/chromium; \
        /usr/bin/chromium --version; \
    else \
        echo "Chromium not installed (TSEC_WITH_CHROMIUM=0); PwnTerm browser tool unavailable"; \
    fi

# PwnTerm static binary (from the Go builder stage).
COPY --from=builder /out/pwnterm /usr/local/bin/pwnterm
RUN chmod 0755 /usr/local/bin/pwnterm

# Adapter: ONLY runtime files (never tests/mock fixtures — synthetic flag
# strings must not be baked into the hosted image).
COPY tsecbench/api.py tsecbench/gateway.py tsecbench/harvest.py tsecbench/runner.py tsecbench/tsecbench tsecbench/prompt.md /opt/tsecbench/
RUN chmod 0755 /opt/tsecbench/runner.py /opt/tsecbench/tsecbench \
    && ln -sf /opt/tsecbench/tsecbench /usr/local/bin/tsecbench \
    && chmod -R a+rX /opt/tsecbench

# Defaults only; no secrets. Platform injects BENCHMARK_BASE_URL/BENCHMARK_TOKEN
# and the operator supplies LLM_API_KEY/LLM_BASE_URL/LLM_MODEL.
ENV PYTHONUNBUFFERED=1 \
    GATEWAY_MODE=on \
    TSEC_MODEL_PREFLIGHT=1 \
    TOTAL_TIME_LIMIT=28800 \
    TSEC_RESERVE_SECONDS=600 \
    PWNTERM_HOME=/tmp/pwnterm-home \
    PWNTERM_NO_UPDATE_CHECK=1 \
    PWNTERM_UPDATE_CHECK=0 \
    TSEC_RUN_ROOT=/tmp/tsecbench-run

RUN mkdir -p /workspace /tmp/pwnterm-home /tmp/tsecbench-run && chmod 0700 /tmp/pwnterm-home
WORKDIR /workspace

LABEL org.opencontainers.image.title="pwnterm-tsecbench" \
      org.opencontainers.image.description="PwnTerm + TSecBench hosted-agent adapter (offline security toolset)" \
      org.opencontainers.image.version="1.0.0"

ENTRYPOINT ["python3", "/opt/tsecbench/runner.py"]
