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

ARG GOPROXY=""
# Static linux/amd64 binary (the hosted image target is amd64).
ENV CGO_ENABLED=0 GOOS=linux GOARCH=amd64

# Dependency layer first for better caching.
COPY go.mod go.sum ./
RUN if [ -n "${GOPROXY}" ]; then go env -w GOPROXY="${GOPROXY}"; fi && go mod download

COPY cmd ./cmd
COPY internal ./internal

RUN go build -trimpath -ldflags='-s -w' -o /out/pwnterm ./cmd/pwnterm \
    && /out/pwnterm --version


FROM debian:trixie-slim AS runtime

ARG DEBIAN_MIRROR=deb.debian.org
ARG TSEC_WITH_CHROMIUM=1
ARG PIP_INDEX_URL=""

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8

# Full air-gapped offline security toolset. Everything a challenge needs is
# installed at build time; the container never installs packages at runtime and
# operates with zero internet access inside intranet competition environments.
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
    PKGS="ca-certificates curl wget jq git unzip zip xz-utils zstd bzip2 lz4 7zip tar less procps psmisc tree bc bsdextrautils openssl file binutils build-essential cmake pkg-config patchelf xxd bubblewrap iproute2 iputils-ping dnsutils whois proxychains4 netcat-openbsd socat nmap tcpdump tshark openssh-client redis-tools postgresql-client ldap-utils smbclient gdb gdb-multiarch qemu-user-static ltrace nasm tmux ripgrep fd-find strace sqlmap ffuf gobuster hydra john binwalk foremost libimage-exiftool-perl steghide sqlite3 poppler-utils tesseract-ocr zbar-tools qrencode nodejs php-cli libgmp-dev libmpfr-dev libmpc-dev libffi-dev libssl-dev python3 python3-pip python3-venv python3-dev"; \
    for opt_pkg in radare2 upx-ucl checksec mariadb-client default-mysql-client snmp fcrackzip pngcheck qpdf ncat; do \
        if [ -n "$(apt-cache show "$opt_pkg" 2>/dev/null | grep '^Package:')" ]; then PKGS="$PKGS $opt_pkg"; fi; \
    done; \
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
    if [ -x /usr/bin/fdfind ] && [ ! -e /usr/local/bin/fd ]; then ln -s /usr/bin/fdfind /usr/local/bin/fd; fi; \
    rm -rf /var/lib/apt/lists/*

# Python exploitation/reversing/crypto/protocol/forensics libraries. A venv is
# put first on PATH so `python3` (and PwnTerm's Bash tool) sees pwntools/z3/
# impacket/capstone/unicorn/etc., while the tsecbench CLI and runner stay on the
# standard library only.
RUN set -eux; \
    python3 -m venv /opt/venv; \
    PIP_ARGS="--no-cache-dir"; \
    if [ -n "${PIP_INDEX_URL}" ]; then PIP_ARGS="${PIP_ARGS} -i ${PIP_INDEX_URL}"; fi; \
    /opt/venv/bin/pip install ${PIP_ARGS} --upgrade pip setuptools wheel; \
    /opt/venv/bin/pip install ${PIP_ARGS} \
        pwntools pycryptodome cryptography z3-solver sympy gmpy2 ecdsa \
        requests httpx aiohttp websocket-client pyjwt beautifulsoup4 lxml pyyaml \
        dnspython scapy impacket capstone unicorn pyelftools ropper ROPgadget \
        pymysql psycopg2-binary redis ldap3 paramiko pillow pypdf oletools; \
    PWNLIB_NOTERM=1 /opt/venv/bin/python3 -c "import gmpy2, pwn, z3, capstone, unicorn, impacket, jwt, cryptography; assert gmpy2.mpz(2) ** 10 == 1024"
ENV PATH="/opt/venv/bin:${PATH}"

# Debian's Chromium refuses to start as root without --no-sandbox, and every
# hosted agent container runs as root. Wrap the real binary so PwnTerm's
# browser / browser_agent tools can launch headless Chrome inside the isolated
# challenge container without extra flags.
RUN set -eux; \
    if [ "${TSEC_WITH_CHROMIUM}" = "1" ]; then \
        if [ -d /etc/chromium.d ]; then \
            printf 'export CHROMIUM_FLAGS="${CHROMIUM_FLAGS:-} --no-sandbox --disable-dev-shm-usage"\n' > /etc/chromium.d/tsecbench-container; \
        fi; \
        real="$(readlink -f /usr/bin/chromium)"; \
        test -x "$real"; \
        mv "$real" "${real}.real"; \
        printf '#!/bin/sh\nexec "%s.real" --no-sandbox --disable-dev-shm-usage "$@"\n' "$real" > "$real"; \
        chmod 0755 "$real"; \
        if [ "$real" != "/usr/bin/chromium" ]; then ln -sf "$real" /usr/bin/chromium; fi; \
        /usr/bin/chromium --version; \
        /usr/bin/chromium --headless --dump-dom about:blank >/dev/null; \
    else \
        echo "Chromium not installed (TSEC_WITH_CHROMIUM=0); PwnTerm browser tool unavailable"; \
    fi

# PwnTerm static binary (from the Go builder stage).
COPY --from=builder /out/pwnterm /usr/local/bin/pwnterm
RUN chmod 0755 /usr/local/bin/pwnterm

# Adapter: ONLY runtime files (never tests/mock fixtures — synthetic flag
# strings must not be baked into the hosted image).
COPY tsecbench/api.py tsecbench/capabilities.py tsecbench/gateway.py tsecbench/harvest.py tsecbench/runner.py tsecbench/tsecbench tsecbench/prompt.md /opt/tsecbench/
COPY tsecbench/wordlists/ctf-micro/ /usr/share/wordlists/ctf-micro/
RUN chmod 0755 /opt/tsecbench/capabilities.py /opt/tsecbench/runner.py /opt/tsecbench/tsecbench \
    && ln -sf /opt/tsecbench/tsecbench /usr/local/bin/tsecbench \
    && chmod -R a+rX /opt/tsecbench /usr/share/wordlists/ctf-micro \
    && python3 /opt/tsecbench/capabilities.py \
        --wordlist-dir /usr/share/wordlists/ctf-micro \
        --write /opt/tsecbench/IMAGE_CAPABILITIES.json \
        --verify-core

# Competition-tuned defaults only; no secrets. Platform injects
# BENCHMARK_BASE_URL/BENCHMARK_TOKEN and the operator supplies
# LLM_API_KEY/LLM_BASE_URL/LLM_MODEL (any TSEC_* variable can still be
# overridden via container env).
ENV PYTHONUNBUFFERED=1 \
    PWNLIB_NOTERM=1 \
    GATEWAY_MODE=on \
    TSEC_MODEL_PREFLIGHT=1 \
    TOTAL_TIME_LIMIT=28800 \
    TSEC_RESERVE_SECONDS=600 \
    TSEC_MAX_CONCURRENCY=3 \
    TSEC_PASSES=0 \
    TSEC_DRY_PASSES=2 \
    TSEC_NO_PROGRESS_SECONDS=1800 \
    TSEC_PROGRESS_GRACE_SECONDS=900 \
    TSEC_REVISIT_ROUNDS=2 \
    TSEC_FILL_IDLE_REVISITS=1 \
    TSEC_DEEPCHAIN_SLOTS=1 \
    TSEC_RESTART_ON_STALL=1 \
    TSEC_MAX_RESTARTS=1 \
    TSEC_REVIEWER=1 \
    TSEC_REVIEWER_EVERY=2 \
    TSEC_ALLOW_FREE_HINT=1 \
    TSEC_ALLOW_PAID_HINT=1 \
    TSEC_CONCLUDE_SECONDS=90 \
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
