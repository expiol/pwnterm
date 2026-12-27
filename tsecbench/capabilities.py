#!/usr/bin/env python3
"""Container environment capability probe for TSecBench hosted images.

Stdlib-only (Python 3.9+) module and CLI that inspects installed command-line
security tools, Python exploitation/crypto/solver libraries, and offline micro
reference wordlists, emitting a deterministic JSON report.

Used at Docker build time (``--write /opt/tsecbench/IMAGE_CAPABILITIES.json
--verify-core``) and importable by runtime components without external deps.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import dataclasses
import importlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

SCHEMA_VERSION = 1
DEFAULT_WORDLIST_DIR = "/usr/share/wordlists/ctf-micro"
DEFAULT_VERSION_TIMEOUT = 5.0
EXPECTED_WORDLISTS: Tuple[str, ...] = (
    "web-paths.txt",
    "users.txt",
    "passwords.txt",
)
PYTHON_LIBS: Tuple[str, ...] = (
    "pwn",
    "Crypto",
    "cryptography",
    "z3",
    "sympy",
    "gmpy2",
    "ecdsa",
    "requests",
    "httpx",
    "aiohttp",
    "websocket",
    "jwt",
    "bs4",
    "lxml",
    "yaml",
    "dns",
    "scapy",
    "impacket",
    "capstone",
    "unicorn",
    "elftools",
    "pymysql",
    "psycopg2",
    "redis",
    "ldap3",
    "paramiko",
    "PIL",
    "pypdf",
    "oletools",
)


@dataclasses.dataclass(frozen=True)
class ToolSpec:
    """Specification for a single probed CLI binary."""

    name: str
    candidates: Tuple[str, ...]
    core: bool = True
    version_args: Tuple[str, ...] = ("--version",)


TOOL_CATEGORIES: Tuple[Tuple[str, Tuple[ToolSpec, ...]], ...] = (
    (
        "network_web",
        (
            ToolSpec("curl", ("curl",), core=True, version_args=("--version",)),
            ToolSpec("wget", ("wget",), core=True, version_args=("--version",)),
            ToolSpec("nmap", ("nmap",), core=True, version_args=("--version",)),
            ToolSpec("ffuf", ("ffuf",), core=True, version_args=("-V",)),
            ToolSpec("gobuster", ("gobuster",), core=True, version_args=("version",)),
            ToolSpec("sqlmap", ("sqlmap",), core=True, version_args=("--version",)),
            ToolSpec("hydra", ("hydra",), core=True, version_args=("-h",)),
            ToolSpec("socat", ("socat",), core=True, version_args=("-V",)),
            # OpenBSD netcat has no --version flag and exits non-zero on -h.
            ToolSpec("nc", ("nc", "netcat"), core=True, version_args=()),
            ToolSpec("tshark", ("tshark",), core=True, version_args=("--version",)),
            ToolSpec("tcpdump", ("tcpdump",), core=True, version_args=("--version",)),
            ToolSpec("dig", ("dig",), core=True, version_args=("-v",)),
            ToolSpec("whois", ("whois",), core=True, version_args=("--version",)),
            ToolSpec(
                "proxychains4",
                ("proxychains4", "proxychains"),
                core=True,
                version_args=(),
            ),
            ToolSpec("node", ("node", "nodejs"), core=True, version_args=("--version",)),
            ToolSpec("php", ("php",), core=True, version_args=("--version",)),
            ToolSpec("redis-cli", ("redis-cli",), core=True, version_args=("--version",)),
            ToolSpec("psql", ("psql",), core=True, version_args=("--version",)),
            ToolSpec(
                "mysql",
                ("mysql", "mariadb"),
                core=False,
                version_args=("--version",),
            ),
            ToolSpec("smbclient", ("smbclient",), core=True, version_args=("--version",)),
            ToolSpec("ldapsearch", ("ldapsearch",), core=True, version_args=("-VV",)),
            ToolSpec("snmpwalk", ("snmpwalk",), core=False, version_args=("-V",)),
        ),
    ),
    (
        "binary_reverse",
        (
            ToolSpec("gdb", ("gdb",), core=True, version_args=("--version",)),
            ToolSpec(
                "gdb-multiarch",
                ("gdb-multiarch",),
                core=True,
                version_args=("--version",),
            ),
            # radare2, upx-ucl, checksec are optional across Debian suites/mirrors.
            ToolSpec("r2", ("r2", "radare2"), core=False, version_args=("-v",)),
            ToolSpec("radare2", ("radare2", "r2"), core=False, version_args=("-v",)),
            ToolSpec("checksec", ("checksec",), core=False, version_args=("--version",)),
            ToolSpec("ROPgadget", ("ROPgadget",), core=True, version_args=("--version",)),
            ToolSpec("ropper", ("ropper",), core=True, version_args=("--version",)),
            ToolSpec("objdump", ("objdump",), core=True, version_args=("--version",)),
            ToolSpec("readelf", ("readelf",), core=True, version_args=("--version",)),
            ToolSpec("strings", ("strings",), core=True, version_args=("--version",)),
            ToolSpec("patchelf", ("patchelf",), core=True, version_args=("--version",)),
            ToolSpec("strace", ("strace",), core=True, version_args=("-V",)),
            ToolSpec("ltrace", ("ltrace",), core=True, version_args=("-V",)),
            ToolSpec("bwrap", ("bwrap",), core=True, version_args=("--version",)),
            ToolSpec(
                "qemu-aarch64-static",
                ("qemu-aarch64-static", "qemu-aarch64"),
                core=True,
                version_args=("--version",),
            ),
            ToolSpec(
                "qemu-arm-static",
                ("qemu-arm-static", "qemu-arm"),
                core=True,
                version_args=("--version",),
            ),
            ToolSpec(
                "qemu-mips-static",
                ("qemu-mips-static", "qemu-mips"),
                core=True,
                version_args=("--version",),
            ),
            ToolSpec(
                "qemu-riscv64-static",
                ("qemu-riscv64-static", "qemu-riscv64"),
                core=True,
                version_args=("--version",),
            ),
            ToolSpec("upx", ("upx", "upx-ucl"), core=False, version_args=("--version",)),
            ToolSpec("nasm", ("nasm",), core=True, version_args=("-v",)),
            ToolSpec("john", ("john",), core=True, version_args=()),
        ),
    ),
    (
        "forensics_archive",
        (
            ToolSpec("file", ("file",), core=True, version_args=("--version",)),
            ToolSpec("binwalk", ("binwalk",), core=True, version_args=("--help",)),
            ToolSpec("foremost", ("foremost",), core=True, version_args=("-V",)),
            ToolSpec("exiftool", ("exiftool",), core=True, version_args=("-ver",)),
            ToolSpec("steghide", ("steghide",), core=True, version_args=("--version",)),
            ToolSpec("sqlite3", ("sqlite3",), core=True, version_args=("--version",)),
            ToolSpec("unzip", ("unzip",), core=True, version_args=("-v",)),
            ToolSpec("7z", ("7z", "7zz"), core=True, version_args=()),
            ToolSpec("zstd", ("zstd",), core=True, version_args=("--version",)),
            ToolSpec("fcrackzip", ("fcrackzip",), core=False, version_args=("--version",)),
            ToolSpec("pngcheck", ("pngcheck",), core=False, version_args=()),
            ToolSpec("pdftotext", ("pdftotext",), core=True, version_args=("-v",)),
            ToolSpec("qpdf", ("qpdf",), core=False, version_args=("--version",)),
            ToolSpec("tesseract", ("tesseract",), core=True, version_args=("--version",)),
            ToolSpec("zbarimg", ("zbarimg",), core=True, version_args=("--version",)),
            ToolSpec("qrencode", ("qrencode",), core=True, version_args=("--version",)),
            ToolSpec("xxd", ("xxd",), core=True, version_args=("-v",)),
        ),
    ),
    (
        "browser",
        (
            ToolSpec(
                "chromium",
                ("chromium", "chromium-browser"),
                core=False,
                version_args=("--version",),
            ),
        ),
    ),
)


def _is_executable_file(path: str) -> bool:
    return bool(path) and os.path.isfile(path) and os.access(path, os.X_OK)


def _resolve_tool_path(
    spec: ToolSpec,
    search_path: Optional[str],
    env: Mapping[str, str],
) -> Optional[str]:
    if spec.name == "chromium":
        configured = str(env.get("PWNTERM_CHROME_PATH", "") or "").strip()
        if configured:
            return configured if _is_executable_file(configured) else None
    for candidate in spec.candidates:
        found = shutil.which(candidate, path=search_path)
        if found and _is_executable_file(found):
            return found
    return None


def _probe_tool_version(
    binary_path: str,
    version_args: Sequence[str],
    timeout: float,
    env: Mapping[str, str],
) -> Optional[str]:
    if not version_args or timeout <= 0:
        return None
    sub_env = dict(env)
    sub_env.setdefault("LC_ALL", "C.UTF-8")
    sub_env.setdefault("LANG", "C.UTF-8")
    try:
        proc = subprocess.run(
            [binary_path, *version_args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            env=sub_env,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    combined = "\n".join(part for part in (proc.stdout, proc.stderr) if part)
    for raw_line in combined.splitlines():
        line = raw_line.strip()
        if line:
            return line[:160]
    return None


def probe_tools(
    *,
    search_path: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    check_versions: bool = True,
    version_timeout: float = DEFAULT_VERSION_TIMEOUT,
) -> Dict[str, Dict[str, Dict[str, Any]]]:
    """Probe CLI tools across all configured categories."""

    effective_env: Mapping[str, str] = os.environ if env is None else env
    effective_path = effective_env.get("PATH", "") if search_path is None else search_path

    resolved_specs: List[Tuple[str, ToolSpec, Optional[str]]] = []
    for category, specs in TOOL_CATEGORIES:
        for spec in specs:
            resolved = _resolve_tool_path(spec, effective_path, effective_env)
            resolved_specs.append((category, spec, resolved))

    versions: Dict[Tuple[str, str], Optional[str]] = {}
    if check_versions:
        to_probe = [
            (category, spec, resolved)
            for category, spec, resolved in resolved_specs
            if resolved is not None and spec.version_args
        ]
        if to_probe:
            max_workers = min(8, len(to_probe))
            with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
                future_map = {
                    pool.submit(
                        _probe_tool_version,
                        resolved,
                        spec.version_args,
                        version_timeout,
                        effective_env,
                    ): (category, spec.name)
                    for category, spec, resolved in to_probe
                    if resolved is not None
                }
                for future, key in future_map.items():
                    versions[key] = future.result()

    out: Dict[str, Dict[str, Dict[str, Any]]] = {
        category: {} for category, _specs in TOOL_CATEGORIES
    }
    for category, spec, resolved in resolved_specs:
        out[category][spec.name] = {
            "available": resolved is not None,
            "path": resolved,
            "version": versions.get((category, spec.name)),
        }
    return out


def _extract_module_version(mod: Any) -> Optional[str]:
    raw = getattr(mod, "__version__", None)
    if isinstance(raw, str) and raw.strip():
        return raw.strip()[:80]
    for attr in ("get_version_string", "version"):
        fn = getattr(mod, attr, None)
        if callable(fn):
            try:
                val = fn()
            except Exception:
                continue
            if isinstance(val, str) and val.strip():
                return val.strip()[:80]
    return None


def probe_python_libs(
    lib_names: Sequence[str] = PYTHON_LIBS,
    *,
    importer: Optional[Callable[[str], Any]] = None,
) -> Dict[str, Dict[str, Any]]:
    """Probe Python library imports without polluting stdout or terminal state."""

    # Prevent pwntools from initializing curses or checking online updates.
    os.environ.setdefault("PWNLIB_NOTERM", "1")
    import_fn = importlib.import_module if importer is None else importer
    results: Dict[str, Dict[str, Any]] = {}
    for name in lib_names:
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(
                io.StringIO()
            ):
                mod = import_fn(name)
            results[name] = {
                "available": True,
                "version": _extract_module_version(mod),
            }
        except Exception:
            results[name] = {
                "available": False,
                "version": None,
            }
    return results


def _count_nonempty_lines(path: Path) -> int:
    count = 0
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if line.strip():
                count += 1
    return count


def probe_wordlists(
    wordlist_dir: str | os.PathLike[str] = DEFAULT_WORDLIST_DIR,
    *,
    expected_files: Iterable[str] = EXPECTED_WORDLISTS,
) -> Dict[str, Dict[str, Any]]:
    """Check presence and line counts of micro reference wordlists."""

    base = Path(wordlist_dir)
    names = set(expected_files)
    if base.is_dir():
        for entry in sorted(base.iterdir(), key=lambda p: p.name):
            if entry.is_file() and not entry.name.startswith("."):
                names.add(entry.name)

    results: Dict[str, Dict[str, Any]] = {}
    for name in sorted(names):
        fpath = base / name
        if fpath.is_file():
            try:
                lines = _count_nonempty_lines(fpath)
                available = lines > 0
            except OSError:
                lines = 0
                available = False
        else:
            lines = 0
            available = False
        results[name] = {
            "available": available,
            "lines": lines,
            "path": str(fpath),
        }
    return results


def probe_capabilities(
    *,
    wordlist_dir: str | os.PathLike[str] = DEFAULT_WORDLIST_DIR,
    search_path: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    check_versions: bool = True,
    version_timeout: float = DEFAULT_VERSION_TIMEOUT,
    importer: Optional[Callable[[str], Any]] = None,
) -> Dict[str, Any]:
    """Build the full deterministic capability report dictionary."""

    tools = probe_tools(
        search_path=search_path,
        env=env,
        check_versions=check_versions,
        version_timeout=version_timeout,
    )
    python_libs = probe_python_libs(importer=importer)
    wordlists = probe_wordlists(wordlist_dir=wordlist_dir)
    browser_available = bool(
        tools.get("browser", {}).get("chromium", {}).get("available", False)
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "browser_available": browser_available,
        "tools": tools,
        "python_libs": python_libs,
        "wordlists": wordlists,
    }


def verify_core_capabilities(report: Mapping[str, Any]) -> List[str]:
    """Return a sorted list of missing required core tools, libs, or wordlists."""

    missing: List[str] = []
    tools = report.get("tools", {})
    for category, specs in TOOL_CATEGORIES:
        cat_entries = tools.get(category, {}) if isinstance(tools, Mapping) else {}
        for spec in specs:
            if not spec.core:
                continue
            entry = cat_entries.get(spec.name, {}) if isinstance(cat_entries, Mapping) else {}
            if not entry.get("available"):
                missing.append(f"tool:{category}/{spec.name}")

    py_libs = report.get("python_libs", {})
    for lib_name in PYTHON_LIBS:
        entry = py_libs.get(lib_name, {}) if isinstance(py_libs, Mapping) else {}
        if not entry.get("available"):
            missing.append(f"python_lib:{lib_name}")

    wordlists = report.get("wordlists", {})
    for wl_name in EXPECTED_WORDLISTS:
        entry = wordlists.get(wl_name, {}) if isinstance(wordlists, Mapping) else {}
        if not entry.get("available") or int(entry.get("lines", 0) or 0) <= 0:
            missing.append(f"wordlist:{wl_name}")

    return sorted(missing)


def serialize_capabilities(report: Mapping[str, Any]) -> str:
    """Serialize capability report as deterministic UTF-8 JSON."""

    return json.dumps(report, indent=2, sort_keys=True) + "\n"


def atomic_write_json(target_path: str | os.PathLike[str], report: Mapping[str, Any]) -> None:
    """Atomically write the deterministic JSON capability report to ``target_path``."""

    target = Path(target_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = serialize_capabilities(report)
    tmp_name: Optional[str] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(target.parent),
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp:
            tmp_name = tmp.name
            tmp.write(payload)
            tmp.flush()
            os.fsync(tmp.fileno())
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, target)
        tmp_name = None
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Probe container CLI tools, Python libraries, and micro wordlists."
    )
    parser.add_argument(
        "--wordlist-dir",
        default=DEFAULT_WORDLIST_DIR,
        help=f"Directory containing ctf-micro wordlists (default: {DEFAULT_WORDLIST_DIR})",
    )
    parser.add_argument(
        "--write",
        metavar="PATH",
        default=None,
        help="Atomically write the JSON report to PATH.",
    )
    parser.add_argument(
        "--verify-core",
        action="store_true",
        help="Exit non-zero if any required core tool, Python library, or wordlist is missing.",
    )
    parser.add_argument(
        "--no-version-check",
        action="store_true",
        help="Skip invoking --version on discovered CLI binaries.",
    )
    parser.add_argument(
        "--version-timeout",
        type=float,
        default=DEFAULT_VERSION_TIMEOUT,
        help=f"Per-tool version probe timeout in seconds (default: {DEFAULT_VERSION_TIMEOUT}).",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    report = probe_capabilities(
        wordlist_dir=args.wordlist_dir,
        check_versions=not args.no_version_check,
        version_timeout=max(0.05, float(args.version_timeout)),
    )
    if args.write:
        atomic_write_json(args.write, report)
    sys.stdout.write(serialize_capabilities(report))
    sys.stdout.flush()

    if args.verify_core:
        missing = verify_core_capabilities(report)
        if missing:
            sys.stderr.write(
                "capabilities.py: missing required core capabilities: "
                + ", ".join(missing)
                + "\n"
            )
            sys.stderr.flush()
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
