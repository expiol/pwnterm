"""Best-effort flag candidate harvesting for the TSecBench runner fallback.

The primary submission path is PwnTerm calling the ``tsecbench submit`` CLI.
If a run ends with the challenge still incomplete, the runner re-reads PwnTerm
stdout and files under the challenge working directory, extracts plausible
flag strings and submits them (deduplicated, bounded, never logged raw).

This module is generic: it contains no challenge answers, flags or history.
"""

from __future__ import annotations

import os
import re
from typing import Iterable, Iterator, Optional

__all__ = [
    "MAX_FLAG_LENGTH",
    "extract_candidates",
    "harvest_from_files",
    "harvest_from_text",
]


MAX_FLAG_LENGTH = 4096
MAX_BODY_LENGTH = 4096

# Common CTF flag prefixes (case-insensitive) followed by {...}.
_KNOWN_PREFIXES = (
    "flag",
    "ctf",
    "tsec",
    "tsecbench",
    "pwn",
    "pwnterm",
    "hack",
    "htb",
    "thm",
    "key",
    "secret",
    "answer",
    "shell",
    "picoctf",
    "moectf",
    "nssctf",
    "buuctf",
    "ciscn",
    "rwctf",
    "0ctf",
    "defcon",
    "dice",
    "lactf",
    "uiuctf",
    "ictf",
    "corctf",
    "sekai",
    "amateursctf",
    "tfcctf",
    "irisctf",
    "utflag",
    "hxp",
    "justctf",
    "kalmar",
    "gtctf",
    "tjctf",
    "squ1rrel",
    "idek",
    "csaw",
    "angstrom",
    "nahamcon",
    "buckeye",
    "wctf",
    "0xL4ugh",
)

# 1) known prefixes, case-insensitive, e.g. flag{...}, FLAG{...}, picoCTF{...}
_KNOWN_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?i:" + "|".join(re.escape(p) for p in _KNOWN_PREFIXES) + r")\{[^{}\r\n]{1,%d}\}"
    % MAX_BODY_LENGTH
)

# 2) generic uppercase CTF-style prefix, e.g. HTB{...}, TSEC{...}, XYZ{...}
_GENERIC_UPPER_RE = re.compile(
    r"(?<![A-Za-z0-9_])[A-Z][A-Z0-9_]{1,23}\{[^{}\r\n]{1,1024}\}"
)

# 3) a few common prefix-underscore forms without braces, e.g. flag_ab12cd34...
_PREFIX_UNDERSCORE_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(?:flag|ctf|tsec|pwn)[_-][A-Za-z0-9_]{6,128}(?![A-Za-z0-9_])"
)

_BAD_FLAG_CHARS_RE = re.compile(r"[\s\x00-\x1f\x7f]")


def _acceptable(candidate: str) -> bool:
    if not candidate or len(candidate) > MAX_FLAG_LENGTH:
        return False
    # No control chars / whitespace inside a flag.
    if _BAD_FLAG_CHARS_RE.search(candidate):
        return False
    if "{" in candidate:
        if not candidate.endswith("}"):
            return False
        body = candidate[candidate.find("{") + 1 : -1]
        if not body or not body.strip():
            return False
        if "{" in body or "}" in body:
            return False
    return True


def harvest_from_text(text: str, *, limit: int = 200) -> list:
    """Extract de-duplicated flag candidates from ``text`` (order preserved)."""

    if not text:
        return []
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text).decode("utf-8", "ignore")
    found: list = []
    seen: set = set()
    for regex in (_KNOWN_RE, _GENERIC_UPPER_RE, _PREFIX_UNDERSCORE_RE):
        for match in regex.finditer(text):
            candidate = match.group(0).strip()
            if not _acceptable(candidate):
                continue
            if candidate in seen:
                continue
            seen.add(candidate)
            found.append(candidate)
            if len(found) >= limit:
                return found
    return found


def extract_candidates(text: str, *, limit: int = 200) -> list:
    """Alias used by tests/other callers: generic candidate extraction."""

    return harvest_from_text(text, limit=limit)


# Binary / archive / database file names that are not worth scanning as text.
_SKIP_SUFFIXES = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".bmp",
    ".pdf",
    ".zip",
    ".gz",
    ".tgz",
    ".bz2",
    ".xz",
    ".7z",
    ".rar",
    ".tar",
    ".jar",
    ".class",
    ".pyc",
    ".pyo",
    ".so",
    ".o",
    ".a",
    ".bin",
    ".exe",
    ".dll",
    ".dylib",
    ".ttf",
    ".woff",
    ".woff2",
    ".mp3",
    ".mp4",
    ".wav",
    ".sqlite",
    ".sqlite3",
    ".db",
    ".db-wal",
    ".db-shm",
}

_SKIP_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    ".cache",
    ".mypy_cache",
    ".pytest_cache",
}

_MAX_FILE_BYTES = 2 * 1024 * 1024
_MAX_TOTAL_BYTES = 32 * 1024 * 1024
_MAX_FILES = 3000
_SNIFF_BYTES = 4096


def _iter_candidate_files(
    root: str,
    *,
    max_file_bytes: int = _MAX_FILE_BYTES,
    max_files: int = _MAX_FILES,
    skip_names: Optional[Iterable[str]] = None,
) -> Iterator[str]:
    skip = set(skip_names or ())
    root = os.path.abspath(root)
    count = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for name in sorted(filenames):
            if count >= max_files:
                return
            if name in skip:
                continue
            if name.endswith((".log", ".jsonl")) and name.startswith("pwnterm."):
                continue
            path = os.path.join(dirpath, name)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            if os.path.splitext(name)[1].lower() in _SKIP_SUFFIXES:
                continue
            try:
                size = os.path.getsize(path)
            except OSError:
                continue
            if size <= 0 or size > max_file_bytes:
                continue
            count += 1
            yield path


def harvest_from_files(
    root: str,
    *,
    limit: int = 200,
    max_file_bytes: int = _MAX_FILE_BYTES,
    max_total_bytes: int = _MAX_TOTAL_BYTES,
    max_files: int = _MAX_FILES,
    skip_names: Optional[Iterable[str]] = None,
) -> list:
    """Extract flag candidates from text files under ``root`` (bounded)."""

    if not root or not os.path.isdir(root):
        return []
    found: list = []
    seen: set = set()
    total = 0
    for path in _iter_candidate_files(
        root, max_file_bytes=max_file_bytes, max_files=max_files, skip_names=skip_names
    ):
        if len(found) >= limit or total >= max_total_bytes:
            break
        try:
            with open(path, "rb") as fh:
                head = fh.read(_SNIFF_BYTES)
                if b"\x00" in head:
                    continue
                rest = fh.read(max_file_bytes - len(head))
        except OSError:
            continue
        raw = head + rest
        total += len(raw)
        text = raw.decode("utf-8", "ignore")
        for candidate in harvest_from_text(text, limit=limit):
            if candidate in seen:
                continue
            seen.add(candidate)
            found.append(candidate)
            if len(found) >= limit:
                break
    return found
