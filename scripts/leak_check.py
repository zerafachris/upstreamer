#!/usr/bin/env python3
"""Generic leak scanner for CI, pre-commit, and pre-push hooks.

Checks files for:
- tokens and private keys
- email addresses other than GitHub noreply addresses
- RFC 1918, CGNAT, loopback, IPv6 ULA, and IPv6 link-local addresses
- internal DNS suffixes (local, internal, lan, home-arpa)
- host home and service directory paths
- optional local private deny-list file (reported redacted as "private rule N matched")
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import re
import sys
from pathlib import Path

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("github-pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github-fine-grained-pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("openai-key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private-key-header", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("age-secret-key", re.compile(r"\bAGE-SECRET-KEY-1[A-Z0-9]{58}\b")),
    ("gitlab-pat", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("npm-token", re.compile(r"\bnpm_[A-Za-z0-9]{36,}\b")),
    ("pypi-token", re.compile(r"\bpypi-[A-Za-z0-9_-]{32,}\b")),
    ("hf-token", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")),
    ("url-credentials", re.compile(r"https?://[^\s/@:]+:[^\s/@]+@[^\s/]+")),
    ("bearer-secret", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._+/=-]{20,}(?=$|\s|[\"';,)])")),
]

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
NOREPLY_SUFFIX = "@users.noreply.github.com"
BUILTIN_ALLOWED_EMAILS = frozenset({"git@github.com"})

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9:])"
    r"(?:(?:f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):[0-9a-f:.]+"
    r"|" + ":" + r":ffff:[0-9a-f:.]+"
    r"|(?:0{1,4}:){5}ffff:[0-9a-f:.]+"
    r"|(?:0{0,4}:){1,7}" + ":" + r"0{0,3}1"
    r"|" + ":" + r":0{0,3}1"
    r"|(?:0{1,4}:){7}0{0,3}1)"
    r"(?![A-Za-z0-9:.])",
    re.IGNORECASE,
)
INTERNAL_DOMAIN_RE = re.compile(
    r"\b[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.(?:local|internal|lan|home\.arpa)\b",
    re.IGNORECASE,
)
HOST_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])(?:/"
    + r"home/[A-Za-z0-9_.-]+|/"
    + r"srv/[A-Za-z0-9_.-]+|/"
    + r"Users/[A-Za-z0-9_.-]+|/"
    + r"root/[A-Za-z0-9_.-]+|/"
    + r"etc/upstreamer/|/"
    + r"var/lib/upstreamer/)"
)

CGNAT_NET = ipaddress.IPv4Network((0x64400000, 10))
LINK_LOCAL_V4 = ipaddress.IPv4Network((0xA9FE0000, 16))
RFC1918_NETS = (
    ipaddress.IPv4Network((0x0A000000, 8)),
    ipaddress.IPv4Network((0xAC100000, 12)),
    ipaddress.IPv4Network((0xC0A80000, 16)),
)
LOOPBACK_V4 = ipaddress.IPv4Network((0x7F000000, 8))
ULA_V6 = ipaddress.IPv6Network((0xFC00 << 112, 7))
LINK_LOCAL_V6 = ipaddress.IPv6Network((0xFE80 << 112, 10))
LOOPBACK_V6 = ipaddress.IPv6Address(1)

SKIP_DIRS = {".git", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache", "dist", "build"}
MAX_SCAN_BYTES = 10 * 1024 * 1024
CHUNK_OVERLAP_BYTES = 4096


def load_deny_list(path: Path | None) -> list[str]:
    if path is None:
        return []
    if not path.is_file():
        raise FileNotFoundError(f"configured deny list file not found: {path}")
    terms: list[str] = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        terms.append(line)
    return terms


def _is_forbidden_ipv4(token: str) -> str | None:
    try:
        addr = ipaddress.IPv4Address(token)
    except ValueError:
        return None
    if addr in LOOPBACK_V4:
        return "loopback-ip"
    if addr in LINK_LOCAL_V4:
        return "link-local-ip"
    if addr in CGNAT_NET:
        return "cgnat-ip"
    if any(addr in net for net in RFC1918_NETS):
        return "rfc1918-ip"
    return None


def _is_forbidden_ipv6(token: str) -> str | None:
    try:
        addr = ipaddress.IPv6Address(token)
    except ValueError:
        return None
    if addr == LOOPBACK_V6:
        return "ipv6-loopback"
    if addr.ipv4_mapped is not None:
        mapped_kind = _is_forbidden_ipv4(str(addr.ipv4_mapped))
        if mapped_kind:
            return f"ipv6-mapped-{mapped_kind}"
    if addr in ULA_V6:
        return "ipv6-ula"
    if addr in LINK_LOCAL_V6:
        return "ipv6-link-local"
    return None


def _decode_scannable_views(raw: bytes) -> tuple[str, ...]:
    """Decode bytes across UTF-8, NUL-spaced/stripped, and UTF-16LE/BE views."""
    if b"\x00" not in raw:
        return (raw.decode("utf-8", errors="replace"),)
    views: list[str] = []
    for candidate in (
        raw.replace(b"\x00", b" ").decode("utf-8", errors="replace"),
        raw.replace(b"\x00", b"").decode("utf-8", errors="replace"),
    ):
        if candidate and candidate not in views:
            views.append(candidate)
    if len(raw) >= 2:
        even = raw[: len(raw) - (len(raw) % 2)]
        for enc in ("utf-16-le", "utf-16-be"):
            try:
                decoded = even.decode(enc, errors="replace").lstrip("\ufeff")
            except UnicodeError:
                continue
            if decoded and decoded not in views:
                views.append(decoded)
    return tuple(views)


def scan_bytes(
    raw: bytes,
    *,
    allowed_emails: set[str] | None = None,
    deny_terms: list[str] | None = None,
) -> list[str]:
    """Scan raw bytes across UTF-8, NUL-normalized, and UTF-16 views."""
    seen: set[str] = set()
    findings: list[str] = []
    for view in _decode_scannable_views(raw):
        for hit in scan_text(view, allowed_emails=allowed_emails, deny_terms=deny_terms):
            if hit not in seen:
                seen.add(hit)
                findings.append(hit)
    return findings


def scan_text(
    text: str,
    *,
    allowed_emails: set[str] | None = None,
    deny_terms: list[str] | None = None,
) -> list[str]:
    """Return finding descriptions for leaked data in text. Never prints private deny terms."""
    findings: list[str] = []
    allowed = {e.lower() for e in (allowed_emails or set())}

    for name, pattern in SECRET_PATTERNS:
        if pattern.search(text):
            findings.append(f"secret pattern matched: {name}")

    for match in EMAIL_RE.finditer(text):
        email = match.group(0).lower()
        if email in allowed or email in BUILTIN_ALLOWED_EMAILS or email.endswith(NOREPLY_SUFFIX):
            continue
        findings.append("non-noreply email address found")
        break

    for match in IPV4_RE.finditer(text):
        kind = _is_forbidden_ipv4(match.group(0))
        if kind:
            findings.append(f"forbidden IPv4 address: {kind}")
            break

    for match in IPV6_CANDIDATE_RE.finditer(text):
        kind = _is_forbidden_ipv6(match.group(0))
        if kind:
            findings.append(f"forbidden IPv6 address: {kind}")
            break

    if INTERNAL_DOMAIN_RE.search(text):
        findings.append("internal domain name found")

    if HOST_PATH_RE.search(text):
        findings.append("host home or service path found")

    if deny_terms:
        lower_text = text.lower()
        for idx, term in enumerate(deny_terms, start=1):
            if term.lower() in lower_text:
                findings.append(f"private rule {idx} matched")

    return findings


def iter_files(paths: list[Path]) -> list[Path]:
    result: list[Path] = []
    for p in paths:
        if p.is_file():
            result.append(p)
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if any(part in SKIP_DIRS for part in child.parts):
                    continue
                if child.is_file():
                    result.append(child)
    return result


def scan_file(
    file_path: Path,
    *,
    chunk_bytes: int = MAX_SCAN_BYTES,
    overlap_bytes: int = CHUNK_OVERLAP_BYTES,
    allowed_emails: set[str] | None = None,
    deny_terms: list[str] | None = None,
) -> list[str]:
    """Scan an entire file in overlapping bounded chunks so large files cannot bypass scanning."""
    effective_chunk = max(1, chunk_bytes)
    effective_overlap = (
        min(max(0, overlap_bytes), effective_chunk - 1) if effective_chunk > 1 else 0
    )
    seen: set[str] = set()
    findings: list[str] = []
    tail = b""
    with file_path.open("rb") as fh:
        while True:
            chunk = fh.read(effective_chunk)
            if not chunk:
                break
            window = tail + chunk
            for hit in scan_bytes(window, allowed_emails=allowed_emails, deny_terms=deny_terms):
                if hit not in seen:
                    seen.add(hit)
                    findings.append(hit)
            tail = window[-effective_overlap:] if effective_overlap > 0 else b""
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scan repository files for accidental leaks.")
    parser.add_argument("paths", nargs="*", default=["."], help="Files or directories to scan.")
    parser.add_argument(
        "--deny-list",
        type=Path,
        default=None,
        help="Optional local deny-list file (defaults to UPSTREAMER_DENY_LIST env var).",
    )
    args = parser.parse_args(argv)

    deny_path = args.deny_list
    if deny_path is None:
        env_path = os.environ.get("UPSTREAMER_DENY_LIST")
        if env_path:
            deny_path = Path(env_path)
    deny_terms = load_deny_list(deny_path)

    exit_code = 0
    for file_path in iter_files([Path(p) for p in args.paths]):
        try:
            hits = scan_file(file_path, deny_terms=deny_terms)
        except OSError as exc:
            print(f"error reading {file_path}: {exc}", file=sys.stderr)
            exit_code = 1
            continue
        if hits:
            exit_code = 1
            for hit in hits:
                print(f"{file_path}: {hit}", file=sys.stderr)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
