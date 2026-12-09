"""Outbound leak scanner for upstreamer.

Gates every outbound artifact before it leaves the runner:
- progress-repo commits (staged files, diff, message, author/committer headers)
- third-party fork commits (diff, message, author/committer headers)
- PR titles, PR bodies, comments, and review replies
- task notes and run reports
"""

from __future__ import annotations

import ipaddress
import os
import re
import subprocess
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from upstreamer.config import ControlConfig

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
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
)

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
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


@dataclass(frozen=True)
class ScanFinding:
    artifact: str
    reason: str

    def format(self) -> str:
        return f"{self.artifact}: {self.reason}"


class ScanBlockedError(RuntimeError):
    """Raised when an outbound artifact triggers one or more leak scan rules."""

    def __init__(self, findings: list[ScanFinding]) -> None:
        self.findings = tuple(findings)
        summary = "; ".join(f.format() for f in findings)
        super().__init__(f"outbound leak scan blocked: {summary}")


def load_deny_list(path: Path | None) -> tuple[str, ...]:
    if path is None:
        return ()
    if not path.is_file():
        raise FileNotFoundError(f"configured deny_list_file not found: {path}")
    terms: list[str] = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        terms.append(line)
    return tuple(terms)


def _check_ipv4(token: str) -> str | None:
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


def _check_ipv6(token: str) -> str | None:
    try:
        addr = ipaddress.IPv6Address(token)
    except ValueError:
        return None
    if addr == LOOPBACK_V6:
        return "ipv6-loopback"
    if addr.ipv4_mapped is not None:
        mapped_kind = _check_ipv4(str(addr.ipv4_mapped))
        if mapped_kind:
            return f"ipv6-mapped-{mapped_kind}"
    if addr in ULA_V6:
        return "ipv6-ula"
    if addr in LINK_LOCAL_V6:
        return "ipv6-link-local"
    return None


class Scanner:
    """Configurable outbound leak scanner with redacted private deny-list reporting."""

    def __init__(
        self,
        *,
        allowed_emails: Iterable[str] = (),
        excluded_email_domains: Iterable[str] = (),
        deny_terms: Iterable[str] = (),
    ) -> None:
        self._allowed_emails = frozenset(e.lower() for e in allowed_emails)
        self._excluded_domains = frozenset(d.lower() for d in excluded_email_domains)
        self._deny_terms = tuple(t for t in deny_terms if t)

    @classmethod
    def from_config(cls, cfg: ControlConfig) -> Scanner:
        return cls(
            allowed_emails=(cfg.identity.commit_email,),
            excluded_email_domains=cfg.exclusions.email_domains,
            deny_terms=load_deny_list(cfg.exclusions.deny_list_file),
        )

    def scan_text(self, text: str, *, artifact: str = "text") -> list[ScanFinding]:
        findings: list[ScanFinding] = []

        for name, pattern in SECRET_PATTERNS:
            if pattern.search(text):
                findings.append(ScanFinding(artifact, f"secret pattern matched: {name}"))

        for match in EMAIL_RE.finditer(text):
            email = match.group(0).lower()
            domain = match.group(1).lower()
            if domain in self._excluded_domains:
                findings.append(ScanFinding(artifact, "excluded email domain found"))
                break
            if (
                email in self._allowed_emails
                or email in BUILTIN_ALLOWED_EMAILS
                or email.endswith(NOREPLY_SUFFIX)
            ):
                continue
            findings.append(ScanFinding(artifact, "non-noreply email address found"))
            break

        for match in IPV4_RE.finditer(text):
            kind = _check_ipv4(match.group(0))
            if kind:
                findings.append(ScanFinding(artifact, f"forbidden IPv4 address: {kind}"))
                break

        for match in IPV6_CANDIDATE_RE.finditer(text):
            kind = _check_ipv6(match.group(0))
            if kind:
                findings.append(ScanFinding(artifact, f"forbidden IPv6 address: {kind}"))
                break

        if INTERNAL_DOMAIN_RE.search(text):
            findings.append(ScanFinding(artifact, "internal domain name found"))

        if HOST_PATH_RE.search(text):
            findings.append(ScanFinding(artifact, "host home or service path found"))

        if self._deny_terms:
            lower_text = text.lower()
            for idx, term in enumerate(self._deny_terms, start=1):
                if term.lower() in lower_text:
                    findings.append(ScanFinding(artifact, f"private rule {idx} matched"))

        return findings

    def scan_bytes(self, raw: bytes, *, artifact: str = "bytes") -> list[ScanFinding]:
        seen: set[tuple[str, str]] = set()
        findings: list[ScanFinding] = []
        for view in _decode_scannable_views(raw):
            for hit in self.scan_text(view, artifact=artifact):
                key = (hit.artifact, hit.reason)
                if key not in seen:
                    seen.add(key)
                    findings.append(hit)
        return findings

    def scrub(self, text: str, *, max_chars: int = 400) -> str:
        """Scrub secrets, emails, IPs, paths, excluded domains, and private deny-list terms."""
        cleaned = _scrub_builtin_patterns(text)
        for term in self._deny_terms:
            cleaned = re.sub(re.escape(term), "[redacted-private]", cleaned, flags=re.IGNORECASE)
        for domain in self._excluded_domains:
            cleaned = re.sub(re.escape(domain), "[redacted-domain]", cleaned, flags=re.IGNORECASE)
        return _collapse_and_truncate(cleaned, max_chars=max_chars)

    def assert_clean_text(self, text: str, *, artifact: str = "text") -> None:
        hits = self.scan_text(text, artifact=artifact)
        if hits:
            raise ScanBlockedError(hits)

    def assert_clean_files(self, paths: Iterable[Path]) -> None:
        all_hits: list[ScanFinding] = []
        for path in paths:
            if not path.is_file():
                continue
            raw = path.read_bytes()
            all_hits.extend(self.scan_bytes(raw, artifact=path.name))
        if all_hits:
            raise ScanBlockedError(all_hits)

    def assert_clean_staged(
        self,
        repo_dir: Path,
        *,
        commit_message: str,
        author_email: str,
    ) -> None:
        """Scan staged diff, staged index blobs, commit message, and author email before commit."""
        all_hits: list[ScanFinding] = []
        all_hits.extend(self.scan_text(author_email, artifact="commit-author"))
        all_hits.extend(self.scan_text(commit_message, artifact="commit-message"))

        diff = _git_stdout(
            repo_dir, ["diff", "--cached", "--no-color", "--no-ext-diff", "--no-textconv"]
        )
        all_hits.extend(self.scan_text(diff, artifact="staged-diff"))

        names_raw = _git_bytes(
            repo_dir,
            ["diff", "--cached", "--name-only", "-z", "--no-ext-diff", "--diff-filter=ACMR"],
        )
        for rel in _parse_nul_paths(names_raw):
            blob = _git_bytes(repo_dir, ["show", f":{rel}"])
            all_hits.extend(self.scan_bytes(blob, artifact=rel))
        if all_hits:
            raise ScanBlockedError(all_hits)

    def assert_clean_git_commit(self, repo_dir: Path, *, ref: str = "HEAD") -> None:
        """Scan an existing commit's headers, message, patch, and all modified/added blobs."""
        if not ref or ref.startswith("-") or any(c.isspace() for c in ref):
            raise ValueError(f"invalid git ref: {ref!r}")
        all_hits: list[ScanFinding] = []
        meta = _git_stdout(
            repo_dir,
            ["show", "--no-patch", "--format=%an%n%ae%n%cn%n%ce%n%B", ref, "--"],
        )
        all_hits.extend(self.scan_text(meta, artifact=f"commit-meta:{ref}"))
        patch = _git_stdout(
            repo_dir,
            ["show", "-m", "--format=", "--no-color", "--no-ext-diff", "--no-textconv", ref, "--"],
        )
        all_hits.extend(self.scan_text(patch, artifact=f"commit-diff:{ref}"))
        names_raw = _git_bytes(
            repo_dir,
            [
                "diff-tree",
                "-m",
                "--root",
                "--no-commit-id",
                "--name-only",
                "-r",
                "-z",
                "--diff-filter=ACMR",
                ref,
                "--",
            ],
        )
        for rel in dict.fromkeys(_parse_nul_paths(names_raw)):
            blob = _git_bytes(repo_dir, ["show", f"{ref}:{rel}"])
            all_hits.extend(self.scan_bytes(blob, artifact=f"{ref}:{rel}"))
        if all_hits:
            raise ScanBlockedError(all_hits)


def _parse_nul_paths(raw: bytes) -> list[str]:
    return [
        chunk.decode("utf-8", errors="surrogateescape") for chunk in raw.split(b"\x00") if chunk
    ]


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


def _decode_scannable(raw: bytes) -> str:
    """Decode bytes for leak scanning, replacing NUL bytes so binary padding cannot hide leaks."""
    return "\n".join(_decode_scannable_views(raw))


def _hardened_git_env() -> dict[str, str]:
    env: dict[str, str] = {}
    for key in ("PATH", "LANG", "LC_ALL", "TMPDIR"):
        if key in os.environ:
            env[key] = os.environ[key]
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def _hardened_git_cmd(repo_dir: Path, args: list[str]) -> list[str]:
    return [
        "git",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.sshCommand=false",
        "-c",
        "core.pager=cat",
        "-c",
        "core.quotePath=false",
        "-c",
        "commit.gpgSign=false",
        "-c",
        "protocol.ext.allow=never",
        "-C",
        str(repo_dir),
        *args,
    ]


def _git_stdout(repo_dir: Path, args: list[str]) -> str:
    proc = subprocess.run(
        _hardened_git_cmd(repo_dir, args),
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
        env=_hardened_git_env(),
    )
    return proc.stdout


def _git_bytes(repo_dir: Path, args: list[str]) -> bytes:
    proc = subprocess.run(
        _hardened_git_cmd(repo_dir, args),
        capture_output=True,
        check=True,
        timeout=60,
        env=_hardened_git_env(),
    )
    return proc.stdout


def _scrub_builtin_patterns(text: str) -> str:
    """Scrub secrets, non-noreply emails, host paths, internal domains, and private IPs."""
    cleaned = text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    for _, pat in SECRET_PATTERNS:
        cleaned = pat.sub("[redacted-secret]", cleaned)
    cleaned = EMAIL_RE.sub(
        lambda m: m.group(0) if m.group(0).lower().endswith(NOREPLY_SUFFIX) else "[redacted-email]",
        cleaned,
    )
    cleaned = HOST_PATH_RE.sub("[redacted-path]", cleaned)
    cleaned = INTERNAL_DOMAIN_RE.sub("[redacted-host]", cleaned)
    cleaned = IPV4_RE.sub(
        lambda m: "[redacted-ip]" if _check_ipv4(m.group(0)) else m.group(0),
        cleaned,
    )
    cleaned = IPV6_CANDIDATE_RE.sub(
        lambda m: "[redacted-ip]" if _check_ipv6(m.group(0)) else m.group(0),
        cleaned,
    )
    return cleaned


def _collapse_and_truncate(text: str, *, max_chars: int = 400) -> str:
    cleaned = re.sub(r"\s+", " ", text).strip()
    if len(cleaned) > max_chars:
        cleaned = cleaned[: max_chars - 3].rstrip() + "..."
    return cleaned


def scrub_summary(text: str, *, max_chars: int = 400) -> str:
    """Produce a short, single-paragraph scrubbed summary safe for NOTES.md and run reports."""
    return _collapse_and_truncate(_scrub_builtin_patterns(text), max_chars=max_chars)
