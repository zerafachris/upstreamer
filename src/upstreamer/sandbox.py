"""Rootless Podman sandbox runner, repo hygiene, dependency install, and pre-flight checks.

Security invariants:
- Nothing from a third-party repository runs on the host.
- Every container image must be pinned by @sha256: digest.
- Every container runs with:
    --rm --cap-drop=ALL --security-opt=no-new-privileges --pids-limit <n>
    --read-only --tmpfs /tmp:size=512m,nosuid,nodev --memory <m> --cpus <c>
    --userns=keep-id
- Agent containers mount ONLY the single validated repo scratch dir at /work and
  that agent's own config dir read-only, with host loopback blocked via
  --network=pasta:--no-map-gw.
- Test containers mount ONLY /work and run with --network=none.
- Dependency install runs in a separate container with no tokens, no agent config,
  and lifecycle scripts disabled; repos requiring network builds fail with
  NeedsNetworkBuildError so the caller records `needs-network-build`.
- Repo-local agent/editor configs are stripped before an agent starts.
- All git operations disable hooks (`core.hooksPath=/dev/null`) and fsmonitor.
"""

from __future__ import annotations

import errno
import json
import os
import re
import shutil
import stat
import subprocess
import tomllib
import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from upstreamer.config import AgentConfig, PreflightConfig, SandboxConfig
from upstreamer.validate import (
    ValidationError,
    validate_branch_name,
    validate_digest_image,
    validate_repo_slug,
    validate_scratch_subdir,
)

REPO_AGENT_CONFIG_PATHS: tuple[str, ...] = (
    ".claude",
    ".claude.json",
    ".mcp.json",
    ".mcp.yaml",
    ".mcp.yml",
    "opencode.json",
    "opencode.jsonc",
    ".opencode",
    ".cursor",
    ".cursorrules",
    ".vscode",
    ".codex",
    ".codex.json",
    ".gemini",
    ".windsurf",
    ".aider.conf.yml",
    ".clinerules",
    ".roorules",
    ".envrc",
    "CLAUDE.md",
    "CLAUDE" + ".local.md",
    "AGENTS.md",
    "GEMINI.md",
)

REPO_AGENT_CONFIG_NAMES: frozenset[str] = frozenset(REPO_AGENT_CONFIG_PATHS)
REPO_AGENT_CONFIG_NAMES_LOWER: frozenset[str] = frozenset(
    p.lower() for p in REPO_AGENT_CONFIG_PATHS
)
REPO_AGENT_CONFIG_RELPATHS: frozenset[str] = frozenset(
    {
        ".github/copilot-instructions.md",
        ".github/instructions",
        ".github/agents",
    }
)
REPO_AGENT_CONFIG_RELPATHS_LOWER: frozenset[str] = frozenset(
    p.lower() for p in REPO_AGENT_CONFIG_RELPATHS
)

MAX_REQUIREMENTS_FILE_BYTES = 256 * 1024
# Wall-clock budget for one shallow `git clone`. Large monorepos and fork branches fetched by name
# can take minutes on a slow link; a clone over budget fails its task, never the whole run.
CLONE_TIMEOUT_S = 300
MAX_LOCKFILE_BYTES = 4 * 1024 * 1024

_ALLOWED_CARGO_SOURCES = frozenset(
    {
        "registry+https://github.com/rust-lang/crates.io-index",
        "sparse+https://index.crates.io/",
    }
)
_ALLOWED_NPM_REGISTRY_PREFIX = "https://registry.npmjs.org/"
_SAFE_NPM_SPEC_RE = re.compile(r"^[~^><=0-9A-Za-z.*+ _|-]+$")
_NPM_FROM_PREFIX_RE = re.compile(r"^(?:@[A-Za-z0-9._-]+/[A-Za-z0-9._-]+|[A-Za-z0-9._-]+)@")
_UNSAFE_NPM_SPEC_TOKENS = ("://", ":", "/", "\\", "@", "`", "$", ";", "&")
_NPM_DEP_MAP_KEYS = (
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
)
_NPM_NESTED_MAP_KEYS = ("overrides", "resolutions")

_SAFE_PEP508_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
    r"(?:\[[A-Za-z0-9._,-]+\])?"
    r"(?:\s*\(?\s*(?:===|==|!=|<=|>=|~=|<|>)\s*[A-Za-z0-9.*+_!-]+"
    r"(?:\s*,\s*(?:===|==|!=|<=|>=|~=|<|>)\s*[A-Za-z0-9.*+_!-]+)*\s*\)?)?"
    r"(?:\s*;\s*[A-Za-z0-9_.\s'\"=!<>~(),+-]+)?$"
)
_UNSAFE_REQ_SUBSTRINGS = ("@", "://", "file:", "git+", "hg+", "svn+", "bzr+", "\\", "$", "`")

NETWORK_BUILD_ERROR_RE = re.compile(
    r"No matching distribution found|Could not find a version that satisfies|"
    r"only-binary|cannot build wheel|failed building wheel|postinstall|preinstall|"
    r"needs-network-build|network access is required during build",
    re.I,
)

CONTAINER_TMPFS_SPEC = "/tmp:size=512m,nosuid,nodev"  # noqa: S108 (container-private tmpfs)
CONTAINER_TMPFS_NOEXEC_SPEC = "/tmp:size=512m,nosuid,nodev,noexec"  # noqa: S108 (container-private tmpfs)
CONTAINER_DEPS_REL = ".upstreamer-deps"
CONTAINER_DEPS_MOUNT = "/opt/upstreamer-deps"
CONTAINER_CARGO_HOME = f"{CONTAINER_DEPS_MOUNT}/cargo"

SAFE_CONTAINER_ENV: tuple[tuple[str, str], ...] = (
    ("HOME", "/tmp"),  # noqa: S108 (container-private tmpfs)
    ("TMPDIR", "/tmp"),  # noqa: S108 (container-private tmpfs)
    ("XDG_CACHE_HOME", "/tmp/.cache"),  # noqa: S108 (container-private tmpfs)
    ("XDG_DATA_HOME", "/tmp/.local/share"),  # noqa: S108 (container-private tmpfs)
    ("PYTHONDONTWRITEBYTECODE", "1"),
    ("PIP_NO_CACHE_DIR", "1"),
)


class SandboxError(RuntimeError):
    """Raised when sandbox execution or setup fails."""


class NeedsNetworkBuildError(SandboxError):
    """Raised when dependency installation requires executing build scripts with network access."""


@dataclass(frozen=True)
class PreflightResult:
    ok: bool
    load1: float
    mem_available_mib: int
    reason: str | None = None


@dataclass(frozen=True)
class ExecResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False

    @property
    def combined_output(self) -> str:
        if self.stdout and self.stderr:
            return f"{self.stdout}\n{self.stderr}"
        return self.stdout or self.stderr


def _default_read_load1() -> float:
    return float(os.getloadavg()[0])


def _default_read_mem_available_mib() -> int:
    meminfo = Path("/proc/meminfo")
    if not meminfo.exists():
        raise SandboxError("/proc/meminfo not available for pre-flight memory check")
    for line in meminfo.read_text(encoding="utf-8").splitlines():
        if line.startswith("MemAvailable:"):
            parts = line.split()
            if len(parts) >= 2:
                return int(parts[1]) // 1024
    raise SandboxError("MemAvailable entry missing from /proc/meminfo")


def check_preflight(
    preflight: PreflightConfig,
    *,
    read_load1: Callable[[], float] | None = None,
    read_mem_available_mib: Callable[[], int] | None = None,
) -> PreflightResult:
    """Check host 1-minute load average and available RAM before starting a run."""
    load1 = (read_load1 or _default_read_load1)()
    mem_mib = (read_mem_available_mib or _default_read_mem_available_mib)()

    if load1 > preflight.max_load1:
        return PreflightResult(
            ok=False,
            load1=load1,
            mem_available_mib=mem_mib,
            reason=f"load1 {load1:.2f} exceeds max_load1 {preflight.max_load1}",
        )
    if mem_mib < preflight.min_mem_available_mib:
        return PreflightResult(
            ok=False,
            load1=load1,
            mem_available_mib=mem_mib,
            reason=(
                f"MemAvailable {mem_mib} MiB below min_mem_available_mib "
                f"{preflight.min_mem_available_mib} MiB"
            ),
        )
    return PreflightResult(ok=True, load1=load1, mem_available_mib=mem_mib)


def _clean_git_env_dict() -> dict[str, str]:
    """Minimal host env for running git against third-party repos without leaking credentials."""
    env: dict[str, str] = {}
    for key in ("PATH", "LANG", "LC_ALL", "TMPDIR"):
        if key in os.environ:
            env[key] = os.environ[key]
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def strip_repo_agent_configs(repo_dir: Path) -> list[str]:
    """Recursively remove repo-local agent/editor configs and instruction files before agent runs.

    Skips `.git`. Returns the sorted POSIX relative paths that were removed.
    """
    resolved_root = repo_dir.resolve()
    removed: list[str] = []
    for cur_dir, dirs, files in os.walk(resolved_root, topdown=True, followlinks=False):
        cur_path = Path(cur_dir)
        # Never descend into .git
        if ".git" in dirs:
            dirs.remove(".git")

        for dname in list(dirs):
            target = cur_path / dname
            rel = target.relative_to(resolved_root).as_posix()
            if (
                dname.lower() in REPO_AGENT_CONFIG_NAMES_LOWER
                or rel.lower() in REPO_AGENT_CONFIG_RELPATHS_LOWER
            ):
                if target.is_symlink():
                    target.unlink()
                else:
                    shutil.rmtree(target)
                removed.append(rel)
                dirs.remove(dname)

        for fname in files:
            target = cur_path / fname
            rel = target.relative_to(resolved_root).as_posix()
            if (
                fname.lower() in REPO_AGENT_CONFIG_NAMES_LOWER
                or rel.lower() in REPO_AGENT_CONFIG_RELPATHS_LOWER
            ):
                target.unlink()
                removed.append(rel)

    return sorted(set(removed))


def restore_tracked_paths(
    repo_dir: Path,
    rel_paths: list[str],
    *,
    git_bin: str = "git",
    runner: Any | None = None,
) -> None:
    """Restore any stripped repo-local files that were tracked by git before committing."""
    if not rel_paths:
        return
    run = runner or subprocess.run
    env = _clean_git_env_dict()
    for rel in rel_paths:
        run(
            [
                git_bin,
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.sshCommand=false",
                "-c",
                "commit.gpgSign=false",
                "-c",
                "protocol.ext.allow=never",
                "-C",
                str(repo_dir),
                "checkout",
                "HEAD",
                "--",
                rel,
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
            env=env,
        )


def parse_safe_pep508_requirements(lines: Iterable[str]) -> list[str]:
    """Parse strict PEP 508 registry-only requirement specifiers on the host.

    Rejects pip options (`-r`, `--index-url`, `-e`, ...), direct URLs, VCS refs,
    and local path installs with NeedsNetworkBuildError.
    """
    parsed: list[str] = []
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        # Strip inline comments preceded by whitespace.
        if " #" in line:
            line = line.split(" #", 1)[0].strip()
        if not line:
            continue
        if line.startswith(("-", ".", "/", "~")):
            raise NeedsNetworkBuildError(
                "needs-network-build: unsupported requirement option or local path"
            )
        lower = line.lower()
        if any(tok in lower for tok in _UNSAFE_REQ_SUBSTRINGS):
            raise NeedsNetworkBuildError("needs-network-build: non-registry URL or VCS requirement")
        if not _SAFE_PEP508_RE.match(line):
            raise NeedsNetworkBuildError(
                "needs-network-build: requirement failed strict PEP 508 validation"
            )
        parsed.append(line)
    return parsed


def _is_dir_entry_symlink(seg: str, *, dir_fd: int) -> bool:
    try:
        st = os.lstat(seg, dir_fd=dir_fd)
    except OSError:
        return False
    return stat.S_ISLNK(st.st_mode)


def read_repo_regular_file(
    repo_dir: Path,
    rel: str,
    *,
    max_bytes: int,
    reject_symlinks: bool = True,
    truncate: bool = False,
) -> bytes | None:
    """Safely read a regular file inside repo_dir without following symlinks or unbounded reads."""
    parts = [p for p in rel.split("/") if p]
    if not parts or any(p in {".", ".."} for p in parts):
        return None
    root = repo_dir.resolve()
    try:
        dir_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        for seg in parts[:-1]:
            try:
                next_fd = os.open(
                    seg,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                    dir_fd=dir_fd,
                )
            except OSError as exc:
                if exc.errno == errno.ENOENT:
                    return None
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    is_sym = exc.errno == errno.ELOOP or _is_dir_entry_symlink(seg, dir_fd=dir_fd)
                    if is_sym and reject_symlinks:
                        raise NeedsNetworkBuildError(
                            f"needs-network-build: symlinked directory in {rel}"
                        ) from exc
                    return None
                raise NeedsNetworkBuildError(
                    f"needs-network-build: unreadable directory for {rel}"
                ) from exc
            os.close(dir_fd)
            dir_fd = next_fd

        leaf = parts[-1]
        open_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(leaf, open_flags, dir_fd=dir_fd)
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                return None
            if exc.errno == errno.ELOOP:
                if reject_symlinks:
                    raise NeedsNetworkBuildError(
                        f"needs-network-build: symlinked file {rel} is disallowed"
                    ) from exc
                return None
            if exc.errno == errno.EISDIR:
                return None
            raise NeedsNetworkBuildError(f"needs-network-build: unreadable {rel}") from exc

        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                if reject_symlinks:
                    raise NeedsNetworkBuildError(
                        f"needs-network-build: non-regular file {rel} is disallowed"
                    )
                return None
            if not truncate and st.st_size > max_bytes:
                raise NeedsNetworkBuildError(f"needs-network-build: {rel} exceeds size limit")
            chunks: list[bytes] = []
            total = 0
            limit = max_bytes if truncate else max_bytes + 1
            while total < limit:
                chunk = os.read(fd, min(65536, limit - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            if not truncate and total > max_bytes:
                raise NeedsNetworkBuildError(f"needs-network-build: {rel} exceeds size limit")
            return b"".join(chunks)
        finally:
            os.close(fd)
    finally:
        os.close(dir_fd)


def _is_repo_regular_file(repo_dir: Path, rel: str, *, reject_symlinks: bool = True) -> bool:
    parts = [p for p in rel.split("/") if p]
    if not parts or any(p in {".", ".."} for p in parts):
        return False
    root = repo_dir.resolve()
    try:
        dir_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError:
        return False
    try:
        for seg in parts[:-1]:
            try:
                next_fd = os.open(
                    seg,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                    dir_fd=dir_fd,
                )
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR) and reject_symlinks:
                    is_sym = exc.errno == errno.ELOOP or _is_dir_entry_symlink(seg, dir_fd=dir_fd)
                    if is_sym:
                        raise NeedsNetworkBuildError(
                            f"needs-network-build: symlinked directory in {rel}"
                        ) from exc
                return False
            os.close(dir_fd)
            dir_fd = next_fd
        try:
            st = os.lstat(parts[-1], dir_fd=dir_fd)
        except OSError:
            return False
        if stat.S_ISLNK(st.st_mode):
            if reject_symlinks:
                raise NeedsNetworkBuildError(
                    f"needs-network-build: symlinked file {rel} is disallowed"
                )
            return False
        return stat.S_ISREG(st.st_mode)
    finally:
        os.close(dir_fd)


def _repo_entry_exists(repo_dir: Path, rel: str) -> bool:
    """Return True if rel exists inside repo_dir as a regular file, directory, or symlink."""
    parts = [p for p in rel.split("/") if p]
    if not parts or any(p in {".", ".."} for p in parts):
        return False
    cur = repo_dir.resolve()
    for seg in parts:
        cur = cur / seg
        if cur.is_symlink():
            return True
        if not cur.exists():
            return False
    return True


def _validate_npm_version_spec(spec: Any, *, source: str) -> None:
    if not isinstance(spec, str):
        raise NeedsNetworkBuildError(
            f"needs-network-build: non-string dependency specifier in {source}"
        )
    cleaned = spec.strip()
    if (
        not cleaned
        or any(tok in cleaned for tok in _UNSAFE_NPM_SPEC_TOKENS)
        or not _SAFE_NPM_SPEC_RE.match(cleaned)
    ):
        raise NeedsNetworkBuildError(
            f"needs-network-build: non-registry dependency specifier in {source}"
        )


def _validate_npm_from_spec(spec: Any, *, source: str) -> None:
    if not isinstance(spec, str):
        raise NeedsNetworkBuildError(f"needs-network-build: non-string 'from' field in {source}")
    cleaned = spec.strip()
    match = _NPM_FROM_PREFIX_RE.match(cleaned)
    remainder = cleaned[match.end() :] if match else cleaned
    _validate_npm_version_spec(remainder, source=source)


def _validate_npm_nested_map(mapping: Any, *, source: str) -> None:
    if not isinstance(mapping, dict):
        raise NeedsNetworkBuildError(f"needs-network-build: malformed overrides map in {source}")
    for val in mapping.values():
        if isinstance(val, dict):
            _validate_npm_nested_map(val, source=source)
        else:
            _validate_npm_version_spec(val, source=source)


def _validate_npm_package_maps(doc: dict[str, Any], *, source: str) -> None:
    for key in _NPM_DEP_MAP_KEYS:
        if key not in doc:
            continue
        dep_map = doc[key]
        if not isinstance(dep_map, dict):
            raise NeedsNetworkBuildError(f"needs-network-build: malformed {key} in {source}")
        for spec in dep_map.values():
            _validate_npm_version_spec(spec, source=source)
    for key in _NPM_NESTED_MAP_KEYS:
        if key not in doc:
            continue
        _validate_npm_nested_map(doc[key], source=source)


def _validate_npm_package_json(raw: bytes) -> None:
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NeedsNetworkBuildError("needs-network-build: invalid package.json") from exc
    if not isinstance(doc, dict):
        raise NeedsNetworkBuildError("needs-network-build: invalid package.json")
    _validate_npm_package_maps(doc, source="package.json")


def _validate_npm_resolved_url(resolved: Any, *, allow_local_link: bool = False) -> None:
    if not isinstance(resolved, str) or not resolved:
        raise NeedsNetworkBuildError(
            "needs-network-build: missing or non-string resolved URL in package-lock.json"
        )
    if allow_local_link:
        if (
            resolved.startswith("/")
            or ":" in resolved
            or "\\" in resolved
            or ".." in resolved.split("/")
        ):
            raise NeedsNetworkBuildError(
                "needs-network-build: unsafe workspace link path in package-lock.json"
            )
        return
    if not resolved.startswith(_ALLOWED_NPM_REGISTRY_PREFIX):
        raise NeedsNetworkBuildError(
            "needs-network-build: non-standard registry URL in package-lock.json"
        )


def _validate_npm_v1_dependencies(deps: Any) -> None:
    if not isinstance(deps, dict):
        raise NeedsNetworkBuildError(
            "needs-network-build: malformed dependencies in package-lock.json"
        )
    for entry in deps.values():
        if not isinstance(entry, dict):
            raise NeedsNetworkBuildError(
                "needs-network-build: malformed dependency entry in package-lock.json"
            )
        if "version" in entry:
            _validate_npm_version_spec(entry["version"], source="package-lock.json")
        if "from" in entry:
            _validate_npm_from_spec(entry["from"], source="package-lock.json")
        if entry.get("bundled") is not True:
            _validate_npm_resolved_url(entry.get("resolved"))
        elif "resolved" in entry:
            _validate_npm_resolved_url(entry["resolved"])
        if "dependencies" in entry:
            _validate_npm_v1_dependencies(entry["dependencies"])


def _validate_npm_lockfile(raw: bytes) -> None:
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NeedsNetworkBuildError("needs-network-build: invalid package-lock.json") from exc
    if not isinstance(doc, dict):
        raise NeedsNetworkBuildError("needs-network-build: invalid package-lock.json")

    if "packages" in doc:
        packages = doc["packages"]
        if not isinstance(packages, dict):
            raise NeedsNetworkBuildError(
                "needs-network-build: malformed packages map in package-lock.json"
            )
        for pkg_path, entry in packages.items():
            if not isinstance(entry, dict):
                raise NeedsNetworkBuildError(
                    "needs-network-build: malformed package entry in package-lock.json"
                )
            if pkg_path == "":
                _validate_npm_package_maps(entry, source="package-lock.json")
                if "from" in entry:
                    _validate_npm_from_spec(entry["from"], source="package-lock.json")
                if "resolved" in entry:
                    _validate_npm_resolved_url(entry["resolved"])
                continue
            if "version" in entry:
                _validate_npm_version_spec(entry["version"], source="package-lock.json")
            if "from" in entry:
                _validate_npm_from_spec(entry["from"], source="package-lock.json")
            if entry.get("link") is True:
                if "resolved" in entry:
                    _validate_npm_resolved_url(entry["resolved"], allow_local_link=True)
            else:
                _validate_npm_resolved_url(entry.get("resolved"))

    if "dependencies" in doc:
        _validate_npm_v1_dependencies(doc["dependencies"])


def _validate_cargo_lockfile(raw: bytes) -> None:
    try:
        doc = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise NeedsNetworkBuildError("needs-network-build: invalid Cargo.lock") from exc
    if not isinstance(doc, dict):
        raise NeedsNetworkBuildError("needs-network-build: invalid Cargo.lock")

    packages = doc.get("package")
    if packages is not None:
        if not isinstance(packages, list):
            raise NeedsNetworkBuildError(
                "needs-network-build: malformed package list in Cargo.lock"
            )
        for pkg in packages:
            if not isinstance(pkg, dict):
                raise NeedsNetworkBuildError(
                    "needs-network-build: malformed package entry in Cargo.lock"
                )
            if "source" in pkg:
                src = pkg["source"]
                if not isinstance(src, str) or src.strip() not in _ALLOWED_CARGO_SOURCES:
                    raise NeedsNetworkBuildError(
                        "needs-network-build: non-crates.io dependency source in Cargo.lock"
                    )

    patch_section = doc.get("patch")
    if isinstance(patch_section, dict):
        for entries in patch_section.values():
            if not isinstance(entries, list):
                raise NeedsNetworkBuildError("needs-network-build: malformed patch in Cargo.lock")
            for entry in entries:
                if not isinstance(entry, dict):
                    raise NeedsNetworkBuildError(
                        "needs-network-build: malformed patch entry in Cargo.lock"
                    )
                if "source" in entry:
                    src = entry["source"]
                    if not isinstance(src, str) or src.strip() not in _ALLOWED_CARGO_SOURCES:
                        raise NeedsNetworkBuildError(
                            "needs-network-build: non-crates.io patch source in Cargo.lock"
                        )


def _validate_cargo_dep_table(table: Any) -> None:
    if not isinstance(table, dict):
        raise NeedsNetworkBuildError(
            "needs-network-build: malformed dependency table in Cargo.toml"
        )
    for spec in table.values():
        if isinstance(spec, dict):
            if any(k in spec for k in ("git", "branch", "tag", "rev")):
                raise NeedsNetworkBuildError(
                    "needs-network-build: git dependency in Cargo.toml is disallowed"
                )
            if "registry" in spec:
                reg = spec["registry"]
                if not isinstance(reg, str) or reg.strip() != "crates-io":
                    raise NeedsNetworkBuildError(
                        "needs-network-build: custom registry in Cargo.toml is disallowed"
                    )
            if "registry-index" in spec:
                reg_idx = spec["registry-index"]
                if not isinstance(reg_idx, str) or reg_idx.strip() not in _ALLOWED_CARGO_SOURCES:
                    raise NeedsNetworkBuildError(
                        "needs-network-build: custom registry-index in Cargo.toml is disallowed"
                    )


def _validate_cargo_manifest(raw: bytes) -> None:
    try:
        doc = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise NeedsNetworkBuildError("needs-network-build: invalid Cargo.toml") from exc
    if not isinstance(doc, dict):
        raise NeedsNetworkBuildError("needs-network-build: invalid Cargo.toml")
    if "patch" in doc or "replace" in doc:
        raise NeedsNetworkBuildError(
            "needs-network-build: [patch]/[replace] in Cargo.toml is disallowed"
        )
    for dep_key in ("dependencies", "dev-dependencies", "build-dependencies"):
        if dep_key in doc:
            _validate_cargo_dep_table(doc[dep_key])
    workspace = doc.get("workspace")
    if isinstance(workspace, dict) and "dependencies" in workspace:
        _validate_cargo_dep_table(workspace["dependencies"])
    target = doc.get("target")
    if isinstance(target, dict):
        for cfg_table in target.values():
            if isinstance(cfg_table, dict):
                for dep_key in ("dependencies", "dev-dependencies", "build-dependencies"):
                    if dep_key in cfg_table:
                        _validate_cargo_dep_table(cfg_table[dep_key])


def _pip_install_args(reqs: list[str]) -> list[str]:
    return [
        "python3",
        "-I",
        "-m",
        "pip",
        "install",
        "--only-binary=:all:",
        "--no-build-isolation",
        "--no-input",
        "--target",
        CONTAINER_DEPS_MOUNT,
        "--",
        *reqs,
    ]


def _extract_pyproject_requirements(repo_dir: Path) -> list[str]:
    raw = read_repo_regular_file(
        repo_dir, "pyproject.toml", max_bytes=MAX_REQUIREMENTS_FILE_BYTES, reject_symlinks=True
    )
    if raw is None:
        return []
    try:
        doc = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise NeedsNetworkBuildError("needs-network-build: invalid pyproject.toml") from exc

    project = doc.get("project")
    if not isinstance(project, dict):
        # Non-PEP-621 pyproject (e.g. Poetry/Hatch/setup.py) requires build execution.
        if "build-system" in doc or "tool" in doc:
            raise NeedsNetworkBuildError(
                "needs-network-build: pyproject.toml lacks static [project] dependencies"
            )
        return []

    dynamic = project.get("dynamic")
    if isinstance(dynamic, list) and "dependencies" in dynamic:
        raise NeedsNetworkBuildError("needs-network-build: dynamic project dependencies")

    raw_deps: list[str] = []
    deps = project.get("dependencies")
    if deps is not None:
        if not isinstance(deps, list) or not all(isinstance(d, str) for d in deps):
            raise NeedsNetworkBuildError("needs-network-build: malformed [project].dependencies")
        raw_deps.extend(deps)

    opt = project.get("optional-dependencies")
    if isinstance(opt, dict):
        for group in ("test", "tests", "dev"):
            vals = opt.get(group)
            if isinstance(vals, list) and all(isinstance(d, str) for d in vals):
                raw_deps.extend(vals)

    return parse_safe_pep508_requirements(raw_deps)


def detect_install_command(repo_dir: Path) -> list[str] | None:
    """Return a lifecycle-script-disabled dependency install command for the repo, or None."""
    if _is_repo_regular_file(repo_dir, "package-lock.json", reject_symlinks=True):
        if _repo_entry_exists(repo_dir, ".npmrc"):
            raise NeedsNetworkBuildError(
                "needs-network-build: repo .npmrc is disallowed during networked install"
            )
        lock_raw = read_repo_regular_file(
            repo_dir, "package-lock.json", max_bytes=MAX_LOCKFILE_BYTES, reject_symlinks=True
        )
        if lock_raw is None:
            raise NeedsNetworkBuildError("needs-network-build: unreadable package-lock.json")
        _validate_npm_lockfile(lock_raw)
        pkg_raw = read_repo_regular_file(
            repo_dir, "package.json", max_bytes=MAX_REQUIREMENTS_FILE_BYTES, reject_symlinks=True
        )
        if pkg_raw is not None:
            _validate_npm_package_json(pkg_raw)
        return [
            "npm",
            "ci",
            "--ignore-scripts",
            "--userconfig=/dev/null",
            f"--registry={_ALLOWED_NPM_REGISTRY_PREFIX}",
        ]
    if _is_repo_regular_file(repo_dir, "package.json", reject_symlinks=True):
        raise NeedsNetworkBuildError(
            "needs-network-build: package-lock.json is required for networked npm install"
        )
    req_raw = read_repo_regular_file(
        repo_dir, "requirements.txt", max_bytes=MAX_REQUIREMENTS_FILE_BYTES, reject_symlinks=True
    )
    if req_raw is not None:
        try:
            lines = req_raw.decode("utf-8").splitlines()
        except UnicodeDecodeError as exc:
            raise NeedsNetworkBuildError(
                "needs-network-build: unreadable requirements.txt"
            ) from exc
        reqs = parse_safe_pep508_requirements(lines)
        return _pip_install_args(reqs) if reqs else None
    if _is_repo_regular_file(repo_dir, "pyproject.toml", reject_symlinks=True):
        reqs = _extract_pyproject_requirements(repo_dir)
        return _pip_install_args(reqs) if reqs else None
    if _is_repo_regular_file(repo_dir, "setup.py", reject_symlinks=True) or _is_repo_regular_file(
        repo_dir, "setup.cfg", reject_symlinks=True
    ):
        raise NeedsNetworkBuildError(
            "needs-network-build: setup.py/setup.cfg requires build script execution"
        )
    if _is_repo_regular_file(repo_dir, "Cargo.toml", reject_symlinks=True):
        if (
            _repo_entry_exists(repo_dir, ".cargo/config")
            or _repo_entry_exists(repo_dir, ".cargo/config.toml")
            or (repo_dir / ".cargo").is_symlink()
        ):
            raise NeedsNetworkBuildError(
                "needs-network-build: repo .cargo/config is disallowed during networked install"
            )
        cargo_toml_raw = read_repo_regular_file(
            repo_dir, "Cargo.toml", max_bytes=MAX_REQUIREMENTS_FILE_BYTES, reject_symlinks=True
        )
        if cargo_toml_raw is None:
            raise NeedsNetworkBuildError("needs-network-build: unreadable Cargo.toml")
        _validate_cargo_manifest(cargo_toml_raw)
        cargo_lock_raw = read_repo_regular_file(
            repo_dir, "Cargo.lock", max_bytes=MAX_LOCKFILE_BYTES, reject_symlinks=True
        )
        if cargo_lock_raw is None:
            raise NeedsNetworkBuildError(
                "needs-network-build: Cargo.lock is required for networked cargo fetch"
            )
        _validate_cargo_lockfile(cargo_lock_raw)
        return ["cargo", "fetch", "--locked"]
    return None


def detect_test_command(repo_dir: Path) -> list[str] | None:
    """Return a default test command for the repository, or None if unknown."""
    if _is_repo_regular_file(
        repo_dir, "pytest.ini", reject_symlinks=False
    ) or _is_repo_regular_file(repo_dir, "pyproject.toml", reject_symlinks=False):
        return ["pytest"]
    if _is_repo_regular_file(repo_dir, "package.json", reject_symlinks=False):
        return ["npm", "test"]
    if _is_repo_regular_file(repo_dir, "Cargo.toml", reject_symlinks=False):
        return ["cargo", "test", "--offline"]
    if _is_repo_regular_file(repo_dir, "go.mod", reject_symlinks=False):
        return ["go", "test", "./..."]
    return None


class SandboxRunner:
    """Run coding agents, dependency installs, and tests inside hardened rootless Podman."""

    def __init__(
        self,
        config: SandboxConfig,
        *,
        podman_bin: str = "podman",
        git_bin: str = "git",
        runner: Any | None = None,
    ) -> None:
        if config.engine != "podman":
            raise ValidationError(f"unsupported sandbox engine: {config.engine!r}")
        if config.test_image is not None:
            validate_digest_image(config.test_image)
        self._config = config
        self._podman_bin = podman_bin
        self._git_bin = git_bin
        self._runner = runner or subprocess.run
        self._active_containers: set[str] = set()

    @staticmethod
    def deps_dir_for(workdir: Path) -> Path:
        """Return container-external sibling dependency dir outside the untrusted repo tree."""
        resolved = workdir.resolve()
        return resolved.parent / f".deps-{resolved.name}"

    @staticmethod
    def _safe_remove_path(path: Path) -> None:
        """Delete a file, symlink, or directory tree without following symlinks."""
        if path.is_symlink() or path.is_file():
            path.unlink()
        elif path.is_dir():
            shutil.rmtree(path)

    @classmethod
    def _remove_repo_deps_dir(cls, workdir: Path) -> None:
        """Delete any pre-existing .upstreamer-deps tracked or dropped inside an untrusted repo."""
        cls._safe_remove_path(workdir / CONTAINER_DEPS_REL)

    def cleanup_deps_dir(self, workdir: Path) -> None:
        """Remove the sibling container-external dependency directory if present."""
        self._safe_remove_path(self.deps_dir_for(workdir))

    def cleanup_repo_dir(self, workdir: Path) -> None:
        """Delete a target repository's scratch checkout once its task is finished."""
        self._safe_remove_path(workdir)

    def cleanup_active_containers(self) -> None:
        """Force-remove any currently tracked running containers (used on SIGTERM/SIGINT)."""
        for cname in list(self._active_containers):
            self._force_remove_container(cname)
            self._active_containers.discard(cname)

    def check_podman(self) -> str:
        """Verify podman is installed and runnable; raise SandboxError if missing."""
        try:
            proc = self._runner(
                [self._podman_bin, "--version"],
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
        except OSError as exc:
            raise SandboxError(f"podman not available ({self._podman_bin}): {exc}") from exc
        if proc.returncode != 0:
            raise SandboxError(f"podman --version failed: {(proc.stderr or '').strip()}")
        return (proc.stdout or "").strip()

    def repo_scratch_dir(
        self,
        repo: str,
        *,
        progress_dir: Path | None = None,
        home_dir: Path | None = None,
    ) -> Path:
        """Return and validate the isolated scratch path `<scratch>/<owner>__<repo>`."""
        owner, name = validate_repo_slug(repo)
        forbidden: list[Path] = [home_dir if home_dir is not None else Path.home()]
        if progress_dir is not None:
            forbidden.append(progress_dir)
        return validate_scratch_subdir(
            self._config.scratch,
            f"{owner}__{name}",
            forbidden_roots=forbidden,
        )

    def clone_repo(
        self,
        clone_url: str,
        repo: str,
        *,
        branch: str | None = None,
        progress_dir: Path | None = None,
        home_dir: Path | None = None,
    ) -> Path:
        """Clone a target repository into its isolated scratch dir with git hooks disabled."""
        dest = self.repo_scratch_dir(repo, progress_dir=progress_dir, home_dir=home_dir)
        dest.parent.mkdir(parents=True, exist_ok=True)
        self._safe_remove_path(dest)
        deps_dir = self.deps_dir_for(dest)
        self._safe_remove_path(deps_dir)
        cmd = [
            self._git_bin,
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.sshCommand=false",
            "-c",
            "commit.gpgSign=false",
            "-c",
            "protocol.ext.allow=never",
            "clone",
            "--depth",
            "1",
        ]
        if branch is not None:
            validate_branch_name(branch)
            cmd.extend(["--branch", branch])
        cmd.extend(["--", clone_url, str(dest)])
        try:
            proc = self._runner(
                cmd,
                capture_output=True,
                text=True,
                check=False,
                timeout=CLONE_TIMEOUT_S,
                env=self._clean_git_env(),
            )
        except subprocess.TimeoutExpired as exc:
            # Callers handle SandboxError per task; a raw TimeoutExpired would escape them
            # and end the whole run.
            self._safe_remove_path(dest)
            raise SandboxError(
                f"git clone timed out for {repo} after {CLONE_TIMEOUT_S} seconds"
            ) from exc
        if proc.returncode != 0:
            raise SandboxError(f"git clone failed for {repo}: {(proc.stderr or '').strip()[:300]}")
        self._remove_repo_deps_dir(dest)
        self._exclude_container_deps(dest)
        return dest

    def _clean_git_env(self) -> dict[str, str]:
        """Minimal host env for cloning public repos without leaking credentials."""
        return _clean_git_env_dict()

    def _base_podman_flags(
        self,
        *,
        network: str,
        interactive: bool = False,
        container_name: str | None = None,
        tmpfs_noexec: bool = True,
    ) -> list[str]:
        cname = container_name or f"upstreamer-{uuid.uuid4().hex[:12]}"
        flags = [
            self._podman_bin,
            "run",
            "--rm",
        ]
        if interactive:
            flags.append("-i")
        tmpfs_spec = CONTAINER_TMPFS_NOEXEC_SPEC if tmpfs_noexec else CONTAINER_TMPFS_SPEC
        flags.extend(
            [
                "--name",
                cname,
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--pids-limit",
                str(self._config.pids),
                "--read-only",
                "--tmpfs",
                tmpfs_spec,
                "--memory",
                self._config.memory,
                "--memory-swap",
                self._config.memory,
                "--cpus",
                str(self._config.cpus),
                "--userns=keep-id",
                f"--network={network}",
                "-w",
                "/work",
            ]
        )
        for key, value in SAFE_CONTAINER_ENV:
            flags.extend(["-e", f"{key}={value}"])
        return flags

    @staticmethod
    def _work_mount_flags(workdir: Path, *, read_only: bool = False) -> list[str]:
        """Mount workdir at /work, protecting .git read-only whenever /work is writable."""
        resolved = workdir.resolve()
        if read_only:
            return ["-v", f"{resolved}:/work:ro"]
        mounts = ["-v", f"{resolved}:/work:rw"]
        git_entry = resolved / ".git"
        if git_entry.exists():
            mounts.extend(["-v", f"{git_entry}:/work/.git:ro"])
        return mounts

    @staticmethod
    def _extract_container_name(cmd: list[str]) -> str | None:
        for idx, arg in enumerate(cmd):
            if arg == "--name" and idx + 1 < len(cmd):
                return cmd[idx + 1]
        return None

    def _force_remove_container(self, container_name: str) -> None:
        try:
            self._runner(
                [self._podman_bin, "rm", "-f", container_name],
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
                env=self._podman_host_env(),
            )
        except (OSError, subprocess.SubprocessError):
            return

    def _exec_container(
        self,
        cmd: list[str],
        *,
        stdin_text: str | None = None,
        timeout: int | None = None,
    ) -> ExecResult:
        effective_timeout = timeout if timeout is not None else self._config.timeout_min * 60
        cname = self._extract_container_name(cmd)
        if cname:
            self._active_containers.add(cname)
        try:
            proc = self._runner(
                cmd,
                input=stdin_text,
                capture_output=True,
                text=True,
                check=False,
                timeout=effective_timeout,
                env=self._podman_host_env(),
            )
            return ExecResult(
                returncode=proc.returncode,
                stdout=proc.stdout or "",
                stderr=proc.stderr or "",
                timed_out=False,
            )
        except subprocess.TimeoutExpired as exc:
            if cname:
                self._force_remove_container(cname)
            out = (
                exc.stdout.decode("utf-8", errors="replace")
                if isinstance(exc.stdout, bytes)
                else (exc.stdout or "")
            )
            err = (
                exc.stderr.decode("utf-8", errors="replace")
                if isinstance(exc.stderr, bytes)
                else (exc.stderr or "")
            )
            return ExecResult(returncode=124, stdout=out, stderr=err, timed_out=True)
        except OSError as exc:
            raise SandboxError(f"failed to start container: {exc}") from exc
        finally:
            if cname:
                self._active_containers.discard(cname)

    def _podman_host_env(self) -> dict[str, str]:
        """Host environment for invoking podman CLI — never passes GH_TOKEN or SSH secrets."""
        env: dict[str, str] = {}
        for key in ("PATH", "HOME", "XDG_RUNTIME_DIR", "CONTAINER_HOST", "TMPDIR"):
            if key in os.environ:
                env[key] = os.environ[key]
        return env

    def build_agent_command(
        self,
        agent: AgentConfig,
        workdir: Path,
        *,
        extra_args: tuple[str, ...] = (),
        read_only_work: bool = False,
    ) -> list[str]:
        """Build the hardened podman command for an agent container."""
        image = validate_digest_image(agent.image)
        cmd = self._base_podman_flags(network="pasta:--no-map-gw", interactive=True)
        cmd.extend(self._work_mount_flags(workdir, read_only=read_only_work))
        cmd.extend(
            [
                "-v",
                f"{agent.config_dir.resolve()}:/etc/agent-config:ro",
                "-e",
                "UPSTREAMER_AGENT_CONFIG=/etc/agent-config",
                image,
                *agent.command,
                *extra_args,
            ]
        )
        return cmd

    def run_agent(
        self,
        agent: AgentConfig,
        workdir: Path,
        prompt: str,
        *,
        extra_args: tuple[str, ...] = (),
        timeout: int | None = None,
        read_only_work: bool = False,
    ) -> tuple[ExecResult, list[str]]:
        """Strip repo-local agent configs and run the agent in its digest-pinned container."""
        stripped = strip_repo_agent_configs(workdir)
        cmd = self.build_agent_command(
            agent, workdir, extra_args=extra_args, read_only_work=read_only_work
        )
        result = self._exec_container(cmd, stdin_text=prompt, timeout=timeout)
        return result, stripped

    def build_install_command(
        self,
        image: str,
        workdir: Path,
        install_cmd: list[str],
        *,
        deps_dir: Path | None = None,
    ) -> list[str]:
        """Build the hardened podman command for dependency install (no tokens, no agent config)."""
        pinned = validate_digest_image(image)
        effective_deps = (deps_dir or self.deps_dir_for(workdir)).resolve()
        cmd = self._base_podman_flags(
            network="pasta:--no-map-gw", interactive=False, tmpfs_noexec=True
        )
        cmd.extend(self._work_mount_flags(workdir, read_only=False))
        cmd.extend(["-v", f"{effective_deps}:{CONTAINER_DEPS_MOUNT}:rw"])
        cmd.extend(["-e", f"CARGO_HOME={CONTAINER_CARGO_HOME}"])
        cmd.extend([pinned, *install_cmd])
        return cmd

    def install_dependencies(
        self,
        workdir: Path,
        *,
        image: str,
        install_cmd: list[str] | None = None,
        timeout: int | None = None,
    ) -> ExecResult | None:
        """Install dependencies with lifecycle scripts off.

        Raises NeedsNetworkBuildError if blocked by --only-binary, PEP 508 validation,
        or build script guards; raises SandboxError on any other non-zero exit.
        """
        self._remove_repo_deps_dir(workdir)
        chosen = install_cmd if install_cmd is not None else detect_install_command(workdir)
        if not chosen:
            return None
        deps_dir = self.deps_dir_for(workdir)
        self._safe_remove_path(deps_dir)
        deps_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
        deps_dir.chmod(0o700)
        self._exclude_container_deps(workdir)
        cmd = self.build_install_command(image, workdir, chosen, deps_dir=deps_dir)
        result = self._exec_container(cmd, timeout=timeout)
        if result.returncode != 0:
            if NETWORK_BUILD_ERROR_RE.search(result.combined_output):
                raise NeedsNetworkBuildError("needs-network-build")
            raise SandboxError(f"dependency install failed (exit {result.returncode})")
        return result

    @staticmethod
    def _exclude_container_deps(workdir: Path) -> None:
        info_dir = workdir / ".git" / "info"
        if not info_dir.is_dir():
            return
        exclude_file = info_dir / "exclude"
        existing = exclude_file.read_text(encoding="utf-8") if exclude_file.exists() else ""
        lines = existing.splitlines()
        additions = [entry for entry in (CONTAINER_DEPS_REL, "node_modules/") if entry not in lines]
        if additions:
            sep = "\n" if existing and not existing.endswith("\n") else ""
            exclude_file.write_text(
                f"{existing}{sep}" + "\n".join(additions) + "\n", encoding="utf-8"
            )

    def build_test_command(
        self,
        image: str,
        workdir: Path,
        test_cmd: list[str],
        *,
        deps_dir: Path | None = None,
    ) -> list[str]:
        """Build the hardened podman command for running tests with --network=none."""
        pinned = validate_digest_image(image)
        cmd = self._base_podman_flags(network="none", interactive=False, tmpfs_noexec=False)
        cmd.extend(self._work_mount_flags(workdir, read_only=False))
        effective_deps = (deps_dir or self.deps_dir_for(workdir)).resolve()
        if effective_deps.is_dir():
            cmd.extend(["-v", f"{effective_deps}:{CONTAINER_DEPS_MOUNT}:ro"])
        cmd.extend(["-e", f"PYTHONPATH={CONTAINER_DEPS_MOUNT}"])
        cmd.extend(["-e", f"CARGO_HOME={CONTAINER_CARGO_HOME}"])
        cmd.extend([pinned, *test_cmd])
        return cmd

    def run_tests(
        self,
        workdir: Path,
        *,
        image: str,
        test_cmd: list[str] | None = None,
        timeout: int | None = None,
    ) -> ExecResult:
        """Run repository tests inside a rootless container with --network=none."""
        chosen = test_cmd if test_cmd is not None else detect_test_command(workdir)
        if not chosen:
            raise SandboxError("unable to determine test command for repository")
        cmd = self.build_test_command(image, workdir, chosen)
        return self._exec_container(cmd, timeout=timeout)
