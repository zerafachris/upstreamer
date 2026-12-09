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

import os
import re
import shutil
import subprocess
from collections.abc import Callable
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
    "opencode.json",
    "opencode.jsonc",
    ".opencode",
    ".cursor",
    ".cursorrules",
    ".vscode",
    ".codex",
    ".gemini",
    ".windsurf",
    ".aider.conf.yml",
)

NETWORK_BUILD_ERROR_RE = re.compile(
    r"No matching distribution found|Could not find a version that satisfies|"
    r"only-binary|cannot build wheel|failed building wheel|postinstall|preinstall|"
    r"needs-network-build|network access is required during build",
    re.I,
)

CONTAINER_TMPFS_SPEC = "/tmp:size=512m,nosuid,nodev"  # noqa: S108 (container-private tmpfs)
CONTAINER_DEPS_REL = ".upstreamer-deps"

SAFE_CONTAINER_ENV: tuple[tuple[str, str], ...] = (
    ("HOME", "/tmp"),  # noqa: S108 (container-private tmpfs)
    ("TMPDIR", "/tmp"),  # noqa: S108 (container-private tmpfs)
    ("XDG_CACHE_HOME", "/tmp/.cache"),  # noqa: S108 (container-private tmpfs)
    ("XDG_DATA_HOME", "/tmp/.local/share"),  # noqa: S108 (container-private tmpfs)
    ("PYTHONPATH", f"/work/{CONTAINER_DEPS_REL}"),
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


def strip_repo_agent_configs(repo_dir: Path) -> list[str]:
    """Remove repo-local agent/editor config files and directories before starting an agent.

    Returns the relative paths that were removed.
    """
    resolved_root = repo_dir.resolve()
    removed: list[str] = []
    for rel in REPO_AGENT_CONFIG_PATHS:
        target = resolved_root / rel
        if not target.exists() and not target.is_symlink():
            continue
        if target.is_symlink() or target.is_file():
            target.unlink()
        else:
            shutil.rmtree(target)
        removed.append(rel)
    return removed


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
    for rel in rel_paths:
        run(
            [
                git_bin,
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "core.fsmonitor=false",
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
        )


def detect_install_command(repo_dir: Path) -> list[str] | None:
    """Return a lifecycle-script-disabled dependency install command for the repo, or None."""
    if (repo_dir / "package-lock.json").is_file():
        return ["npm", "ci", "--ignore-scripts"]
    if (repo_dir / "package.json").is_file():
        return ["npm", "install", "--ignore-scripts", "--no-audit", "--no-fund"]
    if (repo_dir / "requirements.txt").is_file():
        return [
            "python3",
            "-m",
            "pip",
            "install",
            "--only-binary=:all:",
            "--target",
            f"/work/{CONTAINER_DEPS_REL}",
            "-r",
            "requirements.txt",
        ]
    if (repo_dir / "pyproject.toml").is_file():
        return [
            "python3",
            "-m",
            "pip",
            "install",
            "--only-binary=:all:",
            "--no-deps",
            "--target",
            f"/work/{CONTAINER_DEPS_REL}",
            ".",
        ]
    if (repo_dir / "Cargo.toml").is_file():
        return ["cargo", "fetch", "--locked"]
    return None


def detect_test_command(repo_dir: Path) -> list[str] | None:
    """Return a default test command for the repository, or None if unknown."""
    if (repo_dir / "pytest.ini").is_file() or (repo_dir / "pyproject.toml").is_file():
        return ["pytest"]
    if (repo_dir / "package.json").is_file():
        return ["npm", "test"]
    if (repo_dir / "Cargo.toml").is_file():
        return ["cargo", "test", "--offline"]
    if (repo_dir / "go.mod").is_file():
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
        if dest.exists():
            shutil.rmtree(dest)
        cmd = [
            self._git_bin,
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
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
        proc = self._runner(
            cmd,
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
            env=self._clean_git_env(),
        )
        if proc.returncode != 0:
            raise SandboxError(f"git clone failed for {repo}: {(proc.stderr or '').strip()[:300]}")
        return dest

    def _clean_git_env(self) -> dict[str, str]:
        """Minimal host env for cloning public repos without leaking credentials."""
        env: dict[str, str] = {}
        for key in ("PATH", "LANG", "LC_ALL", "TMPDIR"):
            if key in os.environ:
                env[key] = os.environ[key]
        env["GIT_TERMINAL_PROMPT"] = "0"
        return env

    def _base_podman_flags(self, *, network: str, interactive: bool = False) -> list[str]:
        flags = [
            self._podman_bin,
            "run",
            "--rm",
        ]
        if interactive:
            flags.append("-i")
        flags.extend(
            [
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--pids-limit",
                str(self._config.pids),
                "--read-only",
                "--tmpfs",
                CONTAINER_TMPFS_SPEC,
                "--memory",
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

    def _exec_container(
        self,
        cmd: list[str],
        *,
        stdin_text: str | None = None,
        timeout: int | None = None,
    ) -> ExecResult:
        effective_timeout = timeout if timeout is not None else self._config.timeout_min * 60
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
    ) -> list[str]:
        """Build the hardened podman command for an agent container."""
        image = validate_digest_image(agent.image)
        cmd = self._base_podman_flags(network="pasta:--no-map-gw", interactive=True)
        cmd.extend(
            [
                "-v",
                f"{workdir.resolve()}:/work:rw",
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
    ) -> tuple[ExecResult, list[str]]:
        """Strip repo-local agent configs and run the agent in its digest-pinned container."""
        stripped = strip_repo_agent_configs(workdir)
        cmd = self.build_agent_command(agent, workdir, extra_args=extra_args)
        result = self._exec_container(cmd, stdin_text=prompt, timeout=timeout)
        return result, stripped

    def build_install_command(
        self,
        image: str,
        workdir: Path,
        install_cmd: list[str],
    ) -> list[str]:
        """Build the hardened podman command for dependency install (no tokens, no agent config)."""
        pinned = validate_digest_image(image)
        cmd = self._base_podman_flags(network="pasta:--no-map-gw", interactive=False)
        cmd.extend(
            [
                "-v",
                f"{workdir.resolve()}:/work:rw",
                pinned,
                *install_cmd,
            ]
        )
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

        Raises NeedsNetworkBuildError if blocked by --only-binary or build script guards.
        """
        chosen = install_cmd if install_cmd is not None else detect_install_command(workdir)
        if not chosen:
            return None
        self._exclude_container_deps(workdir)
        cmd = self.build_install_command(image, workdir, chosen)
        result = self._exec_container(cmd, timeout=timeout)
        if result.returncode != 0 and NETWORK_BUILD_ERROR_RE.search(result.combined_output):
            raise NeedsNetworkBuildError("needs-network-build")
        return result

    @staticmethod
    def _exclude_container_deps(workdir: Path) -> None:
        info_dir = workdir / ".git" / "info"
        if not info_dir.is_dir():
            return
        exclude_file = info_dir / "exclude"
        existing = exclude_file.read_text(encoding="utf-8") if exclude_file.exists() else ""
        if CONTAINER_DEPS_REL not in existing.splitlines():
            sep = "\n" if existing and not existing.endswith("\n") else ""
            exclude_file.write_text(f"{existing}{sep}{CONTAINER_DEPS_REL}\n", encoding="utf-8")

    def build_test_command(
        self,
        image: str,
        workdir: Path,
        test_cmd: list[str],
    ) -> list[str]:
        """Build the hardened podman command for running tests with --network=none."""
        pinned = validate_digest_image(image)
        cmd = self._base_podman_flags(network="none", interactive=False)
        cmd.extend(
            [
                "-v",
                f"{workdir.resolve()}:/work:rw",
                pinned,
                *test_cmd,
            ]
        )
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
