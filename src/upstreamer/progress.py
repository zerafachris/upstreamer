"""Git progress repository manager: clone, locks, schema validation, scan-gated write-back."""

from __future__ import annotations

import fcntl
import json
import os
import shlex
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from upstreamer.config import ControlConfig
from upstreamer.github import GitHubClient
from upstreamer.scan import ScanBlockedError, Scanner
from upstreamer.validate import (
    ValidationError,
    is_allowed_progress_path,
    max_bytes_for_progress_path,
    validate_branch_name,
    validate_progress_repo,
    validate_slug_part,
    validate_state_data,
)

DEFAULT_LOCK_TTL_HOURS = 2
MAX_PUSH_RETRIES = 3
PROGRESS_TOKEN_ENV_VAR = "UPSTREAMER_PROGRESS_TOKEN"  # noqa: S105

_GIT_ENV_ALLOWLIST: tuple[str, ...] = (
    "PATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "TMPDIR",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "NO_PROXY",
    "https_proxy",
    "http_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "XDG_CONFIG_HOME",
    "GH_CONFIG_DIR",
    "GH_HOST",
)


class LockHeldError(RuntimeError):
    """Raised when either the local flock or the shared progress-repo lock is held."""


class LocalLock:
    """Non-blocking per-host flock preventing concurrent runs on one machine."""

    def __init__(self, lock_path: Path) -> None:
        self._lock_path = lock_path
        self._fd: int | None = None

    def acquire(self) -> None:
        self._lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(self._lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            os.close(fd)
            raise LockHeldError(f"local lock already held: {self._lock_path}") from exc
        self._fd = fd

    def release(self) -> None:
        if self._fd is not None:
            try:
                fcntl.flock(self._fd, fcntl.LOCK_UN)
            finally:
                os.close(self._fd)
                self._fd = None

    def __enter__(self) -> LocalLock:
        self.acquire()
        return self

    def __exit__(self, *_: object) -> None:
        self.release()


def _parse_iso(ts: str) -> datetime:
    cleaned = ts.replace("Z", "+00:00")
    dt = datetime.fromisoformat(cleaned)
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def _format_iso(dt: datetime) -> str:
    return dt.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class ProgressRepo:
    """Manages a local clone of the untrusted progress repository."""

    def __init__(
        self,
        cfg: ControlConfig,
        *,
        checkout_dir: Path,
        scanner: Scanner,
        github: GitHubClient | None = None,
    ) -> None:
        self._cfg = cfg
        self.checkout_dir = checkout_dir
        self._scanner = scanner
        self._github = github
        self._pr_seq = 0

    def _git_env(self) -> dict[str, str]:
        env: dict[str, str] = {}
        for key in _GIT_ENV_ALLOWLIST:
            val = os.environ.get(key)
            if val is not None:
                env[key] = val
        env["GIT_CONFIG_NOSYSTEM"] = "1"
        env["GIT_CONFIG_GLOBAL"] = "/dev/null"
        env["GIT_TERMINAL_PROMPT"] = "0"
        if self._cfg.write_back == "direct":
            # In direct mode, progress repo uses SSH deploy key only, never GitHub API tokens
            # or an ambient SSH agent socket.
            if self._cfg.ssh_key_file is not None:
                key_q = shlex.quote(str(self._cfg.ssh_key_file))
                ssh_parts = [
                    "ssh",
                    "-i",
                    key_q,
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "IdentitiesOnly=yes",
                ]
                if self._cfg.known_hosts_file is not None:
                    kh_q = shlex.quote(str(self._cfg.known_hosts_file))
                    ssh_parts.extend(
                        [
                            "-o",
                            f"UserKnownHostsFile={kh_q}",
                            "-o",
                            "StrictHostKeyChecking=yes",
                        ]
                    )
                else:
                    ssh_parts.extend(["-o", "StrictHostKeyChecking=accept-new"])
                env["GIT_SSH_COMMAND"] = " ".join(ssh_parts)
        elif self._cfg.write_back == "pr":
            # Isolate progress-repo HTTPS push credentials:
            # UPSTREAMER_PROGRESS_TOKEN -> GH_TOKEN -> GITHUB_TOKEN.
            resolved_token = (
                os.environ.get(PROGRESS_TOKEN_ENV_VAR, "").strip()
                or os.environ.get("GH_TOKEN", "").strip()
                or os.environ.get("GITHUB_TOKEN", "").strip()
            )
            if resolved_token:
                env["GH_TOKEN"] = resolved_token
                env.pop("GH_CONFIG_DIR", None)
                env.pop("XDG_CONFIG_HOME", None)
                env.pop("HOME", None)
        return env

    def _git_base_flags(self) -> list[str]:
        flags = [
            "git",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.quotePath=false",
            "-c",
            "commit.gpgSign=false",
            "-c",
            "protocol.ext.allow=never",
            "-c",
            "credential.helper=",
        ]
        if self._cfg.write_back == "pr":
            flags.extend(["-c", "core.sshCommand=false"])
            if self._cfg.effective_progress_url().lower().startswith("https://"):
                gh_q = shlex.quote(self._cfg.gh_bin)
                flags.extend(["-c", f"credential.helper=!{gh_q} auth git-credential"])
        return flags

    def _git(self, args: list[str], *, cwd: Path | None = None, check: bool = True) -> str:
        target = cwd or self.checkout_dir
        cmd = [*self._git_base_flags(), "-C", str(target), *args]
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
            env=self._git_env(),
        )
        if check and proc.returncode != 0:
            safe_err = self._scanner.scrub(proc.stderr or "", max_chars=300)
            raise RuntimeError(f"git {' '.join(args)} failed: {safe_err}")
        return proc.stdout

    def _git_bytes(self, args: list[str], *, cwd: Path | None = None, check: bool = True) -> bytes:
        target = cwd or self.checkout_dir
        cmd = [*self._git_base_flags(), "-C", str(target), *args]
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=False,
            check=False,
            timeout=120,
            env=self._git_env(),
        )
        if check and proc.returncode != 0:
            err_text = (proc.stderr or b"").decode("utf-8", errors="replace")
            safe_err = self._scanner.scrub(err_text, max_chars=300)
            raise RuntimeError(f"git {' '.join(args)} failed: {safe_err}")
        return proc.stdout

    def sync(self) -> None:
        """Clone or fast-forward pull the progress repo and validate every file inside it."""
        url = self._cfg.effective_progress_url()
        if not (self.checkout_dir / ".git").is_dir():
            self.checkout_dir.parent.mkdir(parents=True, exist_ok=True)
            proc = subprocess.run(
                [
                    *self._git_base_flags(),
                    "clone",
                    "--",
                    url,
                    str(self.checkout_dir),
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=120,
                env=self._git_env(),
            )
            if proc.returncode != 0:
                safe_err = self._scanner.scrub(proc.stderr or "", max_chars=300)
                raise RuntimeError(f"git clone failed: {safe_err}")
        else:
            self._git(["fetch", "origin", "main"])
            self._git(["checkout", "main"])
            self._git(["reset", "--hard", "origin/main"])
            self._git(["clean", "-fd"])

        self._git(["config", "user.name", self._cfg.identity.github_user])
        self._git(["config", "user.email", self._cfg.identity.commit_email])
        self.assert_valid()

    def assert_valid(self) -> None:
        violations = validate_progress_repo(self.checkout_dir)
        if violations:
            raise ValidationError("progress repo validation failed: " + "; ".join(violations))

    def read_state(self, rel_path: str, default: Any) -> Any:
        if not is_allowed_progress_path(rel_path):
            raise ValidationError(f"disallowed state path: {rel_path!r}")
        full = self.checkout_dir / rel_path
        if not full.exists():
            return default
        data = json.loads(full.read_text(encoding="utf-8"))
        validate_state_data(rel_path, data)
        return data

    def write_state(self, rel_path: str, data: Any) -> Path:
        if not is_allowed_progress_path(rel_path):
            raise ValidationError(f"disallowed state path: {rel_path!r}")
        validate_state_data(rel_path, data)
        encoded = json.dumps(data, indent=2, sort_keys=True) + "\n"
        if len(encoded.encode("utf-8")) > max_bytes_for_progress_path(rel_path):
            raise ValidationError(f"state file exceeds size limit: {rel_path}")
        self._scanner.assert_clean_text(encoded, artifact=rel_path)
        full = self.checkout_dir / rel_path
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_text(encoded, encoding="utf-8")
        return full

    def write_markdown(self, rel_path: str, content: str) -> Path:
        if not is_allowed_progress_path(rel_path):
            raise ValidationError(f"disallowed markdown path: {rel_path!r}")
        raw = content.encode("utf-8")
        if len(raw) > max_bytes_for_progress_path(rel_path):
            raise ValidationError(f"markdown exceeds size limit: {rel_path}")
        self._scanner.assert_clean_text(content, artifact=rel_path)
        full = self.checkout_dir / rel_path
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_text(content, encoding="utf-8")
        return full

    def acquire_shared_lock(
        self,
        run_id: str,
        *,
        now: datetime | None = None,
        ttl_hours: int = DEFAULT_LOCK_TTL_HOURS,
        dry_run: bool = False,
    ) -> bool:
        """Acquire shared lock in state/lock.json.

        Returns True if an expired lock was taken over.
        """
        validate_slug_part(run_id, "run_id")
        ts = now or datetime.now(UTC)

        if self._cfg.write_back == "pr":
            # PR mode is single-runner (no cross-host lock commits).
            return False

        for attempt in range(1, MAX_PUSH_RETRIES + 1):
            current = self.read_state("state/lock.json", {})
            took_over = False
            if current:
                expires = _parse_iso(current["expires"])
                if expires > ts and current["run_id"] != run_id:
                    raise LockHeldError(
                        f"shared lock held by run {current['run_id']} "
                        f"(runner={current['runner_id']}) until {current['expires']}"
                    )
                if expires <= ts:
                    took_over = True

            # A dry run checks the lock but never writes it: the file would never be committed
            # or released, so it would linger in the checkout and `status` would show a phantom
            # holder.
            if dry_run:
                return took_over

            lock_doc = {
                "run_id": run_id,
                "runner_id": self._cfg.runner_id,
                "started": _format_iso(ts),
                "expires": _format_iso(ts + timedelta(hours=ttl_hours)),
            }
            self.write_state("state/lock.json", lock_doc)

            committed = self._commit_allowlisted(
                f"chore(lock): acquire lock for {run_id}",
                only_paths=["state/lock.json"],
            )
            if not committed:
                return took_over
            if self._try_push_direct():
                return took_over

            # Push lost race: fetch, reset, recheck.
            if attempt < MAX_PUSH_RETRIES:
                self._git(["fetch", "origin", "main"])
                self._git(["reset", "--hard", "origin/main"])
                self.assert_valid()
        raise LockHeldError("failed to acquire shared lock after retries")

    def renew_shared_lock(
        self,
        run_id: str,
        *,
        now: datetime | None = None,
        ttl_hours: int = DEFAULT_LOCK_TTL_HOURS,
        dry_run: bool = False,
    ) -> bool:
        """Extend the TTL of the currently held shared lock without staging unrelated files."""
        validate_slug_part(run_id, "run_id")
        if self._cfg.write_back == "pr" or dry_run:
            return False
        ts = now or datetime.now(UTC)
        current = self.read_state("state/lock.json", {})
        if current and current.get("run_id") != run_id:
            raise LockHeldError(
                f"cannot renew shared lock; held by run {current.get('run_id')} "
                f"(runner={current.get('runner_id')})"
            )
        started = str(current.get("started") or _format_iso(ts))
        lock_doc = {
            "run_id": run_id,
            "runner_id": self._cfg.runner_id,
            "started": started,
            "expires": _format_iso(ts + timedelta(hours=ttl_hours)),
        }
        self.write_state("state/lock.json", lock_doc)
        if self._commit_allowlisted(
            f"chore(lock): renew lock for {run_id}",
            only_paths=["state/lock.json"],
        ):
            self._push_with_rebase_retry()
            return True
        return False

    def release_shared_lock(self, run_id: str, *, dry_run: bool = False) -> None:
        if self._cfg.write_back == "pr" or dry_run:
            return
        current = self.read_state("state/lock.json", {})
        if current and current.get("run_id") != run_id:
            return
        self.write_state("state/lock.json", {})
        if self._commit_allowlisted(
            f"chore(lock): release lock for {run_id}",
            only_paths=["state/lock.json"],
        ):
            self._push_with_rebase_retry()

    def commit_and_write_back(
        self,
        message: str,
        *,
        run_id: str,
        dry_run: bool = False,
    ) -> bool:
        """Validate, scan, commit, and write back progress repo changes."""
        self.assert_valid()
        if not self._has_changes():
            return False

        if dry_run:
            # Still scan everything we would stage so dry-run surfaces leak issues!
            self._stage_allowlisted()
            try:
                self._scanner.assert_clean_staged(
                    self.checkout_dir,
                    commit_message=message,
                    author_email=self._cfg.identity.commit_email,
                )
            finally:
                self._git(["reset", "HEAD"])
            return False

        if self._cfg.write_back == "direct":
            if not self._commit_allowlisted(message):
                return False
            self._push_with_rebase_retry()
            return True

        # Hardened PR mode: branch -> commit -> push -> PR -> allowlist -> --match-head-commit
        if self._github is None:
            raise RuntimeError("GitHubClient is required for pr write_back mode")
        self._pr_seq += 1
        branch = validate_branch_name(f"state/{run_id}-{self._pr_seq}")
        self._git(["checkout", "-B", branch])
        if not self._commit_allowlisted(message):
            self._git(["checkout", "main"])
            return False
        head_sha = self._git(["rev-parse", "HEAD"]).strip()
        self._git(["push", "-u", "origin", f"HEAD:refs/heads/{branch}"])
        self._github.create_and_merge_progress_pr(
            self._cfg.progress_repo,
            head_branch=branch,
            head_sha=head_sha,
            title=message,
            body=f"Automated state update for run `{run_id}`.",
        )
        self._git(["fetch", "origin", "main"])
        self._git(["checkout", "main"])
        self._git(["reset", "--hard", "origin/main"])
        return True

    def _has_changes(self) -> bool:
        out = self._git(["status", "--porcelain"])
        return bool(out.strip())

    def _stage_allowlisted(self, *, only_paths: list[str] | None = None) -> list[str]:
        if only_paths is not None:
            staged: list[str] = []
            for rel in only_paths:
                if not is_allowed_progress_path(rel):
                    raise ValidationError(f"refusing to stage non-allowlisted path: {rel!r}")
                staged.append(rel)
            if staged:
                self._git(["add", "--", *staged])
            return staged

        raw = self._git_bytes(["status", "--porcelain", "-z", "-uall"])
        staged = []
        chunks = raw.split(b"\x00")
        idx = 0
        while idx < len(chunks):
            entry = chunks[idx]
            idx += 1
            if not entry:
                continue
            text = entry.decode("utf-8", errors="surrogateescape")
            if len(text) < 4:
                continue
            xy = text[:2]
            rel = text[3:]
            if "R" in xy or "C" in xy:
                # Rename/copy entries are followed by the original path token.
                idx += 1
            if not is_allowed_progress_path(rel):
                raise ValidationError(f"refusing to stage non-allowlisted path: {rel!r}")
            staged.append(rel)
        if staged:
            self._git(["add", "--", *staged])
        return staged

    def _commit_allowlisted(
        self,
        message: str,
        *,
        only_paths: list[str] | None = None,
    ) -> bool:
        if only_paths is None:
            self.assert_valid()
        else:
            # Clear any leftover staged paths so lock updates only commit lock state.
            self._git(["reset", "HEAD"], check=False)
        staged = self._stage_allowlisted(only_paths=only_paths)
        if not staged:
            return False
        # Check whether anything is actually staged after `git add`.
        diff_cached = self._git_bytes(["diff", "--cached", "--name-only", "-z"])
        if not diff_cached:
            return False

        try:
            self._scanner.assert_clean_staged(
                self.checkout_dir,
                commit_message=message,
                author_email=self._cfg.identity.commit_email,
            )
        except ScanBlockedError:
            self._git(["reset", "HEAD"], check=False)
            raise
        prev_head = self._git(["rev-parse", "HEAD"]).strip()
        self._git(["commit", "-m", message])
        try:
            self._scanner.assert_clean_git_commit(self.checkout_dir, ref="HEAD")
        except ScanBlockedError:
            self._git(["reset", "--hard", prev_head])
            raise
        return True

    def _try_push_direct(self) -> bool:
        proc = subprocess.run(
            [
                *self._git_base_flags(),
                "-C",
                str(self.checkout_dir),
                "push",
                "origin",
                "HEAD:refs/heads/main",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
            env=self._git_env(),
        )
        return proc.returncode == 0

    def _push_with_rebase_retry(self) -> None:
        for attempt in range(1, MAX_PUSH_RETRIES + 1):
            if self._try_push_direct():
                return
            if attempt < MAX_PUSH_RETRIES:
                self._git(["fetch", "origin", "main"])
                proc = subprocess.run(
                    [
                        *self._git_base_flags(),
                        "-C",
                        str(self.checkout_dir),
                        "rebase",
                        "--autostash",
                        "origin/main",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=120,
                    env=self._git_env(),
                )
                if proc.returncode != 0:
                    self._git(["rebase", "--abort"], check=False)
                    safe_err = self._scanner.scrub(proc.stderr or "", max_chars=300)
                    raise RuntimeError(f"git rebase origin/main failed: {safe_err}")
                self.assert_valid()
                revs = [
                    r.strip()
                    for r in self._git(["rev-list", "origin/main..HEAD"]).splitlines()
                    if r.strip()
                ]
                for rev in revs:
                    self._scanner.assert_clean_git_commit(self.checkout_dir, ref=rev)
        raise RuntimeError("direct push failed after rebase retries")
