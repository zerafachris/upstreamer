from __future__ import annotations

import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from upstreamer.config import (
    AgentConfig,
    CapsConfig,
    ControlConfig,
    IdentityConfig,
    MixConfig,
    ModesConfig,
    SandboxConfig,
)
from upstreamer.progress import LocalLock, LockHeldError, ProgressRepo
from upstreamer.scan import ScanBlockedError, Scanner
from upstreamer.validate import ValidationError


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-c", "core.hooksPath=/dev/null", "-C", str(cwd), *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout


def _init_bare_progress_remote(tmp_path: Path) -> Path:
    bare = tmp_path / "remote.git"
    _git(tmp_path, "init", "--bare", "-b", "main", str(bare))

    seed = tmp_path / "seed"
    _git(tmp_path, "clone", str(bare), str(seed))
    _git(seed, "config", "user.name", "example")
    _git(seed, "config", "user.email", "12345+example@users.noreply.github.com")
    (seed / "README.md").write_text("# Progress\n", encoding="utf-8")
    (seed / "state").mkdir()
    (seed / "state" / "prs.json").write_text("[]\n", encoding="utf-8")
    (seed / "state" / "queue.json").write_text("[]\n", encoding="utf-8")
    (seed / "state" / "excluded.json").write_text("[]\n", encoding="utf-8")
    (seed / "state" / "usage.json").write_text('{"agents": {}}\n', encoding="utf-8")
    (seed / "state" / "lock.json").write_text("{}\n", encoding="utf-8")
    _git(seed, "add", "-A")
    _git(seed, "commit", "-m", "chore: init progress repo")
    _git(seed, "push", "origin", "HEAD:refs/heads/main")
    return bare


def _make_config(tmp_path: Path, remote: Path) -> ControlConfig:
    scratch = tmp_path / "scratch"
    scratch.mkdir(exist_ok=True)
    return ControlConfig(
        identity=IdentityConfig(
            github_user="example",
            commit_email="12345+example@users.noreply.github.com",
        ),
        runner_id="runner-a",
        progress_repo="example/upstreamer-log",
        progress_repo_url=str(remote),
        agents=(
            AgentConfig(
                name="opencode",
                image="ghcr.io/example/agent@sha256:" + "a" * 64,
                command=("opencode", "run"),
                config_dir=tmp_path / "agent-cfg",
            ),
        ),
        modes=ModesConfig(),
        caps=CapsConfig(),
        mix=MixConfig(),
        sandbox=SandboxConfig(engine="podman", scratch=scratch),
        write_back="direct",
    )


def test_local_lock_blocks_second_holder(tmp_path: Path) -> None:
    lock_file = tmp_path / ".lock"
    with LocalLock(lock_file):
        with pytest.raises(LockHeldError):
            with LocalLock(lock_file):
                pass


def test_shared_lock_acquire_conflict_expiry_and_release(tmp_path: Path) -> None:
    bare = _init_bare_progress_remote(tmp_path)
    cfg_a = _make_config(tmp_path, bare)
    scanner = Scanner.from_config(cfg_a)

    repo_a = ProgressRepo(cfg_a, checkout_dir=tmp_path / "clone-a", scanner=scanner)
    repo_a.sync()
    now = datetime(2026, 12, 9, 6, 0, tzinfo=UTC)
    assert repo_a.acquire_shared_lock("run-1", now=now, ttl_hours=2) is False

    # Second runner sees live lock and fails.
    repo_b = ProgressRepo(cfg_a, checkout_dir=tmp_path / "clone-b", scanner=scanner)
    repo_b.sync()
    with pytest.raises(LockHeldError):
        repo_b.acquire_shared_lock("run-2", now=now + timedelta(minutes=30))

    # After expiry, second runner takes over lock cleanly.
    assert repo_b.acquire_shared_lock("run-2", now=now + timedelta(hours=3)) is True
    lock_doc = repo_b.read_state("state/lock.json", {})
    assert lock_doc["run_id"] == "run-2"
    assert "host" not in lock_doc

    repo_b.release_shared_lock("run-2")
    repo_a.sync()
    assert repo_a.read_state("state/lock.json", {}) == {}


def test_progress_repo_rejects_planted_config_and_leaks(tmp_path: Path) -> None:
    bare = _init_bare_progress_remote(tmp_path)
    cfg = _make_config(tmp_path, bare)
    scanner = Scanner.from_config(cfg)
    repo = ProgressRepo(cfg, checkout_dir=tmp_path / "clone", scanner=scanner)
    repo.sync()

    # Planted upstreamer.yaml fails validation.
    (repo.checkout_dir / "upstreamer.yaml").write_text("write_back: direct\n", encoding="utf-8")
    with pytest.raises(ValidationError, match="upstreamer.yaml"):
        repo.assert_valid()
    (repo.checkout_dir / "upstreamer.yaml").unlink()

    # Leaked secret in markdown is blocked before writing.
    secret = "ghp_" + "Z" * 36
    with pytest.raises(ScanBlockedError):
        repo.write_markdown("runs/2026-12-09/run-1.md", f"oops {secret}\n")


def test_direct_mode_strips_github_token_from_git_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GH_TOKEN", "ghp_" + "X" * 36)
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_" + "Y" * 36)
    bare = _init_bare_progress_remote(tmp_path)
    cfg = _make_config(tmp_path, bare)
    repo = ProgressRepo(cfg, checkout_dir=tmp_path / "clone", scanner=Scanner.from_config(cfg))
    env = repo._git_env()
    assert "GH_TOKEN" not in env
    assert "GITHUB_TOKEN" not in env


def test_dry_run_acquire_leaves_no_lock_and_status_reports_free(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Issue #11: `status` reads state/lock.json without syncing, so a dry-run lease left in the
    # checkout showed up as a phantom holder.
    from upstreamer.cli import cmd_status

    bare = _init_bare_progress_remote(tmp_path)
    cfg = _make_config(tmp_path, bare)
    scanner = Scanner.from_config(cfg)
    checkout = tmp_path / "clone-dry"
    repo = ProgressRepo(cfg, checkout_dir=checkout, scanner=scanner)
    repo.sync()
    now = datetime(2026, 12, 9, 6, 0, tzinfo=UTC)

    assert repo.acquire_shared_lock("run-dry", now=now, dry_run=True) is False
    assert repo.read_state("state/lock.json", {}) == {}
    dirty = subprocess.run(
        ["git", "status", "--porcelain"], cwd=checkout, capture_output=True, text=True, check=True
    ).stdout
    assert dirty == ""

    assert cmd_status(cfg, progress_dir=checkout) == 0
    assert "Lock: free" in capsys.readouterr().out


def test_dry_run_acquire_still_respects_a_live_lock(tmp_path: Path) -> None:
    bare = _init_bare_progress_remote(tmp_path)
    cfg = _make_config(tmp_path, bare)
    scanner = Scanner.from_config(cfg)
    now = datetime(2026, 12, 9, 6, 0, tzinfo=UTC)

    holder = ProgressRepo(cfg, checkout_dir=tmp_path / "clone-real", scanner=scanner)
    holder.sync()
    holder.acquire_shared_lock("run-real", now=now, ttl_hours=2)

    dry = ProgressRepo(cfg, checkout_dir=tmp_path / "clone-dry", scanner=scanner)
    dry.sync()
    with pytest.raises(LockHeldError):
        dry.acquire_shared_lock("run-dry", now=now + timedelta(minutes=5), dry_run=True)
