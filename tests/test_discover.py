"""Tests for tier-weighted candidate discovery and cron auto-discovery."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

from test_cli_and_queue import _write_config
from upstreamer.cli import cmd_discover
from upstreamer.config import TierConfig, load_config
from upstreamer.discover import (
    DISCOVER_LABELS,
    discover_and_enqueue,
    order_tiers,
    recency_factor,
    score_candidate,
)
from upstreamer.github import GitHubError
from upstreamer.queue import CronRunner
from upstreamer.sandbox import SandboxRunner
from upstreamer.scan import Scanner
from upstreamer.validate import ValidationError

NOW = datetime(2026, 12, 9, 12, 0, 0, tzinfo=UTC)


class _FakeSearch:
    def __init__(self, issues_by_repo: dict[str, Any]) -> None:
        self.issues_by_repo = issues_by_repo
        self.calls: list[tuple[str, tuple[str, ...], int]] = []

    def search_issues(
        self,
        repo: str,
        labels: tuple[str, ...] = DISCOVER_LABELS,
        limit: int = 10,
    ) -> list[dict[str, Any]]:
        self.calls.append((repo, tuple(labels), limit))
        value = self.issues_by_repo.get(repo, [])
        if isinstance(value, Exception):
            raise value
        return value


def _tier_cfg(
    tmp_path: Path,
    tiers: Any,
    *,
    mix: dict[str, float] | None = None,
) -> Path:
    path = _write_config(tmp_path)
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["tiers"] = tiers
    if mix is not None:
        data["mix"] = mix
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def _issue(number: int, *, days_ago: int = 1, assignees: tuple[str, ...] = ()) -> dict[str, Any]:
    updated = (NOW - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "number": number,
        "title": f"Issue {number}",
        "labels": ("good first issue",),
        "assignees": assignees,
        "updated_at": updated,
        "url": f"https://github.com/acme/demo/issues/{number}",
    }


def test_tiers_config_validation(tmp_path: Path) -> None:
    with pytest.raises(ValidationError, match="duplicate tier repo"):
        load_config(
            _tier_cfg(
                tmp_path,
                [
                    {"name": "a", "weight": 1.0, "repos": ["acme/one"]},
                    {"name": "b", "weight": 1.0, "repos": ["acme/one"]},
                ],
            )
        )
    with pytest.raises(ValidationError, match="config schema error"):
        load_config(_tier_cfg(tmp_path, [{"name": "a", "weight": 0, "repos": []}]))
    with pytest.raises(ValidationError, match="config schema error"):
        load_config(_tier_cfg(tmp_path, [{"name": "a", "weight": 11, "repos": []}]))
    with pytest.raises(ValidationError, match="duplicate tier name"):
        load_config(
            _tier_cfg(
                tmp_path,
                [
                    {"name": "a", "weight": 1.0, "repos": ["acme/one"]},
                    {"name": "a", "weight": 0.5, "repos": ["acme/two"]},
                ],
            )
        )
    with pytest.raises(ValidationError):
        load_config(_tier_cfg(tmp_path, [{"name": "a", "weight": 1.0, "repos": ["bad slug"]}]))
    with pytest.raises(ValidationError, match="invalid tier name"):
        load_config(_tier_cfg(tmp_path, [{"name": "bad name!", "weight": 1.0, "repos": []}]))

    cfg = load_config(
        _tier_cfg(
            tmp_path,
            [
                {"name": "data-eng", "weight": 1.0, "repos": ["dbt-labs/dbt-core"]},
                {"name": "ai-tools", "weight": 0.8, "repos": ["BerriAI/litellm"]},
            ],
        )
    )
    assert cfg.tiers == (
        TierConfig(name="data-eng", weight=1.0, repos=("dbt-labs/dbt-core",)),
        TierConfig(name="ai-tools", weight=0.8, repos=("BerriAI/litellm",)),
    )


def test_order_tiers_by_oldest_last_pr() -> None:
    tiers = (
        TierConfig(name="recent", weight=1.0, repos=("acme/c",)),
        TierConfig(name="no-pr-low", weight=0.5, repos=("acme/b",)),
        TierConfig(name="no-pr-high", weight=2.0, repos=("acme/z",)),
        TierConfig(name="oldest", weight=0.2, repos=("acme/a",)),
    )
    prs = [
        {"repo": "acme/a", "opened": "2026-12-05T00:00:00Z"},
        {"repo": "acme/c", "opened": "2026-12-08T00:00:00Z"},
        {"repo": "acme/a", "opened": "2026-12-01T00:00:00Z"},
    ]
    ordered = order_tiers(tiers, prs)
    assert [t.name for t in ordered] == ["no-pr-high", "no-pr-low", "oldest", "recent"]


def test_score_and_recency_math() -> None:
    recent = (NOW - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
    month = (NOW - timedelta(days=20)).strftime("%Y-%m-%dT%H:%M:%SZ")
    old = (NOW - timedelta(days=60)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert recency_factor(recent, now=NOW) == 1.0
    assert recency_factor(month, now=NOW) == 0.7
    assert recency_factor(old, now=NOW) == 0.4
    assert score_candidate(1.0, recent, now=NOW) == 10.0
    assert score_candidate(1.0, month, now=NOW) == 7.0
    assert score_candidate(0.8, old, now=NOW) == 3.2
    assert score_candidate(10.0, recent, now=NOW) == 100.0
    seven = (NOW - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
    eight = (NOW - timedelta(days=8)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert recency_factor(seven, now=NOW) == 1.0
    assert recency_factor(eight, now=NOW) == 0.7


def test_discover_dedupes_excludes_and_caps_per_tier(tmp_path: Path) -> None:
    cfg = load_config(
        _tier_cfg(
            tmp_path,
            [
                {
                    "name": "data-eng",
                    "weight": 1.0,
                    "repos": ["acme/demo", "blocked-org/tool", "acme/state-excluded"],
                }
            ],
        )
    )
    issues = {
        "acme/demo": [
            _issue(1),
            _issue(2, assignees=("someone",)),  # assigned -> skipped
            _issue(3),  # already queued -> deduped
            _issue(4),
            _issue(5),
            _issue(6),
            _issue(7),
            _issue(8),  # over the per-tier cap of 5
        ],
    }
    fake = _FakeSearch(issues)
    queue = [
        {
            "id": "contribute-acme-demo-i3",
            "kind": "contribute",
            "repo": "acme/demo",
            "title": "Issue 3",
            "score": 1.0,
            "status": "done",
        }
    ]
    excluded = [
        {
            "repo": "acme/state-excluded",
            "reason": "deny-list",
            "added_at": "2026-12-01T00:00:00Z",
        }
    ]

    added = discover_and_enqueue(fake, cfg, [], queue, excluded, now=NOW)

    assert [t["issue"] for t in added] == [1, 4, 5, 6, 7]
    assert all(t["kind"] == "contribute" and t["status"] == "pending" for t in added)
    assert all(t["attempts"] == 0 and t["updated_at"] == "2026-12-09T12:00:00Z" for t in added)
    assert added[0]["id"] == "contribute-acme-demo-i1"
    assert added[0]["score"] == 10.0
    assert len(queue) == 6
    assert fake.calls == [("acme/demo", DISCOVER_LABELS, 10)]


def test_discover_dry_run_does_not_mutate_queue(tmp_path: Path) -> None:
    cfg = load_config(_tier_cfg(tmp_path, [{"name": "t", "weight": 1.0, "repos": ["acme/demo"]}]))
    fake = _FakeSearch({"acme/demo": [_issue(1), _issue(2)]})
    queue: list[dict[str, Any]] = []

    added = discover_and_enqueue(fake, cfg, [], queue, [], now=NOW, dry_run=True)

    assert len(added) == 2
    assert queue == []


def test_discover_search_failure_does_not_abort_other_repos(tmp_path: Path) -> None:
    cfg = load_config(
        _tier_cfg(
            tmp_path,
            [
                {
                    "name": "t",
                    "weight": 1.0,
                    "repos": ["acme/broken", "acme/ok"],
                }
            ],
        )
    )
    fake = _FakeSearch(
        {
            "acme/broken": GitHubError("gh search issues failed"),
            "acme/ok": [_issue(9)],
        }
    )
    queue: list[dict[str, Any]] = []

    added = discover_and_enqueue(fake, cfg, [], queue, [], now=NOW)

    assert [t["id"] for t in added] == ["contribute-acme-ok-i9"]


def test_discover_cli_dry_run_writes_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = load_config(_tier_cfg(tmp_path, [{"name": "t", "weight": 1.0, "repos": ["acme/demo"]}]))
    progress_dir = tmp_path / "progress"
    state_dir = progress_dir / "state"
    state_dir.mkdir(parents=True)
    (state_dir / "queue.json").write_text("[]\n", encoding="utf-8")
    (state_dir / "prs.json").write_text("[]\n", encoding="utf-8")
    (state_dir / "excluded.json").write_text("[]\n", encoding="utf-8")
    (progress_dir / "README.md").write_text("# log\n", encoding="utf-8")
    fake = _FakeSearch({"acme/demo": [_issue(1)]})

    rc = cmd_discover(cfg, progress_dir=progress_dir, dry_run=True, github=fake, now=NOW)

    out = capsys.readouterr().out
    assert rc == 0
    assert "acme/demo#1" in out
    assert "dry-run: 1 candidate(s)" in out
    assert (state_dir / "queue.json").read_text(encoding="utf-8") == "[]\n"


def test_discover_cli_no_tiers_is_noop(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cfg = load_config(_write_config(tmp_path))
    rc = cmd_discover(cfg, progress_dir=tmp_path / "progress")
    out = capsys.readouterr().out
    assert rc == 0
    assert "No tiers configured" in out


class _FakeProgress:
    def __init__(self, tmp_path: Path, *, queue: list[dict[str, Any]] | None = None) -> None:
        self.state: dict[str, Any] = {
            "state/prs.json": [],
            "state/queue.json": list(queue or []),
            "state/excluded.json": [],
            "state/usage.json": {"agents": {}},
        }
        self.checkout_dir = tmp_path / "progress"
        self.checkout_dir.mkdir(parents=True, exist_ok=True)

    def sync(self) -> None:
        return None

    def acquire_shared_lock(
        self, run_id: str, *, now: datetime | None = None, dry_run: bool = False
    ):
        del run_id, now, dry_run
        return False

    def renew_shared_lock(self, run_id: str, *, now: datetime | None = None, dry_run: bool = False):
        del run_id, now, dry_run
        return True

    def release_shared_lock(self, run_id: str, *, dry_run: bool = False) -> None:
        del run_id, dry_run
        return None

    def read_state(self, rel_path: str, default: Any) -> Any:
        return self.state.get(rel_path, default)

    def write_state(self, rel_path: str, data: Any) -> Path:
        self.state[rel_path] = data
        return self.checkout_dir / rel_path

    def write_markdown(self, rel_path: str, content: str) -> Path:
        del content
        return self.checkout_dir / rel_path

    def commit_and_write_back(self, message: str, *, run_id: str, dry_run: bool = False) -> bool:
        del message, run_id, dry_run
        return True


def _podman_runner(cmd: list[str], **kwargs: Any) -> Any:
    del kwargs
    if cmd[0] == "podman":
        return SimpleNamespace(returncode=0, stdout="podman version 5.0.0\n", stderr="")
    raise AssertionError(f"unexpected command: {cmd}")


def _make_runner(
    tmp_path: Path,
    cfg_path: Path,
    *,
    github: Any,
    progress: _FakeProgress,
) -> CronRunner:
    cfg = load_config(cfg_path)
    (cfg.sandbox.scratch).mkdir(parents=True, exist_ok=True)
    scanner = Scanner.from_config(cfg)
    sandbox = SandboxRunner(cfg.sandbox, runner=_podman_runner)
    return CronRunner(
        cfg,
        progress=progress,  # type: ignore[arg-type]
        github=github,  # type: ignore[arg-type]
        sandbox=sandbox,
        scanner=scanner,
        now_fn=lambda: NOW,
        preflight_readers=(lambda: 1.0, lambda: 8192),
    )


def test_run_auto_discovers_when_contribute_queue_empty(tmp_path: Path) -> None:
    cfg_path = _tier_cfg(
        tmp_path,
        [{"name": "data-eng", "weight": 1.0, "repos": ["acme/demo"]}],
        mix={"contribute": 0.0, "maintain": 1.0},
    )
    fake = _FakeSearch({"acme/demo": [_issue(1), _issue(2)]})
    progress = _FakeProgress(tmp_path)
    runner = _make_runner(tmp_path, cfg_path, github=fake, progress=progress)

    outcome = runner.run(dry_run=True, run_id="cron-discover-1", skip_github_refresh=True)

    assert outcome.status == "idle"
    queued = progress.state["state/queue.json"]
    assert [q["id"] for q in queued] == [
        "contribute-acme-demo-i1",
        "contribute-acme-demo-i2",
    ]
    assert any("Discovered 2 contribute candidate(s)" in e for e in outcome.events or [])


def test_run_skips_discover_when_pending_contribute_exists(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[object] = []

    def _record(*args: object, **kwargs: object) -> list[dict[str, Any]]:
        calls.append(args)
        return []

    monkeypatch.setattr("upstreamer.queue.discover_and_enqueue", _record)
    cfg_path = _tier_cfg(tmp_path, [{"name": "data-eng", "weight": 1.0, "repos": ["acme/demo"]}])
    queue = [
        {
            "id": "contribute-blocked-org-x-i1",
            "kind": "contribute",
            "repo": "blocked-org/x",
            "title": "Blocked repo task",
            "score": 5.0,
            "status": "pending",
        }
    ]
    progress = _FakeProgress(tmp_path, queue=queue)
    runner = _make_runner(tmp_path, cfg_path, github=_FakeSearch({}), progress=progress)

    outcome = runner.run(dry_run=True, run_id="cron-discover-2", skip_github_refresh=True)

    assert outcome.status == "idle"
    assert calls == []


def test_run_survives_discover_failure(tmp_path: Path) -> None:
    cfg_path = _tier_cfg(
        tmp_path,
        [{"name": "data-eng", "weight": 1.0, "repos": ["acme/demo"]}],
        mix={"contribute": 0.0, "maintain": 1.0},
    )
    fake = _FakeSearch({"acme/demo": GitHubError("rate limited")})
    progress = _FakeProgress(tmp_path)
    runner = _make_runner(tmp_path, cfg_path, github=fake, progress=progress)

    outcome = runner.run(dry_run=True, run_id="cron-discover-3", skip_github_refresh=True)

    assert outcome.status == "idle"
    assert progress.state["state/queue.json"] == []
