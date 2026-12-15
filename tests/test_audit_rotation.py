"""Tests for PR audit rotation via last_checked_at."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from test_cli_and_queue import _write_config
from upstreamer.config import load_config
from upstreamer.queue import refresh_prs_and_queue
from upstreamer.scan import Scanner
from upstreamer.validate import ValidationError, validate_state_data

NOW = datetime(2026, 12, 9, 12, 0, 0, tzinfo=UTC)
NOW_ISO = "2026-12-09T12:00:00Z"


class _FakeGitHub:
    def __init__(self, details: dict[tuple[str, int], Any]) -> None:
        self.details = details
        self.status_calls: list[tuple[str, int]] = []

    def fetch_authored_prs(self, github_user: str, *, exclude_orgs: tuple[str, ...] = ()):
        del github_user, exclude_orgs
        return []

    def fetch_pr_status(self, repo: str, number: int) -> dict[str, Any]:
        self.status_calls.append((repo, number))
        detail = self.details[(repo, number)]
        if isinstance(detail, Exception):
            raise detail
        return detail


def _pr(repo: str, number: int, **extra: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "repo": repo,
        "number": number,
        "title": f"PR {number}",
        "state": "OPEN",
        "opened": f"2026-12-0{number}T00:00:00Z",
    }
    base.update(extra)
    return base


def _detail(*, review: str = "APPROVED", ci: str = "SUCCESS") -> dict[str, Any]:
    return {
        "state": "OPEN",
        "reviewDecision": review,
        "statusCheckRollup": [{"conclusion": ci}],
        "headRefName": "upstreamer/fix",
        "headRepositoryOwner": {"login": "example-user"},
        "updatedAt": "2026-12-09T11:00:00Z",
    }


def test_prs_schema_accepts_and_rejects_last_checked_at() -> None:
    base = {
        "repo": "acme/demo",
        "number": 1,
        "title": "t",
        "state": "OPEN",
        "opened": "2026-12-01T00:00:00Z",
    }
    validate_state_data("state/prs.json", [{**base, "last_checked_at": NOW_ISO}])
    validate_state_data("state/prs.json", [{**base, "last_checked_at": None}])
    with pytest.raises(ValidationError):
        validate_state_data("state/prs.json", [{**base, "last_checked_at": 12345}])
    with pytest.raises(ValidationError):
        validate_state_data("state/prs.json", [{**base, "last_checked_at": "x" * 41}])


def test_refresh_queries_only_oldest_n_and_stamps_selected(tmp_path: Path) -> None:
    cfg = load_config(_write_config(tmp_path))
    scanner = Scanner.from_config(cfg)
    prs = [
        _pr("acme/demo1", 1, ci_status="FAIL", review_status="NONE"),
        _pr("acme/demo2", 2, ci_status="FAIL", review_status="NONE", last_checked_at=""),
        _pr(
            "acme/demo3",
            3,
            ci_status="FAIL",
            review_status="NONE",
            last_checked_at="2026-12-08T12:00:00Z",
        ),
        _pr(
            "acme/demo4",
            4,
            ci_status="PASS",
            review_status="APPROVED",
            last_checked_at="2026-12-09T00:00:00Z",
        ),
    ]
    details = {
        ("acme/demo1", 1): _detail(ci="SUCCESS"),
        ("acme/demo2", 2): _detail(ci="SUCCESS"),
        ("acme/demo3", 3): _detail(ci="SUCCESS"),
        ("acme/demo4", 4): _detail(ci="SUCCESS"),
    }
    gh = _FakeGitHub(details)

    updated, _queue = refresh_prs_and_queue(
        gh, cfg, prs, [], now=NOW, scanner=scanner, audit_batch=2
    )

    assert gh.status_calls == [("acme/demo1", 1), ("acme/demo2", 2)]
    by_key = {(p["repo"], p["number"]): p for p in updated}
    assert by_key[("acme/demo1", 1)]["last_checked_at"] == NOW_ISO
    assert by_key[("acme/demo2", 2)]["last_checked_at"] == NOW_ISO
    assert by_key[("acme/demo1", 1)]["ci_status"] == "PASS"
    # Unselected PRs keep their stored statuses and cursor untouched.
    assert by_key[("acme/demo3", 3)]["last_checked_at"] == "2026-12-08T12:00:00Z"
    assert by_key[("acme/demo3", 3)]["ci_status"] == "FAIL"
    assert by_key[("acme/demo3", 3)]["review_status"] == "NONE"
    assert by_key[("acme/demo4", 4)]["last_checked_at"] == "2026-12-09T00:00:00Z"
    assert by_key[("acme/demo4", 4)]["ci_status"] == "PASS"


def test_refresh_stamps_last_checked_at_on_failure(tmp_path: Path) -> None:
    cfg = load_config(_write_config(tmp_path))
    scanner = Scanner.from_config(cfg)
    prs = [
        _pr("acme/demo1", 1),
        _pr("acme/demo2", 2, last_checked_at="2026-12-09T00:00:00Z"),
    ]
    gh = _FakeGitHub(
        {
            ("acme/demo1", 1): RuntimeError("boom"),
            ("acme/demo2", 2): _detail(),
        }
    )

    updated, _queue = refresh_prs_and_queue(
        gh, cfg, prs, [], now=NOW, scanner=scanner, audit_batch=1
    )

    assert gh.status_calls == [("acme/demo1", 1)]
    by_key = {(p["repo"], p["number"]): p for p in updated}
    assert by_key[("acme/demo1", 1)]["last_checked_at"] == NOW_ISO
    assert by_key[("acme/demo2", 2)]["last_checked_at"] == "2026-12-09T00:00:00Z"


def test_refresh_audit_batch_defaults_to_cron_max_followups(tmp_path: Path) -> None:
    cfg = load_config(_write_config(tmp_path))
    assert cfg.modes.cron.max_followups == 5
    scanner = Scanner.from_config(cfg)
    prs = [_pr(f"acme/demo{n}", n) for n in range(1, 8)]
    details = {(f"acme/demo{n}", n): _detail() for n in range(1, 8)}
    gh = _FakeGitHub(details)

    refresh_prs_and_queue(gh, cfg, prs, [], now=NOW, scanner=scanner)

    assert len(gh.status_calls) == cfg.modes.cron.max_followups


def test_maintain_enqueue_only_over_refreshed_batch(tmp_path: Path) -> None:
    cfg = load_config(_write_config(tmp_path))
    scanner = Scanner.from_config(cfg)
    prs = [
        _pr("acme/demo1", 1, last_checked_at="2026-12-01T00:00:00Z"),
        _pr("acme/demo2", 2, last_checked_at="2026-12-09T00:00:00Z"),
    ]
    details = {
        ("acme/demo1", 1): _detail(review="CHANGES_REQUESTED"),
        ("acme/demo2", 2): _detail(review="CHANGES_REQUESTED"),
    }
    gh = _FakeGitHub(details)

    _prs, queue = refresh_prs_and_queue(gh, cfg, prs, [], now=NOW, scanner=scanner, audit_batch=1)

    assert gh.status_calls == [("acme/demo1", 1)]
    assert [q["id"] for q in queue] == ["maintain-acme-demo1-pr1"]
