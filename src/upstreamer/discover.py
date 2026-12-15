"""Tier-weighted candidate discovery that enqueues pending contribute tasks."""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime, timedelta
from typing import Any

from upstreamer.config import ControlConfig, TierConfig
from upstreamer.github import GitHubClient
from upstreamer.policy import is_repo_excluded
from upstreamer.scan import Scanner, scrub_summary
from upstreamer.validate import validate_repo_slug

logger = logging.getLogger(__name__)

DISCOVER_LABELS: tuple[str, ...] = ("good first issue", "help wanted")
SEARCH_LIMIT = 10
PER_TIER_CAP = 5


def _parse_ts(raw: str) -> datetime | None:
    text = (raw or "").strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def recency_factor(updated_at: str, *, now: datetime) -> float:
    """Return 1.0 for issues updated <= 7 days ago, 0.7 for <= 30 days, else 0.4."""
    updated = _parse_ts(updated_at)
    if updated is None:
        return 0.4
    age = now.astimezone(UTC) - updated
    if age <= timedelta(days=7):
        return 1.0
    if age <= timedelta(days=30):
        return 0.7
    return 0.4


def score_candidate(weight: float, updated_at: str, *, now: datetime) -> float:
    """Score = round(weight * 10 * recency, 2), clamped to [0, 100]."""
    score = round(weight * 10 * recency_factor(updated_at, now=now), 2)
    return max(0.0, min(100.0, score))


def order_tiers(tiers: tuple[TierConfig, ...], prs: list[dict[str, Any]]) -> list[TierConfig]:
    """Order tiers by oldest last PR (tiers with no PRs first), then weight, then name."""
    latest_by_repo: dict[str, str] = {}
    for pr in prs:
        repo = str(pr.get("repo") or "").lower()
        opened = str(pr.get("opened") or "")
        if repo and opened > latest_by_repo.get(repo, ""):
            latest_by_repo[repo] = opened

    def _key(tier: TierConfig) -> tuple[int, str, float, str]:
        stamps = [latest_by_repo[r.lower()] for r in tier.repos if r.lower() in latest_by_repo]
        if not stamps:
            return (0, "", -tier.weight, tier.name)
        return (1, max(stamps), -tier.weight, tier.name)

    return sorted(tiers, key=_key)


def _task_id(repo: str, issue_number: int) -> str:
    owner, name = validate_repo_slug(repo)
    raw = f"contribute-{owner}-{name}-i{issue_number}"
    return re.sub(r"[^A-Za-z0-9_.-]", "-", raw)[:120]


def _scrub(text: str, scanner: Scanner | None) -> str:
    if scanner is not None:
        return scanner.scrub(text, max_chars=200)
    return scrub_summary(text, max_chars=200)


def discover_and_enqueue(
    github: GitHubClient,
    config: ControlConfig,
    prs: list[dict[str, Any]],
    queue: list[dict[str, Any]],
    excluded: list[dict[str, Any]],
    *,
    now: datetime,
    dry_run: bool = False,
    scanner: Scanner | None = None,
) -> list[dict[str, Any]]:
    """Enqueue pending contribute tasks from tier repos; returns the enqueued tasks.

    In dry-run mode the candidates are returned but `queue` is not mutated.
    """
    if not config.tiers:
        return []

    ref = now.astimezone(UTC)
    now_iso = ref.strftime("%Y-%m-%dT%H:%M:%SZ")
    existing_ids = {str(item.get("id") or "") for item in queue}
    added: list[dict[str, Any]] = []

    for tier in order_tiers(config.tiers, prs):
        enqueued_in_tier = 0
        for repo in tier.repos:
            if enqueued_in_tier >= PER_TIER_CAP:
                break
            if not is_repo_excluded(repo, config, excluded).allowed:
                continue
            try:
                issues = github.search_issues(repo, labels=DISCOVER_LABELS, limit=SEARCH_LIMIT)
            except Exception as exc:
                logger.warning("discover search failed for %s: %s", repo, _scrub(str(exc), scanner))
                continue
            for issue in issues:
                if enqueued_in_tier >= PER_TIER_CAP:
                    break
                if issue.get("assignees"):
                    continue
                number_raw = issue.get("number")
                if isinstance(number_raw, bool) or not isinstance(number_raw, int):
                    continue
                number = int(number_raw)
                if number < 1:
                    continue
                task_id = _task_id(repo, number)
                if task_id in existing_ids:
                    continue
                score = score_candidate(tier.weight, str(issue.get("updated_at") or ""), now=ref)
                task: dict[str, Any] = {
                    "id": task_id,
                    "kind": "contribute",
                    "repo": repo,
                    "title": str(issue.get("title") or "")[:500],
                    "score": score,
                    "status": "pending",
                    "issue": number,
                    "attempts": 0,
                    "updated_at": now_iso,
                }
                added.append(task)
                existing_ids.add(task_id)
                enqueued_in_tier += 1
                if not dry_run:
                    queue.append(task)
    return added
