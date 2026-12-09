"""AI-policy checks, contribution caps, repo cooldowns, and exclusion enforcement.

The AI-policy check cannot be disabled. Progress-repo state can only make the runner
more cautious (additional exclusions), never relax caps from the local control config.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from upstreamer.config import ControlConfig
from upstreamer.validate import validate_repo_slug

# Explicit prohibition patterns for AI-authored contributions.
AI_BAN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ai-policy-ban",
        re.compile(
            r"\b(?:no|do\s+not\s+(?:submit|open|send|use)|we\s+do\s+not\s+accept|"
            r"not\s+accept(?:ing)?|prohibit(?:ed|s)?|forbid(?:den|s)?|ban(?:ned|s)?|"
            r"reject(?:ed|s)?|strictly\s+no)\b"
            r"[^.\n]{0,60}\b(?:ai[- ]generated|llm[- ]generated|ai\s+contributions?|"
            r"ai\s+pull\s+requests?|ai\s+prs?|automated\s+ai|ai\s+slop|coding\s+agents?|"
            r"generated\s+by\s+(?:ai|llms?|chatgpt|claude|copilot))\b",
            re.I,
        ),
    ),
    (
        "ai-policy-ban",
        re.compile(
            r"\b(?:ai[- ]generated|llm[- ]generated|ai[- ]authored)\b"
            r"[^.\n]{0,60}\b(?:not\s+(?:allowed|accepted|permitted|welcome)|"
            r"will\s+be\s+(?:closed|rejected)|are\s+(?:prohibited|banned|forbidden))\b",
            re.I,
        ),
    ),
    (
        "ai-policy-human-only",
        re.compile(
            r"\b(?:all\s+(?:code|contributions?|prs?)\s+must\s+be\s+(?:written|authored)\s+"
            r"(?:solely\s+|entirely\s+)?by\s+humans?|"
            r"human[- ]written\s+code\s+only)\b",
            re.I,
        ),
    ),
)

CLA_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "cla-required",
        re.compile(
            r"\b(?:must\s+sign|requires?\s+(?:signing\s+)?(?:a|our|the))\b"
            r"[^.\n]{0,60}\b(?:cla|contributor\s+license\s+agreement)\b",
            re.I,
        ),
    ),
    (
        "cla-required",
        re.compile(
            r"\bcontributor\s+license\s+agreement\s*\(cla\)\s+(?:is\s+)?required\b",
            re.I,
        ),
    ),
)


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    reason: str | None = None
    permanent_exclude: bool = False


def check_ai_policy(
    policy_files: dict[str, str],
    *,
    maintainer_comments: list[str] | tuple[str, ...] = (),
) -> PolicyDecision:
    """Evaluate repository policy files and maintainer comments.

    This check is mandatory and cannot be disabled. Repositories that forbid AI
    assistance or require signing a CLA are permanently excluded.
    """
    sources: list[tuple[str, str]] = list(policy_files.items())
    for idx, comment in enumerate(maintainer_comments):
        sources.append((f"comment#{idx + 1}", comment))

    for source_name, text in sources:
        if not text:
            continue
        for reason_code, pattern in AI_BAN_PATTERNS:
            if pattern.search(text):
                return PolicyDecision(
                    allowed=False,
                    reason=f"{reason_code} ({source_name})",
                    permanent_exclude=True,
                )
        for reason_code, pattern in CLA_PATTERNS:
            if pattern.search(text):
                return PolicyDecision(
                    allowed=False,
                    reason=f"{reason_code} ({source_name})",
                    permanent_exclude=True,
                )

    return PolicyDecision(allowed=True)


def _parse_date_or_ts(raw: str | None) -> datetime | None:
    if not raw:
        return None
    text = str(raw).strip()
    if len(text) == 10:
        text = f"{text}T00:00:00+00:00"
    else:
        text = text.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def is_repo_excluded(
    repo: str,
    config: ControlConfig,
    excluded_entries: list[dict[str, Any]],
) -> PolicyDecision:
    """Check whether a repo is excluded by control config org/repo lists or state/excluded.json."""
    owner, _name = validate_repo_slug(repo)
    repo_lower = repo.lower()
    owner_lower = owner.lower()

    if owner_lower in {o.lower() for o in config.exclusions.orgs}:
        return PolicyDecision(allowed=False, reason="excluded-org", permanent_exclude=False)

    if owner_lower == config.identity.github_user.lower():
        return PolicyDecision(allowed=False, reason="own-repo", permanent_exclude=False)

    if repo_lower in {r.lower() for r in config.targets.exclude_repos}:
        return PolicyDecision(allowed=False, reason="excluded-config", permanent_exclude=False)

    for entry in excluded_entries:
        if str(entry.get("repo", "")).lower() == repo_lower:
            reason = str(entry.get("reason") or "excluded")
            return PolicyDecision(allowed=False, reason=reason, permanent_exclude=True)

    return PolicyDecision(allowed=True)


def count_new_prs_24h(prs: list[dict[str, Any]], *, now: datetime | None = None) -> int:
    """Count PRs opened in the last 24 hours across all repos and modes."""
    ref = (now or datetime.now(UTC)).astimezone(UTC)
    cutoff = ref - timedelta(hours=24)
    count = 0
    for pr in prs:
        opened_dt = _parse_date_or_ts(pr.get("opened"))
        if opened_dt is not None and opened_dt >= cutoff:
            count += 1
    return count


def count_open_prs_for_repo(prs: list[dict[str, Any]], repo: str) -> int:
    repo_lower = repo.lower()
    return sum(
        1
        for pr in prs
        if str(pr.get("repo", "")).lower() == repo_lower and pr.get("state") == "OPEN"
    )


def repo_in_cooldown(
    prs: list[dict[str, Any]],
    repo: str,
    cooldown_days: int,
    *,
    now: datetime | None = None,
) -> bool:
    """Return True if a PR was opened or closed in this repo within cooldown_days."""
    if cooldown_days <= 0:
        return False
    ref = (now or datetime.now(UTC)).astimezone(UTC)
    cutoff = ref - timedelta(days=cooldown_days)
    repo_lower = repo.lower()
    for pr in prs:
        if str(pr.get("repo", "")).lower() != repo_lower:
            continue
        for field in ("opened", "closed", "merged"):
            dt = _parse_date_or_ts(pr.get(field))
            if dt is not None and dt >= cutoff:
                return True
    return False


def can_start_contribute(
    repo: str,
    config: ControlConfig,
    prs: list[dict[str, Any]],
    excluded_entries: list[dict[str, Any]],
    *,
    now: datetime | None = None,
) -> PolicyDecision:
    """Evaluate all caps, cooldowns, and exclusions for a new `contribute` task."""
    excl = is_repo_excluded(repo, config, excluded_entries)
    if not excl.allowed:
        return excl

    if count_new_prs_24h(prs, now=now) >= config.caps.new_prs_24h:
        return PolicyDecision(allowed=False, reason="cap-new-prs-24h")

    if count_open_prs_for_repo(prs, repo) >= config.caps.open_prs_per_repo:
        return PolicyDecision(allowed=False, reason="cap-open-prs-per-repo")

    if repo_in_cooldown(prs, repo, config.caps.repo_cooldown_days, now=now):
        return PolicyDecision(allowed=False, reason="repo-cooldown")

    return PolicyDecision(allowed=True)


def can_start_maintain(
    repo: str,
    config: ControlConfig,
    excluded_entries: list[dict[str, Any]],
) -> PolicyDecision:
    """Evaluate exclusions for a `maintain` task on an existing open PR."""
    return is_repo_excluded(repo, config, excluded_entries)


def check_confidence(confidence: int, config: ControlConfig) -> PolicyDecision:
    """Enforce minimum confidence threshold from trusted control config."""
    if confidence < config.caps.min_confidence:
        return PolicyDecision(
            allowed=False,
            reason=f"confidence {confidence} below minimum {config.caps.min_confidence}",
        )
    return PolicyDecision(allowed=True)
