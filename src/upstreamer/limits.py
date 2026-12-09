"""Quota and rate-limit detection and reset time parsing for AI coding agents."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

LIMIT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("http_429", re.compile(r"\b(?:http\s*429|status\s*429|error\s*429|429\s+too\s+many)\b", re.I)),
    ("rate_limit", re.compile(r"\brate[- ]limit(?:ed|s|\s+exceeded|\s+reached)?\b", re.I)),
    (
        "quota_exceeded",
        re.compile(
            r"\b(?:quota|usage\s+limit|token\s+limit|credit\s+limit)\b.{0,40}"
            r"\b(?:exceeded|reached|exhausted|depleted)\b",
            re.I,
        ),
    ),
    (
        "usage_limit_generic",
        re.compile(
            r"\b(?:you(?:'ve| have)\s+hit\s+your\s+(?:usage|rate|session)\s+limit|"
            r"daily\s+limit\s+reached|too\s+many\s+requests)\b",
            re.I,
        ),
    ),
    ("insufficient_quota", re.compile(r"\binsufficient_quota\b", re.I)),
    ("overloaded", re.compile(r"\b(?:api\s+is\s+overloaded|overloaded_error)\b", re.I)),
)

ISO_TS_RE = re.compile(
    r"(?:resets?\s*(?:at|on)?|retry[- ]after|available\s*(?:at|again\s*at)?|until)\s*[:=]?\s*"
    r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?(?:Z|[+-]\d{2}:?\d{2})?)",
    re.I,
)

DURATION_RE = re.compile(
    r"(?:try\s+again|retry|wait|resets?|available)\s+(?:in|after)\s+"
    r"(?:(?P<hours>\d+)\s*(?:h|hr|hrs|hour|hours)\s*)?"
    r"(?:(?P<minutes>\d+)\s*(?:m|min|mins|minute|minutes)\s*)?"
    r"(?:(?P<seconds>\d+)\s*(?:s|sec|secs|second|seconds))?",
    re.I,
)

RETRY_AFTER_SECS_RE = re.compile(r"\bretry[- ]after\s*[:=]\s*(\d+)\b", re.I)

CLOCK_TIME_RE = re.compile(
    r"(?:resets?|available|try\s+again)\s+(?:at\s+)?(\d{1,2})(?::(\d{2}))?\s*(am|pm)?\s*(UTC|GMT)?\b",
    re.I,
)

EPOCH_RE = re.compile(r"(?:reset(?:_at|_time)?|x-ratelimit-reset)\s*[:=]\s*(1[6-9]\d{8})\b", re.I)

DEFAULT_FALLBACK_MINUTES = 60


@dataclass(frozen=True)
class LimitHit:
    reason: str
    reset_at: datetime | None


def parse_reset_time(text: str, *, now: datetime | None = None) -> datetime | None:
    """Extract a UTC reset timestamp from agent error output, or None if unavailable."""
    ref = (now or datetime.now(UTC)).astimezone(UTC)

    # 1. Explicit ISO-8601 timestamp.
    m = ISO_TS_RE.search(text)
    if m:
        raw_ts = m.group(1).strip().replace(" ", "T")
        if raw_ts.endswith("Z"):
            raw_ts = raw_ts[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(raw_ts)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=UTC)
            return parsed.astimezone(UTC)
        except ValueError:
            pass

    # 2. Unix epoch seconds (e.g. x-ratelimit-reset: 1796800000).
    m = EPOCH_RE.search(text)
    if m:
        try:
            ts = int(m.group(1))
            parsed = datetime.fromtimestamp(ts, tz=UTC)
            if parsed > ref - timedelta(minutes=5):
                return parsed
        except (ValueError, OverflowError):
            pass

    # 3. Retry-After numeric seconds header.
    m = RETRY_AFTER_SECS_RE.search(text)
    if m:
        secs = int(m.group(1))
        if secs > 0:
            return ref + timedelta(seconds=secs)

    # 4. Relative duration ("try again in 2h 15m", "retry after 45 minutes").
    for m in DURATION_RE.finditer(text):
        hours = int(m.group("hours") or 0)
        minutes = int(m.group("minutes") or 0)
        seconds = int(m.group("seconds") or 0)
        total = hours * 3600 + minutes * 60 + seconds
        if total > 0:
            return ref + timedelta(seconds=total)

    # 5. Clock time ("resets at 3:00 PM UTC", "resets at 14:30 UTC").
    m = CLOCK_TIME_RE.search(text)
    if m:
        hour = int(m.group(1))
        minute = int(m.group(2) or 0)
        ampm = (m.group(3) or "").lower()
        if ampm == "pm" and hour < 12:
            hour += 12
        elif ampm == "am" and hour == 12:
            hour = 0
        if 0 <= hour <= 23 and 0 <= minute <= 59:
            candidate = ref.replace(hour=hour, minute=minute, second=0, microsecond=0)
            if candidate <= ref:
                candidate += timedelta(days=1)
            return candidate

    return None


def detect_limit(output: str, *, now: datetime | None = None) -> LimitHit | None:
    """Detect whether agent output indicates a quota or rate limit."""
    if not output:
        return None
    for reason, pattern in LIMIT_PATTERNS:
        if pattern.search(output):
            reset_at = parse_reset_time(output, now=now)
            return LimitHit(reason=reason, reset_at=reset_at)
    return None


def is_agent_available(
    usage_data: dict[str, Any],
    agent_name: str,
    *,
    now: datetime | None = None,
    max_consecutive_failures: int = 3,
) -> bool:
    """Return True if the agent is neither rate-limited nor retired due to failures."""
    ref = (now or datetime.now(UTC)).astimezone(UTC)
    entry = (usage_data.get("agents") or {}).get(agent_name)
    if not isinstance(entry, dict):
        return True
    if int(entry.get("consecutive_failures") or 0) >= max_consecutive_failures:
        return False
    reset_raw = entry.get("reset_at")
    if reset_raw:
        try:
            reset_dt = datetime.fromisoformat(str(reset_raw).replace("Z", "+00:00"))
            if reset_dt.tzinfo is None:
                reset_dt = reset_dt.replace(tzinfo=UTC)
            if reset_dt > ref:
                return False
        except ValueError:
            return False
    return True


def record_limit_hit(
    usage_data: dict[str, Any],
    agent_name: str,
    *,
    reset_at: datetime | None,
    reason: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Update usage.json structure in-place with a quota/rate-limit hit."""
    ref = (now or datetime.now(UTC)).astimezone(UTC)
    if reset_at is not None and reset_at.astimezone(UTC) > ref:
        effective_reset = reset_at.astimezone(UTC)
    else:
        effective_reset = ref + timedelta(minutes=DEFAULT_FALLBACK_MINUTES)
    agents = usage_data.setdefault("agents", {})
    entry = agents.setdefault(
        agent_name,
        {"limit_hits": 0, "reset_at": None, "consecutive_failures": 0, "last_error": None},
    )
    entry["limit_hits"] = int(entry.get("limit_hits") or 0) + 1
    entry["reset_at"] = effective_reset.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    entry["last_error"] = reason[:200]
    return usage_data


def record_agent_failure(
    usage_data: dict[str, Any],
    agent_name: str,
    *,
    error: str,
) -> dict[str, Any]:
    agents = usage_data.setdefault("agents", {})
    entry = agents.setdefault(
        agent_name,
        {"limit_hits": 0, "reset_at": None, "consecutive_failures": 0, "last_error": None},
    )
    entry["consecutive_failures"] = int(entry.get("consecutive_failures") or 0) + 1
    entry["last_error"] = error[:200]
    return usage_data


def record_agent_success(usage_data: dict[str, Any], agent_name: str) -> dict[str, Any]:
    agents = usage_data.setdefault("agents", {})
    entry = agents.setdefault(
        agent_name,
        {"limit_hits": 0, "reset_at": None, "consecutive_failures": 0, "last_error": None},
    )
    entry["consecutive_failures"] = 0
    entry["reset_at"] = None
    entry["last_error"] = None
    return usage_data


def earliest_reset(
    usage_data: dict[str, Any],
    agent_names: tuple[str, ...] | list[str],
    *,
    now: datetime | None = None,
) -> datetime | None:
    """Return the earliest future reset timestamp among the given agents."""
    ref = (now or datetime.now(UTC)).astimezone(UTC)
    agents = usage_data.get("agents") or {}
    candidates: list[datetime] = []
    for name in agent_names:
        entry = agents.get(name)
        if not isinstance(entry, dict):
            continue
        reset_raw = entry.get("reset_at")
        if not reset_raw:
            continue
        try:
            dt = datetime.fromisoformat(str(reset_raw).replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=UTC)
            if dt > ref:
                candidates.append(dt.astimezone(UTC))
        except ValueError:
            continue
    return min(candidates) if candidates else None
