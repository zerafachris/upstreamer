"""Unit tests for quota/rate-limit detection and reset time parsing."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from upstreamer.limits import (
    detect_limit,
    earliest_reset,
    is_agent_available,
    parse_reset_time,
    record_agent_failure,
    record_agent_success,
    record_limit_hit,
)

NOW = datetime(2026, 12, 9, 10, 0, 0, tzinfo=UTC)


def test_detect_http_429_with_retry_after_seconds() -> None:
    sample = "Error: HTTP 429 Too Many Requests. Retry-After: 900"
    hit = detect_limit(sample, now=NOW)
    assert hit is not None
    assert hit.reason == "http_429"
    assert hit.reset_at == NOW + timedelta(seconds=900)


def test_detect_claude_usage_limit_with_clock_time() -> None:
    sample = "You've hit your usage limit. Your limit resets at 3:00 PM UTC."
    hit = detect_limit(sample, now=NOW)
    assert hit is not None
    assert hit.reset_at == datetime(2026, 12, 9, 15, 0, 0, tzinfo=UTC)


def test_detect_clock_time_wraps_to_next_day() -> None:
    sample = "Rate limit exceeded; resets at 07:00 UTC."
    hit = detect_limit(sample, now=NOW)
    assert hit is not None
    assert hit.reset_at == datetime(2026, 12, 10, 7, 0, 0, tzinfo=UTC)


def test_detect_relative_duration() -> None:
    sample = "Rate limit reached for model. Please try again in 2h 15m."
    hit = detect_limit(sample, now=NOW)
    assert hit is not None
    assert hit.reset_at == NOW + timedelta(hours=2, minutes=15)


def test_detect_iso_timestamp() -> None:
    sample = "Quota exceeded. Available at: 2026-12-09T14:30:00Z"
    hit = detect_limit(sample, now=NOW)
    assert hit is not None
    assert hit.reset_at == datetime(2026, 12, 9, 14, 30, 0, tzinfo=UTC)


def test_detect_epoch_reset_header() -> None:
    target = NOW + timedelta(minutes=30)
    sample = f"insufficient_quota x-ratelimit-reset={int(target.timestamp())}"
    hit = detect_limit(sample, now=NOW)
    assert hit is not None
    assert hit.reset_at == target


def test_detect_limit_returns_none_for_normal_output() -> None:
    assert detect_limit("All 12 unit tests passed cleanly.", now=NOW) is None
    assert parse_reset_time("No limit error here", now=NOW) is None


def test_usage_state_tracking_and_earliest_reset() -> None:
    usage: dict = {"agents": {}}
    assert is_agent_available(usage, "opencode", now=NOW)

    record_limit_hit(
        usage, "opencode", reset_at=NOW + timedelta(minutes=40), reason="http_429", now=NOW
    )
    assert not is_agent_available(usage, "opencode", now=NOW)
    assert is_agent_available(usage, "opencode", now=NOW + timedelta(minutes=45))

    record_limit_hit(
        usage, "claude", reset_at=NOW + timedelta(minutes=20), reason="rate_limit", now=NOW
    )
    assert earliest_reset(usage, ["opencode", "claude"], now=NOW) == NOW + timedelta(minutes=20)

    for _ in range(3):
        record_agent_failure(usage, "gemini", error="crash")
    assert not is_agent_available(usage, "gemini", now=NOW)

    record_agent_success(usage, "gemini")
    assert is_agent_available(usage, "gemini", now=NOW)
