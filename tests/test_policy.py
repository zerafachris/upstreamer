"""Unit tests for AI policy checks, caps, cooldowns, and exclusions."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from upstreamer.config import (
    AgentConfig,
    CapsConfig,
    ControlConfig,
    ExclusionsConfig,
    IdentityConfig,
    MixConfig,
    ModesConfig,
    SandboxConfig,
    TargetsConfig,
)
from upstreamer.policy import (
    can_start_contribute,
    can_start_maintain,
    check_ai_policy,
    check_confidence,
)

DIGEST = "ghcr.io/example/agent@sha256:" + "a" * 64
NOW = datetime(2026, 12, 9, 12, 0, 0, tzinfo=UTC)


def _config(tmp_path: Path) -> ControlConfig:
    return ControlConfig(
        identity=IdentityConfig("example-user", "12345+example-user@users.noreply.github.com"),
        runner_id="runner-a",
        progress_repo="example-user/upstreamer-log",
        agents=(AgentConfig("opencode", DIGEST, ("opencode", "run"), tmp_path / "cfg"),),
        modes=ModesConfig(),
        caps=CapsConfig(
            new_prs_24h=2,
            open_prs_per_repo=1,
            repo_cooldown_days=7,
            min_confidence=8,
        ),
        mix=MixConfig(),
        sandbox=SandboxConfig(engine="podman", scratch=tmp_path / "scratch"),
        write_back="direct",
        exclusions=ExclusionsConfig(orgs=("blocked-org",), email_domains=("corp.example",)),
        targets=TargetsConfig(exclude_repos=("acme/no-touch",)),
    )


def test_ai_policy_allows_disclosure_requirement() -> None:
    decision = check_ai_policy(
        {
            "CONTRIBUTING.md": (
                "If you used AI assistance or coding agents, please disclose it in the PR body "
                "and verify all tests locally."
            )
        }
    )
    assert decision.allowed


def test_ai_policy_rejects_explicit_ai_ban() -> None:
    decision = check_ai_policy(
        {"AI_POLICY.md": "We do not accept AI-generated pull requests in this repository."}
    )
    assert not decision.allowed
    assert decision.permanent_exclude
    assert "ai-policy-ban" in (decision.reason or "")


def test_ai_policy_rejects_human_only_policy() -> None:
    decision = check_ai_policy(
        {"CONTRIBUTING.md": "All contributions must be authored solely by humans."}
    )
    assert not decision.allowed
    assert decision.permanent_exclude


def test_ai_policy_rejects_cla_requirement() -> None:
    decision = check_ai_policy(
        {"CONTRIBUTING.md": "Contributors must sign a Contributor License Agreement before merge."}
    )
    assert not decision.allowed
    assert decision.permanent_exclude
    assert "cla-required" in (decision.reason or "")


def test_ai_policy_checks_maintainer_comments() -> None:
    decision = check_ai_policy(
        {},
        maintainer_comments=["Please do not submit AI pull requests here."],
    )
    assert not decision.allowed
    assert decision.permanent_exclude


def test_caps_and_exclusions_enforced(tmp_path: Path) -> None:
    cfg = _config(tmp_path)
    excluded = [{"repo": "org/banned", "reason": "ai-policy-ban", "added_at": "2026-12-01"}]

    assert not can_start_contribute("blocked-org/lib", cfg, [], excluded, now=NOW).allowed
    assert not can_start_contribute("example-user/myrepo", cfg, [], excluded, now=NOW).allowed
    assert not can_start_contribute("acme/no-touch", cfg, [], excluded, now=NOW).allowed
    assert not can_start_contribute("org/banned", cfg, [], excluded, now=NOW).allowed
    assert can_start_contribute("good/repo", cfg, [], excluded, now=NOW).allowed


def test_24h_cap_open_cap_and_cooldown(tmp_path: Path) -> None:
    cfg = _config(tmp_path)
    prs = [
        {
            "repo": "a/one",
            "number": 1,
            "title": "t1",
            "state": "OPEN",
            "opened": "2026-12-09T06:00:00Z",
        },
        {
            "repo": "b/two",
            "number": 2,
            "title": "t2",
            "state": "MERGED",
            "opened": "2026-12-09T08:00:00Z",
            "merged": "2026-12-09",
        },
    ]
    # 24h cap reached (2/2)
    d = can_start_contribute("c/three", cfg, prs, [], now=NOW)
    assert not d.allowed
    assert d.reason == "cap-new-prs-24h"

    # Open PR per-repo cap reached on a/one
    old_open = [
        {"repo": "a/one", "number": 1, "title": "t1", "state": "OPEN", "opened": "2026-11-01"}
    ]
    d2 = can_start_contribute("a/one", cfg, old_open, [], now=NOW)
    assert not d2.allowed
    assert d2.reason == "cap-open-prs-per-repo"
    # Maintain on existing open PR is still allowed
    assert can_start_maintain("a/one", cfg, []).allowed

    # Cooldown applies for 7 days after close/merge
    recent_closed = [
        {
            "repo": "d/four",
            "number": 4,
            "title": "t4",
            "state": "CLOSED",
            "opened": "2026-11-20",
            "closed": "2026-12-05",
        }
    ]
    d3 = can_start_contribute("d/four", cfg, recent_closed, [], now=NOW)
    assert not d3.allowed
    assert d3.reason == "repo-cooldown"

    # Past cooldown -> allowed
    old_closed = [
        {
            "repo": "d/four",
            "number": 4,
            "title": "t4",
            "state": "CLOSED",
            "opened": "2026-11-01",
            "closed": "2026-11-20",
        }
    ]
    assert can_start_contribute("d/four", cfg, old_closed, [], now=NOW).allowed


def test_confidence_threshold(tmp_path: Path) -> None:
    cfg = _config(tmp_path)
    assert not check_confidence(7, cfg).allowed
    assert check_confidence(8, cfg).allowed
