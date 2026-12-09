from __future__ import annotations

import json
from dataclasses import dataclass

import pytest

from upstreamer.github import (
    GitHubClient,
    WorkflowRefusedError,
    ensure_ai_disclosure,
)
from upstreamer.scan import ScanBlockedError, Scanner
from upstreamer.validate import ValidationError


@dataclass
class FakeProc:
    returncode: int = 0
    stdout: str = ""
    stderr: str = ""


def test_open_pr_scans_uses_stdin_and_appends_ai_note() -> None:
    calls: list[tuple[list[str], str | None]] = []

    def fake_run(cmd, *, input=None, **_kwargs):
        calls.append((cmd, input))
        return FakeProc(stdout="https://github.com/octo/repo/pull/42\n")

    client = GitHubClient(scanner=Scanner(), runner=fake_run)
    url = client.open_pr(
        "octo/repo",
        head="alice:fix/bug-1",
        base="main",
        title="fix: handle empty list",
        body="Fixes #12 by checking length.",
    )
    assert url == "https://github.com/octo/repo/pull/42"
    cmd, stdin_text = calls[0]
    assert "--body-file" in cmd
    assert "-" in cmd
    assert stdin_text is not None
    assert "AI coding-agent assistance" in stdin_text


def test_open_pr_blocks_leaked_secret_and_flag_injection() -> None:
    client = GitHubClient(scanner=Scanner(), runner=lambda *a, **k: FakeProc())

    with pytest.raises(ValidationError):
        client.open_pr(
            "octo/-evil",
            head="fix/a",
            base="main",
            title="t",
            body="b",
        )

    leaked = "token=" + "ghp_" + "A" * 36
    with pytest.raises(ScanBlockedError):
        client.open_pr(
            "octo/repo",
            head="fix/a",
            base="main",
            title="t",
            body=leaked,
        )


def test_workflow_refusal_is_typed() -> None:
    def fake_run(*_a, **_k):
        return FakeProc(
            returncode=1,
            stderr="refusing to allow a Personal Access Token to create or update workflow",
        )

    client = GitHubClient(scanner=Scanner(), runner=fake_run)
    with pytest.raises(WorkflowRefusedError):
        client.fork_repo("octo/repo")


def test_check_token_scopes_direct_vs_pr() -> None:
    def ok_direct(*_a, **_k):
        return FakeProc(stdout="HTTP/2 200\r\nX-OAuth-Scopes: public_repo\r\n\r\n{}")

    def broad_token(*_a, **_k):
        return FakeProc(stdout="HTTP/2 200\r\nX-OAuth-Scopes: repo, workflow\r\n\r\n{}")

    c1 = GitHubClient(scanner=Scanner(), runner=ok_direct)
    rep1 = c1.check_token_scopes(write_back="direct")
    assert rep1.ok is True
    assert rep1.scopes == ("public_repo",)

    rep_pr = c1.check_token_scopes(write_back="pr")
    assert rep_pr.ok is False

    c2 = GitHubClient(scanner=Scanner(), runner=broad_token)
    rep2 = c2.check_token_scopes(write_back="direct")
    assert rep2.ok is False
    assert any("forbidden" in e for e in rep2.errors)


def test_merge_progress_pr_verifies_allowlist_and_pins_head_sha() -> None:
    seen: list[list[str]] = []
    sha = "a" * 40

    def fake_run(cmd, **_k):
        seen.append(cmd)
        if cmd[1:3] == ["pr", "create"]:
            return FakeProc(stdout="https://github.com/example/log/pull/7\n")
        if cmd[1] == "api" and "/files" in cmd[2]:
            return FakeProc(stdout=json.dumps([{"filename": "state/prs.json"}]))
        return FakeProc(stdout="")

    client = GitHubClient(scanner=Scanner(), runner=fake_run)
    client.create_and_merge_progress_pr(
        "example/log",
        head_branch="state/run-1",
        head_sha=sha,
        title="chore: sync state",
        body="Run summary.",
    )
    merge_cmd = seen[-1]
    assert "--match-head-commit" in merge_cmd
    assert sha in merge_cmd
    assert "--auto" not in merge_cmd


def test_merge_progress_pr_rejects_disallowed_file() -> None:
    sha = "b" * 40

    def fake_run(cmd, **_k):
        if cmd[1:3] == ["pr", "create"]:
            return FakeProc(stdout="https://github.com/example/log/pull/8\n")
        if cmd[1] == "api" and "/files" in cmd[2]:
            return FakeProc(stdout=json.dumps([{"filename": "upstreamer.yaml"}]))
        raise AssertionError("merge should not have been called")

    client = GitHubClient(scanner=Scanner(), runner=fake_run)
    with pytest.raises(ValidationError, match="disallowed path"):
        client.create_and_merge_progress_pr(
            "example/log",
            head_branch="state/run-2",
            head_sha=sha,
            title="chore: sync state",
            body="Run summary.",
        )


def test_ensure_ai_disclosure_idempotent() -> None:
    once = ensure_ai_disclosure("Fixes #1.")
    assert ensure_ai_disclosure(once) == once
