"""Unit tests for queue selection, PR refresh, and CLI subcommands."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from upstreamer.cli import cmd_doctor, main
from upstreamer.config import load_config
from upstreamer.github import GitHubClient
from upstreamer.queue import (
    parse_confidence,
    parse_reply_line,
    refresh_prs_and_queue,
    select_tasks,
)
from upstreamer.sandbox import SandboxRunner
from upstreamer.scan import Scanner

DIGEST = "ghcr.io/example/agent@sha256:" + "c" * 64
NOW = datetime(2026, 12, 9, 12, 0, 0, tzinfo=UTC)


def _write_config(
    tmp_path: Path,
    *,
    write_back: str = "direct",
    ssh_key: Path | None = None,
) -> Path:
    agent_cfg = tmp_path / "agent-cfg"
    agent_cfg.mkdir(exist_ok=True)
    effective_ssh_key = ssh_key
    if effective_ssh_key is None and write_back == "direct":
        effective_ssh_key = tmp_path / "default_deploy_key"
    data = {
        "identity": {
            "github_user": "example-user",
            "commit_email": "12345+example-user@users.noreply.github.com",
        },
        "runner_id": "runner-a",
        "progress_repo": "example-user/upstreamer-log",
        "ssh_key_file": str(effective_ssh_key) if effective_ssh_key else None,
        "agents": [
            {
                "name": "opencode",
                "image": DIGEST,
                "command": ["opencode", "run"],
                "config_dir": str(agent_cfg),
            }
        ],
        "modes": {
            "cron": {"time_budget_min": 45, "max_new_prs": 1, "max_followups": 5},
        },
        "caps": {
            "new_prs_24h": 5,
            "open_prs_per_repo": 2,
            "repo_cooldown_days": 7,
            "min_confidence": 8,
        },
        "mix": {"contribute": 0.5, "maintain": 0.5},
        "sandbox": {
            "engine": "podman",
            "scratch": str(tmp_path / "scratch"),
            "memory": "2g",
            "cpus": 2,
            "pids": 512,
            "timeout_min": 15,
        },
        "write_back": write_back,
        "exclusions": {"orgs": ["blocked-org"], "email_domains": []},
    }
    cfg_path = tmp_path / "upstreamer.yaml"
    cfg_path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return cfg_path


def test_parse_confidence_and_reply_line() -> None:
    assert parse_confidence("Approach looks solid.\nConfidence: 9/10\n") == 9
    assert parse_confidence("Confidence: 15/10") is None
    assert parse_confidence("no score") is None
    assert parse_reply_line("Done.\nReply: Fixed edge case and added test.") == (
        "Fixed edge case and added test."
    )


def test_select_tasks_enforces_mix_caps_and_exclusions(tmp_path: Path) -> None:
    cfg = load_config(_write_config(tmp_path))
    queue = [
        {
            "id": "c-blocked",
            "kind": "contribute",
            "repo": "blocked-org/app",
            "title": "Skip org",
            "score": 99,
            "status": "pending",
        },
        {
            "id": "c-good",
            "kind": "contribute",
            "repo": "acme/good",
            "title": "Fix bug",
            "score": 80,
            "status": "pending",
        },
        {
            "id": "m-pr1",
            "kind": "maintain",
            "repo": "beta/lib",
            "title": "Fix review",
            "score": 90,
            "status": "pending",
            "pr_number": 4,
        },
    ]
    selected = select_tasks(queue, [], [], cfg, max_new_prs=1, max_followups=5, now=NOW)
    assert [t["id"] for t in selected] == ["m-pr1", "c-good"]


def test_refresh_prs_and_queue_enqueues_maintain_for_changes_requested(tmp_path: Path) -> None:
    cfg = load_config(_write_config(tmp_path))
    scanner = Scanner.from_config(cfg)

    def fake_gh(cmd, **kwargs):
        if "search/issues" in cmd:
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps(
                    {
                        "items": [
                            {
                                "html_url": "https://github.com/acme/demo/pull/7",
                                "title": "Fix parser",
                                "state": "open",
                                "created_at": "2026-12-08T10:00:00Z",
                                "updated_at": "2026-12-09T10:00:00Z",
                                "pull_request": {"merged_at": None},
                            }
                        ]
                    }
                ),
                stderr="",
            )
        if "view" in cmd:
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps(
                    {
                        "state": "OPEN",
                        "reviewDecision": "CHANGES_REQUESTED",
                        "statusCheckRollup": [{"conclusion": "SUCCESS"}],
                        "headRefName": "upstreamer/fix-parser",
                        "headRepositoryOwner": {"login": "example-user"},
                        "updatedAt": "2026-12-09T10:00:00Z",
                    }
                ),
                stderr="",
            )
        raise AssertionError(f"unexpected gh cmd: {cmd}")

    gh = GitHubClient(scanner=scanner, runner=fake_gh)
    prs, queue = refresh_prs_and_queue(gh, cfg, [], [], now=NOW)
    assert len(prs) == 1
    assert prs[0]["review_status"] == "CHANGES_REQUESTED"
    assert prs[0]["ci_status"] == "PASS"
    assert len(queue) == 1
    assert queue[0]["kind"] == "maintain"
    assert queue[0]["pr_number"] == 7


def test_cli_init_status_and_readme(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cfg_path = _write_config(tmp_path)
    progress_dir = tmp_path / "progress"

    assert main(["init", "--config", str(cfg_path), "--progress-dir", str(progress_dir)]) == 0
    assert (progress_dir / "state" / "prs.json").is_file()

    assert main(["status", "--config", str(cfg_path), "--progress-dir", str(progress_dir)]) == 0
    out = capsys.readouterr().out
    assert "PRs: 0 total" in out

    assert (
        main(["readme", "--config", str(cfg_path), "--progress-dir", str(progress_dir), "--write"])
        == 0
    )
    readme_text = (progress_dir / "README.md").read_text(encoding="utf-8")
    assert "No merged pull requests yet." in readme_text


def test_doctor_passes_clean_direct_mode_and_flags_planted_files(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    key = tmp_path / "deploy_key"
    key.write_text("dummy-key-placeholder\n", encoding="utf-8")
    cfg_path = _write_config(tmp_path, write_back="direct", ssh_key=key)
    cfg = load_config(cfg_path)
    progress_dir = tmp_path / "progress"
    assert main(["init", "--config", str(cfg_path), "--progress-dir", str(progress_dir)]) == 0

    scanner = Scanner.from_config(cfg)
    gh_ok = GitHubClient(
        scanner=scanner,
        runner=lambda cmd, **kw: SimpleNamespace(
            returncode=0,
            stdout="HTTP/2 200\r\nX-OAuth-Scopes: public_repo\r\n\r\n{}",
            stderr="",
        ),
    )
    sb_ok = SandboxRunner(
        cfg.sandbox,
        runner=lambda cmd, **kw: SimpleNamespace(returncode=0, stdout="podman 5.0", stderr=""),
    )
    assert cmd_doctor(cfg, progress_dir=progress_dir, github=gh_ok, sandbox=sb_ok) == 0

    # Plant untrusted upstreamer.yaml + .github workflow -> doctor must fail!
    (progress_dir / "upstreamer.yaml").write_text("write_back: direct\n", encoding="utf-8")
    (progress_dir / ".github" / "workflows").mkdir(parents=True)
    (progress_dir / ".github" / "workflows" / "bad.yml").write_text("on: push\n", encoding="utf-8")
    assert cmd_doctor(cfg, progress_dir=progress_dir, github=gh_ok, sandbox=sb_ok) == 1
    err = capsys.readouterr().err
    assert "upstreamer.yaml" in err
    assert ".github" in err
