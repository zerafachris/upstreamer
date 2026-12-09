"""End-to-end integration tests for cron-mode runs against local bare git remotes."""

from __future__ import annotations

import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from upstreamer.config import load_config
from upstreamer.github import GitHubClient
from upstreamer.progress import ProgressRepo
from upstreamer.queue import CronRunner
from upstreamer.sandbox import SandboxRunner
from upstreamer.scan import Scanner
from upstreamer.validate import ValidationError

DIGEST_1 = "ghcr.io/example/opencode@sha256:" + "1" * 64
DIGEST_2 = "ghcr.io/example/claude@sha256:" + "2" * 64
FIXED_NOW = datetime(2026, 12, 9, 14, 0, 0, tzinfo=UTC)


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-c", "core.hooksPath=/dev/null", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout


def _init_bare_progress_remote(
    tmp_path: Path,
    *,
    queue_items: list[dict] | None = None,
    extra_files: dict[str, str] | None = None,
) -> Path:
    bare = tmp_path / "progress-origin.git"
    subprocess.run(
        ["git", "init", "--bare", "-b", "main", str(bare)], check=True, capture_output=True
    )

    seed = tmp_path / "progress-seed"
    subprocess.run(["git", "clone", str(bare), str(seed)], check=True, capture_output=True)
    _git(seed, "config", "user.name", "example-user")
    _git(seed, "config", "user.email", "12345+example-user@users.noreply.github.com")

    state_dir = seed / "state"
    state_dir.mkdir()
    (state_dir / "prs.json").write_text("[]\n", encoding="utf-8")
    (state_dir / "queue.json").write_text(
        json.dumps(queue_items or [], indent=2) + "\n", encoding="utf-8"
    )
    (state_dir / "excluded.json").write_text("[]\n", encoding="utf-8")
    (state_dir / "usage.json").write_text('{"agents": {}}\n', encoding="utf-8")
    (state_dir / "lock.json").write_text("{}\n", encoding="utf-8")
    (seed / "README.md").write_text(
        "# Progress Log\n\n<!-- upstreamer:start -->\n<!-- upstreamer:end -->\n",
        encoding="utf-8",
    )
    for rel, content in (extra_files or {}).items():
        p = seed / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

    _git(seed, "add", "-A")
    _git(seed, "commit", "-m", "chore: seed progress repo")
    _git(seed, "push", "origin", "HEAD:refs/heads/main")
    return bare


def _init_bare_target_and_fork(tmp_path: Path) -> tuple[Path, Path]:
    upstream = tmp_path / "upstream-demo.git"
    fork = tmp_path / "fork-demo.git"
    subprocess.run(
        ["git", "init", "--bare", "-b", "main", str(upstream)], check=True, capture_output=True
    )
    subprocess.run(
        ["git", "init", "--bare", "-b", "main", str(fork)], check=True, capture_output=True
    )

    seed = tmp_path / "target-seed"
    subprocess.run(["git", "clone", str(upstream), str(seed)], check=True, capture_output=True)
    _git(seed, "config", "user.name", "maintainer")
    _git(seed, "config", "user.email", "99+maintainer@users.noreply.github.com")
    (seed / "app.py").write_text("def add(a, b):\n    return a - b\n", encoding="utf-8")
    (seed / "test_app.py").write_text(
        "from app import add\n\ndef test_add():\n    assert add(2, 3) == 5\n",
        encoding="utf-8",
    )
    (seed / "pytest.ini").write_text("[pytest]\n", encoding="utf-8")
    # Plant a tracked repo-local agent config to verify it is stripped during agent run
    # and restored cleanly before commit so no unintended deletion enters the PR diff.
    (seed / ".mcp.json").write_text('{"servers": {}}\n', encoding="utf-8")
    _git(seed, "add", "-A")
    _git(seed, "commit", "-m", "init buggy repo")
    _git(seed, "push", "origin", "HEAD:refs/heads/main")
    _git(seed, "push", str(fork), "HEAD:refs/heads/main")
    return upstream, fork


def _build_control_config(
    tmp_path: Path,
    *,
    progress_remote: Path,
    agents: list[dict] | None = None,
) -> Path:
    cfg_dir_1 = tmp_path / "agent-cfg-1"
    cfg_dir_2 = tmp_path / "agent-cfg-2"
    cfg_dir_1.mkdir(exist_ok=True)
    cfg_dir_2.mkdir(exist_ok=True)
    agent_list = agents or [
        {
            "name": "opencode",
            "image": DIGEST_1,
            "command": ["fake-agent", "opencode"],
            "config_dir": str(cfg_dir_1),
        },
        {
            "name": "claude",
            "image": DIGEST_2,
            "command": ["fake-agent", "claude"],
            "config_dir": str(cfg_dir_2),
        },
    ]
    data = {
        "identity": {
            "github_user": "example-user",
            "commit_email": "12345+example-user@users.noreply.github.com",
        },
        "runner_id": "runner-test",
        "progress_repo": "example-user/upstreamer-log",
        "progress_repo_url": str(progress_remote),
        "agents": agent_list,
        "modes": {"cron": {"time_budget_min": 30, "max_new_prs": 1, "max_followups": 5}},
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
            "test_image": DIGEST_1,
            "memory": "2g",
            "cpus": 2,
            "pids": 512,
            "timeout_min": 10,
        },
        "write_back": "direct",
        "exclusions": {"orgs": [], "email_domains": []},
    }
    cfg_path = tmp_path / "control.yaml"
    cfg_path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return cfg_path


def _make_fake_podman_runner(
    *,
    limit_agents: set[str] | None = None,
    recorded_cmds: list[list[str]] | None = None,
):
    """Simulate rootless podman execution while asserting all hardened flags."""
    limited = limit_agents or set()
    seen = recorded_cmds if recorded_cmds is not None else []

    def fake_run(cmd, **kwargs):
        seen.append(list(cmd))
        if cmd[0] == "git":
            return subprocess.run(cmd, **kwargs)
        assert cmd[0] == "podman"
        if cmd[1] == "--version":
            return SimpleNamespace(returncode=0, stdout="podman version 5.0.0\n", stderr="")

        # Assert security flags on every container invocation.
        assert "--rm" in cmd
        assert "--cap-drop=ALL" in cmd
        assert "--security-opt=no-new-privileges" in cmd
        assert "--read-only" in cmd
        assert "/tmp:size=512m,nosuid,nodev" in cmd or "/tmp:size=512m,nosuid,nodev,noexec" in cmd
        assert "--userns=keep-id" in cmd

        # Extract mounted /work path and read-only status.
        work_dir: Path | None = None
        work_ro = False
        has_git_ro = False
        for idx, arg in enumerate(cmd):
            if arg == "-v" and idx + 1 < len(cmd):
                spec = cmd[idx + 1]
                if spec.endswith(":/work:rw"):
                    work_dir = Path(spec.split(":/work:rw", 1)[0])
                    work_ro = False
                elif spec.endswith(":/work:ro"):
                    work_dir = Path(spec.split(":/work:ro", 1)[0])
                    work_ro = True
                elif spec.endswith(":/work/.git:ro"):
                    has_git_ro = True
        assert work_dir is not None
        if not work_ro:
            assert has_git_ro

        if "pytest" in cmd:
            assert "--network=none" in cmd
            # Run actual test check on the workdir file without spawning host pytest plugins.
            code = (work_dir / "app.py").read_text(encoding="utf-8")
            if "return a + b" in code:
                return SimpleNamespace(returncode=0, stdout="1 passed\n", stderr="")
            return SimpleNamespace(returncode=1, stdout="", stderr="AssertionError: add failed\n")

        if "fake-agent" in cmd:
            assert "--network=pasta:--no-map-gw" in cmd
            # Repo-local agent config must have been stripped before agent starts!
            assert not (work_dir / ".mcp.json").exists()
            agent_name = cmd[cmd.index("fake-agent") + 1]
            if agent_name in limited:
                return SimpleNamespace(
                    returncode=1,
                    stdout="",
                    stderr="Error: HTTP 429 Too Many Requests. Retry-After: 900\n",
                )
            prompt = kwargs.get("input") or ""
            if "evaluating an open-source contribution task" in prompt:
                assert work_ro is True
                return SimpleNamespace(
                    returncode=0,
                    stdout="Fix off-by-sign bug in add().\nConfidence: 9/10\n",
                    stderr="",
                )
            assert work_ro is False
            # Implementation step: fix app.py
            (work_dir / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
            return SimpleNamespace(
                returncode=0,
                stdout="Fixed add() operator from subtraction to addition.",
                stderr="",
            )

        return SimpleNamespace(returncode=0, stdout="", stderr="")

    return fake_run


def _make_fake_github(
    scanner: Scanner,
    *,
    policy_files: dict[str, str] | None = None,
    created_prs: list[dict] | None = None,
) -> GitHubClient:
    prs_log = created_prs if created_prs is not None else []
    files = policy_files or {}

    def fake_gh(cmd, **kwargs):
        if "contents/" in " ".join(cmd):
            for fname, content in files.items():
                if f"contents/{fname}" in " ".join(cmd):
                    return SimpleNamespace(returncode=0, stdout=content, stderr="")
            return SimpleNamespace(returncode=1, stdout="", stderr="gh: Not Found (HTTP 404)")
        if "fork" in cmd:
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if "pr" in cmd and "create" in cmd:
            prs_log.append({"cmd": list(cmd), "body": kwargs.get("input", "")})
            return SimpleNamespace(
                returncode=0,
                stdout="https://github.com/acme/demo/pull/42\n",
                stderr="",
            )
        return SimpleNamespace(returncode=0, stdout="{}", stderr="")

    return GitHubClient(scanner=scanner, runner=fake_gh)


def test_integration_cron_end_to_end_contribute(tmp_path: Path) -> None:
    queue_items = [
        {
            "id": "fix-add",
            "kind": "contribute",
            "repo": "acme/demo",
            "title": "Fix add() returning difference instead of sum",
            "score": 95,
            "status": "pending",
            "issue": 1,
            "pr_number": None,
            "attempts": 0,
            "updated_at": None,
        }
    ]
    progress_remote = _init_bare_progress_remote(tmp_path, queue_items=queue_items)
    upstream_remote, fork_remote = _init_bare_target_and_fork(tmp_path)
    cfg = load_config(_build_control_config(tmp_path, progress_remote=progress_remote))
    scanner = Scanner.from_config(cfg)

    created_prs: list[dict] = []
    recorded_cmds: list[list[str]] = []
    gh = _make_fake_github(scanner, created_prs=created_prs)
    sandbox = SandboxRunner(
        cfg.sandbox, runner=_make_fake_podman_runner(recorded_cmds=recorded_cmds)
    )
    progress = ProgressRepo(
        cfg, checkout_dir=tmp_path / "progress-checkout", scanner=scanner, github=gh
    )

    runner = CronRunner(
        cfg,
        progress=progress,
        github=gh,
        sandbox=sandbox,
        scanner=scanner,
        now_fn=lambda: FIXED_NOW,
        preflight_readers=(lambda: 1.0, lambda: 8192),
        target_url_fn=lambda _repo: str(upstream_remote),
        fork_url_fn=lambda _fork: str(fork_remote),
    )

    outcome = runner.run(dry_run=False, run_id="cron-e2e-1", skip_github_refresh=True)
    assert outcome.status == "completed"
    assert outcome.prs_opened == 1
    assert outcome.agent_used == "opencode"

    # PR opened with mandatory AI-assistance disclosure
    assert len(created_prs) == 1
    assert "AI coding-agent assistance" in created_prs[0]["body"]

    # Fork remote received the pushed branch and .mcp.json was NOT deleted in the commit
    fork_branches = _git(fork_remote, "branch")
    assert "upstreamer/fix-add" in fork_branches
    diff_stat = _git(fork_remote, "show", "--name-status", "--format=", "upstreamer/fix-add")
    assert "M\tapp.py" in diff_stat
    assert ".mcp.json" not in diff_stat

    # Progress remote has updated state, SPEC, DONE, run report, README, and released lock
    verify_clone = tmp_path / "verify-progress"
    subprocess.run(
        ["git", "clone", str(progress_remote), str(verify_clone)], check=True, capture_output=True
    )
    assert json.loads((verify_clone / "state" / "lock.json").read_text(encoding="utf-8")) == {}
    prs_state = json.loads((verify_clone / "state" / "prs.json").read_text(encoding="utf-8"))
    assert len(prs_state) == 1
    assert prs_state[0]["number"] == 42
    assert (verify_clone / "tasks" / "fix-add" / "SPEC.md").is_file()
    assert (verify_clone / "tasks" / "fix-add" / "DONE.md").is_file()
    assert (verify_clone / "runs" / "2026-12-09" / "cron-e2e-1.md").is_file()
    assert "acme/demo" in (verify_clone / "README.md").read_text(encoding="utf-8")


def test_integration_dry_run_skips_fork_push_pr_and_progress_push(tmp_path: Path) -> None:
    queue_items = [
        {
            "id": "dry-task",
            "kind": "contribute",
            "repo": "acme/demo",
            "title": "Dry run fix",
            "score": 90,
            "status": "pending",
        }
    ]
    progress_remote = _init_bare_progress_remote(tmp_path, queue_items=queue_items)
    upstream_remote, fork_remote = _init_bare_target_and_fork(tmp_path)
    cfg = load_config(_build_control_config(tmp_path, progress_remote=progress_remote))
    scanner = Scanner.from_config(cfg)

    created_prs: list[dict] = []
    gh = _make_fake_github(scanner, created_prs=created_prs)
    sandbox = SandboxRunner(cfg.sandbox, runner=_make_fake_podman_runner())
    progress = ProgressRepo(
        cfg, checkout_dir=tmp_path / "progress-checkout", scanner=scanner, github=gh
    )

    remote_head_before = _git(progress_remote, "rev-parse", "main").strip()
    runner = CronRunner(
        cfg,
        progress=progress,
        github=gh,
        sandbox=sandbox,
        scanner=scanner,
        now_fn=lambda: FIXED_NOW,
        preflight_readers=(lambda: 1.0, lambda: 8192),
        target_url_fn=lambda _repo: str(upstream_remote),
        fork_url_fn=lambda _fork: str(fork_remote),
    )

    outcome = runner.run(dry_run=True, run_id="cron-dry-1", skip_github_refresh=True)
    assert outcome.status == "completed"
    assert outcome.prs_opened == 0
    assert created_prs == []
    assert "upstreamer/dry-task" not in _git(fork_remote, "branch")
    assert _git(progress_remote, "rev-parse", "main").strip() == remote_head_before


def test_integration_quota_switch_and_exhaustion(tmp_path: Path) -> None:
    queue_items = [
        {
            "id": "quota-task",
            "kind": "contribute",
            "repo": "acme/demo",
            "title": "Fix with failover",
            "score": 85,
            "status": "pending",
        }
    ]
    progress_remote = _init_bare_progress_remote(tmp_path, queue_items=queue_items)
    upstream_remote, fork_remote = _init_bare_target_and_fork(tmp_path)
    cfg = load_config(_build_control_config(tmp_path, progress_remote=progress_remote))
    scanner = Scanner.from_config(cfg)
    gh = _make_fake_github(scanner)

    # First run: opencode hits 429, runner switches to claude and succeeds!
    sandbox_switch = SandboxRunner(
        cfg.sandbox, runner=_make_fake_podman_runner(limit_agents={"opencode"})
    )
    progress = ProgressRepo(
        cfg, checkout_dir=tmp_path / "progress-checkout", scanner=scanner, github=gh
    )
    runner = CronRunner(
        cfg,
        progress=progress,
        github=gh,
        sandbox=sandbox_switch,
        scanner=scanner,
        now_fn=lambda: FIXED_NOW,
        preflight_readers=(lambda: 1.0, lambda: 8192),
        target_url_fn=lambda _repo: str(upstream_remote),
        fork_url_fn=lambda _fork: str(fork_remote),
    )
    outcome = runner.run(dry_run=True, run_id="cron-failover", skip_github_refresh=True)
    assert outcome.agent_used == "claude"
    usage = json.loads((progress.checkout_dir / "state" / "usage.json").read_text(encoding="utf-8"))
    assert usage["agents"]["opencode"]["limit_hits"] == 1

    # Second run: BOTH agents hit 429 -> cron mode saves and exits with quota-exhausted.
    progress_remote2 = _init_bare_progress_remote(tmp_path / "r2", queue_items=queue_items)
    cfg2 = load_config(_build_control_config(tmp_path / "r2", progress_remote=progress_remote2))
    sandbox_all = SandboxRunner(
        cfg2.sandbox, runner=_make_fake_podman_runner(limit_agents={"opencode", "claude"})
    )
    progress2 = ProgressRepo(
        cfg2, checkout_dir=tmp_path / "r2" / "checkout", scanner=scanner, github=gh
    )
    runner2 = CronRunner(
        cfg2,
        progress=progress2,
        github=gh,
        sandbox=sandbox_all,
        scanner=scanner,
        now_fn=lambda: FIXED_NOW,
        preflight_readers=(lambda: 1.0, lambda: 8192),
        target_url_fn=lambda _repo: str(upstream_remote),
        fork_url_fn=lambda _fork: str(fork_remote),
    )
    outcome2 = runner2.run(dry_run=False, run_id="cron-exhausted", skip_github_refresh=True)
    assert outcome2.status == "quota-exhausted"


@pytest.mark.parametrize(
    ("planted_path", "planted_content"),
    [
        ("upstreamer.yaml", "write_back: direct\n"),
        (".github/workflows/evil.yml", "on: pull_request_target\n"),
        ("tasks/t1/NOTES.md", "A" * (65 * 1024)),
    ],
)
def test_integration_rejects_planted_untrusted_progress_files(
    tmp_path: Path,
    planted_path: str,
    planted_content: str,
) -> None:
    progress_remote = _init_bare_progress_remote(
        tmp_path,
        extra_files={planted_path: planted_content},
    )
    cfg = load_config(_build_control_config(tmp_path, progress_remote=progress_remote))
    scanner = Scanner.from_config(cfg)
    gh = _make_fake_github(scanner)
    sandbox = SandboxRunner(cfg.sandbox, runner=_make_fake_podman_runner())
    progress = ProgressRepo(
        cfg, checkout_dir=tmp_path / "progress-checkout", scanner=scanner, github=gh
    )

    runner = CronRunner(
        cfg,
        progress=progress,
        github=gh,
        sandbox=sandbox,
        scanner=scanner,
        now_fn=lambda: FIXED_NOW,
        preflight_readers=(lambda: 1.0, lambda: 8192),
    )
    with pytest.raises(ValidationError):
        runner.run(dry_run=True, run_id="cron-reject", skip_github_refresh=True)


def test_integration_preflight_skip_and_ai_policy_exclusion(tmp_path: Path) -> None:
    queue_items = [
        {
            "id": "no-ai-repo",
            "kind": "contribute",
            "repo": "strict/noai",
            "title": "Small fix",
            "score": 90,
            "status": "pending",
        }
    ]
    progress_remote = _init_bare_progress_remote(tmp_path, queue_items=queue_items)
    cfg = load_config(_build_control_config(tmp_path, progress_remote=progress_remote))
    scanner = Scanner.from_config(cfg)
    gh = _make_fake_github(
        scanner,
        policy_files={"AI_POLICY.md": "We do not accept AI-generated pull requests."},
    )
    sandbox = SandboxRunner(cfg.sandbox, runner=_make_fake_podman_runner())
    progress = ProgressRepo(
        cfg, checkout_dir=tmp_path / "progress-checkout", scanner=scanner, github=gh
    )

    # 1. Pre-flight skips immediately when load1 > max_load1
    runner_skip = CronRunner(
        cfg,
        progress=progress,
        github=gh,
        sandbox=sandbox,
        scanner=scanner,
        now_fn=lambda: FIXED_NOW,
        preflight_readers=(lambda: 25.0, lambda: 8192),
    )
    out_skip = runner_skip.run(dry_run=False, run_id="cron-skip", skip_github_refresh=True)
    assert out_skip.status == "skipped-preflight"

    # 2. Normal preflight runs AI-policy check and permanently excludes repo
    runner_ok = CronRunner(
        cfg,
        progress=progress,
        github=gh,
        sandbox=sandbox,
        scanner=scanner,
        now_fn=lambda: FIXED_NOW,
        preflight_readers=(lambda: 1.0, lambda: 8192),
    )
    out_ok = runner_ok.run(dry_run=False, run_id="cron-policy", skip_github_refresh=True)
    assert out_ok.prs_opened == 0
    excluded = json.loads(
        (progress.checkout_dir / "state" / "excluded.json").read_text(encoding="utf-8")
    )
    assert any(e["repo"] == "strict/noai" and "ai-policy-ban" in e["reason"] for e in excluded)


def test_integration_maintain_flow_updates_branch_and_comments(tmp_path: Path) -> None:
    queue_items = [
        {
            "id": "maintain-acme-demo-pr42",
            "kind": "maintain",
            "repo": "acme/demo",
            "title": "Address review feedback on PR #42",
            "score": 90,
            "status": "pending",
            "pr_number": 42,
        }
    ]
    progress_remote = _init_bare_progress_remote(tmp_path, queue_items=queue_items)
    upstream_remote, fork_remote = _init_bare_target_and_fork(tmp_path)

    # Seed existing PR branch on the fork with an initial commit so maintain builds on top of it.
    pr_seed = tmp_path / "fork-pr-seed"
    subprocess.run(
        ["git", "clone", str(fork_remote), str(pr_seed)],
        check=True,
        capture_output=True,
    )
    _git(pr_seed, "config", "user.name", "example-user")
    _git(pr_seed, "config", "user.email", "12345+example-user@users.noreply.github.com")
    _git(pr_seed, "checkout", "-b", "upstreamer/maintain-acme-demo-pr42")
    (pr_seed / "pr_marker.txt").write_text("existing-pr-commit\n", encoding="utf-8")
    _git(pr_seed, "add", "pr_marker.txt")
    _git(pr_seed, "commit", "-m", "feat: initial PR commit")
    _git(pr_seed, "push", "origin", "HEAD:refs/heads/upstreamer/maintain-acme-demo-pr42")

    cfg = load_config(_build_control_config(tmp_path, progress_remote=progress_remote))
    scanner = Scanner.from_config(cfg)

    comments: list[str] = []
    seen_prompts: list[str] = []

    def fake_gh(cmd, **kwargs):
        if "pr" in cmd and "comment" in cmd:
            comments.append(kwargs.get("input", ""))
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if "pr" in cmd and "view" in cmd:
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps(
                    {
                        "title": "Fix add()",
                        "reviewDecision": "CHANGES_REQUESTED",
                        "headRefName": "upstreamer/maintain-acme-demo-pr42",
                        "headRepositoryOwner": {"login": "example-user"},
                        "reviews": [
                            {"state": "CHANGES_REQUESTED", "body": "Please fix subtraction bug."}
                        ],
                        "comments": [],
                        "statusCheckRollup": [{"name": "pytest", "conclusion": "FAILURE"}],
                    }
                ),
                stderr="",
            )
        if "pulls/42/comments" in " ".join(cmd):
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps(
                    [{"path": "app.py", "line": 2, "body": "Should use + instead of -."}]
                ),
                stderr="",
            )
        return SimpleNamespace(returncode=0, stdout="{}", stderr="")

    base_podman = _make_fake_podman_runner()

    def recording_podman(cmd, **kwargs):
        if "fake-agent" in cmd and kwargs.get("input"):
            seen_prompts.append(kwargs["input"])
        return base_podman(cmd, **kwargs)

    gh = GitHubClient(scanner=scanner, runner=fake_gh)
    sandbox = SandboxRunner(cfg.sandbox, runner=recording_podman)
    progress = ProgressRepo(
        cfg, checkout_dir=tmp_path / "progress-checkout", scanner=scanner, github=gh
    )

    runner = CronRunner(
        cfg,
        progress=progress,
        github=gh,
        sandbox=sandbox,
        scanner=scanner,
        now_fn=lambda: FIXED_NOW,
        preflight_readers=(lambda: 1.0, lambda: 8192),
        target_url_fn=lambda _repo: str(upstream_remote),
        fork_url_fn=lambda _fork: str(fork_remote),
    )
    outcome = runner.run(dry_run=False, run_id="cron-maintain-1", skip_github_refresh=True)
    assert outcome.status == "completed"
    assert outcome.followups_done == 1
    assert len(comments) == 1
    assert "upstreamer/maintain-acme-demo-pr42" in _git(fork_remote, "branch")
    # Existing PR file must be preserved (maintain cloned the fork branch, not upstream main).
    tree_files = _git(
        fork_remote, "ls-tree", "--name-only", "upstreamer/maintain-acme-demo-pr42"
    ).splitlines()
    assert "pr_marker.txt" in tree_files
    # Fenced PR review feedback and inline comment must have reached the agent prompt.
    assert any("Please fix subtraction bug." in p and "app.py:2" in p for p in seen_prompts)
