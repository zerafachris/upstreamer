"""Security and reliability regression tests for sandbox, git, scanner, queue, and CLI."""

from __future__ import annotations

import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from upstreamer.agents import AgentStatus, build_adapter
from upstreamer.cli import cmd_doctor, cmd_run
from upstreamer.config import (
    AgentConfig,
    CapsConfig,
    ControlConfig,
    IdentityConfig,
    MixConfig,
    ModesConfig,
    SandboxConfig,
    load_config,
)
from upstreamer.github import GitHubClient, GitHubError
from upstreamer.progress import ProgressRepo
from upstreamer.queue import CronRunner, refresh_prs_and_queue, select_tasks
from upstreamer.readme import RunSummary, escape_md, render_showcase
from upstreamer.sandbox import (
    NeedsNetworkBuildError,
    SandboxError,
    SandboxRunner,
    detect_install_command,
    strip_repo_agent_configs,
)
from upstreamer.scan import ScanBlockedError, Scanner, load_deny_list
from upstreamer.validate import ValidationError, validate_state_data

DIGEST = "ghcr.io/example/agent@sha256:" + "d" * 64
NOW = datetime(2026, 12, 9, 14, 0, 0, tzinfo=UTC)


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-c", "core.hooksPath=/dev/null", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout


def _sandbox_cfg(tmp_path: Path) -> SandboxConfig:
    return SandboxConfig(
        engine="podman",
        scratch=tmp_path / "scratch",
        test_image=DIGEST,
        memory="2g",
        cpus=2.0,
        pids=512,
        timeout_min=10,
    )


def _agent_cfg(tmp_path: Path, name: str = "opencode") -> AgentConfig:
    cfg_dir = tmp_path / f"agent-cfg-{name}"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    return AgentConfig(name=name, image=DIGEST, command=("opencode", "run"), config_dir=cfg_dir)


def _control_cfg(
    tmp_path: Path,
    *,
    write_back: str = "direct",
    progress_url: str | None = None,
    mix: MixConfig | None = None,
    caps: CapsConfig | None = None,
) -> ControlConfig:
    return ControlConfig(
        identity=IdentityConfig(
            github_user="example-user",
            commit_email="12345+example-user@users.noreply.github.com",
        ),
        runner_id="runner-1",
        progress_repo="example-user/upstreamer-log",
        progress_repo_url=progress_url,
        agents=(_agent_cfg(tmp_path),),
        modes=ModesConfig(),
        caps=caps or CapsConfig(),
        mix=mix or MixConfig(),
        sandbox=_sandbox_cfg(tmp_path),
        write_back=write_back,
    )


# --- Sandbox .git:ro mount, read-only spec, recursive strip, timeout cleanup ---


def test_sandbox_mounts_dot_git_ro_and_supports_read_only_work(tmp_path: Path) -> None:
    work = tmp_path / "scratch" / "acme__demo"
    (work / ".git").mkdir(parents=True)
    runner = SandboxRunner(_sandbox_cfg(tmp_path))
    agent = _agent_cfg(tmp_path)

    rw_cmd = runner.build_agent_command(agent, work, read_only_work=False)
    assert f"{work.resolve()}:/work:rw" in rw_cmd
    assert f"{(work / '.git').resolve()}:/work/.git:ro" in rw_cmd

    ro_cmd = runner.build_agent_command(agent, work, read_only_work=True)
    assert f"{work.resolve()}:/work:ro" in ro_cmd
    assert not any(":/work/.git:ro" in part for part in ro_cmd)

    test_cmd = runner.build_test_command(DIGEST, work, ["pytest"])
    assert f"{(work / '.git').resolve()}:/work/.git:ro" in test_cmd


def test_strip_repo_agent_configs_is_recursive_and_preserves_git(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    (repo / ".git" / "CLAUDE.md").write_text("do not touch inside .git\n", encoding="utf-8")
    (repo / "CLAUDE.md").write_text("root instructions\n", encoding="utf-8")
    (repo / "sub" / "pkg").mkdir(parents=True)
    (repo / "sub" / "pkg" / "AGENTS.md").write_text("nested instructions\n", encoding="utf-8")
    (repo / "sub" / ".mcp.json").write_text("{}\n", encoding="utf-8")
    (repo / ".github").mkdir()
    (repo / ".github" / "copilot-instructions.md").write_text("copilot\n", encoding="utf-8")
    (repo / "src.py").write_text("ok = True\n", encoding="utf-8")

    stripped = strip_repo_agent_configs(repo)
    assert set(stripped) == {
        ".github/copilot-instructions.md",
        "CLAUDE.md",
        "sub/.mcp.json",
        "sub/pkg/AGENTS.md",
    }
    assert (repo / ".git" / "CLAUDE.md").is_file()
    assert (repo / "src.py").is_file()
    assert not (repo / "sub" / "pkg" / "AGENTS.md").exists()
    assert not (repo / ".github" / "copilot-instructions.md").exists()


def test_timeout_force_removes_named_container(tmp_path: Path) -> None:
    work = tmp_path / "scratch" / "acme__demo"
    work.mkdir(parents=True)
    seen: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        seen.append(list(cmd))
        if cmd[:2] == ["podman", "run"]:
            raise subprocess.TimeoutExpired(cmd, timeout=5)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    runner = SandboxRunner(_sandbox_cfg(tmp_path), runner=fake_run)
    res = runner.run_tests(work, image=DIGEST, test_cmd=["pytest"], timeout=5)
    assert res.timed_out is True
    assert len(seen) == 2
    name_idx = seen[0].index("--name")
    cname = seen[0][name_idx + 1]
    assert seen[1] == ["podman", "rm", "-f", cname]


# --- Strict PEP 508 parsing & fail-closed dependency install ---


@pytest.mark.parametrize(
    "bad_line",
    [
        "--extra-index-url https://evil.example/simple",
        "-e .",
        "-r other.txt",
        "pkg @ https://evil.example/pkg.whl",
        "git+https://github.com/evil/pkg.git",
        "./local_pkg",
    ],
)
def test_requirements_txt_rejects_unsafe_specifiers(tmp_path: Path, bad_line: str) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "requirements.txt").write_text(f"requests==2.32.3\n{bad_line}\n", encoding="utf-8")
    with pytest.raises(NeedsNetworkBuildError):
        detect_install_command(repo)


def test_pyproject_uses_host_parsed_pep508_never_pip_install_dot(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "demo"\ndependencies = ["httpx>=0.27", "pydantic==2.9.0"]\n',
        encoding="utf-8",
    )
    cmd = detect_install_command(repo)
    assert cmd is not None
    assert "." not in cmd
    assert "--only-binary=:all:" in cmd
    assert "--no-build-isolation" in cmd
    assert "httpx>=0.27" in cmd
    assert "pydantic==2.9.0" in cmd


def test_setup_py_or_dynamic_pyproject_raises_needs_network_build(tmp_path: Path) -> None:
    repo1 = tmp_path / "setup_repo"
    repo1.mkdir()
    (repo1 / "setup.py").write_text("from setuptools import setup\nsetup()\n", encoding="utf-8")
    with pytest.raises(NeedsNetworkBuildError):
        detect_install_command(repo1)

    repo2 = tmp_path / "dyn_repo"
    repo2.mkdir()
    (repo2 / "pyproject.toml").write_text(
        '[project]\nname = "dyn"\ndynamic = ["dependencies"]\n', encoding="utf-8"
    )
    with pytest.raises(NeedsNetworkBuildError):
        detect_install_command(repo2)


def test_install_dependencies_fails_closed_on_generic_error(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "requirements.txt").write_text("pytest==8.3.0\n", encoding="utf-8")

    def failing_run(cmd, **kwargs):
        return SimpleNamespace(returncode=2, stdout="", stderr="unexpected failure")

    runner = SandboxRunner(_sandbox_cfg(tmp_path), runner=failing_run)
    with pytest.raises(SandboxError, match="dependency install failed"):
        runner.install_dependencies(repo, image=DIGEST)


# --- Agent exit 0 wins over limit regexes ---


def test_agent_exit_zero_with_limit_text_is_ok(tmp_path: Path) -> None:
    work = tmp_path / "work"
    work.mkdir()

    def ok_with_429_text(cmd, **kwargs):
        return SimpleNamespace(
            returncode=0,
            stdout="Fixed handling of HTTP 429 rate limit exceeded responses.\n",
            stderr="",
        )

    sb = SandboxRunner(_sandbox_cfg(tmp_path), runner=ok_with_429_text)
    adapter = build_adapter(_agent_cfg(tmp_path), sb)
    res = adapter.run("fix", work)
    assert res.status == AgentStatus.OK


# --- Scanner index blob, deny list, IPv6/Bearer, lock ISO ---


def test_scanner_catches_nul_padded_secret_in_staged_index_blob(tmp_path: Path) -> None:
    _git(tmp_path, "init", "-b", "main")
    _git(tmp_path, "config", "user.name", "example")
    noreply = "12345+example@users.noreply.github.com"
    _git(tmp_path, "config", "user.email", noreply)

    secret_bytes = b"\x00\x00" + ("ghp_" + "A" * 36).encode("ascii") + b"\x00"
    f = tmp_path / "blob.bin"
    f.write_bytes(secret_bytes)
    _git(tmp_path, "add", "blob.bin")
    # Overwrite working-tree file cleanly so ONLY the git index blob still has the secret!
    f.write_bytes(b"clean working tree\n")

    scanner = Scanner(allowed_emails=(noreply,))
    with pytest.raises(ScanBlockedError):
        scanner.assert_clean_staged(tmp_path, commit_message="feat: add file", author_email=noreply)


def test_load_deny_list_fails_closed_on_missing_file(tmp_path: Path) -> None:
    with pytest.raises(OSError):
        load_deny_list(tmp_path / "does-not-exist.txt")


def test_scanner_catches_ipv6_loopback_and_bearer_token() -> None:
    scanner = Scanner()
    loopback = ":" + ":1"
    assert any("ipv6-loopback" in h.reason for h in scanner.scan_text(f"connect to {loopback} now"))
    tok = "Bearer " + "x" * 30
    assert any("bearer-secret" in h.reason for h in scanner.scan_text(f"Authorization: {tok}"))


def test_lock_schema_rejects_non_iso_timestamps() -> None:
    with pytest.raises(ValidationError, match="ISO timestamp"):
        validate_state_data(
            "state/lock.json",
            {
                "run_id": "run-1",
                "runner_id": "runner-a",
                "started": "not-a-timestamp",
                "expires": "2026-12-09T16:00:00Z",
            },
        )


# --- Config rejects /tmp scratch and invalid/overlapping agent config_dir ---


def test_config_rejects_tmp_scratch_and_overlapping_agent_dir(tmp_path: Path) -> None:
    agent_cfg = tmp_path / "agent-cfg"
    agent_cfg.mkdir()
    base = {
        "identity": {
            "github_user": "example-user",
            "commit_email": "12345+example-user@users.noreply.github.com",
        },
        "runner_id": "runner-1",
        "progress_repo": "example-user/upstreamer-log",
        "agents": [
            {
                "name": "opencode",
                "image": DIGEST,
                "command": ["opencode", "run"],
                "config_dir": str(agent_cfg),
            }
        ],
        "modes": {"cron": {"time_budget_min": 30, "max_new_prs": 1, "max_followups": 5}},
        "caps": {
            "new_prs_24h": 5,
            "open_prs_per_repo": 2,
            "repo_cooldown_days": 7,
            "min_confidence": 8,
        },
        "mix": {"contribute": 0.5, "maintain": 0.5},
        "sandbox": {"engine": "podman", "scratch": "/tmp/upstreamer-bad"},
        "write_back": "direct",
    }
    p1 = tmp_path / "bad-scratch.yaml"
    p1.write_text(yaml.safe_dump(base), encoding="utf-8")
    with pytest.raises(ValidationError, match="sandbox.scratch"):
        load_config(p1)

    base["sandbox"]["scratch"] = str(tmp_path / "scratch")
    base["agents"][0]["config_dir"] = str(tmp_path / "scratch" / "nested-agent")
    p2 = tmp_path / "overlap.yaml"
    p2.write_text(yaml.safe_dump(base), encoding="utf-8")
    with pytest.raises(ValidationError, match="config_dir"):
        load_config(p2)


# --- GitHub client scope probing, pagination, --jq files, scrubbing, CLI ---


def test_github_fine_grained_probe_and_scrubbed_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_private_push(cmd, **kwargs):
        if cmd[1:4] == ["api", "-i", "user"]:
            return SimpleNamespace(returncode=0, stdout="HTTP/2 200\r\n\r\n{}", stderr="")
        if "user/repos" in " ".join(cmd):
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps(
                    [
                        {
                            "full_name": "example/secret-repo",
                            "private": True,
                            "permissions": {"push": True},
                        }
                    ]
                ),
                stderr="",
            )
        raise AssertionError(cmd)

    gh = GitHubClient(scanner=Scanner(), runner=fake_private_push)
    rep = gh.check_token_scopes(write_back="direct", progress_repo="example/log")
    assert rep.ok is False
    assert any("private repository" in e for e in rep.errors)

    # Error messages must scrub secrets.
    secret = "ghp_" + "Z" * 36
    gh_err = GitHubClient(
        scanner=Scanner(),
        runner=lambda *a, **k: SimpleNamespace(returncode=1, stdout="", stderr=f"bad {secret}"),
    )
    with pytest.raises(GitHubError) as exc_info:
        gh_err.fork_repo("acme/demo")
    assert secret not in str(exc_info.value)
    assert "[redacted-secret]" in str(exc_info.value)

    # Dedicated token_env_var injects GH_TOKEN and strips GITHUB_TOKEN.
    monkeypatch.setenv("UPSTREAMER_PROGRESS_TOKEN", "tok-progress")
    monkeypatch.setenv("GITHUB_TOKEN", "tok-other")
    seen_env: dict[str, str] = {}

    def capture_env(cmd, **kwargs):
        seen_env.update(kwargs["env"])
        return SimpleNamespace(returncode=0, stdout="{}", stderr="")

    gh_tok = GitHubClient(
        scanner=Scanner(), runner=capture_env, token_env_var="UPSTREAMER_PROGRESS_TOKEN"
    )
    gh_tok._run_gh(["api", "user"])
    assert seen_env["GH_TOKEN"] == "tok-progress"
    assert "GITHUB_TOKEN" not in seen_env


def test_github_paginates_prs_preserves_iso_and_jq_progress_files() -> None:
    page1_items = [
        {
            "html_url": f"https://github.com/acme/repo/pull/{i}",
            "title": f"PR {i}",
            "state": "open",
            "created_at": "2026-12-09T12:34:56Z",
            "updated_at": "2026-12-09T13:00:00Z",
            "pull_request": {"merged_at": None},
        }
        for i in range(1, 101)
    ]
    page2_items = [
        {
            "html_url": "https://github.com/acme/repo/pull/101",
            "title": "PR 101",
            "state": "open",
            "created_at": "2026-12-09T12:34:56Z",
            "updated_at": "2026-12-09T13:00:00Z",
            "pull_request": {"merged_at": None},
        }
    ]

    def fake_gh(cmd, **kwargs):
        if "search/issues" in cmd:
            if "page=1" in cmd:
                return SimpleNamespace(
                    returncode=0, stdout=json.dumps({"items": page1_items}), stderr=""
                )
            if "page=2" in cmd:
                return SimpleNamespace(
                    returncode=0, stdout=json.dumps({"items": page2_items}), stderr=""
                )
        if cmd[1:3] == ["pr", "create"]:
            return SimpleNamespace(
                returncode=0,
                stdout="https://github.com/example/log/pull/9\n",
                stderr="",
            )
        if "--jq" in cmd:
            return SimpleNamespace(returncode=0, stdout="state/prs.json\nREADME.md\n", stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    gh = GitHubClient(scanner=Scanner(), runner=fake_gh)
    prs = gh.fetch_authored_prs("example-user")
    assert len(prs) == 101
    assert prs[0]["opened"] == "2026-12-09T12:34:56Z"

    url = gh.create_and_merge_progress_pr(
        "example/log",
        head_branch="state/run-1-1",
        head_sha="e" * 40,
        title="chore: state",
        body="sync",
    )
    assert url.endswith("/pull/9")


def test_cli_run_enforces_token_scopes_and_doctor_rejects_https_direct(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = _control_cfg(
        tmp_path,
        write_back="direct",
        progress_url="https://github.com/example-user/upstreamer-log.git",
    )
    gh_broad = GitHubClient(
        scanner=Scanner.from_config(cfg),
        runner=lambda *a, **k: SimpleNamespace(
            returncode=0, stdout="HTTP/2 200\r\nX-OAuth-Scopes: repo\r\n\r\n{}", stderr=""
        ),
    )
    sb_ok = SandboxRunner(
        cfg.sandbox,
        runner=lambda *a, **k: SimpleNamespace(returncode=0, stdout="podman 5.0", stderr=""),
    )
    assert (
        cmd_run(cfg, progress_dir=tmp_path / "prog", mode="cron", dry_run=True, github=gh_broad)
        == 1
    )
    assert "token scope" in capsys.readouterr().err

    assert cmd_doctor(cfg, progress_dir=tmp_path / "prog", github=gh_broad, sandbox=sb_ok) == 1
    assert "SSH progress_repo_url" in capsys.readouterr().err


# --- ProgressRepo PR branch sequence, rollback on scan block, clean & rebase abort ---


def test_progress_repo_rollback_on_post_commit_scan_block_and_clean(tmp_path: Path) -> None:
    bare = tmp_path / "remote.git"
    _git(tmp_path, "init", "--bare", "-b", "main", str(bare))
    seed = tmp_path / "seed"
    _git(tmp_path, "clone", str(bare), str(seed))
    _git(seed, "config", "user.name", "example-user")
    _git(seed, "config", "user.email", "12345+example-user@users.noreply.github.com")
    (seed / "state").mkdir()
    (seed / "state" / "prs.json").write_text("[]\n", encoding="utf-8")
    (seed / "README.md").write_text("# Log\n", encoding="utf-8")
    _git(seed, "add", "-A")
    _git(seed, "commit", "-m", "init")
    _git(seed, "push", "origin", "HEAD:refs/heads/main")

    cfg = _control_cfg(tmp_path, write_back="direct", progress_url=str(bare))
    scanner = Scanner.from_config(cfg)
    repo = ProgressRepo(cfg, checkout_dir=tmp_path / "checkout", scanner=scanner)
    repo.sync()

    # Stale untracked file is cleaned on next sync().
    stale = repo.checkout_dir / "stale.tmp"
    stale.write_text("leftover", encoding="utf-8")
    repo.sync()
    assert not stale.exists()

    # Rollback HEAD if assert_clean_git_commit raises ScanBlockedError.
    head_before = _git(repo.checkout_dir, "rev-parse", "HEAD").strip()
    repo.write_state(
        "state/prs.json",
        [{"repo": "acme/demo", "number": 1, "title": "t", "state": "OPEN", "opened": "2026-12-09"}],
    )

    def fail_post_commit(*args, **kwargs):
        raise ScanBlockedError([])

    scanner.assert_clean_git_commit = fail_post_commit  # type: ignore[method-assign]
    with pytest.raises(ScanBlockedError):
        repo._commit_allowlisted("chore: test rollback")
    assert _git(repo.checkout_dir, "rev-parse", "HEAD").strip() == head_before


# --- Mix weights (including 0.0) and maintain dedup ---


def test_select_tasks_honors_zero_and_proportional_mix(tmp_path: Path) -> None:
    queue = [
        {
            "id": f"m{i}",
            "kind": "maintain",
            "repo": f"org/m{i}",
            "title": "m",
            "score": 90 - i,
            "status": "pending",
            "pr_number": i,
        }
        for i in range(1, 5)
    ] + [
        {
            "id": f"c{i}",
            "kind": "contribute",
            "repo": f"org/c{i}",
            "title": "c",
            "score": 80 - i,
            "status": "pending",
        }
        for i in range(1, 4)
    ]

    cfg_zero_contrib = _control_cfg(tmp_path, mix=MixConfig(contribute=0.0, maintain=1.0))
    sel = select_tasks(queue, [], [], cfg_zero_contrib, max_new_prs=3, max_followups=4, now=NOW)
    assert all(t["kind"] == "maintain" for t in sel)
    assert len(sel) == 4

    cfg_weighted = _control_cfg(tmp_path, mix=MixConfig(contribute=0.2, maintain=0.8))
    sel_w = select_tasks(queue, [], [], cfg_weighted, max_new_prs=3, max_followups=4, now=NOW)
    assert sel_w[0]["kind"] == "maintain"
    assert sel_w[1]["kind"] == "maintain"


def test_refresh_does_not_re_enqueue_already_handled_maintain(tmp_path: Path) -> None:
    cfg = _control_cfg(tmp_path)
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
                                "title": "Fix",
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
        return SimpleNamespace(
            returncode=0,
            stdout=json.dumps(
                {
                    "state": "OPEN",
                    "reviewDecision": "CHANGES_REQUESTED",
                    "statusCheckRollup": [],
                    "headRefName": "upstreamer/fix",
                    "headRepositoryOwner": {"login": "example-user"},
                    "updatedAt": "2026-12-09T10:00:00Z",
                }
            ),
            stderr="",
        )

    existing_queue = [
        {
            "id": "maintain-acme-demo-pr7",
            "kind": "maintain",
            "repo": "acme/demo",
            "title": "done",
            "score": 90,
            "status": "done",
            "pr_number": 7,
            "updated_at": "2026-12-09T11:00:00Z",
        }
    ]
    gh = GitHubClient(scanner=scanner, runner=fake_gh)
    _, updated_queue = refresh_prs_and_queue(gh, cfg, [], existing_queue, now=NOW)
    assert len(updated_queue) == 1


# --- Live cap re-check & local .github/workflows/ rejection ---


def test_cron_runner_rejects_staged_workflow_file_locally(tmp_path: Path) -> None:
    bare_prog = tmp_path / "prog.git"
    _git(tmp_path, "init", "--bare", "-b", "main", str(bare_prog))
    pseed = tmp_path / "pseed"
    _git(tmp_path, "clone", str(bare_prog), str(pseed))
    _git(pseed, "config", "user.name", "example-user")
    _git(pseed, "config", "user.email", "12345+example-user@users.noreply.github.com")
    (pseed / "state").mkdir()
    (pseed / "state" / "prs.json").write_text("[]\n", encoding="utf-8")
    (pseed / "state" / "queue.json").write_text(
        json.dumps(
            [
                {
                    "id": "wf-task",
                    "kind": "contribute",
                    "repo": "acme/demo",
                    "title": "touch wf",
                    "score": 90,
                    "status": "pending",
                }
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (pseed / "state" / "excluded.json").write_text("[]\n", encoding="utf-8")
    (pseed / "state" / "usage.json").write_text('{"agents": {}}\n', encoding="utf-8")
    (pseed / "state" / "lock.json").write_text("{}\n", encoding="utf-8")
    (pseed / "README.md").write_text("# Log\n", encoding="utf-8")
    _git(pseed, "add", "-A")
    _git(pseed, "commit", "-m", "init")
    _git(pseed, "push", "origin", "HEAD:refs/heads/main")

    upstream = tmp_path / "up.git"
    fork = tmp_path / "fork.git"
    _git(tmp_path, "init", "--bare", "-b", "main", str(upstream))
    _git(tmp_path, "init", "--bare", "-b", "main", str(fork))
    tseed = tmp_path / "tseed"
    _git(tmp_path, "clone", str(upstream), str(tseed))
    _git(tseed, "config", "user.name", "maint")
    _git(tseed, "config", "user.email", "1+maint@users.noreply.github.com")
    (tseed / "pytest.ini").write_text("[pytest]\n", encoding="utf-8")
    _git(tseed, "add", "-A")
    _git(tseed, "commit", "-m", "init")
    _git(tseed, "push", "origin", "HEAD:refs/heads/main")

    cfg = _control_cfg(tmp_path, progress_url=str(bare_prog))
    scanner = Scanner.from_config(cfg)

    def fake_podman(cmd, **kwargs):
        if cmd[0] == "git":
            return subprocess.run(cmd, **kwargs)
        if cmd[1] == "--version":
            return SimpleNamespace(returncode=0, stdout="podman 5.0", stderr="")
        work_dir = None
        for idx, arg in enumerate(cmd):
            if arg == "-v" and idx + 1 < len(cmd):
                if cmd[idx + 1].endswith(":/work:rw"):
                    work_dir = Path(cmd[idx + 1].split(":/work:rw", 1)[0])
                elif cmd[idx + 1].endswith(":/work:ro"):
                    work_dir = Path(cmd[idx + 1].split(":/work:ro", 1)[0])
        if "pytest" in cmd:
            return SimpleNamespace(returncode=0, stdout="1 passed", stderr="")
        prompt = kwargs.get("input") or ""
        if "evaluating an open-source contribution task" in prompt:
            return SimpleNamespace(returncode=0, stdout="Good.\nConfidence: 9/10\n", stderr="")
        assert work_dir is not None
        (work_dir / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
        (work_dir / ".github" / "workflows" / "ci.yml").write_text("on: push\n", encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout="Added workflow", stderr="")

    fork_called = False

    def fake_gh(cmd, **kwargs):
        nonlocal fork_called
        if "contents/" in " ".join(cmd):
            return SimpleNamespace(returncode=1, stdout="", stderr="gh: Not Found (HTTP 404)")
        if "fork" in cmd:
            fork_called = True
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    gh = GitHubClient(scanner=scanner, runner=fake_gh)
    sb = SandboxRunner(cfg.sandbox, runner=fake_podman)
    prog = ProgressRepo(cfg, checkout_dir=tmp_path / "prog-co", scanner=scanner, github=gh)
    runner = CronRunner(
        cfg,
        progress=prog,
        github=gh,
        sandbox=sb,
        scanner=scanner,
        now_fn=lambda: NOW,
        preflight_readers=(lambda: 1.0, lambda: 8192),
        target_url_fn=lambda _r: str(upstream),
        fork_url_fn=lambda _f: str(fork),
    )
    out = runner.run(dry_run=False, run_id="cron-wf-1", skip_github_refresh=True)
    assert out.prs_opened == 0
    assert fork_called is False
    q = json.loads((prog.checkout_dir / "state" / "queue.json").read_text(encoding="utf-8"))
    assert q[0]["status"] == "dropped"


# --- README escaping neutralizes autolinks and inline code span breakouts ---


def test_readme_escaping_neutralizes_autolinks_and_backticks() -> None:
    escaped = escape_md("See https://evil.example/x and http://bad.example")
    assert "https://" not in escaped
    assert "http://" not in escaped
    assert "&#58;//" in escaped

    rendered = render_showcase(
        [],
        [],
        [
            RunSummary(
                date="2026-12-09",
                run_id="r1",
                mode="cron",
                agent="opencode",
                outcome="ok`[x](https://evil.example)`",
            )
        ],
    )
    assert "**Last run:** `ok" in rendered
    assert "https://evil.example" not in rendered
