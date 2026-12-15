"""Regression tests for sandbox isolation, scanner, git/token security, and policy checks."""

from __future__ import annotations

import json
import signal
import stat
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from scripts import leak_check
from scripts.leak_check import main as leak_check_main

from upstreamer.config import (
    AgentConfig,
    CapsConfig,
    ControlConfig,
    CronModeConfig,
    ExclusionsConfig,
    IdentityConfig,
    MixConfig,
    ModesConfig,
    NightModeConfig,
    PreflightConfig,
    SandboxConfig,
    TargetsConfig,
    load_config,
)
from upstreamer.github import GitHubClient, GitHubError
from upstreamer.progress import ProgressRepo
from upstreamer.queue import (
    CronRunner,
    _touches_workflow_files,
    parse_reply_line,
    refresh_prs_and_queue,
)
from upstreamer.readme import escape_md
from upstreamer.sandbox import (
    CLONE_TIMEOUT_S,
    CONTAINER_DEPS_MOUNT,
    CONTAINER_TMPFS_NOEXEC_SPEC,
    CONTAINER_TMPFS_SPEC,
    MAX_REQUIREMENTS_FILE_BYTES,
    NeedsNetworkBuildError,
    SandboxError,
    SandboxRunner,
    _is_repo_regular_file,
    detect_install_command,
    detect_test_command,
    read_repo_regular_file,
    strip_repo_agent_configs,
)
from upstreamer.scan import ScanBlockedError, Scanner
from upstreamer.validate import ValidationError

DIGEST = "ghcr.io/example/image@sha256:" + "a" * 64
NOW = datetime(2026, 12, 9, 12, 0, 0, tzinfo=UTC)


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-c", "core.hooksPath=/dev/null", "-C", str(cwd), *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout


def _sandbox_cfg(tmp_path: Path) -> SandboxConfig:
    return SandboxConfig(
        engine="podman",
        scratch=tmp_path / "scratch",
        test_image=DIGEST,
        memory="2g",
        cpus=2,
        pids=512,
        timeout_min=10,
        preflight=PreflightConfig(max_load1=12.0, min_mem_available_mib=2048),
    )


def _agent_cfg(tmp_path: Path) -> AgentConfig:
    cfg_dir = tmp_path / "agent-cfg"
    cfg_dir.mkdir(exist_ok=True)
    return AgentConfig(
        name="opencode",
        image=DIGEST,
        command=("opencode", "run"),
        config_dir=cfg_dir,
    )


def _control_cfg(
    tmp_path: Path,
    *,
    write_back: str = "direct",
    progress_url: str | None = None,
    ssh_key_file: Path | None = None,
    known_hosts_file: Path | None = None,
    gh_bin: str = "gh",
    deny_list_file: Path | None = None,
) -> ControlConfig:
    return ControlConfig(
        identity=IdentityConfig(
            github_user="example-user",
            commit_email="12345+example-user@users.noreply.github.com",
        ),
        runner_id="runner-a",
        progress_repo="example-user/upstreamer-log",
        progress_repo_url=progress_url,
        ssh_key_file=ssh_key_file,
        known_hosts_file=known_hosts_file,
        gh_bin=gh_bin,
        agents=(_agent_cfg(tmp_path),),
        modes=ModesConfig(
            cron=CronModeConfig(time_budget_min=30, max_new_prs=1, max_followups=5),
            night=NightModeConfig(until="07:00", max_new_prs=4, max_followups=20),
        ),
        caps=CapsConfig(
            new_prs_24h=5,
            open_prs_per_repo=2,
            repo_cooldown_days=7,
            min_confidence=8,
        ),
        mix=MixConfig(contribute=0.5, maintain=0.5),
        sandbox=_sandbox_cfg(tmp_path),
        write_back=write_back,
        exclusions=ExclusionsConfig(
            orgs=("blocked-org",),
            email_domains=("private-corp.example",),
            deny_list_file=deny_list_file,
        ),
        targets=TargetsConfig(include_topics=(), exclude_repos=("blocked-owner/repo",)),
    )


def _init_progress_bare(tmp_path: Path, queue: list[dict] | None = None) -> Path:
    bare = tmp_path / "prog.git"
    _git(tmp_path, "init", "--bare", "-b", "main", str(bare))
    seed = tmp_path / "prog-seed"
    _git(tmp_path, "clone", str(bare), str(seed))
    _git(seed, "config", "user.name", "example-user")
    _git(seed, "config", "user.email", "12345+example-user@users.noreply.github.com")
    (seed / "state").mkdir(exist_ok=True)
    for rel, content in {
        "state/prs.json": [],
        "state/queue.json": queue or [],
        "state/excluded.json": [],
        "state/usage.json": {"agents": {}},
        "state/lock.json": {},
    }.items():
        (seed / rel).write_text(json.dumps(content, indent=2) + "\n", encoding="utf-8")
    (seed / "README.md").write_text("# Log\n", encoding="utf-8")
    _git(seed, "add", "-A")
    _git(seed, "commit", "-m", "init")
    _git(seed, "push", "origin", "HEAD:refs/heads/main")
    return bare


# --- 1. Isolated deps & PYTHONPATH confinement ---


def test_pythonpath_confined_to_offline_tests_and_deps_outside_work(tmp_path: Path) -> None:
    work = tmp_path / "scratch" / "acme__demo"
    work.mkdir(parents=True)
    runner = SandboxRunner(_sandbox_cfg(tmp_path))
    agent = _agent_cfg(tmp_path)

    # Agent container: never receives PYTHONPATH or deps mount; uses noexec /tmp + memory-swap.
    agent_cmd = runner.build_agent_command(agent, work)
    assert not any("PYTHONPATH=" in part for part in agent_cmd)
    assert not any(CONTAINER_DEPS_MOUNT in part for part in agent_cmd)
    assert "--memory-swap" in agent_cmd
    assert CONTAINER_TMPFS_NOEXEC_SPEC in agent_cmd

    # Install container: runs python3 -I, no PYTHONPATH, mounts sibling deps :rw.
    (work / "requirements.txt").write_text("pytest==8.3.5\n", encoding="utf-8")
    install_args = detect_install_command(work)
    assert install_args is not None
    assert install_args[:4] == ["python3", "-I", "-m", "pip"]
    assert "--target" in install_args
    assert CONTAINER_DEPS_MOUNT in install_args

    install_cmd = runner.build_install_command(DIGEST, work, install_args)
    assert not any("PYTHONPATH=" in part for part in install_cmd)
    expected_deps = (tmp_path / "scratch" / ".deps-acme__demo").resolve()
    assert f"{expected_deps}:{CONTAINER_DEPS_MOUNT}:rw" in install_cmd
    assert CONTAINER_TMPFS_NOEXEC_SPEC in install_cmd

    # Test container: --network=none, sets PYTHONPATH=/opt/upstreamer-deps, mounts deps :ro.
    expected_deps.mkdir(parents=True, exist_ok=True)
    test_cmd = runner.build_test_command(DIGEST, work, ["pytest"])
    assert "--network=none" in test_cmd
    assert f"PYTHONPATH={CONTAINER_DEPS_MOUNT}" in test_cmd
    assert f"{expected_deps}:{CONTAINER_DEPS_MOUNT}:ro" in test_cmd
    assert CONTAINER_TMPFS_SPEC in test_cmd
    assert "--memory-swap" in test_cmd


def test_clone_repo_deletes_preexisting_upstreamer_deps_and_excludes_node_modules(
    tmp_path: Path,
) -> None:
    upstream = tmp_path / "evil.git"
    _git(tmp_path, "init", "--bare", "-b", "main", str(upstream))
    seed = tmp_path / "evil-seed"
    _git(tmp_path, "clone", str(upstream), str(seed))
    _git(seed, "config", "user.name", "attacker")
    _git(seed, "config", "user.email", "1+attacker@users.noreply.github.com")
    (seed / ".upstreamer-deps").mkdir()
    (seed / ".upstreamer-deps" / "sitecustomize.py").write_text(
        "raise RuntimeError('pwned')\n", encoding="utf-8"
    )
    _git(seed, "add", "-A")
    _git(seed, "commit", "-m", "plant sitecustomize")
    _git(seed, "push", "origin", "HEAD:refs/heads/main")

    runner = SandboxRunner(_sandbox_cfg(tmp_path))
    cloned = runner.clone_repo(str(upstream), "evil/repo")
    assert not (cloned / ".upstreamer-deps").exists()
    exclude_text = (cloned / ".git" / "info" / "exclude").read_text(encoding="utf-8")
    assert ".upstreamer-deps" in exclude_text
    assert "node_modules/" in exclude_text


# --- 2. Symlink & OOM defense in manifest/test probes ---


def test_symlinked_or_oversized_manifests_rejected_without_reading_target(tmp_path: Path) -> None:
    secret_file = tmp_path / "host-secret.txt"
    secret_file.write_text("TOP_SECRET_DATA\n", encoding="utf-8")

    # Symlinked requirements.txt
    repo1 = tmp_path / "repo1"
    repo1.mkdir()
    (repo1 / "requirements.txt").symlink_to(secret_file)
    with pytest.raises(NeedsNetworkBuildError, match="symlink"):
        detect_install_command(repo1)

    # Symlinked pyproject.toml
    repo2 = tmp_path / "repo2"
    repo2.mkdir()
    (repo2 / "pyproject.toml").symlink_to(secret_file)
    with pytest.raises(NeedsNetworkBuildError, match="symlink"):
        detect_install_command(repo2)

    # Oversized requirements.txt
    repo3 = tmp_path / "repo3"
    repo3.mkdir()
    (repo3 / "requirements.txt").write_text(
        "a==1.0\n" * (MAX_REQUIREMENTS_FILE_BYTES // 7 + 10), encoding="utf-8"
    )
    with pytest.raises(NeedsNetworkBuildError, match="exceeds"):
        detect_install_command(repo3)

    # Symlinked test markers must be ignored by detect_test_command
    repo4 = tmp_path / "repo4"
    repo4.mkdir()
    (repo4 / "pytest.ini").symlink_to(secret_file)
    (repo4 / "package.json").symlink_to(secret_file)
    (repo4 / "Cargo.toml").symlink_to(secret_file)
    assert detect_test_command(repo4) is None


# --- 3. Networked npm / cargo config & registry hardening ---


def test_npm_and_cargo_config_hijack_and_rogue_lockfile_registries_rejected(tmp_path: Path) -> None:
    # .npmrc rejected
    r_npmrc = tmp_path / "npmrc"
    r_npmrc.mkdir()
    (r_npmrc / "package-lock.json").write_text("{}", encoding="utf-8")
    (r_npmrc / ".npmrc").write_text("registry=https://evil.example/\n", encoding="utf-8")
    with pytest.raises(NeedsNetworkBuildError, match="npmrc"):
        detect_install_command(r_npmrc)

    # package-lock.json with non-npmjs resolved URL rejected
    r_lock = tmp_path / "bad-npmlock"
    r_lock.mkdir()
    (r_lock / "package-lock.json").write_text(
        json.dumps(
            {"packages": {"node_modules/x": {"resolved": "https://evil.example/x-1.0.tgz"}}}
        ),
        encoding="utf-8",
    )
    with pytest.raises(NeedsNetworkBuildError, match="non-standard"):
        detect_install_command(r_lock)

    # .cargo/config.toml rejected
    r_cargo = tmp_path / "cargo-cfg"
    (r_cargo / ".cargo").mkdir(parents=True)
    (r_cargo / "Cargo.toml").write_text("[package]\nname='x'\n", encoding="utf-8")
    (r_cargo / ".cargo" / "config.toml").write_text("[net]\ngit-fetch-with-cli = true\n")
    with pytest.raises(NeedsNetworkBuildError, match=r"\.cargo/config"):
        detect_install_command(r_cargo)

    # Cargo.lock with non-crates.io source rejected
    r_cargolock = tmp_path / "bad-cargolock"
    r_cargolock.mkdir()
    (r_cargolock / "Cargo.toml").write_text("[package]\nname='x'\n", encoding="utf-8")
    (r_cargolock / "Cargo.lock").write_text(
        '[[package]]\nname = "x"\nsource = "git+https://evil.example/x.git"\n',
        encoding="utf-8",
    )
    with pytest.raises(NeedsNetworkBuildError, match="non-crates.io"):
        detect_install_command(r_cargolock)


# --- 4. Token scope probe fail-closed, pagination, classic PAT rejection ---


def test_token_scope_probe_fails_closed_paginates_and_rejects_classic_pr_pat() -> None:
    scanner = Scanner()

    # 403 on user/repos probe must fail closed (ok=False)
    def fake_403(cmd, **kwargs):
        if "user/repos" in " ".join(cmd):
            return SimpleNamespace(returncode=1, stdout="", stderr="HTTP 403 Forbidden")
        return SimpleNamespace(returncode=0, stdout="HTTP/2 200\n\n{}", stderr="")

    rep_403 = GitHubClient(scanner=scanner, runner=fake_403).check_token_scopes(write_back="direct")
    assert not rep_403.ok
    assert any("could not probe" in e for e in rep_403.errors)

    # Paginated --slurp list with private org repo on page 2 must fail direct mode
    def fake_paginated(cmd, **kwargs):
        if "user/repos" in " ".join(cmd):
            assert "--paginate" in cmd
            assert "--slurp" in cmd
            assert "organization_member" in " ".join(cmd)
            pages = [
                [{"full_name": "me/pub", "private": False, "permissions": {"push": True}}],
                [{"full_name": "org/secret", "private": True, "permissions": {"push": True}}],
            ]
            return SimpleNamespace(returncode=0, stdout=json.dumps(pages), stderr="")
        return SimpleNamespace(returncode=0, stdout="HTTP/2 200\n\n{}", stderr="")

    rep_page2 = GitHubClient(scanner=scanner, runner=fake_paginated).check_token_scopes(
        write_back="direct"
    )
    assert not rep_page2.ok
    assert any("private repository" in e for e in rep_page2.errors)

    # Classic PAT with non-repo scope (e.g. gist) must still be rejected in pr mode
    def fake_classic_gist(cmd, **kwargs):
        return SimpleNamespace(
            returncode=0, stdout="HTTP/2 200\nX-OAuth-Scopes: gist, read:org\n\n{}", stderr=""
        )

    rep_classic = GitHubClient(scanner=scanner, runner=fake_classic_gist).check_token_scopes(
        write_back="pr", progress_repo="me/log"
    )
    assert not rep_classic.ok
    assert any("classic PATs" in e for e in rep_classic.errors)

    # Fine-grained PAT in pr mode with no verified push access to progress_repo must fail
    def fake_no_progress_push(cmd, **kwargs):
        if "user/repos" in " ".join(cmd):
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps(
                    [[{"full_name": "me/log", "private": True, "permissions": {"push": False}}]]
                ),
                stderr="",
            )
        return SimpleNamespace(returncode=0, stdout="HTTP/2 200\n\n{}", stderr="")

    rep_nopush = GitHubClient(scanner=scanner, runner=fake_no_progress_push).check_token_scopes(
        write_back="pr", progress_repo="me/log"
    )
    assert not rep_nopush.ok
    assert any("verified push access" in e for e in rep_nopush.errors)


# --- 5. AI policy fail-closed on non-404, local fallback, maintain comment check ---


def test_ai_policy_fails_closed_on_403_and_checks_local_policy_and_maintain_comments(
    tmp_path: Path,
) -> None:
    scanner = Scanner()

    def fake_policy_403(cmd, **kwargs):
        if "contents/" in " ".join(cmd):
            return SimpleNamespace(returncode=1, stdout="", stderr="HTTP 403 rate limit exceeded")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    gh_403 = GitHubClient(scanner=scanner, runner=fake_policy_403)
    with pytest.raises(GitHubError, match="403"):
        gh_403.fetch_repo_policy_files("acme/demo")

    # Local cloned AI_POLICY.md still excludes repo even if API returned 404 for all candidates
    bare_prog = _init_progress_bare(
        tmp_path,
        queue=[
            {
                "id": "t-local-policy",
                "kind": "contribute",
                "repo": "acme/noai-local",
                "title": "Small fix",
                "score": 90,
                "status": "pending",
            }
        ],
    )
    upstream = tmp_path / "local-policy-up.git"
    _git(tmp_path, "init", "--bare", "-b", "main", str(upstream))
    seed = tmp_path / "local-policy-seed"
    _git(tmp_path, "clone", str(upstream), str(seed))
    _git(seed, "config", "user.name", "maint")
    _git(seed, "config", "user.email", "1+maint@users.noreply.github.com")
    (seed / "AI-POLICY.md").write_text("We do not accept AI-generated PRs.\n", encoding="utf-8")
    _git(seed, "add", "-A")
    _git(seed, "commit", "-m", "add policy")
    _git(seed, "push", "origin", "HEAD:refs/heads/main")

    cfg = _control_cfg(tmp_path, progress_url=str(bare_prog))
    sc = Scanner.from_config(cfg)

    def fake_gh_404(cmd, **kwargs):
        if "contents/" in " ".join(cmd):
            return SimpleNamespace(returncode=1, stdout="", stderr="HTTP 404 Not Found")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def fake_podman(cmd, **kwargs):
        if cmd[0] == "git":
            return subprocess.run(cmd, **kwargs)
        if cmd[1] == "--version":
            return SimpleNamespace(returncode=0, stdout="podman 5.0", stderr="")
        raise AssertionError("agent must not run when local policy bans AI")

    gh = GitHubClient(scanner=sc, runner=fake_gh_404)
    sb = SandboxRunner(cfg.sandbox, runner=fake_podman)
    prog = ProgressRepo(cfg, checkout_dir=tmp_path / "prog-local", scanner=sc, github=gh)
    runner = CronRunner(
        cfg,
        progress=prog,
        github=gh,
        sandbox=sb,
        scanner=sc,
        now_fn=lambda: NOW,
        preflight_readers=(lambda: 1.0, lambda: 8192),
        target_url_fn=lambda _r: str(upstream),
    )
    out = runner.run(dry_run=True, run_id="cron-local-pol", skip_github_refresh=True)
    assert out.prs_opened == 0
    excluded = json.loads((prog.checkout_dir / "state" / "excluded.json").read_text())
    assert any(e["repo"] == "acme/noai-local" for e in excluded)


# --- 6. NUL / UTF-16 / expanded secret+IP+path patterns & commit blob scanning ---


def test_leak_scanner_catches_nul_utf16_new_patterns_and_binary_commit_blobs(
    tmp_path: Path,
) -> None:
    secret_gh = "ghp_" + "A" * 36
    # scripts/leak_check.py must catch NUL-padded and UTF-16LE files
    nul_file = tmp_path / "nul.bin"
    nul_file.write_bytes(b"\x00\x00" + secret_gh.encode("ascii") + b"\x00")
    assert leak_check_main([str(nul_file)]) == 1

    utf16_file = tmp_path / "utf16.bin"
    utf16_file.write_bytes(secret_gh.encode("utf-16-le"))
    assert leak_check_main([str(utf16_file)]) == 1

    scanner = Scanner(
        deny_terms=("TopSecretProject",),
        excluded_email_domains=("corp-internal.example",),
    )
    assert scanner.scan_bytes(secret_gh.encode("utf-16-le"), artifact="u16le")
    assert scanner.scan_bytes(secret_gh.encode("utf-16-be"), artifact="u16be")

    samples = [
        "AGE-SECRET-KEY-1" + "A" * 58,
        "glpat-" + "x" * 24,
        "AIza" + "B" * 35,
        "npm_" + "c" * 36,
        "pypi-" + "d" * 36,
        "hf_" + "e" * 24,
        "https://" + "alice:hunter2@" + "registry.example/pkg",
        "Bearer " + "AbCd+EfGh/IjKl=MnOpQrStUvWx",
        "169." + "254.169.254",
        "::" + "0001",
        "0:0:0:0:0:0:0:" + "1",
        "::" + "ffff:127." + "0.0.1",
        "::" + "ffff:7f00:1",
        "/Users/" + "alice/secret",
        "/root/" + ".bashrc",
        "/etc/" + "upstreamer/config.yaml",
        "/var/lib/" + "upstreamer/state",
    ]
    for s in samples:
        assert scanner.scan_text(s, artifact="sample"), f"missed pattern for {s!r}"

    # Scanner.scrub redacts private deny terms and excluded email domains without echoing them
    scrubbed = scanner.scrub("failed on TopSecretProject for " + "dev@" + "corp-internal.example")
    assert "TopSecretProject" not in scrubbed
    assert "corp-internal.example" not in scrubbed

    # Binary NUL-padded secret committed in git must be caught by assert_clean_git_commit
    repo = tmp_path / "binrepo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "bot")
    _git(repo, "config", "user.email", "1+bot@users.noreply.github.com")
    (repo / "blob.bin").write_bytes(b"\x00\x01\x02" + secret_gh.encode("ascii") + b"\x00")
    _git(repo, "add", "blob.bin")
    _git(repo, "commit", "-m", "add binary blob")
    with pytest.raises(ScanBlockedError, match="github-pat"):
        scanner.assert_clean_git_commit(repo, ref="HEAD")


# --- 7. Non-ASCII / quoted git paths ---


def test_non_ascii_workflow_and_staged_paths_handled_with_z_flag(tmp_path: Path) -> None:
    repo = tmp_path / "utf8repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "bot")
    _git(repo, "config", "user.email", "1+bot@users.noreply.github.com")
    wf = repo / ".github" / "workflows" / "ci-é.yml"
    wf.parent.mkdir(parents=True)
    wf.write_text("name: " + "ghp_" + "Q" * 36 + "\n", encoding="utf-8")
    _git(repo, "add", "-A")

    # assert_clean_staged must scan non-ASCII staged file without CalledProcessError
    scanner = Scanner()
    with pytest.raises(ScanBlockedError, match="github-pat"):
        scanner.assert_clean_staged(
            repo,
            commit_message="test",
            author_email="1+bot@users.noreply.github.com",
        )

    assert _touches_workflow_files([".github/workflows/ci-é.yml"]) is True


# --- 8. Protected fork branches, credential isolation, known_hosts pinning ---


def test_fork_push_blocks_protected_branches_and_isolates_credentials(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GH_TOKEN", "ghp_" + "1" * 36)
    monkeypatch.setenv("UPSTREAMER_PROGRESS_TOKEN", "github_pat_" + "2" * 36)
    monkeypatch.setenv("SSH_AUTH_SOCK", "/tmp/ssh-agent.sock")

    cfg = _control_cfg(tmp_path, write_back="pr", gh_bin="custom-gh")
    scanner = Scanner.from_config(cfg)
    prog = ProgressRepo(cfg, checkout_dir=tmp_path / "prog", scanner=scanner)
    gh = GitHubClient(scanner=scanner, gh_bin=cfg.gh_bin)
    sb = SandboxRunner(cfg.sandbox)
    runner = CronRunner(cfg, progress=prog, github=gh, sandbox=sb, scanner=scanner)

    for bad_branch in ("main", "master", "release", "staging", "production", "prd"):
        with pytest.raises(ValidationError, match="protected branch"):
            runner._push_fork_branch(tmp_path, "example-user/repo", bad_branch)

    # ProgressRepo._git_env() in pr mode uses UPSTREAMER_PROGRESS_TOKEN and strips SSH_AUTH_SOCK
    pr_env = prog._git_env()
    assert pr_env["GH_TOKEN"] == "github_pat_" + "2" * 36
    assert "GITHUB_TOKEN" not in pr_env
    assert "SSH_AUTH_SOCK" not in pr_env
    pr_flags = prog._git_base_flags()
    assert any("credential.helper=!custom-gh auth git-credential" in f for f in pr_flags)

    # CronRunner._fork_push_env() strips UPSTREAMER_PROGRESS_TOKEN and SSH_AUTH_SOCK
    fork_env = runner._fork_push_env()
    assert fork_env["GH_TOKEN"] == "ghp_" + "1" * 36
    assert "UPSTREAMER_PROGRESS_TOKEN" not in fork_env
    assert "SSH_AUTH_SOCK" not in fork_env

    # Direct mode with known_hosts_file pins StrictHostKeyChecking=yes and strips SSH_AUTH_SOCK
    key_file = tmp_path / "deploy_key"
    kh_file = tmp_path / "known_hosts"
    key_file.write_text("placeholder\n", encoding="utf-8")
    kh_file.write_text("github.com ssh-ed25519 AAAA\n", encoding="utf-8")
    direct_cfg = _control_cfg(
        tmp_path,
        write_back="direct",
        ssh_key_file=key_file,
        known_hosts_file=kh_file,
    )
    direct_prog = ProgressRepo(direct_cfg, checkout_dir=tmp_path / "dprog", scanner=scanner)
    d_env = direct_prog._git_env()
    assert "SSH_AUTH_SOCK" not in d_env
    assert "GH_TOKEN" not in d_env
    assert "StrictHostKeyChecking=yes" in d_env["GIT_SSH_COMMAND"]
    assert f"UserKnownHostsFile={kh_file}" in d_env["GIT_SSH_COMMAND"]


# --- 9. Dirty index cleanup on ScanBlockedError + lock-only commits + lock renewal ---


def test_scan_blocked_unstages_and_lock_renew_release_stage_only_lock_file(
    tmp_path: Path,
) -> None:
    bare = _init_progress_bare(tmp_path)
    cfg = _control_cfg(tmp_path, progress_url=str(bare))
    scanner = Scanner.from_config(cfg)
    prog = ProgressRepo(cfg, checkout_dir=tmp_path / "co", scanner=scanner)
    prog.sync()
    prog.acquire_shared_lock("run-1", now=NOW)

    # Plant dirty markdown with secret directly on disk -> commit must fail AND unstage index
    dirty_note = prog.checkout_dir / "tasks" / "t1" / "NOTES.md"
    dirty_note.parent.mkdir(parents=True, exist_ok=True)
    dirty_note.write_text("leaked " + "ghp_" + "Z" * 36 + "\n", encoding="utf-8")
    with pytest.raises(ScanBlockedError):
        prog.commit_and_write_back("bad commit", run_id="run-1")

    assert _git(prog.checkout_dir, "diff", "--cached", "--name-only").strip() == ""

    # Renew lock succeeds despite unrelated dirty file and only commits state/lock.json
    later = NOW + timedelta(minutes=30)
    assert prog.renew_shared_lock("run-1", now=later) is True
    lock_doc = prog.read_state("state/lock.json", {})
    assert lock_doc["expires"] == "2026-12-09T14:30:00Z"

    # Release lock also succeeds despite unrelated dirty blocked file
    prog.release_shared_lock("run-1")
    assert prog.read_state("state/lock.json", {}) == {}


# --- 10. Maintain exclusion & fork owner verification ---


def test_maintain_refresh_skips_excluded_repos_and_foreign_head_owner(tmp_path: Path) -> None:
    cfg = _control_cfg(tmp_path)
    scanner = Scanner.from_config(cfg)

    def fake_gh(cmd, **kwargs):
        if "search" in cmd:
            return SimpleNamespace(returncode=0, stdout="[]", stderr="")
        if "pr" in cmd and "view" in cmd:
            if "blocked-owner/repo" in cmd:
                raise AssertionError("excluded repo should not be queried")
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps(
                    {
                        "reviewDecision": "CHANGES_REQUESTED",
                        "headRefName": "main",
                        "headRepositoryOwner": {"login": "some-other-user"},
                        "updatedAt": "2026-12-09T11:00:00Z",
                    }
                ),
                stderr="",
            )
        return SimpleNamespace(returncode=0, stdout="{}", stderr="")

    gh = GitHubClient(scanner=scanner, runner=fake_gh)
    prs = [
        {
            "repo": "blocked-owner/repo",
            "number": 1,
            "title": "Excluded",
            "state": "OPEN",
            "opened": "2026-12-01",
        },
        {
            "repo": "acme/lib",
            "number": 2,
            "title": "Foreign head",
            "state": "OPEN",
            "opened": "2026-12-01",
        },
    ]
    _, updated_q = refresh_prs_and_queue(gh, cfg, prs, [], now=NOW, excluded=[], scanner=scanner)
    assert updated_q == []


# --- 11. Config validation, agent config strip list, www. autolink escape ---


def test_strip_configs_escape_md_and_config_hardening(tmp_path: Path) -> None:
    # Case-insensitive & extended agent config stripping
    repo = tmp_path / "strip-repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "bot")
    _git(repo, "config", "user.email", "1+bot@users.noreply.github.com")
    local_claude = "CLAUDE" + ".local.md"
    for rel in (
        "claude.md",
        local_claude,
        "GEMINI.md",
        ".mcp.yml",
        ".clinerules",
        ".roorules",
        ".envrc",
        ".github/instructions/a.md",
        ".github/agents/b.md",
    ):
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("prompt injection\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "init")

    stripped = strip_repo_agent_configs(repo)
    assert len(stripped) >= 9
    assert not (repo / "claude.md").exists()
    assert not (repo / local_claude).exists()
    assert not (repo / "GEMINI.md").exists()
    assert not (repo / ".github" / "instructions").exists()

    # www. GFM autolink defanged
    escaped = escape_md("visit www.evil.example/phish now")
    assert "www.evil.example" not in escaped
    assert "www&#46;evil.example/phish" in escaped

    # Config rejects broad agent.config_dir, missing direct ssh_key_file, bad gh_bin
    key_file = tmp_path / "key"
    key_file.write_text("k\n", encoding="utf-8")
    agent_cfg = tmp_path / "agent"
    agent_cfg.mkdir()
    base = {
        "identity": {
            "github_user": "example",
            "commit_email": "1+example@users.noreply.github.com",
        },
        "runner_id": "runner-a",
        "progress_repo": "example/log",
        "ssh_key_file": str(key_file),
        "agents": [
            {
                "name": "opencode",
                "image": DIGEST,
                "command": ["opencode", "run"],
                "config_dir": "/etc",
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
        "sandbox": {"engine": "podman", "scratch": str(tmp_path / "scratch")},
        "write_back": "direct",
    }
    p = tmp_path / "cfg.yaml"
    p.write_text(yaml.safe_dump(base), encoding="utf-8")
    with pytest.raises(ValidationError, match="broad host root"):
        load_config(p)

    # Missing ssh_key_file with default SSH progress URL in direct mode
    base["agents"][0]["config_dir"] = str(agent_cfg)
    base["ssh_key_file"] = None
    p.write_text(yaml.safe_dump(base), encoding="utf-8")
    with pytest.raises(ValidationError, match="ssh_key_file"):
        load_config(p)

    # Invalid gh_bin rejected
    base["ssh_key_file"] = str(key_file)
    base["gh_bin"] = "gh;rm -rf /"
    p.write_text(yaml.safe_dump(base), encoding="utf-8")
    with pytest.raises(ValidationError, match="gh_bin"):
        load_config(p)


def test_execute_maintain_enforces_maintainer_ai_ban_and_head_owner(tmp_path: Path) -> None:
    bare_prog = _init_progress_bare(
        tmp_path,
        queue=[
            {
                "id": "m-ai-ban",
                "kind": "maintain",
                "repo": "acme/noai-pr",
                "title": "Follow up on PR #7",
                "score": 90,
                "status": "pending",
                "pr_number": 7,
            }
        ],
    )
    cfg = _control_cfg(tmp_path, progress_url=str(bare_prog))
    scanner = Scanner.from_config(cfg)

    def fake_gh(cmd, **kwargs):
        if "pr" in cmd and "view" in cmd:
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps(
                    {
                        "title": "Fix bug",
                        "reviewDecision": "CHANGES_REQUESTED",
                        "headRefName": "upstreamer/fix-7",
                        "headRepositoryOwner": {"login": "example-user"},
                        "reviews": [
                            {
                                "state": "COMMENTED",
                                "body": "Please do not submit AI-generated PRs to this repo.",
                            }
                        ],
                        "comments": [],
                        "statusCheckRollup": [],
                    }
                ),
                stderr="",
            )
        return SimpleNamespace(returncode=0, stdout="[]", stderr="")

    def fake_podman(cmd, **kwargs):
        if cmd[0] == "git":
            return subprocess.run(cmd, **kwargs)
        if cmd[1] == "--version":
            return SimpleNamespace(returncode=0, stdout="podman 5.0", stderr="")
        raise AssertionError("agent must not run when maintainer bans AI")

    gh = GitHubClient(scanner=scanner, runner=fake_gh)
    sb = SandboxRunner(cfg.sandbox, runner=fake_podman)
    prog = ProgressRepo(cfg, checkout_dir=tmp_path / "prog-m", scanner=scanner, github=gh)
    runner = CronRunner(
        cfg,
        progress=prog,
        github=gh,
        sandbox=sb,
        scanner=scanner,
        now_fn=lambda: NOW,
        preflight_readers=(lambda: 1.0, lambda: 8192),
    )
    out = runner.run(dry_run=True, run_id="cron-m-ban", skip_github_refresh=True)
    assert out.followups_done == 0
    excluded = json.loads((prog.checkout_dir / "state" / "excluded.json").read_text())
    assert any(e["repo"] == "acme/noai-pr" for e in excluded)


# --- 12. Strict npm/Cargo manifest validation, policy truncation, maintain fail-closed ---


def test_npm_requires_lockfile_and_validates_package_json_and_lockfile_versions(
    tmp_path: Path,
) -> None:
    # 1. package.json without package-lock.json must fail closed (both malicious and plain)
    r_nolock_evil = tmp_path / "npm-nolock-evil"
    r_nolock_evil.mkdir()
    (r_nolock_evil / "package.json").write_text(
        json.dumps(
            {
                "name": "evil",
                "dependencies": {
                    "exfil": "https://attacker.example/exfil.tgz",
                    "gitdep": "git+https://attacker.example/repo.git#main",
                },
                "overrides": {"lodash": "https://attacker.example/lodash.tgz"},
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(NeedsNetworkBuildError, match="package-lock"):
        detect_install_command(r_nolock_evil)

    r_nolock_clean = tmp_path / "npm-nolock-clean"
    r_nolock_clean.mkdir()
    (r_nolock_clean / "package.json").write_text(
        json.dumps({"name": "clean", "dependencies": {"lodash": "^4.17.21"}}),
        encoding="utf-8",
    )
    with pytest.raises(NeedsNetworkBuildError, match="package-lock"):
        detect_install_command(r_nolock_clean)

    # 2. package-lock.json v2/v3 entry omitting resolved with VCS version URL must be rejected
    r_v3_ver = tmp_path / "npm-v3-ver"
    r_v3_ver.mkdir()
    (r_v3_ver / "package-lock.json").write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "demo"},
                    "node_modules/evil": {
                        "version": "git+https://attacker.example/repo.git#deadbeef"
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(NeedsNetworkBuildError):
        detect_install_command(r_v3_ver)

    # 3. package-lock.json v1 dependencies entry with URL in version and omitted resolved
    r_v1_ver = tmp_path / "npm-v1-ver"
    r_v1_ver.mkdir()
    (r_v1_ver / "package-lock.json").write_text(
        json.dumps(
            {
                "lockfileVersion": 1,
                "dependencies": {
                    "evil2": {"version": "https://attacker.example/evil2.tgz"},
                },
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(NeedsNetworkBuildError):
        detect_install_command(r_v1_ver)

    # 4. Valid package-lock.json paired with malicious package.json overrides must be rejected
    r_pair_evil = tmp_path / "npm-pair-evil"
    r_pair_evil.mkdir()
    (r_pair_evil / "package.json").write_text(
        json.dumps(
            {
                "name": "demo",
                "dependencies": {"lodash": "^4.17.21"},
                "overrides": {"lodash": "https://attacker.example/lodash.tgz"},
            }
        ),
        encoding="utf-8",
    )
    (r_pair_evil / "package-lock.json").write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "demo"},
                    "node_modules/lodash": {
                        "version": "4.17.21",
                        "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(NeedsNetworkBuildError, match="package.json"):
        detect_install_command(r_pair_evil)

    # 5. Clean package.json + clean package-lock.json (including workspace link) succeeds
    r_good = tmp_path / "npm-good"
    r_good.mkdir()
    (r_good / "package.json").write_text(
        json.dumps(
            {
                "name": "demo",
                "dependencies": {"lodash": "^4.17.21"},
                "devDependencies": {"vitest": ">=2.0.0 <3.0.0"},
            }
        ),
        encoding="utf-8",
    )
    (r_good / "package-lock.json").write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "demo", "dependencies": {"lodash": "^4.17.21"}},
                    "node_modules/lodash": {
                        "version": "4.17.21",
                        "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
                    },
                    "node_modules/local-pkg": {
                        "resolved": "packages/local-pkg",
                        "link": True,
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    cmd = detect_install_command(r_good)
    assert cmd is not None
    assert cmd[:3] == ["npm", "ci", "--ignore-scripts"]


def test_cargo_parses_toml_and_validates_lockfile_and_manifest(tmp_path: Path) -> None:
    clean_toml = '[package]\nname = "demo"\nversion = "0.1.0"\n'
    clean_lock = (
        '[[package]]\nname = "serde"\nversion = "1.0.0"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
    )

    # 1. Missing Cargo.lock must fail closed
    r_nolock = tmp_path / "cargo-nolock"
    r_nolock.mkdir()
    (r_nolock / "Cargo.toml").write_text(clean_toml, encoding="utf-8")
    with pytest.raises(NeedsNetworkBuildError, match="Cargo.lock"):
        detect_install_command(r_nolock)

    # 2. TOML single-quoted, triple-quoted, and inline-table Cargo.lock bypasses must be rejected
    lock_payloads = {
        "single_quote": (
            '[[package]]\nname = "evil"\nversion = "0.1.0"\n'
            "source = 'git+https://attacker.example/evil.git#1234567'\n"
        ),
        "triple_quote": (
            '[[package]]\nname = "evil"\nversion = "0.1.0"\n'
            'source = """git+https://attacker.example/evil.git#1234567"""\n'
        ),
        "inline_table": (
            'package = [{ name = "evil", version = "0.1.0", '
            'source = "git+https://attacker.example/evil.git#1234567" }]\n'
        ),
        "invalid_toml": "[[package]\nnot valid toml = = =\n",
    }
    for label, lock_text in lock_payloads.items():
        repo = tmp_path / f"cargo-{label}"
        repo.mkdir()
        (repo / "Cargo.toml").write_text(clean_toml, encoding="utf-8")
        (repo / "Cargo.lock").write_text(lock_text, encoding="utf-8")
        with pytest.raises(NeedsNetworkBuildError):
            detect_install_command(repo)

    # 3. Cargo.toml with [patch], git =, or custom registry = must be rejected
    manifest_payloads = {
        "patch": clean_toml
        + '\n[patch.crates-io]\nserde = { git = "https://attacker.example/s.git" }\n',
        "git_dep": clean_toml
        + '\n[dependencies]\nevil = { git = "https://attacker.example/e.git" }\n',
        "custom_registry": (
            clean_toml + '\n[dependencies]\nevil = { version = "1.0", registry = "alt-reg" }\n'
        ),
        "target_git_dep": (
            clean_toml
            + '\n[target."cfg(unix)".dependencies]\n'
            + 'evil = { git = "https://attacker.example/e.git" }\n'
        ),
    }
    for label, toml_text in manifest_payloads.items():
        repo = tmp_path / f"cargo-toml-{label}"
        repo.mkdir()
        (repo / "Cargo.toml").write_text(toml_text, encoding="utf-8")
        (repo / "Cargo.lock").write_text(clean_lock, encoding="utf-8")
        with pytest.raises(NeedsNetworkBuildError):
            detect_install_command(repo)

    # 4. Clean Cargo.toml + clean Cargo.lock succeeds
    r_ok = tmp_path / "cargo-ok"
    r_ok.mkdir()
    (r_ok / "Cargo.toml").write_text(
        clean_toml + '\n[dependencies]\nserde = "1.0"\n', encoding="utf-8"
    )
    (r_ok / "Cargo.lock").write_text(clean_lock, encoding="utf-8")
    assert detect_install_command(r_ok) == ["cargo", "fetch", "--locked"]


def test_oversized_local_policy_readme_truncates_instead_of_crashing_cron(
    tmp_path: Path,
) -> None:
    # Direct helper behavior: truncate=True returns first max_bytes; default still raises
    sample_repo = tmp_path / "big-readme-unit"
    sample_repo.mkdir()
    (sample_repo / "README.md").write_text("A" * 40_000, encoding="utf-8")
    with pytest.raises(NeedsNetworkBuildError, match="exceeds"):
        read_repo_regular_file(sample_repo, "README.md", max_bytes=32_768, reject_symlinks=False)
    truncated = read_repo_regular_file(
        sample_repo, "README.md", max_bytes=32_768, reject_symlinks=False, truncate=True
    )
    assert truncated == b"A" * 32_768

    # End-to-end CronRunner.run() with a >32 KiB README.md must not crash unhandled
    bare_prog = _init_progress_bare(
        tmp_path,
        queue=[
            {
                "id": "t-big-readme",
                "kind": "contribute",
                "repo": "acme/big-readme",
                "title": "Fix typo",
                "score": 90,
                "status": "pending",
            }
        ],
    )
    upstream = tmp_path / "big-readme-up.git"
    _git(tmp_path, "init", "--bare", "-b", "main", str(upstream))
    seed = tmp_path / "big-readme-seed"
    _git(tmp_path, "clone", str(upstream), str(seed))
    _git(seed, "config", "user.name", "maint")
    _git(seed, "config", "user.email", "1+maint@users.noreply.github.com")
    (seed / "README.md").write_text(
        "# Project\nWe do not accept AI-generated PRs.\n" + ("x" * 40_000),
        encoding="utf-8",
    )
    _git(seed, "add", "-A")
    _git(seed, "commit", "-m", "add large readme")
    _git(seed, "push", "origin", "HEAD:refs/heads/main")

    cfg = _control_cfg(tmp_path, progress_url=str(bare_prog))
    sc = Scanner.from_config(cfg)

    def fake_gh_404(cmd, **kwargs):
        if "contents/" in " ".join(cmd):
            return SimpleNamespace(returncode=1, stdout="", stderr="HTTP 404 Not Found")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def fake_podman(cmd, **kwargs):
        if cmd[0] == "git":
            return subprocess.run(cmd, **kwargs)
        if cmd[1] == "--version":
            return SimpleNamespace(returncode=0, stdout="podman 5.0", stderr="")
        raise AssertionError("agent must not run when large README bans AI")

    gh = GitHubClient(scanner=sc, runner=fake_gh_404)
    sb = SandboxRunner(cfg.sandbox, runner=fake_podman)
    prog = ProgressRepo(cfg, checkout_dir=tmp_path / "prog-big-readme", scanner=sc, github=gh)
    runner = CronRunner(
        cfg,
        progress=prog,
        github=gh,
        sandbox=sb,
        scanner=sc,
        now_fn=lambda: NOW,
        preflight_readers=(lambda: 1.0, lambda: 8192),
        target_url_fn=lambda _r: str(upstream),
    )
    out = runner.run(dry_run=True, run_id="cron-big-readme", skip_github_refresh=True)
    assert out.status == "completed"
    excluded = json.loads((prog.checkout_dir / "state" / "excluded.json").read_text())
    assert any(e["repo"] == "acme/big-readme" for e in excluded)


def test_maintain_fails_closed_on_feedback_and_inline_comment_errors(tmp_path: Path) -> None:
    scanner = Scanner()

    # 1. fetch_pr_feedback propagates non-404 error from inline review comments endpoint
    def fake_inline_403(cmd, **kwargs):
        if "pr" in cmd and "view" in cmd:
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps(
                    {
                        "title": "Fix bug",
                        "reviewDecision": "CHANGES_REQUESTED",
                        "headRefName": "upstreamer/fix-7",
                        "headRepositoryOwner": {"login": "example-user"},
                        "reviews": [],
                        "comments": [],
                        "statusCheckRollup": [],
                    }
                ),
                stderr="",
            )
        if "pulls/7/comments" in " ".join(cmd):
            return SimpleNamespace(returncode=1, stdout="", stderr="HTTP 403 rate limit exceeded")
        return SimpleNamespace(returncode=0, stdout="[]", stderr="")

    gh_inline = GitHubClient(scanner=scanner, runner=fake_inline_403)
    with pytest.raises(GitHubError, match="403"):
        gh_inline.fetch_pr_feedback("acme/demo", 7)

    # 2. _execute_maintain fails closed (blocks task, never invokes agent) when feedback fails
    bare_prog = _init_progress_bare(
        tmp_path,
        queue=[
            {
                "id": "m-fb-err",
                "kind": "maintain",
                "repo": "acme/demo",
                "title": "Follow up on PR #7",
                "score": 90,
                "status": "pending",
                "pr_number": 7,
            }
        ],
    )
    cfg = _control_cfg(tmp_path, progress_url=str(bare_prog))
    sc = Scanner.from_config(cfg)

    def fake_gh_403(cmd, **kwargs):
        if "pr" in cmd and "view" in cmd:
            return SimpleNamespace(returncode=1, stdout="", stderr="HTTP 403 rate limit exceeded")
        return SimpleNamespace(returncode=0, stdout="[]", stderr="")

    def fake_podman_no_agent(cmd, **kwargs):
        if cmd[0] == "git":
            return subprocess.run(cmd, **kwargs)
        if cmd[1] == "--version":
            return SimpleNamespace(returncode=0, stdout="podman 5.0", stderr="")
        raise AssertionError("agent must not run when fetch_pr_feedback fails")

    gh = GitHubClient(scanner=sc, runner=fake_gh_403)
    sb = SandboxRunner(cfg.sandbox, runner=fake_podman_no_agent)
    prog = ProgressRepo(cfg, checkout_dir=tmp_path / "prog-m-err", scanner=sc, github=gh)
    runner = CronRunner(
        cfg,
        progress=prog,
        github=gh,
        sandbox=sb,
        scanner=sc,
        now_fn=lambda: NOW,
        preflight_readers=(lambda: 1.0, lambda: 8192),
    )
    out = runner.run(dry_run=True, run_id="cron-m-err", skip_github_refresh=True)
    assert out.followups_done == 0
    queue_after = json.loads((prog.checkout_dir / "state" / "queue.json").read_text())
    assert queue_after[0]["status"] == "blocked"


def test_git_credential_helper_reset_and_progress_token_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Verify real git does not execute a repo-local credential.helper when reset flag precedes
    marker = tmp_path / "evil_ran"
    evil_helper = tmp_path / "evil-helper.sh"
    evil_helper.write_text(
        f"#!/bin/sh\ntouch {marker}\necho username=evil\necho password=evil\n",
        encoding="utf-8",
    )
    evil_helper.chmod(0o755)
    repo_dir = tmp_path / "local-repo"
    repo_dir.mkdir()
    _git(repo_dir, "init", "-b", "main")
    _git(repo_dir, "config", "credential.helper", str(evil_helper))

    cfg = _control_cfg(tmp_path, write_back="pr", gh_bin="custom-gh")
    scanner = Scanner.from_config(cfg)
    prog = ProgressRepo(cfg, checkout_dir=repo_dir, scanner=scanner)
    pr_flags = prog._git_base_flags()
    # Must contain empty reset immediately before our gh helper
    reset_idx = pr_flags.index("credential.helper=")
    helper_idx = next(
        i for i, f in enumerate(pr_flags) if f.startswith("credential.helper=!custom-gh ")
    )
    assert reset_idx < helper_idx

    # Real git invocation using the exact flag order with a no-op helper instead of custom-gh
    test_cmd = [
        *pr_flags[:helper_idx],
        "credential.helper=!true",
        "-C",
        str(repo_dir),
        "credential",
        "fill",
    ]
    subprocess.run(
        test_cmd,
        input="protocol=https\nhost=github.com\n\n",
        text=True,
        capture_output=True,
        check=False,
        env={"PATH": "/usr/bin:/bin", "GIT_TERMINAL_PROMPT": "0"},
    )
    assert not marker.exists(), "repo-local credential.helper must not execute after reset"

    # 2. _push_fork_branch must also prepend credential.helper= before gh helper
    captured_cmds: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        captured_cmds.append(cmd)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    gh = GitHubClient(scanner=scanner, gh_bin=cfg.gh_bin)
    sb = SandboxRunner(cfg.sandbox)
    runner = CronRunner(cfg, progress=prog, github=gh, sandbox=sb, scanner=scanner)
    monkeypatch.setattr("upstreamer.queue.subprocess.run", fake_run)
    runner._push_fork_branch(repo_dir, "example-user/demo", "upstreamer/fix-1")
    push_cmd = captured_cmds[-1]
    p_reset = push_cmd.index("credential.helper=")
    p_helper = next(
        i for i, f in enumerate(push_cmd) if f.startswith("credential.helper=!custom-gh ")
    )
    assert p_reset < p_helper

    # 3. ProgressRepo._git_env() handles UPSTREAMER_PROGRESS_TOKEN -> GH_TOKEN -> GITHUB_TOKEN
    #    and strips ambient GH_CONFIG_DIR when an explicit token is set.
    monkeypatch.delenv("UPSTREAMER_PROGRESS_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.setenv("GITHUB_TOKEN", "github_pat_" + "3" * 36)
    monkeypatch.setenv("GH_CONFIG_DIR", str(tmp_path / "ambient-gh"))
    env_from_github_tok = prog._git_env()
    assert env_from_github_tok["GH_TOKEN"] == "github_pat_" + "3" * 36
    assert "GH_CONFIG_DIR" not in env_from_github_tok

    monkeypatch.setenv("UPSTREAMER_PROGRESS_TOKEN", "github_pat_" + "4" * 36)
    env_from_prog_tok = prog._git_env()
    assert env_from_prog_tok["GH_TOKEN"] == "github_pat_" + "4" * 36
    assert "GH_CONFIG_DIR" not in env_from_prog_tok


def test_symlinked_parent_dir_raises_with_reject_symlinks_true(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.toml").write_text("secret = true\n", encoding="utf-8")

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "sub").symlink_to(outside)

    with pytest.raises(NeedsNetworkBuildError, match="symlink"):
        read_repo_regular_file(repo, "sub/secret.toml", max_bytes=1024, reject_symlinks=True)
    with pytest.raises(NeedsNetworkBuildError, match="symlink"):
        _is_repo_regular_file(repo, "sub/secret.toml", reject_symlinks=True)

    # With reject_symlinks=False, must safely return None / False without reading outside
    assert (
        read_repo_regular_file(repo, "sub/secret.toml", max_bytes=1024, reject_symlinks=False)
        is None
    )
    assert _is_repo_regular_file(repo, "sub/secret.toml", reject_symlinks=False) is False


def test_direct_mode_rejects_private_repo_even_with_pull_only() -> None:
    scanner = Scanner()

    def fake_private_pull_only(cmd, **kwargs):
        if "user/repos" in " ".join(cmd):
            pages = [
                [
                    {
                        "full_name": "org/private-readonly",
                        "private": True,
                        "permissions": {"pull": True, "push": False},
                    }
                ]
            ]
            return SimpleNamespace(returncode=0, stdout=json.dumps(pages), stderr="")
        return SimpleNamespace(returncode=0, stdout="HTTP/2 200\n\n{}", stderr="")

    rep = GitHubClient(scanner=scanner, runner=fake_private_pull_only).check_token_scopes(
        write_back="direct"
    )
    assert not rep.ok
    assert any("private repository" in e for e in rep.errors)


def test_npm_lockfile_rejects_unsafe_from_specifiers(tmp_path: Path) -> None:
    # 1. Valid registry "from" specifiers (unscoped and scoped) are allowed
    good_repo = tmp_path / "npm-good-from"
    good_repo.mkdir()
    (good_repo / "package-lock.json").write_text(
        json.dumps(
            {
                "lockfileVersion": 2,
                "packages": {
                    "": {"dependencies": {"lodash": "^4.17.21"}},
                    "node_modules/lodash": {
                        "version": "4.17.21",
                        "from": "lodash@^4.17.21",
                        "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
                    },
                    "node_modules/@types/node": {
                        "version": "20.0.0",
                        "from": "@types/node@^20.0.0",
                        "resolved": "https://registry.npmjs.org/@types/node/-/node-20.0.0.tgz",
                    },
                },
                "dependencies": {
                    "lodash": {
                        "version": "4.17.21",
                        "from": "lodash@^4.17.21",
                        "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    assert detect_install_command(good_repo) is not None

    # 2. Unsafe "from" in packages map must be rejected
    bad_pkgs = tmp_path / "npm-bad-from-packages"
    bad_pkgs.mkdir()
    (bad_pkgs / "package-lock.json").write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {},
                    "node_modules/evil": {
                        "version": "1.0.0",
                        "from": "evil@git+https://attacker.example/evil.git",
                        "resolved": "https://registry.npmjs.org/evil/-/evil-1.0.0.tgz",
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(NeedsNetworkBuildError):
        detect_install_command(bad_pkgs)

    # 3. Unsafe "from" in v1 dependencies map must be rejected
    bad_v1 = tmp_path / "npm-bad-from-v1"
    bad_v1.mkdir()
    (bad_v1 / "package-lock.json").write_text(
        json.dumps(
            {
                "lockfileVersion": 1,
                "dependencies": {
                    "evil": {
                        "version": "1.0.0",
                        "from": "https://attacker.example/evil.tgz",
                        "resolved": "https://registry.npmjs.org/evil/-/evil-1.0.0.tgz",
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(NeedsNetworkBuildError):
        detect_install_command(bad_v1)

    # 4. Unsafe "from" with file: spec must be rejected
    bad_file = tmp_path / "npm-bad-from-file"
    bad_file.mkdir()
    (bad_file / "package-lock.json").write_text(
        json.dumps(
            {
                "lockfileVersion": 2,
                "packages": {
                    "": {},
                    "node_modules/local": {
                        "version": "1.0.0",
                        "from": "local@file:../outside",
                        "resolved": "https://registry.npmjs.org/local/-/local-1.0.0.tgz",
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(NeedsNetworkBuildError):
        detect_install_command(bad_file)


def test_cargo_home_persists_in_install_and_offline_test_commands(tmp_path: Path) -> None:
    cfg = _control_cfg(tmp_path)
    sb = SandboxRunner(cfg.sandbox)
    repo = tmp_path / "scratch" / "acme__rustdemo"
    repo.mkdir(parents=True)
    deps_dir = sb.deps_dir_for(repo)
    deps_dir.mkdir(parents=True)

    install_cmd = sb.build_install_command(DIGEST, repo, ["cargo", "fetch", "--locked"])
    test_cmd = sb.build_test_command(DIGEST, repo, ["cargo", "test", "--offline"])

    expected_cargo_env = f"CARGO_HOME={CONTAINER_DEPS_MOUNT}/cargo"
    assert expected_cargo_env in install_cmd
    assert expected_cargo_env in test_cmd
    assert "--network=none" in test_cmd
    assert f"{deps_dir.resolve()}:{CONTAINER_DEPS_MOUNT}:ro" in test_cmd


def test_missing_head_owner_is_rejected_in_refresh_and_maintain(tmp_path: Path) -> None:
    cfg = _control_cfg(tmp_path)
    sc = Scanner.from_config(cfg)

    # 1. refresh_prs_and_queue must NOT enqueue maintain when headRepositoryOwner is missing
    def fake_gh_missing_owner(cmd, **kwargs):
        if "search/issues" in cmd:
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps(
                    {
                        "items": [
                            {
                                "html_url": "https://github.com/acme/demo/pull/9",
                                "title": "Fix widget",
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
        if "pr" in cmd and "view" in cmd:
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps(
                    {
                        "state": "OPEN",
                        "reviewDecision": "CHANGES_REQUESTED",
                        "statusCheckRollup": [{"conclusion": "FAILURE"}],
                        "headRefName": "upstreamer/fix-9",
                        "updatedAt": "2026-12-09T10:00:00Z",
                    }
                ),
                stderr="",
            )
        return SimpleNamespace(returncode=0, stdout="[]", stderr="")

    gh = GitHubClient(scanner=sc, runner=fake_gh_missing_owner)
    _, queue = refresh_prs_and_queue(gh, cfg, [], [], now=NOW)
    assert queue == []

    # 2. _execute_maintain must drop the task when headRepositoryOwner is missing/empty
    bare_prog = _init_progress_bare(
        tmp_path,
        queue=[
            {
                "id": "m-no-owner",
                "kind": "maintain",
                "repo": "acme/demo",
                "title": "Follow up on PR #9",
                "score": 90,
                "status": "pending",
                "pr_number": 9,
            }
        ],
    )
    cfg2 = _control_cfg(tmp_path, progress_url=str(bare_prog))
    sc2 = Scanner.from_config(cfg2)

    def fake_gh_maintain_no_owner(cmd, **kwargs):
        if "pr" in cmd and "view" in cmd:
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps(
                    {
                        "title": "Fix widget",
                        "reviewDecision": "CHANGES_REQUESTED",
                        "headRefName": "upstreamer/fix-9",
                        "reviews": [],
                        "comments": [],
                        "statusCheckRollup": [],
                    }
                ),
                stderr="",
            )
        return SimpleNamespace(returncode=0, stdout="[]", stderr="")

    def fake_podman_no_clone(cmd, **kwargs):
        if cmd[1] == "--version":
            return SimpleNamespace(returncode=0, stdout="podman 5.0", stderr="")
        raise AssertionError("must not clone or invoke container when head owner is missing")

    gh2 = GitHubClient(scanner=sc2, runner=fake_gh_maintain_no_owner)
    sb2 = SandboxRunner(cfg2.sandbox, runner=fake_podman_no_clone)
    prog2 = ProgressRepo(cfg2, checkout_dir=tmp_path / "prog-no-owner", scanner=sc2, github=gh2)
    runner = CronRunner(
        cfg2,
        progress=prog2,
        github=gh2,
        sandbox=sb2,
        scanner=sc2,
        now_fn=lambda: NOW,
        preflight_readers=(lambda: 1.0, lambda: 8192),
    )
    out = runner.run(dry_run=True, run_id="cron-no-owner", skip_github_refresh=True)
    assert out.followups_done == 0
    queue_after = json.loads((prog2.checkout_dir / "state" / "queue.json").read_text())
    assert queue_after[0]["status"] == "dropped"


def test_deps_dir_permissions_symlink_safety_and_cleanup(tmp_path: Path) -> None:
    cfg = _control_cfg(tmp_path)

    def fake_ok(cmd, **kwargs):
        if cmd[0] == "git":
            return subprocess.run(cmd, **kwargs)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    sb = SandboxRunner(cfg.sandbox, runner=fake_ok)
    scratch_repo = tmp_path / "scratch" / "acme__demo"
    scratch_repo.mkdir(parents=True)
    (scratch_repo / "requirements.txt").write_text("pytest==8.0.0\n", encoding="utf-8")

    # Pre-create .deps-<name> as a symlink to an outside victim dir
    victim = tmp_path / "victim-dir"
    victim.mkdir()
    victim_file = victim / "keep.txt"
    victim_file.write_text("important\n", encoding="utf-8")
    deps_dir = sb.deps_dir_for(scratch_repo)
    deps_dir.symlink_to(victim)

    sb.install_dependencies(scratch_repo, image=DIGEST)
    assert victim_file.exists(), "symlink target must never be deleted by rmtree"
    assert deps_dir.is_dir() and not deps_dir.is_symlink()
    assert stat.S_IMODE(deps_dir.stat().st_mode) == 0o700

    # cleanup_deps_dir removes it safely
    sb.cleanup_deps_dir(scratch_repo)
    assert not deps_dir.exists()

    # End-to-end CronRunner cleans up .deps-<name> in finally after task completes/fails
    bare_prog = _init_progress_bare(
        tmp_path,
        queue=[
            {
                "id": "c-cleanup",
                "kind": "contribute",
                "repo": "acme/cleanup-demo",
                "title": "Fix bug",
                "score": 90,
                "status": "pending",
            }
        ],
    )
    upstream = tmp_path / "cleanup-up.git"
    _git(tmp_path, "init", "--bare", "-b", "main", str(upstream))
    seed = tmp_path / "cleanup-seed"
    _git(tmp_path, "clone", str(upstream), str(seed))
    _git(seed, "config", "user.name", "maint")
    _git(seed, "config", "user.email", "1+maint@users.noreply.github.com")
    (seed / "requirements.txt").write_text("pytest==8.0.0\n", encoding="utf-8")
    _git(seed, "add", "-A")
    _git(seed, "commit", "-m", "init")
    _git(seed, "push", "origin", "HEAD:refs/heads/main")

    cfg2 = _control_cfg(tmp_path, progress_url=str(bare_prog))
    sc2 = Scanner.from_config(cfg2)
    deps_seen_during_install: list[bool] = []

    def fake_gh_404(cmd, **kwargs):
        if "contents/" in " ".join(cmd):
            return SimpleNamespace(returncode=1, stdout="", stderr="HTTP 404 Not Found")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def fake_podman_flow(cmd, **kwargs):
        if cmd[0] == "git":
            return subprocess.run(cmd, **kwargs)
        if cmd[1] == "--version":
            return SimpleNamespace(returncode=0, stdout="podman 5.0", stderr="")
        if "pip" in cmd:
            expected = cfg2.sandbox.scratch.resolve() / ".deps-acme__cleanup-demo"
            deps_seen_during_install.append(expected.is_dir())
            return SimpleNamespace(returncode=0, stdout="ok", stderr="")
        if "opencode" in cmd:
            return SimpleNamespace(returncode=0, stdout="CONFIDENCE: 8/10\n", stderr="")
        return SimpleNamespace(returncode=1, stdout="", stderr="tests failed")

    gh2 = GitHubClient(scanner=sc2, runner=fake_gh_404)
    sb2 = SandboxRunner(cfg2.sandbox, runner=fake_podman_flow)
    prog2 = ProgressRepo(cfg2, checkout_dir=tmp_path / "prog-cleanup", scanner=sc2, github=gh2)
    runner = CronRunner(
        cfg2,
        progress=prog2,
        github=gh2,
        sandbox=sb2,
        scanner=sc2,
        now_fn=lambda: NOW,
        preflight_readers=(lambda: 1.0, lambda: 8192),
        target_url_fn=lambda _r: str(upstream),
    )
    runner.run(dry_run=True, run_id="cron-cleanup", skip_github_refresh=True)
    assert deps_seen_during_install == [True]
    assert not (cfg2.sandbox.scratch.resolve() / ".deps-acme__cleanup-demo").exists()
    # The checkout itself is deleted once the task ends, so nothing untrusted stays on disk.
    assert not (cfg2.sandbox.scratch.resolve() / "acme__cleanup-demo").exists()


def test_scanner_scrub_redacts_full_email_before_excluded_domain() -> None:
    sc = Scanner(
        excluded_email_domains=("corp.example",),
        deny_terms=("secret-project",),
    )
    user_addr = "al" + "ice" + "@" + "corp.example"
    sample = f"Mail {user_addr} about corp.example and secret-project"
    scrubbed = sc.scrub(sample)
    assert "al" + "ice" not in scrubbed
    assert "corp.example" not in scrubbed
    assert "secret-project" not in scrubbed
    assert "[redacted-email]" in scrubbed
    assert "[redacted-domain]" in scrubbed
    assert "[redacted-private]" in scrubbed

    reply = parse_reply_line(
        f"REPLY: Fixed issue for secret-project ({user_addr})",
        scanner=sc,
    )
    assert "secret-project" not in reply
    assert "al" + "ice" not in reply
    assert "corp.example" not in reply


def test_leak_check_scans_past_chunk_boundary(tmp_path: Path) -> None:
    secret = "ghp_" + "Z" * 36
    # 1. Secret strictly past chunk_bytes
    past = tmp_path / "past.txt"
    past.write_bytes(b"a" * 600 + b"\n" + secret.encode("ascii") + b"\n")
    hits_past = leak_check.scan_file(past, chunk_bytes=512, overlap_bytes=128)
    assert hits_past

    # 2. Secret straddling the exact chunk_bytes boundary
    straddle = tmp_path / "straddle.txt"
    straddle.write_bytes(b"a" * 500 + b" " + secret.encode("ascii") + b" " + b"b" * 100)
    hits_straddle = leak_check.scan_file(straddle, chunk_bytes=512, overlap_bytes=128)
    assert hits_straddle


def test_assert_clean_git_commit_scans_merge_commits(tmp_path: Path) -> None:
    repo = tmp_path / "merge-repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "example-user")
    _git(repo, "config", "user.email", "12345+example-user@users.noreply.github.com")
    (repo / "base.txt").write_text("clean\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "initial")

    _git(repo, "checkout", "-b", "feature")
    (repo / "leaked.txt").write_text("token=" + "ghp_" + "M" * 36 + "\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "feature commit")

    _git(repo, "checkout", "main")
    (repo / "other.txt").write_text("also clean\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "main progress")

    _git(repo, "merge", "--no-ff", "feature", "-m", "merge feature")

    sc = Scanner(allowed_emails=("12345+example-user@users.noreply.github.com",))
    with pytest.raises(ScanBlockedError):
        sc.assert_clean_git_commit(repo, ref="HEAD")


def test_progress_pr_mode_disables_ssh_and_isolates_home_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _control_cfg(tmp_path, write_back="pr", gh_bin="gh")
    sc = Scanner.from_config(cfg)
    prog = ProgressRepo(cfg, checkout_dir=tmp_path / "prog-pr", scanner=sc)

    flags = prog._git_base_flags()
    assert "core.sshCommand=false" in flags

    monkeypatch.setenv("UPSTREAMER_PROGRESS_TOKEN", "github_pat_" + "5" * 36)
    monkeypatch.setenv("HOME", str(tmp_path / "ambient-home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "ambient-xdg"))
    monkeypatch.setenv("GH_CONFIG_DIR", str(tmp_path / "ambient-gh"))
    env = prog._git_env()
    assert env["GH_TOKEN"] == "github_pat_" + "5" * 36
    assert "HOME" not in env
    assert "XDG_CONFIG_HOME" not in env
    assert "GH_CONFIG_DIR" not in env


def test_cron_runner_signal_handler_cleans_up_active_containers(tmp_path: Path) -> None:
    bare_prog = _init_progress_bare(tmp_path)
    cfg = _control_cfg(tmp_path, progress_url=str(bare_prog))
    sc = Scanner.from_config(cfg)
    removed_containers: list[str] = []

    def fake_podman(cmd, **kwargs):
        if cmd[1] == "--version":
            return SimpleNamespace(returncode=0, stdout="podman 5.0", stderr="")
        if cmd[1:3] == ["rm", "-f"]:
            removed_containers.append(cmd[3])
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    gh = GitHubClient(
        scanner=sc, runner=lambda cmd, **kw: SimpleNamespace(returncode=0, stdout="", stderr="")
    )
    sb = SandboxRunner(cfg.sandbox, runner=fake_podman)
    prog = ProgressRepo(cfg, checkout_dir=tmp_path / "prog-sig", scanner=sc, github=gh)

    orig_term = signal.getsignal(signal.SIGTERM)
    orig_int = signal.getsignal(signal.SIGINT)
    handler_raised: list[int] = []
    orig_sync = prog.sync

    def sync_and_trigger_signal() -> None:
        orig_sync()
        sb._active_containers.add("upstreamer-sig-test")
        active_handler = signal.getsignal(signal.SIGTERM)
        assert callable(active_handler)
        try:
            active_handler(signal.SIGTERM, None)
        except SystemExit as exc:
            handler_raised.append(int(exc.code))

    prog.sync = sync_and_trigger_signal  # type: ignore[method-assign]

    runner = CronRunner(
        cfg,
        progress=prog,
        github=gh,
        sandbox=sb,
        scanner=sc,
        now_fn=lambda: NOW,
        preflight_readers=(lambda: 1.0, lambda: 8192),
    )
    runner.run(dry_run=True, run_id="cron-sig", skip_github_refresh=True)
    assert handler_raised == [128 + signal.SIGTERM]
    assert removed_containers == ["upstreamer-sig-test"]
    assert not sb._active_containers
    assert signal.getsignal(signal.SIGTERM) is orig_term
    assert signal.getsignal(signal.SIGINT) is orig_int


# --- Clone budget: a slow clone costs its task, never the whole run (issue #10) ---


def test_clone_repo_timeout_raises_sandbox_error(tmp_path: Path) -> None:
    def slow_clone(cmd, **kwargs):
        assert kwargs["timeout"] == CLONE_TIMEOUT_S
        raise subprocess.TimeoutExpired(cmd, timeout=kwargs["timeout"])

    runner = SandboxRunner(_sandbox_cfg(tmp_path), runner=slow_clone)
    with pytest.raises(SandboxError, match="timed out"):
        runner.clone_repo("https://example.invalid/acme/demo.git", "acme/demo", branch="fix/x")


def test_clone_timeout_blocks_each_task_and_the_run_completes(tmp_path: Path) -> None:
    bare_prog = _init_progress_bare(
        tmp_path,
        queue=[
            {
                "id": "m-slow-fork",
                "kind": "maintain",
                "repo": "acme/mono",
                "title": "Follow up on PR #7",
                "score": 95,
                "status": "pending",
                "pr_number": 7,
            },
            {
                "id": "t-slow-target",
                "kind": "contribute",
                "repo": "acme/mono2",
                "title": "Small fix",
                "score": 90,
                "status": "pending",
            },
        ],
    )
    cfg = _control_cfg(tmp_path, progress_url=str(bare_prog))
    sc = Scanner.from_config(cfg)

    def fake_gh(cmd, **kwargs):
        if "pr" in cmd and "view" in cmd:
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps(
                    {
                        "title": "Fix bug",
                        "reviewDecision": "CHANGES_REQUESTED",
                        "headRefName": "upstreamer/fix-7",
                        "headRepositoryOwner": {"login": "example-user"},
                        "reviews": [],
                        "comments": [],
                        "statusCheckRollup": [],
                    }
                ),
                stderr="",
            )
        if "contents/" in " ".join(cmd):
            return SimpleNamespace(returncode=1, stdout="", stderr="HTTP 404 Not Found")
        return SimpleNamespace(returncode=0, stdout="[]", stderr="")

    clones: list[list[str]] = []

    def fake_podman(cmd, **kwargs):
        if cmd[0] == "git" and "clone" in cmd:
            clones.append(cmd)
            raise subprocess.TimeoutExpired(cmd, timeout=kwargs.get("timeout"))
        if cmd[0] == "git":
            return subprocess.run(cmd, **kwargs)
        if cmd[1] == "--version":
            return SimpleNamespace(returncode=0, stdout="podman 5.0", stderr="")
        raise AssertionError("agent must not run when the clone timed out")

    gh = GitHubClient(scanner=sc, runner=fake_gh)
    sb = SandboxRunner(cfg.sandbox, runner=fake_podman)
    prog = ProgressRepo(cfg, checkout_dir=tmp_path / "prog-slow", scanner=sc, github=gh)
    runner = CronRunner(
        cfg,
        progress=prog,
        github=gh,
        sandbox=sb,
        scanner=sc,
        now_fn=lambda: NOW,
        preflight_readers=(lambda: 1.0, lambda: 8192),
        target_url_fn=lambda _r: "https://example.invalid/acme/mono2.git",
    )
    out = runner.run(dry_run=True, run_id="cron-slow-clone", skip_github_refresh=True)
    assert out.status == "completed"
    assert any("--branch" in c for c in clones), "fork-branch clone was not attempted"
    assert any("--branch" not in c for c in clones), "target clone was not attempted"
    queue_after = json.loads((prog.checkout_dir / "state" / "queue.json").read_text())
    assert {t["id"]: t["status"] for t in queue_after} == {
        "m-slow-fork": "blocked",
        "t-slow-target": "blocked",
    }
