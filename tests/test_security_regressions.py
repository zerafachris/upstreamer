"""Regression tests for sandbox isolation, scanner, git/token security, and policy checks."""

from __future__ import annotations

import json
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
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
from upstreamer.queue import CronRunner, _touches_workflow_files, refresh_prs_and_queue
from upstreamer.readme import escape_md
from upstreamer.sandbox import (
    CONTAINER_DEPS_MOUNT,
    CONTAINER_TMPFS_NOEXEC_SPEC,
    CONTAINER_TMPFS_SPEC,
    MAX_REQUIREMENTS_FILE_BYTES,
    NeedsNetworkBuildError,
    SandboxRunner,
    detect_install_command,
    detect_test_command,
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
