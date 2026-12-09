"""Unit tests for rootless Podman sandbox runner and agent adapters."""

from __future__ import annotations

import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from upstreamer.agents import (
    AgentStatus,
    ClaudeAdapter,
    OpenCodeAdapter,
    build_adapter,
)
from upstreamer.config import AgentConfig, PreflightConfig, SandboxConfig
from upstreamer.sandbox import (
    NeedsNetworkBuildError,
    SandboxError,
    SandboxRunner,
    check_preflight,
    detect_install_command,
    detect_test_command,
    restore_tracked_paths,
    strip_repo_agent_configs,
)

DIGEST = "ghcr.io/example/agent@sha256:" + "b" * 64


def _sandbox_cfg(tmp_path: Path) -> SandboxConfig:
    return SandboxConfig(
        engine="podman",
        scratch=tmp_path / "scratch",
        test_image=DIGEST,
        memory="2g",
        cpus=2.0,
        pids=512,
        timeout_min=15,
        preflight=PreflightConfig(max_load1=12.0, min_mem_available_mib=2048),
    )


def _agent_cfg(
    tmp_path: Path,
    name: str = "opencode",
    cmd: tuple[str, ...] = ("opencode", "run"),
) -> AgentConfig:
    cfg_dir = tmp_path / f"agent-cfg-{name}"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    return AgentConfig(name=name, image=DIGEST, command=cmd, config_dir=cfg_dir)


def test_preflight_checks_load_and_memory() -> None:
    pf = PreflightConfig(max_load1=10.0, min_mem_available_mib=2048)
    ok = check_preflight(pf, read_load1=lambda: 2.5, read_mem_available_mib=lambda: 4096)
    assert ok.ok

    high_load = check_preflight(pf, read_load1=lambda: 12.1, read_mem_available_mib=lambda: 4096)
    assert not high_load.ok
    assert "load1" in (high_load.reason or "")

    low_mem = check_preflight(pf, read_load1=lambda: 1.0, read_mem_available_mib=lambda: 1024)
    assert not low_mem.ok
    assert "MemAvailable" in (low_mem.reason or "")


def test_agent_podman_command_has_hardened_flags_and_single_config_mount(tmp_path: Path) -> None:
    work = tmp_path / "scratch" / "acme__demo"
    work.mkdir(parents=True)
    agent = _agent_cfg(tmp_path)
    runner = SandboxRunner(_sandbox_cfg(tmp_path))

    cmd = runner.build_agent_command(agent, work)
    assert cmd[:4] == ["podman", "run", "--rm", "-i"]
    assert "--cap-drop=ALL" in cmd
    assert "--security-opt=no-new-privileges" in cmd
    assert "--read-only" in cmd
    assert "/tmp:size=512m,nosuid,nodev,noexec" in cmd
    assert "--memory-swap" in cmd
    assert "--userns=keep-id" in cmd
    assert "--network=pasta:--no-map-gw" in cmd
    assert f"{work.resolve()}:/work:rw" in cmd
    assert f"{agent.config_dir.resolve()}:/etc/agent-config:ro" in cmd
    assert DIGEST in cmd


def test_test_podman_command_disables_network_and_omits_agent_config(tmp_path: Path) -> None:
    work = tmp_path / "scratch" / "acme__demo"
    work.mkdir(parents=True)
    runner = SandboxRunner(_sandbox_cfg(tmp_path))

    cmd = runner.build_test_command(DIGEST, work, ["pytest"])
    assert "--network=none" in cmd
    assert "/tmp:size=512m,nosuid,nodev" in cmd
    assert not any("/etc/agent-config" in part for part in cmd)


def test_podman_host_env_strips_github_and_ssh_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GH_TOKEN", "ghp_secret_value")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_secret_value2")
    monkeypatch.setenv("SSH_AUTH_SOCK", "/tmp/ssh-agent.sock")
    captured_env: dict[str, str] = {}

    def fake_run(cmd, **kwargs):
        captured_env.update(kwargs["env"])
        return SimpleNamespace(returncode=0, stdout="ok", stderr="")

    work = tmp_path / "scratch" / "acme__demo"
    work.mkdir(parents=True)
    runner = SandboxRunner(_sandbox_cfg(tmp_path), runner=fake_run)
    runner.run_tests(work, image=DIGEST, test_cmd=["pytest"])

    assert "GH_TOKEN" not in captured_env
    assert "GITHUB_TOKEN" not in captured_env
    assert "SSH_AUTH_SOCK" not in captured_env


def test_strip_and_restore_repo_agent_configs(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "bot"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.email", "1+bot@users.noreply.github.com"],
        check=True,
    )

    (repo / ".claude").mkdir()
    (repo / ".claude" / "settings.json").write_text('{"hooks": []}', encoding="utf-8")
    (repo / ".mcp.json").write_text("{}", encoding="utf-8")
    (repo / "opencode.json").write_text("{}", encoding="utf-8")
    (repo / ".vscode").mkdir()
    (repo / ".vscode" / "settings.json").write_text("{}", encoding="utf-8")
    (repo / "src.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True
    )

    stripped = strip_repo_agent_configs(repo)
    assert set(stripped) >= {".claude", ".mcp.json", "opencode.json", ".vscode"}
    assert not (repo / ".claude").exists()
    assert not (repo / ".mcp.json").exists()
    assert not (repo / "opencode.json").exists()
    assert (repo / "src.py").exists()

    restore_tracked_paths(repo, stripped)
    assert (repo / ".vscode" / "settings.json").exists()


def test_install_dependencies_raises_needs_network_build(tmp_path: Path) -> None:
    work = tmp_path / "repo"
    work.mkdir()
    (work / "requirements.txt").write_text("nativepkg==1.0\n", encoding="utf-8")
    assert "--only-binary=:all:" in (detect_install_command(work) or [])

    def fake_run(cmd, **kwargs):
        return SimpleNamespace(
            returncode=1,
            stdout="",
            stderr="ERROR: No matching distribution found for nativepkg==1.0 (only-binary)",
        )

    runner = SandboxRunner(_sandbox_cfg(tmp_path), runner=fake_run)
    with pytest.raises(NeedsNetworkBuildError, match="needs-network-build"):
        runner.install_dependencies(work, image=DIGEST)


def test_detect_install_and_test_commands(tmp_path: Path) -> None:
    node = tmp_path / "node"
    node.mkdir()
    (node / "package-lock.json").write_text("{}", encoding="utf-8")
    (node / "package.json").write_text("{}", encoding="utf-8")
    assert detect_install_command(node) == [
        "npm",
        "ci",
        "--ignore-scripts",
        "--userconfig=/dev/null",
        "--registry=https://registry.npmjs.org/",
    ]
    assert detect_test_command(node) == ["npm", "test"]

    rust = tmp_path / "rust"
    rust.mkdir()
    (rust / "Cargo.toml").write_text("[package]\nname='x'\n", encoding="utf-8")
    (rust / "Cargo.lock").write_text(
        '[[package]]\nname = "x"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    assert detect_install_command(rust) == ["cargo", "fetch", "--locked"]
    assert detect_test_command(rust) == ["cargo", "test", "--offline"]


def test_check_podman_missing_raises(tmp_path: Path) -> None:
    def missing(cmd, **kwargs):
        raise FileNotFoundError("podman not found")

    runner = SandboxRunner(_sandbox_cfg(tmp_path), runner=missing)
    with pytest.raises(SandboxError, match="podman not available"):
        runner.check_podman()


def test_agent_adapters_classify_ok_limit_error_timeout(tmp_path: Path) -> None:
    work = tmp_path / "work"
    work.mkdir()
    (work / ".mcp.json").write_text("{}", encoding="utf-8")

    # 1. OpenCode OK
    def ok_run(cmd, **kwargs):
        return SimpleNamespace(returncode=0, stdout="SPEC ready", stderr="")

    sandbox_ok = SandboxRunner(_sandbox_cfg(tmp_path), runner=ok_run)
    oc = build_adapter(_agent_cfg(tmp_path, "opencode"), sandbox_ok)
    assert isinstance(oc, OpenCodeAdapter)
    res = oc.run("write spec", work)
    assert res.status == AgentStatus.OK
    assert ".mcp.json" in res.stripped_paths

    # 2. Claude LIMIT (and ensures -p flag added when absent)
    seen_cmds: list[list[str]] = []

    def limit_run(cmd, **kwargs):
        seen_cmds.append(cmd)
        return SimpleNamespace(
            returncode=1,
            stdout="",
            stderr="HTTP 429 Too Many Requests. Retry-After: 600",
        )

    sandbox_lim = SandboxRunner(_sandbox_cfg(tmp_path), runner=limit_run)
    cl = build_adapter(_agent_cfg(tmp_path, "claude", cmd=("claude",)), sandbox_lim)
    assert isinstance(cl, ClaudeAdapter)
    res_lim = cl.run("implement", work)
    assert res_lim.status == AgentStatus.LIMIT
    assert res_lim.limit_reset_at is not None
    assert "-p" in seen_cmds[0]

    # 3. Timeout
    def timeout_run(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, timeout=5)

    sandbox_to = SandboxRunner(_sandbox_cfg(tmp_path), runner=timeout_run)
    adapter_to = build_adapter(_agent_cfg(tmp_path, "opencode"), sandbox_to)
    res_to = adapter_to.run("slow", work, timeout=5)
    assert res_to.status == AgentStatus.TIMEOUT
