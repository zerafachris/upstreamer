from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from upstreamer.config import load_config
from upstreamer.validate import ValidationError


def test_example_config_loads_cleanly() -> None:
    example = Path(__file__).resolve().parent.parent / "examples" / "upstreamer.yaml"
    cfg = load_config(example)
    assert cfg.identity.github_user == "example"
    assert cfg.runner_id == "runner-a"
    assert cfg.write_back == "direct"
    assert cfg.effective_progress_url() == "git@github.com:example/upstreamer-log.git"
    assert cfg.agents[0].name == "opencode"


def test_config_rejects_non_noreply_email(tmp_path: Path) -> None:
    example = Path(__file__).resolve().parent.parent / "examples" / "upstreamer.yaml"
    data = yaml.safe_load(example.read_text(encoding="utf-8"))
    data["identity"]["commit_email"] = "user@" + "example.org"
    cfg_file = tmp_path / "cfg.yaml"
    cfg_file.write_text(yaml.safe_dump(data), encoding="utf-8")

    with pytest.raises(ValidationError, match="noreply"):
        load_config(cfg_file)


def test_config_rejects_unpinned_agent_image(tmp_path: Path) -> None:
    example = Path(__file__).resolve().parent.parent / "examples" / "upstreamer.yaml"
    data = yaml.safe_load(example.read_text(encoding="utf-8"))
    data["agents"][0]["image"] = "ghcr.io/example/agent:latest"
    cfg_file = tmp_path / "cfg.yaml"
    cfg_file.write_text(yaml.safe_dump(data), encoding="utf-8")

    with pytest.raises(ValidationError, match="sha256"):
        load_config(cfg_file)


def test_config_rejects_tmp_scratch(tmp_path: Path) -> None:
    example = Path(__file__).resolve().parent.parent / "examples" / "upstreamer.yaml"
    data = yaml.safe_load(example.read_text(encoding="utf-8"))
    data["sandbox"]["scratch"] = "/tmp"
    cfg_file = tmp_path / "cfg.yaml"
    cfg_file.write_text(yaml.safe_dump(data), encoding="utf-8")

    with pytest.raises(ValidationError, match="/tmp"):
        load_config(cfg_file)
