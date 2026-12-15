"""Tests for `upstreamer schedule` unit/crontab rendering and --install."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from upstreamer.cli import main
from upstreamer.schedule import (
    install_units,
    parse_every,
    render_crontab,
    render_units,
)
from upstreamer.validate import ValidationError

EXAMPLE_CONFIG = Path(__file__).resolve().parent.parent / "examples" / "upstreamer.yaml"


def test_parse_every_accepts_hours_and_minutes() -> None:
    assert parse_every("6h") == (6, "h")
    assert parse_every("90m") == (90, "m")


@pytest.mark.parametrize("bad", ["6", "0h", "6d", "-1h", "h", "", "6H", "1.5h"])
def test_parse_every_rejects_invalid_values(bad: str) -> None:
    with pytest.raises(ValidationError):
        parse_every(bad)


def test_render_units_and_crontab_use_absolute_paths(tmp_path: Path) -> None:
    python_exe = tmp_path / "bin" / "python3"
    config_path = tmp_path / "cfg" / "upstreamer.yaml"
    service, timer = render_units(python_exe=python_exe, config_path=config_path, every="6h")
    crontab = render_crontab(python_exe=python_exe, config_path=config_path, every="6h")
    assert python_exe.is_absolute()
    assert str(python_exe) in service
    assert str(config_path) in service
    assert "ExecStart=" in service
    assert "-m upstreamer run" in service
    assert "--mode cron" in service
    assert "OnUnitActiveSec=6h" in timer
    assert "Persistent=true" in timer
    assert "WantedBy=timers.target" in timer
    assert crontab.startswith("0 */6 * * * ")
    assert str(config_path) in crontab


def test_render_crontab_minute_interval() -> None:
    crontab = render_crontab(
        python_exe=Path("/usr/bin/python3"), config_path=Path("/etc/upstreamer.yaml"), every="90m"
    )
    assert crontab.startswith("*/90 * * * * ")


def test_schedule_stdout_units(capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(["schedule", "--config", str(EXAMPLE_CONFIG)])
    out = capsys.readouterr().out
    assert rc == 0
    assert str(Path(sys.executable).resolve()) in out
    assert str(EXAMPLE_CONFIG.resolve()) in out
    assert "upstreamer.service" in out
    assert "upstreamer.timer" in out
    assert "OnUnitActiveSec=6h" in out
    assert "0 */6 * * *" in out
    assert "<plist" not in out


def test_schedule_rejects_invalid_every(capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(["schedule", "--config", str(EXAMPLE_CONFIG), "--every", "soon"])
    captured = capsys.readouterr()
    assert rc != 0
    assert "invalid --every" in captured.err


def test_schedule_install_writes_units_and_never_runs_systemctl(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    xdg = tmp_path / "xdg"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg))

    def _boom(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("schedule must never invoke systemctl or any subprocess")

    monkeypatch.setattr(subprocess, "run", _boom)

    rc = main(["schedule", "--config", str(EXAMPLE_CONFIG), "--install"])
    out = capsys.readouterr().out
    assert rc == 0
    unit_dir = xdg / "systemd" / "user"
    service = unit_dir / "upstreamer.service"
    timer = unit_dir / "upstreamer.timer"
    assert service.is_file()
    assert timer.is_file()
    assert service.stat().st_mode & 0o777 == 0o644
    assert timer.stat().st_mode & 0o777 == 0o644
    assert "OnUnitActiveSec=6h" in timer.read_text(encoding="utf-8")
    assert "systemctl --user daemon-reload" in out
    assert "systemctl --user enable --now upstreamer.timer" in out


@pytest.mark.parametrize("bad_root", ["/tmp", "/var/tmp"])
def test_schedule_install_refuses_tmp_dirs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    bad_root: str,
) -> None:
    bad_xdg = f"{bad_root}/upstreamer-units-refused"
    monkeypatch.setenv("XDG_CONFIG_HOME", bad_xdg)
    rc = main(["schedule", "--config", str(EXAMPLE_CONFIG), "--install"])
    captured = capsys.readouterr()
    assert rc != 0
    assert "refusing to install systemd units" in captured.err
    assert not Path(bad_xdg).exists()


def test_install_units_rejects_tmp_target(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        install_units(Path("/var/tmp/upstreamer-units-refused"), "svc", "tmr")
