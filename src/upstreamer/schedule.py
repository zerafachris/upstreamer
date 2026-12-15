"""Render and optionally install systemd user units and a crontab line for scheduled runs."""

from __future__ import annotations

import os
import re
import shlex
from pathlib import Path

from upstreamer.validate import ValidationError, is_forbidden_scratch_path

EVERY_RE = re.compile(r"^([1-9]\d*)([hm])$")
DEFAULT_EVERY = "6h"
SERVICE_NAME = "upstreamer.service"
TIMER_NAME = "upstreamer.timer"


def parse_every(value: str) -> tuple[int, str]:
    """Parse `<int><h|m>` durations (e.g. `6h`, `90m`); reject anything else."""
    if not isinstance(value, str):
        raise ValidationError(f"invalid --every value: {value!r}")
    match = EVERY_RE.fullmatch(value.strip())
    if match is None:
        raise ValidationError(
            f"invalid --every value (expected <int><h|m>, e.g. 6h or 90m): {value!r}"
        )
    return int(match.group(1)), match.group(2)


def _run_command(*, python_exe: Path, config_path: Path) -> str:
    return (
        f"{shlex.quote(str(python_exe))} -m upstreamer run "
        f"--config {shlex.quote(str(config_path))} --mode cron"
    )


def render_units(*, python_exe: Path, config_path: Path, every: str) -> tuple[str, str]:
    """Return the `upstreamer.service` and `upstreamer.timer` unit contents."""
    value, unit = parse_every(every)
    service = (
        "[Unit]\n"
        "Description=upstreamer cron contribution pass\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        f"ExecStart={_run_command(python_exe=python_exe, config_path=config_path)}\n"
    )
    timer = (
        "[Unit]\n"
        f"Description=Run upstreamer every {value}{unit}\n"
        "\n"
        "[Timer]\n"
        f"OnUnitActiveSec={value}{unit}\n"
        "Persistent=true\n"
        f"Unit={SERVICE_NAME}\n"
        "\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )
    return service, timer


def render_crontab(*, python_exe: Path, config_path: Path, every: str) -> str:
    """Return one crontab line that runs upstreamer on the given interval."""
    value, unit = parse_every(every)
    schedule = f"*/{value} * * * *" if unit == "m" else f"0 */{value} * * *"
    return f"{schedule} {_run_command(python_exe=python_exe, config_path=config_path)}"


def default_unit_dir() -> Path:
    """Return `$XDG_CONFIG_HOME/systemd/user` (default `~/.config/systemd/user`)."""
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) if xdg else Path.home() / ".config"
    return base / "systemd" / "user"


def install_units(unit_dir: Path, service: str, timer: str) -> list[Path]:
    """Write both unit files (mode 0644); refuse directories under /tmp or /var/tmp."""
    if is_forbidden_scratch_path(unit_dir):
        raise ValidationError(
            f"refusing to install systemd units under /tmp or /var/tmp: {unit_dir}"
        )
    unit_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for name, content in ((SERVICE_NAME, service), (TIMER_NAME, timer)):
        path = unit_dir / name
        path.write_text(content, encoding="utf-8")
        os.chmod(path, 0o644)
        written.append(path)
    return written
