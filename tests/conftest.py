"""Pytest configuration for upstreamer."""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path

import pytest

from upstreamer.validate import is_forbidden_scratch_path

_CREATED_BASETEMP_PARENT: Path | None = None


def _overlaps(path: Path, other: Path) -> bool:
    p = path.resolve()
    o = other.resolve()
    return p == o or o in p.parents or p in o.parents


def _is_valid_basetemp_parent(path: Path, *, home: Path) -> bool:
    if not path.is_dir() or not os.access(path, os.W_OK | os.X_OK):
        return False
    return not is_forbidden_scratch_path(path) and not _overlaps(path, home)


@pytest.hookimpl(tryfirst=True)
def pytest_configure(config: pytest.Config) -> None:
    """Place pytest's default basetemp outside /tmp, /var/tmp, and $HOME.

    upstreamer intentionally rejects scratch roots under /tmp or /var/tmp and
    forbids scratch paths overlapping Path.home(). On Linux (including CI
    runners where the checkout lives under $HOME), pytest's default tmp_path
    lives under /tmp, so tests passing tmp_path / "scratch" trip those guards
    unless basetemp is relocated to a safe directory.
    """
    global _CREATED_BASETEMP_PARENT
    if config.option.basetemp is not None:
        return

    home = Path.home().resolve()
    default_tmp = Path(tempfile.gettempdir())
    if not is_forbidden_scratch_path(default_tmp) and not _overlaps(default_tmp, home):
        return

    candidates: list[Path] = []
    xdg_runtime = os.environ.get("XDG_RUNTIME_DIR")
    if xdg_runtime:
        candidates.append(Path(xdg_runtime))
    candidates.append(Path("/dev/shm"))
    cache_dir = config.rootpath / ".pytest_cache"
    if not is_forbidden_scratch_path(config.rootpath) and not _overlaps(config.rootpath, home):
        cache_dir.mkdir(parents=True, exist_ok=True)
        candidates.append(cache_dir)

    for candidate in candidates:
        if _is_valid_basetemp_parent(candidate, home=home):
            parent = Path(tempfile.mkdtemp(prefix="upstreamer-pytest-", dir=str(candidate)))
            _CREATED_BASETEMP_PARENT = parent
            config.option.basetemp = str(parent / "basetemp")
            return


def pytest_unconfigure(config: pytest.Config) -> None:
    """Clean up the temporary basetemp parent created for this pytest session."""
    global _CREATED_BASETEMP_PARENT
    if _CREATED_BASETEMP_PARENT is not None:
        shutil.rmtree(_CREATED_BASETEMP_PARENT, ignore_errors=True)
        _CREATED_BASETEMP_PARENT = None
