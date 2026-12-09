"""Pytest configuration for upstreamer."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from upstreamer.validate import is_forbidden_scratch_path


@pytest.hookimpl(tryfirst=True)
def pytest_configure(config: pytest.Config) -> None:
    """Place pytest's default basetemp outside /tmp and /var/tmp.

    upstreamer intentionally rejects scratch roots under /tmp or /var/tmp.
    On Linux (including GitHub Actions runners), pytest's default tmp_path
    lives under /tmp, so tests passing tmp_path / "scratch" trip that guard
    unless basetemp is relocated outside forbidden temp prefixes.
    """
    if (
        config.option.basetemp is None
        and is_forbidden_scratch_path(Path(tempfile.gettempdir()))
        and not is_forbidden_scratch_path(config.rootpath)
    ):
        cache_dir = config.rootpath / ".pytest_cache"
        cache_dir.mkdir(parents=True, exist_ok=True)
        config.option.basetemp = str(cache_dir / "tmp")
