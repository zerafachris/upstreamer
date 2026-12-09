from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from upstreamer.scan import ScanBlockedError, Scanner, load_deny_list, scrub_summary


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "core.hooksPath=/dev/null", "-C", str(cwd), *args],
        check=True,
        capture_output=True,
        text=True,
    )


def test_scanner_blocks_secrets_emails_ips_domains_paths() -> None:
    scanner = Scanner(
        allowed_emails=("12345+example@users.noreply.github.com",),
        excluded_email_domains=("corp-internal.example",),
    )

    assert scanner.scan_text("12345+example@users.noreply.github.com") == []

    bad_samples = [
        "ghp_" + "Z" * 36,
        "Bearer " + "x" * 32,
        "alice@" + "personal.example",
        "dev@" + "corp-internal.example",
        "10." + "1.2.3",
        "100." + "64.0.1",
        "127." + "0.0.1",
        "::" + "1",
        "fd00:" + "1::1",
        "fe80:" + ":1",
        "host." + "internal",
        "/home/" + "alice/file",
        "/srv/" + "app/data",
    ]
    for sample in bad_samples:
        hits = scanner.scan_text(sample, artifact="sample")
        assert hits, f"expected leak hit for {sample!r}"


def test_scanner_redacts_private_deny_list(tmp_path: Path) -> None:
    term = "top-secret-codename"
    deny_file = tmp_path / "deny.txt"
    deny_file.write_text(f"# local only\n{term}\n", encoding="utf-8")

    scanner = Scanner(deny_terms=load_deny_list(deny_file))
    with pytest.raises(ScanBlockedError) as exc_info:
        scanner.assert_clean_text(f"leaked {term} in PR body", artifact="pr-body")

    msg = str(exc_info.value)
    assert "private rule 1 matched" in msg
    assert term not in msg


def test_scanner_checks_git_staged_and_commit_headers(tmp_path: Path) -> None:
    _git(tmp_path, "init", "-b", "main")
    _git(tmp_path, "config", "user.name", "Example")
    noreply = "12345+example@users.noreply.github.com"
    _git(tmp_path, "config", "user.email", noreply)

    clean_file = tmp_path / "hello.txt"
    clean_file.write_text("hello world\n", encoding="utf-8")
    _git(tmp_path, "add", "hello.txt")

    scanner = Scanner(allowed_emails=(noreply,))
    scanner.assert_clean_staged(tmp_path, commit_message="feat: add hello", author_email=noreply)
    _git(tmp_path, "commit", "-m", "feat: add hello")
    scanner.assert_clean_git_commit(tmp_path, ref="HEAD")

    # Bad author email in commit headers must be caught.
    bad_email = "private@" + "mail.example"
    _git(tmp_path, "config", "user.email", bad_email)
    clean_file.write_text("hello world 2\n", encoding="utf-8")
    _git(tmp_path, "add", "hello.txt")
    _git(tmp_path, "commit", "-m", "chore: second")
    with pytest.raises(ScanBlockedError, match="non-noreply email"):
        scanner.assert_clean_git_commit(tmp_path, ref="HEAD")


def test_scrub_summary_strips_sensitive_tokens_paths_and_ips() -> None:
    raw = (
        "Failed on /home/" + "bob/work with 10." + "0.0.5 and "
        "user@" + "mail.example token ghp_" + "A" * 36
    )
    scrubbed = scrub_summary(raw)
    assert "[redacted-path]" in scrubbed
    assert "[redacted-ip]" in scrubbed
    assert "[redacted-email]" in scrubbed
    assert "[redacted-secret]" in scrubbed
    assert "ghp_" not in scrubbed
