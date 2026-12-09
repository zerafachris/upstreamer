from __future__ import annotations

from pathlib import Path

from scripts.leak_check import load_deny_list, main, scan_text


def test_clean_text_passes() -> None:
    text = (
        "Author: 12345+example@users.noreply.github.com\n"
        "Docs: https://example.com/project\n"
        "Scratch: /var/lib/example/scratch\n"
    )
    assert scan_text(text) == []


def test_detects_secrets_and_keys() -> None:
    token = "ghp_" + "A" * 36
    assert any("github-pat" in hit for hit in scan_text(f"token={token}"))

    key_header = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
    assert any("private-key-header" in hit for hit in scan_text(key_header))


def test_detects_non_noreply_email() -> None:
    email = "user@" + "personal-mail.test"
    hits = scan_text(f"Contact {email}")
    assert any("email" in hit for hit in hits)
    assert scan_text(f"Contact {email}", allowed_emails={email}) == []


def test_detects_private_and_special_ips() -> None:
    rfc1918 = "10." + "20.30.40"
    cgnat = "100." + "64.1.5"
    loopback = "127." + "0.0.1"
    ula = "fd12:" + "3456:789a::1"
    link_local = "fe80:" + ":1"

    assert any("rfc1918" in h for h in scan_text(rfc1918))
    assert any("cgnat" in h for h in scan_text(cgnat))
    assert any("loopback" in h for h in scan_text(loopback))
    assert any("ipv6-ula" in h for h in scan_text(ula))
    assert any("ipv6-link-local" in h for h in scan_text(link_local))


def test_detects_internal_domains_and_host_paths() -> None:
    domain = "box." + "home.arpa"
    home_path = "/home/" + "alice/config"
    srv_path = "/srv/" + "data/repo"

    assert any("internal domain" in h for h in scan_text(domain))
    assert any("host home" in h for h in scan_text(home_path))
    assert any("host home" in h for h in scan_text(srv_path))


def test_private_deny_list_is_redacted(tmp_path: Path) -> None:
    secret_term = "super-secret-host-tag"
    deny_file = tmp_path / "deny.txt"
    deny_file.write_text(f"# comment\n{secret_term}\n", encoding="utf-8")

    terms = load_deny_list(deny_file)
    hits = scan_text(f"mentioning {secret_term} here", deny_terms=terms)
    assert hits == ["private rule 1 matched"]
    assert all(secret_term not in h for h in hits)


def test_repo_itself_is_clean() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    assert main([str(repo_root)]) == 0
