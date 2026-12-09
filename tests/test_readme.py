"""Unit tests for README showcase rendering and Markdown/HTML escaping."""

from __future__ import annotations

from pathlib import Path

from upstreamer.readme import (
    END_MARKER,
    START_MARKER,
    RunSummary,
    escape_md,
    load_recent_runs,
    render_showcase,
    update_readme_text,
)


def test_escape_md_neutralizes_html_links_images_tables_backticks_newlines() -> None:
    payload = "Fix <script>alert(1)</script> [link](https://evil.example) ![img](x) | `code`\nnext"
    escaped = escape_md(payload)
    assert "<script>" not in escaped
    assert "&lt;script&gt;" in escaped
    assert r"\[link\]" in escaped
    assert r"\!\[img\]" in escaped
    assert r"\|" in escaped
    assert r"\`code\`" in escaped
    assert "\n" not in escaped


def test_render_showcase_merges_first_and_closed_counted_not_listed() -> None:
    prs = [
        {
            "repo": "acme/alpha",
            "number": 10,
            "title": "Fix <tag> | [inject](https://bad.example)",
            "state": "MERGED",
            "opened": "2026-12-01",
            "merged": "2026-12-02",
        },
        {
            "repo": "acme/alpha",
            "number": 11,
            "title": "Should not appear in tables",
            "state": "CLOSED",
            "opened": "2026-12-03",
            "closed": "2026-12-04",
        },
        {
            "repo": "beta/tool",
            "number": 5,
            "title": "Add test coverage",
            "state": "OPEN",
            "opened": "2026-12-08",
            "review_status": "CHANGES_REQUESTED",
            "ci_status": "PASS",
        },
        {
            "repo": "../bad-slug",
            "number": 99,
            "title": "Malicious slug",
            "state": "MERGED",
            "opened": "2026-12-09",
            "merged": "2026-12-09",
        },
    ]
    queue = [
        {
            "id": "t1",
            "kind": "contribute",
            "repo": "gamma/lib",
            "title": "Improve CLI help",
            "score": 85,
            "status": "pending",
        }
    ]
    runs = [
        RunSummary(
            date="2026-12-09",
            run_id="cron-1",
            mode="cron",
            agent="opencode",
            outcome="completed",
        )
    ]

    rendered = render_showcase(prs, queue, runs)
    assert START_MARKER in rendered
    assert END_MARKER in rendered
    # Invalid repo slug skipped -> only 3 valid PRs across 2 projects
    assert "**3** PRs opened across **2** projects" in rendered
    assert "**1** merged (**33.3%**)" in rendered
    assert "**1** open | **1** closed" in rendered
    # Merges appear before Open pull requests
    assert rendered.index("### Latest merges") < rendered.index("### Open pull requests")
    # Closed PR title is NOT listed individually
    assert "Should not appear in tables" not in rendered
    # Escaped title in table
    assert "&lt;tag&gt;" in rendered
    assert r"\[inject\]" in rendered
    assert "../bad-slug" not in rendered
    # Per-project counts
    assert "| [`acme/alpha`](https://github.com/acme/alpha) | 2 | 1 | 1 | 0 |" in rendered


def test_update_readme_preserves_hand_written_content() -> None:
    existing = (
        "# My Log\n\nHand-written intro.\n\n"
        f"{START_MARKER}\nold stuff\n{END_MARKER}\n\nFooter note.\n"
    )
    updated = update_readme_text(existing, f"{START_MARKER}\nnew stuff\n{END_MARKER}\n")
    assert "Hand-written intro." in updated
    assert "new stuff" in updated
    assert "old stuff" not in updated
    assert "Footer note." in updated


def test_load_recent_runs_reads_headers(tmp_path: Path) -> None:
    run_file = tmp_path / "runs" / "2026-12-09" / "cron-120000.md"
    run_file.parent.mkdir(parents=True)
    run_file.write_text(
        "# Run `cron-120000`\n\n"
        "- **Mode:** cron\n"
        "- **Agent:** opencode\n"
        "- **Outcome:** completed\n",
        encoding="utf-8",
    )
    runs = load_recent_runs(tmp_path, limit=10)
    assert len(runs) == 1
    assert runs[0].date == "2026-12-09"
    assert runs[0].agent == "opencode"
    assert runs[0].outcome == "completed"
