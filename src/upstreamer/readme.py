"""Generated README showcase renderer with strict Markdown and HTML escaping."""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from upstreamer.validate import (
    MAX_RUN_REPORT_BYTES,
    ValidationError,
    validate_repo_slug,
)

START_MARKER = "<!-- upstreamer:start -->"
END_MARKER = "<!-- upstreamer:end -->"

_META_LINE_RE = re.compile(r"^-\s*\*\*([A-Za-z0-9 _-]+):\*\*\s*(.+)$")


@dataclass(frozen=True)
class RunSummary:
    date: str
    run_id: str
    mode: str
    agent: str
    outcome: str


def escape_md(value: object) -> str:
    """Escape third-party text so it cannot inject Markdown links, images, tables, or HTML.

    Escapes `<`, `>`, `[`, `]`, `!`, `|`, backticks, breaks `://` and `www.` autolinks,
    and collapses newlines.
    """
    text = str(value if value is not None else "")
    text = text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    text = text.replace("&", "&amp;")
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    text = text.replace("://", "&#58;//")
    text = re.sub(r"(?i)\bwww\.", "www&#46;", text)
    for ch in ("\\", "[", "]", "!", "|", "`"):
        text = text.replace(ch, f"\\{ch}")
    return re.sub(r"\s+", " ", text).strip()


def _safe_repo_link(repo: str) -> str:
    owner, name = validate_repo_slug(repo)
    slug = f"{owner}/{name}"
    return f"[`{slug}`](https://github.com/{slug})"


def _safe_pr_link(repo: str, number: int) -> str:
    owner, name = validate_repo_slug(repo)
    if isinstance(number, bool) or not isinstance(number, int) or number < 1:
        raise ValidationError(f"invalid PR number: {number!r}")
    return f"[#{number}](https://github.com/{owner}/{name}/pull/{number})"


def load_recent_runs(progress_dir: Path, *, limit: int = 10) -> list[RunSummary]:
    """Read metadata headers from the latest run reports under `runs/<YYYY-MM-DD>/<run-id>.md`."""
    runs_root = progress_dir / "runs"
    if not runs_root.is_dir():
        return []
    files = sorted(runs_root.glob("*/*.md"), reverse=True)
    summaries: list[RunSummary] = []
    for path in files[:limit]:
        if path.is_symlink() or not path.is_file():
            continue
        if path.stat().st_size > MAX_RUN_REPORT_BYTES:
            continue
        date_str = path.parent.name
        run_id = path.stem
        meta: dict[str, str] = {}
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines()[:25]:
            m = _META_LINE_RE.match(line.strip())
            if m:
                meta[m.group(1).strip().lower()] = m.group(2).strip()
        summaries.append(
            RunSummary(
                date=date_str,
                run_id=run_id,
                mode=meta.get("mode", "cron"),
                agent=meta.get("agent", "none"),
                outcome=meta.get("outcome", "completed"),
            )
        )
    return summaries


def render_showcase(
    prs: list[dict[str, Any]],
    queue: list[dict[str, Any]],
    runs: list[RunSummary],
) -> str:
    """Render the generated README block from validated state."""
    valid_prs: list[dict[str, Any]] = []
    for pr in prs:
        try:
            validate_repo_slug(str(pr.get("repo", "")))
        except ValidationError:
            continue
        valid_prs.append(pr)

    total = len(valid_prs)
    merged_prs = [p for p in valid_prs if p.get("state") == "MERGED"]
    open_prs = [p for p in valid_prs if p.get("state") == "OPEN"]
    closed_prs = [p for p in valid_prs if p.get("state") == "CLOSED"]
    projects = {p["repo"] for p in valid_prs}
    merge_rate = (len(merged_prs) / total * 100.0) if total else 0.0

    raw_status = runs[0].outcome if runs else "no runs yet"
    last_status = escape_md(raw_status).replace("\\`", "").replace("`", "")
    lines: list[str] = [
        START_MARKER,
        "",
        f"**Last run:** `{last_status}`",
        "",
        (
            f"**{total}** PRs opened across **{len(projects)}** projects | "
            f"**{len(merged_prs)}** merged (**{merge_rate:.1f}%**) | "
            f"**{len(open_prs)}** open | **{len(closed_prs)}** closed"
        ),
        "",
        "### Latest merges",
        "",
    ]

    if merged_prs:
        latest_merges = sorted(
            merged_prs,
            key=lambda p: (str(p.get("merged") or p.get("opened") or ""), int(p["number"])),
            reverse=True,
        )[:10]
        lines.extend(
            [
                "| Date | Project | PR | Title |",
                "| --- | --- | --- | --- |",
            ]
        )
        for pr in latest_merges:
            date = escape_md(str(pr.get("merged") or pr.get("opened") or "")[:10])
            repo_link = _safe_repo_link(pr["repo"])
            pr_link = _safe_pr_link(pr["repo"], int(pr["number"]))
            title = escape_md(pr.get("title", ""))
            lines.append(f"| {date} | {repo_link} | {pr_link} | {title} |")
    else:
        lines.append("_No merged pull requests yet._")

    lines.extend(["", "### Open pull requests", ""])
    if open_prs:
        sorted_open = sorted(
            open_prs,
            key=lambda p: (str(p.get("opened") or ""), int(p["number"])),
            reverse=True,
        )
        lines.extend(
            [
                "| Project | PR | Title | Review | CI |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for pr in sorted_open:
            repo_link = _safe_repo_link(pr["repo"])
            pr_link = _safe_pr_link(pr["repo"], int(pr["number"]))
            title = escape_md(pr.get("title", ""))
            review = escape_md(pr.get("review_status") or "PENDING")
            ci = escape_md(pr.get("ci_status") or "UNKNOWN")
            lines.append(f"| {repo_link} | {pr_link} | {title} | {review} | {ci} |")
    else:
        lines.append("_No open pull requests._")

    pending_queue = [
        item
        for item in queue
        if item.get("status") == "pending" and _is_valid_repo_safe(str(item.get("repo", "")))
    ]
    pending_queue.sort(key=lambda item: float(item.get("score") or 0), reverse=True)
    lines.extend(["", "### Next in queue", ""])
    if pending_queue:
        lines.extend(
            [
                "| Kind | Project | Task | Score |",
                "| --- | --- | --- | --- |",
            ]
        )
        for item in pending_queue[:10]:
            kind = escape_md(item.get("kind", "contribute"))
            repo_link = _safe_repo_link(item["repo"])
            title = escape_md(item.get("title", ""))
            score = f"{float(item.get('score') or 0):.0f}"
            lines.append(f"| {kind} | {repo_link} | {title} | {score} |")
    else:
        lines.append("_Queue is empty._")

    lines.extend(["", "### Projects", ""])
    if valid_prs:
        by_repo: dict[str, dict[str, int]] = defaultdict(
            lambda: {"opened": 0, "merged": 0, "closed": 0, "open": 0}
        )
        for pr in valid_prs:
            counts = by_repo[pr["repo"]]
            counts["opened"] += 1
            st = pr.get("state")
            if st == "MERGED":
                counts["merged"] += 1
            elif st == "OPEN":
                counts["open"] += 1
            elif st == "CLOSED":
                counts["closed"] += 1
        lines.extend(
            [
                "| Project | Opened | Merged | Closed | Open |",
                "| --- | ---: | ---: | ---: | ---: |",
            ]
        )
        ordered = sorted(
            by_repo.items(),
            key=lambda kv: (-kv[1]["merged"], -kv[1]["opened"], kv[0].lower()),
        )
        for repo, c in ordered:
            lines.append(
                f"| {_safe_repo_link(repo)} | {c['opened']} | {c['merged']} | "
                f"{c['closed']} | {c['open']} |"
            )
    else:
        lines.append("_No projects tracked yet._")

    lines.extend(["", "### Last 10 runs", ""])
    if runs:
        lines.extend(
            [
                "| Date | Mode | Agent | Outcome |",
                "| --- | --- | --- | --- |",
            ]
        )
        for run in runs[:10]:
            lines.append(
                f"| {escape_md(run.date)} | {escape_md(run.mode)} | "
                f"{escape_md(run.agent)} | {escape_md(run.outcome)} |"
            )
    else:
        lines.append("_No runs recorded yet._")

    lines.extend(["", END_MARKER])
    return "\n".join(lines) + "\n"


def _is_valid_repo_safe(repo: str) -> bool:
    try:
        validate_repo_slug(repo)
        return True
    except ValidationError:
        return False


def update_readme_text(existing: str, generated_block: str) -> str:
    """Replace the marked section in README.md while preserving hand-written content."""
    block = generated_block.strip("\n")
    start_idx = existing.find(START_MARKER)
    end_idx = existing.find(END_MARKER)
    if start_idx != -1 and end_idx != -1 and end_idx > start_idx:
        before = existing[:start_idx]
        after = existing[end_idx + len(END_MARKER) :]
        return f"{before}{block}{after}"
    if not existing.strip():
        return f"# upstreamer progress\n\n{block}\n"
    sep = "\n\n" if not existing.endswith("\n\n") else ""
    return f"{existing.rstrip()}\n\n{block}\n" if sep else f"{existing}{block}\n"
