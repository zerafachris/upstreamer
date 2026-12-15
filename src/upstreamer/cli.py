"""Command-line interface for upstreamer (`run`, `readme`, `status`, `doctor`, `init`)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from upstreamer import __version__
from upstreamer.config import ControlConfig, load_config
from upstreamer.discover import discover_and_enqueue
from upstreamer.github import GitHubClient, GitHubError
from upstreamer.progress import ProgressRepo
from upstreamer.queue import CronRunner
from upstreamer.readme import (
    END_MARKER,
    START_MARKER,
    load_recent_runs,
    render_showcase,
    update_readme_text,
)
from upstreamer.sandbox import SandboxError, SandboxRunner, check_preflight
from upstreamer.scan import Scanner, scrub_summary
from upstreamer.schedule import (
    DEFAULT_EVERY,
    default_unit_dir,
    install_units,
    render_crontab,
    render_units,
)
from upstreamer.validate import ValidationError, validate_progress_repo

PROGRESS_TOKEN_ENV_VAR = "UPSTREAMER_PROGRESS_TOKEN"  # noqa: S105


def _default_progress_dir(cfg: ControlConfig) -> Path:
    return cfg.sandbox.scratch.parent / "progress"


def _build_scanner(cfg: ControlConfig) -> Scanner:
    return Scanner.from_config(cfg)


def cmd_doctor(
    cfg: ControlConfig,
    *,
    progress_dir: Path,
    github: GitHubClient | None = None,
    sandbox: SandboxRunner | None = None,
) -> int:
    """Validate configuration, sandbox, token scopes, deploy key, and progress repo hygiene."""
    errors: list[str] = []
    warnings: list[str] = []
    checks: list[str] = []

    checks.append(f"config: ok (write_back={cfg.write_back}, runner_id={cfg.runner_id})")

    # 1. Podman check
    sb = sandbox or SandboxRunner(cfg.sandbox)
    try:
        ver = sb.check_podman()
        checks.append(f"podman: ok ({ver})")
    except SandboxError as exc:
        errors.append(f"podman: {exc}")

    # 2. Agent config dirs
    for agent in cfg.agents:
        if not agent.config_dir.exists():
            warnings.append(f"agent {agent.name}: config_dir missing ({agent.config_dir})")
        else:
            checks.append(f"agent {agent.name}: image digest + config_dir ok")

    # 3. Direct-mode SSH deploy key + SSH URL + known_hosts check
    if cfg.write_back == "direct":
        progress_url = cfg.effective_progress_url()
        if progress_url.startswith(("http://", "https://")):
            errors.append("direct write_back requires an SSH progress_repo_url (not http/https)")
        if cfg.ssh_key_file is not None:
            if cfg.ssh_key_file.is_file():
                checks.append("direct write_back: SSH deploy key file present")
            else:
                errors.append(f"direct write_back: ssh_key_file missing ({cfg.ssh_key_file})")
        elif progress_url.startswith("git@") or progress_url.lower().startswith("ssh://"):
            errors.append(
                "direct write_back: ssh_key_file must be configured for SSH progress_repo_url"
            )
        if cfg.known_hosts_file is not None:
            if cfg.known_hosts_file.is_file():
                checks.append("direct write_back: pinned known_hosts_file present")
            else:
                errors.append(
                    f"direct write_back: known_hosts_file missing ({cfg.known_hosts_file})"
                )
        else:
            warnings.append(
                "direct write_back: known_hosts_file not set "
                "(using StrictHostKeyChecking=accept-new)"
            )

    # 4. Token scope check via gh api -i user
    scanner = _build_scanner(cfg)
    if cfg.write_back == "pr" and github is None and os.environ.get(PROGRESS_TOKEN_ENV_VAR):
        token_checks: list[tuple[str, GitHubClient, str]] = [
            ("github oss token", GitHubClient(scanner=scanner, gh_bin=cfg.gh_bin), "direct"),
            (
                f"progress token ({PROGRESS_TOKEN_ENV_VAR})",
                GitHubClient(
                    scanner=scanner, gh_bin=cfg.gh_bin, token_env_var=PROGRESS_TOKEN_ENV_VAR
                ),
                "pr",
            ),
        ]
    else:
        token_checks = [
            (
                "github token",
                github or GitHubClient(scanner=scanner, gh_bin=cfg.gh_bin),
                cfg.write_back,
            )
        ]

    for label, client, mode_for_check in token_checks:
        try:
            report = client.check_token_scopes(
                write_back=mode_for_check,
                progress_repo=cfg.progress_repo,
            )
            if report.ok:
                scopes_desc = ", ".join(report.scopes) if report.scopes else "fine-grained/app"
                checks.append(f"{label}: ok (scopes={scopes_desc})")
            for w in report.warnings:
                warnings.append(f"{label}: {w}")
            for e in report.errors:
                errors.append(f"{label}: {e}")
        except GitHubError as exc:
            errors.append(f"{label} check failed: {scanner.scrub(str(exc), max_chars=250)}")

    # 5. Pre-flight check readout
    try:
        pf = check_preflight(cfg.sandbox.preflight)
        if pf.ok:
            checks.append(
                f"preflight: ok (load1={pf.load1:.2f}, mem_available={pf.mem_available_mib} MiB)"
            )
        else:
            warnings.append(f"preflight: would skip right now ({pf.reason})")
    except SandboxError as exc:
        warnings.append(f"preflight: {exc}")

    # 6. Progress repo validation (flags upstreamer.yaml, .github/, symlinks, schema errors)
    if progress_dir.exists():
        violations = validate_progress_repo(progress_dir)
        if (progress_dir / "upstreamer.yaml").exists():
            errors.append("progress repo contains ignored untrusted upstreamer.yaml")
        for v in violations:
            errors.append(f"progress repo: {v}")
        if not violations:
            checks.append("progress repo: allowlist and schemas ok")
        # In pr mode warn if runner_id changed between runs
        if cfg.write_back == "pr":
            lock_path = progress_dir / "state" / "lock.json"
            if lock_path.is_file():
                try:
                    lock_doc = json.loads(lock_path.read_text(encoding="utf-8"))
                    prev = lock_doc.get("runner_id")
                    if prev and prev != cfg.runner_id:
                        warnings.append(
                            f"pr write_back expects single runner, but state/lock.json has "
                            f"runner_id={prev!r} (config={cfg.runner_id!r})"
                        )
                except (OSError, json.JSONDecodeError):
                    pass
    else:
        warnings.append(f"progress repo not yet cloned at {progress_dir}")

    for line in checks:
        print(f"OK   {line}")
    for line in warnings:
        print(f"WARN {line}")
    for line in errors:
        print(f"FAIL {line}", file=sys.stderr)

    return 1 if errors else 0


def cmd_init(cfg: ControlConfig, *, progress_dir: Path) -> int:
    """Initialize a clean, schema-valid local progress repository skeleton."""
    state_dir = progress_dir / "state"
    state_dir.mkdir(parents=True, exist_ok=True)
    defaults: dict[str, Any] = {
        "prs.json": [],
        "queue.json": [],
        "excluded.json": [],
        "usage.json": {"agents": {}},
        "lock.json": {},
    }
    for filename, payload in defaults.items():
        target = state_dir / filename
        if not target.exists():
            target.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    readme = progress_dir / "README.md"
    if not readme.exists():
        readme.write_text(
            f"# {cfg.progress_repo}\n\n"
            f"Automated OSS contribution log.\n\n"
            f"{START_MARKER}\n{END_MARKER}\n",
            encoding="utf-8",
        )
    violations = validate_progress_repo(progress_dir)
    if violations:
        for v in violations:
            print(f"FAIL {v}", file=sys.stderr)
        return 1
    print(f"Initialized progress repo structure at {progress_dir}")
    return 0


def cmd_readme(cfg: ControlConfig, *, progress_dir: Path, write: bool) -> int:
    """Render or update the generated README section from validated progress-repo state."""
    scanner = _build_scanner(cfg)
    progress = ProgressRepo(cfg, checkout_dir=progress_dir, scanner=scanner)
    progress.assert_valid()
    prs = progress.read_state("state/prs.json", [])
    queue = progress.read_state("state/queue.json", [])
    runs = load_recent_runs(progress_dir, limit=10)
    showcase = render_showcase(prs, queue, runs)
    if write:
        readme_path = progress_dir / "README.md"
        existing = readme_path.read_text(encoding="utf-8") if readme_path.exists() else ""
        updated = update_readme_text(existing, showcase)
        progress.write_markdown("README.md", updated)
        print(f"Updated {readme_path}")
    else:
        print(showcase, end="")
    return 0


def cmd_status(cfg: ControlConfig, *, progress_dir: Path) -> int:
    """Print concise summary of current progress-repo state."""
    scanner = _build_scanner(cfg)
    progress = ProgressRepo(cfg, checkout_dir=progress_dir, scanner=scanner)
    progress.assert_valid()
    prs = progress.read_state("state/prs.json", [])
    queue = progress.read_state("state/queue.json", [])
    excluded = progress.read_state("state/excluded.json", [])
    lock = progress.read_state("state/lock.json", {})
    runs = load_recent_runs(progress_dir, limit=1)

    merged = sum(1 for p in prs if p.get("state") == "MERGED")
    opened = sum(1 for p in prs if p.get("state") == "OPEN")
    closed = sum(1 for p in prs if p.get("state") == "CLOSED")
    pending = sum(1 for q in queue if q.get("status") == "pending")

    print(f"Progress repo: {cfg.progress_repo} ({progress_dir})")
    print(f"PRs: {len(prs)} total ({merged} merged, {opened} open, {closed} closed)")
    print(f"Queue: {pending} pending ({len(queue)} total)")
    print(f"Excluded repos: {len(excluded)}")
    if lock:
        print(f"Lock: held by {lock.get('run_id')} (runner={lock.get('runner_id')})")
    else:
        print("Lock: free")
    if runs:
        r = runs[0]
        print(f"Last run: {r.date} {r.run_id} ({r.mode}, agent={r.agent}, outcome={r.outcome})")
    return 0


def cmd_run(
    cfg: ControlConfig,
    *,
    progress_dir: Path,
    mode: str,
    dry_run: bool,
    github: GitHubClient | None = None,
    progress_github: GitHubClient | None = None,
    sandbox: SandboxRunner | None = None,
) -> int:
    if mode != "cron":
        print("Night mode is not enabled in v0.1.0; use --mode cron.", file=sys.stderr)
        return 2
    scanner = _build_scanner(cfg)
    gh_oss = github or GitHubClient(scanner=scanner, gh_bin=cfg.gh_bin)
    if cfg.write_back == "pr":
        if progress_github is not None:
            gh_prog = progress_github
            checks = [(gh_oss, "direct"), (gh_prog, "pr")]
        elif os.environ.get(PROGRESS_TOKEN_ENV_VAR):
            gh_prog = GitHubClient(
                scanner=scanner, gh_bin=cfg.gh_bin, token_env_var=PROGRESS_TOKEN_ENV_VAR
            )
            checks = [(gh_oss, "direct"), (gh_prog, "pr")]
        else:
            gh_prog = gh_oss
            checks = [(gh_oss, "pr")]
    else:
        gh_prog = gh_oss
        checks = [(gh_oss, "direct")]

    for client, check_mode in checks:
        report = client.check_token_scopes(
            write_back=check_mode,
            progress_repo=cfg.progress_repo,
        )
        if not report.ok:
            for err in report.errors:
                print(f"FAIL token scope ({check_mode}): {err}", file=sys.stderr)
            return 1

    sb = sandbox or SandboxRunner(cfg.sandbox)
    progress = ProgressRepo(cfg, checkout_dir=progress_dir, scanner=scanner, github=gh_prog)
    runner = CronRunner(
        cfg,
        progress=progress,
        github=gh_oss,
        sandbox=sb,
        scanner=scanner,
    )
    outcome = runner.run(dry_run=dry_run)
    print(
        f"run={outcome.run_id} status={outcome.status} agent={outcome.agent_used} "
        f"prs_opened={outcome.prs_opened} followups={outcome.followups_done}"
    )
    return 0


def cmd_schedule(
    *,
    config_path: Path,
    every: str = DEFAULT_EVERY,
    install: bool = False,
    unit_dir: Path | None = None,
) -> int:
    """Print (or install) the systemd user units and crontab line for cron runs."""
    resolved_config = config_path.resolve()
    python_exe = Path(sys.executable).resolve()
    service, timer = render_units(python_exe=python_exe, config_path=resolved_config, every=every)
    crontab = render_crontab(python_exe=python_exe, config_path=resolved_config, every=every)
    if install:
        target_dir = unit_dir if unit_dir is not None else default_unit_dir()
        written = install_units(target_dir, service, timer)
        for path in written:
            print(f"wrote {path}")
        print("systemctl --user daemon-reload")
        print("systemctl --user enable --now upstreamer.timer")
        return 0
    print("# --- systemd user unit: upstreamer.service ---")
    print(service, end="")
    print("# --- systemd user unit: upstreamer.timer ---")
    print(timer, end="")
    print("# --- crontab line ---")
    print(crontab)
    return 0


def cmd_discover(
    cfg: ControlConfig,
    *,
    progress_dir: Path,
    dry_run: bool = False,
    github: GitHubClient | None = None,
    now: datetime | None = None,
) -> int:
    """Enqueue tier-weighted contribute candidates into state/queue.json."""
    if not cfg.tiers:
        print("No tiers configured; add a tiers: block to the control config to enable discovery.")
        return 0
    scanner = _build_scanner(cfg)
    progress = ProgressRepo(cfg, checkout_dir=progress_dir, scanner=scanner)
    progress.assert_valid()
    prs = progress.read_state("state/prs.json", [])
    queue = progress.read_state("state/queue.json", [])
    excluded = progress.read_state("state/excluded.json", [])
    gh = github or GitHubClient(scanner=scanner, gh_bin=cfg.gh_bin)
    now_dt = (now or datetime.now(UTC)).astimezone(UTC)
    added = discover_and_enqueue(
        gh,
        cfg,
        prs,
        queue,
        excluded,
        now=now_dt,
        dry_run=dry_run,
        scanner=scanner,
    )
    for item in added:
        print(f"{item['repo']}#{item['issue']} score={item['score']} {item['title']}")
    if dry_run:
        print(f"dry-run: {len(added)} candidate(s); state/queue.json not written")
        return 0
    if not added:
        print("No new candidates.")
        return 0
    progress.write_state("state/queue.json", queue)
    progress.commit_and_write_back(
        f"chore(discover): enqueue {len(added)} candidate(s)",
        run_id=f"discover-{now_dt.strftime('%Y%m%d-%H%M%S')}",
    )
    print(f"Enqueued {len(added)} candidate(s).")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="upstreamer",
        description="OSS contribution runner with containerized AI agents and a git progress repo.",
    )
    parser.add_argument("--version", action="version", version=f"upstreamer {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    for name, help_text in (
        ("run", "Run a contribution pass"),
        ("readme", "Render or update the progress repo README showcase"),
        ("status", "Show progress repo status summary"),
        ("doctor", "Verify config, sandbox, token scopes, and progress repo hygiene"),
        ("init", "Initialize a valid local progress repo skeleton"),
        ("schedule", "Print or install a host timer for scheduled cron runs"),
        ("discover", "Enqueue tier-weighted contribute candidates"),
    ):
        sp = sub.add_parser(name, help=help_text)
        sp.add_argument("--config", required=True, type=Path, help="Path to local control config")
        sp.add_argument(
            "--progress-dir",
            type=Path,
            default=None,
            help="Local checkout path for the progress repository",
        )
        if name == "run":
            sp.add_argument("--mode", default="cron", choices=["cron", "night"])
            sp.add_argument(
                "--dry-run",
                action="store_true",
                help="Run everything except pushing to forks, opening PRs, or commenting",
            )
        elif name == "readme":
            sp.add_argument("--write", action="store_true", help="Write updated README.md in place")
        elif name == "schedule":
            sp.add_argument(
                "--every",
                default=DEFAULT_EVERY,
                help="Run interval as <int><h|m> (default 6h)",
            )
            sp.add_argument(
                "--install",
                action="store_true",
                help="Write systemd user units under $XDG_CONFIG_HOME/systemd/user",
            )
        elif name == "discover":
            sp.add_argument(
                "--dry-run",
                action="store_true",
                help="Print candidates and scores without writing state/queue.json",
            )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        cfg = load_config(args.config)
    except (OSError, ValidationError) as exc:
        print(f"Configuration error: {scrub_summary(str(exc), max_chars=400)}", file=sys.stderr)
        return 2

    progress_dir = args.progress_dir or _default_progress_dir(cfg)
    scanner: Scanner | None = None
    try:
        if args.command == "schedule":
            return cmd_schedule(
                config_path=args.config,
                every=args.every,
                install=args.install,
            )
        scanner = _build_scanner(cfg)
        if args.command == "doctor":
            return cmd_doctor(cfg, progress_dir=progress_dir)
        if args.command == "init":
            return cmd_init(cfg, progress_dir=progress_dir)
        if args.command == "readme":
            return cmd_readme(cfg, progress_dir=progress_dir, write=args.write)
        if args.command == "status":
            return cmd_status(cfg, progress_dir=progress_dir)
        if args.command == "run":
            return cmd_run(cfg, progress_dir=progress_dir, mode=args.mode, dry_run=args.dry_run)
        if args.command == "discover":
            return cmd_discover(cfg, progress_dir=progress_dir, dry_run=args.dry_run)
    except Exception as exc:
        message = (
            scanner.scrub(str(exc), max_chars=400)
            if scanner is not None
            else scrub_summary(str(exc), max_chars=400)
        )
        print(f"Error: {message}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
