"""Task queue selection and cron-mode execution orchestrator."""

from __future__ import annotations

import importlib.resources
import logging
import os
import re
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from upstreamer.agents import AgentAdapter, AgentStatus, build_adapter
from upstreamer.config import ControlConfig
from upstreamer.github import (
    GitHubClient,
    WorkflowRefusedError,
    ensure_ai_disclosure,
    is_workflow_refusal,
)
from upstreamer.limits import (
    is_agent_available,
    record_agent_failure,
    record_agent_success,
    record_limit_hit,
)
from upstreamer.policy import (
    can_start_contribute,
    can_start_maintain,
    check_ai_policy,
    check_confidence,
)
from upstreamer.progress import LocalLock, ProgressRepo
from upstreamer.readme import load_recent_runs, render_showcase, update_readme_text
from upstreamer.sandbox import (
    NeedsNetworkBuildError,
    SandboxError,
    SandboxRunner,
    check_preflight,
    restore_tracked_paths,
)
from upstreamer.scan import ScanBlockedError, Scanner, scrub_summary
from upstreamer.validate import (
    fence_untrusted,
    validate_branch_name,
    validate_repo_slug,
    validate_slug_part,
)

CHECKPOINT_INTERVAL_SECONDS = 15 * 60
CONFIDENCE_RE = re.compile(r"Confidence\s*:\s*(\d{1,2})\s*/\s*10", re.I)
REPLY_RE = re.compile(r"^Reply\s*:\s*(.+)$", re.I | re.M)
logger = logging.getLogger(__name__)


@dataclass
class RunOutcome:
    run_id: str
    mode: str
    status: str
    agent_used: str
    prs_opened: int = 0
    followups_done: int = 0
    tasks_attempted: int = 0
    skipped_reason: str | None = None
    took_over_lock: bool = False
    events: list[str] | None = None


def load_prompt_template(name: str) -> str:
    pkg = importlib.resources.files("upstreamer.prompts")
    return (pkg / name).read_text(encoding="utf-8")


def parse_confidence(text: str) -> int | None:
    m = CONFIDENCE_RE.search(text or "")
    if not m:
        return None
    val = int(m.group(1))
    return val if 1 <= val <= 10 else None


def parse_reply_line(text: str) -> str:
    m = REPLY_RE.search(text or "")
    if m:
        return scrub_summary(m.group(1).strip(), max_chars=400)
    return "Updated branch to address review feedback and verified tests locally."


def select_tasks(
    queue: list[dict[str, Any]],
    prs: list[dict[str, Any]],
    excluded: list[dict[str, Any]],
    config: ControlConfig,
    *,
    max_new_prs: int,
    max_followups: int,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Select eligible tasks respecting configured mix, caps, cooldowns, and exclusions."""
    maintain_candidates: list[dict[str, Any]] = []
    contribute_candidates: list[dict[str, Any]] = []

    for item in queue:
        if item.get("status") != "pending":
            continue
        repo = str(item.get("repo", ""))
        kind = item.get("kind")
        if kind == "maintain":
            if can_start_maintain(repo, config, excluded).allowed:
                maintain_candidates.append(item)
        elif kind == "contribute":
            if can_start_contribute(repo, config, prs, excluded, now=now).allowed:
                contribute_candidates.append(item)

    maintain_candidates.sort(key=lambda t: float(t.get("score") or 0), reverse=True)
    contribute_candidates.sort(key=lambda t: float(t.get("score") or 0), reverse=True)

    selected_maintain = maintain_candidates[:max_followups]
    selected_contribute = contribute_candidates[:max_new_prs]

    # Interleave according to mix weight (maintain first when maintain >= contribute).
    ordered: list[dict[str, Any]] = []
    mi = 0
    ci = 0
    prefer_maintain = config.mix.maintain >= config.mix.contribute
    while mi < len(selected_maintain) or ci < len(selected_contribute):
        if prefer_maintain:
            if mi < len(selected_maintain):
                ordered.append(selected_maintain[mi])
                mi += 1
            if ci < len(selected_contribute):
                ordered.append(selected_contribute[ci])
                ci += 1
        else:
            if ci < len(selected_contribute):
                ordered.append(selected_contribute[ci])
                ci += 1
            if mi < len(selected_maintain):
                ordered.append(selected_maintain[mi])
                mi += 1
    return ordered


def _extract_ci_status(pr_view: dict[str, Any]) -> str:
    rollup = pr_view.get("statusCheckRollup") or []
    if not rollup:
        return "UNKNOWN"
    conclusions = [
        str(c.get("conclusion") or c.get("state") or "").upper()
        for c in rollup
        if isinstance(c, dict)
    ]
    if any(c in {"FAILURE", "TIMED_OUT", "ERROR", "ACTION_REQUIRED"} for c in conclusions):
        return "FAIL"
    if any(c in {"PENDING", "IN_PROGRESS", "QUEUED", ""} for c in conclusions):
        return "PENDING"
    if conclusions:
        return "PASS"
    return "UNKNOWN"


def refresh_prs_and_queue(
    github: GitHubClient,
    config: ControlConfig,
    prs: list[dict[str, Any]],
    queue: list[dict[str, Any]],
    *,
    now: datetime,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Refresh state/prs.json from GitHub and enqueue maintain tasks for actionable open PRs."""
    live = github.fetch_authored_prs(
        config.identity.github_user,
        exclude_orgs=config.exclusions.orgs,
    )
    existing_by_key = {(p["repo"], int(p["number"])): dict(p) for p in prs}
    for item in live:
        key = (item["repo"], int(item["number"]))
        merged = dict(existing_by_key.get(key, {}))
        merged.update(item)
        existing_by_key[key] = merged

    existing_maintain_keys = {
        (q["repo"], q.get("pr_number"))
        for q in queue
        if q.get("kind") == "maintain" and q.get("status") in {"pending", "in_progress"}
    }

    now_iso = now.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    for key, pr in list(existing_by_key.items()):
        if pr.get("state") != "OPEN":
            continue
        try:
            detail = github.fetch_pr_status(pr["repo"], int(pr["number"]))
        except Exception as exc:
            logger.warning(
                "skipping PR status refresh for %s#%s: %s", pr["repo"], pr["number"], exc
            )
            continue
        review = str(detail.get("reviewDecision") or "NONE").upper()
        if review not in {"APPROVED", "CHANGES_REQUESTED", "COMMENTED", "PENDING", "NONE"}:
            review = "PENDING"
        ci = _extract_ci_status(detail)
        pr["review_status"] = review
        pr["ci_status"] = ci
        if detail.get("headRefName"):
            pr["branch"] = str(detail["headRefName"])[:200]
        if detail.get("updatedAt"):
            pr["updated_at"] = str(detail["updatedAt"])[:40]
        existing_by_key[key] = pr

        needs_attention = review in {"CHANGES_REQUESTED", "COMMENTED"} or ci == "FAIL"
        if needs_attention and key not in existing_maintain_keys:
            owner, name = validate_repo_slug(pr["repo"])
            task_id = f"maintain-{owner}-{name}-pr{pr['number']}"
            task_id = re.sub(r"[^A-Za-z0-9_.-]", "-", task_id)[:120]
            queue.append(
                {
                    "id": task_id,
                    "kind": "maintain",
                    "repo": pr["repo"],
                    "title": f"Address feedback/CI on PR #{pr['number']}: {pr['title']}"[:500],
                    "score": 90,
                    "status": "pending",
                    "issue": pr.get("issue"),
                    "pr_number": int(pr["number"]),
                    "attempts": 0,
                    "updated_at": now_iso,
                }
            )
            existing_maintain_keys.add(key)

    updated_prs = sorted(
        existing_by_key.values(),
        key=lambda p: (str(p.get("opened") or ""), p["repo"], int(p["number"])),
        reverse=True,
    )
    return updated_prs, queue


class CronRunner:
    """Executes one bounded cron-mode contribution pass."""

    def __init__(
        self,
        config: ControlConfig,
        *,
        progress: ProgressRepo,
        github: GitHubClient,
        sandbox: SandboxRunner,
        scanner: Scanner,
        adapters: list[AgentAdapter] | None = None,
        now_fn: Callable[[], datetime] | None = None,
        preflight_readers: tuple[Callable[[], float], Callable[[], int]] | None = None,
        target_url_fn: Callable[[str], str] | None = None,
        fork_url_fn: Callable[[str], str] | None = None,
    ) -> None:
        self._cfg = config
        self._progress = progress
        self._github = github
        self._sandbox = sandbox
        self._scanner = scanner
        self._adapters = (
            adapters
            if adapters is not None
            else [build_adapter(a, sandbox) for a in config.agents]
        )
        self._now_fn = now_fn or (lambda: datetime.now(UTC))
        self._preflight_readers = preflight_readers
        self._target_url_fn = target_url_fn
        self._fork_url_fn = fork_url_fn

    def run(
        self,
        *,
        dry_run: bool = False,
        run_id: str | None = None,
        skip_github_refresh: bool = False,
    ) -> RunOutcome:
        start_dt = self._now_fn().astimezone(UTC)
        rid = validate_slug_part(
            run_id or f"cron-{start_dt.strftime('%Y%m%d-%H%M%S')}",
            "run_id",
        )
        events: list[str] = []

        # 1. Host load & memory pre-flight check.
        read_load, read_mem = self._preflight_readers or (None, None)
        pf = check_preflight(
            self._cfg.sandbox.preflight,
            read_load1=read_load,
            read_mem_available_mib=read_mem,
        )
        if not pf.ok:
            return RunOutcome(
                run_id=rid,
                mode="cron",
                status="skipped-preflight",
                agent_used="none",
                skipped_reason=pf.reason,
                events=[f"Skipped by preflight: {pf.reason}"],
            )

        # 2. Verify podman is available before touching locks/repos.
        self._sandbox.check_podman()

        # 3. Acquire local flock, sync & validate progress repo, acquire shared lock.
        lock_file = self._cfg.sandbox.scratch / ".upstreamer.lock"
        local_lock = LocalLock(lock_file)
        local_lock.acquire()
        shared_lock_held = False
        agent_used = "none"
        prs_opened = 0
        followups_done = 0
        tasks_attempted = 0
        status = "completed"
        took_over = False

        try:
            self._progress.sync()
            took_over = self._progress.acquire_shared_lock(rid, now=start_dt, dry_run=dry_run)
            shared_lock_held = True
            if took_over:
                events.append("Took over an expired shared lock.")

            prs: list[dict[str, Any]] = self._progress.read_state("state/prs.json", [])
            queue: list[dict[str, Any]] = self._progress.read_state("state/queue.json", [])
            excluded: list[dict[str, Any]] = self._progress.read_state("state/excluded.json", [])
            usage: dict[str, Any] = self._progress.read_state("state/usage.json", {"agents": {}})

            # 4. Refresh PR state from GitHub unless disabled for local fixture tests.
            if not skip_github_refresh:
                prs, queue = refresh_prs_and_queue(
                    self._github,
                    self._cfg,
                    prs,
                    queue,
                    now=start_dt,
                )

            # 5. Select eligible tasks within cron mode budgets.
            cron_cfg = self._cfg.modes.cron
            selected = select_tasks(
                queue,
                prs,
                excluded,
                self._cfg,
                max_new_prs=cron_cfg.max_new_prs,
                max_followups=cron_cfg.max_followups,
                now=start_dt,
            )
            if not selected:
                events.append("No eligible tasks in queue.")
                status = "idle"

            deadline = time.monotonic() + cron_cfg.time_budget_min * 60
            last_checkpoint = time.monotonic()

            for task in selected:
                if time.monotonic() >= deadline:
                    events.append("Time budget reached; stopping cleanly.")
                    break
                if task["kind"] == "contribute" and prs_opened >= cron_cfg.max_new_prs:
                    continue
                if task["kind"] == "maintain" and followups_done >= cron_cfg.max_followups:
                    continue

                if not self._pick_available_adapter(usage):
                    events.append("All configured agents are rate-limited or retired; exiting.")
                    status = "quota-exhausted"
                    break

                tasks_attempted += 1
                outcome_tag, used = self._execute_task(
                    task,
                    prs=prs,
                    excluded=excluded,
                    usage=usage,
                    dry_run=dry_run,
                    events=events,
                )
                if used != "none":
                    agent_used = used
                if outcome_tag == "pr-opened":
                    prs_opened += 1
                elif outcome_tag == "followup-done":
                    followups_done += 1
                elif outcome_tag == "quota-exhausted":
                    status = "quota-exhausted"
                    break

                # Periodic 15-minute checkpoint write-back.
                if time.monotonic() - last_checkpoint >= CHECKPOINT_INTERVAL_SECONDS:
                    self._save_state_and_readme(
                        rid=rid,
                        start_dt=start_dt,
                        agent_used=agent_used,
                        status="in-progress",
                        prs=prs,
                        queue=queue,
                        excluded=excluded,
                        usage=usage,
                        events=events,
                        dry_run=dry_run,
                    )
                    last_checkpoint = time.monotonic()

            # 6. Final scan, report, README regeneration, and write-back.
            self._save_state_and_readme(
                rid=rid,
                start_dt=start_dt,
                agent_used=agent_used,
                status=status,
                prs=prs,
                queue=queue,
                excluded=excluded,
                usage=usage,
                events=events,
                dry_run=dry_run,
            )
            return RunOutcome(
                run_id=rid,
                mode="cron",
                status=status,
                agent_used=agent_used,
                prs_opened=prs_opened,
                followups_done=followups_done,
                tasks_attempted=tasks_attempted,
                took_over_lock=took_over,
                events=events,
            )
        finally:
            if shared_lock_held:
                try:
                    self._progress.release_shared_lock(rid, dry_run=dry_run)
                except Exception as exc:
                    logger.warning("failed to release shared lock %s: %s", rid, exc)
            local_lock.release()

    def _pick_available_adapter(self, usage: dict[str, Any]) -> AgentAdapter | None:
        now = self._now_fn()
        for adapter in self._adapters:
            if is_agent_available(usage, adapter.name, now=now):
                return adapter
        return None

    def _run_agent_with_failover(
        self,
        prompt: str,
        workdir: Path,
        *,
        task_id: str,
        usage: dict[str, Any],
        events: list[str],
    ) -> tuple[AgentStatus, str, str]:
        """Run an agent prompt, switching to the next available agent on quota limits."""
        tried: set[str] = set()
        while True:
            adapter = None
            now = self._now_fn()
            for cand in self._adapters:
                if cand.name not in tried and is_agent_available(usage, cand.name, now=now):
                    adapter = cand
                    break
            if adapter is None:
                return AgentStatus.LIMIT, "", "none"

            tried.add(adapter.name)
            res = adapter.run(prompt, workdir)
            if res.status == AgentStatus.OK:
                record_agent_success(usage, adapter.name)
                return AgentStatus.OK, res.output, adapter.name

            if res.status == AgentStatus.LIMIT:
                record_limit_hit(
                    usage,
                    adapter.name,
                    reset_at=res.limit_reset_at,
                    reason=res.error or "rate_limit",
                    now=now,
                )
                note = (
                    f"# Hand-over notes for `{task_id}`\n\n"
                    f"- Agent `{adapter.name}` hit quota/rate limit ({res.error or 'limit'}).\n"
                    f"- Switching to next available agent.\n"
                )
                self._progress.write_markdown(f"tasks/{task_id}/NOTES.md", note)
                events.append(f"Agent {adapter.name} hit quota limit on {task_id}; switching.")
                continue

            record_agent_failure(usage, adapter.name, error=res.error or "agent error")
            events.append(f"Agent {adapter.name} failed on {task_id}: {res.error or 'error'}.")
            return res.status, res.output, adapter.name

    def _execute_task(
        self,
        task: dict[str, Any],
        *,
        prs: list[dict[str, Any]],
        excluded: list[dict[str, Any]],
        usage: dict[str, Any],
        dry_run: bool,
        events: list[str],
    ) -> tuple[str, str]:
        task_id = validate_slug_part(str(task["id"]), "task.id")
        repo = str(task["repo"])
        owner, name = validate_repo_slug(repo)
        now = self._now_fn().astimezone(UTC)
        now_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        task["attempts"] = int(task.get("attempts") or 0) + 1
        task["updated_at"] = now_iso

        if task["kind"] == "contribute":
            return self._execute_contribute(
                task,
                task_id=task_id,
                repo=f"{owner}/{name}",
                prs=prs,
                excluded=excluded,
                usage=usage,
                dry_run=dry_run,
                events=events,
                now_iso=now_iso,
            )
        return self._execute_maintain(
            task,
            task_id=task_id,
            repo=f"{owner}/{name}",
            prs=prs,
            usage=usage,
            dry_run=dry_run,
            events=events,
            now_iso=now_iso,
        )

    def _execute_contribute(
        self,
        task: dict[str, Any],
        *,
        task_id: str,
        repo: str,
        prs: list[dict[str, Any]],
        excluded: list[dict[str, Any]],
        usage: dict[str, Any],
        dry_run: bool,
        events: list[str],
        now_iso: str,
    ) -> tuple[str, str]:
        # Mandatory AI-policy check (cannot be disabled).
        policy_files = self._github.fetch_repo_policy_files(repo)
        decision = check_ai_policy(policy_files)
        if not decision.allowed:
            reason = decision.reason or "ai-policy-ban"
            if decision.permanent_exclude:
                excluded.append({"repo": repo, "reason": reason, "added_at": now_iso[:10]})
            task["status"] = "dropped"
            events.append(f"Excluded {repo}: {reason}.")
            return "dropped", "none"

        clone_url = self._target_clone_url(repo)
        workdir = self._sandbox.clone_repo(
            clone_url,
            repo,
            progress_dir=self._progress.checkout_dir,
        )
        default_branch = self._detect_default_branch(workdir)
        branch = validate_branch_name(f"upstreamer/{task_id}")
        self._repo_git(workdir, ["checkout", "-B", branch])

        prior_notes = self._read_bounded_note(f"tasks/{task_id}/NOTES.md")
        spec_prompt = load_prompt_template("spec.md").format(
            repo=repo,
            task_context=fence_untrusted("task", str(task.get("title", ""))),
            prior_notes=fence_untrusted("prior_notes", prior_notes),
        )
        st, spec_out, used = self._run_agent_with_failover(
            spec_prompt, workdir, task_id=task_id, usage=usage, events=events
        )
        if st == AgentStatus.LIMIT:
            return "quota-exhausted", used
        if st != AgentStatus.OK:
            task["status"] = "blocked"
            return "failed", used

        confidence = parse_confidence(spec_out) or 0
        spec_doc = (
            f"# Spec for `{task_id}` (`{repo}`)\n\n"
            f"- **Confidence:** {confidence}/10\n\n"
            f"{scrub_summary(spec_out, max_chars=2000)}\n"
        )
        self._progress.write_markdown(f"tasks/{task_id}/SPEC.md", spec_doc)

        conf_check = check_confidence(confidence, self._cfg)
        if not conf_check.allowed:
            task["status"] = "dropped"
            events.append(f"Dropped {task_id}: {conf_check.reason}.")
            return "dropped", used

        test_image = self._cfg.sandbox.test_image or self._cfg.agents[0].image
        try:
            self._sandbox.install_dependencies(workdir, image=test_image)
        except NeedsNetworkBuildError:
            excluded.append(
                {"repo": repo, "reason": "needs-network-build", "added_at": now_iso[:10]}
            )
            task["status"] = "dropped"
            events.append(f"Excluded {repo}: needs-network-build.")
            return "dropped", used

        impl_prompt = load_prompt_template("implement.md").format(
            repo=repo,
            spec_text=fence_untrusted("spec", spec_doc),
            prior_notes=fence_untrusted("prior_notes", prior_notes),
        )
        st2, impl_out, used2 = self._run_agent_with_failover(
            impl_prompt, workdir, task_id=task_id, usage=usage, events=events
        )
        if used2 != "none":
            used = used2
        if st2 == AgentStatus.LIMIT:
            return "quota-exhausted", used
        if st2 != AgentStatus.OK:
            task["status"] = "blocked"
            return "failed", used

        # Run project tests with --network=none.
        try:
            test_res = self._sandbox.run_tests(workdir, image=test_image)
        except SandboxError as exc:
            task["status"] = "blocked"
            events.append(f"Test runner unavailable for {task_id}: {exc}")
            return "failed", used

        if test_res.returncode != 0:
            note = (
                f"# Notes for `{task_id}`\n\n"
                f"- Tests failed offline (exit {test_res.returncode}).\n"
                f"- Summary: {scrub_summary(test_res.combined_output, max_chars=800)}\n"
            )
            self._progress.write_markdown(f"tasks/{task_id}/NOTES.md", note)
            task["status"] = "blocked"
            events.append(f"Offline tests failed for {task_id}; PR not opened.")
            return "failed", used

        # Restore any stripped upstream editor configs before staging/committing.
        restore_tracked_paths(workdir, list(_stripped_candidates_present_in_head(workdir)))

        commit_msg = f"fix: {scrub_summary(str(task['title']), max_chars=72)}"
        self._configure_git_identity(workdir)
        self._repo_git(workdir, ["add", "-A"])
        if not self._repo_git(workdir, ["diff", "--cached", "--name-only"]).strip():
            task["status"] = "dropped"
            events.append(f"Agent produced no file changes for {task_id}.")
            return "dropped", used

        try:
            self._scanner.assert_clean_staged(
                workdir,
                commit_message=commit_msg,
                author_email=self._cfg.identity.commit_email,
            )
            self._repo_git(workdir, ["commit", "-m", commit_msg])
            self._scanner.assert_clean_git_commit(workdir, ref="HEAD")
        except ScanBlockedError as exc:
            task["status"] = "blocked"
            events.append(f"Leak scan blocked commit for {task_id}: {exc}")
            return "scan-blocked", used

        pr_body = ensure_ai_disclosure(
            load_prompt_template("pr_body.md").format(
                summary=scrub_summary(impl_out or str(task["title"]), max_chars=1200),
                testing="Verified locally inside offline rootless container (`--network=none`).",
            )
        )
        try:
            self._scanner.assert_clean_text(pr_body, artifact=f"pr-body:{task_id}")
        except ScanBlockedError as exc:
            task["status"] = "blocked"
            events.append(f"Leak scan blocked PR body for {task_id}: {exc}")
            return "scan-blocked", used

        if dry_run:
            note = (
                f"# Dry-run notes for `{task_id}`\n\n"
                f"- Spec confidence: {confidence}/10\n"
                f"- Offline tests: passed\n"
                f"- Outbound leak scan: passed\n"
                f"- Action: skipped fork push and PR creation (--dry-run)\n"
            )
            self._progress.write_markdown(f"tasks/{task_id}/NOTES.md", note)
            events.append(f"Dry-run passed for {task_id} ({repo}); push/PR skipped.")
            return "dry-run-ok", used

        try:
            self._github.fork_repo(repo)
            fork_slug = f"{self._cfg.identity.github_user}/{repo.split('/', 1)[1]}"
            self._push_fork_branch(workdir, fork_slug, branch)
            pr_url = self._github.open_pr(
                repo,
                head=f"{self._cfg.identity.github_user}:{branch}",
                base=default_branch,
                title=str(task["title"])[:200],
                body=pr_body,
            )
        except WorkflowRefusedError:
            task["status"] = "dropped"
            events.append(f"Dropped {task_id}: push touched .github/workflows/ (refused).")
            return "dropped", used

        pr_num = _extract_pr_number(pr_url)
        if pr_num is not None:
            prs.append(
                {
                    "repo": repo,
                    "number": pr_num,
                    "title": str(task["title"])[:500],
                    "state": "OPEN",
                    "opened": now_iso,
                    "merged": None,
                    "closed": None,
                    "ci_status": "PENDING",
                    "review_status": "PENDING",
                    "branch": branch,
                    "issue": task.get("issue"),
                    "confidence": confidence,
                    "updated_at": now_iso,
                }
            )
        done_doc = (
            f"# Completed `{task_id}`\n\n"
            f"- **Repo:** `{repo}`\n"
            f"- **PR:** {pr_url}\n"
            f"- **Confidence:** {confidence}/10\n"
        )
        self._progress.write_markdown(f"tasks/{task_id}/DONE.md", done_doc)
        task["status"] = "done"
        events.append(f"Opened PR for {task_id}: {pr_url}")
        return "pr-opened", used

    def _execute_maintain(
        self,
        task: dict[str, Any],
        *,
        task_id: str,
        repo: str,
        prs: list[dict[str, Any]],
        usage: dict[str, Any],
        dry_run: bool,
        events: list[str],
        now_iso: str,
    ) -> tuple[str, str]:
        pr_number = int(task.get("pr_number") or 0)
        if pr_number < 1:
            task["status"] = "dropped"
            return "dropped", "none"

        pr_record = next(
            (p for p in prs if p["repo"] == repo and int(p["number"]) == pr_number),
            None,
        )
        branch = validate_branch_name(
            str((pr_record or {}).get("branch") or f"upstreamer/{task_id}")
        )
        workdir = self._sandbox.clone_repo(
            self._target_clone_url(repo),
            repo,
            progress_dir=self._progress.checkout_dir,
        )
        self._repo_git(workdir, ["checkout", "-B", branch])

        feedback = fence_untrusted(
            f"pr-{pr_number}",
            f"Title: {task.get('title', '')}\n"
            f"Review: {(pr_record or {}).get('review_status', 'PENDING')}\n"
            f"CI: {(pr_record or {}).get('ci_status', 'UNKNOWN')}",
        )
        prompt = load_prompt_template("followup.md").format(
            pr_number=pr_number,
            repo=repo,
            feedback_text=feedback,
        )
        st, out, used = self._run_agent_with_failover(
            prompt, workdir, task_id=task_id, usage=usage, events=events
        )
        if st == AgentStatus.LIMIT:
            return "quota-exhausted", used
        if st != AgentStatus.OK:
            task["status"] = "blocked"
            return "failed", used

        test_image = self._cfg.sandbox.test_image or self._cfg.agents[0].image
        try:
            self._sandbox.install_dependencies(workdir, image=test_image)
        except NeedsNetworkBuildError:
            task["status"] = "blocked"
            events.append(f"Maintain {task_id} blocked: needs-network-build.")
            return "failed", used
        test_res = self._sandbox.run_tests(workdir, image=test_image)
        if test_res.returncode != 0:
            task["status"] = "blocked"
            events.append(f"Offline tests failed on maintain task {task_id}.")
            return "failed", used

        restore_tracked_paths(workdir, list(_stripped_candidates_present_in_head(workdir)))
        self._configure_git_identity(workdir)
        self._repo_git(workdir, ["add", "-A"])
        reply = parse_reply_line(out)
        self._scanner.assert_clean_text(reply, artifact=f"pr-reply:{task_id}")

        if self._repo_git(workdir, ["diff", "--cached", "--name-only"]).strip():
            msg = f"fix: address review feedback on PR #{pr_number}"
            self._scanner.assert_clean_staged(
                workdir,
                commit_message=msg,
                author_email=self._cfg.identity.commit_email,
            )
            self._repo_git(workdir, ["commit", "-m", msg])
            self._scanner.assert_clean_git_commit(workdir, ref="HEAD")

        if dry_run:
            events.append(f"Dry-run maintain passed for {task_id}; push/comment skipped.")
            return "dry-run-ok", used

        fork_slug = f"{self._cfg.identity.github_user}/{repo.split('/', 1)[1]}"
        try:
            self._push_fork_branch(workdir, fork_slug, branch)
            self._github.comment_on_pr(repo, pr_number, reply)
        except WorkflowRefusedError:
            task["status"] = "dropped"
            events.append(f"Dropped maintain {task_id}: workflow file change refused.")
            return "dropped", used

        task["status"] = "done"
        task["updated_at"] = now_iso
        events.append(f"Updated PR #{pr_number} on {repo}.")
        return "followup-done", used

    def _save_state_and_readme(
        self,
        *,
        rid: str,
        start_dt: datetime,
        agent_used: str,
        status: str,
        prs: list[dict[str, Any]],
        queue: list[dict[str, Any]],
        excluded: list[dict[str, Any]],
        usage: dict[str, Any],
        events: list[str],
        dry_run: bool,
    ) -> None:
        self._progress.write_state("state/prs.json", prs)
        self._progress.write_state("state/queue.json", queue)
        self._progress.write_state("state/excluded.json", excluded)
        self._progress.write_state("state/usage.json", usage)

        date_dir = start_dt.strftime("%Y-%m-%d")
        report_lines = [
            f"# Run `{rid}`",
            "",
            f"- **Date:** {start_dt.strftime('%Y-%m-%dT%H:%M:%SZ')}",
            "- **Mode:** cron",
            f"- **Agent:** {agent_used}",
            f"- **Outcome:** {status}",
            f"- **Dry run:** {'yes' if dry_run else 'no'}",
            "",
            "## Summary",
            "",
        ]
        for ev in events or ["No events recorded."]:
            report_lines.append(f"- {scrub_summary(ev, max_chars=300)}")
        report_text = "\n".join(report_lines) + "\n"
        self._progress.write_markdown(f"runs/{date_dir}/{rid}.md", report_text)

        runs = load_recent_runs(self._progress.checkout_dir, limit=10)
        readme_path = self._progress.checkout_dir / "README.md"
        existing = readme_path.read_text(encoding="utf-8") if readme_path.exists() else ""
        showcase = render_showcase(prs, queue, runs)
        updated_readme = update_readme_text(existing, showcase)
        self._progress.write_markdown("README.md", updated_readme)

        self._progress.commit_and_write_back(
            f"chore(run): record {rid} ({status})",
            run_id=rid,
            dry_run=dry_run,
        )

    def _read_bounded_note(self, rel_path: str) -> str:
        full = self._progress.checkout_dir / rel_path
        if not full.is_file():
            return ""
        return full.read_text(encoding="utf-8", errors="replace")[:16_384]

    def _target_clone_url(self, repo: str) -> str:
        if self._target_url_fn is not None:
            return self._target_url_fn(repo)
        return f"https://github.com/{repo}.git"

    def _detect_default_branch(self, workdir: Path) -> str:
        try:
            ref = self._repo_git(workdir, ["symbolic-ref", "--short", "HEAD"]).strip()
            if ref:
                return validate_branch_name(ref)
        except Exception:
            logger.debug("falling back to main as base branch for %s", workdir)
        return "main"

    def _configure_git_identity(self, workdir: Path) -> None:
        self._repo_git(workdir, ["config", "user.name", self._cfg.identity.github_user])
        self._repo_git(workdir, ["config", "user.email", self._cfg.identity.commit_email])

    def _push_fork_branch(self, workdir: Path, fork_slug: str, branch: str) -> None:
        validate_repo_slug(fork_slug)
        validate_branch_name(branch)
        url = (
            self._fork_url_fn(fork_slug)
            if self._fork_url_fn is not None
            else f"https://github.com/{fork_slug}.git"
        )
        proc = subprocess.run(
            [
                "git",
                "-c",
                "core.hooksPath=/dev/null",
                "-C",
                str(workdir),
                "push",
                "-u",
                url,
                f"HEAD:refs/heads/{branch}",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
            env=dict(os.environ, GIT_TERMINAL_PROMPT="0"),
        )
        if proc.returncode != 0:
            err = (proc.stderr or "").strip()
            if is_workflow_refusal(err):
                raise WorkflowRefusedError("push touches .github/workflows/")
            raise RuntimeError(f"git push to fork failed: {err[:300]}")

    @staticmethod
    def _repo_git(workdir: Path, args: list[str]) -> str:
        proc = subprocess.run(
            [
                "git",
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "core.fsmonitor=false",
                "-C",
                str(workdir),
                *args,
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"git {' '.join(args)} failed: {(proc.stderr or '').strip()[:300]}")
        return proc.stdout


def _stripped_candidates_present_in_head(workdir: Path) -> list[str]:
    from upstreamer.sandbox import REPO_AGENT_CONFIG_PATHS

    proc = subprocess.run(
        [
            "git",
            "-c",
            "core.hooksPath=/dev/null",
            "-C",
            str(workdir),
            "ls-tree",
            "--name-only",
            "HEAD",
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    if proc.returncode != 0:
        return []
    head_entries = set(proc.stdout.splitlines())
    return [p for p in REPO_AGENT_CONFIG_PATHS if p in head_entries]


def _extract_pr_number(url: str) -> int | None:
    m = re.search(r"/pull/(\d+)\b", url or "")
    return int(m.group(1)) if m else None
