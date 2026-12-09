"""Hardened wrapper around the GitHub CLI (gh).

Security invariants:
- Commands are always argument lists (never shell strings).
- Untrusted values pass strict slug/branch validation before invocation.
- PR bodies and comments are passed on stdin (--body-file -) after outbound leak scanning.
- The GitHub token is read from environment only and never logged or written to disk.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from dataclasses import dataclass
from typing import Any

from upstreamer.scan import Scanner
from upstreamer.validate import (
    ValidationError,
    is_allowed_progress_path,
    validate_branch_name,
    validate_repo_slug,
    validate_slug_part,
)

AI_DISCLOSURE_FOOTER = (
    "\n\n---\n"
    "*This pull request was authored with AI coding-agent assistance and verified locally.*"
)

FORBIDDEN_TOKEN_SCOPES = frozenset(
    {"repo", "workflow", "admin:org", "admin:repo_hook", "delete_repo", "write:org", "site_admin"}
)
WORKFLOW_REFUSAL_RE = re.compile(
    r"refusing to allow .*? to create or update workflow|\.github/workflows/",
    re.IGNORECASE,
)


class GitHubError(RuntimeError):
    """Raised when a GitHub CLI call fails."""


class WorkflowRefusedError(GitHubError):
    """Raised when GitHub refuses a push/change touching .github/workflows/."""


@dataclass(frozen=True)
class TokenScopeReport:
    scopes: tuple[str, ...]
    ok: bool
    warnings: tuple[str, ...]
    errors: tuple[str, ...]


def is_workflow_refusal(stderr: str) -> bool:
    return bool(WORKFLOW_REFUSAL_RE.search(stderr))


def ensure_ai_disclosure(body: str) -> str:
    lower = body.lower()
    if "ai" in lower and ("assist" in lower or "agent" in lower):
        return body
    return body.rstrip() + AI_DISCLOSURE_FOOTER


class GitHubClient:
    """Typed wrapper around `gh` with input validation and outbound leak scanning."""

    def __init__(
        self,
        *,
        scanner: Scanner,
        gh_bin: str = "gh",
        timeout: int = 60,
        runner: Any | None = None,
    ) -> None:
        self._scanner = scanner
        self._gh_bin = gh_bin
        self._timeout = timeout
        self._runner = runner or subprocess.run

    def _run_gh(self, args: list[str], *, stdin_text: str | None = None) -> str:
        cmd = [self._gh_bin, *args]
        try:
            proc = self._runner(
                cmd,
                input=stdin_text,
                capture_output=True,
                text=True,
                check=False,
                timeout=self._timeout,
                env=self._gh_env(),
            )
        except OSError as exc:
            raise GitHubError(f"failed to invoke {self._gh_bin}: {exc}") from exc
        except subprocess.TimeoutExpired as exc:
            raise GitHubError(f"gh command timed out after {self._timeout}s") from exc

        if proc.returncode != 0:
            err = (proc.stderr or "").strip()
            if is_workflow_refusal(err):
                raise WorkflowRefusedError("push touches .github/workflows/ (refused by token)")
            # Never echo full stderr if it might contain tokens.
            safe_err = err[:300]
            raise GitHubError(f"gh failed (exit {proc.returncode}): {safe_err}")
        return proc.stdout

    def _gh_env(self) -> dict[str, str]:
        env = dict(os.environ)
        env.setdefault("GH_PROMPT_DISABLED", "1")
        return env

    def check_token_scopes(self, *, write_back: str) -> TokenScopeReport:
        """Inspect OAuth scopes via response headers of `gh api -i user`."""
        raw = self._run_gh(["api", "-i", "user"])
        header_block = raw.split("\r\n\r\n", 1)[0].split("\n\n", 1)[0]
        scopes: list[str] = []
        for line in header_block.splitlines():
            if line.lower().startswith("x-oauth-scopes:"):
                val = line.split(":", 1)[1].strip()
                if val:
                    scopes = [s.strip() for s in val.split(",") if s.strip()]
                break

        errors: list[str] = []
        warnings: list[str] = []
        scope_set = set(scopes)

        forbidden = sorted(scope_set & FORBIDDEN_TOKEN_SCOPES)
        if forbidden:
            errors.append(f"token has forbidden broad scopes: {', '.join(forbidden)}")

        if write_back == "direct":
            if not scopes:
                warnings.append(
                    "fine-grained or app token detected (no X-OAuth-Scopes header); "
                    "verify public_repo-only permissions manually"
                )
            elif scope_set != {"public_repo"}:
                extra = sorted(scope_set - {"public_repo"})
                if extra:
                    errors.append(
                        f"token has unexpected scopes beyond public_repo: {', '.join(extra)}"
                    )
                elif "public_repo" not in scope_set:
                    errors.append("token is missing public_repo scope")
        elif write_back == "pr":
            if "public_repo" in scope_set or "repo" in scope_set:
                errors.append(
                    "pr write_back mode requires a token scoped exclusively to the progress repo"
                )

        return TokenScopeReport(
            scopes=tuple(sorted(scope_set)),
            ok=not errors,
            warnings=tuple(warnings),
            errors=tuple(errors),
        )

    def fetch_authored_prs(
        self,
        github_user: str,
        *,
        exclude_orgs: tuple[str, ...] = (),
    ) -> list[dict[str, Any]]:
        user = validate_slug_part(github_user, "github_user")
        excluded = {validate_slug_part(o, "exclude_org").lower() for o in exclude_orgs}
        query_parts = [f"author:{user}", "type:pr", f"-user:{user}"]
        for org in sorted(excluded):
            query_parts.append(f"-org:{org}")
        raw = self._run_gh(
            [
                "api",
                "-X",
                "GET",
                "search/issues",
                "-f",
                f"q={' '.join(query_parts)}",
                "-f",
                "per_page=100",
            ]
        )
        payload = json.loads(raw) if raw.strip() else {}
        items = payload.get("items", []) if isinstance(payload, dict) else []
        results: list[dict[str, Any]] = []
        for item in items:
            url = item.get("html_url", "")
            m = re.search(r"https://github\.com/([^/]+)/([^/]+)/pull/(\d+)$", url)
            if not m:
                continue
            try:
                owner, name = validate_repo_slug(f"{m.group(1)}/{m.group(2)}")
            except ValidationError:
                continue
            if owner.lower() in excluded or owner.lower() == user.lower():
                continue
            pr_meta = item.get("pull_request") or {}
            merged_at = pr_meta.get("merged_at")
            closed_at = item.get("closed_at")
            state = (
                "MERGED"
                if merged_at
                else ("OPEN" if item.get("state") == "open" else "CLOSED")
            )
            results.append(
                {
                    "repo": f"{owner}/{name}",
                    "number": int(m.group(3)),
                    "title": str(item.get("title") or "")[:500],
                    "state": state,
                    "opened": str(item.get("created_at") or "")[:10],
                    "merged": str(merged_at)[:10] if merged_at else None,
                    "closed": str(closed_at)[:10] if (closed_at and not merged_at) else None,
                    "updated_at": str(item.get("updated_at") or "")[:40] or None,
                }
            )
        return results

    def fetch_pr_status(self, repo: str, number: int) -> dict[str, Any]:
        owner, name = validate_repo_slug(repo)
        if isinstance(number, bool) or not isinstance(number, int) or number < 1:
            raise ValidationError(f"invalid PR number: {number!r}")
        raw = self._run_gh(
            [
                "pr",
                "view",
                str(number),
                "--repo",
                f"{owner}/{name}",
                "--json",
                "state,mergedAt,closedAt,reviewDecision,statusCheckRollup,headRefName,updatedAt",
            ]
        )
        return json.loads(raw)

    def fetch_repo_policy_files(self, repo: str) -> dict[str, str]:
        """Fetch common contributing / AI-policy files from a target repo via GitHub API."""
        owner, name = validate_repo_slug(repo)
        candidates = (
            "CONTRIBUTING.md",
            ".github/CONTRIBUTING.md",
            "AI_POLICY.md",
            "AGENTS.md",
            "CLAUDE.md",
            ".github/PULL_REQUEST_TEMPLATE.md",
        )
        found: dict[str, str] = {}
        for rel in candidates:
            try:
                raw = self._run_gh(
                    [
                        "api",
                        "-H",
                        "Accept: application/vnd.github.raw+json",
                        f"repos/{owner}/{name}/contents/{rel}",
                    ]
                )
            except GitHubError:
                continue
            if raw:
                found[rel] = raw[:32_768]
        return found

    def fork_repo(self, repo: str) -> None:
        owner, name = validate_repo_slug(repo)
        self._run_gh(["repo", "fork", f"{owner}/{name}", "--clone=false"])

    def open_pr(
        self,
        repo: str,
        *,
        head: str,
        base: str,
        title: str,
        body: str,
        draft: bool = False,
    ) -> str:
        owner, name = validate_repo_slug(repo)
        # head may be 'user:branch' or 'branch'
        if ":" in head:
            h_user, h_branch = head.split(":", 1)
            validate_slug_part(h_user, "head owner")
            validate_branch_name(h_branch)
            safe_head = f"{h_user}:{h_branch}"
        else:
            safe_head = validate_branch_name(head)
        safe_base = validate_branch_name(base)

        full_body = ensure_ai_disclosure(body)
        self._scanner.assert_clean_text(title, artifact="pr-title")
        self._scanner.assert_clean_text(full_body, artifact="pr-body")

        args = [
            "pr",
            "create",
            "--repo",
            f"{owner}/{name}",
            "--head",
            safe_head,
            "--base",
            safe_base,
            "--title",
            title,
            "--body-file",
            "-",
        ]
        if draft:
            args.append("--draft")
        return self._run_gh(args, stdin_text=full_body).strip()

    def comment_on_pr(self, repo: str, number: int, body: str) -> None:
        owner, name = validate_repo_slug(repo)
        if isinstance(number, bool) or not isinstance(number, int) or number < 1:
            raise ValidationError(f"invalid PR number: {number!r}")
        self._scanner.assert_clean_text(body, artifact="pr-comment")
        self._run_gh(
            [
                "pr",
                "comment",
                str(number),
                "--repo",
                f"{owner}/{name}",
                "--body-file",
                "-",
            ],
            stdin_text=body,
        )

    def create_and_merge_progress_pr(
        self,
        progress_repo: str,
        *,
        head_branch: str,
        head_sha: str,
        title: str,
        body: str,
        base: str = "main",
    ) -> str:
        """Hardened PR write-back: verify allowlisted diff, pin head SHA, never use --auto."""
        owner, name = validate_repo_slug(progress_repo)
        validate_branch_name(head_branch)
        validate_branch_name(base)
        if not re.fullmatch(r"[0-9a-f]{40}", head_sha):
            raise ValidationError(f"head_sha must be a 40-char commit SHA: {head_sha!r}")

        self._scanner.assert_clean_text(title, artifact="progress-pr-title")
        self._scanner.assert_clean_text(body, artifact="progress-pr-body")

        url = self._run_gh(
            [
                "pr",
                "create",
                "--repo",
                f"{owner}/{name}",
                "--head",
                head_branch,
                "--base",
                base,
                "--title",
                title,
                "--body-file",
                "-",
            ],
            stdin_text=body,
        ).strip()

        m = re.search(r"/pull/(\d+)$", url)
        if not m:
            raise GitHubError(f"could not parse PR number from gh output: {url!r}")
        pr_number = int(m.group(1))

        files_raw = self._run_gh(
            ["api", f"repos/{owner}/{name}/pulls/{pr_number}/files", "--paginate"]
        )
        files = json.loads(files_raw) if files_raw.strip() else []
        if not files:
            raise ValidationError("progress PR has no changed files")
        for entry in files:
            rel = str(entry.get("filename") or "")
            if not is_allowed_progress_path(rel):
                raise ValidationError(
                    f"progress PR touches disallowed path {rel!r}; refusing to merge"
                )

        self._run_gh(
            [
                "pr",
                "merge",
                str(pr_number),
                "--repo",
                f"{owner}/{name}",
                "--squash",
                "--match-head-commit",
                head_sha,
            ]
        )
        return url
