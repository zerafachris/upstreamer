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
    validate_gh_bin,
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
NOT_FOUND_RE = re.compile(
    r"\bHTTP\s+404\b|\b404\s+Not\s+Found\b|\bstatus\"?\s*[:=]\s*\"?404\b",
    re.IGNORECASE,
)

_GH_ENV_ALLOWLIST: tuple[str, ...] = (
    "PATH",
    "HOME",
    "XDG_CONFIG_HOME",
    "XDG_STATE_HOME",
    "XDG_CACHE_HOME",
    "LANG",
    "LC_ALL",
    "TMPDIR",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "NO_PROXY",
    "https_proxy",
    "http_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "GH_HOST",
    "GH_CONFIG_DIR",
)


class GitHubError(RuntimeError):
    """Raised when a GitHub CLI call fails."""


class GitHubNotFoundError(GitHubError):
    """Raised when a GitHub API resource returns HTTP 404 Not Found."""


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
        token_env_var: str | None = None,
    ) -> None:
        self._scanner = scanner
        self._gh_bin = validate_gh_bin(gh_bin)
        self._timeout = timeout
        self._runner = runner or subprocess.run
        self._token_env_var = token_env_var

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
            safe_exc = self._scanner.scrub(str(exc), max_chars=200)
            raise GitHubError(f"failed to invoke {self._gh_bin}: {safe_exc}") from exc
        except subprocess.TimeoutExpired as exc:
            raise GitHubError(f"gh command timed out after {self._timeout}s") from exc

        if proc.returncode != 0:
            err = (proc.stderr or "").strip()
            if is_workflow_refusal(err):
                raise WorkflowRefusedError("push touches .github/workflows/ (refused by token)")
            safe_err = self._scanner.scrub(err, max_chars=300)
            if NOT_FOUND_RE.search(err):
                raise GitHubNotFoundError(f"gh not found (exit {proc.returncode}): {safe_err}")
            raise GitHubError(f"gh failed (exit {proc.returncode}): {safe_err}")
        return proc.stdout

    def _gh_env(self) -> dict[str, str]:
        env: dict[str, str] = {}
        for key in _GH_ENV_ALLOWLIST:
            val = os.environ.get(key)
            if val is not None:
                env[key] = val
        env["GH_PROMPT_DISABLED"] = "1"
        if self._token_env_var is not None:
            token = os.environ.get(self._token_env_var, "").strip()
            if not token:
                raise GitHubError(
                    f"required token environment variable {self._token_env_var} is not set"
                )
            env["GH_TOKEN"] = token
        else:
            for tok_key in ("GH_TOKEN", "GITHUB_TOKEN"):
                tok_val = os.environ.get(tok_key)
                if tok_val:
                    env[tok_key] = tok_val
        return env

    def check_token_scopes(
        self,
        *,
        write_back: str,
        progress_repo: str | None = None,
    ) -> TokenScopeReport:
        """Inspect OAuth scopes via `gh api -i user` and probe push access when fine-grained."""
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
                    "probing repository permissions"
                )
                self._probe_fine_grained_permissions(
                    write_back=write_back,
                    progress_repo=progress_repo,
                    errors=errors,
                    warnings=warnings,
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
            if scopes:
                errors.append(
                    "pr write_back mode requires a fine-grained PAT or single-repo token "
                    "(classic PATs cannot be scoped exclusively to the progress repo)"
                )
            else:
                self._probe_fine_grained_permissions(
                    write_back=write_back,
                    progress_repo=progress_repo,
                    errors=errors,
                    warnings=warnings,
                )

        return TokenScopeReport(
            scopes=tuple(sorted(scope_set)),
            ok=not errors,
            warnings=tuple(warnings),
            errors=tuple(errors),
        )

    def _probe_fine_grained_permissions(
        self,
        *,
        write_back: str,
        progress_repo: str | None,
        errors: list[str],
        warnings: list[str],
    ) -> None:
        """Probe repo push permissions when X-OAuth-Scopes header is absent (fine-grained/app)."""
        del warnings  # Probe failures always fail closed via errors.
        try:
            raw = self._run_gh(
                [
                    "api",
                    "--paginate",
                    "--slurp",
                    "user/repos?affiliation=owner,collaborator,organization_member&per_page=100",
                ]
            )
            parsed = json.loads(raw) if raw.strip() else None
        except (GitHubError, json.JSONDecodeError) as exc:
            errors.append(
                f"could not probe fine-grained token repo permissions: "
                f"{self._scanner.scrub(str(exc), max_chars=200)}"
            )
            return
        if not isinstance(parsed, list):
            errors.append("unexpected response while probing fine-grained token repo permissions")
            return

        # Flatten --slurp output (list of page arrays) while accepting flat repo lists.
        repos: list[dict[str, Any]] = []
        for item in parsed:
            if isinstance(item, list):
                for sub in item:
                    if isinstance(sub, dict):
                        repos.append(sub)
                    else:
                        errors.append("malformed repo entry during token scope probe")
                        return
            elif isinstance(item, dict):
                repos.append(item)
            else:
                errors.append("malformed response entry during token scope probe")
                return

        expected_progress = progress_repo.lower() if progress_repo else None
        if write_back == "pr" and not expected_progress:
            errors.append("pr write_back token verification requires progress_repo")
            return

        progress_push_verified = False
        for entry in repos:
            full_name = str(entry.get("full_name") or "")
            is_private = bool(entry.get("private"))
            if write_back == "direct" and is_private:
                errors.append(
                    "fine-grained token has access to a private repository; "
                    "direct mode requires public-only scope"
                )
                return
            perms = entry.get("permissions")
            if not isinstance(perms, dict):
                continue
            has_write = bool(perms.get("push") or perms.get("admin") or perms.get("maintain"))
            if not has_write:
                continue
            if write_back == "pr" and expected_progress:
                if full_name.lower() != expected_progress:
                    errors.append(
                        f"pr write_back token has push access outside {progress_repo} ({full_name})"
                    )
                    return
                progress_push_verified = True

        if write_back == "pr" and expected_progress and not progress_push_verified:
            errors.append(
                f"pr write_back token does not have verified push access to {progress_repo}"
            )

    def fetch_authored_prs(
        self,
        github_user: str,
        *,
        exclude_orgs: tuple[str, ...] = (),
        max_pages: int = 10,
    ) -> list[dict[str, Any]]:
        user = validate_slug_part(github_user, "github_user")
        excluded = {validate_slug_part(o, "exclude_org").lower() for o in exclude_orgs}
        query_parts = [f"author:{user}", "type:pr", f"-user:{user}"]
        for org in sorted(excluded):
            query_parts.append(f"-org:{org}")
        query = " ".join(query_parts)

        results: list[dict[str, Any]] = []
        seen_keys: set[tuple[str, int]] = set()
        for page in range(1, max_pages + 1):
            raw = self._run_gh(
                [
                    "api",
                    "-X",
                    "GET",
                    "search/issues",
                    "-f",
                    f"q={query}",
                    "-f",
                    "per_page=100",
                    "-f",
                    f"page={page}",
                ]
            )
            payload = json.loads(raw) if raw.strip() else {}
            items = payload.get("items", []) if isinstance(payload, dict) else []
            if not isinstance(items, list) or not items:
                break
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
                pr_num = int(m.group(3))
                slug = f"{owner}/{name}"
                if (slug, pr_num) in seen_keys:
                    continue
                seen_keys.add((slug, pr_num))
                pr_meta = item.get("pull_request") or {}
                merged_at = pr_meta.get("merged_at")
                closed_at = item.get("closed_at")
                state = (
                    "MERGED" if merged_at else ("OPEN" if item.get("state") == "open" else "CLOSED")
                )
                results.append(
                    {
                        "repo": slug,
                        "number": pr_num,
                        "title": str(item.get("title") or "")[:500],
                        "state": state,
                        "opened": str(item.get("created_at") or "")[:40],
                        "merged": str(merged_at)[:10] if merged_at else None,
                        "closed": str(closed_at)[:10] if (closed_at and not merged_at) else None,
                        "updated_at": str(item.get("updated_at") or "")[:40] or None,
                    }
                )
            if len(items) < 100:
                break
        return results

    def search_issues(
        self,
        repo: str,
        labels: tuple[str, ...] = ("good first issue", "help wanted"),
        limit: int = 10,
    ) -> list[dict[str, Any]]:
        """Search open issues in one repository by label via `gh search issues`."""
        owner, name = validate_repo_slug(repo)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise ValidationError(f"invalid search issue limit: {limit!r}")
        args = [
            "search",
            "issues",
            "--repo",
            f"{owner}/{name}",
            "--state",
            "open",
            "--json",
            "number,title,labels,assignees,updatedAt,url",
            "--limit",
            str(limit),
        ]
        for label in labels:
            if not isinstance(label, str) or not label.strip():
                raise ValidationError(f"invalid search label: {label!r}")
            args += ["--label", label.strip()]

        raw = self._run_gh(args)
        try:
            payload = json.loads(raw) if raw.strip() else []
        except json.JSONDecodeError as exc:
            raise GitHubError("failed to parse gh search issues output") from exc
        if not isinstance(payload, list):
            raise GitHubError("unexpected response from gh search issues")

        results: list[dict[str, Any]] = []
        for item in payload:
            if not isinstance(item, dict):
                continue
            number = item.get("number")
            if isinstance(number, bool) or not isinstance(number, int) or number < 1:
                continue
            raw_labels = item.get("labels") or []
            raw_assignees = item.get("assignees") or []
            label_names = tuple(
                str(entry.get("name") if isinstance(entry, dict) else entry)
                for entry in (raw_labels if isinstance(raw_labels, list) else [])
            )
            assignee_names = tuple(
                str(entry.get("login") if isinstance(entry, dict) else entry)
                for entry in (raw_assignees if isinstance(raw_assignees, list) else [])
            )
            results.append(
                {
                    "number": number,
                    "title": str(item.get("title") or "")[:500],
                    "labels": label_names,
                    "assignees": assignee_names,
                    "updated_at": str(item.get("updatedAt") or "")[:40],
                    "url": str(item.get("url") or "")[:500],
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
                "state,mergedAt,closedAt,reviewDecision,statusCheckRollup,headRefName,headRepositoryOwner,updatedAt",
            ]
        )
        return json.loads(raw)

    def fetch_pr_feedback(self, repo: str, number: int) -> dict[str, Any]:
        """Fetch bounded review decisions, comments, inline review comments, and failing checks."""
        owner, name = validate_repo_slug(repo)
        if isinstance(number, bool) or not isinstance(number, int) or number < 1:
            raise ValidationError(f"invalid PR number: {number!r}")

        view_raw = self._run_gh(
            [
                "pr",
                "view",
                str(number),
                "--repo",
                f"{owner}/{name}",
                "--json",
                "title,reviewDecision,reviews,comments,statusCheckRollup,headRefName,headRepositoryOwner",
            ]
        )
        view = json.loads(view_raw) if view_raw.strip() else {}
        if not isinstance(view, dict):
            view = {}

        head_owner_raw = view.get("headRepositoryOwner")
        if isinstance(head_owner_raw, dict):
            head_repo_owner = str(head_owner_raw.get("login") or "")[:100] or None
        elif isinstance(head_owner_raw, str):
            head_repo_owner = head_owner_raw[:100] or None
        else:
            head_repo_owner = None

        reviews: list[str] = []
        for rev in (view.get("reviews") or [])[-10:]:
            if not isinstance(rev, dict):
                continue
            state = str(rev.get("state") or "").upper()
            body = str(rev.get("body") or "").strip()[:1000]
            if body or state in {"CHANGES_REQUESTED", "COMMENTED"}:
                reviews.append(f"[{state}] {body}" if body else f"[{state}]")

        comments: list[str] = []
        for com in (view.get("comments") or [])[-10:]:
            if not isinstance(com, dict):
                continue
            body = str(com.get("body") or "").strip()[:1000]
            if body:
                comments.append(body)

        failing_checks: list[str] = []
        for chk in view.get("statusCheckRollup") or []:
            if not isinstance(chk, dict):
                continue
            concl = str(chk.get("conclusion") or chk.get("state") or "").upper()
            if concl in {"FAILURE", "TIMED_OUT", "ERROR", "ACTION_REQUIRED"}:
                cname = str(chk.get("name") or chk.get("context") or "check")[:120]
                failing_checks.append(f"{cname}: {concl}")

        inline_comments: list[str] = []
        try:
            inline_raw = self._run_gh(
                ["api", f"repos/{owner}/{name}/pulls/{number}/comments?per_page=30"]
            )
            inline_items = json.loads(inline_raw) if inline_raw.strip() else []
            if isinstance(inline_items, list):
                for ic in inline_items[-15:]:
                    if not isinstance(ic, dict):
                        continue
                    path = str(ic.get("path") or "")[:200]
                    line = ic.get("line") or ic.get("original_line") or ""
                    body = str(ic.get("body") or "").strip()[:800]
                    if body:
                        loc = f"{path}:{line}" if line else path
                        inline_comments.append(f"{loc}: {body}")
        except GitHubNotFoundError:
            pass
        except json.JSONDecodeError as exc:
            raise GitHubError(
                f"malformed inline review comments response for {owner}/{name}#{number}"
            ) from exc

        return {
            "title": str(view.get("title") or "")[:500],
            "head_ref": str(view.get("headRefName") or "")[:200] or None,
            "head_repo_owner": head_repo_owner,
            "review_decision": str(view.get("reviewDecision") or "NONE").upper(),
            "reviews": reviews,
            "comments": comments,
            "inline_comments": inline_comments,
            "failing_checks": failing_checks,
        }

    def fetch_repo_policy_files(self, repo: str) -> dict[str, str]:
        """Fetch common contributing / AI-policy files from a target repo via GitHub API.

        Only HTTP 404 Not Found is treated as file absence; all other GitHub API errors
        (rate limits, 401/403, 5xx, timeouts) propagate so callers fail closed.
        """
        owner, name = validate_repo_slug(repo)
        candidates = (
            "CONTRIBUTING.md",
            "contributing.md",
            ".github/CONTRIBUTING.md",
            "docs/CONTRIBUTING.md",
            "AI_POLICY.md",
            ".github/AI_POLICY.md",
            "AGENTS.md",
            "CLAUDE.md",
            "POLICY.md",
            "README.md",
            ".github/PULL_REQUEST_TEMPLATE.md",
            ".github/pull_request_template.md",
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
            except GitHubNotFoundError:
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
            [
                "api",
                f"repos/{owner}/{name}/pulls/{pr_number}/files",
                "--paginate",
                "--jq",
                ".[].filename",
            ]
        )
        stripped = files_raw.strip()
        filenames: list[str] = []
        if stripped.startswith("["):
            parsed = json.loads(stripped)
            if isinstance(parsed, list):
                filenames = [
                    str(entry.get("filename") or "") for entry in parsed if isinstance(entry, dict)
                ]
        elif stripped:
            filenames = [line.strip() for line in stripped.splitlines() if line.strip()]
        if not filenames:
            raise ValidationError("progress PR has no changed files")
        for rel in filenames:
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
