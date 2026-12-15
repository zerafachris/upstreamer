"""Shared input, slug, path, schema, and size validation for upstreamer."""

from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

SLUG_PART_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
DATE_DIR_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
DIGEST_IMAGE_RE = re.compile(r"^[A-Za-z0-9._/-]+(?::[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$")
BRANCH_FORBIDDEN_RE = re.compile(r"[\x00-\x20\x7f~^:?*\[\\]|\.\.|@\{|//")
GH_BIN_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
GH_BIN_PATH_RE = re.compile(r"^/[A-Za-z0-9._/@+-]+$")

PROTECTED_BRANCHES: frozenset[str] = frozenset(
    {"main", "master", "release", "staging", "stage", "stg", "production", "prd"}
)

STATE_FILES = frozenset(
    {
        "state/prs.json",
        "state/queue.json",
        "state/excluded.json",
        "state/usage.json",
        "state/lock.json",
    }
)
TASK_FILENAMES = frozenset({"SPEC.md", "NOTES.md", "DONE.md"})

MAX_STATE_BYTES = 1 * 1024 * 1024  # 1 MiB
MAX_TASK_DOC_BYTES = 64 * 1024  # 64 KiB
MAX_RUN_REPORT_BYTES = 64 * 1024  # 64 KiB
MAX_README_BYTES = 512 * 1024  # 512 KiB

STATE_SCHEMAS: dict[str, dict[str, Any]] = {
    "state/prs.json": {
        "type": "array",
        "items": {
            "type": "object",
            "additionalProperties": False,
            "required": ["repo", "number", "title", "state", "opened"],
            "properties": {
                "repo": {"type": "string", "minLength": 3, "maxLength": 200},
                "number": {"type": "integer", "minimum": 1},
                "title": {"type": "string", "maxLength": 500},
                "state": {"type": "string", "enum": ["OPEN", "MERGED", "CLOSED"]},
                "opened": {"type": "string", "minLength": 10, "maxLength": 40},
                "merged": {"type": ["string", "null"], "maxLength": 40},
                "closed": {"type": ["string", "null"], "maxLength": 40},
                "ci_status": {
                    "type": ["string", "null"],
                    "enum": ["PASS", "FAIL", "PENDING", "UNKNOWN", None],
                },
                "review_status": {
                    "type": ["string", "null"],
                    "enum": ["APPROVED", "CHANGES_REQUESTED", "COMMENTED", "PENDING", "NONE", None],
                },
                "branch": {"type": ["string", "null"], "maxLength": 200},
                "issue": {"type": ["integer", "null"], "minimum": 1},
                "confidence": {"type": ["integer", "null"], "minimum": 1, "maximum": 10},
                "updated_at": {"type": ["string", "null"], "maxLength": 40},
                "last_checked_at": {"type": ["string", "null"], "maxLength": 40},
            },
        },
    },
    "state/queue.json": {
        "type": "array",
        "items": {
            "type": "object",
            "additionalProperties": False,
            "required": ["id", "kind", "repo", "title", "score", "status"],
            "properties": {
                "id": {"type": "string", "minLength": 1, "maxLength": 120},
                "kind": {"type": "string", "enum": ["contribute", "maintain"]},
                "repo": {"type": "string", "minLength": 3, "maxLength": 200},
                "title": {"type": "string", "maxLength": 500},
                "score": {"type": "number", "minimum": 0, "maximum": 100},
                "status": {
                    "type": "string",
                    "enum": ["pending", "in_progress", "blocked", "done", "dropped"],
                },
                "issue": {"type": ["integer", "null"], "minimum": 1},
                "pr_number": {"type": ["integer", "null"], "minimum": 1},
                "attempts": {"type": "integer", "minimum": 0},
                "updated_at": {"type": ["string", "null"], "maxLength": 40},
            },
        },
    },
    "state/excluded.json": {
        "type": "array",
        "items": {
            "type": "object",
            "additionalProperties": False,
            "required": ["repo", "reason", "added_at"],
            "properties": {
                "repo": {"type": "string", "minLength": 3, "maxLength": 200},
                "reason": {"type": "string", "minLength": 1, "maxLength": 300},
                "added_at": {"type": "string", "minLength": 10, "maxLength": 40},
            },
        },
    },
    "state/usage.json": {
        "type": "object",
        "additionalProperties": False,
        "required": ["agents"],
        "properties": {
            "agents": {
                "type": "object",
                "additionalProperties": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "limit_hits": {"type": "integer", "minimum": 0},
                        "reset_at": {"type": ["string", "null"], "maxLength": 40},
                        "consecutive_failures": {"type": "integer", "minimum": 0},
                        "last_error": {"type": ["string", "null"], "maxLength": 200},
                    },
                },
            }
        },
    },
    "state/lock.json": {
        "oneOf": [
            {"type": "object", "maxProperties": 0, "additionalProperties": False},
            {
                "type": "object",
                "additionalProperties": False,
                "required": ["run_id", "runner_id", "started", "expires"],
                "properties": {
                    "run_id": {"type": "string", "minLength": 1, "maxLength": 120},
                    "runner_id": {"type": "string", "minLength": 1, "maxLength": 120},
                    "started": {"type": "string", "minLength": 10, "maxLength": 40},
                    "expires": {"type": "string", "minLength": 10, "maxLength": 40},
                },
            },
        ]
    },
}

_STATE_VALIDATORS = {rel: Draft202012Validator(schema) for rel, schema in STATE_SCHEMAS.items()}


class ValidationError(ValueError):
    """Raised when untrusted input, config, or progress-repo data fails validation."""


def is_valid_slug_part(part: str) -> bool:
    """Return True if part matches strict slug rules (no '.', '..', or leading '-')."""
    if not part or part in {".", ".."} or part.startswith("-"):
        return False
    return bool(SLUG_PART_RE.fullmatch(part))


def validate_slug_part(part: str, label: str = "slug") -> str:
    if not is_valid_slug_part(part):
        raise ValidationError(f"invalid {label}: {part!r}")
    return part


def validate_repo_slug(repo: str) -> tuple[str, str]:
    """Validate 'owner/repo' and return (owner, repo)."""
    if not isinstance(repo, str) or repo.count("/") != 1:
        raise ValidationError(f"invalid repository slug: {repo!r}")
    owner, name = repo.split("/", 1)
    validate_slug_part(owner, "repository owner")
    validate_slug_part(name, "repository name")
    return owner, name


def validate_branch_name(branch: str) -> str:
    """Validate a git branch name against traversal, flag injection, and ref syntax hazards."""
    if (
        not branch
        or branch.startswith("-")
        or branch.startswith("/")
        or branch.endswith("/")
        or branch.endswith(".")
        or branch.endswith(".lock")
        or BRANCH_FORBIDDEN_RE.search(branch)
    ):
        raise ValidationError(f"invalid branch name: {branch!r}")
    for seg in branch.split("/"):
        if not seg or seg in {".", ".."} or seg.startswith("."):
            raise ValidationError(f"invalid branch name segment: {branch!r}")
    return branch


def validate_fork_push_branch(branch: str) -> str:
    """Validate a fork push target branch and block protected default/release branch names."""
    valid = validate_branch_name(branch)
    if valid.lower() in PROTECTED_BRANCHES:
        raise ValidationError(f"refusing to push to protected branch: {valid!r}")
    return valid


def validate_gh_bin(gh_bin: str) -> str:
    """Validate a GitHub CLI executable name or absolute path against flag/shell injection."""
    if not isinstance(gh_bin, str) or not gh_bin or gh_bin.startswith("-"):
        raise ValidationError(f"invalid gh_bin: {gh_bin!r}")
    if gh_bin.startswith("/"):
        parts = gh_bin.split("/")
        if ".." in parts or not GH_BIN_PATH_RE.fullmatch(gh_bin):
            raise ValidationError(f"invalid gh_bin path: {gh_bin!r}")
        return gh_bin
    if not GH_BIN_NAME_RE.fullmatch(gh_bin):
        raise ValidationError(f"invalid gh_bin executable name: {gh_bin!r}")
    return gh_bin


def validate_progress_repo_url(url: str, *, write_back: str) -> str:
    """Validate progress_repo_url scheme for the configured write_back mode."""
    if not isinstance(url, str) or not url.strip():
        raise ValidationError("progress_repo_url cannot be empty")
    cleaned = url.strip()
    if cleaned.startswith("-") or any(c.isspace() or ord(c) < 0x20 for c in cleaned):
        raise ValidationError("progress_repo_url contains disallowed whitespace or leading dash")
    lower = cleaned.lower()
    if lower.startswith("ext::"):
        raise ValidationError("progress_repo_url cannot use ext:: transport")
    if lower.startswith("http://"):
        raise ValidationError("progress_repo_url cannot use insecure http://")
    if write_back == "direct":
        if lower.startswith("https://"):
            raise ValidationError(
                "direct write_back requires an SSH progress_repo_url (not https://)"
            )
        if not (
            lower.startswith("ssh://") or cleaned.startswith("git@") or cleaned.startswith("/")
        ):
            raise ValidationError(
                "direct write_back requires an SSH URL (git@... or ssh://...) or local path"
            )
    elif write_back == "pr":
        if not (lower.startswith("https://") or cleaned.startswith("/")):
            raise ValidationError("pr write_back requires an https:// progress_repo_url")
    return cleaned


def validate_digest_image(image: str) -> str:
    """Ensure a container image reference is pinned by an explicit @sha256: digest."""
    if not isinstance(image, str) or not DIGEST_IMAGE_RE.fullmatch(image):
        raise ValidationError(f"container image must be pinned by @sha256 digest: {image!r}")
    return image


def is_allowed_progress_path(rel_path: str) -> bool:
    """Check whether a POSIX relative path is allowed inside the progress repo."""
    if not rel_path or rel_path.startswith("/") or "\\" in rel_path:
        return False
    parts = rel_path.split("/")
    if any(p in {"", ".", ".."} for p in parts):
        return False
    if rel_path == "README.md":
        return True
    if rel_path in STATE_FILES:
        return True
    if len(parts) == 3 and parts[0] == "tasks":
        return is_valid_slug_part(parts[1]) and parts[2] in TASK_FILENAMES
    if len(parts) == 3 and parts[0] == "runs":
        if not DATE_DIR_RE.fullmatch(parts[1]):
            return False
        filename = parts[2]
        if not filename.endswith(".md"):
            return False
        stem = filename[:-3]
        return is_valid_slug_part(stem)
    return False


def max_bytes_for_progress_path(rel_path: str) -> int:
    if rel_path == "README.md":
        return MAX_README_BYTES
    if rel_path in STATE_FILES:
        return MAX_STATE_BYTES
    if rel_path.startswith("tasks/"):
        return MAX_TASK_DOC_BYTES
    if rel_path.startswith("runs/"):
        return MAX_RUN_REPORT_BYTES
    raise ValidationError(f"path not allowlisted: {rel_path!r}")


def validate_state_data(rel_path: str, data: Any) -> None:
    validator = _STATE_VALIDATORS.get(rel_path)
    if validator is None:
        raise ValidationError(f"unknown state file: {rel_path!r}")
    errors = sorted(validator.iter_errors(data), key=lambda e: list(e.path))
    if errors:
        first = errors[0]
        loc = ".".join(str(p) for p in first.path) or "<root>"
        raise ValidationError(f"{rel_path} schema error at {loc}: {first.message}")

    # Additional domain checks on repo slugs and ids.
    if rel_path in {"state/prs.json", "state/queue.json", "state/excluded.json"}:
        for idx, item in enumerate(data):
            try:
                validate_repo_slug(item["repo"])
            except ValidationError as exc:
                raise ValidationError(f"{rel_path}[{idx}]: {exc}") from exc
            if rel_path == "state/queue.json":
                validate_slug_part(item["id"], f"{rel_path}[{idx}].id")
    elif rel_path == "state/lock.json" and data:
        validate_slug_part(data["run_id"], "lock.run_id")
        validate_slug_part(data["runner_id"], "lock.runner_id")
        for ts_field in ("started", "expires"):
            raw_ts = str(data[ts_field]).replace("Z", "+00:00")
            try:
                datetime.fromisoformat(raw_ts)
            except ValueError as exc:
                raise ValidationError(
                    f"state/lock.json invalid ISO timestamp in {ts_field}: {data[ts_field]!r}"
                ) from exc


def validate_progress_repo(repo_dir: Path) -> list[str]:
    """Validate every file in a progress repo clone. Returns list of violations (empty if clean)."""
    violations: list[str] = []
    if not repo_dir.is_dir():
        return [f"progress repo directory does not exist: {repo_dir}"]

    root = repo_dir.resolve()
    for path in sorted(root.rglob("*")):
        rel_parts = path.relative_to(root).parts
        if rel_parts and rel_parts[0] == ".git":
            continue
        rel_posix = "/".join(rel_parts)

        if path.is_symlink():
            violations.append(f"symlink forbidden in progress repo: {rel_posix}")
            continue
        if path.is_dir():
            if rel_parts[0] == ".github":
                violations.append("forbidden .github directory in progress repo")
            continue

        if not is_allowed_progress_path(rel_posix):
            violations.append(f"path outside progress repo allowlist: {rel_posix}")
            continue

        size = path.stat().st_size
        limit = max_bytes_for_progress_path(rel_posix)
        if size > limit:
            violations.append(f"file exceeds size limit ({size} > {limit} bytes): {rel_posix}")
            continue

        if rel_posix in STATE_FILES:
            try:
                parsed = json.loads(path.read_text(encoding="utf-8"))
                validate_state_data(rel_posix, parsed)
            except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValidationError) as exc:
                violations.append(f"invalid state file {rel_posix}: {exc}")

    return violations


FORBIDDEN_SCRATCH_ROOTS = frozenset(
    {Path("/"), Path("/tmp"), Path("/var/tmp")}  # noqa: S108
)
FORBIDDEN_SCRATCH_PREFIXES = (
    Path("/tmp").resolve(),  # noqa: S108
    Path("/var/tmp").resolve(),  # noqa: S108
)


def is_forbidden_scratch_path(path: Path) -> bool:
    """Return True if path is /, /tmp, /var/tmp, or inside /tmp or /var/tmp."""
    resolved = path.resolve()
    if resolved == Path("/"):
        return True
    return any(
        resolved == pref or resolved.is_relative_to(pref) for pref in FORBIDDEN_SCRATCH_PREFIXES
    )


def is_forbidden_agent_config_dir(path: Path, *, home_dir: Path | None = None) -> bool:
    """Return True if agent config_dir points at broad host roots or SSH key directories."""
    resolved = path.resolve()
    home_res = (home_dir if home_dir is not None else Path.home()).resolve()
    exact_forbidden = {
        Path("/"),
        Path("/etc").resolve(),
        Path("/home").resolve(),
        Path("/Users").resolve(),
        Path("/root").resolve(),
        Path("/srv").resolve(),
        Path("/tmp").resolve(),  # noqa: S108
        Path("/var/tmp").resolve(),  # noqa: S108
        home_res,
    }
    if resolved in exact_forbidden:
        return True
    if ".ssh" in resolved.parts:
        return True
    # Reject direct user home roots (/home/<user>, /Users/<user>) and top-level /srv/<dir>.
    parts = resolved.parts
    if len(parts) == 3 and parts[0] == "/" and parts[1] in {"home", "Users", "srv"}:
        return True
    return False


def validate_scratch_subdir(
    scratch_root: Path,
    slug: str,
    *,
    forbidden_roots: list[Path] | None = None,
) -> Path:
    """Resolve and validate <scratch_root>/<slug> for container /work mounting."""
    validate_slug_part(slug, "scratch slug")
    root = scratch_root.resolve()
    if is_forbidden_scratch_path(root):
        raise ValidationError(f"scratch root cannot be system root or under temp dir: {root}")
    target = (root / slug).resolve()
    try:
        target.relative_to(root)
    except ValueError as exc:
        raise ValidationError(f"scratch path escapes scratch root: {target}") from exc
    if target == root:
        raise ValidationError("scratch subdir cannot equal scratch root")

    for forbidden in forbidden_roots or []:
        f_resolved = forbidden.resolve()
        if target == f_resolved or f_resolved in target.parents or target in f_resolved.parents:
            raise ValidationError(f"scratch dir {target} overlaps forbidden path {f_resolved}")
    return target


def fence_untrusted(label: str, text: str, *, max_bytes: int = 16_384) -> str:
    """Bound and fence untrusted text so prompts treat it strictly as data."""
    safe_label = re.sub(r"[^A-Za-z0-9_.:/-]", "_", label)[:80]
    raw = text.encode("utf-8", errors="replace")
    truncated = False
    if len(raw) > max_bytes:
        raw = raw[:max_bytes]
        truncated = True
    clean = raw.decode("utf-8", errors="ignore")
    # Neutralize any forged closing fence inside untrusted content.
    clean = clean.replace("<<<END_UNTRUSTED_DATA", "<<<_END_UNTRUSTED_DATA")
    clean = clean.replace("<<<BEGIN_UNTRUSTED_DATA", "<<<_BEGIN_UNTRUSTED_DATA")
    suffix = "\n[truncated]" if truncated else ""
    return (
        f"<<<BEGIN_UNTRUSTED_DATA label={safe_label}>>>\n"
        f"{clean}{suffix}\n"
        f"<<<END_UNTRUSTED_DATA label={safe_label}>>>"
    )
