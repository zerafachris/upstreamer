# 2026-12-15 — Close the 3 oss-hunter parity gaps in upstreamer

Status: approved by user 2026-12-15. Owner: delivery agent.

## Intent

Replace `zerafachris/oss-contributor` (prompt + state repo, cloud 6h runs) with
`upstreamer`. Three gaps block the swap: no scheduler, no domain weighting /
candidate discovery, and no bounded PR-audit rotation. This spec closes those
three so `upstreamer` can run unattended.

## Goals

1. `upstreamer schedule` emits (and optionally installs) a host timer that runs
   `upstreamer run --mode cron`.
2. Tier-weighted candidate discovery enqueues `pending` contribute tasks.
3. Open-PR refresh/audit is bounded to the N least-recently-checked PRs via a
   persisted cursor in `state/prs.json`.

## Non-goals

- No blog/LinkedIn/GitHub-profile scraping (oss-hunter Phase 0 stays manual).
- No new state files beyond `state/prs.json` (no `phase2_cursor.json` clone).
- No daemon / `loop` command. No new runtime dependencies.
- No changes to existing policy, leak-scan, sandbox, or write-back behaviour.

## Constraints

- Python >= 3.12, deps stay `PyYAML`, `jsonschema` only.
- `state/prs.json` and `state/queue.json` schemas are
  `additionalProperties: false` — add fields deliberately in
  `src/upstreamer/validate.py`.
- `ruff check .`, `ruff format --check .`, `python3 scripts/leak_check.py .`,
  `pytest` must pass (CI runs these).
- All new output passes `Scanner.scrub` / leak rules (no host paths, no
  non-noreply emails, no private IPs).

## 1. Scheduling — `upstreamer schedule`

CLI: `upstreamer schedule --config PATH [--every 6h] [--install]`

- `--every`: duration parsed from `<int><h|m>` (e.g. `6h`, `90m`), default `6h`.
  Reuse/extend existing duration parsing if present; reject anything else.
- Without `--install`: print to stdout, labelled sections:
  1. systemd user units `upstreamer.service` + `upstreamer.timer`
     (`ExecStart=<abs python> -m upstreamer run --config <abs config path> --mode cron`,
     `OnCalendar=*:0/<interval>` or `OnUnitActiveSec=<interval>`; pick
     `OnUnitActiveSec` + `Persistent=true` under `[Timer]`).
  2. one crontab line (`<minute-minute>/<hour> * * * * <command>`).
- With `--install`: write both unit files under
  `$XDG_CONFIG_HOME/systemd/user/` (default `~/.config/systemd/user/`, dir
  must not be under `/tmp` or `/var/tmp`), mode 0644, then print the two
  commands to enable:
  `systemctl --user daemon-reload` and
  `systemctl --user enable --now upstreamer.timer`.
  Do NOT invoke systemctl itself.
- Config path and python executable are resolved to absolute paths; config path
  is quoted with `shlex.quote` where used in `ExecStart` and crontab.
- Add `schedule` to the CLI dispatch, README commands table, and argument
  parser with the same `--config` flag shape as other subcommands.

## 2. Domain weighting — `tiers:` + `upstreamer discover`

Config (`upstreamer.yaml`), new optional key, validated in `config.py` and the
config JSON schema:

```yaml
tiers:
  - name: data-eng          # unique, [A-Za-z0-9_.-], 1..60 chars
    weight: 1.0             # number, > 0, <= 10
    repos:                  # >= 0 valid owner/name slugs (validate_repo_slug)
      - dbt-labs/dbt-core
  - name: ai-tools
    weight: 0.8
    repos: [BerriAI/litellm]
```

- New `TierConfig(name, weight, repos)` and `ControlConfig.tiers: tuple[TierConfig, ...]`.
  Empty/omitted `tiers` = feature off; `discover` is a no-op with a clear message.
- Repo appearing in more than one tier is a config `ValidationError`.
- `targets.include_topics` stays as-is (unused); do not remove it.

CLI: `upstreamer discover --config PATH [--dry-run]`

- For each tier repo, call a new
  `GitHubClient.search_issues(repo, labels=("good first issue", "help wanted"), limit=10)`
  implemented with existing `gh search issues` shape used elsewhere in
  `github.py` (`--repo <repo> --state open --json number,title,labels,assignees,updatedAt,url`
  plus label filters; JSON parsed defensively, `GitHubError` on failure).
- Candidate filters: skip issues with any assignee; skip repos in
  `state/excluded.json` / `config.exclusions.orgs` / `targets.exclude_repos`;
  skip candidates already in `state/queue.json` (any status) with the same
  `contribute-<owner>-<name>-i<number>` id; cap 5 enqueued per tier per run.
- Score: `round(weight * 10 * recency, 2)` where `recency = 1.0` for issues
  updated <= 7 days ago, `0.7` for <= 30 days, else `0.4`. Clamp to `[0, 100]`.
- Enqueue `pending` contribute tasks in the existing `state/queue.json` schema
  (`id`, `kind: contribute`, `repo`, `title`, `score`, `status: pending`,
  `issue`, `attempts: 0`, `updated_at` ISO). No new fields.
- Tier rotation: before enqueueing, order tiers by "oldest last PR" derived
  from `state/prs.json` (`max(opened)` per repo mapped to its tier; tiers with
  no PRs sort first; tie-break by higher weight, then name). This mirrors
  oss-hunter's "longest without a PR".
- `--dry-run` prints the candidates/scores without writing `state/queue.json`
  and without progress-repo push.
- Auto-run: inside `CronRunner.run`, before `select_tasks`, if there are no
  `pending` contribute tasks in the queue and `config.tiers` is non-empty, call
  the same discover function; failures log a warning and never abort the run.
- Progress-repo write-back: the updated `state/queue.json` flows through the
  existing `_save_state_and_readme` path; no new allowed paths.

## 3. PR audit rotation — `last_checked_at`

- `state/prs.json` item schema: add optional
  `"last_checked_at": {"type": ["string", "null"], "maxLength": 40}`.
- `refresh_prs_and_queue`: for open PRs (after the existing exclusions), sort
  authored open PRs ascending by `str(pr.get("last_checked_at") or "")`
  (missing/empty first, then oldest); refresh at most
  `config.modes.cron.max_followups` (default from config, 10) of them via
  `fetch_pr_status`. Unselected PRs keep their stored `ci_status` /
  `review_status` and are not re-queried.
- Stamp `last_checked_at = now_iso` on every PR an audit was *attempted* for,
  including when `fetch_pr_status` raises (log warning as today) so a broken
  PR cannot stall rotation.
- Maintain-task enqueueing (attention detection) runs only over the refreshed
  batch, using the existing `needs_attention` / `already_handled` logic
  unchanged. Existing `maintain` cap (`max_followups`) applies at selection
  time as today.
- `refresh_prs_and_queue` gains a keyword-only `audit_batch: int | None = None`
  used by tests; production callers pass nothing and it defaults to
  `config.modes.cron.max_followups`.

## Tests (add to `tests/`, keep existing green)

- `test_schedule.py`: `--every` parsing (`6h`, `90m`, invalid rejected);
  unit + plist-free stdout contents include absolute exec path and config path;
  `--install` writes files under a tmp `XDG_CONFIG_HOME`, refuses `/tmp`/`/var/tmp`;
  no systemctl invocation.
- `test_discover.py`: tiers config validation (dup repo, bad weight, dup name,
  slug); tier rotation ordering from a fake `prs.json`; score/recency math;
  queue dedupe against existing ids and exclusions; per-tier cap 5; dry-run writes
  nothing; `run` auto-discovers only when pending contribute queue is empty;
  search failure does not crash `run`.
- `test_progress.py` / `test_audit_rotation.py`: schema accepts and rejects
  `last_checked_at`; `refresh_prs_and_queue` queries only the oldest N open PRs
  (assert via fake GitHubClient call log), stamps on attempt, stamps on failure,
  and leaves unselected PRs untouched.
- README: document `schedule`, `discover`, `tiers:`, and `last_checked_at`
  behaviour; add both commands to the CLI table; add `tiers:` to
  `examples/upstreamer.yaml`.
- Regenerate `requirements.txt`/`requirements-dev.txt` only if needed (no new
  deps expected).

## Acceptance

- `pytest`, `ruff check .`, `ruff format --check .`, `python3 scripts/leak_check.py .`
  all pass on the change.
- `upstreamer schedule --config examples/upstreamer.yaml` prints usable units.
- `upstreamer discover --config <real config> --dry-run` lists tier candidates.
- Open PRs refresh is bounded to 10 per run and rotates across runs.
- Change lands on `main` via PR; CI green.

## Open calls made by the design (not asked of the user)

- Scheduling = printed units + `--install` file write, no systemctl exec.
- Discovery scope = `gh search issues` on explicit tier repo lists only (no topic
  search, no scraping).
- Cursor lives on `prs.json` entries, not a separate state file.
