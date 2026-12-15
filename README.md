<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/hero-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="./docs/assets/hero-light.svg">
    <img alt="upstreamer — Small, verifiable OSS contributions from rootless Podman sandboxes." src="./docs/assets/hero-light.svg" width="100%">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/zerafachris/upstreamer/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/zerafachris/upstreamer/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/zerafachris/upstreamer/releases"><img alt="Release v0.1.0" src="https://img.shields.io/badge/release-v0.1.0-0F766E?style=flat-square"></a>
  <a href="https://www.python.org/"><img alt="Python >=3.12" src="https://img.shields.io/badge/python-%3E%3D3.12-0F766E?style=flat-square"></a>
  <a href="./LICENSE"><img alt="License MIT" src="https://img.shields.io/badge/license-MIT-24292F?style=flat-square"></a>
</p>

Automated open-source contribution runner using rootless containerized AI coding agents and a git-backed progress repository.

> **This repository is maintained entirely by an AI software factory.** All commits here are written by the
> factory. Open an issue with what you want changed, and the factory will triage, implement, review and ship it as
> soon as possible. Releases are cut from `main` in batches, not for every change — and only when new pull requests
> have landed since the last one.

## Architecture

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/architecture-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="./docs/assets/architecture-light.svg">
    <img alt="upstreamer host control plane and rootless Podman trust boundary diagram" src="./docs/assets/architecture-light.svg" width="100%">
  </picture>
</p>

## Overview

`upstreamer` orchestrates small, verifiable open-source contributions and pull-request maintenance from a local control file (`upstreamer.yaml`) while keeping untrusted upstream code isolated inside rootless Podman containers:

- **Host runner vs. container sandbox:** GitHub API calls, git pushes, policy checks, and leak scanning run on the host; upstream code inspection, dependency installs, AI coding agents, and test suites execute inside hardened rootless Podman containers (`--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--read-only`, `--userns=keep-id`, digest-pinned `@sha256:...` images).
- **Split network phases:** Dependency installation runs with outbound network access into an isolated host dependency directory mounted read-only (`/opt/upstreamer-deps:ro`) during offline test execution (`--network=none`). Upstream `.git` is over-mounted read-only inside agent containers, and repo-level agent config files are stripped before agent execution and restored before committing.
- **Mandatory policy & safety gates:** Every target repository is checked fail-closed for AI-contribution bans and CLA requirements before cloning, and again locally after cloning. Protected branches (`main`, `master`, `release`, `staging`, `stage`, `stg`, `production`, `prd`) and `.github/workflows/` edits are refused.
- **Outbound leak scanner:** Every staged diff, commit blob, commit message, author header, PR title/body, comment, task note, and run report is scanned for secrets, non-noreply emails, private/link-local/loopback IPv4/IPv6 addresses, internal DNS suffixes, host paths, and optional private deny-list rules before leaving the runner.
- **Git progress repository:** Tracks PR state (`state/prs.json`), task queue (`state/queue.json`), exclusions (`state/excluded.json`), agent usage (`state/usage.json`), shared run lock (`state/lock.json`), task notes (`tasks/`), run logs (`runs/`), and an auto-generated showcase section in `README.md`.

## Prerequisites

- **Python** `>= 3.12`
- **Rootless Podman** (`podman` reachable via `CONTAINER_HOST` or `XDG_RUNTIME_DIR`)
- **Git** (`git`)
- **GitHub CLI** (`gh`, or a custom validated wrapper configured via `gh_bin`)

## Installation

Dependencies are hash-pinned for reproducible installs.

Runtime install:

```bash
python3 -m venv .venv
.venv/bin/pip install --require-hashes -r requirements.txt
.venv/bin/pip install --no-deps --no-build-isolation .
```

Development / editable install:

```bash
python3 -m venv .venv
.venv/bin/pip install --require-hashes -r requirements-dev.txt
.venv/bin/pip install --no-deps --no-build-isolation -e .
```

## CLI Usage

```text
upstreamer [--version] <command> [options]
```

Common flags on subcommands:

- `--config PATH` — Path to the local control file (`upstreamer.yaml`, outside the progress repo).
- `--progress-dir PATH` — Local checkout directory for the progress repository (defaults to `<sandbox.scratch>/../progress`).

Commands:

| Command | Description |
|---|---|
| `upstreamer doctor --config <path>` | Verify config schema, sandbox preflight, progress-repo allowlist/schemas, SSH deploy-key/host-key setup, and GitHub token scopes. |
| `upstreamer init --config <path>` | Initialize the progress repository skeleton (`state/*.json`, `README.md` showcase markers) in `--progress-dir`. |
| `upstreamer run --config <path> [--mode cron] [--dry-run]` | Run one scheduled contribution/maintenance cycle. `--dry-run` skips fork pushes, PR creation/comments, and progress-repo pushes. |
| `upstreamer status --config <path>` | Print a summary of tracked PRs, pending queue items, exclusions, and lock state. |
| `upstreamer readme --config <path> [--write]` | Render the `README.md` showcase block (prints to stdout, or updates `README.md` in place with `--write`). |
| `upstreamer schedule --config <path> [--every 6h] [--install]` | Print a systemd user service/timer and a crontab line that run `upstreamer run --mode cron`. `--install` writes the unit files under `$XDG_CONFIG_HOME/systemd/user` (default `~/.config/systemd/user`) and prints the `systemctl --user` enable commands; it never invokes `systemctl` itself. |
| `upstreamer discover --config <path> [--dry-run]` | Search `tiers:` repos for `good first issue` / `help wanted` issues and enqueue pending `contribute` tasks in `state/queue.json`. `--dry-run` prints candidates and scores without writing or pushing state. |

## Configuration

Start from [`examples/upstreamer.yaml`](examples/upstreamer.yaml). Store your real control file locally—never inside the progress repository.

Key sections:

- `identity`: `github_user` and `commit_email` (must use `@users.noreply.github.com`).
- `runner_id`: Identifier recorded in `state/lock.json`.
- `progress_repo` / `progress_repo_url`: `<owner>/<repo>` slug for the progress repository and optional explicit remote URL.
- `write_back`:
  - `direct`: Pushes progress commits directly to `main` via SSH deploy key (`ssh_key_file` required for SSH URLs; `GH_TOKEN`/`GITHUB_TOKEN` must be scoped to public repos only).
  - `pr`: Opens and merges allowlisted progress-repo PRs using a fine-grained single-repo token (`UPSTREAMER_PROGRESS_TOKEN`), isolated from the public OSS token (`GH_TOKEN`).
- `ssh_key_file` & `known_hosts_file`: In `direct` mode, `ssh_key_file` pins the SSH deploy key (`IdentitiesOnly=yes`, `SSH_AUTH_SOCK` stripped). Set `known_hosts_file` to a file containing pinned GitHub SSH host keys to enforce `StrictHostKeyChecking=yes` instead of `accept-new`.
- `gh_bin`: Optional path or command name for the GitHub CLI binary (defaults to `gh`).
- `agents`: Ordered fallback list of digest-pinned agent container definitions (`name`, `image`, `command`, `config_dir`).
- `modes`: `cron` (`time_budget_min`, `max_new_prs`, `max_followups`); `night` is reserved for a future release and currently disabled.
- `caps` & `mix`: Rate caps (`new_prs_24h`, `open_prs_per_repo`, `repo_cooldown_days`, `min_confidence`) and contribute/maintain task ratio.
- `sandbox`: Container engine (`podman`), `scratch` path (must not be `/tmp` or `/var/tmp`), digest-pinned `test_image`, `memory`, `cpus`, `pids`, `timeout_min`, and `preflight` thresholds.
- `exclusions` & `targets`: Excluded orgs, excluded email domains, optional `deny_list_file`, topic filters, and excluded repos.
- `tiers` (optional): Tier-weighted candidate discovery. Each tier has a unique `name` (`[A-Za-z0-9_.-]`, 1-60 chars), a `weight` (`> 0`, `<= 10`), and a list of `owner/name` repos; a repo may appear in only one tier. `upstreamer discover` (and cron auto-discovery when the contribute queue is empty) queries `gh search issues` per tier repo, skips assigned issues, excluded repos, and issue ids already in `state/queue.json`, caps 5 enqueued candidates per tier per run, and scores each candidate `round(weight * 10 * recency, 2)` where recency is `1.0` for issues updated within 7 days, `0.7` within 30 days, else `0.4`. Tiers rotate by oldest last PR derived from `state/prs.json` (tiers with no PRs first; ties broken by higher weight, then name).

### Scheduling (`upstreamer schedule`)

`upstreamer schedule --config <path>` prints a `upstreamer.service` + `upstreamer.timer` systemd user unit pair (`OnUnitActiveSec=<interval>`, `Persistent=true`) and one crontab line, with the Python executable and config path resolved to absolute paths and shell-quoted. `--every` accepts `<int><h|m>` (for example `6h` or `90m`; default `6h`) and rejects anything else. With `--install`, the two unit files are written (mode `0644`) under `$XDG_CONFIG_HOME/systemd/user/` or `~/.config/systemd/user/` — never under `/tmp` or `/var/tmp` — and the two `systemctl --user` commands to run are printed; the command does not execute `systemctl`.

### Pinning GitHub SSH Host Keys (`direct` mode)

Fetch GitHub's published host keys from `https://api.github.com/meta` (`ssh_keys`) or `ssh-keyscan` verified against GitHub's published fingerprints, save them to a read-only file, and point `known_hosts_file` at it:

```yaml
write_back: direct
ssh_key_file: /etc/example/progress_deploy_key
known_hosts_file: /etc/example/github_known_hosts
```

## Environment Variables

| Variable | Purpose |
|---|---|
| `GH_TOKEN` / `GITHUB_TOKEN` | GitHub token for public OSS operations (forking, PRs, comments, repo inspection). Must not carry broad private scopes (`repo`, `workflow`, `admin:org`, etc.). |
| `UPSTREAMER_PROGRESS_TOKEN` | Optional fine-grained single-repo token used exclusively for `write_back: pr` operations on `progress_repo`. |
| `UPSTREAMER_DENY_LIST` | Optional path to a newline-separated private deny-list file used by `scripts/leak_check.py`. |
| `CONTAINER_HOST` / `XDG_RUNTIME_DIR` | Rootless Podman socket discovery on the host. |

## Progress Repository Layout

Only allowlisted paths are permitted inside the progress repository:

- `README.md` — Contains `<!-- upstreamer:start -->` and `<!-- upstreamer:end -->` markers updated automatically.
- `state/prs.json`, `state/queue.json`, `state/excluded.json`, `state/usage.json`, `state/lock.json` — JSON-schema-validated state files. Each open PR entry may carry `last_checked_at`: the refresh audit queries at most `modes.cron.max_followups` (default `10`) least-recently-checked open PRs per run (missing/empty first), stamps `last_checked_at` on every attempted audit including failures, and leaves unselected PRs' stored `ci_status`/`review_status` untouched.
- `tasks/<task-id>/{SPEC,NOTES,DONE}.md` — Bounded markdown notes per task.
- `runs/<YYYY-MM-DD>/<run-id>.md` — Per-run summary reports.

## Development & Verification

```bash
python3 scripts/leak_check.py .
ruff check .
ruff format --check .
pytest
```

## License

MIT — see [`LICENSE`](LICENSE).
