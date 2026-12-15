"""Load and validate the local trusted control configuration."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator

from upstreamer.validate import (
    ValidationError,
    is_forbidden_agent_config_dir,
    is_forbidden_scratch_path,
    validate_digest_image,
    validate_gh_bin,
    validate_progress_repo_url,
    validate_repo_slug,
    validate_slug_part,
)

NOREPLY_SUFFIX = "@users.noreply.github.com"
HHMM_RE = re.compile(r"^(?:[01]\d|2[0-3]):[0-5]\d$")
TIER_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,60}$")
MEMORY_RE = re.compile(r"^[1-9]\d*[kmgKMG]$")
EMAIL_DOMAIN_RE = re.compile(r"^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")

CONFIG_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": [
        "identity",
        "runner_id",
        "progress_repo",
        "agents",
        "modes",
        "caps",
        "mix",
        "sandbox",
        "write_back",
    ],
    "properties": {
        "identity": {
            "type": "object",
            "additionalProperties": False,
            "required": ["github_user", "commit_email"],
            "properties": {
                "github_user": {"type": "string", "minLength": 1, "maxLength": 100},
                "commit_email": {"type": "string", "minLength": 5, "maxLength": 200},
            },
        },
        "runner_id": {"type": "string", "minLength": 1, "maxLength": 100},
        "progress_repo": {"type": "string", "minLength": 3, "maxLength": 200},
        "progress_repo_url": {"type": ["string", "null"], "maxLength": 500},
        "ssh_key_file": {"type": ["string", "null"], "maxLength": 500},
        "known_hosts_file": {"type": ["string", "null"], "maxLength": 500},
        "gh_bin": {"type": "string", "minLength": 1, "maxLength": 300},
        "agents": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["name", "image", "command", "config_dir"],
                "properties": {
                    "name": {"type": "string", "minLength": 1, "maxLength": 64},
                    "image": {"type": "string", "minLength": 10, "maxLength": 300},
                    "command": {
                        "type": "array",
                        "minItems": 1,
                        "items": {"type": "string", "minLength": 1},
                    },
                    "config_dir": {"type": "string", "minLength": 1, "maxLength": 500},
                },
            },
        },
        "modes": {
            "type": "object",
            "additionalProperties": False,
            "required": ["cron"],
            "properties": {
                "cron": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "time_budget_min": {"type": "integer", "minimum": 1, "maximum": 720},
                        "max_new_prs": {"type": "integer", "minimum": 0, "maximum": 20},
                        "max_followups": {"type": "integer", "minimum": 0, "maximum": 50},
                    },
                },
                "night": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "until": {"type": "string", "minLength": 5, "maxLength": 5},
                        "max_new_prs": {"type": "integer", "minimum": 0, "maximum": 20},
                        "max_followups": {"type": "integer", "minimum": 0, "maximum": 50},
                    },
                },
            },
        },
        "caps": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "new_prs_24h": {"type": "integer", "minimum": 1, "maximum": 50},
                "open_prs_per_repo": {"type": "integer", "minimum": 1, "maximum": 10},
                "repo_cooldown_days": {"type": "integer", "minimum": 0, "maximum": 365},
                "min_confidence": {"type": "integer", "minimum": 1, "maximum": 10},
            },
        },
        "mix": {
            "type": "object",
            "additionalProperties": False,
            "required": ["contribute", "maintain"],
            "properties": {
                "contribute": {"type": "number", "minimum": 0, "maximum": 1},
                "maintain": {"type": "number", "minimum": 0, "maximum": 1},
            },
        },
        "sandbox": {
            "type": "object",
            "additionalProperties": False,
            "required": ["engine", "scratch"],
            "properties": {
                "engine": {"type": "string", "enum": ["podman"]},
                "scratch": {"type": "string", "minLength": 1, "maxLength": 500},
                "test_image": {"type": ["string", "null"], "maxLength": 300},
                "memory": {"type": "string", "minLength": 2, "maxLength": 16},
                "cpus": {"type": "number", "exclusiveMinimum": 0, "maximum": 64},
                "pids": {"type": "integer", "minimum": 32, "maximum": 8192},
                "timeout_min": {"type": "integer", "minimum": 1, "maximum": 180},
                "preflight": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "max_load1": {"type": "number", "exclusiveMinimum": 0},
                        "min_mem_available_mib": {"type": "integer", "minimum": 128},
                    },
                },
            },
        },
        "write_back": {"type": "string", "enum": ["direct", "pr"]},
        "exclusions": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "orgs": {"type": "array", "items": {"type": "string", "minLength": 1}},
                "email_domains": {"type": "array", "items": {"type": "string", "minLength": 3}},
                "deny_list_file": {"type": ["string", "null"], "maxLength": 500},
            },
        },
        "targets": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "include_topics": {"type": "array", "items": {"type": "string", "minLength": 1}},
                "exclude_repos": {"type": "array", "items": {"type": "string", "minLength": 3}},
            },
        },
        "tiers": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["name", "weight", "repos"],
                "properties": {
                    "name": {"type": "string", "minLength": 1, "maxLength": 60},
                    "weight": {"type": "number", "exclusiveMinimum": 0, "maximum": 10},
                    "repos": {
                        "type": "array",
                        "items": {"type": "string", "minLength": 3, "maxLength": 200},
                    },
                },
            },
        },
    },
}

_CONFIG_VALIDATOR = Draft202012Validator(CONFIG_SCHEMA)


@dataclass(frozen=True)
class IdentityConfig:
    github_user: str
    commit_email: str


@dataclass(frozen=True)
class AgentConfig:
    name: str
    image: str
    command: tuple[str, ...]
    config_dir: Path


@dataclass(frozen=True)
class CronModeConfig:
    time_budget_min: int = 45
    max_new_prs: int = 1
    max_followups: int = 10


@dataclass(frozen=True)
class NightModeConfig:
    until: str = "07:00"
    max_new_prs: int = 4
    max_followups: int = 20


@dataclass(frozen=True)
class ModesConfig:
    cron: CronModeConfig = field(default_factory=CronModeConfig)
    night: NightModeConfig = field(default_factory=NightModeConfig)


@dataclass(frozen=True)
class CapsConfig:
    new_prs_24h: int = 10
    open_prs_per_repo: int = 2
    repo_cooldown_days: int = 7
    min_confidence: int = 8


@dataclass(frozen=True)
class MixConfig:
    contribute: float = 0.5
    maintain: float = 0.5


@dataclass(frozen=True)
class PreflightConfig:
    max_load1: float = 12.0
    min_mem_available_mib: int = 2048


@dataclass(frozen=True)
class SandboxConfig:
    engine: str
    scratch: Path
    test_image: str | None = None
    memory: str = "2g"
    cpus: float = 2.0
    pids: int = 512
    timeout_min: int = 20
    preflight: PreflightConfig = field(default_factory=PreflightConfig)


@dataclass(frozen=True)
class ExclusionsConfig:
    orgs: tuple[str, ...] = ()
    email_domains: tuple[str, ...] = ()
    deny_list_file: Path | None = None


@dataclass(frozen=True)
class TargetsConfig:
    include_topics: tuple[str, ...] = ()
    exclude_repos: tuple[str, ...] = ()


@dataclass(frozen=True)
class TierConfig:
    name: str
    weight: float
    repos: tuple[str, ...] = ()


@dataclass(frozen=True)
class ControlConfig:
    identity: IdentityConfig
    runner_id: str
    progress_repo: str
    agents: tuple[AgentConfig, ...]
    modes: ModesConfig
    caps: CapsConfig
    mix: MixConfig
    sandbox: SandboxConfig
    write_back: str
    exclusions: ExclusionsConfig = field(default_factory=ExclusionsConfig)
    targets: TargetsConfig = field(default_factory=TargetsConfig)
    tiers: tuple[TierConfig, ...] = ()
    progress_repo_url: str | None = None
    ssh_key_file: Path | None = None
    known_hosts_file: Path | None = None
    gh_bin: str = "gh"

    def effective_progress_url(self) -> str:
        if self.progress_repo_url:
            return self.progress_repo_url
        if self.write_back == "direct":
            return f"git@github.com:{self.progress_repo}.git"
        return f"https://github.com/{self.progress_repo}.git"


def load_config(path: Path) -> ControlConfig:
    """Load and validate the local trusted control config YAML file."""
    if not path.is_file():
        raise ValidationError(f"control config file not found: {path}")
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ValidationError(f"failed to parse control config: {exc}") from exc

    if not isinstance(raw, dict):
        raise ValidationError("control config must be a YAML mapping")

    errors = sorted(_CONFIG_VALIDATOR.iter_errors(raw), key=lambda e: list(e.path))
    if errors:
        first = errors[0]
        loc = ".".join(str(p) for p in first.path) or "<root>"
        raise ValidationError(f"config schema error at {loc}: {first.message}")

    ident_raw = raw["identity"]
    gh_user = validate_slug_part(ident_raw["github_user"], "identity.github_user")
    email = ident_raw["commit_email"].strip()
    if not email.lower().endswith(NOREPLY_SUFFIX):
        raise ValidationError(
            f"identity.commit_email must use a GitHub noreply address ({NOREPLY_SUFFIX})"
        )

    runner_id = validate_slug_part(raw["runner_id"], "runner_id")
    validate_repo_slug(raw["progress_repo"])

    agents: list[AgentConfig] = []
    seen_agent_names: set[str] = set()
    for a in raw["agents"]:
        name = validate_slug_part(a["name"], "agent.name")
        if name in seen_agent_names:
            raise ValidationError(f"duplicate agent name: {name}")
        seen_agent_names.add(name)
        image = validate_digest_image(a["image"])
        cfg_dir = Path(a["config_dir"])
        if not cfg_dir.is_absolute():
            raise ValidationError(f"agent {name} config_dir must be an absolute path")
        if is_forbidden_agent_config_dir(cfg_dir):
            raise ValidationError(
                f"agent {name} config_dir cannot point to broad host root or SSH directory: "
                f"{cfg_dir}"
            )
        agents.append(
            AgentConfig(
                name=name,
                image=image,
                command=tuple(a["command"]),
                config_dir=cfg_dir,
            )
        )

    modes_raw = raw["modes"]
    cron_raw = modes_raw.get("cron", {})
    night_raw = modes_raw.get("night", {})
    until = night_raw.get("until", "07:00")
    if not HHMM_RE.fullmatch(until):
        raise ValidationError(f"modes.night.until must be HH:MM (24h): {until!r}")

    modes = ModesConfig(
        cron=CronModeConfig(
            time_budget_min=cron_raw.get("time_budget_min", 45),
            max_new_prs=cron_raw.get("max_new_prs", 1),
            max_followups=cron_raw.get("max_followups", 10),
        ),
        night=NightModeConfig(
            until=until,
            max_new_prs=night_raw.get("max_new_prs", 4),
            max_followups=night_raw.get("max_followups", 20),
        ),
    )

    caps_raw = raw["caps"]
    caps = CapsConfig(
        new_prs_24h=caps_raw.get("new_prs_24h", 10),
        open_prs_per_repo=caps_raw.get("open_prs_per_repo", 2),
        repo_cooldown_days=caps_raw.get("repo_cooldown_days", 7),
        min_confidence=caps_raw.get("min_confidence", 8),
    )

    mix_raw = raw["mix"]
    if mix_raw["contribute"] + mix_raw["maintain"] <= 0:
        raise ValidationError("mix.contribute + mix.maintain must be > 0")
    mix = MixConfig(contribute=float(mix_raw["contribute"]), maintain=float(mix_raw["maintain"]))

    sb_raw = raw["sandbox"]
    scratch = Path(sb_raw["scratch"])
    if not scratch.is_absolute():
        raise ValidationError("sandbox.scratch must be an absolute path")
    if is_forbidden_scratch_path(scratch):
        raise ValidationError("sandbox.scratch cannot be / or under /tmp or /var/tmp")

    scratch_res = scratch.resolve()
    for agent in agents:
        cfg_res = agent.config_dir.resolve()
        if (
            cfg_res == scratch_res
            or scratch_res in cfg_res.parents
            or cfg_res in scratch_res.parents
        ):
            raise ValidationError(f"agent {agent.name} config_dir must not overlap sandbox.scratch")

    memory = sb_raw.get("memory", "2g")
    if not MEMORY_RE.fullmatch(memory):
        raise ValidationError(f"invalid sandbox.memory value: {memory!r}")

    test_image = sb_raw.get("test_image")
    if test_image is not None:
        validate_digest_image(test_image)

    pf_raw = sb_raw.get("preflight", {})
    sandbox = SandboxConfig(
        engine=sb_raw["engine"],
        scratch=scratch,
        test_image=test_image,
        memory=memory,
        cpus=float(sb_raw.get("cpus", 2.0)),
        pids=int(sb_raw.get("pids", 512)),
        timeout_min=int(sb_raw.get("timeout_min", 20)),
        preflight=PreflightConfig(
            max_load1=float(pf_raw.get("max_load1", 12.0)),
            min_mem_available_mib=int(pf_raw.get("min_mem_available_mib", 2048)),
        ),
    )

    excl_raw = raw.get("exclusions", {})
    orgs = tuple(validate_slug_part(o, "exclusions.orgs") for o in excl_raw.get("orgs", []))
    email_domains: list[str] = []
    for dom in excl_raw.get("email_domains", []):
        if not EMAIL_DOMAIN_RE.fullmatch(dom):
            raise ValidationError(f"invalid email domain exclusion: {dom!r}")
        email_domains.append(dom.lower())
    deny_file_raw = excl_raw.get("deny_list_file")
    exclusions = ExclusionsConfig(
        orgs=orgs,
        email_domains=tuple(email_domains),
        deny_list_file=Path(deny_file_raw) if deny_file_raw else None,
    )

    targets_raw = raw.get("targets", {})
    exclude_repos: list[str] = []
    for r in targets_raw.get("exclude_repos", []):
        validate_repo_slug(r)
        exclude_repos.append(r)
    targets = TargetsConfig(
        include_topics=tuple(targets_raw.get("include_topics", [])),
        exclude_repos=tuple(exclude_repos),
    )

    tiers: list[TierConfig] = []
    seen_tier_names: set[str] = set()
    seen_tier_repos: set[str] = set()
    for tier_raw in raw.get("tiers", []):
        tier_name = tier_raw["name"]
        if not TIER_NAME_RE.fullmatch(tier_name):
            raise ValidationError(f"invalid tier name: {tier_name!r}")
        if tier_name in seen_tier_names:
            raise ValidationError(f"duplicate tier name: {tier_name}")
        seen_tier_names.add(tier_name)
        tier_repos: list[str] = []
        for repo in tier_raw["repos"]:
            validate_repo_slug(repo)
            key = repo.lower()
            if key in seen_tier_repos:
                raise ValidationError(f"duplicate tier repo: {repo}")
            seen_tier_repos.add(key)
            tier_repos.append(repo)
        tiers.append(
            TierConfig(name=tier_name, weight=float(tier_raw["weight"]), repos=tuple(tier_repos))
        )

    write_back = raw["write_back"]
    progress_repo_url_raw = raw.get("progress_repo_url")
    progress_repo_url = (
        validate_progress_repo_url(progress_repo_url_raw, write_back=write_back)
        if progress_repo_url_raw is not None
        else None
    )

    ssh_key_raw = raw.get("ssh_key_file")
    ssh_key_file = Path(ssh_key_raw) if ssh_key_raw else None
    if ssh_key_file is not None and not ssh_key_file.is_absolute():
        raise ValidationError("ssh_key_file must be an absolute path")

    known_hosts_raw = raw.get("known_hosts_file")
    known_hosts_file = Path(known_hosts_raw) if known_hosts_raw else None
    if known_hosts_file is not None and not known_hosts_file.is_absolute():
        raise ValidationError("known_hosts_file must be an absolute path")

    gh_bin = validate_gh_bin(raw.get("gh_bin", "gh"))

    cfg = ControlConfig(
        identity=IdentityConfig(github_user=gh_user, commit_email=email),
        runner_id=runner_id,
        progress_repo=raw["progress_repo"],
        agents=tuple(agents),
        modes=modes,
        caps=caps,
        mix=mix,
        sandbox=sandbox,
        write_back=write_back,
        exclusions=exclusions,
        targets=targets,
        tiers=tuple(tiers),
        progress_repo_url=progress_repo_url,
        ssh_key_file=ssh_key_file,
        known_hosts_file=known_hosts_file,
        gh_bin=gh_bin,
    )
    eff_url = cfg.effective_progress_url()
    if (
        write_back == "direct"
        and (eff_url.startswith("git@") or eff_url.lower().startswith("ssh://"))
        and cfg.ssh_key_file is None
    ):
        raise ValidationError("direct write_back over SSH requires ssh_key_file to be configured")
    return cfg
