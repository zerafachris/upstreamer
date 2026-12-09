"""Claude Code agent adapter."""

from __future__ import annotations

from upstreamer.agents.base import AgentAdapter


class ClaudeAdapter(AgentAdapter):
    """Adapter for Claude Code CLI (`claude -p`)."""

    def extra_args(self) -> tuple[str, ...]:
        cmd_set = set(self.config.command)
        args: list[str] = []
        if "-p" not in cmd_set and "--print" not in cmd_set:
            args.append("-p")
        return tuple(args)
