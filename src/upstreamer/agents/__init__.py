"""Coding agent adapters."""

from __future__ import annotations

from upstreamer.agents.base import AgentAdapter, AgentResult, AgentStatus
from upstreamer.agents.claude import ClaudeAdapter
from upstreamer.agents.opencode import OpenCodeAdapter
from upstreamer.config import AgentConfig
from upstreamer.sandbox import SandboxRunner


class GenericAdapter(AgentAdapter):
    """Fallback adapter for custom/test agent commands configured in upstreamer.yaml."""

    def extra_args(self) -> tuple[str, ...]:
        return ()


def build_adapter(config: AgentConfig, sandbox: SandboxRunner) -> AgentAdapter:
    """Instantiate the appropriate adapter for an AgentConfig entry."""
    lowered = config.name.lower()
    if lowered.startswith("opencode"):
        return OpenCodeAdapter(config, sandbox)
    if lowered.startswith("claude"):
        return ClaudeAdapter(config, sandbox)
    return GenericAdapter(config, sandbox)


__all__ = [
    "AgentAdapter",
    "AgentResult",
    "AgentStatus",
    "ClaudeAdapter",
    "GenericAdapter",
    "OpenCodeAdapter",
    "build_adapter",
]
