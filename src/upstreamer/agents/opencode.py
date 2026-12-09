"""OpenCode agent adapter."""

from __future__ import annotations

from upstreamer.agents.base import AgentAdapter


class OpenCodeAdapter(AgentAdapter):
    """Adapter for OpenCode CLI (`opencode run`)."""

    def extra_args(self) -> tuple[str, ...]:
        return ()
