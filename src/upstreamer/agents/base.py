"""Common coding-agent interface and adapter factory."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from pathlib import Path

from upstreamer.config import AgentConfig
from upstreamer.limits import detect_limit
from upstreamer.sandbox import ExecResult, SandboxRunner


class AgentStatus(StrEnum):
    OK = "ok"
    LIMIT = "limit"
    ERROR = "error"
    TIMEOUT = "timeout"


@dataclass(frozen=True)
class AgentResult:
    status: AgentStatus
    output: str
    limit_reset_at: datetime | None = None
    exit_code: int = 0
    error: str | None = None
    stripped_paths: tuple[str, ...] = ()


class AgentAdapter(ABC):
    """Unified interface for all coding agents running inside the sandbox."""

    def __init__(self, config: AgentConfig, sandbox: SandboxRunner) -> None:
        self.config = config
        self.sandbox = sandbox

    @property
    def name(self) -> str:
        return self.config.name

    @abstractmethod
    def extra_args(self) -> tuple[str, ...]:
        """Return adapter-specific CLI flags appended to config.command."""

    def run(
        self,
        prompt: str,
        workdir: Path,
        timeout: int | None = None,
        *,
        read_only_work: bool = False,
    ) -> AgentResult:
        exec_result, stripped = self.sandbox.run_agent(
            self.config,
            workdir,
            prompt,
            extra_args=self.extra_args(),
            timeout=timeout,
            read_only_work=read_only_work,
        )
        return self._classify_result(exec_result, stripped)

    def _classify_result(self, res: ExecResult, stripped: list[str]) -> AgentResult:
        combined = res.combined_output
        if res.timed_out:
            return AgentResult(
                status=AgentStatus.TIMEOUT,
                output=combined,
                exit_code=res.returncode,
                error="agent timed out",
                stripped_paths=tuple(stripped),
            )

        if res.returncode == 0:
            return AgentResult(
                status=AgentStatus.OK,
                output=res.stdout,
                exit_code=0,
                stripped_paths=tuple(stripped),
            )

        limit_hit = detect_limit(combined)
        if limit_hit is not None:
            return AgentResult(
                status=AgentStatus.LIMIT,
                output=combined,
                limit_reset_at=limit_hit.reset_at,
                exit_code=res.returncode,
                error=limit_hit.reason,
                stripped_paths=tuple(stripped),
            )

        return AgentResult(
            status=AgentStatus.ERROR,
            output=combined,
            exit_code=res.returncode,
            error=f"agent exited with status {res.returncode}",
            stripped_paths=tuple(stripped),
        )
