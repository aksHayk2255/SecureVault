"""Abstract base contract for independent SecureVault-AI agents."""

from abc import ABC
from typing import Any, Dict, List

from models.agent import AgentDescriptor, AgentExecutionResult, AgentLifecyclePhase


class BaseAgent(ABC):
    """Base contract implemented by each independent agent module."""

    agent_id: str = ""
    name: str = ""
    responsibility: str = ""
    phase: AgentLifecyclePhase = AgentLifecyclePhase.FOUNDATION
    capabilities: List[str] = []

    def describe(self) -> AgentDescriptor:
        """Return structured metadata describing this agent module."""
        return AgentDescriptor(
            agent_id=self.agent_id,
            name=self.name,
            responsibility=self.responsibility,
            phase=self.phase,
            status="ready_for_phase_2" if self.phase == AgentLifecyclePhase.FOUNDATION else "active",
            capabilities=list(self.capabilities),
        )

    def execute(self, context: Dict[str, Any] | None = None) -> AgentExecutionResult:
        """Phase 1 foundation entry point; full execution logic lands in Phase 2."""
        return AgentExecutionResult(
            agent_id=self.agent_id,
            implemented=False,
            message=f"{self.name} is initialized in Phase 1 foundation mode; execution scheduled for Phase 2.",
            payload={"received_keys": sorted((context or {}).keys())},
        )
