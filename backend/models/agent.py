"""Pydantic schemas for the multi-agent architecture and execution tracing."""

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class AgentLifecyclePhase(str, Enum):
    """Implementation maturity of an agent module."""

    FOUNDATION = "foundation"
    ACTIVE = "active"


class AgentDescriptor(BaseModel):
    """Metadata describing an independent SecureVault-AI agent module."""

    agent_id: str
    name: str
    responsibility: str
    phase: AgentLifecyclePhase = AgentLifecyclePhase.FOUNDATION
    status: str = "ready_for_phase_2"
    capabilities: List[str] = Field(default_factory=list)


class AgentExecutionResult(BaseModel):
    """Standardized response envelope produced by an agent invocation."""

    agent_id: str
    implemented: bool = False
    execution_status: str = "completed"
    input_reference: Dict[str, Any] = Field(default_factory=dict)
    output_reference: Dict[str, Any] = Field(default_factory=dict)
    execution_timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    error_info: Optional[str] = None
    message: str
    payload: Dict[str, Any] = Field(default_factory=dict)


class AgentTraceStep(BaseModel):
    """Sanitized single-agent execution trace record (never contains keys or plaintext)."""

    agent_id: str
    execution_status: str
    input_reference: Dict[str, Any] = Field(default_factory=dict)
    output_reference: Dict[str, Any] = Field(default_factory=dict)
    execution_timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    error_info: Optional[str] = None


class WorkflowTrace(BaseModel):
    """End-to-end execution trace across coordinated SecureVault-AI agents."""

    trace_id: str
    workflow: str
    status: str
    started_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: Optional[datetime] = None
    steps: List[AgentTraceStep] = Field(default_factory=list)


class AgentListResponse(BaseModel):
    """Collection of registered SecureVault-AI agents."""

    count: int
    agents: List[AgentDescriptor]
