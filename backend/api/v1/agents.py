"""Multi-agent discovery endpoints for SecureVault-AI API v1."""

from fastapi import APIRouter

from agents.registry import get_agent_registry
from models.agent import AgentDescriptor, AgentExecutionResult, AgentListResponse

router = APIRouter(prefix="/agents", tags=["Agents"])


@router.get("", response_model=AgentListResponse, summary="List all registered agents")
async def list_agents() -> AgentListResponse:
    """Return metadata for all independent SecureVault-AI agent modules."""
    registry = get_agent_registry()
    descriptors = registry.list_descriptors()
    return AgentListResponse(count=len(descriptors), agents=descriptors)


@router.get("/{agent_id}", response_model=AgentDescriptor, summary="Get agent descriptor")
async def get_agent(agent_id: str) -> AgentDescriptor:
    """Inspect metadata and Phase 2 capabilities for a single agent."""
    registry = get_agent_registry()
    return registry.get(agent_id).describe()


@router.post("/{agent_id}/preview", response_model=AgentExecutionResult, summary="Preview Phase 1 agent contract")
async def preview_agent_contract(agent_id: str) -> AgentExecutionResult:
    """Return the Phase 1 foundation execution contract without running Phase 2 logic."""
    registry = get_agent_registry()
    return registry.get(agent_id).execute()
