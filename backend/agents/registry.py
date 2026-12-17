"""Registry coordinating discovery of independent SecureVault-AI agents."""

from typing import Dict, List

from agents.access_authentication_agent import AccessAuthenticationAgent
from agents.alert_notification_agent import AlertNotificationAgent
from agents.anomaly_detection_agent import AnomalyDetectionAgent
from agents.base import BaseAgent
from agents.encryption_recommendation_agent import EncryptionRecommendationAgent
from agents.file_analysis_agent import FileAnalysisAgent
from agents.key_management_agent import KeyManagementAgent
from agents.secure_storage_agent import SecureStorageAgent
from app.exceptions import NotFoundError
from models.agent import AgentDescriptor


class AgentRegistry:
    """Provides read-only discovery and lookup across all registered agent modules."""

    def __init__(self) -> None:
        agents: List[BaseAgent] = [
            FileAnalysisAgent(),
            EncryptionRecommendationAgent(),
            KeyManagementAgent(),
            AccessAuthenticationAgent(),
            AnomalyDetectionAgent(),
            SecureStorageAgent(),
            AlertNotificationAgent(),
        ]
        self._agents: Dict[str, BaseAgent] = {agent.agent_id: agent for agent in agents}

    def list_descriptors(self) -> List[AgentDescriptor]:
        """Return descriptors for every registered agent."""
        return [agent.describe() for agent in self._agents.values()]

    def get(self, agent_id: str) -> BaseAgent:
        """Return an agent instance by ID or raise NotFoundError."""
        agent = self._agents.get(agent_id)
        if agent is None:
            raise NotFoundError(
                message=f"Agent '{agent_id}' is not registered.",
                details={"agent_id": agent_id},
            )
        return agent

    def count(self) -> int:
        return len(self._agents)


_registry = AgentRegistry()


def get_agent_registry() -> AgentRegistry:
    """Return the shared AgentRegistry instance."""
    return _registry
