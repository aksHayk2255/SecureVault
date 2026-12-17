"""Schemas for vault overview and live multi-agent dashboard endpoints."""

from typing import List

from pydantic import BaseModel, Field

from models.agent import AgentDescriptor
from models.encrypted_file import EncryptedFileMetadata
from models.security import RiskSeverity, SecurityActivityEvent


class SecurityActivitySummary(BaseModel):
    """Summary schema for vault security telemetry."""

    total_events: int = 0
    recent_alerts: int = 0
    anomaly_engine_status: str = "active"


class VaultOverviewResponse(BaseModel):
    """Foundation & capability snapshot returned by `/api/v1/vault/overview`."""

    vault_mode: str = "multi_agent_active"
    supported_ciphers: List[str] = Field(default_factory=lambda: ["AES-256-GCM", "ChaCha20-Poly1305", "HYBRID AES-RSA", "RSA-OAEP"])
    key_storage_policy: str = "never_store_plaintext_keys"
    registered_agents: int
    security_activity: SecurityActivitySummary


class AlgorithmDistributionItem(BaseModel):
    """Distribution count and share for an encryption algorithm."""

    name: str
    count: int
    percentage: int


class VaultDashboardResponse(BaseModel):
    """Live per-user dashboard metrics aggregated across all seven agents."""

    total_encrypted_files: int = 0
    active_files: int = 0
    quarantined_files: int = 0
    total_encrypted_storage_bytes: int = 0
    total_plaintext_bytes: int = 0
    storage_quota_bytes: int = 100 * 1024 * 1024  # 100 MB default vault quota
    algorithm_distribution: List[AlgorithmDistributionItem] = Field(default_factory=list)
    agents: List[AgentDescriptor] = Field(default_factory=list)
    risk_score: int = 0
    risk_level: RiskSeverity = RiskSeverity.LOW
    total_anomalies: int = 0
    unread_notifications: int = 0
    total_notifications: int = 0
    recent_files: List[EncryptedFileMetadata] = Field(default_factory=list)
    recent_activities: List[SecurityActivityEvent] = Field(default_factory=list)
