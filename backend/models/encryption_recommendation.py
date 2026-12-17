"""Pydantic schemas for the Encryption Recommendation Agent and `/api/v1/encryption` endpoints."""

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, Optional

from pydantic import BaseModel, Field

from models.file_analysis import FileAnalysisResult


class RecommendedAlgorithm(str, Enum):
    """Supported cryptographic recommendations."""

    AES_256_GCM = "AES-256-GCM"
    RSA_OAEP = "RSA-OAEP"
    HYBRID_AES_RSA = "HYBRID AES-RSA"


class RecommendationSecurityLevel(str, Enum):
    """Security posture tiers assigned by the recommendation engine."""

    STANDARD = "STANDARD"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class KeyManagementRequirements(BaseModel):
    """Key lifecycle and encapsulation constraints required by the selected cipher."""

    symmetric_key_bits: Optional[int] = None
    asymmetric_key_bits: Optional[int] = None
    kdf_algorithm: Optional[str] = None
    key_encapsulation_required: bool
    rotation_policy: str
    plaintext_key_storage: str = "prohibited"
    summary: str


class EncryptionRecommendationRequest(BaseModel):
    """Input payload for `POST /api/v1/encryption/recommend-from-analysis`."""

    analysis: FileAnalysisResult
    intended_for_sharing: bool = False
    small_payload_key_wrap_only: bool = False


class EncryptionRecommendationResult(BaseModel):
    """Deterministic output produced by EncryptionRecommendationAgent."""

    agent_id: str = "encryption_recommendation_agent"
    recommended_algorithm: RecommendedAlgorithm
    algorithm_description: str
    selection_reason: str
    security_level: RecommendationSecurityLevel
    file_analysis_reference: Dict[str, Any]
    hybrid_recommended: bool
    rsa_direct_payload_limit_bytes: int = 190
    key_management_requirements: KeyManagementRequirements
    recommendation_timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class EncryptionRecommendationWorkflowResponse(BaseModel):
    """Combined File Analysis + Encryption Recommendation response envelope."""

    analysis_agent_id: str = "file_analysis_agent"
    recommendation_agent_id: str = "encryption_recommendation_agent"
    encryption_performed: bool = False
    analysis: FileAnalysisResult
    recommendation: EncryptionRecommendationResult
