"""Encryption Recommendation Agent module (independent).

Deterministically recommends AES-256-GCM, RSA-OAEP, or HYBRID AES-RSA from a
validated FileAnalysisResult produced by FileAnalysisAgent.

Security invariants:
- Invalid files cannot receive encryption recommendations.
- RSA-OAEP must never directly encrypt large or bulk files (max 190 bytes for
  RSA-2048 OAEP-SHA256).
"""

from datetime import datetime, timezone
from typing import Any, Dict

from agents.base import BaseAgent
from app.exceptions import FileValidationError
from models.agent import AgentExecutionResult, AgentLifecyclePhase
from models.encryption_recommendation import (
    EncryptionRecommendationResult,
    KeyManagementRequirements,
    RecommendationSecurityLevel,
    RecommendedAlgorithm,
)
from models.file_analysis import FileAnalysisResult, SensitivityLevel

# RSA-2048 with OAEP-SHA256 supports at most 256 - 2*32 - 2 = 190 plaintext bytes.
RSA_2048_OAEP_SHA256_MAX_BYTES = 190

# Files >= 5 MB require bulk symmetric speed + asymmetric key wrapping when distributed.
LARGE_FILE_THRESHOLD_BYTES = 5 * 1024 * 1024


class EncryptionRecommendationAgent(BaseAgent):
    """Deterministic policy engine selecting AES-256-GCM, RSA-OAEP, or HYBRID AES-RSA."""

    agent_id = "encryption_recommendation_agent"
    name = "Encryption Recommendation Agent"
    responsibility = "Select AES-256-GCM, RSA-OAEP, or HYBRID AES-RSA based on file sensitivity, size, and sharing posture."
    phase = AgentLifecyclePhase.ACTIVE
    capabilities = [
        "deterministic_cipher_recommendation",
        "rsa_payload_limit_enforcement",
        "hybrid_key_encapsulation_policy",
    ]

    @staticmethod
    def _build_analysis_reference(analysis: FileAnalysisResult) -> Dict[str, Any]:
        return {
            "sanitized_filename": analysis.sanitized_filename,
            "file_size": analysis.file_size,
            "file_category": analysis.file_category.value,
            "sensitivity_level": analysis.sensitivity_level.value,
            "is_valid": analysis.file_validity.is_valid,
            "sha256_digest": analysis.sha256_digest,
        }

    def recommend(
        self,
        analysis: FileAnalysisResult,
        *,
        intended_for_sharing: bool = False,
        small_payload_key_wrap_only: bool = False,
    ) -> EncryptionRecommendationResult:
        """Select the safest encryption architecture for a validated FileAnalysisResult."""
        if not analysis.file_validity.is_valid or analysis.file_size <= 0:
            raise FileValidationError(
                message="Invalid or empty files cannot receive an encryption recommendation.",
                details={
                    "sanitized_filename": analysis.sanitized_filename,
                    "is_valid": analysis.file_validity.is_valid,
                    "file_size": analysis.file_size,
                },
            )

        reference = self._build_analysis_reference(analysis)
        sensitivity = analysis.sensitivity_level
        size_bytes = analysis.file_size
        is_large_file = size_bytes >= LARGE_FILE_THRESHOLD_BYTES

        # Rule 1: High/Critical sensitivity, sharing, large files, or oversized RSA-requested payloads -> HYBRID AES-RSA
        oversized_for_direct_rsa = small_payload_key_wrap_only and size_bytes > RSA_2048_OAEP_SHA256_MAX_BYTES
        if (
            sensitivity in {SensitivityLevel.HIGH, SensitivityLevel.CRITICAL}
            or intended_for_sharing
            or is_large_file
            or oversized_for_direct_rsa
        ):
            reasons = []
            if sensitivity in {SensitivityLevel.HIGH, SensitivityLevel.CRITICAL}:
                reasons.append(f"preliminary sensitivity is {sensitivity.value}")
            if intended_for_sharing:
                reasons.append("file is marked for secure sharing / public-key distribution")
            if is_large_file:
                reasons.append(
                    f"file size ({size_bytes} bytes) meets or exceeds {LARGE_FILE_THRESHOLD_BYTES} bytes, requiring bulk AES-256-GCM with RSA key encapsulation"
                )
            if small_payload_key_wrap_only and size_bytes > RSA_2048_OAEP_SHA256_MAX_BYTES:
                reasons.append(
                    f"payload size ({size_bytes} bytes) exceeds RSA-2048 OAEP direct limit ({RSA_2048_OAEP_SHA256_MAX_BYTES} bytes), so direct RSA is disallowed"
                )

            security_level = (
                RecommendationSecurityLevel.CRITICAL
                if sensitivity == SensitivityLevel.CRITICAL
                else RecommendationSecurityLevel.HIGH
            )

            return EncryptionRecommendationResult(
                recommended_algorithm=RecommendedAlgorithm.HYBRID_AES_RSA,
                algorithm_description=(
                    "Hybrid envelope encryption combining AES-256-GCM for authenticated bulk file confidentiality "
                    "with RSA-2048+ OAEP for encapsulating the ephemeral 256-bit Data Encryption Key (DEK)."
                ),
                selection_reason="Selected HYBRID AES-RSA because " + "; ".join(reasons) + ".",
                security_level=security_level,
                file_analysis_reference=reference,
                hybrid_recommended=True,
                rsa_direct_payload_limit_bytes=RSA_2048_OAEP_SHA256_MAX_BYTES,
                key_management_requirements=KeyManagementRequirements(
                    symmetric_key_bits=256,
                    asymmetric_key_bits=2048,
                    kdf_algorithm="HKDF-SHA256 / PBKDF2-HMAC-SHA256",
                    key_encapsulation_required=True,
                    rotation_policy="Per-file ephemeral DEK with 90-day RSA KEK rotation.",
                    summary=(
                        "Generate an ephemeral 256-bit AES DEK per file, wrap the DEK using recipient RSA-2048+ OAEP "
                        "public key, and never persist plaintext DEKs or unencrypted private keys."
                    ),
                ),
                recommendation_timestamp=datetime.now(timezone.utc),
            )

        # Rule 2: Small payloads / key encapsulation only within strict RSA-OAEP byte limit
        if small_payload_key_wrap_only and size_bytes <= RSA_2048_OAEP_SHA256_MAX_BYTES:
            return EncryptionRecommendationResult(
                recommended_algorithm=RecommendedAlgorithm.RSA_OAEP,
                algorithm_description=(
                    "Asymmetric RSA-2048 (or stronger) with OAEP-SHA256 padding. Intended strictly for small payloads "
                    f"(<= {RSA_2048_OAEP_SHA256_MAX_BYTES} bytes) or key encapsulation, never bulk file encryption."
                ),
                selection_reason=(
                    f"Selected RSA-OAEP because payload ({size_bytes} bytes) is within the {RSA_2048_OAEP_SHA256_MAX_BYTES}-byte "
                    "RSA-2048 OAEP limit and is flagged for small-payload protection or key encapsulation."
                ),
                security_level=RecommendationSecurityLevel.HIGH,
                file_analysis_reference=reference,
                hybrid_recommended=False,
                rsa_direct_payload_limit_bytes=RSA_2048_OAEP_SHA256_MAX_BYTES,
                key_management_requirements=KeyManagementRequirements(
                    symmetric_key_bits=None,
                    asymmetric_key_bits=2048,
                    kdf_algorithm=None,
                    key_encapsulation_required=False,
                    rotation_policy="90-day RSA-2048+ key pair rotation; private key hardware/KMS protected.",
                    summary=(
                        "Use RSA-2048 or stronger with OAEP-SHA256 for small secrets or key wrapping only; "
                        "escalate to HYBRID AES-RSA if payload exceeds 190 bytes."
                    ),
                ),
                recommendation_timestamp=datetime.now(timezone.utc),
            )

        # Rule 3: General-purpose Low or Medium sensitivity files -> AES-256-GCM
        return EncryptionRecommendationResult(
            recommended_algorithm=RecommendedAlgorithm.AES_256_GCM,
            algorithm_description=(
                "Authenticated symmetric encryption (AES-256-GCM) providing 256-bit confidentiality and built-in "
                "integrity/authenticity verification with minimal overhead."
            ),
            selection_reason=(
                f"Selected AES-256-GCM for general-purpose {sensitivity.value} sensitivity "
                f"{analysis.file_category.value} file ({size_bytes} bytes) that does not require public-key sharing."
            ),
            security_level=RecommendationSecurityLevel.STANDARD,
            file_analysis_reference=reference,
            hybrid_recommended=False,
            rsa_direct_payload_limit_bytes=RSA_2048_OAEP_SHA256_MAX_BYTES,
            key_management_requirements=KeyManagementRequirements(
                symmetric_key_bits=256,
                asymmetric_key_bits=None,
                kdf_algorithm="PBKDF2-HMAC-SHA256 (600,000 iterations) / HKDF-SHA256",
                key_encapsulation_required=False,
                rotation_policy="Unique 96-bit nonce per encryption + per-file HKDF subkey derivation.",
                summary=(
                    "Derive a 256-bit key in memory using PBKDF2/HKDF with a unique 12-byte GCM nonce per file; "
                    "never store plaintext keys."
                ),
            ),
            recommendation_timestamp=datetime.now(timezone.utc),
        )

    def execute(self, context: Dict[str, Any] | None = None) -> AgentExecutionResult:
        """Execute deterministic recommendation when supplied a FileAnalysisResult in context."""
        if not context or "analysis" not in context:
            return AgentExecutionResult(
                agent_id=self.agent_id,
                implemented=True,
                message=(
                    "Encryption Recommendation Agent is active. Supply a validated FileAnalysisResult or call "
                    "POST /api/v1/encryption/recommend."
                ),
                payload={
                    "supported_algorithms": [alg.value for alg in RecommendedAlgorithm],
                    "rsa_direct_payload_limit_bytes": RSA_2048_OAEP_SHA256_MAX_BYTES,
                    "large_file_threshold_bytes": LARGE_FILE_THRESHOLD_BYTES,
                },
            )

        raw_analysis = context["analysis"]
        analysis = (
            raw_analysis
            if isinstance(raw_analysis, FileAnalysisResult)
            else FileAnalysisResult.model_validate(raw_analysis)
        )
        result = self.recommend(
            analysis=analysis,
            intended_for_sharing=bool(context.get("intended_for_sharing", False)),
            small_payload_key_wrap_only=bool(context.get("small_payload_key_wrap_only", False)),
        )
        return AgentExecutionResult(
            agent_id=self.agent_id,
            implemented=True,
            message="Encryption recommendation completed.",
            payload=result.model_dump(mode="json"),
        )
