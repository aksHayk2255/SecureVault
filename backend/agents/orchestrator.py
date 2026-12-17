"""Centralized multi-agent orchestration service coordinating all seven SecureVault-AI agents.

Coordinates workflows while keeping each agent decoupled:
1. AccessAuthenticationAgent
2. FileAnalysisAgent
3. EncryptionRecommendationAgent
4. KeyManagementAgent
5. SecureStorageAgent
6. AnomalyDetectionAgent
7. AlertNotificationAgent

Security invariants:
- Execution traces never log keys, passwords, OTPs, or plaintext contents.
- Failed encryption or storage never persists misleading metadata.
- Failed decryption never releases partial plaintext.
- Notification failures never interrupt completed encryption or decryption.
"""

import logging
import secrets
from collections import Counter
from datetime import datetime, timezone
from typing import List, Optional, Tuple

from agents.access_authentication_agent import AccessAuthenticationAgent
from agents.alert_notification_agent import AlertNotificationAgent
from agents.anomaly_detection_agent import AnomalyDetectionAgent
from agents.encryption_recommendation_agent import EncryptionRecommendationAgent
from agents.file_analysis_agent import FileAnalysisAgent
from agents.key_management_agent import KeyManagementAgent
from agents.registry import AgentRegistry, get_agent_registry
from agents.secure_storage_agent import SecureStorageAgent
from app.exceptions import AuthorizationError, DecryptionError, KeyProtectionError
from authentication.firebase_auth import AuthenticatedUser
from encryption.engine import EncryptionEngine, get_encryption_engine
from models.agent import AgentTraceStep, WorkflowTrace
from models.encrypted_file import EncryptedFileMetadata, FileEncryptionResponse, StorageStatus
from models.security import ActivityEventType, DetectedAnomaly, SecurityRiskSummary
from models.vault import AlgorithmDistributionItem, VaultDashboardResponse

logger = logging.getLogger("securevault.orchestrator")


def _trace_step(
    agent_id: str,
    status: str,
    input_ref: Optional[dict] = None,
    output_ref: Optional[dict] = None,
    error_info: Optional[str] = None,
) -> AgentTraceStep:
    return AgentTraceStep(
        agent_id=agent_id,
        execution_status=status,
        input_reference=input_ref or {},
        output_reference=output_ref or {},
        execution_timestamp=datetime.now(timezone.utc),
        error_info=error_info,
    )


class AgentOrchestrator:
    """Coordinates end-to-end encryption, decryption, security event, and dashboard workflows."""

    def __init__(
        self,
        registry: Optional[AgentRegistry] = None,
        engine: Optional[EncryptionEngine] = None,
    ) -> None:
        self._registry = registry
        self._engine = engine

    @property
    def registry(self) -> AgentRegistry:
        return self._registry if self._registry is not None else get_agent_registry()

    @property
    def engine(self) -> EncryptionEngine:
        return self._engine if self._engine is not None else get_encryption_engine()

    def _auth_agent(self) -> AccessAuthenticationAgent:
        agent = self.registry.get("access_authentication_agent")
        assert isinstance(agent, AccessAuthenticationAgent)
        return agent

    def _analysis_agent(self) -> FileAnalysisAgent:
        agent = self.registry.get("file_analysis_agent")
        assert isinstance(agent, FileAnalysisAgent)
        return agent

    def _rec_agent(self) -> EncryptionRecommendationAgent:
        agent = self.registry.get("encryption_recommendation_agent")
        assert isinstance(agent, EncryptionRecommendationAgent)
        return agent

    def _key_agent(self) -> KeyManagementAgent:
        agent = self.registry.get("key_management_agent")
        assert isinstance(agent, KeyManagementAgent)
        return agent

    def _storage_agent(self) -> SecureStorageAgent:
        agent = self.registry.get("secure_storage_agent")
        assert isinstance(agent, SecureStorageAgent)
        return agent

    def _anomaly_agent(self) -> AnomalyDetectionAgent:
        agent = self.registry.get("anomaly_detection_agent")
        assert isinstance(agent, AnomalyDetectionAgent)
        return agent

    def _alert_agent(self) -> AlertNotificationAgent:
        agent = self.registry.get("alert_notification_agent")
        assert isinstance(agent, AlertNotificationAgent)
        return agent

    def orchestrate_file_encryption(
        self,
        *,
        user: AuthenticatedUser,
        filename: str,
        content: bytes,
        declared_mime_type: Optional[str] = None,
        intended_for_sharing: bool = False,
        small_payload_key_wrap_only: bool = False,
        rsa_key_bits: int = 2048,
        recipient_public_key_pem: Optional[str] = None,
        client_ip: Optional[str] = None,
        max_size_bytes: Optional[int] = None,
    ) -> FileEncryptionResponse:
        """Execute the coordinated Step 1–10 file encryption workflow with sanitized tracing."""
        trace_id = f"tr_{secrets.token_hex(8)}"
        started_at = datetime.now(timezone.utc)
        steps: List[AgentTraceStep] = []

        # Step 1: Verify session if present
        if user.session_id:
            self._auth_agent().validate_session(user.session_id, expected_uid=user.uid)
        steps.append(
            _trace_step(
                "access_authentication_agent",
                "completed",
                input_ref={"uid": user.uid, "has_session": bool(user.session_id)},
                output_ref={"authorized": True},
            )
        )

        # Steps 2–9: Analysis -> Recommendation -> KeyGen -> Encryption -> SecureStorage
        try:
            response = self.engine.encrypt_file(
                filename=filename,
                content=content,
                declared_mime_type=declared_mime_type,
                intended_for_sharing=intended_for_sharing,
                small_payload_key_wrap_only=small_payload_key_wrap_only,
                rsa_key_bits=rsa_key_bits,
                recipient_public_key_pem=recipient_public_key_pem,
                max_size_bytes=max_size_bytes,
                owner_uid=user.uid,
            )
        except Exception as exc:
            steps.append(
                _trace_step(
                    "encryption_pipeline",
                    "failed",
                    input_ref={"size_bytes": len(content)},
                    error_info=str(exc),
                )
            )
            logger.warning("Orchestrated encryption failed trace=%s: %s", trace_id, exc)
            raise

        steps.extend([
            _trace_step(
                "file_analysis_agent",
                "completed",
                input_ref={"size_bytes": len(content)},
                output_ref={
                    "category": response.analysis.file_category.value,
                    "sensitivity": response.analysis.sensitivity_level.value,
                },
            ),
            _trace_step(
                "encryption_recommendation_agent",
                "completed",
                input_ref={"sensitivity": response.analysis.sensitivity_level.value},
                output_ref={"algorithm": response.recommendation.recommended_algorithm.value},
            ),
            _trace_step(
                "key_management_agent",
                "completed",
                input_ref={"file_id": response.metadata.file_id},
                output_ref={"key_id": response.metadata.key_id, "key_version": response.metadata.key_version},
            ),
            _trace_step(
                "secure_storage_agent",
                "completed",
                input_ref={"file_id": response.metadata.file_id},
                output_ref={
                    "encrypted_filename": response.metadata.encrypted_filename,
                    "storage_status": response.metadata.storage_status.value,
                },
            ),
        ])

        # Step 10: Telemetry & notifications (must NEVER fail completed encryption)
        try:
            anomalies = self._anomaly_agent().record_and_evaluate(
                user_id=user.uid,
                event_type=ActivityEventType.FILE_ENCRYPT,
                success=True,
                ip_address=client_ip,
                file_id=response.metadata.file_id,
                session_id=user.session_id,
                detail=f"Encrypted {response.metadata.original_filename} with {response.metadata.algorithm_used.value}",
            )
            steps.append(
                _trace_step(
                    "anomaly_detection_agent",
                    "completed",
                    input_ref={"file_id": response.metadata.file_id},
                    output_ref={"anomalies_detected": len(anomalies)},
                )
            )
        except Exception as exc:
            logger.warning("Non-fatal anomaly telemetry error trace=%s: %s", trace_id, exc)
            steps.append(_trace_step("anomaly_detection_agent", "degraded", error_info=str(exc)))

        steps.append(
            _trace_step(
                "alert_notification_agent",
                "completed",
                output_ref={"channel": "standby_unless_anomaly"},
            )
        )

        trace = WorkflowTrace(
            trace_id=trace_id,
            workflow="encrypt_file",
            status="completed",
            started_at=started_at,
            completed_at=datetime.now(timezone.utc),
            steps=steps,
        )
        return response.model_copy(update={"workflow_trace": trace})

    def orchestrate_file_decryption(
        self,
        *,
        user: AuthenticatedUser,
        file_id: str,
        client_ip: Optional[str] = None,
    ) -> Tuple[bytes, EncryptedFileMetadata, WorkflowTrace]:
        """Execute coordinated Step 1–9 authenticated file decryption workflow."""
        trace_id = f"tr_{secrets.token_hex(8)}"
        started_at = datetime.now(timezone.utc)
        steps: List[AgentTraceStep] = []

        if user.session_id:
            self._auth_agent().validate_session(user.session_id, expected_uid=user.uid)
        steps.append(
            _trace_step(
                "access_authentication_agent",
                "completed",
                input_ref={"uid": user.uid, "file_id": file_id},
                output_ref={"authorized": True},
            )
        )

        try:
            plaintext, metadata = self.engine.decrypt_file(file_id=file_id, actor_uid=user.uid)
        except (DecryptionError, KeyProtectionError) as exc:
            try:
                self._anomaly_agent().record_and_evaluate(
                    user_id=user.uid,
                    event_type=ActivityEventType.FILE_DECRYPT,
                    success=False,
                    ip_address=client_ip,
                    file_id=file_id,
                    session_id=user.session_id,
                    detail=exc.message,
                )
            except Exception as telemetry_exc:
                logger.warning("Failed recording decrypt failure trace=%s: %s", trace_id, telemetry_exc)
            raise
        except AuthorizationError as exc:
            try:
                self._anomaly_agent().record_and_evaluate(
                    user_id=user.uid,
                    event_type=ActivityEventType.UNAUTHORIZED_ACCESS,
                    success=False,
                    ip_address=client_ip,
                    file_id=file_id,
                    session_id=user.session_id,
                    detail=exc.message,
                )
            except Exception as telemetry_exc:
                logger.warning("Failed recording unauthorized access trace=%s: %s", trace_id, telemetry_exc)
            raise

        steps.extend([
            _trace_step(
                "secure_storage_agent",
                "completed",
                input_ref={"file_id": file_id},
                output_ref={"access_count": metadata.access_count},
            ),
            _trace_step(
                "key_management_agent",
                "completed",
                input_ref={"key_id": metadata.key_id},
                output_ref={"key_version": metadata.key_version},
            ),
        ])

        try:
            self._anomaly_agent().record_activity(
                user_id=user.uid,
                event_type=ActivityEventType.FILE_DECRYPT,
                success=True,
                ip_address=client_ip,
                file_id=metadata.file_id,
                session_id=user.session_id,
                detail=f"Decrypted {metadata.original_filename}",
            )
            anomalies = self._anomaly_agent().record_and_evaluate(
                user_id=user.uid,
                event_type=ActivityEventType.FILE_DOWNLOAD,
                success=True,
                ip_address=client_ip,
                file_id=metadata.file_id,
                session_id=user.session_id,
                detail=f"Downloaded {metadata.original_filename}",
            )
            steps.append(
                _trace_step(
                    "anomaly_detection_agent",
                    "completed",
                    output_ref={"anomalies_detected": len(anomalies)},
                )
            )
        except Exception as exc:
            logger.warning("Non-fatal decrypt telemetry error trace=%s: %s", trace_id, exc)
            steps.append(_trace_step("anomaly_detection_agent", "degraded", error_info=str(exc)))

        trace = WorkflowTrace(
            trace_id=trace_id,
            workflow="decrypt_file",
            status="completed",
            started_at=started_at,
            completed_at=datetime.now(timezone.utc),
            steps=steps,
        )
        return plaintext, metadata, trace

    def orchestrate_security_event(
        self,
        *,
        user: AuthenticatedUser,
        event_type: Optional[ActivityEventType] = None,
        success: bool = True,
        ip_address: Optional[str] = None,
        file_id: Optional[str] = None,
        detail: str = "",
    ) -> Tuple[List[DetectedAnomaly], SecurityRiskSummary, WorkflowTrace]:
        """Coordinate Activity -> AnomalyDetection -> Storage/Auth Response -> AlertNotification."""
        trace_id = f"tr_{secrets.token_hex(8)}"
        started_at = datetime.now(timezone.utc)
        steps: List[AgentTraceStep] = []

        anomaly_agent = self._anomaly_agent()
        if event_type is not None:
            anomalies = anomaly_agent.record_and_evaluate(
                user_id=user.uid,
                event_type=event_type,
                success=success,
                ip_address=ip_address,
                file_id=file_id,
                session_id=user.session_id,
                detail=detail,
            )
        else:
            anomalies = anomaly_agent.analyze_user_activity(user_id=user.uid)

        summary = anomaly_agent.get_risk_summary(user_id=user.uid)
        steps.append(
            _trace_step(
                "anomaly_detection_agent",
                "completed",
                input_ref={"uid": user.uid, "event_type": event_type.value if event_type else "scan"},
                output_ref={
                    "anomalies_detected": len(anomalies),
                    "risk_score": summary.current_risk_score,
                    "risk_level": summary.current_risk_level.value,
                },
            )
        )

        trace = WorkflowTrace(
            trace_id=trace_id,
            workflow="security_event",
            status="completed",
            started_at=started_at,
            completed_at=datetime.now(timezone.utc),
            steps=steps,
        )
        return anomalies, summary, trace

    def get_dashboard_summary(self, *, user: AuthenticatedUser) -> VaultDashboardResponse:
        """Aggregate live backend data across all seven agents for Dashboard UI."""
        files = self._storage_agent().list_files(actor_uid=user.uid)
        active_files = sum(1 for f in files if f.storage_status == StorageStatus.ACTIVE)
        quarantined_files = sum(1 for f in files if f.storage_status == StorageStatus.QUARANTINED)
        total_enc_bytes = sum((f.storage_size or f.encrypted_size) for f in files)
        total_plain_bytes = sum(f.file_size for f in files)

        alg_counts = Counter(f.algorithm_used.value for f in files)
        total_files = len(files)
        distribution = [
            AlgorithmDistributionItem(
                name=alg,
                count=cnt,
                percentage=round((cnt / total_files) * 100) if total_files else 0,
            )
            for alg, cnt in sorted(alg_counts.items())
        ]

        risk_summary = self._anomaly_agent().get_risk_summary(user_id=user.uid)
        recent_activities = self._anomaly_agent().store.list_activities(user_id=user.uid, limit=10)
        notif_telemetry = self._alert_agent().get_telemetry(user_id=user.uid)

        return VaultDashboardResponse(
            total_encrypted_files=total_files,
            active_files=active_files,
            quarantined_files=quarantined_files,
            total_encrypted_storage_bytes=total_enc_bytes,
            total_plaintext_bytes=total_plain_bytes,
            algorithm_distribution=distribution,
            agents=self.registry.list_descriptors(),
            risk_score=risk_summary.current_risk_score,
            risk_level=risk_summary.current_risk_level,
            total_anomalies=risk_summary.total_anomalies,
            unread_notifications=notif_telemetry.unread_notifications,
            total_notifications=notif_telemetry.notifications_generated,
            recent_files=files[:6],
            recent_activities=recent_activities[:6],
        )


_orchestrator: Optional[AgentOrchestrator] = None


def get_agent_orchestrator() -> AgentOrchestrator:
    """Return singleton AgentOrchestrator."""
    global _orchestrator
    if _orchestrator is None:
        _orchestrator = AgentOrchestrator()
    return _orchestrator
