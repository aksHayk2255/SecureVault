"""Anomaly Detection Agent module (independent).

Monitors user authentication, file access, downloads, IP changes, and decryption
failures to compute 0–100 risk scores, classify severity, and trigger proportional
automated security responses via AccessAuthenticationAgent and SecureStorageAgent.

Security invariants:
- Never logs passwords, OTP values, encryption keys, private keys, or plaintext files.
- Never automatically deletes files or permanently locks out user accounts.
- Avoids treating a single IP address change as proof of an attack.
"""

import secrets
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from agents.base import BaseAgent
from database.auth_store import get_auth_store
from database.security_store import SecurityStore, get_security_store
from models.agent import AgentExecutionResult, AgentLifecyclePhase
from models.encrypted_file import StorageStatus
from models.security import (
    ActivityEventType,
    DetectedAnomaly,
    RiskSeverity,
    SecurityActivityEvent,
    SecurityRiskSummary,
)
from notifications.dispatcher import AlertSeverity, get_notification_dispatcher

_AUTH_FAILURE_TYPES = {
    ActivityEventType.LOGIN_ATTEMPT,
    ActivityEventType.OTP_VERIFY,
    ActivityEventType.TOTP_VERIFY,
}
_FILE_ACCESS_TYPES = {
    ActivityEventType.FILE_ACCESS,
    ActivityEventType.FILE_DOWNLOAD,
    ActivityEventType.FILE_DECRYPT,
}


def classify_risk_severity(score: int) -> RiskSeverity:
    """Map a 0–100 numeric risk score to its severity band."""
    clamped = max(0, min(100, score))
    if clamped >= 80:
        return RiskSeverity.CRITICAL
    if clamped >= 60:
        return RiskSeverity.HIGH
    if clamped >= 30:
        return RiskSeverity.MEDIUM
    return RiskSeverity.LOW


class AnomalyDetectionAgent(BaseAgent):
    """Rule-based activity monitor, 0–100 risk scorer, and automated security responder."""

    agent_id = "anomaly_detection_agent"
    name = "Anomaly Detection Agent"
    responsibility = (
        "Monitor login, access, IP, and decryption telemetry; score risk (0-100); "
        "and trigger proportional alerts, fresh-auth prompts, or file quarantine."
    )
    phase = AgentLifecyclePhase.ACTIVE
    capabilities = [
        "rule_based_anomaly_detection",
        "risk_scoring_0_to_100",
        "automated_reauth_and_quarantine_response",
        "per_user_security_timeline",
    ]

    def __init__(self, store: Optional[SecurityStore] = None) -> None:
        self._store = store

    @property
    def store(self) -> SecurityStore:
        return self._store if self._store is not None else get_security_store()

    def record_activity(
        self,
        *,
        user_id: str,
        event_type: ActivityEventType,
        success: bool = True,
        ip_address: Optional[str] = None,
        file_id: Optional[str] = None,
        session_id: Optional[str] = None,
        detail: str = "",
        timestamp: Optional[datetime] = None,
    ) -> SecurityActivityEvent:
        """Record a sanitized activity event scoped strictly to `user_id`."""
        event = SecurityActivityEvent(
            event_id=f"evt_{secrets.token_hex(8)}",
            user_id=user_id,
            event_type=event_type,
            timestamp=timestamp or datetime.now(timezone.utc),
            ip_address=ip_address,
            file_id=file_id,
            success=success,
            session_id=session_id,
            detail=detail[:300],
        )
        return self.store.save_activity(event)

    @staticmethod
    def _notify_alert_agent(anomaly: DetectedAnomaly) -> None:
        from agents.alert_notification_agent import AlertNotificationAgent
        from agents.registry import get_agent_registry

        alert_agent = get_agent_registry().get("alert_notification_agent")
        if isinstance(alert_agent, AlertNotificationAgent):
            alert_agent.notify_from_anomaly(anomaly)

    def _apply_automatic_response(self, anomaly: DetectedAnomaly) -> DetectedAnomaly:
        """Execute proportional automated response for LOW / MEDIUM / HIGH / CRITICAL anomalies."""
        dispatcher = get_notification_dispatcher()
        severity = anomaly.severity

        if severity == RiskSeverity.LOW:
            return anomaly.model_copy(update={"automatic_action": "activity_recorded"})

        if severity == RiskSeverity.MEDIUM:
            dispatcher.dispatch_foundation_event(
                anomaly.anomaly_type,
                AlertSeverity.WARNING,
                f"user={anomaly.associated_user}: {anomaly.detection_reason}",
            )
            responded = anomaly.model_copy(update={"automatic_action": "security_warning"})
            self._notify_alert_agent(responded)
            return responded

        if severity == RiskSeverity.HIGH:
            dispatcher.dispatch_foundation_event(
                anomaly.anomaly_type,
                AlertSeverity.WARNING,
                f"HIGH risk user={anomaly.associated_user}: {anomaly.detection_reason}",
            )
            self._invalidate_fresh_auth(anomaly.associated_user)
            responded = anomaly.model_copy(
                update={
                    "automatic_action": "alert_and_fresh_auth_required",
                    "fresh_auth_required": True,
                }
            )
            self._notify_alert_agent(responded)
            return responded

        # CRITICAL (80–100): Alert + request quarantine on affected file via SecureStorageAgent
        dispatcher.dispatch_foundation_event(
            anomaly.anomaly_type,
            AlertSeverity.CRITICAL,
            f"CRITICAL user={anomaly.associated_user}: {anomaly.detection_reason}",
        )
        self._invalidate_fresh_auth(anomaly.associated_user)

        quarantine_applied = False
        if anomaly.associated_file:
            quarantine_applied = self._request_file_quarantine(
                file_id=anomaly.associated_file,
                user_id=anomaly.associated_user,
                reason=f"Automatic quarantine ({anomaly.anomaly_type}): {anomaly.detection_reason}",
            )

        responded = anomaly.model_copy(
            update={
                "automatic_action": "file_quarantined" if quarantine_applied else "critical_alert_and_access_restricted",
                "quarantine_applied": quarantine_applied,
                "fresh_auth_required": True,
            }
        )
        self._notify_alert_agent(responded)
        return responded

    @staticmethod
    def _invalidate_fresh_auth(user_id: str) -> None:
        """Require fresh authentication without permanently locking out the user account."""
        auth_store = get_auth_store()
        profile = auth_store.get_profile(user_id)
        if profile is not None:
            auth_store.save_profile(profile.model_copy(update={"last_fresh_auth_at": None}))
        stale_ts = datetime.now(timezone.utc) - timedelta(hours=2)
        for sess in auth_store.list_sessions_for_user(user_id):
            if not sess.revoked:
                auth_store.save_session(sess.model_copy(update={"fresh_auth_at": stale_ts}))

    @staticmethod
    def _request_file_quarantine(file_id: str, user_id: str, reason: str) -> bool:
        """Request quarantine through SecureStorageAgent without deleting encrypted files."""
        from agents.registry import get_agent_registry
        from agents.secure_storage_agent import SecureStorageAgent

        storage_agent = get_agent_registry().get("secure_storage_agent")
        if not isinstance(storage_agent, SecureStorageAgent):  # pragma: no cover
            return False

        try:
            meta = storage_agent.get_file_metadata(file_id, actor_uid=user_id)
            if meta.storage_status == StorageStatus.ACTIVE:
                storage_agent.quarantine_file(file_id=file_id, reason=reason[:450], actor_uid=user_id)
                return True
            if meta.storage_status == StorageStatus.QUARANTINED:
                return True
        except Exception:
            return False
        return False

    def _is_recent_duplicate(
        self,
        existing_anomalies: List[DetectedAnomaly],
        anomaly_type: str,
        associated_file: Optional[str],
        now: datetime,
    ) -> bool:
        cutoff = now - timedelta(seconds=60)
        return any(
            a.anomaly_type == anomaly_type
            and a.associated_file == associated_file
            and a.timestamp >= cutoff
            for a in existing_anomalies
        )

    def analyze_user_activity(self, *, user_id: str, now: Optional[datetime] = None) -> List[DetectedAnomaly]:
        """Evaluate all detection rules for `user_id` and persist/respond to new anomalies."""
        ref_now = now or datetime.now(timezone.utc)
        events = self.store.list_activities(user_id=user_id, limit=500)
        existing_anomalies = self.store.list_anomalies(user_id=user_id, limit=200)
        self.store.set_last_analysis_timestamp(user_id, ref_now)

        candidates: List[Tuple[str, int, str, Optional[str]]] = []

        # RULE 1: > 5 failed login/auth attempts within 5 minutes
        five_min_ago = ref_now - timedelta(minutes=5)
        failed_logins = [
            e for e in events
            if e.event_type in _AUTH_FAILURE_TYPES and not e.success and e.timestamp >= five_min_ago
        ]
        if len(failed_logins) > 5:
            score = min(100, 72 + (len(failed_logins) - 6) * 5)
            candidates.append(
                (
                    "failed_login_burst",
                    score,
                    f"{len(failed_logins)} failed authentication attempts within 5 minutes.",
                    None,
                )
            )

        # RULE 2: > 20 file access attempts within 2 minutes
        two_min_ago = ref_now - timedelta(minutes=2)
        recent_accesses = [
            e for e in events if e.event_type in _FILE_ACCESS_TYPES and e.timestamp >= two_min_ago
        ]
        if len(recent_accesses) > 20:
            score = 84 if len(recent_accesses) >= 30 else 66
            file_counts = Counter(e.file_id for e in recent_accesses if e.file_id)
            top_file = file_counts.most_common(1)[0][0] if file_counts else None
            candidates.append(
                (
                    "excessive_file_access",
                    score,
                    f"{len(recent_accesses)} file access attempts detected within 2 minutes.",
                    top_file,
                )
            )

        # RULE 3: Repeated access attempts against quarantined or unauthorized files (>= 3 within 10 min)
        ten_min_ago = ref_now - timedelta(minutes=10)
        unauthorized_events = [
            e for e in events
            if e.timestamp >= ten_min_ago
            and (
                e.event_type == ActivityEventType.UNAUTHORIZED_ACCESS
                or (
                    not e.success
                    and e.event_type in {ActivityEventType.FILE_ACCESS, ActivityEventType.FILE_DECRYPT}
                    and "quarantine" in e.detail.lower()
                )
            )
        ]
        if len(unauthorized_events) >= 3:
            file_counts = Counter(e.file_id for e in unauthorized_events if e.file_id)
            top_file = file_counts.most_common(1)[0][0] if file_counts else None
            candidates.append(
                (
                    "repeated_unauthorized_access",
                    86,
                    f"{len(unauthorized_events)} unauthorized or quarantined file access attempts within 10 minutes.",
                    top_file,
                )
            )

        # RULE 4: Multiple unusual IP address changes within 10 minutes (>= 3 distinct IPs; single IP change is benign)
        distinct_ips = {
            e.ip_address.strip()
            for e in events
            if e.timestamp >= ten_min_ago and e.ip_address and e.ip_address.strip()
        }
        if len(distinct_ips) >= 3:
            score = 68 if len(distinct_ips) >= 4 else 45
            candidates.append(
                (
                    "rapid_ip_changes",
                    score,
                    f"Activity originated from {len(distinct_ips)} distinct IP addresses within 10 minutes.",
                    None,
                )
            )

        # RULE 5: Unusual download activity (>= 10 downloads in 5 min, or >= 5 off-hours downloads)
        downloads_5m = [
            e for e in events if e.event_type == ActivityEventType.FILE_DOWNLOAD and e.timestamp >= five_min_ago
        ]
        off_hours_downloads = [
            e for e in downloads_5m if 0 <= e.timestamp.hour < 5
        ]
        if len(downloads_5m) >= 10 or len(off_hours_downloads) >= 5:
            file_counts = Counter(e.file_id for e in downloads_5m if e.file_id)
            top_file = file_counts.most_common(1)[0][0] if file_counts else None
            score = 72 if len(downloads_5m) >= 15 else 48
            candidates.append(
                (
                    "unusual_download_activity",
                    score,
                    f"Unusual download volume detected ({len(downloads_5m)} downloads in 5 minutes).",
                    top_file,
                )
            )

        # RULE 6: Repeated failed decryption attempts (>= 4 within 5 minutes)
        failed_decrypts = [
            e for e in events
            if e.event_type == ActivityEventType.FILE_DECRYPT and not e.success and e.timestamp >= five_min_ago
        ]
        if len(failed_decrypts) >= 4:
            file_counts = Counter(e.file_id for e in failed_decrypts if e.file_id)
            top_file = file_counts.most_common(1)[0][0] if file_counts else None
            score = 84 if top_file else 70
            candidates.append(
                (
                    "repeated_failed_decryption",
                    score,
                    f"{len(failed_decrypts)} failed decryption attempts within 5 minutes.",
                    top_file,
                )
            )

        newly_detected: List[DetectedAnomaly] = []
        for anomaly_type, score, reason, target_file in candidates:
            if self._is_recent_duplicate(existing_anomalies, anomaly_type, target_file, ref_now):
                continue
            severity = classify_risk_severity(score)
            anomaly = DetectedAnomaly(
                anomaly_id=f"anom_{secrets.token_hex(8)}",
                anomaly_type=anomaly_type,
                risk_score=score,
                severity=severity,
                detection_reason=reason,
                timestamp=ref_now,
                associated_user=user_id,
                associated_file=target_file,
            )
            responded = self._apply_automatic_response(anomaly)
            self.store.save_anomaly(responded)
            newly_detected.append(responded)

        return newly_detected

    def record_and_evaluate(
        self,
        *,
        user_id: str,
        event_type: ActivityEventType,
        success: bool = True,
        ip_address: Optional[str] = None,
        file_id: Optional[str] = None,
        session_id: Optional[str] = None,
        detail: str = "",
    ) -> List[DetectedAnomaly]:
        """Record an activity event and immediately run rule evaluation for `user_id`."""
        self.record_activity(
            user_id=user_id,
            event_type=event_type,
            success=success,
            ip_address=ip_address,
            file_id=file_id,
            session_id=session_id,
            detail=detail,
        )
        return self.analyze_user_activity(user_id=user_id)

    def get_risk_summary(self, *, user_id: str) -> SecurityRiskSummary:
        """Compute per-user risk summary and severity breakdown."""
        events = self.store.list_activities(user_id=user_id, limit=500)
        anomalies = self.store.list_anomalies(user_id=user_id, limit=500)
        last_ts = self.store.get_last_analysis_timestamp(user_id)

        low_count = sum(1 for a in anomalies if a.severity == RiskSeverity.LOW)
        med_count = sum(1 for a in anomalies if a.severity == RiskSeverity.MEDIUM)
        high_count = sum(1 for a in anomalies if a.severity == RiskSeverity.HIGH)
        crit_count = sum(1 for a in anomalies if a.severity == RiskSeverity.CRITICAL)

        current_score = max((a.risk_score for a in anomalies), default=0)
        return SecurityRiskSummary(
            events_analyzed=len(events),
            total_anomalies=len(anomalies),
            low_risk_events=low_count,
            medium_risk_events=med_count,
            high_risk_events=high_count,
            critical_events=crit_count,
            current_risk_score=current_score,
            current_risk_level=classify_risk_severity(current_score),
            last_analysis_timestamp=last_ts,
        )

    def execute(self, context: Dict[str, Any] | None = None) -> AgentExecutionResult:
        """Preserve preview contract when `context is None`; execute anomaly checks when context is supplied."""
        if context is None:
            return AgentExecutionResult(
                agent_id=self.agent_id,
                implemented=False,
                message="Anomaly Detection Agent preview contract — supply operation context or call /api/v1/security/risk-summary.",
                payload={"supported_actions": ["analyze", "risk_summary", "list_anomalies", "list_activity"]},
            )

        action = str(context.get("action", "risk_summary")).lower()
        user_id = str(context.get("user_id", "local_vault_operator"))

        if action == "analyze":
            detected = self.analyze_user_activity(user_id=user_id)
            return AgentExecutionResult(
                agent_id=self.agent_id,
                implemented=True,
                message=f"Analyzed activity; detected {len(detected)} anomaly(ies).",
                payload={
                    "anomalies_detected": len(detected),
                    "anomalies": [a.model_dump(mode="json") for a in detected],
                    "risk_summary": self.get_risk_summary(user_id=user_id).model_dump(mode="json"),
                },
            )

        summary = self.get_risk_summary(user_id=user_id)
        return AgentExecutionResult(
            agent_id=self.agent_id,
            implemented=True,
            message="Security risk summary computed.",
            payload=summary.model_dump(mode="json"),
        )
