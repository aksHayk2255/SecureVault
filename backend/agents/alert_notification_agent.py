"""Alert and Notification Agent module (independent).

Receives security events from AnomalyDetectionAgent, AccessAuthenticationAgent,
and SecureStorageAgent, prevents duplicate notifications, persists per-user
in-app alerts, and dispatches sanitized HTML/text emails via NotificationDispatcher.
"""

import secrets
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from agents.base import BaseAgent
from app.exceptions import AuthorizationError, NotFoundError
from database.auth_store import get_auth_store
from database.notification_store import NotificationStore, get_notification_store
from models.agent import AgentExecutionResult, AgentLifecyclePhase
from models.notification import (
    DeleteNotificationResponse,
    DeliveryStatus,
    MarkAllReadResponse,
    NotificationRecord,
    NotificationSeverity,
    NotificationTelemetryResponse,
    NotificationType,
)
from models.security import DetectedAnomaly, RiskSeverity
from notifications.dispatcher import (
    NotificationDispatcher,
    build_email_templates,
    get_notification_dispatcher,
    sanitize_notification_text,
)

_ANOMALY_TO_NOTIFICATION_TYPE: Dict[str, NotificationType] = {
    "failed_login_burst": NotificationType.MULTIPLE_FAILED_LOGINS,
    "excessive_file_access": NotificationType.UNUSUAL_FILE_DOWNLOAD,
    "repeated_unauthorized_access": NotificationType.CRITICAL_SECURITY_ALERT,
    "rapid_ip_changes": NotificationType.UNUSUAL_IP_ACTIVITY,
    "unusual_download_activity": NotificationType.UNUSUAL_FILE_DOWNLOAD,
    "repeated_failed_decryption": NotificationType.FAILED_DECRYPTION,
}

_RISK_TO_NOTIFICATION_SEVERITY: Dict[RiskSeverity, NotificationSeverity] = {
    RiskSeverity.LOW: NotificationSeverity.LOW,
    RiskSeverity.MEDIUM: NotificationSeverity.MEDIUM,
    RiskSeverity.HIGH: NotificationSeverity.HIGH,
    RiskSeverity.CRITICAL: NotificationSeverity.CRITICAL,
}


class AlertNotificationAgent(BaseAgent):
    """Generates, deduplicates, stores, and delivers security alerts and notifications."""

    agent_id = "alert_notification_agent"
    name = "Alert and Notification Agent"
    responsibility = (
        "Generate prioritized in-app and email security notifications from anomaly, auth, "
        "and storage events while filtering secrets and preventing duplicates."
    )
    phase = AgentLifecyclePhase.ACTIVE
    capabilities = [
        "in_app_notification_center",
        "smtp_html_and_text_alerts",
        "duplicate_alert_suppression",
        "sensitive_content_filtering",
    ]

    def __init__(
        self,
        store: Optional[NotificationStore] = None,
        dispatcher: Optional[NotificationDispatcher] = None,
        email_sender: Optional[Callable[[str, str, str, str], Tuple[DeliveryStatus, Optional[str]]]] = None,
    ) -> None:
        self._store = store
        self._dispatcher = dispatcher
        self._email_sender = email_sender

    @property
    def store(self) -> NotificationStore:
        return self._store if self._store is not None else get_notification_store()

    @property
    def dispatcher(self) -> NotificationDispatcher:
        return self._dispatcher if self._dispatcher is not None else get_notification_dispatcher()

    def _resolve_user_email(self, user_id: str, explicit_email: Optional[str]) -> Optional[str]:
        if explicit_email and explicit_email.strip():
            return explicit_email.strip()
        profile = get_auth_store().get_profile(user_id)
        return profile.email if profile and profile.email else None

    def notify(
        self,
        *,
        user_id: str,
        event_type: NotificationType,
        severity: NotificationSeverity,
        title: str,
        message: str,
        recipient_email: Optional[str] = None,
        source_event_key: Optional[str] = None,
        associated_file: Optional[str] = None,
        deduplicate: bool = True,
    ) -> Optional[NotificationRecord]:
        """Create, deduplicate, persist, and optionally email a sanitized notification."""
        safe_title = sanitize_notification_text(title)
        safe_message = sanitize_notification_text(message)
        dedup_key = source_event_key or f"{event_type.value}:{associated_file or 'none'}:{safe_title}"

        if deduplicate and self.store.has_recent_duplicate(
            user_id=user_id,
            event_type=event_type,
            source_event_key=dedup_key,
            window_seconds=120,
        ):
            return None

        record = NotificationRecord(
            notification_id=f"notif_{secrets.token_hex(8)}",
            user_id=user_id,
            event_type=event_type,
            severity=severity,
            title=safe_title,
            message=safe_message,
            timestamp=datetime.now(timezone.utc),
            read=False,
            delivery_status=DeliveryStatus.IN_APP_ONLY,
            source_event_key=dedup_key,
            associated_file=associated_file,
        )

        target_email = self._resolve_user_email(user_id, recipient_email)
        delivery_status = DeliveryStatus.IN_APP_ONLY
        delivery_error: Optional[str] = None

        if target_email:
            subject, plain_body, html_body = build_email_templates(record)
            if self._email_sender is not None:
                delivery_status, delivery_error = self._email_sender(
                    target_email, subject, plain_body, html_body
                )
            else:
                delivery_status, delivery_error = self.dispatcher.send_email_notification(
                    recipient_email=target_email,
                    subject=subject,
                    plain_body=plain_body,
                    html_body=html_body,
                )

        final_record = record.model_copy(
            update={
                "delivery_status": delivery_status,
                "delivery_error": delivery_error,
            }
        )
        return self.store.save(final_record)

    def notify_from_anomaly(
        self,
        anomaly: DetectedAnomaly,
        *,
        recipient_email: Optional[str] = None,
    ) -> Optional[NotificationRecord]:
        """Translate a DetectedAnomaly into a deduplicated notification + optional email alert."""
        notif_type = _ANOMALY_TO_NOTIFICATION_TYPE.get(
            anomaly.anomaly_type,
            NotificationType.CRITICAL_SECURITY_ALERT
            if anomaly.severity == RiskSeverity.CRITICAL
            else NotificationType.SUSPICIOUS_LOGIN,
        )
        severity = _RISK_TO_NOTIFICATION_SEVERITY.get(anomaly.severity, NotificationSeverity.MEDIUM)
        title = f"{anomaly.severity.value} Security Anomaly: {anomaly.anomaly_type.replace('_', ' ').title()}"
        message = (
            f"{anomaly.detection_reason} (Risk score: {anomaly.risk_score}/100, "
            f"Automated response: {anomaly.automatic_action})."
        )
        dedup_key = f"anomaly:{anomaly.anomaly_type}:{anomaly.associated_file or 'none'}"

        return self.notify(
            user_id=anomaly.associated_user,
            event_type=notif_type,
            severity=severity,
            title=title,
            message=message,
            recipient_email=recipient_email,
            source_event_key=dedup_key,
            associated_file=anomaly.associated_file,
        )

    def list_notifications(self, *, user_id: str, unread_only: bool = False) -> List[NotificationRecord]:
        items = self.store.list_for_user(user_id=user_id, limit=200)
        if unread_only:
            return [n for n in items if not n.read]
        return items

    def get_unread_count(self, *, user_id: str) -> int:
        items = self.store.list_for_user(user_id=user_id, limit=500)
        return sum(1 for n in items if not n.read)

    def mark_read(self, *, user_id: str, notification_id: str) -> NotificationRecord:
        record = self.store.get(notification_id)
        if record is None:
            raise NotFoundError(f"Notification '{notification_id}' was not found.")
        if record.user_id != user_id:
            raise AuthorizationError("You cannot modify another user's notification.")
        if record.read:
            return record
        return self.store.save(record.model_copy(update={"read": True}))

    def mark_all_read(self, *, user_id: str) -> MarkAllReadResponse:
        items = self.store.list_for_user(user_id=user_id, limit=500)
        updated = 0
        for item in items:
            if not item.read:
                self.store.save(item.model_copy(update={"read": True}))
                updated += 1
        return MarkAllReadResponse(updated_count=updated)

    def delete_notification(self, *, user_id: str, notification_id: str) -> DeleteNotificationResponse:
        record = self.store.get(notification_id)
        if record is None:
            raise NotFoundError(f"Notification '{notification_id}' was not found.")
        if record.user_id != user_id:
            raise AuthorizationError("You cannot delete another user's notification.")
        self.store.delete(notification_id)
        return DeleteNotificationResponse(deleted=True, notification_id=notification_id)

    def get_telemetry(self, *, user_id: str) -> NotificationTelemetryResponse:
        items = self.store.list_for_user(user_id=user_id, limit=500)
        emails_sent = sum(1 for n in items if n.delivery_status == DeliveryStatus.SENT)
        failed = sum(1 for n in items if n.delivery_status == DeliveryStatus.FAILED)
        unread = sum(1 for n in items if not n.read)
        last_ts = items[0].timestamp if items else None
        return NotificationTelemetryResponse(
            notifications_generated=len(items),
            emails_sent=emails_sent,
            failed_deliveries=failed,
            unread_notifications=unread,
            last_notification_timestamp=last_ts,
        )

    def execute(self, context: Dict[str, Any] | None = None) -> AgentExecutionResult:
        """Preserve preview contract when `context is None`; execute notification ops when context supplied."""
        if context is None:
            return AgentExecutionResult(
                agent_id=self.agent_id,
                implemented=False,
                message="Alert and Notification Agent preview contract — supply operation context or call /api/v1/notifications.",
                payload={"supported_actions": ["telemetry", "notify", "unread_count"]},
            )

        action = str(context.get("action", "telemetry")).lower()
        user_id = str(context.get("user_id", "local_vault_operator"))

        if action == "notify":
            record = self.notify(
                user_id=user_id,
                event_type=NotificationType(context.get("event_type", NotificationType.CRITICAL_SECURITY_ALERT)),
                severity=NotificationSeverity(context.get("severity", NotificationSeverity.HIGH)),
                title=str(context.get("title", "Security Alert")),
                message=str(context.get("message", "Security event triggered.")),
                recipient_email=context.get("recipient_email"),
                associated_file=context.get("associated_file"),
                deduplicate=bool(context.get("deduplicate", True)),
            )
            return AgentExecutionResult(
                agent_id=self.agent_id,
                implemented=True,
                message="Notification processed." if record else "Duplicate notification suppressed.",
                payload={"notification": record.model_dump(mode="json") if record else None},
            )

        telemetry = self.get_telemetry(user_id=user_id)
        return AgentExecutionResult(
            agent_id=self.agent_id,
            implemented=True,
            message="Notification telemetry retrieved.",
            payload=telemetry.model_dump(mode="json"),
        )
