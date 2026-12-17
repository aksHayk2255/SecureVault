"""Pydantic schemas for Alert and Notification Agent and `/api/v1/notifications` endpoints."""

from datetime import datetime, timezone
from enum import Enum
from typing import List, Optional

from pydantic import BaseModel, Field


class NotificationType(str, Enum):
    """Supported security notification types."""

    SUCCESSFUL_LOGIN = "successful_login"
    SUSPICIOUS_LOGIN = "suspicious_login"
    MULTIPLE_FAILED_LOGINS = "multiple_failed_logins"
    UNUSUAL_IP_ACTIVITY = "unusual_ip_activity"
    UNUSUAL_FILE_DOWNLOAD = "unusual_file_download"
    FAILED_DECRYPTION = "failed_decryption"
    FILE_QUARANTINED = "file_quarantined"
    FILE_RESTORED = "file_restored"
    CRITICAL_SECURITY_ALERT = "critical_security_alert"


class NotificationSeverity(str, Enum):
    """Alert severity levels aligned with risk posture."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class DeliveryStatus(str, Enum):
    """Email + in-app notification delivery tracking."""

    IN_APP_ONLY = "in_app_only"
    SENT = "sent"
    FAILED = "failed"


class NotificationRecord(BaseModel):
    """In-app and email alert record (never stores secrets, OTPs, passwords, or keys)."""

    notification_id: str
    user_id: str
    event_type: NotificationType
    severity: NotificationSeverity
    title: str
    message: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    read: bool = False
    delivery_status: DeliveryStatus = DeliveryStatus.IN_APP_ONLY
    delivery_error: Optional[str] = None
    source_event_key: Optional[str] = None
    associated_file: Optional[str] = None


class NotificationListResponse(BaseModel):
    """Response returned by `GET /api/v1/notifications`."""

    count: int
    unread_count: int
    notifications: List[NotificationRecord] = Field(default_factory=list)


class UnreadCountResponse(BaseModel):
    """Response returned by `GET /api/v1/notifications/unread-count`."""

    unread_count: int


class MarkAllReadResponse(BaseModel):
    """Response returned by `POST /api/v1/notifications/mark-all-read`."""

    updated_count: int


class DeleteNotificationResponse(BaseModel):
    """Response returned by `DELETE /api/v1/notifications/{notification_id}`."""

    deleted: bool = True
    notification_id: str


class NotificationTelemetryResponse(BaseModel):
    """Monitoring metrics for Alert & Notification Agent."""

    agent_id: str = "alert_notification_agent"
    notifications_generated: int = 0
    emails_sent: int = 0
    failed_deliveries: int = 0
    unread_notifications: int = 0
    last_notification_timestamp: Optional[datetime] = None
