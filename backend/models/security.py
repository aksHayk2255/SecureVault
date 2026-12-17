"""Pydantic schemas for Anomaly Detection Agent, activity logging, and `/api/v1/security` endpoints."""

from datetime import datetime, timezone
from enum import Enum
from typing import List, Optional

from pydantic import BaseModel, Field


class ActivityEventType(str, Enum):
    """Categorized security telemetry event types."""

    LOGIN_ATTEMPT = "login_attempt"
    OTP_VERIFY = "otp_verify"
    TOTP_VERIFY = "totp_verify"
    FILE_ACCESS = "file_access"
    FILE_DOWNLOAD = "file_download"
    FILE_ENCRYPT = "file_encrypt"
    FILE_DECRYPT = "file_decrypt"
    QUARANTINE = "quarantine"
    RESTORE = "restore"
    UNAUTHORIZED_ACCESS = "unauthorized_access"
    SECURITY_ALERT = "security_alert"


class RiskSeverity(str, Enum):
    """Risk classification bands from 0–100."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class SecurityActivityEvent(BaseModel):
    """Sanitized activity log record (never stores passwords, OTPs, keys, or plaintext files)."""

    event_id: str
    user_id: str
    event_type: ActivityEventType
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    ip_address: Optional[str] = None
    file_id: Optional[str] = None
    success: bool = True
    session_id: Optional[str] = None
    detail: str = ""


class DetectedAnomaly(BaseModel):
    """Rule-based anomaly detection output with risk score and automated response."""

    anomaly_id: str
    anomaly_type: str
    risk_score: int = Field(ge=0, le=100)
    severity: RiskSeverity
    detection_reason: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    associated_user: str
    associated_file: Optional[str] = None
    automatic_action: str = "logged"
    quarantine_applied: bool = False
    fresh_auth_required: bool = False


class SecurityRiskSummary(BaseModel):
    """Aggregate per-user security risk posture and anomaly breakdown."""

    agent_id: str = "anomaly_detection_agent"
    monitoring_status: str = "active"
    events_analyzed: int = 0
    total_anomalies: int = 0
    low_risk_events: int = 0
    medium_risk_events: int = 0
    high_risk_events: int = 0
    critical_events: int = 0
    current_risk_score: int = 0
    current_risk_level: RiskSeverity = RiskSeverity.LOW
    last_analysis_timestamp: Optional[datetime] = None


class SecurityActivityListResponse(BaseModel):
    """Response for `GET /api/v1/security/activity`."""

    count: int
    events: List[SecurityActivityEvent] = Field(default_factory=list)


class AnomalyListResponse(BaseModel):
    """Response for `GET /api/v1/security/anomalies`."""

    count: int
    anomalies: List[DetectedAnomaly] = Field(default_factory=list)


class AnalyzeActivityRequest(BaseModel):
    """Optional event submission + evaluation trigger for `POST /api/v1/security/analyze`."""

    event_type: Optional[ActivityEventType] = None
    ip_address: Optional[str] = Field(default=None, max_length=64)
    file_id: Optional[str] = Field(default=None, max_length=128)
    success: bool = True
    detail: str = Field(default="", max_length=300)


class AnalyzeActivityResponse(BaseModel):
    """Response returned by `POST /api/v1/security/analyze`."""

    events_analyzed: int
    anomalies_detected: int
    anomalies: List[DetectedAnomaly] = Field(default_factory=list)
    risk_summary: SecurityRiskSummary
