"""Security telemetry, anomaly detection, and risk summary endpoints."""

from typing import Optional

from fastapi import APIRouter, Depends, Query, Request

from agents.anomaly_detection_agent import AnomalyDetectionAgent
from agents.orchestrator import get_agent_orchestrator
from agents.registry import get_agent_registry
from authentication.firebase_auth import AuthenticatedUser, get_authorized_vault_user
from utils.validators import resolve_client_ip
from models.security import (
    ActivityEventType,
    AnalyzeActivityRequest,
    AnalyzeActivityResponse,
    AnomalyListResponse,
    RiskSeverity,
    SecurityActivityListResponse,
    SecurityRiskSummary,
)

router = APIRouter(prefix="/security", tags=["Security & Anomaly Detection"])


def _get_anomaly_agent() -> AnomalyDetectionAgent:
    agent = get_agent_registry().get("anomaly_detection_agent")
    if not isinstance(agent, AnomalyDetectionAgent):  # pragma: no cover - defensive guard
        return AnomalyDetectionAgent()
    return agent


@router.get("/activity", response_model=SecurityActivityListResponse, summary="List user security activity logs")
async def get_security_activity(
    event_type: Optional[ActivityEventType] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> SecurityActivityListResponse:
    """Return sanitized security activity history owned by the authenticated user."""
    events = _get_anomaly_agent().store.list_activities(user_id=current_user.uid, limit=limit)
    if event_type is not None:
        events = [e for e in events if e.event_type == event_type]
    return SecurityActivityListResponse(count=len(events), events=events)


@router.get("/anomalies", response_model=AnomalyListResponse, summary="List detected anomalies")
async def get_detected_anomalies(
    severity: Optional[RiskSeverity] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> AnomalyListResponse:
    """Return detected anomalies owned by the authenticated user."""
    anomalies = _get_anomaly_agent().store.list_anomalies(user_id=current_user.uid, limit=limit)
    if severity is not None:
        anomalies = [a for a in anomalies if a.severity == severity]
    return AnomalyListResponse(count=len(anomalies), anomalies=anomalies)


@router.get("/risk-summary", response_model=SecurityRiskSummary, summary="Get user risk posture summary")
async def get_risk_summary(
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> SecurityRiskSummary:
    """Return aggregate risk score, severity counts, and last analysis timestamp for the caller."""
    return _get_anomaly_agent().get_risk_summary(user_id=current_user.uid)


@router.post("/analyze", response_model=AnalyzeActivityResponse, summary="Analyze activity and run detection rules")
async def analyze_security_activity(
    request: Request,
    payload: AnalyzeActivityRequest = AnalyzeActivityRequest(),
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> AnalyzeActivityResponse:
    """Optionally log a sanitized activity event and run AnomalyDetectionAgent rules for the caller.

    Security note: ignores arbitrary client-supplied `payload.ip_address` and resolves IP
    from the verified socket peer (or explicitly trusted proxy).
    """
    client_ip = resolve_client_ip(request)
    anomalies, summary, _trace = get_agent_orchestrator().orchestrate_security_event(
        user=current_user,
        event_type=payload.event_type,
        success=payload.success,
        ip_address=client_ip,
        file_id=payload.file_id,
        detail=payload.detail,
    )
    return AnalyzeActivityResponse(
        events_analyzed=summary.events_analyzed,
        anomalies_detected=len(anomalies),
        anomalies=anomalies,
        risk_summary=summary,
    )
