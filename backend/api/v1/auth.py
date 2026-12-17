"""Authentication, Email OTP, TOTP MFA, and session management endpoints."""

from fastapi import APIRouter, Depends, Request, status

from agents.access_authentication_agent import AccessAuthenticationAgent
from agents.alert_notification_agent import AlertNotificationAgent
from agents.anomaly_detection_agent import AnomalyDetectionAgent
from agents.registry import get_agent_registry
from app.config import get_settings
from app.exceptions import AuthenticationError
from authentication.firebase_auth import AuthenticatedUser, get_authorized_vault_user
from utils.rate_limiter import enforce_rate_limit
from utils.validators import resolve_client_ip
from models.notification import NotificationSeverity, NotificationType
from models.security import ActivityEventType
from models.auth import (
    AuthSessionRecord,
    CreateSessionRequest,
    MfaPolicyResponse,
    MfaPolicyUpdateRequest,
    OtpRequestPayload,
    OtpRequestResponse,
    OtpVerifyPayload,
    OtpVerifyResponse,
    RevokeSessionResponse,
    SessionListResponse,
    TotpSetupRequest,
    TotpSetupResponse,
    TotpVerifyPayload,
    TotpVerifyResponse,
)

router = APIRouter(prefix="/auth", tags=["Authentication & MFA"])


def _get_auth_agent() -> AccessAuthenticationAgent:
    agent = get_agent_registry().get("access_authentication_agent")
    if not isinstance(agent, AccessAuthenticationAgent):  # pragma: no cover - defensive guard
        return AccessAuthenticationAgent()
    return agent


def _record_auth_event(
    request: Request,
    user: AuthenticatedUser,
    event_type: ActivityEventType,
    success: bool,
    detail: str,
) -> None:
    anomaly_agent = get_agent_registry().get("anomaly_detection_agent")
    if isinstance(anomaly_agent, AnomalyDetectionAgent):
        anomaly_agent.record_and_evaluate(
            user_id=user.uid,
            event_type=event_type,
            success=success,
            ip_address=resolve_client_ip(request),
            session_id=user.session_id,
            detail=detail,
        )


@router.get("/status", response_model=MfaPolicyResponse, summary="Get authenticated user MFA & policy status")
async def get_auth_status(
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> MfaPolicyResponse:
    """Return current user's MFA policy and fresh-authentication status."""
    return _get_auth_agent().get_mfa_policy(
        uid=current_user.uid,
        email=current_user.email,
        session_id=current_user.session_id,
        token_auth_time=current_user.auth_time,
    )


@router.put("/mfa-policy", response_model=MfaPolicyResponse, summary="Update 2FA preferences")
async def update_mfa_policy(
    payload: MfaPolicyUpdateRequest,
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> MfaPolicyResponse:
    """Enable or disable supported second factors (requires fresh auth when disabling MFA)."""
    return _get_auth_agent().update_mfa_policy(
        uid=current_user.uid,
        email_otp_enabled=payload.email_otp_enabled,
        totp_enabled=payload.totp_enabled,
        preferred_mode=payload.preferred_mode,
        session_id=payload.session_id or current_user.session_id,
        token_auth_time=current_user.auth_time,
    )


@router.post("/otp/request", response_model=OtpRequestResponse, summary="Request a single-use Email OTP")
async def request_email_otp(
    request: Request,
    payload: OtpRequestPayload,
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> OtpRequestResponse:
    """Generate and send a hashed single-use Email OTP bound to the authenticated identity."""
    enforce_rate_limit(
        request,
        bucket="auth_otp_request",
        limit=get_settings().rate_limit_auth_per_minute,
        actor_uid=current_user.uid,
    )
    return _get_auth_agent().request_email_otp(uid=current_user.uid, email=payload.email)


@router.post("/otp/verify", response_model=OtpVerifyResponse, summary="Verify an Email OTP code")
async def verify_email_otp(
    request: Request,
    payload: OtpVerifyPayload,
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> OtpVerifyResponse:
    """Verify a single-use Email OTP and mark the session MFA-verified."""
    enforce_rate_limit(
        request,
        bucket="auth_otp_verify",
        limit=get_settings().rate_limit_mfa_verify_per_minute,
        actor_uid=current_user.uid,
    )
    try:
        res = _get_auth_agent().verify_email_otp(
            uid=current_user.uid,
            otp_code=payload.otp_code,
            session_id=payload.session_id or current_user.session_id,
        )
        _record_auth_event(request, current_user, ActivityEventType.OTP_VERIFY, True, "Email OTP verified")
        return res
    except AuthenticationError:
        _record_auth_event(request, current_user, ActivityEventType.OTP_VERIFY, False, "Email OTP verification failed")
        raise


@router.post("/totp/setup", response_model=TotpSetupResponse, summary="Initialize Google Authenticator TOTP")
async def setup_totp(
    request: Request,
    payload: TotpSetupRequest = TotpSetupRequest(),
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> TotpSetupResponse:
    """Generate a unique per-user TOTP secret and QR provisioning URI."""
    enforce_rate_limit(
        request,
        bucket="auth_totp_setup",
        limit=get_settings().rate_limit_auth_per_minute,
        actor_uid=current_user.uid,
    )
    return _get_auth_agent().setup_totp(
        uid=current_user.uid,
        email=current_user.email,
        account_label=payload.account_label,
        session_id=current_user.session_id,
        token_auth_time=current_user.auth_time,
    )


@router.post("/totp/verify", response_model=TotpVerifyResponse, summary="Verify Google Authenticator TOTP code")
async def verify_totp(
    request: Request,
    payload: TotpVerifyPayload,
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> TotpVerifyResponse:
    """Verify a 6-digit TOTP code and enroll TOTP without exposing the stored secret."""
    enforce_rate_limit(
        request,
        bucket="auth_totp_verify",
        limit=get_settings().rate_limit_mfa_verify_per_minute,
        actor_uid=current_user.uid,
    )
    try:
        res = _get_auth_agent().verify_totp(
            uid=current_user.uid,
            code=payload.code,
            session_id=payload.session_id or current_user.session_id,
        )
        _record_auth_event(request, current_user, ActivityEventType.TOTP_VERIFY, True, "TOTP verified")
        return res
    except AuthenticationError:
        _record_auth_event(request, current_user, ActivityEventType.TOTP_VERIFY, False, "TOTP verification failed")
        raise


@router.post(
    "/sessions",
    response_model=AuthSessionRecord,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new authentication session",
)
async def create_session(
    request: Request,
    payload: CreateSessionRequest = CreateSessionRequest(),
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> AuthSessionRecord:
    """Create a server-tracked session bound to the authenticated user identity."""
    enforce_rate_limit(
        request,
        bucket="auth_session_create",
        limit=get_settings().rate_limit_auth_per_minute,
        actor_uid=current_user.uid,
    )
    client_ip = resolve_client_ip(request)
    session = _get_auth_agent().create_session(
        uid=current_user.uid,
        email=current_user.email,
        auth_method=payload.auth_method,
        device_label=payload.device_label,
        ip_address=client_ip,
    )
    _record_auth_event(
        request,
        current_user,
        ActivityEventType.LOGIN_ATTEMPT,
        True,
        f"Session created ({payload.auth_method.value})",
    )
    alert_agent = get_agent_registry().get("alert_notification_agent")
    if isinstance(alert_agent, AlertNotificationAgent):
        alert_agent.notify(
            user_id=current_user.uid,
            event_type=NotificationType.SUCCESSFUL_LOGIN,
            severity=NotificationSeverity.LOW,
            title="New Authenticated Session",
            message=f"Signed in on {payload.device_label} using {payload.auth_method.value}.",
            recipient_email=current_user.email,
            source_event_key=f"login:{session.session_id}",
        )
    return session


@router.get("/sessions", response_model=SessionListResponse, summary="List active user sessions")
async def list_sessions(
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> SessionListResponse:
    """Return active (non-expired, non-revoked) sessions for the authenticated user."""
    sessions = _get_auth_agent().list_sessions(uid=current_user.uid)
    return SessionListResponse(count=len(sessions), sessions=sessions)


@router.delete(
    "/sessions/{session_id}",
    response_model=RevokeSessionResponse,
    summary="Revoke an active session",
)
async def revoke_session(
    session_id: str,
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> RevokeSessionResponse:
    """Revoke a session belonging to the authenticated user."""
    return _get_auth_agent().revoke_session(uid=current_user.uid, session_id=session_id)


@router.post("/logout", response_model=RevokeSessionResponse, summary="Logout and revoke active session")
async def logout_session(
    current_user: AuthenticatedUser = Depends(get_authorized_vault_user),
) -> RevokeSessionResponse:
    """Revoke the caller's active `X-Vault-Session` if present."""
    if not current_user.session_id:
        return RevokeSessionResponse(
            revoked=False,
            session_id="none",
            message="No active server session header supplied; client logout acknowledged.",
        )
    return _get_auth_agent().revoke_session(uid=current_user.uid, session_id=current_user.session_id)
