"""Firebase ID token verification and vault session authorization dependencies."""

from dataclasses import dataclass
from typing import Optional

from fastapi import Depends, Header
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from firebase_admin import auth as firebase_auth

from app.config import get_settings
from app.exceptions import AuthenticationError, AuthorizationError
from database.firestore_client import get_firestore_manager

_bearer_scheme = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class AuthenticatedUser:
    """Normalized identity extracted from a verified Firebase JWT or server-side session."""

    uid: str
    email: Optional[str] = None
    email_verified: bool = False
    auth_time: Optional[int] = None
    session_id: Optional[str] = None


def verify_id_token(token: str) -> AuthenticatedUser:
    """Verify a Firebase ID token, expiration, and revocation using Firebase Admin SDK."""
    clean_token = (token or "").strip()
    if not clean_token:
        raise AuthenticationError("Authentication token must not be empty.")

    manager = get_firestore_manager()
    ok, detail = manager.initialize()
    if not ok:
        raise AuthenticationError(
            message="Firebase authentication backend is not configured.",
            details={"reason": detail},
        )

    try:
        decoded = firebase_auth.verify_id_token(clean_token, check_revoked=True)
        return AuthenticatedUser(
            uid=decoded["uid"],
            email=decoded.get("email"),
            email_verified=bool(decoded.get("email_verified", False)),
            auth_time=decoded.get("auth_time"),
        )
    except Exception as exc:
        msg = str(exc)
        lowered = msg.lower()
        if "revoked" in lowered:
            raise AuthenticationError(
                message="Authentication token has been revoked.",
                details={"reason": msg},
            ) from exc
        if "expired" in lowered:
            raise AuthenticationError(
                message="Authentication token has expired.",
                details={"reason": msg},
            ) from exc
        raise AuthenticationError(
            message="Invalid or expired authentication token.",
            details={"reason": msg},
        ) from exc


async def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer_scheme),
) -> AuthenticatedUser:
    """Require a valid Firebase Bearer token."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise AuthenticationError("Missing Bearer authorization token.")
    return verify_id_token(credentials.credentials)


async def get_optional_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer_scheme),
) -> Optional[AuthenticatedUser]:
    """Verify Bearer token when provided, or return None for public Phase 1 routes."""
    if credentials is None or not credentials.credentials:
        return None
    return verify_id_token(credentials.credentials)


async def get_authorized_vault_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer_scheme),
    x_vault_user: Optional[str] = Header(default=None, alias="X-Vault-User"),
    x_vault_session: Optional[str] = Header(default=None, alias="X-Vault-Session"),
) -> AuthenticatedUser:
    """Authorize protected vault operations without trusting client-supplied body UIDs.

    - In production: strictly requires Firebase configured + valid Bearer JWT; never accepts
      development `X-Vault-User` fallback or unauthenticated session-only headers.
    - When Firebase is configured: strictly requires a valid Firebase Bearer JWT.
    - If `X-Vault-Session` is provided: validates the server-side session record
      (not expired, not revoked) and binds identity from the server session.
    - When Firebase is unconfigured in development/test mode: validates any supplied
      Bearer token or server-side session, or resolves the local development operator.
    """
    settings = get_settings()
    manager = get_firestore_manager()

    if settings.is_production or manager.is_configured:
        if settings.is_production and not manager.is_configured:
            raise AuthenticationError("Firebase authentication must be configured in production.")
        if credentials is None or credentials.scheme.lower() != "bearer":
            raise AuthenticationError("Missing Bearer authorization token.")
        user = verify_id_token(credentials.credentials)
        if x_vault_session:
            from agents.access_authentication_agent import AccessAuthenticationAgent
            from agents.registry import get_agent_registry

            auth_agent = get_agent_registry().get("access_authentication_agent")
            assert isinstance(auth_agent, AccessAuthenticationAgent)
            session = auth_agent.validate_session(x_vault_session, expected_uid=user.uid)
            return AuthenticatedUser(
                uid=user.uid,
                email=user.email,
                email_verified=user.email_verified,
                auth_time=user.auth_time,
                session_id=session.session_id,
            )
        return user

    if credentials is not None and credentials.credentials:
        return verify_id_token(credentials.credentials)

    if x_vault_session:
        from agents.access_authentication_agent import AccessAuthenticationAgent
        from agents.registry import get_agent_registry

        auth_agent = get_agent_registry().get("access_authentication_agent")
        assert isinstance(auth_agent, AccessAuthenticationAgent)
        session = auth_agent.validate_session(x_vault_session)
        if x_vault_user and x_vault_user.strip() and x_vault_user.strip() != session.uid:
            raise AuthorizationError("Supplied development user header does not match authenticated session.")
        return AuthenticatedUser(
            uid=session.uid,
            email=session.email,
            email_verified=True,
            auth_time=int(session.fresh_auth_at.timestamp()),
            session_id=session.session_id,
        )

    uid = (x_vault_user or "").strip() or "local_vault_operator"
    return AuthenticatedUser(uid=uid, email=None, email_verified=False)
