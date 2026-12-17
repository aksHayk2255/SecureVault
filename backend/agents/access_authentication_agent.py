"""Access Authentication Agent module (independent).

Coordinates Firebase identity verification, cryptographically secure single-use
Email OTPs, Google Authenticator (TOTP + QR enrollment), configurable 2FA
policies with fresh-authentication checks, and server-side session management.

Security invariants:
- Never logs plaintext OTP codes or TOTP secrets.
- Never exposes stored TOTP secrets after enrollment.
- Never trusts user IDs supplied directly in untrusted request payloads.
"""

import base64
import hashlib
import hmac
import io
import logging
import re
import secrets
import smtplib
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from typing import Any, Callable, Dict, Optional

import pyotp
import qrcode
import qrcode.image.svg

from agents.base import BaseAgent
from app.config import get_settings
from app.exceptions import AuthenticationError, AuthorizationError, NotFoundError, RateLimitError
from database.auth_store import AuthStore, get_auth_store
from encryption.key_protection import (
    protect_key_material,
    resolve_master_key_bytes,
    rewrap_key_material,
    unprotect_key_material,
)
from models.agent import AgentExecutionResult, AgentLifecyclePhase
from models.auth import (
    AuthMethod,
    AuthSessionRecord,
    EmailOtpRecord,
    MfaPolicyResponse,
    OtpRequestResponse,
    OtpVerifyResponse,
    RevokeSessionResponse,
    TotpSetupResponse,
    TotpVerifyResponse,
    UserAuthProfile,
)

logger = logging.getLogger("securevault.auth_agent")

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# Ephemeral process-local CSPRNG KEK used ONLY when VAULT_MASTER_KEY is unset in non-production dev mode.
_EPHEMERAL_TOTP_KEK_B64 = base64.b64encode(secrets.token_bytes(32)).decode("ascii")


def _resolve_totp_wrapping_key() -> Optional[str]:
    settings = get_settings()
    if settings.is_production:
        resolve_master_key_bytes()
        return None
    try:
        resolve_master_key_bytes()
        return None
    except Exception:
        return _EPHEMERAL_TOTP_KEK_B64


def _hash_otp(uid: str, salt: str, otp_code: str) -> str:
    return hashlib.sha256(f"{uid}:{salt}:{otp_code}".encode("utf-8")).hexdigest()


def _send_smtp_email(recipient: str, subject: str, body: str) -> None:
    settings = get_settings()
    msg = EmailMessage()
    msg["From"] = settings.smtp_sender_email
    msg["To"] = recipient
    msg["Subject"] = subject
    msg.set_content(body)

    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as client:
        if settings.smtp_use_tls:
            client.starttls()
        if settings.smtp_username and settings.smtp_password:
            client.login(settings.smtp_username, settings.smtp_password)
        client.send_message(msg)


class AccessAuthenticationAgent(BaseAgent):
    """Enforces identity verification, Email OTP, TOTP MFA, and session lifecycle policies."""

    agent_id = "access_authentication_agent"
    name = "Access Authentication Agent"
    responsibility = (
        "Verify Firebase tokens, manage Email OTP and TOTP multi-factor authentication, "
        "and enforce session lifecycle & access control."
    )
    phase = AgentLifecyclePhase.ACTIVE
    capabilities = [
        "firebase_jwt_verification",
        "hashed_email_otp_verification",
        "totp_google_authenticator_mfa",
        "session_lifecycle_and_revocation",
    ]

    def __init__(
        self,
        store: Optional[AuthStore] = None,
        email_sender: Optional[Callable[[str, str, str], None]] = None,
    ) -> None:
        self._store = store
        self._email_sender = email_sender

    @property
    def store(self) -> AuthStore:
        return self._store if self._store is not None else get_auth_store()

    def _get_or_create_profile(self, uid: str, email: Optional[str] = None) -> UserAuthProfile:
        profile = self.store.get_profile(uid)
        if profile is not None:
            if email and not profile.email:
                profile = profile.model_copy(update={"email": email})
                self.store.save_profile(profile)
            return profile
        created = UserAuthProfile(uid=uid, email=email)
        return self.store.save_profile(created)

    def _has_fresh_auth(
        self,
        uid: str,
        *,
        session_id: Optional[str] = None,
        token_auth_time: Optional[int] = None,
    ) -> bool:
        settings = get_settings()
        now = datetime.now(timezone.utc)
        window = timedelta(seconds=settings.fresh_auth_window_seconds)

        if token_auth_time is not None:
            auth_dt = datetime.fromtimestamp(token_auth_time, tz=timezone.utc)
            if (now - auth_dt) <= window:
                return True

        if session_id:
            session = self.store.get_session(session_id)
            if session and session.uid == uid and not session.revoked and session.expires_at > now:
                if (now - session.fresh_auth_at) <= window:
                    return True

        profile = self.store.get_profile(uid)
        if profile and profile.last_fresh_auth_at is not None:
            if (now - profile.last_fresh_auth_at) <= window:
                return True

        return False

    # --- Email OTP ---
    def request_email_otp(self, *, uid: str, email: str) -> OtpRequestResponse:
        """Generate a cryptographically secure, hashed, single-use Email OTP with cooldown."""
        clean_email = (email or "").strip().lower()
        if not _EMAIL_RE.match(clean_email):
            raise AuthenticationError("A valid email address is required for Email OTP.")

        settings = get_settings()
        now = datetime.now(timezone.utc)
        existing = self.store.get_otp(uid)

        if existing is not None and not existing.consumed and existing.expires_at > now:
            cooldown_until = existing.created_at + timedelta(seconds=settings.otp_resend_cooldown_seconds)
            if now < cooldown_until:
                remaining = int((cooldown_until - now).total_seconds()) + 1
                raise RateLimitError(
                    message=f"Please wait {remaining}s before requesting another Email OTP.",
                    details={"retry_after_seconds": remaining},
                )

        otp_code = f"{secrets.randbelow(1_000_000):06d}"
        salt = secrets.token_hex(16)
        otp_hash = _hash_otp(uid, salt, otp_code)
        expires_at = now + timedelta(seconds=settings.otp_expiry_seconds)
        resend_at = now + timedelta(seconds=settings.otp_resend_cooldown_seconds)

        record = EmailOtpRecord(
            otp_id=f"otp_{secrets.token_hex(8)}",
            uid=uid,
            email=clean_email,
            otp_hash=otp_hash,
            salt=salt,
            created_at=now,
            expires_at=expires_at,
            attempts=0,
            max_attempts=settings.otp_max_attempts,
            consumed=False,
        )
        self.store.save_otp(record)
        self._get_or_create_profile(uid, email=clean_email)

        subject = "SecureVault-AI Verification Code"
        body = (
            f"Your SecureVault-AI one-time verification code is: {otp_code}\n\n"
            f"This code expires in {settings.otp_expiry_seconds // 60} minutes and can only be used once."
        )

        if self._email_sender is not None:
            self._email_sender(clean_email, subject, body)
            delivery_mode = "smtp_configured"
        elif settings.smtp_host.strip():
            _send_smtp_email(clean_email, subject, body)
            delivery_mode = "smtp_configured"
        else:
            delivery_mode = "simulated_smtp_unconfigured"

        # Security invariant: NEVER log `otp_code`
        logger.info("Email OTP challenge '%s' issued for uid=%s (mode=%s)", record.otp_id, uid, delivery_mode)

        return OtpRequestResponse(
            otp_id=record.otp_id,
            email=clean_email,
            expires_at=expires_at,
            resend_available_at=resend_at,
            delivery_mode=delivery_mode,
            message="One-time verification code generated.",
        )

    def verify_email_otp(
        self,
        *,
        uid: str,
        otp_code: str,
        session_id: Optional[str] = None,
    ) -> OtpVerifyResponse:
        """Verify a single-use Email OTP against its salted hash and enforce attempt/expiry limits."""
        clean_code = (otp_code or "").strip()
        if not clean_code.isdigit() or len(clean_code) != 6:
            raise AuthenticationError("OTP code must be a 6-digit numeric value.")

        record = self.store.get_otp(uid)
        if record is None:
            raise AuthenticationError("No active Email OTP challenge found. Request a new code.")

        now = datetime.now(timezone.utc)
        if record.consumed:
            raise AuthenticationError("This OTP code has already been used.")
        if now > record.expires_at:
            raise AuthenticationError("OTP code has expired. Request a new code.")
        if record.attempts >= record.max_attempts:
            raise AuthenticationError("Maximum OTP verification attempts exceeded. Request a new code.")

        candidate_hash = _hash_otp(uid, record.salt, clean_code)
        if not hmac.compare_digest(candidate_hash, record.otp_hash):
            updated = record.model_copy(update={"attempts": record.attempts + 1})
            self.store.save_otp(updated)
            remaining = max(0, updated.max_attempts - updated.attempts)
            raise AuthenticationError(
                message="Invalid Email OTP code.",
                details={"attempts_remaining": remaining},
            )

        # Mark single-use OTP consumed immediately
        self.store.save_otp(record.model_copy(update={"consumed": True}))

        profile = self._get_or_create_profile(uid, email=record.email)
        self.store.save_profile(
            profile.model_copy(update={"email_otp_enabled": True, "last_fresh_auth_at": now})
        )

        if session_id:
            session = self.store.get_session(session_id)
            if session and session.uid == uid and not session.revoked:
                self.store.save_session(
                    session.model_copy(
                        update={
                            "mfa_verified": True,
                            "auth_method": AuthMethod.EMAIL_OTP,
                            "fresh_auth_at": now,
                            "last_seen_at": now,
                        }
                    )
                )

        return OtpVerifyResponse(
            verified=True,
            email=record.email,
            mfa_verified=True,
            message="Email OTP verified successfully.",
        )

    # --- Google Authenticator (TOTP) ---
    def setup_totp(
        self,
        *,
        uid: str,
        email: Optional[str] = None,
        account_label: Optional[str] = None,
        session_id: Optional[str] = None,
        token_auth_time: Optional[int] = None,
    ) -> TotpSetupResponse:
        """Generate and protect a per-user TOTP secret + QR provisioning URI."""
        profile = self._get_or_create_profile(uid, email=email)
        if profile.totp_enrolled and not self._has_fresh_auth(
            uid, session_id=session_id, token_auth_time=token_auth_time
        ):
            raise AuthenticationError(
                "Fresh authentication is required before rotating an already-enrolled TOTP secret."
            )

        secret = pyotp.random_base32()
        label = (account_label or profile.email or uid).strip()
        totp = pyotp.TOTP(secret)
        provisioning_uri = totp.provisioning_uri(name=label, issuer_name="SecureVault-AI")

        qr_img = qrcode.make(provisioning_uri, image_factory=qrcode.image.svg.SvgPathImage)
        buf = io.BytesIO()
        qr_img.save(buf)
        qr_b64 = base64.b64encode(buf.getvalue()).decode("ascii")
        qr_data_uri = f"data:image/svg+xml;base64,{qr_b64}"

        wrapping_key = _resolve_totp_wrapping_key()
        aad = f"totp:{uid}".encode("utf-8")
        protected_secret = protect_key_material(
            secret.encode("utf-8"),
            associated_data=aad,
            explicit_master_key=wrapping_key,
        )

        self.store.save_profile(
            profile.model_copy(
                update={
                    "protected_totp_secret": protected_secret,
                    "totp_enrolled": False,
                }
            )
        )

        masked = f"{secret[:4]}••••••••{secret[-4:]}"
        return TotpSetupResponse(
            provisioning_uri=provisioning_uri,
            qr_code_data_uri=qr_data_uri,
            secret_preview=masked,
            already_enrolled=False,
            message="Scan the QR code in Google Authenticator and verify a 6-digit code to complete enrollment.",
        )

    def verify_totp(
        self,
        *,
        uid: str,
        code: str,
        session_id: Optional[str] = None,
    ) -> TotpVerifyResponse:
        """Verify a time-based OTP code against the user's protected TOTP secret."""
        clean_code = (code or "").strip().replace(" ", "")
        if not clean_code.isdigit() or len(clean_code) != 6:
            raise AuthenticationError("TOTP code must be a 6-digit numeric value.")

        profile = self.store.get_profile(uid)
        if profile is None or not profile.protected_totp_secret:
            raise AuthenticationError("TOTP is not initialized for this account. Run /auth/totp/setup first.")

        wrapping_key = _resolve_totp_wrapping_key()
        aad = f"totp:{uid}".encode("utf-8")
        secret_bytes = unprotect_key_material(
            profile.protected_totp_secret,
            associated_data=aad,
            explicit_master_key=wrapping_key,
        )
        secret = secret_bytes.decode("utf-8")

        totp = pyotp.TOTP(secret)
        valid_window = get_settings().totp_valid_window
        if not totp.verify(clean_code, valid_window=valid_window):
            raise AuthenticationError("Invalid or expired TOTP authenticator code.")

        now = datetime.now(timezone.utc)
        self.store.save_profile(
            profile.model_copy(
                update={
                    "totp_enrolled": True,
                    "totp_enabled": True,
                    "preferred_mode": AuthMethod.TOTP,
                    "last_fresh_auth_at": now,
                }
            )
        )

        if session_id:
            session = self.store.get_session(session_id)
            if session and session.uid == uid and not session.revoked:
                self.store.save_session(
                    session.model_copy(
                        update={
                            "mfa_verified": True,
                            "auth_method": AuthMethod.TOTP,
                            "fresh_auth_at": now,
                            "last_seen_at": now,
                        }
                    )
                )

        return TotpVerifyResponse(
            verified=True,
            totp_enabled=True,
            totp_enrolled=True,
            mfa_verified=True,
            secret_exposed=False,
            message="Google Authenticator TOTP verified successfully.",
        )

    def rewrap_totp_secret_for_master_rotation(
        self,
        *,
        uid: str,
        old_master_key: str,
        new_master_key: str,
    ) -> bool:
        """Re-wrap a user's protected TOTP secret when rotating `VAULT_MASTER_KEY`."""
        profile = self.store.get_profile(uid)
        if profile is None or not profile.protected_totp_secret:
            return False
        aad = f"totp:{uid}".encode("utf-8")
        new_env = rewrap_key_material(
            profile.protected_totp_secret,
            aad,
            old_master_key=old_master_key,
            new_master_key=new_master_key,
        )
        self.store.save_profile(profile.model_copy(update={"protected_totp_secret": new_env}))
        return True

    # --- MFA Policy ---
    def get_mfa_policy(
        self,
        *,
        uid: str,
        email: Optional[str] = None,
        session_id: Optional[str] = None,
        token_auth_time: Optional[int] = None,
    ) -> MfaPolicyResponse:
        profile = self._get_or_create_profile(uid, email=email)
        return MfaPolicyResponse(
            uid=profile.uid,
            email=profile.email,
            email_otp_enabled=profile.email_otp_enabled,
            totp_enabled=profile.totp_enabled,
            totp_enrolled=profile.totp_enrolled,
            preferred_mode=profile.preferred_mode,
            fresh_auth_valid=self._has_fresh_auth(
                uid, session_id=session_id, token_auth_time=token_auth_time
            ),
        )

    def update_mfa_policy(
        self,
        *,
        uid: str,
        email_otp_enabled: Optional[bool] = None,
        totp_enabled: Optional[bool] = None,
        preferred_mode: Optional[AuthMethod] = None,
        session_id: Optional[str] = None,
        token_auth_time: Optional[int] = None,
    ) -> MfaPolicyResponse:
        """Update 2FA preferences; disabling MFA or lowering security requires fresh auth."""
        profile = self._get_or_create_profile(uid)

        disabling_factor = (
            (email_otp_enabled is False and profile.email_otp_enabled)
            or (totp_enabled is False and profile.totp_enabled)
            or (preferred_mode == AuthMethod.BASIC and profile.preferred_mode != AuthMethod.BASIC)
        )
        if disabling_factor and not self._has_fresh_auth(
            uid, session_id=session_id, token_auth_time=token_auth_time
        ):
            raise AuthenticationError(
                "Fresh authentication is required before disabling MFA or changing security settings."
            )

        if totp_enabled is True and not profile.totp_enrolled:
            raise AuthenticationError("Enroll and verify Google Authenticator TOTP before enabling it.")

        updates: Dict[str, Any] = {}
        if email_otp_enabled is not None:
            updates["email_otp_enabled"] = email_otp_enabled
        if totp_enabled is not None:
            updates["totp_enabled"] = totp_enabled
        if preferred_mode is not None:
            updates["preferred_mode"] = preferred_mode

        updated = self.store.save_profile(profile.model_copy(update=updates))
        return MfaPolicyResponse(
            uid=updated.uid,
            email=updated.email,
            email_otp_enabled=updated.email_otp_enabled,
            totp_enabled=updated.totp_enabled,
            totp_enrolled=updated.totp_enrolled,
            preferred_mode=updated.preferred_mode,
            fresh_auth_valid=self._has_fresh_auth(
                uid, session_id=session_id, token_auth_time=token_auth_time
            ),
        )

    # --- Session Management ---
    def create_session(
        self,
        *,
        uid: str,
        email: Optional[str] = None,
        auth_method: AuthMethod = AuthMethod.BASIC,
        device_label: str = "Web Client",
        ip_address: Optional[str] = None,
        mfa_verified: bool = False,
        ttl_minutes: Optional[int] = None,
    ) -> AuthSessionRecord:
        settings = get_settings()
        ttl = ttl_minutes if ttl_minutes is not None else settings.session_ttl_minutes
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(minutes=ttl)

        session = AuthSessionRecord(
            session_id=f"sess_{secrets.token_urlsafe(18)}",
            uid=uid,
            email=email,
            auth_method=auth_method,
            mfa_verified=mfa_verified,
            device_label=device_label,
            ip_address=ip_address,
            created_at=now,
            expires_at=expires_at,
            last_seen_at=now,
            fresh_auth_at=now,
            revoked=False,
        )
        self.store.save_session(session)

        profile = self._get_or_create_profile(uid, email=email)
        self.store.save_profile(profile.model_copy(update={"last_fresh_auth_at": now}))
        return session

    def validate_session(
        self,
        session_id: str,
        *,
        expected_uid: Optional[str] = None,
    ) -> AuthSessionRecord:
        """Ensure session exists, belongs to `expected_uid` (if set), is not revoked, and is not expired."""
        session = self.store.get_session(session_id)
        if session is None:
            raise AuthenticationError("Authentication session was not found.")
        if expected_uid and session.uid != expected_uid:
            raise AuthorizationError("Session does not belong to the authenticated user.")
        if session.revoked:
            raise AuthenticationError("Authentication session has been revoked.")
        now = datetime.now(timezone.utc)
        if now >= session.expires_at:
            raise AuthenticationError("Authentication session has expired.")

        updated = session.model_copy(update={"last_seen_at": now})
        self.store.save_session(updated)
        return updated

    def list_sessions(self, *, uid: str) -> list[AuthSessionRecord]:
        """List active (non-revoked, non-expired) sessions for `uid`."""
        now = datetime.now(timezone.utc)
        all_sessions = self.store.list_sessions_for_user(uid)
        return [s for s in all_sessions if not s.revoked and s.expires_at > now]

    def revoke_session(self, *, uid: str, session_id: str) -> RevokeSessionResponse:
        """Revoke a session owned by `uid`."""
        session = self.store.get_session(session_id)
        if session is None:
            raise NotFoundError(f"Session '{session_id}' was not found.", details={"session_id": session_id})
        if session.uid != uid:
            raise AuthorizationError("You cannot revoke another user's session.")

        if not session.revoked:
            self.store.save_session(
                session.model_copy(
                    update={"revoked": True, "revoked_at": datetime.now(timezone.utc)}
                )
            )
        return RevokeSessionResponse(
            revoked=True,
            session_id=session_id,
            message="Session revoked successfully.",
        )

    def execute(self, context: Dict[str, Any] | None = None) -> AgentExecutionResult:
        """Preserve preview contract when `context is None`; execute auth ops when context is supplied."""
        if context is None:
            return AgentExecutionResult(
                agent_id=self.agent_id,
                implemented=False,
                message="Access Authentication Agent preview contract — supply operation context or call /api/v1/auth/*.",
                payload={"supported_actions": ["mfa_policy", "create_session", "validate_session", "list_sessions"]},
            )

        action = str(context.get("action", "mfa_policy")).lower()
        uid = str(context.get("uid", "local_vault_operator"))

        if action == "create_session":
            sess = self.create_session(
                uid=uid,
                email=context.get("email"),
                device_label=str(context.get("device_label", "Agent Context")),
            )
            return AgentExecutionResult(
                agent_id=self.agent_id,
                implemented=True,
                message="Session created.",
                payload=sess.model_dump(mode="json"),
            )

        if action == "validate_session":
            sess = self.validate_session(str(context["session_id"]), expected_uid=uid)
            return AgentExecutionResult(
                agent_id=self.agent_id,
                implemented=True,
                message="Session is valid.",
                payload=sess.model_dump(mode="json"),
            )

        if action == "list_sessions":
            sessions = [s.model_dump(mode="json") for s in self.list_sessions(uid=uid)]
            return AgentExecutionResult(
                agent_id=self.agent_id,
                implemented=True,
                message=f"Found {len(sessions)} active session(s).",
                payload={"count": len(sessions), "sessions": sessions},
            )

        policy = self.get_mfa_policy(uid=uid, email=context.get("email"))
        return AgentExecutionResult(
            agent_id=self.agent_id,
            implemented=True,
            message="MFA policy evaluated.",
            payload=policy.model_dump(mode="json"),
        )
