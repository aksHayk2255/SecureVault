"""Pydantic schemas for Access Authentication Agent, OTP, TOTP, MFA policy, and sessions."""

from datetime import datetime, timezone
from enum import Enum
from typing import Dict, List, Optional

from pydantic import BaseModel, Field


class AuthMethod(str, Enum):
    """Supported authentication & MFA policy modes."""

    BASIC = "basic"
    EMAIL_OTP = "email_otp"
    TOTP = "totp"


class OtpRequestPayload(BaseModel):
    """Request body for `POST /api/v1/auth/otp/request`."""

    email: str = Field(min_length=3, max_length=254)


class OtpRequestResponse(BaseModel):
    """Safe response after generating and dispatching an Email OTP (never contains OTP value)."""

    otp_id: str
    email: str
    expires_at: datetime
    resend_available_at: datetime
    delivery_mode: str
    message: str


class OtpVerifyPayload(BaseModel):
    """Request body for `POST /api/v1/auth/otp/verify`."""

    otp_code: str = Field(min_length=6, max_length=10)
    session_id: Optional[str] = None


class OtpVerifyResponse(BaseModel):
    """Response returned after Email OTP verification."""

    verified: bool
    email: str
    mfa_verified: bool = True
    message: str


class TotpSetupRequest(BaseModel):
    """Optional request body for `POST /api/v1/auth/totp/setup`."""

    account_label: Optional[str] = Field(default=None, max_length=128)


class TotpSetupResponse(BaseModel):
    """Enrollment response containing QR provisioning URI & SVG data URI (returned only during setup)."""

    provisioning_uri: str
    qr_code_data_uri: str
    secret_preview: str
    already_enrolled: bool = False
    message: str


class TotpVerifyPayload(BaseModel):
    """Request body for `POST /api/v1/auth/totp/verify`."""

    code: str = Field(min_length=6, max_length=10)
    session_id: Optional[str] = None


class TotpVerifyResponse(BaseModel):
    """Response after TOTP verification (never exposes stored TOTP secret)."""

    verified: bool
    totp_enabled: bool
    totp_enrolled: bool
    mfa_verified: bool = True
    secret_exposed: bool = False
    message: str


class MfaPolicyUpdateRequest(BaseModel):
    """Request body for updating user 2FA preferences."""

    email_otp_enabled: Optional[bool] = None
    totp_enabled: Optional[bool] = None
    preferred_mode: Optional[AuthMethod] = None
    session_id: Optional[str] = None


class MfaPolicyResponse(BaseModel):
    """Safe user MFA configuration status (never exposes TOTP secret)."""

    uid: str
    email: Optional[str] = None
    email_otp_enabled: bool = False
    totp_enabled: bool = False
    totp_enrolled: bool = False
    preferred_mode: AuthMethod = AuthMethod.BASIC
    fresh_auth_valid: bool = False


class CreateSessionRequest(BaseModel):
    """Request body for registering a new authenticated session."""

    device_label: str = Field(default="Web Client", max_length=128)
    auth_method: AuthMethod = AuthMethod.BASIC


class AuthSessionRecord(BaseModel):
    """Server-managed user authentication session."""

    session_id: str
    uid: str
    email: Optional[str] = None
    auth_method: AuthMethod = AuthMethod.BASIC
    mfa_verified: bool = False
    device_label: str = "Web Client"
    ip_address: Optional[str] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    expires_at: datetime
    last_seen_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    fresh_auth_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    revoked: bool = False
    revoked_at: Optional[datetime] = None


class SessionListResponse(BaseModel):
    """Response returned by `GET /api/v1/auth/sessions`."""

    count: int
    sessions: List[AuthSessionRecord] = Field(default_factory=list)


class RevokeSessionResponse(BaseModel):
    """Response returned by `DELETE /api/v1/auth/sessions/{session_id}`."""

    revoked: bool = True
    session_id: str
    message: str


class EmailOtpRecord(BaseModel):
    """Hashed single-use Email OTP record (never stores plaintext OTP)."""

    otp_id: str
    uid: str
    email: str
    otp_hash: str
    salt: str
    created_at: datetime
    expires_at: datetime
    attempts: int = 0
    max_attempts: int = 5
    consumed: bool = False


class UserAuthProfile(BaseModel):
    """User MFA profile persisted in Firestore or memory fallback (never stores plaintext TOTP secret)."""

    uid: str
    email: Optional[str] = None
    email_otp_enabled: bool = False
    totp_enabled: bool = False
    totp_enrolled: bool = False
    preferred_mode: AuthMethod = AuthMethod.BASIC
    protected_totp_secret: Optional[Dict[str, str]] = None
    last_fresh_auth_at: Optional[datetime] = None
