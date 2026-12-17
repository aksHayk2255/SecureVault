"""Environment-driven application configuration and production readiness validation."""

import re
from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_ALLOWED_ENVIRONMENTS = frozenset({"development", "test", "testing", "staging", "production"})
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class Settings(BaseSettings):
    """Centralized configuration loaded from environment variables or `.env`."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = Field(default="SecureVault-AI")
    app_version: str = Field(default="0.1.0")
    environment: str = Field(default="development")
    debug: bool = Field(default=True)
    api_v1_prefix: str = Field(default="/api/v1")

    host: str = Field(default="127.0.0.1")
    port: int = Field(default=8000)

    cors_origins: List[str] = Field(
        default_factory=lambda: ["http://localhost:5173", "http://127.0.0.1:5173"]
    )
    trusted_proxy_ips: List[str] = Field(default_factory=list)

    firebase_project_id: str = Field(default="")
    firebase_credentials_path: str = Field(default="")
    firebase_storage_bucket: str = Field(default="")

    local_vault_storage_dir: str = Field(default="./vault_data")
    max_upload_size_mb: int = Field(default=50, ge=1, le=2048)

    default_kdf_iterations: int = Field(default=600_000, ge=100_000)
    vault_master_key: str = Field(default="")
    vault_previous_master_keys: List[str] = Field(default_factory=list)
    log_level: str = Field(default="INFO")

    # SMTP & MFA / Session Policy Settings
    email_delivery_enabled: bool = Field(default=False)
    smtp_host: str = Field(default="")
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_username: str = Field(default="")
    smtp_password: str = Field(default="")
    smtp_sender_email: str = Field(default="noreply@securevault.local")
    smtp_use_tls: bool = Field(default=True)

    otp_expiry_seconds: int = Field(default=300, ge=60, le=1800)
    otp_max_attempts: int = Field(default=5, ge=1, le=10)
    otp_resend_cooldown_seconds: int = Field(default=30, ge=1, le=300)
    session_ttl_minutes: int = Field(default=60, ge=1, le=1440)
    fresh_auth_window_seconds: int = Field(default=300, ge=30, le=3600)
    totp_valid_window: int = Field(default=1, ge=0, le=2)

    # Sliding-window API rate limits (per minute per actor/client IP)
    rate_limit_auth_per_minute: int = Field(default=30, ge=1, le=1000)
    rate_limit_mfa_verify_per_minute: int = Field(default=20, ge=1, le=500)
    rate_limit_file_crypto_per_minute: int = Field(default=60, ge=1, le=1000)
    rate_limit_key_ops_per_minute: int = Field(default=30, ge=1, le=500)

    @property
    def is_production(self) -> bool:
        return self.environment.strip().lower() == "production"

    @property
    def smtp_configured_or_enabled(self) -> bool:
        return bool(self.email_delivery_enabled or self.smtp_host.strip())

    @field_validator("environment", mode="before")
    @classmethod
    def normalize_environment(cls, value: object) -> str:
        cleaned = str(value or "development").strip().lower()
        if cleaned not in _ALLOWED_ENVIRONMENTS:
            raise ValueError(
                f"Invalid ENVIRONMENT '{cleaned}'. Expected one of {sorted(_ALLOWED_ENVIRONMENTS)}."
            )
        return cleaned

    @field_validator("cors_origins", "trusted_proxy_ips", "vault_previous_master_keys", mode="before")
    @classmethod
    def parse_csv_list(cls, value: object) -> List[str]:
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        if isinstance(value, list):
            return [str(item).strip() for item in value if str(item).strip()]
        return []


def validate_smtp_configuration(settings: Settings) -> List[str]:
    """Validate SMTP settings when email delivery is enabled or configured."""
    errors: List[str] = []
    if not settings.smtp_configured_or_enabled:
        return errors

    if not settings.smtp_host.strip():
        errors.append("SMTP_HOST must be set when EMAIL_DELIVERY_ENABLED=true.")

    sender = settings.smtp_sender_email.strip()
    if not _EMAIL_RE.match(sender):
        errors.append("SMTP_SENDER_EMAIL must be a valid email address.")
    elif settings.is_production and sender.lower().endswith(".local"):
        errors.append("SMTP_SENDER_EMAIL must not use a '.local' placeholder domain in production.")

    has_user = bool(settings.smtp_username.strip())
    has_pass = bool(settings.smtp_password.strip())
    if has_user != has_pass:
        errors.append("SMTP_USERNAME and SMTP_PASSWORD must both be set when SMTP authentication is used.")

    if settings.is_production and not settings.smtp_use_tls:
        errors.append("SMTP_USE_TLS must remain enabled in production.")

    return errors


def validate_startup_configuration(settings: Settings, *, verify_firestore_connection: bool = True) -> None:
    """Refuse production startup if essential cryptographic, Firebase, or SMTP config is missing."""
    from app.exceptions import ConfigurationError
    from database.firestore_client import FirestoreManager
    from encryption.key_protection import resolve_master_key_bytes

    errors: List[str] = []

    if settings.environment not in _ALLOWED_ENVIRONMENTS:
        errors.append(f"ENVIRONMENT='{settings.environment}' is invalid.")

    errors.extend(validate_smtp_configuration(settings))

    if not settings.is_production:
        if errors:
            raise ConfigurationError(
                message="Invalid SecureVault-AI configuration: " + "; ".join(errors),
                details={"errors": errors, "environment": settings.environment},
            )
        return

    # Strict production checks (never silently fall back to insecure dev mode)
    if settings.debug:
        errors.append("DEBUG must be false in production.")

    if not settings.cors_origins or any("*" in origin for origin in settings.cors_origins):
        errors.append("CORS_ORIGINS must define explicit origins without wildcards ('*') in production.")

    try:
        resolve_master_key_bytes(settings.vault_master_key)
    except Exception as exc:
        errors.append(f"VAULT_MASTER_KEY invalid or missing: {exc}")

    for idx, prev_key in enumerate(settings.vault_previous_master_keys):
        try:
            resolve_master_key_bytes(prev_key)
        except Exception as exc:
            errors.append(f"VAULT_PREVIOUS_MASTER_KEYS[{idx}] invalid: {exc}")

    cred_path_raw = settings.firebase_credentials_path.strip()
    if not cred_path_raw:
        errors.append("FIREBASE_CREDENTIALS_PATH must be configured in production.")
    elif not Path(cred_path_raw).is_file():
        errors.append(f"FIREBASE_CREDENTIALS_PATH file not found at '{cred_path_raw}'.")

    if not settings.firebase_project_id.strip():
        errors.append("FIREBASE_PROJECT_ID must be configured in production.")

    if verify_firestore_connection and not any("FIREBASE_" in err for err in errors):
        manager = FirestoreManager(settings=settings)
        ok, detail = manager.initialize()
        if not ok:
            errors.append(f"Firestore persistence initialization failed in production: {detail}")

    if errors:
        raise ConfigurationError(
            message="Refusing production startup due to missing or invalid security configuration.",
            details={"errors": errors, "environment": settings.environment},
        )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return a cached application settings instance."""
    return Settings()
