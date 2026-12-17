"""Key Management Agent module (independent).

Generates AES-256-GCM keys, RSA-2048/3072 key pairs, and HYBRID AES-RSA key
material using PyCryptodome. Protects stored key material with authenticated
encryption under a configurable environment master key (`VAULT_MASTER_KEY`).

Security invariants:
- Never stores plaintext encryption keys or plaintext private keys.
- Never exposes raw key material or private keys via public API models.
- Never reuses a nonce with the same AES-GCM key.
"""

import base64
import binascii
import re
from datetime import datetime, timezone
from typing import Any, Dict, Optional
from uuid import uuid4

from agents.base import BaseAgent
from app.config import get_settings
from app.exceptions import AuthorizationError, KeyManagementError, KeyProtectionError, NotFoundError
from database.key_metadata_store import KeyMetadataStore, get_key_metadata_store
from encryption.cipher_suite import (
    SUPPORTED_RSA_KEY_BITS,
    generate_aes_256_key,
    generate_rsa_keypair,
    generate_unique_gcm_nonce,
    unwrap_key_rsa_oaep,
    validate_rsa_public_key_pem,
    wrap_key_rsa_oaep,
)
from encryption.key_protection import (
    protect_key_material,
    resolve_master_key_bytes,
    rewrap_key_material,
    unprotect_key_material,
)
from models.agent import AgentExecutionResult, AgentLifecyclePhase
from models.encryption_recommendation import EncryptionRecommendationResult, RecommendedAlgorithm
from models.key_management import (
    KeyMetadataRecord,
    KeyMetadataResponse,
    KeyRotationResponse,
    KeyStatus,
    KeyStatusOverviewResponse,
)

_SAFE_FILE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


def _build_aad(key_id: str, file_id: str, version: int, algorithm: RecommendedAlgorithm) -> bytes:
    return f"{key_id}:{file_id}:v{version}:{algorithm.value}".encode("utf-8")


def _to_public_metadata(record: KeyMetadataRecord) -> KeyMetadataResponse:
    return KeyMetadataResponse(
        key_id=record.key_id,
        file_id=record.file_id,
        algorithm=record.algorithm,
        key_version=record.key_version,
        created_at=record.created_at,
        rotated_at=record.rotated_at,
        status=record.status,
        rsa_key_bits=record.rsa_key_bits,
        public_key_pem=record.public_key_pem,
        has_protected_key_material=bool(record.protected_aes_key or record.protected_rsa_private_key),
        has_wrapped_aes_key=bool(record.wrapped_aes_key_b64),
        key_protection_algorithm=record.key_protection_algorithm,
        superseded_by=record.superseded_by,
        nonce_count=record.nonce_count,
    )


class KeyManagementAgent(BaseAgent):
    """Generates, protects, tracks, and rotates cryptographic keys without plaintext exposure."""

    agent_id = "key_management_agent"
    name = "Key Management Agent"
    responsibility = (
        "Generate AES-256, RSA-OAEP, and Hybrid AES-RSA keys, wrap stored keys with AEAD, "
        "and manage versioned key rotation."
    )
    phase = AgentLifecyclePhase.ACTIVE
    capabilities = [
        "aes_256_key_and_nonce_generation",
        "rsa_oaep_keypair_generation",
        "hybrid_key_wrapping",
        "aead_key_protection_and_rotation",
    ]

    def __init__(self, store: Optional[KeyMetadataStore] = None) -> None:
        self._store = store

    @property
    def store(self) -> KeyMetadataStore:
        return self._store if self._store is not None else get_key_metadata_store()

    @staticmethod
    def _validate_file_id(file_id: str) -> str:
        cleaned = (file_id or "").strip()
        if not cleaned or not _SAFE_FILE_ID_RE.match(cleaned) or ".." in cleaned:
            raise KeyManagementError(
                message="Invalid file_id; must be 1-128 safe characters [A-Za-z0-9._-] without traversal.",
                details={"file_id": file_id},
            )
        return cleaned

    def _create_key_record(
        self,
        *,
        file_id: str,
        algorithm: RecommendedAlgorithm,
        version: int,
        rsa_key_bits: int,
        recipient_public_key_pem: Optional[str],
        master_key: Optional[str],
        owner_uid: Optional[str] = None,
    ) -> KeyMetadataRecord:
        key_id = f"key_{uuid4().hex[:16]}"
        aad = _build_aad(key_id, file_id, version, algorithm)

        protected_aes_key: Optional[Dict[str, str]] = None
        protected_rsa_private_key: Optional[Dict[str, str]] = None
        wrapped_aes_key_b64: Optional[str] = None
        public_key_pem: Optional[str] = None
        resolved_rsa_bits: Optional[int] = None

        if algorithm == RecommendedAlgorithm.AES_256_GCM:
            aes_key = generate_aes_256_key()
            protected_aes_key = protect_key_material(aes_key, associated_data=aad, explicit_master_key=master_key)

        elif algorithm == RecommendedAlgorithm.RSA_OAEP:
            if rsa_key_bits not in SUPPORTED_RSA_KEY_BITS:
                raise KeyManagementError(
                    message=f"RSA key size must be one of {SUPPORTED_RSA_KEY_BITS}.",
                    details={"rsa_key_bits": rsa_key_bits},
                )
            public_key_pem, private_key_pem = generate_rsa_keypair(rsa_key_bits)
            resolved_rsa_bits = rsa_key_bits
            protected_rsa_private_key = protect_key_material(
                private_key_pem.encode("utf-8"),
                associated_data=aad,
                explicit_master_key=master_key,
            )

        elif algorithm == RecommendedAlgorithm.HYBRID_AES_RSA:
            aes_key = generate_aes_256_key()
            protected_aes_key = protect_key_material(aes_key, associated_data=aad, explicit_master_key=master_key)

            if recipient_public_key_pem and recipient_public_key_pem.strip():
                try:
                    rsa_pub = validate_rsa_public_key_pem(recipient_public_key_pem)
                except ValueError as exc:
                    raise KeyManagementError(f"Invalid recipient RSA public key: {exc}") from exc
                public_key_pem = recipient_public_key_pem.strip()
                resolved_rsa_bits = rsa_pub.size_in_bits()
            else:
                if rsa_key_bits not in SUPPORTED_RSA_KEY_BITS:
                    raise KeyManagementError(
                        message=f"RSA key size must be one of {SUPPORTED_RSA_KEY_BITS}.",
                        details={"rsa_key_bits": rsa_key_bits},
                    )
                public_key_pem, private_key_pem = generate_rsa_keypair(rsa_key_bits)
                resolved_rsa_bits = rsa_key_bits
                protected_rsa_private_key = protect_key_material(
                    private_key_pem.encode("utf-8"),
                    associated_data=aad,
                    explicit_master_key=master_key,
                )

            wrapped_bytes = wrap_key_rsa_oaep(aes_key, public_key_pem)
            wrapped_aes_key_b64 = base64.b64encode(wrapped_bytes).decode("ascii")

        else:  # pragma: no cover - defensive enum guard
            raise KeyManagementError(f"Unsupported key generation algorithm: {algorithm}")

        record = KeyMetadataRecord(
            key_id=key_id,
            file_id=file_id,
            algorithm=algorithm,
            key_version=version,
            created_at=datetime.now(timezone.utc),
            status=KeyStatus.ACTIVE,
            rsa_key_bits=resolved_rsa_bits,
            public_key_pem=public_key_pem,
            protected_aes_key=protected_aes_key,
            protected_rsa_private_key=protected_rsa_private_key,
            wrapped_aes_key_b64=wrapped_aes_key_b64,
            owner_uid=owner_uid,
        )
        self.store.save(record)
        return record

    @staticmethod
    def _verify_key_ownership(record: KeyMetadataRecord, actor_uid: Optional[str]) -> None:
        if get_settings().is_production:
            if not actor_uid or not record.owner_uid or record.owner_uid != actor_uid:
                raise AuthorizationError(
                    message="You are not authorized to access or rotate this encryption key.",
                    details={"key_id": record.key_id},
                )
            return
        if record.owner_uid and actor_uid != record.owner_uid:
            raise AuthorizationError(
                message="You are not authorized to access or rotate another user's encryption key.",
                details={"key_id": record.key_id},
            )

    def generate_keys(
        self,
        *,
        file_id: str,
        algorithm: Optional[RecommendedAlgorithm] = None,
        recommendation: Optional[EncryptionRecommendationResult] = None,
        rsa_key_bits: int = 2048,
        recipient_public_key_pem: Optional[str] = None,
        master_key: Optional[str] = None,
        owner_uid: Optional[str] = None,
    ) -> KeyMetadataResponse:
        """Determine key strategy from algorithm or EncryptionRecommendationResult and generate protected keys."""
        clean_file_id = self._validate_file_id(file_id)

        if recommendation is not None:
            resolved_algorithm = recommendation.recommended_algorithm
            if algorithm is not None and algorithm != resolved_algorithm:
                raise KeyManagementError(
                    message=(
                        f"Requested algorithm '{algorithm.value}' conflicts with recommendation "
                        f"'{resolved_algorithm.value}'."
                    ),
                )
        elif algorithm is not None:
            resolved_algorithm = algorithm
        else:
            raise KeyManagementError("Provide either 'algorithm' or 'recommendation' to generate keys.")

        existing_versions = self.store.list_for_file(clean_file_id)
        next_version = (existing_versions[-1].key_version + 1) if existing_versions else 1

        record = self._create_key_record(
            file_id=clean_file_id,
            algorithm=resolved_algorithm,
            version=next_version,
            rsa_key_bits=rsa_key_bits,
            recipient_public_key_pem=recipient_public_key_pem,
            master_key=master_key,
            owner_uid=owner_uid,
        )
        return _to_public_metadata(record)

    def retrieve_aes_key(
        self,
        key_id: str,
        master_key: Optional[str] = None,
        actor_uid: Optional[str] = None,
    ) -> bytes:
        """Internal backend helper to unwrap a protected 256-bit AES key in memory."""
        record = self.store.get(key_id)
        if record is None:
            raise NotFoundError(f"Key '{key_id}' was not found.", details={"key_id": key_id})
        if actor_uid is not None or get_settings().is_production:
            self._verify_key_ownership(record, actor_uid)
        if record.status == KeyStatus.REVOKED:
            raise KeyManagementError(f"Key '{key_id}' is revoked and cannot be unwrapped.")
        if not record.protected_aes_key:
            raise KeyManagementError(f"Key '{key_id}' ({record.algorithm.value}) does not hold an AES key.")

        aad = _build_aad(record.key_id, record.file_id, record.key_version, record.algorithm)
        return unprotect_key_material(record.protected_aes_key, associated_data=aad, explicit_master_key=master_key)

    def retrieve_rsa_private_key(
        self,
        key_id: str,
        master_key: Optional[str] = None,
        actor_uid: Optional[str] = None,
    ) -> str:
        """Internal backend helper to unwrap a protected RSA private key PEM in memory."""
        record = self.store.get(key_id)
        if record is None:
            raise NotFoundError(f"Key '{key_id}' was not found.", details={"key_id": key_id})
        if actor_uid is not None or get_settings().is_production:
            self._verify_key_ownership(record, actor_uid)
        if record.status == KeyStatus.REVOKED:
            raise KeyManagementError(f"Key '{key_id}' is revoked and cannot be unwrapped.")
        if not record.protected_rsa_private_key:
            raise KeyManagementError(f"Key '{key_id}' does not store an RSA private key.")

        aad = _build_aad(record.key_id, record.file_id, record.key_version, record.algorithm)
        raw_pem = unprotect_key_material(
            record.protected_rsa_private_key,
            associated_data=aad,
            explicit_master_key=master_key,
        )
        return raw_pem.decode("utf-8")

    def rewrap_keys_for_master_rotation(
        self,
        *,
        old_master_key: str,
        new_master_key: str,
        actor_uid: Optional[str] = None,
    ) -> int:
        """Re-wrap stored protected AES/RSA keys from `old_master_key` to `new_master_key`."""
        resolve_master_key_bytes(old_master_key)
        resolve_master_key_bytes(new_master_key)

        rewrapped = 0
        for record in self.store.list_all():
            if actor_uid is not None and record.owner_uid and record.owner_uid != actor_uid:
                continue
            aad = _build_aad(record.key_id, record.file_id, record.key_version, record.algorithm)
            updates: Dict[str, Any] = {}
            if record.protected_aes_key:
                updates["protected_aes_key"] = rewrap_key_material(
                    record.protected_aes_key,
                    aad,
                    old_master_key=old_master_key,
                    new_master_key=new_master_key,
                )
            if record.protected_rsa_private_key:
                updates["protected_rsa_private_key"] = rewrap_key_material(
                    record.protected_rsa_private_key,
                    aad,
                    old_master_key=old_master_key,
                    new_master_key=new_master_key,
                )
            if updates:
                self.store.update(record.model_copy(update=updates))
                rewrapped += 1
        return rewrapped

    def unwrap_hybrid_aes_key(self, key_id: str, master_key: Optional[str] = None) -> bytes:
        """Unwrap a Hybrid AES-RSA wrapped AES key using the protected RSA private key."""
        record = self.store.get(key_id)
        if record is None:
            raise NotFoundError(f"Key '{key_id}' was not found.", details={"key_id": key_id})
        if record.algorithm != RecommendedAlgorithm.HYBRID_AES_RSA or not record.wrapped_aes_key_b64:
            raise KeyManagementError(f"Key '{key_id}' does not contain a hybrid RSA-wrapped AES key.")

        private_pem = self.retrieve_rsa_private_key(key_id, master_key=master_key)
        try:
            wrapped_bytes = base64.b64decode(record.wrapped_aes_key_b64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise KeyProtectionError("Wrapped hybrid key encoding is invalid.") from exc
        return unwrap_key_rsa_oaep(wrapped_bytes, private_pem)

    def issue_encryption_nonce(self, key_id: str) -> bytes:
        """Issue a unique 96-bit AES-GCM nonce, ensuring it is never reused for `key_id`."""
        record = self.store.get(key_id)
        if record is None:
            raise NotFoundError(f"Key '{key_id}' was not found.", details={"key_id": key_id})
        if record.status != KeyStatus.ACTIVE:
            raise KeyManagementError(f"Cannot issue encryption nonce for non-active key '{key_id}'.")

        seen = self.store.get_seen_nonces(key_id)
        nonce = generate_unique_gcm_nonce(seen)
        updated = record.model_copy(update={"nonce_count": record.nonce_count + 1})
        self.store.update(updated)
        return nonce

    def rotate_key(
        self,
        *,
        key_id: str,
        rsa_key_bits: Optional[int] = None,
        recipient_public_key_pem: Optional[str] = None,
        master_key: Optional[str] = None,
        actor_uid: Optional[str] = None,
    ) -> KeyRotationResponse:
        """Rotate an active key to a new version and mark the previous version as rotated."""
        existing = self.store.get(key_id)
        if existing is None:
            raise NotFoundError(f"Key '{key_id}' was not found.", details={"key_id": key_id})
        self._verify_key_ownership(existing, actor_uid)
        if existing.status != KeyStatus.ACTIVE:
            raise KeyManagementError(
                message=f"Only active keys can be rotated; '{key_id}' has status '{existing.status.value}'.",
                details={"key_id": key_id, "status": existing.status.value},
            )

        target_rsa_bits = rsa_key_bits if rsa_key_bits is not None else (existing.rsa_key_bits or 2048)
        new_record = self._create_key_record(
            file_id=existing.file_id,
            algorithm=existing.algorithm,
            version=existing.key_version + 1,
            rsa_key_bits=target_rsa_bits,
            recipient_public_key_pem=recipient_public_key_pem,
            master_key=master_key,
            owner_uid=existing.owner_uid or actor_uid,
        )

        retired_record = existing.model_copy(
            update={
                "status": KeyStatus.ROTATED,
                "rotated_at": datetime.now(timezone.utc),
                "superseded_by": new_record.key_id,
            }
        )
        self.store.update(retired_record)

        return KeyRotationResponse(
            previous_key_id=existing.key_id,
            previous_version=existing.key_version,
            rotated_key=_to_public_metadata(new_record),
        )

    def get_key_metadata(self, key_id: str, actor_uid: Optional[str] = None) -> KeyMetadataResponse:
        """Return safe non-secret metadata for `key_id` after verifying ownership."""
        record = self.store.get(key_id)
        if record is None:
            raise NotFoundError(f"Key '{key_id}' was not found.", details={"key_id": key_id})
        self._verify_key_ownership(record, actor_uid)
        return _to_public_metadata(record)

    def get_status_overview(self, actor_uid: Optional[str] = None) -> KeyStatusOverviewResponse:
        """Return safe summary telemetry across managed key records."""
        try:
            resolve_master_key_bytes()
            master_configured = True
        except KeyManagementError:
            master_configured = False

        all_records = sorted(self.store.list_all(), key=lambda r: r.created_at, reverse=True)
        is_prod = get_settings().is_production
        records = [
            r for r in all_records
            if not (
                (is_prod and (not actor_uid or r.owner_uid != actor_uid))
                or (r.owner_uid and actor_uid and r.owner_uid != actor_uid)
            )
        ]
        active_count = sum(1 for r in records if r.status == KeyStatus.ACTIVE)
        rotated_count = sum(1 for r in records if r.status == KeyStatus.ROTATED)
        latest_version = max((r.key_version for r in records), default=None)
        rotation_times = [r.rotated_at for r in records if r.rotated_at is not None]
        last_rotation = max(rotation_times) if rotation_times else None

        return KeyStatusOverviewResponse(
            master_key_configured=master_configured,
            storage_backend=self.store.storage_backend,
            total_keys=len(records),
            active_keys=active_count,
            rotated_keys=rotated_count,
            latest_key_version=latest_version,
            last_rotation_timestamp=last_rotation,
            recent_keys=[_to_public_metadata(r) for r in records[:10]],
        )

    def execute(self, context: Dict[str, Any] | None = None) -> AgentExecutionResult:
        """Preserve preview contract when `context is None`; execute key ops when context is supplied."""
        if context is None:
            return AgentExecutionResult(
                agent_id=self.agent_id,
                implemented=False,
                message="Key Management Agent preview contract — supply operation context or call /api/v1/keys/generate.",
                payload={"supported_actions": ["generate", "rotate", "metadata"]},
            )

        action = str(context.get("action", "generate")).lower()
        if action == "rotate":
            rotation = self.rotate_key(
                key_id=str(context["key_id"]),
                rsa_key_bits=context.get("rsa_key_bits"),
                recipient_public_key_pem=context.get("recipient_public_key_pem"),
                master_key=context.get("master_key"),
            )
            return AgentExecutionResult(
                agent_id=self.agent_id,
                implemented=True,
                message="Key rotated successfully.",
                payload=rotation.model_dump(mode="json"),
            )

        if action == "metadata":
            meta = self.get_key_metadata(str(context["key_id"]))
            return AgentExecutionResult(
                agent_id=self.agent_id,
                implemented=True,
                message="Key metadata retrieved.",
                payload=meta.model_dump(mode="json"),
            )

        raw_rec = context.get("recommendation")
        recommendation = None
        if raw_rec is not None:
            recommendation = (
                raw_rec
                if isinstance(raw_rec, EncryptionRecommendationResult)
                else EncryptionRecommendationResult.model_validate(raw_rec)
            )

        raw_alg = context.get("algorithm")
        algorithm = (
            raw_alg
            if isinstance(raw_alg, RecommendedAlgorithm)
            else (RecommendedAlgorithm(raw_alg) if raw_alg else None)
        )

        metadata = self.generate_keys(
            file_id=str(context.get("file_id", "")),
            algorithm=algorithm,
            recommendation=recommendation,
            rsa_key_bits=int(context.get("rsa_key_bits", 2048)),
            recipient_public_key_pem=context.get("recipient_public_key_pem"),
            master_key=context.get("master_key"),
        )
        return AgentExecutionResult(
            agent_id=self.agent_id,
            implemented=True,
            message="Protected key material generated.",
            payload=metadata.model_dump(mode="json"),
        )
