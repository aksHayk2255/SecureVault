"""Modular file encryption and decryption engine for SecureVault-AI.

Coordinates FileAnalysisAgent, EncryptionRecommendationAgent, and
KeyManagementAgent while reusing PyCryptodome primitives from `cipher_suite`.

Security invariants:
- Never writes plaintext files permanently to disk.
- Never stores plaintext keys in metadata.
- Always verifies AEAD authentication tags before releasing decrypted bytes.
"""

import base64
import binascii
import hashlib
from datetime import datetime, timezone
from typing import Optional, Tuple
from uuid import uuid4

from agents.encryption_recommendation_agent import EncryptionRecommendationAgent
from agents.file_analysis_agent import FileAnalysisAgent
from agents.key_management_agent import KeyManagementAgent
from agents.registry import get_agent_registry
from agents.secure_storage_agent import SecureStorageAgent
from app.exceptions import DecryptionError, EncryptionError
from database.encrypted_file_store import EncryptedFileStore, get_encrypted_file_store
from encryption.cipher_suite import (
    CipherAlgorithm,
    EncryptedPayload,
    decrypt_bytes,
    decrypt_rsa_oaep_bytes,
    encrypt_bytes,
    encrypt_rsa_oaep_bytes,
    wrap_key_rsa_oaep,
)
from models.encrypted_file import EncryptedFileMetadata, FileEncryptionResponse, StorageStatus
from models.encryption_recommendation import RecommendedAlgorithm
from storage.vault_repository import VaultStorageRepository, get_vault_storage_repository


def _build_file_aad(
    file_id: str,
    original_filename: str,
    key_id: str,
    key_version: int,
    algorithm: RecommendedAlgorithm,
) -> bytes:
    return f"{file_id}:{original_filename}:{key_id}:v{key_version}:{algorithm.value}".encode("utf-8")


class EncryptionEngine:
    """Modular authenticated encryption and decryption service."""

    def __init__(
        self,
        storage: Optional[VaultStorageRepository] = None,
        file_store: Optional[EncryptedFileStore] = None,
    ) -> None:
        self._storage = storage
        self._file_store = file_store

    @property
    def storage(self) -> VaultStorageRepository:
        return self._storage if self._storage is not None else get_vault_storage_repository()

    @property
    def file_store(self) -> EncryptedFileStore:
        return self._file_store if self._file_store is not None else get_encrypted_file_store()

    def _get_storage_agent(self) -> SecureStorageAgent:
        if self._storage is not None or self._file_store is not None:
            return SecureStorageAgent(storage=self.storage, file_store=self.file_store)
        agent = get_agent_registry().get("secure_storage_agent")
        assert isinstance(agent, SecureStorageAgent)
        return agent

    def encrypt_aes(
        self,
        *,
        plaintext: bytes,
        aes_key: bytes,
        nonce: bytes,
        associated_data: bytes,
    ) -> Tuple[bytes, bytes, bytes]:
        """Encrypt complete payload with AES-256-GCM using a tracked unique nonce."""
        if not plaintext:
            raise EncryptionError("Cannot encrypt empty plaintext payload.")
        try:
            payload = encrypt_bytes(
                plaintext=plaintext,
                key=aes_key,
                algorithm=CipherAlgorithm.AES_256_GCM,
                associated_data=associated_data,
                nonce=nonce,
            )
            return payload.ciphertext, payload.nonce, payload.tag
        except ValueError as exc:
            raise EncryptionError(f"AES-256-GCM encryption failed: {exc}") from exc

    def decrypt_aes(
        self,
        *,
        ciphertext: bytes,
        nonce: bytes,
        tag: bytes,
        aes_key: bytes,
        associated_data: bytes,
    ) -> bytes:
        """Decrypt and verify AES-256-GCM authentication tag before returning plaintext."""
        try:
            payload = EncryptedPayload(
                algorithm=CipherAlgorithm.AES_256_GCM,
                nonce=nonce,
                ciphertext=ciphertext,
                tag=tag,
            )
            return decrypt_bytes(payload, aes_key, associated_data=associated_data)
        except ValueError as exc:
            raise DecryptionError(
                "AES-256-GCM authentication verification failed; wrong key, corrupted metadata, or tampered ciphertext."
            ) from exc

    def encrypt_rsa_small_payload(self, *, plaintext: bytes, public_key_pem: str) -> bytes:
        """Encrypt a small payload strictly within RSA-OAEP size limits."""
        try:
            return encrypt_rsa_oaep_bytes(plaintext, public_key_pem)
        except ValueError as exc:
            raise EncryptionError(str(exc)) from exc

    def decrypt_rsa_small_payload(self, *, ciphertext: bytes, private_key_pem: str) -> bytes:
        """Decrypt a small RSA-OAEP payload using the RSA private key."""
        try:
            return decrypt_rsa_oaep_bytes(ciphertext, private_key_pem)
        except ValueError as exc:
            raise DecryptionError(f"RSA-OAEP decryption failed: {exc}") from exc

    def encrypt_hybrid(
        self,
        *,
        plaintext: bytes,
        aes_key: bytes,
        nonce: bytes,
        associated_data: bytes,
        recipient_public_key_pem: str,
    ) -> Tuple[bytes, bytes, bytes, bytes]:
        """Encrypt complete file with AES-256-GCM and wrap the AES key using RSA-OAEP."""
        ciphertext, used_nonce, tag = self.encrypt_aes(
            plaintext=plaintext,
            aes_key=aes_key,
            nonce=nonce,
            associated_data=associated_data,
        )
        try:
            wrapped_aes_key = wrap_key_rsa_oaep(aes_key, recipient_public_key_pem)
        except ValueError as exc:
            raise EncryptionError(f"Hybrid RSA key wrapping failed: {exc}") from exc
        return ciphertext, used_nonce, tag, wrapped_aes_key

    def decrypt_hybrid(
        self,
        *,
        ciphertext: bytes,
        nonce: bytes,
        tag: bytes,
        wrapped_aes_key: bytes,
        private_key_pem: str,
        associated_data: bytes,
    ) -> bytes:
        """Recover AES key with RSA-OAEP and verify AES-GCM ciphertext authenticity."""
        aes_key = self.decrypt_rsa_small_payload(
            ciphertext=wrapped_aes_key,
            private_key_pem=private_key_pem,
        )
        return self.decrypt_aes(
            ciphertext=ciphertext,
            nonce=nonce,
            tag=tag,
            aes_key=aes_key,
            associated_data=associated_data,
        )

    def encrypt_file(
        self,
        *,
        filename: str,
        content: bytes,
        declared_mime_type: Optional[str] = None,
        intended_for_sharing: bool = False,
        small_payload_key_wrap_only: bool = False,
        rsa_key_bits: int = 2048,
        recipient_public_key_pem: Optional[str] = None,
        master_key: Optional[str] = None,
        max_size_bytes: Optional[int] = None,
        owner_uid: Optional[str] = None,
    ) -> FileEncryptionResponse:
        """Execute full File Analysis -> Encryption Recommendation -> Key Management -> Encryption pipeline."""
        registry = get_agent_registry()
        analysis_agent = registry.get("file_analysis_agent")
        rec_agent = registry.get("encryption_recommendation_agent")
        key_agent = registry.get("key_management_agent")

        assert isinstance(analysis_agent, FileAnalysisAgent)
        assert isinstance(rec_agent, EncryptionRecommendationAgent)
        assert isinstance(key_agent, KeyManagementAgent)

        analysis = analysis_agent.analyze(
            filename=filename,
            content=content,
            declared_mime_type=declared_mime_type,
            max_size_bytes=max_size_bytes,
        )
        recommendation = rec_agent.recommend(
            analysis=analysis,
            intended_for_sharing=intended_for_sharing,
            small_payload_key_wrap_only=small_payload_key_wrap_only,
        )

        file_id = f"file_{uuid4().hex[:16]}"
        key_meta = key_agent.generate_keys(
            file_id=file_id,
            recommendation=recommendation,
            rsa_key_bits=rsa_key_bits,
            recipient_public_key_pem=recipient_public_key_pem,
            master_key=master_key,
            owner_uid=owner_uid,
        )

        algorithm = recommendation.recommended_algorithm
        aad = _build_file_aad(
            file_id=file_id,
            original_filename=analysis.sanitized_filename,
            key_id=key_meta.key_id,
            key_version=key_meta.key_version,
            algorithm=algorithm,
        )

        nonce_b64: Optional[str] = None
        tag_b64: Optional[str] = None
        wrapped_aes_key_b64: Optional[str] = None

        try:
            if algorithm == RecommendedAlgorithm.AES_256_GCM:
                aes_key = key_agent.retrieve_aes_key(
                    key_meta.key_id,
                    master_key=master_key,
                    actor_uid=owner_uid,
                )
                nonce = key_agent.issue_encryption_nonce(key_meta.key_id)
                ciphertext, used_nonce, tag = self.encrypt_aes(
                    plaintext=content,
                    aes_key=aes_key,
                    nonce=nonce,
                    associated_data=aad,
                )
                nonce_b64 = base64.b64encode(used_nonce).decode("ascii")
                tag_b64 = base64.b64encode(tag).decode("ascii")

            elif algorithm == RecommendedAlgorithm.RSA_OAEP:
                if not key_meta.public_key_pem:
                    raise EncryptionError("Missing RSA public key for RSA-OAEP encryption.")
                ciphertext = self.encrypt_rsa_small_payload(
                    plaintext=content,
                    public_key_pem=key_meta.public_key_pem,
                )

            elif algorithm == RecommendedAlgorithm.HYBRID_AES_RSA:
                if not key_meta.public_key_pem:
                    raise EncryptionError("Missing recipient RSA public key for HYBRID AES-RSA encryption.")
                aes_key = key_agent.retrieve_aes_key(
                    key_meta.key_id,
                    master_key=master_key,
                    actor_uid=owner_uid,
                )
                nonce = key_agent.issue_encryption_nonce(key_meta.key_id)
                ciphertext, used_nonce, tag, wrapped_aes_key = self.encrypt_hybrid(
                    plaintext=content,
                    aes_key=aes_key,
                    nonce=nonce,
                    associated_data=aad,
                    recipient_public_key_pem=key_meta.public_key_pem,
                )
                nonce_b64 = base64.b64encode(used_nonce).decode("ascii")
                tag_b64 = base64.b64encode(tag).decode("ascii")
                wrapped_aes_key_b64 = base64.b64encode(wrapped_aes_key).decode("ascii")

            else:  # pragma: no cover - defensive enum guard
                raise EncryptionError(f"Unsupported encryption algorithm: {algorithm}")

            encrypted_filename = f"{file_id}_{analysis.sanitized_filename}.svenc"
            metadata = EncryptedFileMetadata(
                file_id=file_id,
                original_filename=analysis.sanitized_filename,
                encrypted_filename=encrypted_filename,
                algorithm_used=algorithm,
                key_id=key_meta.key_id,
                key_version=key_meta.key_version,
                file_size=analysis.file_size,
                encrypted_size=len(ciphertext),
                mime_type=analysis.mime_type,
                file_category=analysis.file_category.value,
                sensitivity_level=analysis.sensitivity_level.value,
                encryption_timestamp=datetime.now(timezone.utc),
                nonce=nonce_b64,
                authentication_tag=tag_b64,
                wrapped_aes_key_b64=wrapped_aes_key_b64,
                ciphertext_sha256=hashlib.sha256(ciphertext).hexdigest(),
                encryption_status="encrypted",
                storage_status=StorageStatus.ACTIVE,
                storage_size=len(ciphertext),
                owner_uid=owner_uid,
            )
            stored_metadata = self._get_storage_agent().store_encrypted_file(
                metadata=metadata,
                ciphertext_bytes=ciphertext,
                actor_uid=owner_uid,
            )
        except Exception:
            # Roll back orphaned key metadata if encryption or storage persistence fails
            key_agent.store.delete(key_meta.key_id)
            raise

        return FileEncryptionResponse(
            encryption_performed=True,
            metadata=stored_metadata,
            analysis=analysis,
            recommendation=recommendation,
        )

    def decrypt_file(
        self,
        *,
        file_id: str,
        master_key: Optional[str] = None,
        actor_uid: Optional[str] = None,
    ) -> Tuple[bytes, EncryptedFileMetadata]:
        """Retrieve via SecureStorageAgent, verify authentication, and return plaintext in memory."""
        ciphertext, metadata = self._get_storage_agent().retrieve_encrypted_file(
            file_id,
            actor_uid=actor_uid,
        )

        key_agent = get_agent_registry().get("key_management_agent")
        assert isinstance(key_agent, KeyManagementAgent)

        aad = _build_file_aad(
            file_id=metadata.file_id,
            original_filename=metadata.original_filename,
            key_id=metadata.key_id,
            key_version=metadata.key_version,
            algorithm=metadata.algorithm_used,
        )

        if metadata.algorithm_used == RecommendedAlgorithm.AES_256_GCM:
            if not metadata.nonce or not metadata.authentication_tag:
                raise DecryptionError("Corrupted metadata: missing nonce or authentication tag.")
            try:
                nonce = base64.b64decode(metadata.nonce, validate=True)
                tag = base64.b64decode(metadata.authentication_tag, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise DecryptionError("Corrupted metadata: invalid base64 nonce or tag.") from exc

            aes_key = key_agent.retrieve_aes_key(
                metadata.key_id,
                master_key=master_key,
                actor_uid=actor_uid,
            )
            plaintext = self.decrypt_aes(
                ciphertext=ciphertext,
                nonce=nonce,
                tag=tag,
                aes_key=aes_key,
                associated_data=aad,
            )
            return plaintext, metadata

        if metadata.algorithm_used == RecommendedAlgorithm.RSA_OAEP:
            private_pem = key_agent.retrieve_rsa_private_key(
                metadata.key_id,
                master_key=master_key,
                actor_uid=actor_uid,
            )
            plaintext = self.decrypt_rsa_small_payload(ciphertext=ciphertext, private_key_pem=private_pem)
            return plaintext, metadata

        if metadata.algorithm_used == RecommendedAlgorithm.HYBRID_AES_RSA:
            if not metadata.nonce or not metadata.authentication_tag or not metadata.wrapped_aes_key_b64:
                raise DecryptionError("Corrupted hybrid metadata: missing nonce, tag, or wrapped AES key.")
            try:
                nonce = base64.b64decode(metadata.nonce, validate=True)
                tag = base64.b64decode(metadata.authentication_tag, validate=True)
                wrapped_aes = base64.b64decode(metadata.wrapped_aes_key_b64, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise DecryptionError("Corrupted hybrid metadata: invalid base64 fields.") from exc

            private_pem = key_agent.retrieve_rsa_private_key(
                metadata.key_id,
                master_key=master_key,
                actor_uid=actor_uid,
            )
            plaintext = self.decrypt_hybrid(
                ciphertext=ciphertext,
                nonce=nonce,
                tag=tag,
                wrapped_aes_key=wrapped_aes,
                private_key_pem=private_pem,
                associated_data=aad,
            )
            return plaintext, metadata

        raise DecryptionError(f"Unsupported algorithm in metadata: {metadata.algorithm_used}")


_engine: Optional[EncryptionEngine] = None


def get_encryption_engine() -> EncryptionEngine:
    """Return singleton EncryptionEngine."""
    global _engine
    if _engine is None:
        _engine = EncryptionEngine()
    return _engine
