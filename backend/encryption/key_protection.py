"""Authenticated envelope protection for stored key material via VAULT_MASTER_KEY."""

import base64
import binascii
import hashlib
from typing import Dict, Optional

from app.config import get_settings
from app.exceptions import KeyManagementError, KeyProtectionError
from encryption.cipher_suite import (
    CipherAlgorithm,
    EncryptedPayload,
    decrypt_bytes,
    derive_key_hkdf,
    encrypt_bytes,
    generate_random_salt,
)

_KEY_WRAP_CONTEXT = b"securevault-master-key-wrap-v1"
_WEAK_MASTER_KEY_MARKERS = frozenset({
    "changeme",
    "change_me",
    "replace_with_your_key",
    "replace-with-your-key",
    "your_master_key_here",
    "test_master_key_placeholder",
    "password12345678",
})


def resolve_master_key_bytes(explicit_master_key: Optional[str] = None) -> bytes:
    """Resolve a 256-bit master secret from an explicit argument or `VAULT_MASTER_KEY`.

    Never falls back to hardcoded secrets and rejects obvious weak placeholders.
    """
    raw = explicit_master_key if explicit_master_key is not None else get_settings().vault_master_key
    candidate = (raw or "").strip()
    if not candidate:
        raise KeyManagementError(
            message="Master key is not configured. Set VAULT_MASTER_KEY in backend/.env.",
            details={"env_var": "VAULT_MASTER_KEY"},
        )

    lowered = candidate.lower()
    if lowered in _WEAK_MASTER_KEY_MARKERS or len(set(candidate)) < 4:
        raise KeyManagementError(
            message="Configured VAULT_MASTER_KEY is weak or uses a placeholder value; supply high-entropy key material.",
            details={"env_var": "VAULT_MASTER_KEY"},
        )

    # Support 64-char hex 256-bit keys
    if len(candidate) == 64:
        try:
            decoded_hex = bytes.fromhex(candidate)
            if len(decoded_hex) == 32:
                return decoded_hex
        except ValueError:
            pass

    # Support standard base64-encoded 32-byte keys
    try:
        decoded_b64 = base64.b64decode(candidate, validate=True)
        if len(decoded_b64) == 32:
            return decoded_b64
    except (binascii.Error, ValueError):
        pass

    # Otherwise accept a high-entropy passphrase (>= 16 chars) and hash to 32 bytes for HKDF
    if len(candidate) < 16:
        raise KeyManagementError(
            message="Configured VAULT_MASTER_KEY must be a 32-byte base64/hex key or at least 16 characters.",
        )
    return hashlib.sha256(candidate.encode("utf-8")).digest()


def protect_key_material(
    secret_bytes: bytes,
    associated_data: bytes,
    explicit_master_key: Optional[str] = None,
) -> Dict[str, str]:
    """Encrypt raw key material using AES-256-GCM under a HKDF-derived master wrapping key."""
    if not secret_bytes:
        raise KeyManagementError("Cannot protect empty key material.")

    master_bytes = resolve_master_key_bytes(explicit_master_key)
    salt = generate_random_salt(16)
    wrapping_key = derive_key_hkdf(master_bytes, salt, context=_KEY_WRAP_CONTEXT)

    encrypted = encrypt_bytes(
        plaintext=secret_bytes,
        key=wrapping_key,
        algorithm=CipherAlgorithm.AES_256_GCM,
        associated_data=associated_data,
    )

    return {
        "protection_algorithm": CipherAlgorithm.AES_256_GCM.value,
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "nonce_b64": base64.b64encode(encrypted.nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(encrypted.ciphertext).decode("ascii"),
        "tag_b64": base64.b64encode(encrypted.tag).decode("ascii"),
    }


def _unwrap_with_master_bytes(
    salt: bytes,
    nonce: bytes,
    ciphertext: bytes,
    tag: bytes,
    associated_data: bytes,
    master_bytes: bytes,
) -> bytes:
    wrapping_key = derive_key_hkdf(master_bytes, salt, context=_KEY_WRAP_CONTEXT)
    payload = EncryptedPayload(
        algorithm=CipherAlgorithm.AES_256_GCM,
        nonce=nonce,
        ciphertext=ciphertext,
        tag=tag,
    )
    return decrypt_bytes(payload, wrapping_key, associated_data=associated_data)


def unprotect_key_material(
    envelope: Dict[str, str],
    associated_data: bytes,
    explicit_master_key: Optional[str] = None,
) -> bytes:
    """Decrypt and verify AEAD-protected key material; rejects wrong master keys or tampering.

    When `explicit_master_key` is omitted and active `VAULT_MASTER_KEY` unwrapping fails,
    safely attempts configured `VAULT_PREVIOUS_MASTER_KEYS` to preserve access during master
    key rotation.
    """
    master_bytes = resolve_master_key_bytes(explicit_master_key)
    try:
        salt = base64.b64decode(envelope["salt_b64"], validate=True)
        nonce = base64.b64decode(envelope["nonce_b64"], validate=True)
        ciphertext = base64.b64decode(envelope["ciphertext_b64"], validate=True)
        tag = base64.b64decode(envelope["tag_b64"], validate=True)
    except (KeyError, binascii.Error, ValueError) as exc:
        raise KeyProtectionError("Protected key envelope is malformed.") from exc

    try:
        return _unwrap_with_master_bytes(salt, nonce, ciphertext, tag, associated_data, master_bytes)
    except ValueError as primary_exc:
        if explicit_master_key is None:
            for prev_key in get_settings().vault_previous_master_keys:
                try:
                    prev_bytes = resolve_master_key_bytes(prev_key)
                    return _unwrap_with_master_bytes(
                        salt, nonce, ciphertext, tag, associated_data, prev_bytes
                    )
                except (KeyManagementError, ValueError):
                    continue
        raise KeyProtectionError(
            message="Failed to unwrap protected key material (wrong master key or integrity check failed).",
        ) from primary_exc


def rewrap_key_material(
    envelope: Dict[str, str],
    associated_data: bytes,
    *,
    old_master_key: str,
    new_master_key: str,
) -> Dict[str, str]:
    """Decrypt protected key material under `old_master_key` and re-wrap under `new_master_key`."""
    secret_bytes = unprotect_key_material(
        envelope=envelope,
        associated_data=associated_data,
        explicit_master_key=old_master_key,
    )
    return protect_key_material(
        secret_bytes=secret_bytes,
        associated_data=associated_data,
        explicit_master_key=new_master_key,
    )
