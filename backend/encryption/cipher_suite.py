"""Real authenticated encryption (AEAD), RSA-OAEP, and KDF primitives via PyCryptodome.

Keys are accepted only as ephemeral in-memory bytes and are never written to disk
or logged by this module.
"""

from dataclasses import dataclass
from enum import Enum
from typing import MutableSet, Optional, Tuple

from Crypto.Cipher import AES, ChaCha20_Poly1305, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import HKDF, PBKDF2
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

KEY_SIZE_BYTES = 32  # 256-bit keys for both AES-256-GCM and ChaCha20-Poly1305
AES_GCM_NONCE_BYTES = 12
CHACHA_NONCE_BYTES = 12
SUPPORTED_RSA_KEY_BITS = (2048, 3072)


class CipherAlgorithm(str, Enum):
    """Supported AEAD cipher suites."""

    AES_256_GCM = "AES-256-GCM"
    CHACHA20_POLY1305 = "ChaCha20-Poly1305"


@dataclass(frozen=True)
class EncryptedPayload:
    """Self-describing authenticated ciphertext container."""

    algorithm: CipherAlgorithm
    nonce: bytes
    ciphertext: bytes
    tag: bytes


def generate_random_salt(length: int = 16) -> bytes:
    """Generate cryptographically secure random salt bytes."""
    if length < 16:
        raise ValueError("Salt length must be at least 16 bytes.")
    return get_random_bytes(length)


def generate_aes_256_key() -> bytes:
    """Generate a unique cryptographically random 256-bit AES key."""
    return get_random_bytes(KEY_SIZE_BYTES)


def generate_unique_gcm_nonce(seen_nonces: Optional[MutableSet[bytes]] = None) -> bytes:
    """Generate a unique 96-bit AES-GCM nonce, guaranteeing no reuse within `seen_nonces`."""
    for _ in range(16):
        nonce = get_random_bytes(AES_GCM_NONCE_BYTES)
        if seen_nonces is None:
            return nonce
        if nonce not in seen_nonces:
            seen_nonces.add(nonce)
            return nonce
    raise RuntimeError("Failed to generate a unique AES-GCM nonce.")


def generate_rsa_keypair(bits: int = 2048) -> Tuple[str, str]:
    """Generate an RSA-2048 or RSA-3072 key pair as `(public_key_pem, private_key_pem)`."""
    if bits not in SUPPORTED_RSA_KEY_BITS:
        raise ValueError(f"RSA key size must be one of {SUPPORTED_RSA_KEY_BITS}; got {bits}.")
    key = RSA.generate(bits)
    public_pem = key.publickey().export_key(format="PEM").decode("utf-8")
    private_pem = key.export_key(format="PEM").decode("utf-8")
    return public_pem, private_pem


def validate_rsa_public_key_pem(public_key_pem: str, min_bits: int = 2048) -> RSA.RsaKey:
    """Parse and validate a recipient RSA public key PEM."""
    if not public_key_pem or not public_key_pem.strip():
        raise ValueError("RSA public key PEM must not be empty.")
    rsa_key = RSA.import_key(public_key_pem.encode("utf-8"))
    if rsa_key.has_private():
        raise ValueError("Expected a public key PEM, received private key material.")
    if rsa_key.size_in_bits() < min_bits:
        raise ValueError(f"RSA public key must be at least {min_bits} bits.")
    return rsa_key


def rsa_oaep_max_plaintext_bytes(rsa_key: RSA.RsaKey) -> int:
    """Return the maximum OAEP-SHA256 plaintext size in bytes for an RSA key."""
    return rsa_key.size_in_bytes() - (2 * SHA256.digest_size) - 2


def encrypt_rsa_oaep_bytes(plaintext: bytes, recipient_public_key_pem: str) -> bytes:
    """Encrypt a small payload using RSA-OAEP (SHA-256), enforcing OAEP size limits."""
    if not plaintext:
        raise ValueError("RSA-OAEP plaintext payload must not be empty.")
    public_key = validate_rsa_public_key_pem(recipient_public_key_pem)
    max_bytes = rsa_oaep_max_plaintext_bytes(public_key)
    if len(plaintext) > max_bytes:
        raise ValueError(
            f"Payload size ({len(plaintext)} bytes) exceeds RSA-OAEP limit ({max_bytes} bytes)."
        )
    cipher = PKCS1_OAEP.new(public_key, hashAlgo=SHA256)
    return cipher.encrypt(plaintext)


def decrypt_rsa_oaep_bytes(ciphertext: bytes, private_key_pem: str) -> bytes:
    """Decrypt a small RSA-OAEP (SHA-256) payload using the corresponding private key."""
    if not ciphertext:
        raise ValueError("RSA-OAEP ciphertext bytes must not be empty.")
    private_key = RSA.import_key(private_key_pem.encode("utf-8"))
    if not private_key.has_private():
        raise ValueError("Expected an RSA private key PEM for decryption.")
    cipher = PKCS1_OAEP.new(private_key, hashAlgo=SHA256)
    return cipher.decrypt(ciphertext)


def wrap_key_rsa_oaep(symmetric_key: bytes, recipient_public_key_pem: str) -> bytes:
    """Wrap a 256-bit symmetric key using RSA-OAEP with SHA-256."""
    _validate_key(symmetric_key)
    return encrypt_rsa_oaep_bytes(symmetric_key, recipient_public_key_pem)


def unwrap_key_rsa_oaep(wrapped_key: bytes, private_key_pem: str) -> bytes:
    """Unwrap a symmetric key using RSA-OAEP with SHA-256."""
    return decrypt_rsa_oaep_bytes(wrapped_key, private_key_pem)


def derive_key_pbkdf2(passphrase: str, salt: bytes, iterations: int = 600_000) -> bytes:
    """Derive a 256-bit key from a user passphrase using PBKDF2-HMAC-SHA256."""
    if not passphrase:
        raise ValueError("Passphrase must not be empty.")
    if len(salt) < 16:
        raise ValueError("Salt must be at least 16 bytes.")
    return PBKDF2(
        password=passphrase.encode("utf-8"),
        salt=salt,
        dkLen=KEY_SIZE_BYTES,
        count=iterations,
        hmac_hash_module=SHA256,
    )


def derive_key_hkdf(master_secret: bytes, salt: bytes, context: bytes) -> bytes:
    """Derive a subkey from an ephemeral master secret using HKDF-SHA256."""
    if len(master_secret) < KEY_SIZE_BYTES:
        raise ValueError("Master secret must be at least 32 bytes.")
    return HKDF(
        master=master_secret,
        key_len=KEY_SIZE_BYTES,
        salt=salt,
        hashmod=SHA256,
        context=context,
    )


def _validate_key(key: bytes) -> None:
    if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_SIZE_BYTES:
        raise ValueError(f"Encryption key must be exactly {KEY_SIZE_BYTES} bytes (256-bit).")


def encrypt_bytes(
    plaintext: bytes,
    key: bytes,
    algorithm: CipherAlgorithm = CipherAlgorithm.AES_256_GCM,
    associated_data: Optional[bytes] = None,
    nonce: Optional[bytes] = None,
) -> EncryptedPayload:
    """Encrypt bytes using an authenticated cipher (AES-256-GCM or ChaCha20-Poly1305)."""
    _validate_key(key)
    aad = associated_data or b""

    if algorithm == CipherAlgorithm.AES_256_GCM:
        resolved_nonce = nonce if nonce is not None else get_random_bytes(AES_GCM_NONCE_BYTES)
        if len(resolved_nonce) != AES_GCM_NONCE_BYTES:
            raise ValueError(f"AES-GCM nonce must be exactly {AES_GCM_NONCE_BYTES} bytes.")
        cipher = AES.new(key, AES.MODE_GCM, nonce=resolved_nonce)
        if aad:
            cipher.update(aad)
        ciphertext, tag = cipher.encrypt_and_digest(plaintext)
        return EncryptedPayload(algorithm=algorithm, nonce=resolved_nonce, ciphertext=ciphertext, tag=tag)

    if algorithm == CipherAlgorithm.CHACHA20_POLY1305:
        resolved_nonce = nonce if nonce is not None else get_random_bytes(CHACHA_NONCE_BYTES)
        if len(resolved_nonce) != CHACHA_NONCE_BYTES:
            raise ValueError(f"ChaCha20-Poly1305 nonce must be exactly {CHACHA_NONCE_BYTES} bytes.")
        cipher = ChaCha20_Poly1305.new(key=key, nonce=resolved_nonce)
        if aad:
            cipher.update(aad)
        ciphertext, tag = cipher.encrypt_and_digest(plaintext)
        return EncryptedPayload(algorithm=algorithm, nonce=resolved_nonce, ciphertext=ciphertext, tag=tag)

    raise ValueError(f"Unsupported cipher algorithm: {algorithm}")


def decrypt_bytes(
    payload: EncryptedPayload,
    key: bytes,
    associated_data: Optional[bytes] = None,
) -> bytes:
    """Decrypt and verify authenticity tag of an EncryptedPayload."""
    _validate_key(key)
    aad = associated_data or b""

    if payload.algorithm == CipherAlgorithm.AES_256_GCM:
        cipher = AES.new(key, AES.MODE_GCM, nonce=payload.nonce)
        if aad:
            cipher.update(aad)
        return cipher.decrypt_and_verify(payload.ciphertext, payload.tag)

    if payload.algorithm == CipherAlgorithm.CHACHA20_POLY1305:
        cipher = ChaCha20_Poly1305.new(key=key, nonce=payload.nonce)
        if aad:
            cipher.update(aad)
        return cipher.decrypt_and_verify(payload.ciphertext, payload.tag)

    raise ValueError(f"Unsupported cipher algorithm: {payload.algorithm}")
