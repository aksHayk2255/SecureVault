"""Cryptographic primitives powered by PyCryptodome (no fake encryption)."""

from .cipher_suite import (
    SUPPORTED_RSA_KEY_BITS,
    CipherAlgorithm,
    EncryptedPayload,
    decrypt_bytes,
    decrypt_rsa_oaep_bytes,
    derive_key_hkdf,
    derive_key_pbkdf2,
    encrypt_bytes,
    encrypt_rsa_oaep_bytes,
    generate_aes_256_key,
    generate_random_salt,
    generate_rsa_keypair,
    generate_unique_gcm_nonce,
    rsa_oaep_max_plaintext_bytes,
    unwrap_key_rsa_oaep,
    validate_rsa_public_key_pem,
    wrap_key_rsa_oaep,
)
from .key_protection import (
    protect_key_material,
    resolve_master_key_bytes,
    unprotect_key_material,
)

__all__ = [
    "SUPPORTED_RSA_KEY_BITS",
    "CipherAlgorithm",
    "EncryptedPayload",
    "decrypt_bytes",
    "decrypt_rsa_oaep_bytes",
    "derive_key_hkdf",
    "derive_key_pbkdf2",
    "encrypt_bytes",
    "encrypt_rsa_oaep_bytes",
    "generate_aes_256_key",
    "generate_random_salt",
    "generate_rsa_keypair",
    "generate_unique_gcm_nonce",
    "protect_key_material",
    "resolve_master_key_bytes",
    "rsa_oaep_max_plaintext_bytes",
    "unprotect_key_material",
    "unwrap_key_rsa_oaep",
    "validate_rsa_public_key_pem",
    "wrap_key_rsa_oaep",
]
