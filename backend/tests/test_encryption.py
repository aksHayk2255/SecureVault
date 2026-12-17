"""Tests verifying real PyCryptodome AEAD encryption and KDF primitives."""

import pytest
from Crypto.Random import get_random_bytes

from encryption.cipher_suite import (
    CipherAlgorithm,
    EncryptedPayload,
    decrypt_bytes,
    derive_key_hkdf,
    derive_key_pbkdf2,
    encrypt_bytes,
    generate_random_salt,
)


@pytest.mark.parametrize("algorithm", [CipherAlgorithm.AES_256_GCM, CipherAlgorithm.CHACHA20_POLY1305])
def test_aead_roundtrip_and_tamper_detection(algorithm: CipherAlgorithm) -> None:
    key = get_random_bytes(32)
    plaintext = b"Sensitive SecureVault-AI test payload"
    aad = b"file-id:12345"

    encrypted = encrypt_bytes(plaintext, key, algorithm=algorithm, associated_data=aad)
    assert encrypted.ciphertext != plaintext

    decrypted = decrypt_bytes(encrypted, key, associated_data=aad)
    assert decrypted == plaintext

    # Tampering with ciphertext must fail authentication tag verification
    tampered = EncryptedPayload(
        algorithm=encrypted.algorithm,
        nonce=encrypted.nonce,
        ciphertext=bytes([encrypted.ciphertext[0] ^ 0xFF]) + encrypted.ciphertext[1:],
        tag=encrypted.tag,
    )
    with pytest.raises(ValueError):
        decrypt_bytes(tampered, key, associated_data=aad)


def test_kdf_determinism_and_uniqueness() -> None:
    salt = generate_random_salt(16)
    key1 = derive_key_pbkdf2("correct-horse-battery-staple", salt, iterations=100_000)
    key2 = derive_key_pbkdf2("correct-horse-battery-staple", salt, iterations=100_000)
    assert len(key1) == 32
    assert key1 == key2

    subkey_a = derive_key_hkdf(key1, salt, b"file-a")
    subkey_b = derive_key_hkdf(key1, salt, b"file-b")
    assert len(subkey_a) == 32
    assert subkey_a != subkey_b
