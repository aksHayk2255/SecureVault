"""Secure key metadata persistence (Firestore when configured, memory fallback otherwise).

Strictly prohibits storing plaintext AES keys or plaintext RSA private keys.
"""

import threading
from typing import Any, Dict, List, Optional, Set

from app.exceptions import KeyManagementError
from database.firestore_client import FirestoreManager, get_firestore_manager
from models.key_management import KeyMetadataRecord

_KEY_COLLECTION = "key_metadata"


def _assert_no_plaintext_keys(payload: Dict[str, Any]) -> None:
    """Defense-in-depth check ensuring plaintext private keys or raw secrets are never persisted."""
    serialized = str(payload)
    if "BEGIN RSA PRIVATE KEY" in serialized or "BEGIN PRIVATE KEY" in serialized:
        raise KeyManagementError("Refusing to persist plaintext RSA private key material.")
    for forbidden_key in ("raw_key", "plaintext_key", "aes_key_plaintext", "private_key_pem"):
        if forbidden_key in payload and payload[forbidden_key] is not None:
            raise KeyManagementError(f"Refusing to persist forbidden plaintext field '{forbidden_key}'.")


class KeyMetadataStore:
    """Stores non-secret key metadata and AEAD-protected key envelopes."""

    def __init__(self, firestore_manager: Optional[FirestoreManager] = None) -> None:
        self._firestore = firestore_manager or get_firestore_manager()
        self._lock = threading.RLock()
        self._memory_records: Dict[str, KeyMetadataRecord] = {}
        self._used_nonces: Dict[str, Set[bytes]] = {}

    @property
    def storage_backend(self) -> str:
        return "firebase_firestore" if self._firestore.is_configured else "local_memory_fallback"

    def _get_collection(self) -> Optional[Any]:
        return self._firestore.get_collection_or_memory(_KEY_COLLECTION)

    def save(self, record: KeyMetadataRecord) -> KeyMetadataRecord:
        """Persist a key metadata record after verifying zero plaintext key material."""
        payload = record.model_dump(mode="json")
        _assert_no_plaintext_keys(payload)

        with self._lock:
            collection = self._get_collection()
            if collection is not None:
                collection.document(record.key_id).set(payload)
            else:
                self._memory_records[record.key_id] = record
            self._used_nonces.setdefault(record.key_id, set())
        return record

    def update(self, record: KeyMetadataRecord) -> KeyMetadataRecord:
        """Update an existing key metadata record."""
        return self.save(record)

    def get(self, key_id: str) -> Optional[KeyMetadataRecord]:
        """Retrieve a key metadata record by `key_id`."""
        with self._lock:
            collection = self._get_collection()
            if collection is not None:
                doc = collection.document(key_id).get()
                if not doc.exists:
                    return None
                return KeyMetadataRecord.model_validate(doc.to_dict())
            return self._memory_records.get(key_id)

    def list_for_file(self, file_id: str) -> List[KeyMetadataRecord]:
        """Return all key versions associated with `file_id`, ordered by version."""
        with self._lock:
            all_records = self.list_all()
            matching = [rec for rec in all_records if rec.file_id == file_id]
            return sorted(matching, key=lambda rec: rec.key_version)

    def list_all(self) -> List[KeyMetadataRecord]:
        """List all stored key metadata records."""
        with self._lock:
            collection = self._get_collection()
            if collection is not None:
                return [KeyMetadataRecord.model_validate(doc.to_dict()) for doc in collection.stream()]
            return list(self._memory_records.values())

    def get_seen_nonces(self, key_id: str) -> Set[bytes]:
        """Return mutable set of GCM nonces already issued for `key_id`."""
        with self._lock:
            return self._used_nonces.setdefault(key_id, set())

    def delete(self, key_id: str) -> bool:
        """Delete a key metadata record (used for transactional rollback on failed encryption)."""
        with self._lock:
            self._used_nonces.pop(key_id, None)
            collection = self._get_collection()
            if collection is not None:
                doc_ref = collection.document(key_id)
                if not doc_ref.get().exists:
                    return False
                doc_ref.delete()
                return True
            return self._memory_records.pop(key_id, None) is not None

    def clear_memory(self) -> None:
        """Clear in-memory fallback storage (for test isolation)."""
        with self._lock:
            self._memory_records.clear()
            self._used_nonces.clear()


_key_store: Optional[KeyMetadataStore] = None


def get_key_metadata_store() -> KeyMetadataStore:
    """Return singleton KeyMetadataStore."""
    global _key_store
    if _key_store is None:
        _key_store = KeyMetadataStore()
    return _key_store
