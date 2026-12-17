"""Metadata persistence for encrypted files (Firestore when configured, memory fallback otherwise).

Never persists plaintext encryption keys or plaintext private keys.
"""

import threading
from typing import Any, Dict, List, Optional

from app.exceptions import EncryptionError
from database.firestore_client import FirestoreManager, get_firestore_manager
from models.encrypted_file import EncryptedFileMetadata

_ENCRYPTED_FILES_COLLECTION = "encrypted_files"


def _assert_no_plaintext_keys(payload: Dict[str, Any]) -> None:
    serialized = str(payload)
    if "BEGIN RSA PRIVATE KEY" in serialized or "BEGIN PRIVATE KEY" in serialized:
        raise EncryptionError("Refusing to persist plaintext RSA private key material in file metadata.")
    for forbidden_key in ("raw_key", "plaintext_key", "aes_key", "private_key_pem"):
        if forbidden_key in payload and payload[forbidden_key] is not None:
            raise EncryptionError(f"Refusing to persist forbidden plaintext field '{forbidden_key}'.")


class EncryptedFileStore:
    """Stores metadata records for encrypted files."""

    def __init__(self, firestore_manager: Optional[FirestoreManager] = None) -> None:
        self._firestore = firestore_manager or get_firestore_manager()
        self._lock = threading.RLock()
        self._memory_records: Dict[str, EncryptedFileMetadata] = {}

    def _get_collection(self) -> Optional[Any]:
        return self._firestore.get_collection_or_memory(_ENCRYPTED_FILES_COLLECTION)

    def save(self, metadata: EncryptedFileMetadata) -> EncryptedFileMetadata:
        """Persist encrypted file metadata after verifying zero plaintext keys."""
        payload = metadata.model_dump(mode="json")
        _assert_no_plaintext_keys(payload)

        with self._lock:
            collection = self._get_collection()
            if collection is not None:
                collection.document(metadata.file_id).set(payload)
            else:
                self._memory_records[metadata.file_id] = metadata
        return metadata

    def get(self, file_id: str) -> Optional[EncryptedFileMetadata]:
        """Retrieve encrypted file metadata by `file_id`."""
        with self._lock:
            collection = self._get_collection()
            if collection is not None:
                doc = collection.document(file_id).get()
                if not doc.exists:
                    return None
                return EncryptedFileMetadata.model_validate(doc.to_dict())
            return self._memory_records.get(file_id)

    def list_all(self) -> List[EncryptedFileMetadata]:
        """List all encrypted file metadata records ordered newest first."""
        with self._lock:
            collection = self._get_collection()
            if collection is not None:
                records = [EncryptedFileMetadata.model_validate(doc.to_dict()) for doc in collection.stream()]
            else:
                records = list(self._memory_records.values())
        return sorted(records, key=lambda r: r.encryption_timestamp, reverse=True)

    def delete(self, file_id: str) -> bool:
        """Delete encrypted file metadata record for `file_id`."""
        with self._lock:
            collection = self._get_collection()
            if collection is not None:
                doc_ref = collection.document(file_id)
                if not doc_ref.get().exists:
                    return False
                doc_ref.delete()
                return True
            return self._memory_records.pop(file_id, None) is not None

    def clear_memory(self) -> None:
        """Clear in-memory fallback metadata (for test isolation)."""
        with self._lock:
            self._memory_records.clear()


_encrypted_file_store: Optional[EncryptedFileStore] = None


def get_encrypted_file_store() -> EncryptedFileStore:
    """Return singleton EncryptedFileStore."""
    global _encrypted_file_store
    if _encrypted_file_store is None:
        _encrypted_file_store = EncryptedFileStore()
    return _encrypted_file_store
