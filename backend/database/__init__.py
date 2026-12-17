"""Firebase Firestore database and metadata store package."""

from .auth_store import AuthStore, get_auth_store
from .encrypted_file_store import EncryptedFileStore, get_encrypted_file_store
from .firestore_client import FirestoreManager, get_firestore_manager
from .key_metadata_store import KeyMetadataStore, get_key_metadata_store
from .notification_store import NotificationStore, get_notification_store
from .security_store import SecurityStore, get_security_store

__all__ = [
    "AuthStore",
    "EncryptedFileStore",
    "FirestoreManager",
    "KeyMetadataStore",
    "NotificationStore",
    "SecurityStore",
    "get_auth_store",
    "get_encrypted_file_store",
    "get_firestore_manager",
    "get_key_metadata_store",
    "get_notification_store",
    "get_security_store",
]
