"""Safe Firebase Admin & Firestore client initialization via environment variables."""

import logging
from pathlib import Path
from typing import Any, Optional, Tuple

import firebase_admin
from firebase_admin import credentials, firestore

from app.config import Settings, get_settings
from app.exceptions import DatabaseUnavailableError

logger = logging.getLogger("securevault.database")


class FirestoreManager:
    """Manages Firebase Admin SDK lifecycle without hardcoding credentials."""

    def __init__(self, settings: Optional[Settings] = None) -> None:
        self._settings = settings or get_settings()
        self._app: Optional[firebase_admin.App] = None
        self._client: Optional[Any] = None

    @property
    def is_configured(self) -> bool:
        """Return True if Firebase credential path or project ID is supplied."""
        return bool(self._settings.firebase_credentials_path.strip())

    def initialize(self) -> Tuple[bool, str]:
        """Initialize Firebase Admin app if credentials are configured."""
        if self._client is not None:
            return True, "Firestore client initialized"

        cred_path_raw = self._settings.firebase_credentials_path.strip()
        if not cred_path_raw:
            return False, "Firebase credentials not configured (set FIREBASE_CREDENTIALS_PATH in .env)"

        cred_path = Path(cred_path_raw)
        if not cred_path.is_file():
            return False, f"Firebase credentials file not found at '{cred_path}'"

        try:
            if not firebase_admin._apps:
                cred = credentials.Certificate(str(cred_path))
                options = {}
                if self._settings.firebase_project_id:
                    options["projectId"] = self._settings.firebase_project_id
                if self._settings.firebase_storage_bucket:
                    options["storageBucket"] = self._settings.firebase_storage_bucket
                self._app = firebase_admin.initialize_app(cred, options or None)
            else:
                self._app = firebase_admin.get_app()

            self._client = firestore.client(app=self._app)
            logger.info("Connected to Firebase Firestore.")
            return True, "Firestore client initialized"
        except Exception as exc:  # pragma: no cover - depends on external credentials
            logger.error("Failed to initialize Firebase Firestore: %s", exc)
            return False, f"Firestore initialization failed: {exc}"

    def get_client(self) -> Optional[Any]:
        """Return Firestore client if initialized, otherwise None."""
        if self._client is None:
            self.initialize()
        return self._client

    def get_collection_or_memory(self, collection_name: str) -> Optional[Any]:
        """Return a Firestore collection handle, or None ONLY in dev/test when unconfigured.

        Refuses in-memory fallback in production or whenever Firebase/Firestore initialization fails.
        """
        client = self.get_client()
        if get_settings().is_production:
            if client is None:
                raise DatabaseUnavailableError(
                    message="Firestore persistence is unavailable; refusing insecure memory fallback.",
                    details={"collection": collection_name},
                )
            return client.collection(collection_name)

        if self.is_configured and client is None:
            ok, _detail = self.initialize()
            if not ok:
                raise DatabaseUnavailableError(
                    message="Firestore persistence is unavailable; refusing insecure memory fallback.",
                    details={"collection": collection_name},
                )
            return None

        return client.collection(collection_name) if client is not None else None

    def health_status(self) -> Tuple[str, str]:
        """Return `(status, detail)` tuple for health endpoints."""
        if not self.is_configured:
            return "unconfigured", "FIREBASE_CREDENTIALS_PATH is not set; running in standalone Phase 1 mode."
        ok, detail = self.initialize()
        return ("healthy", detail) if ok else ("degraded", detail)


_manager: Optional[FirestoreManager] = None


def get_firestore_manager() -> FirestoreManager:
    """Return singleton FirestoreManager instance."""
    global _manager
    if _manager is None:
        _manager = FirestoreManager()
    return _manager
