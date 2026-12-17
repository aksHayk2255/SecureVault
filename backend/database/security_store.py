"""Persistence layer for sanitized security activity events and detected anomalies."""

import threading
from datetime import datetime
from typing import Any, Dict, List, Optional

from app.exceptions import SecureVaultError
from database.firestore_client import FirestoreManager, get_firestore_manager
from models.security import DetectedAnomaly, SecurityActivityEvent

_FORBIDDEN_FIELDS = (
    "password",
    "otp_code",
    "totp_secret",
    "aes_key",
    "private_key",
    "plaintext_content",
)


def _assert_sanitized_log(payload: Dict[str, Any]) -> None:
    """Guarantee sensitive secrets or plaintext payloads are never written to activity logs."""
    for field in _FORBIDDEN_FIELDS:
        if field in payload and payload[field] is not None:
            raise SecureVaultError(f"Refusing to log sensitive field '{field}' in security telemetry.")


class SecurityStore:
    """Stores per-user security activity logs and detected anomalies (Firestore + memory fallback)."""

    def __init__(self, firestore_manager: Optional[FirestoreManager] = None) -> None:
        self._firestore = firestore_manager or get_firestore_manager()
        self._lock = threading.RLock()
        self._activities: List[SecurityActivityEvent] = []
        self._anomalies: List[DetectedAnomaly] = []
        self._last_analysis_by_user: Dict[str, datetime] = {}

    def _collection(self, name: str) -> Optional[Any]:
        return self._firestore.get_collection_or_memory(name)

    def save_activity(self, event: SecurityActivityEvent) -> SecurityActivityEvent:
        payload = event.model_dump(mode="json")
        _assert_sanitized_log(payload)
        with self._lock:
            col = self._collection("security_activities")
            if col is not None:
                col.document(event.event_id).set(payload)
            else:
                self._activities.append(event)
        return event

    def list_activities(self, user_id: str, limit: int = 100) -> List[SecurityActivityEvent]:
        with self._lock:
            col = self._collection("security_activities")
            if col is not None:
                docs = col.where("user_id", "==", user_id).stream()
                items = [SecurityActivityEvent.model_validate(d.to_dict()) for d in docs]
            else:
                items = [e for e in self._activities if e.user_id == user_id]
        ordered = sorted(items, key=lambda e: e.timestamp, reverse=True)
        return ordered[:limit]

    def save_anomaly(self, anomaly: DetectedAnomaly) -> DetectedAnomaly:
        payload = anomaly.model_dump(mode="json")
        _assert_sanitized_log(payload)
        with self._lock:
            col = self._collection("security_anomalies")
            if col is not None:
                col.document(anomaly.anomaly_id).set(payload)
            else:
                self._anomalies.append(anomaly)
        return anomaly

    def list_anomalies(self, user_id: str, limit: int = 100) -> List[DetectedAnomaly]:
        with self._lock:
            col = self._collection("security_anomalies")
            if col is not None:
                docs = col.where("associated_user", "==", user_id).stream()
                items = [DetectedAnomaly.model_validate(d.to_dict()) for d in docs]
            else:
                items = [a for a in self._anomalies if a.associated_user == user_id]
        ordered = sorted(items, key=lambda a: a.timestamp, reverse=True)
        return ordered[:limit]

    def set_last_analysis_timestamp(self, user_id: str, ts: datetime) -> None:
        with self._lock:
            col = self._collection("security_state")
            if col is not None:
                col.document(user_id).set({"last_analysis_at": ts.isoformat()})
            else:
                self._last_analysis_by_user[user_id] = ts

    def get_last_analysis_timestamp(self, user_id: str) -> Optional[datetime]:
        with self._lock:
            col = self._collection("security_state")
            if col is not None:
                doc = col.document(user_id).get()
                if not doc.exists:
                    return None
                raw = (doc.to_dict() or {}).get("last_analysis_at")
                return datetime.fromisoformat(raw) if isinstance(raw, str) else raw
            return self._last_analysis_by_user.get(user_id)

    def clear_memory(self) -> None:
        with self._lock:
            self._activities.clear()
            self._anomalies.clear()
            self._last_analysis_by_user.clear()


_security_store: Optional[SecurityStore] = None


def get_security_store() -> SecurityStore:
    """Return singleton SecurityStore."""
    global _security_store
    if _security_store is None:
        _security_store = SecurityStore()
    return _security_store
