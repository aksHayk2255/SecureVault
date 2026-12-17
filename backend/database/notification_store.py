"""Persistence layer for in-app and email security notifications."""

import threading
from datetime import datetime, timedelta, timezone
from typing import Any, List, Optional

from database.firestore_client import FirestoreManager, get_firestore_manager
from models.notification import NotificationRecord, NotificationType

_NOTIFICATIONS_COLLECTION = "notifications"


class NotificationStore:
    """Stores per-user notification records (Firestore when configured, memory fallback otherwise)."""

    def __init__(self, firestore_manager: Optional[FirestoreManager] = None) -> None:
        self._firestore = firestore_manager or get_firestore_manager()
        self._lock = threading.RLock()
        self._records: dict[str, NotificationRecord] = {}

    def _collection(self) -> Optional[Any]:
        return self._firestore.get_collection_or_memory(_NOTIFICATIONS_COLLECTION)

    def save(self, record: NotificationRecord) -> NotificationRecord:
        with self._lock:
            col = self._collection()
            if col is not None:
                col.document(record.notification_id).set(record.model_dump(mode="json"))
            else:
                self._records[record.notification_id] = record
        return record

    def get(self, notification_id: str) -> Optional[NotificationRecord]:
        with self._lock:
            col = self._collection()
            if col is not None:
                doc = col.document(notification_id).get()
                return NotificationRecord.model_validate(doc.to_dict()) if doc.exists else None
            return self._records.get(notification_id)

    def list_for_user(self, user_id: str, limit: int = 100) -> List[NotificationRecord]:
        with self._lock:
            col = self._collection()
            if col is not None:
                docs = col.where("user_id", "==", user_id).stream()
                items = [NotificationRecord.model_validate(d.to_dict()) for d in docs]
            else:
                items = [n for n in self._records.values() if n.user_id == user_id]
        ordered = sorted(items, key=lambda n: n.timestamp, reverse=True)
        return ordered[:limit]

    def has_recent_duplicate(
        self,
        *,
        user_id: str,
        event_type: NotificationType,
        source_event_key: str,
        window_seconds: int = 120,
    ) -> bool:
        cutoff = datetime.now(timezone.utc) - timedelta(seconds=window_seconds)
        items = self.list_for_user(user_id, limit=200)
        return any(
            n.event_type == event_type
            and n.source_event_key == source_event_key
            and n.timestamp >= cutoff
            for n in items
        )

    def delete(self, notification_id: str) -> bool:
        with self._lock:
            col = self._collection()
            if col is not None:
                doc_ref = col.document(notification_id)
                if not doc_ref.get().exists:
                    return False
                doc_ref.delete()
                return True
            return self._records.pop(notification_id, None) is not None

    def clear_memory(self) -> None:
        with self._lock:
            self._records.clear()


_notification_store: Optional[NotificationStore] = None


def get_notification_store() -> NotificationStore:
    """Return singleton NotificationStore."""
    global _notification_store
    if _notification_store is None:
        _notification_store = NotificationStore()
    return _notification_store
