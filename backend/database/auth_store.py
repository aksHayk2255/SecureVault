"""Persistence layer for user MFA profiles, hashed Email OTPs, and authentication sessions."""

import threading
from typing import Any, List, Optional

from database.firestore_client import FirestoreManager, get_firestore_manager
from models.auth import AuthSessionRecord, EmailOtpRecord, UserAuthProfile


class AuthStore:
    """Manages auth profiles, hashed OTP challenges, and sessions (Firestore + memory fallback)."""

    def __init__(self, firestore_manager: Optional[FirestoreManager] = None) -> None:
        self._firestore = firestore_manager or get_firestore_manager()
        self._lock = threading.RLock()
        self._profiles: dict[str, UserAuthProfile] = {}
        self._otps: dict[str, EmailOtpRecord] = {}
        self._sessions: dict[str, AuthSessionRecord] = {}

    def _collection(self, name: str) -> Optional[Any]:
        return self._firestore.get_collection_or_memory(name)

    # --- User MFA Profiles ---
    def get_profile(self, uid: str) -> Optional[UserAuthProfile]:
        with self._lock:
            col = self._collection("auth_profiles")
            if col is not None:
                doc = col.document(uid).get()
                return UserAuthProfile.model_validate(doc.to_dict()) if doc.exists else None
            return self._profiles.get(uid)

    def save_profile(self, profile: UserAuthProfile) -> UserAuthProfile:
        with self._lock:
            col = self._collection("auth_profiles")
            if col is not None:
                col.document(profile.uid).set(profile.model_dump(mode="json"))
            else:
                self._profiles[profile.uid] = profile
        return profile

    # --- Email OTP Challenges ---
    def get_otp(self, uid: str) -> Optional[EmailOtpRecord]:
        with self._lock:
            col = self._collection("email_otps")
            if col is not None:
                doc = col.document(uid).get()
                return EmailOtpRecord.model_validate(doc.to_dict()) if doc.exists else None
            return self._otps.get(uid)

    def save_otp(self, record: EmailOtpRecord) -> EmailOtpRecord:
        with self._lock:
            col = self._collection("email_otps")
            if col is not None:
                col.document(record.uid).set(record.model_dump(mode="json"))
            else:
                self._otps[record.uid] = record
        return record

    # --- Sessions ---
    def save_session(self, session: AuthSessionRecord) -> AuthSessionRecord:
        with self._lock:
            col = self._collection("auth_sessions")
            if col is not None:
                col.document(session.session_id).set(session.model_dump(mode="json"))
            else:
                self._sessions[session.session_id] = session
        return session

    def get_session(self, session_id: str) -> Optional[AuthSessionRecord]:
        with self._lock:
            col = self._collection("auth_sessions")
            if col is not None:
                doc = col.document(session_id).get()
                return AuthSessionRecord.model_validate(doc.to_dict()) if doc.exists else None
            return self._sessions.get(session_id)

    def list_sessions_for_user(self, uid: str) -> List[AuthSessionRecord]:
        with self._lock:
            col = self._collection("auth_sessions")
            if col is not None:
                docs = col.where("uid", "==", uid).stream()
                items = [AuthSessionRecord.model_validate(d.to_dict()) for d in docs]
            else:
                items = [s for s in self._sessions.values() if s.uid == uid]
        return sorted(items, key=lambda s: s.created_at, reverse=True)

    def clear_memory(self) -> None:
        with self._lock:
            self._profiles.clear()
            self._otps.clear()
            self._sessions.clear()


_auth_store: Optional[AuthStore] = None


def get_auth_store() -> AuthStore:
    """Return singleton AuthStore."""
    global _auth_store
    if _auth_store is None:
        _auth_store = AuthStore()
    return _auth_store
