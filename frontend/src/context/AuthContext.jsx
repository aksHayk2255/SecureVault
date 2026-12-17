import { useCallback, useEffect, useMemo, useState } from "react";
import {
  GoogleAuthProvider,
  createUserWithEmailAndPassword,
  onAuthStateChanged,
  sendPasswordResetEmail,
  signInWithEmailAndPassword,
  signInWithPopup,
  signOut,
  updateProfile,
} from "firebase/auth";
import { firebaseAuth, isFirebaseConfigured } from "../services/firebase";
import { vaultService } from "../services/vaultService";
import { AuthContext } from "./authContextInstance";

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(isFirebaseConfigured);
  const [sessionId, setSessionId] = useState(() => window.sessionStorage.getItem("sv_session_id") || "");
  const [mfaVerified, setMfaVerified] = useState(false);

  const registerBackendSession = useCallback(async (authMethod = "basic") => {
    try {
      const created = await vaultService.createAuthSession({
        deviceLabel: navigator.userAgent.includes("Mobile") ? "Mobile Web Client" : "Desktop Web Client",
        authMethod,
      });
      window.sessionStorage.setItem("sv_session_id", created.session_id);
      setSessionId(created.session_id);
      setMfaVerified(Boolean(created.mfa_verified));
      return created;
    } catch {
      return null;
    }
  }, []);

  useEffect(() => {
    if (!isFirebaseConfigured || !firebaseAuth) {
      setLoading(false);
      return undefined;
    }

    const unsubscribe = onAuthStateChanged(firebaseAuth, (nextUser) => {
      setUser(nextUser);
      setLoading(false);
    });

    return () => unsubscribe();
  }, []);

  useEffect(() => {
    function handleSessionExpired() {
      setSessionId("");
      setMfaVerified(false);
    }
    window.addEventListener("sv:session-expired", handleSessionExpired);
    return () => window.removeEventListener("sv:session-expired", handleSessionExpired);
  }, []);

  const value = useMemo(
    () => ({
      user,
      loading,
      sessionId,
      mfaVerified,
      setMfaVerified,
      isFirebaseConfigured,
      registerBackendSession,
      async login(email, password) {
        if (!firebaseAuth) {
          throw new Error("Firebase is not configured. Populate frontend/.env to enable authentication.");
        }
        const cred = await signInWithEmailAndPassword(firebaseAuth, email, password);
        await registerBackendSession("basic");
        return cred;
      },
      async loginWithGoogle() {
        if (!firebaseAuth) {
          throw new Error("Google Sign-In requires Firebase configuration in frontend/.env.");
        }
        const provider = new GoogleAuthProvider();
        const cred = await signInWithPopup(firebaseAuth, provider);
        await registerBackendSession("basic");
        return cred;
      },
      async requestPasswordReset(email) {
        if (!firebaseAuth) {
          throw new Error("Password reset requires Firebase configuration in frontend/.env.");
        }
        return sendPasswordResetEmail(firebaseAuth, email);
      },
      async register(displayName, email, password) {
        if (!firebaseAuth) {
          throw new Error("Firebase is not configured. Populate frontend/.env to enable registration.");
        }
        const credential = await createUserWithEmailAndPassword(firebaseAuth, email, password);
        if (displayName) {
          await updateProfile(credential.user, { displayName });
        }
        await registerBackendSession("basic");
        return credential;
      },
      async logout() {
        try {
          if (sessionId) {
            await vaultService.logoutBackendSession();
          }
        } catch {
          // Ignore backend session error during local logout
        }
        window.sessionStorage.removeItem("sv_session_id");
        setSessionId("");
        setMfaVerified(false);
        if (firebaseAuth) {
          await signOut(firebaseAuth);
        }
      },
    }),
    [user, loading, sessionId, mfaVerified, registerBackendSession]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
