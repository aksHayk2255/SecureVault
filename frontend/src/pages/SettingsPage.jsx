import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Bell,
  KeyRound,
  Laptop,
  Lock,
  LogOut,
  MailCheck,
  QrCode,
  RefreshCw,
  Smartphone,
  UserCircle,
} from "lucide-react";
import { StatusBadge } from "../components/StatusBadge";
import { useAuth } from "../hooks/useAuth";
import { useToast } from "../hooks/useToast";
import { vaultService } from "../services/vaultService";

export function SettingsPage() {
  const {
    user,
    sessionId,
    setMfaVerified,
    registerBackendSession,
    logout,
    isFirebaseConfigured,
  } = useAuth();
  const { showToast } = useToast();

  const [authStatus, setAuthStatus] = useState(null);
  const [sessions, setSessions] = useState([]);
  const [notifTelemetry, setNotifTelemetry] = useState(null);

  const [otpEmail, setOtpEmail] = useState(user?.email || "");
  const [otpCode, setOtpCode] = useState("");
  const [otpRequested, setOtpRequested] = useState(false);

  const [totpSetup, setTotpSetup] = useState(null);
  const [totpVerifyCode, setTotpVerifyCode] = useState("");

  const [keyStatus, setKeyStatus] = useState(null);
  const [keyFileId, setKeyFileId] = useState("vault_doc_001");
  const [keyAlgorithm, setKeyAlgorithm] = useState("AES-256-GCM");
  const [busy, setBusy] = useState(false);

  const loadSettingsTelemetry = useCallback(async () => {
    try {
      const [keyData, authData, sessionData, notifData] = await Promise.all([
        vaultService.getKeyManagementStatus(),
        vaultService.getAuthStatus(),
        vaultService.listAuthSessions(),
        vaultService.getNotificationTelemetry(),
      ]);
      setKeyStatus(keyData);
      setAuthStatus(authData);
      setSessions(sessionData.sessions || []);
      setNotifTelemetry(notifData);
    } catch {
      setKeyStatus(null);
      setAuthStatus(null);
      setNotifTelemetry(null);
    }
  }, []);

  useEffect(() => {
    loadSettingsTelemetry();
  }, [loadSettingsTelemetry]);

  async function handleStartSession() {
    setBusy(true);
    try {
      const created = await registerBackendSession("basic");
      await loadSettingsTelemetry();
      if (created) {
        showToast({
          title: "Session updated",
          message: `Active session ${created.session_id} created.`,
          variant: "success",
        });
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleSetupTotp() {
    setBusy(true);
    try {
      const data = await vaultService.setupTotp(user?.email || authStatus?.uid);
      setTotpSetup(data);
      showToast({
        title: "QR code generated",
        message: "Scan the QR code in your authenticator app and enter the 6-digit code.",
        variant: "info",
      });
    } catch (err) {
      showToast({
        title: "Setup failed",
        message: err.message || "Fresh authentication may be required.",
        variant: "error",
      });
    } finally {
      setBusy(false);
    }
  }

  async function handleVerifyTotp(event) {
    event.preventDefault();
    setBusy(true);
    try {
      const res = await vaultService.verifyTotp(totpVerifyCode, sessionId);
      setTotpSetup(null);
      setTotpVerifyCode("");
      setMfaVerified(Boolean(res.mfa_verified));
      await loadSettingsTelemetry();
      showToast({
        title: "Authenticator verified",
        message: "Google Authenticator two-factor verification is enabled.",
        variant: "success",
      });
    } catch (err) {
      showToast({
        title: "Verification failed",
        message: err.message || "Invalid 6-digit code.",
        variant: "error",
      });
    } finally {
      setBusy(false);
    }
  }

  async function handleRequestOtp() {
    setBusy(true);
    try {
      const res = await vaultService.requestEmailOtp(otpEmail);
      setOtpRequested(true);
      showToast({
        title: "Code sent",
        message: res.message,
        variant: "info",
      });
    } catch (err) {
      showToast({
        title: "Request failed",
        message: err.message || "Unable to issue verification code.",
        variant: "error",
      });
    } finally {
      setBusy(false);
    }
  }

  async function handleVerifyOtp(event) {
    event.preventDefault();
    setBusy(true);
    try {
      const res = await vaultService.verifyEmailOtp(otpCode, sessionId);
      setOtpCode("");
      setOtpRequested(false);
      setMfaVerified(Boolean(res.mfa_verified));
      await loadSettingsTelemetry();
      showToast({
        title: "Email verified",
        message: res.message,
        variant: "success",
      });
    } catch (err) {
      showToast({
        title: "Verification failed",
        message: err.message || "Invalid OTP code.",
        variant: "error",
      });
    } finally {
      setBusy(false);
    }
  }

  async function handleToggleMfaPolicy(updates) {
    setBusy(true);
    try {
      await vaultService.updateMfaPolicy({ ...updates, session_id: sessionId || undefined });
      await loadSettingsTelemetry();
      showToast({
        title: "Settings saved",
        message: "Authentication preferences updated.",
        variant: "success",
      });
    } catch (err) {
      showToast({
        title: "Update blocked",
        message: err.message || "Re-authentication is required before disabling two-factor security.",
        variant: "error",
      });
    } finally {
      setBusy(false);
    }
  }

  async function handleRevokeSession(targetSessionId) {
    setBusy(true);
    try {
      await vaultService.revokeAuthSession(targetSessionId);
      await loadSettingsTelemetry();
      showToast({
        title: "Session revoked",
        message: `Session ${targetSessionId} has been signed out.`,
        variant: "info",
      });
    } catch (err) {
      showToast({
        title: "Revoke failed",
        message: err.message || "Unable to revoke session.",
        variant: "error",
      });
    } finally {
      setBusy(false);
    }
  }

  async function handleGenerateKeyMetadata() {
    setBusy(true);
    try {
      const created = await vaultService.generateKeyMetadata({
        fileId: keyFileId,
        algorithm: keyAlgorithm,
      });
      await loadSettingsTelemetry();
      showToast({
        title: "Key created",
        message: `${created.key_id} (${created.algorithm} v${created.key_version}) stored securely.`,
        variant: "success",
      });
    } catch (err) {
      showToast({
        title: "Key generation failed",
        message: err.message || "Ensure VAULT_MASTER_KEY is configured on the server.",
        variant: "error",
      });
    } finally {
      setBusy(false);
    }
  }

  async function handleRotateLatestKey() {
    const latestActive = keyStatus?.recent_keys?.find((k) => k.status === "active");
    if (!latestActive) return;

    setBusy(true);
    try {
      const rotated = await vaultService.rotateKeyMetadata(latestActive.key_id);
      await loadSettingsTelemetry();
      showToast({
        title: `Rotated to v${rotated.rotated_key.key_version}`,
        message: `${rotated.previous_key_id} retired; ${rotated.rotated_key.key_id} is active.`,
        variant: "success",
      });
    } catch (err) {
      showToast({
        title: "Key rotation failed",
        message: err.message || "Unable to rotate key.",
        variant: "error",
      });
    } finally {
      setBusy(false);
    }
  }

  const latestActiveKey = keyStatus?.recent_keys?.find((k) => k.status === "active");

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-100">Settings</h1>
          <p className="mt-1 text-sm text-slate-400">
            Account, authentication, encryption keys, and notifications.
          </p>
        </div>

        {sessionId && (
          <button
            type="button"
            onClick={logout}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-rose-300 hover:bg-slate-800"
          >
            <LogOut className="h-3.5 w-3.5" />
            Sign out
          </button>
        )}
      </div>

      {/* 1. Account & Sessions */}
      <section className="glass-panel p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
            <UserCircle className="h-4 w-4 text-slate-400" />
            Account
          </div>
          <button
            type="button"
            disabled={busy}
            onClick={handleStartSession}
            className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-50"
          >
            {sessionId ? "Refresh session" : "Start session"}
          </button>
        </div>

        <div className="grid gap-3 sm:grid-cols-3 text-xs">
          <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3">
            <p className="text-slate-400">User ID</p>
            <p className="mt-1 truncate font-mono text-slate-200">
              {user?.email || authStatus?.uid || "local_vault_operator"}
            </p>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3">
            <p className="text-slate-400">Identity provider</p>
            <p className="mt-1 text-slate-200">
              {isFirebaseConfigured ? "Firebase Auth" : "Local development mode"}
            </p>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3">
            <p className="text-slate-400">Fresh verification</p>
            <p className="mt-1 text-slate-200">
              {authStatus?.fresh_auth_valid ? "Verified" : "Refresh session before MFA changes"}
            </p>
          </div>
        </div>

        <div className="border-t border-slate-800 pt-4">
          <div className="flex items-center justify-between">
            <span className="inline-flex items-center gap-2 text-xs font-medium text-slate-300">
              <Laptop className="h-3.5 w-3.5 text-slate-400" />
              Active sessions ({sessions.length})
            </span>
            <button
              type="button"
              onClick={loadSettingsTelemetry}
              className="text-xs text-cyan-400 hover:underline"
            >
              Refresh
            </button>
          </div>

          {sessions.length === 0 ? (
            <p className="mt-2.5 text-xs text-slate-400">No active sessions recorded.</p>
          ) : (
            <div className="mt-3 divide-y divide-slate-800 rounded-lg border border-slate-800">
              {sessions.map((session) => (
                <div
                  key={session.session_id}
                  className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs"
                >
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium text-slate-100">{session.device_label}</span>
                      {session.session_id === sessionId && <StatusBadge status="ok" label="Current" />}
                      {session.mfa_verified && <StatusBadge status="active" label="2FA verified" />}
                    </div>
                    <p className="mt-0.5 font-mono text-[11px] text-slate-400">
                      Expires {session.expires_at.replace("T", " ").slice(0, 16)} UTC
                    </p>
                  </div>

                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => handleRevokeSession(session.session_id)}
                    className="rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 text-rose-300 hover:bg-slate-800 disabled:opacity-45"
                  >
                    Revoke
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      </section>

      {/* 2. Authentication (2FA Policy, TOTP & Email OTP) */}
      <section className="glass-panel p-5 space-y-5">
        <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
          <Lock className="h-4 w-4 text-slate-400" />
          Authentication
        </div>

        <div className="grid gap-3 md:grid-cols-2 text-xs">
          <div className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-900/70 p-3.5">
            <div>
              <p className="font-medium text-slate-200">Email verification code (OTP)</p>
              <p className="mt-0.5 text-slate-400">Single-use 6-digit email code</p>
            </div>
            <button
              type="button"
              disabled={busy || !authStatus}
              onClick={() =>
                handleToggleMfaPolicy({ email_otp_enabled: !authStatus?.email_otp_enabled })
              }
              className={`rounded-md border px-3 py-1.5 font-medium transition ${
                authStatus?.email_otp_enabled
                  ? "border-cyan-500/40 bg-cyan-500/15 text-cyan-200"
                  : "border-slate-700 bg-slate-900 text-slate-300"
              }`}
            >
              {authStatus?.email_otp_enabled ? "Enabled" : "Disabled"}
            </button>
          </div>

          <div className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-900/70 p-3.5">
            <div>
              <p className="font-medium text-slate-200">Authenticator app (TOTP)</p>
              <p className="mt-0.5 text-slate-400">
                {authStatus?.totp_enrolled ? "Enrolled" : "Enroll below using a QR code"}
              </p>
            </div>
            <button
              type="button"
              disabled={busy || !authStatus?.totp_enrolled}
              onClick={() =>
                handleToggleMfaPolicy({ totp_enabled: !authStatus?.totp_enabled })
              }
              className={`rounded-md border px-3 py-1.5 font-medium transition disabled:opacity-45 ${
                authStatus?.totp_enabled
                  ? "border-cyan-500/40 bg-cyan-500/15 text-cyan-200"
                  : "border-slate-700 bg-slate-900 text-slate-300"
              }`}
            >
              {authStatus?.totp_enabled ? "Enabled" : "Disabled"}
            </button>
          </div>
        </div>

        <div className="grid gap-5 border-t border-slate-800 pt-4 lg:grid-cols-2">
          {/* Authenticator App Enrollment */}
          <div className="space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-2 font-medium text-slate-200">
                <Smartphone className="h-3.5 w-3.5 text-slate-400" />
                Authenticator setup
              </span>
              <StatusBadge
                status={authStatus?.totp_enrolled ? "ok" : "unconfigured"}
                label={authStatus?.totp_enrolled ? "Enrolled" : "Not enrolled"}
              />
            </div>

            {!totpSetup ? (
              <div className="space-y-2.5">
                <p className="text-slate-400">
                  Link Google Authenticator or another TOTP app. Secrets are encrypted on the server.
                </p>
                <button
                  type="button"
                  disabled={busy}
                  onClick={handleSetupTotp}
                  className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-800 px-3.5 py-2 font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-50"
                >
                  <QrCode className="h-4 w-4" />
                  {authStatus?.totp_enrolled ? "Reset authenticator QR" : "Set up authenticator"}
                </button>
              </div>
            ) : (
              <form onSubmit={handleVerifyTotp} className="space-y-3">
                <div className="flex flex-wrap items-center gap-4 rounded-lg border border-slate-800 bg-slate-900/70 p-3">
                  <img
                    src={totpSetup.qr_code_data_uri}
                    alt="Authenticator QR code"
                    className="h-28 w-28 rounded bg-white p-1.5"
                  />
                  <div className="min-w-0 flex-1 space-y-1">
                    <p className="font-medium text-slate-100">Scan QR code</p>
                    <p className="text-slate-400">Key: {totpSetup.secret_preview}</p>
                  </div>
                </div>
                <div className="flex gap-2">
                  <input
                    type="text"
                    inputMode="numeric"
                    maxLength={6}
                    required
                    value={totpVerifyCode}
                    onChange={(e) => setTotpVerifyCode(e.target.value)}
                    placeholder="6-digit code"
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-slate-100 focus:border-cyan-500 focus:outline-none"
                  />
                  <button
                    type="submit"
                    disabled={busy}
                    className="shrink-0 rounded-lg bg-cyan-600 px-4 py-2 font-medium text-white hover:bg-cyan-500 disabled:opacity-50"
                  >
                    Verify
                  </button>
                </div>
              </form>
            )}
          </div>

          {/* Email OTP Verification */}
          <form onSubmit={handleVerifyOtp} className="space-y-3 text-xs">
            <div className="flex items-center gap-2 font-medium text-slate-200">
              <MailCheck className="h-3.5 w-3.5 text-slate-400" />
              Email OTP verification
            </div>

            <div className="flex gap-2">
              <input
                type="email"
                required
                value={otpEmail}
                onChange={(e) => setOtpEmail(e.target.value)}
                placeholder="you@example.com"
                className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
              <button
                type="button"
                disabled={busy}
                onClick={handleRequestOtp}
                className="shrink-0 rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-50"
              >
                Send code
              </button>
            </div>

            <div className="flex gap-2">
              <input
                type="text"
                inputMode="numeric"
                maxLength={6}
                required
                value={otpCode}
                onChange={(e) => setOtpCode(e.target.value)}
                placeholder="6-digit code"
                className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
              <button
                type="submit"
                disabled={busy}
                className="shrink-0 rounded-lg border border-slate-700 bg-slate-800 px-4 py-2 font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-50"
              >
                Verify
              </button>
            </div>

            {otpRequested && (
              <p className="text-[11px] text-cyan-300">
                Verification code issued. Enter the 6-digit code to verify your session.
              </p>
            )}
          </form>
        </div>
      </section>

      {/* 3. Security (Key Metadata & Rotation) */}
      <section className="glass-panel p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
            <KeyRound className="h-4 w-4 text-slate-400" />
            Security &amp; Encryption Keys
          </div>
          <StatusBadge
            status={keyStatus?.master_key_configured ? "ok" : "warning"}
            label={
              keyStatus
                ? keyStatus.master_key_configured
                  ? "Master key configured"
                  : "Master key unset"
                : "Offline"
            }
          />
        </div>

        <div className="grid gap-3 sm:grid-cols-3 text-xs">
          <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3">
            <p className="text-slate-400">Managed keys</p>
            <p className="mt-1 font-medium text-slate-100">
              {keyStatus ? `${keyStatus.active_keys} active · ${keyStatus.rotated_keys} rotated` : "0 active · 0 rotated"}
            </p>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3">
            <p className="text-slate-400">Latest version</p>
            <p className="mt-1 font-mono text-slate-200">
              {keyStatus?.latest_key_version ? `v${keyStatus.latest_key_version}` : "None"}
            </p>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3">
            <p className="text-slate-400">Storage backend</p>
            <p className="mt-1 font-mono text-slate-300">
              {keyStatus?.storage_backend || "Unavailable"}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-end gap-3 border-t border-slate-800 pt-4 text-xs">
          <div>
            <label htmlFor="km-file-id" className="block text-slate-400">
              File identifier
            </label>
            <input
              id="km-file-id"
              type="text"
              value={keyFileId}
              onChange={(e) => setKeyFileId(e.target.value)}
              className="mt-1 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </div>
          <div>
            <label htmlFor="km-alg" className="block text-slate-400">
              Algorithm
            </label>
            <select
              id="km-alg"
              value={keyAlgorithm}
              onChange={(e) => setKeyAlgorithm(e.target.value)}
              className="mt-1 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-slate-200 focus:border-cyan-500 focus:outline-none"
            >
              <option value="AES-256-GCM">AES-256-GCM</option>
              <option value="RSA-OAEP">RSA-OAEP</option>
              <option value="HYBRID AES-RSA">HYBRID AES-RSA</option>
            </select>
          </div>
          <button
            type="button"
            disabled={busy || !keyStatus?.master_key_configured}
            onClick={handleGenerateKeyMetadata}
            className="rounded-lg border border-slate-700 bg-slate-800 px-3.5 py-2 font-medium text-slate-200 hover:bg-slate-700 disabled:cursor-not-allowed disabled:opacity-45"
          >
            Generate key
          </button>
          <button
            type="button"
            disabled={busy || !latestActiveKey}
            onClick={handleRotateLatestKey}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2 font-medium text-slate-200 hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-45"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Rotate active key
          </button>
        </div>

        <p className="text-[11px] text-slate-500">
          Encryption keys are wrapped server-side and never displayed in the browser.
        </p>
      </section>

      {/* 4. Notifications */}
      <section className="glass-panel p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
            <Bell className="h-4 w-4 text-slate-400" />
            Notifications
          </div>
          <Link to="/notifications" className="text-xs font-medium text-cyan-400 hover:underline">
            View notifications →
          </Link>
        </div>

        <div className="grid gap-3 sm:grid-cols-3 text-xs">
          <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3">
            <p className="text-slate-400">In-app alerts</p>
            <p className="mt-1 text-slate-200">
              {notifTelemetry
                ? `${notifTelemetry.unread_notifications} unread (${notifTelemetry.notifications_generated} total)`
                : "Enabled when connected"}
            </p>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3">
            <p className="text-slate-400">Email alerts sent</p>
            <p className="mt-1 text-slate-200">
              {notifTelemetry ? notifTelemetry.emails_sent : 0}
            </p>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-3">
            <p className="text-slate-400">Delivery failures</p>
            <p className="mt-1 text-slate-200">
              {notifTelemetry ? notifTelemetry.failed_deliveries : 0}
            </p>
          </div>
        </div>
      </section>
    </div>
  );
}
