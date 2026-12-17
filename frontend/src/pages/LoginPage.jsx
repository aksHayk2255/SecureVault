import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Eye, EyeOff, KeyRound, Loader2 } from "lucide-react";
import shieldLogo from "../assets/shield-logo.svg";
import { useAuth } from "../hooks/useAuth";
import { useToast } from "../hooks/useToast";
import { vaultService } from "../services/vaultService";

export function LoginPage() {
  const {
    user,
    sessionId,
    setMfaVerified,
    registerBackendSession,
    login,
    loginWithGoogle,
    requestPasswordReset,
    isFirebaseConfigured,
  } = useAuth();
  const { showToast } = useToast();
  const navigate = useNavigate();

  const [authTab, setAuthTab] = useState("password"); // password | email_otp | totp
  const [email, setEmail] = useState(user?.email || "");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [rememberMe, setRememberMe] = useState(true);
  const [showForgotModal, setShowForgotModal] = useState(false);
  const [resetEmail, setResetEmail] = useState("");

  const [otpEmail, setOtpEmail] = useState(user?.email || "");
  const [otpCode, setOtpCode] = useState("");
  const [otpSentInfo, setOtpSentInfo] = useState(null);
  const [totpCode, setTotpCode] = useState("");

  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  async function handleSubmit(event) {
    event.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      await login(email.trim(), password);
      showToast({
        title: "Signed in",
        message: rememberMe ? "Signed in with persistent session." : "Signed in.",
        variant: "success",
      });
      navigate("/");
    } catch (err) {
      const msg = err.message || "Sign-in failed.";
      setError(msg);
      showToast({ title: "Sign-in failed", message: msg, variant: "error" });
    } finally {
      setSubmitting(false);
    }
  }

  async function handleGoogleLogin() {
    setError("");
    setSubmitting(true);
    try {
      await loginWithGoogle();
      showToast({
        title: "Signed in",
        message: "Google sign-in completed.",
        variant: "success",
      });
      navigate("/");
    } catch (err) {
      const msg = err.message || "Google sign-in failed.";
      setError(msg);
      showToast({ title: "Sign-in failed", message: msg, variant: "error" });
    } finally {
      setSubmitting(false);
    }
  }

  async function handlePasswordReset(event) {
    event.preventDefault();
    if (!resetEmail.trim()) return;
    try {
      await requestPasswordReset(resetEmail.trim());
      showToast({
        title: "Reset email sent",
        message: `Password reset instructions sent to ${resetEmail.trim()}.`,
        variant: "success",
      });
      setShowForgotModal(false);
    } catch (err) {
      showToast({
        title: "Reset failed",
        message: err.message || "Unable to send reset email.",
        variant: "error",
      });
    }
  }

  async function handleRequestOtp() {
    setError("");
    setSubmitting(true);
    try {
      if (!sessionId) {
        await registerBackendSession("email_otp");
      }
      const res = await vaultService.requestEmailOtp(otpEmail.trim());
      setOtpSentInfo(res);
      showToast({
        title: "Code issued",
        message: res.message,
        variant: "info",
      });
    } catch (err) {
      const msg = err.message || "Unable to request verification code.";
      setError(msg);
    } finally {
      setSubmitting(false);
    }
  }

  async function handleVerifyOtp(event) {
    event.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      const activeSess = sessionId || (await registerBackendSession("email_otp"))?.session_id;
      const res = await vaultService.verifyEmailOtp(otpCode.trim(), activeSess);
      setMfaVerified(Boolean(res.mfa_verified));
      showToast({
        title: "Verified",
        message: res.message,
        variant: "success",
      });
      navigate("/");
    } catch (err) {
      const msg = err.message || "Invalid verification code.";
      setError(msg);
    } finally {
      setSubmitting(false);
    }
  }

  async function handleVerifyTotp(event) {
    event.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      const activeSess = sessionId || (await registerBackendSession("totp"))?.session_id;
      const res = await vaultService.verifyTotp(totpCode.trim(), activeSess);
      setMfaVerified(Boolean(res.mfa_verified));
      showToast({
        title: "Verified",
        message: res.message,
        variant: "success",
      });
      navigate("/");
    } catch (err) {
      const msg = err.message || "Invalid authenticator code.";
      setError(msg);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-[#0b0f17] px-4 py-10">
      <div className="glass-panel w-full max-w-md p-7">
        <div className="flex items-center gap-2.5">
          <img src={shieldLogo} alt="SecureVault-AI" className="h-7 w-7" />
          <span className="text-base font-semibold tracking-tight text-slate-100">SecureVault-AI</span>
        </div>

        <h1 className="mt-5 text-lg font-semibold text-slate-100">Sign in</h1>
        <p className="mt-1 text-xs text-slate-400">Access your encrypted files and account settings.</p>

        {/* Sign-in Method Tabs */}
        <div className="mt-5 grid grid-cols-3 gap-1 rounded-lg border border-slate-800 bg-slate-900 p-1 text-xs">
          <button
            type="button"
            onClick={() => {
              setAuthTab("password");
              setError("");
            }}
            className={`rounded-md py-1.5 font-medium transition ${
              authTab === "password" ? "bg-slate-800 text-slate-100" : "text-slate-400 hover:text-slate-200"
            }`}
          >
            Password
          </button>
          <button
            type="button"
            onClick={() => {
              setAuthTab("email_otp");
              setError("");
            }}
            className={`rounded-md py-1.5 font-medium transition ${
              authTab === "email_otp" ? "bg-slate-800 text-slate-100" : "text-slate-400 hover:text-slate-200"
            }`}
          >
            Email code
          </button>
          <button
            type="button"
            onClick={() => {
              setAuthTab("totp");
              setError("");
            }}
            className={`rounded-md py-1.5 font-medium transition ${
              authTab === "totp" ? "bg-slate-800 text-slate-100" : "text-slate-400 hover:text-slate-200"
            }`}
          >
            Authenticator
          </button>
        </div>

        {!isFirebaseConfigured && authTab === "password" && (
          <div className="mt-4 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2.5 text-xs text-slate-300">
            Firebase authentication is not configured in <code>frontend/.env</code>. Password sign-in is disabled in
            local preview mode.
          </div>
        )}

        {error && (
          <div className="mt-4 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
            {error}
          </div>
        )}

        {authTab === "password" && (
          <>
            <form onSubmit={handleSubmit} className="mt-5 space-y-4">
              <div>
                <label htmlFor="login-email" className="block text-xs font-medium text-slate-300">
                  Email
                </label>
                <input
                  id="login-email"
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="you@example.com"
                  className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                />
              </div>

              <div>
                <label htmlFor="login-password" className="block text-xs font-medium text-slate-300">
                  Password
                </label>
                <div className="relative mt-1.5">
                  <input
                    id="login-password"
                    type={showPassword ? "text" : "password"}
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Enter your password"
                    className="w-full rounded-lg border border-slate-700 bg-slate-900 py-2 pl-3 pr-10 text-sm text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((prev) => !prev)}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200"
                    aria-label={showPassword ? "Hide password" : "Show password"}
                  >
                    {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>

              <div className="flex items-center justify-between text-xs">
                <label className="inline-flex cursor-pointer items-center gap-2 text-slate-300">
                  <input
                    type="checkbox"
                    checked={rememberMe}
                    onChange={(e) => setRememberMe(e.target.checked)}
                    className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-900 text-cyan-500"
                  />
                  Keep me signed in
                </label>

                {isFirebaseConfigured && (
                  <button
                    type="button"
                    onClick={() => {
                      setResetEmail(email);
                      setShowForgotModal((prev) => !prev);
                    }}
                    className="text-cyan-400 hover:underline"
                  >
                    Forgot password?
                  </button>
                )}
              </div>

              <button
                type="submit"
                disabled={submitting || !isFirebaseConfigured}
                className="flex w-full items-center justify-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 text-sm font-medium text-white transition hover:bg-cyan-500 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {submitting && <Loader2 className="h-4 w-4 animate-spin" />}
                {submitting ? "Signing in..." : "Sign in"}
              </button>
            </form>

            {isFirebaseConfigured && (
              <>
                <div className="my-5 flex items-center gap-3">
                  <div className="h-px flex-1 bg-slate-800" />
                  <span className="text-[11px] uppercase text-slate-500">or</span>
                  <div className="h-px flex-1 bg-slate-800" />
                </div>

                <button
                  type="button"
                  disabled={submitting}
                  onClick={handleGoogleLogin}
                  className="flex w-full items-center justify-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-4 py-2 text-xs font-medium text-slate-200 transition hover:bg-slate-800 disabled:opacity-50"
                >
                  <KeyRound className="h-4 w-4 text-slate-400" />
                  Continue with Google
                </button>
              </>
            )}

            {showForgotModal && isFirebaseConfigured && (
              <form
                onSubmit={handlePasswordReset}
                className="mt-4 rounded-lg border border-slate-800 bg-slate-900 p-4 space-y-3"
              >
                <p className="text-xs font-medium text-slate-200">Reset password</p>
                <input
                  type="email"
                  required
                  value={resetEmail}
                  onChange={(e) => setResetEmail(e.target.value)}
                  placeholder="Enter your email"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                />
                <div className="flex justify-end gap-2">
                  <button
                    type="button"
                    onClick={() => setShowForgotModal(false)}
                    className="rounded-md px-3 py-1.5 text-xs text-slate-400 hover:text-slate-200"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="rounded-md bg-cyan-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-cyan-500"
                  >
                    Send reset link
                  </button>
                </div>
              </form>
            )}
          </>
        )}

        {authTab === "email_otp" && (
          <form onSubmit={handleVerifyOtp} className="mt-5 space-y-4">
            <div>
              <label htmlFor="otp-email" className="block text-xs font-medium text-slate-300">
                Email
              </label>
              <div className="mt-1.5 flex gap-2">
                <input
                  id="otp-email"
                  type="email"
                  required
                  value={otpEmail}
                  onChange={(e) => setOtpEmail(e.target.value)}
                  placeholder="you@example.com"
                  className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                />
                <button
                  type="button"
                  disabled={submitting || !otpEmail.trim()}
                  onClick={handleRequestOtp}
                  className="shrink-0 rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-50"
                >
                  Send code
                </button>
              </div>
            </div>

            {otpSentInfo && (
              <div className="rounded-lg border border-slate-700 bg-slate-900 p-3 text-xs text-slate-300">
                Verification code sent. Valid until {otpSentInfo.expires_at.replace("T", " ").slice(0, 19)} UTC.
              </div>
            )}

            <div>
              <label htmlFor="otp-code" className="block text-xs font-medium text-slate-300">
                6-digit verification code
              </label>
              <input
                id="otp-code"
                type="text"
                inputMode="numeric"
                maxLength={6}
                required
                value={otpCode}
                onChange={(e) => setOtpCode(e.target.value)}
                placeholder="123456"
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-sm tracking-widest text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="flex w-full items-center justify-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 text-sm font-medium text-white transition hover:bg-cyan-500 disabled:opacity-60"
            >
              {submitting && <Loader2 className="h-4 w-4 animate-spin" />}
              {submitting ? "Verifying..." : "Verify code"}
            </button>
          </form>
        )}

        {authTab === "totp" && (
          <form onSubmit={handleVerifyTotp} className="mt-5 space-y-4">
            <div>
              <label htmlFor="totp-login-code" className="block text-xs font-medium text-slate-300">
                Authenticator code
              </label>
              <input
                id="totp-login-code"
                type="text"
                inputMode="numeric"
                maxLength={6}
                required
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                placeholder="6-digit code"
                className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-sm tracking-widest text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
              <p className="mt-1.5 text-[11px] text-slate-400">
                Enter the 6-digit code from your authenticator app.
              </p>
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="flex w-full items-center justify-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 text-sm font-medium text-white transition hover:bg-cyan-500 disabled:opacity-60"
            >
              {submitting && <Loader2 className="h-4 w-4 animate-spin" />}
              {submitting ? "Verifying..." : "Verify code"}
            </button>
          </form>
        )}

        <div className="mt-6 flex items-center justify-between border-t border-slate-800 pt-4 text-xs text-slate-400">
          <Link to="/register" className="font-medium text-cyan-400 hover:underline">
            Create an account
          </Link>
          {!isFirebaseConfigured && (
            <Link to="/" className="hover:text-slate-200">
              Back to dashboard →
            </Link>
          )}
        </div>
      </div>
    </div>
  );
}
