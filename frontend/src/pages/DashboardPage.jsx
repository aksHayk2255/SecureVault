import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  FileLock2,
  HardDrive,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { LoadingSkeleton } from "../components/LoadingSkeleton";
import { StatCard } from "../components/StatCard";
import { StatusBadge } from "../components/StatusBadge";
import { useSystemHealth } from "../hooks/useSystemHealth";
import { vaultService } from "../services/vaultService";

function formatBytes(bytes) {
  if (!bytes) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatEventLabel(eventType) {
  return String(eventType || "")
    .replace(/_/g, " ")
    .replace(/\b\w/g, (char) => char.toUpperCase());
}

export function DashboardPage() {
  const { health, loading, error, refresh } = useSystemHealth();
  const [dashboard, setDashboard] = useState(null);
  const [fetchingDashboard, setFetchingDashboard] = useState(true);

  const loadDashboard = useCallback(async () => {
    setFetchingDashboard(true);
    try {
      const data = await vaultService.getVaultDashboard();
      setDashboard(data);
    } catch {
      setDashboard(null);
    } finally {
      setFetchingDashboard(false);
    }
  }, []);

  useEffect(() => {
    loadDashboard();
  }, [loadDashboard]);

  const backendOnline = Boolean(health && !error);
  const liveAvailable = Boolean(backendOnline && dashboard);

  const storageBytes = liveAvailable ? dashboard.total_encrypted_storage_bytes : 0;
  const quotaBytes = liveAvailable ? dashboard.storage_quota_bytes : 100 * 1024 * 1024;
  const storagePercent = liveAvailable && quotaBytes > 0
    ? Math.min(100, Math.round((storageBytes / quotaBytes) * 100))
    : 0;

  const recentFiles = dashboard?.recent_files || [];
  const recentActivities = dashboard?.recent_activities || [];

  const securityRiskLevel = dashboard?.risk_level || "LOW";
  const highRisk = securityRiskLevel === "HIGH" || securityRiskLevel === "CRITICAL";

  async function handleRefresh() {
    await Promise.all([refresh(), loadDashboard()]);
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-100">Dashboard</h1>
          <p className="mt-1 text-sm text-slate-400">Vault overview.</p>
        </div>

        <button
          type="button"
          onClick={handleRefresh}
          disabled={loading || fetchingDashboard}
          className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 transition hover:bg-slate-800 disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading || fetchingDashboard ? "animate-spin" : ""}`} />
          Refresh
        </button>
      </div>

      {!backendOnline && !loading && (
        <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs text-amber-200">
          Backend server is unreachable. Start the API server to view live vault data.
        </div>
      )}

      {/* Key Metrics */}
      <div className="grid gap-4 sm:grid-cols-3">
        <StatCard
          title="Encrypted files"
          value={liveAvailable ? dashboard.total_encrypted_files : 0}
          subtitle={
            liveAvailable
              ? dashboard.quarantined_files > 0
                ? `${dashboard.active_files} active, ${dashboard.quarantined_files} quarantined`
                : `${dashboard.active_files} active`
              : "Server offline"
          }
          icon={FileLock2}
        />

        <StatCard
          title="Storage used"
          value={liveAvailable ? formatBytes(storageBytes) : "0 B"}
          subtitle={
            liveAvailable
              ? `${storagePercent}% of ${formatBytes(quotaBytes)} quota`
              : "Server offline"
          }
          icon={HardDrive}
          footer={
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
              <div
                className="h-full rounded-full bg-cyan-500 transition-all"
                style={{ width: `${storagePercent}%` }}
              />
            </div>
          }
        />

        <StatCard
          title="Security status"
          value={!backendOnline ? "Offline" : highRisk ? "Attention needed" : "Protected"}
          subtitle={
            liveAvailable
              ? `Risk level: ${securityRiskLevel}${
                  dashboard.unread_notifications > 0
                    ? ` · ${dashboard.unread_notifications} unread alert${
                        dashboard.unread_notifications === 1 ? "" : "s"
                      }`
                    : ""
                }`
              : "Check backend connection"
          }
          icon={highRisk ? ShieldAlert : ShieldCheck}
        />
      </div>

      {/* Recent Files & Recent Security Activity */}
      {loading && fetchingDashboard ? (
        <LoadingSkeleton rows={4} />
      ) : (
        <div className="grid gap-5 lg:grid-cols-2">
          <section className="glass-panel p-5">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-slate-100">Recent files</h2>
              <Link to="/files" className="text-xs font-medium text-cyan-400 hover:underline">
                View all →
              </Link>
            </div>

            {recentFiles.length === 0 ? (
              <p className="mt-4 text-xs text-slate-400">
                No encrypted files stored yet. Upload a file from{" "}
                <Link to="/files" className="text-cyan-400 hover:underline">
                  My Files
                </Link>
                .
              </p>
            ) : (
              <ul className="mt-4 divide-y divide-slate-800">
                {recentFiles.map((file) => (
                  <li key={file.file_id} className="flex items-center justify-between gap-3 py-2.5 text-xs">
                    <div className="min-w-0">
                      <p className="truncate font-medium text-slate-200">{file.original_filename}</p>
                      <p className="mt-0.5 text-[11px] text-slate-400">
                        {formatBytes(file.file_size)} · {file.encryption_timestamp.replace("T", " ").slice(0, 16)} UTC
                      </p>
                    </div>
                    <span className="shrink-0 font-mono text-[11px] text-slate-300">{file.algorithm_used}</span>
                  </li>
                ))}
              </ul>
            )}
          </section>

          <section className="glass-panel p-5">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-slate-100">Recent security activity</h2>
              <Link to="/activity" className="text-xs font-medium text-cyan-400 hover:underline">
                View all →
              </Link>
            </div>

            {recentActivities.length === 0 ? (
              <p className="mt-4 text-xs text-slate-400">No security activity recorded yet.</p>
            ) : (
              <ul className="mt-4 divide-y divide-slate-800">
                {recentActivities.map((event) => (
                  <li key={event.event_id} className="flex items-center justify-between gap-3 py-2.5 text-xs">
                    <div className="min-w-0">
                      <p className="truncate font-medium text-slate-200">
                        {formatEventLabel(event.event_type)}
                      </p>
                      <p className="mt-0.5 text-[11px] text-slate-400">
                        {event.timestamp.replace("T", " ").slice(0, 16)} UTC
                      </p>
                    </div>
                    <StatusBadge
                      status={event.success ? "ok" : "warning"}
                      label={event.success ? "Completed" : "Failed"}
                    />
                  </li>
                ))}
              </ul>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
