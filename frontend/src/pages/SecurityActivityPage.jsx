import { useCallback, useEffect, useState } from "react";
import { Activity, AlertTriangle, ChevronDown, ChevronUp, FileText, LogIn, RefreshCw, ShieldCheck } from "lucide-react";
import { EmptyState } from "../components/EmptyState";
import { LoadingSkeleton } from "../components/LoadingSkeleton";
import { StatusBadge } from "../components/StatusBadge";
import { useSystemHealth } from "../hooks/useSystemHealth";
import { useToast } from "../hooks/useToast";
import { AGENT_FALLBACK_DESCRIPTORS } from "../services/mockDemoData";
import { vaultService } from "../services/vaultService";

const CATEGORY_TABS = [
  { id: "all", label: "All", icon: Activity },
  { id: "login", label: "Sign-ins", icon: LogIn },
  { id: "file_access", label: "File activity", icon: FileText },
  { id: "suspicious", label: "Alerts", icon: AlertTriangle },
];

const LOGIN_EVENT_TYPES = new Set(["login_attempt", "otp_verify", "totp_verify"]);
const FILE_EVENT_TYPES = new Set(["file_access", "file_download", "file_encrypt", "file_decrypt", "quarantine", "restore"]);

function mapSeverityToBadgeStatus(severity) {
  switch (String(severity || "").toUpperCase()) {
    case "CRITICAL":
      return "critical";
    case "HIGH":
    case "MEDIUM":
      return "warning";
    case "LOW":
      return "ok";
    default:
      return "info";
  }
}

function formatEventTitle(eventType, success) {
  const label = String(eventType || "")
    .replace(/_/g, " ")
    .replace(/\b\w/g, (c) => c.toUpperCase());
  return success ? label : `${label} (failed)`;
}

export function SecurityActivityPage() {
  const { showToast } = useToast();
  const { agents, health } = useSystemHealth();
  const [activeCategory, setActiveCategory] = useState("all");
  const [loading, setLoading] = useState(true);
  const [analyzing, setAnalyzing] = useState(false);
  const [backendLive, setBackendLive] = useState(false);
  const [activities, setActivities] = useState([]);
  const [anomalies, setAnomalies] = useState([]);
  const [riskSummary, setRiskSummary] = useState(null);
  const [showProtectionModules, setShowProtectionModules] = useState(false);

  const loadSecurityTelemetry = useCallback(async () => {
    setLoading(true);
    try {
      const [actRes, anomRes, riskRes] = await Promise.all([
        vaultService.getSecurityActivity(),
        vaultService.getSecurityAnomalies(),
        vaultService.getRiskSummary(),
      ]);
      setActivities(actRes.events || []);
      setAnomalies(anomRes.anomalies || []);
      setRiskSummary(riskRes);
      setBackendLive(true);
    } catch {
      setBackendLive(false);
      setActivities([]);
      setAnomalies([]);
      setRiskSummary(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadSecurityTelemetry();
  }, [loadSecurityTelemetry]);

  async function handleRunSecurityScan() {
    setAnalyzing(true);
    try {
      const res = await vaultService.analyzeSecurityActivity({});
      await loadSecurityTelemetry();
      showToast({
        title: "Security check complete",
        message: `Reviewed ${res.events_analyzed} event(s); ${res.anomalies_detected} alert(s) found.`,
        variant: res.anomalies_detected > 0 ? "warning" : "success",
      });
    } catch (err) {
      showToast({
        title: "Scan failed",
        message: err.message || "Unable to complete security check.",
        variant: "error",
      });
    } finally {
      setAnalyzing(false);
    }
  }

  const normalizedEvents = activities.map((evt) => ({
    id: evt.event_id,
    category: LOGIN_EVENT_TYPES.has(evt.event_type)
      ? "login"
      : FILE_EVENT_TYPES.has(evt.event_type)
        ? "file_access"
        : "suspicious",
    title: formatEventTitle(evt.event_type, evt.success),
    detail: evt.detail || "Recorded event",
    ip: evt.ip_address,
    fileId: evt.file_id,
    severity: evt.success ? "LOW" : "MEDIUM",
    timestamp: evt.timestamp.replace("T", " ").slice(0, 19) + " UTC",
  }));

  const filteredEvents =
    activeCategory === "all"
      ? normalizedEvents
      : activeCategory === "suspicious"
        ? normalizedEvents.filter((item) => item.category === "suspicious" || item.severity !== "LOW")
        : normalizedEvents.filter((item) => item.category === activeCategory);

  const protectionModules = agents.length ? agents : AGENT_FALLBACK_DESCRIPTORS;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-100">Security Activity</h1>
          <p className="mt-1 text-sm text-slate-400">Security overview.</p>
        </div>

        <button
          type="button"
          disabled={analyzing}
          onClick={handleRunSecurityScan}
          className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 transition hover:bg-slate-800 disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${analyzing ? "animate-spin" : ""}`} />
          {analyzing ? "Checking..." : "Run security check"}
        </button>
      </div>

      {!backendLive && !loading && (
        <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs text-amber-200">
          Backend server is unreachable. Security logs will appear once the server is running.
        </div>
      )}

      {/* Compact Risk Summary */}
      <section className="glass-panel grid gap-4 p-4 sm:grid-cols-3 text-xs">
        <div>
          <p className="text-slate-400">Risk level</p>
          <div className="mt-1.5 flex items-center gap-2">
            <StatusBadge
              status={mapSeverityToBadgeStatus(riskSummary?.current_risk_level || "LOW")}
              label={riskSummary?.current_risk_level || "LOW"}
            />
            <span className="font-mono text-slate-300">{riskSummary?.current_risk_score ?? 0} / 100</span>
          </div>
        </div>
        <div>
          <p className="text-slate-400">Detected alerts</p>
          <p className="mt-1.5 text-lg font-semibold text-slate-100">{riskSummary?.total_anomalies ?? 0}</p>
        </div>
        <div>
          <p className="text-slate-400">Events reviewed</p>
          <p className="mt-1.5 text-lg font-semibold text-slate-100">{riskSummary?.events_analyzed ?? 0}</p>
        </div>
      </section>

      {/* Flagged Anomalies */}
      {anomalies.length > 0 && (
        <section className="glass-panel p-5 space-y-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
            <AlertTriangle className="h-4 w-4 text-amber-400" />
            Flagged activity
          </div>
          <div className="divide-y divide-slate-800">
            {anomalies.map((anom) => (
              <div key={anom.anomaly_id} className="py-3 text-xs first:pt-0 last:pb-0">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <StatusBadge status={mapSeverityToBadgeStatus(anom.severity)} label={anom.severity} />
                    <span className="font-medium text-slate-100">{anom.detection_reason}</span>
                  </div>
                  <span className="text-[11px] text-slate-500">
                    {anom.timestamp.replace("T", " ").slice(0, 19)} UTC
                  </span>
                </div>
                <p className="mt-1.5 text-slate-400">
                  Response: {anom.automatic_action.replace(/_/g, " ")}
                  {anom.quarantine_applied ? " · File quarantined" : ""}
                  {anom.fresh_auth_required ? " · Re-authentication required" : ""}
                </p>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Event Filters */}
      <div className="flex flex-wrap gap-2">
        {CATEGORY_TABS.map((tab) => {
          const IconComponent = tab.icon;
          const active = activeCategory === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveCategory(tab.id)}
              className={`inline-flex items-center gap-2 rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
                active
                  ? "border-slate-600 bg-slate-800 text-slate-100"
                  : "border-slate-800 bg-slate-900/50 text-slate-400 hover:border-slate-700 hover:text-slate-200"
              }`}
            >
              <IconComponent className="h-3.5 w-3.5" />
              {tab.label}
            </button>
          );
        })}
      </div>

      {/* Security Event List */}
      {loading ? (
        <LoadingSkeleton rows={4} />
      ) : filteredEvents.length === 0 ? (
        <EmptyState
          icon={ShieldCheck}
          title="No security events yet"
          description="Sign-ins, file encryptions, downloads, and security actions will appear here."
        />
      ) : (
        <div className="glass-panel divide-y divide-slate-800">
          {filteredEvents.map((event) => (
            <div
              key={event.id}
              className="flex flex-col justify-between gap-2 px-5 py-3.5 text-xs sm:flex-row sm:items-center"
            >
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <StatusBadge status={mapSeverityToBadgeStatus(event.severity)} label={event.severity} />
                  <span className="font-medium text-slate-100">{event.title}</span>
                </div>
                <p className="text-slate-400">{event.detail}</p>
                {(event.ip || event.fileId) && (
                  <p className="font-mono text-[11px] text-slate-500">
                    {event.ip ? `IP: ${event.ip}` : ""}
                    {event.ip && event.fileId ? " · " : ""}
                    {event.fileId ? `File: ${event.fileId}` : ""}
                  </p>
                )}
              </div>
              <span className="shrink-0 font-mono text-[11px] text-slate-400">{event.timestamp}</span>
            </div>
          ))}
        </div>
      )}

      {/* Collapsible File Protection Status (7 modules) */}
      <section className="glass-panel">
        <button
          type="button"
          onClick={() => setShowProtectionModules((prev) => !prev)}
          className="flex w-full items-center justify-between px-5 py-3.5 text-left text-xs font-medium text-slate-200 hover:bg-slate-800/40"
        >
          <span>File protection status ({protectionModules.length} security modules)</span>
          {showProtectionModules ? <ChevronUp className="h-4 w-4 text-slate-400" /> : <ChevronDown className="h-4 w-4 text-slate-400" />}
        </button>

        {showProtectionModules && (
          <div className="divide-y divide-slate-800 border-t border-slate-800">
            {protectionModules.map((mod) => {
              const online = Boolean(health && mod.phase === "active");
              return (
                <div key={mod.agent_id} className="flex flex-wrap items-center justify-between gap-3 px-5 py-3 text-xs">
                  <div>
                    <p className="font-medium text-slate-200">{mod.name}</p>
                    <p className="mt-0.5 text-slate-400">{mod.responsibility}</p>
                  </div>
                  <StatusBadge status={online ? "active" : "offline"} label={online ? "Active" : "Offline"} />
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
