import { RefreshCw } from "lucide-react";
import { AgentCard } from "../components/AgentCard";
import { LoadingSkeleton } from "../components/LoadingSkeleton";
import { useSystemHealth } from "../hooks/useSystemHealth";
import { AGENT_FALLBACK_DESCRIPTORS } from "../services/mockDemoData";

export function AgentMonitoringPage() {
  const { agents, health, loading, error, refresh } = useSystemHealth();

  const backendOnline = Boolean(health && !error && agents.length > 0);
  const displayedAgents = backendOnline ? agents : AGENT_FALLBACK_DESCRIPTORS;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-100">File protection status</h1>
          <p className="mt-1 text-sm text-slate-400">Status and responsibility of each security module.</p>
        </div>

        <button
          type="button"
          onClick={refresh}
          disabled={loading}
          className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 transition hover:bg-slate-800 disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          Refresh
        </button>
      </div>

      {error && (
        <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs text-amber-200">
          Unable to connect to the backend server ({error}).
        </div>
      )}

      {loading ? (
        <LoadingSkeleton rows={4} />
      ) : (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {displayedAgents.map((agent) => (
            <AgentCard
              key={agent.agent_id}
              agent={agent}
              isBackendLive={backendOnline}
            />
          ))}
        </div>
      )}
    </div>
  );
}
