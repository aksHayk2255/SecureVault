import { StatusBadge } from "./StatusBadge";

export function AgentCard({
  agent,
  isBackendLive = false,
}) {
  const isActive = isBackendLive && agent.phase === "active";

  return (
    <div className="glass-panel flex flex-col justify-between p-4">
      <div>
        <div className="flex items-start justify-between gap-3">
          <h3 className="text-sm font-medium text-slate-100">{agent.name}</h3>
          <StatusBadge
            status={isBackendLive ? (isActive ? "active" : "foundation") : "offline"}
            label={isBackendLive ? (isActive ? "Active" : "Pending") : "Offline"}
          />
        </div>
        <p className="mt-2 text-xs leading-relaxed text-slate-400">{agent.responsibility}</p>
      </div>
    </div>
  );
}
