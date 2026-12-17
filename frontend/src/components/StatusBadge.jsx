export function StatusBadge({ status, label }) {
  const styles = {
    healthy: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
    ok: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
    active: "border-cyan-500/30 bg-cyan-500/10 text-cyan-300",
    degraded: "border-amber-500/30 bg-amber-500/10 text-amber-300",
    critical: "border-rose-500/30 bg-rose-500/10 text-rose-300",
    warning: "border-amber-500/30 bg-amber-500/10 text-amber-300",
    info: "border-slate-700 bg-slate-800/80 text-slate-300",
    unconfigured: "border-slate-700 bg-slate-800/80 text-slate-400",
    foundation: "border-slate-700 bg-slate-800/80 text-slate-300",
    offline: "border-rose-500/30 bg-rose-500/10 text-rose-300",
  };

  const badgeClass = styles[status] || styles.unconfigured;

  return (
    <span className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-medium ${badgeClass}`}>
      {label || status}
    </span>
  );
}
