import { AlertTriangle, CheckCircle2, Info, X, XCircle } from "lucide-react";

const variantStyles = {
  info: {
    container: "border-cyan-500/40 bg-slate-900/95 text-cyan-100",
    icon: Info,
    iconColor: "text-cyan-400",
  },
  success: {
    container: "border-blue-500/40 bg-slate-900/95 text-blue-100",
    icon: CheckCircle2,
    iconColor: "text-blue-400",
  },
  warning: {
    container: "border-amber-500/40 bg-slate-900/95 text-amber-100",
    icon: AlertTriangle,
    iconColor: "text-amber-400",
  },
  error: {
    container: "border-rose-500/40 bg-slate-900/95 text-rose-100",
    icon: XCircle,
    iconColor: "text-rose-400",
  },
};

export function ToastContainer({ toasts, onDismiss }) {
  if (!toasts.length) return null;

  return (
    <div
      aria-live="polite"
      className="fixed bottom-4 right-4 z-50 flex w-full max-w-sm flex-col gap-2.5 px-4 sm:px-0"
    >
      {toasts.map((toast) => {
        const style = variantStyles[toast.variant] || variantStyles.info;
        const Icon = style.icon;
        return (
          <div
            key={toast.id}
            role="status"
            className={`animate-fade-in flex items-start gap-3 rounded-xl border p-3.5 shadow-2xl backdrop-blur-xl ${style.container}`}
          >
            <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${style.iconColor}`} />
            <div className="min-w-0 flex-1">
              {toast.title && <p className="text-xs font-semibold tracking-wide">{toast.title}</p>}
              {toast.message && <p className="mt-0.5 text-xs text-slate-300">{toast.message}</p>}
            </div>
            <button
              type="button"
              onClick={() => onDismiss(toast.id)}
              className="rounded p-0.5 text-slate-400 transition hover:bg-slate-800 hover:text-slate-100"
              aria-label="Dismiss notification"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        );
      })}
    </div>
  );
}
