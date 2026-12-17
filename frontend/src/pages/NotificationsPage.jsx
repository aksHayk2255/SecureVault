import { useCallback, useEffect, useState } from "react";
import { Bell, Check, CheckCheck, RefreshCw, Trash2 } from "lucide-react";
import { EmptyState } from "../components/EmptyState";
import { LoadingSkeleton } from "../components/LoadingSkeleton";
import { StatusBadge } from "../components/StatusBadge";
import { useToast } from "../hooks/useToast";
import { vaultService } from "../services/vaultService";

function mapSeverity(severity) {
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

export function NotificationsPage() {
  const { showToast } = useToast();
  const [loading, setLoading] = useState(true);
  const [notifications, setNotifications] = useState([]);
  const [unreadCount, setUnreadCount] = useState(0);
  const [offline, setOffline] = useState(false);

  const loadNotifications = useCallback(async () => {
    setLoading(true);
    try {
      const data = await vaultService.listNotifications();
      setNotifications(data.notifications || []);
      setUnreadCount(data.unread_count || 0);
      setOffline(false);
    } catch {
      setOffline(true);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadNotifications();
  }, [loadNotifications]);

  async function handleMarkRead(notificationId) {
    try {
      await vaultService.markNotificationRead(notificationId);
      await loadNotifications();
    } catch (err) {
      showToast({
        title: "Update failed",
        message: err.message || "Unable to mark notification as read.",
        variant: "error",
      });
    }
  }

  async function handleMarkAllRead() {
    try {
      await vaultService.markAllNotificationsRead();
      await loadNotifications();
      showToast({
        title: "Updated",
        message: "All notifications marked as read.",
        variant: "info",
      });
    } catch (err) {
      showToast({
        title: "Update failed",
        message: err.message || "Unable to mark all notifications as read.",
        variant: "error",
      });
    }
  }

  async function handleDelete(notificationId) {
    try {
      await vaultService.deleteNotification(notificationId);
      await loadNotifications();
    } catch (err) {
      showToast({
        title: "Delete failed",
        message: err.message || "Unable to delete notification.",
        variant: "error",
      });
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-100">Notifications</h1>
          <p className="mt-1 text-sm text-slate-400">
            Security alerts and account notices ({unreadCount} unread).
          </p>
        </div>

        <div className="flex items-center gap-2">
          {unreadCount > 0 && (
            <button
              type="button"
              onClick={handleMarkAllRead}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/80 px-3 py-2 text-xs font-medium text-slate-200 transition hover:bg-slate-800"
            >
              <CheckCheck className="h-3.5 w-3.5" />
              Mark all read
            </button>
          )}
          <button
            type="button"
            onClick={loadNotifications}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 transition hover:bg-slate-800 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
        </div>
      </div>

      {offline && (
        <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs text-amber-200">
          Unable to connect to the server. Notifications will appear once the backend is available.
        </div>
      )}

      {loading ? (
        <LoadingSkeleton rows={4} />
      ) : notifications.length === 0 ? (
        <EmptyState
          icon={Bell}
          title="No notifications"
          description="You have no security alerts or account notifications at this time."
        />
      ) : (
        <div className="glass-panel divide-y divide-slate-800">
          {notifications.map((item) => (
            <div
              key={item.notification_id}
              className={`flex flex-wrap items-start justify-between gap-4 px-5 py-4 text-sm ${
                item.read ? "opacity-75" : "bg-slate-900/60"
              }`}
            >
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  {!item.read && (
                    <span className="h-2 w-2 rounded-full bg-cyan-400" aria-label="Unread" />
                  )}
                  <span className="font-medium text-slate-100">{item.title}</span>
                  <StatusBadge status={mapSeverity(item.severity)} label={item.severity} />
                  <span className="text-[11px] text-slate-500">
                    {item.read ? "Read" : "Unread"}
                  </span>
                </div>
                <p className="text-xs leading-relaxed text-slate-300">{item.message}</p>
                <p className="text-[11px] text-slate-500">
                  {item.timestamp.replace("T", " ").slice(0, 19)} UTC
                </p>
              </div>

              <div className="flex shrink-0 items-center gap-1.5">
                {!item.read && (
                  <button
                    type="button"
                    onClick={() => handleMarkRead(item.notification_id)}
                    className="rounded-lg border border-slate-700 bg-slate-900 p-1.5 text-slate-300 transition hover:border-slate-600 hover:text-slate-100"
                    title="Mark as read"
                    aria-label={`Mark ${item.title} as read`}
                  >
                    <Check className="h-3.5 w-3.5" />
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => handleDelete(item.notification_id)}
                  className="rounded-lg border border-slate-700 bg-slate-900 p-1.5 text-slate-400 transition hover:border-rose-500/40 hover:text-rose-300"
                  title="Delete"
                  aria-label={`Delete ${item.title}`}
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
