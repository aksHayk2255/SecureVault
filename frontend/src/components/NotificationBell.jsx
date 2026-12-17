import { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { Bell, Check, CheckCheck, Trash2 } from "lucide-react";
import { StatusBadge } from "./StatusBadge";
import { useToast } from "../hooks/useToast";
import { vaultService } from "../services/vaultService";

function mapNotificationSeverity(severity) {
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

export function NotificationBell() {
  const { showToast } = useToast();
  const [open, setOpen] = useState(false);
  const [notifications, setNotifications] = useState([]);
  const [unreadCount, setUnreadCount] = useState(0);
  const seenIdsRef = useRef(new Set());
  const initializedRef = useRef(false);
  const containerRef = useRef(null);

  const fetchNotifications = useCallback(async () => {
    try {
      const data = await vaultService.listNotifications();
      const items = data.notifications || [];
      setNotifications(items);
      setUnreadCount(data.unread_count || 0);

      if (!initializedRef.current) {
        items.forEach((n) => seenIdsRef.current.add(n.notification_id));
        initializedRef.current = true;
      } else {
        for (const item of items) {
          if (!seenIdsRef.current.has(item.notification_id)) {
            seenIdsRef.current.add(item.notification_id);
            if (!item.read) {
              showToast({
                title: item.title,
                message: item.message,
                variant:
                  item.severity === "CRITICAL"
                    ? "error"
                    : item.severity === "HIGH" || item.severity === "MEDIUM"
                      ? "warning"
                      : "info",
              });
            }
          }
        }
      }
    } catch {
      // Silent when backend is offline
    }
  }, [showToast]);

  useEffect(() => {
    fetchNotifications();
    const timer = window.setInterval(fetchNotifications, 15000);
    return () => window.clearInterval(timer);
  }, [fetchNotifications]);

  useEffect(() => {
    function handleOutsideClick(event) {
      if (containerRef.current && !containerRef.current.contains(event.target)) {
        setOpen(false);
      }
    }
    document.addEventListener("mousedown", handleOutsideClick);
    return () => document.removeEventListener("mousedown", handleOutsideClick);
  }, []);

  async function handleMarkRead(notificationId) {
    try {
      await vaultService.markNotificationRead(notificationId);
      await fetchNotifications();
    } catch (err) {
      showToast({
        title: "Notification Update Failed",
        message: err.message || "Unable to mark notification as read.",
        variant: "error",
      });
    }
  }

  async function handleMarkAllRead() {
    try {
      await vaultService.markAllNotificationsRead();
      await fetchNotifications();
      showToast({
        title: "Notifications Cleared",
        message: "All unread notifications marked as read.",
        variant: "info",
      });
    } catch (err) {
      showToast({
        title: "Update Failed",
        message: err.message || "Unable to mark notifications as read.",
        variant: "error",
      });
    }
  }

  async function handleDelete(notificationId) {
    try {
      await vaultService.deleteNotification(notificationId);
      await fetchNotifications();
    } catch (err) {
      showToast({
        title: "Delete Failed",
        message: err.message || "Unable to delete notification.",
        variant: "error",
      });
    }
  }

  return (
    <div ref={containerRef} className="relative">
      <button
        type="button"
        onClick={() => {
          const next = !open;
          setOpen(next);
          if (next) fetchNotifications();
        }}
        className="relative rounded-lg border border-slate-700 bg-slate-900 p-2 text-slate-300 transition-colors hover:border-slate-600 hover:text-slate-100"
        aria-label="Toggle security notifications"
      >
        <Bell className="h-4 w-4" />
        {unreadCount > 0 && (
          <span className="absolute -right-1.5 -top-1.5 flex h-4 min-w-[16px] items-center justify-center rounded-full bg-cyan-600 px-1 text-[10px] font-semibold text-white">
            {unreadCount > 99 ? "99+" : unreadCount}
          </span>
        )}
      </button>

      {open && (
        <div className="glass-panel absolute right-0 z-50 mt-2 w-80 p-4 shadow-xl sm:w-96">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <div>
              <p className="text-xs font-semibold text-slate-100">Notifications</p>
              <p className="text-[11px] text-slate-400">{unreadCount} unread</p>
            </div>
            {unreadCount > 0 && (
              <button
                type="button"
                onClick={handleMarkAllRead}
                className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-[11px] font-medium text-slate-200 hover:bg-slate-700"
              >
                <CheckCheck className="h-3 w-3" />
                Mark all read
              </button>
            )}
          </div>

          <div className="mt-3 max-h-80 space-y-2 overflow-y-auto pr-1">
            {notifications.length === 0 ? (
              <p className="py-6 text-center text-xs text-slate-400">
                No notifications yet.
              </p>
            ) : (
              notifications.slice(0, 10).map((item) => (
                <div
                  key={item.notification_id}
                  className={`rounded-lg border p-3 text-xs ${
                    item.read
                      ? "border-slate-800 bg-slate-900/40 opacity-75"
                      : "border-slate-700 bg-slate-900"
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <StatusBadge status={mapNotificationSeverity(item.severity)} label={item.severity} />
                      <span className="font-medium text-slate-100">{item.title}</span>
                    </div>
                    <div className="flex shrink-0 items-center gap-1">
                      {!item.read && (
                        <button
                          type="button"
                          onClick={() => handleMarkRead(item.notification_id)}
                          className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
                          title="Mark as read"
                          aria-label="Mark as read"
                        >
                          <Check className="h-3.5 w-3.5" />
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => handleDelete(item.notification_id)}
                        className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-rose-300"
                        title="Delete notification"
                        aria-label="Delete notification"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>
                  <p className="mt-1.5 text-[11px] leading-relaxed text-slate-300">{item.message}</p>
                  <p className="mt-1.5 text-[10px] text-slate-500">
                    {item.timestamp.replace("T", " ").slice(0, 19)} UTC
                  </p>
                </div>
              ))
            )}
          </div>

          <div className="mt-3 border-t border-slate-800 pt-2.5 text-right">
            <Link
              to="/notifications"
              onClick={() => setOpen(false)}
              className="text-xs font-medium text-cyan-400 hover:underline"
            >
              View all notifications →
            </Link>
          </div>
        </div>
      )}
    </div>
  );
}
