import { useState } from "react";
import { NavLink, Outlet } from "react-router-dom";
import {
  Activity,
  Bell,
  FolderLock,
  LayoutDashboard,
  LogIn,
  LogOut,
  Menu,
  Settings,
  UserPlus,
  X,
} from "lucide-react";
import shieldLogo from "../assets/shield-logo.svg";
import { NotificationBell } from "./NotificationBell";
import { useAuth } from "../hooks/useAuth";
import { useSystemHealth } from "../hooks/useSystemHealth";

const navItems = [
  { to: "/", label: "Dashboard", icon: LayoutDashboard, end: true },
  { to: "/files", label: "My Files", icon: FolderLock },
  { to: "/activity", label: "Security Activity", icon: Activity },
  { to: "/notifications", label: "Notifications", icon: Bell },
  { to: "/settings", label: "Settings", icon: Settings },
];

export function AppLayout() {
  const { user, logout } = useAuth();
  const { health, error: healthError } = useSystemHealth();
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const backendOnline = Boolean(health && !healthError);

  const renderNavLinks = (onNavigate) =>
    navItems.map((item) => {
      const IconComponent = item.icon;
      return (
        <NavLink
          key={item.to}
          to={item.to}
          end={item.end}
          onClick={onNavigate}
          className={({ isActive }) =>
            `flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
              isActive
                ? "bg-slate-800 text-slate-100"
                : "text-slate-400 hover:bg-slate-800/50 hover:text-slate-200"
            }`
          }
        >
          <IconComponent className="h-4 w-4 shrink-0" />
          {item.label}
        </NavLink>
      );
    });

  const renderAccountFooter = (onNavigate) =>
    user ? (
      <button
        type="button"
        onClick={() => {
          onNavigate?.();
          logout();
        }}
        className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-sm text-slate-300 transition-colors hover:bg-slate-800/70"
      >
        <LogOut className="h-4 w-4 text-slate-400" />
        Sign out
      </button>
    ) : (
      <>
        <NavLink
          to="/login"
          onClick={onNavigate}
          className="flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm text-slate-300 transition-colors hover:bg-slate-800/70"
        >
          <LogIn className="h-4 w-4 text-slate-400" />
          Sign in
        </NavLink>
        <NavLink
          to="/register"
          onClick={onNavigate}
          className="flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm text-slate-300 transition-colors hover:bg-slate-800/70"
        >
          <UserPlus className="h-4 w-4 text-slate-400" />
          Create account
        </NavLink>
      </>
    );

  return (
    <div className="flex min-h-screen bg-[#0b0f17] text-slate-100">
      {/* Desktop Sidebar */}
      <aside className="hidden w-60 shrink-0 flex-col border-r border-slate-800 bg-[#0e1420] md:flex">
        <div className="flex items-center gap-2.5 border-b border-slate-800 px-4 py-4">
          <img src={shieldLogo} alt="SecureVault-AI" className="h-7 w-7" />
          <span className="text-sm font-semibold tracking-tight text-slate-100">SecureVault-AI</span>
        </div>

        <nav className="flex-1 space-y-1 px-3 py-4">{renderNavLinks()}</nav>

        <div className="space-y-1 border-t border-slate-800 p-3">{renderAccountFooter()}</div>
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 flex md:hidden">
          <div
            className="fixed inset-0 bg-black/60"
            onClick={() => setMobileMenuOpen(false)}
          />
          <aside className="relative z-10 flex w-64 flex-col border-r border-slate-800 bg-[#0e1420] p-3">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2.5">
                <img src={shieldLogo} alt="SecureVault-AI" className="h-7 w-7" />
                <span className="text-sm font-semibold text-slate-100">SecureVault-AI</span>
              </div>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
                aria-label="Close navigation menu"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <nav className="mt-3 flex-1 space-y-1">
              {renderNavLinks(() => setMobileMenuOpen(false))}
            </nav>
            <div className="space-y-1 border-t border-slate-800 pt-3">
              {renderAccountFooter(() => setMobileMenuOpen(false))}
            </div>
          </aside>
        </div>
      )}

      {/* Main Content Shell */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex items-center justify-between gap-3 border-b border-slate-800 bg-[#0e1420]/95 px-4 py-3 backdrop-blur-sm sm:px-6">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="rounded-lg border border-slate-700 bg-slate-900 p-2 text-slate-300 hover:border-slate-600 md:hidden"
              aria-label="Open navigation menu"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="flex items-center gap-2 text-xs text-slate-400">
              <span
                className={`h-2 w-2 rounded-full ${backendOnline ? "bg-emerald-400" : "bg-rose-400"}`}
              />
              <span>{backendOnline ? "System online" : "Server offline"}</span>
            </div>
          </div>

          <div className="flex items-center gap-3 text-xs">
            {user && (
              <span className="hidden rounded-md border border-slate-800 bg-slate-900 px-2.5 py-1 text-slate-300 sm:inline">
                {user.displayName || user.email}
              </span>
            )}
            <NotificationBell />
          </div>
        </header>

        <main className="mx-auto w-full max-w-6xl flex-1 p-4 sm:p-6">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
