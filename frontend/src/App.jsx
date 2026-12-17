import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AppLayout } from "./components/AppLayout";
import { AuthProvider } from "./context/AuthContext";
import { ToastProvider } from "./context/ToastContext";
import { useAuth } from "./hooks/useAuth";
import { AgentMonitoringPage } from "./pages/AgentMonitoringPage";
import { DashboardPage } from "./pages/DashboardPage";
import { FileManagementPage } from "./pages/FileManagementPage";
import { LoginPage } from "./pages/LoginPage";
import { NotificationsPage } from "./pages/NotificationsPage";
import { RegisterPage } from "./pages/RegisterPage";
import { SecurityActivityPage } from "./pages/SecurityActivityPage";
import { SettingsPage } from "./pages/SettingsPage";

function ProtectedRoute({ children }) {
  const { user, loading, isFirebaseConfigured } = useAuth();

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#060b16] text-xs text-slate-300">
        Verifying SecureVault-AI authentication session...
      </div>
    );
  }

  if (isFirebaseConfigured && !user) {
    return <Navigate to="/login" replace />;
  }

  return children;
}

export function App() {
  return (
    <ToastProvider>
      <AuthProvider>
        <BrowserRouter>
          <Routes>
            <Route path="/login" element={<LoginPage />} />
            <Route path="/register" element={<RegisterPage />} />

            <Route
              element={
                <ProtectedRoute>
                  <AppLayout />
                </ProtectedRoute>
              }
            >
              <Route path="/" element={<DashboardPage />} />
              <Route path="/files" element={<FileManagementPage />} />
              <Route path="/activity" element={<SecurityActivityPage />} />
              <Route path="/notifications" element={<NotificationsPage />} />
              <Route path="/agents" element={<AgentMonitoringPage />} />
              <Route path="/settings" element={<SettingsPage />} />
            </Route>

            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </BrowserRouter>
      </AuthProvider>
    </ToastProvider>
  );
}

export default App;
