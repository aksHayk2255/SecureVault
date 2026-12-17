import { useCallback, useEffect, useState } from "react";
import { vaultService } from "../services/vaultService";

export function useSystemHealth() {
  const [health, setHealth] = useState(null);
  const [agents, setAgents] = useState([]);
  const [overview, setOverview] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [lastSyncedAt, setLastSyncedAt] = useState("");

  const refresh = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [healthData, agentsData, overviewData] = await Promise.all([
        vaultService.getHealth(),
        vaultService.listAgents(),
        vaultService.getVaultOverview(),
      ]);
      setHealth(healthData);
      setAgents(agentsData.agents || []);
      setOverview(overviewData);
      setLastSyncedAt(new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }));
    } catch (err) {
      setError(err.message || "Failed to connect to FastAPI backend.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  return { health, agents, overview, loading, error, lastSyncedAt, refresh };
}
