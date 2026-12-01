import { useEffect, useState } from "react";
import { api } from "../api.js";

/**
 * Pings GET /api/health (BFF -> FastAPI) and reports "checking" | "online" | "offline".
 * Re-checks every 30s so a Render free instance that was asleep is picked up once awake.
 */
export function useBackendStatus(intervalMs = 30_000) {
  const [status, setStatus] = useState("checking");
  useEffect(() => {
    let alive = true;
    const ping = async () => {
      try {
        const r = await api.getHealth();
        if (alive) setStatus(r && r.status === "ok" ? "online" : "offline");
      } catch {
        if (alive) setStatus("offline");
      }
    };
    ping();
    const t = setInterval(ping, intervalMs);
    return () => { alive = false; clearInterval(t); };
  }, [intervalMs]);
  return status;
}
