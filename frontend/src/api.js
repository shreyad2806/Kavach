/**
 * Same-origin API client. Vercel's serverless route injects the service key
 * and forwards requests to the Render BFF; no VITE_* secret is permitted.
 */
export class ApiError extends Error {
  constructor(kind, status, message, requestId = null) {
    super(message);
    this.name = "ApiError";
    this.kind = kind;
    this.status = status;
    this.requestId = requestId;
  }
}

function classify(status) {
  if (status === 401 || status === 403) return "unauthorized";
  if (status === 429) return "rate_limited";
  if (status === 404) return "not_found";
  if (status >= 500) return "server";
  return "client";
}

const configuredBase = import.meta.env.VITE_API_BASE_URL || "";
const apiBase = configuredBase.endsWith("/") ? configuredBase.slice(0, -1) : configuredBase;
const segment = (value) => encodeURIComponent(String(value));

async function request(path, options = {}) {
  const init = {
    ...options,
    headers: { "Content-Type": "application/json", ...options.headers },
    cache: "no-store",
  };
  let response;
  try {
    response = await fetch(apiBase + "/api" + path, init);
  } catch {
    throw new ApiError("offline", 0, "Kavach backend is unreachable");
  }

  const requestId = response.headers.get("x-request-id");
  if (!response.ok) {
    let payload = {};
    try { payload = await response.json(); } catch { /* response may be empty */ }
    const message = payload.detail || payload.error || `${response.status} ${response.statusText}`;
    throw new ApiError(classify(response.status), response.status, message, requestId);
  }
  if (response.status === 204) return null;
  const contentType = response.headers.get("content-type") || "";
  if (!contentType.includes("application/json")) {
    throw new ApiError("protocol", response.status, "Backend returned an unexpected response", requestId);
  }
  return response.json();
}

export const api = {
  getHealth: () => request("/health"),
  resetDemoSession: () => request("/workflows/demo/reset", { method: "POST", body: JSON.stringify({}) }),
  createWorkflow: (task) => request("/workflows", { method: "POST", body: JSON.stringify({ task }) }),
  startWorkflow: (id) => request("/workflows/" + segment(id) + "/start", { method: "POST", body: JSON.stringify({}) }),
  stopWorkflow: (id) => request("/workflows/" + segment(id) + "/stop", { method: "POST", body: JSON.stringify({}) }),
  getWorkflow: (id) => request("/workflows/" + segment(id)),
  getWorkflowEvents: (id) => request("/workflows/" + segment(id) + "/events"),
  simulateAttack: () => request("/workflows/simulation/attack", { method: "POST", body: JSON.stringify({}) }),
  getAgents: () => request("/agents"),
  getAgent: (id) => request("/agents/" + segment(id)),
  isolateAgent: (id) => request("/agents/" + segment(id) + "/isolate", { method: "POST" }),
  restoreAgent: (id) => request("/agents/" + segment(id) + "/restore", { method: "POST" }),
  getEvents: (limit = 100) => request("/events?limit=" + encodeURIComponent(limit)),
  getPolicies: () => request("/policies"),
  getIncidents: () => request("/incidents"),
  getIncident: (id) => request("/incidents/" + segment(id)),
  scanArtifact: (body) => request("/artifacts/scan", { method: "POST", body: JSON.stringify(body) }),
  getArtifact: (id) => request("/artifacts/" + segment(id)),
};
