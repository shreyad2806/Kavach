import { randomUUID } from "node:crypto";

// Vercel serverless boundary: browser -> same-origin /api/* -> Render BFF.
// The service key is injected server-side and is never exposed to browser code.
export const config = {
  api: { bodyParser: { sizeLimit: "1mb" } },
};

const ALLOWED_ROOTS = new Set([
  "health", "agents", "events", "dashboard", "incidents",
  "policies", "artifacts", "workflows",
]);

export default async function handler(req, res) {
  const requestId = req.headers["x-request-id"] || randomUUID();
  res.setHeader("X-Request-ID", requestId);
  res.setHeader("Cache-Control", "no-store");

  if (req.method === "OPTIONS") return res.status(204).end();

  const base = process.env.KAVACH_BFF_URL;
  const apiKey = process.env.KAVACH_API_KEY;
  if (!base || !apiKey) {
    return res.status(503).json({
      error: "Kavach backend is not configured",
      request_id: requestId,
    });
  }

  const incoming = new URL(req.url, "https://vercel.invalid");
  const segments = incoming.pathname.split("/").filter(Boolean);
  if (
    segments[0] !== "api" ||
    segments.length < 2 ||
    !ALLOWED_ROOTS.has(segments[1]) ||
    segments.some((part, index) =>
      index > 0 && (!part || part === "." || part === ".." || part.includes("/") || part.includes("\\"))
    )
  ) {
    return res.status(404).json({ error: "API route not found", request_id: requestId });
  }

  const upstreamUrl = base.replace(/\/+$/, "") + incoming.pathname + incoming.search;
  const headers = {
    "x-api-key": apiKey,
    "x-request-id": requestId,
  };
  if (req.headers["content-type"]) headers["content-type"] = req.headers["content-type"];

  const init = {
    method: req.method,
    headers,
    signal: AbortSignal.timeout(25_000),
  };
  if (!["GET", "HEAD"].includes(req.method)) {
    init.body = typeof req.body === "string" ? req.body : JSON.stringify(req.body ?? {});
    if (!headers["content-type"]) headers["content-type"] = "application/json";
  }

  try {
    const upstream = await fetch(upstreamUrl, init);
    const body = await upstream.arrayBuffer();
    res.status(upstream.status);
    const contentType = upstream.headers.get("content-type");
    if (contentType) res.setHeader("Content-Type", contentType);
    return res.send(Buffer.from(body));
  } catch (error) {
    const timeout = error?.name === "TimeoutError" || error?.name === "AbortError";
    return res.status(timeout ? 504 : 502).json({
      error: timeout ? "Kavach backend request timed out" : "Kavach backend is unreachable",
      request_id: requestId,
    });
  }
}
