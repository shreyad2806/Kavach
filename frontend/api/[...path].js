// Vercel serverless proxy: browser -> /api/* -> Render BFF.
// The shared API key is attached here, server-side, so it never ships to the browser.
// Required Vercel env vars: KAVACH_BFF_URL (e.g. https://kavach-bff.onrender.com), KAVACH_API_KEY.
export default async function handler(req, res) {
  const base = (process.env.KAVACH_BFF_URL || "").replace(/\/+$/, "");
  if (!base) return res.status(503).json({ error: "Backend not configured", detail: "KAVACH_BFF_URL is not set" });

  const url = new URL(req.url, "http://x");
  const target = base + url.pathname + url.search;
  const headers = { "x-api-key": process.env.KAVACH_API_KEY || "" };
  const init = { method: req.method, headers, signal: AbortSignal.timeout(55_000) };
  if (!["GET", "HEAD"].includes(req.method)) {
    headers["content-type"] = "application/json";
    init.body = JSON.stringify(req.body ?? {});
  }
  try {
    const up = await fetch(target, init);
    const text = await up.text();
    res.status(up.status).setHeader("content-type", up.headers.get("content-type") || "application/json");
    return res.send(text);
  } catch (err) {
    const timeout = err?.name === "TimeoutError" || err?.name === "AbortError";
    return res.status(timeout ? 504 : 502).json({ error: timeout ? "Backend timeout (it may be waking up)" : "Backend unreachable" });
  }
}
