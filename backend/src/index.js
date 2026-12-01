import "dotenv/config";
import { randomUUID } from "node:crypto";
import express from "express";
import cors from "cors";
import rateLimit from "express-rate-limit";
import { apiKeyAuth } from "./middleware/auth.js";
import { proxyTo } from "./proxy.js";
import agentsRouter from "./routes/agents.js";
import eventsRouter from "./routes/events.js";
import dashboardRouter from "./routes/dashboard.js";
import incidentsRouter from "./routes/incidents.js";
import policiesRouter from "./routes/policies.js";
import artifactsRouter from "./routes/artifacts.js";
import workflowsRouter from "./routes/workflows.js";

const app = express();
app.disable("x-powered-by");
// Render terminates TLS at its edge proxy. Trust exactly the nearest proxy.
app.set("trust proxy", 1);

const allowedOrigins = new Set(
  (process.env.FRONTEND_URL || "http://localhost:5173")
    .split(",")
    .map((value) => value.trim().replace(/\/$/, ""))
    .filter(Boolean),
);

app.use(cors({
  origin(origin, callback) {
    // No Origin is expected for Vercel-to-Render server-side requests and
    // health checks. Browser origins must be explicitly allow-listed.
    callback(null, !origin || allowedOrigins.has(origin));
  },
  methods: ["GET", "POST", "PATCH", "OPTIONS"],
  allowedHeaders: ["Content-Type", "X-API-Key", "X-Request-ID"],
  credentials: false,
  maxAge: 600,
}));

app.use((req, res, next) => {
  const requestId = req.get("x-request-id") || randomUUID();
  req.requestId = requestId;
  res.setHeader("X-Request-ID", requestId);
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cache-Control", "no-store");
  next();
});

app.use(express.json({ limit: "1mb", strict: true }));

const generalLimiter = rateLimit({
  windowMs: 60_000,
  limit: 120,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "Rate limit exceeded. Retry shortly." },
  skip: (req) => req.path === "/health" || req.path === "/api/health",
});
const scanLimiter = rateLimit({
  windowMs: 60_000,
  limit: 5,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "Scan submission limit exceeded. Retry shortly." },
});

app.use(generalLimiter);
app.get("/health", (_, res) => res.json({ status: "ok" }));

// Unauthenticated liveness probe that verifies Node -> Python connectivity.
app.get("/api/health", (req, res) => proxyTo("/health", req, res));

app.use("/api/agents", apiKeyAuth, agentsRouter);
app.use("/api/events", apiKeyAuth, eventsRouter);
app.use("/api/dashboard", apiKeyAuth, dashboardRouter);
app.use("/api/incidents", apiKeyAuth, incidentsRouter);
app.use("/api/policies", apiKeyAuth, policiesRouter);
app.use("/api/artifacts/scan", apiKeyAuth, scanLimiter);
app.use("/api/artifacts", apiKeyAuth, artifactsRouter);
app.use("/api/workflows", apiKeyAuth, workflowsRouter);

app.use((err, req, res, _next) => {
  if (err?.type === "entity.too.large") {
    return res.status(413).json({ error: "Request body exceeds the 1 MB limit" });
  }
  if (err instanceof SyntaxError && "body" in err) {
    return res.status(400).json({ error: "Malformed JSON request body" });
  }
  // Do not expose stack traces, internal URLs, or upstream credentials.
  console.error("Unhandled BFF error", {
    requestId: req.requestId,
    name: err?.name || "Error",
  });
  return res.status(500).json({ error: "Internal server error", request_id: req.requestId });
});

const PORT = Number(process.env.PORT) || 3001;
const server = app.listen(PORT, "0.0.0.0", () => {
  console.log(`Kavach BFF listening on port ${PORT}`);
});

function shutdown(signal) {
  console.log(`Received ${signal}; closing HTTP server`);
  server.close((error) => {
    if (error) {
      console.error("HTTP server shutdown failed", error);
      process.exitCode = 1;
    }
  });
}
process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));

export default app;
