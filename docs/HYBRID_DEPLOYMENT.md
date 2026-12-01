# Kavach deployment architecture

The current deployment target is Vercel + Render:

- **Vercel:** React frontend and a same-origin serverless API proxy. The proxy injects the backend service key server-side.
- **Render:** Node/Express BFF and Python/FastAPI control plane.
- **AWS scanner dependencies:** the existing artifact pipeline still relies on S3, DynamoDB, Step Functions, ECS/Fargate and private VPC networking. Render hosting does not automatically replace these services.

See [RENDER_DEPLOYMENT.md](./RENDER_DEPLOYMENT.md) for the service topology, environment variables, deploy sequence, and production-readiness gates.

## Security boundaries

- Cedar and deterministic Shield authorization remain authoritative.
- The BFF is a transport and validation boundary, not an authorization engine.
- Service-to-service API authentication fails closed when `API_KEY` is missing.
- The Vercel service key is never exposed through `VITE_*` variables.
- LLM output and heuristic risk signals are advisory only; they cannot grant capabilities or override DENY.
- The Artifact Scanner submits a real backend scan request. It must show unavailable/error states when the isolated scanner dependencies are not configured; it must never fabricate a clean verdict.
- Untrusted artifact execution must remain in an isolated worker with no ambient credentials and tightly restricted network access. It must never run inside the API web process.

## Production readiness

The HTTP services can be deployed for integration testing before production readiness is claimed. The current ShieldRuntime identity/quarantine state, workflow supervisor state, incident state, and session event buffer include process-local memory. A durable database and queue are required before multi-instance or restart-safe production operation.

The Render Free plan is for initial testing only. Choose an appropriate paid service plan and provision durable storage/queue resources before enabling real production enforcement.
