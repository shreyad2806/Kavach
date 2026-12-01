# Render + Vercel backend deployment

## Target topology

```
Browser
  │ same-origin HTTPS /api/*
  ▼
Vercel frontend + serverless API proxy
  │ injects KAVACH_API_KEY server-side
  ▼
Render Node/Express BFF (private upstream URL)
  │ X-API-Key + request correlation
  ▼
Render FastAPI control plane
  ├── ShieldRuntime / Cedar authorization
  ├── agent identity and quarantine
  ├── workflow supervisor
  └── scanner gateway (AWS-backed in the current implementation)

Render Background Worker (separate process)
  └── PostgreSQL outbox dispatcher (security event persistence)
```

The Vercel function at `frontend/api/[...path].js` is a narrow allow-listed proxy. It must not expose the service key through a `VITE_*` variable. The browser uses the same-origin `/api` routes.

## Vercel environment

Set these variables in the Kavach Vercel project for Preview and Production:

| Variable | Value |
|---|---|
| `KAVACH_BFF_URL` | Public HTTPS origin of the Render BFF, e.g. `https://kavach-bff.onrender.com` |
| `KAVACH_API_KEY` | The exact generated `API_KEY` value shared by both Render services |

Do not set `VITE_API_KEY`, and do not place service credentials in frontend build-time variables. Leave `VITE_API_BASE_URL` empty so the frontend calls its own `/api` route.

## Render services

The repository `render.yaml` defines two web services:

- `kavach-api`: Python 3.11 / FastAPI, root repository directory.
- `kavach-bff`: Node 20 / Express, root directory `backend`.

After provisioning managed PostgreSQL, create a separate Render Background
Worker from the same repository (root directory, Python 3.11):

- Build command: `pip install -r requirements-api.txt`
- Start command: `python -m shield.persistence.worker`
- Environment: the same `DATABASE_URL` as `kavach-api`.

The worker has no HTTP port and must not be configured as a public web service.
Do not deploy it before `DATABASE_URL` is configured. The current Blueprint
does not provision a PostgreSQL database or this worker automatically.

Deploy the Blueprint from the repository and verify both services have completed their first build. The API's generated `API_KEY` is passed to the BFF through Render's `fromService` reference. Copy that same value into Vercel's `KAVACH_API_KEY`.

Set `FRONTEND_URL` on the BFF to the stable Vercel production origin. Multiple comma-separated origins are supported. The normal Vercel-to-Render path is server-to-server and does not depend on browser CORS.

Health checks:
- Render API `/health`: process liveness.
- Render API `/ready`: PostgreSQL readiness when `DATABASE_URL` is set.
- Render BFF `/api/health`: end-to-end BFF-to-FastAPI reachability.

The outbox worker is monitored through process health and structured logs:
watch for repeated handler failures and `DEAD` outbox rows. It should run at
least one instance whenever durable authorization-event delivery is enabled.

## Important production gates

The existing repository is not yet safe to describe as fully production-ready merely because both HTTP processes start.

1. **Durable security state:** Shield identity/quarantine state, workflow lifecycle and incidents use PostgreSQL when configured. Authorization events are queued in PostgreSQL and materialized asynchronously by the separate outbox worker. The current-session dashboard buffer remains process-local. Verify both API and worker use the same database and test worker restart/retry behavior before enabling live enforcement.
2. **Scanner dependencies:** the current artifact gateway and dynamic sandbox still depend on AWS S3, DynamoDB, Step Functions, ECS/Fargate and a private VPC. Deploying FastAPI on Render does not replace those dependencies. Until a separately isolated scanner worker and its durable object/result stores are provisioned, scanner requests must return an explicit unavailable response. Never run untrusted artifacts inside the API web process.
3. **Render plan:** the checked-in Blueprint uses the Free plan for initial deployment/testing. Free web services can spin down and are not an appropriate availability target for production security enforcement. Select an appropriate paid service plan and provision durable managed storage/queue resources before enabling live enforcement.
4. **Service authentication:** both the BFF and FastAPI now fail closed if `API_KEY` is missing. Keep the same high-entropy secret in the Render service reference and Vercel environment. Rotate it if it is ever exposed.
5. **Network egress:** the artifact downloader validates HTTPS URLs, public DNS destinations and redirect targets. Production hardening should additionally pin the validated DNS address at connection time to eliminate DNS-rebinding time-of-check/time-of-use risk.
6. **Authorization boundary:** Cedar and deterministic Shield checks remain authoritative. LLM output, risk heuristics and scanner explanations must never grant capabilities or override an authorization DENY.

## Release sequence

1. Deploy the Render Blueprint as a non-production integration environment.
2. Add the Vercel server-side environment variables and redeploy the Vercel frontend.
3. Verify `/api/health`, authenticated read-only API routes, denied requests without a key, and rate-limit behavior.
4. Verify workflow/identity state survives an API restart and authorization events reach `security_events` through the worker; test retry/dead-letter behavior on a non-production database.
5. Verify scanner submission is either backed by the isolated scanner pipeline or returns a clear unavailable response; do not infer a clean verdict from a failed scan.
6. Enable the Production UI mode only after the persistence, scanner, audit, authentication and operational-readiness gates are satisfied.

## Current behavior

The UI's Artifact Scanner submits a real backend request with a public HTTPS URL and polls the returned artifact ID. It no longer infers a verdict from the local filename. If the AWS-backed scanner is not configured, the API reports that dependency as unavailable rather than returning a fabricated scan result.
