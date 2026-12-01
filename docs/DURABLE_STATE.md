# Durable control-plane state

## Status

This change introduces the PostgreSQL baseline schema and connection/migration
manager. It is the persistence foundation, not yet a claim that all runtime
services have been switched to PostgreSQL. Until the service adapters are
wired and restart/concurrency tests pass, the Render deployment must continue
to be treated as an integration/demo environment.

## Configuration

Set `DATABASE_URL` on the FastAPI Render service to a managed PostgreSQL
connection string. Use the provider's internal connection URL when the
database and service share a private network. Do not expose this value to
Vercel or any `VITE_*` browser variable.

When `DATABASE_URL` is absent, local development may continue using the
existing in-memory test implementation. When it is present but PostgreSQL is
unreachable or migration fails, startup must fail; do not fall back to memory.

## Schema ownership

- `shield_agents`: authoritative identity and quarantine state.
- `security_incidents`: durable incidents and lifecycle status.
- `security_events`: append-only authorization/security telemetry.
- `workflows` and `workflow_events`: durable workflow lifecycle and trace.
- `kavach_job_outbox`: transactional work queue/outbox. Workers claim jobs
  using PostgreSQL `FOR UPDATE SKIP LOCKED`; processing must be idempotent.

Cedar remains the authorization authority. Database state is input to the
existing deterministic pipeline; persistence must not change ALLOW/DENY logic.
LLM output remains advisory and cannot grant capabilities or override DENY.

## Rollout requirements before production

1. Wire IdentityService, IncidentService, session event reads, and workflow
   lifecycle to repository adapters using this schema.
2. Add transactional state transitions and optimistic version checks for
   quarantine/restore and incident updates.
3. Implement outbox enqueue/claim/ack/retry/dead-letter operations and a
   separate worker process. Never run untrusted artifact execution in the API.
4. Keep audit events append-only; restrict the application DB role from
   UPDATE/DELETE on `security_events`.
5. Add integration tests using a real PostgreSQL service for restart recovery,
   concurrent updates, duplicate job delivery, and worker crash recovery.
6. Only then enable durable-state readiness in health checks and promote the
   Render services beyond integration use.

The baseline migration is idempotent and records schema version 1. Production
deployments should run migrations through a controlled release step rather
than granting broad DDL permissions to the long-running API role.
