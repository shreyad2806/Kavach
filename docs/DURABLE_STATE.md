# Durable control-plane state

## Status

The PostgreSQL v1 foundation from PR #9 is merged. PR #10 wires Shield
identity, incidents, authorization-event writes, and workflow lifecycle state
to PostgreSQL when `DATABASE_URL` is configured.

This is still a staged integration, not a production-readiness claim:
- Scanner artifact/finding/verdict metadata remains on the existing
  AWS/DynamoDB/S3 pipeline.
- The outbox has durable enqueue/claim/ack/retry/dead-letter primitives, but
  there is not yet a production dispatcher or domain handler registry.
- Authorization-event persistence is best-effort and is not yet a guaranteed
  audit-delivery mechanism.
- Render PostgreSQL credentials must be validated against the deployed
  database before the service can be promoted.

## Configuration

Set `DATABASE_URL` on the FastAPI Render service to a managed PostgreSQL
connection string. Use the provider's internal connection URL when the
database and service share a private network. Do not expose this value to
Vercel or any `VITE_*` browser variable.

When `DATABASE_URL` is absent, local development may continue using the
existing in-memory test implementation. When it is present but PostgreSQL is
unreachable or migration fails, startup fails; the API must not silently fall
back to memory.

The API exposes:
- `GET /health`: process liveness only.
- `GET /ready`: checks configured PostgreSQL connectivity and reports
  `persistence=postgres` or `persistence=ephemeral`.

The current API startup path applies the checked-in idempotent v1 migration
before accepting traffic. A future production rollout should move DDL to a
controlled release step and give the runtime role only the required DML
permissions.

## Schema ownership

- `shield_agents`: authoritative identity and quarantine state.
- `security_incidents`: durable incidents and lifecycle status.
- `security_events`: append-only authorization/security telemetry.
- `workflows` and `workflow_events`: durable workflow lifecycle, phase
  snapshots, results, and trace.
- `kavach_job_outbox`: transactional work queue/outbox. Workers claim jobs
  using PostgreSQL `FOR UPDATE SKIP LOCKED`; processing must be idempotent.

Cedar remains the authorization authority. Database state is input to the
existing deterministic pipeline; persistence must not change ALLOW/DENY logic.
LLM output remains advisory and cannot grant capabilities or override DENY.

## Workflow recovery semantics

Workflow creation, lifecycle changes, phase snapshots, results, and lifecycle
events are committed to PostgreSQL. Workflow start and stop transitions use
compare-and-set updates so stale API processes cannot overwrite a newer
terminal state.

A process restart hydrates persisted workflow history. A workflow that remains
`RUNNING` without a heartbeat for 30 minutes is marked `FAILED` with a
recovery event. Kavach deliberately does **not** replay an interrupted agent
workflow automatically: agent operations may have external side effects, and
blind replay could duplicate them. An operator should create a new workflow
after inspecting the failed run.

Cooperative stop requests are persisted as lifecycle events and checked at
phase boundaries, including after the final phase. Durable workflow history is
retained when the demo session's process-local view is reset.

## Rollout requirements before production

1. Add and run real-PostgreSQL adapter tests for identity/quarantine updates,
   incident lifecycle, API readiness, and failure behavior.
2. Implement an outbox dispatcher/handler registry in a separate worker
   process, with idempotent handlers and verified crash/retry behavior. Never
   run untrusted artifact execution in the API.
3. Integrate scanner metadata only if it preserves the isolated AWS scanner
   execution boundary; S3 quarantine and Fargate sandboxing must remain
   authoritative for artifact handling.
4. Make security audit delivery durable and observable; restrict the
   application DB role from UPDATE/DELETE on `security_events`.
5. Verify Render's internal database URL and credentials, migration state,
   readiness, and restart behavior on a non-production environment.
6. Only then promote the Render services beyond integration use.

## Tests

The Python CI job provisions an isolated PostgreSQL 16 service and sets
`KAVACH_TEST_DATABASE_URL`. The workflow persistence integration tests cover
supervisor recreation, concurrent start protection, stale-run recovery, and
cross-process stop propagation. They can also be run locally by setting
`KAVACH_TEST_DATABASE_URL` to an isolated test database.

The baseline migration is idempotent and records schema version 1. No schema
migration is introduced by PR #10.
