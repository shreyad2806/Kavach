# Durable control-plane state

## Status

The PostgreSQL v1 foundation from PR #9 is merged. PR #10 wires Shield
identity, incidents, workflow lifecycle, and authorization-event delivery to
PostgreSQL when `DATABASE_URL` is configured.

The independent outbox worker is implemented in
`shield.persistence.worker`. It has an explicit topic allowlist, one-at-a-time
leasing, lease renewal, bounded retry/dead-letter handling, graceful shutdown,
and a built-in idempotent `security.event.persist` handler.

This remains a staged integration, not a production-readiness claim:
- Scanner artifact/finding/verdict metadata remains on the existing
  AWS/DynamoDB/S3 pipeline.
- Authorization events are durably queued once the outbox INSERT commits.
  The worker materializes them asynchronously into `security_events`.
- Delivery is at-least-once. A handler may execute again if its side effect
  commits but the worker crashes before acknowledgement. Every handler must
  be idempotent.
- The API and worker require valid credentials for the same managed PostgreSQL
  database. Render credentials must be verified before promotion.

## Configuration

Set `DATABASE_URL` on both the FastAPI API service and the independent worker
service to the same managed PostgreSQL connection string. Use the provider's
internal connection URL when services share a private network. Do not expose
this value to Vercel or any `VITE_*` browser variable.

When `DATABASE_URL` is absent, local development may continue using the
existing in-memory test implementation. When it is present but PostgreSQL is
unreachable or migration fails, API/worker startup fails; neither process
silently falls back to memory.

The API exposes:
- `GET /health`: process liveness only.
- `GET /ready`: checks configured PostgreSQL connectivity and reports
  `persistence=postgres` or `persistence=ephemeral`.

The API startup path applies the checked-in idempotent v1 migration before
accepting traffic. A future production rollout should move DDL to a controlled
release step and give runtime roles only the required DML permissions.

## Running the worker

Run a separate Render Background Worker (same repository root, Python 3.11)
with:

```bash
pip install -r requirements-api.txt
python -m shield.persistence.worker
```

Set the same `DATABASE_URL` as the API. Optional environment settings:

| Variable | Default | Purpose |
|---|---:|---|
| `KAVACH_OUTBOX_BATCH_SIZE` | `10` | Maximum jobs processed per poll cycle |
| `KAVACH_OUTBOX_POLL_INTERVAL_SECONDS` | `1` | Idle polling delay |
| `KAVACH_OUTBOX_LEASE_SECONDS` | `300` | Lease duration and heartbeat window |
| `KAVACH_OUTBOX_MAX_ATTEMPTS` | `8` | Attempts before dead-lettering |
| `LOG_LEVEL` | `INFO` | Worker log level |

The worker has no HTTP listener and should not be exposed publicly. SIGTERM
and SIGINT stop new claims; an in-flight handler is allowed to settle before
the process exits.

## Topics and handler contract

The registry is an explicit allowlist. It never imports a Python module or
callable named by an outbox payload. Unknown topics are permanently
dead-lettered rather than dynamically executed.

Built-in topic:

- `security.event.persist`: validates the authorization event contract and
  inserts the event into `security_events` using
  `ON CONFLICT (event_id) DO NOTHING`.

Authorization telemetry enqueues this topic after writing its local audit
sinks. Enqueue failures are logged and do not change an authorization verdict.
Once enqueued, the outbox row is durable and retried until acknowledged or
dead-lettered. Add new topics only with a reviewed handler and an explicit
idempotency strategy.

Domain services can call `enqueue_in_transaction(cursor, ...)` to insert an
outbox row in the same database transaction as the state change that requires
follow-up work. The convenience `enqueue(...)` method owns and commits its
own transaction; authorization telemetry uses this path because it is an
audit side effect rather than a domain-state mutation.

Workers claim with PostgreSQL `FOR UPDATE SKIP LOCKED`, increment attempts,
and own the lease by `locked_by`. Long handlers renew `locked_at`; stale
leases can be reclaimed. Acknowledgement, failure, and lease renewal are
conditional on current worker ownership. Retry delay is bounded exponential
backoff. Jobs at the retry limit become `DEAD`. Missing handlers are
dead-lettered immediately.

## Schema ownership

- `shield_agents`: authoritative identity and quarantine state.
- `security_incidents`: durable incidents and lifecycle status.
- `security_events`: append-only authorization/security telemetry.
- `workflows` and `workflow_events`: durable workflow lifecycle, phase
  snapshots, results, and trace.
- `kavach_job_outbox`: durable work queue and dispatch state.

Cedar remains the authorization authority. Database state is input to the
existing deterministic pipeline; persistence must not change ALLOW/DENY logic.
LLM output remains advisory and cannot grant capabilities or override DENY.
The outbox worker does not run agent workflows or untrusted scanner artifacts.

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
2. Deploy the worker as a separate process with the same PostgreSQL database;
   verify restart, stale-lease reclaim, dead-letter alerting, and handler
   idempotency under a forced crash between side effect and acknowledgement.
3. Add a monitored dead-letter operational workflow and retention policy.
4. Integrate scanner metadata only if it preserves the isolated AWS scanner
   execution boundary; S3 quarantine and Fargate sandboxing must remain
   authoritative for artifact handling.
5. Restrict the runtime DB roles and verify Render's internal database URL,
   credentials, migration state, readiness, and restart behavior.
6. Only then promote the Render services beyond integration use.

## Tests

The Python CI job provisions an isolated PostgreSQL 16 service and sets
`KAVACH_TEST_DATABASE_URL`. Workflow integration tests cover supervisor
recreation, concurrent starts, stale-run recovery, and cross-process stop
propagation. Outbox tests cover disjoint concurrent claims, retry exhaustion,
lease reclaim/ownership, unknown-topic dead-lettering, and idempotent audit
materialization. Unit tests cover handler dispatch, failure settlement,
heartbeat renewal, graceful shutdown, and telemetry enqueue.

The baseline migration is idempotent and records schema version 1. No schema
migration is introduced by PR #10.
