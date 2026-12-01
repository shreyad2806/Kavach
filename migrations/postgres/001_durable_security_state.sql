-- Kavach durable control-plane schema (PostgreSQL 14+).
-- Apply transactionally before enabling DATABASE_URL in production.
-- Authorization decisions remain synchronous and Cedar-authoritative; this
-- schema stores state and work records, never policy logic.

CREATE TABLE IF NOT EXISTS kavach_schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS shield_agents (
    agent_id TEXT PRIMARY KEY,
    role TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('ACTIVE', 'SUSPICIOUS', 'QUARANTINED', 'TERMINATED')),
    version BIGINT NOT NULL DEFAULT 1,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS security_incidents (
    incident_id TEXT PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL,
    agent_id TEXT NOT NULL REFERENCES shield_agents(agent_id),
    severity TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    status TEXT NOT NULL CHECK (status IN ('OPEN', 'INVESTIGATING', 'RESOLVED')),
    reason_codes JSONB NOT NULL DEFAULT '[]'::jsonb,
    request_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    description TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS security_incidents_status_time_idx
    ON security_incidents (status, occurred_at DESC);
CREATE INDEX IF NOT EXISTS security_incidents_agent_time_idx
    ON security_incidents (agent_id, occurred_at DESC);

-- Append-only security telemetry. Application roles should receive INSERT and
-- SELECT only; UPDATE/DELETE are intentionally not part of normal operation.
CREATE TABLE IF NOT EXISTS security_events (
    event_id TEXT PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL,
    workflow_id TEXT,
    event_type TEXT NOT NULL,
    policy_decision TEXT CHECK (policy_decision IN ('ALLOW', 'DENY') OR policy_decision IS NULL),
    source_agent TEXT,
    target_agent TEXT,
    request_id TEXT,
    task_id TEXT,
    payload JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS security_events_time_idx ON security_events (occurred_at DESC);
CREATE INDEX IF NOT EXISTS security_events_workflow_time_idx
    ON security_events (workflow_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS security_events_decision_time_idx
    ON security_events (policy_decision, occurred_at DESC);

CREATE TABLE IF NOT EXISTS workflows (
    workflow_id TEXT PRIMARY KEY,
    task TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('CREATED', 'QUEUED', 'RUNNING', 'COMPLETED', 'FAILED', 'STOPPED')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    error TEXT,
    result JSONB NOT NULL DEFAULT '{}'::jsonb,
    version BIGINT NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS workflows_status_created_idx ON workflows (status, created_at DESC);

CREATE TABLE IF NOT EXISTS workflow_events (
    event_id TEXT PRIMARY KEY,
    workflow_id TEXT NOT NULL REFERENCES workflows(workflow_id),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    event_type TEXT NOT NULL,
    status TEXT,
    detail JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS workflow_events_workflow_time_idx
    ON workflow_events (workflow_id, occurred_at ASC);

-- Transactional outbox: enqueue domain work in the same transaction as the
-- state transition. Workers use an atomic row-locking claim query in worker code.
CREATE TABLE IF NOT EXISTS kavach_job_outbox (
    job_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    topic TEXT NOT NULL,
    aggregate_id TEXT NOT NULL,
    payload JSONB NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING'
        CHECK (status IN ('PENDING', 'PROCESSING', 'COMPLETED', 'FAILED', 'DEAD')),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    available_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    locked_at TIMESTAMPTZ,
    locked_by TEXT,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS kavach_outbox_claim_idx
    ON kavach_job_outbox (available_at, created_at)
    WHERE status IN ('PENDING', 'FAILED');

INSERT INTO kavach_schema_migrations (version, name)
VALUES (1, 'durable_security_state')
ON CONFLICT (version) DO NOTHING;
