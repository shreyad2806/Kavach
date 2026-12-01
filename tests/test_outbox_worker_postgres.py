"""Real PostgreSQL integration tests for outbox claiming and dispatch.

CI provisions PostgreSQL 16. Locally set KAVACH_TEST_DATABASE_URL to an
isolated database; these tests never run against production by default.
"""
import json
import os
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest

from shield.persistence.outbox import OutboxJob, PostgresOutbox
from shield.persistence.postgres import PostgresStore
from shield.persistence.worker import OutboxWorker, build_default_registry


@pytest.fixture(scope="module")
def postgres_store():
    dsn = os.environ.get("KAVACH_TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("KAVACH_TEST_DATABASE_URL is not configured")
    store = PostgresStore(dsn, min_size=1, max_size=8)
    yield store
    store.close()


def _count(store, sql, params=()):
    with store.connection() as conn, conn.cursor() as cur:
        cur.execute(sql, params)
        return cur.fetchone()[0]


def test_enqueue_in_transaction_obeys_caller_rollback(postgres_store):
    outbox = PostgresOutbox(postgres_store)
    aggregate_id = f"rollback-{uuid.uuid4().hex}"

    with postgres_store.connection() as conn, conn.cursor() as cur:
        outbox.enqueue_in_transaction(
            cur, "test.transaction", aggregate_id, {"must_rollback": True}
        )
        conn.rollback()

    assert _count(
        postgres_store,
        "SELECT count(*) FROM kavach_job_outbox WHERE aggregate_id=%s",
        (aggregate_id,),
    ) == 0


def test_concurrent_workers_claim_disjoint_jobs(postgres_store):
    outbox = PostgresOutbox(postgres_store, lease_seconds=30)
    prefix = f"claim-{uuid.uuid4().hex}"
    ids = [
        outbox.enqueue("test.noop", f"{prefix}-{i}", {"index": i})
        for i in range(12)
    ]

    def claim(worker_id):
        return outbox.claim(worker_id, limit=6)

    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = list(pool.map(claim, ["worker-a", "worker-b"]))

    first_ids = {job.job_id for job in first}
    second_ids = {job.job_id for job in second}
    assert first_ids.isdisjoint(second_ids)
    assert first_ids | second_ids == set(ids)


def test_retry_exhaustion_moves_job_to_dead_letter(postgres_store):
    outbox = PostgresOutbox(
        postgres_store,
        max_attempts=2,
        lease_seconds=30,
        base_backoff_seconds=0,
        max_backoff_seconds=0,
    )
    job_id = outbox.enqueue("test.retry", f"retry-{uuid.uuid4().hex}", {})

    first = outbox.claim("retry-worker", limit=1)[0]
    assert first.job_id == job_id and first.attempts == 1
    assert outbox.fail(job_id, "retry-worker", "temporary failure")

    second = outbox.claim("retry-worker", limit=1)[0]
    assert second.job_id == job_id and second.attempts == 2
    assert outbox.fail(job_id, "retry-worker", "final failure")

    with postgres_store.connection() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT status, attempts, last_error FROM kavach_job_outbox WHERE job_id=%s",
            (job_id,),
        )
        status, attempts, last_error = cur.fetchone()
    assert status == "DEAD"
    assert attempts == 2
    assert last_error == "final failure"


def test_expired_lease_can_be_reclaimed_and_old_owner_cannot_ack(postgres_store):
    outbox = PostgresOutbox(postgres_store, lease_seconds=30)
    job_id = outbox.enqueue("test.lease", f"lease-{uuid.uuid4().hex}", {})
    first = outbox.claim("worker-old", limit=1)[0]
    assert first.job_id == job_id

    with postgres_store.connection() as conn, conn.cursor() as cur:
        cur.execute(
            """UPDATE kavach_job_outbox
               SET locked_at=now() - interval '1 hour'
               WHERE job_id=%s""",
            (job_id,),
        )
        conn.commit()

    # Even before another worker reclaims it, an expired owner may not settle.
    assert outbox.acknowledge(job_id, "worker-old") is False
    second = outbox.claim("worker-new", limit=1)[0]
    assert second.job_id == job_id
    assert second.attempts == first.attempts + 1
    assert outbox.acknowledge(job_id, "worker-old") is False
    assert outbox.acknowledge(job_id, "worker-new") is True


def test_worker_materializes_security_event_idempotently(postgres_store):
    outbox = PostgresOutbox(postgres_store)
    event_id = f"evt-outbox-{uuid.uuid4().hex}"
    payload = {
        "event_id": event_id,
        "timestamp": "2026-12-02T00:00:00+00:00",
        "event_type": "AUTHORIZATION_DECISION",
        "policy_decision": "DENY",
        "source_agent": "research-01",
        "target_agent": "deployment-01",
        "request_id": f"req-{uuid.uuid4().hex}",
        "task_id": f"task-{uuid.uuid4().hex}",
        "workflow_id": None,
        "action": "deployment.deploy",
        "resource": "production-environment",
        "reason_codes": ["POLICY_DENIED"],
    }
    outbox.enqueue("security.event.persist", event_id, payload)
    outbox.enqueue("security.event.persist", event_id, payload)

    worker = OutboxWorker(
        outbox,
        build_default_registry(postgres_store),
        worker_id=f"audit-worker-{uuid.uuid4().hex[:8]}",
        batch_size=2,
    )
    assert worker.poll_once() == 2

    count = _count(
        postgres_store,
        "SELECT count(*) FROM security_events WHERE event_id=%s",
        (event_id,),
    )
    assert count == 1
    assert _count(
        postgres_store,
        "SELECT count(*) FROM kavach_job_outbox WHERE aggregate_id=%s AND status='COMPLETED'",
        (event_id,),
    ) == 2


def test_unregistered_topic_is_dead_lettered(postgres_store):
    outbox = PostgresOutbox(postgres_store)
    job_id = outbox.enqueue(
        "unknown.topic",
        f"unknown-{uuid.uuid4().hex}",
        {"untrusted": "payload"},
    )
    worker = OutboxWorker(outbox, build_default_registry(postgres_store))
    assert worker.poll_once() == 1

    with postgres_store.connection() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT status, last_error FROM kavach_job_outbox WHERE job_id=%s",
            (job_id,),
        )
        status, error = cur.fetchone()
    assert status == "DEAD"
    assert "No trusted handler" in error
