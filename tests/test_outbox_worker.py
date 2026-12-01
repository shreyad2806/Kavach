"""Unit coverage for the independent outbox dispatcher."""
import time

import pytest

from shield.persistence.outbox import OutboxJob
from shield.persistence.worker import (
    OutboxHandlerRegistry,
    OutboxWorker,
    PermanentOutboxError,
)
from shield.gateway.models import ActionName, AuthorizationDecision, ResourceName
from shield.identity.models import AgentId
from shield.telemetry.events import EventType, SecurityEvent, write_event
from datetime import datetime, timezone


class FakeOutbox:
    lease_seconds = 3

    def __init__(self, jobs):
        self.jobs = list(jobs)
        self.acked = []
        self.failed = []
        self.dead = []
        self.renewed = []
        self.claimed = []

    def claim(self, worker_id, *, limit=10):
        self.claimed.append((worker_id, limit))
        jobs, self.jobs = self.jobs[:limit], self.jobs[limit:]
        return jobs

    def acknowledge(self, job_id, worker_id):
        self.acked.append((job_id, worker_id))
        return True

    def fail(self, job_id, worker_id, error):
        self.failed.append((job_id, worker_id, error))
        return True

    def dead_letter(self, job_id, worker_id, error):
        self.dead.append((job_id, worker_id, error))
        return True

    def extend_lease(self, job_id, worker_id):
        self.renewed.append((job_id, worker_id))
        return True


def _job(topic="test.echo", job_id="job-1"):
    return OutboxJob(
        job_id=job_id,
        topic=topic,
        aggregate_id="aggregate-1",
        payload={"safe": True},
        attempts=1,
    )


def test_worker_dispatches_registered_topic_and_acknowledges():
    outbox = FakeOutbox([_job()])
    seen = []
    registry = OutboxHandlerRegistry()
    registry.register("test.echo", seen.append)

    worker = OutboxWorker(outbox, registry, worker_id="worker-a")
    assert worker.poll_once() == 1

    assert len(seen) == 1
    assert seen[0].job_id == "job-1"
    assert outbox.acked == [("job-1", "worker-a")]
    assert not outbox.failed


def test_worker_retries_handler_exception():
    outbox = FakeOutbox([_job()])
    registry = OutboxHandlerRegistry()

    def fail(_job):
        raise RuntimeError("temporary downstream outage")

    registry.register("test.echo", fail)
    worker = OutboxWorker(outbox, registry, worker_id="worker-b")
    worker.poll_once()

    assert outbox.failed[0][0:2] == ("job-1", "worker-b")
    assert "temporary downstream outage" in outbox.failed[0][2]
    assert not outbox.acked


def test_unknown_topic_is_dead_lettered_without_execution():
    outbox = FakeOutbox([_job(topic="untrusted.python.path")])
    worker = OutboxWorker(outbox, OutboxHandlerRegistry(), worker_id="worker-c")
    worker.poll_once()

    assert outbox.dead[0][0:2] == ("job-1", "worker-c")
    assert "No trusted handler" in outbox.dead[0][2]


def test_registry_rejects_duplicate_topic_registration():
    registry = OutboxHandlerRegistry()
    registry.register("test.echo", lambda _job: None)
    with pytest.raises(ValueError, match="already registered"):
        registry.register("test.echo", lambda _job: None)


def test_worker_renews_lease_while_handler_runs():
    outbox = FakeOutbox([_job()])
    registry = OutboxHandlerRegistry()
    registry.register("test.echo", lambda _job: time.sleep(0.7))

    worker = OutboxWorker(
        outbox,
        registry,
        worker_id="worker-heartbeat",
        lease_seconds=1,
    )
    worker.poll_once()

    assert outbox.renewed
    assert outbox.acked == [("job-1", "worker-heartbeat")]


def test_graceful_stop_does_not_claim_jobs_it_cannot_process():
    jobs = [_job(job_id="job-1"), _job(job_id="job-2")]
    outbox = FakeOutbox(jobs)
    registry = OutboxHandlerRegistry()
    processed = []

    def handler(job):
        processed.append(job.job_id)
        worker.stop()

    registry.register("test.echo", handler)
    worker = OutboxWorker(outbox, registry, worker_id="worker-stop", batch_size=10)
    worker.poll_once()

    assert processed == ["job-1"]
    assert len(outbox.acked) == 1
    assert [job.job_id for job in outbox.jobs] == ["job-2"]



def test_security_telemetry_enqueues_outbox_delivery(monkeypatch, tmp_path):
    import shield.persistence.outbox as outbox_module
    import shield.persistence.postgres as postgres_module

    store = object()
    captured = []

    class RecordingOutbox:
        def __init__(self, supplied_store):
            assert supplied_store is store

        def enqueue(self, topic, aggregate_id, payload):
            captured.append((topic, aggregate_id, payload))
            return "job-audit-1"

    monkeypatch.setattr(postgres_module, "get_postgres_store", lambda: store)
    monkeypatch.setattr(outbox_module, "PostgresOutbox", RecordingOutbox)

    event = SecurityEvent(
        event_id="evt-outbox-unit",
        timestamp=datetime.now(timezone.utc),
        event_type=EventType.AUTHORIZATION_DECISION,
        source_agent=AgentId.RESEARCH_01,
        target_agent=AgentId.RESEARCH_01,
        request_id="req-outbox-unit",
        task_id="task-outbox-unit",
        action=ActionName.RESEARCH_SEARCH,
        resource=ResourceName.RESEARCH_DATA,
        policy_decision=AuthorizationDecision.ALLOW,
    )
    write_event(event, log_path=tmp_path / "audit.jsonl")

    assert len(captured) == 1
    topic, aggregate_id, payload = captured[0]
    assert topic == "security.event.persist"
    assert aggregate_id == event.event_id
    assert payload["event_id"] == event.event_id
    assert payload["policy_decision"] == "ALLOW"



def test_permanent_handler_error_dead_letters_without_retry():
    outbox = FakeOutbox([_job()])
    registry = OutboxHandlerRegistry()

    def reject(_job):
        raise PermanentOutboxError("invalid event schema")

    registry.register("test.echo", reject)
    worker = OutboxWorker(outbox, registry, worker_id="worker-invalid")
    worker.poll_once()

    assert outbox.dead[0][0:2] == ("job-1", "worker-invalid")
    assert "invalid event schema" in outbox.dead[0][2]
    assert not outbox.failed
