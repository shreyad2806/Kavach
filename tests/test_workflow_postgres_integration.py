"""Real-PostgreSQL coverage for durable workflow lifecycle state.

Set KAVACH_TEST_DATABASE_URL (or DATABASE_URL) to an isolated PostgreSQL
database to run these tests. They are skipped in environments without one.
"""
import json
import os
import threading
import uuid
import pytest

from agents.supervisor.service import WorkflowSupervisor, _WorkflowStopped
from agents.supervisor.models import WorkflowStatus
from shield.persistence.postgres import PostgresStore
from shield.persistence.workflows import WorkflowRepository, WorkflowTransitionConflict
from shield.runtime.services import reset_shield_runtime


@pytest.fixture(autouse=True)
def clean_shield_runtime():
    reset_shield_runtime()
    yield
    reset_shield_runtime()


@pytest.fixture(scope="module")
def postgres_store():
    dsn = os.environ.get("KAVACH_TEST_DATABASE_URL") or os.environ.get("DATABASE_URL")
    if not dsn:
        pytest.skip("real PostgreSQL integration database is not configured")
    store = PostgresStore(dsn, min_size=1, max_size=4)
    yield store
    store.close()


def test_workflow_survives_supervisor_recreation(postgres_store):
    repository = WorkflowRepository(postgres_store)
    first = WorkflowSupervisor(repository=repository)
    workflow_id = first.create_workflow(f"durability-{uuid.uuid4().hex}")

    # A new supervisor/process view must hydrate the CREATED workflow and its
    # append-only lifecycle event rather than returning 404.
    restarted = WorkflowSupervisor(repository=WorkflowRepository(postgres_store))
    loaded = restarted.get_workflow(workflow_id)
    assert loaded.status == WorkflowStatus.CREATED
    assert loaded.events[0].event_type.value == "WORKFLOW_CREATED"

    completed = restarted.start_workflow(workflow_id)
    assert completed.status == WorkflowStatus.COMPLETED

    after_execution = WorkflowSupervisor(repository=WorkflowRepository(postgres_store))
    recovered = after_execution.get_workflow(workflow_id)
    assert recovered.status == WorkflowStatus.COMPLETED
    assert recovered.result
    assert recovered.phases
    assert recovered.events[-1].event_type.value == "WORKFLOW_COMPLETED"


def test_concurrent_start_uses_database_compare_and_set(postgres_store):
    repository_a = WorkflowRepository(postgres_store)
    supervisor_a = WorkflowSupervisor(repository=repository_a)
    workflow_id = supervisor_a.create_workflow(f"cas-{uuid.uuid4().hex}")

    # The second supervisor has a stale CREATED snapshot, simulating a second
    # API process. PostgreSQL must reject its duplicate CREATED -> RUNNING CAS.
    supervisor_b = WorkflowSupervisor(repository=WorkflowRepository(postgres_store))
    supervisor_a.start_workflow_async(workflow_id)
    with pytest.raises((WorkflowTransitionConflict, RuntimeError)):
        supervisor_b.start_workflow_async(workflow_id)
    supervisor_a.wait_for_completion(workflow_id, timeout=30)


def test_stale_running_workflow_is_failed_without_replay(postgres_store):
    repository = WorkflowRepository(postgres_store)
    supervisor = WorkflowSupervisor(repository=repository)
    workflow_id = supervisor.create_workflow(f"recovery-{uuid.uuid4().hex}")

    stale_result = {
        "result": None,
        "current_agent": "coding",
        "heartbeat_at": "2000-01-01T00:00:00+00:00",
        "phases": [],
    }
    with postgres_store.connection() as conn, conn.cursor() as cur:
        cur.execute(
            """UPDATE workflows
               SET status='RUNNING', started_at=now() - interval '1 hour',
                   result=%s::jsonb
               WHERE workflow_id=%s""",
            (json.dumps(stale_result), workflow_id),
        )
        conn.commit()

    recovered_repository = WorkflowRepository(postgres_store)
    recovered = recovered_repository.get(workflow_id)
    assert recovered.status == WorkflowStatus.FAILED
    assert "automatic replay is disabled" in recovered.error
    assert recovered.events[-1].event_type.value == "WORKFLOW_FAILED"
    assert recovered.events[-1].detail["recovered_after_restart"] is True


def test_stop_request_is_visible_across_supervisors(postgres_store):
    repository_a = WorkflowRepository(postgres_store)
    supervisor_a = WorkflowSupervisor(repository=repository_a)
    workflow_id = supervisor_a.create_workflow(f"stop-signal-{uuid.uuid4().hex}")
    # This process view intentionally becomes stale before the other process starts it.
    supervisor_b = WorkflowSupervisor(repository=WorkflowRepository(postgres_store))

    entered = threading.Event()
    release = threading.Event()

    def wait_for_stop(workflow):
        entered.set()
        assert release.wait(timeout=10)
        if supervisor_a._stop_check_for(workflow.workflow_id)():
            raise _WorkflowStopped()

    supervisor_a._execute = wait_for_stop
    supervisor_a.start_workflow_async(workflow_id)
    assert entered.wait(timeout=10)

    supervisor_b.stop_workflow(workflow_id)
    assert repository_a.stop_requested(workflow_id) is True
    release.set()

    stopped = supervisor_a.wait_for_completion(workflow_id, timeout=10)
    assert stopped.status == WorkflowStatus.STOPPED
    assert repository_a.stop_requested(workflow_id) is False

