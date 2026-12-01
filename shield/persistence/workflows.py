"""PostgreSQL repository for durable workflow lifecycle state.

Workflow execution is intentionally not replayed after a process crash: agent
operations can have external side effects. Interrupted RUNNING workflows are
marked FAILED with an explicit recovery reason; operators may create a new run.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from agents.supervisor.models import (
    PhaseRun,
    Workflow,
    WorkflowEvent,
    WorkflowEventType,
    WorkflowStatus,
)


class WorkflowTransitionConflict(RuntimeError):
    """A workflow lifecycle transition lost a concurrent compare-and-set."""


def _json_value(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.isoformat()
    if hasattr(value, "value"):
        return value.value
    raise TypeError(f"Cannot serialize {type(value).__name__} to workflow JSON")


def _decode_json(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        return json.loads(value or "{}")
    return {}


class WorkflowRepository:
    """Persists workflow snapshots and append-only lifecycle events."""

    def __init__(self, store) -> None:
        self._store = store
        self.recover_interrupted()

    @staticmethod
    def _db_status(status: WorkflowStatus) -> str:
        # STOPPING is an in-process cooperative state; the v1 schema only
        # persists RUNNING. Recovery turns it into FAILED on process restart.
        return "RUNNING" if status == WorkflowStatus.STOPPING else status.value

    @staticmethod
    def _snapshot(workflow: Workflow) -> dict[str, Any]:
        return {
            "result": workflow.result,
            "current_agent": workflow.current_agent,
            "heartbeat_at": datetime.now(timezone.utc).isoformat(),
            "phases": [
                {
                    "agent": phase.agent,
                    "status": phase.status.value,
                    "started_at": phase.started_at.isoformat(),
                    "completed_at": phase.completed_at.isoformat() if phase.completed_at else None,
                    "error": phase.error,
                }
                for phase in workflow.phases
            ],
        }

    @staticmethod
    def _event_detail(event: WorkflowEvent) -> dict[str, Any]:
        return {"agent": event.agent, **event.detail}

    def _insert_event(self, cur, workflow: Workflow, event: WorkflowEvent) -> None:
        cur.execute(
            """INSERT INTO workflow_events
               (event_id, workflow_id, occurred_at, event_type, status, detail)
               VALUES (%s, %s, %s, %s, %s, %s::jsonb)""",
            (
                event.event_id,
                workflow.workflow_id,
                event.timestamp,
                event.event_type.value,
                self._db_status(workflow.status),
                json.dumps(self._event_detail(event), default=_json_value),
            ),
        )

    def create(self, workflow: Workflow, event: WorkflowEvent) -> None:
        with self._store.connection() as conn, conn.cursor() as cur:
            cur.execute(
                """INSERT INTO workflows
                   (workflow_id, task, status, created_at, started_at,
                    completed_at, error, result)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s::jsonb)""",
                (
                    workflow.workflow_id, workflow.task, self._db_status(workflow.status),
                    workflow.created_at, workflow.started_at, workflow.completed_at,
                    workflow.error, json.dumps(self._snapshot(workflow), default=_json_value),
                ),
            )
            self._insert_event(cur, workflow, event)
            conn.commit()

    def save(
        self,
        workflow: Workflow,
        event: WorkflowEvent,
        *,
        expected_status: WorkflowStatus | None = None,
    ) -> None:
        where = "workflow_id=%s"
        params: list[Any] = [
            self._db_status(workflow.status),
            workflow.started_at,
            workflow.completed_at,
            workflow.error,
            json.dumps(self._snapshot(workflow), default=_json_value),
            workflow.workflow_id,
        ]
        if expected_status is not None:
            where += " AND status=%s"
            params.append(self._db_status(expected_status))
        with self._store.connection() as conn, conn.cursor() as cur:
            cur.execute(
                f"""UPDATE workflows
                    SET status=%s, started_at=%s, completed_at=%s, error=%s,
                        result=%s::jsonb, version=version+1
                    WHERE {where}
                    RETURNING workflow_id""",
                tuple(params),
            )
            if cur.fetchone() is None:
                conn.rollback()
                if expected_status is not None:
                    raise WorkflowTransitionConflict(
                        f"Workflow {workflow.workflow_id} is no longer {expected_status.value}"
                    )
                raise KeyError(f"Workflow {workflow.workflow_id} no longer exists")
            self._insert_event(cur, workflow, event)
            conn.commit()

    def get(self, workflow_id: str) -> Workflow | None:
        with self._store.connection() as conn, conn.cursor() as cur:
            cur.execute(
                """SELECT workflow_id, task, status, created_at, started_at,
                          completed_at, error, result
                   FROM workflows WHERE workflow_id=%s""",
                (workflow_id,),
            )
            row = cur.fetchone()
            if row is None:
                return None
            cur.execute(
                """SELECT event_id, workflow_id, occurred_at, event_type, detail
                   FROM workflow_events WHERE workflow_id=%s
                   ORDER BY occurred_at ASC, event_id ASC""",
                (workflow_id,),
            )
            event_rows = cur.fetchall()

        snapshot = _decode_json(row[7])
        phases = []
        for item in snapshot.get("phases", []):
            phases.append(
                PhaseRun(
                    agent=item["agent"],
                    status=WorkflowStatus(item.get("status", "RUNNING")),
                    started_at=datetime.fromisoformat(item["started_at"]),
                    completed_at=(
                        datetime.fromisoformat(item["completed_at"])
                        if item.get("completed_at") else None
                    ),
                    error=item.get("error"),
                )
            )
        events = []
        for item in event_rows:
            detail = _decode_json(item[4])
            events.append(
                WorkflowEvent(
                    event_id=item[0],
                    workflow_id=item[1],
                    timestamp=item[2],
                    event_type=WorkflowEventType(item[3]),
                    agent=detail.pop("agent", None),
                    detail=detail,
                )
            )
        return Workflow(
            workflow_id=row[0],
            task=row[1],
            status=WorkflowStatus(row[2]),
            created_at=row[3],
            started_at=row[4],
            completed_at=row[5],
            error=row[6],
            result=snapshot.get("result"),
            current_agent=snapshot.get("current_agent"),
            phases=phases,
            events=events,
        )

    def list_all(self) -> list[Workflow]:
        with self._store.connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT workflow_id FROM workflows ORDER BY created_at DESC")
            ids = [row[0] for row in cur.fetchall()]
        return [workflow for workflow_id in ids if (workflow := self.get(workflow_id))]

    def stop_requested(self, workflow_id: str) -> bool:
        """Read a cooperative stop request written by any API process."""
        with self._store.connection() as conn, conn.cursor() as cur:
            cur.execute(
                """SELECT EXISTS (
                       SELECT 1
                       FROM workflows w
                       WHERE w.workflow_id=%s AND w.status='RUNNING'
                         AND EXISTS (
                             SELECT 1 FROM workflow_events e
                             WHERE e.workflow_id=w.workflow_id
                               AND e.event_type='WORKFLOW_STOP_REQUESTED'
                         )
                   )""",
                (workflow_id,),
            )
            return bool(cur.fetchone()[0])

    def recover_interrupted(self) -> int:
        """Fail interrupted runs without replaying potentially side-effecting work."""
        message = (
            "Workflow interrupted by process restart; automatic replay is disabled "
            "to prevent duplicate agent side effects. Create a new workflow to retry."
        )
        with self._store.connection() as conn, conn.cursor() as cur:
            cur.execute(
                """UPDATE workflows
                   SET status='FAILED', completed_at=now(), error=%s,
                       version=version+1
                   WHERE status IN ('RUNNING', 'QUEUED')
                     AND COALESCE(
                         NULLIF(result->>'heartbeat_at', '')::timestamptz,
                         started_at
                     ) < now() - interval '30 minutes'
                   RETURNING workflow_id""",
                (message,),
            )
            workflow_ids = [row[0] for row in cur.fetchall()]
            for workflow_id in workflow_ids:
                cur.execute(
                    """INSERT INTO workflow_events
                       (event_id, workflow_id, occurred_at, event_type, status, detail)
                       VALUES (%s, %s, now(), 'WORKFLOW_FAILED', 'FAILED', %s::jsonb)""",
                    (
                        f"wev-recovery-{workflow_id}-{int(datetime.now(timezone.utc).timestamp())}",
                        workflow_id,
                        json.dumps({"error": message, "recovered_after_restart": True}),
                    ),
                )
            conn.commit()
        return len(workflow_ids)
