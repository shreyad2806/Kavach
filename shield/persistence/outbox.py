"""Transactional PostgreSQL outbox primitives.

The worker is deliberately transport-agnostic: domain handlers are registered by
the hosting process. Claims are leased with SKIP LOCKED so multiple workers can
run concurrently without processing the same live lease.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class OutboxJob:
    job_id: str
    topic: str
    aggregate_id: str
    payload: dict[str, Any]
    attempts: int


class PostgresOutbox:
    def __init__(self, store, *, max_attempts: int = 8, lease_seconds: int = 300,
                 base_backoff_seconds: int = 2, max_backoff_seconds: int = 900):
        if max_attempts < 1 or lease_seconds < 1:
            raise ValueError("max_attempts and lease_seconds must be positive")
        if base_backoff_seconds < 0 or max_backoff_seconds < base_backoff_seconds:
            raise ValueError("backoff values must be non-negative and max >= base")
        self.store = store
        self.max_attempts = max_attempts
        self.lease_seconds = lease_seconds
        self.base_backoff_seconds = base_backoff_seconds
        self.max_backoff_seconds = max_backoff_seconds

    def enqueue_in_transaction(
        self,
        cursor,
        topic: str,
        aggregate_id: str,
        payload: dict[str, Any],
    ) -> str:
        """Insert using a caller-owned cursor/transaction.

        Domain services should use this method in the same transaction as the
        state change that requires follow-up work. The caller owns commit or
        rollback; this method never commits independently.
        """
        if not topic.strip() or not aggregate_id.strip():
            raise ValueError("topic and aggregate_id are required")
        cursor.execute(
            """INSERT INTO kavach_job_outbox(topic, aggregate_id, payload)
               VALUES (%s, %s, %s::jsonb) RETURNING job_id""",
            (topic, aggregate_id, json.dumps(payload)),
        )
        return str(cursor.fetchone()[0])

    def enqueue(self, topic: str, aggregate_id: str, payload: dict[str, Any]) -> str:
        """Convenience enqueue for events without a parent domain transaction."""
        with self.store.connection() as conn, conn.cursor() as cur:
            job_id = self.enqueue_in_transaction(cur, topic, aggregate_id, payload)
            conn.commit()
        return job_id

    def claim(self, worker_id: str, *, limit: int = 10) -> list[OutboxJob]:
        if not worker_id.strip() or limit < 1:
            raise ValueError("worker_id and positive limit are required")
        with self.store.connection() as conn, conn.cursor() as cur:
            # A worker may die while holding its final permitted attempt. Do
            # not leave that expired lease permanently stuck in PROCESSING.
            cur.execute(
                """UPDATE kavach_job_outbox
                   SET status='DEAD', locked_at=NULL, locked_by=NULL,
                       last_error=COALESCE(last_error, 'worker lease expired at retry limit'),
                       updated_at=now()
                   WHERE status='PROCESSING' AND attempts >= %s
                     AND locked_at < now() - (%s * interval '1 second')""",
                (self.max_attempts, self.lease_seconds),
            )
            cur.execute(
                """WITH candidates AS (
                       SELECT job_id
                       FROM kavach_job_outbox
                       WHERE ((status IN ('PENDING', 'FAILED') AND available_at <= now())
                          OR (status = 'PROCESSING'
                              AND locked_at < now() - (%s * interval '1 second')))
                         AND attempts < %s
                       ORDER BY available_at, created_at
                       FOR UPDATE SKIP LOCKED
                       LIMIT %s
                   )
                   UPDATE kavach_job_outbox AS job
                   SET status='PROCESSING', locked_at=now(), locked_by=%s,
                       attempts=job.attempts+1, updated_at=now()
                   FROM candidates
                   WHERE job.job_id=candidates.job_id
                   RETURNING job.job_id, job.topic, job.aggregate_id,
                             job.payload, job.attempts""",
                (self.lease_seconds, self.max_attempts, limit, worker_id),
            )
            rows = cur.fetchall()
            conn.commit()
        return [
            OutboxJob(str(row[0]), row[1], row[2],
                      row[3] if isinstance(row[3], dict) else json.loads(row[3]),
                      row[4])
            for row in rows
        ]

    def extend_lease(self, job_id: str, worker_id: str) -> bool:
        """Extend a live worker lease; return False if ownership was lost."""
        with self.store.connection() as conn, conn.cursor() as cur:
            cur.execute(
                """UPDATE kavach_job_outbox
                   SET locked_at=now(), updated_at=now()
                   WHERE job_id=%s AND status='PROCESSING' AND locked_by=%s
                     AND locked_at >= now() - (%s * interval '1 second')
                   RETURNING job_id""",
                (job_id, worker_id, self.lease_seconds),
            )
            changed = cur.fetchone() is not None
            conn.commit()
        return changed

    def dead_letter(self, job_id: str, worker_id: str, error: str) -> bool:
        """Permanently reject a leased job (e.g. an unregistered topic)."""
        return self._finish(
            """UPDATE kavach_job_outbox
               SET status='DEAD', locked_at=NULL, locked_by=NULL,
                   last_error=%s, updated_at=now()
               WHERE job_id=%s AND status='PROCESSING' AND locked_by=%s
                 AND locked_at >= now() - (%s * interval '1 second')""",
            (error[:4000], job_id, worker_id, self.lease_seconds),
        )

    def acknowledge(self, job_id: str, worker_id: str) -> bool:
        return self._finish(
            """UPDATE kavach_job_outbox
               SET status='COMPLETED', locked_at=NULL, locked_by=NULL,
                   last_error=NULL, updated_at=now()
               WHERE job_id=%s AND status='PROCESSING' AND locked_by=%s
                 AND locked_at >= now() - (%s * interval '1 second')""",
            (job_id, worker_id, self.lease_seconds),
        )

    def fail(self, job_id: str, worker_id: str, error: str) -> bool:
        """Schedule exponential retry, or dead-letter after max_attempts."""
        with self.store.connection() as conn, conn.cursor() as cur:
            cur.execute(
                """UPDATE kavach_job_outbox
                   SET status=CASE WHEN attempts >= %s THEN 'DEAD' ELSE 'FAILED' END,
                       available_at=CASE WHEN attempts >= %s THEN available_at
                           ELSE now() + (
                               LEAST(%s, %s * power(2, GREATEST(attempts - 1, 0)))
                               * interval '1 second'
                           ) END,
                       locked_at=NULL, locked_by=NULL, last_error=%s,
                       updated_at=now()
                   WHERE job_id=%s AND status='PROCESSING' AND locked_by=%s
                     AND locked_at >= now() - (%s * interval '1 second')
                   RETURNING job_id""",
                (self.max_attempts, self.max_attempts, self.max_backoff_seconds,
                 self.base_backoff_seconds, error[:4000], job_id, worker_id,
                 self.lease_seconds),
            )
            changed = cur.fetchone() is not None
            conn.commit()
        return changed

    def _finish(self, sql: str, params: tuple) -> bool:
        with self.store.connection() as conn, conn.cursor() as cur:
            cur.execute(sql, params)
            changed = cur.rowcount == 1
            conn.commit()
        return changed

    def dead_letter_count(self) -> int:
        with self.store.connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT count(*) FROM kavach_job_outbox WHERE status='DEAD'")
            return int(cur.fetchone()[0])
