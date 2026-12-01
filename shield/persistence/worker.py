"""Independent PostgreSQL outbox worker.

Delivery is at-least-once. Every handler must therefore be idempotent using
the stable OutboxJob.job_id or a domain event ID in its payload. Authorization
and scanner execution are deliberately not hosted in this worker.
"""
from __future__ import annotations

import logging
import os
from datetime import datetime
import signal
import socket
import threading
import time
import uuid
from collections.abc import Callable
from typing import Any

from shield.persistence.outbox import OutboxJob, PostgresOutbox
from shield.persistence.postgres import close_postgres_store, get_postgres_store

logger = logging.getLogger("kavach.outbox")


class PermanentOutboxError(ValueError):
    """A malformed or unsupported job that must not consume retry attempts."""


class OutboxHandlerRegistry:
    """Explicit allowlist mapping durable topics to trusted Python handlers."""

    def __init__(self) -> None:
        self._handlers: dict[str, Callable[[OutboxJob], None]] = {}

    def register(self, topic: str, handler: Callable[[OutboxJob], None]) -> None:
        normalized = topic.strip()
        if not normalized:
            raise ValueError("handler topic is required")
        if normalized in self._handlers:
            raise ValueError(f"outbox handler already registered for {normalized!r}")
        if not callable(handler):
            raise TypeError("outbox handler must be callable")
        self._handlers[normalized] = handler

    def resolve(self, topic: str) -> Callable[[OutboxJob], None] | None:
        return self._handlers.get(topic)

    @property
    def topics(self) -> tuple[str, ...]:
        return tuple(sorted(self._handlers))


class SecurityEventPersistHandler:
    """Idempotently materialize an authorization event into security_events."""

    REQUIRED_FIELDS = (
        "event_id",
        "timestamp",
        "event_type",
        "policy_decision",
        "source_agent",
        "target_agent",
        "request_id",
        "task_id",
    )

    def __init__(self, store) -> None:
        self._store = store

    def __call__(self, job: OutboxJob) -> None:
        payload = job.payload
        missing = [field for field in self.REQUIRED_FIELDS if not payload.get(field)]
        if missing:
            raise PermanentOutboxError(
                "security event payload is missing required fields: "
                + ", ".join(missing)
            )
        if payload.get("policy_decision") not in {"ALLOW", "DENY"}:
            raise PermanentOutboxError(
                "security event policy_decision must be ALLOW or DENY"
            )

        import json

        try:
            occurred_at = datetime.fromisoformat(
                payload["timestamp"].replace("Z", "+00:00")
            )
        except (TypeError, ValueError) as exc:
            raise PermanentOutboxError("security event timestamp is invalid") from exc
        if occurred_at.tzinfo is None:
            raise PermanentOutboxError(
                "security event timestamp must include a timezone"
            )

        with self._store.connection() as conn, conn.cursor() as cur:
            cur.execute(
                """INSERT INTO security_events
                   (event_id, occurred_at, workflow_id, event_type,
                    policy_decision, source_agent, target_agent,
                    request_id, task_id, payload)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)
                   ON CONFLICT (event_id) DO NOTHING""",
                (
                    payload["event_id"],
                    occurred_at,
                    payload.get("workflow_id"),
                    payload["event_type"],
                    payload["policy_decision"],
                    payload["source_agent"],
                    payload["target_agent"],
                    payload["request_id"],
                    payload["task_id"],
                    json.dumps(payload),
                ),
            )
            conn.commit()


def build_default_registry(store) -> OutboxHandlerRegistry:
    """Build the worker's safe built-in topic allowlist."""
    registry = OutboxHandlerRegistry()
    registry.register("security.event.persist", SecurityEventPersistHandler(store))
    return registry


class OutboxWorker:
    """Poll, lease, dispatch and settle durable jobs from PostgreSQL."""

    def __init__(
        self,
        outbox: PostgresOutbox,
        handlers: OutboxHandlerRegistry,
        *,
        worker_id: str | None = None,
        batch_size: int = 10,
        poll_interval: float = 1.0,
        lease_seconds: int | None = None,
    ) -> None:
        if batch_size < 1:
            raise ValueError("batch_size must be positive")
        if poll_interval <= 0:
            raise ValueError("poll_interval must be positive")
        self.outbox = outbox
        self.handlers = handlers
        self.worker_id = worker_id or (
            f"{socket.gethostname()}-{os.getpid()}-{uuid.uuid4().hex[:8]}"
        )
        self.batch_size = batch_size
        self.poll_interval = poll_interval
        self.lease_seconds = lease_seconds or outbox.lease_seconds
        if self.lease_seconds < 1:
            raise ValueError("lease_seconds must be positive")
        self._stop = threading.Event()

    def stop(self) -> None:
        """Request graceful shutdown after the current handler settles."""
        self._stop.set()

    def poll_once(self) -> int:
        """Process up to batch_size jobs without holding idle leases."""
        processed = 0
        while processed < self.batch_size and not self._stop.is_set():
            # Claim one at a time because this worker executes handlers
            # synchronously. Claiming a large batch would start every lease
            # before later jobs begin processing, allowing idle leases to
            # expire while waiting behind a slow handler.
            jobs = self.outbox.claim(self.worker_id, limit=1)
            if not jobs:
                break
            self._process(jobs[0])
            processed += 1
        return processed

    def run_forever(self) -> None:
        logger.info(
            "outbox worker started",
            extra={
                "worker_id": self.worker_id,
                "topics": list(self.handlers.topics),
                "batch_size": self.batch_size,
            },
        )
        while not self._stop.is_set():
            claimed = self.poll_once()
            if claimed == 0:
                self._stop.wait(self.poll_interval)
        logger.info("outbox worker stopped", extra={"worker_id": self.worker_id})

    def _process(self, job: OutboxJob) -> None:
        handler = self.handlers.resolve(job.topic)
        if handler is None:
            reason = f"No trusted handler registered for outbox topic {job.topic!r}"
            self.outbox.dead_letter(job.job_id, self.worker_id, reason)
            logger.error(
                "outbox job dead-lettered: handler missing",
                extra={"worker_id": self.worker_id, "job_id": job.job_id, "topic": job.topic},
            )
            return

        lease_lost = threading.Event()
        heartbeat_stop = threading.Event()
        heartbeat = threading.Thread(
            target=self._heartbeat,
            args=(job, lease_lost, heartbeat_stop),
            name=f"outbox-lease-{job.job_id[:8]}",
            daemon=True,
        )
        heartbeat.start()
        started = time.monotonic()
        try:
            # Handler implementations must be idempotent: a process can die
            # after the side effect commits but before acknowledgement.
            handler(job)
        except PermanentOutboxError as exc:
            settled = self.outbox.dead_letter(
                job.job_id, self.worker_id, str(exc)
            )
            logger.error(
                "outbox job rejected as permanently invalid",
                extra={
                    "worker_id": self.worker_id,
                    "job_id": job.job_id,
                    "topic": job.topic,
                    "settled": settled,
                },
            )
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
            settled = self.outbox.fail(job.job_id, self.worker_id, error)
            logger.exception(
                "outbox handler failed",
                extra={
                    "worker_id": self.worker_id,
                    "job_id": job.job_id,
                    "topic": job.topic,
                    "attempt": job.attempts,
                    "settled": settled,
                    "lease_lost": lease_lost.is_set(),
                },
            )
        else:
            settled = self.outbox.acknowledge(job.job_id, self.worker_id)
            if not settled:
                logger.error(
                    "outbox handler completed after lease ownership was lost; "
                    "the job may be delivered again",
                    extra={
                        "worker_id": self.worker_id,
                        "job_id": job.job_id,
                        "topic": job.topic,
                        "lease_lost": lease_lost.is_set(),
                    },
                )
            else:
                logger.info(
                    "outbox job completed",
                    extra={
                        "worker_id": self.worker_id,
                        "job_id": job.job_id,
                        "topic": job.topic,
                        "attempt": job.attempts,
                        "duration_ms": round((time.monotonic() - started) * 1000),
                    },
                )
        finally:
            heartbeat_stop.set()
            heartbeat.join(timeout=max(1.0, self.lease_seconds / 2))

    def _heartbeat(
        self,
        job: OutboxJob,
        lease_lost: threading.Event,
        stop: threading.Event,
    ) -> None:
        interval = max(0.25, self.lease_seconds / 3)
        while not stop.wait(interval):
            try:
                if not self.outbox.extend_lease(job.job_id, self.worker_id):
                    lease_lost.set()
                    logger.warning(
                        "outbox lease ownership lost",
                        extra={
                            "worker_id": self.worker_id,
                            "job_id": job.job_id,
                            "topic": job.topic,
                        },
                    )
                    return
            except Exception:
                # A transient DB error does not prove the lease was stolen.
                # Retry on the next heartbeat; acknowledgement remains guarded
                # by worker ownership in PostgreSQL.
                logger.exception(
                    "outbox lease renewal failed",
                    extra={"worker_id": self.worker_id, "job_id": job.job_id},
                )


def main() -> None:
    """CLI entrypoint: python -m shield.persistence.worker."""
    store = get_postgres_store()
    if store is None:
        raise RuntimeError("DATABASE_URL is required to run the Kavach outbox worker")

    outbox = PostgresOutbox(
        store,
        max_attempts=int(os.getenv("KAVACH_OUTBOX_MAX_ATTEMPTS", "8")),
        lease_seconds=int(os.getenv("KAVACH_OUTBOX_LEASE_SECONDS", "300")),
    )
    worker = OutboxWorker(
        outbox,
        build_default_registry(store),
        batch_size=int(os.getenv("KAVACH_OUTBOX_BATCH_SIZE", "10")),
        poll_interval=float(os.getenv("KAVACH_OUTBOX_POLL_INTERVAL_SECONDS", "1")),
    )

    def request_stop(signum: int, _frame: Any) -> None:
        logger.info("outbox worker received shutdown signal", extra={"signal": signum})
        worker.stop()

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)
    try:
        worker.run_forever()
    finally:
        close_postgres_store()


if __name__ == "__main__":
    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    main()
