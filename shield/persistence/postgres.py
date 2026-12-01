"""PostgreSQL connection pool and schema bootstrap for Kavach.

The module deliberately has no in-memory fallback. If DATABASE_URL is set and
PostgreSQL cannot be reached or migrated, startup fails instead of silently
running with ephemeral security state.
"""

from __future__ import annotations

import os
from pathlib import Path
from threading import Lock

from psycopg_pool import ConnectionPool

_MIGRATION_PATH = (
    Path(__file__).resolve().parents[2]
    / "migrations"
    / "postgres"
    / "001_durable_security_state.sql"
)


class PostgresStore:
    """Small synchronous pool wrapper for the synchronous Shield services."""

    def __init__(self, dsn: str, *, min_size: int = 1, max_size: int = 8) -> None:
        if not dsn or not dsn.strip():
            raise ValueError("DATABASE_URL must be a non-empty PostgreSQL DSN")
        self._pool = ConnectionPool(
            conninfo=dsn,
            min_size=min_size,
            max_size=max_size,
            open=False,
            kwargs={"autocommit": False},
        )
        self._pool.open(wait=True, timeout=10)
        self.apply_migrations()

    def apply_migrations(self) -> None:
        """Apply the checked-in idempotent baseline schema in one transaction."""
        if not _MIGRATION_PATH.is_file():
            raise RuntimeError(f"PostgreSQL migration file is missing: {_MIGRATION_PATH}")
        sql = _MIGRATION_PATH.read_text(encoding="utf-8")
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute(sql)
            conn.commit()

    def connection(self):
        """Borrow a pooled connection; callers own the transaction boundary."""
        return self._pool.connection()

    def ping(self) -> bool:
        with self._pool.connection() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
                return cur.fetchone() == (1,)

    def close(self) -> None:
        self._pool.close()


_store: PostgresStore | None = None
_store_lock = Lock()


def get_postgres_store() -> PostgresStore | None:
    """Return the configured store; None only when DATABASE_URL is absent.

    Callers must decide explicitly whether absence is allowed. A configured
    but unavailable database raises during pool creation and never falls back.
    """
    global _store
    dsn = os.environ.get("DATABASE_URL")
    if not dsn:
        return None
    with _store_lock:
        if _store is None:
            _store = PostgresStore(dsn)
        return _store


def reset_postgres_store_for_tests() -> None:
    """Close and clear the module singleton. Intended for tests only."""
    global _store
    with _store_lock:
        if _store is not None:
            _store.close()
            _store = None


def close_postgres_store() -> None:
    """Close and clear the process singleton during application shutdown."""
    global _store
    with _store_lock:
        if _store is not None:
            _store.close()
            _store = None
