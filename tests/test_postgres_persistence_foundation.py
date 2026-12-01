from pathlib import Path

from shield.persistence import postgres


class _Cursor:
    def __init__(self):
        self.executed = []

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def execute(self, sql):
        self.executed.append(sql)

    def fetchone(self):
        return (1,)


class _Connection:
    def __init__(self):
        self.cursor_instance = _Cursor()
        self.committed = False

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def cursor(self):
        return self.cursor_instance

    def commit(self):
        self.committed = True


class _Pool:
    instances = []

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.connection_instance = _Connection()
        self.opened = False
        self.closed = False
        self.__class__.instances.append(self)

    def open(self, **kwargs):
        self.opened = True

    def connection(self):
        return self.connection_instance

    def close(self):
        self.closed = True


def test_postgres_store_applies_checked_in_migration(monkeypatch, tmp_path):
    migration = tmp_path / "001.sql"
    migration.write_text("CREATE TABLE durable_test (id integer);", encoding="utf-8")
    monkeypatch.setattr(postgres, "_MIGRATION_PATH", migration)
    monkeypatch.setattr(postgres, "ConnectionPool", _Pool)

    store = postgres.PostgresStore("postgresql://test/db")

    pool = _Pool.instances[-1]
    assert pool.opened
    assert pool.connection_instance.cursor_instance.executed == [
        "CREATE TABLE durable_test (id integer);"
    ]
    assert pool.connection_instance.committed
    assert store.ping() is True

    store.close()
    assert pool.closed


def test_postgres_store_rejects_empty_dsn():
    try:
        postgres.PostgresStore(" ")
    except ValueError as exc:
        assert "DATABASE_URL" in str(exc)
    else:
        raise AssertionError("empty DSN must be rejected")


def test_schema_contains_durable_security_and_outbox_tables():
    schema = (
        Path(__file__).resolve().parents[1]
        / "migrations"
        / "postgres"
        / "001_durable_security_state.sql"
    ).read_text(encoding="utf-8")

    for table in (
        "shield_agents",
        "security_incidents",
        "security_events",
        "workflows",
        "workflow_events",
        "kavach_job_outbox",
    ):
        assert f"CREATE TABLE IF NOT EXISTS {table}" in schema

    assert "FOR UPDATE SKIP LOCKED" not in schema  # worker claim query belongs to the worker
    assert "ON CONFLICT (version) DO NOTHING" in schema
