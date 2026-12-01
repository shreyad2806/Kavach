"""PostgreSQL-backed adapters for Shield identity and incident services.

These adapters preserve the existing service contracts and Cedar authorization
pipeline. PostgreSQL stores authoritative agent/incident state; it does not
make policy decisions.
"""
from __future__ import annotations

import json

from shield.identity.models import AgentId, AgentIdentity, AgentRole, SecurityState
from shield.identity.service import IdentityService, CANONICAL_AGENTS
from shield.incidents.models import Incident, IncidentStatus
from shield.incidents.service import IncidentService
from shield.gateway.models import AuthorizationResult


class PostgresIdentityService(IdentityService):
    """IdentityService contract backed by the configured PostgreSQL store."""

    def __init__(self, store) -> None:
        self._store = store
        self._registry = {}
        self._seed_and_load()

    def _seed_and_load(self) -> None:
        with self._store.connection() as conn, conn.cursor() as cur:
            for agent_id, spec in CANONICAL_AGENTS.items():
                cur.execute(
                    """INSERT INTO shield_agents(agent_id, role, state)
                       VALUES (%s, %s, %s) ON CONFLICT(agent_id) DO NOTHING""",
                    (agent_id.value, spec["role"].value, spec["status"].value),
                )
            cur.execute("SELECT agent_id, role, state FROM shield_agents")
            rows = cur.fetchall()
            conn.commit()
        self._registry = {
            AgentId(agent_id): AgentIdentity(
                agent_id=AgentId(agent_id),
                role=AgentRole(role),
                state=SecurityState(state),
            )
            for agent_id, role, state in rows
        }

    def reset(self) -> None:
        # Resetting a demo must never erase or reactivate durable security state.
        self._seed_and_load()

    def get_agent(self, agent_id):
        resolved = self._resolve_agent_id(agent_id)
        if resolved is None:
            return None
        with self._store.connection() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT agent_id, role, state FROM shield_agents WHERE agent_id=%s",
                (resolved.value,),
            )
            row = cur.fetchone()
        if row is None:
            return None
        return AgentIdentity(agent_id=AgentId(row[0]), role=AgentRole(row[1]), state=SecurityState(row[2]))

    def list_agents(self):
        with self._store.connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT agent_id, role, state FROM shield_agents ORDER BY agent_id")
            rows = cur.fetchall()
        return [
            AgentIdentity(agent_id=AgentId(a), role=AgentRole(r), state=SecurityState(s))
            for a, r, s in rows
        ]

    def set_state(self, agent_id, state) -> None:
        resolved_id = self._resolve_agent_id(agent_id)
        resolved_state = self._resolve_security_state(state)
        if resolved_id is None:
            raise KeyError(f"Agent '{agent_id}' not found in identity registry.")
        with self._store.connection() as conn, conn.cursor() as cur:
            cur.execute(
                """UPDATE shield_agents
                   SET state=%s, version=version+1, updated_at=now()
                   WHERE agent_id=%s RETURNING agent_id""",
                (resolved_state.value, resolved_id.value),
            )
            if cur.fetchone() is None:
                conn.rollback()
                raise KeyError(f"Agent '{agent_id}' not found in identity registry.")
            conn.commit()


class PostgresIncidentService(IncidentService):
    """IncidentService contract backed by PostgreSQL."""

    def __init__(self, store, threshold=80) -> None:
        super().__init__(threshold=threshold)
        self._store = store

    def create(self, agent_id: AgentId, result: AuthorizationResult) -> Incident:
        incident = super().create(agent_id, result)
        with self._store.connection() as conn, conn.cursor() as cur:
            cur.execute(
                """INSERT INTO security_incidents
                   (incident_id, occurred_at, agent_id, severity, status,
                    reason_codes, request_ids, description)
                   VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s)""",
                (
                    incident.incident_id, incident.timestamp, incident.agent_id.value,
                    incident.severity.value, incident.status.value,
                    json.dumps([x.value for x in incident.reason_codes]),
                    json.dumps(incident.request_ids), incident.description,
                ),
            )
            conn.commit()
        return incident

    def _from_row(self, row) -> Incident:
        from shield.incidents.models import IncidentSeverity
        from shield.gateway.models import ReasonCode
        return Incident(
            incident_id=row[0], timestamp=row[1], agent_id=AgentId(row[2]),
            severity=IncidentSeverity(row[3]), status=IncidentStatus(row[4]),
            reason_codes=[ReasonCode(x) for x in row[5]],
            request_ids=row[6], description=row[7],
        )

    def get(self, incident_id):
        with self._store.connection() as conn, conn.cursor() as cur:
            cur.execute(
                """SELECT incident_id, occurred_at, agent_id, severity, status,
                          reason_codes, request_ids, description
                   FROM security_incidents WHERE incident_id=%s""",
                (incident_id,),
            )
            row = cur.fetchone()
        return self._from_row(row) if row else None

    def list_all(self):
        with self._store.connection() as conn, conn.cursor() as cur:
            cur.execute(
                """SELECT incident_id, occurred_at, agent_id, severity, status,
                          reason_codes, request_ids, description
                   FROM security_incidents ORDER BY occurred_at DESC"""
            )
            rows = cur.fetchall()
        return [self._from_row(row) for row in rows]

    def update_status(self, incident_id, status):
        with self._store.connection() as conn, conn.cursor() as cur:
            cur.execute(
                """UPDATE security_incidents SET status=%s, updated_at=now()
                   WHERE incident_id=%s RETURNING incident_id""",
                (status.value, incident_id),
            )
            if cur.fetchone() is None:
                conn.rollback()
                raise KeyError(f"Incident '{incident_id}' not found.")
            conn.commit()

    def clear(self) -> None:
        # Demo reset is intentionally non-destructive for durable incidents.
        return None
