from dotenv import load_dotenv
load_dotenv()

from fastapi import FastAPI
from kavach_logger import get_logger

from api.routes.agents import router as agents_router
from api.routes.artifacts import router as artifacts_router
from api.routes.authorize import router as authorize_router
from api.routes.dashboard import router as dashboard_router
from api.routes.events import router as events_router
from api.routes.incidents import router as incidents_router
from api.routes.policies import router as policies_router
from api.routes.workflows import router as workflows_router
from sandbox.runtime.kavach_guard import configure_all_guards
from shield.runtime.services import get_runtime
from shield.persistence.postgres import get_postgres_store, close_postgres_store

log = get_logger("kavach.api")

app = FastAPI(title="Kavach API", version="1.0.0")


@app.on_event("startup")
async def _startup():
    # If DATABASE_URL is configured, validate connectivity and apply the
    # checked-in baseline migration before accepting control-plane traffic.
    # A configured-but-unavailable database must never degrade to memory.
    store = get_postgres_store()
    if store is not None:
        store.ping()
    configure_all_guards(get_runtime())
    log.info("Kavach API starting up")


@app.on_event("shutdown")
async def _shutdown():
    # Close the shared PostgreSQL pool cleanly during Render restarts/deploys.
    close_postgres_store()
    log.info("Kavach API shutting down")


@app.get("/health")
async def health():
    """Liveness only: confirms the API process can answer requests."""
    return {"status": "ok"}


@app.get("/ready")
async def readiness():
    """Readiness verifies configured durable storage before traffic is routed."""
    store = get_postgres_store()
    if store is not None:
        try:
            store.ping()
        except Exception:
            from fastapi import HTTPException
            raise HTTPException(status_code=503, detail="PostgreSQL is unavailable")
    return {
        "status": "ready",
        "persistence": "postgres" if store is not None else "ephemeral",
    }


app.include_router(artifacts_router, prefix="/artifacts")
app.include_router(authorize_router, prefix="/authorize")
app.include_router(agents_router, prefix="/agents")
app.include_router(incidents_router, prefix="/incidents")
app.include_router(events_router, prefix="/events")
app.include_router(policies_router, prefix="/policies")
app.include_router(dashboard_router, prefix="/dashboard")
app.include_router(workflows_router, prefix="/workflows")
