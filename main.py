"""
main.py — MDM Server entry point

Starts the FastAPI application and wires up:
  - CA initialization (generates CA if not present)
  - Database initialization
  - All MDM endpoints
  - A minimal health/status API

Run with:
  uvicorn main:app --host 0.0.0.0 --port 443 \
    --ssl-keyfile ./certs/server.key \
    --ssl-certfile ./certs/server.crt

Or for development (HTTP, non-TLS):
  uvicorn main:app --host 0.0.0.0 --port 8080 --reload
"""

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.responses import JSONResponse

from config import settings
from core.ca import ca
from db.store import init_db, list_devices
from endpoints.discovery  import router as discovery_router
from endpoints.policy     import router as policy_router
from endpoints.enrollment import router as enrollment_router
from endpoints.management import router as management_router

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(name)s — %(message)s",
)
logger = logging.getLogger(__name__)


# ------------------------------------------------------------------
# Startup / shutdown
# ------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("=== MDM Server starting up ===")
    ca.initialize()         # Load or generate CA
    await init_db()         # Create tables
    logger.info(f"Listening on {settings.mdm_server_fqdn}")
    yield
    logger.info("=== MDM Server shutting down ===")


# ------------------------------------------------------------------
# App
# ------------------------------------------------------------------

app = FastAPI(
    title="MDM Server",
    description="Custom Windows MDM server — MS-MDE2 + OMA-DM + CSP",
    version="0.1.0",
    lifespan=lifespan,
    docs_url="/admin/docs",   # Swagger UI (useful during development)
    redoc_url=None,
)

# MDM protocol endpoints
app.include_router(discovery_router)
app.include_router(policy_router)
app.include_router(enrollment_router)
app.include_router(management_router)


# ------------------------------------------------------------------
# Admin / utility routes
# ------------------------------------------------------------------

@app.get("/health")
async def health():
    """Quick liveness check — useful for load balancers."""
    return {"status": "ok", "fqdn": settings.mdm_server_fqdn}


@app.get("/admin/devices")
async def admin_list_devices():
    """List all enrolled devices."""
    devices = await list_devices()
    return [
        {
            "id":          d.id,
            "name":        d.name,
            "username":    d.username,
            "os_edition":  d.os_edition,
            "enrolled_at": d.enrolled_at.isoformat() if d.enrolled_at else None,
            "last_seen":   d.last_seen.isoformat() if d.last_seen else None,
        }
        for d in devices
    ]


@app.get("/admin/ca-cert")
async def admin_ca_cert():
    """Download the CA certificate in PEM format for distribution to devices."""
    return Response(
        content=ca.ca_cert_pem(),
        media_type="application/x-pem-file",
        headers={"Content-Disposition": "attachment; filename=mdm-ca.crt"},
    )

# late import to avoid circular at module level
from fastapi.responses import Response
