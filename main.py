"""
main.py — MDM Server entry point

Run with:
  uvicorn main:app --host 0.0.0.0 --port 443 \
    --ssl-keyfile ./certs/server.key \
    --ssl-certfile ./certs/server.crt

Or for development (HTTP, no TLS):
  uvicorn main:app --host 0.0.0.0 --port 8080 --reload
"""

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.responses import Response

from config import settings
from core.ca import ca
from db.store import init_db, list_devices, get_device_compliance, AsyncSessionLocal
from db.seed import seed_baseline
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

    ca.initialize()      # Load or generate CA keypair
    await init_db()      # Create tables (idempotent)

    # Seed baseline — inserts 'Win11 Security Core' if not present.
    # Safe to run on every startup.
    async with AsyncSessionLocal() as session:
        await seed_baseline(session)

    # In-memory CmdID → baseline_policy_id map.
    # Persists across sync sessions within one server run.
    # Maps device_id → {cmd_id_str: baseline_policy_id}
    app.state.cmd_policy_map = {}

    logger.info(f"Listening on https://{settings.mdm_server_fqdn}")
    yield
    logger.info("=== MDM Server shutting down ===")


# ------------------------------------------------------------------
# App
# ------------------------------------------------------------------

app = FastAPI(
    title="MDM Server",
    description="Custom Windows MDM — MS-MDE2 enrollment + OMA-DM CSP delivery",
    version="0.2.0",
    lifespan=lifespan,
    docs_url="/admin/docs",
    redoc_url=None,
)

# MS-MDE2 enrollment endpoints
app.include_router(discovery_router)
app.include_router(policy_router)
app.include_router(enrollment_router)

# OMA-DM management endpoint
app.include_router(management_router)


# ------------------------------------------------------------------
# Admin endpoints
# ------------------------------------------------------------------

@app.get("/health")
async def health():
    """Liveness check."""
    return {"status": "ok"}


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


@app.get("/admin/devices/{device_id}/compliance")
async def admin_device_compliance(device_id: str):
    """
    Show baseline compliance state for a single device.
    Returns per-policy status so you can see exactly which CSPs
    have been applied, are pending, or failed.
    """
    return await get_device_compliance(device_id)


@app.get("/admin/ca-cert")
async def admin_ca_cert():
    """Download the CA certificate (PEM) for distribution to devices."""
    return Response(
        content=ca.ca_cert_pem(),
        media_type="application/x-pem-file",
        headers={"Content-Disposition": "attachment; filename=mdm-ca.crt"},
    )
