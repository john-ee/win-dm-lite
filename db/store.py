"""
db/store.py — Async database session factory and helper functions.
"""

import datetime
import logging
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession
from sqlalchemy.orm import sessionmaker, selectinload
from sqlalchemy import select

from config import settings
from db.models import Base, Baseline, BaselinePolicy, Device, DeviceBaseline, SyncSession

logger = logging.getLogger(__name__)

engine = create_async_engine(settings.database_url, echo=False)

AsyncSessionLocal = sessionmaker(
    bind=engine, class_=AsyncSession, expire_on_commit=False
)


async def init_db() -> None:
    """Create all tables on startup (idempotent)."""
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    logger.info("Database initialized.")


# ------------------------------------------------------------------
# Device helpers
# ------------------------------------------------------------------

async def upsert_device(device_id: str, **kwargs) -> Device:
    """Insert a new device or update metadata if it already exists."""
    async with AsyncSessionLocal() as session:
        result = await session.execute(
            select(Device).where(Device.id == device_id)
        )
        device = result.scalar_one_or_none()
        if device is None:
            device = Device(id=device_id, **kwargs)
            session.add(device)
        else:
            for k, v in kwargs.items():
                setattr(device, k, v)
        await session.commit()
        await session.refresh(device)
        return device


async def is_device_enrolled(device_id: str) -> bool:
    """
    Return True if this device_id exists and is active.
    Used by the management endpoint to reject unknown devices.
    """
    async with AsyncSessionLocal() as session:
        result = await session.execute(
            select(Device.id)
            .where(Device.id == device_id)
            .where(Device.active == True)
        )
        return result.scalar_one_or_none() is not None


async def touch_device(device_id: str) -> None:
    """Update last_seen timestamp on every sync."""
    async with AsyncSessionLocal() as session:
        result = await session.execute(
            select(Device).where(Device.id == device_id)
        )
        device = result.scalar_one_or_none()
        if device:
            device.last_seen = datetime.datetime.utcnow()
            await session.commit()


async def list_devices() -> list[Device]:
    async with AsyncSessionLocal() as session:
        result = await session.execute(
            select(Device).where(Device.active == True)
        )
        return list(result.scalars().all())


# ------------------------------------------------------------------
# Baseline helpers
# ------------------------------------------------------------------

async def get_active_baseline() -> Baseline | None:
    """Return the active baseline with all its policies loaded."""
    async with AsyncSessionLocal() as session:
        result = await session.execute(
            select(Baseline)
            .options(selectinload(Baseline.policies))
            .where(Baseline.active == True)
        )
        return result.scalar_one_or_none()


async def assign_baseline_to_device(device_id: str) -> int:
    """
    Create DeviceBaseline rows for every policy in the active baseline.
    Called at enrollment time so the device's first sync pushes everything.

    If the device re-enrolls, existing rows are left intact to avoid
    resetting applied policies back to pending unnecessarily.
    Only missing rows are inserted.

    Returns the number of new rows created.
    """
    async with AsyncSessionLocal() as session:
        # Load active baseline with its policies
        result = await session.execute(
            select(Baseline)
            .options(selectinload(Baseline.policies))
            .where(Baseline.active == True)
        )
        baseline = result.scalar_one_or_none()
        if baseline is None:
            logger.warning(
                f"No active baseline found — device {device_id} "
                f"will receive no policies on sync."
            )
            return 0

        # Find which policy IDs this device already has rows for
        existing = await session.execute(
            select(DeviceBaseline.baseline_policy_id)
            .where(DeviceBaseline.device_id == device_id)
        )
        existing_ids = {row[0] for row in existing.fetchall()}

        # Insert only missing rows
        new_rows = 0
        for policy in baseline.policies:
            if policy.id not in existing_ids:
                session.add(DeviceBaseline(
                    device_id=device_id,
                    baseline_policy_id=policy.id,
                    status="pending",
                ))
                new_rows += 1

        await session.commit()
        logger.info(
            f"Assigned {new_rows} baseline policies to device {device_id} "
            f"({len(existing_ids)} already existed)."
        )
        return new_rows


# ------------------------------------------------------------------
# DeviceBaseline helpers — used by the management endpoint
# ------------------------------------------------------------------

async def get_pending_baseline_assignments(device_id: str) -> list[DeviceBaseline]:
    """
    Return all pending DeviceBaseline rows for a device, ordered by
    BaselinePolicy.order so CSPs are pushed in the correct sequence.
    The BaselinePolicy relationship is eagerly loaded.
    """
    async with AsyncSessionLocal() as session:
        result = await session.execute(
            select(DeviceBaseline)
            .options(selectinload(DeviceBaseline.baseline_policy))
            .join(BaselinePolicy,
                  DeviceBaseline.baseline_policy_id == BaselinePolicy.id)
            .where(DeviceBaseline.device_id == device_id)
            .where(DeviceBaseline.status == "pending")
            .order_by(BaselinePolicy.order)
        )
        return list(result.scalars().all())


async def mark_baseline_policy_applied(
    device_id: str, baseline_policy_id: int
) -> None:
    """Mark a DeviceBaseline row as applied after Windows confirms success."""
    async with AsyncSessionLocal() as session:
        result = await session.execute(
            select(DeviceBaseline)
            .where(DeviceBaseline.device_id == device_id)
            .where(DeviceBaseline.baseline_policy_id == baseline_policy_id)
        )
        row = result.scalar_one_or_none()
        if row:
            row.status = "applied"
            row.applied_at = datetime.datetime.utcnow()
            await session.commit()


async def mark_baseline_policy_failed(
    device_id: str, baseline_policy_id: int, failure_code: str = ""
) -> None:
    """
    Mark a DeviceBaseline row as failed after Windows returns a non-2xx status.
    Records the OMA-DM status code and increments the retry counter.
    """
    async with AsyncSessionLocal() as session:
        result = await session.execute(
            select(DeviceBaseline)
            .where(DeviceBaseline.device_id == device_id)
            .where(DeviceBaseline.baseline_policy_id == baseline_policy_id)
        )
        row = result.scalar_one_or_none()
        if row:
            row.status = "failed"
            row.applied_at = datetime.datetime.utcnow()
            row.failure_code = failure_code
            row.retry_count = (row.retry_count or 0) + 1
            await session.commit()


async def mark_baseline_policy_pushed(
    device_id: str, baseline_policy_id: int
) -> None:
    """Update last_pushed_at when a policy is sent to the device."""
    async with AsyncSessionLocal() as session:
        result = await session.execute(
            select(DeviceBaseline)
            .where(DeviceBaseline.device_id == device_id)
            .where(DeviceBaseline.baseline_policy_id == baseline_policy_id)
        )
        row = result.scalar_one_or_none()
        if row:
            row.last_pushed_at = datetime.datetime.utcnow()
            await session.commit()


# ------------------------------------------------------------------
# Compliance helper
# ------------------------------------------------------------------

async def get_device_compliance(device_id: str) -> dict:
    """
    Return a summary of baseline compliance for a device.
    Used by the /admin/devices/{id}/compliance endpoint.
    """
    async with AsyncSessionLocal() as session:
        result = await session.execute(
            select(DeviceBaseline)
            .options(selectinload(DeviceBaseline.baseline_policy))
            .where(DeviceBaseline.device_id == device_id)
        )
        rows = result.scalars().all()

    total   = len(rows)
    applied = sum(1 for r in rows if r.status == "applied")
    failed  = sum(1 for r in rows if r.status == "failed")
    pending = sum(1 for r in rows if r.status == "pending")

    return {
        "device_id": device_id,
        "total":     total,
        "applied":   applied,
        "pending":   pending,
        "failed":    failed,
        "compliant": total > 0 and applied == total,
        "policies":  [
            {
                "name":        r.baseline_policy.name,
                "csp_uri":     r.baseline_policy.csp_uri,
                "status":      r.status,
                "applied_at":  r.applied_at.isoformat() if r.applied_at else None,
                "failure_code": r.failure_code,
                "retry_count": r.retry_count,
            }
            for r in sorted(rows, key=lambda r: r.baseline_policy.order)
        ],
    }


# ------------------------------------------------------------------
# Session log
# ------------------------------------------------------------------

async def log_sync_session(
    device_id: str, session_id: str, msg_id: str, commands_sent: int
) -> None:
    async with AsyncSessionLocal() as session:
        entry = SyncSession(
            device_id=device_id,
            session_id=session_id,
            msg_id=msg_id,
            commands_sent=commands_sent,
        )
        session.add(entry)
        await session.commit()
