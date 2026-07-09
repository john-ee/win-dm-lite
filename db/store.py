"""
db/store.py — Async database session factory and helper functions.
"""

import datetime
import logging
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession
from sqlalchemy.orm import sessionmaker
from sqlalchemy import select

from config import settings
from db.models import Base, Device, Policy, DevicePolicy, SyncSession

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
    async with AsyncSessionLocal() as session:
        result = await session.execute(select(Device).where(Device.id == device_id))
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


async def get_device(device_id: str) -> Device | None:
    async with AsyncSessionLocal() as session:
        result = await session.execute(select(Device).where(Device.id == device_id))
        return result.scalar_one_or_none()


async def touch_device(device_id: str) -> None:
    """Update last_seen timestamp."""
    async with AsyncSessionLocal() as session:
        result = await session.execute(select(Device).where(Device.id == device_id))
        device = result.scalar_one_or_none()
        if device:
            device.last_seen = datetime.datetime.utcnow()
            await session.commit()


async def list_devices() -> list[Device]:
    async with AsyncSessionLocal() as session:
        result = await session.execute(select(Device).where(Device.active == True))
        return list(result.scalars().all())


# ------------------------------------------------------------------
# Policy helpers
# ------------------------------------------------------------------

async def get_pending_policies(device_id: str) -> list[Policy]:
    """Return policies assigned to a device that haven't been applied yet."""
    async with AsyncSessionLocal() as session:
        result = await session.execute(
            select(Policy)
            .join(DevicePolicy, DevicePolicy.policy_id == Policy.id)
            .where(DevicePolicy.device_id == device_id)
            .where(DevicePolicy.status == "pending")
        )
        return list(result.scalars().all())


async def mark_policy_applied(device_id: str, policy_id: int) -> None:
    async with AsyncSessionLocal() as session:
        result = await session.execute(
            select(DevicePolicy)
            .where(DevicePolicy.device_id == device_id)
            .where(DevicePolicy.policy_id == policy_id)
        )
        dp = result.scalar_one_or_none()
        if dp:
            dp.status = "applied"
            dp.applied_at = datetime.datetime.utcnow()
            await session.commit()


# ------------------------------------------------------------------
# Session log helpers
# ------------------------------------------------------------------

async def log_sync_session(device_id: str, session_id: str, msg_id: str, commands_sent: int) -> None:
    async with AsyncSessionLocal() as session:
        entry = SyncSession(
            device_id=device_id,
            session_id=session_id,
            msg_id=msg_id,
            commands_sent=commands_sent,
        )
        session.add(entry)
        await session.commit()
