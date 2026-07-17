"""
db/seed.py — Baseline seed data

Seeds the 'Win11 Security Core' baseline on first startup if no baseline
exists yet. Safe to call on every startup — checks before inserting.

CSPs are ordered so dependencies are respected:
  Group 1 (order 10-19): Authentication & lock screen
  Group 2 (order 20-29): Encryption
  Group 3 (order 30-39): Attack surface reduction
  Group 4 (order 40-49): Update control
  Group 5 (order 50-59): Telemetry & privacy
"""

import logging
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from db.models import Baseline, BaselinePolicy

logger = logging.getLogger(__name__)

BASELINE_NAME = "Win11 Security Core"

BASELINE_POLICIES = [
    # ------------------------------------------------------------------
    # Group 1 — Authentication & Lock Screen
    # ------------------------------------------------------------------
    {
        "name":        "RequirePassword",
        "csp_uri":     "./Device/Vendor/MSFT/Policy/Config/DeviceLock/DevicePasswordEnabled",
        "value":       "1",
        "format":      "int",
        "description": "Enforce that a password is set on the device.",
        "order":       10,
    },
    {
        "name":        "PasswordMinLength",
        "csp_uri":     "./Device/Vendor/MSFT/Policy/Config/DeviceLock/MinDevicePasswordLength",
        "value":       "12",
        "format":      "int",
        "description": "Minimum password length of 12 characters.",
        "order":       11,
    },
    {
        "name":        "PasswordComplexity",
        "csp_uri":     "./Device/Vendor/MSFT/Policy/Config/DeviceLock/AlphanumericDevicePasswordRequired",
        "value":       "1",
        "format":      "int",
        "description": "Require alphanumeric password (letters + numbers).",
        "order":       12,
    },
    {
        "name":        "MaxInactivityLock",
        "csp_uri":     "./Device/Vendor/MSFT/Policy/Config/DeviceLock/MaxInactivityTimeDeviceLock",
        "value":       "5",
        "format":      "int",
        "description": "Lock screen after 5 minutes of inactivity.",
        "order":       13,
    },

    # ------------------------------------------------------------------
    # Group 2 — Encryption
    # ------------------------------------------------------------------
    {
        "name":        "RequireDeviceEncryption",
        "csp_uri":     "./Device/Vendor/MSFT/BitLocker/RequireDeviceEncryption",
        "value":       "1",
        "format":      "int",
        "description": "Enforce BitLocker encryption on the OS drive.",
        "order":       20,
    },

    # ------------------------------------------------------------------
    # Group 3 — Attack Surface Reduction
    # ------------------------------------------------------------------
    {
        "name":        "DisableUSBStorage",
        "csp_uri":     "./Device/Vendor/MSFT/Policy/Config/Connectivity/AllowUSBConnection",
        "value":       "0",
        "format":      "int",
        "description": "Block USB mass storage devices.",
        "order":       30,
    },
    {
        "name":        "DisableAutoplay",
        "csp_uri":     "./Device/Vendor/MSFT/Policy/Config/Autoplay/DisallowAutoplayForNonVolumeDevices",
        "value":       "1",
        "format":      "int",
        "description": "Block autorun on removable and non-volume devices.",
        "order":       31,
    },
    {
        "name":        "DisableCamera",
        "csp_uri":     "./Device/Vendor/MSFT/Policy/Config/Camera/AllowCamera",
        "value":       "0",
        "format":      "int",
        "description": "Disable the camera system-wide.",
        "order":       32,
    },

    # ------------------------------------------------------------------
    # Group 4 — Update Control
    # ------------------------------------------------------------------
    {
        "name":        "UpdateAutoDownload",
        "csp_uri":     "./Device/Vendor/MSFT/Policy/Config/Update/AllowAutoUpdate",
        "value":       "2",
        "format":      "int",
        "description": "Auto-download updates but require manual installation (value 2).",
        "order":       40,
    },
    {
        "name":        "DeferQualityUpdates",
        "csp_uri":     "./Device/Vendor/MSFT/Policy/Config/Update/DeferQualityUpdatesPeriodInDays",
        "value":       "7",
        "format":      "int",
        "description": "Defer quality updates by 7 days.",
        "order":       41,
    },

    # ------------------------------------------------------------------
    # Group 5 — Telemetry & Privacy
    # ------------------------------------------------------------------
    {
        "name":        "TelemetryLevel",
        "csp_uri":     "./Device/Vendor/MSFT/Policy/Config/System/AllowTelemetry",
        "value":       "0",
        "format":      "int",
        "description": "Set telemetry to Security level only (minimum).",
        "order":       50,
    },
    {
        "name":        "DisableAdvertisingID",
        "csp_uri":     "./Device/Vendor/MSFT/Policy/Config/Privacy/DisableAdvertisingId",
        "value":       "1",
        "format":      "int",
        "description": "Disable the per-user advertising ID.",
        "order":       51,
    },
]


async def seed_baseline(session: AsyncSession) -> Baseline:
    """
    Insert the Win11 Security Core baseline if it doesn't already exist.
    Returns the baseline row (existing or newly created).
    Safe to call on every startup.
    """
    result = await session.execute(
        select(Baseline).where(Baseline.name == BASELINE_NAME)
    )
    baseline = result.scalar_one_or_none()

    if baseline is not None:
        logger.info(f"Baseline '{BASELINE_NAME}' already exists — skipping seed.")
        return baseline

    logger.info(f"Seeding baseline '{BASELINE_NAME}' with {len(BASELINE_POLICIES)} policies.")

    baseline = Baseline(
        name=BASELINE_NAME,
        description=(
            "Minimal security baseline for Windows 11 workstations. "
            "Covers authentication, encryption, attack surface, "
            "update control, and telemetry."
        ),
        active=True,
    )
    session.add(baseline)
    await session.flush()  # get baseline.id before inserting policies

    for entry in BASELINE_POLICIES:
        policy = BaselinePolicy(baseline_id=baseline.id, **entry)
        session.add(policy)

    await session.commit()
    logger.info(f"Baseline '{BASELINE_NAME}' seeded successfully.")
    return baseline
