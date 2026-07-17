"""
db/models.py — MDM data model

Three layers:

  Baseline          — a named set of CSP policies (one active baseline for POC)
  BaselinePolicy    — one CSP entry within a baseline (uri + value + format)
  Device            — an enrolled Windows machine (keyed by HWDevID)
  DeviceBaseline    — per-device state of each BaselinePolicy (pending/applied/failed)
  SyncSession       — audit log of every OMA-DM sync session
"""

import datetime
from sqlalchemy import (
    Column, String, DateTime, Text, Boolean, Integer, ForeignKey, UniqueConstraint
)
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()


class Baseline(Base):
    """
    A named collection of CSP policies that every enrolled device should have.

    For the POC there is one baseline — 'Win11 Security Core'.
    The active flag allows future support for multiple baselines
    without removing this one.
    """
    __tablename__ = "baselines"

    id          = Column(Integer, primary_key=True, autoincrement=True)
    name        = Column(String, nullable=False, unique=True)
    description = Column(Text, nullable=True)
    active      = Column(Boolean, default=True, nullable=False)
    created_at  = Column(DateTime, default=datetime.datetime.utcnow)

    policies    = relationship(
        "BaselinePolicy",
        back_populates="baseline",
        cascade="all, delete-orphan",
        order_by="BaselinePolicy.order",
    )

    def __repr__(self):
        return f"<Baseline id={self.id} name={self.name}>"


class BaselinePolicy(Base):
    """
    One CSP entry within a baseline.

    Each row maps to a single OMA-DM Replace command:
      csp_uri  → SyncML LocURI
      value    → Data payload
      format   → int | chr | bool

    order controls push sequence — some CSPs must precede others
    (e.g. enable BitLocker before setting encryption method).
    """
    __tablename__ = "baseline_policies"

    id          = Column(Integer, primary_key=True, autoincrement=True)
    baseline_id = Column(Integer, ForeignKey("baselines.id"), nullable=False)
    name        = Column(String, nullable=False)
    csp_uri     = Column(String, nullable=False)
    value       = Column(Text, nullable=False)
    format      = Column(String, default="int", nullable=False)  # int | chr | bool
    description = Column(Text, nullable=True)
    order       = Column(Integer, default=0, nullable=False)
    created_at  = Column(DateTime, default=datetime.datetime.utcnow)

    baseline    = relationship("Baseline", back_populates="policies")
    assignments = relationship(
        "DeviceBaseline",
        back_populates="baseline_policy",
        cascade="all, delete-orphan",
    )

    __table_args__ = (
        UniqueConstraint("baseline_id", "csp_uri", name="uq_baseline_csp_uri"),
    )

    def __repr__(self):
        return f"<BaselinePolicy {self.name} → {self.csp_uri}>"


class Device(Base):
    """
    One row per enrolled Windows machine.

    Primary key is the HWDevID sent by Windows during enrollment.
    This is stable across re-enrollments — same hardware, same row.
    """
    __tablename__ = "devices"

    id          = Column(String, primary_key=True)   # HWDevID from Windows
    name        = Column(String, nullable=True)
    username    = Column(String, nullable=True)       # UPN of enrolling user
    device_type = Column(String, nullable=True)       # e.g. CIMClient_Windows
    os_edition  = Column(String, nullable=True)
    enrolled_at = Column(DateTime, default=datetime.datetime.utcnow)
    last_seen   = Column(DateTime, nullable=True)
    active      = Column(Boolean, default=True, nullable=False)

    baseline_states = relationship(
        "DeviceBaseline",
        back_populates="device",
        cascade="all, delete-orphan",
    )
    sessions = relationship(
        "SyncSession",
        back_populates="device",
        cascade="all, delete-orphan",
    )

    def __repr__(self):
        return f"<Device id={self.id} name={self.name}>"


class DeviceBaseline(Base):
    """
    Per-device state of a single BaselinePolicy.

    One row is created for every BaselinePolicy at enrollment time.
    The management endpoint reads rows with status='pending' and pushes
    them as SyncML Replace commands. Status is updated based on the
    Status blocks Windows sends back in the following sync session.

    status values:
      pending  — not yet pushed, or push not confirmed
      applied  — Windows confirmed with status 200/202
      failed   — Windows returned a non-success status code
    """
    __tablename__ = "device_baselines"

    id                 = Column(Integer, primary_key=True, autoincrement=True)
    device_id          = Column(String, ForeignKey("devices.id"), nullable=False)
    baseline_policy_id = Column(Integer, ForeignKey("baseline_policies.id"), nullable=False)
    status             = Column(String, default="pending", nullable=False)
    last_pushed_at     = Column(DateTime, nullable=True)
    applied_at         = Column(DateTime, nullable=True)
    failure_code       = Column(String, nullable=True)   # OMA-DM status code on failure
    retry_count        = Column(Integer, default=0, nullable=False)

    device          = relationship("Device", back_populates="baseline_states")
    baseline_policy = relationship("BaselinePolicy", back_populates="assignments")

    __table_args__ = (
        UniqueConstraint(
            "device_id", "baseline_policy_id",
            name="uq_device_baseline_policy"
        ),
    )

    def __repr__(self):
        return (
            f"<DeviceBaseline device={self.device_id} "
            f"policy={self.baseline_policy_id} status={self.status}>"
        )


class SyncSession(Base):
    """
    Audit log of every OMA-DM sync session.
    One row per POST to /ManagementServer/MDM.svc.
    """
    __tablename__ = "sync_sessions"

    id            = Column(Integer, primary_key=True, autoincrement=True)
    device_id     = Column(String, ForeignKey("devices.id"), nullable=False)
    session_id    = Column(String, nullable=False)
    msg_id        = Column(String, nullable=False)
    started_at    = Column(DateTime, default=datetime.datetime.utcnow)
    commands_sent = Column(Integer, default=0)

    device = relationship("Device", back_populates="sessions")
