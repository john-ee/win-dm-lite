"""
db/models.py — SQLAlchemy models for the MDM device registry and policy store.
"""

import datetime
from sqlalchemy import Column, String, DateTime, Text, Boolean, Integer, ForeignKey
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()


class Device(Base):
    """
    One row per enrolled Windows device.
    Populated during MS-MDE2 enrollment; updated on every OMA-DM sync.
    """
    __tablename__ = "devices"

    id              = Column(String, primary_key=True)   # device-generated UID
    name            = Column(String, nullable=True)
    username        = Column(String, nullable=True)      # UPN of enrolling user
    device_type     = Column(String, nullable=True)      # e.g. "CIMClient_Windows"
    os_edition      = Column(String, nullable=True)
    enrolled_at     = Column(DateTime, default=datetime.datetime.utcnow)
    last_seen       = Column(DateTime, nullable=True)
    cert_serial     = Column(String, nullable=True)      # serial of issued device cert
    active          = Column(Boolean, default=True)

    policies        = relationship("DevicePolicy", back_populates="device",
                                   cascade="all, delete-orphan")
    sessions        = relationship("SyncSession", back_populates="device",
                                   cascade="all, delete-orphan")

    def __repr__(self):
        return f"<Device id={self.id} name={self.name}>"


class Policy(Base):
    """
    CSP policy definitions managed by the administrator.
    Each policy maps to one OMA-DM URI + value pair.
    """
    __tablename__ = "policies"

    id          = Column(Integer, primary_key=True, autoincrement=True)
    name        = Column(String, nullable=False, unique=True)   # human label
    csp_uri     = Column(String, nullable=False)                # OMA-DM LocURI
    value       = Column(Text, nullable=False)
    format      = Column(String, default="chr")                 # chr | int | bool
    description = Column(Text, nullable=True)
    created_at  = Column(DateTime, default=datetime.datetime.utcnow)
    updated_at  = Column(DateTime, default=datetime.datetime.utcnow,
                         onupdate=datetime.datetime.utcnow)

    assignments = relationship("DevicePolicy", back_populates="policy")

    def __repr__(self):
        return f"<Policy {self.name} → {self.csp_uri}>"


class DevicePolicy(Base):
    """
    Assignment of a Policy to a Device.
    Tracks the last time the policy was applied and its current status.
    """
    __tablename__ = "device_policies"

    id          = Column(Integer, primary_key=True, autoincrement=True)
    device_id   = Column(String, ForeignKey("devices.id"), nullable=False)
    policy_id   = Column(Integer, ForeignKey("policies.id"), nullable=False)
    applied_at  = Column(DateTime, nullable=True)
    status      = Column(String, default="pending")  # pending | applied | failed

    device      = relationship("Device", back_populates="policies")
    policy      = relationship("Policy", back_populates="assignments")


class SyncSession(Base):
    """
    Log of OMA-DM sync sessions for auditing and debugging.
    """
    __tablename__ = "sync_sessions"

    id          = Column(Integer, primary_key=True, autoincrement=True)
    device_id   = Column(String, ForeignKey("devices.id"), nullable=False)
    session_id  = Column(String, nullable=False)
    msg_id      = Column(String, nullable=False)
    started_at  = Column(DateTime, default=datetime.datetime.utcnow)
    commands_sent = Column(Integer, default=0)

    device      = relationship("Device", back_populates="sessions")
