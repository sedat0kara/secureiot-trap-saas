"""
models.py — SQLAlchemy ORM Models (Multi-tenant)
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    BigInteger, Boolean, DateTime, Float, ForeignKey,
    Integer, String, Text, UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.sql import func

from database import Base


def _uuid() -> str:
    return str(uuid.uuid4())

def _now() -> datetime:
    return datetime.now(timezone.utc)


# ── Tenant ────────────────────────────────────────────────────────────────────
class Tenant(Base):
    __tablename__ = "tenants"

    id          : Mapped[str]      = mapped_column(UUID(as_uuid=False), primary_key=True, default=_uuid)
    name        : Mapped[str]      = mapped_column(String(200), nullable=False)
    slug        : Mapped[str]      = mapped_column(String(100), unique=True, nullable=False)
    plan        : Mapped[str]      = mapped_column(String(50), default="starter")
    api_key     : Mapped[str]      = mapped_column(String(64), unique=True)
    max_devices : Mapped[int]      = mapped_column(Integer, default=10)
    is_active   : Mapped[bool]     = mapped_column(Boolean, default=True)
    
    # Stripe Billing Fields
    stripe_customer_id     : Mapped[str|None] = mapped_column(String(100), nullable=True)
    stripe_subscription_id : Mapped[str|None] = mapped_column(String(100), nullable=True)
    billing_status         : Mapped[str|None] = mapped_column(String(50), default="active")
    
    created_at  : Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    users   : Mapped[list[User]]   = relationship(back_populates="tenant")
    devices : Mapped[list[Device]] = relationship(back_populates="tenant")
    attacks : Mapped[list[Attack]] = relationship(back_populates="tenant")


# ── User ──────────────────────────────────────────────────────────────────────
class User(Base):
    __tablename__ = "users"

    id          : Mapped[str]           = mapped_column(UUID(as_uuid=False), primary_key=True, default=_uuid)
    tenant_id   : Mapped[str]           = mapped_column(UUID(as_uuid=False), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    email       : Mapped[str]           = mapped_column(String(320), unique=True, nullable=False)
    hashed_pw   : Mapped[str]           = mapped_column(Text, nullable=False)
    role        : Mapped[str]           = mapped_column(String(20), default="analyst")
    full_name   : Mapped[str | None]    = mapped_column(String(200))
    is_active   : Mapped[bool]          = mapped_column(Boolean, default=True)
    last_login  : Mapped[datetime|None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at  : Mapped[datetime]      = mapped_column(DateTime(timezone=True), default=_now)

    tenant: Mapped[Tenant] = relationship(back_populates="users")


# ── Device ────────────────────────────────────────────────────────────────────
class Device(Base):
    __tablename__ = "devices"

    id          : Mapped[str]  = mapped_column(UUID(as_uuid=False), primary_key=True, default=_uuid)
    tenant_id   : Mapped[str]  = mapped_column(UUID(as_uuid=False), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    name        : Mapped[str]  = mapped_column(String(200), nullable=False)
    ip          : Mapped[str]  = mapped_column(String(45), nullable=False)
    icon        : Mapped[str]  = mapped_column(String(10), default="📡")
    device_type : Mapped[str]  = mapped_column(String(50), default="honeypot")
    is_honey    : Mapped[bool] = mapped_column(Boolean, default=False)
    status      : Mapped[str]  = mapped_column(String(30), default="secure")
    created_at  : Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    tenant: Mapped[Tenant] = relationship(back_populates="devices")

    __table_args__ = (
        UniqueConstraint("tenant_id", "name", name="uq_device_tenant_name"),
    )


# ── Attack ────────────────────────────────────────────────────────────────────
class Attack(Base):
    __tablename__ = "attacks"

    id          : Mapped[int]      = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    tenant_id   : Mapped[str]      = mapped_column(UUID(as_uuid=False), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    event_id    : Mapped[str]      = mapped_column(String(64), nullable=False)
    timestamp   : Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, nullable=False)
    src_ip      : Mapped[str]      = mapped_column(String(45), nullable=False)
    src_country : Mapped[str]      = mapped_column(String(100), default="Unknown")
    src_flag    : Mapped[str]      = mapped_column(String(10), default="🌐")
    port        : Mapped[int]      = mapped_column(Integer, nullable=False)
    service     : Mapped[str]      = mapped_column(String(20), nullable=False)
    attack_type : Mapped[str]      = mapped_column(String(100), nullable=False)
    protocol    : Mapped[str]      = mapped_column(String(20), nullable=False)
    severity    : Mapped[str]      = mapped_column(String(20), nullable=False)
    cvss        : Mapped[float]    = mapped_column(Float, nullable=False)
    payload     : Mapped[str]      = mapped_column(Text, default="")
    target_name : Mapped[str]      = mapped_column(String(200), default="")
    target_ip   : Mapped[str]      = mapped_column(String(45), default="")
    target_icon : Mapped[str]      = mapped_column(String(10), default="📡")
    is_honey    : Mapped[bool]     = mapped_column(Boolean, default=False)
    ai_analysis : Mapped[str|None] = mapped_column(Text, nullable=True)

    tenant: Mapped[Tenant] = relationship(back_populates="attacks")
