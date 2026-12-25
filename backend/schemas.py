"""
schemas.py — Pydantic request/response models
"""
from __future__ import annotations
from datetime import datetime
from typing import Optional
from pydantic import BaseModel, EmailStr, field_validator
import re

# ── Auth ──────────────────────────────────────────────────────────────────────
class RegisterRequest(BaseModel):
    tenant_name:  str
    tenant_slug:  str
    email:        EmailStr
    password:     str
    full_name:    Optional[str] = None
    plan:         str = "starter"

    @field_validator("tenant_slug")
    @classmethod
    def slug_valid(cls, v: str) -> str:
        if not re.match(r"^[a-z0-9-]{3,50}$", v):
            raise ValueError("Slug must be 3-50 lowercase alphanumeric chars or hyphens")
        return v

    @field_validator("password")
    @classmethod
    def password_strength(cls, v: str) -> str:
        if len(v) < 8:
            raise ValueError("Password must be at least 8 characters")
        return v

class LoginRequest(BaseModel):
    email:    EmailStr
    password: str

class TokenResponse(BaseModel):
    access_token:  str
    refresh_token: str
    token_type:    str = "bearer"
    user_id:       str
    tenant_id:     str
    role:          str
    tenant_name:   str

class RefreshRequest(BaseModel):
    refresh_token: str

# ── Tenant ────────────────────────────────────────────────────────────────────
class TenantOut(BaseModel):
    id:          str
    name:        str
    slug:        str
    plan:        str
    api_key:     str
    max_devices: int
    created_at:  datetime

    class Config:
        from_attributes = True

# ── User ──────────────────────────────────────────────────────────────────────
class UserOut(BaseModel):
    id:         str
    email:      str
    role:       str
    full_name:  Optional[str]
    is_active:  bool
    created_at: datetime

    class Config:
        from_attributes = True

# ── Attack ────────────────────────────────────────────────────────────────────
class AttackOut(BaseModel):
    id:          int
    event_id:    str
    timestamp:   datetime
    src_ip:      str
    src_country: str
    src_flag:    str
    port:        int
    service:     str
    attack_type: str
    protocol:    str
    severity:    str
    cvss:        float
    payload:     str
    target_name: str
    target_ip:   str
    target_icon: str
    is_honey:    bool
    ai_analysis: Optional[str]

    class Config:
        from_attributes = True

class AttackIngest(BaseModel):
    """Posted by honeypot agent to /internal/event"""
    event_id:    str
    timestamp:   datetime
    src_ip:      str
    port:        int
    service:     str
    attack_type: str
    protocol:    str
    severity:    str
    cvss:        float
    payload:     str = ""
    target_name: str = ""
    target_ip:   str = ""
    target_icon: str = "📡"
    is_honey:    bool = False

class StatsOut(BaseModel):
    total:       int
    critical:    int
    trapped:     int
    by_type:     dict[str, int]
    by_severity: dict[str, int]
    by_country:  dict[str, int]

# ── Health ────────────────────────────────────────────────────────────────────
class HealthOut(BaseModel):
    status:      str
    db:          str
    redis:       str
    environment: str
