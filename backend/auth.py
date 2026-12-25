"""
auth.py — JWT Authentication & RBAC for SecureIoT SaaS
=======================================================
Provides:
  • Password hashing / verification (bcrypt)
  • JWT access + refresh token creation / validation
  • Role-Based Access Control (admin > analyst > viewer)
  • Token blacklisting via Redis
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Annotated, Literal

from fastapi import Depends, HTTPException, status, WebSocket
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt
import bcrypt
from pydantic import BaseModel

from config import settings
from redis_client import get_redis

# ── Password hashing ──────────────────────────────────────────────────────────
def hash_password(plain: str) -> str:
    return bcrypt.hashpw(plain.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")

def verify_password(plain: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(plain.encode("utf-8"), hashed.encode("utf-8"))
    except Exception:
        return False


# ── Token schemas ─────────────────────────────────────────────────────────────
class TokenPair(BaseModel):
    access_token:  str
    refresh_token: str
    token_type:    str = "bearer"

class TokenPayload(BaseModel):
    sub:       str           # user UUID
    tenant_id: str           # tenant UUID
    role:      str           # admin | analyst | viewer
    jti:       str           # JWT ID (for blacklisting)
    exp:       int
    type:      Literal["access", "refresh"]


# ── Token creation ────────────────────────────────────────────────────────────
def _create_token(
    user_id:   str,
    tenant_id: str,
    role:      str,
    kind:      Literal["access", "refresh"],
) -> str:
    if kind == "access":
        delta = timedelta(minutes=settings.access_token_expire_minutes)
    else:
        delta = timedelta(days=settings.refresh_token_expire_days)

    now = datetime.now(timezone.utc)
    payload = {
        "sub":       user_id,
        "tenant_id": tenant_id,
        "role":      role,
        "jti":       str(uuid.uuid4()),
        "exp":       int((now + delta).timestamp()),
        "iat":       int(now.timestamp()),
        "type":      kind,
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def create_token_pair(user_id: str, tenant_id: str, role: str) -> TokenPair:
    return TokenPair(
        access_token  = _create_token(user_id, tenant_id, role, "access"),
        refresh_token = _create_token(user_id, tenant_id, role, "refresh"),
    )


# ── Token verification ────────────────────────────────────────────────────────
async def _decode_and_validate(token: str, expected_type: str) -> TokenPayload:
    credentials_exc = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired token",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        raw = jwt.decode(
            token,
            settings.jwt_secret,
            algorithms=[settings.jwt_algorithm],
        )
        payload = TokenPayload(**raw)
    except (JWTError, Exception):
        raise credentials_exc

    if payload.type != expected_type:
        raise credentials_exc

    # Check blacklist
    redis = await get_redis()
    if await redis.get(f"blacklist:{payload.jti}"):
        raise credentials_exc

    return payload


# ── FastAPI dependency: current user ─────────────────────────────────────────
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")

async def get_current_user(token: Annotated[str, Depends(oauth2_scheme)]) -> TokenPayload:
    return await _decode_and_validate(token, "access")

async def get_current_user_ws(websocket: WebSocket) -> TokenPayload | None:
    """Extract JWT from WebSocket query param: ws://host/ws?token=xxx"""
    token = websocket.query_params.get("token")
    if not token:
        return None
    try:
        return await _decode_and_validate(token, "access")
    except HTTPException:
        return None


# ── RBAC ─────────────────────────────────────────────────────────────────────
ROLE_HIERARCHY = {"admin": 3, "analyst": 2, "viewer": 1}

def require_role(minimum: str):
    """FastAPI dependency factory. Usage: Depends(require_role('admin'))"""
    async def _check(user: Annotated[TokenPayload, Depends(get_current_user)]):
        if ROLE_HIERARCHY.get(user.role, 0) < ROLE_HIERARCHY.get(minimum, 99):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{minimum}' or higher required",
            )
        return user
    return _check


# ── Feature Gating (Plans) ───────────────────────────────────────────────────
PLAN_HIERARCHY = {"enterprise": 3, "pro": 2, "starter": 1}

def require_plan(minimum: str):
    """FastAPI dependency for Feature Gating by billing plan."""
    async def _dependency(
        user: Annotated[TokenPayload, Depends(get_current_user)],
        db = Depends(__import__("database").get_db)
    ):
        from models import Tenant
        tenant = await db.get(Tenant, user.tenant_id)
        if not tenant:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Tenant not found")
            
        if PLAN_HIERARCHY.get(tenant.plan, 1) < PLAN_HIERARCHY.get(minimum, 1):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"PLAN_REQUIRED:{minimum}" # We use this specific detail to trigger UI upgrade modal
            )
        return user
    return _dependency


# ── Token blacklisting (logout) ───────────────────────────────────────────────
async def blacklist_token(jti: str, exp: int):
    """Add a JTI to Redis blacklist until its natural expiry."""
    redis = await get_redis()
    ttl = exp - int(datetime.now(timezone.utc).timestamp())
    if ttl > 0:
        await redis.setex(f"blacklist:{jti}", ttl, "1")
