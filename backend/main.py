"""
main.py — SecureIoT Trap SaaS Backend
======================================
Routes:
  POST /auth/register       → Create tenant + admin user
  POST /auth/login          → JWT token pair
  POST /auth/refresh        → Refresh access token
  POST /auth/logout         → Blacklist token

  GET  /health              → DB + Redis health

  GET  /api/attacks         → Tenant-scoped attack list
  GET  /api/stats           → Tenant-scoped statistics
  POST /api/honey/{port}    → Toggle honey mode
  POST /api/analyze/{id}    → AI analysis (BYOK)

  POST /internal/event      → Honeypot agent ingestion (secret header)

  WS   /ws?token=<JWT>      → Real-time push (tenant-scoped)
"""
from __future__ import annotations

import asyncio
import json
import logging
import secrets
import re
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Annotated

from pydantic import BaseModel
import httpx
from fastapi import (
    Depends, FastAPI, Header, HTTPException, Request,
    Query, WebSocket, WebSocketDisconnect, status, Response
)
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from auth import (
    TokenPayload, blacklist_token, create_token_pair,
    get_current_user, get_current_user_ws, hash_password,
    require_role, verify_password, require_plan
)
from config import settings
from database import engine, get_db
from models import Attack, Base, Device, Tenant, User
from redis_client import close_redis, get_redis
from schemas import (
    AttackIngest, AttackOut, HealthOut, LoginRequest,
    RefreshRequest, RegisterRequest, StatsOut, TokenResponse,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("main")

# ── Per-tenant WebSocket connection registry ───────────────────────────────────
_ws_clients: dict[str, list[WebSocket]] = {}  # tenant_id → [ws, ...]

# ── Honeypot ports in honey-mode per tenant ────────────────────────────────────
_honey_ports: dict[str, set[int]] = {}        # tenant_id → {port, ...}


# ── Lifespan ──────────────────────────────────────────────────────────────────
@asynccontextmanager
async def lifespan(app: FastAPI):
    # Create tables if they don't exist (idempotent — init.sql handles schema)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    logger.info("✅ Database tables ready")

    # Start Redis event dispatcher
    asyncio.create_task(_redis_dispatcher())
    logger.info("📡 Redis event dispatcher started")

    yield

    await close_redis()
    await engine.dispose()
    logger.info("🛑 Shutdown complete")


# ── App ───────────────────────────────────────────────────────────────────────
app = FastAPI(
    title="SecureIoT Trap SaaS API",
    version="1.0.0",
    docs_url="/docs" if settings.environment == "development" else None,
    redoc_url=None,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ─────────────────────────────────────────────────────────────────────────────
# HEALTH
# ─────────────────────────────────────────────────────────────────────────────
@app.get("/health", response_model=HealthOut)
async def health(db: AsyncSession = Depends(get_db)):
    # DB check
    db_status = "ok"
    try:
        await db.execute(text("SELECT 1"))
    except Exception:
        db_status = "error"

    # Redis check
    redis_status = "ok"
    try:
        redis = await get_redis()
        await redis.ping()
    except Exception:
        redis_status = "error"

    return HealthOut(
        status="healthy" if db_status == "ok" and redis_status == "ok" else "degraded",
        db=db_status,
        redis=redis_status,
        environment=settings.environment,
    )


# ─────────────────────────────────────────────────────────────────────────────
# AUTH ROUTES
# ─────────────────────────────────────────────────────────────────────────────
@app.post("/auth/register", status_code=status.HTTP_201_CREATED)
async def register(body: RegisterRequest, db: AsyncSession = Depends(get_db)):
    # Check duplicate email
    existing = await db.execute(select(User).where(User.email == body.email))
    if existing.scalar_one_or_none():
        raise HTTPException(status.HTTP_409_CONFLICT, "Email already registered")

    # Check duplicate slug
    slug_check = await db.execute(select(Tenant).where(Tenant.slug == body.tenant_slug))
    if slug_check.scalar_one_or_none():
        raise HTTPException(status.HTTP_409_CONFLICT, "Tenant slug already taken")

    # Create tenant
    tenant = Tenant(
        name    = body.tenant_name,
        slug    = body.tenant_slug,
        plan    = body.plan,
        api_key = secrets.token_hex(32),
    )
    db.add(tenant)
    await db.flush()  # get tenant.id

    # Create admin user
    user = User(
        tenant_id = tenant.id,
        email     = body.email,
        hashed_pw = hash_password(body.password),
        role      = "admin",
        full_name = body.full_name,
    )
    db.add(user)
    await db.commit()

    logger.info(f"✅ New tenant registered: {tenant.slug} ({tenant.id})")
    tokens = create_token_pair(user.id, tenant.id, user.role)

    return TokenResponse(
        **tokens.model_dump(),
        user_id     = user.id,
        tenant_id   = tenant.id,
        role        = user.role,
        tenant_name = tenant.name,
    )


@app.post("/auth/login", response_model=TokenResponse)
async def login(body: LoginRequest, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(User).where(User.email == body.email))
    user: User | None = result.scalar_one_or_none()

    if not user or not verify_password(body.password, user.hashed_pw):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid credentials")

    if not user.is_active:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Account disabled")

    # Update last_login
    user.last_login = datetime.now(timezone.utc)
    await db.commit()

    # Load tenant name
    tenant = await db.get(Tenant, user.tenant_id)
    tokens = create_token_pair(user.id, user.tenant_id, user.role)

    return TokenResponse(
        **tokens.model_dump(),
        user_id     = user.id,
        tenant_id   = user.tenant_id,
        role        = user.role,
        tenant_name = tenant.name if tenant else "",
    )


@app.post("/auth/refresh", response_model=TokenResponse)
async def refresh_token(body: RefreshRequest, db: AsyncSession = Depends(get_db)):
    from auth import _decode_and_validate
    payload = await _decode_and_validate(body.refresh_token, "refresh")

    user   = await db.get(User, payload.sub)
    tenant = await db.get(Tenant, payload.tenant_id)
    if not user or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "User not found or disabled")

    # Blacklist old refresh token
    await blacklist_token(payload.jti, payload.exp)
    tokens = create_token_pair(user.id, user.tenant_id, user.role)

    return TokenResponse(
        **tokens.model_dump(),
        user_id     = user.id,
        tenant_id   = user.tenant_id,
        role        = user.role,
        tenant_name = tenant.name if tenant else "",
    )


@app.post("/auth/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(current: Annotated[TokenPayload, Depends(get_current_user)]):
    await blacklist_token(current.jti, current.exp)


# ─────────────────────────────────────────────────────────────────────────────
# ATTACK API  (tenant-scoped)
# ─────────────────────────────────────────────────────────────────────────────
@app.get("/api/attacks", response_model=list[AttackOut])
async def get_attacks(
    current: Annotated[TokenPayload, Depends(get_current_user)],
    db:      AsyncSession = Depends(get_db),
    limit:   int = Query(100, le=500),
    severity: str | None = Query(None),
):
    q = (
        select(Attack)
        .where(Attack.tenant_id == current.tenant_id)
        .order_by(Attack.timestamp.desc())
        .limit(limit)
    )
    if severity:
        q = q.where(Attack.severity == severity)

    result = await db.execute(q)
    return result.scalars().all()


@app.post("/api/analyze/{event_id}")
async def analyze_attack(
    event_id: str,
    current:  Annotated[TokenPayload, Depends(get_current_user)],
    db:       AsyncSession = Depends(get_db),
):
    from ai_router import analyze_attack as ai_router_analyze
    
    # Fetch attack
    q = select(Attack).where(Attack.tenant_id == current.tenant_id, Attack.event_id == event_id)
    result = await db.execute(q)
    attack = result.scalar_one_or_none()
    if not attack:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Attack not found")
        
    # In a real SaaS, we would look up the tenant's API key or subscription tier
    # For now, let's use the fallback or an env var key if provided
    # Or route to Ollama for Enterprise
    tenant = await db.get(Tenant, current.tenant_id)
    
    attack_dict = {
        "attack_type": attack.attack_type,
        "protocol": attack.protocol,
        "src_ip": attack.src_ip,
        "src_country": attack.src_country,
        "port": attack.port,
        "service": attack.service,
        "cvss": attack.cvss,
        "severity": attack.severity,
        "payload": attack.payload,
        "is_honey": attack.is_honey,
    }
    
    # Simple routing logic based on tenant plan (mocked here, we can assume 'ollama' or 'groq')
    # We will just route to 'ollama' to show Enterprise feature, or 'groq' if an env var is set
    import os
    groq_key = os.environ.get("GROQ_API_KEY", "")
    
    mode = "ollama" if not groq_key else "groq"
    
    res = await ai_router_analyze(attack_dict, mode=mode, api_key=groq_key)
    
    # Save the analysis back to the DB
    attack.ai_analysis = res["analysis"]
    await db.commit()
    
    return res


@app.get("/api/stats", response_model=StatsOut)
async def get_stats(
    current: Annotated[TokenPayload, Depends(get_current_user)],
    db:      AsyncSession = Depends(get_db),
):
    tid = current.tenant_id

    total    = (await db.execute(select(func.count()).where(Attack.tenant_id == tid))).scalar()
    critical = (await db.execute(select(func.count()).where(Attack.tenant_id == tid, Attack.severity == "critical"))).scalar()
    trapped  = (await db.execute(select(func.count()).where(Attack.tenant_id == tid, Attack.is_honey == True))).scalar()

    by_type_rows = (await db.execute(
        select(Attack.attack_type, func.count().label("cnt"))
        .where(Attack.tenant_id == tid)
        .group_by(Attack.attack_type)
        .order_by(func.count().desc())
        .limit(8)
    )).all()

    by_sev_rows = (await db.execute(
        select(Attack.severity, func.count().label("cnt"))
        .where(Attack.tenant_id == tid)
        .group_by(Attack.severity)
    )).all()

    by_country_rows = (await db.execute(
        select(Attack.src_country, func.count().label("cnt"))
        .where(Attack.tenant_id == tid)
        .group_by(Attack.src_country)
        .order_by(func.count().desc())
        .limit(10)
    )).all()

    return StatsOut(
        total       = total or 0,
        critical    = critical or 0,
        trapped     = trapped or 0,
        by_type     = {r[0]: r[1] for r in by_type_rows},
        by_severity = {r[0]: r[1] for r in by_sev_rows},
        by_country  = {r[0]: r[1] for r in by_country_rows},
    )


@app.post("/api/honey/{port}", status_code=status.HTTP_200_OK)
async def toggle_honey(
    port:    int,
    current: Annotated[TokenPayload, Depends(require_role("analyst"))],
):
    tid   = current.tenant_id
    ports = _honey_ports.setdefault(tid, set())
    if port in ports:
        ports.discard(port)
        return {"port": port, "honeyMode": False}
    else:
        ports.add(port)
        return {"port": port, "honeyMode": True}


# ─────────────────────────────────────────────────────────────────────────────
# REPORTING API (Phase 3)
# ─────────────────────────────────────────────────────────────────────────────
@app.get("/api/reports/incident/{event_id}")
async def get_incident_report(
    event_id: str,
    current: Annotated[TokenPayload, Depends(require_plan("pro"))],
    db: AsyncSession = Depends(get_db),
):
    from reporting import generate_incident_report
    
    tenant = await db.get(Tenant, current.tenant_id)
    attack = (await db.execute(select(Attack).where(Attack.tenant_id == current.tenant_id, Attack.event_id == event_id))).scalar_one_or_none()
    
    if not attack:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Incident not found")
        
    pdf_bytes = generate_incident_report(attack, tenant.name)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=incident_{event_id}.pdf"}
    )


@app.get("/api/reports/monthly")
async def get_monthly_report(
    current: Annotated[TokenPayload, Depends(require_plan("pro"))],
    db: AsyncSession = Depends(get_db),
):
    from reporting import generate_monthly_report
    
    tenant = await db.get(Tenant, current.tenant_id)
    attacks = (await db.execute(select(Attack).where(Attack.tenant_id == current.tenant_id).order_by(Attack.timestamp.desc()).limit(1000))).scalars().all()
    
    pdf_bytes = generate_monthly_report(attacks, tenant.name)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=monthly_summary_{tenant.slug}.pdf"}
    )


# ─────────────────────────────────────────────────────────────────────────────
# GLOBAL THREAT INTEL API (Phase 3)
# ─────────────────────────────────────────────────────────────────────────────
@app.get("/api/threat-intel/blocklist.txt")
async def get_global_blocklist_txt(
    db: AsyncSession = Depends(get_db)
):
    # Get top 100 critical IPs globally across all tenants
    q = select(Attack.src_ip).where(Attack.severity == "critical").group_by(Attack.src_ip).order_by(func.count().desc()).limit(100)
    result = await db.execute(q)
    ips = result.scalars().all()
    
    text_content = "# SecureIoT Global Blocklist\n# Auto-generated feed for firewalls\n" + "\n".join(ips)
    return Response(content=text_content, media_type="text/plain")


@app.get("/api/threat-intel/blocklist.json")
async def get_global_blocklist_json(
    current: Annotated[TokenPayload, Depends(require_plan("pro"))],
    db: AsyncSession = Depends(get_db)
):
    q = select(Attack.src_ip, Attack.src_country, func.count().label("hits")).where(Attack.severity == "critical").group_by(Attack.src_ip, Attack.src_country).order_by(func.count().desc()).limit(100)
    result = await db.execute(q)
    
    data = [{"ip": r[0], "country": r[1], "hits": r[2]} for r in result.all()]
    return data


# ─────────────────────────────────────────────────────────────────────────────
# BILLING API (Phase 4)
# ─────────────────────────────────────────────────────────────────────────────
class CheckoutRequest(BaseModel):
    plan: str

@app.post("/api/billing/checkout")
async def api_checkout(
    body: CheckoutRequest,
    request: Request,
    current: Annotated[TokenPayload, Depends(get_current_user)],
    db: AsyncSession = Depends(get_db),
):
    from billing import create_checkout_session
    from config import settings
    tenant = await db.get(Tenant, current.tenant_id)
    if not tenant:
        raise HTTPException(404, "Tenant not found")
        
    domain = str(request.base_url).rstrip('/')
    try:
        if settings.stripe_secret_key == "sk_test_mock":
            tenant.plan = body.plan
            tenant.billing_status = "active"
            await db.commit()
            return {"url": f"{domain}/dashboard.html?mock_checkout=success"}
            
        user = await db.get(User, current.sub)
        email = user.email if user else None
        url = create_checkout_session(tenant, body.plan, domain, customer_email=email)
        return {"url": url}
    except Exception as e:
        raise HTTPException(400, str(e))

@app.post("/api/billing/portal")
async def api_portal(
    request: Request,
    current: Annotated[TokenPayload, Depends(get_current_user)],
    db: AsyncSession = Depends(get_db),
):
    from billing import create_portal_session
    tenant = await db.get(Tenant, current.tenant_id)
    domain = str(request.base_url).rstrip('/')
    try:
        url = create_portal_session(tenant, domain)
        return {"url": url}
    except Exception as e:
        raise HTTPException(400, str(e))

@app.post("/api/webhooks/stripe")
async def api_stripe_webhook(request: Request, db: AsyncSession = Depends(get_db)):
    from billing import process_stripe_webhook
    payload = await request.body()
    sig_header = request.headers.get("Stripe-Signature", "")
    try:
        result = await process_stripe_webhook(payload, sig_header, db)
        return result
    except ValueError as e:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(e))


# ─────────────────────────────────────────────────────────────────────────────
# INTERNAL — Honeypot Agent Ingestion
# ─────────────────────────────────────────────────────────────────────────────
@app.post("/internal/event", status_code=status.HTTP_202_ACCEPTED)
async def ingest_event(
    body:           AttackIngest,
    x_tenant_id:    str = Header(..., alias="X-Tenant-Id"),
    x_honeypot_key: str = Header(..., alias="X-Honeypot-Key"),
):
    """Called by the honeypot agent. Validates shared secret, enqueues event."""
    if not secrets.compare_digest(x_honeypot_key, settings.honeypot_secret):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Invalid honeypot key")

    # Mark honey if port is in honey-mode for this tenant
    is_honey = body.is_honey or (body.port in _honey_ports.get(x_tenant_id, set()))

    event = {**body.model_dump(), "tenant_id": x_tenant_id, "isHoney": is_honey}
    event["timestamp"] = body.timestamp.isoformat()

    # Push to Redis queue
    redis = await get_redis()
    await redis.lpush("attacks:queue", json.dumps(event, default=str))

    return {"queued": True}


# ─────────────────────────────────────────────────────────────────────────────
# REDIS DISPATCHER  (queue → DB + WebSocket)
# ─────────────────────────────────────────────────────────────────────────────
async def _redis_dispatcher():
    """Background task: drain Redis queue → persist + broadcast."""
    logger.info("🔁 Redis dispatcher running")
    while True:
        try:
            redis = await get_redis()
            # Blocking pop (waits up to 5s)
            item = await redis.brpop("attacks:queue", timeout=5)
            if not item:
                continue

            raw  = json.loads(item[1])
            tid  = raw.get("tenant_id", "")

            # GeoIP enrich
            geo = await _geoip(raw.get("srcIp") or raw.get("src_ip", ""))
            raw["src_country"] = geo["country"]
            raw["src_flag"]    = geo["flag"]

            # Persist to DB
            async with engine.begin() as conn:
                await conn.execute(
                    Attack.__table__.insert().values(
                        tenant_id   = tid,
                        event_id    = raw["event_id"],
                        timestamp   = datetime.fromisoformat(raw["timestamp"]),
                        src_ip      = raw.get("srcIp") or raw.get("src_ip", ""),
                        src_country = raw["src_country"],
                        src_flag    = raw["src_flag"],
                        port        = raw["port"],
                        service     = raw["service"],
                        attack_type = raw["attack_type"],
                        protocol    = raw["protocol"],
                        severity    = raw["severity"],
                        cvss        = raw["cvss"],
                        payload     = raw.get("payload", ""),
                        target_name = raw.get("target_name", ""),
                        target_ip   = raw.get("target_ip", ""),
                        target_icon = raw.get("target_icon", "📡"),
                        is_honey    = raw.get("isHoney", False),
                    )
                )

            # Broadcast to tenant's WebSocket clients
            await _broadcast(tid, raw)

        except Exception as e:
            logger.error(f"Dispatcher error: {e}")
            await asyncio.sleep(1)


async def _broadcast(tenant_id: str, event: dict):
    dead = []
    payload = json.dumps(event, default=str)
    for ws in _ws_clients.get(tenant_id, []):
        try:
            await ws.send_text(payload)
        except Exception:
            dead.append(ws)
    for ws in dead:
        _ws_clients[tenant_id].remove(ws)


# ── GeoIP (lightweight cache) ─────────────────────────────────────────────────
_geo_cache: dict[str, dict] = {}
_FLAG_MAP = {
    "China":"🇨🇳","Russia":"🇷🇺","United States":"🇺🇸","Brazil":"🇧🇷",
    "India":"🇮🇳","Germany":"🇩🇪","Netherlands":"🇳🇱","Iran":"🇮🇷",
    "North Korea":"🇰🇵","Ukraine":"🇺🇦","Romania":"🇷🇴","Vietnam":"🇻🇳",
    "Turkey":"🇹🇷","Indonesia":"🇮🇩","France":"🇫🇷","United Kingdom":"🇬🇧",
}
_PRIVATE = ("10.","172.16.","192.168.","127.","::1","0.")

async def _geoip(ip: str) -> dict:
    if any(ip.startswith(p) for p in _PRIVATE):
        return {"country": "Local Network", "flag": "🏠"}
    if ip in _geo_cache:
        return _geo_cache[ip]
    try:
        async with httpx.AsyncClient(timeout=3.0) as c:
            r = await c.get(f"http://ip-api.com/json/{ip}?fields=status,country")
            d = r.json()
            if d.get("status") == "success":
                country = d["country"]
                result  = {"country": country, "flag": _FLAG_MAP.get(country, "🌐")}
                _geo_cache[ip] = result
                return result
    except Exception:
        pass
    return {"country": "Unknown", "flag": "🌐"}


# ─────────────────────────────────────────────────────────────────────────────
# WEBSOCKET  (authenticated, tenant-scoped)
# ─────────────────────────────────────────────────────────────────────────────
@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket):
    await ws.accept()

    user = await get_current_user_ws(ws)
    if not user:
        await ws.send_text(json.dumps({"error": "Unauthorized — provide ?token=<JWT>"}))
        await ws.close(code=4001)
        return

    tid = user.tenant_id
    _ws_clients.setdefault(tid, []).append(ws)
    logger.info(f"🔌 WS connected: tenant={tid[:8]} user={user.sub[:8]}")

    # Send last 50 attacks as history bundle
    async with engine.connect() as conn:
        rows = (await conn.execute(
            Attack.__table__.select()
            .where(Attack.__table__.c.tenant_id == tid)
            .order_by(Attack.__table__.c.timestamp.desc())
            .limit(50)
        )).mappings().all()

    history = [dict(r) for r in rows]
    await ws.send_text(json.dumps({"type": "history", "attacks": history}, default=str))

    try:
        while True:
            msg = await ws.receive_text()
            if msg == "ping":
                await ws.send_text("pong")
    except WebSocketDisconnect:
        logger.info(f"🔌 WS disconnected: tenant={tid[:8]}")
    finally:
        clients = _ws_clients.get(tid, [])
        if ws in clients:
            clients.remove(ws)
