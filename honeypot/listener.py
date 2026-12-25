"""
listener.py — SecureIoT Trap SaaS Honeypot Agent
==================================================
Runs in an ISOLATED Docker container (no outbound internet).
Captures attacks on fake ports and POSTs them to the internal API.
"""
import asyncio
import json
import logging
import os
import random
import string
from datetime import datetime, timezone

import httpx

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [honeypot] %(levelname)s: %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("honeypot")

# ── Config from environment ───────────────────────────────────────────────────
API_URL       = os.environ["API_INTERNAL_URL"]          # http://api:8000
HONEYPOT_KEY  = os.environ["HONEYPOT_SECRET"]
TENANT_ID     = os.environ.get("TENANT_ID", "")        # Set per deployment

SERVICE_META = {
    "SSH":    {"attack_type": "Brute Force SSH",       "protocol": "SSH",    "severity": "high",     "cvss": 7.8},
    "TELNET": {"attack_type": "Telnet Default Creds",  "protocol": "TELNET", "severity": "high",     "cvss": 7.5},
    "MQTT":   {"attack_type": "MQTT Protocol Abuse",   "protocol": "MQTT",   "severity": "high",     "cvss": 7.5},
    "HTTP":   {"attack_type": "HTTP Admin Probe",       "protocol": "HTTP",   "severity": "medium",   "cvss": 5.3},
}

DEVICES = [
    {"name": "IP Camera #1",    "ip": "honeypot", "icon": "📷"},
    {"name": "Smart Lock",      "ip": "honeypot", "icon": "🔒"},
    {"name": "Thermostat Hub",  "ip": "honeypot", "icon": "🌡️"},
    {"name": "Gateway Router",  "ip": "honeypot", "icon": "📡"},
    {"name": "Industrial PLC",  "ip": "honeypot", "icon": "⚙️"},
]

# ── Event helper ──────────────────────────────────────────────────────────────
def _make_event(src_ip: str, port: int, service: str, payload: str = "") -> dict:
    meta   = SERVICE_META[service]
    device = random.choice(DEVICES)
    return {
        "event_id":    f"atk-{int(datetime.now().timestamp())}-{''.join(random.choices(string.ascii_lowercase, k=5))}",
        "timestamp":   datetime.now(timezone.utc).isoformat(),
        "src_ip":      src_ip,
        "port":        port,
        "service":     service,
        "attack_type": meta["attack_type"],
        "protocol":    meta["protocol"],
        "severity":    meta["severity"],
        "cvss":        meta["cvss"],
        "payload":     payload[:500],   # truncate
        "target_name": device["name"],
        "target_ip":   device["ip"],
        "target_icon": device["icon"],
        "is_honey":    False,
    }

async def _post_event(event: dict):
    headers = {
        "X-Honeypot-Key": HONEYPOT_KEY,
        "X-Tenant-Id":    TENANT_ID,
        "Content-Type":   "application/json",
    }
    try:
        async with httpx.AsyncClient(timeout=5.0) as c:
            r = await c.post(f"{API_URL}/internal/event", json=event, headers=headers)
            if r.status_code != 202:
                logger.warning(f"API rejected event: {r.status_code} {r.text[:100]}")
    except Exception as e:
        logger.error(f"Failed to post event: {e}")

# ── SSH Honeypot (port 2222) ──────────────────────────────────────────────────
async def _handle_ssh(reader, writer):
    ip = writer.get_extra_info("peername", ("0.0.0.0",))[0]
    logger.info(f"[SSH] {ip}")
    try:
        writer.write(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n")
        await writer.drain()
        data = await asyncio.wait_for(reader.read(512), timeout=5.0)
        payload = data.decode(errors="replace").strip() or "admin:admin"
        await _post_event(_make_event(ip, 2222, "SSH", payload))
    except Exception: pass
    finally:
        try: writer.close()
        except: pass

# ── Telnet Honeypot (port 2323) ───────────────────────────────────────────────
async def _handle_telnet(reader, writer):
    ip = writer.get_extra_info("peername", ("0.0.0.0",))[0]
    logger.info(f"[TELNET] {ip}")
    try:
        writer.write(b"\r\nBusyBox v1.36 (IoT Device)\r\nlogin: ")
        await writer.drain()
        parts = []
        for prompt in (b"", b"Password: "):
            if prompt: writer.write(prompt); await writer.drain()
            try:
                chunk = await asyncio.wait_for(reader.read(128), timeout=5.0)
                parts.append(chunk.decode(errors="replace").strip())
            except asyncio.TimeoutError: break
        writer.write(b"\r\nLogin incorrect\r\n")
        await writer.drain()
        await _post_event(_make_event(ip, 2323, "TELNET", ":".join(parts) or "admin:admin"))
    except Exception: pass
    finally:
        try: writer.close()
        except: pass

# ── MQTT Honeypot (port 1883) ─────────────────────────────────────────────────
async def _handle_mqtt(reader, writer):
    ip = writer.get_extra_info("peername", ("0.0.0.0",))[0]
    logger.info(f"[MQTT] {ip}")
    try:
        data = await asyncio.wait_for(reader.read(256), timeout=5.0)
        writer.write(bytes([0x20, 0x02, 0x00, 0x00]))  # CONNACK
        await writer.drain()
        payload = data.decode(errors="replace").strip() or "anonymous"
        await _post_event(_make_event(ip, 1883, "MQTT", payload[:200]))
    except Exception: pass
    finally:
        try: writer.close()
        except: pass

# ── HTTP Honeypot (port 8080) ─────────────────────────────────────────────────
async def _handle_http(reader, writer):
    ip = writer.get_extra_info("peername", ("0.0.0.0",))[0]
    logger.info(f"[HTTP] {ip}")
    try:
        data = await asyncio.wait_for(reader.read(1024), timeout=5.0)
        req = data.decode(errors="replace").splitlines()[0] if data else ""
        writer.write(
            b"HTTP/1.1 401 Unauthorized\r\n"
            b"WWW-Authenticate: Basic realm=\"IoT Admin\"\r\n"
            b"Content-Length: 0\r\n"
            b"Connection: close\r\n\r\n"
        )
        await writer.drain()
        await _post_event(_make_event(ip, 8080, "HTTP", req[:200]))
    except Exception: pass
    finally:
        try: writer.close()
        except: pass

# ── Entry point ───────────────────────────────────────────────────────────────
async def main():
    if not TENANT_ID:
        logger.error("TENANT_ID environment variable not set!")
        return

    servers = []
    for port, handler, name in [
        (2222, _handle_ssh,    "SSH"),
        (2323, _handle_telnet, "TELNET"),
        (1883, _handle_mqtt,   "MQTT"),
        (8080, _handle_http,   "HTTP"),
    ]:
        try:
            srv = await asyncio.start_server(handler, "0.0.0.0", port)
            servers.append(srv)
            logger.info(f"🎯 [{name}] listening on :{port}")
        except OSError as e:
            logger.warning(f"⚠️ Cannot bind :{port} ({name}): {e}")

    if not servers:
        logger.error("No ports bound. Exiting.")
        return

    logger.info(f"✅ Honeypot agent ready → posting to {API_URL}")
    async with asyncio.TaskGroup() as tg:
        for s in servers:
            tg.create_task(s.serve_forever())

if __name__ == "__main__":
    asyncio.run(main())
