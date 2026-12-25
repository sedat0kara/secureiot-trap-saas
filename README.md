# SecureIoT Trap SaaS

Multi-tenant **IoT Honeypot & AI Threat Analysis SaaS** platform built with **FastAPI**, **TimescaleDB (PostgreSQL 16)**, **Redis**, **Nginx TLS reverse proxy**, an isolated **DMZ honeypot agent**, and a **multi-provider AI router** (Groq, OpenAI, and local Ollama).

Built by **Sedat Karatas**.

> **Responsible Use:** Deploy the honeypot agent only on authorized networks and isolated infrastructure you own or have explicit permission to monitor.

## Architecture

```mermaid
flowchart LR
    A["External Probes / Attackers"] --> B["Isolated DMZ Honeypot (2222 / 2323 / 1883 / 8080)"]
    B -->|"POST /internal/event (X-Honeypot-Secret)"| C["FastAPI Backend"]
    C --> D["TimescaleDB (PostgreSQL 16)"]
    C --> E["Redis (Cache & Pub/Sub)"]
    C --> F["AI Router (Groq / OpenAI / Local Ollama)"]
    C -->|"WebSocket /ws"| G["Tenant Web Dashboard (Nginx TLS)"]
```

## Key Features

- **Isolated DMZ Honeypot Agent** (`honeypot/listener.py`): Simulates SSH (`2222`), Telnet (`2323`), MQTT (`1883`), and HTTP Admin (`8080`) IoT targets with `cap_drop: ALL`, `no-new-privileges:true`, and `internal: true` network isolation.
- **Multi-Tenant Backend** (`backend/`): Tenant-scoped authentication (JWT access/refresh tokens + token blacklist), bcrypt password hashing, RBAC, and plan-based feature gates.
- **AI Threat Analysis Router** (`backend/ai_router.py`): Supports customer-provided keys (BYOK) for **Groq** and **OpenAI**, plus air-gapped on-premise analysis via **Ollama**, with an offline fallback library.
- **Real-Time Web Dashboard** (`frontend/`): Live WebSocket attack feed, statistics, honey-mode port toggles, login/registration flows, and incident views.
- **Reporting & Threat Intelligence**: Incident and monthly PDF report generation (`reportlab` + `matplotlib`), plus exportable blocklists (`.txt` / `.json`).
- **Billing Integration**: Stripe checkout, customer portal, and webhook endpoints.
- **Nginx Reverse Proxy** (`nginx/nginx.conf`): HTTPS termination, HTTP-to-HTTPS redirect, strict security headers, and per-IP rate limiting for API, auth, and WebSocket routes.

## Quick Start

### 1. Environment & TLS Certificates

On Windows PowerShell, you can bootstrap `.env` with generated random secrets using `setup.ps1`, or configure manually:

```bash
cp .env.example .env
# Edit .env with strong POSTGRES_PASSWORD, REDIS_PASSWORD, JWT_SECRET, and HONEYPOT_SECRET

# Generate local self-signed TLS certificates (excluded from git)
openssl req -x509 -newkey rsa:4096 \
  -keyout nginx/certs/key.pem \
  -out nginx/certs/cert.pem \
  -days 365 -nodes -subj "/CN=localhost"
```

### 2. Launch with Docker Compose

```bash
docker compose up --build -d
```

## Main API & WebSocket Endpoints

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/health` | Database and Redis health check |
| `POST` | `/auth/register`, `/auth/login`, `/auth/refresh`, `/auth/logout` | Tenant registration and JWT session lifecycle |
| `GET` | `/api/attacks` | Tenant-scoped attack events |
| `POST` | `/api/analyze/{event_id}` | AI threat analysis (Groq / OpenAI / Ollama) |
| `GET` | `/api/stats` | Aggregated tenant threat statistics |
| `POST` | `/api/honey/{port}` | Toggle honey mode per port |
| `GET` | `/api/reports/incident/{event_id}` | Generate incident PDF report |
| `GET` | `/api/reports/monthly` | Generate monthly PDF report |
| `GET` | `/api/threat-intel/blocklist.txt` / `.json` | Exportable malicious IP blocklists |
| `POST` | `/api/billing/checkout`, `/api/billing/portal`, `/api/webhooks/stripe` | Subscription management |
| `POST` | `/internal/event` | Secret-protected honeypot event ingestion |
| `WS` | `/ws?token=<JWT>` | Real-time tenant-scoped attack stream |

## Security Controls

- All secrets and TLS keys (`.env`, `nginx/certs/*.pem`, `nginx/certs/*.key`) are excluded from version control.
- Honeypot container runs with dropped Linux capabilities (`cap_drop: ALL`), `no-new-privileges:true`, and no outbound internet access.
- Internal ingestion endpoint verifies `X-Honeypot-Secret` using constant-time comparison.
- Nginx hides version headers (`server_tokens off`), enforces HSTS, and applies rate limiting zones.

## License

MIT License - see [LICENSE](LICENSE).
