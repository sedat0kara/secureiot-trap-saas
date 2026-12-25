-- =============================================================================
-- SecureIoT Trap SaaS — Database Initialization
-- Runs automatically on first container start
-- =============================================================================

-- Enable TimescaleDB extension
CREATE EXTENSION IF NOT EXISTS timescaledb CASCADE;
CREATE EXTENSION IF NOT EXISTS "pgcrypto";   -- gen_random_uuid()

-- =============================================================================
-- TENANTS
-- =============================================================================
CREATE TABLE IF NOT EXISTS tenants (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    name        TEXT        NOT NULL,
    slug        TEXT        UNIQUE NOT NULL,          -- url-safe identifier
    plan                   TEXT        NOT NULL DEFAULT 'starter', -- starter|pro|enterprise
    api_key                TEXT        UNIQUE DEFAULT encode(gen_random_bytes(32), 'hex'),
    max_devices            INTEGER     DEFAULT 10,
    is_active              BOOLEAN     DEFAULT TRUE,
    stripe_customer_id     TEXT,
    stripe_subscription_id TEXT,
    billing_status         TEXT        DEFAULT 'active',
    created_at             TIMESTAMPTZ DEFAULT NOW()
);

-- =============================================================================
-- USERS
-- =============================================================================
CREATE TABLE IF NOT EXISTS users (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    email       TEXT        UNIQUE NOT NULL,
    hashed_pw   TEXT        NOT NULL,
    role        TEXT        NOT NULL DEFAULT 'analyst',  -- admin|analyst|viewer
    full_name   TEXT,
    is_active   BOOLEAN     DEFAULT TRUE,
    last_login  TIMESTAMPTZ,
    created_at  TIMESTAMPTZ DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_users_tenant ON users(tenant_id);
CREATE INDEX IF NOT EXISTS idx_users_email  ON users(email);

-- =============================================================================
-- DEVICES  (each tenant registers their honeypot devices)
-- =============================================================================
CREATE TABLE IF NOT EXISTS devices (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name        TEXT        NOT NULL,
    ip          TEXT        NOT NULL,
    icon        TEXT        DEFAULT '📡',
    device_type TEXT        DEFAULT 'honeypot',
    is_honey    BOOLEAN     DEFAULT FALSE,
    status      TEXT        DEFAULT 'secure',
    created_at  TIMESTAMPTZ DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_devices_tenant ON devices(tenant_id);

-- =============================================================================
-- ATTACKS  (time-series — hypertable)
-- =============================================================================
CREATE TABLE IF NOT EXISTS attacks (
    id           BIGSERIAL,
    tenant_id    UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    event_id     TEXT        NOT NULL,
    timestamp    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    src_ip       TEXT        NOT NULL,
    src_country  TEXT        DEFAULT 'Unknown',
    src_flag     TEXT        DEFAULT '🌐',
    port         INTEGER     NOT NULL,
    service      TEXT        NOT NULL,
    attack_type  TEXT        NOT NULL,
    protocol     TEXT        NOT NULL,
    severity     TEXT        NOT NULL,
    cvss         REAL        NOT NULL,
    payload      TEXT        DEFAULT '',
    target_name  TEXT        DEFAULT '',
    target_ip    TEXT        DEFAULT '',
    target_icon  TEXT        DEFAULT '📡',
    is_honey     BOOLEAN     DEFAULT FALSE,
    ai_analysis  TEXT,
    PRIMARY KEY (tenant_id, id, timestamp)
);

-- Convert to TimescaleDB hypertable (partitioned by time)
SELECT create_hypertable(
    'attacks', 'timestamp',
    partitioning_column => 'tenant_id',
    number_partitions    => 4,
    if_not_exists        => TRUE
);

-- Indexes for common query patterns
CREATE INDEX IF NOT EXISTS idx_attacks_tenant_time
    ON attacks(tenant_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_attacks_severity
    ON attacks(tenant_id, severity, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_attacks_src_ip
    ON attacks(tenant_id, src_ip);

-- Automatic data retention: delete data older than 90 days for starter plan
-- (Applied per-tenant by background job; this is just the policy table)
CREATE TABLE IF NOT EXISTS retention_policies (
    tenant_id   UUID    PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    days        INTEGER DEFAULT 90
);

-- =============================================================================
-- AUDIT LOG
-- =============================================================================
CREATE TABLE IF NOT EXISTS audit_log (
    id          BIGSERIAL   PRIMARY KEY,
    tenant_id   UUID        REFERENCES tenants(id) ON DELETE SET NULL,
    user_id     UUID        REFERENCES users(id) ON DELETE SET NULL,
    action      TEXT        NOT NULL,
    detail      JSONB,
    ip          TEXT,
    created_at  TIMESTAMPTZ DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_audit_tenant ON audit_log(tenant_id, created_at DESC);
