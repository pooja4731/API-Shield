'use strict';

const { Pool } = require('pg');

function createPostgres(databaseUrl) {
  if (!databaseUrl) return null;
  return new Pool({
    connectionString: databaseUrl,
    max: 10,
    idleTimeoutMillis: 30000,
  });
}

async function initializePostgres(pool) {
  if (!pool) return;
  await pool.query(`
    CREATE TABLE IF NOT EXISTS api_keys (
      id TEXT PRIMARY KEY,
      name TEXT,
      key_hash TEXT UNIQUE NOT NULL,
      scopes TEXT[] NOT NULL DEFAULT '{}',
      active BOOLEAN NOT NULL DEFAULT TRUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      expires_at TIMESTAMPTZ,
      revoked_at TIMESTAMPTZ
    );
    ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMPTZ;

    CREATE TABLE IF NOT EXISTS services (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      slug TEXT UNIQUE NOT NULL,
      upstream_url TEXT NOT NULL,
      mode TEXT NOT NULL DEFAULT 'enforce',
      active BOOLEAN NOT NULL DEFAULT TRUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS rules (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      category TEXT NOT NULL DEFAULT '',
      pattern TEXT NOT NULL DEFAULT '',
      target TEXT NOT NULL DEFAULT '',
      severity TEXT NOT NULL DEFAULT 'Low',
      points INTEGER NOT NULL DEFAULT 0,
      is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
      built_in BOOLEAN NOT NULL DEFAULT FALSE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    ALTER TABLE rules ADD COLUMN IF NOT EXISTS built_in BOOLEAN NOT NULL DEFAULT FALSE;

    CREATE TABLE IF NOT EXISTS ip_lists (
      id TEXT PRIMARY KEY,
      ip_or_cidr TEXT NOT NULL,
      list_type TEXT NOT NULL,
      reason TEXT,
      expires_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS policies (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      rule_type TEXT NOT NULL,
      enabled BOOLEAN NOT NULL DEFAULT TRUE,
      config JSONB NOT NULL DEFAULT '{}'::jsonb,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS admin_users (
      id BIGSERIAL PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      name TEXT NOT NULL DEFAULT 'Administrator',
      active BOOLEAN NOT NULL DEFAULT TRUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      name TEXT NOT NULL,
      password_hash TEXT,
      role TEXT NOT NULL DEFAULT 'admin',
      active BOOLEAN NOT NULL DEFAULT TRUE,
      verified BOOLEAN NOT NULL DEFAULT FALSE,
      session_version INTEGER NOT NULL DEFAULT 0,
      invited_by TEXT REFERENCES users(id) ON DELETE SET NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS users_role_verified_idx ON users(role, verified, active);
    DROP INDEX IF EXISTS users_single_active_owner_idx;
    UPDATE users SET role = 'owner', invited_by = NULL WHERE role <> 'owner';

    CREATE TABLE IF NOT EXISTS email_otps (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      purpose TEXT NOT NULL CHECK (purpose IN ('verify', 'reset')),
      otp_hash TEXT NOT NULL,
      expires_at TIMESTAMPTZ NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0,
      is_resend BOOLEAN NOT NULL DEFAULT FALSE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      consumed_at TIMESTAMPTZ
    );
    CREATE INDEX IF NOT EXISTS email_otps_user_purpose_created_idx
      ON email_otps(user_id, purpose, created_at DESC);

    CREATE TABLE IF NOT EXISTS security_events (
      id BIGSERIAL PRIMARY KEY,
      timestamp TIMESTAMPTZ NOT NULL,
      request_id TEXT NOT NULL,
      user_id TEXT,
      client_ip TEXT,
      method TEXT,
      route TEXT,
      action TEXT NOT NULL,
      rule_id TEXT,
      reasons JSONB NOT NULL DEFAULT '[]'::jsonb,
      http_status INTEGER,
      latency_ms DOUBLE PRECISION,
      auth_method TEXT,
      subject TEXT,
      threat_score INTEGER
    );
    ALTER TABLE security_events ADD COLUMN IF NOT EXISTS user_id TEXT;
    CREATE INDEX IF NOT EXISTS security_events_timestamp_idx ON security_events(timestamp DESC);
    CREATE INDEX IF NOT EXISTS security_events_user_timestamp_idx ON security_events(user_id, timestamp DESC);
    CREATE INDEX IF NOT EXISTS security_events_action_idx ON security_events(action);
    CREATE INDEX IF NOT EXISTS security_events_ip_idx ON security_events(client_ip);
    CREATE INDEX IF NOT EXISTS security_events_route_timestamp_idx ON security_events(route, timestamp DESC);
    CREATE INDEX IF NOT EXISTS security_events_action_timestamp_idx ON security_events(action, timestamp DESC);

    CREATE TABLE IF NOT EXISTS security_scans (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      target_url TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed')),
      score INTEGER CHECK (score IS NULL OR (score >= 0 AND score <= 100)),
      findings JSONB NOT NULL DEFAULT '[]'::jsonb,
      error_message TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      started_at TIMESTAMPTZ,
      completed_at TIMESTAMPTZ
    );
    CREATE INDEX IF NOT EXISTS security_scans_user_created_idx
      ON security_scans(user_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS security_scans_user_status_idx
      ON security_scans(user_id, status);
    CREATE UNIQUE INDEX IF NOT EXISTS security_scans_one_active_per_user_idx
      ON security_scans(user_id) WHERE status IN ('queued', 'running');

    CREATE TABLE IF NOT EXISTS security_scan_results (
      id TEXT PRIMARY KEY,
      scan_id TEXT NOT NULL REFERENCES security_scans(id) ON DELETE CASCADE,
      case_id TEXT NOT NULL,
      name TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN (
        'Passed', 'Failed', 'Vulnerability Detected', 'Not Tested', 'Error'
      )),
      severity TEXT,
      summary TEXT NOT NULL,
      evidence JSONB NOT NULL DEFAULT '{}'::jsonb,
      duration_ms INTEGER,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE (scan_id, case_id)
    );
    CREATE INDEX IF NOT EXISTS security_scan_results_scan_idx
      ON security_scan_results(scan_id, case_id);

    CREATE TABLE IF NOT EXISTS audit_logs (
      id BIGSERIAL PRIMARY KEY,
      user_id TEXT NOT NULL,
      action TEXT NOT NULL,
      entity TEXT NOT NULL,
      entity_id TEXT NOT NULL,
      changes JSONB NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS audit_logs_created_at_idx ON audit_logs(created_at DESC);
  `);
}

module.exports = { createPostgres, initializePostgres };
