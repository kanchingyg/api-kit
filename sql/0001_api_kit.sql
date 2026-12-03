-- api-kit base schema for Cloudflare D1 (SQLite). Additive only; safe to run on a fresh database.

CREATE TABLE IF NOT EXISTS customers (
  id          TEXT PRIMARY KEY,
  email       TEXT NOT NULL UNIQUE,
  status      TEXT NOT NULL DEFAULT 'active',   -- active | suspended
  plan        TEXT NOT NULL DEFAULT 'starter',
  created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS api_keys (
  id            TEXT PRIMARY KEY,
  customer_id   TEXT REFERENCES customers(id),  -- NULL = first-party service key
  prefix        TEXT NOT NULL,                  -- display prefix: "<product>_<env>_" + 8 hex
  key_hash      TEXT NOT NULL UNIQUE,           -- sha256(raw key), lowercase hex
  name          TEXT,
  plan          TEXT NOT NULL DEFAULT 'starter',
  scopes        TEXT,                           -- JSON array; NULL = registry defaults
  status        TEXT NOT NULL DEFAULT 'active', -- active | suspended
  created_at    TEXT NOT NULL,
  last_used_at  TEXT,
  revoked_at    TEXT
);
CREATE INDEX IF NOT EXISTS idx_api_keys_customer ON api_keys(customer_id);

CREATE TABLE IF NOT EXISTS rate_limit_counters (
  bucket_key    TEXT PRIMARY KEY,               -- "<bucket>:<window_start>"
  window_start  INTEGER NOT NULL,
  count         INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rate_limit_window ON rate_limit_counters(window_start);

CREATE TABLE IF NOT EXISTS usage_daily (
  key_id         TEXT NOT NULL,
  day            TEXT NOT NULL,                 -- UTC YYYY-MM-DD
  request_count  INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (key_id, day)
);
