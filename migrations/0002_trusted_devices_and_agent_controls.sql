CREATE TABLE IF NOT EXISTS trusted_devices (
  token_hash TEXT PRIMARY KEY,
  admin_id TEXT NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_used_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS trusted_devices_admin_idx
  ON trusted_devices(admin_id, expires_at);

INSERT OR IGNORE INTO settings (key, value) VALUES
  ('agent_enabled', 'true'),
  ('max_ai_calls_daily', '6');
