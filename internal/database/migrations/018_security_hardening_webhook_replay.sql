CREATE TABLE IF NOT EXISTS webhook_replay_events (
    event_id TEXT PRIMARY KEY,
    expires_at DATETIME NOT NULL,
    created_at DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_webhook_replay_expires ON webhook_replay_events(expires_at);
