CREATE TABLE IF NOT EXISTS telemetry_heartbeat_receipts (
    node_id INTEGER NOT NULL,
    heartbeat_id TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    PRIMARY KEY (node_id, heartbeat_id)
);

CREATE INDEX IF NOT EXISTS idx_telemetry_heartbeat_receipts_received_at ON telemetry_heartbeat_receipts(received_at);
