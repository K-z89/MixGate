ALTER TABLE inbounds ADD COLUMN traffic_coefficient REAL NOT NULL DEFAULT 1;

CREATE TABLE IF NOT EXISTS tunnel_inbounds (
    tunnel_id INTEGER NOT NULL,
    inbound_id INTEGER NOT NULL,
    domain TEXT NOT NULL DEFAULT '',
    listen_port INTEGER NOT NULL DEFAULT 0,
    target_port INTEGER NOT NULL DEFAULT 0,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tunnel_id, inbound_id),
    FOREIGN KEY (tunnel_id) REFERENCES tunnels(id) ON DELETE CASCADE,
    FOREIGN KEY (inbound_id) REFERENCES inbounds(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_tunnel_inbounds_tunnel_id ON tunnel_inbounds(tunnel_id);
CREATE INDEX IF NOT EXISTS idx_tunnel_inbounds_inbound_id ON tunnel_inbounds(inbound_id);

INSERT OR IGNORE INTO tunnel_inbounds (tunnel_id, inbound_id, domain, listen_port, target_port, sort_order)
SELECT id, inbound_id, '', listen_port, target_port, 0
FROM tunnels
WHERE inbound_id IS NOT NULL AND inbound_id > 0;
