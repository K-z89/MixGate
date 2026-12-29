PRAGMA defer_foreign_keys = ON;

CREATE TABLE IF NOT EXISTS vpn_provider_accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    provider TEXT NOT NULL,
    name TEXT NOT NULL,
    secret_enc TEXT NOT NULL DEFAULT '',
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(provider, name)
);

CREATE INDEX IF NOT EXISTS idx_vpn_provider_accounts_provider ON vpn_provider_accounts(provider);

CREATE TABLE outbounds_v110 (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id INTEGER NOT NULL,
    tag TEXT NOT NULL,
    protocol TEXT NOT NULL CHECK (protocol IN ('wireguard', 'warp', 'vless', 'vmess', 'freedom', 'blackhole', 'socks', 'http', 'trojan', 'shadowsocks', 'tor')),
    settings_enc TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    last_ping_ms INTEGER NULL,
    last_tested_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (node_id) REFERENCES nodes(id) ON DELETE CASCADE,
    UNIQUE(node_id, tag)
);

INSERT INTO outbounds_v110 (id, node_id, tag, protocol, settings_enc, enabled, last_ping_ms, last_tested_at, created_at, updated_at)
SELECT id, node_id, tag, protocol, settings_enc, enabled, last_ping_ms, last_tested_at, created_at, updated_at
FROM outbounds;

CREATE TEMP TABLE v110_routing_outbound_refs AS
SELECT id, outbound_id, warp_outbound_id FROM routing_rules;

DROP TABLE outbounds;
ALTER TABLE outbounds_v110 RENAME TO outbounds;

UPDATE routing_rules
SET outbound_id = (SELECT outbound_id FROM v110_routing_outbound_refs WHERE v110_routing_outbound_refs.id = routing_rules.id),
    warp_outbound_id = (SELECT warp_outbound_id FROM v110_routing_outbound_refs WHERE v110_routing_outbound_refs.id = routing_rules.id);

DROP TABLE v110_routing_outbound_refs;

CREATE INDEX IF NOT EXISTS idx_outbounds_node_protocol ON outbounds(node_id, protocol);
