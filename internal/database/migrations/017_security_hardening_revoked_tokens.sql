CREATE TABLE IF NOT EXISTS revoked_tokens (
	jti_hash TEXT PRIMARY KEY,
	admin_id INTEGER NOT NULL DEFAULT 0,
	expires_at DATETIME NOT NULL,
	revoked_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_revoked_tokens_expires ON revoked_tokens(expires_at);
CREATE TABLE IF NOT EXISTS token_revocation_epochs (
	admin_id INTEGER PRIMARY KEY,
	revoked_before DATETIME NOT NULL
);
