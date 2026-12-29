ALTER TABLE client_groups ADD COLUMN admin_id INTEGER NULL;
CREATE INDEX IF NOT EXISTS idx_client_groups_admin_id ON client_groups(admin_id);
