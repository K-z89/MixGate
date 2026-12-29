package database

import (
	"context"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"mixgate/internal/crypto"
	"mixgate/internal/models"
)

func TestVPNProviderAccountsAndOutboundProtocolMigration(t *testing.T) {
	dir := t.TempDir()
	key, err := crypto.LoadOrCreateMasterKey("", filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("master key: %v", err)
	}
	enc, err := crypto.NewEncryptor(key)
	if err != nil {
		t.Fatalf("encryptor: %v", err)
	}
	store, err := Open(filepath.Join(dir, "test.db"), enc)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	ctx := context.Background()

	nodeID, err := store.CreateNode(ctx, &models.Node{
		Name:     "migration-node",
		Host:     "203.0.113.30",
		NodeRole: models.NodeRoleMix,
		Status:   "online",
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	outbound, err := store.CreateOutbound(ctx, &models.Outbound{
		NodeID:       nodeID,
		Tag:          "existing-wg",
		Protocol:     "wireguard",
		SettingsJSON: `{"secretKey":"aaa","endpoint":"vpn.example.com:51820"}`,
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("create outbound: %v", err)
	}

	if _, err := store.db.ExecContext(ctx, `INSERT INTO inbounds (id, node_id, tag, protocol, engine, listen_port) VALUES (1, ?, 'in-1', 'vless', 'xray', 443)`, nodeID); err != nil {
		t.Fatalf("insert inbound: %v", err)
	}
	if _, err := store.db.ExecContext(ctx, `INSERT INTO routing_rules (id, node_id, inbound_id, outbound_id, warp_outbound_id) VALUES (1, ?, 1, ?, ?)`, nodeID, outbound.ID, outbound.ID); err != nil {
		t.Fatalf("insert routing rule: %v", err)
	}

	raw, err := fs.ReadFile(migrationsFS, "migrations/020_v110_vpn_outbounds.sql")
	if err != nil {
		t.Fatalf("read migration: %v", err)
	}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	if _, err := tx.ExecContext(ctx, string(raw)); err != nil {
		_ = tx.Rollback()
		t.Fatalf("re-apply migration 020: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit migration 020: %v", err)
	}

	var routedOutboundID, routedWarpID int64
	if err := store.db.QueryRowContext(ctx, `SELECT outbound_id, warp_outbound_id FROM routing_rules WHERE id = 1`).Scan(&routedOutboundID, &routedWarpID); err != nil {
		t.Fatalf("routing rule outbound references lost across migration 020: %v", err)
	}
	if routedOutboundID != outbound.ID || routedWarpID != outbound.ID {
		t.Fatalf("routing references = %d/%d, want %d", routedOutboundID, routedWarpID, outbound.ID)
	}

	preserved, err := store.GetOutboundByID(ctx, outbound.ID)
	if err != nil {
		t.Fatalf("load preserved outbound: %v", err)
	}
	if preserved.Tag != "existing-wg" || !strings.Contains(preserved.SettingsJSON, "vpn.example.com") {
		t.Fatalf("outbound not preserved across rebuild: %+v", preserved)
	}

	for _, protocol := range []string{"freedom", "blackhole", "socks", "http", "trojan", "shadowsocks", "tor"} {
		if _, err := store.CreateOutbound(ctx, &models.Outbound{
			NodeID:       nodeID,
			Tag:          "proto-" + protocol,
			Protocol:     protocol,
			SettingsJSON: `{}`,
			Enabled:      true,
		}); err != nil {
			t.Fatalf("create %s outbound after migration: %v", protocol, err)
		}
	}
	if _, err := store.CreateOutbound(ctx, &models.Outbound{
		NodeID:       nodeID,
		Tag:          "proto-invalid",
		Protocol:     "openvpn",
		SettingsJSON: `{}`,
		Enabled:      true,
	}); err == nil {
		t.Fatal("expected invalid protocol to violate CHECK constraint")
	}

	account, err := store.CreateVPNProviderAccount(ctx, "nordvpn", "main", "token-secret-value")
	if err != nil {
		t.Fatalf("create account: %v", err)
	}
	if !account.SecretSet || account.SecretEnc == "" || strings.Contains(account.SecretEnc, "token-secret-value") {
		t.Fatalf("account secret not encrypted at rest: %+v", account)
	}
	secret, loaded, err := store.GetVPNProviderAccountSecret(ctx, account.ID)
	if err != nil {
		t.Fatalf("get account secret: %v", err)
	}
	if secret != "token-secret-value" || loaded.Provider != "nordvpn" {
		t.Fatalf("unexpected account secret round-trip: %q %+v", secret, loaded)
	}
	if _, err := store.CreateVPNProviderAccount(ctx, "nordvpn", "main", "other"); err == nil {
		t.Fatal("expected duplicate provider+name to violate UNIQUE constraint")
	}
	accounts, err := store.ListVPNProviderAccounts(ctx)
	if err != nil || len(accounts) != 1 {
		t.Fatalf("list accounts: %v %+v", err, accounts)
	}
	if err := store.DeleteVPNProviderAccount(ctx, account.ID); err != nil {
		t.Fatalf("delete account: %v", err)
	}
	if err := store.DeleteVPNProviderAccount(ctx, account.ID); err == nil {
		t.Fatal("expected deleting missing account to fail")
	}
}

func TestMigration020PostgresTranslation(t *testing.T) {
	raw, err := fs.ReadFile(migrationsFS, "migrations/020_v110_vpn_outbounds.sql")
	if err != nil {
		t.Fatalf("read migration: %v", err)
	}
	stmts := TranslateDDLToPostgres(string(raw))
	joined := strings.Join(stmts, ";\n")
	if strings.Contains(joined, "outbounds_v110") {
		t.Fatalf("postgres translation must not rebuild outbounds table: %s", joined)
	}
	if strings.Contains(strings.ToUpper(joined), "DROP TABLE OUTBOUNDS") {
		t.Fatalf("postgres translation must not drop outbounds: %s", joined)
	}
	if !strings.Contains(joined, "vpn_provider_accounts") || !strings.Contains(joined, "BIGSERIAL PRIMARY KEY") {
		t.Fatalf("postgres translation missing accounts table: %s", joined)
	}
	if !strings.Contains(joined, "outbounds_protocol_check") || !strings.Contains(joined, "'tor'") {
		t.Fatalf("postgres translation missing expanded protocol check: %s", joined)
	}
	if strings.Contains(strings.ToUpper(joined), "PRAGMA") {
		t.Fatalf("postgres translation leaked PRAGMA: %s", joined)
	}
}
