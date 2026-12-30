package database

import (
	"context"
	"database/sql"
	"io/fs"
	"math"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"mixgate/internal/crypto"
	"mixgate/internal/models"
)

func TestPostgresMigrationsAddColumnIdempotent(t *testing.T) {
	names, err := listMigrationFiles()
	if err != nil {
		t.Fatalf("list migrations: %v", err)
	}
	for _, name := range names {
		raw, err := fs.ReadFile(migrationsFS, "migrations/"+name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		for _, stmt := range TranslateDDLToPostgres(string(raw)) {
			upper := strings.ToUpper(stmt)
			if strings.Contains(upper, "ADD COLUMN") && !strings.Contains(upper, "ADD COLUMN IF NOT EXISTS") {
				t.Fatalf("migration %s emits non-idempotent ADD COLUMN for postgres: %s", name, stmt)
			}
		}
	}
}

func TestScaleBytesByCoefficientOverflow(t *testing.T) {
	if got := scaleBytesByCoefficient(math.MaxInt64, 30); got != math.MaxInt64 {
		t.Fatalf("expected saturation to MaxInt64, got %d", got)
	}
	if got := scaleBytesByCoefficient(100, 2.5); got != 250 {
		t.Fatalf("expected 250, got %d", got)
	}
	if got := saturatingAddInt64(math.MaxInt64-1, 10); got != math.MaxInt64 {
		t.Fatalf("expected saturating add, got %d", got)
	}
}

func seedSweepClient(t *testing.T, store *Store) (clientID, inboundID int64) {
	t.Helper()
	ctx := context.Background()
	foreignID, _ := seedMultiNodes(t, store)
	inboundID = seedMultiInbound(t, store, foreignID, "sweep-in", 8443, 1)
	adminID, err := store.CreateAdmin(ctx, &models.Admin{
		Username: "sweep-admin", PasswordHash: "hash", Role: models.RoleSuperAdmin,
		CustomPath: "/mg-sweep", Enabled: true,
	})
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	clientID, err = store.CreateClient(ctx, &models.Client{
		AdminID: adminID, InboundID: inboundID, EmailOrName: "sweep-client",
		SubToken: "sweep-sub-token", ConfigJSON: "{}", Enabled: true,
	})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}
	return clientID, inboundID
}

func TestConcurrentCumulativeTelemetryExactlyOnce(t *testing.T) {
	store := openMultiTestStore(t)
	ctx := context.Background()
	clientID, _ := seedSweepClient(t, store)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, _, _, _ = store.ApplyClientTelemetryDetailed(ctx, clientID, 1000, 500, true, nil)
		}()
	}
	wg.Wait()
	cl, err := store.GetClientByID(ctx, clientID)
	if err != nil {
		t.Fatalf("get client: %v", err)
	}
	if cl.TrafficUsedBytes != 1500 {
		t.Fatalf("expected exactly-once accounting 1500, got %d", cl.TrafficUsedBytes)
	}
}

func TestNegativeTelemetryCountersClamped(t *testing.T) {
	store := openMultiTestStore(t)
	ctx := context.Background()
	clientID, _ := seedSweepClient(t, store)
	if _, _, _, _, err := store.ApplyClientTelemetryDetailed(ctx, clientID, -5000, -5000, true, nil); err != nil {
		t.Fatalf("apply negative: %v", err)
	}
	delta, _, _, _, err := store.ApplyClientTelemetryDetailed(ctx, clientID, 100, 100, true, nil)
	if err != nil {
		t.Fatalf("apply positive: %v", err)
	}
	if delta != 200 {
		t.Fatalf("expected delta 200 after clamped negative report, got %d", delta)
	}
	cl, err := store.GetClientByID(ctx, clientID)
	if err != nil {
		t.Fatalf("get client: %v", err)
	}
	if cl.LastRxBytes != 100 || cl.LastTxBytes != 100 {
		t.Fatalf("expected stored counters 100/100, got %d/%d", cl.LastRxBytes, cl.LastTxBytes)
	}
}

func TestUpdateTunnelLinksRollbackOnBadInbound(t *testing.T) {
	store := openMultiTestStore(t)
	ctx := context.Background()
	foreignID, iranID := seedMultiNodes(t, store)
	inboundID := seedMultiInbound(t, store, foreignID, "rb-in", 9443, 1)
	tun, err := store.CreateTunnel(ctx, &models.Tunnel{
		Name: "rb-tun", IranNodeID: iranID, ForeignNodeID: foreignID,
		Inbounds: []models.TunnelInboundLink{{InboundID: inboundID, ListenPort: 10443, TargetPort: 9443}},
		Engine:   "native", Mode: "tcpmux", Protocol: "tcp",
		ListenPort: 10443, TargetPort: 9443, TransportPort: 41002, Enabled: true, Status: "pending",
	})
	if err != nil {
		t.Fatalf("create tunnel: %v", err)
	}
	bad := *tun
	bad.Name = "rb-tun-renamed"
	bad.Inbounds = []models.TunnelInboundLink{{InboundID: 999999, ListenPort: 10444, TargetPort: 9443}}
	if _, err := store.UpdateTunnel(ctx, &bad); err == nil {
		t.Fatalf("expected update with unknown inbound to fail")
	}
	after, err := store.GetTunnelByID(ctx, tun.ID)
	if err != nil {
		t.Fatalf("get tunnel: %v", err)
	}
	if after.Name != "rb-tun" {
		t.Fatalf("expected rollback to keep name rb-tun, got %q", after.Name)
	}
	if len(after.Inbounds) != 1 || after.Inbounds[0].InboundID != inboundID {
		t.Fatalf("expected original link preserved, got %+v", after.Inbounds)
	}
}

func TestUsedPortsOnNodeExcludesForeignListenPort(t *testing.T) {
	store := openMultiTestStore(t)
	ctx := context.Background()
	foreignID, iranID := seedMultiNodes(t, store)
	if _, err := store.CreateTunnel(ctx, &models.Tunnel{
		Name: "ports-tun", IranNodeID: iranID, ForeignNodeID: foreignID,
		Engine: "native", Mode: "tcpmux", Protocol: "tcp",
		ListenPort: 12001, TargetPort: 443, TransportPort: 12002, Enabled: true, Status: "pending",
	}); err != nil {
		t.Fatalf("create tunnel: %v", err)
	}
	usedForeign, err := store.UsedPortsOnNode(ctx, foreignID)
	if err != nil {
		t.Fatalf("used ports foreign: %v", err)
	}
	if usedForeign[12001] {
		t.Fatalf("foreign node must not reserve iran listen port 12001")
	}
	if !usedForeign[12002] {
		t.Fatalf("foreign node must reserve transport port 12002")
	}
	usedIran, err := store.UsedPortsOnNode(ctx, iranID)
	if err != nil {
		t.Fatalf("used ports iran: %v", err)
	}
	if !usedIran[12001] || !usedIran[12002] {
		t.Fatalf("iran node must reserve listen+transport ports, got %v", usedIran)
	}
}

func TestSQLiteUpgradeFromMigration012PreservesData(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "upgrade.db")
	rawDB, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=foreign_keys(ON)")
	if err != nil {
		t.Fatalf("open old database: %v", err)
	}
	rawDB.SetMaxOpenConns(1)
	if _, err := rawDB.Exec(`CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, applied_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		t.Fatalf("create old schema_migrations: %v", err)
	}
	names, err := listMigrationFiles()
	if err != nil {
		t.Fatalf("list migrations: %v", err)
	}
	for _, name := range names {
		if name > "012_v040_tunnel_engines.sql" {
			continue
		}
		raw, err := fs.ReadFile(migrationsFS, "migrations/"+name)
		if err != nil {
			t.Fatalf("read old migration %s: %v", name, err)
		}
		if _, err := rawDB.Exec(string(raw)); err != nil {
			t.Fatalf("apply old migration %s: %v", name, err)
		}
		if _, err := rawDB.Exec(`INSERT INTO schema_migrations (version) VALUES (?)`, name); err != nil {
			t.Fatalf("record old migration %s: %v", name, err)
		}
	}
	seed := []string{
		`INSERT INTO admins (id, username, password_hash, role, custom_path, enabled) VALUES (1, 'upgrade-admin', 'hash', 'super_admin', '/mg-upgrade', 1)`,
		`INSERT INTO nodes (id, name, host, node_uuid, node_role, status) VALUES (1, 'foreign-old', '198.51.100.20', 'foreign-old-uuid', 'node_mix', 'online')`,
		`INSERT INTO nodes (id, name, host, node_uuid, node_role, status) VALUES (2, 'iran-old', '185.10.20.40', 'iran-old-uuid', 'mixel', 'online')`,
		`INSERT INTO inbounds (id, node_id, tag, protocol, engine, listen_port, settings_enc, enabled) VALUES (1, 1, 'old-in', 'vless', 'xray', 8443, '', 1)`,
		`INSERT INTO clients (id, admin_id, inbound_id, email_or_name, sub_token, config_enc, traffic_used_bytes, last_rx_bytes, last_tx_bytes, upload_bytes, download_bytes, enabled) VALUES (1, 1, 1, 'old-client', 'old-sub-token', '', 12345, 7000, 5345, 7000, 5345, 1)`,
		`INSERT INTO client_inbounds (client_id, inbound_id, config_enc, last_rx_bytes, last_tx_bytes, upload_bytes, download_bytes, enabled) VALUES (1, 1, '', 7000, 5345, 7000, 5345, 1)`,
		`INSERT INTO tunnels (id, name, iran_node_id, foreign_node_id, inbound_id, engine, mode, protocol, listen_port, target_port, transport_port, mtu, keepalive_sec, enabled, status) VALUES (1, 'old-tunnel', 2, 1, 1, 'native', 'tcpmux', 'tcp', 12001, 8443, 41001, 1280, 15, 1, 'pending')`,
	}
	for _, stmt := range seed {
		if _, err := rawDB.Exec(stmt); err != nil {
			t.Fatalf("seed old schema %q: %v", stmt, err)
		}
	}
	if err := rawDB.Close(); err != nil {
		t.Fatalf("close old database: %v", err)
	}
	key, err := crypto.LoadOrCreateMasterKey("", filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("master key: %v", err)
	}
	enc, err := crypto.NewEncryptor(key)
	if err != nil {
		t.Fatalf("encryptor: %v", err)
	}
	ctx := context.Background()
	for attempt := 0; attempt < 2; attempt++ {
		store, err := Open(dbPath, enc)
		if err != nil {
			t.Fatalf("open upgraded database attempt %d: %v", attempt, err)
		}
		var migrationCount int
		if err := store.DB().QueryRowContext(ctx, `SELECT COUNT(1) FROM schema_migrations`).Scan(&migrationCount); err != nil {
			t.Fatalf("count migrations: %v", err)
		}
		if migrationCount != len(names) {
			t.Fatalf("migration count = %d, want %d", migrationCount, len(names))
		}
		client, err := store.GetClientByID(ctx, 1)
		if err != nil {
			t.Fatalf("get upgraded client: %v", err)
		}
		if client.EmailOrName != "old-client" || client.TrafficUsedBytes != 12345 || client.LastRxBytes != 7000 || client.LastTxBytes != 5345 {
			t.Fatalf("client data changed during upgrade: %+v", client)
		}
		inbound, err := store.GetInboundByID(ctx, 1)
		if err != nil {
			t.Fatalf("get upgraded inbound: %v", err)
		}
		if inbound.Tag != "old-in" || inbound.TrafficCoefficient != 1 {
			t.Fatalf("inbound data/default changed during upgrade: %+v", inbound)
		}
		tunnel, err := store.GetTunnelByID(ctx, 1)
		if err != nil {
			t.Fatalf("get upgraded tunnel: %v", err)
		}
		if tunnel.Name != "old-tunnel" || len(tunnel.Inbounds) != 1 || tunnel.Inbounds[0].InboundID != 1 || tunnel.Inbounds[0].ListenPort != 12001 || tunnel.Inbounds[0].TargetPort != 8443 {
			t.Fatalf("tunnel/link data changed during upgrade: %+v", tunnel)
		}
		var clientInboundCount int
		if err := store.DB().QueryRowContext(ctx, `SELECT COUNT(1) FROM client_inbounds WHERE client_id = 1 AND inbound_id = 1`).Scan(&clientInboundCount); err != nil {
			t.Fatalf("count client_inbounds: %v", err)
		}
		if clientInboundCount != 1 {
			t.Fatalf("client_inbounds count = %d, want 1", clientInboundCount)
		}
		if err := store.Close(); err != nil {
			t.Fatalf("close upgraded database: %v", err)
		}
	}
}
