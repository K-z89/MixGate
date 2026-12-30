package database

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mixgate/internal/crypto"
	"mixgate/internal/models"
)

func openMultiTestStore(t *testing.T) *Store {
	t.Helper()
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
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func seedMultiNodes(t *testing.T, store *Store) (foreignID, iranID int64) {
	t.Helper()
	ctx := context.Background()
	foreignID, err := store.CreateNode(ctx, &models.Node{
		NodeUUID: "multi-foreign", Name: "de-multi", Host: "198.51.100.10",
		NodeRole: models.NodeRoleMix, AgentVersion: "0.4.0", CertFingerprint: "fp-foreign", Status: "online",
	})
	if err != nil {
		t.Fatalf("create foreign node: %v", err)
	}
	iranID, err = store.CreateNode(ctx, &models.Node{
		NodeUUID: "multi-iran", Name: "ir-multi", Host: "185.10.20.30",
		NodeRole: models.NodeRoleMixel, AgentVersion: "0.4.0-mixel", CertFingerprint: "fp-iran", Status: "online",
	})
	if err != nil {
		t.Fatalf("create iran node: %v", err)
	}
	return foreignID, iranID
}

func seedMultiInbound(t *testing.T, store *Store, nodeID int64, tag string, port int, coeff float64) int64 {
	t.Helper()
	id, err := store.CreateInbound(context.Background(), &models.Inbound{
		NodeID: nodeID, Tag: tag, Remark: tag, Protocol: "vless", Engine: "xray",
		ListenPort: port, SettingsJSON: "{}", TrafficCoefficient: coeff, Enabled: true,
	})
	if err != nil {
		t.Fatalf("create inbound %s: %v", tag, err)
	}
	return id
}

func gamingTunnel(name string, iranID, foreignID int64, links []models.TunnelInboundLink, factor int, enabled bool) *models.Tunnel {
	return &models.Tunnel{
		Name: name, IranNodeID: iranID, ForeignNodeID: foreignID,
		Inbounds: links, Engine: "native", Mode: "udp_reverse", Protocol: "udp",
		TransportPort: 41001, MTU: 1280, KeepaliveSec: 15, Enabled: enabled, Status: "pending",
		Config: models.TunnelConfig{CarryUDP: true, GamingStability: true, GamingDupFactor: factor},
	}
}

func TestMigration022BackfillLosslessAndPostgresTranslation(t *testing.T) {
	store := openMultiTestStore(t)
	ctx := context.Background()
	foreignID, iranID := seedMultiNodes(t, store)
	inboundID := seedMultiInbound(t, store, foreignID, "legacy-in", 443, 0)
	inb, err := store.GetInboundByID(ctx, inboundID)
	if err != nil {
		t.Fatalf("get inbound: %v", err)
	}
	if inb.TrafficCoefficient != 1 {
		t.Fatalf("default coefficient = %v, want 1", inb.TrafficCoefficient)
	}
	legacy := &models.Tunnel{
		Name: "legacy-tunnel", IranNodeID: iranID, ForeignNodeID: foreignID,
		InboundID: &inboundID, ListenPort: 21001, TargetPort: 443,
		Engine: "native", Mode: "tcp", Protocol: "tcp", TransportPort: 41002,
		MTU: 1280, KeepaliveSec: 15, Enabled: true, Status: "pending",
	}
	created, err := store.CreateTunnel(ctx, legacy)
	if err != nil {
		t.Fatalf("create legacy tunnel: %v", err)
	}
	if len(created.Inbounds) != 1 || created.Inbounds[0].InboundID != inboundID {
		t.Fatalf("legacy create links = %+v", created.Inbounds)
	}
	if _, err := store.DB().ExecContext(ctx, `DELETE FROM tunnel_inbounds WHERE tunnel_id = ?`, created.ID); err != nil {
		t.Fatalf("delete junction: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join("migrations", "022_tunnel_inbounds_coefficient.sql"))
	if err != nil {
		t.Fatalf("read migration: %v", err)
	}
	for _, stmt := range strings.Split(string(raw), ";") {
		stmt = strings.TrimSpace(stmt)
		if stmt == "" || strings.HasPrefix(strings.ToUpper(stmt), "ALTER TABLE INBOUNDS ADD COLUMN") {
			continue
		}
		if _, err := store.DB().ExecContext(ctx, stmt); err != nil {
			t.Fatalf("reapply migration stmt %q: %v", stmt, err)
		}
	}
	links, err := store.ListTunnelInboundLinks(ctx, created.ID)
	if err != nil {
		t.Fatalf("list links: %v", err)
	}
	if len(links) != 1 || links[0].InboundID != inboundID || links[0].ListenPort != 21001 || links[0].TargetPort != 443 || links[0].Domain != "" {
		t.Fatalf("backfilled links = %+v", links)
	}
	pg := strings.Join(TranslateDDLToPostgres(string(raw)), "\n")
	for _, want := range []string{"tunnel_inbounds", "traffic_coefficient", "DOUBLE PRECISION", "ON CONFLICT DO NOTHING", "ON DELETE CASCADE"} {
		if !strings.Contains(pg, want) {
			t.Fatalf("postgres translation missing %q:\n%s", want, pg)
		}
	}
	if strings.Contains(pg, "INSERT OR IGNORE") {
		t.Fatalf("postgres translation kept sqlite syntax:\n%s", pg)
	}
}

func TestTunnelMultiLinkCRUDAndCascade(t *testing.T) {
	store := openMultiTestStore(t)
	ctx := context.Background()
	foreignID, iranID := seedMultiNodes(t, store)
	inA := seedMultiInbound(t, store, foreignID, "in-a", 443, 1)
	inB := seedMultiInbound(t, store, foreignID, "in-b", 8443, 1)
	tun := gamingTunnel("multi", iranID, foreignID, []models.TunnelInboundLink{
		{InboundID: inA, Domain: "a.example.com", ListenPort: 22001, TargetPort: 443},
		{InboundID: inB, Domain: "b.example.com", ListenPort: 22002, TargetPort: 8443},
	}, 2, true)
	created, err := store.CreateTunnel(ctx, tun)
	if err != nil {
		t.Fatalf("create tunnel: %v", err)
	}
	if created.InboundID == nil || *created.InboundID != inA || created.ListenPort != 22001 || created.TargetPort != 443 {
		t.Fatalf("legacy mirror wrong: %+v", created)
	}
	if len(created.Inbounds) != 2 || created.Inbounds[1].InboundTag != "in-b" || created.Inbounds[1].Domain != "b.example.com" {
		t.Fatalf("links wrong: %+v", created.Inbounds)
	}
	conflict, err := store.HasTunnelPortConflict(ctx, iranID, 22002, created.ID+100)
	if err != nil || !conflict {
		t.Fatalf("junction port conflict = %v, %v", conflict, err)
	}
	used, err := store.UsedPortsOnNode(ctx, iranID)
	if err != nil || !used[22001] || !used[22002] {
		t.Fatalf("used ports = %v, %v", used, err)
	}
	created.Inbounds = []models.TunnelInboundLink{
		{InboundID: inB, ListenPort: 22002, TargetPort: 8443},
		{InboundID: inA, ListenPort: 22001, TargetPort: 443},
	}
	if _, err := store.UpdateTunnel(ctx, created); err != nil {
		t.Fatalf("update tunnel reorder: %v", err)
	}
	got, err := store.GetTunnelByID(ctx, created.ID)
	if err != nil {
		t.Fatalf("get tunnel: %v", err)
	}
	if got.InboundID == nil || *got.InboundID != inB || got.Inbounds[0].InboundID != inB {
		t.Fatalf("reorder legacy mirror wrong: %+v", got)
	}
	if err := store.DeleteInbound(ctx, inB); err != nil {
		t.Fatalf("delete inbound: %v", err)
	}
	got, err = store.GetTunnelByID(ctx, created.ID)
	if err != nil {
		t.Fatalf("get tunnel after inbound delete: %v", err)
	}
	if len(got.Inbounds) != 1 || got.Inbounds[0].InboundID != inA || got.InboundID == nil || *got.InboundID != inA {
		t.Fatalf("after inbound delete: %+v", got)
	}
	got.Inbounds = []models.TunnelInboundLink{}
	if _, err := store.UpdateTunnel(ctx, got); err != nil {
		t.Fatalf("clear links: %v", err)
	}
	got, err = store.GetTunnelByID(ctx, created.ID)
	if err != nil {
		t.Fatalf("get cleared tunnel: %v", err)
	}
	if len(got.Inbounds) != 0 || got.InboundID != nil {
		t.Fatalf("cleared tunnel still linked: %+v", got)
	}
	if err := store.DeleteTunnel(ctx, created.ID); err != nil {
		t.Fatalf("delete tunnel: %v", err)
	}
	var count int
	if err := store.DB().QueryRowContext(ctx, `SELECT COUNT(1) FROM tunnel_inbounds WHERE tunnel_id = ?`, created.ID).Scan(&count); err != nil {
		t.Fatalf("count junction: %v", err)
	}
	if count != 0 {
		t.Fatalf("junction rows after tunnel delete = %d", count)
	}
}

func TestCoefficientMaxWinsNeverStacks(t *testing.T) {
	store := openMultiTestStore(t)
	ctx := context.Background()
	foreignID, iranID := seedMultiNodes(t, store)
	inboundID := seedMultiInbound(t, store, foreignID, "game-in", 51820, 1.5)
	link := []models.TunnelInboundLink{{InboundID: inboundID, ListenPort: 23001, TargetPort: 51820}}
	if _, err := store.CreateTunnel(ctx, gamingTunnel("game-x2", iranID, foreignID, link, 2, true)); err != nil {
		t.Fatalf("create x2 tunnel: %v", err)
	}
	link3 := []models.TunnelInboundLink{{InboundID: inboundID, ListenPort: 23002, TargetPort: 51820}}
	t3 := gamingTunnel("game-x3", iranID, foreignID, link3, 3, true)
	t3.TransportPort = 41003
	created3, err := store.CreateTunnel(ctx, t3)
	if err != nil {
		t.Fatalf("create x3 tunnel: %v", err)
	}
	inb, err := store.GetInboundByID(ctx, inboundID)
	if err != nil {
		t.Fatalf("get inbound: %v", err)
	}
	if err := store.PopulateInboundCoefficient(ctx, inb); err != nil {
		t.Fatalf("populate coefficient: %v", err)
	}
	if inb.EffectiveCoefficient != 4.5 || inb.CoefficientSource != "gaming_x3:game-x3" {
		t.Fatalf("effective = %v source %q, want 4.5 gaming_x3:game-x3", inb.EffectiveCoefficient, inb.CoefficientSource)
	}
	if err := store.SetTunnelEnabled(ctx, created3.ID, false); err != nil {
		t.Fatalf("disable x3: %v", err)
	}
	inb, _ = store.GetInboundByID(ctx, inboundID)
	if err := store.PopulateInboundCoefficient(ctx, inb); err != nil {
		t.Fatalf("populate after disable: %v", err)
	}
	if inb.EffectiveCoefficient != 3 || inb.CoefficientSource != "gaming_x2:game-x2" {
		t.Fatalf("after disable effective = %v source %q, want 3 gaming_x2:game-x2", inb.EffectiveCoefficient, inb.CoefficientSource)
	}
	plain := gamingTunnel("plain", iranID, foreignID, []models.TunnelInboundLink{{InboundID: inboundID, ListenPort: 23003, TargetPort: 51820}}, 3, true)
	plain.Config.GamingStability = false
	plain.TransportPort = 41004
	if _, err := store.CreateTunnel(ctx, plain); err != nil {
		t.Fatalf("create plain tunnel: %v", err)
	}
	inb, _ = store.GetInboundByID(ctx, inboundID)
	if err := store.PopulateInboundCoefficient(ctx, inb); err != nil {
		t.Fatalf("populate after plain: %v", err)
	}
	if inb.EffectiveCoefficient != 3 {
		t.Fatalf("gaming-off tunnel changed effective to %v", inb.EffectiveCoefficient)
	}
}

func seedAccountingClient(t *testing.T, store *Store, inboundID int64, limit int64) (adminID, clientID int64) {
	t.Helper()
	ctx := context.Background()
	adminID, err := store.CreateAdmin(ctx, &models.Admin{
		Username: "acct", PasswordHash: "hash", Role: models.RoleSuperAdmin, CustomPath: "/acct", Enabled: true,
	})
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	clientID, err = store.CreateClient(ctx, &models.Client{
		AdminID: adminID, InboundID: inboundID, EmailOrName: "acct-client",
		SubToken: "acct-token", ConfigJSON: "{}", TrafficLimitBytes: limit, Enabled: true,
	})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}
	return adminID, clientID
}

func TestAccountingCoefficientExactlyOnce(t *testing.T) {
	store := openMultiTestStore(t)
	ctx := context.Background()
	foreignID, iranID := seedMultiNodes(t, store)
	inboundID := seedMultiInbound(t, store, foreignID, "acct-in", 51821, 1.5)
	if _, err := store.CreateTunnel(ctx, gamingTunnel("acct-x2", iranID, foreignID,
		[]models.TunnelInboundLink{{InboundID: inboundID, ListenPort: 24001, TargetPort: 51821}}, 2, true)); err != nil {
		t.Fatalf("create gaming tunnel: %v", err)
	}
	adminID, clientID := seedAccountingClient(t, store, inboundID, 0)
	delta, _, _, _, err := store.ApplyClientInboundDeltaTelemetry(ctx, clientID, inboundID, 400, 600, true, nil, nil)
	if err != nil {
		t.Fatalf("delta telemetry: %v", err)
	}
	if delta != 3000 {
		t.Fatalf("scaled delta = %d, want 3000 (1000 * 1.5 * 2)", delta)
	}
	client, err := store.GetClientByID(ctx, clientID)
	if err != nil {
		t.Fatalf("get client: %v", err)
	}
	if client.TrafficUsedBytes != 3000 || client.UploadBytes != 1800 || client.DownloadBytes != 1200 {
		t.Fatalf("client usage = used %d up %d down %d", client.TrafficUsedBytes, client.UploadBytes, client.DownloadBytes)
	}
	inb, err := store.GetInboundByID(ctx, inboundID)
	if err != nil {
		t.Fatalf("get inbound: %v", err)
	}
	if inb.UsedBytes != 3000 {
		t.Fatalf("inbound used = %d, want 3000", inb.UsedBytes)
	}
	admin, err := store.GetAdminByID(ctx, adminID)
	if err != nil {
		t.Fatalf("get admin: %v", err)
	}
	if admin.TrafficUsedBytes != 3000 {
		t.Fatalf("admin used = %d, want 3000", admin.TrafficUsedBytes)
	}
	delta, _, _, _, err = store.ApplyClientInboundTelemetryDetailed(ctx, clientID, inboundID, 1000, 1000, true, nil)
	if err != nil {
		t.Fatalf("cumulative telemetry: %v", err)
	}
	if delta != 6000 {
		t.Fatalf("cumulative scaled delta = %d, want 6000", delta)
	}
	delta, _, _, _, err = store.ApplyClientInboundTelemetryDetailed(ctx, clientID, inboundID, 1000, 1000, true, nil)
	if err != nil {
		t.Fatalf("repeat cumulative telemetry: %v", err)
	}
	if delta != 0 {
		t.Fatalf("repeat heartbeat reapplied coefficient, delta = %d", delta)
	}
	client, _ = store.GetClientByID(ctx, clientID)
	if client.TrafficUsedBytes != 9000 || client.LastRxBytes != 1000 || client.LastTxBytes != 1000 {
		t.Fatalf("after cumulative used=%d lastRx=%d lastTx=%d", client.TrafficUsedBytes, client.LastRxBytes, client.LastTxBytes)
	}
}

func TestAccountingX3QuotaAutoDisable(t *testing.T) {
	store := openMultiTestStore(t)
	ctx := context.Background()
	foreignID, iranID := seedMultiNodes(t, store)
	inboundID := seedMultiInbound(t, store, foreignID, "quota-in", 51822, 1)
	if _, err := store.CreateTunnel(ctx, gamingTunnel("quota-x3", iranID, foreignID,
		[]models.TunnelInboundLink{{InboundID: inboundID, ListenPort: 25001, TargetPort: 51822}}, 3, true)); err != nil {
		t.Fatalf("create gaming tunnel: %v", err)
	}
	_, clientID := seedAccountingClient(t, store, inboundID, 2500)
	delta, autoDisabled, _, _, err := store.ApplyClientInboundDeltaTelemetry(ctx, clientID, inboundID, 500, 500, true, nil, nil)
	if err != nil {
		t.Fatalf("delta telemetry: %v", err)
	}
	if delta != 3000 || !autoDisabled {
		t.Fatalf("delta=%d autoDisabled=%v, want 3000 true", delta, autoDisabled)
	}
	client, err := store.GetClientByID(ctx, clientID)
	if err != nil {
		t.Fatalf("get client: %v", err)
	}
	if client.Enabled {
		t.Fatalf("client still enabled after coefficient quota exhaustion")
	}
}
