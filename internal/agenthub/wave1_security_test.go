package agenthub

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mixgate/internal/crypto"
	"mixgate/internal/models"
)

func TestWave1ArtifactLyingSidecarIgnored(t *testing.T) {
	dir := t.TempDir()
	artifact := filepath.Join(dir, "node_mix-linux-amd64")
	content := []byte("real-artifact-bytes")
	if err := os.WriteFile(artifact, content, 0o644); err != nil {
		t.Fatal(err)
	}
	lying := strings.Repeat("a", 64)
	if err := os.WriteFile(artifact+".sha256", []byte(lying+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	want := hex.EncodeToString(sum[:])
	got, ok := readCachedFileSHA(artifact)
	if !ok || got != want {
		t.Fatalf("readCachedFileSHA = %q ok=%v, want recomputed %q", got, ok, want)
	}
	sidecar, err := os.ReadFile(artifact + ".sha256")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(sidecar)) != want {
		t.Fatalf("sidecar not corrected: %q", string(sidecar))
	}
	cache := &ArtifactCache{cacheDir: dir}
	if err := os.WriteFile(artifact+".sha256", []byte(lying+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	listed, _, err := cache.ListCached()
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 1 || listed[0].SHA256 != want {
		t.Fatalf("ListCached trusted lying sidecar: %+v", listed)
	}
}

func TestWave1CrossNodeTelemetryRejected(t *testing.T) {
	store, _, hub := setupHubTestEnv(t)
	ctx := context.Background()
	passHash, _ := crypto.HashPassword("SuperSecret123!")
	adminID, err := store.CreateAdmin(ctx, &models.Admin{
		Username: "owner1", PasswordHash: passHash, Role: models.RoleReseller, CustomPath: "/o1", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	nodeA, err := store.CreateNode(ctx, &models.Node{NodeUUID: "uuid-a", Name: "a", Host: "127.0.0.1", Status: "online"})
	if err != nil {
		t.Fatal(err)
	}
	nodeB, err := store.CreateNode(ctx, &models.Node{NodeUUID: "uuid-b", Name: "b", Host: "127.0.0.2", Status: "online"})
	if err != nil {
		t.Fatal(err)
	}
	inbB, err := store.CreateInbound(ctx, &models.Inbound{
		NodeID: nodeB, Tag: "wg-b", Protocol: "wireguard", Engine: "kernel_wg", ListenPort: 51821,
		SettingsJSON: `{"interface_name":"wg1"}`, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	clientID, err := store.CreateClient(ctx, &models.Client{
		AdminID: adminID, InboundID: inbB, EmailOrName: "bob", SubToken: "tok-bob",
		ConfigJSON: `{"public_key":"xyz"}`, TrafficLimitBytes: 100000, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	hb := HeartbeatPayload{
		AgentVersion: "test",
		PeerStats: []PeerTrafficStat{{
			ClientID: clientID, InboundID: inbB, RxBytes: 5000, TxBytes: 5000,
			IsDelta: true, Online: true, LastHandshakeUnix: time.Now().UTC().Unix(),
		}},
		InboundStats: []InboundTrafficStat{{InboundID: inbB, RxRate: 999, TxRate: 999}},
	}
	hub.ProcessHeartbeat(ctx, nodeA, hb)
	cl, err := store.GetClientByID(ctx, clientID)
	if err != nil {
		t.Fatal(err)
	}
	if cl.TrafficUsedBytes != 0 {
		t.Fatalf("cross-node telemetry applied: used=%d, want 0", cl.TrafficUsedBytes)
	}
	hub.ProcessHeartbeat(ctx, nodeB, hb)
	cl, err = store.GetClientByID(ctx, clientID)
	if err != nil {
		t.Fatal(err)
	}
	if cl.TrafficUsedBytes != 10000 {
		t.Fatalf("same-node telemetry not applied: used=%d, want 10000", cl.TrafficUsedBytes)
	}
}
