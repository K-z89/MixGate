package database

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"mixgate/internal/crypto"
	"mixgate/internal/models"
)

func scan2TestStore(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	key, err := crypto.LoadOrCreateMasterKey("", filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	enc, err := crypto.NewEncryptor(key)
	if err != nil {
		t.Fatal(err)
	}
	store, err := Open(filepath.Join(dir, "test.db"), enc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func TestScan2SecondEnabledL2TPOnNodeRejected(t *testing.T) {
	store := scan2TestStore(t)
	ctx := context.Background()
	nodeID, err := store.CreateNode(ctx, &models.Node{Name: "n1", Host: "203.0.113.1", NodeRole: models.NodeRoleMix, Status: "online"})
	if err != nil {
		t.Fatal(err)
	}
	otherNodeID, err := store.CreateNode(ctx, &models.Node{Name: "n2", Host: "203.0.113.2", NodeRole: models.NodeRoleMix, Status: "online"})
	if err != nil {
		t.Fatal(err)
	}
	mk := func(node int64, tag string, port int, enabled bool) *models.Inbound {
		return &models.Inbound{NodeID: node, Tag: tag, Protocol: "l2tp_ipsec", Engine: "classic_vpn", ListenPort: port, SettingsJSON: `{"psk":"ok-psk-123"}`, Enabled: enabled}
	}
	firstID, err := store.CreateInbound(ctx, mk(nodeID, "l2tp-a", 1701, true))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateInbound(ctx, mk(nodeID, "l2tp-b", 1702, true)); !errors.Is(err, ErrL2TPNodeConflict) {
		t.Fatalf("second enabled L2TP on same node: err=%v, want ErrL2TPNodeConflict", err)
	}
	disabledID, err := store.CreateInbound(ctx, mk(nodeID, "l2tp-c", 1703, false))
	if err != nil {
		t.Fatalf("disabled second L2TP must be allowed: %v", err)
	}
	if _, err := store.CreateInbound(ctx, mk(otherNodeID, "l2tp-d", 1701, true)); err != nil {
		t.Fatalf("L2TP on another node must be allowed: %v", err)
	}
	disabled, err := store.GetInboundByID(ctx, disabledID)
	if err != nil {
		t.Fatal(err)
	}
	disabled.Enabled = true
	if err := store.UpdateInbound(ctx, disabled); !errors.Is(err, ErrL2TPNodeConflict) {
		t.Fatalf("enabling second L2TP: err=%v, want ErrL2TPNodeConflict", err)
	}
	first, err := store.GetInboundByID(ctx, firstID)
	if err != nil {
		t.Fatal(err)
	}
	first.Remark = "still fine"
	if err := store.UpdateInbound(ctx, first); err != nil {
		t.Fatalf("updating the existing enabled L2TP must be allowed: %v", err)
	}
}

func TestScan2ClaimTelemetryHeartbeatIdempotent(t *testing.T) {
	store := scan2TestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	first, err := store.ClaimTelemetryHeartbeat(ctx, 5, "hb-1", now)
	if err != nil || !first {
		t.Fatalf("first claim = %v, %v", first, err)
	}
	again, err := store.ClaimTelemetryHeartbeat(ctx, 5, "hb-1", now)
	if err != nil || again {
		t.Fatalf("replay claim = %v, %v, want false", again, err)
	}
	otherNode, err := store.ClaimTelemetryHeartbeat(ctx, 6, "hb-1", now)
	if err != nil || !otherNode {
		t.Fatalf("same id on another node = %v, %v, want true", otherNode, err)
	}
	if _, err := store.ClaimTelemetryHeartbeat(ctx, 5, "", now); err == nil {
		t.Fatal("empty heartbeat id must be rejected")
	}
}
