package agenthub

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"mixgate/internal/models"
)

func TestReconnectDelayShortLivedConnectionKeepsBackoff(t *testing.T) {
	base := 2 * time.Second
	maxBackoff := 10 * time.Second
	if got := ReconnectDelay(8*time.Second, base, maxBackoff, time.Second, true); got != 8*time.Second {
		t.Fatalf("short-lived connection reset backoff to %s", got)
	}
	if got := ReconnectDelay(8*time.Second, base, maxBackoff, time.Minute, true); got != base {
		t.Fatalf("stable connection did not reset backoff, got %s", got)
	}
	if got := ReconnectDelay(8*time.Second, base, maxBackoff, 0, false); got != 8*time.Second {
		t.Fatalf("failed dial changed backoff to %s", got)
	}
}

func TestBuildSyncTunnelsConcurrentCertConsistencyAndOfflinePush(t *testing.T) {
	store, _, hub := setupHubTestEnv(t)
	ctx := context.Background()
	iranID, err := store.CreateNode(ctx, &models.Node{
		NodeUUID: "iran-fix-1",
		Name:     "iran-fix",
		Host:     "198.51.100.10",
		NodeRole: models.NodeRoleMixel,
		Status:   "online",
	})
	if err != nil {
		t.Fatalf("create iran node: %v", err)
	}
	foreignID, err := store.CreateNode(ctx, &models.Node{
		NodeUUID: "foreign-fix-1",
		Name:     "foreign-fix",
		Host:     "203.0.113.10",
		NodeRole: models.NodeRoleMix,
		Status:   "online",
	})
	if err != nil {
		t.Fatalf("create foreign node: %v", err)
	}
	tun, err := store.CreateTunnel(ctx, &models.Tunnel{
		Name:          "quic-fix",
		IranNodeID:    iranID,
		ForeignNodeID: foreignID,
		Engine:        "native",
		Mode:          "udp_quic",
		Protocol:      "both",
		ListenPort:    21630,
		TargetPort:    443,
		TransportPort: 41505,
		PSK:           "quic-fix-psk",
		Enabled:       true,
		Config: models.TunnelConfig{
			CarryTCP:     true,
			CarryUDP:     true,
			MuxConns:     2,
			Preset:       "balanced",
			HeartbeatSec: 20,
		},
	})
	if err != nil {
		t.Fatalf("create tunnel: %v", err)
	}

	type buildResult struct {
		payload *SyncTunnelsPayload
		err     error
	}
	results := make(chan buildResult, 16)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		for _, nodeID := range []int64{iranID, foreignID} {
			wg.Add(1)
			go func(id int64) {
				defer wg.Done()
				payload, buildErr := hub.BuildSyncTunnels(ctx, id)
				results <- buildResult{payload: payload, err: buildErr}
			}(nodeID)
		}
	}
	wg.Wait()
	close(results)
	fingerprints := make(map[string]bool)
	for res := range results {
		if res.err != nil {
			t.Fatalf("BuildSyncTunnels: %v", res.err)
		}
		if len(res.payload.Tunnels) != 1 {
			t.Fatalf("expected 1 tunnel in sync payload, got %+v", res.payload)
		}
		item := res.payload.Tunnels[0]
		if item.TLSCertFingerprint == "" {
			t.Fatalf("expected tls fingerprint in sync item %+v", item)
		}
		fingerprints[item.TLSCertFingerprint] = true
		if item.Role == "iran" && (item.TLSCertPEM == "" || item.TLSKeyPEM == "") {
			t.Fatalf("expected iran sync item to carry tls cert/key")
		}
		if item.Role == "foreign" && item.TLSKeyPEM != "" {
			t.Fatalf("foreign sync item must not carry tls private key")
		}
	}
	if len(fingerprints) != 1 {
		t.Fatalf("concurrent sync builds produced divergent fingerprints: %v", fingerprints)
	}
	stored, err := store.GetTunnelByID(ctx, tun.ID)
	if err != nil {
		t.Fatalf("reload tunnel: %v", err)
	}
	if stored.Config.TLSCertFingerprint == "" || !fingerprints[stored.Config.TLSCertFingerprint] {
		t.Fatalf("stored fingerprint %q does not match sync fingerprint %v", stored.Config.TLSCertFingerprint, fingerprints)
	}

	if err := hub.PushSyncTunnels(ctx, iranID); err == nil || !strings.Contains(err.Error(), "not connected") {
		t.Fatalf("expected offline push error, got %v", err)
	}
}

func TestSweepStaleNodesKeepsConnectedRecentHeartbeatOnline(t *testing.T) {
	store, _, hub := setupHubTestEnv(t)
	ctx := context.Background()
	nodeID, err := store.CreateNode(ctx, &models.Node{
		NodeUUID: "iran-sweep-1",
		Name:     "iran-sweep",
		Host:     "198.51.100.11",
		NodeRole: models.NodeRoleMixel,
		Status:   "online",
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	hub.mu.Lock()
	hub.conns[nodeID] = &agentConn{nodeID: nodeID, role: models.NodeRoleMixel, connectedAt: time.Now().Add(-time.Hour)}
	hub.mu.Unlock()
	hub.metricsMu.Lock()
	hub.nodeLastHBSeenAt[nodeID] = time.Now()
	hub.metricsMu.Unlock()
	hub.sweepStaleNodes()
	node, err := store.GetNodeByID(ctx, nodeID)
	if err != nil {
		t.Fatalf("reload node: %v", err)
	}
	if node.Status != "online" {
		t.Fatalf("connected node with recent heartbeat was marked %q", node.Status)
	}
}
