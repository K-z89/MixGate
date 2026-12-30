package agenthub

import (
	"context"
	"testing"

	"mixgate/internal/models"
)

func TestBuildSyncTunnelsUDP2RawGamingBothRoles(t *testing.T) {
	store, _, hub := setupHubTestEnv(t)
	ctx := context.Background()
	iranID, err := store.CreateNode(ctx, &models.Node{
		NodeUUID: "iran-faketcp-1",
		Name:     "iran-faketcp",
		Host:     "198.51.100.20",
		NodeRole: models.NodeRoleMixel,
		Status:   "online",
	})
	if err != nil {
		t.Fatalf("create iran node: %v", err)
	}
	foreignID, err := store.CreateNode(ctx, &models.Node{
		NodeUUID: "foreign-faketcp-1",
		Name:     "foreign-faketcp",
		Host:     "203.0.113.20",
		NodeRole: models.NodeRoleMix,
		Status:   "online",
	})
	if err != nil {
		t.Fatalf("create foreign node: %v", err)
	}
	if _, err := store.CreateTunnel(ctx, &models.Tunnel{
		Name:          "wg-faketcp-gaming",
		IranNodeID:    iranID,
		ForeignNodeID: foreignID,
		Engine:        "udp2raw",
		Mode:          "faketcp",
		Protocol:      "udp",
		ListenPort:    51821,
		TargetPort:    51820,
		TransportPort: 4096,
		MTU:           1280,
		PSK:           "faketcp-sync-psk",
		Enabled:       true,
		Config: models.TunnelConfig{
			CarryUDP:        true,
			Preset:          "balanced",
			GamingStability: true,
			GamingDupFactor: 3,
		},
	}); err != nil {
		t.Fatalf("create udp2raw tunnel: %v", err)
	}
	for _, tc := range []struct {
		nodeID   int64
		role     string
		peerHost string
	}{
		{iranID, "iran", "203.0.113.20"},
		{foreignID, "foreign", "198.51.100.20"},
	} {
		payload, err := hub.BuildSyncTunnels(ctx, tc.nodeID)
		if err != nil {
			t.Fatalf("build sync %s: %v", tc.role, err)
		}
		if len(payload.Tunnels) != 1 {
			t.Fatalf("expected 1 tunnel for %s, got %+v", tc.role, payload)
		}
		item := payload.Tunnels[0]
		if item.Engine != "udp2raw" || item.Mode != "faketcp" || item.Role != tc.role || item.PeerHost != tc.peerHost {
			t.Fatalf("unexpected sync item for %s: %+v", tc.role, item)
		}
		if !item.GamingStability || item.GamingDupFactor != 3 {
			t.Fatalf("gaming stability must sync to %s agent: %+v", tc.role, item)
		}
		if item.CarryTCP || !item.CarryUDP {
			t.Fatalf("udp2raw sync must carry UDP only: %+v", item)
		}
	}
}
