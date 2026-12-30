package agenthub

import (
	"context"
	"testing"

	"mixgate/internal/models"
)

func TestBuildSyncTunnelsMultiForward(t *testing.T) {
	store, _, hub := setupHubTestEnv(t)
	ctx := context.Background()
	foreignID, err := store.CreateNode(ctx, &models.Node{
		NodeUUID: "sync-foreign", Name: "de-sync", Host: "198.51.100.55",
		NodeRole: models.NodeRoleMix, AgentVersion: "0.4.0", CertFingerprint: "fp-sync-foreign", Status: "online",
	})
	if err != nil {
		t.Fatalf("create foreign node: %v", err)
	}
	iranID, err := store.CreateNode(ctx, &models.Node{
		NodeUUID: "sync-iran", Name: "ir-sync", Host: "185.10.20.30",
		NodeRole: models.NodeRoleMixel, AgentVersion: "0.4.0-mixel", CertFingerprint: "fp-sync-iran", Status: "online",
	})
	if err != nil {
		t.Fatalf("create iran node: %v", err)
	}
	inA, err := store.CreateInbound(ctx, &models.Inbound{
		NodeID: foreignID, Tag: "sync-in-a", Remark: "sync-in-a", Protocol: "vless", Engine: "xray",
		ListenPort: 443, SettingsJSON: "{}", Enabled: true,
	})
	if err != nil {
		t.Fatalf("create inbound a: %v", err)
	}
	inB, err := store.CreateInbound(ctx, &models.Inbound{
		NodeID: foreignID, Tag: "sync-in-b", Remark: "sync-in-b", Protocol: "wireguard", Engine: "xray",
		ListenPort: 51820, SettingsJSON: "{}", Enabled: true,
	})
	if err != nil {
		t.Fatalf("create inbound b: %v", err)
	}
	if _, err := store.CreateTunnel(ctx, &models.Tunnel{
		Name: "sync-multi", IranNodeID: iranID, ForeignNodeID: foreignID,
		Inbounds: []models.TunnelInboundLink{
			{InboundID: inA, Domain: "a.example.com", ListenPort: 32001, TargetPort: 443},
			{InboundID: inB, Domain: "b.example.com", ListenPort: 32002, TargetPort: 51820},
		},
		Engine: "native", Mode: "udp", Protocol: "udp", TransportPort: 42001,
		MTU: 1280, KeepaliveSec: 15, Enabled: true, Status: "pending",
		Config: models.TunnelConfig{CarryUDP: true, GamingStability: true, GamingDupFactor: 2},
	}); err != nil {
		t.Fatalf("create tunnel: %v", err)
	}
	for _, nodeID := range []int64{iranID, foreignID} {
		payload, err := hub.BuildSyncTunnels(ctx, nodeID)
		if err != nil {
			t.Fatalf("build sync for node %d: %v", nodeID, err)
		}
		if len(payload.Tunnels) != 1 {
			t.Fatalf("node %d tunnels = %d", nodeID, len(payload.Tunnels))
		}
		item := payload.Tunnels[0]
		if len(item.Forwards) != 2 {
			t.Fatalf("node %d forwards = %+v", nodeID, item.Forwards)
		}
		if item.ListenPort != 32001 || item.TargetPort != 443 {
			t.Fatalf("node %d legacy ports = %d/%d", nodeID, item.ListenPort, item.TargetPort)
		}
		if item.Forwards[0].Domain != "a.example.com" || item.Forwards[1].Domain != "b.example.com" {
			t.Fatalf("node %d domains = %+v", nodeID, item.Forwards)
		}
		if item.Forwards[1].ListenPort != 32002 || item.Forwards[1].TargetPort != 51820 || item.Forwards[1].InboundTag != "sync-in-b" {
			t.Fatalf("node %d second forward = %+v", nodeID, item.Forwards[1])
		}
		if !item.IsMultiForward() {
			t.Fatalf("node %d IsMultiForward false", nodeID)
		}
	}
}
