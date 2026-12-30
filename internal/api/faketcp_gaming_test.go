package api

import (
	"context"
	"strings"
	"testing"

	"mixgate/internal/models"
)

func TestValidateTunnelUDP2RawAndGamingStability(t *testing.T) {
	srv, store, _, _, _ := setupPhase2Server(t)
	foreignID, iranID := seedAutoConfigNodes(t, store)
	ctx := context.Background()
	boolPtr := func(v bool) *bool { return &v }

	tun, _, _, code, msg := srv.validateAndBuildTunnel(ctx, nil, tunnelPayload{
		Name:          "wg-gaming-faketcp",
		IranNodeID:    flexInt64(iranID),
		ForeignNodeID: flexInt64(foreignID),
		Engine:        "udp2raw",
		ListenPort:    51821,
		TargetPort:    51820,
	})
	if msg != "" {
		t.Fatalf("udp2raw tunnel rejected: %d %s", code, msg)
	}
	if tun.Engine != "udp2raw" || tun.Mode != "faketcp" || tun.Protocol != "udp" || !tun.Config.CarryUDP || tun.Config.CarryTCP {
		t.Fatalf("unexpected udp2raw tunnel: %+v config=%+v", tun, tun.Config)
	}
	if tun.MTU != 1280 {
		t.Fatalf("udp2raw default MTU must be 1280, got %d", tun.MTU)
	}
	if tun.Config.GamingStability || tun.Config.GamingDupFactor != 0 {
		t.Fatalf("gaming stability must default off: %+v", tun.Config)
	}
	if tun.SendProxyProtocol {
		t.Fatalf("proxy protocol must be off for udp2raw")
	}

	tun, _, _, code, msg = srv.validateAndBuildTunnel(ctx, nil, tunnelPayload{
		Name:            "wg-gaming-faketcp-x3",
		IranNodeID:      flexInt64(iranID),
		ForeignNodeID:   flexInt64(foreignID),
		Engine:          "udp2raw",
		Mode:            "faketcp",
		ListenPort:      51822,
		TargetPort:      51820,
		GamingStability: boolPtr(true),
		GamingDupFactor: 3,
	})
	if msg != "" {
		t.Fatalf("gaming udp2raw tunnel rejected: %d %s", code, msg)
	}
	if !tun.Config.GamingStability || tun.Config.GamingDupFactor != 3 {
		t.Fatalf("gaming stability not persisted in config: %+v", tun.Config)
	}
	saved, err := store.CreateTunnel(ctx, &models.Tunnel{
		Name:          tun.Name,
		IranNodeID:    tun.IranNodeID,
		ForeignNodeID: tun.ForeignNodeID,
		Engine:        tun.Engine,
		Mode:          tun.Mode,
		Protocol:      tun.Protocol,
		ListenPort:    tun.ListenPort,
		TargetPort:    tun.TargetPort,
		TransportPort: tun.TransportPort,
		MTU:           tun.MTU,
		KeepaliveSec:  tun.KeepaliveSec,
		PSK:           "test-psk",
		Config:        tun.Config,
		Enabled:       true,
		Status:        "pending",
	})
	if err != nil {
		t.Fatalf("create udp2raw tunnel in db: %v", err)
	}
	loaded, err := store.GetTunnelByID(ctx, saved.ID)
	if err != nil {
		t.Fatalf("load udp2raw tunnel: %v", err)
	}
	if loaded.Engine != "udp2raw" || !loaded.Config.GamingStability || loaded.Config.GamingDupFactor != 3 {
		t.Fatalf("loaded tunnel lost udp2raw/gaming config: %+v config=%+v", loaded, loaded.Config)
	}
	if loaded.PSK != "test-psk" {
		t.Fatalf("psk round-trip broken")
	}

	rejects := []struct {
		name string
		req  tunnelPayload
		want string
	}{
		{
			name: "carry tcp",
			req: tunnelPayload{
				Name: "bad-carry", IranNodeID: flexInt64(iranID), ForeignNodeID: flexInt64(foreignID),
				Engine: "udp2raw", ListenPort: 51823, TargetPort: 51820, CarryTCP: boolPtr(true),
			},
			want: "carries UDP only",
		},
		{
			name: "mtu too large",
			req: tunnelPayload{
				Name: "bad-mtu", IranNodeID: flexInt64(iranID), ForeignNodeID: flexInt64(foreignID),
				Engine: "udp2raw", ListenPort: 51824, TargetPort: 51820, MTU: 1500,
			},
			want: "at most 1400",
		},
		{
			name: "gaming on tcpmux",
			req: tunnelPayload{
				Name: "bad-gaming", IranNodeID: flexInt64(iranID), ForeignNodeID: flexInt64(foreignID),
				Engine: "native", Mode: "tcpmux", ListenPort: 51825, TargetPort: 443,
				GamingStability: boolPtr(true),
			},
			want: "gaming stability",
		},
		{
			name: "bad dup factor",
			req: tunnelPayload{
				Name: "bad-factor", IranNodeID: flexInt64(iranID), ForeignNodeID: flexInt64(foreignID),
				Engine: "udp2raw", ListenPort: 51826, TargetPort: 51820,
				GamingStability: boolPtr(true), GamingDupFactor: 5,
			},
			want: "gaming_dup_factor must be 2 or 3",
		},
		{
			name: "bad udp2raw mode",
			req: tunnelPayload{
				Name: "bad-mode", IranNodeID: flexInt64(iranID), ForeignNodeID: flexInt64(foreignID),
				Engine: "udp2raw", Mode: "tcpmux", ListenPort: 51827, TargetPort: 51820,
			},
			want: "is not valid for engine",
		},
	}
	for _, tc := range rejects {
		_, _, _, code, msg := srv.validateAndBuildTunnel(ctx, nil, tc.req)
		if msg == "" || !strings.Contains(msg, tc.want) {
			t.Fatalf("%s: expected rejection containing %q, got %d %q", tc.name, tc.want, code, msg)
		}
	}

	tun, _, _, code, msg = srv.validateAndBuildTunnel(ctx, nil, tunnelPayload{
		Name:            "wg-raw-udp-gaming",
		IranNodeID:      flexInt64(iranID),
		ForeignNodeID:   flexInt64(foreignID),
		Engine:          "native",
		Mode:            "udp",
		CarryTCP:        boolPtr(false),
		CarryUDP:        boolPtr(true),
		ListenPort:      51828,
		TargetPort:      51820,
		GamingStability: boolPtr(true),
	})
	if msg != "" {
		t.Fatalf("native raw udp gaming rejected: %d %s", code, msg)
	}
	if tun.Config.GamingDupFactor != 2 {
		t.Fatalf("gaming dup factor must default to 2 when enabled, got %d", tun.Config.GamingDupFactor)
	}
}
