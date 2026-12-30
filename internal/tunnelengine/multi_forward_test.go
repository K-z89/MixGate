package tunnelengine

import (
	"context"
	"fmt"
	"net"
	"testing"

	"mixgate/internal/agenthub"
)

func multiItem() agenthub.SyncTunnelItem {
	return agenthub.SyncTunnelItem{
		TunnelID: 9, Name: "multi", Engine: "native", Mode: "direct", Role: "iran",
		ListenPort: 33001, TargetPort: 443, TransportPort: 43001, PeerHost: "127.0.0.1",
		CarryTCP: true,
		Forwards: []agenthub.SyncTunnelForward{
			{InboundID: 21, ListenPort: 33001, TargetPort: 443},
			{InboundID: 22, ListenPort: 33002, TargetPort: 51820},
		},
	}
}

func TestStreamCommandV2CarriesTargetPort(t *testing.T) {
	cfg := multiItem()
	cmd, v2 := streamCmdForTarget(cfg, streamTCP, 51820)
	if !v2 || cmd != streamTCPV2 {
		t.Fatalf("multi stream cmd = %x v2=%v", cmd, v2)
	}
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() { _ = writeStreamCommand(client, cfg, streamUDP, 51820) }()
	got := make([]byte, 3)
	if _, err := server.Read(got); err != nil {
		t.Fatalf("read stream command: %v", err)
	}
	if len(got) != 3 || got[0] != streamUDPV2 || int(got[1])<<8|int(got[2]) != 51820 {
		t.Fatalf("v2 header = %v", got)
	}
	single := multiItem()
	single.Forwards = single.Forwards[:1]
	cmd, v2 = streamCmdForTarget(single, streamTCP, 443)
	if v2 || cmd != streamTCP {
		t.Fatalf("single stream cmd = %x v2=%v, want legacy", cmd, v2)
	}
}

func TestDirectMultiForwardPartialBindFailure(t *testing.T) {
	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("blocker listen: %v", err)
	}
	defer blocker.Close()
	blockedPort := blocker.Addr().(*net.TCPAddr).Port
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("free listen: %v", err)
	}
	freePort := free.Addr().(*net.TCPAddr).Port
	_ = free.Close()
	cfg := multiItem()
	cfg.ListenPort = blockedPort
	cfg.Forwards = []agenthub.SyncTunnelForward{
		{InboundID: 21, ListenPort: blockedPort, TargetPort: 443},
		{InboundID: 22, ListenPort: freePort, TargetPort: 51820},
	}
	stats := newTunnelRuntimeStats()
	runner, err := startDirectTunnel(context.Background(), cfg, stats)
	if err != nil {
		t.Fatalf("partial bind should not fail runner: %v", err)
	}
	defer runner.Stop()
	errs := stats.linkErrors()
	if errs[21] == "" {
		t.Fatalf("blocked link error missing: %v", errs)
	}
	if errs[22] != "" {
		t.Fatalf("healthy link error = %q", errs[22])
	}
	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", freePort))
	if err != nil {
		t.Fatalf("healthy forward not listening: %v", err)
	}
	_ = conn.Close()
	status := stats.snapshot(cfg)
	if len(status.Links) != 2 {
		t.Fatalf("status links = %+v", status.Links)
	}
}
