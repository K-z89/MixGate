package tunnelengine

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"mixgate/internal/agenthub"
)

func TestFailedTunnelSurfacesStartReasonAndRetries(t *testing.T) {
	transportPort := allocateFreeUDPPort(t)
	blocker, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: transportPort})
	if err != nil {
		t.Fatalf("occupy transport port: %v", err)
	}
	mgr := NewManager(t.TempDir())
	defer mgr.StopAll()
	item := agenthub.SyncTunnelItem{
		TunnelID:      901,
		Name:          "quic-retry",
		Role:          "iran",
		Engine:        "native",
		Mode:          "udp_quic",
		Protocol:      "both",
		CarryTCP:      true,
		CarryUDP:      true,
		ListenPort:    allocateFreeTCPPort(t),
		TargetPort:    443,
		TransportPort: transportPort,
		PeerHost:      "127.0.0.1",
		PSK:           "retry-psk-0123456789",
		Enabled:       true,
	}
	if err := mgr.Reconcile([]agenthub.SyncTunnelItem{item}); err == nil {
		t.Fatalf("expected reconcile to fail while transport port is occupied")
	}
	res := mgr.TestTunnel(context.Background(), item.TunnelID, time.Second)
	if !strings.Contains(res.Error, "tunnel failed to start on this relay") {
		t.Fatalf("expected failed-start reason, got %+v", res)
	}
	if len(res.RequiredPorts) == 0 {
		t.Fatalf("expected required ports in failed test result, got %+v", res)
	}
	_ = blocker.Close()
	mgr.mu.Lock()
	if failed, ok := mgr.failed[item.TunnelID]; ok {
		failed.nextRetry = time.Now().Add(-time.Second)
	}
	mgr.mu.Unlock()
	mgr.ProbeNow(context.Background())
	deadline := time.Now().Add(10 * time.Second)
	for mgr.ActiveCount() != 1 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if mgr.ActiveCount() != 1 {
		t.Fatalf("expected failed tunnel to become active after retry, active=%d telemetry=%+v", mgr.ActiveCount(), mgr.CollectTelemetry())
	}
}

func TestFormatDialErrorQUICNoNetworkActivity(t *testing.T) {
	msg := FormatDialError("udp_quic", "198.51.100.10:41505", errors.New("timeout: no recent network activity"))
	if !strings.Contains(msg, "no response from Iran carrier") || !strings.Contains(msg, "UDP transport port") {
		t.Fatalf("unexpected dial error message: %s", msg)
	}
}

func TestFailedRetryDelayBackoff(t *testing.T) {
	if failedRetryDelay(1) != 10*time.Second || failedRetryDelay(2) != 20*time.Second || failedRetryDelay(20) != 2*time.Minute {
		t.Fatalf("unexpected retry delays: %s %s %s", failedRetryDelay(1), failedRetryDelay(2), failedRetryDelay(20))
	}
}
