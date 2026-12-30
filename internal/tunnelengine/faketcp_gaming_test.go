package tunnelengine

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mixgate/internal/agenthub"
)

func TestNormalizeEngineUDP2RawAndRequiredPorts(t *testing.T) {
	if NormalizeEngine("udp2raw") != "udp2raw" || NormalizeEngine("FakeTCP") != "udp2raw" {
		t.Fatalf("udp2raw engine normalization broken")
	}
	ports := RequiredIranPorts(agenthub.SyncTunnelItem{
		Engine:        "udp2raw",
		Mode:          "faketcp",
		ListenPort:    51821,
		TransportPort: 4096,
		CarryUDP:      true,
	})
	joined := strings.Join(ports, " ")
	if !strings.Contains(joined, "51821/UDP (Iran Forward)") || !strings.Contains(joined, "4096/TCP (Kharej FakeTCP Transport)") {
		t.Fatalf("unexpected udp2raw required ports: %v", ports)
	}
}

func TestGamingPresetJitterDefaults(t *testing.T) {
	balanced := ResolvePreset(agenthub.SyncTunnelItem{Preset: "balanced"})
	if !balanced.NoDelay || balanced.KCPIntervalMs != 10 || balanced.KCPWindow > 256 || balanced.MuxFrameSize > 8192 || balanced.SockBufBytes > 512*1024 {
		t.Fatalf("balanced preset must stay low-queue: %+v", balanced)
	}
	aggressive := ResolvePreset(agenthub.SyncTunnelItem{Preset: "aggressive"})
	if !aggressive.NoDelay || aggressive.SockBufBytes > balanced.SockBufBytes {
		t.Fatalf("aggressive preset must not queue more than balanced: %+v", aggressive)
	}
	throughput := ResolvePreset(agenthub.SyncTunnelItem{Preset: "throughput"})
	if throughput.NoDelay || throughput.KCPWindow < balanced.KCPWindow {
		t.Fatalf("throughput preset keeps bulk-oriented settings: %+v", throughput)
	}
	smux := newSMUXConfig(balanced)
	if smux.MaxFrameSize > 8192 || smux.MaxStreamBuffer > 1<<20 || smux.MaxReceiveBuffer > 2<<20 {
		t.Fatalf("smux buffers too large for low jitter: frame=%d stream=%d recv=%d", smux.MaxFrameSize, smux.MaxStreamBuffer, smux.MaxReceiveBuffer)
	}
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("free udp port: %v", err)
	}
	port := conn.LocalAddr().(*net.UDPAddr).Port
	_ = conn.Close()
	return port
}

func TestRawUDPGamingDuplicationDeduplicates(t *testing.T) {
	echoConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	defer echoConn.Close()
	var echoCount atomic.Int64
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, rErr := echoConn.ReadFromUDP(buf)
			if rErr != nil {
				return
			}
			echoCount.Add(1)
			_, _ = echoConn.WriteToUDP(buf[:n], from)
		}
	}()
	transportPort := freeUDPPort(t)
	listenPort := freeUDPPort(t)
	for listenPort == transportPort {
		listenPort = freeUDPPort(t)
	}
	base := agenthub.SyncTunnelItem{
		TunnelID:        42,
		Engine:          "native",
		Mode:            "udp",
		Protocol:        "udp",
		CarryUDP:        true,
		ListenPort:      listenPort,
		TargetHost:      "127.0.0.1",
		TargetPort:      echoConn.LocalAddr().(*net.UDPAddr).Port,
		TransportPort:   transportPort,
		PeerHost:        "127.0.0.1",
		PSK:             "gaming-test-psk",
		GamingStability: true,
		GamingDupFactor: 3,
		Enabled:         true,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	iranCfg := base
	iranCfg.Role = "iran"
	iranRunner, err := startRawUDPReverseTunnel(ctx, iranCfg, newTunnelRuntimeStats())
	if err != nil {
		t.Fatalf("start iran: %v", err)
	}
	defer iranRunner.Stop()
	foreignCfg := base
	foreignCfg.Role = "foreign"
	foreignRunner, err := startRawUDPReverseTunnel(ctx, foreignCfg, newTunnelRuntimeStats())
	if err != nil {
		t.Fatalf("start foreign: %v", err)
	}
	defer foreignRunner.Stop()

	client, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: listenPort})
	if err != nil {
		t.Fatalf("client dial: %v", err)
	}
	defer client.Close()
	deadline := time.Now().Add(15 * time.Second)
	received := make(map[string]bool)
	buf := make([]byte, 2048)
	sent := 0
	for len(received) < 10 && time.Now().Before(deadline) {
		payload := fmt.Sprintf("game-%02d", sent%10)
		if _, err := client.Write([]byte(payload)); err != nil {
			t.Fatalf("client write: %v", err)
		}
		sent++
		_ = client.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		for {
			n, rErr := client.Read(buf)
			if rErr != nil {
				break
			}
			received[string(buf[:n])] = true
		}
	}
	if len(received) < 10 {
		t.Fatalf("expected 10 unique replies, got %d after %d sends", len(received), sent)
	}
	time.Sleep(300 * time.Millisecond)
	if got := echoCount.Load(); got > int64(sent) {
		t.Fatalf("echo target received duplicates: got %d packets for %d sends", got, sent)
	}
}
