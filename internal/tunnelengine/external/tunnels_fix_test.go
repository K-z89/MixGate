package external

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"mixgate/internal/agenthub"
)

func freeTCPPortForProbe(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestExternalProbeDoesNotFalseUpOnTransportListener(t *testing.T) {
	transportLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen transport: %v", err)
	}
	defer transportLn.Close()
	transportPort := transportLn.Addr().(*net.TCPAddr).Port
	runner := &ProcessRunner{
		cfg: agenthub.SyncTunnelItem{
			TunnelID:      77,
			Name:          "gost-kcp",
			Role:          "iran",
			Engine:        "gost",
			Mode:          "relay+kcp",
			CarryTCP:      true,
			CarryUDP:      true,
			ListenPort:    freeTCPPortForProbe(t),
			TargetPort:    443,
			TransportPort: transportPort,
		},
		running: true,
	}
	_, _, loss, probeErr := runner.Probe(context.Background(), 1, 300*time.Millisecond)
	if probeErr == nil || loss != 100 {
		t.Fatalf("expected probe down when forward port is not bound, loss=%.1f err=%v", loss, probeErr)
	}
	if !strings.Contains(probeErr.Error(), "forward port") {
		t.Fatalf("expected forward-port probe error, got %v", probeErr)
	}
}

func TestExternalProbeUDPOnlyRequiresBoundForwardPort(t *testing.T) {
	listenPort := freeTCPPortForProbe(t)
	runner := &ProcessRunner{
		cfg: agenthub.SyncTunnelItem{
			TunnelID:      78,
			Name:          "gost-kcp-udp",
			Role:          "iran",
			Engine:        "gost",
			Mode:          "relay+kcp",
			CarryUDP:      true,
			ListenPort:    listenPort,
			TargetPort:    51820,
			TransportPort: 43045,
		},
		running: true,
	}
	if _, _, loss, err := runner.Probe(context.Background(), 1, 300*time.Millisecond); err == nil || loss != 100 {
		t.Fatalf("expected UDP-only probe down before bind, loss=%.1f err=%v", loss, err)
	}
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: listenPort})
	if err != nil {
		t.Fatalf("bind udp forward port: %v", err)
	}
	defer udpConn.Close()
	if _, _, loss, err := runner.Probe(context.Background(), 1, 300*time.Millisecond); err != nil || loss != 0 {
		t.Fatalf("expected UDP-only probe up after bind, loss=%.1f err=%v", loss, err)
	}
}

func TestDetectInstalledEnginesRejectsEmptyBinary(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "gost"), nil, 0o755); err != nil {
		t.Fatalf("write empty gost: %v", err)
	}
	detected := DetectInstalledEngines(dir)
	if detected["gost"].Installed {
		t.Fatalf("expected empty gost binary to be reported not installed: %+v", detected["gost"])
	}
}

func TestWriteAtomicExecutableConcurrentSameDestination(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "gost")
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			errs <- writeAtomicExecutable(strings.NewReader(fmt.Sprintf("\x7fELFbinary-%d", n)), dst)
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent writeAtomicExecutable: %v", err)
		}
	}
	raw, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("read dst: %v", err)
	}
	if !strings.HasPrefix(string(raw), "\x7fELFbinary-") {
		t.Fatalf("unexpected dst content %q", string(raw))
	}
}

func TestGenerateGOSTRelayKCPBothSides(t *testing.T) {
	iranCfg := agenthub.SyncTunnelItem{
		TunnelID:      79,
		Name:          "gost-kcp",
		Role:          "iran",
		Engine:        "gost",
		Mode:          "relay+kcp",
		CarryTCP:      true,
		CarryUDP:      true,
		ListenPort:    20596,
		TargetPort:    20820,
		TransportPort: 43045,
		PSK:           "kcp-psk",
	}
	iranYAML, err := GenerateGOSTYAML(iranCfg, 0)
	if err != nil {
		t.Fatalf("GenerateGOSTYAML iran: %v", err)
	}
	for _, want := range []string{`addr: ":43045"`, "type: relay", "bind: true", "type: kcp"} {
		if !strings.Contains(iranYAML, want) {
			t.Fatalf("iran GOST YAML missing %q:\n%s", want, iranYAML)
		}
	}
	foreignCfg := iranCfg
	foreignCfg.Role = "foreign"
	foreignCfg.PeerHost = "198.51.100.10"
	foreignYAML, err := GenerateGOSTYAML(foreignCfg, 0)
	if err != nil {
		t.Fatalf("GenerateGOSTYAML foreign: %v", err)
	}
	for _, want := range []string{"type: rtcp", "type: rudp", `addr: ":20596"`, `addr: "198.51.100.10:43045"`, "type: relay", "type: kcp"} {
		if !strings.Contains(foreignYAML, want) {
			t.Fatalf("foreign GOST YAML missing %q:\n%s", want, foreignYAML)
		}
	}
}
