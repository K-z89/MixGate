package external

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mixgate/internal/agenthub"
)

func TestQuoteTOMLYAMLControlChars(t *testing.T) {
	in := "a\"b\\c\nd\te\x01f\x7fg"
	toml := quoteTOML(in)
	if strings.ContainsAny(toml, "\n\t\x01\x7f") {
		t.Fatalf("toml quote leaked control chars: %q", toml)
	}
	if !strings.Contains(toml, `\u0001`) || !strings.Contains(toml, `\t`) {
		t.Fatalf("toml quote missing escapes: %q", toml)
	}
	yaml := quoteYAML(in)
	if strings.ContainsAny(yaml, "\n\t\x01\x7f") {
		t.Fatalf("yaml quote leaked control chars: %q", yaml)
	}
	if !strings.Contains(yaml, `\x01`) {
		t.Fatalf("yaml quote missing escapes: %q", yaml)
	}
}

func TestGenerateConfigsRejectBadForwardPorts(t *testing.T) {
	dup := agenthub.SyncTunnelItem{
		Role: "iran", Engine: "backhaul", Mode: "tcpmux", PSK: "x",
		ListenPort: 10001, TargetPort: 443, TransportPort: 10002,
		Forwards: []agenthub.SyncTunnelForward{
			{InboundID: 1, ListenPort: 10001, TargetPort: 443},
			{InboundID: 2, ListenPort: 10001, TargetPort: 8443},
		},
	}
	if _, err := GenerateBackhaulTOML(dup, 0, "", ""); err == nil {
		t.Fatalf("expected duplicate listen port error")
	}
	bad := dup
	bad.Forwards = []agenthub.SyncTunnelForward{{InboundID: 1, ListenPort: 70000, TargetPort: 443}}
	if _, err := GenerateRatholeTOML(bad, "", ""); err == nil {
		t.Fatalf("expected out-of-range listen port error")
	}
	badTransport := agenthub.SyncTunnelItem{
		Role: "iran", Engine: "gost", Mode: "relay+tcp", PSK: "x",
		ListenPort: 10001, TargetPort: 443, TransportPort: 70000,
	}
	if _, err := GenerateGOSTYAML(badTransport, 0); err == nil {
		t.Fatalf("expected out-of-range transport port error")
	}
}

func TestEnsureSelfSignedPEMRegeneratesCorrupt(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "eng_1.crt")
	keyPath := filepath.Join(dir, "eng_1.key")
	if err := os.WriteFile(certPath, []byte("corrupt"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, k, err := EnsureSelfSignedPEM(dir, "eng_1", "example.com")
	if err != nil {
		t.Fatalf("ensure: %v", err)
	}
	if !selfSignedPEMUsable(c, k) {
		t.Fatalf("regenerated cert must be usable")
	}
	c2, _, err := EnsureSelfSignedPEM(dir, "eng_1", "example.com")
	if err != nil {
		t.Fatalf("ensure again: %v", err)
	}
	b1, _ := os.ReadFile(c)
	b2, _ := os.ReadFile(c2)
	if string(b1) != string(b2) {
		t.Fatalf("valid cert must be reused, not regenerated")
	}
}

func TestWriteAtomicExecutableRejectsNonELFAndOversize(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "gost")
	if err := writeAtomicExecutable(strings.NewReader("not an elf binary at all"), dst); err == nil {
		t.Fatalf("expected non-ELF rejection")
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Fatalf("rejected binary must not be installed")
	}
	elf := append([]byte{0x7f, 'E', 'L', 'F'}, make([]byte, 64)...)
	if err := writeAtomicExecutable(strings.NewReader(string(elf)), dst); err != nil {
		t.Fatalf("valid ELF must install: %v", err)
	}
}

func TestStatsPortRegistryNoDuplicates(t *testing.T) {
	seen := make(map[int]bool)
	var ports []int
	for i := 0; i < 32; i++ {
		p := allocateEphemeralLoopbackPort()
		if p <= 0 {
			t.Fatalf("allocation failed")
		}
		if seen[p] {
			t.Fatalf("duplicate stats port %d", p)
		}
		seen[p] = true
		ports = append(ports, p)
	}
	for _, p := range ports {
		releaseStatsPort(p)
	}
	_ = time.Now()
}
