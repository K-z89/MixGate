package tor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"mixgate/internal/agenthub"
	"mixgate/internal/torexit"
)

func TestTorHelperProcess(t *testing.T) {
	if os.Getenv("MIXGATE_TOR_HELPER") != "1" {
		return
	}
	args := os.Args
	configPath := ""
	for i, arg := range args {
		if arg == "-f" && i+1 < len(args) {
			configPath = args[i+1]
		}
	}
	raw, err := os.ReadFile(configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	port := 0
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "SocksPort 127.0.0.1:") {
			port, _ = strconv.Atoi(strings.TrimPrefix(line, "SocksPort 127.0.0.1:"))
		}
	}
	if port <= 0 {
		fmt.Fprintln(os.Stderr, "missing socks port")
		os.Exit(2)
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	defer ln.Close()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		_ = conn.Close()
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func freePortExcept(t *testing.T, excluded int) int {
	t.Helper()
	for {
		if port := freePort(t); port != excluded {
			return port
		}
	}
}

func helperManager(t *testing.T) *Manager {
	t.Helper()
	m := NewManager(t.TempDir())
	m.lookPath = func(name string) (string, error) {
		if name != "tor" {
			return "", errors.New("unexpected binary " + name)
		}
		return os.Args[0], nil
	}
	m.commandFactory = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		full := append([]string{"-test.run=TestTorHelperProcess", "--"}, args...)
		cmd := exec.CommandContext(ctx, name, full...)
		cmd.Env = append(os.Environ(), "MIXGATE_TOR_HELPER=1")
		return cmd
	}
	m.waitTimeout = 15 * time.Second
	t.Cleanup(m.StopAll)
	return m
}

func torOutbound(id int64, port int, enabled bool) agenthub.SyncOutbound {
	return torOutboundCountry(id, port, enabled, "")
}

func torOutboundCountry(id int64, port int, enabled bool, exitCountry string) agenthub.SyncOutbound {
	settings := map[string]any{"provider": "tor"}
	if port > 0 {
		settings["socksPort"] = port
	}
	if exitCountry != "" {
		settings["exitCountry"] = exitCountry
	}
	raw, _ := json.Marshal(settings)
	return agenthub.SyncOutbound{
		OutboundID: id,
		Tag:        "tor-out",
		Protocol:   "tor",
		Enabled:    enabled,
		Settings:   raw,
	}
}

func TestBuildTorConfigLoopbackOnly(t *testing.T) {
	cfg := buildTorConfig(19050, "/tmp/tor-data", "")
	if !strings.Contains(cfg, "SocksPort 127.0.0.1:19050") {
		t.Fatalf("config must bind socks to loopback: %q", cfg)
	}
	if !strings.Contains(cfg, "ClientOnly 1") {
		t.Fatalf("config must be client only: %q", cfg)
	}
	for _, forbidden := range []string{"ExitNodes", "StrictNodes", "SocksPort 0.0.0.0", "ORPort", "DirPort"} {
		if strings.Contains(cfg, forbidden) {
			t.Fatalf("config must not contain %q: %q", forbidden, cfg)
		}
	}
}

func TestTorLifecycleStartReuseRestartAndRemoval(t *testing.T) {
	m := helperManager(t)
	port := freePort(t)
	if err := m.Reconcile([]agenthub.SyncOutbound{torOutbound(7, port, true)}); err != nil {
		t.Fatalf("reconcile start: %v", err)
	}
	st := m.Status()
	if !st.Running || st.Instances != 1 || st.SocksPort != port || st.Error != "" {
		t.Fatalf("unexpected status after start: %+v", st)
	}
	info, err := os.Stat(filepath.Join(m.dataDir, "tor", "7", "torrc"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("torrc perm = %o, want 600", info.Mode().Perm())
	}
	if err := m.Reconcile([]agenthub.SyncOutbound{torOutbound(7, port, true)}); err != nil {
		t.Fatalf("reconcile reuse: %v", err)
	}
	if got := m.Status().Instances; got != 1 {
		t.Fatalf("reuse instances = %d, want 1", got)
	}
	nextPort := freePortExcept(t, port)
	if err := m.Reconcile([]agenthub.SyncOutbound{torOutbound(7, nextPort, true)}); err != nil {
		t.Fatalf("reconcile port change: %v", err)
	}
	if got := m.Status().SocksPort; got != nextPort {
		t.Fatalf("port after restart = %d, want %d", got, nextPort)
	}
	if err := m.Reconcile([]agenthub.SyncOutbound{torOutbound(7, nextPort, false)}); err != nil {
		t.Fatalf("reconcile disabled: %v", err)
	}
	st = m.Status()
	if st.Running || st.Instances != 0 {
		t.Fatalf("disabled outbound must stop tor: %+v", st)
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(nextPort)), 300*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		t.Fatal("tor socks port still listening after removal")
	}
}

func TestTorMissingBinaryError(t *testing.T) {
	m := NewManager(t.TempDir())
	m.lookPath = func(string) (string, error) {
		return "", exec.ErrNotFound
	}
	err := m.Reconcile([]agenthub.SyncOutbound{torOutbound(3, 0, true)})
	if err == nil || !strings.Contains(err.Error(), "tor binary not installed") {
		t.Fatalf("missing binary error = %v", err)
	}
	st := m.Status()
	if st.Running || !st.MissingBinary || !strings.Contains(st.Error, "install tor") {
		t.Fatalf("missing binary status = %+v", st)
	}
	if err := m.Reconcile(nil); err != nil {
		t.Fatalf("reconcile empty: %v", err)
	}
	if st := m.Status(); st.MissingBinary || st.Error != "" {
		t.Fatalf("status must clear when no tor outbounds: %+v", st)
	}
}

func TestTorEnsureOutboundDoesNotStopOthers(t *testing.T) {
	m := helperManager(t)
	portA := freePort(t)
	portB := freePortExcept(t, portA)
	if err := m.Reconcile([]agenthub.SyncOutbound{torOutbound(1, portA, true)}); err != nil {
		t.Fatal(err)
	}
	if err := m.EnsureOutbound(torOutbound(2, portB, true)); err != nil {
		t.Fatal(err)
	}
	if got := m.Status().Instances; got != 2 {
		t.Fatalf("instances = %d, want 2", got)
	}
}

func TestTorReleaseEphemeralStopsOnlyUnsynced(t *testing.T) {
	m := helperManager(t)
	portA := freePort(t)
	portB := freePortExcept(t, portA)
	if err := m.Reconcile([]agenthub.SyncOutbound{torOutbound(1, portA, true)}); err != nil {
		t.Fatal(err)
	}
	if err := m.EnsureOutbound(torOutbound(2, portB, true)); err != nil {
		t.Fatal(err)
	}
	m.ReleaseEphemeral(1)
	if got := m.Status().Instances; got != 2 {
		t.Fatalf("synced instance must survive release, instances = %d", got)
	}
	m.ReleaseEphemeral(2)
	if got := m.Status().Instances; got != 1 {
		t.Fatalf("ephemeral instance must stop on release, instances = %d", got)
	}
}

func TestBuildTorConfigExitCountryPerCountry(t *testing.T) {
	for _, code := range torexit.Codes() {
		cfg := buildTorConfig(19050, "/tmp/tor-data", code)
		want := "ExitNodes {" + strings.ToLower(code) + "}"
		if !strings.Contains(cfg, want) {
			t.Fatalf("%s config missing %q: %q", code, want, cfg)
		}
		if !strings.Contains(cfg, "StrictNodes 1") {
			t.Fatalf("%s config must pin strictly: %q", code, cfg)
		}
		if !strings.Contains(cfg, "SocksPort 127.0.0.1:19050") || !strings.Contains(cfg, "ClientOnly 1") {
			t.Fatalf("%s config lost loopback/client-only lines: %q", code, cfg)
		}
	}
	lower := buildTorConfig(19050, "/tmp/tor-data", "nl")
	if !strings.Contains(lower, "ExitNodes {nl}") {
		t.Fatalf("lowercase code must normalize: %q", lower)
	}
	for _, bad := range []string{"XX", "{nl}", "nl,de", "nl\nStrictNodes 0"} {
		cfg := buildTorConfig(19050, "/tmp/tor-data", bad)
		if strings.Contains(cfg, "ExitNodes") || strings.Contains(cfg, "StrictNodes") {
			t.Fatalf("invalid country %q must never reach torrc: %q", bad, cfg)
		}
	}
}

func TestTorExitCountryChangeRestartsSamePort(t *testing.T) {
	m := helperManager(t)
	port := freePort(t)
	if err := m.Reconcile([]agenthub.SyncOutbound{torOutboundCountry(7, port, true, "NL")}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(m.dataDir, "tor", "7", "torrc"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "ExitNodes {nl}") || !strings.Contains(string(raw), "StrictNodes 1") {
		t.Fatalf("torrc must pin NL: %q", raw)
	}
	if err := m.Reconcile([]agenthub.SyncOutbound{torOutboundCountry(7, port, true, "DE")}); err != nil {
		t.Fatal(err)
	}
	if got := m.Status().Instances; got != 1 {
		t.Fatalf("instances after country change = %d, want 1", got)
	}
	raw, err = os.ReadFile(filepath.Join(m.dataDir, "tor", "7", "torrc"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "ExitNodes {de}") || strings.Contains(string(raw), "{nl}") {
		t.Fatalf("torrc must repin DE after change: %q", raw)
	}
	if err := m.Reconcile([]agenthub.SyncOutbound{torOutbound(7, port, true)}); err != nil {
		t.Fatal(err)
	}
	raw, err = os.ReadFile(filepath.Join(m.dataDir, "tor", "7", "torrc"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "ExitNodes") || strings.Contains(string(raw), "StrictNodes") {
		t.Fatalf("any-country torrc must not pin: %q", raw)
	}
}

func TestTorSamePortSharingRequiresSameExitCountry(t *testing.T) {
	m := helperManager(t)
	port := freePort(t)
	err := m.Reconcile([]agenthub.SyncOutbound{
		torOutboundCountry(1, port, true, "NL"),
		torOutboundCountry(2, port, true, "DE"),
	})
	if err == nil || !strings.Contains(err.Error(), "different exit country") {
		t.Fatalf("conflicting countries on one port must error, got %v", err)
	}
	if got := m.Status().Instances; got != 1 {
		t.Fatalf("instances = %d, want 1", got)
	}
	if err := m.Reconcile([]agenthub.SyncOutbound{
		torOutboundCountry(1, port, true, "NL"),
		torOutboundCountry(2, port, true, "nl"),
	}); err != nil {
		t.Fatal(err)
	}
	if got := m.Status().Instances; got != 1 {
		t.Fatalf("same country must share one instance, got %d", got)
	}
}

func TestTorInvalidExitCountryRejectedAndStopsInstance(t *testing.T) {
	m := helperManager(t)
	port := freePort(t)
	if err := m.Reconcile([]agenthub.SyncOutbound{torOutboundCountry(5, port, true, "NL")}); err != nil {
		t.Fatal(err)
	}
	err := m.Reconcile([]agenthub.SyncOutbound{torOutboundCountry(5, port, true, "nl\nStrictNodes 0")})
	if err == nil || !strings.Contains(err.Error(), "invalid tor exitCountry") {
		t.Fatalf("injection country must be rejected, got %v", err)
	}
	if st := m.Status(); st.Running || st.Instances != 0 {
		t.Fatalf("invalid country must stop the instance: %+v", st)
	}
	if err := m.EnsureOutbound(torOutboundCountry(6, port, true, "XX")); err == nil {
		t.Fatal("EnsureOutbound must reject unknown country")
	}
}
