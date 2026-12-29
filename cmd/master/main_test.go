package main

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMasterHelpVariants(t *testing.T) {
	for _, arg := range []string{"-h", "--help", "help"} {
		var out bytes.Buffer
		if err := runCLI(nil, []string{arg}, &out); err != nil {
			t.Fatalf("runCLI %q failed: %v", arg, err)
		}
		for _, want := range []string{"Usage: mixgate-master", "serve", "show-info", "MIXGATE_CONTROL_PORT"} {
			if !strings.Contains(out.String(), want) {
				t.Fatalf("help %q output missing %q:\n%s", arg, want, out.String())
			}
		}
		if !isHelpArg(arg) {
			t.Fatalf("isHelpArg(%q) = false", arg)
		}
	}
	if isHelpArg("serve") || isHelpArg("version") {
		t.Fatalf("isHelpArg must not match serve/version")
	}
	var out bytes.Buffer
	if err := runCLI(nil, []string{"bogus"}, &out); err == nil {
		t.Fatalf("expected unknown subcommand error")
	}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen free: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestBindAllListenersControlPortOccupied(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("occupy control port: %v", err)
	}
	defer occupied.Close()
	panelAddr := freeAddr(t)
	subAddr := freeAddr(t)
	listeners, err := bindAllListeners([]namedAddr{
		{name: "panel", addr: panelAddr},
		{name: "subscription", addr: subAddr},
		{name: "control plane", addr: occupied.Addr().String()},
	})
	if err == nil {
		t.Fatalf("expected bind failure for occupied control port")
	}
	if listeners != nil {
		t.Fatalf("expected nil listeners on failure, got %v", listeners)
	}
	if !strings.Contains(err.Error(), "control plane listen") {
		t.Fatalf("error should name control plane: %v", err)
	}
	for _, addr := range []string{panelAddr, subAddr} {
		ln, lnErr := net.Listen("tcp", addr)
		if lnErr != nil {
			t.Fatalf("already-bound listener %s was not closed on failure: %v", addr, lnErr)
		}
		_ = ln.Close()
	}
}

func TestBindAllListenersSuccessAndDuplicate(t *testing.T) {
	panelAddr := freeAddr(t)
	listeners, err := bindAllListeners([]namedAddr{
		{name: "control plane", addr: freeAddr(t)},
		{name: "panel", addr: panelAddr},
		{name: "subscription", addr: freeAddr(t)},
	})
	if err != nil {
		t.Fatalf("bindAllListeners failed: %v", err)
	}
	if len(listeners) != 3 {
		t.Fatalf("expected 3 listeners, got %d", len(listeners))
	}
	for _, ln := range listeners {
		_ = ln.Close()
	}
	if _, err := bindAllListeners([]namedAddr{
		{name: "panel", addr: panelAddr},
		{name: "control plane", addr: panelAddr},
	}); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Fatalf("expected duplicate address error, got %v", err)
	}
	ln, err := net.Listen("tcp", panelAddr)
	if err != nil {
		t.Fatalf("duplicate failure leaked listener: %v", err)
	}
	_ = ln.Close()
}

func TestEnrollLocalNodeAgentJSONControlPort(t *testing.T) {
	cfg := testCLIConfig(t)
	cfg.ControlPort = 23456
	credDir := filepath.Join(cfg.DataDir, "node_mix")
	var out bytes.Buffer
	if err := runCLI(cfg, []string{"enroll-local-node", "--name", "Local Server", "--output-dir", credDir, "--public-ip", "203.0.113.10"}, &out); err != nil {
		t.Fatalf("enroll-local-node failed: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(credDir, "agent.json"))
	if err != nil {
		t.Fatalf("read agent.json: %v", err)
	}
	if !strings.Contains(string(raw), fmt.Sprintf(`"control_port": %d`, cfg.ControlPort)) {
		t.Fatalf("agent.json control_port mismatch with master config %d:\n%s", cfg.ControlPort, string(raw))
	}
}
