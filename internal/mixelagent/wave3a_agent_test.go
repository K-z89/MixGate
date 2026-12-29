package mixelagent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"mixgate/internal/agenthub"
)

type envelopeCapture struct {
	mu   sync.Mutex
	envs []agenthub.Envelope
}

func (c *envelopeCapture) send(env agenthub.Envelope) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.envs = append(c.envs, env)
	return nil
}

func (c *envelopeCapture) acks(t *testing.T) []agenthub.SyncAckPayload {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []agenthub.SyncAckPayload
	for _, env := range c.envs {
		if env.Type != agenthub.TypeSyncAck {
			continue
		}
		var ack agenthub.SyncAckPayload
		if err := json.Unmarshal(env.Payload, &ack); err != nil {
			t.Fatalf("unmarshal ack: %v", err)
		}
		out = append(out, ack)
	}
	return out
}

func newWave3AAgent(t *testing.T) (*Agent, *envelopeCapture) {
	t.Helper()
	a := &Agent{dataDir: t.TempDir()}
	a.heartbeatFn = func() agenthub.Envelope {
		return agenthub.Envelope{Type: agenthub.TypeHeartbeatTelemetry}
	}
	a.probeNowFn = func(context.Context) {}
	return a, &envelopeCapture{}
}

func TestWave3AMixelRestartRejectsEmptyMalformedAndUnsupported(t *testing.T) {
	payloads := []string{
		``,
		`null`,
		`{}`,
		`{"engine":""}`,
		`{"engine":"bogus"}`,
		`{"engine":"xray"}`,
		`{"engine":123}`,
		`{"engine":"tunnels","extra":true}`,
		`not json`,
	}
	for _, payload := range payloads {
		a, capture := newWave3AAgent(t)
		calls := 0
		a.stopTunnelsFn = func() { calls++ }
		a.loadTunnelsFn = func() error { calls++; return nil }
		a.stopFn = func() { calls++ }
		a.exitFn = func(int) { calls++ }
		a.handleRestartEngine(context.Background(), agenthub.Envelope{
			Type:    agenthub.TypeRestartEngine,
			Seq:     42,
			Payload: json.RawMessage(payload),
		}, capture.send)
		if calls != 0 {
			t.Fatalf("payload %s must not restart anything, got %d calls", payload, calls)
		}
		acks := capture.acks(t)
		if len(acks) != 1 || acks[0].Success {
			t.Fatalf("payload %s must produce one failure ack, got %+v", payload, acks)
		}
	}
}

func TestWave3AMixelRestartTargetsAndErrors(t *testing.T) {
	for _, engine := range []string{"tunnels", "all", " TUNNELS "} {
		a, capture := newWave3AAgent(t)
		a.activeTunnelCountFn = func() int { return 2 }
		stops := 0
		loads := 0
		a.stopTunnelsFn = func() { stops++ }
		a.loadTunnelsFn = func() error { loads++; return nil }
		raw, _ := json.Marshal(agenthub.RestartEnginePayload{Engine: engine})
		a.handleRestartEngine(context.Background(), agenthub.Envelope{Type: agenthub.TypeRestartEngine, Seq: 9, Payload: raw}, capture.send)
		if stops != 1 || loads != 1 {
			t.Fatalf("engine %q must restart tunnels once, stops=%d loads=%d", engine, stops, loads)
		}
		acks := capture.acks(t)
		if len(acks) != 1 || !acks[0].Success || !strings.Contains(acks[0].Message, "active_tunnels=2") {
			t.Fatalf("engine %q must ack success with count, got %+v", engine, acks)
		}
	}

	a, capture := newWave3AAgent(t)
	a.stopTunnelsFn = func() {}
	a.loadTunnelsFn = func() error { return errors.New("reload boom") }
	a.handleRestartEngine(context.Background(), agenthub.Envelope{
		Type:    agenthub.TypeRestartEngine,
		Seq:     10,
		Payload: json.RawMessage(`{"engine":"tunnels"}`),
	}, capture.send)
	acks := capture.acks(t)
	if len(acks) != 1 || acks[0].Success || !strings.Contains(acks[0].Message, "reload boom") {
		t.Fatalf("tunnel reload failure must ack failure, got %+v", acks)
	}

	a, capture = newWave3AAgent(t)
	stopped := false
	exitCode := -1
	a.stopFn = func() { stopped = true }
	a.exitFn = func(code int) { exitCode = code }
	a.handleRestartEngine(context.Background(), agenthub.Envelope{
		Type:    agenthub.TypeRestartEngine,
		Seq:     11,
		Payload: json.RawMessage(`{"engine":"agent"}`),
	}, capture.send)
	if !stopped || exitCode != 0 {
		t.Fatalf("agent restart must stop and exit 0, stopped=%v exit=%d", stopped, exitCode)
	}
	acks = capture.acks(t)
	if len(acks) != 1 || !acks[0].Success {
		t.Fatalf("agent restart must ack success before exit, got %+v", acks)
	}
}

func TestWave3AMixelSyncTunnelsAckAfterReconcile(t *testing.T) {
	a, capture := newWave3AAgent(t)
	a.activeTunnelCountFn = func() int { return 4 }
	var onDone func(error)
	a.enqueueTunnelReconcileFn = func(items []agenthub.SyncTunnelItem, cb func(error)) {
		onDone = cb
	}
	raw, _ := json.Marshal(agenthub.SyncTunnelsPayload{
		Version: 31,
		Tunnels: []agenthub.SyncTunnelItem{{TunnelID: 1, Enabled: true}},
	})
	a.handleSyncTunnels(context.Background(), agenthub.Envelope{Type: agenthub.TypeSyncTunnels, Seq: 31, Payload: raw}, capture.send)
	if onDone == nil {
		t.Fatal("tunnel reconcile must be enqueued")
	}
	if acks := capture.acks(t); len(acks) != 0 {
		t.Fatalf("ack must not be sent before tunnel reconcile completes, got %+v", acks)
	}
	info, err := os.Stat(filepath.Join(a.dataDir, "tunnels_state.json"))
	if err != nil {
		t.Fatalf("tunnel state must be persisted before reconcile: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("tunnels_state.json perm = %o, want 600", info.Mode().Perm())
	}
	entries, err := os.ReadDir(a.dataDir)
	if err != nil {
		t.Fatalf("read data dir: %v", err)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".tmp") {
			t.Fatalf("atomic write left temp file %s", entry.Name())
		}
	}
	onDone(nil)
	acks := capture.acks(t)
	if len(acks) != 1 || !acks[0].Success || !strings.Contains(acks[0].Message, "active_tunnels=4") {
		t.Fatalf("expected success ack after reconcile with count, got %+v", acks)
	}

	a, capture = newWave3AAgent(t)
	a.enqueueTunnelReconcileFn = func(items []agenthub.SyncTunnelItem, cb func(error)) {
		onDone = cb
	}
	a.handleSyncTunnels(context.Background(), agenthub.Envelope{Type: agenthub.TypeSyncTunnels, Seq: 32, Payload: raw}, capture.send)
	onDone(errors.New("tunnel reconcile boom"))
	acks = capture.acks(t)
	if len(acks) != 1 || acks[0].Success || !strings.Contains(acks[0].Message, "tunnel reconcile boom") {
		t.Fatalf("tunnel reconcile failure must ack failure, got %+v", acks)
	}
}

func TestWave3AMixelSyncTunnelsPersistAndMalformedFailures(t *testing.T) {
	a, capture := newWave3AAgent(t)
	enqueued := false
	a.persistTunnelStateFn = func(agenthub.SyncTunnelsPayload) error {
		return errors.New("disk full")
	}
	a.enqueueTunnelReconcileFn = func(items []agenthub.SyncTunnelItem, cb func(error)) {
		enqueued = true
	}
	raw, _ := json.Marshal(agenthub.SyncTunnelsPayload{Version: 41})
	a.handleSyncTunnels(context.Background(), agenthub.Envelope{Type: agenthub.TypeSyncTunnels, Seq: 41, Payload: raw}, capture.send)
	if enqueued {
		t.Fatal("reconcile must not run when tunnel state persistence fails")
	}
	acks := capture.acks(t)
	if len(acks) != 1 || acks[0].Success || !strings.Contains(acks[0].Message, "disk full") {
		t.Fatalf("persist failure must ack failure with error, got %+v", acks)
	}

	a, capture = newWave3AAgent(t)
	a.enqueueTunnelReconcileFn = func(items []agenthub.SyncTunnelItem, cb func(error)) {
		t.Fatal("malformed payload must not reconcile")
	}
	a.handleSyncTunnels(context.Background(), agenthub.Envelope{Type: agenthub.TypeSyncTunnels, Seq: 42, Payload: json.RawMessage(`{bad`)}, capture.send)
	acks = capture.acks(t)
	if len(acks) != 1 || acks[0].Success {
		t.Fatalf("malformed sync tunnels must ack failure, got %+v", acks)
	}
}

func TestWave3AMixelAtomicWriteFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tunnels_state.json")
	if err := atomicWriteFile(path, []byte(`{"v":1}`), 0o600); err != nil {
		t.Fatalf("atomic write: %v", err)
	}
	if err := atomicWriteFile(path, []byte(`{"v":2}`), 0o600); err != nil {
		t.Fatalf("atomic overwrite: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || string(raw) != `{"v":2}` {
		t.Fatalf("unexpected content %q, %v", raw, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "tunnels_state.json" {
		t.Fatalf("atomic write must leave only target file, got %v", entries)
	}
}
