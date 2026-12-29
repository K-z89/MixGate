package nodeagent

import (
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
	return a, &envelopeCapture{}
}

func TestWave3ANodeRestartRejectsEmptyAndMalformedPayloads(t *testing.T) {
	payloads := []string{
		``,
		`null`,
		`{}`,
		`{"engine":""}`,
		`{"engine":"bogus"}`,
		`{"engine":123}`,
		`{"engine":"xray","extra":true}`,
		`{"engine":"all"} {"engine":"xray"}`,
		`not json`,
	}
	for _, payload := range payloads {
		a, capture := newWave3AAgent(t)
		restarts := 0
		a.restartXrayFn = func() { restarts++ }
		a.restartTunnelsFn = func() error { restarts++; return nil }
		a.stopEnginesFn = func() { restarts++ }
		a.exitFn = func(int) { restarts++ }
		a.handleRestartEngine(agenthub.Envelope{
			Type:    agenthub.TypeRestartEngine,
			Seq:     42,
			Payload: json.RawMessage(payload),
		}, capture.send)
		if restarts != 0 {
			t.Fatalf("payload %s must not restart anything, got %d restart calls", payload, restarts)
		}
		acks := capture.acks(t)
		if len(acks) != 1 || acks[0].Success {
			t.Fatalf("payload %s must produce one failure ack, got %+v", payload, acks)
		}
	}
}

func TestWave3ANodeRestartTargets(t *testing.T) {
	cases := []struct {
		engine      string
		wantXray    int
		wantTunnels int
	}{
		{"xray", 1, 0},
		{"tunnels", 0, 1},
		{"all", 1, 1},
		{" XRAY ", 1, 0},
	}
	for _, tc := range cases {
		a, capture := newWave3AAgent(t)
		xrayCalls := 0
		tunnelCalls := 0
		a.restartXrayFn = func() { xrayCalls++ }
		a.restartTunnelsFn = func() error { tunnelCalls++; return nil }
		raw, _ := json.Marshal(agenthub.RestartEnginePayload{Engine: tc.engine})
		a.handleRestartEngine(agenthub.Envelope{Type: agenthub.TypeRestartEngine, Seq: 9, Payload: raw}, capture.send)
		if xrayCalls != tc.wantXray || tunnelCalls != tc.wantTunnels {
			t.Fatalf("engine %q restarted xray=%d tunnels=%d, want %d/%d", tc.engine, xrayCalls, tunnelCalls, tc.wantXray, tc.wantTunnels)
		}
		acks := capture.acks(t)
		if len(acks) != 1 || !acks[0].Success || !strings.Contains(acks[0].Message, "active_inbounds=0") {
			t.Fatalf("engine %q must ack success with count, got %+v", tc.engine, acks)
		}
	}
}

func TestWave3ANodeRestartAgentAndErrorPropagation(t *testing.T) {
	a, capture := newWave3AAgent(t)
	stopped := false
	exitCode := -1
	a.stopEnginesFn = func() { stopped = true }
	a.exitFn = func(code int) { exitCode = code }
	a.handleRestartEngine(agenthub.Envelope{
		Type:    agenthub.TypeRestartEngine,
		Seq:     3,
		Payload: json.RawMessage(`{"engine":"agent"}`),
	}, capture.send)
	if !stopped || exitCode != 0 {
		t.Fatalf("agent restart must stop and exit 0, stopped=%v exit=%d", stopped, exitCode)
	}
	acks := capture.acks(t)
	if len(acks) != 1 || !acks[0].Success {
		t.Fatalf("agent restart must ack success before exit, got %+v", acks)
	}

	a, capture = newWave3AAgent(t)
	a.restartTunnelsFn = func() error { return errors.New("tunnel reload boom") }
	a.handleRestartEngine(agenthub.Envelope{
		Type:    agenthub.TypeRestartEngine,
		Seq:     4,
		Payload: json.RawMessage(`{"engine":"tunnels"}`),
	}, capture.send)
	acks = capture.acks(t)
	if len(acks) != 1 || acks[0].Success || !strings.Contains(acks[0].Message, "tunnel reload boom") {
		t.Fatalf("tunnel restart failure must ack failure with error, got %+v", acks)
	}
}

func TestWave3AApplySyncStatePostReconcileCountAndAtomicPersist(t *testing.T) {
	a, _ := newWave3AAgent(t)
	a.activeInbounds = 7
	countDuringReconcile := -1
	a.reconcileStateFn = func(state agenthub.SyncStatePayload) error {
		countDuringReconcile = a.ActiveInbounds()
		raw, err := os.ReadFile(filepath.Join(a.dataDir, "state.json"))
		if err != nil {
			return err
		}
		var persisted agenthub.SyncStatePayload
		if err := json.Unmarshal(raw, &persisted); err != nil {
			return err
		}
		if persisted.Version != state.Version {
			return errors.New("state.json was not persisted before reconcile")
		}
		return nil
	}
	state := agenthub.SyncStatePayload{
		Version: 11,
		Inbounds: []agenthub.SyncInbound{
			{InboundID: 1, Enabled: true},
			{InboundID: 2, Enabled: false},
			{InboundID: 3, Enabled: true},
		},
	}
	if err := a.ApplySyncState(state); err != nil {
		t.Fatalf("ApplySyncState failed: %v", err)
	}
	if countDuringReconcile != 7 {
		t.Fatalf("active count must not change before reconcile completes, got %d during reconcile", countDuringReconcile)
	}
	if a.ActiveInbounds() != 2 {
		t.Fatalf("post-reconcile active inbounds = %d, want 2", a.ActiveInbounds())
	}
	info, err := os.Stat(filepath.Join(a.dataDir, "state.json"))
	if err != nil {
		t.Fatalf("stat state.json: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("state.json perm = %o, want 600", info.Mode().Perm())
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
}

func TestWave3AApplySyncStateReconcileFailureKeepsCount(t *testing.T) {
	a, _ := newWave3AAgent(t)
	a.activeInbounds = 5
	a.reconcileStateFn = func(agenthub.SyncStatePayload) error {
		return errors.New("xray reconcile boom")
	}
	err := a.ApplySyncState(agenthub.SyncStatePayload{
		Version:  12,
		Inbounds: []agenthub.SyncInbound{{InboundID: 1, Enabled: true}},
	})
	if err == nil || !strings.Contains(err.Error(), "xray reconcile boom") {
		t.Fatalf("reconcile error must propagate, got %v", err)
	}
	if a.ActiveInbounds() != 5 {
		t.Fatalf("failed reconcile must keep last known count 5, got %d", a.ActiveInbounds())
	}
}

func TestWave3AApplySyncStatePersistFailureSkipsReconcile(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatalf("write blocker: %v", err)
	}
	a := &Agent{dataDir: filepath.Join(blocker, "sub")}
	reconciled := false
	a.reconcileStateFn = func(agenthub.SyncStatePayload) error {
		reconciled = true
		return nil
	}
	err := a.ApplySyncState(agenthub.SyncStatePayload{Version: 13})
	if err == nil || !strings.Contains(err.Error(), "persist state") {
		t.Fatalf("persist error must propagate, got %v", err)
	}
	if reconciled {
		t.Fatal("reconcile must not run when state persistence fails")
	}
}

func TestWave3AHandleSyncStateAckAfterReconcile(t *testing.T) {
	a, capture := newWave3AAgent(t)
	reconciled := false
	ackAfterReconcile := false
	a.reconcileStateFn = func(agenthub.SyncStatePayload) error {
		reconciled = true
		return nil
	}
	send := func(env agenthub.Envelope) error {
		if env.Type == agenthub.TypeSyncAck {
			ackAfterReconcile = reconciled
		}
		return capture.send(env)
	}
	raw, _ := json.Marshal(agenthub.SyncStatePayload{
		Version:  21,
		Inbounds: []agenthub.SyncInbound{{InboundID: 1, Enabled: true}, {InboundID: 2, Enabled: true}},
	})
	a.handleSyncState(agenthub.Envelope{Type: agenthub.TypeSyncState, Seq: 21, Payload: raw}, send)
	if !ackAfterReconcile {
		t.Fatal("sync ack must be sent only after reconcile completes")
	}
	acks := capture.acks(t)
	if len(acks) != 1 || !acks[0].Success || !strings.Contains(acks[0].Message, "active_inbounds=2") {
		t.Fatalf("expected success ack with post-reconcile count, got %+v", acks)
	}

	a, capture = newWave3AAgent(t)
	a.reconcileStateFn = func(agenthub.SyncStatePayload) error { return errors.New("reconcile boom") }
	a.handleSyncState(agenthub.Envelope{Type: agenthub.TypeSyncState, Seq: 22, Payload: raw}, capture.send)
	acks = capture.acks(t)
	if len(acks) != 1 || acks[0].Success || !strings.Contains(acks[0].Message, "reconcile boom") {
		t.Fatalf("reconcile failure must ack failure, got %+v", acks)
	}

	a, capture = newWave3AAgent(t)
	a.reconcileStateFn = func(agenthub.SyncStatePayload) error {
		t.Fatal("malformed payload must not reconcile")
		return nil
	}
	a.handleSyncState(agenthub.Envelope{Type: agenthub.TypeSyncState, Seq: 23, Payload: json.RawMessage(`{bad`)}, capture.send)
	acks = capture.acks(t)
	if len(acks) != 1 || acks[0].Success {
		t.Fatalf("malformed sync state must ack failure, got %+v", acks)
	}
}

func TestWave3AHandleSyncTunnelsAckAfterReconcile(t *testing.T) {
	a, capture := newWave3AAgent(t)
	a.activeTunnelCountFn = func() int { return 3 }
	var onDone func(error)
	a.enqueueTunnelReconcileFn = func(items []agenthub.SyncTunnelItem, cb func(error)) {
		onDone = cb
	}
	raw, _ := json.Marshal(agenthub.SyncTunnelsPayload{
		Version: 31,
		Tunnels: []agenthub.SyncTunnelItem{{TunnelID: 1, Enabled: true}},
	})
	a.handleSyncTunnels(agenthub.Envelope{Type: agenthub.TypeSyncTunnels, Seq: 31, Payload: raw}, capture.send)
	if onDone == nil {
		t.Fatal("tunnel reconcile must be enqueued")
	}
	if acks := capture.acks(t); len(acks) != 0 {
		t.Fatalf("ack must not be sent before tunnel reconcile completes, got %+v", acks)
	}
	persisted, err := os.ReadFile(filepath.Join(a.dataDir, "tunnels_state.json"))
	if err != nil {
		t.Fatalf("tunnel state must be persisted before reconcile: %v", err)
	}
	var payload agenthub.SyncTunnelsPayload
	if err := json.Unmarshal(persisted, &payload); err != nil || payload.Version != 31 {
		t.Fatalf("persisted tunnel state invalid: %+v, %v", payload, err)
	}
	onDone(nil)
	acks := capture.acks(t)
	if len(acks) != 1 || !acks[0].Success || !strings.Contains(acks[0].Message, "active_tunnels=3") {
		t.Fatalf("expected success ack after reconcile with count, got %+v", acks)
	}

	a, capture = newWave3AAgent(t)
	a.activeTunnelCountFn = func() int { return 0 }
	a.enqueueTunnelReconcileFn = func(items []agenthub.SyncTunnelItem, cb func(error)) {
		onDone = cb
	}
	a.handleSyncTunnels(agenthub.Envelope{Type: agenthub.TypeSyncTunnels, Seq: 32, Payload: raw}, capture.send)
	onDone(errors.New("tunnel reconcile boom"))
	acks = capture.acks(t)
	if len(acks) != 1 || acks[0].Success || !strings.Contains(acks[0].Message, "tunnel reconcile boom") {
		t.Fatalf("tunnel reconcile failure must ack failure, got %+v", acks)
	}
}

func TestWave3AHandleSyncTunnelsPersistFailure(t *testing.T) {
	a, capture := newWave3AAgent(t)
	enqueued := false
	a.persistTunnelStateFn = func(agenthub.SyncTunnelsPayload) error {
		return errors.New("disk full")
	}
	a.enqueueTunnelReconcileFn = func(items []agenthub.SyncTunnelItem, cb func(error)) {
		enqueued = true
	}
	raw, _ := json.Marshal(agenthub.SyncTunnelsPayload{Version: 41})
	a.handleSyncTunnels(agenthub.Envelope{Type: agenthub.TypeSyncTunnels, Seq: 41, Payload: raw}, capture.send)
	if enqueued {
		t.Fatal("reconcile must not run when tunnel state persistence fails")
	}
	acks := capture.acks(t)
	if len(acks) != 1 || acks[0].Success || !strings.Contains(acks[0].Message, "disk full") {
		t.Fatalf("persist failure must ack failure with error, got %+v", acks)
	}
}

func TestWave3AAtomicWriteFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "state.json")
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
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "state.json" {
		t.Fatalf("atomic write must leave only target file, got %v", entries)
	}
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatalf("write blocker: %v", err)
	}
	if err := atomicWriteFile(filepath.Join(blocker, "state.json"), []byte("x"), 0o600); err == nil {
		t.Fatal("atomic write under a regular file must fail")
	}
}
