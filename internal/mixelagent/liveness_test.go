package mixelagent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"mixgate/internal/agenthub"
)

func dialTestServer(t *testing.T) (*websocket.Conn, *websocket.Conn) {
	t.Helper()
	serverConn := make(chan *websocket.Conn, 1)
	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		serverConn <- ws
	}))
	t.Cleanup(srv.Close)
	client, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	select {
	case server := <-serverConn:
		t.Cleanup(func() { _ = server.Close() })
		return server, client
	case <-time.After(2 * time.Second):
		t.Fatalf("server conn not accepted")
		return nil, nil
	}
}

func newLivenessAgent(t *testing.T) *Agent {
	t.Helper()
	a := &Agent{
		dataDir:           t.TempDir(),
		cfg:               &Config{NodeID: 1, NodeUUID: "uuid-test"},
		statusPath:        filepath.Join(t.TempDir(), "mixel.sock"),
		liveness:          agenthub.ControlLiveness{ReadTimeout: 900 * time.Millisecond, PingInterval: 100 * time.Millisecond, WriteTimeout: 500 * time.Millisecond},
		heartbeatInterval: 50 * time.Millisecond,
	}
	a.heartbeatFn = func() agenthub.Envelope {
		return agenthub.Envelope{Type: agenthub.TypeHeartbeatTelemetry}
	}
	return a
}

func TestMixelWatchdogDetectsSilentPeerWithoutStoppingTunnels(t *testing.T) {
	_, client := dialTestServer(t)
	a := newLivenessAgent(t)
	var stopped atomic.Int32
	a.stopFn = func() { stopped.Add(1) }
	a.stopTunnelsFn = func() { stopped.Add(1) }

	start := time.Now()
	err := a.serveWS(context.Background(), client)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("silent half-open peer must produce an error")
	}
	if elapsed > 5*time.Second {
		t.Fatalf("watchdog detected silent peer too late: %s (%v)", elapsed, err)
	}
	if !strings.Contains(agenthub.ControlCloseReason(err), "half-open") && !strings.Contains(err.Error(), "closed") {
		t.Fatalf("expected half-open timeout reason, got %v", err)
	}
	if stopped.Load() != 0 {
		t.Fatalf("reconnect path must not stop healthy tunnels")
	}
}

func TestMixelSyncTunnelsPersistDoesNotBlockHeartbeat(t *testing.T) {
	server, client := dialTestServer(t)
	a := newLivenessAgent(t)
	release := make(chan struct{})
	persistStarted := make(chan struct{}, 1)
	a.persistTunnelStateFn = func(agenthub.SyncTunnelsPayload) error {
		select {
		case persistStarted <- struct{}{}:
		default:
		}
		<-release
		return nil
	}
	a.enqueueTunnelReconcileFn = func(_ []agenthub.SyncTunnelItem, onDone func(error)) {
		onDone(nil)
	}
	a.activeTunnelCountFn = func() int { return 1 }
	a.probeNowFn = func(context.Context) {}

	ctx, cancel := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	go func() { serveDone <- a.serveWS(ctx, client) }()
	defer func() {
		cancel()
		select {
		case <-serveDone:
		case <-time.After(2 * time.Second):
			t.Errorf("serveWS did not exit after cancel")
		}
	}()

	received := make(chan agenthub.Envelope, 256)
	go func() {
		for {
			var env agenthub.Envelope
			if err := server.ReadJSON(&env); err != nil {
				return
			}
			received <- env
		}
	}()

	raw, _ := json.Marshal(agenthub.SyncTunnelsPayload{Version: 7})
	if err := server.WriteJSON(agenthub.Envelope{Type: agenthub.TypeSyncTunnels, Seq: 7, Payload: raw}); err != nil {
		t.Fatalf("send sync tunnels: %v", err)
	}
	select {
	case <-persistStarted:
	case <-time.After(2 * time.Second):
		t.Fatalf("persist did not start")
	}

	heartbeats := 0
	acks := 0
	deadline := time.After(5 * time.Second)
collect:
	for heartbeats < 20 {
		select {
		case env := <-received:
			switch env.Type {
			case agenthub.TypeHeartbeatTelemetry:
				heartbeats++
			case agenthub.TypeSyncAck:
				acks++
			}
		case <-deadline:
			break collect
		}
	}
	if heartbeats < 20 {
		t.Fatalf("heartbeat must keep flowing during blocked persist, got %d", heartbeats)
	}
	if acks != 0 {
		t.Fatalf("ack must wait for persist+reconcile, got %d acks early", acks)
	}
	select {
	case err := <-serveDone:
		t.Fatalf("connection must stay alive via ping/pong, got %v", err)
	default:
	}

	close(release)
	ackDeadline := time.After(3 * time.Second)
	for {
		select {
		case env := <-received:
			if env.Type != agenthub.TypeSyncAck {
				continue
			}
			var ack agenthub.SyncAckPayload
			if err := json.Unmarshal(env.Payload, &ack); err != nil {
				t.Fatalf("ack unmarshal: %v", err)
			}
			if !ack.Success || ack.Version != 7 {
				t.Fatalf("unexpected ack %+v", ack)
			}
			return
		case <-ackDeadline:
			t.Fatalf("timed out waiting ack")
		}
	}
}

func TestMixelRunReconnectBackoffCappedAndTunnelsUntouched(t *testing.T) {
	a := newLivenessAgent(t)
	a.reconnectBase = 100 * time.Millisecond
	a.reconnectMax = 250 * time.Millisecond
	var stopped atomic.Int32
	a.stopFn = func() { stopped.Add(1) }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var mu sync.Mutex
	var attempts []time.Time
	a.connectFn = func(context.Context) (bool, error) {
		mu.Lock()
		attempts = append(attempts, time.Now())
		n := len(attempts)
		mu.Unlock()
		if n >= 6 {
			cancel()
		}
		return n == 1, errors.New("control connection dropped")
	}
	_ = a.Run(ctx)
	mu.Lock()
	defer mu.Unlock()
	if len(attempts) < 6 {
		t.Fatalf("expected at least 6 reconnect attempts, got %d", len(attempts))
	}
	for i := 1; i < len(attempts); i++ {
		gap := attempts[i].Sub(attempts[i-1])
		if gap > 750*time.Millisecond {
			t.Fatalf("reconnect gap %d exceeded capped backoff: %s", i, gap)
		}
	}
	if stopped.Load() > 1 {
		t.Fatalf("stop must only run once at shutdown, got %d", stopped.Load())
	}
}

func TestMixelSyncTunnelsFloodCoalescesWithoutBlockingHeartbeat(t *testing.T) {
	server, client := dialTestServer(t)
	a := newLivenessAgent(t)
	release := make(chan struct{})
	persistStarted := make(chan struct{}, 1)
	var persistCalls atomic.Int32
	a.persistTunnelStateFn = func(agenthub.SyncTunnelsPayload) error {
		persistCalls.Add(1)
		select {
		case persistStarted <- struct{}{}:
		default:
		}
		<-release
		return nil
	}
	a.enqueueTunnelReconcileFn = func(_ []agenthub.SyncTunnelItem, onDone func(error)) {
		onDone(nil)
	}
	a.activeTunnelCountFn = func() int { return 1 }
	a.probeNowFn = func(context.Context) {}

	ctx, cancel := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	go func() { serveDone <- a.serveWS(ctx, client) }()
	defer func() {
		cancel()
		select {
		case <-serveDone:
		case <-time.After(2 * time.Second):
			t.Errorf("serveWS did not exit after cancel")
		}
	}()

	received := make(chan agenthub.Envelope, 512)
	go func() {
		for {
			var env agenthub.Envelope
			if err := server.ReadJSON(&env); err != nil {
				return
			}
			received <- env
		}
	}()

	sendSync := func(version int64) {
		raw, _ := json.Marshal(agenthub.SyncTunnelsPayload{Version: version})
		if err := server.WriteJSON(agenthub.Envelope{Type: agenthub.TypeSyncTunnels, Seq: version, Payload: raw}); err != nil {
			t.Fatalf("send sync tunnels %d: %v", version, err)
		}
	}
	sendSync(1)
	select {
	case <-persistStarted:
	case <-time.After(2 * time.Second):
		t.Fatalf("persist did not start")
	}
	for v := int64(2); v <= 12; v++ {
		sendSync(v)
	}

	heartbeats := 0
	acks := 0
	deadline := time.After(5 * time.Second)
collect:
	for heartbeats < 20 {
		select {
		case env := <-received:
			switch env.Type {
			case agenthub.TypeHeartbeatTelemetry:
				heartbeats++
			case agenthub.TypeSyncAck:
				acks++
			}
		case <-deadline:
			break collect
		}
	}
	if heartbeats < 20 {
		t.Fatalf("heartbeat must keep flowing while tunnel persist blocked and dispatch flooded, got %d", heartbeats)
	}
	if acks != 0 {
		t.Fatalf("ack must wait for persist+reconcile, got %d acks early", acks)
	}
	select {
	case err := <-serveDone:
		t.Fatalf("connection must stay alive via ping/pong during flooded dispatch, got %v", err)
	default:
	}

	close(release)
	ackVersions := map[int64]bool{}
	ackDeadline := time.After(3 * time.Second)
	for len(ackVersions) < 12 {
		select {
		case env := <-received:
			if env.Type != agenthub.TypeSyncAck {
				continue
			}
			var ack agenthub.SyncAckPayload
			if err := json.Unmarshal(env.Payload, &ack); err != nil {
				t.Fatalf("ack unmarshal: %v", err)
			}
			if !ack.Success {
				t.Fatalf("ack for version %d must succeed: %+v", ack.Version, ack)
			}
			ackVersions[ack.Version] = true
		case <-ackDeadline:
			t.Fatalf("timed out waiting acks, got %v", ackVersions)
		}
	}
	if got := persistCalls.Load(); got != 2 {
		t.Fatalf("flooded sync tunnels must coalesce to first+latest persist, got %d persists", got)
	}
}

func TestMixelTunnelReconcileTimeoutSurfacesErrorAndAckWaitsForCompletion(t *testing.T) {
	a := newLivenessAgent(t)
	a.tunnelReconcileTimeout = 50 * time.Millisecond
	a.persistTunnelStateFn = func(agenthub.SyncTunnelsPayload) error { return nil }
	var onDoneMu sync.Mutex
	var onDone func(error)
	a.enqueueTunnelReconcileFn = func(_ []agenthub.SyncTunnelItem, cb func(error)) {
		onDoneMu.Lock()
		onDone = cb
		onDoneMu.Unlock()
	}
	a.activeTunnelCountFn = func() int { return 1 }
	a.probeNowFn = func(context.Context) {}

	acks := make(chan agenthub.Envelope, 8)
	send := func(env agenthub.Envelope) error {
		acks <- env
		return nil
	}
	raw, _ := json.Marshal(agenthub.SyncTunnelsPayload{Version: 5})
	a.handleSyncTunnels(context.Background(), agenthub.Envelope{Type: agenthub.TypeSyncTunnels, Seq: 5, Payload: raw}, send)

	deadline := time.Now().Add(3 * time.Second)
	for {
		found := false
		a.mu.RLock()
		for _, msg := range a.recentErrs {
			if strings.Contains(msg, "tunnel reconcile exceeded") {
				found = true
			}
		}
		a.mu.RUnlock()
		if found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("watchdog timeout must surface in heartbeat error log")
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case env := <-acks:
		t.Fatalf("ack must not be sent before reconcile completes, got %+v", env)
	default:
	}

	onDoneMu.Lock()
	cb := onDone
	onDoneMu.Unlock()
	if cb == nil {
		t.Fatalf("reconcile callback was not captured")
	}
	cb(nil)
	ackDeadline := time.After(3 * time.Second)
	for {
		select {
		case env := <-acks:
			if env.Type != agenthub.TypeSyncAck {
				continue
			}
			var ack agenthub.SyncAckPayload
			if err := json.Unmarshal(env.Payload, &ack); err != nil {
				t.Fatalf("ack unmarshal: %v", err)
			}
			if !ack.Success || ack.Version != 5 {
				t.Fatalf("unexpected ack after late reconcile completion: %+v", ack)
			}
			return
		case <-ackDeadline:
			t.Fatalf("timed out waiting ack after reconcile completion")
		}
	}
}
