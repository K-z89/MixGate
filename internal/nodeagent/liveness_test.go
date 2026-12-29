package nodeagent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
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
		liveness:          agenthub.ControlLiveness{ReadTimeout: 900 * time.Millisecond, PingInterval: 100 * time.Millisecond, WriteTimeout: 500 * time.Millisecond},
		heartbeatInterval: 50 * time.Millisecond,
		syncStateTimeout:  5 * time.Second,
	}
	a.heartbeatFn = func() agenthub.Envelope {
		return agenthub.Envelope{Type: agenthub.TypeHeartbeatTelemetry}
	}
	return a
}

func TestNodeAgentWatchdogDetectsSilentPeerWithoutStoppingEngines(t *testing.T) {
	_, client := dialTestServer(t)
	a := newLivenessAgent(t)
	var stopped atomic.Int32
	a.stopEnginesFn = func() { stopped.Add(1) }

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
		t.Fatalf("reconnect path must not stop healthy engines/tunnels")
	}
}

func TestNodeAgentReconcileDoesNotBlockHeartbeatOrPingAndCoalesces(t *testing.T) {
	server, client := dialTestServer(t)
	a := newLivenessAgent(t)
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	var reconcileCalls atomic.Int32
	var versionsMu sync.Mutex
	var versions []int64
	a.reconcileStateFn = func(state agenthub.SyncStatePayload) error {
		versionsMu.Lock()
		versions = append(versions, state.Version)
		versionsMu.Unlock()
		if reconcileCalls.Add(1) == 1 {
			started <- struct{}{}
			<-release
		}
		return nil
	}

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

	sendSync := func(version int64) {
		raw, _ := json.Marshal(agenthub.SyncStatePayload{Version: version})
		if err := server.WriteJSON(agenthub.Envelope{Type: agenthub.TypeSyncState, Seq: version, Payload: raw}); err != nil {
			t.Fatalf("send sync %d: %v", version, err)
		}
	}
	sendSync(1)
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatalf("reconcile did not start")
	}
	sendSync(2)
	sendSync(3)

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
		t.Fatalf("heartbeat must keep flowing during blocked reconcile, got %d", heartbeats)
	}
	if acks != 0 {
		t.Fatalf("ack must wait for reconcile completion, got %d acks early", acks)
	}
	select {
	case err := <-serveDone:
		t.Fatalf("connection must stay alive during reconcile via ping/pong, got %v", err)
	default:
	}

	close(release)
	ackVersions := map[int64]bool{}
	ackDeadline := time.After(3 * time.Second)
	for len(ackVersions) < 3 {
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
	versionsMu.Lock()
	defer versionsMu.Unlock()
	if len(versions) != 2 || versions[0] != 1 || versions[1] != 3 {
		t.Fatalf("pending sync states must coalesce to latest, reconciled %v", versions)
	}
}

func TestNodeAgentRunReconnectBackoffCappedAndEnginesUntouched(t *testing.T) {
	a := newLivenessAgent(t)
	a.reconnectBase = 100 * time.Millisecond
	a.reconnectMax = 250 * time.Millisecond
	a.ensureEngineFn = func(context.Context) {}
	var stopped atomic.Int32
	a.stopEnginesFn = func() { stopped.Add(1) }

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
	if stopped.Load() != 0 {
		t.Fatalf("reconnect must not stop engines")
	}
}

func TestNodeAgentSyncTunnelsFloodCoalescesWithoutBlockingHeartbeat(t *testing.T) {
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

func TestNodeAgentSyncStateTimeoutSurfacesErrorAndAckWaitsForCompletion(t *testing.T) {
	a := newLivenessAgent(t)
	a.syncStateTimeout = 50 * time.Millisecond
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	a.reconcileStateFn = func(agenthub.SyncStatePayload) error {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		return nil
	}
	acks := make(chan agenthub.Envelope, 8)
	send := func(env agenthub.Envelope) error {
		acks <- env
		return nil
	}
	raw, _ := json.Marshal(agenthub.SyncStatePayload{Version: 9})
	a.enqueueSyncState(agenthub.Envelope{Type: agenthub.TypeSyncState, Seq: 9, Payload: raw}, send)
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatalf("reconcile did not start")
	}

	deadline := time.Now().Add(3 * time.Second)
	for {
		found := false
		a.errMu.Lock()
		for _, msg := range a.recentErrs {
			if strings.Contains(msg, "sync state reconcile exceeded") {
				found = true
			}
		}
		a.errMu.Unlock()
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

	close(release)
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
			if !ack.Success || ack.Version != 9 {
				t.Fatalf("unexpected ack after late reconcile completion: %+v", ack)
			}
			return
		case <-ackDeadline:
			t.Fatalf("timed out waiting ack after reconcile completion")
		}
	}
}
