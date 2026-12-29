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
