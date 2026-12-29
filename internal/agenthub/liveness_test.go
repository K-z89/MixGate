package agenthub

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"mixgate/internal/models"
	"mixgate/internal/pki"
)

func livenessPair(t *testing.T) (*websocket.Conn, *websocket.Conn) {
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

func TestControlLivenessDefaultsAndBackoffCap(t *testing.T) {
	d := DefaultControlLiveness()
	if d.ReadTimeout < 45*time.Second || d.ReadTimeout > 60*time.Second {
		t.Fatalf("read timeout %s outside 45-60s", d.ReadTimeout)
	}
	if d.PingInterval != 15*time.Second || d.WriteTimeout != 10*time.Second {
		t.Fatalf("unexpected defaults %+v", d)
	}
	backoff := 2 * time.Second
	for i := 0; i < 10; i++ {
		backoff = NextReconnectBackoff(backoff, 10*time.Second)
		if backoff > 10*time.Second {
			t.Fatalf("backoff exceeded cap: %s", backoff)
		}
	}
	if backoff != 10*time.Second {
		t.Fatalf("backoff must settle at cap, got %s", backoff)
	}
}

func TestControlLivenessDetectsSilentHalfOpenPeer(t *testing.T) {
	server, _ := livenessPair(t)
	liveness := ControlLiveness{ReadTimeout: 150 * time.Millisecond, PingInterval: 30 * time.Millisecond, WriteTimeout: 100 * time.Millisecond}
	refresh := InstallControlLiveness(server, liveness)
	stop := make(chan struct{})
	defer close(stop)
	go RunControlPingLoop(stop, server, liveness, func(error) { _ = server.Close() })

	start := time.Now()
	for {
		var env Envelope
		err := server.ReadJSON(&env)
		if err != nil {
			elapsed := time.Since(start)
			if elapsed > 2*time.Second {
				t.Fatalf("silent peer detected too late: %s (%v)", elapsed, err)
			}
			if !strings.Contains(ControlCloseReason(err), "half-open") && !strings.Contains(err.Error(), "closed") {
				t.Fatalf("expected timeout/half-open reason, got %v", err)
			}
			return
		}
		refresh()
	}
}

func TestControlLivenessResponsivePeerStaysConnected(t *testing.T) {
	server, client := livenessPair(t)
	liveness := ControlLiveness{ReadTimeout: 900 * time.Millisecond, PingInterval: 100 * time.Millisecond, WriteTimeout: 500 * time.Millisecond}
	refresh := InstallControlLiveness(server, liveness)
	stop := make(chan struct{})
	defer close(stop)
	go RunControlPingLoop(stop, server, liveness, func(error) { _ = server.Close() })

	go func() {
		for {
			var env Envelope
			if err := client.ReadJSON(&env); err != nil {
				return
			}
		}
	}()
	done := make(chan error, 1)
	go func() {
		for {
			var env Envelope
			if err := server.ReadJSON(&env); err != nil {
				done <- err
				return
			}
			refresh()
		}
	}()
	select {
	case err := <-done:
		t.Fatalf("responsive peer must stay connected past read deadline, got %v", err)
	case <-time.After(2 * time.Second):
	}
	_ = client.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("server read must exit after peer close")
	}
}

func waitNodeStatus(t *testing.T, hub *Hub, nodeID int64, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		node, err := hub.store.GetNodeByID(context.Background(), nodeID)
		if err == nil && node != nil && node.Status == want {
			return
		}
		if time.Now().After(deadline) {
			status := "<missing>"
			if node != nil {
				status = node.Status
			}
			t.Fatalf("node %d status = %s, want %s (err=%v)", nodeID, status, want, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestHubReconnectReplacesStaleConnectionAndStaysOnline(t *testing.T) {
	store, ca, hub := setupHubTestEnv(t)
	ctx := context.Background()

	keyPEM, csrPEM, err := pki.GenerateClientKeyAndCSR("node1", 2048)
	if err != nil {
		t.Fatalf("csr: %v", err)
	}
	nodeUUID := "uuid-reconnect-test-1"
	certPEM, fp, err := ca.SignAgentCSR(csrPEM, nodeUUID, 24*time.Hour)
	if err != nil {
		t.Fatalf("sign csr: %v", err)
	}
	nodeID, err := store.CreateNode(ctx, &models.Node{
		NodeUUID:        nodeUUID,
		Name:            "ir-1",
		Host:            "127.0.0.1",
		CertFingerprint: fp,
		Status:          "offline",
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	srv := httptest.NewUnstartedServer(hub.Handler())
	srv.TLS = ca.ServerTLSConfig()
	srv.StartTLS()
	defer srv.Close()

	clientTLS, err := pki.ClientTLSConfig(ca.CertPEM, certPEM, keyPEM, "127.0.0.1")
	if err != nil {
		t.Fatalf("client TLS: %v", err)
	}
	wsURL := "wss" + strings.TrimPrefix(srv.URL, "https") + "/agent/ws"
	dialer := websocket.Dialer{TLSClientConfig: clientTLS}

	first, _, err := dialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("first dial: %v", err)
	}
	defer first.Close()
	_ = first.SetReadDeadline(time.Now().Add(5 * time.Second))
	var firstEnv Envelope
	if err := first.ReadJSON(&firstEnv); err != nil {
		t.Fatalf("first connection initial sync: %v", err)
	}
	waitNodeStatus(t, hub, nodeID, "online")

	second, _, err := dialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("second dial: %v", err)
	}
	defer second.Close()
	_ = second.SetReadDeadline(time.Now().Add(5 * time.Second))
	var secondEnv Envelope
	if err := second.ReadJSON(&secondEnv); err != nil {
		t.Fatalf("second connection initial sync: %v", err)
	}
	waitNodeStatus(t, hub, nodeID, "online")
	if !hub.IsNodeConnected(nodeID) {
		t.Fatalf("node must be connected after replacement")
	}

	_ = first.SetReadDeadline(time.Now().Add(5 * time.Second))
	var staleEnv Envelope
	if err := first.ReadJSON(&staleEnv); err == nil {
		t.Fatalf("stale previous connection must be closed by hub, got envelope %+v", staleEnv)
	}

	time.Sleep(500 * time.Millisecond)
	waitNodeStatus(t, hub, nodeID, "online")
	if !hub.IsNodeConnected(nodeID) {
		t.Fatalf("stale connection close must not mark replacement connection offline")
	}

	_ = second.Close()
	waitNodeStatus(t, hub, nodeID, "offline")
}

func TestHubSweepStaleNodesKeepsFreshConnectionAndClosesZombie(t *testing.T) {
	store, _, hub := setupHubTestEnv(t)
	ctx := context.Background()

	nodeID, err := store.CreateNode(ctx, &models.Node{
		NodeUUID: "uuid-sweep-test-1",
		Name:     "ir-sweep",
		Host:     "127.0.0.1",
		Status:   "online",
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	server, client := livenessPair(t)
	ac := &agentConn{nodeID: nodeID, ws: server, connectedAt: time.Now()}
	hub.mu.Lock()
	hub.conns[nodeID] = ac
	hub.mu.Unlock()

	hub.sweepStaleNodes()
	waitNodeStatus(t, hub, nodeID, "online")

	ac.connectedAt = time.Now().Add(-2 * time.Minute)
	hub.sweepStaleNodes()
	waitNodeStatus(t, hub, nodeID, "offline")

	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	var env Envelope
	if err := client.ReadJSON(&env); err == nil {
		t.Fatalf("zombie connection silent past stale timeout must be closed to force reconnect, got %+v", env)
	}
}
