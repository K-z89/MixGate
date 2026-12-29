package agenthub

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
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
	liveness := ControlLiveness{ReadTimeout: 150 * time.Millisecond, PingInterval: 30 * time.Millisecond, WriteTimeout: 100 * time.Millisecond}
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
	case <-time.After(600 * time.Millisecond):
	}
	_ = client.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("server read must exit after peer close")
	}
}
