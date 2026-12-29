package agenthub

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestWave3AValidateRestartEngine(t *testing.T) {
	valid := map[string]string{
		"all":       "all",
		"xray":      "xray",
		" tunnels ": "tunnels",
		"AGENT":     "agent",
	}
	for raw, want := range valid {
		got, err := ValidateRestartEngine(raw)
		if err != nil || got != want {
			t.Fatalf("ValidateRestartEngine(%q) = %q, %v; want %q, nil", raw, got, err, want)
		}
	}
	for _, raw := range []string{"", " ", "bogus", "xray; systemctl stop sshd", "all,xray", "*"} {
		if _, err := ValidateRestartEngine(raw); err == nil {
			t.Fatalf("ValidateRestartEngine(%q) must be rejected", raw)
		}
	}
}

func TestWave3AParseRestartEnginePayload(t *testing.T) {
	valid := map[string]string{
		`{"engine":"all"}`:     "all",
		`{"engine":" XRAY "}`:  "xray",
		`{"engine":"tunnels"}`: "tunnels",
		`{"engine":"agent"}`:   "agent",
	}
	for raw, want := range valid {
		got, err := ParseRestartEnginePayload(json.RawMessage(raw))
		if err != nil || got != want {
			t.Fatalf("ParseRestartEnginePayload(%s) = %q, %v; want %q, nil", raw, got, err, want)
		}
	}
	invalid := []string{
		``,
		`null`,
		`{}`,
		`{"engine":""}`,
		`{"engine":"  "}`,
		`{"engine":"bogus"}`,
		`{"engine":123}`,
		`{"engine":"xray","extra":true}`,
		`{"engine":"xray"} {"engine":"all"}`,
		`"xray"`,
		`not json`,
	}
	for _, raw := range invalid {
		if _, err := ParseRestartEnginePayload(json.RawMessage(raw)); err == nil {
			t.Fatalf("ParseRestartEnginePayload(%s) must be rejected", raw)
		}
	}
}

func TestWave3ARestartNodeEngineDispatchValidation(t *testing.T) {
	received := make(chan Envelope, 4)
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			var env Envelope
			if err := conn.ReadJSON(&env); err != nil {
				return
			}
			received <- env
		}
	}))
	defer wsSrv.Close()

	wsURL := "ws" + strings.TrimPrefix(wsSrv.URL, "http")
	clientConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	defer clientConn.Close()

	hub := &Hub{conns: map[int64]*agentConn{
		7: {nodeID: 7, role: "node_mix", arch: "amd64", ws: clientConn},
	}}
	ctx := context.Background()
	for _, engine := range []string{"", " ", "bogus", "xray; rm -rf /"} {
		if err := hub.RestartNodeEngine(ctx, 7, engine); err == nil {
			t.Fatalf("RestartNodeEngine(%q) must be rejected", engine)
		}
	}
	select {
	case env := <-received:
		t.Fatalf("invalid restart engine must not dispatch, got %+v", env)
	case <-time.After(150 * time.Millisecond):
	}

	if err := hub.RestartNodeEngine(ctx, 7, " XRAY "); err != nil {
		t.Fatalf("RestartNodeEngine(valid) failed: %v", err)
	}
	select {
	case env := <-received:
		if env.Type != TypeRestartEngine {
			t.Fatalf("expected %s, got %s", TypeRestartEngine, env.Type)
		}
		var payload RestartEnginePayload
		if err := json.Unmarshal(env.Payload, &payload); err != nil {
			t.Fatalf("unmarshal dispatched payload: %v", err)
		}
		if payload.Engine != "xray" {
			t.Fatalf("expected normalized engine=xray, got %+v", payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for RESTART_ENGINE envelope")
	}

	if err := hub.RestartNodeEngine(ctx, 99, "all"); err == nil || !strings.Contains(err.Error(), "not connected") {
		t.Fatalf("valid engine for offline node must report not connected, got %v", err)
	}
	if err := hub.RestartNodeEngine(ctx, 99, ""); err == nil || strings.Contains(err.Error(), "not connected") {
		t.Fatalf("empty engine must be rejected before connection check, got %v", err)
	}
}
