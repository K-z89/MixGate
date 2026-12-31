package tunnelengine

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"mixgate/internal/agenthub"
)

type zeroWriter struct{}

func (zeroWriter) Write(p []byte) (int, error) { return 0, nil }

func TestWriteAllZeroWrite(t *testing.T) {
	if err := writeAll(zeroWriter{}, []byte("x")); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("expected ErrShortWrite, got %v", err)
	}
}

func TestBridgeCountsLiveAndHalfClose(t *testing.T) {
	userA, userB := net.Pipe()
	streamA, streamB := net.Pipe()
	stats := newTunnelRuntimeStats()
	done := make(chan struct{})
	go func() {
		bridgeTCPWithStats(context.Background(), userA, streamA, stats)
		close(done)
	}()
	go func() {
		buf := make([]byte, 5)
		_, _ = io.ReadFull(streamB, buf)
		_, _ = streamB.Write([]byte("world!"))
		_ = streamB.Close()
	}()
	if _, err := userB.Write([]byte("hello")); err != nil {
		t.Fatalf("write: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for stats.rxBytes.Load() != 5 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := stats.rxBytes.Load(); got != 5 {
		t.Fatalf("expected live rx count 5 before close, got %d", got)
	}
	resp := make([]byte, 6)
	if _, err := io.ReadFull(userB, resp); err != nil {
		t.Fatalf("read response after half-close: %v", err)
	}
	if string(resp) != "world!" {
		t.Fatalf("unexpected response %q", resp)
	}
	_ = userB.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("bridge did not finish")
	}
	if got := stats.txBytes.Load(); got != 6 {
		t.Fatalf("expected tx count 6, got %d", got)
	}
}

func TestEnqueueReconcileStaleRetryDoesNotOverwrite(t *testing.T) {
	m := NewManager(t.TempDir())
	defer m.StopAll()
	m.enqueueGen.Store(5)
	m.appliedGen.Store(5)
	fresh := []agenthub.SyncTunnelItem{{TunnelID: 1, Enabled: false}}
	m.EnqueueReconcile(fresh, nil)
	stale := []agenthub.SyncTunnelItem{{TunnelID: 2, Enabled: false}}
	m.enqueueReconcile(stale, nil, 5)
	m.pendingMu.Lock()
	pending := m.pending
	m.pendingMu.Unlock()
	if pending == nil || len(pending.items) != 1 || pending.items[0].TunnelID != 1 {
		t.Fatalf("stale retry overwrote fresh pending reconcile: %+v", pending)
	}
}

func TestLoadTLSConfigExplicitInvalid(t *testing.T) {
	if _, err := loadOrGenerateTLSConfigWithPEM("bad", "bad", "", "", "example.com", nil); err == nil {
		t.Fatalf("expected error for invalid explicit PEM")
	}
	if _, err := loadOrGenerateTLSConfigWithPEM("", "", "/nonexistent/cert.pem", "/nonexistent/key.pem", "example.com", nil); err == nil {
		t.Fatalf("expected error for missing explicit cert path")
	}
	cfg, err := loadOrGenerateTLSConfigWithPEM("", "", "", "", "example.com", nil)
	if err != nil || cfg == nil {
		t.Fatalf("expected ephemeral config when nothing configured: %v", err)
	}
}

func TestWSNetConnRepeatedReadAfterFailureDoesNotPanic(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		_ = ws.Close()
	}))
	defer srv.Close()
	ws, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatalf("dial websocket: %v", err)
	}
	conn := newWSNetConn(ws)
	defer conn.Close()
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("expected first read after peer close to fail")
	}
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("expected repeated read after failure to return sticky error")
	}
}
