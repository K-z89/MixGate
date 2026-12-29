package publicapi

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"mixgate/internal/crypto"
	"mixgate/internal/database"
	"mixgate/internal/events"
	"mixgate/internal/models"
	"mixgate/internal/netsec"
)

func wave3aWebhookStore(t *testing.T, url string) *database.Store {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand key: %v", err)
	}
	enc, err := crypto.NewEncryptor(key)
	if err != nil {
		t.Fatalf("encryptor: %v", err)
	}
	store, err := database.Open(filepath.Join(t.TempDir(), "mixgate.db"), enc)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := store.CreateWebhook(context.Background(), &models.Webhook{
		Name:    "wave3a",
		URL:     url,
		Secret:  "wave3a-secret",
		Events:  []string{"client.created"},
		Enabled: true,
	}); err != nil {
		t.Fatalf("create webhook: %v", err)
	}
	return store
}

func TestWebhookWorkerPoolAndQueueCaps(t *testing.T) {
	store := wave3aWebhookStore(t, "https://example.com/hook")
	d := NewWebhookDispatcherWithOptions(store, 1000, netsec.Options{AllowLoopbackForTest: true})
	stats := d.QueueStats()
	if stats.Workers != MaxWebhookWorkers {
		t.Fatalf("workers must be capped at %d, got %d", MaxWebhookWorkers, stats.Workers)
	}
	if stats.Capacity != DefaultWebhookQueueSize {
		t.Fatalf("queue capacity must be %d, got %d", DefaultWebhookQueueSize, stats.Capacity)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := d.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown idle dispatcher: %v", err)
	}
	d.EnqueueEvent(events.Event{Type: "client.created", Title: "t", Message: "m", At: time.Now().UTC()})
	stats = d.QueueStats()
	if !stats.Stopped || stats.Depth != 0 || stats.Dropped != 1 {
		t.Fatalf("enqueue after shutdown must be dropped and counted, got %+v", stats)
	}
}

func TestWebhookGracefulShutdownDrainsQueuedEvents(t *testing.T) {
	var received atomic.Int64
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()
	store := wave3aWebhookStore(t, receiver.URL+"/hook")
	d := NewWebhookDispatcherWithOptions(store, 2, netsec.Options{AllowLoopbackForTest: true})
	d.SetRetryPolicy(1, 0)
	const total = 20
	for i := 0; i < total; i++ {
		d.EnqueueEvent(events.Event{Type: "client.created", Title: "t", Message: "m", At: time.Now().UTC()})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := d.Shutdown(ctx); err != nil {
		t.Fatalf("graceful shutdown: %v", err)
	}
	if got := received.Load(); got != total {
		t.Fatalf("queued events must all be delivered on shutdown, received %d of %d", got, total)
	}
	stats := d.QueueStats()
	if stats.Depth != 0 || stats.Delivered != total || stats.Dropped != 0 {
		t.Fatalf("unexpected stats after drain: %+v", stats)
	}
}

func TestWebhookShutdownTimeoutAbandonsQueuedEventsCounted(t *testing.T) {
	release := make(chan struct{})
	var started atomic.Int64
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started.Add(1)
		<-release
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()
	store := wave3aWebhookStore(t, receiver.URL+"/hook")
	d := NewWebhookDispatcherWithOptions(store, 1, netsec.Options{AllowLoopbackForTest: true})
	d.SetRetryPolicy(1, 0)
	for i := 0; i < 3; i++ {
		d.EnqueueEvent(events.Event{Type: "client.created", Title: "t", Message: "m", At: time.Now().UTC()})
	}
	deadline := time.Now().Add(5 * time.Second)
	for started.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if started.Load() == 0 {
		t.Fatalf("worker never started delivery")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	err := d.Shutdown(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected drain deadline error, got %v", err)
	}
	close(release)
	d.Stop()
	stats := d.QueueStats()
	if stats.Depth != 0 {
		t.Fatalf("queue must be emptied after abandon, got %+v", stats)
	}
	if stats.Dropped < 2 {
		t.Fatalf("abandoned queued events must be counted as dropped, got %+v", stats)
	}
}
