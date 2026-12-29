package notify

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"mixgate/internal/events"
	"mixgate/internal/netsec"
)

func TestNotifyBoundedWorkerPoolAndQueue(t *testing.T) {
	svc := New(nil, netsec.Options{})
	svc.workers = 2
	svc.queueSize = 4
	release := make(chan struct{})
	var inFlight atomic.Int64
	var maxInFlight atomic.Int64
	svc.dispatchFn = func(ev events.Event) {
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		<-release
		inFlight.Add(-1)
	}
	bus := events.NewBus()
	svc.Attach(bus)
	for i := 0; i < 20; i++ {
		bus.Publish(events.Event{Type: events.NodeOffline, Title: "t", At: time.Now().UTC()})
	}
	stats := svc.Stats()
	if stats.Workers != 2 || stats.Capacity != 4 {
		t.Fatalf("pool must stay bounded, got %+v", stats)
	}
	if stats.Enqueued > 6 || stats.Dropped < 14 {
		t.Fatalf("excess events must be dropped and counted, got %+v", stats)
	}
	if stats.Enqueued+stats.Dropped != 20 {
		t.Fatalf("every event must be accounted for, got %+v", stats)
	}
	close(release)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := svc.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown drain: %v", err)
	}
	stats = svc.Stats()
	if stats.Completed != stats.Enqueued || stats.Depth != 0 {
		t.Fatalf("queued events must drain on shutdown, got %+v", stats)
	}
	if maxInFlight.Load() > 2 {
		t.Fatalf("dispatch concurrency exceeded worker bound: %d", maxInFlight.Load())
	}
	if svc.enqueue(events.Event{Type: events.NodeOffline, At: time.Now().UTC()}) {
		t.Fatalf("enqueue after shutdown must be rejected")
	}
	if got := svc.Stats().Dropped; got != stats.Dropped+1 {
		t.Fatalf("post-shutdown drop must be counted, dropped=%d", got)
	}
}

func TestSpikeDetectorPrunesStaleEntries(t *testing.T) {
	det := NewSpikeDetector()
	cfg := TrafficSpikeConfig{Enabled: true, ThresholdGB: 1, WindowMinutes: 60, CooldownMinutes: 60}
	t0 := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	for id := int64(1); id <= 50; id++ {
		det.RecordDelta(id, 2<<30, t0, cfg)
	}
	if got := det.trackedClients(); got != 50 {
		t.Fatalf("expected 50 tracked clients, got %d", got)
	}
	det.mu.Lock()
	alerts := len(det.lastAlert)
	det.mu.Unlock()
	if alerts != 50 {
		t.Fatalf("expected 50 cooldown entries, got %d", alerts)
	}
	det.RecordDelta(999, 1, t0.Add(2*time.Hour), cfg)
	if got := det.trackedClients(); got != 1 {
		t.Fatalf("stale clients must be pruned, tracked=%d", got)
	}
	det.mu.Lock()
	alerts = len(det.lastAlert)
	det.mu.Unlock()
	if alerts != 0 {
		t.Fatalf("stale cooldown entries must be pruned, alerts=%d", alerts)
	}
}

func TestSpikeDetectorClientAndSampleCaps(t *testing.T) {
	det := NewSpikeDetector()
	cfg := TrafficSpikeConfig{Enabled: true, ThresholdGB: 100000, WindowMinutes: 60, CooldownMinutes: 60}
	t0 := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	for id := int64(1); id <= MaxSpikeTrackedClients+100; id++ {
		det.RecordDelta(id, 1, t0, cfg)
	}
	if got := det.trackedClients(); got > MaxSpikeTrackedClients {
		t.Fatalf("tracked clients must be capped at %d, got %d", MaxSpikeTrackedClients, got)
	}
	det2 := NewSpikeDetector()
	var total int64
	for i := 0; i < MaxSpikeSamplesPerClient+500; i++ {
		_, total = det2.RecordDelta(7, 10, t0, cfg)
	}
	det2.mu.Lock()
	samples := len(det2.samples[7])
	det2.mu.Unlock()
	if samples > MaxSpikeSamplesPerClient {
		t.Fatalf("samples per client must be capped at %d, got %d", MaxSpikeSamplesPerClient, samples)
	}
	if want := int64((MaxSpikeSamplesPerClient + 500) * 10); total != want {
		t.Fatalf("coalescing must preserve window total, got %d want %d", total, want)
	}
}
