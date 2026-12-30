package publicapi

import (
	"context"
	"math"
	"testing"
	"time"

	"mixgate/internal/events"
	"mixgate/internal/models"
)

func TestSweepPrincipalExpiryOverflow(t *testing.T) {
	expires := time.Now().UTC().Add(time.Hour)
	p := &principal{admin: &models.Admin{Role: models.RoleReseller, ExpiresAt: &expires}}
	if err := checkPrincipalClientExpiry(p, nil, true, math.MaxInt64, nil); err == nil {
		t.Fatal("expected huge on-hold duration to be rejected")
	}
	if err := checkPrincipalClientExpiry(p, nil, true, 60, nil); err != nil {
		t.Fatalf("valid on-hold duration rejected: %v", err)
	}
}

func TestSweepRateLimiterClockBackwardsAndPruning(t *testing.T) {
	limiter := newRateLimiter()
	now := time.Now().UTC()
	for i := int64(0); i < 10001; i++ {
		limiter.buckets[i] = &bucket{tokens: 1, last: now.Add(-time.Hour)}
		limiter.touched[i] = now.Add(-time.Hour)
	}
	if ok, _ := limiter.allow(999999, 60, now); !ok {
		t.Fatal("expected request to be allowed")
	}
	if len(limiter.buckets) > 2 || len(limiter.touched) > 1 {
		t.Fatalf("stale limiter entries were not pruned: buckets=%d touched=%d", len(limiter.buckets), len(limiter.touched))
	}
	limiter.buckets[42] = &bucket{tokens: 0, last: now}
	if ok, wait := limiter.allow(42, 60, now.Add(-time.Hour)); ok || wait <= 0 {
		t.Fatalf("clock rollback refill = %v wait=%v, want denied", ok, wait)
	}
}

func TestSweepWebhookCancellationAndNilStore(t *testing.T) {
	dispatcher := NewWebhookDispatcher(nil, 1)
	defer dispatcher.Stop()
	dispatcher.EnqueueEvent(events.Event{Type: "client.created"})
	dispatcher.SetRetryPolicy(100, time.Hour)
	if got := dispatcher.maxRetries.Load(); got != 10 {
		t.Fatalf("max retries = %d, want 10", got)
	}
	if got := time.Duration(dispatcher.baseDelayNs.Load()); got != time.Minute {
		t.Fatalf("base delay = %v, want 1m", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := dispatcher.deliverWithContext(ctx, webhookJob{
		hook:    models.Webhook{ID: 1, URL: "https://example.com/hook"},
		eventID: "event-1",
		event:   "webhook.test",
		body:    []byte(`{}`),
	})
	if err == nil {
		t.Fatal("expected cancelled delivery error")
	}
	if got := dispatcher.delivered.Load(); got != 0 {
		t.Fatalf("delivered = %d, want 0 after failure", got)
	}
}
