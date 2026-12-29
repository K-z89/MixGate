package publicapi

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mixgate/internal/crypto"
	"mixgate/internal/database"
	"mixgate/internal/events"
	"mixgate/internal/models"
)

func TestWebhookPersistentReplayAcrossStoreReopen(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "mixgate.db")
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand key: %v", err)
	}
	enc, err := crypto.NewEncryptor(key)
	if err != nil {
		t.Fatalf("encryptor: %v", err)
	}
	secret := "phase2-secret"
	body := []byte(`{"event":"client.created"}`)
	now := time.Now().UTC()
	eventID := "evt-persistent-1"
	sig := SignPayloadV2(secret, now.Unix(), eventID, body)

	store, err := database.Open(dbPath, enc)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	replay := &PersistentReplayStore{Store: store, TTL: 10 * time.Minute}
	if err := VerifyWebhookSignatureWithStore(context.Background(), secret, now.Unix(), eventID, sig, body, replay, now); err != nil {
		t.Fatalf("first verify: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}

	store2, err := database.Open(dbPath, enc)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer store2.Close()
	replay2 := &PersistentReplayStore{Store: store2, TTL: 10 * time.Minute}
	err = VerifyWebhookSignatureWithStore(context.Background(), secret, now.Unix(), eventID, sig, body, replay2, now.Add(30*time.Second))
	if !errors.Is(err, ErrWebhookReplay) {
		t.Fatalf("expected replay rejection after reopen, got %v", err)
	}
}

func TestWebhookSignatureDecodingAndCanonicalV2(t *testing.T) {
	secret := "phase2-secret"
	body := []byte(`{"event":"x"}`)
	now := time.Unix(1735689600, 0).UTC()
	eventID := "evt-canonical"

	sig := SignPayloadV2(secret, now.Unix(), "  "+eventID+"  ", body)
	if err := VerifyWebhookSignature(secret, now.Unix(), eventID, sig, body, nil, now); err != nil {
		t.Fatalf("trimmed event id parity failed: %v", err)
	}

	v1Mac := hmac.New(sha256.New, []byte(secret))
	_, _ = v1Mac.Write(body)
	v1Sig := "sha256=" + hex.EncodeToString(v1Mac.Sum(nil))
	if err := VerifyWebhookSignature(secret, now.Unix(), eventID, v1Sig, body, nil, now); !errors.Is(err, ErrWebhookSignature) {
		t.Fatalf("V1 body-only signature must be rejected, got %v", err)
	}
	legacyMac := hmac.New(sha256.New, []byte(secret))
	_, _ = legacyMac.Write([]byte(fmt.Sprintf("%d.%s.%s", now.Unix(), eventID, string(body))))
	legacySig := "sha256=" + hex.EncodeToString(legacyMac.Sum(nil))
	if err := VerifyWebhookSignature(secret, now.Unix(), eventID, legacySig, body, nil, now); !errors.Is(err, ErrWebhookSignature) {
		t.Fatalf("legacy dotted signature must be rejected, got %v", err)
	}

	collisionA := SignPayloadV2(secret, now.Unix(), "a.b", []byte("c"))
	collisionB := SignPayloadV2(secret, now.Unix(), "a", []byte("b.c"))
	if collisionA == collisionB {
		t.Fatalf("length-prefixed canonical form must prevent field-boundary collisions")
	}

	for _, bad := range []string{
		"sha256=zzzz",
		"sha256=deadbeef",
		"sha256=" + strings.Repeat("ab", 31),
		"sha256=" + strings.Repeat("ab", 33),
		"sha256=" + strings.Repeat("ab", 32),
		"",
	} {
		if err := VerifyWebhookSignature(secret, now.Unix(), eventID, bad, body, nil, now); !errors.Is(err, ErrWebhookSignature) && !errors.Is(err, ErrWebhookInvalidInput) {
			t.Fatalf("expected signature rejection for %q, got %v", bad, err)
		}
	}
}

func TestWebhookQueueBackpressureCap(t *testing.T) {
	dir := t.TempDir()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand key: %v", err)
	}
	enc, err := crypto.NewEncryptor(key)
	if err != nil {
		t.Fatalf("encryptor: %v", err)
	}
	store, err := database.Open(filepath.Join(dir, "mixgate.db"), enc)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	ctx := context.Background()
	hookID, err := store.CreateWebhook(ctx, &models.Webhook{
		Name:    "burst",
		URL:     "https://example.com/hook",
		Secret:  "phase2-secret",
		Events:  []string{"client.created"},
		Enabled: true,
	})
	if err != nil {
		t.Fatalf("create webhook: %v", err)
	}
	_ = hookID
	d := &WebhookDispatcher{
		store:  store,
		queue:  make(chan webhookJob, 2),
		stopCh: make(chan struct{}),
	}
	for i := 0; i < 10; i++ {
		d.EnqueueEvent(events.Event{Type: "client.created", Title: "t", Message: "m", At: time.Now().UTC()})
	}
	stats := d.QueueStats()
	if stats.Depth != 2 || stats.Capacity != 2 {
		t.Fatalf("queue must stay bounded at capacity, got %+v", stats)
	}
	if stats.Enqueued != 2 || stats.Dropped != 8 {
		t.Fatalf("expected 2 enqueued and 8 dropped, got %+v", stats)
	}
}
