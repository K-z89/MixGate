package agenthub

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"time"
)

func NewHeartbeatID() string {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err == nil {
		return hex.EncodeToString(raw)
	}
	return fmt.Sprintf("%d", time.Now().UTC().UnixNano())
}

type HeartbeatTracker struct {
	mu           sync.Mutex
	pending      *Envelope
	pendingID    string
	pendingSince time.Time
	lastSentAt   time.Time
	resends      int
	ackSupported bool
}

func (t *HeartbeatTracker) Next(build func() Envelope) Envelope {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	if t.pending != nil && t.ackSupported {
		if t.resends < 3 && now.Sub(t.lastSentAt) >= 2*time.Second {
			t.resends++
			t.lastSentAt = now
			return *t.pending
		}
		if t.resends < 3 {
			return *t.pending
		}
	}
	env := build()
	var hb HeartbeatPayload
	if err := json.Unmarshal(env.Payload, &hb); err == nil && hb.HeartbeatID != "" {
		cp := env
		t.pending = &cp
		t.pendingID = hb.HeartbeatID
		t.pendingSince = now
		t.lastSentAt = now
		t.resends = 0
	} else {
		t.pending = nil
		t.pendingID = ""
	}
	return env
}

func (t *HeartbeatTracker) Ack(heartbeatID string) {
	if heartbeatID == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ackSupported = true
	if t.pendingID == heartbeatID {
		t.pending = nil
		t.pendingID = ""
		t.resends = 0
	}
}

func (t *HeartbeatTracker) AckSupported() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.ackSupported
}
