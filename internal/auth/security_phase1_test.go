package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"mixgate/internal/models"
)

func TestRateLimiterProgressiveLockoutAndSlidingWindow(t *testing.T) {
	rl := NewRateLimiter(5, 5*time.Minute, 5*time.Minute)
	current := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	rl.SetClock(func() time.Time { return current })
	key := "user:admin"

	for i := 0; i < 4; i++ {
		if banned, _ := rl.RecordFailure(key); banned {
			t.Fatalf("banned early on failure %d", i+1)
		}
		current = current.Add(time.Minute)
	}
	current = current.Add(2 * time.Minute)
	if banned, _ := rl.RecordFailure(key); banned {
		t.Fatalf("sliding window must expire failures older than 5 minutes")
	}
	for i := 0; i < 3; i++ {
		rl.RecordFailure(key)
	}
	banned, firstBan := rl.RecordFailure(key)
	if !banned || firstBan != 5*time.Minute {
		t.Fatalf("first ban = %v, %v; want 5m", banned, firstBan)
	}
	current = current.Add(6 * time.Minute)
	if blocked, _ := rl.IsBlocked(key); blocked {
		t.Fatalf("first ban must expire")
	}
	for i := 0; i < 4; i++ {
		rl.RecordFailure(key)
	}
	banned, secondBan := rl.RecordFailure(key)
	if !banned || secondBan != 10*time.Minute {
		t.Fatalf("second progressive ban = %v, %v; want 10m", banned, secondBan)
	}
}

func TestClientIPTrustedProxyHandling(t *testing.T) {
	direct := httptest.NewRequest(http.MethodGet, "/", nil)
	direct.RemoteAddr = "203.0.113.10:12345"
	direct.Header.Set("X-Real-IP", "198.51.100.1")
	direct.Header.Set("X-Forwarded-For", "198.51.100.2")
	if got := ClientIP(direct); got != "203.0.113.10" {
		t.Fatalf("untrusted forwarded headers must be ignored, got %q", got)
	}

	proxied := httptest.NewRequest(http.MethodGet, "/", nil)
	proxied.RemoteAddr = "127.0.0.1:12345"
	proxied.Header.Set("X-Real-IP", "198.51.100.1")
	proxied.Header.Set("X-Forwarded-For", "192.0.2.1, 198.51.100.1")
	if got := ClientIP(proxied); got != "198.51.100.1" {
		t.Fatalf("loopback proxy X-Real-IP must be trusted, got %q", got)
	}

	spoofedChain := httptest.NewRequest(http.MethodGet, "/", nil)
	spoofedChain.RemoteAddr = "127.0.0.1:12345"
	spoofedChain.Header.Set("X-Forwarded-For", "192.0.2.1, 198.51.100.9")
	if got := ClientIP(spoofedChain); got != "198.51.100.9" {
		t.Fatalf("last X-Forwarded-For entry from trusted proxy must win, got %q", got)
	}
}

func TestIssueTokenRandomJTI(t *testing.T) {
	manager, err := NewManager("0123456789abcdef0123456789abcdef0123456789abcdef", time.Hour, false)
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}
	admin := &models.Admin{ID: 7, Username: "admin", Role: models.RoleSuperAdmin, CustomPath: "/mg", TokenVersion: 1}
	first, err := manager.IssueToken(admin)
	if err != nil {
		t.Fatalf("issue first token: %v", err)
	}
	second, err := manager.IssueToken(admin)
	if err != nil {
		t.Fatalf("issue second token: %v", err)
	}
	firstClaims, err := manager.VerifyToken(first)
	if err != nil {
		t.Fatalf("verify first token: %v", err)
	}
	secondClaims, err := manager.VerifyToken(second)
	if err != nil {
		t.Fatalf("verify second token: %v", err)
	}
	if firstClaims.ID == "" || firstClaims.ID == secondClaims.ID {
		t.Fatalf("each token must carry a unique random jti: %q vs %q", firstClaims.ID, secondClaims.ID)
	}
}
