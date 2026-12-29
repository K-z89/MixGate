package middleware

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCORSOriginAllowlist(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	handler := CORS([]string{"https://app.example.com"}, nil, next)

	req := httptest.NewRequest(http.MethodGet, "https://panel.example.com/api/me", nil)
	req.Header.Set("Origin", "https://evil.example.com")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("disallowed origin must not be reflected, got %q", got)
	}

	preflight := httptest.NewRequest(http.MethodOptions, "https://panel.example.com/api/me", nil)
	preflight.Header.Set("Origin", "https://evil.example.com")
	preflight.Header.Set("Access-Control-Request-Method", "POST")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, preflight)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("disallowed preflight must be 403, got %d", rec.Code)
	}

	allowed := httptest.NewRequest(http.MethodOptions, "https://panel.example.com/api/me", nil)
	allowed.Header.Set("Origin", "https://app.example.com")
	allowed.Header.Set("Access-Control-Request-Method", "POST")
	allowed.Header.Set("Access-Control-Request-Headers", "Authorization, Content-Type, X-Evil")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, allowed)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("allowed preflight must be 204, got %d", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://app.example.com" {
		t.Fatalf("allowed origin mismatch: %q", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Headers"); strings.Contains(got, "X-Evil") {
		t.Fatalf("non-allowlisted request header reflected: %q", got)
	}

	wildcard := CORS([]string{"*"}, nil, next)
	req = httptest.NewRequest(http.MethodGet, "https://panel.example.com/api/me", nil)
	req.Header.Set("Origin", "https://evil.example.com")
	rec = httptest.NewRecorder()
	wildcard.ServeHTTP(rec, req)
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("wildcard allowlist entry must be ignored, got %q", got)
	}
}

func TestSecurityHeadersAndFingerprintStripping(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx")
		w.Header().Set("X-Powered-By", "MixGate")
		w.WriteHeader(http.StatusOK)
	})
	handler := RequestID(Recover(SecurityHeaders(next)))
	req := httptest.NewRequest(http.MethodGet, "https://panel.example.com/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	for header, want := range map[string]string{
		"X-Frame-Options":        "DENY",
		"X-Content-Type-Options": "nosniff",
		"Referrer-Policy":        "no-referrer",
	} {
		if got := rec.Header().Get(header); got != want {
			t.Fatalf("%s = %q, want %q", header, got, want)
		}
	}
	if !strings.Contains(rec.Header().Get("Strict-Transport-Security"), "max-age=") {
		t.Fatalf("missing HSTS header")
	}
	if rec.Header().Get("Server") != "" || rec.Header().Get("X-Powered-By") != "" {
		t.Fatalf("fingerprint headers must be stripped")
	}
	if rec.Header().Get(RequestIDHeader) == "" {
		t.Fatalf("missing request id header")
	}
}

func TestRecoverReturnsSanitizedJSON(t *testing.T) {
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("boom secret=/etc/mixgate/master.key")
	})
	handler := RequestID(Recover(next))
	req := httptest.NewRequest(http.MethodGet, "https://panel.example.com/api/me", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("panic must return 500, got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "master.key") || strings.Contains(rec.Body.String(), "boom") {
		t.Fatalf("panic detail leaked to client: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "internal server error") {
		t.Fatalf("expected sanitized error body: %s", rec.Body.String())
	}
	if !strings.Contains(buf.String(), "panic recovered") {
		t.Fatalf("panic must be logged internally")
	}
}

func TestAccessLogRedactsSensitiveHeadersAndQuery(t *testing.T) {
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	handler := RequestID(AccessLog(next))
	req := httptest.NewRequest(http.MethodGet, "https://panel.example.com/api/me?token=supersecret&ok=1", nil)
	req.Header.Set("Authorization", "Bearer supersecrettoken")
	req.Header.Set("Cookie", "session=supersecretcookie")
	req.Header.Set("X-API-Key", "supersecretapikey")
	req.Header.Set("X-Webhook-Signature", "sha256=supersecretsig")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	logged := buf.String()
	for _, secret := range []string{"supersecret", "supersecrettoken", "supersecretcookie", "supersecretapikey", "supersecretsig"} {
		if strings.Contains(logged, secret) {
			t.Fatalf("secret %q leaked into access log: %s", secret, logged)
		}
	}
	if !strings.Contains(logged, "[REDACTED]") {
		t.Fatalf("expected redaction markers in log: %s", logged)
	}
}
