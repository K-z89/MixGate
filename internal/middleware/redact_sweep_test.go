package middleware

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestRedactPathMasksSecretSegments(t *testing.T) {
	cases := []struct {
		raw    string
		secret string
	}{
		{"https://panel.example/sub/abc123secret", "abc123secret"},
		{"https://panel.example/api/bootstrap/node/node-secret", "node-secret"},
		{"https://panel.example/api/bootstrap/mixel/mixel-secret?x=1", "mixel-secret"},
		{"https://panel.example/private-panel/api/clients", "private-panel"},
		{"https://panel.example/api/clients?token=query-secret", "query-secret"},
	}
	for _, tc := range cases {
		u, err := url.Parse(tc.raw)
		if err != nil {
			t.Fatal(err)
		}
		got := RedactPath(u)
		if strings.Contains(got, tc.secret) {
			t.Fatalf("RedactPath(%q) leaked secret: %q", tc.raw, got)
		}
		if !strings.Contains(got, "[REDACTED]") {
			t.Fatalf("RedactPath(%q) = %q, want redaction", tc.raw, got)
		}
	}
}

func TestAuditMutationsPreservesFlushAndNilStore(t *testing.T) {
	handler := AuditMutations(nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			t.Fatal("wrapped writer does not implement http.Flusher")
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("ok"))
		flusher.Flush()
	}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/clients", nil))
	if rec.Code != http.StatusCreated || rec.Body.String() != "ok" || !rec.Flushed {
		t.Fatalf("unexpected response code=%d body=%q flushed=%v", rec.Code, rec.Body.String(), rec.Flushed)
	}
}
