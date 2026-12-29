package netsec

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSSRFRedirectToLoopbackAndMetadataBlocked(t *testing.T) {
	check := NewSafeCheckRedirect(Options{})
	viaReq := httptest.NewRequest(http.MethodPost, "https://hooks.example.com/in", nil)
	for _, target := range []string{
		"https://127.0.0.1/admin",
		"https://169.254.169.254/latest/meta-data/",
		"https://[::1]/admin",
		"https://10.0.0.5/admin",
		"http://hooks.example.com/downgrade",
	} {
		nextReq := httptest.NewRequest(http.MethodPost, target, nil)
		if err := check(nextReq, []*http.Request{viaReq}); err == nil {
			t.Fatalf("redirect to %s must be blocked", target)
		}
	}
}

func TestSSRFDialerBlocksResolvedPrivateIPs(t *testing.T) {
	dialer := NewSafeDialer(Options{Timeout: time.Second})
	for _, addr := range []string{"127.0.0.1:443", "169.254.169.254:80", "[::1]:443", "192.168.1.1:443"} {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		conn, err := dialer.DialContext(ctx, "tcp", addr)
		cancel()
		if conn != nil {
			_ = conn.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "SSRF") {
			t.Fatalf("dial to %s must be blocked by SSRF policy, got %v", addr, err)
		}
	}
}

func TestSSRFRedirectStripsSignatureHeadersCrossHost(t *testing.T) {
	opts := Options{}
	check := NewSafeCheckRedirect(opts)
	viaReq := httptest.NewRequest(http.MethodPost, "https://hooks.example.com/in", nil)
	nextReq := httptest.NewRequest(http.MethodPost, "https://other.example.com/in", nil)
	nextReq.Header.Set("Authorization", "Bearer secret")
	nextReq.Header.Set("X-MixGate-Signature-256", "sha256=secret")
	nextReq.Header.Set("X-Webhook-Signature", "sha256=secret")
	if err := check(nextReq, []*http.Request{viaReq}); err != nil {
		t.Fatalf("cross-host https redirect should be allowed with stripping: %v", err)
	}
	if nextReq.Header.Get("Authorization") != "" || nextReq.Header.Get("X-MixGate-Signature-256") != "" || nextReq.Header.Get("X-Webhook-Signature") != "" {
		t.Fatalf("sensitive headers must be stripped on cross-host redirect")
	}
}
