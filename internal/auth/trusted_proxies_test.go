package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func trustedProxyRequest(remoteAddr string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	req.RemoteAddr = remoteAddr
	req.Header.Set("X-Real-IP", "198.51.100.23")
	req.Header.Set("X-Forwarded-For", "192.0.2.1, 198.51.100.23")
	req.Header.Set("X-Forwarded-Proto", "https")
	return req
}

func TestTrustedProxiesDefaultLoopbackOnly(t *testing.T) {
	t.Setenv("TRUSTED_PROXIES", "")
	t.Setenv("MIXGATE_TRUSTED_PROXIES", "")
	if got := ClientIP(trustedProxyRequest("127.0.0.1:12345")); got != "198.51.100.23" {
		t.Fatalf("loopback proxy must be trusted by default, got %q", got)
	}
	if got := ClientIP(trustedProxyRequest("[::1]:12345")); got != "198.51.100.23" {
		t.Fatalf("IPv6 loopback proxy must be trusted by default, got %q", got)
	}
	if got := ClientIP(trustedProxyRequest("10.0.0.5:12345")); got != "10.0.0.5" {
		t.Fatalf("non-loopback proxy must be ignored by default, got %q", got)
	}
	if IsTrustedProxyRequest(trustedProxyRequest("10.0.0.5:12345")) {
		t.Fatalf("non-loopback proxy must not be trusted by default")
	}
}

func TestTrustedProxiesConfiguredCIDRAndIP(t *testing.T) {
	t.Setenv("TRUSTED_PROXIES", "10.0.0.0/8, 172.16.0.9, 2001:db8::/32")
	t.Setenv("MIXGATE_TRUSTED_PROXIES", "")
	if got := ClientIP(trustedProxyRequest("10.1.2.3:12345")); got != "198.51.100.23" {
		t.Fatalf("configured CIDR proxy must be trusted, got %q", got)
	}
	if got := ClientIP(trustedProxyRequest("172.16.0.9:12345")); got != "198.51.100.23" {
		t.Fatalf("configured IP proxy must be trusted, got %q", got)
	}
	if got := ClientIP(trustedProxyRequest("[2001:db8::5]:12345")); got != "198.51.100.23" {
		t.Fatalf("configured IPv6 CIDR proxy must be trusted, got %q", got)
	}
	if got := ClientIP(trustedProxyRequest("172.16.0.10:12345")); got != "172.16.0.10" {
		t.Fatalf("unconfigured proxy must stay untrusted, got %q", got)
	}
	if got := ClientIP(trustedProxyRequest("[::ffff:10.1.2.3]:12345")); got != "198.51.100.23" {
		t.Fatalf("IPv4-in-IPv6 trusted proxy must match IPv4 CIDR, got %q", got)
	}
	if !IsTrustedProxyRequest(trustedProxyRequest("10.9.9.9:12345")) {
		t.Fatalf("configured proxy request must be trusted for forwarded proto")
	}
}

func TestTrustedProxiesInvalidConfigFailsClosed(t *testing.T) {
	for _, raw := range []string{"not-an-ip", "10.0.0.0/33", "10.0.0.0/8,,172.16.0.1", "999.1.1.1", "0.0.0.0/0", "::/0"} {
		if _, err := ParseTrustedProxies(raw); err == nil {
			t.Fatalf("ParseTrustedProxies(%q) must fail", raw)
		}
		t.Setenv("TRUSTED_PROXIES", raw)
		t.Setenv("MIXGATE_TRUSTED_PROXIES", "")
		if got := ClientIP(trustedProxyRequest("10.1.2.3:12345")); got != "10.1.2.3" {
			t.Fatalf("invalid TRUSTED_PROXIES %q must not widen trust, got %q", raw, got)
		}
		if got := ClientIP(trustedProxyRequest("127.0.0.1:12345")); got != "198.51.100.23" {
			t.Fatalf("invalid TRUSTED_PROXIES %q must keep loopback trust, got %q", raw, got)
		}
	}
}
