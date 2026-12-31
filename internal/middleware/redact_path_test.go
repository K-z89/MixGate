package middleware

import (
	"net/url"
	"strings"
	"testing"
)

func TestRedactPathBootstrapToken(t *testing.T) {
	u, _ := url.Parse("/api/bootstrap/node/SECRETTOKEN123?token=abc&x=1")
	got := RedactPath(u)
	if strings.Contains(got, "SECRETTOKEN123") || strings.Contains(got, "abc") {
		t.Fatalf("leaked: %s", got)
	}
	u2, _ := url.Parse("/api/clients")
	if RedactPath(u2) != "/api/clients" {
		t.Fatal("normal path changed")
	}
}
