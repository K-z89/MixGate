package subserver

import (
	"strings"
	"testing"
)

func TestSweepCustomTemplateRangeComplexity(t *testing.T) {
	raw := "{{range .Configs}}{{range .Configs}}{{range .Configs}}{{range .Configs}}x{{end}}{{end}}{{end}}{{end}}"
	if _, err := ValidateCustomTemplate(raw); err == nil || !strings.Contains(err.Error(), "range nesting") {
		t.Fatalf("expected range complexity rejection, got %v", err)
	}
}

func TestSweepSupportHeaderAndDangerousURLs(t *testing.T) {
	if safeSupportHeader("https://example.com\r\nX-Test: 1") != "" {
		t.Fatal("CRLF support URL should be rejected")
	}
	if safeSupportHeader("https://example.com/support") == "" {
		t.Fatal("valid support URL rejected")
	}
	for _, raw := range []string{"file:///etc/passwd", "blob:https://example.com/id", "data:image/svg+xml,<svg/>"} {
		if !dangerousTemplateURL(raw) {
			t.Fatalf("dangerous URL not rejected: %s", raw)
		}
	}
}
