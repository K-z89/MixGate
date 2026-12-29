package subserver

import (
	"strings"
	"testing"
)

func TestSanitizeRenderedCustomTemplateStripsXSSPayloads(t *testing.T) {
	raw := `<!doctype html><html><head><base href="https://evil.example/"><meta http-equiv="refresh" content="0;url=https://evil.example"></head><body>` +
		`<img src="x" onerror="alert(1)">` +
		`<a href="javascript:alert(1)" onclick="alert(2)">click</a>` +
		`<a href="JaVaScRiPt:alert(3)">click2</a>` +
		`<iframe src="https://evil.example"></iframe>` +
		`<object data="https://evil.example/x.swf"></object>` +
		`<embed src="https://evil.example/x.swf">` +
		`<form action="https://evil.example/steal"><button formaction="javascript:alert(4)">go</button></form>` +
		`<div style="width: expression(alert(5))">styled</div>` +
		`<script>alert("author")</script><script src="https://evil.example/x.js"></script>` +
		`<style>body{color:red}</style>` +
		`</body></html>`
	out, err := SanitizeRenderedCustomTemplate(raw, "testnonce123")
	if err != nil {
		t.Fatalf("sanitize failed: %v", err)
	}
	lower := strings.ToLower(out)
	for _, forbidden := range []string{"onerror", "onclick", "javascript:", "<script", "alert(\"author\")", "<iframe", "<object", "<embed", "<base", "http-equiv=\"refresh\"", "<form", "formaction", "expression("} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("sanitized output still contains %q:\n%s", forbidden, out)
		}
	}
	if !strings.Contains(out, `<style nonce="testnonce123">`) {
		t.Fatalf("expected author style to carry CSP nonce:\n%s", out)
	}
	if !strings.Contains(out, "go") {
		t.Fatalf("expected form children to be preserved:\n%s", out)
	}
}

func TestCustomTemplateCSPForbidsScripts(t *testing.T) {
	csp := CustomTemplateCSP("abc123")
	for _, want := range []string{"default-src 'self'", "script-src 'none'", "style-src 'self' 'nonce-abc123'", "object-src 'none'", "frame-ancestors 'none'", "base-uri 'none'", "form-action 'none'"} {
		if !strings.Contains(csp, want) {
			t.Fatalf("CSP missing %q: %s", want, csp)
		}
	}
	if strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "script-src 'nonce-") {
		t.Fatalf("CSP must not allow any scripts: %s", csp)
	}
	preview := PreviewCustomTemplateCSP("abc123")
	if !strings.Contains(preview, "script-src 'none'") || strings.Contains(preview, "allow-scripts") || strings.Contains(preview, "allow-same-origin") {
		t.Fatalf("custom preview CSP must forbid scripts and sandbox fully: %s", preview)
	}
	builtinPreview := PreviewTemplateCSP("abc123")
	if !strings.Contains(builtinPreview, "sandbox allow-scripts") || strings.Contains(builtinPreview, "allow-same-origin") {
		t.Fatalf("built-in preview CSP must sandbox without same-origin: %s", builtinPreview)
	}
}

func TestValidateCustomTemplateRejectsRecursiveDefines(t *testing.T) {
	raw := `{{define "x"}}<div>{{template "x" .}}</div>{{end}}<html><body>{{template "x" .}}</body></html>`
	if _, err := ValidateCustomTemplate(raw); err == nil {
		t.Fatalf("expected recursive template define rejection")
	}
	legit := `{{define "card"}}<div>{{.Username}}</div>{{end}}<html><body>{{template "card" .}}</body></html>`
	if _, err := ValidateCustomTemplate(legit); err != nil {
		t.Fatalf("non-recursive define must stay valid: %v", err)
	}
}
