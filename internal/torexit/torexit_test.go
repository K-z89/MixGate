package torexit

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestCodesAreFullISO3166Alpha2Set(t *testing.T) {
	codes := Codes()
	if len(codes) != 249 {
		t.Fatalf("country count = %d, want 249", len(codes))
	}
	seen := make(map[string]bool, len(codes))
	for _, code := range codes {
		if len(code) != 2 || seen[code] {
			t.Fatalf("invalid or duplicate code %q", code)
		}
		seen[code] = true
		if !Valid(code) || !Valid(strings.ToLower(code)) {
			t.Fatalf("code %q must validate case-insensitively", code)
		}
	}
	for _, code := range []string{"NL", "DE", "US", "IR", "JP", "BR", "ZA", "AQ", "VA"} {
		if !seen[code] {
			t.Fatalf("code %q missing", code)
		}
	}
}

func TestNormalizeRejectsInjectionAndUnknownCodes(t *testing.T) {
	for _, raw := range []string{"", "  "} {
		code, ok := Normalize(raw)
		if !ok || code != "" {
			t.Fatalf("Normalize(%q) = %q, %v, want empty any-country", raw, code, ok)
		}
	}
	if code, ok := Normalize(" nl "); !ok || code != "NL" {
		t.Fatalf("Normalize(nl) = %q, %v", code, ok)
	}
	for _, raw := range []string{"XX", "UK", "EU", "NLD", "N1", "{nl}", "nl,de", "nl\nStrictNodes 0", "nl StrictNodes 0", "../nl", "n l"} {
		if code, ok := Normalize(raw); ok {
			t.Fatalf("Normalize(%q) = %q, must be rejected", raw, code)
		}
	}
}

func TestFrontendCountryListMatchesAllowlist(t *testing.T) {
	raw, err := os.ReadFile("../../web/src/components/outbounds/torCountries.ts")
	if err != nil {
		t.Fatal(err)
	}
	matches := regexp.MustCompile(`code: '([A-Z]{2})'`).FindAllStringSubmatch(string(raw), -1)
	if len(matches) != len(Codes()) {
		t.Fatalf("frontend country count = %d, backend = %d", len(matches), len(Codes()))
	}
	frontend := make(map[string]bool, len(matches))
	for _, match := range matches {
		if frontend[match[1]] {
			t.Fatalf("duplicate frontend code %q", match[1])
		}
		frontend[match[1]] = true
	}
	for _, code := range Codes() {
		if !frontend[code] {
			t.Fatalf("frontend list missing %q", code)
		}
	}
	if !strings.Contains(string(raw), "en: 'Netherlands', fa: 'هلند'") {
		t.Fatal("frontend list must carry EN and FA names")
	}
}
