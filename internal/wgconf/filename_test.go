package wgconf

import (
	"regexp"
	"strings"
	"testing"
)

func TestFilenameSharedVectors(t *testing.T) {
	cases := []struct {
		name       string
		fallbackID string
		want       string
	}{
		{"علی رضا", "42", "wg-42.conf"},
		{"🚀🔥", "", "mixgate-wg.conf"},
		{"Very Long WireGuard Client Name 2026", "", "Very-Long-WireG.conf"},
		{"a/b.c\\d:e", "", "a-b-c-d-e.conf"},
		{"client.conf.txt", "", "client.conf"},
		{"client.txt.conf", "", "client.conf"},
		{"client.conf.text", "", "client.conf"},
		{"---___Ali___---", "", "Ali.conf"},
		{"علی-Ali-رضا-123", "", "Ali-123.conf"},
		{"__wg__home__", "", "wg_home.conf"},
		{"a -_ b", "", "a-b.conf"},
		{"12345678901234567890", "", "123456789012345.conf"},
		{"abcdefghijklmnop", "", "abcdefghijklmno.conf"},
		{"abcdefghijklmn-xyz", "", "abcdefghijklmn.conf"},
		{"", "order/987654321098", "wg-order-987654.conf"},
		{"...", "🚀", "mixgate-wg.conf"},
		{"mixgate-wg.conf", "", "mixgate-wg.conf"},
	}
	pattern := regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,14}\.conf$`)
	for _, tc := range cases {
		got := Filename(tc.name, tc.fallbackID)
		if got != tc.want {
			t.Fatalf("Filename(%q, %q) = %q, want %q", tc.name, tc.fallbackID, got, tc.want)
		}
		if !pattern.MatchString(got) {
			t.Fatalf("Filename(%q, %q) = %q does not match WireGuard filename pattern", tc.name, tc.fallbackID, got)
		}
		if strings.HasSuffix(got, ".conf.txt") || strings.HasSuffix(got, ".conf.text") {
			t.Fatalf("Filename(%q, %q) = %q has a forbidden double suffix", tc.name, tc.fallbackID, got)
		}
	}
}
