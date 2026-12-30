package vpnproviders

import (
	"encoding/base64"
	"testing"
)

func TestSweepCatalogSanitization(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	servers := sanitizeCatalogServers([]CatalogServer{
		{Provider: "nordvpn", Hostname: "de1.example.com", PublicKey: key, CountryCode: "de", Load: 150},
		{Provider: "nordvpn", Hostname: "de1.example.com", PublicKey: key, CountryCode: "DE", Load: 10},
		{Provider: "nordvpn", Hostname: "bad host@example.com", PublicKey: key},
		{Provider: "nordvpn", Hostname: "fr1.example.com", PublicKey: "invalid"},
	})
	if len(servers) != 1 {
		t.Fatalf("expected one sanitized server, got %d", len(servers))
	}
	if servers[0].CountryCode != "DE" || servers[0].Load != 100 {
		t.Fatalf("server not normalized: %+v", servers[0])
	}
}
