package api

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestSweepOutboundValidation(t *testing.T) {
	if err := validateOutboundTag("bad tag"); err == nil {
		t.Fatal("expected tag with whitespace to be rejected")
	}
	validKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	raw, _ := json.Marshal(map[string]any{
		"secretKey":      validKey,
		"publicKey":      validKey,
		"endpoint":       "vpn.example.com:51820",
		"localAddresses": []string{"10.0.0.2/32"},
		"mtu":            1280,
	})
	if _, err := validateAndNormalizeOutboundSettings("wireguard", raw); err != nil {
		t.Fatal(err)
	}
	raw, _ = json.Marshal(map[string]any{
		"secretKey":      "not-a-key",
		"publicKey":      validKey,
		"endpoint":       "vpn.example.com:51820",
		"localAddresses": []string{"10.0.0.2/32"},
	})
	if _, err := validateAndNormalizeOutboundSettings("wireguard", raw); err == nil {
		t.Fatal("expected invalid WireGuard secret key to be rejected")
	}
	raw, _ = json.Marshal(map[string]any{
		"address":   "bad host@example.com",
		"port":      443,
		"uuid":      "not-a-uuid",
		"transport": "raw",
		"security":  "none",
	})
	if _, err := validateAndNormalizeOutboundSettings("vless", raw); err == nil {
		t.Fatal("expected invalid VLESS address/UUID to be rejected")
	}
	if _, err := ParseOutboundURI("vless://not-a-uuid@example.com:443?type=raw&security=none#tag"); err == nil {
		t.Fatal("expected parsed VLESS URI to be validated")
	}
	conf := "[Interface]\nPrivateKey = " + validKey + "\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = " + validKey + "\nEndpoint = vpn.example.com:51820\n\n[Peer]\nPublicKey = " + validKey + "\nEndpoint = other.example.com:51820\n"
	if _, err := ParseOutboundURI(conf); err == nil || !strings.Contains(err.Error(), "multiple [Peer]") {
		t.Fatalf("expected multiple peer rejection, got %v", err)
	}
}
