package api

import (
	"encoding/json"
	"strings"
	"testing"

	"mixgate/internal/models"
)

func TestSweepFederationKeyAndClientRedaction(t *testing.T) {
	if _, err := validateFederationKeyFields("key", []int64{1, 1, 2}); err != nil {
		t.Fatal(err)
	}
	for _, ids := range [][]int64{{0}, {-1}} {
		if _, err := validateFederationKeyFields("key", ids); err == nil {
			t.Fatalf("expected invalid allowed nodes %v", ids)
		}
	}
	client := &models.Client{ConfigJSON: `{"uuid":"secret"}`, SubToken: "sub-secret", OnlineIPs: []string{"203.0.113.1"}}
	redactFederationClient(client)
	if client.ConfigJSON != "" || client.SubToken != "" || len(client.OnlineIPs) != 0 {
		t.Fatalf("federation client was not redacted: %+v", client)
	}
}

func TestSweepInboundValidation(t *testing.T) {
	if err := validateInboundPayloadValues(inboundPayload{Tag: "bad tag"}); err == nil {
		t.Fatal("expected tag with whitespace to be rejected")
	}
	negative := int64(-1)
	if err := validateInboundPayloadValues(inboundPayload{Tag: "ok", TotalBytes: &negative}); err == nil {
		t.Fatal("expected negative total_bytes to be rejected")
	}
	if _, err := normalizeAndValidateInboundSettings("wireguard", json.RawMessage(`{"address_cidr":"10.0.0.0/0"}`)); err == nil {
		t.Fatal("expected unusable WireGuard CIDR to be rejected")
	}
	if _, err := normalizeAndValidateInboundSettings("wireguard", json.RawMessage(`{"address_cidr":"10.66.66.1/24","interface_name":"../../etc/passwd"}`)); err == nil {
		t.Fatal("expected invalid WireGuard interface name to be rejected")
	}
	priv, pub, _, err := generateWireGuardKeypair()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]string{"address_cidr": "10.66.66.1/24", "private_key": priv})
	out, err := normalizeAndValidateInboundSettings("wireguard", raw)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, pub) {
		t.Fatalf("derived public key missing from settings: %s", out)
	}
	raw, _ = json.Marshal(map[string]string{"address_cidr": "10.66.66.1/24", "private_key": priv, "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="})
	if _, err := normalizeAndValidateInboundSettings("wireguard", raw); err == nil {
		t.Fatal("expected mismatched WireGuard public key to be rejected")
	}
	if _, err := normalizeAndValidateInboundSettings("openvpn", json.RawMessage(`[]`)); err == nil {
		t.Fatal("expected non-object classic VPN settings to be rejected")
	}
}
