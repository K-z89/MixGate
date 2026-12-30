package xray

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRedactConfigJSONMasksCredentialIdentitiesContextually(t *testing.T) {
	raw := []byte(`{
		"id": 41,
		"inbounds": [{
			"id": 42,
			"tag": "vless-in",
			"settings": {
				"decryption": "mlkem768x25519plus.native.600s.secret-material",
				"clients": [{
					"id": "11111111-2222-3333-4444-555555555555",
					"uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
					"email": "victim@example.com",
					"user": "victim-user",
					"auth": "victim-auth",
					"flow": "xtls-rprx-vision"
				}],
				"users": [{"id": "user-id-secret", "email": "second@example.com"}],
				"accounts": [{"user": "socks-user", "pass": "socks-pass"}],
				"streamSettings": {
					"wsSettings": {"headers": {"Authorization": "Bearer header-secret"}},
					"kcpSettings": {"seed": "kcp-seed-secret"}
				}
			}
		}],
		"outbounds": [{
			"id": 43,
			"tag": "vless-out",
			"protocol": "vless",
			"settings": {
				"address": "upstream.example.com",
				"id": "99999999-8888-7777-6666-555555555555",
				"uuid": "upstream-uuid-secret",
				"user": "upstream-user",
				"email": "upstream@example.com",
				"headers": {"Proxy-Authorization": "Basic outbound-secret"}
			}
		}],
		"routing": {"rules": [{"id": 44, "outboundTag": "vless-out"}]}
	}`)

	redacted, err := RedactConfigJSON(raw)
	if err != nil {
		t.Fatalf("redact config: %v", err)
	}
	text := string(redacted)
	for _, secret := range []string{
		"11111111-2222-3333-4444-555555555555",
		"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		"victim@example.com",
		"victim-user",
		"victim-auth",
		"user-id-secret",
		"second@example.com",
		"socks-user",
		"socks-pass",
		"mlkem768x25519plus.native.600s.secret-material",
		"Bearer header-secret",
		"kcp-seed-secret",
		"99999999-8888-7777-6666-555555555555",
		"upstream-uuid-secret",
		"upstream-user",
		"upstream@example.com",
		"Basic outbound-secret",
	} {
		if strings.Contains(text, secret) {
			t.Fatalf("redacted config leaked %q: %s", secret, text)
		}
	}

	var decoded map[string]any
	if err := json.Unmarshal(redacted, &decoded); err != nil {
		t.Fatalf("decode redacted config: %v", err)
	}
	if decoded["id"] != float64(41) {
		t.Fatalf("non-sensitive root id was changed: %#v", decoded["id"])
	}
	inbounds := decoded["inbounds"].([]any)
	inbound := inbounds[0].(map[string]any)
	if inbound["id"] != float64(42) || inbound["tag"] != "vless-in" {
		t.Fatalf("non-sensitive inbound identity was changed: %#v", inbound)
	}
	outbounds := decoded["outbounds"].([]any)
	outbound := outbounds[0].(map[string]any)
	if outbound["id"] != float64(43) || outbound["tag"] != "vless-out" {
		t.Fatalf("non-sensitive outbound identity was changed: %#v", outbound)
	}
	settings := outbound["settings"].(map[string]any)
	if settings["address"] != "upstream.example.com" {
		t.Fatalf("non-sensitive outbound address was changed: %#v", settings)
	}
}

func TestRedactConfigJSONPreservesNoneDecryption(t *testing.T) {
	redacted, err := RedactConfigJSON([]byte(`{"settings":{"decryption":"none"}}`))
	if err != nil {
		t.Fatalf("redact config: %v", err)
	}
	if !strings.Contains(string(redacted), `"decryption": "none"`) {
		t.Fatalf("none decryption should remain visible: %s", redacted)
	}
}
