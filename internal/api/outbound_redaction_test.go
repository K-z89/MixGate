package api

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRedactOutboundSettingsJSON(t *testing.T) {
	raw := `{"secretKey":"aaa","publicKey":"bbb","presharedKey":"ccc","endpoint":"vpn.example.com:51820","mtu":1280,"licenseKey":"lic","nested":{"password":"pw","uuid":"u1","accessToken":"tok","accountNumber":"123","privateKey":"pk","secret":"s","keep":"yes"},"list":[{"secretKey":"ddd"}]}`
	redacted := RedactOutboundSettingsJSON(raw)
	for _, leaked := range []string{"aaa", "ccc", "lic", "pw", "u1", "tok", "123", "pk", "ddd"} {
		if strings.Contains(redacted, `"`+leaked+`"`) {
			t.Fatalf("redacted settings leaked %q: %s", leaked, redacted)
		}
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(redacted), &decoded); err != nil {
		t.Fatalf("decode redacted: %v", err)
	}
	if decoded["publicKey"] != "bbb" || decoded["endpoint"] != "vpn.example.com:51820" {
		t.Fatalf("non-secret fields changed: %s", redacted)
	}
	if decoded["secretKey"] != "" || decoded["presharedKey"] != "" {
		t.Fatalf("secret fields not blanked: %s", redacted)
	}
	if got := RedactOutboundSettingsJSON("not json"); got != "{}" {
		t.Fatalf("invalid JSON should redact to {}, got %q", got)
	}
	if got := RedactOutboundSettingsJSON(""); got != "" {
		t.Fatalf("empty settings should stay empty, got %q", got)
	}
}

func TestMergeRedactedOutboundSettings(t *testing.T) {
	existing := `{"secretKey":"aaa","presharedKey":"ccc","endpoint":"old.example.com:51820","mtu":1280,"nested":{"password":"pw","keep":"old"}}`
	incoming := `{"secretKey":"","presharedKey":"new-psk","endpoint":"new.example.com:51820","mtu":1420,"nested":{"password":"","keep":"new"}}`
	merged := MergeRedactedOutboundSettings(existing, incoming)
	var decoded map[string]any
	if err := json.Unmarshal([]byte(merged), &decoded); err != nil {
		t.Fatalf("decode merged: %v", err)
	}
	if decoded["secretKey"] != "aaa" {
		t.Fatalf("blank secretKey should restore existing: %s", merged)
	}
	if decoded["presharedKey"] != "new-psk" {
		t.Fatalf("non-blank presharedKey should win: %s", merged)
	}
	if decoded["endpoint"] != "new.example.com:51820" {
		t.Fatalf("endpoint should update: %s", merged)
	}
	nested, _ := decoded["nested"].(map[string]any)
	if nested["password"] != "pw" || nested["keep"] != "new" {
		t.Fatalf("nested merge wrong: %s", merged)
	}
	if got := MergeRedactedOutboundSettings(existing, ""); got != existing {
		t.Fatalf("empty incoming should keep existing, got %q", got)
	}
	if got := MergeRedactedOutboundSettings("", incoming); got != incoming {
		t.Fatalf("empty existing should keep incoming, got %q", got)
	}
}
