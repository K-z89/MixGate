package mtproto

import (
	"encoding/hex"
	"encoding/json"
	"net"
	"testing"

	"mixgate/internal/agenthub"
)

func TestMTProtoAllThreeSecretFormats(t *testing.T) {
	bare := "0123456789abcdef0123456789abcdef"
	ddSec := "dd" + bare
	eeSec := "ee" + bare + hex.EncodeToString([]byte("www.google.com"))

	kind, gotBare, gotDomain, err := ParseSecretFormat(bare)
	if err != nil || kind != "standard" || gotBare != bare || gotDomain != "" {
		t.Fatalf("standard secret parse failed: kind=%q bare=%q domain=%q err=%v", kind, gotBare, gotDomain, err)
	}
	if xKey, err := XrayUserSecret(bare); err != nil || xKey != bare {
		t.Fatalf("XrayUserSecret(standard) = %q, err=%v", xKey, err)
	}
	if fakeTLS, err := NormalizeToFakeTLS(bare, "cloudflare.com"); err != nil || ValidateFakeTLSSecret(fakeTLS) != nil {
		t.Fatalf("NormalizeToFakeTLS(standard) failed: %q err=%v", fakeTLS, err)
	}

	kind, gotBare, gotDomain, err = ParseSecretFormat(ddSec)
	if err != nil || kind != "dd" || gotBare != bare || gotDomain != "" {
		t.Fatalf("dd secret parse failed: kind=%q bare=%q domain=%q err=%v", kind, gotBare, gotDomain, err)
	}
	if xKey, err := XrayUserSecret(ddSec); err != nil || xKey != bare {
		t.Fatalf("XrayUserSecret(dd) = %q, err=%v", xKey, err)
	}
	if fakeTLS, err := NormalizeToFakeTLS(ddSec, "cloudflare.com"); err != nil || ValidateFakeTLSSecret(fakeTLS) != nil {
		t.Fatalf("NormalizeToFakeTLS(dd) failed: %q err=%v", fakeTLS, err)
	}

	kind, gotBare, gotDomain, err = ParseSecretFormat(eeSec)
	if err != nil || kind != "ee" || gotBare != bare || gotDomain != "www.google.com" {
		t.Fatalf("ee secret parse failed: kind=%q bare=%q domain=%q err=%v", kind, gotBare, gotDomain, err)
	}
	if err := ValidateFakeTLSSecret(eeSec); err != nil {
		t.Fatalf("ValidateFakeTLSSecret(ee) failed: %v", err)
	}
	if xKey, err := XrayUserSecret(eeSec); err != nil || xKey != bare {
		t.Fatalf("XrayUserSecret(ee) = %q, err=%v", xKey, err)
	}

	invalidCases := []string{
		"",
		"short",
		"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
		"dd1234",
		"ee" + bare,
		"ee" + bare + "abc",
		"ee" + bare + "000102",
		"aa" + bare,
	}
	for _, bad := range invalidCases {
		if err := ValidateSecret(bad); err == nil {
			t.Fatalf("expected ValidateSecret(%q) to fail", bad)
		}
	}
}

func TestMTProtoManagerIsolatesBadInbound(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("alloc free port: %v", err)
	}
	freePort := ln.Addr().(*net.TCPAddr).Port
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = ln.Close()
		t.Fatalf("alloc second free port: %v", err)
	}
	secondFreePort := ln2.Addr().(*net.TCPAddr).Port

	ddSecret := "dd0123456789abcdef0123456789abcdef"
	validSettings, _ := json.Marshal(InboundSettings{
		Secret:        ddSecret,
		FakeTLSDomain: "cloudflare.com",
		ListenIP:      "127.0.0.1",
	})
	badSettings, _ := json.Marshal(InboundSettings{
		Secret:   "malformed-secret",
		ListenIP: "127.0.0.1",
	})

	mgr := NewManager()
	defer mgr.StopAll()

	_ = ln.Close()
	_ = ln2.Close()
	err = mgr.Reconcile([]agenthub.SyncInbound{
		{
			InboundID:  101,
			Tag:        "mt-bad",
			Protocol:   "mtproto",
			Engine:     "mtproto",
			ListenPort: secondFreePort,
			Enabled:    true,
			Settings:   badSettings,
		},
		{
			InboundID:  102,
			Tag:        "mt-good-dd",
			Protocol:   "mtproto",
			Engine:     "mtproto",
			ListenPort: freePort,
			Enabled:    true,
			Settings:   validSettings,
		},
	})
	if err == nil {
		t.Fatalf("expected error reported for bad inbound")
	}
	if !mgr.IsRunning() {
		t.Fatalf("expected valid MTProto inbound to keep running despite bad sibling inbound")
	}
}
