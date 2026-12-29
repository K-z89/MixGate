package xray

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mixgate/internal/agenthub"
)

func TestXrayTempConfigNamingFormatAndCleanupOnFailure(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "xray.json")
	tmpPath := TempConfigPath(cfgPath)
	if filepath.Base(tmpPath) != "xray.tmp.json" {
		t.Fatalf("expected xray.tmp.json, got %q", tmpPath)
	}
	if strings.HasSuffix(tmpPath, ".json.tmp") {
		t.Fatalf("staging file must never end with .json.tmp: %q", tmpPath)
	}

	args := BuildTestArgs(tmpPath)
	if strings.Join(args, " ") != "run -test -format json -c "+tmpPath {
		t.Fatalf("unexpected test args: %v", args)
	}

	existing := []byte(`{"log":{"loglevel":"warning"}}`)
	if err := os.WriteFile(cfgPath, existing, 0o600); err != nil {
		t.Fatalf("write existing config: %v", err)
	}
	staleLegacyTmp := cfgPath + ".tmp"
	if err := os.WriteFile(staleLegacyTmp, []byte("stale"), 0o600); err != nil {
		t.Fatalf("write stale legacy tmp: %v", err)
	}

	mockBin := filepath.Join(dir, "mock-xray-fail.sh")
	script := "#!/usr/bin/env bash\necho 'invalid config' >&2\nexit 1\n"
	if err := os.WriteFile(mockBin, []byte(script), 0o755); err != nil {
		t.Fatalf("write mock binary: %v", err)
	}

	mgr := NewManager(dir, mockBin, 10085)
	mgr.ensureBinaryFn = func(ctx context.Context, preferred, alias string) (string, error) {
		return mockBin, nil
	}
	defer mgr.StopAll()

	inbounds := []agenthub.SyncInbound{
		{
			InboundID:  1,
			Tag:        "vless-fail",
			Protocol:   "vless",
			Engine:     "xray",
			ListenPort: 0,
			Enabled:    true,
			Settings:   json.RawMessage(`{"decryption":"none"}`),
		},
	}

	if err := mgr.Reconcile(inbounds); err == nil {
		t.Fatalf("expected Reconcile to fail when xray -test exits non-zero")
	}

	if _, err := os.Stat(tmpPath); !os.IsNotExist(err) {
		t.Fatalf("expected xray.tmp.json to be removed on failure")
	}
	if _, err := os.Stat(staleLegacyTmp); !os.IsNotExist(err) {
		t.Fatalf("expected stale xray.json.tmp to be removed on failure")
	}
	gotCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read preserved xray.json: %v", err)
	}
	if string(gotCfg) != string(existing) {
		t.Fatalf("existing xray.json must remain untouched when -test fails")
	}
}

func TestXrayMTProtoSecretExtractionAndIsolation(t *testing.T) {
	bareStd := "0123456789abcdef0123456789abcdef"
	bareDD := "fedcba9876543210fedcba9876543210"
	bareEE := "aabbccddeeff00112233445566778899"
	eeFull := "ee" + bareEE + hex.EncodeToString([]byte("cloudflare.com"))

	inbounds := []agenthub.SyncInbound{
		{
			InboundID:  1,
			Tag:        "vless-ok",
			Protocol:   "vless",
			Engine:     "xray",
			ListenPort: 14443,
			Enabled:    true,
			Settings:   json.RawMessage(`{"decryption":"none"}`),
		},
		{
			InboundID:  2,
			Tag:        "mt-std",
			Protocol:   "mtproto",
			Engine:     "xray",
			ListenPort: 14444,
			Enabled:    true,
			Settings:   json.RawMessage(`{"secret":"` + bareStd + `"}`),
		},
		{
			InboundID:  3,
			Tag:        "mt-dd",
			Protocol:   "mtproto",
			Engine:     "xray",
			ListenPort: 14445,
			Enabled:    true,
			Settings:   json.RawMessage(`{"secret":"dd` + bareDD + `"}`),
		},
		{
			InboundID:  4,
			Tag:        "mt-ee",
			Protocol:   "mtproto",
			Engine:     "xray",
			ListenPort: 14446,
			Enabled:    true,
			Settings:   json.RawMessage(`{"secret":"` + eeFull + `"}`),
		},
		{
			InboundID:  5,
			Tag:        "mt-broken",
			Protocol:   "mtproto",
			Engine:     "xray",
			ListenPort: 14447,
			Enabled:    true,
			Settings:   json.RawMessage(`{"secret":"not-a-valid-secret"}`),
		},
	}

	raw, _, err := BuildFullConfigWithPolicy(inbounds, nil, nil, 10085, nil)
	if err != nil {
		t.Fatalf("BuildFullConfigWithPolicy failed: %v", err)
	}
	if !json.Valid(raw) {
		t.Fatalf("generated config is not valid json")
	}

	var root struct {
		Inbounds []struct {
			Tag      string `json:"tag"`
			Protocol string `json:"protocol"`
			Settings struct {
				Users []struct {
					Secret string `json:"secret"`
				} `json:"users"`
			} `json:"settings"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(raw, &root); err != nil {
		t.Fatalf("unmarshal config: %v", err)
	}

	secretsByTag := make(map[string]string)
	hasVless := false
	for _, inb := range root.Inbounds {
		if inb.Tag == "vless-ok" {
			hasVless = true
		}
		if inb.Tag == "mt-broken" {
			t.Fatalf("invalid MTProto inbound mt-broken should have been isolated and skipped")
		}
		if inb.Protocol == "mtproto" && len(inb.Settings.Users) == 1 {
			secretsByTag[inb.Tag] = inb.Settings.Users[0].Secret
		}
	}
	if !hasVless {
		t.Fatalf("expected valid vless-ok inbound to be preserved")
	}
	if secretsByTag["mt-std"] != bareStd {
		t.Fatalf("mt-std secret mismatch: got %q want %q", secretsByTag["mt-std"], bareStd)
	}
	if secretsByTag["mt-dd"] != bareDD {
		t.Fatalf("mt-dd secret mismatch: got %q want %q", secretsByTag["mt-dd"], bareDD)
	}
	if secretsByTag["mt-ee"] != bareEE {
		t.Fatalf("mt-ee secret mismatch: got %q want %q", secretsByTag["mt-ee"], bareEE)
	}
}
