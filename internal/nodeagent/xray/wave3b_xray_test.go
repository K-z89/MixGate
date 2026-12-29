package xray

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mixgate/internal/agenthub"
)

func TestWave3BXrayParseErrorsCarryInboundAndClientIDs(t *testing.T) {
	cases := []struct {
		name    string
		inbound agenthub.SyncInbound
		want    []string
	}{
		{
			name: "inbound settings malformed",
			inbound: agenthub.SyncInbound{
				InboundID: 41, Tag: "bad-settings", Protocol: "vless", Engine: "xray", ListenPort: 443, Enabled: true,
				Settings: json.RawMessage(`{"stream":`),
			},
			want: []string{"inbound 41", "bad-settings", "parse settings"},
		},
		{
			name: "inbound settings type mismatch",
			inbound: agenthub.SyncInbound{
				InboundID: 42, Tag: "bad-type", Protocol: "vless", Engine: "xray", ListenPort: 443, Enabled: true,
				Settings: json.RawMessage(`{"decryption":123}`),
			},
			want: []string{"inbound 42", "parse settings"},
		},
		{
			name: "client config malformed",
			inbound: agenthub.SyncInbound{
				InboundID: 43, Tag: "bad-client", Protocol: "vless", Engine: "xray", ListenPort: 443, Enabled: true,
				Settings: json.RawMessage(`{"decryption":"none"}`),
				Clients: []agenthub.SyncClient{
					{ClientID: 9001, EmailOrName: "a@example.com", Enabled: true, Config: json.RawMessage(`{"uuid":`)},
				},
			},
			want: []string{"inbound 43", "client 9001", "parse client config"},
		},
		{
			name: "client config type mismatch",
			inbound: agenthub.SyncInbound{
				InboundID: 44, Tag: "bad-client-type", Protocol: "trojan", Engine: "xray", ListenPort: 443, Enabled: true,
				Settings: json.RawMessage(`{}`),
				Clients: []agenthub.SyncClient{
					{ClientID: 9002, EmailOrName: "b@example.com", Enabled: true, Config: json.RawMessage(`{"password":123}`)},
				},
			},
			want: []string{"inbound 44", "client 9002", "parse client config"},
		},
		{
			name: "mtproto settings type mismatch",
			inbound: agenthub.SyncInbound{
				InboundID: 45, Tag: "bad-mt-settings", Protocol: "mtproto", Engine: "xray", ListenPort: 443, Enabled: true,
				Settings: json.RawMessage(`{"secret":123}`),
			},
			want: []string{"inbound 45", "parse settings"},
		},
		{
			name: "mtproto client config malformed",
			inbound: agenthub.SyncInbound{
				InboundID: 46, Tag: "bad-mt-client", Protocol: "mtproto", Engine: "xray", ListenPort: 443, Enabled: true,
				Settings: json.RawMessage(`{"secret":"0123456789abcdef0123456789abcdef"}`),
				Clients: []agenthub.SyncClient{
					{ClientID: 9003, EmailOrName: "c@example.com", Enabled: true, Config: json.RawMessage(`{"secret":`)},
				},
			},
			want: []string{"inbound 46", "client 9003", "parse client config"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, index, err := BuildFullConfigWithPolicy([]agenthub.SyncInbound{tc.inbound}, nil, nil, 10085, nil)
			if err == nil {
				t.Fatalf("expected explicit parse error, got raw=%s index=%v", raw, index)
			}
			for _, want := range tc.want {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("error %q does not contain %q", err.Error(), want)
				}
			}
		})
	}
}

func wave3bInbound(tag, email string) agenthub.SyncInbound {
	return agenthub.SyncInbound{
		InboundID: 7, Tag: tag, Protocol: "vless", Engine: "xray", ListenPort: 0, Enabled: true,
		Settings: json.RawMessage(`{"decryption":"none"}`),
		Clients: []agenthub.SyncClient{
			{ClientID: 70, EmailOrName: email, Enabled: true, Config: json.RawMessage(`{"uuid":"11111111-2222-3333-4444-555555555555"}`)},
		},
	}
}

func wave3bFakeProcess(t *testing.T) (*exec.Cmd, chan error) {
	t.Helper()
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start fake process: %v", err)
	}
	exitCh := make(chan error, 1)
	go func() { exitCh <- cmd.Wait() }()
	return cmd, exitCh
}

func wave3bSeedLastKnownGood(t *testing.T, mgr *Manager, dir string) ([]byte, *exec.Cmd) {
	t.Helper()
	oldRaw := []byte(`{"log":{"loglevel":"warning"},"marker":"last-known-good"}`)
	if err := os.WriteFile(filepath.Join(dir, "xray.json"), oldRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd, _ := wave3bFakeProcess(t)
	mgr.mu.Lock()
	mgr.lastConfigRaw = append([]byte(nil), oldRaw...)
	mgr.clientIndex = map[string]clientMeta{"old@example.com": {ClientID: 1, InboundID: 2}}
	mgr.inboundMetaMap = map[string]inboundMeta{"old-tag": {InboundID: 2, Protocol: "vless", Port: 0}}
	mgr.activeInbounds = 1
	mgr.cmd = cmd
	mgr.running = true
	mgr.startedAt = time.Now().UTC()
	mgr.mu.Unlock()
	return oldRaw, cmd
}

func wave3bAssertLastKnownGood(t *testing.T, mgr *Manager, dir string, oldRaw []byte) {
	t.Helper()
	mgr.mu.Lock()
	defer mgr.mu.Unlock()
	if string(mgr.lastConfigRaw) != string(oldRaw) {
		t.Fatalf("lastConfigRaw mutated: %s", mgr.lastConfigRaw)
	}
	if len(mgr.clientIndex) != 1 || mgr.clientIndex["old@example.com"].ClientID != 1 {
		t.Fatalf("clientIndex mutated: %v", mgr.clientIndex)
	}
	if len(mgr.inboundMetaMap) != 1 || mgr.inboundMetaMap["old-tag"].InboundID != 2 {
		t.Fatalf("inboundMetaMap mutated: %v", mgr.inboundMetaMap)
	}
	if mgr.activeInbounds != 1 {
		t.Fatalf("activeInbounds mutated: %d", mgr.activeInbounds)
	}
	disk, err := os.ReadFile(filepath.Join(dir, "xray.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(disk) != string(oldRaw) {
		t.Fatalf("disk config mutated: %s", disk)
	}
	if _, err := os.Stat(TempConfigPath(filepath.Join(dir, "xray.json"))); !os.IsNotExist(err) {
		t.Fatalf("temp config left behind: %v", err)
	}
}

func TestWave3BXrayValidationFailurePreservesRunningState(t *testing.T) {
	dir := t.TempDir()
	mgr := NewManager(dir, filepath.Join(dir, "fake-xray"), 10085)
	defer mgr.StopAll()
	oldRaw, oldCmd := wave3bSeedLastKnownGood(t, mgr, dir)
	mgr.ensureBinaryFn = func(ctx context.Context, preferred, alias string) (string, error) {
		return filepath.Join(dir, "fake-xray"), nil
	}
	mgr.validateFn = func(binPath, tmpPath string, env []string) error {
		return errors.New("xray config test failed: boom")
	}
	if err := mgr.Reconcile([]agenthub.SyncInbound{wave3bInbound("new-tag", "new@example.com")}); err == nil {
		t.Fatal("expected validation failure")
	}
	wave3bAssertLastKnownGood(t, mgr, dir, oldRaw)
	mgr.mu.Lock()
	defer mgr.mu.Unlock()
	if !mgr.running || mgr.cmd != oldCmd {
		t.Fatalf("running process mutated: running=%v cmdChanged=%v", mgr.running, mgr.cmd != oldCmd)
	}
	if mgr.lastError == "" {
		t.Fatal("lastError not recorded")
	}
}

func TestWave3BXrayVerifyFailureRollsBackToLastKnownGood(t *testing.T) {
	dir := t.TempDir()
	mgr := NewManager(dir, filepath.Join(dir, "fake-xray"), 10085)
	defer mgr.StopAll()
	oldRaw, _ := wave3bSeedLastKnownGood(t, mgr, dir)
	mgr.ensureBinaryFn = func(ctx context.Context, preferred, alias string) (string, error) {
		return filepath.Join(dir, "fake-xray"), nil
	}
	mgr.validateFn = func(binPath, tmpPath string, env []string) error { return nil }
	var started []*exec.Cmd
	var exits []chan error
	mgr.startFn = func(binPath, configPath string, env []string) (*exec.Cmd, <-chan error, *boundedBuffer, error) {
		cmd, exitCh := wave3bFakeProcess(t)
		started = append(started, cmd)
		exits = append(exits, exitCh)
		return cmd, exitCh, &boundedBuffer{max: 4096}, nil
	}
	verifyCalls := 0
	mgr.verifyFn = func(exitCh <-chan error, stderrBuf *boundedBuffer, tcpPorts []int) error {
		verifyCalls++
		if verifyCalls == 1 {
			return errors.New("xray failed to start: boom")
		}
		return nil
	}
	err := mgr.Reconcile([]agenthub.SyncInbound{wave3bInbound("new-tag", "new@example.com")})
	if err == nil || !strings.Contains(err.Error(), "rolled back to last-known-good") {
		t.Fatalf("expected rollback error, got %v", err)
	}
	if len(started) != 2 {
		t.Fatalf("expected new start plus rollback start, got %d starts", len(started))
	}
	select {
	case <-exits[0]:
	case <-time.After(10 * time.Second):
		t.Fatal("failed new process was not killed")
	}
	wave3bAssertLastKnownGood(t, mgr, dir, oldRaw)
	mgr.mu.Lock()
	defer mgr.mu.Unlock()
	if !mgr.running || mgr.cmd != started[1] {
		t.Fatalf("rollback process not tracked as running: running=%v", mgr.running)
	}
}

func TestWave3BXrayFirstStartFailureLeavesNoTrackedConfig(t *testing.T) {
	dir := t.TempDir()
	mgr := NewManager(dir, filepath.Join(dir, "fake-xray"), 10085)
	defer mgr.StopAll()
	mgr.ensureBinaryFn = func(ctx context.Context, preferred, alias string) (string, error) {
		return filepath.Join(dir, "fake-xray"), nil
	}
	mgr.validateFn = func(binPath, tmpPath string, env []string) error { return nil }
	mgr.startFn = func(binPath, configPath string, env []string) (*exec.Cmd, <-chan error, *boundedBuffer, error) {
		cmd, exitCh := wave3bFakeProcess(t)
		return cmd, exitCh, &boundedBuffer{max: 4096}, nil
	}
	mgr.verifyFn = func(exitCh <-chan error, stderrBuf *boundedBuffer, tcpPorts []int) error {
		return errors.New("xray failed to start: boom")
	}
	if err := mgr.Reconcile([]agenthub.SyncInbound{wave3bInbound("new-tag", "new@example.com")}); err == nil {
		t.Fatal("expected start failure")
	}
	mgr.mu.Lock()
	defer mgr.mu.Unlock()
	if mgr.running || mgr.cmd != nil || len(mgr.lastConfigRaw) != 0 || mgr.activeInbounds != 0 || len(mgr.clientIndex) != 0 {
		t.Fatalf("failed first start mutated tracked state: running=%v raw=%s active=%d index=%v", mgr.running, mgr.lastConfigRaw, mgr.activeInbounds, mgr.clientIndex)
	}
	if _, err := os.Stat(filepath.Join(dir, "xray.json")); !os.IsNotExist(err) {
		t.Fatalf("failed config left on disk: %v", err)
	}
}
