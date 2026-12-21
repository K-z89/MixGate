package botlauncher

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestValidateAndRenderEnvAtomic(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mixgate-bot")
	envPath := filepath.Join(dir, EnvFilename)

	_, err := ValidateInstallConfig(InstallConfig{
		BotToken: "bad-token",
		AdminIDs: "12345678",
	}, true)
	if err == nil {
		t.Fatalf("expected invalid bot token to fail validation")
	}

	_, err = ValidateInstallConfig(InstallConfig{
		BotToken: "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ123456",
		AdminIDs: "notanumber",
	}, true)
	if err == nil {
		t.Fatalf("expected non-numeric admin_ids to fail validation")
	}

	_, err = ValidateInstallConfig(InstallConfig{
		BotToken: "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ123456\nINJECT=1",
		AdminIDs: "12345678",
	}, true)
	if err == nil {
		t.Fatalf("expected newline injection to fail validation")
	}

	cfg, err := ValidateInstallConfig(InstallConfig{
		BotToken:      "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ123456",
		AdminIDs:      "111111, 222222 111111",
		MixGateURL:    "http://127.0.0.1:8080/",
		MixGateAPIKey: "mgapi_secret1234567890",
		LogChannelID:  "-1001234567890",
		GeminiAPIKey:  "AIzaSyTestKey12345678901234567890",
		BotLang:       "en",
	}, true)
	if err != nil {
		t.Fatalf("expected valid config, got: %v", err)
	}
	if cfg.AdminIDs != "111111,222222" {
		t.Fatalf("expected deduplicated admin_ids, got %q", cfg.AdminIDs)
	}

	if err := WriteEnvAtomic(envPath, cfg); err != nil {
		t.Fatalf("WriteEnvAtomic failed: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(envPath)
		if err != nil {
			t.Fatalf("stat .env: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("expected .env perm 0600, got %o", info.Mode().Perm())
		}
	}

	parsed := ParseEnvFile(envPath)
	if parsed["BOT_TOKEN"] != cfg.BotToken {
		t.Fatalf("BOT_TOKEN mismatch: %q", parsed["BOT_TOKEN"])
	}
	if parsed["MIXGATE_API_KEY"] != cfg.MixGateAPIKey {
		t.Fatalf("MIXGATE_API_KEY mismatch: %q", parsed["MIXGATE_API_KEY"])
	}
	if parsed["BOT_LANG"] != "en" {
		t.Fatalf("BOT_LANG mismatch: %q", parsed["BOT_LANG"])
	}
}

func TestRedactLogs(t *testing.T) {
	raw := "starting with token 123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ123456 key mgapi_abc1234567890 header Bearer supersecrettoken12345 gemini AIzaSyTestKey12345678901234567890"
	clean := RedactLogs(raw, "customsecret99")
	for _, leak := range []string{
		"123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ123456",
		"mgapi_abc1234567890",
		"supersecrettoken12345",
		"AIzaSyTestKey12345678901234567890",
	} {
		if strings.Contains(clean, leak) {
			t.Fatalf("expected %q to be redacted, got %q", leak, clean)
		}
	}
}

func TestConcurrencyLockAndUpdatePreservesEnvAndData(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mixgate-bot")
	if err := os.MkdirAll(filepath.Join(dir, "data"), 0o755); err != nil {
		t.Fatalf("mkdir data: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.py"), []byte("v1"), 0o644); err != nil {
		t.Fatalf("write main.py: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("BOT_TOKEN=\"123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ123456\"\n"), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "data", "users.json"), []byte(`{"u1":1}`), 0o644); err != nil {
		t.Fatalf("write users.json: %v", err)
	}

	gate := make(chan struct{})
	mgr := NewManager(Options{
		InstallDir:  dir,
		ServiceFile: filepath.Join(t.TempDir(), "mixgate-bot.service"),
		LookPath: func(name string) (string, error) {
			return "/usr/bin/" + name, nil
		},
		Runner: func(ctx context.Context, workdir string, name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) > 0 && args[0] == "is-system-running" {
				return []byte("running"), nil
			}
			return []byte("ok"), nil
		},
		ExtractFn: func(dest string) error {
			<-gate
			return os.WriteFile(filepath.Join(dest, "main.py"), []byte("v2"), 0o644)
		},
		HashFn: func() string { return "newhash12345" },
	})

	if err := mgr.StartUpdate(); err != nil {
		t.Fatalf("first StartUpdate failed: %v", err)
	}
	if err := mgr.StartUpdate(); !errors.Is(err, ErrJobInProgress) {
		t.Fatalf("expected ErrJobInProgress on concurrent update, got %v", err)
	}
	close(gate)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st := mgr.Status(context.Background())
		if !st.JobRunning {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	mainBytes, _ := os.ReadFile(filepath.Join(dir, "main.py"))
	if string(mainBytes) != "v2" {
		t.Fatalf("expected main.py updated to v2, got %q", string(mainBytes))
	}
	envBytes, _ := os.ReadFile(filepath.Join(dir, ".env"))
	if !strings.Contains(string(envBytes), "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ123456") {
		t.Fatalf("expected .env preserved after update")
	}
	dataBytes, _ := os.ReadFile(filepath.Join(dir, "data", "users.json"))
	if string(dataBytes) != `{"u1":1}` {
		t.Fatalf("expected data/ preserved after update")
	}
	if mgr.InstalledBundleHash() != "newhash12345" {
		t.Fatalf("expected version marker updated, got %q", mgr.InstalledBundleHash())
	}

	if err := mgr.Uninstall(context.Background(), true); err != nil {
		t.Fatalf("Uninstall keepData=true failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "main.py")); !os.IsNotExist(err) {
		t.Fatalf("expected main.py removed on uninstall")
	}
	if _, err := os.Stat(filepath.Join(dir, "data", "users.json")); err != nil {
		t.Fatalf("expected data/users.json kept when keepData=true")
	}
	if err := mgr.Uninstall(context.Background(), false); err != nil {
		t.Fatalf("Uninstall keepData=false failed: %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("expected install dir removed when keepData=false")
	}
}
