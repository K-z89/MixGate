package botlauncher

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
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
	unitFile := filepath.Join(t.TempDir(), "mixgate-bot.service")
	if err := os.MkdirAll(filepath.Join(dir, "data"), 0o755); err != nil {
		t.Fatalf("mkdir data: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(dir, ".venv", "bin"), 0o755); err != nil {
		t.Fatalf("mkdir .venv/bin: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".venv", "bin", "python"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatalf("write .venv/bin/python: %v", err)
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
	if err := os.WriteFile(unitFile, []byte("[Unit]\nDescription=MixGate Sales Bot\n"), 0o644); err != nil {
		t.Fatalf("write unit file: %v", err)
	}

	gate := make(chan struct{})
	mgr := NewManager(Options{
		InstallDir:  dir,
		ServiceFile: unitFile,
		IsNonRoot:   func() bool { return false },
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

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		st := mgr.Status(context.Background())
		if !st.JobRunning {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if mgr.Status(context.Background()).JobRunning {
		t.Fatalf("bot update job still running after gate release")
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

func waitJobDone(t *testing.T, mgr *Manager) StatusReport {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		st := mgr.Status(context.Background())
		if !st.JobRunning {
			return st
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for botlauncher job to finish")
	return StatusReport{}
}

func TestMissingEnsurepipFailsFastNonRootAndNotInstalled(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mixgate-bot")
	unitFile := filepath.Join(t.TempDir(), "mixgate-bot.service")
	var extracted atomic.Bool

	mgr := NewManager(Options{
		InstallDir:  dir,
		ServiceFile: unitFile,
		IsNonRoot:   func() bool { return true },
		LookPath:    func(name string) (string, error) { return "/usr/bin/" + name, nil },
		Runner: func(ctx context.Context, workdir string, name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) > 0 && args[0] == "is-system-running" {
				return []byte("running"), nil
			}
			if name == "python3" && len(args) >= 2 && args[0] == "-c" && strings.Contains(args[1], "ensurepip") {
				return []byte("ModuleNotFoundError: No module named 'ensurepip'"), errors.New("exit status 1")
			}
			if name == "python3" && len(args) >= 2 && args[0] == "-c" && strings.Contains(args[1], "version_info") {
				return []byte("3.10\n"), nil
			}
			return []byte("ok"), nil
		},
		ExtractFn: func(dest string) error {
			extracted.Store(true)
			return os.WriteFile(filepath.Join(dest, "main.py"), []byte("print('ok')"), 0o644)
		},
		HashFn: func() string { return "hash1" },
	})

	err := mgr.StartInstall(InstallConfig{
		BotToken:      "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ123456",
		AdminIDs:      "987654321",
		MixGateURL:    "http://127.0.0.1:8080",
		MixGateAPIKey: "mgapi_test1234567890",
		BotLang:       "en",
	})
	if err != nil {
		t.Fatalf("StartInstall returned unexpected sync error: %v", err)
	}

	st := waitJobDone(t, mgr)
	if extracted.Load() {
		t.Fatalf("expected non-root missing ensurepip to fail fast before extracting files")
	}
	if st.Installed {
		t.Fatalf("expected installed=false after ensurepip failure")
	}
	if !st.NeedsInstall {
		t.Fatalf("expected needs_install=true after ensurepip failure")
	}
	if st.State != "failed" {
		t.Fatalf("expected state=failed, got %q", st.State)
	}
	if !strings.Contains(st.JobError, "apt-get update && apt-get install -y python3-venv python3.10-venv python3-pip") {
		t.Fatalf("expected actionable root apt-get command in job_error, got %q", st.JobError)
	}
	if err := mgr.ServiceAction(context.Background(), "start"); err == nil {
		t.Fatalf("expected ServiceAction(start) to fail when unit is missing")
	}
}

func TestPreExistingUnitAllowsNonRootInstallWithoutRewrite(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mixgate-bot")
	unitDir := t.TempDir()
	unitFile := filepath.Join(unitDir, "mixgate-bot.service")

	var cmdMu sync.Mutex
	var recordedCmds []string
	mgr := NewManager(Options{
		InstallDir:  dir,
		ServiceFile: unitFile,
		IsNonRoot:   func() bool { return true },
		LookPath:    func(name string) (string, error) { return "/usr/bin/" + name, nil },
		Runner: func(ctx context.Context, workdir string, name string, args ...string) ([]byte, error) {
			cmdMu.Lock()
			recordedCmds = append(recordedCmds, name+" "+strings.Join(args, " "))
			cmdMu.Unlock()
			if name == "systemctl" && len(args) > 0 && args[0] == "is-system-running" {
				return []byte("running"), nil
			}
			if name == "systemctl" && len(args) > 0 && args[0] == "show" {
				return []byte("ActiveState=active\nMainPID=4321\n"), nil
			}
			if name == "python3" && len(args) >= 3 && args[0] == "-m" && args[1] == "venv" {
				venvBin := filepath.Join(args[2], "bin")
				if err := os.MkdirAll(venvBin, 0o755); err != nil {
					return nil, err
				}
				if err := os.WriteFile(filepath.Join(venvBin, "python"), []byte("#!/bin/sh\n"), 0o755); err != nil {
					return nil, err
				}
				if err := os.WriteFile(filepath.Join(venvBin, "pip"), []byte("#!/bin/sh\n"), 0o755); err != nil {
					return nil, err
				}
				return []byte("ok"), nil
			}
			return []byte("ok"), nil
		},
		ExtractFn: func(dest string) error {
			if err := os.MkdirAll(dest, 0o755); err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(dest, "main.py"), []byte("print('ok')\n"), 0o644)
		},
		HashFn: func() string { return "hash2" },
	})

	desiredUnit := mgr.renderUnitFile()
	if err := os.WriteFile(unitFile, []byte(desiredUnit), 0o444); err != nil {
		t.Fatalf("write read-only pre-installed unit: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(unitFile, 0o644) })

	err := mgr.StartInstall(InstallConfig{
		BotToken:      "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ123456",
		AdminIDs:      "987654321",
		MixGateURL:    "http://127.0.0.1:8080",
		MixGateAPIKey: "mgapi_test1234567890",
		BotLang:       "en",
	})
	if err != nil {
		t.Fatalf("StartInstall failed: %v", err)
	}

	st := waitJobDone(t, mgr)
	if st.JobError != "" {
		t.Fatalf("expected non-root install with pre-existing unit to succeed, got job_error: %q", st.JobError)
	}
	if !st.Installed || st.NeedsInstall || !st.UnitInstalled {
		t.Fatalf("expected installed=true, needs_install=false, unit_installed=true, got %+v", st)
	}
	if st.State != "active" {
		t.Fatalf("expected state=active, got %q", st.State)
	}

	cmdMu.Lock()
	cmdsSnapshot := append([]string(nil), recordedCmds...)
	cmdMu.Unlock()

	sawEnable := false
	sawRestart := false
	sawSudo := false
	sawDaemonReload := false
	for _, cmd := range cmdsSnapshot {
		if cmd == "systemctl enable mixgate-bot" {
			sawEnable = true
		}
		if cmd == "systemctl restart mixgate-bot" {
			sawRestart = true
		}
		if strings.HasPrefix(cmd, "sudo ") {
			sawSudo = true
		}
		if strings.Contains(cmd, "daemon-reload") {
			sawDaemonReload = true
		}
	}
	if !sawEnable || !sawRestart {
		t.Fatalf("expected direct systemctl enable and restart calls, got: %v", cmdsSnapshot)
	}
	if sawSudo {
		t.Fatalf("expected direct systemctl success to skip sudo fallback, got: %v", cmdsSnapshot)
	}
	if sawDaemonReload {
		t.Fatalf("expected daemon-reload to be skipped when pre-existing unit matched, got: %v", cmdsSnapshot)
	}
}

func TestStaleBrokenVenvCleanedBeforeRetryAndPartialStateDetected(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mixgate-bot")
	unitFile := filepath.Join(t.TempDir(), "mixgate-bot.service")

	staleMarker := filepath.Join(dir, ".venv", "stale.marker")
	if err := os.MkdirAll(filepath.Dir(staleMarker), 0o755); err != nil {
		t.Fatalf("mkdir stale .venv: %v", err)
	}
	if err := os.WriteFile(staleMarker, []byte("broken"), 0o644); err != nil {
		t.Fatalf("write stale marker: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.py"), []byte("print('partial')\n"), 0o644); err != nil {
		t.Fatalf("write partial main.py: %v", err)
	}

	var stalePresentDuringVenvCreate atomic.Bool
	mgr := NewManager(Options{
		InstallDir:  dir,
		ServiceFile: unitFile,
		IsNonRoot:   func() bool { return false },
		LookPath:    func(name string) (string, error) { return "/usr/bin/" + name, nil },
		Runner: func(ctx context.Context, workdir string, name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) > 0 && args[0] == "is-system-running" {
				return []byte("running"), nil
			}
			if name == "python3" && len(args) >= 3 && args[0] == "-m" && args[1] == "venv" {
				if _, err := os.Stat(staleMarker); err == nil {
					stalePresentDuringVenvCreate.Store(true)
				}
				venvBin := filepath.Join(args[2], "bin")
				if err := os.MkdirAll(venvBin, 0o755); err != nil {
					return nil, err
				}
				if err := os.WriteFile(filepath.Join(venvBin, "python"), []byte("#!/bin/sh\n"), 0o755); err != nil {
					return nil, err
				}
				if err := os.WriteFile(filepath.Join(venvBin, "pip"), []byte("#!/bin/sh\n"), 0o755); err != nil {
					return nil, err
				}
				return []byte("ok"), nil
			}
			return []byte("ok"), nil
		},
		ExtractFn: func(dest string) error {
			return os.WriteFile(filepath.Join(dest, "main.py"), []byte("print('fresh')\n"), 0o644)
		},
		HashFn: func() string { return "hash3" },
	})

	before := mgr.Status(context.Background())
	if before.Installed || !before.NeedsInstall || before.State != "incomplete" {
		t.Fatalf("expected partial install to report installed=false, needs_install=true, state=incomplete, got %+v", before)
	}

	err := mgr.StartInstall(InstallConfig{
		BotToken:      "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ123456",
		AdminIDs:      "987654321",
		MixGateURL:    "http://127.0.0.1:8080",
		MixGateAPIKey: "mgapi_test1234567890",
		BotLang:       "en",
	})
	if err != nil {
		t.Fatalf("StartInstall retry failed: %v", err)
	}

	after := waitJobDone(t, mgr)
	if stalePresentDuringVenvCreate.Load() {
		t.Fatalf("expected stale .venv directory to be removed before running python3 -m venv")
	}
	if after.JobError != "" || !after.Installed || after.NeedsInstall {
		t.Fatalf("expected retry install to succeed cleanly, got %+v", after)
	}
}

func TestSystemctlDirectPolkitSuccessSkipsSudo(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mixgate-bot")
	unitFile := filepath.Join(t.TempDir(), "mixgate-bot.service")
	if err := os.WriteFile(unitFile, []byte("[Unit]\nDescription=MixGate Sales Bot\n"), 0o644); err != nil {
		t.Fatalf("write unit: %v", err)
	}

	var cmds []string
	mgr := NewManager(Options{
		InstallDir:  dir,
		ServiceFile: unitFile,
		IsNonRoot:   func() bool { return true },
		LookPath:    func(name string) (string, error) { return "/usr/bin/" + name, nil },
		Runner: func(ctx context.Context, workdir string, name string, args ...string) ([]byte, error) {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			if name == "systemctl" && len(args) > 0 && args[0] == "is-system-running" {
				return []byte("running"), nil
			}
			return []byte("ok"), nil
		},
	})

	if err := mgr.ServiceAction(context.Background(), "restart"); err != nil {
		t.Fatalf("expected direct systemctl restart to succeed, got: %v", err)
	}

	sawDirect := false
	for _, cmd := range cmds {
		if cmd == "systemctl restart mixgate-bot" {
			sawDirect = true
		}
		if strings.HasPrefix(cmd, "sudo ") {
			t.Fatalf("expected no sudo call when direct systemctl succeeds, got: %v", cmds)
		}
	}
	if !sawDirect {
		t.Fatalf("expected direct systemctl restart call, got: %v", cmds)
	}
}

func TestSystemctlFallsBackToSudoWhenDirectFails(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mixgate-bot")
	unitFile := filepath.Join(t.TempDir(), "mixgate-bot.service")
	if err := os.WriteFile(unitFile, []byte("[Unit]\nDescription=MixGate Sales Bot\n"), 0o644); err != nil {
		t.Fatalf("write unit: %v", err)
	}

	var cmds []string
	mgr := NewManager(Options{
		InstallDir:  dir,
		ServiceFile: unitFile,
		IsNonRoot:   func() bool { return true },
		LookPath:    func(name string) (string, error) { return "/usr/bin/" + name, nil },
		Runner: func(ctx context.Context, workdir string, name string, args ...string) ([]byte, error) {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			if name == "systemctl" && len(args) > 0 && args[0] == "is-system-running" {
				return []byte("running"), nil
			}
			if name == "systemctl" && len(args) >= 2 && args[0] == "restart" {
				return []byte("Interactive authentication required."), errors.New("exit status 1")
			}
			if name == "sudo" && len(args) >= 4 && args[0] == "-n" && args[1] == "/usr/bin/systemctl" && args[2] == "restart" {
				return []byte("ok"), nil
			}
			return []byte("unexpected"), errors.New("unexpected command")
		},
	})

	if err := mgr.ServiceAction(context.Background(), "restart"); err != nil {
		t.Fatalf("expected sudo fallback to succeed, got: %v", err)
	}

	directIdx := -1
	sudoIdx := -1
	for i, cmd := range cmds {
		if cmd == "systemctl restart mixgate-bot" {
			directIdx = i
		}
		if cmd == "sudo -n /usr/bin/systemctl restart mixgate-bot" {
			sudoIdx = i
		}
	}
	if directIdx < 0 || sudoIdx < 0 || directIdx >= sudoIdx {
		t.Fatalf("expected direct systemctl attempt before sudo -n fallback, got: %v", cmds)
	}
}

func extractBotUnitTemplate(t *testing.T, scriptPath string) string {
	t.Helper()
	raw, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("read %s: %v", scriptPath, err)
	}
	content := strings.ReplaceAll(string(raw), "\r\n", "\n")
	fnIdx := strings.Index(content, "write_bot_systemd_unit()")
	if fnIdx < 0 {
		t.Fatalf("write_bot_systemd_unit() not found in %s", scriptPath)
	}
	rest := content[fnIdx:]
	marker := "cat > \"${BOT_SERVICE_FILE}\" <<EOF\n"
	start := strings.Index(rest, marker)
	if start < 0 {
		t.Fatalf("unit heredoc start not found in %s", scriptPath)
	}
	body := rest[start+len(marker):]
	end := strings.Index(body, "\nEOF\n")
	if end < 0 {
		t.Fatalf("unit heredoc end not found in %s", scriptPath)
	}
	rendered := body[:end+1]
	return strings.ReplaceAll(rendered, "${BOT_DIR}", DefaultInstallDir)
}

func TestBotServiceUnitMatchesMixAndInstallScriptsByteForByte(t *testing.T) {
	mgr := NewManager(Options{InstallDir: DefaultInstallDir})
	want := mgr.renderUnitFile()

	for _, rel := range []string{
		filepath.Join("..", "..", "scripts", "mix.sh"),
		filepath.Join("..", "..", "scripts", "install.sh"),
	} {
		got := extractBotUnitTemplate(t, rel)
		if got != want {
			t.Fatalf("unit template mismatch between botlauncher and %s:\n--- got ---\n%q\n--- want ---\n%q", rel, got, want)
		}
	}

	mixRaw, err := os.ReadFile(filepath.Join("..", "..", "scripts", "mix.sh"))
	if err != nil {
		t.Fatalf("read mix.sh: %v", err)
	}
	mixStr := strings.ReplaceAll(string(mixRaw), "\r\n", "\n")
	upIdx := strings.Index(mixStr, "atomic_upgrade_tag()")
	if upIdx < 0 {
		t.Fatalf("atomic_upgrade_tag() not found in scripts/mix.sh")
	}
	upEnd := strings.Index(mixStr[upIdx:], "\n}\n")
	if upEnd < 0 {
		t.Fatalf("atomic_upgrade_tag() closing brace not found in scripts/mix.sh")
	}
	upgradeBody := mixStr[upIdx : upIdx+upEnd]
	if !strings.Contains(upgradeBody, "prepare_bot_environment") {
		t.Fatalf("expected atomic_upgrade_tag() in scripts/mix.sh to invoke prepare_bot_environment")
	}
}

func TestResolveLocalPanelEndpointSchemeMatching(t *testing.T) {
	cases := []struct {
		name           string
		panelPort      int
		panelDomain    string
		sslMode        string
		certPath       string
		nginxProxyHTTP bool
		wantURL        string
	}{
		{
			name:           "ssl_mode none uses http",
			panelPort:      2053,
			panelDomain:    "panel.example.com",
			sslMode:        "none",
			certPath:       "/etc/ssl/panel.crt",
			nginxProxyHTTP: false,
			wantURL:        "http://127.0.0.1:2053",
		},
		{
			name:           "ssl_mode empty uses http",
			panelPort:      8080,
			panelDomain:    "",
			sslMode:        "",
			certPath:       "",
			nginxProxyHTTP: false,
			wantURL:        "http://127.0.0.1:8080",
		},
		{
			name:           "ssl_mode off uses http",
			panelPort:      2053,
			panelDomain:    "panel.example.com",
			sslMode:        "off",
			certPath:       "",
			nginxProxyHTTP: false,
			wantURL:        "http://127.0.0.1:2053",
		},
		{
			name:           "nginx TLS proxy in front of plain HTTP master uses http",
			panelPort:      2053,
			panelDomain:    "panel.example.com",
			sslMode:        "acme",
			certPath:       "/etc/letsencrypt/live/panel.example.com/fullchain.pem",
			nginxProxyHTTP: true,
			wantURL:        "http://127.0.0.1:2053",
		},
		{
			name:           "direct master TLS without domain uses https on loopback",
			panelPort:      2053,
			panelDomain:    "",
			sslMode:        "custom",
			certPath:       "",
			nginxProxyHTTP: false,
			wantURL:        "https://127.0.0.1:2053",
		},
		{
			name:           "direct master TLS with domain on custom port uses https",
			panelPort:      8443,
			panelDomain:    "panel.example.com",
			sslMode:        "acme",
			certPath:       "",
			nginxProxyHTTP: false,
			wantURL:        "https://panel.example.com:8443",
		},
		{
			name:           "direct master TLS with domain on 443 omits port",
			panelPort:      443,
			panelDomain:    "panel.example.com",
			sslMode:        "upload",
			certPath:       "",
			nginxProxyHTTP: false,
			wantURL:        "https://panel.example.com",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotURL, gotCA, gotFP := ResolveLocalPanelEndpoint(
				tc.panelPort,
				tc.panelDomain,
				tc.sslMode,
				tc.certPath,
				tc.nginxProxyHTTP,
			)
			if gotURL != tc.wantURL {
				t.Fatalf("got URL %q, want %q", gotURL, tc.wantURL)
			}
			if strings.HasPrefix(tc.wantURL, "http://") && (gotCA != "" || gotFP != "") {
				t.Fatalf("expected empty TLS credentials for plain HTTP endpoint, got ca=%q fp=%q", gotCA, gotFP)
			}
		})
	}
}
