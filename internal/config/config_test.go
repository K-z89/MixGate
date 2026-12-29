package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setupConfigEnv(t *testing.T, masterEnv, configEnv string) {
	t.Helper()
	dir := t.TempDir()
	if masterEnv != "" {
		if err := os.WriteFile(filepath.Join(dir, "master.env"), []byte(masterEnv), 0o600); err != nil {
			t.Fatalf("write master.env: %v", err)
		}
	}
	configPath := filepath.Join(dir, "config.env")
	if err := os.WriteFile(configPath, []byte(configEnv), 0o600); err != nil {
		t.Fatalf("write config.env: %v", err)
	}
	t.Setenv("MIXGATE_CONFIG_ENV", configPath)
	t.Setenv("MIXGATE_DATA_DIR", filepath.Join(dir, "data"))
	t.Setenv("MIXGATE_PANEL_PORT", "")
	t.Setenv("MIXGATE_SUB_PORT", "")
	t.Setenv("MIXGATE_CONTROL_PORT", "")
	t.Setenv("MIXGATE_DB_PATH", "")
	t.Setenv("DB_TYPE", "")
	t.Setenv("MIXGATE_DB_TYPE", "")
	t.Setenv("DB_DSN", "")
	t.Setenv("MIXGATE_DB_DSN", "")
}

func TestLoadControlPortPrecedence(t *testing.T) {
	setupConfigEnv(t, "MIXGATE_CONTROL_PORT=23451\nMIXGATE_PANEL_PORT=23452\nMIXGATE_SUB_PORT=23453\n", "")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load from master.env failed: %v", err)
	}
	if cfg.ControlPort != 23451 || cfg.PanelPort != 23452 || cfg.SubPort != 23453 {
		t.Fatalf("persisted master.env ports not honored: panel=%d sub=%d control=%d", cfg.PanelPort, cfg.SubPort, cfg.ControlPort)
	}

	setupConfigEnv(t, "MIXGATE_CONTROL_PORT=23451\n", "MIXGATE_CONTROL_PORT=23454\n")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load config.env precedence failed: %v", err)
	}
	if cfg.ControlPort != 23454 {
		t.Fatalf("config.env should override master.env, got %d", cfg.ControlPort)
	}

	t.Setenv("MIXGATE_CONTROL_PORT", "23455")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load process env precedence failed: %v", err)
	}
	if cfg.ControlPort != 23455 {
		t.Fatalf("process env should override env files, got %d", cfg.ControlPort)
	}
}

func TestLoadControlPortDefaultAndValidation(t *testing.T) {
	setupConfigEnv(t, "", "")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load default failed: %v", err)
	}
	if cfg.ControlPort != 2083 {
		t.Fatalf("expected dev default 2083 when nothing persisted, got %d", cfg.ControlPort)
	}

	for _, tc := range []struct {
		name      string
		masterEnv string
		want      string
	}{
		{name: "out of range", masterEnv: "MIXGATE_CONTROL_PORT=70000\n", want: "invalid port for MIXGATE_CONTROL_PORT"},
		{name: "not numeric", masterEnv: "MIXGATE_CONTROL_PORT=abc\n", want: "invalid port for MIXGATE_CONTROL_PORT"},
		{name: "collides panel", masterEnv: "MIXGATE_PANEL_PORT=23460\nMIXGATE_CONTROL_PORT=23460\n", want: "must differ"},
		{name: "collides sub", masterEnv: "MIXGATE_SUB_PORT=23461\nMIXGATE_CONTROL_PORT=23461\n", want: "must differ"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setupConfigEnv(t, tc.masterEnv, "")
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}
}
