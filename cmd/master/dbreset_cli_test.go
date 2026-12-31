package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mixgate/internal/crypto"
	"mixgate/internal/models"
)

func TestCLIResetDBRequiresConfirmationAndResets(t *testing.T) {
	cfg := testCLIConfig(t)
	cfg.PanelPort = 0
	ctx := context.Background()
	store, err := openStoreForCLI(cfg)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	hash, err := crypto.HashPassword("SuperPass123!")
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if _, err := store.CreateAdmin(ctx, &models.Admin{
		Username:     "super",
		PasswordHash: hash,
		Role:         models.RoleSuperAdmin,
		CustomPath:   "/superpath",
		Enabled:      true,
	}); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	if err := store.SetSetting(ctx, "panel_domain", "panel.example.com", false); err != nil {
		t.Fatalf("set setting: %v", err)
	}
	_ = store.Close()

	var out bytes.Buffer
	if err := runCLI(cfg, []string{"reset-db"}, &out); err == nil {
		t.Fatal("reset-db without typed confirmation must fail")
	}
	store, err = openStoreForCLI(cfg)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	if _, err := store.GetAdminByUsername(ctx, "super"); err != nil {
		t.Fatalf("admin must survive unconfirmed reset-db: %v", err)
	}
	_ = store.Close()

	out.Reset()
	if err := runCLI(cfg, []string{"reset-db", "--confirm", "RESET DATABASE"}, &out); err != nil {
		t.Fatalf("reset-db failed: %v\n%s", err, out.String())
	}
	output := out.String()
	for _, want := range []string{"Pre-reset encrypted backup", "Database reset complete", "Username       : admin", "Password       :", "wallet.db"} {
		if !strings.Contains(output, want) {
			t.Fatalf("reset-db output missing %q:\n%s", want, output)
		}
	}
	backups, err := filepath.Glob(filepath.Join(cfg.DataDir, "backups", "pre-reset-*.mgbak"))
	if err != nil || len(backups) != 1 {
		t.Fatalf("expected one pre-reset backup, got %v, err = %v", backups, err)
	}
	if info, err := os.Stat(backups[0]); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("backup stat = %v, err = %v", info, err)
	}
	store, err = openStoreForCLI(cfg)
	if err != nil {
		t.Fatalf("reopen store after reset: %v", err)
	}
	defer store.Close()
	admins, err := store.ListAdmins(ctx)
	if err != nil || len(admins) != 1 || admins[0].Username != "admin" {
		t.Fatalf("admins after CLI reset = %+v, err = %v", admins, err)
	}
	if got := store.GetSettingOrDefault(ctx, "panel_domain", "gone"); got != "gone" {
		t.Fatalf("old setting survived CLI reset: %q", got)
	}
}
