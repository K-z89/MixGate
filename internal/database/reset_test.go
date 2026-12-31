package database

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"mixgate/internal/crypto"
	"mixgate/internal/models"
)

func openResetTestStore(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	key, err := crypto.LoadOrCreateMasterKey("", filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("master key: %v", err)
	}
	enc, err := crypto.NewEncryptor(key)
	if err != nil {
		t.Fatalf("encryptor: %v", err)
	}
	store, err := Open(filepath.Join(dir, "test.db"), enc)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func TestKnownTableNamesCoverCoreAndTempTables(t *testing.T) {
	known, err := KnownTableNames()
	if err != nil {
		t.Fatalf("known tables: %v", err)
	}
	set := make(map[string]bool, len(known))
	for _, name := range known {
		if !reSafeTableName.MatchString(name) {
			t.Fatalf("unsafe known table name %q", name)
		}
		set[name] = true
	}
	for _, want := range []string{
		"schema_migrations", "admins", "settings", "nodes", "inbounds", "clients",
		"audit_logs", "revoked_tokens", "token_revocation_epochs", "tunnel_inbounds",
		"telemetry_snapshots", "inbounds_v2", "outbounds_v110", "tunnels_v5",
	} {
		if !set[want] {
			t.Fatalf("known tables missing %q: %v", want, known)
		}
	}
}

func TestDropTableStatementPerEngine(t *testing.T) {
	sqliteStmt, err := dropTableStatement(EngineSQLite, "admins")
	if err != nil || sqliteStmt != `DROP TABLE IF EXISTS "admins"` {
		t.Fatalf("sqlite drop stmt = %q, err = %v", sqliteStmt, err)
	}
	pgStmt, err := dropTableStatement(EnginePostgres, "admins")
	if err != nil || pgStmt != `DROP TABLE IF EXISTS "admins" CASCADE` {
		t.Fatalf("postgres drop stmt = %q, err = %v", pgStmt, err)
	}
	if _, err := dropTableStatement(EngineSQLite, `admins"; DROP TABLE settings; --`); err == nil {
		t.Fatal("unsafe table name must be rejected")
	}
}

func TestResetToFreshInstallSQLite(t *testing.T) {
	store := openResetTestStore(t)
	ctx := context.Background()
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
	if _, err := store.DB().ExecContext(ctx, "CREATE TABLE keepme (id INTEGER PRIMARY KEY, note TEXT)"); err != nil {
		t.Fatalf("create foreign table: %v", err)
	}
	if _, err := store.DB().ExecContext(ctx, "INSERT INTO keepme (note) VALUES ('still here')"); err != nil {
		t.Fatalf("seed foreign table: %v", err)
	}
	if _, err := store.DB().ExecContext(ctx, "CREATE TABLE inbounds_v2 (id INTEGER PRIMARY KEY)"); err != nil {
		t.Fatalf("create leftover temp table: %v", err)
	}

	if err := store.ResetToFreshInstall(ctx); err != nil {
		t.Fatalf("reset: %v", err)
	}

	count, err := store.CountAdmins(ctx)
	if err != nil || count != 0 {
		t.Fatalf("admins after reset = %d, err = %v", count, err)
	}
	if got := store.GetSettingOrDefault(ctx, "panel_domain", "gone"); got != "gone" {
		t.Fatalf("setting survived reset: %q", got)
	}
	var note string
	if err := store.DB().QueryRowContext(ctx, "SELECT note FROM keepme").Scan(&note); err != nil || note != "still here" {
		t.Fatalf("foreign table must survive reset, note = %q, err = %v", note, err)
	}
	var leftover int
	if err := store.DB().QueryRowContext(ctx, "SELECT COUNT(1) FROM sqlite_master WHERE type = 'table' AND name = 'inbounds_v2'").Scan(&leftover); err != nil || leftover != 0 {
		t.Fatalf("leftover temp table count = %d, err = %v", leftover, err)
	}
	migrationFiles, err := listMigrationFiles()
	if err != nil {
		t.Fatalf("list migrations: %v", err)
	}
	var applied int
	if err := store.DB().QueryRowContext(ctx, "SELECT COUNT(1) FROM schema_migrations").Scan(&applied); err != nil {
		t.Fatalf("count applied migrations: %v", err)
	}
	if applied != len(migrationFiles) {
		t.Fatalf("applied migrations = %d, want %d (%s)", applied, len(migrationFiles), strings.Join(migrationFiles, ","))
	}
	var fk int
	if err := store.DB().QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk); err != nil || fk != 1 {
		t.Fatalf("foreign_keys pragma = %d, err = %v", fk, err)
	}
	if _, err := store.CreateAdmin(ctx, &models.Admin{
		Username:     "admin",
		PasswordHash: hash,
		Role:         models.RoleSuperAdmin,
		CustomPath:   "/mg-fresh",
		Enabled:      true,
	}); err != nil {
		t.Fatalf("create admin after reset: %v", err)
	}
	if err := store.ResetToFreshInstall(ctx); err != nil {
		t.Fatalf("second reset must be idempotent: %v", err)
	}
	count, err = store.CountAdmins(ctx)
	if err != nil || count != 0 {
		t.Fatalf("admins after second reset = %d, err = %v", count, err)
	}
}
