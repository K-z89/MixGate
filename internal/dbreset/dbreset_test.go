package dbreset

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mixgate/internal/backup"
	"mixgate/internal/crypto"
	"mixgate/internal/database"
	"mixgate/internal/models"
)

func setupResetStore(t *testing.T) (*database.Store, string) {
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
	store, err := database.Open(filepath.Join(dir, "test.db"), enc)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	hash, err := crypto.HashPassword("SuperPass123!")
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if _, err := store.CreateAdmin(context.Background(), &models.Admin{
		Username:     "super",
		PasswordHash: hash,
		Role:         models.RoleSuperAdmin,
		CustomPath:   "/superpath",
		Enabled:      true,
	}); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	if err := store.SetSetting(context.Background(), "panel_domain", "panel.example.com", false); err != nil {
		t.Fatalf("set setting: %v", err)
	}
	if err := store.SetSetting(context.Background(), "jwt_secret", "old-jwt-secret-old-jwt-secret-123456", true); err != nil {
		t.Fatalf("set jwt secret: %v", err)
	}
	return store, dir
}

func baseOptions(dir string) Options {
	return Options{
		BackupDir:     filepath.Join(dir, "backups"),
		Source:        "panel",
		ActorUsername: "super",
		IPAddress:     "203.0.113.10",
		Confirmation:  ConfirmationPhrase,
	}
}

func TestResetRejectsWrongConfirmation(t *testing.T) {
	store, dir := setupResetStore(t)
	opts := baseOptions(dir)
	opts.Confirmation = "reset database"
	if _, err := Reset(context.Background(), store, opts); !errors.Is(err, ErrConfirmationMismatch) {
		t.Fatalf("expected ErrConfirmationMismatch, got %v", err)
	}
	if _, err := store.GetAdminByUsername(context.Background(), "super"); err != nil {
		t.Fatalf("admin must survive rejected reset: %v", err)
	}
}

func TestResetAbortsWhenBackupCreateFails(t *testing.T) {
	store, dir := setupResetStore(t)
	opts := baseOptions(dir)
	opts.BackupCreateFn = func(ctx context.Context, store *database.Store, passphrase string) (*backup.Result, error) {
		return nil, errors.New("disk full")
	}
	if _, err := Reset(context.Background(), store, opts); !errors.Is(err, ErrBackupFailed) {
		t.Fatalf("expected ErrBackupFailed, got %v", err)
	}
	if _, err := store.GetAdminByUsername(context.Background(), "super"); err != nil {
		t.Fatalf("admin must survive aborted reset: %v", err)
	}
	if got := store.GetSettingOrDefault(context.Background(), "panel_domain", ""); got != "panel.example.com" {
		t.Fatalf("settings must survive aborted reset, got %q", got)
	}
}

func TestResetAbortsWhenBackupWriteFails(t *testing.T) {
	store, dir := setupResetStore(t)
	opts := baseOptions(dir)
	opts.BackupWriteFile = func(path string, data []byte) error {
		return errors.New("read-only filesystem")
	}
	if _, err := Reset(context.Background(), store, opts); !errors.Is(err, ErrBackupFailed) {
		t.Fatalf("expected ErrBackupFailed, got %v", err)
	}
	if _, err := store.GetAdminByUsername(context.Background(), "super"); err != nil {
		t.Fatalf("admin must survive aborted reset: %v", err)
	}
}

func TestResetSuccessFreshInstallWithBackupAndAudit(t *testing.T) {
	store, dir := setupResetStore(t)
	ctx := context.Background()
	result, err := Reset(ctx, store, baseOptions(dir))
	if err != nil {
		t.Fatalf("reset: %v", err)
	}
	if result.Credentials == nil || result.Credentials.Username != "admin" {
		t.Fatalf("unexpected credentials: %+v", result.Credentials)
	}
	if !strings.HasPrefix(result.BackupFilename, "pre-reset-mixgate-") || !strings.HasSuffix(result.BackupFilename, ".mgbak") {
		t.Fatalf("unexpected backup filename %q", result.BackupFilename)
	}
	info, err := os.Stat(result.BackupPath)
	if err != nil {
		t.Fatalf("stat backup: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("backup permissions = %o, want 600", info.Mode().Perm())
	}
	raw, err := os.ReadFile(result.BackupPath)
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	if _, err := backup.Open(store.Encryptor(), "", raw); err != nil {
		t.Fatalf("pre-reset backup must decrypt with master key: %v", err)
	}

	admins, err := store.ListAdmins(ctx)
	if err != nil || len(admins) != 1 {
		t.Fatalf("admins after reset = %d, err = %v", len(admins), err)
	}
	fresh := admins[0]
	if fresh.Username != "admin" || fresh.Role != models.RoleSuperAdmin || fresh.CustomPath != result.Credentials.CustomPath {
		t.Fatalf("unexpected fresh admin: %+v", fresh)
	}
	ok, err := crypto.VerifyPassword(result.Credentials.Password, fresh.PasswordHash)
	if err != nil || !ok {
		t.Fatalf("initial password must verify, ok = %v, err = %v", ok, err)
	}
	if fresh.TokenVersion <= (1 << 40) {
		t.Fatalf("token version must be randomized for session invalidation, got %d", fresh.TokenVersion)
	}
	if got := store.GetSettingOrDefault(ctx, "panel_domain", "gone"); got != "gone" {
		t.Fatalf("old setting survived reset: %q", got)
	}
	newSecret, _, err := store.GetSetting(ctx, "jwt_secret")
	if err != nil || len(newSecret) < 32 || newSecret == "old-jwt-secret-old-jwt-secret-123456" {
		t.Fatalf("jwt secret must rotate, len = %d, err = %v", len(newSecret), err)
	}
	var epochs int
	if err := store.DB().QueryRowContext(ctx, "SELECT COUNT(1) FROM token_revocation_epochs WHERE admin_id = ?", fresh.ID).Scan(&epochs); err != nil || epochs != 1 {
		t.Fatalf("revocation epochs = %d, err = %v", epochs, err)
	}
	logs, total, err := store.SearchAuditLogs(ctx, "database.reset", 10, 0)
	if err != nil || total < 1 {
		t.Fatalf("audit logs = %d, err = %v", total, err)
	}
	found := false
	for _, log := range logs {
		if log.Action == "database.reset" && strings.Contains(log.DetailsJSON, result.BackupFilename) {
			found = true
			if strings.Contains(log.DetailsJSON, result.Credentials.Password) {
				t.Fatal("audit log must never contain the initial password")
			}
		}
	}
	if !found {
		t.Fatalf("database.reset audit entry with backup filename not found: %+v", logs)
	}
}

func TestResetBackupUsesStoredPassphrase(t *testing.T) {
	store, dir := setupResetStore(t)
	ctx := context.Background()
	opts := baseOptions(dir)
	opts.Passphrase = "correct horse battery staple"
	result, err := Reset(ctx, store, opts)
	if err != nil {
		t.Fatalf("reset: %v", err)
	}
	raw, err := os.ReadFile(result.BackupPath)
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	if _, err := backup.Open(store.Encryptor(), "", raw); err == nil {
		t.Fatal("passphrase backup must not open with master key alone")
	}
	if _, err := backup.Open(store.Encryptor(), opts.Passphrase, raw); err != nil {
		t.Fatalf("passphrase backup must open with passphrase: %v", err)
	}
}
