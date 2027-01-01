package dbreset

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"mixgate/internal/backup"
	"mixgate/internal/database"
	"mixgate/internal/initialadmin"
)

const ConfirmationPhrase = "RESET DATABASE"

var (
	ErrConfirmationMismatch = errors.New("typed confirmation does not match")
	ErrBackupFailed         = errors.New("pre-reset backup failed; database was not reset")
	ErrResetFailed          = errors.New("database reset failed after pre-reset backup")
)

type Options struct {
	BackupDir       string
	Passphrase      string
	Source          string
	ActorUsername   string
	ActorAdminID    *int64
	IPAddress       string
	Confirmation    string
	BackupCreateFn  func(ctx context.Context, store *database.Store, passphrase string) (*backup.Result, error)
	BackupWriteFile func(path string, data []byte) error
}

type Result struct {
	Engine         string
	BackupFilename string
	BackupPath     string
	BackupSHA256   string
	BackupBytes    int
	Credentials    *initialadmin.Credentials
}

func Reset(ctx context.Context, store *database.Store, opts Options) (*Result, error) {
	if strings.TrimSpace(opts.Confirmation) != ConfirmationPhrase {
		return nil, ErrConfirmationMismatch
	}
	if strings.TrimSpace(opts.BackupDir) == "" {
		return nil, fmt.Errorf("%w: backup directory is required", ErrBackupFailed)
	}
	source := strings.TrimSpace(opts.Source)
	if source == "" {
		source = "unknown"
	}
	actor := strings.TrimSpace(opts.ActorUsername)
	if actor == "" {
		actor = "system"
	}
	ip := strings.TrimSpace(opts.IPAddress)
	if ip == "" {
		ip = "127.0.0.1"
	}
	if err := store.InsertAuditLog(ctx, opts.ActorAdminID, "database.reset_requested", "database", "main", ip, map[string]any{
		"source":         source,
		"actor_username": actor,
		"engine":         store.Engine(),
	}); err != nil {
		return nil, fmt.Errorf("%w: record pre-reset audit log: %v", ErrBackupFailed, err)
	}
	if err := os.MkdirAll(opts.BackupDir, 0o700); err != nil {
		return nil, fmt.Errorf("%w: create backup directory: %v", ErrBackupFailed, err)
	}
	createFn := opts.BackupCreateFn
	if createFn == nil {
		createFn = backup.Create
	}
	bak, err := createFn(ctx, store, opts.Passphrase)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBackupFailed, err)
	}
	if bak == nil || len(bak.Data) == 0 {
		return nil, fmt.Errorf("%w: backup is empty", ErrBackupFailed)
	}
	if _, err := backup.Open(store.Encryptor(), opts.Passphrase, bak.Data); err != nil {
		return nil, fmt.Errorf("%w: backup verification failed: %v", ErrBackupFailed, err)
	}
	backupName := "pre-reset-" + bak.Filename
	backupPath, err := backup.ResolveBackupPath(opts.BackupDir, backupName)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve backup path: %v", ErrBackupFailed, err)
	}
	writeFn := opts.BackupWriteFile
	if writeFn == nil {
		writeFn = func(path string, data []byte) error {
			return os.WriteFile(path, data, 0o600)
		}
	}
	if err := writeFn(backupPath, bak.Data); err != nil {
		return nil, fmt.Errorf("%w: write backup file: %v", ErrBackupFailed, err)
	}
	written, err := os.ReadFile(backupPath)
	if err != nil {
		return nil, fmt.Errorf("%w: read back backup file: %v", ErrBackupFailed, err)
	}
	sum := sha256.Sum256(written)
	writtenSHA := hex.EncodeToString(sum[:])
	if writtenSHA != bak.SHA256 || len(written) != len(bak.Data) {
		return nil, fmt.Errorf("%w: backup file integrity mismatch after write", ErrBackupFailed)
	}
	result := &Result{
		Engine:         store.Engine(),
		BackupFilename: filepath.Base(backupPath),
		BackupPath:     backupPath,
		BackupSHA256:   bak.SHA256,
		BackupBytes:    len(bak.Data),
	}
	if err := store.ResetToFreshInstall(ctx); err != nil {
		return result, fmt.Errorf("%w: %v", ErrResetFailed, err)
	}
	creds, created, err := initialadmin.CreateIfNone(ctx, store, source)
	if err != nil {
		return result, fmt.Errorf("%w: create initial admin: %v", ErrResetFailed, err)
	}
	if !created || creds == nil {
		return result, fmt.Errorf("%w: initial admin was not created", ErrResetFailed)
	}
	result.Credentials = creds
	if err := initialadmin.InvalidatePriorSessions(ctx, store, creds.AdminID); err != nil {
		return result, fmt.Errorf("%w: invalidate prior sessions: %v", ErrResetFailed, err)
	}
	auditDetails := map[string]any{
		"source":             source,
		"actor_username":     actor,
		"engine":             result.Engine,
		"backup_filename":    result.BackupFilename,
		"backup_sha256":      result.BackupSHA256,
		"backup_bytes":       result.BackupBytes,
		"new_admin_username": creds.Username,
		"new_custom_path":    creds.CustomPath,
	}
	if opts.ActorAdminID != nil {
		auditDetails["actor_admin_id"] = *opts.ActorAdminID
	}
	if err := store.InsertAuditLog(ctx, nil, "database.reset", "database", "main", ip, auditDetails); err != nil {
		return result, fmt.Errorf("%w: record reset audit log: %v", ErrResetFailed, err)
	}
	return result, nil
}
