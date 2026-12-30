package backup

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"

	"mixgate/internal/crypto"
	"mixgate/internal/database"

	_ "modernc.org/sqlite"
)

const (
	magic            = "MGBAK"
	formatVersion    = byte(1)
	modeMasterKey    = byte(0)
	modePassphrase   = byte(1)
	saltLength       = 16
	nonceLength      = 12
	headerLength     = len(magic) + 2 + saltLength + nonceLength
	maxRestoreBytes  = 512 << 20
	keyDerivationTag = "mixgate-backup-v1"
)

var (
	ErrInvalidFormat    = errors.New("not a MixGate backup file")
	ErrDecryptFailed    = errors.New("backup decryption failed: wrong passphrase or tampered file")
	ErrIntegrityCheck   = errors.New("restored database failed integrity check")
	ErrInvalidBackupRef = errors.New("invalid backup filename")
)

var backupFilenamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)

func ValidateBackupFilename(name string) error {
	if name == "" || strings.Contains(name, "..") || strings.ContainsAny(name, "/\\\x00") {
		return ErrInvalidBackupRef
	}
	if !backupFilenamePattern.MatchString(name) {
		return ErrInvalidBackupRef
	}
	return nil
}

func ResolveBackupPath(dir string, name string) (string, error) {
	if err := ValidateBackupFilename(name); err != nil {
		return "", err
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("resolve backup directory: %w", err)
	}
	if resolvedDir, err := filepath.EvalSymlinks(absDir); err == nil {
		absDir = resolvedDir
	}
	target := filepath.Join(absDir, name)
	if info, err := os.Lstat(target); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return "", ErrInvalidBackupRef
		}
		resolved, err := filepath.EvalSymlinks(target)
		if err != nil {
			return "", ErrInvalidBackupRef
		}
		target = resolved
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("stat backup file: %w", err)
	}
	rel, err := filepath.Rel(absDir, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", ErrInvalidBackupRef
	}
	return target, nil
}

type Result struct {
	Filename string
	Data     []byte
	SHA256   string
	Created  time.Time
}

func deriveKey(enc *crypto.Encryptor, mode byte, passphrase string, salt []byte) ([]byte, error) {
	if len(passphrase) > 1024 {
		return nil, errors.New("backup passphrase must be between 8 and 1024 characters")
	}
	if mode != modePassphrase && enc == nil {
		return nil, errors.New("backup encryptor is not initialized")
	}
	if mode == modePassphrase {
		if passphrase == "" {
			return nil, errors.New("backup passphrase required")
		}
		return argon2.IDKey([]byte(passphrase), salt, 2, 64*1024, 2, 32), nil
	}
	return enc.DeriveKey(keyDerivationTag, salt)
}

func Seal(enc *crypto.Encryptor, passphrase string, plain []byte) ([]byte, error) {
	mode := modeMasterKey
	if passphrase != "" {
		if len(passphrase) < 8 || len(passphrase) > 1024 {
			return nil, errors.New("backup passphrase must be between 8 and 1024 characters")
		}
		mode = modePassphrase
	}
	salt := make([]byte, saltLength)
	nonce := make([]byte, nonceLength)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate salt: %w", err)
	}
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	key, err := deriveKey(enc, mode, passphrase, salt)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	header := make([]byte, 0, headerLength)
	header = append(header, []byte(magic)...)
	header = append(header, formatVersion, mode)
	header = append(header, salt...)
	header = append(header, nonce...)
	sealed := gcm.Seal(nil, nonce, plain, header[:len(magic)+2+saltLength])
	return append(header, sealed...), nil
}

func Open(enc *crypto.Encryptor, passphrase string, data []byte) ([]byte, error) {
	if len(data) > maxRestoreBytes+headerLength+1024 {
		return nil, ErrInvalidFormat
	}
	if len(data) < headerLength+16 || string(data[:len(magic)]) != magic {
		return nil, ErrInvalidFormat
	}
	if data[len(magic)] != formatVersion {
		return nil, fmt.Errorf("unsupported backup version %d", data[len(magic)])
	}
	mode := data[len(magic)+1]
	if mode != modeMasterKey && mode != modePassphrase {
		return nil, ErrInvalidFormat
	}
	saltStart := len(magic) + 2
	salt := data[saltStart : saltStart+saltLength]
	nonce := data[saltStart+saltLength : headerLength]
	key, err := deriveKey(enc, mode, passphrase, salt)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, nonce, data[headerLength:], data[:saltStart+saltLength])
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return plain, nil
}

func Create(ctx context.Context, store *database.Store, passphrase string) (*Result, error) {
	dir, err := os.MkdirTemp("", "mgbak-")
	if err != nil {
		return nil, fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(dir)

	snapshot := filepath.Join(dir, "snapshot.db")
	if err := store.VacuumInto(ctx, snapshot); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(snapshot)
	if err != nil {
		return nil, fmt.Errorf("read snapshot: %w", err)
	}

	var zipped bytes.Buffer
	gz := gzip.NewWriter(&zipped)
	if _, err := gz.Write(raw); err != nil {
		return nil, fmt.Errorf("compress snapshot: %w", err)
	}
	if err := gz.Close(); err != nil {
		return nil, fmt.Errorf("finalize compression: %w", err)
	}

	sealed, err := Seal(store.Encryptor(), passphrase, zipped.Bytes())
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(sealed)
	now := time.Now().UTC()
	return &Result{
		Filename: fmt.Sprintf("mixgate-%s.mgbak", now.Format("20060102-150405")),
		Data:     sealed,
		SHA256:   hex.EncodeToString(sum[:]),
		Created:  now,
	}, nil
}

func Restore(ctx context.Context, store *database.Store, passphrase string, data []byte) error {
	zipped, err := Open(store.Encryptor(), passphrase, data)
	if err != nil {
		return err
	}
	gz, err := gzip.NewReader(bytes.NewReader(zipped))
	if err != nil {
		return fmt.Errorf("decompress backup: %w", err)
	}
	raw, err := io.ReadAll(io.LimitReader(gz, maxRestoreBytes+1))
	if err != nil {
		return fmt.Errorf("decompress backup: %w", err)
	}
	if len(raw) > maxRestoreBytes {
		return fmt.Errorf("%w: decompressed backup exceeds maximum size", ErrIntegrityCheck)
	}

	dir, err := os.MkdirTemp("", "mgrestore-")
	if err != nil {
		return fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(dir)
	candidate := filepath.Join(dir, "candidate.db")
	if err := os.WriteFile(candidate, raw, 0o600); err != nil {
		return fmt.Errorf("write candidate: %w", err)
	}

	if err := verifyIntegrity(ctx, candidate); err != nil {
		return err
	}
	return store.RestoreFrom(ctx, candidate)
}

func verifyIntegrity(ctx context.Context, path string) error {
	dsn := url.URL{Scheme: "file", Path: filepath.ToSlash(path), RawQuery: "mode=ro"}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return fmt.Errorf("open candidate: %w", err)
	}
	defer db.Close()
	var result string
	if err := db.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&result); err != nil {
		return fmt.Errorf("%w: %v", ErrIntegrityCheck, err)
	}
	if result != "ok" {
		return fmt.Errorf("%w: %s", ErrIntegrityCheck, result)
	}
	var coreTables int
	coreQuery := "SELECT COUNT(1) FROM sqlite_master WHERE type = 'table' AND name IN ('admins', 'settings', 'nodes', 'inbounds', 'clients')"
	if err := db.QueryRowContext(ctx, coreQuery).Scan(&coreTables); err != nil || coreTables != 5 {
		return fmt.Errorf("%w: missing core tables", ErrIntegrityCheck)
	}
	fkRows, err := db.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return fmt.Errorf("%w: %v", ErrIntegrityCheck, err)
	}
	defer fkRows.Close()
	if fkRows.Next() {
		return fmt.Errorf("%w: foreign key violations", ErrIntegrityCheck)
	}
	if err := fkRows.Err(); err != nil {
		return fmt.Errorf("%w: %v", ErrIntegrityCheck, err)
	}
	return nil
}
