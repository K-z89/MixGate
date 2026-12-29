package backup

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestResolveBackupPathRejectsTraversalPayloads(t *testing.T) {
	dir := t.TempDir()
	payloads := []string{
		"../../etc/passwd",
		"../secret.mgbak",
		"..\\..\\windows\\win.ini",
		"/etc/passwd",
		"a/b.mgbak",
		"a\\b.mgbak",
		"..",
		".hidden.mgbak",
		"bad\x00name.mgbak",
		"",
		"white space.mgbak",
	}
	for _, payload := range payloads {
		if _, err := ResolveBackupPath(dir, payload); !errors.Is(err, ErrInvalidBackupRef) {
			t.Fatalf("payload %q: expected ErrInvalidBackupRef, got %v", payload, err)
		}
	}
	resolved, err := ResolveBackupPath(dir, "mixgate-20261228-120000.mgbak")
	if err != nil {
		t.Fatalf("valid backup name rejected: %v", err)
	}
	if filepath.Dir(resolved) != dir {
		t.Fatalf("resolved path escaped backup dir: %s", resolved)
	}
}

func TestResolveBackupPathRejectsSymlinkEscape(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.mgbak")
	if err := os.WriteFile(outside, []byte("x"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	link := filepath.Join(dir, "linked.mgbak")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := ResolveBackupPath(dir, "linked.mgbak"); !errors.Is(err, ErrInvalidBackupRef) {
		t.Fatalf("expected symlink rejection, got %v", err)
	}
}

func TestSealRejectsWeakPassphrase(t *testing.T) {
	store := openTestStore(t)
	if _, err := Seal(store.Encryptor(), "short", []byte("payload")); err == nil {
		t.Fatalf("expected weak passphrase rejection")
	}
	sealed, err := Seal(store.Encryptor(), "long-enough-passphrase", []byte("payload"))
	if err != nil {
		t.Fatalf("seal with strong passphrase: %v", err)
	}
	plain, err := Open(store.Encryptor(), "long-enough-passphrase", sealed)
	if err != nil || string(plain) != "payload" {
		t.Fatalf("open sealed payload: plain=%q err=%v", plain, err)
	}
}
