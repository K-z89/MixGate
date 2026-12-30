package crypto

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestVerifyPasswordRejectsDangerousParams(t *testing.T) {
	hashes := []string{
		"$argon2id$v=19$m=4294967295,t=3,p=2$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaA",
		"$argon2id$v=19$m=65536,t=0,p=2$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaA",
		"$argon2id$v=19$m=65536,t=3,p=0$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaA",
		"$argon2id$v=19$m=65536,t=3,p=2$QQ$QQ",
		"$argon2id$v=19$m=65536,t=3,p=2junk$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaA",
	}
	for _, hash := range hashes {
		if ok, err := VerifyPassword("password123", hash); ok || err == nil {
			t.Fatalf("VerifyPassword(%q) = %v, %v; want rejection", hash, ok, err)
		}
	}
	if _, err := HashPassword(strings.Repeat("a", maxPasswordLength+1)); err == nil {
		t.Fatal("expected oversized password rejection")
	}
	if _, err := RandomTokenHex(-1); err == nil {
		t.Fatal("expected negative token size rejection")
	}
}

func TestLoadOrCreateMasterKeyConcurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "master.key")
	const workers = 16
	keys := make([][]byte, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			keys[idx], errs[idx] = LoadOrCreateMasterKey("", path)
		}(i)
	}
	wg.Wait()
	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("worker %d: %v", i, errs[i])
		}
		if string(keys[i]) != string(keys[0]) {
			t.Fatalf("worker %d got a different master key", i)
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("master key permissions = %o, want 600", info.Mode().Perm())
	}
}

func TestNilEncryptorDoesNotPanic(t *testing.T) {
	var enc *Encryptor
	if _, err := enc.DeriveKey("info", []byte("salt")); err == nil {
		t.Fatal("expected nil encryptor error")
	}
	if _, err := enc.Encrypt("secret"); err == nil {
		t.Fatal("expected nil encryptor error")
	}
	if _, err := enc.Decrypt("secret"); err == nil {
		t.Fatal("expected nil encryptor error")
	}
}
