package backup

import (
	"strings"
	"testing"
)

func TestBackupPassphraseAndNilEncryptorGuards(t *testing.T) {
	longPassphrase := strings.Repeat("a", 1025)
	if _, err := Seal(nil, longPassphrase, []byte("plain")); err == nil {
		t.Fatal("expected oversized passphrase rejection")
	}
	sealed, err := Seal(nil, "correct horse battery staple", []byte("plain"))
	if err != nil {
		t.Fatalf("Seal with passphrase and nil encryptor: %v", err)
	}
	if _, err := Open(nil, longPassphrase, sealed); err == nil {
		t.Fatal("expected oversized passphrase rejection on open")
	}
	if _, err := Seal(nil, "", []byte("plain")); err == nil {
		t.Fatal("expected nil encryptor rejection in master-key mode")
	}
}
