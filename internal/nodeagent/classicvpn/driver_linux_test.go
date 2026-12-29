//go:build linux

package classicvpn

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWave1LinuxDriverAtomicWrite(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "etc", "ppp", "chap-secrets")
	drv := &LinuxDriver{}
	if err := drv.ApplyFiles([]RenderedFile{{Path: target, Content: []byte("alice * secret *\n"), Perm: 0o600}}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("perm = %o, want 600", info.Mode().Perm())
	}
	content, err := os.ReadFile(target)
	if err != nil || string(content) != "alice * secret *\n" {
		t.Fatalf("content = %q err=%v", string(content), err)
	}
	entries, err := os.ReadDir(filepath.Dir(target))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("temp file left behind: %v", entries)
	}
	if err := drv.ReloadService("not-a-service"); err == nil {
		t.Fatal("unknown reload service accepted")
	}
}
