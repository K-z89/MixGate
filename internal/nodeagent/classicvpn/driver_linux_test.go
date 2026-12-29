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

func TestWave3BLinuxDriverManagedScanStopAllowlistAndRollback(t *testing.T) {
	root := t.TempDir()
	drv := &LinuxDriver{}
	orphan := filepath.Join(root, "etc", "openvpn", "server", "mixgate-42.users")
	admin := filepath.Join(root, "etc", "openvpn", "server", "other.conf")
	chap := filepath.Join(root, "etc", "ppp", "chap-secrets")
	if err := drv.ApplyFiles([]RenderedFile{
		{Path: orphan, Content: []byte("alice:secret1\n"), Perm: 0o600},
		{Path: admin, Content: []byte("port 1195\n"), Perm: 0o600},
		{Path: chap, Content: []byte(managedMarker + "\nalice * secret1 *\n"), Perm: 0o600},
	}); err != nil {
		t.Fatal(err)
	}
	managed, err := drv.ManagedFiles(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(managed) != 2 {
		t.Fatalf("managed scan = %v, want orphan users and chap-secrets", managed)
	}
	if err := drv.StopService("not-a-service"); err == nil {
		t.Fatal("unknown stop service accepted")
	}
	if err := drv.StopService("openvpn-server@mixgate-abc"); err == nil {
		t.Fatal("malformed openvpn unit accepted")
	}
	blocked := filepath.Join(root, "etc", "ppp", "blocked")
	if err := os.MkdirAll(blocked, 0o755); err != nil {
		t.Fatal(err)
	}
	first := filepath.Join(root, "etc", "ppp", "first.conf")
	if err := drv.ApplyFiles([]RenderedFile{
		{Path: first, Content: []byte("new\n"), Perm: 0o600},
		{Path: blocked, Content: []byte("x\n"), Perm: 0o600},
	}); err == nil {
		t.Fatal("apply onto directory accepted")
	}
	if _, err := os.Stat(first); !os.IsNotExist(err) {
		t.Fatalf("partial apply not rolled back, stat err = %v", err)
	}
}
