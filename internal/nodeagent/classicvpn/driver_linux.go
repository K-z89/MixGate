//go:build linux

package classicvpn

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"time"
)

type LinuxDriver struct{}

func NewDefaultDriver() Driver {
	return &LinuxDriver{}
}

var openVPNUnitRe = regexp.MustCompile(`^openvpn-server@mixgate-[0-9]+$`)

func (d *LinuxDriver) ApplyFiles(files []RenderedFile) error {
	for _, f := range files {
		if err := writeFileAtomic(f.Path, f.Content, f.Perm); err != nil {
			return err
		}
	}
	return nil
}

func writeFileAtomic(target string, content []byte, perm os.FileMode) error {
	if perm == 0 {
		perm = 0o600
	}
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create dir %s: %w", dir, err)
	}
	tmpFile, err := os.CreateTemp(dir, ".mixgate-classicvpn-*")
	if err != nil {
		return fmt.Errorf("create temp in %s: %w", dir, err)
	}
	tmpPath := tmpFile.Name()
	cleanup := func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
	}
	if _, err := tmpFile.Write(content); err != nil {
		cleanup()
		return fmt.Errorf("write temp for %s: %w", target, err)
	}
	if err := tmpFile.Chmod(perm); err != nil {
		cleanup()
		return fmt.Errorf("chmod temp for %s: %w", target, err)
	}
	if err := tmpFile.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("fsync temp for %s: %w", target, err)
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temp for %s: %w", target, err)
	}
	if err := os.Rename(tmpPath, target); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("rename to %s: %w", target, err)
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open dir %s for fsync: %w", dir, err)
	}
	defer f.Close()
	if err := f.Sync(); err != nil {
		return fmt.Errorf("fsync dir %s: %w", dir, err)
	}
	return nil
}

func (d *LinuxDriver) RemoveFiles(paths []string) error {
	for _, path := range paths {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove %s: %w", path, err)
		}
		if err := syncDir(filepath.Dir(path)); err != nil {
			return err
		}
	}
	return nil
}

func (d *LinuxDriver) ReloadService(service string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	switch {
	case service == "swanctl":
		bin, err := exec.LookPath("swanctl")
		if err != nil {
			return fmt.Errorf("swanctl binary not found: %w", err)
		}
		if out, err := exec.CommandContext(ctx, bin, "--load-all").CombinedOutput(); err != nil {
			return fmt.Errorf("swanctl --load-all: %w: %s", err, string(out))
		}
		return nil
	case service == "strongswan" || service == "xl2tpd" || openVPNUnitRe.MatchString(service):
		unit := service
		if service == "strongswan" {
			unit = "strongswan-starter"
		}
		systemctl, err := exec.LookPath("systemctl")
		if err != nil {
			return fmt.Errorf("systemctl binary not found: %w", err)
		}
		if out, err := exec.CommandContext(ctx, systemctl, "reload-or-restart", unit).CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl reload-or-restart %s: %w: %s", unit, err, string(out))
		}
		return nil
	default:
		return fmt.Errorf("classicvpn reload service %q is not allowlisted", service)
	}
}
