//go:build linux

package classicvpn

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"time"
)

type LinuxDriver struct{}

func NewDefaultDriver() Driver {
	return &LinuxDriver{}
}

func (d *LinuxDriver) ApplyFiles(files []RenderedFile) error {
	type previous struct {
		path    string
		content []byte
		perm    os.FileMode
		existed bool
	}
	snapshots := make([]previous, 0, len(files))
	for _, f := range files {
		content, err := os.ReadFile(f.Path)
		if err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("read existing %s before apply: %w", f.Path, err)
		}
		snap := previous{path: f.Path, existed: err == nil}
		if err == nil {
			snap.content = content
			snap.perm = 0o600
			if info, statErr := os.Stat(f.Path); statErr == nil {
				snap.perm = info.Mode().Perm()
			}
		}
		snapshots = append(snapshots, snap)
	}
	for i, f := range files {
		if err := writeFileAtomic(f.Path, f.Content, f.Perm); err != nil {
			var rollbackErrs []error
			for j := i; j >= 0; j-- {
				snap := snapshots[j]
				if snap.existed {
					if rbErr := writeFileAtomic(snap.path, snap.content, snap.perm); rbErr != nil {
						rollbackErrs = append(rollbackErrs, rbErr)
					}
				} else if rbErr := os.Remove(snap.path); rbErr != nil && !os.IsNotExist(rbErr) {
					rollbackErrs = append(rollbackErrs, rbErr)
				}
			}
			if len(rollbackErrs) > 0 {
				return errors.Join(append([]error{err}, rollbackErrs...)...)
			}
			return err
		}
	}
	return nil
}

func (d *LinuxDriver) ReadFile(path string) ([]byte, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fs.ErrNotExist
		}
		return nil, err
	}
	return content, nil
}

func (d *LinuxDriver) ManagedFiles(root string) ([]string, error) {
	var out []string
	for _, dir := range managedCandidateDirs(root) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, fmt.Errorf("scan managed dir %s: %w", dir, err)
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			path := filepath.Join(dir, entry.Name())
			info, err := os.Lstat(path)
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			var content []byte
			if entry.Name() == "ipsec.conf" || entry.Name() == "ipsec.secrets" || entry.Name() == "xl2tpd.conf" || entry.Name() == "chap-secrets" {
				raw, err := os.ReadFile(path)
				if err != nil {
					return nil, fmt.Errorf("read managed candidate %s: %w", path, err)
				}
				content = raw
			}
			if isManagedPath(root, path, content) {
				out = append(out, path)
			}
		}
	}
	sort.Strings(out)
	return out, nil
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
	var errs []error
	for _, path := range paths {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("remove %s: %w", path, err))
			continue
		}
		if err := syncDir(filepath.Dir(path)); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func serviceUnit(service string) (string, bool) {
	switch service {
	case "strongswan", "swanctl":
		return "strongswan-starter", true
	case "xl2tpd":
		return "xl2tpd", true
	default:
		if _, ok := inboundIDFromService(service); ok {
			return service, true
		}
		return "", false
	}
}

func (d *LinuxDriver) StopService(service string) error {
	unit, ok := serviceUnit(service)
	if !ok {
		return fmt.Errorf("classicvpn stop service %q is not allowlisted", service)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	systemctl, err := exec.LookPath("systemctl")
	if err != nil {
		return fmt.Errorf("systemctl binary not found: %w", err)
	}
	if out, err := exec.CommandContext(ctx, systemctl, "stop", unit).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl stop %s: %w: %s", unit, err, string(out))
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
	case service == "strongswan" || service == "xl2tpd" || isOpenVPNUnit(service):
		unit, _ := serviceUnit(service)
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

func isOpenVPNUnit(service string) bool {
	_, ok := inboundIDFromService(service)
	return ok
}
