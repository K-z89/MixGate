package botbundle

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

//go:embed all:*
var Files embed.FS

func shouldSkipPath(rel string) bool {
	cleaned := strings.TrimPrefix(path.Clean(strings.ReplaceAll(rel, "\\", "/")), "/")
	if cleaned == "" || cleaned == "." {
		return true
	}
	if strings.HasPrefix(cleaned, "..") || strings.Contains(cleaned, "/../") {
		return true
	}
	parts := strings.Split(cleaned, "/")
	for _, seg := range parts {
		switch seg {
		case ".git", ".env", ".venv", "venv", "data", "__pycache__", "tests", "test", "node_modules":
			return true
		}
		if strings.HasPrefix(seg, ".env.") {
			return true
		}
	}
	base := parts[len(parts)-1]
	lower := strings.ToLower(base)
	if strings.HasSuffix(lower, ".go") ||
		strings.HasSuffix(lower, ".pyc") ||
		strings.HasSuffix(lower, ".pyo") ||
		strings.HasSuffix(lower, ".pyd") ||
		strings.HasSuffix(lower, ".db") ||
		strings.HasSuffix(lower, ".sqlite") ||
		strings.HasSuffix(lower, ".sqlite3") ||
		strings.HasSuffix(lower, ".log") {
		return true
	}
	return false
}

func HashFS(src fs.FS) (string, error) {
	var paths []string
	err := fs.WalkDir(src, ".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if p != "." && shouldSkipPath(p) {
				return fs.SkipDir
			}
			return nil
		}
		if shouldSkipPath(p) {
			return nil
		}
		paths = append(paths, p)
		return nil
	})
	if err != nil {
		return "", err
	}
	sort.Strings(paths)
	h := sha256.New()
	for _, p := range paths {
		data, rErr := fs.ReadFile(src, p)
		if rErr != nil {
			return "", rErr
		}
		_, _ = h.Write([]byte(p))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write(data)
		_, _ = h.Write([]byte{0})
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if len(sum) > 12 {
		return sum[:12], nil
	}
	return sum, nil
}

func BundleHash() string {
	sum, err := HashFS(Files)
	if err != nil {
		return "unknown"
	}
	return sum
}

func validateSafeRelPath(rel string) (string, error) {
	if strings.Contains(rel, "\\") {
		return "", fmt.Errorf("invalid backslash in bundle path: %q", rel)
	}
	cleaned := path.Clean(rel)
	if cleaned == "." || cleaned == "" || strings.HasPrefix(cleaned, "/") || strings.HasPrefix(cleaned, "..") || strings.Contains(cleaned, "/../") {
		return "", fmt.Errorf("unsafe bundle path: %q", rel)
	}
	return cleaned, nil
}

func atomicWriteFile(dest string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".mixgate-extract-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	success := false
	defer func() {
		if !success {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dest); err != nil {
		return err
	}
	success = true
	return nil
}

func ExtractFS(src fs.FS, destDir string) error {
	if strings.TrimSpace(destDir) == "" {
		return errors.New("destination directory is required")
	}
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(absDest, 0o755); err != nil {
		return err
	}

	return fs.WalkDir(src, ".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == "." {
			return nil
		}
		if shouldSkipPath(p) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		cleaned, err := validateSafeRelPath(p)
		if err != nil {
			return err
		}
		target := filepath.Join(absDest, filepath.FromSlash(cleaned))
		relCheck, err := filepath.Rel(absDest, target)
		if err != nil || strings.HasPrefix(relCheck, "..") || filepath.IsAbs(relCheck) {
			return fmt.Errorf("path traversal blocked: %q", p)
		}
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := fs.ReadFile(src, p)
		if err != nil {
			return err
		}
		mode := os.FileMode(0o644)
		if strings.HasSuffix(strings.ToLower(cleaned), ".sh") {
			mode = 0o755
		}
		return atomicWriteFile(target, data, mode)
	})
}

func ExtractTo(destDir string) error {
	return ExtractFS(Files, destDir)
}
