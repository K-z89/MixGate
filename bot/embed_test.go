package botbundle

import (
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
)

func TestBundleHashDeterministic(t *testing.T) {
	h1 := BundleHash()
	h2 := BundleHash()
	if h1 == "" || h1 == "unknown" || len(h1) != 12 {
		t.Fatalf("unexpected bundle hash: %q", h1)
	}
	if h1 != h2 {
		t.Fatalf("bundle hash not deterministic: %q != %q", h1, h2)
	}
}

func TestExtractToSkipsSensitiveAndGoFiles(t *testing.T) {
	dest := t.TempDir()
	existingEnv := filepath.Join(dest, ".env")
	if err := os.WriteFile(existingEnv, []byte("BOT_TOKEN=keepme\n"), 0o600); err != nil {
		t.Fatalf("write existing .env: %v", err)
	}
	existingDataDir := filepath.Join(dest, "data")
	if err := os.MkdirAll(existingDataDir, 0o755); err != nil {
		t.Fatalf("mkdir data: %v", err)
	}
	existingDB := filepath.Join(existingDataDir, "users.json")
	if err := os.WriteFile(existingDB, []byte(`{"1":{}}`), 0o644); err != nil {
		t.Fatalf("write existing data: %v", err)
	}

	if err := ExtractTo(dest); err != nil {
		t.Fatalf("ExtractTo failed: %v", err)
	}

	if _, err := os.Stat(filepath.Join(dest, "main.py")); err != nil {
		t.Fatalf("expected main.py to be extracted: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dest, "services", "mixgate_api.py")); err != nil {
		t.Fatalf("expected services/mixgate_api.py to be extracted: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dest, "embed.go")); !os.IsNotExist(err) {
		t.Fatalf("expected embed.go to be skipped, got err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(dest, "tests")); !os.IsNotExist(err) {
		t.Fatalf("expected tests/ to be skipped, got err=%v", err)
	}

	envBytes, err := os.ReadFile(existingEnv)
	if err != nil || string(envBytes) != "BOT_TOKEN=keepme\n" {
		t.Fatalf("expected existing .env to be preserved, got %q err=%v", string(envBytes), err)
	}
	dbBytes, err := os.ReadFile(existingDB)
	if err != nil || string(dbBytes) != `{"1":{}}` {
		t.Fatalf("expected existing data/ to be preserved, got %q err=%v", string(dbBytes), err)
	}
}

func TestExtractFSBlocksTraversalAndSkipsSecrets(t *testing.T) {
	mockFS := fstest.MapFS{
		"main.py":                {Data: []byte("print('ok')\n")},
		"embed.go":               {Data: []byte("package botbundle\n")},
		".env":                   {Data: []byte("SECRET=1\n")},
		"data/users.json":        {Data: []byte("{}")},
		"__pycache__/main.pyc":   {Data: []byte("pyc")},
		"sub/helper.py":          {Data: []byte("x = 1\n")},
		"scripts/run.sh":         {Data: []byte("#!/usr/bin/env bash\necho ok\n")},
	}
	dest := t.TempDir()
	if err := ExtractFS(mockFS, dest); err != nil {
		t.Fatalf("ExtractFS failed: %v", err)
	}
	for _, forbidden := range []string{"embed.go", ".env", "data/users.json", "__pycache__/main.pyc"} {
		if _, err := os.Stat(filepath.Join(dest, filepath.FromSlash(forbidden))); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be skipped", forbidden)
		}
	}
	if _, err := os.Stat(filepath.Join(dest, "sub", "helper.py")); err != nil {
		t.Fatalf("expected sub/helper.py to exist: %v", err)
	}
	if _, err := validateSafeRelPath("../escape.py"); err == nil {
		t.Fatalf("expected traversal path to be rejected")
	}
	if _, err := validateSafeRelPath("a/../../escape.py"); err == nil {
		t.Fatalf("expected nested traversal path to be rejected")
	}
}
