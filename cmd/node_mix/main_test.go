package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveRunDataDirLegacyFallback(t *testing.T) {
	standard := t.TempDir()
	legacy := t.TempDir()
	if err := os.WriteFile(filepath.Join(legacy, "agent.json"), []byte("{}"), 0o600); err != nil {
		t.Fatalf("write legacy agent.json: %v", err)
	}
	if got := resolveRunDataDirFrom(standard, standard, legacy); got != legacy {
		t.Fatalf("expected legacy fallback %q, got %q", legacy, got)
	}
	if got := resolveRunDataDirFrom("/custom/dir", standard, legacy); got != "/custom/dir" {
		t.Fatalf("custom data dir must be respected, got %q", got)
	}
	if got := resolveRunDataDirFrom(standard, standard, t.TempDir()); got != standard {
		t.Fatalf("expected standard dir without legacy creds, got %q", got)
	}
	if err := os.WriteFile(filepath.Join(standard, "agent.json"), []byte("{}"), 0o600); err != nil {
		t.Fatalf("write standard agent.json: %v", err)
	}
	if got := resolveRunDataDirFrom(standard, standard, legacy); got != standard {
		t.Fatalf("standard creds must win over legacy, got %q", got)
	}
}
