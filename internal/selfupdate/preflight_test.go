package selfupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPreflightMissingHelperSudoAndUntrusted(t *testing.T) {
	dir := t.TempDir()
	missing := CheckPreflight(PreflightOptions{
		HelperPath: filepath.Join(dir, "no-helper"),
		TargetTag:  "v1.2.3",
		LookPath:   func(string) (string, error) { return "/usr/bin/sudo", nil },
		Euid:       func() int { return 1000 },
	})
	if missing.Ready || missing.Code != CodeHelperMissing {
		t.Fatalf("missing helper preflight = %+v", missing)
	}
	if !strings.Contains(missing.Remediation, "mix update v1.2.3") || !strings.Contains(missing.Remediation, "sha256sum -c") {
		t.Fatalf("remediation must be exact and checksum-verified: %q", missing.Remediation)
	}
	helper := filepath.Join(dir, "helper")
	if err := os.WriteFile(helper, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	noSudo := CheckPreflight(PreflightOptions{
		HelperPath: helper,
		TargetTag:  "v1.2.3",
		LookPath:   func(string) (string, error) { return "", errors.New("not found") },
		Euid:       func() int { return os.Geteuid() },
	})
	if noSudo.Ready || (noSudo.Code != CodeSudoMissing && noSudo.Code != CodeHelperUntrusted) {
		t.Fatalf("no-sudo preflight = %+v", noSudo)
	}
	if err := os.Chmod(helper, 0o777); err != nil {
		t.Fatal(err)
	}
	untrusted := CheckPreflight(PreflightOptions{
		HelperPath: helper,
		TargetTag:  "v1.2.3",
		LookPath:   func(string) (string, error) { return "/usr/bin/sudo", nil },
		Euid:       func() int { return 1000 },
	})
	if untrusted.Ready || untrusted.Code != CodeHelperUntrusted || !untrusted.HelperWritableByNonRoot {
		t.Fatalf("untrusted helper preflight = %+v", untrusted)
	}
}

func TestPreflightSelfHealsStagingAndHelperExecutableBit(t *testing.T) {
	dir := t.TempDir()
	helper := filepath.Join(dir, "helper")
	if err := os.WriteFile(helper, []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	staging := filepath.Join(dir, "staging")
	if err := os.MkdirAll(staging, 0o755); err != nil {
		t.Fatal(err)
	}
	pf := CheckPreflight(PreflightOptions{
		HelperPath: helper,
		TargetTag:  "v1.2.3",
		StagingDir: staging,
		LookPath:   func(string) (string, error) { return "/usr/bin/sudo", nil },
		Euid:       func() int { return os.Geteuid() },
	})
	info, err := os.Stat(helper)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o111 == 0 {
		t.Fatalf("helper executable bit was not self-healed: %v", info.Mode())
	}
	stInfo, err := os.Stat(staging)
	if err != nil {
		t.Fatal(err)
	}
	if stInfo.Mode().Perm() != 0o700 {
		t.Fatalf("staging dir mode = %v, want 0700", stInfo.Mode())
	}
	if len(pf.SelfHealed) == 0 {
		t.Fatalf("expected self-heal record, got %+v", pf)
	}
}

func TestApplyUpdateHelperDetachedFromRequestContext(t *testing.T) {
	payload := []byte("binary")
	sum := sha256.Sum256(payload)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var helperCtxErr error
	err := ApplyUpdate(ctx, UpdateOptions{
		BinaryName:     "mixgate-master",
		TargetVersion:  "v1.2.3",
		ExpectedSHA256: hex.EncodeToString(sum[:]),
		ExecutablePath: "/usr/local/bin/mixgate-master",
		IsNonRoot:      func() bool { return true },
		ExecCommand: func(helperCtx context.Context, name string, args ...string) ([]byte, error) {
			helperCtxErr = helperCtx.Err()
			return []byte("MIXGATE_UPDATE_RESTART_SCHEDULED v1.2.3"), nil
		},
	})
	if err != nil {
		t.Fatalf("ApplyUpdate with cancelled request ctx: %v", err)
	}
	if helperCtxErr != nil {
		t.Fatalf("helper ctx must survive request cancellation, got %v", helperCtxErr)
	}
}

func TestApplyUpdatePreflightBlocksBeforeHelperExec(t *testing.T) {
	payload := []byte("binary")
	sum := sha256.Sum256(payload)
	called := false
	err := ApplyUpdate(context.Background(), UpdateOptions{
		BinaryName:     "mixgate-master",
		TargetVersion:  "v1.2.3",
		ExpectedSHA256: hex.EncodeToString(sum[:]),
		ExecutablePath: "/usr/local/bin/mixgate-master",
		IsNonRoot:      func() bool { return true },
		PreflightCheck: func() Preflight {
			return Preflight{Code: CodeHelperMissing, Message: "helper missing", Remediation: RemediationCommand("v1.2.3")}
		},
		ExecCommand: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			called = true
			return nil, nil
		},
	})
	if called {
		t.Fatal("helper must not run when preflight fails")
	}
	ue := AsUpdateError(err)
	if ue == nil || ue.Code != CodeHelperMissing || !strings.Contains(ue.Remediation, "mix update v1.2.3") {
		t.Fatalf("expected typed helper_missing error, got %v", err)
	}
}

func TestApplyUpdateVerifyFailureRollsBack(t *testing.T) {
	newPayload := []byte("#!/bin/sh\necho broken\n")
	sum := sha256.Sum256(newPayload)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1.2.3/node_mix-linux-amd64" {
			_, _ = w.Write(newPayload)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	dir := t.TempDir()
	exePath := filepath.Join(dir, "node_mix")
	if err := os.WriteFile(exePath, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	err := ApplyUpdate(context.Background(), UpdateOptions{
		BinaryName:     "node_mix",
		TargetVersion:  "v1.2.3",
		ExpectedSHA256: hex.EncodeToString(sum[:]),
		ExecutablePath: exePath,
		ReleaseBaseURL: srv.URL,
		GOARCH:         "amd64",
		HTTPClient:     srv.Client(),
		VerifyInstalled: func(ctx context.Context, path string) error {
			return fmt.Errorf("version mismatch")
		},
	})
	ue := AsUpdateError(err)
	if ue == nil || ue.Code != CodeRolledBack {
		t.Fatalf("expected rolled_back error, got %v", err)
	}
	got, readErr := os.ReadFile(exePath)
	if readErr != nil || string(got) != "old-binary" {
		t.Fatalf("rollback did not restore old binary: %q %v", got, readErr)
	}
}

func TestRemediationCommandLatestAndInvalid(t *testing.T) {
	if cmd := RemediationCommand("not-a-tag"); !strings.Contains(cmd, "releases/latest/download") || !strings.Contains(cmd, "mix update latest") {
		t.Fatalf("latest remediation = %q", cmd)
	}
}
