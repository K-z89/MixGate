package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mixgate/internal/selfupdate"
	"mixgate/internal/version"
)

func waitPanelUpdateState(t *testing.T, env *testEnv, cookies []*http.Cookie, csrf string, want string) PanelUpdateStatus {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		rec := execAuthedReq(t, env.handler, http.MethodGet, env.superPath+"/api/system/panel-version/status", nil, cookies, csrf)
		if rec.Code != http.StatusOK {
			t.Fatalf("status endpoint = %d (%s)", rec.Code, rec.Body.String())
		}
		var status PanelUpdateStatus
		if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil {
			t.Fatalf("decode status: %v", err)
		}
		if status.State == want {
			return status
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("panel update did not reach state %q", want)
	return PanelUpdateStatus{}
}

func TestPanelUpdateAsyncJobErrorSurfacingAndConflict(t *testing.T) {
	env := setupTestEnv(t)
	env.cfg.DataDir = t.TempDir()
	cookies, csrf := loginAs(t, env.handler, env.superPath, env.superUser, env.superPass)
	release := make(chan struct{})
	env.server.panelUpdateRunner = func(ctx context.Context, target string, onStatus func(string, string)) ([]int64, error) {
		onStatus(selfupdate.StatusDownloading, "downloading "+target)
		<-release
		return nil, &selfupdate.UpdateError{
			Code:        selfupdate.CodeSudoersStale,
			Message:     "privileged apply helper /usr/local/libexec/mixgate-apply-update failed: sudo: a password is required",
			Remediation: selfupdate.RemediationCommand(target),
			Err:         errors.New("exit status 1"),
		}
	}
	rec := execAuthedReq(t, env.handler, http.MethodPost, env.superPath+"/api/system/panel-version", map[string]string{"version": "v9.9.9"}, cookies, csrf)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("start update = %d (%s)", rec.Code, rec.Body.String())
	}
	conflict := execAuthedReq(t, env.handler, http.MethodPost, env.superPath+"/api/system/panel-version", map[string]string{"version": "v9.9.8"}, cookies, csrf)
	if conflict.Code != http.StatusConflict {
		t.Fatalf("concurrent update = %d (%s)", conflict.Code, conflict.Body.String())
	}
	close(release)
	status := waitPanelUpdateState(t, env, cookies, csrf, "failed")
	if status.Code != selfupdate.CodeSudoersStale {
		t.Fatalf("status code = %q", status.Code)
	}
	if !strings.Contains(status.Error, "/usr/local/libexec/mixgate-apply-update") || !strings.Contains(status.Error, "password is required") {
		t.Fatalf("full helper error must surface, got %q", status.Error)
	}
	if !strings.Contains(status.Remediation, "mix update v9.9.9") {
		t.Fatalf("remediation must contain exact command, got %q", status.Remediation)
	}
	if status.Preflight == nil {
		t.Fatal("status must include preflight")
	}
	raw, err := os.ReadFile(filepath.Join(env.cfg.DataDir, panelUpdateStatusFile))
	if err != nil {
		t.Fatalf("persisted status: %v", err)
	}
	if !strings.Contains(string(raw), "sudoers_stale") {
		t.Fatalf("persisted status missing code: %s", raw)
	}
}

func TestPanelUpdatePersistedRestartReconcile(t *testing.T) {
	env := setupTestEnv(t)
	env.cfg.DataDir = t.TempDir()
	persisted := PanelUpdateStatus{State: "restarting", TargetVersion: "v9.9.9", CurrentVersion: "v0.0.1"}
	raw, _ := json.Marshal(persisted)
	if err := os.WriteFile(filepath.Join(env.cfg.DataDir, panelUpdateStatusFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	env.server.updateJob = nil
	status := env.server.currentPanelUpdateStatus()
	if status.State != "failed" || status.Code != selfupdate.CodeRolledBack {
		t.Fatalf("interrupted update reconcile = %+v", status)
	}
	if !strings.Contains(status.Remediation, "mix update v9.9.9") {
		t.Fatalf("reconcile remediation = %q", status.Remediation)
	}
	persisted.TargetVersion = version.Version
	raw, _ = json.Marshal(persisted)
	if err := os.WriteFile(filepath.Join(env.cfg.DataDir, panelUpdateStatusFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	env.server.updateJob = nil
	status = env.server.currentPanelUpdateStatus()
	if status.State != "succeeded" {
		t.Fatalf("completed update reconcile = %+v", status)
	}
}

func TestCompareSemverPrereleaseOrdering(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"v1.2.3", "v1.2.3-rc.1", 1},
		{"v1.2.3-rc.1", "v1.2.3", -1},
		{"v1.2.3-rc.2", "v1.2.3-rc.1", 1},
		{"v1.2.3-beta.1", "v1.2.3-rc.1", -1},
		{"v1.2.4-rc.1", "v1.2.3", 1},
		{"v1.2.3", "v1.2.3", 0},
	}
	for _, tc := range cases {
		if got := CompareSemver(tc.a, tc.b); got != tc.want {
			t.Fatalf("CompareSemver(%q,%q)=%d want %d", tc.a, tc.b, got, tc.want)
		}
	}
	annotated := annotateReleases([]ReleaseEntry{{TagName: "v1.2.3-rc.1"}}, "v1.2.3")
	if annotated[0].IsCurrent || annotated[0].Direction != "downgrade" {
		t.Fatalf("prerelease of current release must not be current: %+v", annotated[0])
	}
}
