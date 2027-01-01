package api

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestResetDatabaseEndpointGuardsAndSuccess(t *testing.T) {
	srv, store, handler, superPath, resellerPath := setupPhase2Server(t)
	dataDir := t.TempDir()
	srv.cfg.DataDir = dataDir
	restarted := make(chan struct{}, 1)
	srv.SetRestartFunc(func() {
		select {
		case restarted <- struct{}{}:
		default:
		}
	})
	resetPath := superPath + "/api/settings/database/reset"
	payload := map[string]any{"confirmation": "RESET DATABASE"}

	resellerCookies, resellerCSRF := loginSession(t, handler, resellerPath, "reseller", "ResellerPass123!")
	if rec := doStepUpRequest(handler, http.MethodPost, resellerPath+"/api/settings/database/reset", resellerCookies, resellerCSRF, payload, "ResellerPass123!", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("reseller reset must be 403, got %d %s", rec.Code, rec.Body.String())
	}

	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")
	if rec := doStepUpRequest(handler, http.MethodPost, resetPath, cookies, csrf, payload, "", ""); rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "step_up_required") {
		t.Fatalf("reset without step-up must be 401 step_up_required, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doStepUpRequest(handler, http.MethodPost, resetPath, cookies, csrf, map[string]any{"confirmation": "yes"}, "SuperPass123!", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("reset with wrong typed confirmation must be 400, got %d %s", rec.Code, rec.Body.String())
	}
	if _, err := store.GetAdminByUsername(context.Background(), "super"); err != nil {
		t.Fatalf("super admin must survive rejected resets: %v", err)
	}

	rec := doStepUpRequest(handler, http.MethodPost, resetPath, cookies, csrf, payload, "SuperPass123!", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("reset must succeed, got %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Status          string `json:"status"`
		BackupFilename  string `json:"backup_filename"`
		RestartRequired bool   `json:"restart_required"`
		InitialAdmin    struct {
			Username   string `json:"username"`
			Password   string `json:"password"`
			CustomPath string `json:"custom_path"`
		} `json:"initial_admin"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode reset response: %v", err)
	}
	if resp.Status != "reset" || !resp.RestartRequired || resp.InitialAdmin.Username != "admin" || resp.InitialAdmin.Password == "" || resp.InitialAdmin.CustomPath == "" || resp.InitialAdmin.CustomPath == superPath {
		t.Fatalf("unexpected reset response: %+v", resp)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "backups", resp.BackupFilename)); err != nil {
		t.Fatalf("pre-reset backup must exist on server: %v", err)
	}

	if rec := doAuthedJSON(handler, http.MethodGet, superPath+"/api/auth/me", cookies, csrf, nil); rec.Code == http.StatusOK {
		t.Fatalf("old session must be invalidated after reset, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doAuthedJSON(handler, http.MethodGet, resp.InitialAdmin.CustomPath+"/api/auth/me", cookies, csrf, nil); rec.Code != http.StatusUnauthorized && rec.Code != http.StatusForbidden {
		t.Fatalf("old session must be rejected at the new path after reset, got %d %s", rec.Code, rec.Body.String())
	}
	newCookies, newCSRF := loginSession(t, handler, resp.InitialAdmin.CustomPath, resp.InitialAdmin.Username, resp.InitialAdmin.Password)
	if rec := doAuthedJSON(handler, http.MethodGet, resp.InitialAdmin.CustomPath+"/api/auth/me", newCookies, newCSRF, nil); rec.Code != http.StatusOK {
		t.Fatalf("new initial admin session must work, got %d %s", rec.Code, rec.Body.String())
	}
	logs, _, err := store.SearchAuditLogs(context.Background(), "database.reset", 10, 0)
	if err != nil {
		t.Fatalf("search audit logs: %v", err)
	}
	found := false
	for _, log := range logs {
		if log.Action == "database.reset" {
			found = true
		}
	}
	if !found {
		t.Fatal("database.reset audit entry missing after panel reset")
	}
	select {
	case <-restarted:
	case <-time.After(3 * time.Second):
		t.Fatal("panel restart must be scheduled after database reset")
	}
}
