package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"mixgate/internal/auth"
	"mixgate/internal/telegrambot"
)

func doStepUpRequest(handler http.Handler, method, path string, cookies []*http.Cookie, csrf string, payload any, password string, totpCode string) *httptest.ResponseRecorder {
	var bodyBytes []byte
	if payload != nil {
		bodyBytes, _ = json.Marshal(payload)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	if password != "" {
		req.Header.Set(StepUpPasswordHeader, password)
	}
	if totpCode != "" {
		req.Header.Set(StepUpTOTPHeader, totpCode)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestStepUpRequiredForBackupAndTelegramOperations(t *testing.T) {
	_, store, handler, superPath, _ := setupPhase2Server(t)
	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")

	download := superPath + "/api/settings/backup/download"
	if rec := doStepUpRequest(handler, http.MethodGet, download, cookies, csrf, nil, "", ""); rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "step_up_required") {
		t.Fatalf("download without step-up must be 401 step_up_required, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doStepUpRequest(handler, http.MethodGet, download, cookies, csrf, nil, "WrongPass123!", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("download with wrong step-up password must be 401, got %d %s", rec.Code, rec.Body.String())
	}
	rec := doStepUpRequest(handler, http.MethodGet, download, cookies, csrf, nil, "SuperPass123!", "")
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Body.String(), "MGBAK") {
		t.Fatalf("download with correct step-up must return backup, got %d", rec.Code)
	}

	passphrasePath := superPath + "/api/settings/backup/passphrase"
	if rec := doStepUpRequest(handler, http.MethodPut, passphrasePath, cookies, csrf, map[string]any{"passphrase": "attacker-known-passphrase"}, "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("passphrase update without step-up must be 401, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doStepUpRequest(handler, http.MethodPut, passphrasePath, cookies, csrf, map[string]any{"passphrase": ""}, "SuperPass123!", ""); rec.Code != http.StatusOK {
		t.Fatalf("passphrase clear with step-up must succeed, got %d %s", rec.Code, rec.Body.String())
	}

	telegramSettings := superPath + "/api/settings/telegram"
	if rec := doStepUpRequest(handler, http.MethodPut, telegramSettings, cookies, csrf, map[string]any{"tg_enabled": false}, "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("telegram settings update without step-up must be 401, got %d %s", rec.Code, rec.Body.String())
	}

	sendBackup := superPath + "/api/settings/telegram/backup-now"
	if rec := doStepUpRequest(handler, http.MethodPost, sendBackup, cookies, csrf, nil, "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("telegram send-backup without step-up must be 401, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doStepUpRequest(handler, http.MethodPost, sendBackup, cookies, csrf, nil, "SuperPass123!", ""); rec.Code != http.StatusConflict {
		t.Fatalf("telegram send-backup without backup passphrase must fail closed with 409, got %d %s", rec.Code, rec.Body.String())
	}

	restore := superPath + "/api/settings/backup/restore"
	if rec := doStepUpRequest(handler, http.MethodPost, restore, cookies, csrf, nil, "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("restore without step-up must be 401 before body handling, got %d %s", rec.Code, rec.Body.String())
	}

	if err := store.SetSetting(context.Background(), telegrambot.KeyBackupPassphrase, "stored-passphrase-123", true); err != nil {
		t.Fatalf("set stored passphrase: %v", err)
	}
	if _, err := store.DB().ExecContext(context.Background(), "UPDATE settings SET value_enc = ? WHERE key = ?", "corrupted-ciphertext", telegrambot.KeyBackupPassphrase); err != nil {
		t.Fatalf("corrupt stored passphrase: %v", err)
	}
	if rec := doStepUpRequest(handler, http.MethodGet, download, cookies, csrf, nil, "SuperPass123!", ""); rec.Code != http.StatusInternalServerError {
		t.Fatalf("undecryptable stored passphrase must fail closed, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestStepUpRequiresTOTPWhenEnabled(t *testing.T) {
	_, store, handler, superPath, _ := setupPhase2Server(t)
	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")
	ctx := context.Background()
	admin, err := store.GetAdminByUsername(ctx, "super")
	if err != nil {
		t.Fatalf("get super: %v", err)
	}
	secret := "JBSWY3DPEHPK3PXP"
	secretEnc, err := store.Encryptor().Encrypt(secret)
	if err != nil {
		t.Fatalf("encrypt totp secret: %v", err)
	}
	if err := store.UpdateAdminTOTP(ctx, admin.ID, secretEnc, true); err != nil {
		t.Fatalf("enable totp: %v", err)
	}
	download := superPath + "/api/settings/backup/download"
	rec := doStepUpRequest(handler, http.MethodGet, download, cookies, csrf, nil, "SuperPass123!", "")
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "totp_required") {
		t.Fatalf("password-only step-up with TOTP enabled must be 401 totp_required, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doStepUpRequest(handler, http.MethodGet, download, cookies, csrf, nil, "SuperPass123!", "000000"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong TOTP step-up must be 401, got %d %s", rec.Code, rec.Body.String())
	}
	code, err := auth.GenerateTOTPCode(secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("generate totp: %v", err)
	}
	if rec := doStepUpRequest(handler, http.MethodGet, download, cookies, csrf, nil, "SuperPass123!", code); rec.Code != http.StatusOK {
		t.Fatalf("password+TOTP step-up must succeed, got %d %s", rec.Code, rec.Body.String())
	}
}
