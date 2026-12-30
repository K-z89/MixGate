package api

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"mixgate/internal/auth"
	"mixgate/internal/crypto"
	"mixgate/internal/database"
	"mixgate/internal/middleware"
	"mixgate/internal/telegrambot"
)

const (
	StepUpPasswordHeader = "X-Step-Up-Password"
	StepUpTOTPHeader     = "X-Step-Up-TOTP"
)

func (s *Server) requireStepUp(w http.ResponseWriter, r *http.Request) bool {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok || admin == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"error":            "step-up authentication required",
			"step_up_required": true,
		})
		return false
	}
	ip := auth.ClientIP(r)
	ipKey := "stepup:ip:" + ip
	userKey := "stepup:user:" + strings.ToLower(strings.TrimSpace(admin.Username))
	if blocked, retryAfter := s.limiter.IsBlockedAny(ipKey, userKey); blocked {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", int(retryAfter.Seconds())+1))
		writeError(w, http.StatusTooManyRequests, "too many failed step-up attempts; try again later")
		return false
	}
	fail := func(totpRequired bool, presented bool) bool {
		banned, banDur := false, time.Duration(0)
		if presented {
			banned, banDur = s.limiter.RecordFailureAll(ipKey, userKey)
		}
		adminID := admin.ID
		_ = s.store.InsertAuditLog(r.Context(), &adminID, "auth.stepup_failed", "admin", fmt.Sprintf("%d", admin.ID), ip, map[string]any{
			"path":          r.URL.Path,
			"totp_required": totpRequired,
			"banned":        banned,
		})
		if banned {
			w.Header().Set("Retry-After", fmt.Sprintf("%d", int(banDur.Seconds())+1))
			writeError(w, http.StatusTooManyRequests, "too many failed step-up attempts; temporarily banned")
			return false
		}
		body := map[string]any{
			"error":            "step-up authentication required",
			"step_up_required": true,
		}
		if totpRequired {
			body["totp_required"] = true
		}
		writeJSON(w, http.StatusUnauthorized, body)
		return false
	}
	password := r.Header.Get(StepUpPasswordHeader)
	if password == "" {
		return fail(admin.TOTPEnabled, false)
	}
	passOK, err := crypto.VerifyPassword(password, admin.PasswordHash)
	if err != nil || !passOK {
		return fail(admin.TOTPEnabled, true)
	}
	if admin.TOTPEnabled {
		code := strings.TrimSpace(r.Header.Get(StepUpTOTPHeader))
		if code == "" {
			return fail(true, false)
		}
		secret, decErr := s.store.Encryptor().Decrypt(admin.TOTPSecretEnc)
		if decErr != nil || !auth.VerifyTOTPCodeOnce(secret, code, time.Now().UTC(), fmt.Sprintf("admin:%d", admin.ID)) {
			return fail(true, true)
		}
	}
	s.limiter.ResetAll(ipKey, userKey)
	return true
}

func (s *Server) storedBackupPassphrase(r *http.Request) (string, error) {
	passphrase, _, err := s.store.GetSetting(r.Context(), telegrambot.KeyBackupPassphrase)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			return "", nil
		}
		return "", err
	}
	return passphrase, nil
}
