package api

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"mixgate/internal/auth"
	"mixgate/internal/crypto"
	"mixgate/internal/events"
	"mixgate/internal/middleware"
	"mixgate/internal/models"
)

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	TOTPCode string `json:"totp_code"`
}

type changePasswordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

type totpCodeRequest struct {
	Code string `json:"code"`
}

func loginRateLimitKeys(ip string, adminID int64) (string, string) {
	return "ip:" + ip, fmt.Sprintf("user:%d", adminID)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := auth.ClientIP(r)
	ipKey, _ := loginRateLimitKeys(ip, 0)
	if blocked, retryAfter := s.limiter.IsBlocked(ipKey); blocked {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", int(retryAfter.Seconds())+1))
		writeError(w, http.StatusTooManyRequests, "too many failed attempts; try again later")
		return
	}

	routeAdmin, ok := middleware.RouteAdminFromContext(r.Context())
	if !ok {
		http.NotFound(w, r)
		return
	}

	var req loginRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	ipKey, userKey := loginRateLimitKeys(ip, routeAdmin.ID)
	if blocked, retryAfter := s.limiter.IsBlockedAny(ipKey, userKey); blocked {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", int(retryAfter.Seconds())+1))
		writeError(w, http.StatusTooManyRequests, "too many failed attempts; try again later")
		return
	}

	if !routeAdmin.Enabled {
		writeError(w, http.StatusForbidden, "account is disabled")
		return
	}
	if routeAdmin.ExpiresAt != nil && time.Now().UTC().After(*routeAdmin.ExpiresAt) {
		writeError(w, http.StatusForbidden, "account has expired")
		return
	}
	if routeAdmin.Role != models.RoleSuperAdmin && s.store.GetSettingOrDefault(r.Context(), "panel_enabled", "true") == "false" {
		writeError(w, http.StatusServiceUnavailable, "panel is temporarily disabled by super admin")
		return
	}

	usernameMatch := strings.EqualFold(strings.TrimSpace(req.Username), routeAdmin.Username)
	passOK := false
	okPass, err := crypto.VerifyPassword(req.Password, routeAdmin.PasswordHash)
	if usernameMatch && err == nil && okPass {
		passOK = true
	}

	if !usernameMatch || !passOK {
		banned, banDur := s.limiter.RecordFailureAll(ipKey, userKey)
		adminID := routeAdmin.ID
		_ = s.store.InsertAuditLog(r.Context(), &adminID, "auth.login_failed", "admin", fmt.Sprintf("%d", routeAdmin.ID), ip, map[string]any{
			"username": req.Username,
			"banned":   banned,
		})
		if banned {
			if s.events != nil {
				s.events.Publish(events.Event{
					Type:    events.SecurityBan,
					Key:     "ip-" + ip,
					Title:   "Brute-force IP banned",
					Message: fmt.Sprintf("IP %s banned for %s after repeated failed logins on %s", ip, banDur.Round(time.Second), routeAdmin.CustomPath),
					Data:    map[string]any{"ip": ip, "custom_path": routeAdmin.CustomPath, "duration_sec": int(banDur.Seconds())},
				})
			}
			w.Header().Set("Retry-After", fmt.Sprintf("%d", int(banDur.Seconds())+1))
			writeError(w, http.StatusTooManyRequests, "too many failed attempts; temporarily banned")
			return
		}
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	if routeAdmin.TOTPEnabled {
		if strings.TrimSpace(req.TOTPCode) == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error":         "totp code required",
				"totp_required": true,
			})
			return
		}
		secret, err := s.store.Encryptor().Decrypt(routeAdmin.TOTPSecretEnc)
		if err != nil || !auth.VerifyTOTPCodeOnce(secret, req.TOTPCode, time.Now().UTC(), fmt.Sprintf("admin:%d", routeAdmin.ID)) {
			banned, banDur := s.limiter.RecordFailureAll(ipKey, userKey)
			adminID := routeAdmin.ID
			_ = s.store.InsertAuditLog(r.Context(), &adminID, "auth.totp_failed", "admin", fmt.Sprintf("%d", routeAdmin.ID), ip, map[string]any{
				"banned": banned,
			})
			if banned && s.events != nil {
				s.events.Publish(events.Event{
					Type:    events.SecurityBan,
					Key:     "ip-" + ip,
					Title:   "Brute-force IP banned (2FA)",
					Message: fmt.Sprintf("IP %s banned for %s after repeated invalid 2FA codes", ip, banDur.Round(time.Second)),
					Data:    map[string]any{"ip": ip, "custom_path": routeAdmin.CustomPath, "duration_sec": int(banDur.Seconds())},
				})
			}
			if banned {
				w.Header().Set("Retry-After", fmt.Sprintf("%d", int(banDur.Seconds())+1))
				writeError(w, http.StatusTooManyRequests, "too many failed attempts; temporarily banned")
				return
			}
			writeError(w, http.StatusUnauthorized, "invalid 2FA code")
			return
		}
	}

	s.limiter.ResetAll(ipKey, userKey)
	_ = s.store.PruneExpiredRevokedTokens(r.Context())

	jwtToken, err := s.authMgr.IssueToken(routeAdmin)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	csrfToken, err := crypto.RandomTokenHex(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create csrf token")
		return
	}

	basePath := middleware.BasePathFromContext(r.Context())
	s.authMgr.SetSessionCookieForRequest(w, r, jwtToken, basePath)
	s.authMgr.SetCSRFCookieForRequest(w, r, csrfToken, basePath)

	adminID := routeAdmin.ID
	_ = s.store.InsertAuditLog(r.Context(), &adminID, "auth.login_success", "admin", fmt.Sprintf("%d", routeAdmin.ID), ip, map[string]any{
		"username": routeAdmin.Username,
	})
	if s.events != nil {
		s.events.Publish(events.Event{
			Type:    events.AdminLogin,
			Key:     fmt.Sprintf("login-%d-%d", routeAdmin.ID, time.Now().UTC().Unix()),
			Title:   "Admin login",
			Message: fmt.Sprintf("Admin %s logged in from %s", routeAdmin.Username, ip),
			Data:    map[string]any{"admin": routeAdmin.Username, "ip": ip},
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"admin":      routeAdmin,
		"csrf_token": csrfToken,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if claims, ok := middleware.AuthClaimsFromContext(r.Context()); ok && claims.ID != "" {
		expiresAt := time.Now().UTC().Add(24 * time.Hour)
		if claims.ExpiresAt != nil {
			expiresAt = claims.ExpiresAt.Time
		}
		_ = s.store.RevokeToken(r.Context(), claims.ID, claims.AdminID, expiresAt)
		s.authMgr.MarkTokenRevoked(claims.ID, expiresAt)
	}
	basePath := middleware.BasePathFromContext(r.Context())
	s.authMgr.ClearSessionCookieForRequest(w, r, basePath)
	s.authMgr.ClearCSRFCookieForRequest(w, r, basePath)
	writeJSON(w, http.StatusOK, map[string]any{"status": "logged_out"})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	csrfToken := ""
	if c, err := r.Cookie(auth.CSRFCookieName); err == nil {
		csrfToken = c.Value
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"admin":      admin,
		"csrf_token": csrfToken,
	})
}

func (s *Server) handleChangeOwnPassword(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	var req changePasswordRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	ip := auth.ClientIP(r)
	ipKey := "change-password:ip:" + ip
	userKey := "change-password:ip-user:" + ip + ":" + strings.ToLower(strings.TrimSpace(admin.Username))
	if blocked, retryAfter := s.limiter.IsBlockedAny(ipKey, userKey); blocked {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", int(retryAfter.Seconds())+1))
		writeError(w, http.StatusTooManyRequests, "too many failed attempts; try again later")
		return
	}
	if req.NewPassword == req.CurrentPassword {
		writeError(w, http.StatusBadRequest, "new password must differ from current password")
		return
	}
	valid, err := crypto.VerifyPassword(req.CurrentPassword, admin.PasswordHash)
	if err != nil || !valid {
		banned, banDur := s.limiter.RecordFailureAll(ipKey, userKey)
		if banned {
			w.Header().Set("Retry-After", fmt.Sprintf("%d", int(banDur.Seconds())+1))
			writeError(w, http.StatusTooManyRequests, "too many failed attempts; temporarily banned")
			return
		}
		writeError(w, http.StatusUnauthorized, "current password is incorrect")
		return
	}
	s.limiter.ResetAll(ipKey, userKey)

	newHash, err := crypto.HashPassword(req.NewPassword)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.store.UpdateAdminPassword(r.Context(), admin.ID, newHash); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update password")
		return
	}

	if updatedAdmin, gErr := s.store.GetAdminByID(r.Context(), admin.ID); gErr == nil {
		if jwtToken, tErr := s.authMgr.IssueToken(updatedAdmin); tErr == nil {
			basePath := middleware.BasePathFromContext(r.Context())
			s.authMgr.SetSessionCookieForRequest(w, r, jwtToken, basePath)
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{"status": "password_updated"})
}

func (s *Server) revokeOtherSessionsAndReissue(w http.ResponseWriter, r *http.Request, adminID int64) {
	if err := s.store.BumpAdminTokenVersion(r.Context(), adminID); err != nil {
		return
	}
	if updatedAdmin, gErr := s.store.GetAdminByID(r.Context(), adminID); gErr == nil {
		if jwtToken, tErr := s.authMgr.IssueToken(updatedAdmin); tErr == nil {
			basePath := middleware.BasePathFromContext(r.Context())
			s.authMgr.SetSessionCookieForRequest(w, r, jwtToken, basePath)
		}
	}
}

// verifyTOTPCodeRateLimited combines the PR's per-IP/per-user rate limiting
// with upstream's single-use (anti-replay) verification. Callers pass a
// scope distinct from the login/step-up scope ("admin:<id>") and from each
// other, so the same code can satisfy step-up and then this check once,
// while a replay of either request is rejected.
func (s *Server) verifyTOTPCodeRateLimited(w http.ResponseWriter, r *http.Request, admin *models.Admin, secret string, code string, scope string) bool {
	ip := auth.ClientIP(r)
	ipKey := "totp:ip:" + ip
	userKey := fmt.Sprintf("totp:user:%d", admin.ID)
	if blocked, retryAfter := s.limiter.IsBlockedAny(ipKey, userKey); blocked {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", int(retryAfter.Seconds())+1))
		writeError(w, http.StatusTooManyRequests, "too many failed verification attempts; try again later")
		return false
	}
	if !auth.VerifyTOTPCodeOnce(secret, code, time.Now().UTC(), scope) {
		banned, banDur := s.limiter.RecordFailureAll(ipKey, userKey)
		adminID := admin.ID
		_ = s.store.InsertAuditLog(r.Context(), &adminID, "auth.totp_verify_failed", "admin", fmt.Sprintf("%d", admin.ID), ip, map[string]any{
			"path":   r.URL.Path,
			"banned": banned,
		})
		if banned {
			w.Header().Set("Retry-After", fmt.Sprintf("%d", int(banDur.Seconds())+1))
			writeError(w, http.StatusTooManyRequests, "too many failed verification attempts; temporarily banned")
			return false
		}
		writeError(w, http.StatusBadRequest, "invalid verification code")
		return false
	}
	s.limiter.ResetAll(ipKey, userKey)
	return true
}

func (s *Server) handleTOTPSetup(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !s.requireStepUp(w, r) {
		return
	}
	if admin.TOTPEnabled {
		writeError(w, http.StatusConflict, "two-factor authentication is already enabled; disable it with a verified code before re-enrolling")
		return
	}

	secret, err := auth.GenerateTOTPSecret()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate totp secret")
		return
	}
	encSecret, err := s.store.Encryptor().Encrypt(secret)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to encrypt totp secret")
		return
	}

	if err := s.store.UpdateAdminTOTP(r.Context(), admin.ID, encSecret, false); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to store totp secret")
		return
	}

	uri := auth.BuildTOTPURI("MixGate", admin.Username, secret)
	writeJSON(w, http.StatusOK, map[string]any{
		"secret":      secret,
		"otpauth_uri": uri,
	})
}

func (s *Server) handleTOTPEnable(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !s.requireStepUp(w, r) {
		return
	}

	var req totpCodeRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if admin.TOTPSecretEnc == "" {
		writeError(w, http.StatusBadRequest, "totp setup must be initiated first")
		return
	}

	secret, err := s.store.Encryptor().Decrypt(admin.TOTPSecretEnc)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read totp secret")
		return
	}

	if !s.verifyTOTPCodeRateLimited(w, r, admin, secret, req.Code, fmt.Sprintf("admin:%d:totp-enable", admin.ID)) {
		return
	}

	if err := s.store.UpdateAdminTOTP(r.Context(), admin.ID, admin.TOTPSecretEnc, true); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to enable totp")
		return
	}
	s.revokeOtherSessionsAndReissue(w, r, admin.ID)

	writeJSON(w, http.StatusOK, map[string]any{"totp_enabled": true})
}

func (s *Server) handleTOTPDisable(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !s.requireStepUp(w, r) {
		return
	}

	var req totpCodeRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if admin.TOTPEnabled {
		if admin.TOTPSecretEnc == "" {
			writeError(w, http.StatusInternalServerError, "two-factor secret is unavailable; contact the super admin")
			return
		}
		secret, err := s.store.Encryptor().Decrypt(admin.TOTPSecretEnc)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to read totp secret")
			return
		}
		if !s.verifyTOTPCodeRateLimited(w, r, admin, secret, req.Code, fmt.Sprintf("admin:%d:totp-disable", admin.ID)) {
			return
		}
	}

	if err := s.store.UpdateAdminTOTP(r.Context(), admin.ID, "", false); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to disable totp")
		return
	}
	s.revokeOtherSessionsAndReissue(w, r, admin.ID)

	writeJSON(w, http.StatusOK, map[string]any{"totp_enabled": false})
}
