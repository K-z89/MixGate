package api

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"mixgate/internal/auth"
	"mixgate/internal/dbreset"
	"mixgate/internal/middleware"
)

func (s *Server) handleResetDatabase(w http.ResponseWriter, r *http.Request) {
	if !s.requireStepUp(w, r) {
		return
	}
	var req struct {
		Confirmation string `json:"confirmation"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if strings.TrimSpace(req.Confirmation) != dbreset.ConfirmationPhrase {
		writeError(w, http.StatusBadRequest, "typed confirmation must be exactly: "+dbreset.ConfirmationPhrase)
		return
	}
	if !s.dbResetMu.TryLock() {
		writeError(w, http.StatusConflict, "a database reset is already in progress")
		return
	}
	defer s.dbResetMu.Unlock()
	caller, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok || caller == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	passphrase, err := s.storedBackupPassphrase(r)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "stored backup passphrase cannot be decrypted; refusing to reset without a usable pre-reset backup")
		return
	}
	dataDir := ""
	if s.cfg != nil {
		dataDir = strings.TrimSpace(s.cfg.DataDir)
	}
	if dataDir == "" {
		dataDir = os.TempDir()
	}
	callerID := caller.ID
	result, err := dbreset.Reset(r.Context(), s.store, dbreset.Options{
		BackupDir:     filepath.Join(dataDir, "backups"),
		Passphrase:    passphrase,
		Source:        "panel",
		ActorUsername: caller.Username,
		ActorAdminID:  &callerID,
		IPAddress:     auth.ClientIP(r),
		Confirmation:  req.Confirmation,
	})
	if err != nil {
		if errors.Is(err, dbreset.ErrConfirmationMismatch) {
			writeError(w, http.StatusBadRequest, "typed confirmation must be exactly: "+dbreset.ConfirmationPhrase)
			return
		}
		if errors.Is(err, dbreset.ErrBackupFailed) {
			writeError(w, http.StatusInternalServerError, "pre-reset encrypted backup failed; database was not reset")
			return
		}
		payload := map[string]any{
			"error":            "database reset failed after the pre-reset backup; restart the panel and check the server log",
			"restart_required": true,
		}
		if result != nil {
			payload["backup_filename"] = result.BackupFilename
			payload["backup_sha256"] = result.BackupSHA256
			if result.Credentials != nil {
				payload["initial_admin"] = map[string]any{
					"username":    result.Credentials.Username,
					"password":    result.Credentials.Password,
					"custom_path": result.Credentials.CustomPath,
				}
			}
		}
		writeJSON(w, http.StatusInternalServerError, payload)
		s.schedulePanelRestart()
		return
	}
	basePath := middleware.BasePathFromContext(r.Context())
	s.authMgr.ClearSessionCookieForRequest(w, r, basePath)
	s.authMgr.ClearCSRFCookieForRequest(w, r, basePath)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":           "reset",
		"engine":           result.Engine,
		"backup_filename":  result.BackupFilename,
		"backup_sha256":    result.BackupSHA256,
		"backup_bytes":     result.BackupBytes,
		"restart_required": true,
		"initial_admin": map[string]any{
			"username":    result.Credentials.Username,
			"password":    result.Credentials.Password,
			"custom_path": result.Credentials.CustomPath,
		},
	})
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
	s.schedulePanelRestart()
}

func (s *Server) schedulePanelRestart() {
	if s.restartFn == nil {
		return
	}
	go func() {
		time.Sleep(time.Second)
		s.restartFn()
	}()
}
