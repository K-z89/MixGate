package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"mixgate/internal/botlauncher"
	"mixgate/internal/crypto"
	"mixgate/internal/middleware"
	"mixgate/internal/models"
	"mixgate/internal/nginxmgr"
	"mixgate/internal/publicapi"
)

const settingSalesBotAPIKeyID = "sales_bot_api_key_id"

type botInstallRequest struct {
	BotToken     string `json:"bot_token"`
	AdminIDs     string `json:"admin_ids"`
	GeminiAPIKey string `json:"gemini_api_key"`
	LogChannelID string `json:"log_channel_id"`
	BotLang      string `json:"bot_lang"`
}

type botConfigUpdateRequest struct {
	BotToken     string `json:"bot_token"`
	AdminIDs     string `json:"admin_ids"`
	GeminiAPIKey string `json:"gemini_api_key"`
	LogChannelID string `json:"log_channel_id"`
	BotLang      string `json:"bot_lang"`
	RotateAPIKey bool   `json:"rotate_api_key"`
}

type botActionRequest struct {
	Action   string `json:"action"`
	KeepData bool   `json:"keep_data"`
}

func (s *Server) SetBotLauncher(mgr *botlauncher.Manager) {
	s.botMgr = mgr
}

func (s *Server) resolveLocalMixGateEndpoint(ctx context.Context) (baseURL string, caCert string, fingerprint string) {
	sslCfg := s.tlsMgr.LoadConfig(ctx)
	panelPort, _ := strconv.Atoi(s.store.GetSettingOrDefault(ctx, "panel_port", strconv.Itoa(s.cfg.PanelPort)))
	if panelPort <= 0 {
		panelPort = s.cfg.PanelPort
	}
	if panelPort <= 0 {
		panelPort = 8080
	}
	panelDomain := strings.TrimSpace(s.store.GetSettingOrDefault(ctx, "panel_domain", s.cfg.PanelDomain))
	return botlauncher.ResolveLocalPanelEndpoint(
		panelPort,
		panelDomain,
		sslCfg.Mode,
		sslCfg.CertPath,
		nginxmgr.IsNginxHTTPProxyActive(),
	)
}

type botAPIKeyProvision struct {
	rawKey string
	id     int64
	oldID  int64
}

func (s *Server) rollbackBotAPIKey(ctx context.Context, provision *botAPIKeyProvision) {
	if provision == nil || provision.id <= 0 {
		return
	}
	_ = s.store.DeleteAPIKey(ctx, provision.id)
	oldValue := ""
	if provision.oldID > 0 {
		oldValue = strconv.FormatInt(provision.oldID, 10)
	}
	_ = s.store.SetSetting(ctx, settingSalesBotAPIKeyID, oldValue, false)
}

func (s *Server) finalizeBotAPIKey(ctx context.Context, provision *botAPIKeyProvision) {
	if provision == nil || provision.oldID <= 0 || provision.oldID == provision.id {
		return
	}
	_ = s.store.DeleteAPIKey(ctx, provision.oldID)
}

func (s *Server) provisionBotAPIKey(ctx context.Context, adminID int64, rotate bool) (*botAPIKeyProvision, error) {
	var oldID int64
	if oldIDRaw := strings.TrimSpace(s.store.GetSettingOrDefault(ctx, settingSalesBotAPIKeyID, "")); oldIDRaw != "" {
		if parsed, err := strconv.ParseInt(oldIDRaw, 10, 64); err == nil && parsed > 0 {
			oldID = parsed
		}
	}
	_ = rotate

	rawHex, err := crypto.RandomTokenHex(24)
	if err != nil {
		return nil, err
	}
	rawKey := publicapi.KeyPrefix + rawHex
	prefix := rawKey
	if len(prefix) > 14 {
		prefix = prefix[:14]
	}

	scopes := []string{
		publicapi.ScopeInfoRead,
		publicapi.ScopeNodesRead,
		publicapi.ScopeInboundsRead,
		publicapi.ScopeClientsRead,
		publicapi.ScopeClientsWrite,
	}

	id, err := s.store.CreateAPIKey(ctx, &models.APIKey{
		AdminID:      adminID,
		Name:         "mixgate-sales-bot",
		KeyHash:      crypto.SHA256Hex(rawKey),
		KeyPrefix:    prefix,
		Scopes:       scopes,
		RateLimitRPM: 600,
		Enabled:      true,
	})
	if err != nil {
		return nil, err
	}
	if err := s.store.SetSetting(ctx, settingSalesBotAPIKeyID, strconv.FormatInt(id, 10), false); err != nil {
		_ = s.store.DeleteAPIKey(ctx, id)
		return nil, err
	}
	return &botAPIKeyProvision{rawKey: rawKey, id: id, oldID: oldID}, nil
}

func (s *Server) handleBotStatus(w http.ResponseWriter, r *http.Request) {
	status := s.botMgr.Status(r.Context())
	writeJSON(w, http.StatusOK, status)
}

func (s *Server) handleBotInstall(w http.ResponseWriter, r *http.Request) {
	caller, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !s.requireStepUp(w, r) {
		return
	}
	var req botInstallRequest
	if err := decodeJSON(r, &req); err != nil {
		writeDecodeError(w, err, "invalid bot install payload")
		return
	}

	ctx := r.Context()
	existingEnv := s.botMgr.ReadEnvMap()
	apiKey := strings.TrimSpace(existingEnv["MIXGATE_API_KEY"])
	var provision *botAPIKeyProvision
	if apiKey != "" {
		existingKey, keyErr := s.store.GetAPIKeyByHash(ctx, crypto.SHA256Hex(apiKey))
		if keyErr != nil || existingKey == nil || !existingKey.Enabled || (existingKey.ExpiresAt != nil && !existingKey.ExpiresAt.After(time.Now().UTC())) {
			apiKey = ""
		}
	}
	if apiKey == "" {
		provisioned, err := s.provisionBotAPIKey(ctx, caller.ID, false)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to provision scoped bot API key")
			return
		}
		provision = provisioned
		apiKey = provisioned.rawKey
	}

	baseURL, caCert, fingerprint := s.resolveLocalMixGateEndpoint(ctx)
	cfg := botlauncher.InstallConfig{
		BotToken:               req.BotToken,
		AdminIDs:               req.AdminIDs,
		MixGateURL:             baseURL,
		MixGateAPIKey:          apiKey,
		MixGateCACert:          caCert,
		MixGateCertFingerprint: fingerprint,
		LogChannelID:           req.LogChannelID,
		GeminiAPIKey:           req.GeminiAPIKey,
		BotLang:                req.BotLang,
	}

	if err := s.botMgr.StartInstall(cfg); err != nil {
		s.rollbackBotAPIKey(ctx, provision)
		if errors.Is(err, botlauncher.ErrJobInProgress) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		if errors.Is(err, botlauncher.ErrInvalidConfig) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to start bot installation")
		return
	}
	s.finalizeBotAPIKey(ctx, provision)

	writeJSON(w, http.StatusAccepted, map[string]any{
		"status": "installing",
		"bot":    s.botMgr.Status(ctx),
	})
}

func (s *Server) handleBotUpdateConfig(w http.ResponseWriter, r *http.Request) {
	caller, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !s.requireStepUp(w, r) {
		return
	}
	var req botConfigUpdateRequest
	if err := decodeJSON(r, &req); err != nil {
		writeDecodeError(w, err, "invalid bot configuration payload")
		return
	}

	ctx := r.Context()
	baseURL, caCert, fingerprint := s.resolveLocalMixGateEndpoint(ctx)
	nextAPIKey := ""
	var provision *botAPIKeyProvision
	if req.RotateAPIKey {
		provisioned, err := s.provisionBotAPIKey(ctx, caller.ID, true)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to rotate bot API key")
			return
		}
		provision = provisioned
		nextAPIKey = provisioned.rawKey
	}

	err := s.botMgr.UpdateConfig(ctx, botlauncher.InstallConfig{
		BotToken:               req.BotToken,
		AdminIDs:               req.AdminIDs,
		MixGateURL:             baseURL,
		MixGateAPIKey:          nextAPIKey,
		MixGateCACert:          caCert,
		MixGateCertFingerprint: fingerprint,
		LogChannelID:           req.LogChannelID,
		GeminiAPIKey:           req.GeminiAPIKey,
		BotLang:                req.BotLang,
	})
	if err != nil {
		s.rollbackBotAPIKey(ctx, provision)
		if errors.Is(err, botlauncher.ErrInvalidConfig) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to update bot configuration")
		return
	}
	s.finalizeBotAPIKey(ctx, provision)

	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "updated",
		"rotated": req.RotateAPIKey,
		"bot":     s.botMgr.Status(ctx),
	})
}

func (s *Server) handleBotAction(w http.ResponseWriter, r *http.Request) {
	var req botActionRequest
	if err := decodeJSON(r, &req); err != nil {
		writeDecodeError(w, err, "invalid bot action payload")
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	ctx := r.Context()

	switch action {
	case "start", "stop", "restart":
		if err := s.botMgr.ServiceAction(ctx, action); err != nil {
			if errors.Is(err, botlauncher.ErrNoSystemd) {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			writeError(w, http.StatusInternalServerError, "bot operation failed")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status": action,
			"bot":    s.botMgr.Status(ctx),
		})

	case "update":
		if err := s.botMgr.StartUpdate(); err != nil {
			if errors.Is(err, botlauncher.ErrJobInProgress) {
				writeError(w, http.StatusConflict, err.Error())
				return
			}
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{
			"status": "updating",
			"bot":    s.botMgr.Status(ctx),
		})

	case "uninstall":
		if err := s.botMgr.Uninstall(ctx, req.KeepData); err != nil {
			writeError(w, http.StatusInternalServerError, "bot operation failed")
			return
		}
		if oldIDRaw := strings.TrimSpace(s.store.GetSettingOrDefault(ctx, settingSalesBotAPIKeyID, "")); oldIDRaw != "" {
			if oldID, err := strconv.ParseInt(oldIDRaw, 10, 64); err == nil && oldID > 0 {
				_ = s.store.DeleteAPIKey(ctx, oldID)
			}
			_ = s.store.SetSetting(ctx, settingSalesBotAPIKeyID, "", false)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":    "uninstalled",
			"keep_data": req.KeepData,
			"bot":       s.botMgr.Status(ctx),
		})

	default:
		writeError(w, http.StatusBadRequest, "unsupported action: must be start, stop, restart, update, or uninstall")
	}
}

func (s *Server) handleBotLogs(w http.ResponseWriter, r *http.Request) {
	lines := 100
	if raw := strings.TrimSpace(r.URL.Query().Get("lines")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 500 {
			writeError(w, http.StatusBadRequest, "lines must be between 1 and 500")
			return
		}
		lines = n
	}
	entries, err := s.botMgr.ReadLogs(r.Context(), lines)
	if err != nil {
		if errors.Is(err, botlauncher.ErrNoSystemd) {
			writeJSON(w, http.StatusOK, map[string]any{
				"lines":             []string{},
				"systemd_available": false,
				"notice":            err.Error(),
			})
			return
		}
		writeError(w, http.StatusInternalServerError, "bot operation failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"lines":             entries,
		"systemd_available": true,
	})
}
