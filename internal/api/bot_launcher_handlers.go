package api

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"

	"mixgate/internal/botlauncher"
	"mixgate/internal/crypto"
	"mixgate/internal/middleware"
	"mixgate/internal/models"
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

	if sslCfg.Mode == "" || strings.EqualFold(sslCfg.Mode, "off") {
		return fmt.Sprintf("http://127.0.0.1:%d", panelPort), "", ""
	}

	host := panelDomain
	if host == "" {
		host = "127.0.0.1"
	}
	if panelPort == 443 {
		baseURL = "https://" + host
	} else {
		baseURL = fmt.Sprintf("https://%s:%d", host, panelPort)
	}

	certPath := strings.TrimSpace(sslCfg.CertPath)
	if certPath != "" {
		if fp := certFileSHA256(certPath); fp != "" {
			if host == "127.0.0.1" {
				fingerprint = fp
			} else {
				caCert = certPath
			}
		}
	}
	return baseURL, caCert, fingerprint
}

func certFileSHA256(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return ""
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

func (s *Server) provisionBotAPIKey(ctx context.Context, adminID int64, rotate bool) (string, error) {
	if rotate {
		if oldIDRaw := strings.TrimSpace(s.store.GetSettingOrDefault(ctx, settingSalesBotAPIKeyID, "")); oldIDRaw != "" {
			if oldID, err := strconv.ParseInt(oldIDRaw, 10, 64); err == nil && oldID > 0 {
				_ = s.store.DeleteAPIKey(ctx, oldID)
			}
		}
	}

	rawHex, err := crypto.RandomTokenHex(24)
	if err != nil {
		return "", err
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
		return "", err
	}
	_ = s.store.SetSetting(ctx, settingSalesBotAPIKeyID, strconv.FormatInt(id, 10), false)
	return rawKey, nil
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
	var req botInstallRequest
	if err := decodeJSON(r, &req); err != nil {
		writeDecodeError(w, err, "invalid bot install payload")
		return
	}

	ctx := r.Context()
	existingEnv := s.botMgr.ReadEnvMap()
	apiKey := strings.TrimSpace(existingEnv["MIXGATE_API_KEY"])
	if apiKey == "" {
		provisioned, err := s.provisionBotAPIKey(ctx, caller.ID, false)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to provision scoped bot API key")
			return
		}
		apiKey = provisioned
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
		if errors.Is(err, botlauncher.ErrJobInProgress) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		if errors.Is(err, botlauncher.ErrInvalidConfig) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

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
	var req botConfigUpdateRequest
	if err := decodeJSON(r, &req); err != nil {
		writeDecodeError(w, err, "invalid bot configuration payload")
		return
	}

	ctx := r.Context()
	baseURL, caCert, fingerprint := s.resolveLocalMixGateEndpoint(ctx)
	nextAPIKey := ""
	if req.RotateAPIKey {
		provisioned, err := s.provisionBotAPIKey(ctx, caller.ID, true)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to rotate bot API key")
			return
		}
		nextAPIKey = provisioned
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
		if errors.Is(err, botlauncher.ErrInvalidConfig) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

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
			writeError(w, http.StatusInternalServerError, err.Error())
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
			writeError(w, http.StatusInternalServerError, err.Error())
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
		if n, err := strconv.Atoi(raw); err == nil {
			lines = n
		}
	}
	if lines < 20 {
		lines = 20
	}
	if lines > 500 {
		lines = 500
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
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"lines":             entries,
		"systemd_available": true,
	})
}
