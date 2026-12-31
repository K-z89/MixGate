package api

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"mixgate/internal/events"
	"mixgate/internal/models"
	"mixgate/internal/netsec"
	"mixgate/internal/notify"
)

func (s *Server) handleGetNotifyConfig(w http.ResponseWriter, r *http.Request) {
	cfg := notify.LoadSettings(r.Context(), s.store)
	writeJSON(w, http.StatusOK, map[string]any{"config": cfg.Redacted()})
}

func (s *Server) handleUpdateNotifyConfig(w http.ResponseWriter, r *http.Request) {
	var req notify.Settings
	if err := decodeJSON(r, &req); err != nil {
		writeDecodeError(w, err, "invalid notification config payload")
		return
	}

	if req.SMTP.Enabled {
		if _, err := notify.SanitizeHeaderValue(req.SMTP.Host); err != nil || strings.TrimSpace(req.SMTP.Host) == "" {
			writeError(w, http.StatusBadRequest, "valid smtp host is required when email is enabled")
			return
		}
		if _, err := notify.SanitizeHeaderValue(req.SMTP.FromAddress); err != nil || strings.TrimSpace(req.SMTP.FromAddress) == "" {
			writeError(w, http.StatusBadRequest, "valid smtp from_address is required when email is enabled")
			return
		}
		if _, err := notify.ParseRecipients(req.SMTP.Recipients); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	} else {
		if strings.TrimSpace(req.SMTP.Host) != "" {
			if _, err := notify.SanitizeHeaderValue(req.SMTP.Host); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		if strings.TrimSpace(req.SMTP.Recipients) != "" {
			if _, err := notify.ParseRecipients(req.SMTP.Recipients); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
		}
	}

	rawWebhook := strings.TrimSpace(req.Discord.WebhookURL)
	if rawWebhook != "" && !strings.Contains(rawWebhook, "****") {
		if err := notify.ValidateDiscordWebhookURL(rawWebhook, s.netsecOptions()); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	} else if req.Discord.Enabled {
		existing := notify.LoadSettings(r.Context(), s.store)
		if strings.TrimSpace(existing.Discord.WebhookURL) == "" {
			writeError(w, http.StatusBadRequest, "discord webhook_url is required when discord is enabled")
			return
		}
	}

	if err := notify.SaveSettings(r.Context(), s.store, req); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save notification settings")
		return
	}
	saved := notify.LoadSettings(r.Context(), s.store)
	writeJSON(w, http.StatusOK, map[string]any{"config": saved.Redacted()})
}

func (s *Server) handleTestEmailNotification(w http.ResponseWriter, r *http.Request) {
	cfg := notify.LoadSettings(r.Context(), s.store)
	var override struct {
		SMTP *notify.SMTPConfig `json:"smtp"`
	}
	if r.Body != nil {
		_ = decodeJSON(r, &override)
	}
	smtpCfg := cfg.SMTP
	if override.SMTP != nil {
		prevPass := smtpCfg.Password
		prevHost := strings.TrimSpace(smtpCfg.Host)
		prevUser := strings.TrimSpace(smtpCfg.Username)
		smtpCfg = *override.SMTP
		// Only reuse the stored password for the same host+username;
		// otherwise a test to a new host would leak the saved secret.
		if strings.TrimSpace(smtpCfg.Password) == "" &&
			strings.EqualFold(strings.TrimSpace(smtpCfg.Host), prevHost) &&
			strings.TrimSpace(smtpCfg.Username) == prevUser {
			smtpCfg.Password = prevPass
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	err := notify.SendEmail(ctx, smtpCfg, "[MixGate] Test Email Notification", "This is a test email notification from MixGate Panel.")
	if err != nil {
		_ = s.store.InsertNotificationLog(r.Context(), "email", "test", "failed", "Test Email", err.Error())
		writeError(w, http.StatusBadGateway, "failed to send test email: "+err.Error())
		return
	}
	_ = s.store.InsertNotificationLog(r.Context(), "email", "test", "sent", "Test Email", "")
	writeJSON(w, http.StatusOK, map[string]any{"status": "sent"})
}

func (s *Server) handleTestDiscordNotification(w http.ResponseWriter, r *http.Request) {
	cfg := notify.LoadSettings(r.Context(), s.store)
	var override struct {
		WebhookURL string `json:"webhook_url"`
	}
	if r.Body != nil {
		_ = decodeJSON(r, &override)
	}
	webhookURL := strings.TrimSpace(override.WebhookURL)
	if webhookURL == "" || strings.Contains(webhookURL, "****") {
		webhookURL = cfg.Discord.WebhookURL
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	ev := events.Event{
		Type:    "test.notification",
		Key:     "test-discord",
		Title:   "MixGate Discord Notification Test",
		Message: "Your MixGate Discord webhook channel is configured and working properly.",
		Data:    map[string]any{"status": "ok"},
		At:      time.Now().UTC(),
	}
	if err := notify.SendDiscord(ctx, webhookURL, ev, s.netsecOptions()); err != nil {
		_ = s.store.InsertNotificationLog(r.Context(), "discord", "test", "failed", "Test Discord", err.Error())
		writeError(w, http.StatusBadGateway, "failed to send test discord alert: "+err.Error())
		return
	}
	_ = s.store.InsertNotificationLog(r.Context(), "discord", "test", "sent", "Test Discord", "")
	writeJSON(w, http.StatusOK, map[string]any{"status": "sent"})
}

func (s *Server) handleUpdateGeoFiles(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Source string `json:"source"`
	}
	if r.Body != nil {
		_ = decodeJSON(r, &req)
	}
	source := strings.ToLower(strings.TrimSpace(req.Source))
	if source == "" {
		source = "loyalsoldier"
	}

	var geoIPURL, geoSiteURL string
	switch source {
	case "loyalsoldier":
		geoIPURL = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat"
		geoSiteURL = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat"
	case "iran":
		geoIPURL = "https://github.com/chocolate4u/Iran-v2ray-rules/releases/latest/download/geoip.dat"
		geoSiteURL = "https://github.com/chocolate4u/Iran-v2ray-rules/releases/latest/download/geosite.dat"
	default:
		writeError(w, http.StatusBadRequest, "source must be 'loyalsoldier' or 'iran'")
		return
	}

	targetDir := "/usr/local/lib/mixgate"
	localUpdated := false
	localWarning := ""
	if info, err := os.Stat(targetDir); err == nil && info.IsDir() {
		ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
		defer cancel()
		if err := downloadAtomicGeoFile(ctx, geoIPURL, filepath.Join(targetDir, "geoip.dat")); err != nil {
			localWarning = err.Error()
		} else if err := downloadAtomicGeoFile(ctx, geoSiteURL, filepath.Join(targetDir, "geosite.dat")); err != nil {
			localWarning = err.Error()
		} else {
			localUpdated = true
		}
	}

	reloadedNodes := 0
	if s.hub != nil {
		nodes, err := s.store.ListNodes(r.Context())
		if err == nil {
			for _, n := range nodes {
				if n.NodeRole == models.NodeRoleMixel || n.Status != "online" {
					continue
				}
				if err := s.hub.RestartNodeEngine(r.Context(), n.ID, "xray"); err == nil {
					reloadedNodes++
				}
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"source":         source,
		"local_updated":  localUpdated,
		"local_warning":  localWarning,
		"reloaded_nodes": reloadedNodes,
	})
}

func downloadAtomicGeoFile(ctx context.Context, rawURL, destPath string) error {
	client := netsec.NewSafeHTTPClient(netsec.Options{Timeout: 35 * time.Second, MaxRedirects: 5})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download %s: %w", filepath.Base(destPath), err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s returned HTTP %d", filepath.Base(destPath), resp.StatusCode)
	}
	tmpPath := destPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return err
	}
	n, copyErr := io.Copy(f, io.LimitReader(resp.Body, 64<<20))
	closeErr := f.Close()
	if copyErr != nil || closeErr != nil || n < 1024 {
		_ = os.Remove(tmpPath)
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		return fmt.Errorf("downloaded %s is unexpectedly small (%d bytes)", filepath.Base(destPath), n)
	}
	return os.Rename(tmpPath, destPath)
}
