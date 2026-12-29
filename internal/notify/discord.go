package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"mixgate/internal/events"
	"mixgate/internal/netsec"
)

const (
	DiscordColorInfo     = 0x10B981
	DiscordColorWarning  = 0xF59E0B
	DiscordColorCritical = 0xEF4444
)

type DiscordEmbedField struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Inline bool   `json:"inline,omitempty"`
}

type DiscordEmbedFooter struct {
	Text string `json:"text"`
}

type DiscordEmbed struct {
	Title       string              `json:"title"`
	Description string              `json:"description"`
	Color       int                 `json:"color"`
	Timestamp   string              `json:"timestamp,omitempty"`
	Fields      []DiscordEmbedField `json:"fields,omitempty"`
	Footer      *DiscordEmbedFooter `json:"footer,omitempty"`
}

type DiscordPayload struct {
	Username string         `json:"username,omitempty"`
	Embeds   []DiscordEmbed `json:"embeds"`
}

func ValidateDiscordWebhookURL(raw string, opts netsec.Options) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return errors.New("discord webhook URL is required")
	}
	if strings.ContainsAny(trimmed, "\r\n\x00") {
		return errors.New("discord webhook URL contains invalid characters")
	}
	u, err := netsec.ValidateURL(trimmed, opts)
	if err != nil {
		return err
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return errors.New("discord webhook URL must use https")
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if !opts.AllowLoopbackForTest {
		switch host {
		case "discord.com", "discordapp.com", "canary.discord.com", "ptb.discord.com":
		default:
			return errors.New("discord webhook URL must target an official discord.com webhook host")
		}
	}
	if !strings.HasPrefix(u.Path, "/api/webhooks/") {
		return errors.New("discord webhook URL path must start with /api/webhooks/")
	}
	return nil
}

func SeverityColorForEvent(eventType string) int {
	switch eventType {
	case events.NodeOffline, events.TunnelDown, events.SecurityBan, events.TrafficSpike:
		return DiscordColorCritical
	case events.ClientExpired, events.ClientQuotaReached:
		return DiscordColorWarning
	default:
		return DiscordColorInfo
	}
}

func BuildDiscordPayload(ev events.Event) DiscordPayload {
	title := strings.TrimSpace(ev.Title)
	if title == "" {
		title = "MixGate Alert"
	}
	desc := strings.TrimSpace(ev.Message)
	if desc == "" {
		desc = ev.Type
	}
	at := ev.At
	if at.IsZero() {
		at = time.Now().UTC()
	}
	fields := []DiscordEmbedField{
		{Name: "Event", Value: ev.Type, Inline: true},
	}
	for _, key := range []string{"client", "name", "node", "admin", "consumed_gb", "threshold_gb", "status"} {
		if v, ok := ev.Data[key]; ok {
			s := strings.TrimSpace(fmt.Sprintf("%v", v))
			if s != "" {
				fields = append(fields, DiscordEmbedField{Name: key, Value: s, Inline: true})
			}
		}
	}
	return DiscordPayload{
		Username: "MixGate",
		Embeds: []DiscordEmbed{
			{
				Title:       title,
				Description: desc,
				Color:       SeverityColorForEvent(ev.Type),
				Timestamp:   at.UTC().Format(time.RFC3339),
				Fields:      fields,
				Footer:      &DiscordEmbedFooter{Text: "MixGate Panel"},
			},
		},
	}
}

func SendDiscord(ctx context.Context, webhookURL string, ev events.Event, opts netsec.Options) error {
	if err := ValidateDiscordWebhookURL(webhookURL, opts); err != nil {
		return err
	}
	payload := BuildDiscordPayload(ev)
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	opts.DisallowCrossHostRedirects = true
	client := netsec.NewSafeHTTPClient(opts)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSpace(webhookURL), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "MixGate-Notify")

	resp, err := client.Do(req)
	if err != nil {
		return netsec.SanitizeOutboundError(err)
	}
	defer resp.Body.Close()
	rawResp, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("discord webhook returned status %d: %s", resp.StatusCode, strings.TrimSpace(string(rawResp)))
	}
	return nil
}
