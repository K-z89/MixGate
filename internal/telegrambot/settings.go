package telegrambot

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"mixgate/internal/database"
)

const (
	DefaultAPIBaseURL = "https://api.telegram.org"

	keyEnabled        = "tg_enabled"
	keyBotToken       = "tg_bot_token"
	keyChatIDs        = "tg_chat_ids"
	keyAPIBaseURL     = "tg_api_base_url"
	keyDailyEnabled   = "tg_daily_report_enabled"
	keyDailyTime      = "tg_daily_report_time"
	keyDailyTimezone  = "tg_daily_report_timezone"
	keyBackupEnabled  = "tg_backup_enabled"
	keyBackupInterval = "tg_backup_interval_hours"
	keyAlertsNodes    = "tg_alerts_node_status"
	keyAlertsTunnels  = "tg_alerts_tunnel_status"
	keyAlertsSecurity = "tg_alerts_security_ban"
	keyAlertsClients  = "tg_alerts_client_limits"

	KeyBackupPassphrase = "backup_passphrase"
	keyLastReportDate   = "tg_last_report_date"
	keyLastBackupAt     = "tg_last_backup_at"
	keyLastBackupSkip   = "tg_last_backup_skip_date"
	keyLastBackupTry    = "tg_last_backup_attempt_at"
	keyTrafficSnapshot  = "tg_traffic_snapshot"
)

type Settings struct {
	Enabled             bool     `json:"tg_enabled"`
	BotToken            string   `json:"tg_bot_token,omitempty"`
	HasBotToken         bool     `json:"has_bot_token"`
	ChatIDs             []string `json:"tg_chat_ids"`
	APIBaseURL          string   `json:"tg_api_base_url"`
	DailyReportEnabled  bool     `json:"tg_daily_report_enabled"`
	DailyReportTime     string   `json:"tg_daily_report_time"`
	DailyReportTimezone string   `json:"tg_daily_report_timezone"`
	BackupEnabled       bool     `json:"tg_backup_enabled"`
	BackupIntervalHours int      `json:"tg_backup_interval_hours"`
	AutoBackupEnabled   bool     `json:"tg_auto_backup_enabled"`
	BackupTime          string   `json:"tg_backup_time"`
	BackupTimezone      string   `json:"tg_backup_timezone"`
	AlertsNodeStatus    bool     `json:"tg_alerts_node_status"`
	AlertsTunnelStatus  bool     `json:"tg_alerts_tunnel_status"`
	AlertsSecurityBan   bool     `json:"tg_alerts_security_ban"`
	AlertsClientLimits  bool     `json:"tg_alerts_client_limits"`
}

func boolSetting(ctx context.Context, store *database.Store, key string, fallback bool) bool {
	raw := strings.TrimSpace(store.GetSettingOrDefault(ctx, key, ""))
	if raw == "" {
		return fallback
	}
	return raw == "true" || raw == "1"
}

func parseChatIDs(raw string) []string {
	out := make([]string, 0)
	seen := map[string]bool{}
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ';' || r == '\n' || r == ' ' }) {
		id := strings.TrimSpace(part)
		if id != "" && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

func Load(ctx context.Context, store *database.Store) Settings {
	if store == nil {
		return Settings{APIBaseURL: DefaultAPIBaseURL, DailyReportTime: "09:00", DailyReportTimezone: "Asia/Tehran", BackupIntervalHours: 24, BackupTime: DefaultBackupTime, BackupTimezone: DefaultBackupTimezone}
	}
	interval, err := strconv.Atoi(store.GetSettingOrDefault(ctx, keyBackupInterval, "24"))
	if err != nil || interval <= 0 {
		interval = 24
	}
	token := store.GetSettingOrDefault(ctx, keyBotToken, "")
	chatIDs := parseChatIDs(store.GetSettingOrDefault(ctx, keyChatIDs, ""))
	base := strings.TrimRight(strings.TrimSpace(store.GetSettingOrDefault(ctx, keyAPIBaseURL, "")), "/")
	if base == "" {
		base = DefaultAPIBaseURL
	}

	autoBackupDefault := token != "" && len(chatIDs) > 0
	autoBackupRaw := strings.TrimSpace(store.GetSettingOrDefault(ctx, keyAutoBackupEnabled, ""))
	legacyBackupEnabled := boolSetting(ctx, store, keyBackupEnabled, false)
	autoBackupEnabled := autoBackupDefault
	if autoBackupRaw != "" {
		autoBackupEnabled = autoBackupRaw == "true" || autoBackupRaw == "1"
	} else if legacyBackupEnabled {
		autoBackupEnabled = true
	}

	backupTime := strings.TrimSpace(store.GetSettingOrDefault(ctx, keyBackupTime, DefaultBackupTime))
	if backupTime == "" {
		backupTime = DefaultBackupTime
	}
	backupTZ := strings.TrimSpace(store.GetSettingOrDefault(ctx, keyBackupTimezone, DefaultBackupTimezone))
	if backupTZ == "" {
		backupTZ = DefaultBackupTimezone
	}

	return Settings{
		Enabled:             boolSetting(ctx, store, keyEnabled, false),
		BotToken:            token,
		HasBotToken:         token != "",
		ChatIDs:             chatIDs,
		APIBaseURL:          base,
		DailyReportEnabled:  boolSetting(ctx, store, keyDailyEnabled, false),
		DailyReportTime:     store.GetSettingOrDefault(ctx, keyDailyTime, "09:00"),
		DailyReportTimezone: store.GetSettingOrDefault(ctx, keyDailyTimezone, "Asia/Tehran"),
		BackupEnabled:       legacyBackupEnabled || autoBackupEnabled,
		BackupIntervalHours: interval,
		AutoBackupEnabled:   autoBackupEnabled,
		BackupTime:          backupTime,
		BackupTimezone:      backupTZ,
		AlertsNodeStatus:    boolSetting(ctx, store, keyAlertsNodes, true),
		AlertsTunnelStatus:  boolSetting(ctx, store, keyAlertsTunnels, true),
		AlertsSecurityBan:   boolSetting(ctx, store, keyAlertsSecurity, true),
		AlertsClientLimits:  boolSetting(ctx, store, keyAlertsClients, true),
	}
}

func ParseTimezone(raw string) (*time.Location, error) {
	return resolveTimezoneLocation(raw)
}

var strictOffsetTZRe = regexp.MustCompile(`^(?:UTC)?([+-])(0[0-9]|1[0-4]):([0-5][0-9])$`)

func parseOffsetTimezone(raw string) (*time.Location, error) {
	v := strings.TrimSpace(raw)
	m := strictOffsetTZRe.FindStringSubmatch(v)
	if m == nil {
		return nil, fmt.Errorf("timezone must be UTC, an IANA name, or an exact offset like +03:30 or UTC+03:30")
	}
	sign := 1
	if m[1] == "-" {
		sign = -1
	}
	hours, err := strconv.Atoi(m[2])
	if err != nil {
		return nil, fmt.Errorf("invalid timezone offset hours")
	}
	minutes, err := strconv.Atoi(m[3])
	if err != nil {
		return nil, fmt.Errorf("invalid timezone offset minutes")
	}
	totalMinutes := sign * (hours*60 + minutes)
	if totalMinutes < -12*60 || totalMinutes > 14*60 {
		return nil, fmt.Errorf("timezone offset %q is out of valid range (-12:00 to +14:00)", raw)
	}
	return time.FixedZone(v, totalMinutes*60), nil
}

func ParseClock(raw string) (int, int, error) {
	trimmed := strings.TrimSpace(raw)
	parts := strings.Split(trimmed, ":")
	if len(parts) != 2 || len(parts[0]) != 2 || len(parts[1]) != 2 {
		return 0, 0, fmt.Errorf("time must be HH:MM")
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, 0, fmt.Errorf("time must be HH:MM")
	}
	return h, m, nil
}

var telegramTokenPattern = regexp.MustCompile(`^[0-9]{5,12}:[A-Za-z0-9_-]{20,}$`)
var telegramChatIDPattern = regexp.MustCompile(`^-?[0-9]{4,20}$`)

func Validate(s Settings) error {
	if token := strings.TrimSpace(s.BotToken); token != "" && !telegramTokenPattern.MatchString(token) {
		return fmt.Errorf("tg_bot_token format is invalid")
	}
	chatIDs := parseChatIDs(strings.Join(s.ChatIDs, ","))
	if len(chatIDs) > 100 {
		return fmt.Errorf("at most 100 telegram chat ids are allowed")
	}
	for _, chatID := range chatIDs {
		if !telegramChatIDPattern.MatchString(chatID) {
			return fmt.Errorf("telegram chat ids must be numeric")
		}
	}
	if s.DailyReportTime != "" {
		if _, _, err := ParseClock(s.DailyReportTime); err != nil {
			return err
		}
	}
	if strings.TrimSpace(s.DailyReportTimezone) != "" {
		if _, err := ParseTimezone(s.DailyReportTimezone); err != nil {
			return err
		}
	}
	if strings.TrimSpace(s.BackupTime) != "" {
		if _, _, err := ParseClock(s.BackupTime); err != nil {
			return err
		}
	}
	if strings.TrimSpace(s.BackupTimezone) != "" {
		if _, err := ParseTimezone(s.BackupTimezone); err != nil {
			return err
		}
	}
	base := strings.TrimSpace(s.APIBaseURL)
	if base != "" {
		parsed, err := url.Parse(base)
		if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || len(base) > 2048 {
			return fmt.Errorf("tg_api_base_url is invalid")
		}
		host := parsed.Hostname()
		ip := net.ParseIP(host)
		isLoopback := strings.EqualFold(host, "localhost") || (ip != nil && ip.IsLoopback())
		if parsed.Scheme != "https" && !(parsed.Scheme == "http" && isLoopback) {
			return fmt.Errorf("tg_api_base_url must use https except for loopback testing")
		}
	}
	if s.BackupIntervalHours < 0 || s.BackupIntervalHours > 24*30 {
		return fmt.Errorf("tg_backup_interval_hours must be between 1 and 720")
	}
	return nil
}

func Save(ctx context.Context, store *database.Store, s Settings) error {
	if err := Validate(s); err != nil {
		return err
	}
	interval := s.BackupIntervalHours
	if interval <= 0 {
		interval = 24
	}
	backupTime := strings.TrimSpace(s.BackupTime)
	if backupTime == "" {
		backupTime = DefaultBackupTime
	}
	backupTZ := strings.TrimSpace(s.BackupTimezone)
	if backupTZ == "" {
		backupTZ = DefaultBackupTimezone
	}
	autoEnabled := s.AutoBackupEnabled || s.BackupEnabled
	base := strings.TrimRight(strings.TrimSpace(s.APIBaseURL), "/")
	plain := map[string]string{
		keyEnabled:           strconv.FormatBool(s.Enabled),
		keyChatIDs:           strings.Join(parseChatIDs(strings.Join(s.ChatIDs, ",")), ","),
		keyAPIBaseURL:        base,
		keyDailyEnabled:      strconv.FormatBool(s.DailyReportEnabled),
		keyDailyTime:         strings.TrimSpace(s.DailyReportTime),
		keyDailyTimezone:     strings.TrimSpace(s.DailyReportTimezone),
		keyBackupEnabled:     strconv.FormatBool(autoEnabled),
		keyBackupInterval:    strconv.Itoa(interval),
		keyAutoBackupEnabled: strconv.FormatBool(autoEnabled),
		keyBackupTime:        backupTime,
		keyBackupTimezone:    backupTZ,
		keyAlertsNodes:       strconv.FormatBool(s.AlertsNodeStatus),
		keyAlertsTunnels:     strconv.FormatBool(s.AlertsTunnelStatus),
		keyAlertsSecurity:    strconv.FormatBool(s.AlertsSecurityBan),
		keyAlertsClients:     strconv.FormatBool(s.AlertsClientLimits),
	}
	previous := make(map[string]string, len(plain))
	for k := range plain {
		previous[k] = store.GetSettingOrDefault(ctx, k, "")
	}
	previousToken, _, previousTokenErr := store.GetSetting(ctx, keyBotToken)
	if previousTokenErr != nil && !errors.Is(previousTokenErr, database.ErrNotFound) {
		return previousTokenErr
	}
	rollback := func() {
		for k, v := range previous {
			_ = store.SetSetting(ctx, k, v, false)
		}
		_ = store.SetSetting(ctx, keyBotToken, previousToken, true)
	}
	for k, v := range plain {
		if err := store.SetSetting(ctx, k, v, false); err != nil {
			rollback()
			return err
		}
	}
	if strings.TrimSpace(s.BotToken) != "" {
		if err := store.SetSetting(ctx, keyBotToken, strings.TrimSpace(s.BotToken), true); err != nil {
			rollback()
			return err
		}
	}
	return nil
}
