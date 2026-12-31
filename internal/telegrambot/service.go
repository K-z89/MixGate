package telegrambot

import (
	"context"
	"errors"
	"fmt"
	"html"
	"net/http"
	"strconv"
	"sync"
	"time"

	"mixgate/internal/backup"
	"mixgate/internal/database"
	"mixgate/internal/events"
	"mixgate/internal/models"
)

var ErrBackupPassphraseRequired = errors.New("backup passphrase is required before sending backups to Telegram; set a backup passphrase first")

type Service struct {
	store    *database.Store
	hc       *http.Client
	version  string
	cooldown time.Duration
	now      func() time.Time

	mu        sync.Mutex
	lastAlert map[string]time.Time

	stopOnce sync.Once
	stopCh   chan struct{}
	doneCh   chan struct{}
}

func New(store *database.Store, version string) *Service {
	return &Service{
		store:     store,
		hc:        newHTTPClient(),
		version:   version,
		cooldown:  10 * time.Minute,
		now:       time.Now,
		lastAlert: make(map[string]time.Time),
		stopCh:    make(chan struct{}),
		doneCh:    make(chan struct{}),
	}
}

func (s *Service) SetCooldown(d time.Duration) {
	s.mu.Lock()
	s.cooldown = d
	s.mu.Unlock()
}

func (s *Service) SetClock(fn func() time.Time) {
	s.mu.Lock()
	s.now = fn
	s.mu.Unlock()
}

func (s *Service) Attach(bus *events.Bus) {
	bus.Subscribe(func(e events.Event) {
		go s.HandleEvent(e)
	})
}

func (s *Service) alertEnabled(cfg Settings, eventType string) bool {
	switch eventType {
	case events.NodeOffline, events.NodeOnline:
		return cfg.AlertsNodeStatus
	case events.TunnelDown, events.TunnelUp:
		return cfg.AlertsTunnelStatus
	case events.SecurityBan:
		return cfg.AlertsSecurityBan
	case events.ClientExpired, events.ClientQuotaReached:
		return cfg.AlertsClientLimits
	default:
		return false
	}
}

func alertIcon(eventType string) string {
	switch eventType {
	case events.NodeOffline, events.TunnelDown:
		return "🚨"
	case events.NodeOnline, events.TunnelUp:
		return "✅"
	case events.SecurityBan:
		return "🛡"
	default:
		return "⚠️"
	}
}

func (s *Service) HandleEvent(e events.Event) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cfg := Load(ctx, s.store)
	if !cfg.Enabled || !s.alertEnabled(cfg, e.Type) {
		return
	}
	key := e.Key
	if key == "" {
		key = e.Title
	}
	dedupKey := e.Type + "|" + key

	s.mu.Lock()
	now := s.now()
	if last, ok := s.lastAlert[dedupKey]; ok && now.Sub(last) < s.cooldown {
		s.mu.Unlock()
		return
	}
	for k, t := range s.lastAlert {
		if now.Sub(t) > 24*time.Hour {
			delete(s.lastAlert, k)
		}
	}
	if len(s.lastAlert) >= 10000 {
		var oldestKey string
		var oldestTime time.Time
		first := true
		for k, t := range s.lastAlert {
			if first || t.Before(oldestTime) {
				oldestKey = k
				oldestTime = t
				first = false
			}
		}
		delete(s.lastAlert, oldestKey)
	}
	s.lastAlert[dedupKey] = now
	s.mu.Unlock()

	text := fmt.Sprintf("%s <b>%s</b>\n%s\n<i>%s</i>", alertIcon(e.Type), html.EscapeString(e.Title), html.EscapeString(e.Message), html.EscapeString(e.At.UTC().Format("2006-01-02 15:04:05 UTC")))
	err := sendMessage(ctx, s.hc, cfg, text)
	s.logResult(ctx, e.Type, e.Title, err)
}

func (s *Service) logResult(ctx context.Context, eventType, summary string, err error) {
	status := models.NotifyStatusSent
	errMsg := ""
	if err != nil {
		status = models.NotifyStatusFailed
		errMsg = err.Error()
	}
	_ = s.store.InsertNotificationLog(ctx, models.NotifyChannelTelegram, eventType, status, summary, errMsg)
}

func (s *Service) SendReport(ctx context.Context, persistSnapshot bool) error {
	cfg := Load(ctx, s.store)
	text, total, err := BuildReport(ctx, s.store, s.now())
	if err != nil {
		s.logResult(ctx, "report", "daily report", err)
		return err
	}
	err = sendMessage(ctx, s.hc, cfg, text)
	s.logResult(ctx, "report", "daily status report", err)
	if err == nil && persistSnapshot {
		_ = s.store.SetSetting(ctx, keyTrafficSnapshot, strconv.FormatInt(total, 10), false)
	}
	return err
}

func (s *Service) SendBackup(ctx context.Context) error {
	cfg := Load(ctx, s.store)
	passphrase, _, passErr := s.store.GetSetting(ctx, KeyBackupPassphrase)
	if passErr != nil && !errors.Is(passErr, database.ErrNotFound) {
		err := fmt.Errorf("stored backup passphrase cannot be decrypted; refusing to send master-key backup to Telegram")
		s.logResult(ctx, "backup", "encrypted backup skipped", err)
		return err
	}
	if passphrase == "" {
		s.logResult(ctx, "backup", "encrypted backup skipped", ErrBackupPassphraseRequired)
		return ErrBackupPassphraseRequired
	}
	res, err := backup.Create(ctx, s.store, passphrase)
	if err != nil {
		s.logResult(ctx, "backup", "encrypted backup", err)
		return err
	}
	filename := FormatBackupFilename(s.now(), cfg.BackupTimezone)
	caption := FormatBackupCaption(ctx, s.store, s.version, cfg.BackupTimezone, res)
	err = sendDocument(ctx, s.hc, cfg, filename, res.Data, caption)
	shaPrefix := res.SHA256
	if len(shaPrefix) > 16 {
		shaPrefix = shaPrefix[:16]
	}
	s.logResult(ctx, "backup", filename+" sha256:"+shaPrefix, err)
	if err == nil {
		_ = s.store.SetSetting(ctx, keyLastBackupAt, s.now().UTC().Format(time.RFC3339), false)
	}
	return err
}

func (s *Service) Tick(ctx context.Context) {
	cfg := Load(ctx, s.store)
	if !cfg.Enabled || !cfg.HasBotToken || len(cfg.ChatIDs) == 0 {
		return
	}
	now := s.now()

	if cfg.DailyReportEnabled {
		loc, err := ParseTimezone(cfg.DailyReportTimezone)
		h, m, cerr := ParseClock(cfg.DailyReportTime)
		if err == nil && cerr == nil {
			local := now.In(loc)
			today := local.Format("2006-01-02")
			scheduled := time.Date(local.Year(), local.Month(), local.Day(), h, m, 0, 0, loc)
			last := s.store.GetSettingOrDefault(ctx, keyLastReportDate, "")
			if !local.Before(scheduled) && last != today {
				if err := s.SendReport(ctx, true); err == nil {
					_ = s.store.SetSetting(ctx, keyLastReportDate, today, false)
				}
			}
		}
	}

	if cfg.AutoBackupEnabled || cfg.BackupEnabled {
		lastDate := s.store.GetSettingOrDefault(ctx, keyLastBackupDate, "")
		due, today, err := ShouldTriggerNightlyBackup(now, cfg.BackupTime, cfg.BackupTimezone, lastDate)
		if err == nil && due {
			passphrase, _, passErr := s.store.GetSetting(ctx, KeyBackupPassphrase)
			if passphrase == "" || (passErr != nil && !errors.Is(passErr, database.ErrNotFound)) {
				if s.store.GetSettingOrDefault(ctx, keyLastBackupSkip, "") != today {
					_ = s.store.SetSetting(ctx, keyLastBackupSkip, today, false)
					_ = s.SendBackup(ctx)
				}
			} else {
				lastTryRaw := s.store.GetSettingOrDefault(ctx, keyLastBackupTry, "")
				lastTry, parseErr := time.Parse(time.RFC3339, lastTryRaw)
				if parseErr != nil || now.Sub(lastTry) >= time.Hour {
					_ = s.store.SetSetting(ctx, keyLastBackupTry, now.UTC().Format(time.RFC3339), false)
					if sendErr := s.SendBackup(ctx); sendErr == nil {
						_ = s.store.SetSetting(ctx, keyLastBackupDate, today, false)
					}
				}
			}
		}
	}
}

func (s *Service) Start() {
	go func() {
		defer close(s.doneCh)
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-s.stopCh:
				return
			case <-ticker.C:
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
				s.Tick(ctx)
				cancel()
			}
		}
	}()
}

func (s *Service) Stop() {
	s.stopOnce.Do(func() { close(s.stopCh) })
}
