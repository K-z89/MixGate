package database

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

func (s *Store) CheckAndMarkWebhookEvent(ctx context.Context, eventID string, ttl time.Duration, now time.Time) (bool, error) {
	eventID = strings.TrimSpace(eventID)
	if eventID == "" || len(eventID) > 256 {
		return false, errors.New("invalid webhook event id")
	}
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	if err := s.PruneExpiredWebhookReplayEvents(ctx, now); err != nil {
		return false, err
	}
	res, err := s.exec(ctx, "INSERT OR IGNORE INTO webhook_replay_events (event_id, expires_at, created_at) VALUES (?, ?, ?)",
		eventID, now.Add(ttl).Format(time.RFC3339), now.Format(time.RFC3339))
	if err != nil {
		return false, fmt.Errorf("record webhook replay event: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("record webhook replay event: %w", err)
	}
	return affected > 0, nil
}

func (s *Store) PruneExpiredWebhookReplayEvents(ctx context.Context, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if _, err := s.exec(ctx, "DELETE FROM webhook_replay_events WHERE expires_at <= ?", now.UTC().Format(time.RFC3339)); err != nil {
		return fmt.Errorf("prune webhook replay events: %w", err)
	}
	return nil
}
