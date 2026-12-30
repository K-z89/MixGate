package database

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

func (s *Store) ClaimTelemetryHeartbeat(ctx context.Context, nodeID int64, heartbeatID string, now time.Time) (bool, error) {
	heartbeatID = strings.TrimSpace(heartbeatID)
	if nodeID <= 0 || heartbeatID == "" || len(heartbeatID) > 128 {
		return false, errors.New("invalid telemetry heartbeat id")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	if _, err := s.exec(ctx, "DELETE FROM telemetry_heartbeat_receipts WHERE received_at < ?", now.AddDate(0, 0, -7).Unix()); err != nil {
		return false, fmt.Errorf("prune telemetry heartbeat receipts: %w", err)
	}
	res, err := s.exec(ctx, "INSERT OR IGNORE INTO telemetry_heartbeat_receipts (node_id, heartbeat_id, received_at) VALUES (?, ?, ?)", nodeID, heartbeatID, now.Unix())
	if err != nil {
		return false, fmt.Errorf("record telemetry heartbeat receipt: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("record telemetry heartbeat receipt: %w", err)
	}
	return affected > 0, nil
}
