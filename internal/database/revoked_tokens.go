package database

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

func hashJTI(jti string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(jti)))
	return hex.EncodeToString(sum[:])
}

func (s *Store) RevokeToken(ctx context.Context, jti string, adminID int64, expiresAt time.Time) error {
	if strings.TrimSpace(jti) == "" {
		return nil
	}
	if expiresAt.IsZero() {
		expiresAt = time.Now().UTC().Add(24 * time.Hour)
	}
	_, err := s.exec(ctx, "INSERT OR IGNORE INTO revoked_tokens (jti_hash, admin_id, expires_at, revoked_at) VALUES (?, ?, ?, ?)",
		hashJTI(jti), adminID, expiresAt.UTC().Format(time.RFC3339), time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		return fmt.Errorf("revoke token: %w", err)
	}
	_ = s.PruneExpiredRevokedTokens(ctx)
	return nil
}

func (s *Store) RevokeAdminTokensBefore(ctx context.Context, adminID int64, cutoff time.Time) error {
	if adminID <= 0 {
		return nil
	}
	if cutoff.IsZero() {
		cutoff = time.Now().UTC()
	}
	stamp := cutoff.UTC().Format(time.RFC3339)
	if _, err := s.exec(ctx, "INSERT OR IGNORE INTO token_revocation_epochs (admin_id, revoked_before) VALUES (?, ?)", adminID, stamp); err != nil {
		return fmt.Errorf("record token revocation epoch: %w", err)
	}
	if _, err := s.exec(ctx, "UPDATE token_revocation_epochs SET revoked_before = ? WHERE admin_id = ? AND revoked_before < ?", stamp, adminID, stamp); err != nil {
		return fmt.Errorf("advance token revocation epoch: %w", err)
	}
	_ = s.PruneExpiredRevokedTokens(ctx)
	return nil
}

func (s *Store) IsTokenRevoked(ctx context.Context, jti string, adminID int64, issuedAt time.Time) (bool, error) {
	if strings.TrimSpace(jti) != "" {
		var count int
		err := s.queryRow(ctx, "SELECT COUNT(1) FROM revoked_tokens WHERE jti_hash = ?", hashJTI(jti)).Scan(&count)
		if err != nil {
			return false, fmt.Errorf("check revoked token: %w", err)
		}
		if count > 0 {
			return true, nil
		}
	}
	if adminID > 0 && !issuedAt.IsZero() {
		var revokedBefore string
		err := s.queryRow(ctx, "SELECT revoked_before FROM token_revocation_epochs WHERE admin_id = ?", adminID).Scan(&revokedBefore)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return false, nil
			}
			return false, fmt.Errorf("check token revocation epoch: %w", err)
		}
		cutoff, parseErr := time.Parse(time.RFC3339, revokedBefore)
		if parseErr == nil && issuedAt.Unix() < cutoff.Unix() {
			return true, nil
		}
	}
	return false, nil
}

func (s *Store) PruneExpiredRevokedTokens(ctx context.Context) error {
	_, err := s.exec(ctx, "DELETE FROM revoked_tokens WHERE expires_at < ?", time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		return fmt.Errorf("prune revoked tokens: %w", err)
	}
	return nil
}
