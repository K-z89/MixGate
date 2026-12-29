package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"mixgate/internal/models"
)

const vpnProviderAccountSelectQuery = `
	SELECT id, provider, name, secret_enc, created_at, updated_at
	FROM vpn_provider_accounts
`

func (s *Store) CreateVPNProviderAccount(ctx context.Context, provider, name, secret string) (*models.VPNProviderAccount, error) {
	provider = strings.TrimSpace(strings.ToLower(provider))
	name = strings.TrimSpace(name)
	if provider == "" || name == "" {
		return nil, errors.New("provider and name are required")
	}
	if strings.TrimSpace(secret) == "" {
		return nil, errors.New("secret is required")
	}
	encSecret, err := s.enc.Encrypt(secret)
	if err != nil {
		return nil, fmt.Errorf("encrypt vpn provider secret: %w", err)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	id, err := s.insertID(ctx, `
		INSERT INTO vpn_provider_accounts (provider, name, secret_enc, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?)
	`, provider, name, encSecret, now, now)
	if err != nil {
		return nil, fmt.Errorf("insert vpn provider account: %w", err)
	}
	return s.GetVPNProviderAccountByID(ctx, id)
}

func (s *Store) GetVPNProviderAccountByID(ctx context.Context, id int64) (*models.VPNProviderAccount, error) {
	row := s.queryRow(ctx, vpnProviderAccountSelectQuery+" WHERE id = ?", id)
	return scanVPNProviderAccount(row)
}

func (s *Store) ListVPNProviderAccounts(ctx context.Context) ([]models.VPNProviderAccount, error) {
	rows, err := s.query(ctx, vpnProviderAccountSelectQuery+" ORDER BY provider ASC, name ASC, id ASC")
	if err != nil {
		return nil, fmt.Errorf("list vpn provider accounts: %w", err)
	}
	defer rows.Close()

	list := make([]models.VPNProviderAccount, 0)
	for rows.Next() {
		item, err := scanVPNProviderAccount(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, *item)
	}
	return list, rows.Err()
}

func (s *Store) DeleteVPNProviderAccount(ctx context.Context, id int64) error {
	res, err := s.exec(ctx, "DELETE FROM vpn_provider_accounts WHERE id = ?", id)
	if err != nil {
		return fmt.Errorf("delete vpn provider account: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) GetVPNProviderAccountSecret(ctx context.Context, id int64) (string, *models.VPNProviderAccount, error) {
	account, err := s.GetVPNProviderAccountByID(ctx, id)
	if err != nil {
		return "", nil, err
	}
	if strings.TrimSpace(account.SecretEnc) == "" {
		return "", account, errors.New("vpn provider account has no stored secret")
	}
	plain, err := s.enc.Decrypt(account.SecretEnc)
	if err != nil {
		return "", nil, fmt.Errorf("decrypt vpn provider secret: %w", err)
	}
	return plain, account, nil
}

func scanVPNProviderAccount(scanner rowScanner) (*models.VPNProviderAccount, error) {
	var account models.VPNProviderAccount
	var createdRaw string
	var updatedRaw string
	err := scanner.Scan(
		&account.ID, &account.Provider, &account.Name, &account.SecretEnc,
		&createdRaw, &updatedRaw,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("scan vpn provider account: %w", err)
	}
	account.SecretSet = strings.TrimSpace(account.SecretEnc) != ""
	account.CreatedAt = parseSQLiteTime(createdRaw)
	account.UpdatedAt = parseSQLiteTime(updatedRaw)
	return &account, nil
}
