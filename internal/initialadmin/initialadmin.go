package initialadmin

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"time"

	"mixgate/internal/config"
	"mixgate/internal/crypto"
	"mixgate/internal/database"
	"mixgate/internal/models"
)

type Credentials struct {
	AdminID    int64
	Username   string
	Password   string
	CustomPath string
}

func CreateIfNone(ctx context.Context, store *database.Store, source string) (*Credentials, bool, error) {
	count, err := store.CountAdmins(ctx)
	if err != nil {
		return nil, false, err
	}
	if count > 0 {
		return nil, false, nil
	}
	password, err := crypto.RandomPassword(20)
	if err != nil {
		return nil, false, err
	}
	customPath, err := config.RandomCustomPath()
	if err != nil {
		return nil, false, err
	}
	passHash, err := crypto.HashPassword(password)
	if err != nil {
		return nil, false, err
	}
	admin := &models.Admin{
		Username:     "admin",
		PasswordHash: passHash,
		Role:         models.RoleSuperAdmin,
		CustomPath:   customPath,
		Permissions: models.AdminPermissions{
			AllowedNodes:       []int64{},
			AllowedInbounds:    []int64{},
			CanCreateClient:    true,
			CanEditClient:      true,
			CanDeleteClient:    true,
			CanManageNodes:     true,
			CanViewStats:       true,
			CanManageInbounds:  true,
			CanManageOutbounds: true,
			CanManageRouting:   true,
			CanViewDocs:        true,
		},
		Enabled: true,
	}
	id, err := store.CreateAdmin(ctx, admin)
	if err != nil {
		return nil, false, err
	}
	_ = store.InsertAuditLog(ctx, &id, "system.bootstrap", "admin", fmt.Sprintf("%d", id), "127.0.0.1", map[string]any{
		"username":    admin.Username,
		"custom_path": customPath,
		"source":      source,
	})
	return &Credentials{
		AdminID:    id,
		Username:   admin.Username,
		Password:   password,
		CustomPath: customPath,
	}, true, nil
}

func InvalidatePriorSessions(ctx context.Context, store *database.Store, adminID int64) error {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Errorf("generate token version: %w", err)
	}
	version := int64(binary.BigEndian.Uint64(buf)&((1<<48)-1)) + (1 << 40)
	if err := store.SetAdminTokenVersion(ctx, adminID, version); err != nil {
		return err
	}
	if err := store.RevokeAdminTokensBefore(ctx, adminID, time.Now().UTC()); err != nil {
		return fmt.Errorf("record token revocation epoch: %w", err)
	}
	secret, err := crypto.RandomTokenHex(32)
	if err != nil {
		return err
	}
	if err := store.SetSetting(ctx, "jwt_secret", secret, true); err != nil {
		return fmt.Errorf("rotate jwt secret: %w", err)
	}
	return nil
}
