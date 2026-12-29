package migration

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

func openReadOnlySQLite(dbPath string) (*sql.DB, error) {
	trimmed := strings.TrimSpace(dbPath)
	if trimmed == "" || strings.ContainsRune(trimmed, 0) {
		return nil, errors.New("invalid sqlite database path")
	}
	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, fmt.Errorf("resolve sqlite database path: %w", err)
	}
	info, err := os.Lstat(absPath)
	if err != nil {
		return nil, fmt.Errorf("stat sqlite database: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errors.New("sqlite database path must be a regular file")
	}
	dsn := url.URL{Scheme: "file", Path: filepath.ToSlash(absPath), RawQuery: "mode=ro&_pragma=busy_timeout(3000)"}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, fmt.Errorf("open sqlite database: %w", err)
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

var sqliteTableInfoQueries = map[string]string{
	"users":    "PRAGMA table_info(users)",
	"inbounds": "PRAGMA table_info(inbounds)",
	"proxies":  "PRAGMA table_info(proxies)",
}

var marzbanIntColumnExprs = map[string]string{
	"used_traffic":            "COALESCE(used_traffic, 0)",
	"data_limit":              "COALESCE(data_limit, 0)",
	"expire":                  "COALESCE(expire, 0)",
	"on_hold_expire_duration": "COALESCE(on_hold_expire_duration, 0)",
}
