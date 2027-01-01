package database

import (
	"context"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strings"
	"sync"
)

var reCreateTableName = regexp.MustCompile(`(?i)CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?"?([A-Za-z_][A-Za-z0-9_]*)"?`)
var reSafeTableName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func KnownTableNames() ([]string, error) {
	seen := map[string]bool{"schema_migrations": true}
	for _, match := range reCreateTableName.FindAllStringSubmatch(postgresCanonicalSchema, -1) {
		seen[strings.ToLower(match[1])] = true
	}
	names, err := listMigrationFiles()
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		raw, err := fs.ReadFile(migrationsFS, "migrations/"+name)
		if err != nil {
			return nil, fmt.Errorf("read migration %s: %w", name, err)
		}
		for _, match := range reCreateTableName.FindAllStringSubmatch(string(raw), -1) {
			seen[strings.ToLower(match[1])] = true
		}
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	return out, nil
}

func dropTableStatement(engine string, table string) (string, error) {
	if !reSafeTableName.MatchString(table) {
		return "", fmt.Errorf("unsafe table name %q", table)
	}
	if NormalizeEngine(engine) == EnginePostgres {
		return "DROP TABLE IF EXISTS " + quoteIdent(table) + " CASCADE", nil
	}
	return "DROP TABLE IF EXISTS " + quoteIdent(table), nil
}

func (s *Store) existingKnownTables(ctx context.Context, known []string) ([]string, error) {
	knownSet := make(map[string]bool, len(known))
	for _, name := range known {
		knownSet[name] = true
	}
	query := "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
	if s.Engine() == EnginePostgres {
		query = "SELECT tablename FROM pg_catalog.pg_tables WHERE schemaname = current_schema()"
	}
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("list existing tables: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("scan existing table: %w", err)
		}
		if knownSet[strings.ToLower(name)] {
			out = append(out, name)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list existing tables: %w", err)
	}
	sort.Strings(out)
	return out, nil
}

func (s *Store) ResetToFreshInstall(ctx context.Context) error {
	known, err := KnownTableNames()
	if err != nil {
		return err
	}
	existing, err := s.existingKnownTables(ctx, known)
	if err != nil {
		return err
	}
	statements := make([]string, 0, len(existing))
	for _, table := range existing {
		stmt, stmtErr := dropTableStatement(s.Engine(), table)
		if stmtErr != nil {
			return stmtErr
		}
		statements = append(statements, stmt)
	}
	if s.Engine() == EnginePostgres {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin database reset: %w", err)
		}
		for _, stmt := range statements {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("drop table during database reset: %w", err)
			}
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit database reset: %w", err)
		}
		if err := s.migratePostgres(ctx); err != nil {
			return fmt.Errorf("rerun postgres migrations after reset: %w", err)
		}
	} else {
		if err := s.dropTablesSQLite(ctx, statements); err != nil {
			return err
		}
		if err := s.migrateSQLite(ctx); err != nil {
			return fmt.Errorf("rerun migrations after reset: %w", err)
		}
		_, _ = s.db.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)")
		_, _ = s.db.ExecContext(ctx, "VACUUM")
	}
	s.coeffMu.Lock()
	s.coeffCache = nil
	s.coeffMu.Unlock()
	s.quotaMu.Lock()
	s.adminLocks = make(map[int64]*sync.Mutex)
	s.quotaMu.Unlock()
	return nil
}

func (s *Store) dropTablesSQLite(ctx context.Context, statements []string) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire connection for database reset: %w", err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "PRAGMA foreign_keys=OFF"); err != nil {
		return fmt.Errorf("disable foreign keys for database reset: %w", err)
	}
	defer func() {
		_, _ = conn.ExecContext(context.Background(), "PRAGMA foreign_keys=ON")
	}()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin database reset: %w", err)
	}
	for _, stmt := range statements {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("drop table during database reset: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit database reset: %w", err)
	}
	return nil
}
