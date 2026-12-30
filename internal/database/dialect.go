package database

import (
	"context"
	"database/sql"
	"regexp"
	"strconv"
	"strings"
)

const (
	EngineSQLite   = "sqlite"
	EnginePostgres = "postgres"
)

var (
	reAutoInc        = regexp.MustCompile(`(?i)\bINTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT\b`)
	reDefaultCurTS   = regexp.MustCompile(`(?i)\bDEFAULT\s+CURRENT_TIMESTAMP\b`)
	reDateTimeType   = regexp.MustCompile(`(?i)\bDATETIME\b`)
	reRealType       = regexp.MustCompile(`(?i)\bREAL\b`)
	reInsertOrIgnore = regexp.MustCompile(`(?i)^\s*INSERT\s+OR\s+IGNORE\s+INTO\b`)
	reInsertOrRepl   = regexp.MustCompile(`(?i)^\s*INSERT\s+OR\s+REPLACE\s+INTO\b`)
	rePragmaStmt     = regexp.MustCompile(`(?i)^\s*PRAGMA\b`)
	reAddColumn      = regexp.MustCompile(`(?i)^(ALTER\s+TABLE\s+\S+\s+ADD\s+COLUMN\s+)`)
)

func NormalizeEngine(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "postgres", "postgresql", "pg":
		return EnginePostgres
	default:
		return EngineSQLite
	}
}

func TranslatePlaceholdersToPostgres(query string) string {
	var b strings.Builder
	b.Grow(len(query) + 16)
	idx := 1
	inSingle := false
	for i := 0; i < len(query); i++ {
		ch := query[i]
		if ch == '\'' {
			b.WriteByte(ch)
			if inSingle && i+1 < len(query) && query[i+1] == '\'' {
				b.WriteByte(query[i+1])
				i++
				continue
			}
			inSingle = !inSingle
			continue
		}
		if ch == '?' && !inSingle {
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(idx))
			idx++
			continue
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func TranslateQuery(engine, query string) string {
	if NormalizeEngine(engine) != EnginePostgres {
		return query
	}
	q := query
	if reInsertOrIgnore.MatchString(q) {
		q = reInsertOrIgnore.ReplaceAllString(q, "INSERT INTO")
		trimmed := strings.TrimRight(strings.TrimSpace(q), ";")
		if !strings.Contains(strings.ToUpper(trimmed), "ON CONFLICT") {
			q = trimmed + " ON CONFLICT DO NOTHING"
		}
	}
	if reInsertOrRepl.MatchString(q) {
		q = reInsertOrRepl.ReplaceAllString(q, "INSERT INTO")
	}
	return TranslatePlaceholdersToPostgres(q)
}

func SplitSQLStatements(raw string) []string {
	var stmts []string
	var cur strings.Builder
	inSingle := false
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if ch == '\'' {
			cur.WriteByte(ch)
			if inSingle && i+1 < len(raw) && raw[i+1] == '\'' {
				cur.WriteByte(raw[i+1])
				i++
				continue
			}
			inSingle = !inSingle
			continue
		}
		if ch == ';' && !inSingle {
			s := strings.TrimSpace(cur.String())
			if s != "" {
				stmts = append(stmts, s)
			}
			cur.Reset()
			continue
		}
		cur.WriteByte(ch)
	}
	if rest := strings.TrimSpace(cur.String()); rest != "" {
		stmts = append(stmts, rest)
	}
	return stmts
}

var (
	reOutboundsV110Create = regexp.MustCompile(`(?i)^CREATE\s+TABLE\s+(IF\s+NOT\s+EXISTS\s+)?outbounds_v110\b`)
	reOutboundsV110Insert = regexp.MustCompile(`(?i)^INSERT\s+INTO\s+outbounds_v110\b`)
	reOutboundsDrop       = regexp.MustCompile(`(?i)^DROP\s+TABLE\s+(IF\s+EXISTS\s+)?outbounds\s*$`)
	reOutboundsV110Rename = regexp.MustCompile(`(?i)^ALTER\s+TABLE\s+outbounds_v110\s+RENAME\s+TO\s+outbounds\s*$`)
	reTunnelsV5Create     = regexp.MustCompile(`(?i)^CREATE\s+TABLE\s+(IF\s+NOT\s+EXISTS\s+)?tunnels_v5\b`)
	reTunnelsV5Insert     = regexp.MustCompile(`(?i)^INSERT\s+INTO\s+tunnels_v5\b`)
	reTunnelsDrop         = regexp.MustCompile(`(?i)^DROP\s+TABLE\s+(IF\s+EXISTS\s+)?tunnels\s*$`)
	reTunnelsV5Rename     = regexp.MustCompile(`(?i)^ALTER\s+TABLE\s+tunnels_v5\s+RENAME\s+TO\s+tunnels\s*$`)
)

const postgresOutboundProtocolCheckStmt = `DO $mixgate$
DECLARE
    c record;
BEGIN
    FOR c IN
        SELECT conname FROM pg_constraint
        WHERE conrelid = 'outbounds'::regclass
          AND contype = 'c'
          AND pg_get_constraintdef(oid) LIKE '%protocol%IN%'
    LOOP
        EXECUTE 'ALTER TABLE outbounds DROP CONSTRAINT ' || quote_ident(c.conname);
    END LOOP;
    ALTER TABLE outbounds ADD CONSTRAINT outbounds_protocol_check CHECK (protocol IN ('wireguard', 'warp', 'vless', 'vmess', 'freedom', 'blackhole', 'socks', 'http', 'trojan', 'shadowsocks', 'tor'));
END
$mixgate$`

const postgresTunnelEngineCheckStmt = `DO $mixgate$
DECLARE
    c record;
BEGIN
    FOR c IN
        SELECT conname FROM pg_constraint
        WHERE conrelid = 'tunnels'::regclass
          AND contype = 'c'
          AND pg_get_constraintdef(oid) LIKE '%engine%IN%'
    LOOP
        EXECUTE 'ALTER TABLE tunnels DROP CONSTRAINT ' || quote_ident(c.conname);
    END LOOP;
    ALTER TABLE tunnels ADD CONSTRAINT tunnels_engine_check CHECK (engine IN ('native', 'backhaul', 'rathole', 'gost', 'udp2raw'));
END
$mixgate$`

func TranslateDDLToPostgres(raw string) []string {
	rawStmts := SplitSQLStatements(raw)
	out := make([]string, 0, len(rawStmts))
	protocolCheckEmitted := false
	tunnelEngineCheckEmitted := false
	for _, stmt := range rawStmts {
		s := strings.TrimSpace(stmt)
		if s == "" || rePragmaStmt.MatchString(s) {
			continue
		}
		if reOutboundsV110Create.MatchString(s) || reOutboundsV110Insert.MatchString(s) || reOutboundsDrop.MatchString(s) || reOutboundsV110Rename.MatchString(s) {
			if !protocolCheckEmitted {
				out = append(out, postgresOutboundProtocolCheckStmt)
				protocolCheckEmitted = true
			}
			continue
		}
		if reTunnelsV5Create.MatchString(s) || reTunnelsV5Insert.MatchString(s) || reTunnelsDrop.MatchString(s) || reTunnelsV5Rename.MatchString(s) {
			if !tunnelEngineCheckEmitted {
				out = append(out, postgresTunnelEngineCheckStmt)
				tunnelEngineCheckEmitted = true
			}
			continue
		}
		s = reAutoInc.ReplaceAllString(s, "BIGSERIAL PRIMARY KEY")
		s = reDefaultCurTS.ReplaceAllString(s, `DEFAULT (TO_CHAR(CURRENT_TIMESTAMP AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))`)
		s = reDateTimeType.ReplaceAllString(s, "TEXT")
		s = reRealType.ReplaceAllString(s, "DOUBLE PRECISION")
		if !strings.Contains(strings.ToUpper(s), "ADD COLUMN IF NOT EXISTS") {
			s = reAddColumn.ReplaceAllString(s, "${1}IF NOT EXISTS ")
		}
		if reInsertOrIgnore.MatchString(s) {
			s = reInsertOrIgnore.ReplaceAllString(s, "INSERT INTO")
			if !strings.Contains(strings.ToUpper(s), "ON CONFLICT") {
				s = s + " ON CONFLICT DO NOTHING"
			}
		}
		out = append(out, s)
	}
	return out
}

func (s *Store) exec(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return s.db.ExecContext(ctx, TranslateQuery(s.engine, query), args...)
}

func (s *Store) query(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return s.db.QueryContext(ctx, TranslateQuery(s.engine, query), args...)
}

func (s *Store) queryRow(ctx context.Context, query string, args ...any) *sql.Row {
	return s.db.QueryRowContext(ctx, TranslateQuery(s.engine, query), args...)
}

func (s *Store) insertID(ctx context.Context, query string, args ...any) (int64, error) {
	if s.engine == EnginePostgres {
		q := strings.TrimRight(strings.TrimSpace(TranslateQuery(s.engine, query)), ";")
		if !strings.Contains(strings.ToUpper(q), "RETURNING") {
			q += " RETURNING id"
		}
		var id int64
		if err := s.db.QueryRowContext(ctx, q, args...).Scan(&id); err != nil {
			return 0, err
		}
		return id, nil
	}
	res, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) txExec(ctx context.Context, tx *sql.Tx, query string, args ...any) (sql.Result, error) {
	return tx.ExecContext(ctx, TranslateQuery(s.engine, query), args...)
}

func (s *Store) txQueryRow(ctx context.Context, tx *sql.Tx, query string, args ...any) *sql.Row {
	return tx.QueryRowContext(ctx, TranslateQuery(s.engine, query), args...)
}

func (s *Store) txInsertID(ctx context.Context, tx *sql.Tx, query string, args ...any) (int64, error) {
	if s.engine == EnginePostgres {
		q := strings.TrimRight(strings.TrimSpace(TranslateQuery(s.engine, query)), ";")
		if !strings.Contains(strings.ToUpper(q), "RETURNING") {
			q += " RETURNING id"
		}
		var id int64
		if err := tx.QueryRowContext(ctx, q, args...).Scan(&id); err != nil {
			return 0, err
		}
		return id, nil
	}
	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}
