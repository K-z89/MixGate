package database

import (
	"io/fs"
	"strings"
	"testing"
)

func TestMigration021UDP2RawEnginePostgresTranslation(t *testing.T) {
	raw, err := fs.ReadFile(migrationsFS, "migrations/021_udp2raw_faketcp_engine.sql")
	if err != nil {
		t.Fatalf("read migration 021: %v", err)
	}
	if !strings.Contains(string(raw), "'udp2raw'") {
		t.Fatalf("migration 021 must allow udp2raw engine")
	}
	stmts := TranslateDDLToPostgres(string(raw))
	joined := strings.Join(stmts, "\n")
	if !strings.Contains(joined, "tunnels_engine_check") || !strings.Contains(joined, "'udp2raw'") {
		t.Fatalf("postgres translation must swap engine check constraint:\n%s", joined)
	}
	if strings.Contains(joined, "tunnels_v5") {
		t.Fatalf("postgres translation must not rebuild tunnels table:\n%s", joined)
	}
}
