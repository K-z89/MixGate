package database

import (
	"strings"
	"testing"
)

func TestClientSortOrderClauseAllowlistRejection(t *testing.T) {
	attacks := []string{
		"created_at; DROP TABLE clients",
		"(CASE WHEN 1=1 THEN email_or_name END)",
		"email_or_name DESC; SELECT pg_sleep(5)",
		"random()",
		"traffic_used_bytes DESC, (SELECT password_hash FROM admins)",
	}
	for _, attack := range attacks {
		clause, ok := clientSortOrderClause(attack)
		if ok {
			t.Fatalf("sort %q must be rejected by allowlist", attack)
		}
		if clause != clientSortOrderClauses[""] {
			t.Fatalf("sort %q must fall back to default clause, got %q", attack, clause)
		}
		if strings.Contains(clause, attack) {
			t.Fatalf("attack text leaked into ORDER BY clause: %q", clause)
		}
	}
	clause, ok := clientSortOrderClause(" NAME_DESC ")
	if !ok || !strings.Contains(clause, "LOWER(c.email_or_name) DESC") {
		t.Fatalf("allowlisted sort rejected: ok=%v clause=%q", ok, clause)
	}
}

func TestEscapeLikePattern(t *testing.T) {
	got := escapeLikePattern(`100%_match\path`)
	want := `100\%\_match\\path`
	if got != want {
		t.Fatalf("escapeLikePattern = %q, want %q", got, want)
	}
}
