package api

import (
	"strings"
	"testing"
)

func TestSweepNamedSecretValidation(t *testing.T) {
	if err := validateNamedSecretInput(strings.Repeat("a", 129), "", false); err == nil {
		t.Fatal("expected long name rejection")
	}
	if err := validateNamedSecretInput("hook", "short", true); err == nil {
		t.Fatal("expected short secret rejection")
	}
	if err := validateNamedSecretInput("hook", strings.Repeat("s", 1025), true); err == nil {
		t.Fatal("expected long secret rejection")
	}
	if normalizeAutoConfigProfile("balanced") != "" {
		t.Fatal("legacy invalid autoconfig profile should normalize empty")
	}
	if normalizeAutoConfigProfile("hybrid_wg_reality") != "hybrid_wg_reality" {
		t.Fatal("valid autoconfig profile rejected")
	}
}
