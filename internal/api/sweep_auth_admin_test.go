package api

import (
	"testing"

	"mixgate/internal/models"
)

func TestSweepAdminValidation(t *testing.T) {
	if err := validateAdminUsername("bad name"); err == nil {
		t.Fatal("expected whitespace username rejection")
	}
	permissions := models.AdminPermissions{AllowedNodes: []int64{2, 2, 3}, AllowedInbounds: []int64{4}}
	if err := validateAdminPermissions(&permissions); err != nil {
		t.Fatal(err)
	}
	if len(permissions.AllowedNodes) != 2 {
		t.Fatalf("allowed nodes not deduped: %v", permissions.AllowedNodes)
	}
	permissions.AllowedInbounds = []int64{-1}
	if err := validateAdminPermissions(&permissions); err == nil {
		t.Fatal("expected negative inbound id rejection")
	}
	if err := validateAdminQuotas(0, 1000001); err == nil {
		t.Fatal("expected max clients cap")
	}
	_, userKey := loginRateLimitKeys("203.0.113.1", "Admin")
	if userKey != "user:admin" {
		t.Fatalf("login limiter key = %q", userKey)
	}
}
