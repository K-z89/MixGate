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
	// The limiter keys on the immutable admin ID, not the username.
	ipKey, userKey := loginRateLimitKeys("203.0.113.1", 7)
	if ipKey != "ip:203.0.113.1" {
		t.Fatalf("login limiter ip key = %q", ipKey)
	}
	if userKey != "user:7" {
		t.Fatalf("login limiter key = %q", userKey)
	}
}
