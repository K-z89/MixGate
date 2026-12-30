package auth

import (
	"testing"
	"time"
)

func TestSweepTOTPReplayRejected(t *testing.T) {
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0).UTC()
	code, err := GenerateTOTPCode(secret, now)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyTOTPCodeOnce(secret, code, now, "admin:1") {
		t.Fatal("first use should pass")
	}
	if VerifyTOTPCodeOnce(secret, code, now.Add(30*time.Second), "admin:1") {
		t.Fatal("replay within acceptance window should fail")
	}
	if VerifyTOTPCode(secret, "12ab56", now) {
		t.Fatal("non-digit code should fail")
	}
}
