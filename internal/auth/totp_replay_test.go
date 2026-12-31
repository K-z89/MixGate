package auth

import (
	"testing"
	"time"
)

func TestTOTPReplayRejected(t *testing.T) {
	secret, err := GenerateTOTPSecret()
	if err != nil { t.Fatal(err) }
	now := time.Now().UTC()
	code, err := GenerateTOTPCode(secret, now)
	if err != nil { t.Fatal(err) }
	if !VerifyTOTPCodeOnce(secret, code, now) { t.Fatal("first use should pass") }
	if VerifyTOTPCodeOnce(secret, code, now) { t.Fatal("replay should fail") }
}
