package auth

import (
	"sync"
	"encoding/hex"
	"crypto/sha256"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	totpPeriodSeconds = 30
	totpDigits        = 6
)

func GenerateTOTPSecret() (string, error) {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate totp secret: %w", err)
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw), nil
}

func BuildTOTPURI(issuer string, account string, secret string) string {
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	params := url.Values{}
	params.Set("secret", secret)
	params.Set("issuer", issuer)
	params.Set("algorithm", "SHA1")
	params.Set("digits", "6")
	params.Set("period", "30")
	return fmt.Sprintf("otpauth://totp/%s?%s", label, params.Encode())
}

func GenerateTOTPCode(secret string, at time.Time) (string, error) {
	cleaned := strings.ToUpper(strings.TrimSpace(secret))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(cleaned)
	if err != nil {
		return "", fmt.Errorf("decode totp secret: %w", err)
	}

	counter := uint64(at.Unix() / totpPeriodSeconds)
	msg := make([]byte, 8)
	binary.BigEndian.PutUint64(msg, counter)

	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(msg)
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	codeInt := (int(sum[offset]&0x7f) << 24) |
		(int(sum[offset+1]&0xff) << 16) |
		(int(sum[offset+2]&0xff) << 8) |
		int(sum[offset+3]&0xff)

	otp := codeInt % 1000000
	return fmt.Sprintf("%06d", otp), nil
}

func VerifyTOTPCode(secret string, code string, now time.Time) bool {
	trimmed := strings.TrimSpace(code)
	if len(trimmed) != totpDigits {
		return false
	}
	for _, delta := range []int64{-1, 0, 1} {
		t := now.Add(time.Duration(delta*totpPeriodSeconds) * time.Second)
		expected, err := GenerateTOTPCode(secret, t)
		if err != nil {
			return false
		}
		if subtle.ConstantTimeCompare([]byte(trimmed), []byte(expected)) == 1 {
			return true
		}
	}
	return false
}

// --- Replay protection -------------------------------------------------
// A TOTP code is valid for up to ~90s (prev/current/next window). Without
// tracking, a captured code can be replayed inside that window. The guard
// remembers hashes of accepted codes briefly and rejects reuse.

var totpReplayMu sync.Mutex
var totpReplaySeen = map[string]time.Time{}

// VerifyTOTPCodeOnce verifies and consumes the code: second use fails.
func VerifyTOTPCodeOnce(secret string, code string, now time.Time) bool {
	if !VerifyTOTPCode(secret, code, now) {
		return false
	}
	sum := sha256.Sum256([]byte(secret + ":" + strings.TrimSpace(code)))
	key := hex.EncodeToString(sum[:])
	totpReplayMu.Lock()
	defer totpReplayMu.Unlock()
	for k, exp := range totpReplaySeen {
		if now.After(exp) {
			delete(totpReplaySeen, k)
		}
	}
	if _, seen := totpReplaySeen[key]; seen {
		return false
	}
	totpReplaySeen[key] = now.Add(2 * time.Minute)
	return true
}
