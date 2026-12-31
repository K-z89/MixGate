package auth

import (
	"sync"
	"encoding/hex"
	"crypto/sha256"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"sync"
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

func decodeTOTPSecret(secret string) ([]byte, error) {
	cleaned := strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "=", "").Replace(strings.TrimSpace(secret)))
	if len(cleaned) < 16 || len(cleaned) > 128 {
		return nil, fmt.Errorf("invalid totp secret length")
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(cleaned)
	if err != nil {
		return nil, fmt.Errorf("decode totp secret: %w", err)
	}
	if len(key) < 10 || len(key) > 64 {
		return nil, fmt.Errorf("invalid totp secret length")
	}
	return key, nil
}

func generateTOTPCodeForCounter(key []byte, counter uint64) string {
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
	return fmt.Sprintf("%06d", codeInt%1000000)
}

func GenerateTOTPCode(secret string, at time.Time) (string, error) {
	if at.Unix() < 0 {
		return "", fmt.Errorf("invalid totp time")
	}
	key, err := decodeTOTPSecret(secret)
	if err != nil {
		return "", err
	}
	return generateTOTPCodeForCounter(key, uint64(at.Unix()/totpPeriodSeconds)), nil
}

func matchingTOTPCounter(secret string, code string, now time.Time) (uint64, bool) {
	trimmed := strings.TrimSpace(code)
	if len(trimmed) != totpDigits || now.Unix() < totpPeriodSeconds {
		return 0, false
	}
	for _, r := range trimmed {
		if r < '0' || r > '9' {
			return 0, false
		}
	}
	key, err := decodeTOTPSecret(secret)
	if err != nil {
		return 0, false
	}
	baseCounter := uint64(now.Unix() / totpPeriodSeconds)
	for _, delta := range []int64{-1, 0, 1} {
		counter := uint64(int64(baseCounter) + delta)
		expected := generateTOTPCodeForCounter(key, counter)
		if subtle.ConstantTimeCompare([]byte(trimmed), []byte(expected)) == 1 {
			return counter, true
		}
	}
	return 0, false
}

var totpReplayCache = struct {
	sync.Mutex
	seen map[string]time.Time
}{seen: make(map[string]time.Time)}

func VerifyTOTPCodeOnce(secret string, code string, now time.Time, scope string) bool {
	counter, ok := matchingTOTPCounter(secret, code, now)
	if !ok {
		return false
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(scope) + "\x00" + strings.TrimSpace(secret) + "\x00" + fmt.Sprintf("%d", counter)))
	key := fmt.Sprintf("%x", sum[:])
	totpReplayCache.Lock()
	defer totpReplayCache.Unlock()
	for seenKey, expiresAt := range totpReplayCache.seen {
		if !now.Before(expiresAt) {
			delete(totpReplayCache.seen, seenKey)
		}
	}
	if _, exists := totpReplayCache.seen[key]; exists {
		return false
	}
	if len(totpReplayCache.seen) >= 10000 {
		return false
	}
	totpReplayCache.seen[key] = now.Add(2 * totpPeriodSeconds * time.Second)
	return true
}

func VerifyTOTPCode(secret string, code string, now time.Time) bool {
	_, ok := matchingTOTPCounter(secret, code, now)
	return ok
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
