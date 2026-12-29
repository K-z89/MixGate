package auth

import (
	"net/http/httptest"
	"testing"
	"time"

	"mixgate/internal/models"

	"github.com/golang-jwt/jwt/v5"
)

func TestWave1JWTHS256Pinned(t *testing.T) {
	secret := "wave1-test-secret-at-least-32-chars!!"
	mgr, err := NewManager(secret, time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	admin := &models.Admin{ID: 7, Username: "root", Role: models.RoleSuperAdmin, CustomPath: "/panel", TokenVersion: 1}
	good, err := mgr.IssueToken(admin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.VerifyToken(good); err != nil {
		t.Fatalf("HS256 token rejected: %v", err)
	}
	claims := Claims{
		AdminID:      7,
		Username:     "root",
		Role:         models.RoleSuperAdmin,
		CustomPath:   "/panel",
		TokenVersion: 1,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "mixgate",
			IssuedAt:  jwt.NewNumericDate(time.Now().UTC()),
			ExpiresAt: jwt.NewNumericDate(time.Now().UTC().Add(time.Hour)),
		},
	}
	for _, method := range []*jwt.SigningMethodHMAC{jwt.SigningMethodHS384, jwt.SigningMethodHS512} {
		forged, err := jwt.NewWithClaims(method, claims).SignedString([]byte(secret))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.VerifyToken(forged); err == nil {
			t.Fatalf("%s token accepted, want rejection", method.Alg())
		}
	}
	noneToken, err := jwt.NewWithClaims(jwt.SigningMethodNone, claims).SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.VerifyToken(noneToken); err == nil {
		t.Fatal("none-alg token accepted, want rejection")
	}
}

func TestWave1TrustedProxyClientIP(t *testing.T) {
	nets, err := ParseTrustedProxies("10.0.0.0/8,192.168.1.1")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name       string
		remoteAddr string
		realIP     string
		xff        string
		want       string
	}{
		{"spoofed headers from untrusted remote ignored", "203.0.113.9:443", "198.51.100.1", "198.51.100.2", "203.0.113.9"},
		{"trusted proxy real ip", "10.0.0.5:443", "198.51.100.1", "", "198.51.100.1"},
		{"rightmost untrusted xff hop", "10.0.0.5:443", "", "198.51.100.7, 10.0.0.9, 192.168.1.1", "198.51.100.7"},
		{"real ip is trusted proxy falls back to xff", "10.0.0.5:443", "10.0.0.9", "198.51.100.8, 10.0.0.9", "198.51.100.8"},
		{"invalid xff entry fails closed to remote", "10.0.0.5:443", "", "198.51.100.7, not-an-ip", "10.0.0.5"},
		{"loopback proxy trusted by default", "127.0.0.1:443", "198.51.100.3", "", "198.51.100.3"},
		{"all xff hops trusted returns remote", "10.0.0.5:443", "", "10.0.0.9, 192.168.1.1", "10.0.0.5"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/", nil)
			req.RemoteAddr = tc.remoteAddr
			if tc.realIP != "" {
				req.Header.Set("X-Real-IP", tc.realIP)
			}
			if tc.xff != "" {
				req.Header.Set("X-Forwarded-For", tc.xff)
			}
			if got := ClientIPWithTrustedProxies(req, nets); got != tc.want {
				t.Fatalf("ClientIP = %q, want %q", got, tc.want)
			}
		})
	}
}
