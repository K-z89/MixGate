package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"mixgate/internal/models"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

const (
	SessionCookieName = "mg_session"
	CSRFCookieName    = "mg_csrf"
	CSRFHeaderName    = "X-CSRF-Token"
)

type Claims struct {
	AdminID      int64  `json:"aid"`
	Username     string `json:"usr"`
	Role         string `json:"role"`
	CustomPath   string `json:"path"`
	TokenVersion int64  `json:"tv"`
	jwt.RegisteredClaims
}

type RevocationChecker interface {
	IsTokenRevoked(ctx context.Context, jti string, adminID int64, issuedAt time.Time) (bool, error)
}

type Manager struct {
	secret        []byte
	ttl           time.Duration
	secureCookies bool
	revMu         sync.RWMutex
	revChecker    RevocationChecker
	revokedCache  map[string]time.Time
	revokedEpochs map[int64]time.Time
}

func NewManager(secret string, ttl time.Duration, secureCookies bool) (*Manager, error) {
	if len(secret) < 32 {
		return nil, errors.New("jwt secret must be at least 32 characters")
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	return &Manager{
		secret:        []byte(secret),
		ttl:           ttl,
		secureCookies: secureCookies,
		revokedCache:  make(map[string]time.Time),
		revokedEpochs: make(map[int64]time.Time),
	}, nil
}

func (m *Manager) SetRevocationChecker(checker RevocationChecker) {
	m.revMu.Lock()
	defer m.revMu.Unlock()
	m.revChecker = checker
}

func (m *Manager) HasRevocationChecker() bool {
	m.revMu.RLock()
	defer m.revMu.RUnlock()
	return m.revChecker != nil
}

func (m *Manager) MarkTokenRevoked(jti string, expiresAt time.Time) {
	if strings.TrimSpace(jti) == "" {
		return
	}
	m.revMu.Lock()
	defer m.revMu.Unlock()
	if m.revokedCache == nil {
		m.revokedCache = make(map[string]time.Time)
	}
	m.revokedCache[jti] = expiresAt
	m.pruneRevokedCacheLocked(time.Now().UTC())
}

func (m *Manager) MarkAdminTokensRevoked(adminID int64, cutoff time.Time) {
	if adminID <= 0 {
		return
	}
	m.revMu.Lock()
	defer m.revMu.Unlock()
	if m.revokedEpochs == nil {
		m.revokedEpochs = make(map[int64]time.Time)
	}
	if existing, ok := m.revokedEpochs[adminID]; !ok || cutoff.After(existing) {
		m.revokedEpochs[adminID] = cutoff
	}
}

func (m *Manager) pruneRevokedCacheLocked(now time.Time) {
	if len(m.revokedCache) < 4096 {
		return
	}
	for jti, expiresAt := range m.revokedCache {
		if !expiresAt.IsZero() && now.After(expiresAt) {
			delete(m.revokedCache, jti)
		}
	}
}

func (m *Manager) IsRevoked(ctx context.Context, claims *Claims) (bool, error) {
	if claims == nil {
		return true, nil
	}
	issuedAt := time.Time{}
	if claims.IssuedAt != nil {
		issuedAt = claims.IssuedAt.Time
	}
	m.revMu.RLock()
	if claims.ID != "" {
		if _, ok := m.revokedCache[claims.ID]; ok {
			m.revMu.RUnlock()
			return true, nil
		}
	}
	if cutoff, ok := m.revokedEpochs[claims.AdminID]; ok && !issuedAt.IsZero() && issuedAt.Unix() < cutoff.Unix() {
		m.revMu.RUnlock()
		return true, nil
	}
	checker := m.revChecker
	m.revMu.RUnlock()
	if checker == nil {
		return false, nil
	}
	revoked, err := checker.IsTokenRevoked(ctx, claims.ID, claims.AdminID, issuedAt)
	if err != nil {
		return false, err
	}
	if revoked && claims.ID != "" {
		expiresAt := time.Now().UTC().Add(m.ttl)
		if claims.ExpiresAt != nil {
			expiresAt = claims.ExpiresAt.Time
		}
		m.MarkTokenRevoked(claims.ID, expiresAt)
	}
	return revoked, nil
}

func (m *Manager) IssueToken(admin *models.Admin) (string, error) {
	now := time.Now().UTC()
	tv := admin.TokenVersion
	if tv <= 0 {
		tv = 1
	}
	claims := Claims{
		AdminID:      admin.ID,
		Username:     admin.Username,
		Role:         admin.Role,
		CustomPath:   admin.CustomPath,
		TokenVersion: tv,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        uuid.NewString(),
			Subject:   fmt.Sprintf("%d", admin.ID),
			Issuer:    "mixgate",
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(m.ttl)),
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString(m.secret)
	if err != nil {
		return "", fmt.Errorf("sign jwt: %w", err)
	}
	return signed, nil
}

func (m *Manager) VerifyToken(tokenStr string) (*Claims, error) {
	parsed, err := jwt.ParseWithClaims(tokenStr, &Claims{}, func(token *jwt.Token) (any, error) {
		if token.Method != jwt.SigningMethodHS256 {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return m.secret, nil
	}, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}))
	if err != nil {
		return nil, fmt.Errorf("verify jwt: %w", err)
	}
	claims, ok := parsed.Claims.(*Claims)
	if !ok || !parsed.Valid {
		return nil, errors.New("invalid jwt claims")
	}
	if claims.AdminID <= 0 || claims.ExpiresAt == nil || claims.IssuedAt == nil {
		return nil, errors.New("invalid jwt claims")
	}
	if claims.Issuer != "" && claims.Issuer != "mixgate" {
		return nil, errors.New("invalid jwt issuer")
	}
	return claims, nil
}

func isHTTPSRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	if !IsTrustedProxyRequest(r) {
		return false
	}
	proto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))
	if idx := strings.IndexByte(proto, ','); idx >= 0 {
		proto = strings.TrimSpace(proto[:idx])
	}
	return strings.EqualFold(proto, "https")
}

func (m *Manager) cookieSecure(r *http.Request) bool {
	return m.secureCookies || isHTTPSRequest(r)
}

func (m *Manager) SetSessionCookie(w http.ResponseWriter, token string, path string) {
	m.SetSessionCookieForRequest(w, nil, token, path)
}

func (m *Manager) SetSessionCookieForRequest(w http.ResponseWriter, r *http.Request, token string, path string) {
	if path == "" {
		path = "/"
	}
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    token,
		Path:     path,
		HttpOnly: true,
		Secure:   m.cookieSecure(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(m.ttl.Seconds()),
	})
}

func (m *Manager) ClearSessionCookie(w http.ResponseWriter, path string) {
	m.ClearSessionCookieForRequest(w, nil, path)
}

func (m *Manager) ClearSessionCookieForRequest(w http.ResponseWriter, r *http.Request, path string) {
	if path == "" {
		path = "/"
	}
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     path,
		HttpOnly: true,
		Secure:   m.cookieSecure(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}

func (m *Manager) SetCSRFCookie(w http.ResponseWriter, token string, path string) {
	m.SetCSRFCookieForRequest(w, nil, token, path)
}

func (m *Manager) SetCSRFCookieForRequest(w http.ResponseWriter, r *http.Request, token string, path string) {
	if path == "" {
		path = "/"
	}
	http.SetCookie(w, &http.Cookie{
		Name:     CSRFCookieName,
		Value:    token,
		Path:     path,
		HttpOnly: false,
		Secure:   m.cookieSecure(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(m.ttl.Seconds()),
	})
}

func (m *Manager) ClearCSRFCookie(w http.ResponseWriter, path string) {
	m.ClearCSRFCookieForRequest(w, nil, path)
}

func (m *Manager) ClearCSRFCookieForRequest(w http.ResponseWriter, r *http.Request, path string) {
	if path == "" {
		path = "/"
	}
	http.SetCookie(w, &http.Cookie{
		Name:     CSRFCookieName,
		Value:    "",
		Path:     path,
		HttpOnly: false,
		Secure:   m.cookieSecure(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}
