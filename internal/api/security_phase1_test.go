package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"

	"mixgate/internal/auth"
)

func phase1Request(t *testing.T, env *testEnv, method string, path string, body any, cookies []*http.Cookie, csrf string, remoteAddr string) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(raw)
	} else {
		reader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, reader)
	req.RemoteAddr = remoteAddr
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	if csrf != "" {
		req.Header.Set(auth.CSRFHeaderName, csrf)
	}
	rec := httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)
	return rec
}

func TestJWTJTIRevocationAfterLogout(t *testing.T) {
	env := setupTestEnv(t)
	cookies, csrf := loginAs(t, env.handler, env.superPath, env.superUser, env.superPass)

	var sessionValue string
	for _, cookie := range cookies {
		if cookie.Name == auth.SessionCookieName {
			sessionValue = cookie.Value
		}
	}
	if sessionValue == "" {
		t.Fatalf("session cookie missing after login")
	}
	claims, err := env.server.authMgr.VerifyToken(sessionValue)
	if err != nil {
		t.Fatalf("verify issued token: %v", err)
	}
	if _, err := uuid.Parse(claims.ID); err != nil {
		t.Fatalf("issued token jti is not a UUID: %q", claims.ID)
	}

	meRec := phase1Request(t, env, http.MethodGet, env.superPath+"/api/auth/me", nil, cookies, "", "198.51.100.10:55555")
	if meRec.Code != http.StatusOK {
		t.Fatalf("me before logout expected 200, got %d: %s", meRec.Code, meRec.Body.String())
	}

	logoutRec := phase1Request(t, env, http.MethodPost, env.superPath+"/api/auth/logout", map[string]any{}, cookies, csrf, "198.51.100.10:55555")
	if logoutRec.Code != http.StatusOK {
		t.Fatalf("logout expected 200, got %d: %s", logoutRec.Code, logoutRec.Body.String())
	}

	replayRec := phase1Request(t, env, http.MethodGet, env.superPath+"/api/auth/me", nil, cookies, "", "198.51.100.10:55555")
	if replayRec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked token replay expected 401, got %d: %s", replayRec.Code, replayRec.Body.String())
	}

	freshCookies, _ := loginAs(t, env.handler, env.superPath, env.superUser, env.superPass)
	freshRec := phase1Request(t, env, http.MethodGet, env.superPath+"/api/auth/me", nil, freshCookies, "", "198.51.100.10:55555")
	if freshRec.Code != http.StatusOK {
		t.Fatalf("fresh login after logout expected 200, got %d: %s", freshRec.Code, freshRec.Body.String())
	}
}

func TestLoginBruteForce429PerIPAndUsername(t *testing.T) {
	env := setupTestEnv(t)
	attackerAddr := "203.0.113.99:44444"
	var lastRec *httptest.ResponseRecorder
	for attempt := 1; attempt <= 5; attempt++ {
		lastRec = phase1Request(t, env, http.MethodPost, env.superPath+"/api/auth/login",
			map[string]string{"username": env.superUser, "password": "WrongPassword!123"}, nil, "", attackerAddr)
		if attempt < 5 && lastRec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401, got %d: %s", attempt, lastRec.Code, lastRec.Body.String())
		}
	}
	if lastRec.Code != http.StatusTooManyRequests {
		t.Fatalf("5th failed attempt expected 429, got %d: %s", lastRec.Code, lastRec.Body.String())
	}
	if lastRec.Header().Get("Retry-After") == "" {
		t.Fatalf("429 response missing Retry-After header")
	}

	sameIPRec := phase1Request(t, env, http.MethodPost, env.superPath+"/api/auth/login",
		map[string]string{"username": env.superUser, "password": env.superPass}, nil, "", attackerAddr)
	if sameIPRec.Code != http.StatusTooManyRequests {
		t.Fatalf("correct password from banned IP expected 429, got %d", sameIPRec.Code)
	}

	otherIPRec := phase1Request(t, env, http.MethodPost, env.superPath+"/api/auth/login",
		map[string]string{"username": env.superUser, "password": env.superPass}, nil, "", "198.51.100.77:33333")
	if otherIPRec.Code != http.StatusTooManyRequests {
		t.Fatalf("correct password for banned username from new IP expected 429, got %d: %s", otherIPRec.Code, otherIPRec.Body.String())
	}
	if otherIPRec.Header().Get("Retry-After") == "" {
		t.Fatalf("per-username 429 missing Retry-After header")
	}
}

func TestNodeFieldValidationRejectsShellMetacharacters(t *testing.T) {
	for _, name := range []string{"node; rm -rf /", "node$(id)", "node`id`", "../etc", "node|cat", ""} {
		if err := validateNodeName(name); err == nil {
			t.Fatalf("node name %q must be rejected", name)
		}
	}
	if err := validateNodeName("Frankfurt Node-1"); err != nil {
		t.Fatalf("valid node name rejected: %v", err)
	}
	for _, host := range []string{"example.com;id", "$(id).example.com", "https://example.com", "exam ple.com", "example.com:99999", "example.com:0", "-bad-.example.com"} {
		if _, err := validateHostOrIP(host); err == nil {
			t.Fatalf("host %q must be rejected", host)
		}
	}
	for host, want := range map[string]string{
		"203.0.113.10":        "203.0.113.10",
		"Node.Example.COM":    "node.example.com",
		"node.example.com:22": "node.example.com",
		"2001:db8::1":         "2001:db8::1",
	} {
		got, err := validateHostOrIP(host)
		if err != nil || got != want {
			t.Fatalf("validateHostOrIP(%q) = %q, %v; want %q", host, got, err, want)
		}
	}
	if _, err := validateNodeHostPort("evil.com:443;id"); err == nil {
		t.Fatalf("host:port with shell metacharacters must be rejected")
	}
	if err := validateEngineVersion("1.0.0; rm -rf /"); err == nil {
		t.Fatalf("engine version with shell metacharacters must be rejected")
	}
	if _, err := validateRestartEngine("xray; systemctl stop sshd"); err == nil {
		t.Fatalf("restart engine with shell metacharacters must be rejected")
	}
}
