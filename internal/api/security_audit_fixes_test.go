package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"mixgate/internal/auth"
	"mixgate/internal/crypto"
	"mixgate/internal/models"
	"mixgate/internal/publicapi"
)

func mergeResponseCookies(existing []*http.Cookie, refreshed []*http.Cookie) []*http.Cookie {
	byName := make(map[string]*http.Cookie, len(existing)+len(refreshed))
	order := make([]string, 0, len(existing)+len(refreshed))
	for _, cookie := range append(append([]*http.Cookie{}, existing...), refreshed...) {
		if _, seen := byName[cookie.Name]; !seen {
			order = append(order, cookie.Name)
		}
		byName[cookie.Name] = cookie
	}
	out := make([]*http.Cookie, 0, len(order))
	for _, name := range order {
		out = append(out, byName[name])
	}
	return out
}

func TestRedactInboundSettingsSecretsCoversDecryptionSeedAndHeaders(t *testing.T) {
	redacted := redactSettingsJSONSecrets(`{
		"decryption":"mlkem768x25519plus.native.600s.secret-material",
		"seed":"kcp-seed-secret",
		"headers":{"Authorization":"Bearer header-secret"},
		"stream":{"ws":{"http_headers":{"X-Api-Key":"http-header-secret"}}},
		"keep":"visible"
	}`)
	for _, secret := range []string{
		"secret-material",
		"kcp-seed-secret",
		"header-secret",
		"http-header-secret",
	} {
		if strings.Contains(redacted, secret) {
			t.Fatalf("redacted settings leaked %q: %s", secret, redacted)
		}
	}
	if !strings.Contains(redacted, `"keep":"visible"`) {
		t.Fatalf("non-sensitive setting was removed: %s", redacted)
	}
	if got := redactSettingsJSONSecrets(`{"decryption":"none"}`); !strings.Contains(got, `"decryption":"none"`) {
		t.Fatalf("none decryption should remain visible: %s", got)
	}

	preserved := preserveExistingInboundSecrets(
		`{"decryption":"secret-decryption","seed":"secret-seed","headers":{"Authorization":"Bearer secret"}}`,
		json.RawMessage(`{"flow":"xtls-rprx-vision"}`),
	)
	for _, secret := range []string{"secret-decryption", "secret-seed", "Bearer secret"} {
		if !strings.Contains(string(preserved), secret) {
			t.Fatalf("existing secret %q was not preserved: %s", secret, preserved)
		}
	}
}

func TestCanAccessNodePanelIsSuperAdminOnly(t *testing.T) {
	super := &models.Admin{ID: 1, Role: models.RoleSuperAdmin}
	if !canAccessNodePanel(super, 1) {
		t.Fatalf("super admin must retain node-panel access")
	}
	for _, allowedNodes := range [][]int64{nil, {}, {1}, {9999}} {
		reseller := &models.Admin{
			ID:   2,
			Role: models.RoleReseller,
			Permissions: models.AdminPermissions{
				AllowedNodes: allowedNodes,
			},
		}
		if canAccessNodePanel(reseller, 1) {
			t.Fatalf("reseller with AllowedNodes=%v must not access node panel 1", allowedNodes)
		}
	}
	if canAccessNodePanel(nil, 1) || canAccessNodePanel(super, 0) {
		t.Fatalf("nil admin and invalid panel id must be denied")
	}
}

func TestStepUpRequiredForSensitiveAccountOperations(t *testing.T) {
	_, store, handler, superPath, _ := setupPhase2Server(t)
	ctx := context.Background()
	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")
	super, err := store.GetAdminByUsername(ctx, "super")
	if err != nil {
		t.Fatalf("get super: %v", err)
	}

	if rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/auth/totp/setup", cookies, csrf, map[string]any{}); rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "step_up_required") {
		t.Fatalf("TOTP setup without step-up: got %d %s", rec.Code, rec.Body.String())
	}
	setupRec := doStepUpRequest(handler, http.MethodPost, superPath+"/api/auth/totp/setup", cookies, csrf, map[string]any{}, "SuperPass123!", "")
	if setupRec.Code != http.StatusOK {
		t.Fatalf("TOTP setup with step-up: got %d %s", setupRec.Code, setupRec.Body.String())
	}
	var setupResp struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(setupRec.Body.Bytes(), &setupResp); err != nil || setupResp.Secret == "" {
		t.Fatalf("decode TOTP setup response: err=%v body=%s", err, setupRec.Body.String())
	}
	code, err := auth.GenerateTOTPCode(setupResp.Secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("generate TOTP code: %v", err)
	}
	if rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/auth/totp/enable", cookies, csrf, map[string]any{"code": code}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("TOTP enable without step-up: got %d %s", rec.Code, rec.Body.String())
	}
	enableRec := doStepUpRequest(handler, http.MethodPost, superPath+"/api/auth/totp/enable", cookies, csrf, map[string]any{"code": code}, "SuperPass123!", "")
	if enableRec.Code != http.StatusOK {
		t.Fatalf("TOTP enable with step-up: got %d %s", enableRec.Code, enableRec.Body.String())
	}
	cookies = mergeResponseCookies(cookies, enableRec.Result().Cookies())
	code, err = auth.GenerateTOTPCode(setupResp.Secret, time.Now().UTC())
	if err != nil {
		t.Fatalf("regenerate TOTP code: %v", err)
	}
	if rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/auth/totp/disable", cookies, csrf, map[string]any{"code": code}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("TOTP disable without step-up: got %d %s", rec.Code, rec.Body.String())
	}
	disableRec := doStepUpRequest(handler, http.MethodPost, superPath+"/api/auth/totp/disable", cookies, csrf, map[string]any{"code": code}, "SuperPass123!", code)
	if disableRec.Code != http.StatusOK {
		t.Fatalf("TOTP disable with step-up: got %d %s", disableRec.Code, disableRec.Body.String())
	}
	cookies = mergeResponseCookies(cookies, disableRec.Result().Cookies())

	keyPayload := map[string]any{
		"name":     "stepup-regression",
		"admin_id": super.ID,
		"scopes":   []string{publicapi.ScopeInfoRead},
		"enabled":  true,
	}
	if rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/api-keys", cookies, csrf, keyPayload); rec.Code != http.StatusUnauthorized {
		t.Fatalf("API key creation without step-up: got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doStepUpRequest(handler, http.MethodPost, superPath+"/api/api-keys", cookies, csrf, keyPayload, "SuperPass123!", ""); rec.Code != http.StatusCreated {
		t.Fatalf("API key creation with step-up: got %d %s", rec.Code, rec.Body.String())
	}

	resetPath := fmt.Sprintf("%s/api/admins/%d/password", superPath, super.ID)
	if rec := doAuthedJSON(handler, http.MethodPost, resetPath, cookies, csrf, map[string]any{"new_password": "AttackerPass123!"}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("super password reset without step-up: got %d %s", rec.Code, rec.Body.String())
	}
	afterRejected, err := store.GetAdminByID(ctx, super.ID)
	if err != nil {
		t.Fatalf("reload super after rejected reset: %v", err)
	}
	if ok, _ := crypto.VerifyPassword("SuperPass123!", afterRejected.PasswordHash); !ok {
		t.Fatalf("super password changed despite missing step-up")
	}
	if rec := doStepUpRequest(handler, http.MethodPost, resetPath, cookies, csrf, map[string]any{"new_password": "RotatedPass123!"}, "SuperPass123!", ""); rec.Code != http.StatusOK {
		t.Fatalf("super password reset with step-up: got %d %s", rec.Code, rec.Body.String())
	}
	afterReset, err := store.GetAdminByID(ctx, super.ID)
	if err != nil {
		t.Fatalf("reload super after reset: %v", err)
	}
	if ok, _ := crypto.VerifyPassword("RotatedPass123!", afterReset.PasswordHash); !ok {
		t.Fatalf("super password was not rotated after valid step-up")
	}
}

func TestTOTPDisableFailuresAreRateLimited(t *testing.T) {
	srv, store, handler, superPath, _ := setupPhase2Server(t)
	srv.limiter = auth.NewRateLimiter(5, time.Minute, time.Minute)
	ctx := context.Background()
	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")
	super, err := store.GetAdminByUsername(ctx, "super")
	if err != nil {
		t.Fatalf("get super: %v", err)
	}
	var last *httptest.ResponseRecorder
	for i := 0; i < 5; i++ {
		// Rotate the secret each attempt: step-up codes are single-use
		// (anti-replay), so reusing one valid code would fail step-up on
		// the second attempt instead of exercising the disable limiter.
		// A fresh secret stands in for waiting for the next code window.
		secret, err := auth.GenerateTOTPSecret()
		if err != nil {
			t.Fatalf("generate TOTP secret: %v", err)
		}
		secretEnc, err := store.Encryptor().Encrypt(secret)
		if err != nil {
			t.Fatalf("encrypt TOTP secret: %v", err)
		}
		if err := store.UpdateAdminTOTP(ctx, super.ID, secretEnc, true); err != nil {
			t.Fatalf("enable TOTP: %v", err)
		}
		now := time.Now().UTC()
		validCode, err := auth.GenerateTOTPCode(secret, now)
		if err != nil {
			t.Fatalf("generate TOTP code: %v", err)
		}
		wrongCode := ""
		for _, candidate := range []string{"000000", "111111", "222222", "333333"} {
			if auth.VerifyTOTPCode(secret, candidate, now) {
				continue
			}
			wrongCode = candidate
			break
		}
		if wrongCode == "" {
			t.Fatal("could not pick a wrong TOTP code")
		}
		last = doStepUpRequest(
			handler,
			http.MethodPost,
			superPath+"/api/auth/totp/disable",
			cookies,
			csrf,
			map[string]any{"code": wrongCode},
			"SuperPass123!",
			validCode,
		)
		if i < 4 && last.Code != http.StatusBadRequest {
			t.Fatalf("wrong TOTP disable attempt %d: got %d %s", i+1, last.Code, last.Body.String())
		}
	}
	if last.Code != http.StatusTooManyRequests {
		t.Fatalf("fifth wrong TOTP disable attempt must be rate limited, got %d %s", last.Code, last.Body.String())
	}
	after, err := store.GetAdminByID(ctx, super.ID)
	if err != nil {
		t.Fatalf("reload super: %v", err)
	}
	if !after.TOTPEnabled {
		t.Fatalf("TOTP was disabled by invalid codes")
	}
}

func doLoginFromIP(handler http.Handler, path string, username string, password string, remoteAddr string) *httptest.ResponseRecorder {
	body, _ := json.Marshal(map[string]string{"username": username, "password": password})
	req := httptest.NewRequest(http.MethodPost, path+"/api/auth/login", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = remoteAddr
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestLoginRateLimitIsScopedToRouteAdmin(t *testing.T) {
	srv, _, handler, superPath, resPath := setupPhase2Server(t)
	srv.limiter = auth.NewRateLimiter(5, time.Minute, time.Minute)

	for i := 0; i < 5; i++ {
		rec := doLoginFromIP(handler, resPath, "super", "WrongPass123!", "198.51.100.10:12345")
		if i < 4 && rec.Code != http.StatusUnauthorized {
			t.Fatalf("failed reseller-route login %d: got %d %s", i+1, rec.Code, rec.Body.String())
		}
		if i == 4 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("fifth failed reseller-route login must be rate limited, got %d %s", rec.Code, rec.Body.String())
		}
	}
	rec := doLoginFromIP(handler, superPath, "super", "SuperPass123!", "198.51.100.11:12345")
	if rec.Code != http.StatusOK {
		t.Fatalf("super login from another IP must not inherit reseller-route user ban: got %d %s", rec.Code, rec.Body.String())
	}
}

func TestRoutingRulesRespectAllowedInbounds(t *testing.T) {
	_, store, handler, _, _ := setupPhase2Server(t)
	ctx := context.Background()
	nodeID, err := store.CreateNode(ctx, &models.Node{
		NodeUUID: "routing-scope-node",
		Name:     "routing-scope",
		Host:     "198.51.100.44",
		NodeRole: models.NodeRoleMix,
		Status:   "online",
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	allowedInboundID, err := store.CreateInbound(ctx, &models.Inbound{
		NodeID:       nodeID,
		Tag:          "allowed-inbound",
		Protocol:     "vless",
		Engine:       "xray",
		ListenPort:   443,
		SettingsJSON: `{"decryption":"none"}`,
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("create allowed inbound: %v", err)
	}
	forbiddenInboundID, err := store.CreateInbound(ctx, &models.Inbound{
		NodeID:       nodeID,
		Tag:          "forbidden-inbound",
		Protocol:     "vless",
		Engine:       "xray",
		ListenPort:   8443,
		SettingsJSON: `{"decryption":"none"}`,
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("create forbidden inbound: %v", err)
	}
	forbiddenRule, err := store.UpsertRoutingRule(ctx, &models.RoutingRule{
		NodeID:          nodeID,
		InboundID:       forbiddenInboundID,
		BlockPrivateIPs: true,
		Enabled:         true,
	})
	if err != nil {
		t.Fatalf("create forbidden routing rule: %v", err)
	}

	passHash, err := crypto.HashPassword("RoutingPass123!")
	if err != nil {
		t.Fatalf("hash reseller password: %v", err)
	}
	if _, err := store.CreateAdmin(ctx, &models.Admin{
		Username:     "routing-reseller",
		PasswordHash: passHash,
		Role:         models.RoleReseller,
		CustomPath:   "/routing-reseller",
		Enabled:      true,
		Permissions: models.AdminPermissions{
			CanManageRouting: true,
			AllowedNodes:     []int64{nodeID},
			AllowedInbounds:  []int64{allowedInboundID},
		},
	}); err != nil {
		t.Fatalf("create routing reseller: %v", err)
	}
	cookies, csrf := loginSession(t, handler, "/routing-reseller", "routing-reseller", "RoutingPass123!")

	listRec := doAuthedJSON(handler, http.MethodGet, "/routing-reseller/api/routing", cookies, csrf, nil)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list routing rules: got %d %s", listRec.Code, listRec.Body.String())
	}
	if strings.Contains(listRec.Body.String(), "forbidden-inbound") {
		t.Fatalf("routing list leaked forbidden inbound rule: %s", listRec.Body.String())
	}
	createForbidden := doAuthedJSON(handler, http.MethodPost, "/routing-reseller/api/routing", cookies, csrf, map[string]any{
		"node_id":    nodeID,
		"inbound_id": forbiddenInboundID,
		"enabled":    false,
	})
	if createForbidden.Code != http.StatusForbidden {
		t.Fatalf("create routing rule for forbidden inbound: got %d %s", createForbidden.Code, createForbidden.Body.String())
	}
	updateForbidden := doAuthedJSON(handler, http.MethodPatch, fmt.Sprintf("/routing-reseller/api/routing/%d", forbiddenRule.ID), cookies, csrf, map[string]any{
		"inbound_id": forbiddenInboundID,
		"enabled":    false,
	})
	if updateForbidden.Code != http.StatusForbidden {
		t.Fatalf("update routing rule for forbidden inbound: got %d %s", updateForbidden.Code, updateForbidden.Body.String())
	}
	deleteForbidden := doAuthedJSON(handler, http.MethodDelete, fmt.Sprintf("/routing-reseller/api/routing/%d", forbiddenRule.ID), cookies, csrf, nil)
	if deleteForbidden.Code != http.StatusForbidden {
		t.Fatalf("delete routing rule for forbidden inbound: got %d %s", deleteForbidden.Code, deleteForbidden.Body.String())
	}
	createAllowed := doAuthedJSON(handler, http.MethodPost, "/routing-reseller/api/routing", cookies, csrf, map[string]any{
		"node_id":    nodeID,
		"inbound_id": allowedInboundID,
		"enabled":    true,
	})
	if createAllowed.Code != http.StatusCreated {
		t.Fatalf("create routing rule for allowed inbound: got %d %s", createAllowed.Code, createAllowed.Body.String())
	}
}
