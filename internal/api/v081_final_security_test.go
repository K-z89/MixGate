package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"mixgate/internal/auth"
	"mixgate/internal/crypto"
	"mixgate/internal/models"
	"mixgate/internal/publicapi"
)

func TestAuth_JWTInvalidatedAfterPasswordChangeResetAndCLIReset(t *testing.T) {
	_, store, handler, superPath, resPath := setupPhase2Server(t)
	ctx := context.Background()

	superCookiesA, superCSRFA := loginSession(t, handler, superPath, "super", "SuperPass123!")
	superCookiesB, _ := loginSession(t, handler, superPath, "super", "SuperPass123!")

	changeRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/auth/password", superCookiesA, superCSRFA, map[string]any{
		"current_password": "SuperPass123!",
		"new_password":     "SuperPass456!",
	})
	if changeRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on self password change, got %d: %s", changeRec.Code, changeRec.Body.String())
	}

	staleMe := doAuthedJSON(handler, http.MethodGet, superPath+"/api/auth/me", superCookiesB, "", nil)
	if staleMe.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for pre-change JWT on other session, got %d: %s", staleMe.Code, staleMe.Body.String())
	}

	refreshedCookies := superCookiesA
	for _, c := range changeRec.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			replaced := make([]*http.Cookie, 0, len(superCookiesA))
			for _, old := range superCookiesA {
				if old.Name == auth.SessionCookieName {
					replaced = append(replaced, c)
				} else {
					replaced = append(replaced, old)
				}
			}
			refreshedCookies = replaced
		}
	}
	callerMe := doAuthedJSON(handler, http.MethodGet, superPath+"/api/auth/me", refreshedCookies, "", nil)
	if callerMe.Code != http.StatusOK {
		t.Fatalf("expected 200 for caller with re-issued session cookie, got %d: %s", callerMe.Code, callerMe.Body.String())
	}

	resCookies, _ := loginSession(t, handler, resPath, "reseller", "ResellerPass123!")
	resAdmin, err := store.GetAdminByUsername(ctx, "reseller")
	if err != nil {
		t.Fatalf("load reseller: %v", err)
	}

	resetRec := doAuthedJSON(handler, http.MethodPost, fmt.Sprintf("%s/api/admins/%d/password", superPath, resAdmin.ID), refreshedCookies, superCSRFA, map[string]any{
		"new_password": "ResellerPass999!",
	})
	if resetRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on admin password reset, got %d: %s", resetRec.Code, resetRec.Body.String())
	}
	resAfterReset := doAuthedJSON(handler, http.MethodGet, resPath+"/api/auth/me", resCookies, "", nil)
	if resAfterReset.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 immediately for reseller JWT after admin password reset, got %d: %s", resAfterReset.Code, resAfterReset.Body.String())
	}

	resCookies2, _ := loginSession(t, handler, resPath, "reseller", "ResellerPass999!")
	disableRec := doAuthedJSON(handler, http.MethodPut, fmt.Sprintf("%s/api/admins/%d", superPath, resAdmin.ID), refreshedCookies, superCSRFA, map[string]any{
		"username":            resAdmin.Username,
		"custom_path":         resAdmin.CustomPath,
		"permissions":         resAdmin.Permissions,
		"traffic_limit_bytes": resAdmin.TrafficLimitBytes,
		"max_clients":         resAdmin.MaxClients,
		"enabled":             false,
	})
	if disableRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on admin disable, got %d: %s", disableRec.Code, disableRec.Body.String())
	}
	resAfterDisable := doAuthedJSON(handler, http.MethodGet, resPath+"/api/auth/me", resCookies2, "", nil)
	if resAfterDisable.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 immediately for reseller JWT after admin disable, got %d: %s", resAfterDisable.Code, resAfterDisable.Body.String())
	}

	superAdmin, err := store.GetAdminByUsername(ctx, "super")
	if err != nil {
		t.Fatalf("load superadmin: %v", err)
	}
	cliHash, err := crypto.HashPassword("CLIResetPass789!")
	if err != nil {
		t.Fatalf("hash cli pass: %v", err)
	}
	if err := store.UpdateAdminPassword(ctx, superAdmin.ID, cliHash); err != nil {
		t.Fatalf("cli UpdateAdminPassword: %v", err)
	}
	superAfterCLI := doAuthedJSON(handler, http.MethodGet, superPath+"/api/auth/me", refreshedCookies, "", nil)
	if superAfterCLI.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 immediately for superadmin JWT after CLI password reset, got %d: %s", superAfterCLI.Code, superAfterCLI.Body.String())
	}
}

func TestRBAC_RemoteClientCreationRejectsUnauthorizedNodePanel(t *testing.T) {
	srv, store, handler, _, resPath := setupPhase2Server(t)
	ctx := context.Background()

	nodeID := createTestNode(t, store, "local-node-rbac", models.NodeRoleMix, "10.0.10.1")
	inbID, err := store.CreateInbound(ctx, &models.Inbound{
		NodeID:       nodeID,
		Tag:          "vless-rbac",
		Protocol:     "vless",
		Engine:       "xray",
		ListenPort:   14443,
		SettingsJSON: `{}`,
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}

	encCreds, err := store.EncryptPanelCredentials(models.NodePanelCredentials{Token: "secret-remote-token"})
	if err != nil {
		t.Fatalf("encrypt creds: %v", err)
	}
	panelID, err := store.CreateNodePanel(ctx, &models.NodePanel{
		Name:            "remote-panel-1",
		PanelType:       models.PanelTypeMixGate,
		BaseURL:         "https://remote.example.com:2053",
		AuthMode:        models.PanelAuthFederationKey,
		CredentialsEnc:  encCreds,
		TLSMode:         models.TLSModeVerify,
		PermissionLevel: models.PermFullControl,
		APIGeneration:   models.APIGenAuto,
		Status:          models.PanelStatusOnline,
		Enabled:         true,
	})
	if err != nil {
		t.Fatalf("create node panel: %v", err)
	}

	resAdmin, err := store.GetAdminByUsername(ctx, "reseller")
	if err != nil {
		t.Fatalf("get reseller: %v", err)
	}
	resAdmin.Permissions.AllowedNodes = []int64{nodeID}
	resAdmin.Permissions.AllowedInbounds = []int64{inbID}
	resAdmin.Permissions.CanCreateClient = true
	resAdmin.Permissions.CanManageNodes = true
	if err := store.UpdateAdmin(ctx, resAdmin); err != nil {
		t.Fatalf("update reseller: %v", err)
	}

	rawKey := publicapi.KeyPrefix + "reseller_remote_test_key_001"
	if _, err := store.CreateAPIKey(ctx, &models.APIKey{
		Name:         "reseller-remote-test",
		KeyHash:      crypto.SHA256Hex(rawKey),
		KeyPrefix:    rawKey[:14],
		AdminID:      resAdmin.ID,
		Scopes:       []string{publicapi.ScopeClientsRead, publicapi.ScopeClientsWrite},
		RateLimitRPM: 120,
		Enabled:      true,
	}); err != nil {
		t.Fatalf("create api key: %v", err)
	}

	body := fmt.Sprintf(`{"inbound_id":%d,"name":"sneaky-remote-user","remote_binding":{"node_panel_id":%d,"remote_inbound_id":"1"}}`, inbID, panelID)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/clients", strings.NewReader(body))
	req.Header.Set("X-API-Key", rawKey)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for reseller remote_binding in publicapi, got %d: %s", rec.Code, rec.Body.String())
	}

	count, err := store.CountAdminActiveClients(ctx, resAdmin.ID)
	if err != nil {
		t.Fatalf("count clients: %v", err)
	}
	if count != 0 {
		t.Fatalf("expected 0 clients created when remote_binding is forbidden, got %d", count)
	}

	bindErr := srv.bindRemoteClientForPublicAPI(ctx, resAdmin, 1, panelID, "1", "sneaky-remote-user", 0, nil, 1)
	if !errors.Is(bindErr, ErrRemotePanelForbidden) {
		t.Fatalf("expected ErrRemotePanelForbidden from bindRemoteClientForPublicAPI, got %v", bindErr)
	}

	resCookies, resCSRF := loginSession(t, handler, resPath, "reseller", "ResellerPass123!")
	panelClientRec := doAuthedJSON(handler, http.MethodPost, fmt.Sprintf("%s/api/node-panels/%d/clients", resPath, panelID), resCookies, resCSRF, map[string]any{
		"inbound_id": "1",
		"email":      "sneaky@example.com",
	})
	if panelClientRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for reseller POST /api/node-panels/{id}/clients, got %d: %s", panelClientRec.Code, panelClientRec.Body.String())
	}
}

func TestQuota_MaxClientsConcurrentRequestsCannotExceedLimit(t *testing.T) {
	_, store, handler, _, resPath := setupPhase2Server(t)
	ctx := context.Background()

	nodeID := createTestNode(t, store, "quota-node", models.NodeRoleMix, "10.0.20.1")
	inbID, err := store.CreateInbound(ctx, &models.Inbound{
		NodeID:       nodeID,
		Tag:          "vless-quota",
		Protocol:     "vless",
		Engine:       "xray",
		ListenPort:   15443,
		SettingsJSON: `{}`,
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}

	resAdmin, err := store.GetAdminByUsername(ctx, "reseller")
	if err != nil {
		t.Fatalf("get reseller: %v", err)
	}
	resAdmin.MaxClients = 3
	resAdmin.Permissions.AllowedNodes = []int64{nodeID}
	resAdmin.Permissions.AllowedInbounds = []int64{inbID}
	resAdmin.Permissions.CanCreateClient = true
	if err := store.UpdateAdmin(ctx, resAdmin); err != nil {
		t.Fatalf("update reseller: %v", err)
	}

	resCookies, resCSRF := loginSession(t, handler, resPath, "reseller", "ResellerPass123!")

	rawKey := publicapi.KeyPrefix + "reseller_quota_test_key_001"
	if _, err := store.CreateAPIKey(ctx, &models.APIKey{
		Name:         "reseller-quota-key",
		KeyHash:      crypto.SHA256Hex(rawKey),
		KeyPrefix:    rawKey[:14],
		AdminID:      resAdmin.ID,
		Scopes:       []string{publicapi.ScopeClientsRead, publicapi.ScopeClientsWrite},
		RateLimitRPM: 120,
		Enabled:      true,
	}); err != nil {
		t.Fatalf("create api key: %v", err)
	}

	const totalRequests = 10
	startCh := make(chan struct{})
	var wg sync.WaitGroup
	var succeeded atomic.Int32
	var quotaFailed atomic.Int32
	var unexpected atomic.Int32

	for i := 0; i < totalRequests; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startCh
			var rec *httptest.ResponseRecorder
			if idx%2 == 0 {
				rec = doAuthedJSON(handler, http.MethodPost, resPath+"/api/clients", resCookies, resCSRF, map[string]any{
					"inbound_id":    inbID,
					"email_or_name": fmt.Sprintf("panel-burst-%d", idx),
				})
			} else {
				payload, _ := json.Marshal(map[string]any{
					"inbound_id": inbID,
					"name":       fmt.Sprintf("pub-burst-%d", idx),
				})
				req := httptest.NewRequest(http.MethodPost, "/api/v1/clients", strings.NewReader(string(payload)))
				req.Header.Set("X-API-Key", rawKey)
				req.Header.Set("Content-Type", "application/json")
				rec = httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
			}

			switch rec.Code {
			case http.StatusCreated:
				succeeded.Add(1)
			case http.StatusForbidden:
				if strings.Contains(strings.ToLower(rec.Body.String()), "quota") || strings.Contains(strings.ToLower(rec.Body.String()), "max_clients") {
					quotaFailed.Add(1)
				} else {
					unexpected.Add(1)
				}
			default:
				unexpected.Add(1)
			}
		}(i)
	}

	close(startCh)
	wg.Wait()

	if succeeded.Load() != 3 || quotaFailed.Load() != 7 || unexpected.Load() != 0 {
		t.Fatalf("expected exactly 3 succeeded and 7 quota-rejected (0 unexpected), got succeeded=%d quotaFailed=%d unexpected=%d",
			succeeded.Load(), quotaFailed.Load(), unexpected.Load())
	}

	finalCount, err := store.CountAdminActiveClients(ctx, resAdmin.ID)
	if err != nil {
		t.Fatalf("count admin active clients: %v", err)
	}
	if finalCount != 3 {
		t.Fatalf("expected exactly 3 clients persisted in DB, got %d", finalCount)
	}
}
