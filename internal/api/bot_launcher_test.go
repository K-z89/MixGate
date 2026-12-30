package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mixgate/internal/botlauncher"
	"mixgate/internal/crypto"
	"mixgate/internal/models"
	"mixgate/internal/publicapi"
)

func TestPublicAPIv1BotEndpointsAndRBAC(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()

	nodeID, err := env.store.CreateNode(ctx, &models.Node{
		NodeUUID: "node-v1-test",
		Name:     "de-01",
		Host:     "198.51.100.10",
		NodeRole: models.NodeRoleMix,
		Status:   "online",
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	inbID, err := env.store.CreateInbound(ctx, &models.Inbound{
		NodeID:       nodeID,
		Tag:          "wg-de",
		Remark:       "DE WireGuard",
		Protocol:     "wireguard",
		Engine:       "kernel_wg",
		ListenPort:   51820,
		SettingsJSON: `{"private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","public_key":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=","subnet":"10.66.0.0/24","dns":"1.1.1.1","mtu":1280}`,
		TotalBytes:   1000000,
		UsedBytes:    2500,
		ExpiryTime:   1893456000,
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	_, err = env.store.CreateClientGroup(ctx, &models.ClientGroup{
		Name:              "VIP Users",
		Color:             "#10b981",
		DefaultInboundIDs: []int64{inbID},
	})
	if err != nil {
		t.Fatalf("create group: %v", err)
	}

	superAdmin, err := env.store.GetAdminByUsername(ctx, env.superUser)
	if err != nil {
		t.Fatalf("get super admin: %v", err)
	}

	fullKey := publicapi.KeyPrefix + "fullbotkey1234567890abcdef"
	_, err = env.store.CreateAPIKey(ctx, &models.APIKey{
		AdminID:      superAdmin.ID,
		Name:         "bot-full",
		KeyHash:      crypto.SHA256Hex(fullKey),
		KeyPrefix:    fullKey[:14],
		Scopes:       []string{publicapi.ScopeInfoRead, publicapi.ScopeInboundsRead, publicapi.ScopeClientsRead, publicapi.ScopeClientsWrite},
		RateLimitRPM: 300,
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("create full api key: %v", err)
	}

	readOnlyKey := publicapi.KeyPrefix + "readonlykey1234567890abcdef"
	_, err = env.store.CreateAPIKey(ctx, &models.APIKey{
		AdminID:      superAdmin.ID,
		Name:         "bot-ro",
		KeyHash:      crypto.SHA256Hex(readOnlyKey),
		KeyPrefix:    readOnlyKey[:14],
		Scopes:       []string{publicapi.ScopeInfoRead},
		RateLimitRPM: 300,
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("create ro api key: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/inbounds", nil)
	req.Header.Set("X-API-Key", readOnlyKey)
	rec := httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for missing inbounds:read scope, got %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/inbounds", nil)
	req.Header.Set("X-API-Key", fullKey)
	rec = httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for /api/v1/inbounds, got %d: %s", rec.Code, rec.Body.String())
	}
	var inbResp struct {
		Inbounds []map[string]any `json:"inbounds"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &inbResp); err != nil {
		t.Fatalf("decode inbounds: %v", err)
	}
	if len(inbResp.Inbounds) != 1 || inbResp.Inbounds[0]["remark"] != "DE WireGuard" || int(inbResp.Inbounds[0]["port"].(float64)) != 51820 {
		t.Fatalf("unexpected inbound response: %+v", inbResp.Inbounds)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/groups", nil)
	req.Header.Set("X-API-Key", fullKey)
	rec = httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for /api/v1/groups, got %d: %s", rec.Code, rec.Body.String())
	}
	var grpResp struct {
		Groups []models.ClientGroup `json:"groups"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &grpResp); err != nil {
		t.Fatalf("decode groups: %v", err)
	}
	if len(grpResp.Groups) != 1 || grpResp.Groups[0].Name != "VIP Users" {
		t.Fatalf("unexpected groups response: %+v", grpResp.Groups)
	}

	createBody := fmt.Sprintf(`{"inbound_id":%d,"name":"bot_buyer_1","traffic_limit_bytes":10737418240,"max_devices":2}`, inbID)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/clients", bytes.NewBufferString(createBody))
	req.Header.Set("X-API-Key", fullKey)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for create client, got %d: %s", rec.Code, rec.Body.String())
	}
	var createResp struct {
		Client struct {
			ID                int64    `json:"id"`
			TrafficLimitBytes int64    `json:"traffic_limit_bytes"`
			OnlineDeviceCount int      `json:"online_device_count"`
			OnlineIPs         []string `json:"online_ips"`
		} `json:"client"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &createResp); err != nil {
		t.Fatalf("decode create client: %v", err)
	}
	clientID := createResp.Client.ID

	req = httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/v1/clients/%d/renew", clientID), bytes.NewBufferString(`{"add_traffic_bytes":5368709120,"add_days":30,"reset_traffic":true}`))
	req.Header.Set("X-API-Key", fullKey)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for renew client, got %d: %s", rec.Code, rec.Body.String())
	}
	var renewResp struct {
		Client struct {
			TrafficLimitBytes int64 `json:"traffic_limit_bytes"`
			RemainingDays     int64 `json:"remaining_days"`
		} `json:"client"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &renewResp); err != nil {
		t.Fatalf("decode renew: %v", err)
	}
	if renewResp.Client.TrafficLimitBytes != 16106127360 || renewResp.Client.RemainingDays < 29 {
		t.Fatalf("unexpected renewed client: %+v", renewResp.Client)
	}

	req = httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/v1/clients/%d/export", clientID), nil)
	req.Header.Set("X-API-Key", fullKey)
	rec = httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for export client, got %d: %s", rec.Code, rec.Body.String())
	}
	var expResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &expResp); err != nil {
		t.Fatalf("decode export: %v", err)
	}
	if strings.TrimSpace(fmt.Sprint(expResp["sub_url"])) == "" {
		t.Fatalf("expected non-empty sub_url in export")
	}
	if !strings.Contains(fmt.Sprint(expResp["wg_conf"]), "[Interface]") {
		t.Fatalf("expected raw WireGuard .conf text in wg_conf, got %v", expResp["wg_conf"])
	}
}

func TestBotLauncherEndpointsSuperAdminAndLifecycle(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()

	installDir := filepath.Join(t.TempDir(), "mixgate-bot")
	unitFile := filepath.Join(t.TempDir(), "mixgate-bot.service")
	gate := make(chan struct{})

	mgr := botlauncher.NewManager(botlauncher.Options{
		InstallDir:  installDir,
		ServiceFile: unitFile,
		IsNonRoot:   func() bool { return false },
		LookPath:    func(name string) (string, error) { return "/usr/bin/" + name, nil },
		Runner: func(ctx context.Context, dir string, name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) > 0 && args[0] == "is-system-running" {
				return []byte("running"), nil
			}
			if name == "python3" && len(args) >= 3 && args[0] == "-m" && args[1] == "venv" {
				venvBin := filepath.Join(args[2], "bin")
				if err := os.MkdirAll(venvBin, 0o755); err != nil {
					return nil, err
				}
				if err := os.WriteFile(filepath.Join(venvBin, "python"), []byte("#!/bin/sh\n"), 0o755); err != nil {
					return nil, err
				}
				if err := os.WriteFile(filepath.Join(venvBin, "pip"), []byte("#!/bin/sh\n"), 0o755); err != nil {
					return nil, err
				}
				return []byte("ok"), nil
			}
			if name == "journalctl" {
				return []byte("bot log line with token 123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ123456 and key mgapi_secretkey123456"), nil
			}
			return []byte("ok"), nil
		},
		ExtractFn: func(dest string) error {
			<-gate
			if err := os.MkdirAll(dest, 0o755); err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(dest, "main.py"), []byte("print('ok')\n"), 0o644)
		},
		HashFn: func() string { return "abc123def456" },
	})
	env.server.SetBotLauncher(mgr)

	resHash, err := crypto.HashPassword("Reseller!123")
	if err != nil {
		t.Fatalf("hash reseller password: %v", err)
	}
	_, err = env.store.CreateAdmin(ctx, &models.Admin{
		Username:     "reseller1",
		PasswordHash: resHash,
		Role:         models.RoleReseller,
		CustomPath:   "/reseller-path",
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("create reseller: %v", err)
	}

	resCookies, _ := loginAs(t, env.handler, "/reseller-path", "reseller1", "Reseller!123")
	req := httptest.NewRequest(http.MethodGet, "/reseller-path/api/bot/status", nil)
	for _, c := range resCookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for reseller accessing /api/bot/status, got %d", rec.Code)
	}

	superCookies, superCSRF := loginAs(t, env.handler, env.superPath, env.superUser, env.superPass)

	installPayload := `{"bot_token":"123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ123456","admin_ids":"987654321","bot_lang":"en"}`
	reqNoStepUp := httptest.NewRequest(http.MethodPost, env.superPath+"/api/bot/install", bytes.NewBufferString(installPayload))
	for _, c := range superCookies {
		reqNoStepUp.AddCookie(c)
	}
	reqNoStepUp.Header.Set("X-CSRF-Token", superCSRF)
	reqNoStepUp.Header.Set("Content-Type", "application/json")
	recNoStepUp := httptest.NewRecorder()
	env.handler.ServeHTTP(recNoStepUp, reqNoStepUp)
	if recNoStepUp.Code != http.StatusUnauthorized || !strings.Contains(recNoStepUp.Body.String(), "step_up_required") {
		t.Fatalf("expected 401 step_up_required for /api/bot/install without step-up, got %d: %s", recNoStepUp.Code, recNoStepUp.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, env.superPath+"/api/bot/install", bytes.NewBufferString(installPayload))
	for _, c := range superCookies {
		req.AddCookie(c)
	}
	req.Header.Set("X-CSRF-Token", superCSRF)
	req.Header.Set(StepUpPasswordHeader, env.superPass)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for /api/bot/install, got %d: %s", rec.Code, rec.Body.String())
	}

	req2 := httptest.NewRequest(http.MethodPost, env.superPath+"/api/bot/install", bytes.NewBufferString(installPayload))
	for _, c := range superCookies {
		req2.AddCookie(c)
	}
	req2.Header.Set("X-CSRF-Token", superCSRF)
	req2.Header.Set(StepUpPasswordHeader, env.superPass)
	req2.Header.Set("Content-Type", "application/json")
	rec2 := httptest.NewRecorder()
	env.handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on concurrent install, got %d: %s", rec2.Code, rec2.Body.String())
	}

	close(gate)
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if !mgr.Status(ctx).JobRunning {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if mgr.Status(ctx).JobRunning {
		t.Fatalf("bot install job still running after gate release")
	}

	reqLogs := httptest.NewRequest(http.MethodGet, env.superPath+"/api/bot/logs?lines=50", nil)
	for _, c := range superCookies {
		reqLogs.AddCookie(c)
	}
	recLogs := httptest.NewRecorder()
	env.handler.ServeHTTP(recLogs, reqLogs)
	if recLogs.Code != http.StatusOK {
		t.Fatalf("expected 200 for /api/bot/logs, got %d: %s", recLogs.Code, recLogs.Body.String())
	}
	bodyStr := recLogs.Body.String()
	if strings.Contains(bodyStr, "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ123456") || strings.Contains(bodyStr, "mgapi_secretkey123456") {
		t.Fatalf("expected secrets to be redacted from /api/bot/logs, got: %s", bodyStr)
	}

	cfgPayload := `{"admin_ids":"987654321,11223344","bot_lang":"fa","rotate_api_key":true}`
	reqCfgNoStepUp := httptest.NewRequest(http.MethodPut, env.superPath+"/api/bot/config", bytes.NewBufferString(cfgPayload))
	for _, c := range superCookies {
		reqCfgNoStepUp.AddCookie(c)
	}
	reqCfgNoStepUp.Header.Set("X-CSRF-Token", superCSRF)
	reqCfgNoStepUp.Header.Set("Content-Type", "application/json")
	recCfgNoStepUp := httptest.NewRecorder()
	env.handler.ServeHTTP(recCfgNoStepUp, reqCfgNoStepUp)
	if recCfgNoStepUp.Code != http.StatusUnauthorized || !strings.Contains(recCfgNoStepUp.Body.String(), "step_up_required") {
		t.Fatalf("expected 401 step_up_required for /api/bot/config without step-up, got %d: %s", recCfgNoStepUp.Code, recCfgNoStepUp.Body.String())
	}

	reqCfg := httptest.NewRequest(http.MethodPut, env.superPath+"/api/bot/config", bytes.NewBufferString(cfgPayload))
	for _, c := range superCookies {
		reqCfg.AddCookie(c)
	}
	reqCfg.Header.Set("X-CSRF-Token", superCSRF)
	reqCfg.Header.Set(StepUpPasswordHeader, env.superPass)
	reqCfg.Header.Set("Content-Type", "application/json")
	recCfg := httptest.NewRecorder()
	env.handler.ServeHTTP(recCfg, reqCfg)
	if recCfg.Code != http.StatusOK {
		t.Fatalf("expected 200 for /api/bot/config, got %d: %s", recCfg.Code, recCfg.Body.String())
	}
}
