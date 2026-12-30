package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"mixgate/internal/crypto"
	"mixgate/internal/database"
	"mixgate/internal/models"
	"mixgate/internal/publicapi"
)

type wave1Fixture struct {
	store     *database.Store
	handler   http.Handler
	superPath string
	nodeID    int64
	node2ID   int64
	inboundID int64
	inbound2  int64
	resA      *models.Admin
	resB      *models.Admin
	cookiesA  []*http.Cookie
	csrfA     string
	cookiesB  []*http.Cookie
	csrfB     string
	pathA     string
	pathB     string
	ceiling   time.Time
}

func setupWave1Fixture(t *testing.T) *wave1Fixture {
	t.Helper()
	_, store, handler, superPath, _ := setupPhase2Server(t)
	ctx := context.Background()
	nodeID, err := store.CreateNode(ctx, &models.Node{NodeUUID: "w1-node-a", Name: "a", Host: "127.0.0.1", Status: "online"})
	if err != nil {
		t.Fatal(err)
	}
	node2ID, err := store.CreateNode(ctx, &models.Node{NodeUUID: "w1-node-b", Name: "b", Host: "127.0.0.2", Status: "online"})
	if err != nil {
		t.Fatal(err)
	}
	settings := `{"password":"topsecret-pass","psk":"topsecret-psk","nested":{"private_key":"topsecret-key","clients":[{"uuid":"topsecret-uuid","password":"nested-pass"}]}}`
	inboundID, err := store.CreateInbound(ctx, &models.Inbound{
		NodeID: nodeID, Tag: "vless-a", Protocol: "vless", Engine: "xray", ListenPort: 8443,
		SettingsJSON: settings, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	inbound2, err := store.CreateInbound(ctx, &models.Inbound{
		NodeID: node2ID, Tag: "vless-b", Protocol: "vless", Engine: "xray", ListenPort: 8444,
		SettingsJSON: settings, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	ceiling := time.Now().UTC().Add(30 * 24 * time.Hour)
	mkReseller := func(username, path string) *models.Admin {
		hash, _ := crypto.HashPassword("ResellerPass123!")
		exp := ceiling
		id, err := store.CreateAdmin(ctx, &models.Admin{
			Username: username, PasswordHash: hash, Role: models.RoleReseller, CustomPath: path,
			Enabled: true, ExpiresAt: &exp, TrafficLimitBytes: 10 * 1024 * 1024 * 1024, MaxClients: 100,
			Permissions: models.AdminPermissions{
				CanCreateClient: true, CanEditClient: true, CanDeleteClient: true, CanViewStats: true,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		admin, err := store.GetAdminByID(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return admin
	}
	f := &wave1Fixture{
		store: store, handler: handler, superPath: superPath,
		nodeID: nodeID, node2ID: node2ID, inboundID: inboundID, inbound2: inbound2,
		pathA: "/w1a", pathB: "/w1b", ceiling: ceiling,
	}
	f.resA = mkReseller("w1-res-a", f.pathA)
	f.resB = mkReseller("w1-res-b", f.pathB)
	f.cookiesA, f.csrfA = loginSession(t, handler, f.pathA, "w1-res-a", "ResellerPass123!")
	f.cookiesB, f.csrfB = loginSession(t, handler, f.pathB, "w1-res-b", "ResellerPass123!")
	return f
}

func TestWave1TOTPSetupBypassRejected(t *testing.T) {
	_, store, handler, superPath, _ := setupPhase2Server(t)
	ctx := context.Background()
	super, err := store.GetAdminByUsername(ctx, "super")
	if err != nil {
		t.Fatal(err)
	}
	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")
	if err := store.UpdateAdminTOTP(ctx, super.ID, "enc-existing-secret", true); err != nil {
		t.Fatal(err)
	}
	rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/auth/totp/setup", cookies, csrf, map[string]any{})
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "step_up_required") {
		t.Fatalf("TOTP re-setup without step-up: got %d, want 401 step_up_required: %s", rec.Code, rec.Body.String())
	}
	after, err := store.GetAdminByUsername(ctx, "super")
	if err != nil {
		t.Fatal(err)
	}
	if !after.TOTPEnabled || after.TOTPSecretEnc != "enc-existing-secret" {
		t.Fatalf("TOTP state mutated by rejected setup: enabled=%v secret=%q", after.TOTPEnabled, after.TOTPSecretEnc)
	}
}

func TestWave1GroupOwnershipIsolation(t *testing.T) {
	f := setupWave1Fixture(t)
	ctx := context.Background()
	rec := doAuthedJSON(f.handler, http.MethodPost, f.pathA+"/api/client-groups", f.cookiesA, f.csrfA, map[string]any{"name": "a-group"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create group A: %d %s", rec.Code, rec.Body.String())
	}
	var created struct {
		Group models.ClientGroup `json:"group"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	groupA := created.Group.ID
	if created.Group.AdminID == nil || *created.Group.AdminID != f.resA.ID {
		t.Fatalf("group owner not set to creator: %+v", created.Group.AdminID)
	}
	sharedID, err := f.store.CreateClientGroup(ctx, &models.ClientGroup{Name: "shared-group"})
	if err != nil {
		t.Fatal(err)
	}
	rec = doAuthedJSON(f.handler, http.MethodGet, f.pathB+"/api/client-groups", f.cookiesB, f.csrfB, nil)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "a-group") || strings.Contains(rec.Body.String(), "shared-group") {
		t.Fatalf("reseller B sees foreign/shared groups: %d %s", rec.Code, rec.Body.String())
	}
	for _, target := range []int64{groupA, sharedID} {
		rec = doAuthedJSON(f.handler, http.MethodPatch, fmt.Sprintf("%s/api/client-groups/%d", f.pathB, target), f.cookiesB, f.csrfB, map[string]any{"name": "hijacked"})
		if rec.Code != http.StatusNotFound {
			t.Fatalf("reseller B update foreign group %d: got %d, want 404", target, rec.Code)
		}
		rec = doAuthedJSON(f.handler, http.MethodDelete, fmt.Sprintf("%s/api/client-groups/%d", f.pathB, target), f.cookiesB, f.csrfB, nil)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("reseller B delete foreign group %d: got %d, want 404", target, rec.Code)
		}
	}
	expiry := f.ceiling.Add(-time.Hour).Format(time.RFC3339)
	rec = doAuthedJSON(f.handler, http.MethodPost, f.pathB+"/api/clients", f.cookiesB, f.csrfB, map[string]any{
		"inbound_id": f.inboundID, "email_or_name": "b-in-a-group", "group_id": groupA,
		"traffic_limit_bytes": 1024, "expiry_time": expiry,
	})
	if rec.Code == http.StatusCreated {
		t.Fatalf("reseller B assigned client to A's group: %s", rec.Body.String())
	}
	rec = doAuthedJSON(f.handler, http.MethodPost, f.pathA+"/api/clients", f.cookiesA, f.csrfA, map[string]any{
		"inbound_id": f.inboundID, "email_or_name": "a-client", "group_id": groupA,
		"traffic_limit_bytes": 1024, "expiry_time": expiry,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("reseller A create client in own group: %d %s", rec.Code, rec.Body.String())
	}
	rec = doAuthedJSON(f.handler, http.MethodDelete, fmt.Sprintf("%s/api/client-groups/%d", f.pathA, groupA), f.cookiesA, f.csrfA, nil)
	if rec.Code != http.StatusConflict {
		t.Fatalf("delete group with active clients: got %d, want 409: %s", rec.Code, rec.Body.String())
	}
	if _, err := f.store.GetClientGroupByID(ctx, groupA); err != nil {
		t.Fatalf("group deleted despite active clients: %v", err)
	}
}

func TestWave1ResellerExpiryCeilingAndAggregateQuota(t *testing.T) {
	f := setupWave1Fixture(t)
	gib := int64(1024 * 1024 * 1024)
	create := func(name string, payload map[string]any) int {
		base := map[string]any{"inbound_id": f.inboundID, "email_or_name": name}
		for k, v := range payload {
			base[k] = v
		}
		rec := doAuthedJSON(f.handler, http.MethodPost, f.pathA+"/api/clients", f.cookiesA, f.csrfA, base)
		return rec.Code
	}
	if code := create("no-expiry", map[string]any{"traffic_limit_bytes": gib, "expiry_time": ""}); code != http.StatusForbidden {
		t.Fatalf("expiry_time empty bypass: got %d, want 403", code)
	}
	if code := create("beyond-ceiling", map[string]any{"traffic_limit_bytes": gib, "expiry_time": f.ceiling.Add(24 * time.Hour).Format(time.RFC3339)}); code != http.StatusForbidden {
		t.Fatalf("expiry beyond ceiling: got %d, want 403", code)
	}
	if code := create("onhold-too-long", map[string]any{"traffic_limit_bytes": gib, "on_hold": true, "on_hold_duration_sec": 60 * 24 * 3600}); code != http.StatusForbidden {
		t.Fatalf("on-hold beyond ceiling: got %d, want 403", code)
	}
	if code := create("unlimited", map[string]any{"traffic_limit_bytes": 0, "expiry_time": f.ceiling.Add(-time.Hour).Format(time.RFC3339)}); code != http.StatusForbidden {
		t.Fatalf("unlimited client for capped reseller: got %d, want 403", code)
	}
	if code := create("first-6gib", map[string]any{"traffic_limit_bytes": 6 * gib, "expiry_time": f.ceiling.Add(-time.Hour).Format(time.RFC3339)}); code != http.StatusCreated {
		t.Fatalf("first 6GiB client: got %d, want 201", code)
	}
	if code := create("second-6gib", map[string]any{"traffic_limit_bytes": 6 * gib, "expiry_time": f.ceiling.Add(-time.Hour).Format(time.RFC3339)}); code != http.StatusForbidden {
		t.Fatalf("aggregate quota exceed: got %d, want 403", code)
	}
	clients, err := f.store.ListClients(context.Background(), database.ClientFilter{AdminID: f.resA.ID})
	if err != nil || len(clients) != 1 {
		t.Fatalf("expected exactly 1 client after quota rejections, got %d err=%v", len(clients), err)
	}
	clientID := clients[0].ID
	rec := doAuthedJSON(f.handler, http.MethodPatch, fmt.Sprintf("%s/api/clients/%d", f.pathA, clientID), f.cookiesA, f.csrfA, map[string]any{
		"traffic_limit_bytes": 11 * gib,
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("update beyond aggregate quota: got %d, want 403: %s", rec.Code, rec.Body.String())
	}
	rec = doAuthedJSON(f.handler, http.MethodPatch, fmt.Sprintf("%s/api/clients/%d", f.pathA, clientID), f.cookiesA, f.csrfA, map[string]any{
		"expiry_time": "",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("update expiry_time empty bypass: got %d, want 403: %s", rec.Code, rec.Body.String())
	}
	rec = doAuthedJSON(f.handler, http.MethodPost, f.pathA+"/api/clients/bulk", f.cookiesA, f.csrfA, map[string]any{
		"action": "adjust_expiry", "client_ids": []int64{clientID}, "days": 365,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("bulk adjust expiry: %d %s", rec.Code, rec.Body.String())
	}
	after, err := f.store.GetClientByID(context.Background(), clientID)
	if err != nil {
		t.Fatal(err)
	}
	if after.ExpiryTime == nil || after.ExpiryTime.After(f.ceiling) {
		t.Fatalf("bulk adjust pushed expiry beyond ceiling: %v", after.ExpiryTime)
	}
}

func TestWave1InboundSecretRedaction(t *testing.T) {
	f := setupWave1Fixture(t)
	rec := doAuthedJSON(f.handler, http.MethodGet, f.pathA+"/api/inbounds", f.cookiesA, f.csrfA, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list inbounds: %d %s", rec.Code, rec.Body.String())
	}
	for _, secret := range []string{"topsecret-pass", "topsecret-psk", "topsecret-key", "topsecret-uuid", "nested-pass"} {
		if strings.Contains(rec.Body.String(), secret) {
			t.Fatalf("inbound list leaked secret %q", secret)
		}
	}
	redacted := redactSettingsJSONSecrets(`{"password":"x","arr":[{"psk":"y","keep":1}],"keep":"yes"}`)
	if strings.Contains(redacted, `"x"`) || strings.Contains(redacted, `"y"`) || !strings.Contains(redacted, "keep") {
		t.Fatalf("recursive redaction failed: %s", redacted)
	}
	if got := redactSettingsJSONSecrets(`{"password":`); got != "{}" {
		t.Fatalf("malformed settings JSON must fail closed, got %q", got)
	}
}

func TestWave1RBACFailClosed(t *testing.T) {
	unknown := &models.Admin{ID: 99, Role: "superuser-ish"}
	if canAccessNode(unknown, 1) || canAccessInboundID(unknown, 1, 1) || canAccessTunnel(unknown, &models.Tunnel{IranNodeID: 1}) {
		t.Fatal("unknown role granted access")
	}
	if canAccessClientGroup(unknown, &models.ClientGroup{}) {
		t.Fatal("unknown role granted group access")
	}
	reseller := &models.Admin{ID: 5, Role: models.RoleReseller}
	if canAccessNode(reseller, 0) || canAccessInboundID(reseller, 0, 1) || canAccessInboundID(reseller, 1, 0) {
		t.Fatal("invalid node/inbound id granted access")
	}
	shared := &models.ClientGroup{Name: "shared"}
	if canAccessClientGroup(reseller, shared) {
		t.Fatal("reseller granted shared group access")
	}
}

func TestWave1FederationAllTargetNodesAndRedaction(t *testing.T) {
	f := setupWave1Fixture(t)
	ctx := context.Background()
	super, err := f.store.GetAdminByUsername(ctx, "super")
	if err != nil {
		t.Fatal(err)
	}
	clientID, err := f.store.CreateClient(ctx, &models.Client{
		AdminID: super.ID, InboundID: f.inboundID, EmailOrName: "fed-client", SubToken: "fed-tok",
		ConfigJSON: `{"id":"abc"}`, TrafficLimitBytes: 100000, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.UpsertClientInbound(ctx, &models.ClientInbound{ClientID: clientID, InboundID: f.inbound2, NodeID: f.node2ID, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	rawKey := "mgfed_wave1testkey"
	if _, err := f.store.CreateFederationKey(ctx, &models.FederationKey{
		Name: "w1-fed", KeyHash: crypto.SHA256Hex(rawKey), KeyPrefix: "mgfed_wave",
		PermissionLevel: models.PermFullControl, AllowedNodeIDs: []int64{f.nodeID}, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	rec := doPublicAPI(f.handler, http.MethodGet, "/api/federation/clients", "Authorization", "Bearer "+rawKey, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("fed list clients: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "fed-client") {
		t.Fatalf("federation key saw client attached to disallowed node: %s", rec.Body.String())
	}
	rec = doPublicAPI(f.handler, http.MethodGet, "/api/federation/inbounds", "Authorization", "Bearer "+rawKey, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("fed list inbounds: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "topsecret") {
		t.Fatalf("federation inbound list leaked secrets: %s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "vless-b") {
		t.Fatalf("federation key saw disallowed node inbound: %s", rec.Body.String())
	}
	rec = doPublicAPI(f.handler, http.MethodPost, fmt.Sprintf("/api/federation/clients/%d/toggle", clientID), "Authorization", "Bearer "+rawKey, map[string]any{})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("fed toggle client on disallowed attached node: got %d, want 403: %s", rec.Code, rec.Body.String())
	}
}

func TestWave1PublicAPIExpiryQuotaAndGroups(t *testing.T) {
	f := setupWave1Fixture(t)
	ctx := context.Background()
	superCookies, superCSRF := loginSession(t, f.handler, f.superPath, "super", "SuperPass123!")
	rec := doStepUpRequest(f.handler, http.MethodPost, f.superPath+"/api/api-keys", superCookies, superCSRF, map[string]any{
		"name": "w1-res-a-key", "admin_id": f.resA.ID,
		"scopes":         []string{publicapi.ScopeInfoRead, publicapi.ScopeClientsRead, publicapi.ScopeClientsWrite},
		"rate_limit_rpm": 500, "enabled": true,
	}, "SuperPass123!", "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("issue key: %d %s", rec.Code, rec.Body.String())
	}
	var keyResp struct {
		RawKey string `json:"raw_key"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &keyResp)
	gib := int64(1024 * 1024 * 1024)
	rec = doPublicAPI(f.handler, http.MethodPost, "/api/v1/clients", "X-API-Key", keyResp.RawKey, map[string]any{
		"inbound_id": f.inboundID, "name": "pub-no-expiry", "traffic_limit_bytes": gib, "expiry_time": "",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("public create expiry empty: got %d, want 403: %s", rec.Code, rec.Body.String())
	}
	rec = doPublicAPI(f.handler, http.MethodPost, "/api/v1/clients", "X-API-Key", keyResp.RawKey, map[string]any{
		"inbound_id": f.inboundID, "name": "pub-onhold-long", "traffic_limit_bytes": gib,
		"on_hold": true, "on_hold_duration_sec": 60 * 24 * 3600,
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("public create on-hold beyond ceiling: got %d, want 403: %s", rec.Code, rec.Body.String())
	}
	sharedID, err := f.store.CreateClientGroup(ctx, &models.ClientGroup{Name: "pub-shared"})
	if err != nil {
		t.Fatal(err)
	}
	rec = doPublicAPI(f.handler, http.MethodPost, "/api/v1/clients", "X-API-Key", keyResp.RawKey, map[string]any{
		"inbound_id": f.inboundID, "name": "pub-shared-group", "traffic_limit_bytes": gib,
		"expiry_time": f.ceiling.Add(-time.Hour).Format(time.RFC3339), "group_id": sharedID,
	})
	if rec.Code == http.StatusCreated {
		t.Fatalf("public create assigned shared group: %s", rec.Body.String())
	}
	rec = doPublicAPI(f.handler, http.MethodGet, "/api/v1/groups", "X-API-Key", keyResp.RawKey, nil)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "pub-shared") {
		t.Fatalf("public groups leaked shared group: %d %s", rec.Code, rec.Body.String())
	}
}
