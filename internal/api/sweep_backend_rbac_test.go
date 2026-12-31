package api

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"strings"
	"testing"
	"time"

	"mixgate/internal/models"
)

func TestSweepHostReorderAndRoutingEnforceAllowedInbounds(t *testing.T) {
	_, store, handler, _, resPath := setupPhase2Server(t)
	ctx := context.Background()
	nodeID := createTestNode(t, store, "sweep-node", models.NodeRoleMix, "10.9.0.1")
	allowedInboundID, err := store.CreateInbound(ctx, &models.Inbound{NodeID: nodeID, Tag: "allowed", Protocol: "vless", Engine: "xray", ListenPort: 8443, SettingsJSON: `{"decryption":"none"}`, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	forbiddenInboundID, err := store.CreateInbound(ctx, &models.Inbound{NodeID: nodeID, Tag: "forbidden", Protocol: "vless", Engine: "xray", ListenPort: 8444, SettingsJSON: `{"decryption":"none"}`, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	allowedHost, err := store.CreateInboundHost(ctx, &models.InboundHost{InboundID: allowedInboundID, Address: "allowed.example.com", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	forbiddenHost, err := store.CreateInboundHost(ctx, &models.InboundHost{InboundID: forbiddenInboundID, Address: "forbidden.example.com", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	resAdmin, err := store.GetAdminByUsername(ctx, "reseller")
	if err != nil {
		t.Fatal(err)
	}
	resAdmin.Permissions.CanManageHosts = true
	resAdmin.Permissions.CanManageRouting = true
	resAdmin.Permissions.CanManageOutbounds = true
	resAdmin.Permissions.AllowedNodes = []int64{nodeID}
	resAdmin.Permissions.AllowedInbounds = []int64{allowedInboundID}
	if err := store.UpdateAdmin(ctx, resAdmin); err != nil {
		t.Fatal(err)
	}
	cookies, csrf := loginSession(t, handler, resPath, "reseller", "ResellerPass123!")

	rec := doAuthedJSON(handler, http.MethodPost, resPath+"/api/hosts/reorder", cookies, csrf, map[string]any{"ids": []string{forbiddenHost.ID}})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("reorder without inbound_id = %d, want 400: %s", rec.Code, rec.Body.String())
	}
	rec = doAuthedJSON(handler, http.MethodPost, resPath+"/api/hosts/reorder", cookies, csrf, map[string]any{"inbound_id": allowedInboundID, "ids": []string{forbiddenHost.ID}})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("reorder foreign host = %d, want 400: %s", rec.Code, rec.Body.String())
	}
	rec = doAuthedJSON(handler, http.MethodPost, resPath+"/api/hosts/reorder", cookies, csrf, map[string]any{"inbound_id": allowedInboundID, "ids": []string{allowedHost.ID}})
	if rec.Code != http.StatusOK {
		t.Fatalf("reorder allowed host = %d: %s", rec.Code, rec.Body.String())
	}
	rec = doAuthedJSON(handler, http.MethodPost, resPath+"/api/routing", cookies, csrf, map[string]any{"inbound_id": forbiddenInboundID, "enabled": true})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("routing forbidden inbound = %d, want 403: %s", rec.Code, rec.Body.String())
	}
	rec = doAuthedJSON(handler, http.MethodPost, resPath+"/api/hosts", cookies, csrf, map[string]any{"inbound_id": allowedInboundID, "address": "bad host@example.com"})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid host address = %d, want 400: %s", rec.Code, rec.Body.String())
	}
}

func TestSweepSavedVPNProviderAccountsAreSuperAdminOnly(t *testing.T) {
	_, store, handler, _, resPath := setupPhase2Server(t)
	ctx := context.Background()
	account, err := store.CreateVPNProviderAccount(ctx, "nordvpn", "main", "token-secret-value")
	if err != nil {
		t.Fatal(err)
	}
	resAdmin, err := store.GetAdminByUsername(ctx, "reseller")
	if err != nil {
		t.Fatal(err)
	}
	resAdmin.Permissions.CanManageOutbounds = true
	if err := store.UpdateAdmin(ctx, resAdmin); err != nil {
		t.Fatal(err)
	}
	cookies, csrf := loginSession(t, handler, resPath, "reseller", "ResellerPass123!")
	rec := doAuthedJSON(handler, http.MethodGet, resPath+"/api/vpn-providers", cookies, csrf, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list providers = %d: %s", rec.Code, rec.Body.String())
	}
	var listed struct {
		Accounts []models.VPNProviderAccount `json:"accounts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Accounts) != 0 {
		t.Fatalf("reseller saw saved provider accounts: %+v", listed.Accounts)
	}
	rec = doAuthedJSON(handler, http.MethodDelete, resPath+"/api/vpn-providers/accounts/1", cookies, csrf, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("delete saved account = %d, want 403: %s", rec.Code, rec.Body.String())
	}
	rec = doAuthedJSON(handler, http.MethodPost, resPath+"/api/vpn-providers/nordvpn/catalog", cookies, csrf, map[string]any{"account_id": account.ID})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("use saved account = %d, want 403: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "token-secret-value") {
		t.Fatal("provider secret leaked")
	}
}

func TestSweepFlexibleInt64ListAndExpiryOverflow(t *testing.T) {
	var ids flexibleInt64List
	if err := json.Unmarshal([]byte(`[1,"2",2]`), &ids); err != nil {
		t.Fatal(err)
	}
	if len(ids) != 2 || ids[0] != 1 || ids[1] != 2 {
		t.Fatalf("unexpected ids: %v", ids)
	}
	for _, raw := range []string{`[1.9]`, `[1e3]`, `[9223372036854775808]`, `[true]`} {
		if err := json.Unmarshal([]byte(raw), &ids); err == nil {
			t.Fatalf("expected %s to be rejected", raw)
		}
	}
	expires := time.Now().UTC().Add(time.Hour)
	admin := &models.Admin{Role: models.RoleReseller, ExpiresAt: &expires}
	if err := checkResellerClientExpiry(admin, nil, true, math.MaxInt64, nil); err == nil {
		t.Fatal("expected huge on-hold duration to exceed reseller expiry")
	}
}
