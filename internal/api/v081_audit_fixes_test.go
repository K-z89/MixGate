package api

import (
	"context"
	"crypto/tls"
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

func createTestNode(t *testing.T, store interface {
	CreateNode(ctx context.Context, n *models.Node) (int64, error)
}, name, role, host string) int64 {
	t.Helper()
	id, err := store.CreateNode(context.Background(), &models.Node{
		NodeUUID:        fmt.Sprintf("uuid-%s-%d", name, time.Now().UnixNano()),
		Name:            name,
		Host:            host,
		NodeRole:        role,
		CertFingerprint: "fp-" + name,
		Status:          "online",
		ErrorLogs:       []string{},
	})
	if err != nil {
		t.Fatalf("create node %s: %v", name, err)
	}
	return id
}

func TestRBAC_TunnelsDashboardPrivateKeyRedactionAndNodeScope(t *testing.T) {
	_, store, handler, superPath, resPath := setupPhase2Server(t)
	ctx := context.Background()

	iran1 := createTestNode(t, store, "iran-1", models.NodeRoleMixel, "10.0.1.1")
	kharej1 := createTestNode(t, store, "kharej-1", models.NodeRoleMix, "10.0.1.2")
	iran2 := createTestNode(t, store, "iran-2", models.NodeRoleMixel, "10.0.2.1")
	kharej2 := createTestNode(t, store, "kharej-2", models.NodeRoleMix, "10.0.2.2")

	tun1, err := store.CreateTunnel(ctx, &models.Tunnel{
		Name:          "tun-allowed",
		IranNodeID:    iran1,
		ForeignNodeID: kharej1,
		Engine:        "rathole",
		Mode:          "noise",
		Protocol:      "tcp",
		ListenPort:    14431,
		TargetPort:    443,
		TransportPort: 24431,
		PSK:           "super-secret-psk-1",
		Config: models.TunnelConfig{
			CarryTCP:        true,
			NoisePrivateKey: "SECRET_NOISE_PRIVATE_KEY_1",
			NoisePublicKey:  "PUBLIC_NOISE_KEY_1",
			TLSKeyPEM:       "-----BEGIN PRIVATE KEY-----\nSECRET_TLS_KEY_1\n-----END PRIVATE KEY-----",
			TLSCertPEM:      "-----BEGIN CERTIFICATE-----\nCERT_1\n-----END CERTIFICATE-----",
		},
		Enabled: true,
		Status:  "up",
	})
	if err != nil {
		t.Fatalf("create tun1: %v", err)
	}

	tun2, err := store.CreateTunnel(ctx, &models.Tunnel{
		Name:          "tun-mixed-out-of-scope",
		IranNodeID:    iran1,
		ForeignNodeID: kharej2,
		Engine:        "native",
		Mode:          "tcpmux",
		Protocol:      "tcp",
		ListenPort:    14432,
		TargetPort:    443,
		TransportPort: 24432,
		PSK:           "super-secret-psk-2",
		Config: models.TunnelConfig{
			CarryTCP:        true,
			NoisePrivateKey: "SECRET_NOISE_PRIVATE_KEY_2",
			TLSKeyPEM:       "SECRET_TLS_KEY_2",
		},
		Enabled: true,
		Status:  "up",
	})
	if err != nil {
		t.Fatalf("create tun2: %v", err)
	}

	tun3, err := store.CreateTunnel(ctx, &models.Tunnel{
		Name:          "tun-disallowed",
		IranNodeID:    iran2,
		ForeignNodeID: kharej2,
		Engine:        "native",
		Mode:          "tcpmux",
		Protocol:      "tcp",
		ListenPort:    14433,
		TargetPort:    443,
		TransportPort: 24433,
		PSK:           "super-secret-psk-3",
		Config: models.TunnelConfig{
			CarryTCP: true,
		},
		Enabled: true,
		Status:  "up",
	})
	if err != nil {
		t.Fatalf("create tun3: %v", err)
	}

	reloadedTun1, err := store.GetTunnelByID(ctx, tun1.ID)
	if err != nil {
		t.Fatalf("reload tun1: %v", err)
	}
	if reloadedTun1.Config.NoisePrivateKey != "SECRET_NOISE_PRIVATE_KEY_1" || !strings.Contains(reloadedTun1.Config.TLSKeyPEM, "SECRET_TLS_KEY_1") {
		t.Fatalf("expected DB encrypted storage to preserve private keys, got %+v", reloadedTun1.Config)
	}

	resAdmin, err := store.GetAdminByUsername(ctx, "reseller")
	if err != nil {
		t.Fatalf("load reseller: %v", err)
	}
	resAdmin.Permissions.CanManageNodes = true
	resAdmin.Permissions.CanViewStats = true
	resAdmin.Permissions.AllowedNodes = []int64{iran1, kharej1}
	if err := store.UpdateAdmin(ctx, resAdmin); err != nil {
		t.Fatalf("update reseller: %v", err)
	}

	superCookies, superCSRF := loginSession(t, handler, superPath, "super", "SuperPass123!")
	superListRec := doAuthedJSON(handler, http.MethodGet, superPath+"/api/tunnels", superCookies, superCSRF, nil)
	if superListRec.Code != http.StatusOK {
		t.Fatalf("super list tunnels failed: %d %s", superListRec.Code, superListRec.Body.String())
	}
	if strings.Contains(superListRec.Body.String(), "SECRET_NOISE_PRIVATE_KEY_1") ||
		strings.Contains(superListRec.Body.String(), "SECRET_TLS_KEY_1") ||
		strings.Contains(superListRec.Body.String(), "noise_private_key") ||
		strings.Contains(superListRec.Body.String(), "tls_key_pem") {
		t.Fatalf("private keys leaked in super admin tunnel list JSON: %s", superListRec.Body.String())
	}

	resCookies, resCSRF := loginSession(t, handler, resPath, "reseller", "ResellerPass123!")

	resListRec := doAuthedJSON(handler, http.MethodGet, resPath+"/api/tunnels", resCookies, resCSRF, nil)
	if resListRec.Code != http.StatusOK {
		t.Fatalf("reseller list tunnels failed: %d %s", resListRec.Code, resListRec.Body.String())
	}
	if strings.Contains(resListRec.Body.String(), "SECRET_NOISE_PRIVATE_KEY") || strings.Contains(resListRec.Body.String(), "SECRET_TLS_KEY") {
		t.Fatalf("private keys leaked in reseller tunnel list JSON: %s", resListRec.Body.String())
	}
	var resListResp struct {
		Tunnels []models.Tunnel `json:"tunnels"`
	}
	if err := json.Unmarshal(resListRec.Body.Bytes(), &resListResp); err != nil {
		t.Fatalf("unmarshal reseller tunnels: %v", err)
	}
	if len(resListResp.Tunnels) != 1 || resListResp.Tunnels[0].ID != tun1.ID {
		t.Fatalf("expected reseller to see ONLY tun1 (%d), got %+v", tun1.ID, resListResp.Tunnels)
	}

	for _, forbiddenID := range []int64{tun2.ID, tun3.ID} {
		updRec := doAuthedJSON(handler, http.MethodPatch, fmt.Sprintf("%s/api/tunnels/%d", resPath, forbiddenID), resCookies, resCSRF, map[string]any{"name": "hijacked"})
		if updRec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 updating out-of-scope tunnel %d, got %d: %s", forbiddenID, updRec.Code, updRec.Body.String())
		}
		togRec := doAuthedJSON(handler, http.MethodPost, fmt.Sprintf("%s/api/tunnels/%d/toggle", resPath, forbiddenID), resCookies, resCSRF, nil)
		if togRec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 toggling out-of-scope tunnel %d, got %d", forbiddenID, togRec.Code)
		}
		testRec := doAuthedJSON(handler, http.MethodPost, fmt.Sprintf("%s/api/tunnels/%d/test", resPath, forbiddenID), resCookies, resCSRF, nil)
		if testRec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 testing out-of-scope tunnel %d, got %d", forbiddenID, testRec.Code)
		}
		delRec := doAuthedJSON(handler, http.MethodDelete, fmt.Sprintf("%s/api/tunnels/%d", resPath, forbiddenID), resCookies, resCSRF, nil)
		if delRec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 deleting out-of-scope tunnel %d, got %d", forbiddenID, delRec.Code)
		}
	}

	createForbiddenRec := doAuthedJSON(handler, http.MethodPost, resPath+"/api/tunnels", resCookies, resCSRF, map[string]any{
		"name":            "reseller-out-of-scope-create",
		"iran_node_id":    iran1,
		"foreign_node_id": kharej2,
		"engine":          "native",
		"mode":            "tcpmux",
		"listen_port":     15555,
		"target_port":     443,
		"transport_port":  25555,
	})
	if createForbiddenRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 creating tunnel with out-of-scope kharej node, got %d: %s", createForbiddenRec.Code, createForbiddenRec.Body.String())
	}

	dashRec := doAuthedJSON(handler, http.MethodGet, resPath+"/api/dashboard/info", resCookies, resCSRF, nil)
	if dashRec.Code != http.StatusOK {
		t.Fatalf("reseller dashboard failed: %d %s", dashRec.Code, dashRec.Body.String())
	}
	if strings.Contains(dashRec.Body.String(), "SECRET_NOISE_PRIVATE_KEY") || strings.Contains(dashRec.Body.String(), "SECRET_TLS_KEY") {
		t.Fatalf("private keys leaked in dashboard JSON: %s", dashRec.Body.String())
	}
	var dash models.DashboardInfo
	if err := json.Unmarshal(dashRec.Body.Bytes(), &dash); err != nil {
		t.Fatalf("unmarshal dashboard: %v", err)
	}
	if dash.TotalNodes != 2 || len(dash.Nodes) != 2 {
		t.Fatalf("expected reseller dashboard to show 2 allowed nodes, got %d", dash.TotalNodes)
	}
	if len(dash.Tunnels) != 1 || dash.Tunnels[0].ID != tun1.ID {
		t.Fatalf("expected reseller dashboard to show ONLY tun1, got %+v", dash.Tunnels)
	}
}

func TestRBAC_ManageNodesRespectsAllowedNodesScope(t *testing.T) {
	_, store, handler, _, resPath := setupPhase2Server(t)
	ctx := context.Background()

	nodeAllowed := createTestNode(t, store, "node-allowed", models.NodeRoleMix, "10.1.0.1")
	nodeForbidden := createTestNode(t, store, "node-forbidden", models.NodeRoleMix, "10.1.0.2")

	resAdmin, err := store.GetAdminByUsername(ctx, "reseller")
	if err != nil {
		t.Fatalf("load reseller: %v", err)
	}
	resAdmin.Permissions.CanManageNodes = true
	resAdmin.Permissions.AllowedNodes = []int64{nodeAllowed}
	if err := store.UpdateAdmin(ctx, resAdmin); err != nil {
		t.Fatalf("update reseller: %v", err)
	}

	resCookies, resCSRF := loginSession(t, handler, resPath, "reseller", "ResellerPass123!")

	rec := doAuthedJSON(handler, http.MethodPost, fmt.Sprintf("%s/api/nodes/%d/update", resPath, nodeForbidden), resCookies, resCSRF, map[string]any{"force": true})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 updating forbidden node, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = doAuthedJSON(handler, http.MethodPost, fmt.Sprintf("%s/api/nodes/%d/restart-engine", resPath, nodeForbidden), resCookies, resCSRF, map[string]any{"engine": "xray"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 restarting engine on forbidden node, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = doAuthedJSON(handler, http.MethodPost, fmt.Sprintf("%s/api/nodes/%d/engines/install", resPath, nodeForbidden), resCookies, resCSRF, map[string]any{"engine": "backhaul"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 installing engine on forbidden node, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = doAuthedJSON(handler, http.MethodDelete, fmt.Sprintf("%s/api/nodes/%d", resPath, nodeForbidden), resCookies, resCSRF, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 deleting node as non-super-admin, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = doAuthedJSON(handler, http.MethodPost, resPath+"/api/nodes/enroll-token", resCookies, resCSRF, map[string]any{"node_name": "rogue-node", "target_type": "node_mix"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 creating enroll-token as non-super-admin, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = doAuthedJSON(handler, http.MethodPost, resPath+"/api/nodes/update-all", resCookies, resCSRF, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 calling update-all as non-super-admin, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestRBAC_InboundsEnforceAllowedNodesAndAllowedInbounds(t *testing.T) {
	_, store, handler, _, resPath := setupPhase2Server(t)
	ctx := context.Background()

	node1 := createTestNode(t, store, "inb-node-1", models.NodeRoleMix, "10.2.0.1")
	node2 := createTestNode(t, store, "inb-node-2", models.NodeRoleMix, "10.2.0.2")

	inbAllowedID, err := store.CreateInbound(ctx, &models.Inbound{
		NodeID:       node1,
		Tag:          "inb-allowed",
		Protocol:     "vless",
		Engine:       "xray",
		ListenPort:   4431,
		SettingsJSON: `{"decryption":"none","stream":{"network":"raw","security":"reality","reality":{"dest":"www.microsoft.com:443","private_key":"SECRET_REALITY_PRIV_1","public_key":"PUB_1","short_ids":["aabb"]}}}`,
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("create inbAllowed: %v", err)
	}
	inbSameNodeForbiddenID, err := store.CreateInbound(ctx, &models.Inbound{
		NodeID:       node1,
		Tag:          "inb-same-node-forbidden",
		Protocol:     "wireguard",
		Engine:       "kernel_wg",
		ListenPort:   51820,
		SettingsJSON: `{"private_key":"SECRET_WG_PRIV_2","public_key":"PUB_WG_2","address_cidr":"10.66.66.1/24"}`,
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("create inbSameNodeForbidden: %v", err)
	}
	inbOtherNodeID, err := store.CreateInbound(ctx, &models.Inbound{
		NodeID:       node2,
		Tag:          "inb-other-node",
		Protocol:     "vless",
		Engine:       "xray",
		ListenPort:   4432,
		SettingsJSON: `{"decryption":"none"}`,
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("create inbOtherNode: %v", err)
	}

	resAdmin, err := store.GetAdminByUsername(ctx, "reseller")
	if err != nil {
		t.Fatalf("load reseller: %v", err)
	}
	resAdmin.Permissions.CanManageInbounds = true
	resAdmin.Permissions.AllowedNodes = []int64{node1}
	resAdmin.Permissions.AllowedInbounds = []int64{inbAllowedID}
	if err := store.UpdateAdmin(ctx, resAdmin); err != nil {
		t.Fatalf("update reseller: %v", err)
	}

	resCookies, resCSRF := loginSession(t, handler, resPath, "reseller", "ResellerPass123!")

	listRec := doAuthedJSON(handler, http.MethodGet, resPath+"/api/inbounds", resCookies, resCSRF, nil)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list inbounds failed: %d %s", listRec.Code, listRec.Body.String())
	}
	if strings.Contains(listRec.Body.String(), "SECRET_REALITY_PRIV_1") || strings.Contains(listRec.Body.String(), "SECRET_WG_PRIV_2") {
		t.Fatalf("private keys leaked in inbound list response: %s", listRec.Body.String())
	}
	var listResp struct {
		Inbounds []models.Inbound `json:"inbounds"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal inbounds: %v", err)
	}
	if len(listResp.Inbounds) != 1 || listResp.Inbounds[0].ID != inbAllowedID {
		t.Fatalf("expected reseller to see ONLY inbAllowed (%d), got %+v", inbAllowedID, listResp.Inbounds)
	}

	createOtherNodeRec := doAuthedJSON(handler, http.MethodPost, resPath+"/api/inbounds", resCookies, resCSRF, map[string]any{
		"node_id":     node2,
		"tag":         "rogue-node2",
		"protocol":    "vless",
		"listen_port": 4444,
	})
	if createOtherNodeRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 creating inbound on disallowed node, got %d", createOtherNodeRec.Code)
	}

	for _, forbiddenInbID := range []int64{inbSameNodeForbiddenID, inbOtherNodeID} {
		updRec := doAuthedJSON(handler, http.MethodPatch, fmt.Sprintf("%s/api/inbounds/%d", resPath, forbiddenInbID), resCookies, resCSRF, map[string]any{"remark": "hijack"})
		if updRec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 updating forbidden inbound %d, got %d", forbiddenInbID, updRec.Code)
		}
		rstRec := doAuthedJSON(handler, http.MethodPost, fmt.Sprintf("%s/api/inbounds/%d/reset-traffic", resPath, forbiddenInbID), resCookies, resCSRF, nil)
		if rstRec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 resetting traffic on forbidden inbound %d, got %d", forbiddenInbID, rstRec.Code)
		}
		delRec := doAuthedJSON(handler, http.MethodDelete, fmt.Sprintf("%s/api/inbounds/%d", resPath, forbiddenInbID), resCookies, resCSRF, nil)
		if delRec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 deleting forbidden inbound %d, got %d", forbiddenInbID, delRec.Code)
		}
	}

	allowedUpdRec := doAuthedJSON(handler, http.MethodPatch, fmt.Sprintf("%s/api/inbounds/%d", resPath, inbAllowedID), resCookies, resCSRF, map[string]any{"remark": "ok-remark"})
	if allowedUpdRec.Code != http.StatusOK {
		t.Fatalf("expected 200 updating allowed inbound, got %d: %s", allowedUpdRec.Code, allowedUpdRec.Body.String())
	}
	if strings.Contains(allowedUpdRec.Body.String(), "SECRET_REALITY_PRIV_1") {
		t.Fatalf("private key leaked in update inbound response for non-super-admin: %s", allowedUpdRec.Body.String())
	}

	probeForbiddenRec := doAuthedJSON(handler, http.MethodPost, resPath+"/api/inbounds/probe-reality", resCookies, resCSRF, map[string]any{
		"node_id": node2,
		"targets": []string{"www.microsoft.com:443"},
	})
	if probeForbiddenRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 probing reality on disallowed node, got %d", probeForbiddenRec.Code)
	}
}

func TestPublicAPI_ReEnforcesRevokedNodeAndInboundScopesOnOwnedClients(t *testing.T) {
	_, store, handler, _, resPath := setupPhase2Server(t)
	ctx := context.Background()

	node1 := createTestNode(t, store, "pub-node-1", models.NodeRoleMix, "10.3.0.1")
	node2 := createTestNode(t, store, "pub-node-2", models.NodeRoleMix, "10.3.0.2")

	inb1ID, err := store.CreateInbound(ctx, &models.Inbound{
		NodeID:       node1,
		Tag:          "pub-inb-1",
		Protocol:     "vless",
		Engine:       "xray",
		ListenPort:   5441,
		SettingsJSON: `{"decryption":"none"}`,
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("create inb1: %v", err)
	}
	inb2ID, err := store.CreateInbound(ctx, &models.Inbound{
		NodeID:       node2,
		Tag:          "pub-inb-2",
		Protocol:     "vless",
		Engine:       "xray",
		ListenPort:   5442,
		SettingsJSON: `{"decryption":"none"}`,
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("create inb2: %v", err)
	}

	resAdmin, err := store.GetAdminByUsername(ctx, "reseller")
	if err != nil {
		t.Fatalf("load reseller: %v", err)
	}
	resAdmin.MaxClients = 10
	resAdmin.Permissions.CanCreateClient = true
	resAdmin.Permissions.CanEditClient = true
	resAdmin.Permissions.CanDeleteClient = true
	resAdmin.Permissions.AllowedNodes = []int64{node1, node2}
	resAdmin.Permissions.AllowedInbounds = []int64{inb1ID, inb2ID}
	if err := store.UpdateAdmin(ctx, resAdmin); err != nil {
		t.Fatalf("update reseller: %v", err)
	}

	rawKey := publicapi.KeyPrefix + "reseller_revocation_test_key_001"
	if _, err := store.CreateAPIKey(ctx, &models.APIKey{
		AdminID:      resAdmin.ID,
		Name:         "reseller-bot",
		KeyHash:      crypto.SHA256Hex(rawKey),
		KeyPrefix:    rawKey[:14],
		Scopes:       []string{publicapi.ScopeClientsRead, publicapi.ScopeClientsWrite},
		RateLimitRPM: 120,
		Enabled:      true,
	}); err != nil {
		t.Fatalf("create api key: %v", err)
	}

	client1ID, err := store.CreateClient(ctx, &models.Client{
		AdminID:     resAdmin.ID,
		InboundID:   inb1ID,
		EmailOrName: "scoped-user-1",
		SubToken:    "subtok1",
		ConfigJSON:  `{"uuid":"11111111-1111-1111-1111-111111111111"}`,
		Enabled:     true,
	})
	if err != nil {
		t.Fatalf("create client1: %v", err)
	}
	client2ID, err := store.CreateClient(ctx, &models.Client{
		AdminID:     resAdmin.ID,
		InboundID:   inb2ID,
		EmailOrName: "revoked-user-2",
		SubToken:    "subtok2",
		ConfigJSON:  `{"uuid":"22222222-2222-2222-2222-222222222222"}`,
		Enabled:     true,
	})
	if err != nil {
		t.Fatalf("create client2: %v", err)
	}

	resAdmin.Permissions.AllowedNodes = []int64{node1}
	resAdmin.Permissions.AllowedInbounds = []int64{inb1ID}
	if err := store.UpdateAdmin(ctx, resAdmin); err != nil {
		t.Fatalf("revoke node2/inb2 from reseller: %v", err)
	}

	doPub := func(method, path, body string) *httptest.ResponseRecorder {
		var rBody *strings.Reader
		if body != "" {
			rBody = strings.NewReader(body)
		} else {
			rBody = strings.NewReader("")
		}
		req := httptest.NewRequest(method, path, rBody)
		req.Header.Set("X-API-Key", rawKey)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	listRec := doPub(http.MethodGet, "/api/v1/clients", "")
	if listRec.Code != http.StatusOK {
		t.Fatalf("v1 list clients failed: %d %s", listRec.Code, listRec.Body.String())
	}
	var listResp struct {
		Clients []struct {
			ID int64 `json:"id"`
		} `json:"clients"`
		Total int `json:"total"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal v1 list: %v", err)
	}
	if listResp.Total != 1 || len(listResp.Clients) != 1 || listResp.Clients[0].ID != client1ID {
		t.Fatalf("expected ONLY client1 (%d) after revocation, got total=%d clients=%+v", client1ID, listResp.Total, listResp.Clients)
	}

	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, fmt.Sprintf("/api/v1/clients/%d", client2ID), ""},
		{http.MethodGet, "/api/v1/clients/by-name/revoked-user-2", ""},
		{http.MethodGet, fmt.Sprintf("/api/v1/clients/%d/export", client2ID), ""},
		{http.MethodPatch, fmt.Sprintf("/api/v1/clients/%d", client2ID), `{"note":"x"}`},
		{http.MethodPost, fmt.Sprintf("/api/v1/clients/%d/renew", client2ID), `{"add_days":5}`},
		{http.MethodPost, fmt.Sprintf("/api/v1/clients/%d/toggle", client2ID), ""},
		{http.MethodPost, fmt.Sprintf("/api/v1/clients/%d/reset-traffic", client2ID), ""},
		{http.MethodDelete, fmt.Sprintf("/api/v1/clients/%d", client2ID), ""},
	} {
		rec := doPub(tc.method, tc.path, tc.body)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for revoked client2 on %s %s, got %d: %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	resCookies, resCSRF := loginSession(t, handler, resPath, "reseller", "ResellerPass123!")
	panelGetRec := doAuthedJSON(handler, http.MethodGet, fmt.Sprintf("%s/api/clients/%d", resPath, client2ID), resCookies, resCSRF, nil)
	if panelGetRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for revoked client2 on panel GET, got %d", panelGetRec.Code)
	}
	panelExpRec := doAuthedJSON(handler, http.MethodGet, fmt.Sprintf("%s/api/clients/%d/export", resPath, client2ID), resCookies, resCSRF, nil)
	if panelExpRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for revoked client2 on panel export, got %d", panelExpRec.Code)
	}
}

func TestSecureCookieDefaultOnHTTPSAndAutoMode(t *testing.T) {
	mgrAuto, err := auth.NewManager("0123456789abcdef0123456789abcdef0123456789abcdef", time.Hour, false)
	if err != nil {
		t.Fatalf("NewManager auto: %v", err)
	}

	tlsReq := httptest.NewRequest(http.MethodPost, "https://panel.example.com/super/api/auth/login", nil)
	tlsReq.TLS = &tls.ConnectionState{}
	tlsRec := httptest.NewRecorder()
	mgrAuto.SetSessionCookieForRequest(tlsRec, tlsReq, "tok1", "/super")
	c := tlsRec.Result().Cookies()[0]
	if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected Secure=true HttpOnly=true SameSite=Strict on TLS request, got %+v", c)
	}

	proxyReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:2053/super/api/auth/login", nil)
	proxyReq.RemoteAddr = "127.0.0.1:54321"
	proxyReq.Header.Set("X-Forwarded-Proto", "https")
	proxyRec := httptest.NewRecorder()
	mgrAuto.SetSessionCookieForRequest(proxyRec, proxyReq, "tok2", "/super")
	c = proxyRec.Result().Cookies()[0]
	if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected Secure=true on loopback X-Forwarded-Proto: https, got %+v", c)
	}

	untrustedReq := httptest.NewRequest(http.MethodPost, "http://10.0.0.5:2053/super/api/auth/login", nil)
	untrustedReq.RemoteAddr = "198.51.100.10:54321"
	untrustedReq.Header.Set("X-Forwarded-Proto", "https")
	untrustedRec := httptest.NewRecorder()
	mgrAuto.SetSessionCookieForRequest(untrustedRec, untrustedReq, "tok3", "/super")
	c = untrustedRec.Result().Cookies()[0]
	if c.Secure {
		t.Fatalf("expected untrusted non-loopback X-Forwarded-Proto not to spoof Secure in auto mode, got %+v", c)
	}

	mgrStrict, err := auth.NewManager("0123456789abcdef0123456789abcdef0123456789abcdef", time.Hour, true)
	if err != nil {
		t.Fatalf("NewManager strict: %v", err)
	}
	httpReq := httptest.NewRequest(http.MethodPost, "http://10.0.0.5:2053/super/api/auth/login", nil)
	httpRec := httptest.NewRecorder()
	mgrStrict.SetSessionCookieForRequest(httpRec, httpReq, "tok4", "/super")
	c = httpRec.Result().Cookies()[0]
	if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected Secure=true when forced strict mode, got %+v", c)
	}
}
