package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"mixgate/internal/crypto"
	"mixgate/internal/database"
	"mixgate/internal/models"
)

func TestV096FederatedMixGateInboundCRUDAndRBAC(t *testing.T) {
	_, remoteStore, remoteHandler, remoteSuperPath, _ := setupPhase2Server(t)
	remoteCookies, remoteCSRF := loginSession(t, remoteHandler, remoteSuperPath, "super", "SuperPass123!")

	ctx := context.Background()
	_, err := remoteStore.CreateNode(ctx, &models.Node{
		NodeUUID: "fed-node-1",
		Name:     "de-fed-node",
		Host:     "198.51.100.20",
		NodeRole: models.NodeRoleMix,
		Status:   "online",
	})
	if err != nil {
		t.Fatalf("create remote node: %v", err)
	}

	keyRec := doAuthedJSON(remoteHandler, http.MethodPost, remoteSuperPath+"/api/federation-keys", remoteCookies, remoteCSRF, map[string]any{
		"name":             "master-full-key",
		"permission_level": models.PermFullControl,
	})
	if keyRec.Code != http.StatusCreated {
		t.Fatalf("create fed key: %d %s", keyRec.Code, keyRec.Body.String())
	}
	var keyResp struct {
		RawToken string `json:"raw_token"`
	}
	_ = json.Unmarshal(keyRec.Body.Bytes(), &keyResp)

	remoteTLS := httptest.NewTLSServer(remoteHandler)
	defer remoteTLS.Close()
	certSum := sha256.Sum256(remoteTLS.Certificate().Raw)
	certPin := hex.EncodeToString(certSum[:])

	masterSrv, masterStore, masterHandler, masterSuperPath, _ := setupPhase2Server(t)
	masterSrv.SetAllowLoopbackForTest(true)
	masterCookies, masterCSRF := loginSession(t, masterHandler, masterSuperPath, "super", "SuperPass123!")

	panelRec := doAuthedJSON(masterHandler, http.MethodPost, masterSuperPath+"/api/node-panels", masterCookies, masterCSRF, map[string]any{
		"name":             "Remote MixGate DE",
		"panel_type":       models.PanelTypeMixGate,
		"base_url":         remoteTLS.URL,
		"base_path":        remoteSuperPath,
		"token":            keyResp.RawToken,
		"tls_mode":         models.TLSModePin,
		"pinned_sha256":    certPin,
		"permission_level": models.PermFullControl,
	})
	if panelRec.Code != http.StatusCreated {
		t.Fatalf("create node panel: %d %s", panelRec.Code, panelRec.Body.String())
	}
	var panelResp struct {
		Panel models.NodePanel `json:"panel"`
	}
	_ = json.Unmarshal(panelRec.Body.Bytes(), &panelResp)
	panelID := panelResp.Panel.ID

	nodesRec := doAuthedJSON(masterHandler, http.MethodGet, fmt.Sprintf("%s/api/node-panels/%d/nodes", masterSuperPath, panelID), masterCookies, masterCSRF, nil)
	if nodesRec.Code != http.StatusOK || !strings.Contains(nodesRec.Body.String(), "de-fed-node") {
		t.Fatalf("list remote nodes failed: %d %s", nodesRec.Code, nodesRec.Body.String())
	}

	createRec := doAuthedJSON(masterHandler, http.MethodPost, fmt.Sprintf("%s/api/node-panels/%d/inbounds", masterSuperPath, panelID), masterCookies, masterCSRF, map[string]any{
		"tag":         "fed-vless-443",
		"remark":      "DE Federated",
		"protocol":    "vless",
		"listen_port": 8443,
		"enabled":     true,
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create federated inbound: %d %s", createRec.Code, createRec.Body.String())
	}
	var createdResp struct {
		Inbound struct {
			ID  int64  `json:"id"`
			Tag string `json:"tag"`
		} `json:"inbound"`
	}
	_ = json.Unmarshal(createRec.Body.Bytes(), &createdResp)
	if createdResp.Inbound.ID <= 0 {
		t.Fatalf("expected positive remote inbound ID, got %d", createdResp.Inbound.ID)
	}

	updateRec := doAuthedJSON(masterHandler, http.MethodPatch, fmt.Sprintf("%s/api/node-panels/%d/inbounds/%d", masterSuperPath, panelID, createdResp.Inbound.ID), masterCookies, masterCSRF, map[string]any{
		"tag":         "fed-vless-updated",
		"listen_port": 8444,
	})
	if updateRec.Code != http.StatusOK || !strings.Contains(updateRec.Body.String(), "fed-vless-updated") {
		t.Fatalf("update federated inbound: %d %s", updateRec.Code, updateRec.Body.String())
	}

	toggleRec := doAuthedJSON(masterHandler, http.MethodPost, fmt.Sprintf("%s/api/node-panels/%d/inbounds/%d/toggle", masterSuperPath, panelID, createdResp.Inbound.ID), masterCookies, masterCSRF, nil)
	if toggleRec.Code != http.StatusOK || !strings.Contains(toggleRec.Body.String(), `"enabled":false`) {
		t.Fatalf("toggle federated inbound: %d %s", toggleRec.Code, toggleRec.Body.String())
	}

	passHash, _ := crypto.HashPassword("ResellerPass123!")
	_, err = masterStore.CreateAdmin(ctx, &models.Admin{
		Username:     "reseller_blocked",
		PasswordHash: passHash,
		Role:         models.RoleReseller,
		CustomPath:   "/res-blocked",
		Enabled:      true,
		Permissions: models.AdminPermissions{
			CanManageInbounds: true,
			AllowedNodes:      []int64{9999},
		},
	})
	if err != nil {
		t.Fatalf("create blocked reseller: %v", err)
	}
	blockedCookies, blockedCSRF := loginSession(t, masterHandler, "/res-blocked", "reseller_blocked", "ResellerPass123!")
	forbidRec := doAuthedJSON(masterHandler, http.MethodPost, fmt.Sprintf("/res-blocked/api/node-panels/%d/inbounds/%d/toggle", panelID, createdResp.Inbound.ID), blockedCookies, blockedCSRF, nil)
	if forbidRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for out-of-scope reseller, got %d %s", forbidRec.Code, forbidRec.Body.String())
	}

	_, err = masterStore.CreateAdmin(ctx, &models.Admin{
		Username:     "reseller_allowed",
		PasswordHash: passHash,
		Role:         models.RoleReseller,
		CustomPath:   "/res-allowed",
		Enabled:      true,
		Permissions: models.AdminPermissions{
			CanManageInbounds: true,
			AllowedNodes:      []int64{panelID},
		},
	})
	if err != nil {
		t.Fatalf("create allowed reseller: %v", err)
	}
	allowedCookies, allowedCSRF := loginSession(t, masterHandler, "/res-allowed", "reseller_allowed", "ResellerPass123!")
	allowRec := doAuthedJSON(masterHandler, http.MethodPost, fmt.Sprintf("/res-allowed/api/node-panels/%d/inbounds/%d/toggle", panelID, createdResp.Inbound.ID), allowedCookies, allowedCSRF, nil)
	if allowRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for reseller node-panel toggle even when AllowedNodes matches panel id, got %d %s", allowRec.Code, allowRec.Body.String())
	}

	delRec := doAuthedJSON(masterHandler, http.MethodDelete, fmt.Sprintf("%s/api/node-panels/%d/inbounds/%d", masterSuperPath, panelID, createdResp.Inbound.ID), masterCookies, masterCSRF, nil)
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete federated inbound: %d %s", delRec.Code, delRec.Body.String())
	}
}

func TestV096BulkCreateClientsAndResellerQuota(t *testing.T) {
	_, store, handler, superPath, _ := setupPhase2Server(t)
	superCookies, superCSRF := loginSession(t, handler, superPath, "super", "SuperPass123!")
	ctx := context.Background()

	nodeID, err := store.CreateNode(ctx, &models.Node{
		NodeUUID: "bulk-node-1",
		Name:     "de-bulk",
		Host:     "198.51.100.30",
		NodeRole: models.NodeRoleMix,
		Status:   "online",
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	inbRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/inbounds", superCookies, superCSRF, map[string]any{
		"node_id":     nodeID,
		"tag":         "vless-bulk",
		"protocol":    "vless",
		"listen_port": 443,
		"enabled":     true,
	})
	if inbRec.Code != http.StatusCreated {
		t.Fatalf("create inbound: %d %s", inbRec.Code, inbRec.Body.String())
	}
	var inbResp struct {
		Inbound models.Inbound `json:"inbound"`
	}
	_ = json.Unmarshal(inbRec.Body.Bytes(), &inbResp)

	bulkRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/clients/bulk-create", superCookies, superCSRF, map[string]any{
		"prefix":           "=vip-",
		"count":            3,
		"start_number":     1,
		"zero_pad":         2,
		"inbound_ids":      []int64{inbResp.Inbound.ID},
		"traffic_limit_gb": 10,
		"expiry_mode":      "days",
		"expiry_days":      30,
		"max_devices":      2,
	})
	if bulkRec.Code != http.StatusCreated {
		t.Fatalf("bulk create failed: %d %s", bulkRec.Code, bulkRec.Body.String())
	}
	var bulkResp struct {
		Count   int                     `json:"count"`
		Clients []bulkCreatedClientItem `json:"clients"`
		TXT     string                  `json:"txt"`
		CSV     string                  `json:"csv"`
	}
	_ = json.Unmarshal(bulkRec.Body.Bytes(), &bulkResp)
	if bulkResp.Count != 3 || len(bulkResp.Clients) != 3 {
		t.Fatalf("expected 3 created clients, got %d", bulkResp.Count)
	}
	if bulkResp.Clients[0].EmailOrName != "=vip-01" || bulkResp.Clients[2].EmailOrName != "=vip-03" {
		t.Fatalf("unexpected names: %+v", bulkResp.Clients)
	}
	if !strings.Contains(bulkResp.CSV, "'=vip-01") {
		t.Fatalf("expected CSV formula sanitization via csvsec, got:\n%s", bulkResp.CSV)
	}

	passHash, _ := crypto.HashPassword("QuotaPass123!")
	resellerID, err := store.CreateAdmin(ctx, &models.Admin{
		Username:          "reseller_quota",
		PasswordHash:      passHash,
		Role:              models.RoleReseller,
		CustomPath:        "/res-quota",
		Enabled:           true,
		MaxClients:        3,
		TrafficLimitBytes: 25 << 30,
		Permissions: models.AdminPermissions{
			CanCreateClient: true,
			AllowedInbounds: []int64{inbResp.Inbound.ID},
		},
	})
	if err != nil {
		t.Fatalf("create quota reseller: %v", err)
	}
	resCookies, resCSRF := loginSession(t, handler, "/res-quota", "reseller_quota", "QuotaPass123!")

	overCountRec := doAuthedJSON(handler, http.MethodPost, "/res-quota/api/clients/bulk-create", resCookies, resCSRF, map[string]any{
		"prefix":           "q-",
		"count":            4,
		"inbound_ids":      []int64{inbResp.Inbound.ID},
		"traffic_limit_gb": 1,
	})
	if overCountRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for exceeding max_clients, got %d %s", overCountRec.Code, overCountRec.Body.String())
	}
	resClients, _ := store.ListClients(ctx, database.ClientFilter{AdminID: resellerID})
	if len(resClients) != 0 {
		t.Fatalf("expected 0 clients created on atomic quota failure, got %d", len(resClients))
	}

	overTrafficRec := doAuthedJSON(handler, http.MethodPost, "/res-quota/api/clients/bulk-create", resCookies, resCSRF, map[string]any{
		"prefix":           "qt-",
		"count":            3,
		"inbound_ids":      []int64{inbResp.Inbound.ID},
		"traffic_limit_gb": 10,
	})
	if overTrafficRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for exceeding reseller traffic quota, got %d %s", overTrafficRec.Code, overTrafficRec.Body.String())
	}

	okRec := doAuthedJSON(handler, http.MethodPost, "/res-quota/api/clients/bulk-create", resCookies, resCSRF, map[string]any{
		"prefix":           "ok-",
		"count":            2,
		"inbound_ids":      []int64{inbResp.Inbound.ID},
		"traffic_limit_gb": 10,
	})
	if okRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 within reseller quota, got %d %s", okRec.Code, okRec.Body.String())
	}
}

func TestV096BulkAdjustTrafficAndExpiryAddSubtractClamp(t *testing.T) {
	_, store, handler, superPath, _ := setupPhase2Server(t)
	superCookies, superCSRF := loginSession(t, handler, superPath, "super", "SuperPass123!")
	ctx := context.Background()

	nodeID, err := store.CreateNode(ctx, &models.Node{
		NodeUUID: "adj-node-1",
		Name:     "de-adj",
		Host:     "198.51.100.31",
		NodeRole: models.NodeRoleMix,
		Status:   "online",
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	inbRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/inbounds", superCookies, superCSRF, map[string]any{
		"node_id":     nodeID,
		"tag":         "vless-adj",
		"protocol":    "vless",
		"listen_port": 443,
		"enabled":     true,
	})
	var inbResp struct {
		Inbound models.Inbound `json:"inbound"`
	}
	_ = json.Unmarshal(inbRec.Body.Bytes(), &inbResp)

	baseExp := time.Now().UTC().Add(10 * 24 * time.Hour).Truncate(time.Second)
	mkClient := func(payload map[string]any) int64 {
		rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/clients", superCookies, superCSRF, payload)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create client: %d %s", rec.Code, rec.Body.String())
		}
		var out struct {
			Client models.Client `json:"client"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out.Client.ID
	}

	limitedID := mkClient(map[string]any{
		"inbound_id":          inbResp.Inbound.ID,
		"email_or_name":       "limited-user",
		"traffic_limit_bytes": int64(10 << 30),
		"expiry_time":         baseExp.Format(time.RFC3339),
	})
	unlimitedID := mkClient(map[string]any{
		"inbound_id":          inbResp.Inbound.ID,
		"email_or_name":       "unlimited-user",
		"traffic_limit_bytes": 0,
	})
	onHoldID := mkClient(map[string]any{
		"inbound_id":           inbResp.Inbound.ID,
		"email_or_name":        "onhold-user",
		"traffic_limit_bytes":  int64(2 << 30),
		"on_hold":              true,
		"on_hold_duration_sec": int64(5 * 86400),
	})

	addRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/clients/bulk", superCookies, superCSRF, map[string]any{
		"action":     "adjust_traffic",
		"client_ids": []int64{limitedID},
		"traffic_gb": 5,
	})
	if addRec.Code != http.StatusOK {
		t.Fatalf("bulk add traffic failed: %d %s", addRec.Code, addRec.Body.String())
	}
	cl, _ := store.GetClientByID(ctx, limitedID)
	if cl.TrafficLimitBytes != int64(15<<30) {
		t.Fatalf("expected 15GB after +5GB, got %d", cl.TrafficLimitBytes)
	}

	subMBRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/clients/bulk", superCookies, superCSRF, map[string]any{
		"action":     "adjust_traffic",
		"client_ids": []int64{limitedID, unlimitedID},
		"traffic_mb": -512,
	})
	if subMBRec.Code != http.StatusOK {
		t.Fatalf("bulk sub MB failed: %d %s", subMBRec.Code, subMBRec.Body.String())
	}
	cl, _ = store.GetClientByID(ctx, limitedID)
	wantBytes := int64(15<<30) - int64(512<<20)
	if cl.TrafficLimitBytes != wantBytes {
		t.Fatalf("expected %d after -512MB, got %d", wantBytes, cl.TrafficLimitBytes)
	}
	unlim, _ := store.GetClientByID(ctx, unlimitedID)
	if unlim.TrafficLimitBytes != 0 {
		t.Fatalf("unlimited client must remain 0 on subtract, got %d", unlim.TrafficLimitBytes)
	}

	clampRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/clients/bulk", superCookies, superCSRF, map[string]any{
		"action":     "adjust_traffic",
		"client_ids": []int64{limitedID},
		"traffic_gb": -999,
	})
	if clampRec.Code != http.StatusOK {
		t.Fatalf("bulk clamp traffic failed: %d %s", clampRec.Code, clampRec.Body.String())
	}
	cl, _ = store.GetClientByID(ctx, limitedID)
	if cl.TrafficLimitBytes != 0 {
		t.Fatalf("expected subtraction to clamp safely at 0, got %d", cl.TrafficLimitBytes)
	}

	subHoursRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/clients/bulk", superCookies, superCSRF, map[string]any{
		"action":     "adjust_expiry",
		"client_ids": []int64{limitedID, unlimitedID, onHoldID},
		"hours":      -24,
	})
	if subHoursRec.Code != http.StatusOK {
		t.Fatalf("bulk sub hours failed: %d %s", subHoursRec.Code, subHoursRec.Body.String())
	}
	cl, _ = store.GetClientByID(ctx, limitedID)
	if cl.ExpiryTime == nil || !cl.ExpiryTime.Equal(baseExp.Add(-24*time.Hour)) {
		t.Fatalf("expected expiry shifted by -24h, got %v", cl.ExpiryTime)
	}
	oh, _ := store.GetClientByID(ctx, onHoldID)
	if oh.OnHoldDurationSec != 4*86400 {
		t.Fatalf("expected on_hold duration 4d, got %d", oh.OnHoldDurationSec)
	}

	clampOnHoldRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/clients/bulk", superCookies, superCSRF, map[string]any{
		"action":     "adjust_expiry",
		"client_ids": []int64{onHoldID},
		"days":       -100,
	})
	if clampOnHoldRec.Code != http.StatusOK {
		t.Fatalf("bulk clamp on_hold failed: %d %s", clampOnHoldRec.Code, clampOnHoldRec.Body.String())
	}
	oh, _ = store.GetClientByID(ctx, onHoldID)
	if oh.OnHoldDurationSec != 0 {
		t.Fatalf("expected on_hold subtraction to clamp at 0, got %d", oh.OnHoldDurationSec)
	}
}
