package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"mixgate/internal/csvsec"
	"mixgate/internal/models"
)

func TestV082EmojiPreservationAcrossAPIFormatAndExport(t *testing.T) {
	_, store, handler, superPath, _ := setupPhase2Server(t)
	ctx := context.Background()

	nodeID, err := store.CreateNode(ctx, &models.Node{
		NodeUUID: "v082-emoji-node",
		Name:     "de-node",
		Host:     "198.51.100.82",
		Status:   "online",
		NodeRole: models.NodeRoleMix,
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")

	createInbRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/inbounds", cookies, csrf, map[string]any{
		"node_id":     nodeID,
		"tag":         "vless-de-emoji",
		"remark":      "🇩🇪 Germany Reality\x00\r\n",
		"protocol":    "vless",
		"listen_port": 443,
		"settings": map[string]any{
			"stream": map[string]any{
				"network":  "raw",
				"security": "reality",
				"reality": map[string]any{
					"dest":         "www.cloudflare.com:443",
					"server_names": []string{"www.cloudflare.com"},
					"public_key":   "pubkey-test-v082",
					"private_key":  "privkey-test-v082",
					"short_ids":    []string{"abcd1234"},
					"fingerprint":  "chrome",
				},
			},
		},
		"enabled": true,
	})
	if createInbRec.Code != http.StatusCreated {
		t.Fatalf("create inbound failed (%d): %s", createInbRec.Code, createInbRec.Body.String())
	}
	var inbResp struct {
		Inbound models.Inbound `json:"inbound"`
	}
	if err := json.Unmarshal(createInbRec.Body.Bytes(), &inbResp); err != nil {
		t.Fatalf("decode inbound: %v", err)
	}
	if inbResp.Inbound.Remark != "🇩🇪 Germany Reality" {
		t.Fatalf("inbound remark = %q, want %q", inbResp.Inbound.Remark, "🇩🇪 Germany Reality")
	}

	createClientRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/clients", cookies, csrf, map[string]any{
		"inbound_id":    inbResp.Inbound.ID,
		"email_or_name": "🇹🇷 Ali\x07",
		"enabled":       true,
	})
	if createClientRec.Code != http.StatusCreated {
		t.Fatalf("create client failed (%d): %s", createClientRec.Code, createClientRec.Body.String())
	}
	var clientResp struct {
		Client models.Client `json:"client"`
	}
	if err := json.Unmarshal(createClientRec.Body.Bytes(), &clientResp); err != nil {
		t.Fatalf("decode client: %v", err)
	}
	if clientResp.Client.EmailOrName != "🇹🇷 Ali" {
		t.Fatalf("client name = %q, want %q", clientResp.Client.EmailOrName, "🇹🇷 Ali")
	}

	formatted := FormatConfigRemark(RemarkSettings{Model: "-ie"}, &inbResp.Inbound, &clientResp.Client, nil)
	wantFormatted := "🇩🇪 Germany Reality - 🇹🇷 Ali"
	if formatted != wantFormatted {
		t.Fatalf("FormatConfigRemark = %q, want %q", formatted, wantFormatted)
	}

	host := &models.InboundHost{Remark: "🇳🇱 NL CDN"}
	hostFormatted := FormatConfigRemark(RemarkSettings{Model: "-io"}, &inbResp.Inbound, &clientResp.Client, host)
	if hostFormatted != "🇩🇪 Germany Reality - 🇳🇱 NL CDN" {
		t.Fatalf("FormatConfigRemark with host = %q, want %q", hostFormatted, "🇩🇪 Germany Reality - 🇳🇱 NL CDN")
	}

	exportRec := doAuthedJSON(handler, http.MethodGet, fmt.Sprintf("%s/api/clients/%d/export", superPath, clientResp.Client.ID), cookies, csrf, nil)
	if exportRec.Code != http.StatusOK {
		t.Fatalf("export client failed (%d): %s", exportRec.Code, exportRec.Body.String())
	}
	var exportResp struct {
		PrimaryURI string `json:"primary_uri"`
	}
	if err := json.Unmarshal(exportRec.Body.Bytes(), &exportResp); err != nil {
		t.Fatalf("decode export: %v", err)
	}
	hashIdx := strings.LastIndex(exportResp.PrimaryURI, "#")
	if hashIdx < 0 {
		t.Fatalf("expected #fragment in primary_uri, got %q", exportResp.PrimaryURI)
	}
	decodedFrag, err := url.PathUnescape(exportResp.PrimaryURI[hashIdx+1:])
	if err != nil {
		t.Fatalf("unescape fragment: %v", err)
	}
	if decodedFrag != wantFormatted {
		t.Fatalf("exported fragment = %q, want %q", decodedFrag, wantFormatted)
	}

	if got := csvsec.SanitizeCSVCell("🇩🇪 Germany Reality"); got != "🇩🇪 Germany Reality" {
		t.Fatalf("SanitizeCSVCell mutated emoji remark: %q", got)
	}
	if got := csvsec.SanitizeCSVCell("=CMD|' /C calc'!A0"); !strings.HasPrefix(got, "'") {
		t.Fatalf("SanitizeCSVCell failed to neutralize formula injection: %q", got)
	}
}

func TestV082DashboardTopTrafficClientsRBAC(t *testing.T) {
	_, store, handler, superPath, resellerPath := setupPhase2Server(t)
	ctx := context.Background()

	nodeID, err := store.CreateNode(ctx, &models.Node{
		NodeUUID: "v082-top-node",
		Name:     "de-top",
		Host:     "198.51.100.83",
		Status:   "online",
		NodeRole: models.NodeRoleMix,
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	inbID, err := store.CreateInbound(ctx, &models.Inbound{
		NodeID:       nodeID,
		Tag:          "vless-top",
		Remark:       "🇩🇪 Top",
		Protocol:     "vless",
		Engine:       "xray",
		ListenPort:   8443,
		SettingsJSON: `{"stream":{"network":"raw","security":"none"}}`,
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}

	superAdmin, err := store.GetAdminByUsername(ctx, "super")
	if err != nil {
		t.Fatalf("get super admin: %v", err)
	}
	resellerAdmin, err := store.GetAdminByUsername(ctx, "reseller")
	if err != nil {
		t.Fatalf("get reseller admin: %v", err)
	}

	seedClient := func(adminID int64, name string, upload, download, limit int64) {
		id, err := store.CreateClient(ctx, &models.Client{
			AdminID:           adminID,
			InboundID:         inbID,
			EmailOrName:       name,
			SubToken:          "tok-" + name,
			ConfigJSON:        `{"uuid":"11111111-1111-1111-1111-111111111111"}`,
			TrafficLimitBytes: limit,
			Enabled:           true,
		})
		if err != nil {
			t.Fatalf("create client %s: %v", name, err)
		}
		if _, err := store.DB().ExecContext(ctx,
			`UPDATE clients SET upload_bytes = ?, download_bytes = ?, traffic_used_bytes = ? WHERE id = ?`,
			upload, download, upload+download, id,
		); err != nil {
			t.Fatalf("seed traffic for %s: %v", name, err)
		}
	}

	seedClient(superAdmin.ID, "super-heavy", 500, 1500, 5000)
	seedClient(superAdmin.ID, "super-zero", 0, 0, 5000)
	seedClient(resellerAdmin.ID, "reseller-alpha", 300, 700, 2000)
	seedClient(resellerAdmin.ID, "reseller-beta", 100, 200, 0)

	superCookies, superCSRF := loginSession(t, handler, superPath, "super", "SuperPass123!")
	superRec := doAuthedJSON(handler, http.MethodGet, superPath+"/api/dashboard/info", superCookies, superCSRF, nil)
	if superRec.Code != http.StatusOK {
		t.Fatalf("super dashboard failed (%d): %s", superRec.Code, superRec.Body.String())
	}
	var superDash models.DashboardInfo
	if err := json.Unmarshal(superRec.Body.Bytes(), &superDash); err != nil {
		t.Fatalf("decode super dashboard: %v", err)
	}
	if len(superDash.TopClients) != 3 {
		t.Fatalf("expected 3 non-zero traffic clients for super, got %d: %+v", len(superDash.TopClients), superDash.TopClients)
	}
	if superDash.TopClients[0].EmailOrName != "super-heavy" || superDash.TopClients[0].TotalTrafficBytes != 2000 {
		t.Fatalf("unexpected top client #1 for super: %+v", superDash.TopClients[0])
	}

	resCookies, resCSRF := loginSession(t, handler, resellerPath, "reseller", "ResellerPass123!")
	resRec := doAuthedJSON(handler, http.MethodGet, resellerPath+"/api/dashboard/info", resCookies, resCSRF, nil)
	if resRec.Code != http.StatusOK {
		t.Fatalf("reseller dashboard failed (%d): %s", resRec.Code, resRec.Body.String())
	}
	var resDash models.DashboardInfo
	if err := json.Unmarshal(resRec.Body.Bytes(), &resDash); err != nil {
		t.Fatalf("decode reseller dashboard: %v", err)
	}
	if len(resDash.TopClients) != 2 {
		t.Fatalf("expected 2 scoped clients for reseller, got %d: %+v", len(resDash.TopClients), resDash.TopClients)
	}
	for _, tc := range resDash.TopClients {
		if tc.EmailOrName == "super-heavy" {
			t.Fatalf("RBAC leak: reseller saw super admin client %+v", tc)
		}
	}
	if resDash.TopClients[0].EmailOrName != "reseller-alpha" || resDash.TopClients[1].EmailOrName != "reseller-beta" {
		t.Fatalf("unexpected reseller top clients order: %+v", resDash.TopClients)
	}
}
