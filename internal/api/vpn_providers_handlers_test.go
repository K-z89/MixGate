package api

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"mixgate/internal/models"
	"mixgate/internal/netsec"
	"mixgate/internal/vpnproviders"
)

func vpnTestWGKey(fill byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{fill}, 32))
}

func vpnTestConf(endpoint string) string {
	return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.2.0.2/32, fd00::2/128\nMTU = 1420\n\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = %s\n",
		vpnTestWGKey(1), vpnTestWGKey(2), vpnTestWGKey(3), endpoint)
}

func setupVPNProviderTestNode(t *testing.T, env *testEnv) int64 {
	t.Helper()
	nodeID, err := env.store.CreateNode(context.Background(), &models.Node{
		Name:     "vpn-test-node",
		Host:     "203.0.113.20",
		NodeRole: models.NodeRoleMix,
		Status:   "online",
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	return nodeID
}

func TestVPNProviderAccountSecretNeverReturned(t *testing.T) {
	env := setupTestEnv(t)
	cookies, csrf := loginAs(t, env.handler, env.superPath, env.superUser, env.superPass)
	secret := "nord-token-super-secret-value"

	rec := doAuthedJSON(env.handler, http.MethodPost, env.superPath+"/api/vpn-providers/accounts", cookies, csrf, map[string]any{
		"provider": "nordvpn",
		"name":     "main",
		"secret":   secret,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create account status %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), secret) {
		t.Fatalf("create account response leaked secret: %s", rec.Body.String())
	}
	var created struct {
		Account models.VPNProviderAccount `json:"account"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created account: %v", err)
	}
	if created.Account.ID <= 0 || !created.Account.SecretSet || created.Account.Provider != "nordvpn" {
		t.Fatalf("unexpected account: %+v", created.Account)
	}

	rec = doAuthedJSON(env.handler, http.MethodGet, env.superPath+"/api/vpn-providers", cookies, csrf, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list providers status %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), secret) {
		t.Fatalf("list providers response leaked secret: %s", rec.Body.String())
	}
	var listed struct {
		Providers []vpnproviders.Provider     `json:"providers"`
		Accounts  []models.VPNProviderAccount `json:"accounts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(listed.Providers) != 12 || len(listed.Accounts) != 1 {
		t.Fatalf("expected 12 providers and 1 account, got %d/%d", len(listed.Providers), len(listed.Accounts))
	}
	kinds := map[string]string{}
	for _, p := range listed.Providers {
		kinds[p.ID] = p.Kind
	}
	if kinds["nordvpn"] != "live_api" || kinds["airvpn"] != "import" || kinds["generic"] != "import" {
		t.Fatalf("unexpected provider kinds: %v", kinds)
	}

	storedSecret, _, err := env.store.GetVPNProviderAccountSecret(context.Background(), created.Account.ID)
	if err != nil {
		t.Fatalf("get stored secret: %v", err)
	}
	if storedSecret != secret {
		t.Fatal("stored secret does not round-trip through encryption")
	}

	rec = doAuthedJSON(env.handler, http.MethodDelete, fmt.Sprintf("%s/api/vpn-providers/accounts/%d", env.superPath, created.Account.ID), cookies, csrf, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete account status %d: %s", rec.Code, rec.Body.String())
	}
	rec = doAuthedJSON(env.handler, http.MethodGet, env.superPath+"/api/vpn-providers", cookies, csrf, nil)
	if strings.Contains(rec.Body.String(), `"name":"main"`) {
		t.Fatalf("account still listed after delete: %s", rec.Body.String())
	}
}

func TestVPNProviderCatalogAndBatchCreateMocked(t *testing.T) {
	env := setupTestEnv(t)
	nodeID := setupVPNProviderTestNode(t, env)
	cookies, csrf := loginAs(t, env.handler, env.superPath, env.superUser, env.superPass)

	publicKey := vpnTestWGKey(2)
	privateKey := vpnTestWGKey(1)
	providerServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/users/services/credentials":
			_, _ = fmt.Fprintf(w, `{"nordlynx_private_key":%q}`, privateKey)
		case "/v1/servers":
			_, _ = fmt.Fprintf(w, `[
				{"id":101,"hostname":"de1234.nordvpn.com","load":42,
				 "locations":[{"country":{"code":"DE","name":"Germany","city":{"name":"Frankfurt"}}}],
				 "technologies":[{"identifier":"wireguard_udp","metadata":[{"name":"public_key","value":%q}]}]},
				{"id":102,"hostname":"de5678.nordvpn.com","load":55,
				 "locations":[{"country":{"code":"DE","name":"Germany","city":{"name":"Frankfurt"}}}],
				 "technologies":[{"identifier":"wireguard_udp","metadata":[{"name":"public_key","value":%q}]}]}
			]`, publicKey, publicKey)
		default:
			http.NotFound(w, r)
		}
	}))
	defer providerServer.Close()
	setVPNProvidersClientOverride(vpnproviders.NewClient(vpnproviders.ClientOptions{
		NetsecOptions: netsec.Options{AllowLoopbackForTest: true},
		NordBaseURL:   providerServer.URL,
	}))
	defer func() { setVPNProvidersClientOverride(nil) }()

	rec := doAuthedJSON(env.handler, http.MethodPost, env.superPath+"/api/vpn-providers/nordvpn/catalog", cookies, csrf, map[string]any{
		"secret":       "test-token",
		"save_account": true,
		"account_name": "nord-main",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("catalog status %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "test-token") || strings.Contains(rec.Body.String(), privateKey) {
		t.Fatalf("catalog response leaked secret material: %s", rec.Body.String())
	}
	var catalog struct {
		Servers []vpnproviders.CatalogServer `json:"servers"`
		Account *models.VPNProviderAccount   `json:"account"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &catalog); err != nil {
		t.Fatalf("decode catalog: %v", err)
	}
	if len(catalog.Servers) != 2 || catalog.Servers[0].Tag != "nord-de-frankfurt" {
		t.Fatalf("unexpected catalog: %+v", catalog.Servers)
	}
	if catalog.Account == nil || catalog.Account.Name != "nord-main" || !catalog.Account.SecretSet {
		t.Fatalf("expected saved account in catalog response: %+v", catalog.Account)
	}

	rec = doAuthedJSON(env.handler, http.MethodPost, env.superPath+"/api/vpn-providers/nordvpn/outbounds", cookies, csrf, map[string]any{
		"node_id":    nodeID,
		"account_id": catalog.Account.ID,
		"server_ids": []string{"101", "102", "missing"},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("batch create status %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), privateKey) {
		t.Fatalf("batch create response leaked private key: %s", rec.Body.String())
	}
	var batch struct {
		Created []models.Outbound `json:"created"`
		Errors  []struct {
			ServerID string `json:"server_id"`
			Error    string `json:"error"`
		} `json:"errors"`
		Count int `json:"count"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &batch); err != nil {
		t.Fatalf("decode batch: %v", err)
	}
	if batch.Count != 2 || len(batch.Created) != 2 || len(batch.Errors) != 1 || batch.Errors[0].ServerID != "missing" {
		t.Fatalf("unexpected batch result: %+v", batch)
	}
	tags := map[string]bool{}
	for _, outbound := range batch.Created {
		tags[outbound.Tag] = true
		if outbound.Protocol != "wireguard" {
			t.Fatalf("unexpected protocol %q", outbound.Protocol)
		}
		var settings map[string]any
		if err := json.Unmarshal([]byte(outbound.SettingsJSON), &settings); err != nil {
			t.Fatalf("decode redacted settings: %v", err)
		}
		if settings["secretKey"] != "" || settings["provider"] != "nordvpn" || settings["countryCode"] != "DE" || settings["source"] != "live_api" {
			t.Fatalf("unexpected redacted settings: %s", outbound.SettingsJSON)
		}
		stored, err := env.store.GetOutboundByID(context.Background(), outbound.ID)
		if err != nil {
			t.Fatalf("load stored outbound: %v", err)
		}
		if !strings.Contains(stored.SettingsJSON, privateKey) {
			t.Fatal("stored outbound settings missing private key")
		}
		if !strings.Contains(stored.SettingsJSON, `"localAddresses":["10.5.0.2/32"]`) {
			t.Fatalf("stored settings missing nord local address: %s", stored.SettingsJSON)
		}
	}
	if !tags["nord-de-frankfurt"] || !tags["nord-de-frankfurt-2"] {
		t.Fatalf("expected deduped tags, got %v", tags)
	}
}

func TestOutboundImportPreviewAndCreateZip(t *testing.T) {
	env := setupTestEnv(t)
	nodeID := setupVPNProviderTestNode(t, env)
	cookies, csrf := loginAs(t, env.handler, env.superPath, env.superUser, env.superPass)

	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	entry, _ := zw.Create("Netherlands.conf")
	_, _ = entry.Write([]byte(vpnTestConf("nl.example.com:51820")))
	evil, _ := zw.Create("../evil.conf")
	_, _ = evil.Write([]byte(vpnTestConf("evil.example.com:51820")))
	awgEntry, _ := zw.Create("Germany.conf")
	_, _ = awgEntry.Write([]byte(strings.Replace(vpnTestConf("de.example.com:51820"), "MTU = 1420", "MTU = 1280\nJc = 4\nH1 = 99", 1)))
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}

	buildMultipart := func(fields map[string]string, filename string, data []byte) (*bytes.Buffer, string) {
		var body bytes.Buffer
		writer := multipart.NewWriter(&body)
		for key, value := range fields {
			_ = writer.WriteField(key, value)
		}
		part, err := writer.CreateFormFile("file", filename)
		if err != nil {
			t.Fatalf("create form file: %v", err)
		}
		_, _ = part.Write(data)
		_ = writer.Close()
		return &body, writer.FormDataContentType()
	}
	doMultipart := func(path string, fields map[string]string, filename string, data []byte) *httptest.ResponseRecorder {
		body, contentType := buildMultipart(fields, filename, data)
		req := httptest.NewRequest(http.MethodPost, path, body)
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("X-CSRF-Token", csrf)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		env.handler.ServeHTTP(rec, req)
		return rec
	}

	rec := doMultipart(env.superPath+"/api/outbounds/import/preview", map[string]string{"provider": "trustzone"}, "trustzone.zip", zipBuf.Bytes())
	if rec.Code != http.StatusOK {
		t.Fatalf("preview status %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), vpnTestWGKey(1)) || strings.Contains(rec.Body.String(), vpnTestWGKey(3)) {
		t.Fatalf("preview leaked key material: %s", rec.Body.String())
	}
	var preview struct {
		Items []vpnproviders.ImportItem `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &preview); err != nil {
		t.Fatalf("decode preview: %v", err)
	}
	if len(preview.Items) != 3 {
		t.Fatalf("expected 3 preview items, got %d: %+v", len(preview.Items), preview.Items)
	}
	if !preview.Items[0].Valid || preview.Items[0].Tag != "trustzone-nl" || !preview.Items[0].HasPresharedKey {
		t.Fatalf("unexpected first preview item: %+v", preview.Items[0])
	}
	if preview.Items[1].Valid || !strings.Contains(preview.Items[1].Error, "unsafe") {
		t.Fatalf("expected zip-slip item invalid: %+v", preview.Items[1])
	}
	if preview.Items[2].Valid || !strings.Contains(preview.Items[2].Error, "standard WireGuard") {
		t.Fatalf("expected AWG item invalid: %+v", preview.Items[2])
	}

	rec = doMultipart(env.superPath+"/api/outbounds/import", map[string]string{
		"provider":         "trustzone",
		"node_id":          fmt.Sprintf("%d", nodeID),
		"selected_indexes": "[0,2]",
	}, "trustzone.zip", zipBuf.Bytes())
	if rec.Code != http.StatusCreated {
		t.Fatalf("import status %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), vpnTestWGKey(1)) || strings.Contains(rec.Body.String(), vpnTestWGKey(3)) {
		t.Fatalf("import response leaked key material: %s", rec.Body.String())
	}
	var imported struct {
		Created []models.Outbound `json:"created"`
		Errors  []struct {
			Index int    `json:"index"`
			Error string `json:"error"`
		} `json:"errors"`
		Count int `json:"count"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &imported); err != nil {
		t.Fatalf("decode import: %v", err)
	}
	if imported.Count != 1 || len(imported.Created) != 1 || len(imported.Errors) != 1 || imported.Errors[0].Index != 2 {
		t.Fatalf("unexpected import result: %+v", imported)
	}
	created := imported.Created[0]
	if created.Tag != "trustzone-nl" || created.Protocol != "wireguard" {
		t.Fatalf("unexpected created outbound: %+v", created)
	}
	stored, err := env.store.GetOutboundByID(context.Background(), created.ID)
	if err != nil {
		t.Fatalf("load stored outbound: %v", err)
	}
	if !strings.Contains(stored.SettingsJSON, `"presharedKey":"`+vpnTestWGKey(3)+`"`) {
		t.Fatalf("stored settings missing preshared key: %s", stored.SettingsJSON)
	}
	if !strings.Contains(stored.SettingsJSON, `"provider":"trustzone"`) || !strings.Contains(stored.SettingsJSON, `"source":"import"`) {
		t.Fatalf("stored settings missing import metadata: %s", stored.SettingsJSON)
	}
	if strings.Contains(stored.SettingsJSON, "fd00::2") {
		t.Fatalf("stored settings should be IPv4-safe: %s", stored.SettingsJSON)
	}
}

func TestOutboundImportJSONPreview(t *testing.T) {
	env := setupTestEnv(t)
	cookies, csrf := loginAs(t, env.handler, env.superPath, env.superUser, env.superPass)
	rec := doAuthedJSON(env.handler, http.MethodPost, env.superPath+"/api/outbounds/import/preview", cookies, csrf, map[string]any{
		"provider": "cryptostorm",
		"filename": "cryptostorm.conf",
		"content":  vpnTestConf("frankfurt.cstorm.is:51820"),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("preview status %d: %s", rec.Code, rec.Body.String())
	}
	var preview struct {
		Items []vpnproviders.ImportItem `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &preview); err != nil {
		t.Fatalf("decode preview: %v", err)
	}
	if len(preview.Items) != 1 || preview.Items[0].Tag != "cryptostorm-de-frankfurt" || preview.Items[0].CountryCode != "DE" {
		t.Fatalf("unexpected preview: %+v", preview.Items)
	}
}
