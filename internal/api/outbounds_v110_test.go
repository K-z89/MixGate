package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"mixgate/internal/agenthub"
	"mixgate/internal/models"
)

func TestValidateNewOutboundProtocols(t *testing.T) {
	valid := []struct {
		protocol string
		settings string
		contains string
	}{
		{"freedom", `{"domainStrategy":"ipifnonmatch"}`, `"domainStrategy":"IPIfNonMatch"`},
		{"freedom", ``, `{}`},
		{"blackhole", `{}`, `{}`},
		{"socks", `{"address":"proxy.example.com","port":1080,"username":"u","password":"p"}`, `"address":"proxy.example.com"`},
		{"http", `{"address":"proxy.example.com","port":8080}`, `"port":8080`},
		{"trojan", `{"address":"trojan.example.com","port":443,"password":"secret","alpn":"h2,http/1.1"}`, `"security":"tls"`},
		{"shadowsocks", `{"address":"ss.example.com","port":8388,"method":"AES-256-GCM","password":"secret"}`, `"method":"aes-256-gcm"`},
		{"tor", `{}`, `"provider":"tor"`},
		{"tor", `{"socksPort":19999}`, `"socksPort":19999`},
		{"tor", `{"exitCountry":"nl"}`, `"exitCountry":"NL"`},
		{"tor", `{"exitCountry":"DE","socksPort":19999}`, `"exitCountry":"DE"`},
		{"tor", `{"exitCountry":""}`, `"provider":"tor"`},
	}
	for _, tc := range valid {
		normalized, err := validateAndNormalizeOutboundSettings(tc.protocol, json.RawMessage(tc.settings))
		if err != nil {
			t.Fatalf("%s %s: %v", tc.protocol, tc.settings, err)
		}
		if !strings.Contains(normalized, tc.contains) {
			t.Fatalf("%s normalized %s missing %s", tc.protocol, normalized, tc.contains)
		}
	}
	invalid := []struct {
		protocol string
		settings string
	}{
		{"freedom", `{"domainStrategy":"bogus"}`},
		{"socks", `{"address":"","port":1080}`},
		{"socks", `{"address":"proxy.example.com","port":0}`},
		{"http", `{"address":"https://proxy.example.com","port":8080}`},
		{"trojan", `{"address":"trojan.example.com","port":443}`},
		{"trojan", `{"address":"trojan.example.com","port":443,"password":"x","transport":"bogus"}`},
		{"shadowsocks", `{"address":"ss.example.com","port":8388,"method":"rc4","password":"x"}`},
		{"shadowsocks", `{"address":"ss.example.com","port":8388,"method":"aes-256-gcm"}`},
		{"tor", `{"socksPort":80}`},
		{"tor", `{"provider":"other"}`},
		{"tor", `{"exitCountry":"XX"}`},
		{"tor", `{"exitCountry":"UK"}`},
		{"tor", `{"exitCountry":"NLD"}`},
		{"tor", `{"exitCountry":"{nl}"}`},
		{"tor", `{"exitCountry":"nl,de"}`},
		{"tor", `{"exitCountry":"nl\nStrictNodes 0"}`},
		{"tor", `{"exitCountry":123}`},
	}
	for _, tc := range invalid {
		if _, err := validateAndNormalizeOutboundSettings(tc.protocol, json.RawMessage(tc.settings)); err == nil {
			t.Fatalf("%s %s must be invalid", tc.protocol, tc.settings)
		}
	}
}

func TestValidateWireGuardPreservesProviderMetadata(t *testing.T) {
	normalized, err := validateAndNormalizeOutboundSettings("wireguard", json.RawMessage(`{
		"secretKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","publicKey":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","presharedKey":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
		"endpoint":"nl.example.com:51820","localAddresses":["10.0.0.2/32"],
		"provider":"nordvpn","countryCode":"nl","countryName":"Netherlands","city":"Amsterdam","source":"api"
	}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"provider":"nordvpn"`, `"countryCode":"NL"`, `"countryName":"Netherlands"`, `"city":"Amsterdam"`, `"source":"api"`, `"mtu":1280`} {
		if !strings.Contains(normalized, want) {
			t.Fatalf("normalized %s missing %s", normalized, want)
		}
	}
	warp, err := validateAndNormalizeOutboundSettings("warp", json.RawMessage(`{"secretKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","provider":"warp","countryCode":"de","source":"register"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"provider":"warp"`, `"countryCode":"DE"`, `"source":"register"`} {
		if !strings.Contains(warp, want) {
			t.Fatalf("warp normalized %s missing %s", warp, want)
		}
	}
}

func TestExtractOutboundEndpointNewProtocols(t *testing.T) {
	cases := []struct {
		id       int64
		protocol string
		settings string
		want     string
	}{
		{1, "freedom", `{}`, ""},
		{1, "blackhole", `{}`, ""},
		{1, "socks", `{"address":"proxy.example.com","port":1080}`, "proxy.example.com:1080"},
		{1, "http", `{"address":"proxy.example.com","port":8080}`, "proxy.example.com:8080"},
		{1, "trojan", `{"address":"trojan.example.com","port":443}`, "trojan.example.com:443"},
		{1, "shadowsocks", `{"address":"ss.example.com","port":8388}`, "ss.example.com:8388"},
		{12, "tor", `{"provider":"tor"}`, fmt.Sprintf("127.0.0.1:%d", agenthub.TorSocksPort(12, 0))},
		{12, "tor", `{"socksPort":19999}`, "127.0.0.1:19999"},
	}
	for _, tc := range cases {
		got, err := extractOutboundEndpoint(tc.id, tc.protocol, tc.settings)
		if err != nil {
			t.Fatalf("%s: %v", tc.protocol, err)
		}
		if got != tc.want {
			t.Fatalf("%s endpoint = %q, want %q", tc.protocol, got, tc.want)
		}
	}
}

func TestOutboundRedactionOnListAndUpdateMergePreservesSecret(t *testing.T) {
	_, store, handler, superPath, _ := setupPhase2Server(t)
	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")
	nodeID, err := store.CreateNode(context.Background(), &models.Node{
		NodeUUID:        "node-v110",
		Name:            "v110-node",
		Host:            "198.51.100.20",
		AgentVersion:    "1.1.0",
		CertFingerprint: "fp-v110",
		Status:          "online",
	})
	if err != nil {
		t.Fatal(err)
	}
	createRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/outbounds", cookies, csrf, map[string]any{
		"node_id":  nodeID,
		"tag":      "trojan-out",
		"protocol": "trojan",
		"enabled":  true,
		"settings": map[string]any{
			"address":  "trojan.example.com",
			"port":     443,
			"password": "super-secret-password",
		},
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create trojan outbound: %d %s", createRec.Code, createRec.Body.String())
	}
	if strings.Contains(createRec.Body.String(), "super-secret-password") {
		t.Fatalf("create response leaked secret: %s", createRec.Body.String())
	}
	var created struct {
		Outbound models.Outbound `json:"outbound"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	listRec := doAuthedJSON(handler, http.MethodGet, fmt.Sprintf("%s/api/outbounds?node_id=%d", superPath, nodeID), cookies, csrf, nil)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list outbounds: %d %s", listRec.Code, listRec.Body.String())
	}
	if strings.Contains(listRec.Body.String(), "super-secret-password") {
		t.Fatalf("list response leaked secret: %s", listRec.Body.String())
	}
	updateRec := doAuthedJSON(handler, http.MethodPut, fmt.Sprintf("%s/api/outbounds/%d", superPath, created.Outbound.ID), cookies, csrf, map[string]any{
		"tag":      "trojan-out-renamed",
		"protocol": "trojan",
		"enabled":  true,
		"settings": map[string]any{
			"address":  "trojan2.example.com",
			"port":     8443,
			"password": "",
		},
	})
	if updateRec.Code != http.StatusOK {
		t.Fatalf("update outbound with blank secret: %d %s", updateRec.Code, updateRec.Body.String())
	}
	if strings.Contains(updateRec.Body.String(), "super-secret-password") {
		t.Fatalf("update response leaked secret: %s", updateRec.Body.String())
	}
	stored, err := store.GetOutboundByID(context.Background(), created.Outbound.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stored.SettingsJSON, "super-secret-password") {
		t.Fatalf("blank-secret update must preserve stored secret, settings=%s", stored.SettingsJSON)
	}
	if !strings.Contains(stored.SettingsJSON, "trojan2.example.com") {
		t.Fatalf("update must apply new address, settings=%s", stored.SettingsJSON)
	}
	testRec := doAuthedJSON(handler, http.MethodPost, fmt.Sprintf("%s/api/outbounds/%d/test", superPath, created.Outbound.ID), cookies, csrf, nil)
	if testRec.Code != http.StatusOK {
		t.Fatalf("test outbound offline: %d %s", testRec.Code, testRec.Body.String())
	}
	var testResp struct {
		Status    string `json:"status"`
		ExitIP    string `json:"exit_ip"`
		Reachable bool   `json:"reachable"`
		Error     string `json:"error"`
		Source    string `json:"source"`
	}
	if err := json.Unmarshal(testRec.Body.Bytes(), &testResp); err != nil {
		t.Fatal(err)
	}
	if testResp.Status != "error" || testResp.Reachable || testResp.ExitIP != "" || !strings.Contains(testResp.Error, "node offline") {
		t.Fatalf("offline test must not fake exit IP: %+v body=%s", testResp, testRec.Body.String())
	}
	if strings.Contains(testRec.Body.String(), "super-secret-password") {
		t.Fatalf("test response leaked secret: %s", testRec.Body.String())
	}
}

func TestCreateTorAndFreedomOutboundsViaAPI(t *testing.T) {
	_, store, handler, superPath, _ := setupPhase2Server(t)
	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")
	nodeID, err := store.CreateNode(context.Background(), &models.Node{
		NodeUUID:        "node-v110-tor",
		Name:            "v110-tor-node",
		Host:            "198.51.100.21",
		AgentVersion:    "1.1.0",
		CertFingerprint: "fp-v110-tor",
		Status:          "online",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		tag      string
		protocol string
		settings map[string]any
	}{
		{"tor-out", "tor", map[string]any{"provider": "tor"}},
		{"direct-out", "freedom", map[string]any{"domainStrategy": "AsIs"}},
		{"block-out", "blackhole", map[string]any{}},
	} {
		rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/outbounds", cookies, csrf, map[string]any{
			"node_id":  nodeID,
			"tag":      tc.tag,
			"protocol": tc.protocol,
			"enabled":  true,
			"settings": tc.settings,
		})
		if rec.Code != http.StatusCreated {
			t.Fatalf("create %s outbound: %d %s", tc.protocol, rec.Code, rec.Body.String())
		}
	}
}

func TestValidateTorExitCountryAnyCountryOmitsField(t *testing.T) {
	for _, settings := range []string{`{}`, `{"exitCountry":""}`, `{"exitCountry":"  "}`} {
		normalized, err := validateAndNormalizeOutboundSettings("tor", json.RawMessage(settings))
		if err != nil {
			t.Fatalf("%s: %v", settings, err)
		}
		if strings.Contains(normalized, "exitCountry") {
			t.Fatalf("any-country settings must omit exitCountry: %s", normalized)
		}
	}
	normalized, err := validateAndNormalizeOutboundSettings("tor", json.RawMessage(`{"exitCountry":" jp "}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(normalized, `"exitCountry":"JP"`) {
		t.Fatalf("exitCountry must persist normalized: %s", normalized)
	}
}
