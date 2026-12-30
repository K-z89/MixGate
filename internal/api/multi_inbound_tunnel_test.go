package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"mixgate/internal/models"
)

func seedAPITestInbound(t *testing.T, store interface {
	CreateInbound(context.Context, *models.Inbound) (int64, error)
}, nodeID int64, tag, protocol string, port int, coeff float64) int64 {
	t.Helper()
	id, err := store.CreateInbound(context.Background(), &models.Inbound{
		NodeID: nodeID, Tag: tag, Remark: tag, Protocol: protocol, Engine: "xray",
		ListenPort: port, SettingsJSON: "{}", TrafficCoefficient: coeff, Enabled: true,
	})
	if err != nil {
		t.Fatalf("create inbound %s: %v", tag, err)
	}
	return id
}

func TestMultiInboundTunnelAPI(t *testing.T) {
	_, store, handler, superPath, _ := setupPhase2Server(t)
	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")
	foreignID, iranID := seedAutoConfigNodes(t, store)
	inA := seedAPITestInbound(t, store, foreignID, "api-in-a", "vless", 443, 1.5)
	inB := seedAPITestInbound(t, store, foreignID, "api-in-b", "wireguard", 51820, 1)
	inWrong := seedAPITestInbound(t, store, iranID, "api-in-wrong", "vless", 9443, 1)

	createRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/tunnels", cookies, csrf, map[string]any{
		"name": "multi-api", "iran_node_id": iranID, "foreign_node_id": foreignID,
		"mode": "udp", "protocol": "udp",
		"gaming_stability": true, "gaming_dup_factor": 2,
		"inbounds": []map[string]any{
			{"inbound_id": inA, "domain": "A.Example.COM", "listen_port": 31001},
			{"inbound_id": inB, "domain": "b.example.com"},
		},
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("multi create failed (%d): %s", createRec.Code, createRec.Body.String())
	}
	var createResp struct {
		Tunnel models.Tunnel `json:"tunnel"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &createResp); err != nil {
		t.Fatalf("decode create: %v", err)
	}
	tun := createResp.Tunnel
	if len(tun.Inbounds) != 2 {
		t.Fatalf("links = %+v", tun.Inbounds)
	}
	if tun.InboundID == nil || *tun.InboundID != inA || tun.InboundTag != "api-in-a" {
		t.Fatalf("legacy mirror wrong: %+v", tun)
	}
	if tun.Inbounds[0].Domain != "a.example.com" || tun.Inbounds[0].TargetPort != 443 {
		t.Fatalf("first link defaults wrong: %+v", tun.Inbounds[0])
	}
	if tun.Inbounds[1].ListenPort == 0 || tun.Inbounds[1].ListenPort == 31001 || tun.Inbounds[1].TargetPort != 51820 {
		t.Fatalf("second link allocation/default wrong: %+v", tun.Inbounds[1])
	}

	listRec := doAuthedJSON(handler, http.MethodGet, superPath+"/api/inbounds", cookies, csrf, nil)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list inbounds (%d): %s", listRec.Code, listRec.Body.String())
	}
	var listResp struct {
		Inbounds []models.Inbound `json:"inbounds"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode inbounds: %v", err)
	}
	found := false
	for _, inb := range listResp.Inbounds {
		if inb.ID == inA {
			found = true
			if inb.TrafficCoefficient != 1.5 || inb.EffectiveCoefficient != 3 || inb.CoefficientSource != "gaming_x2:multi-api" {
				t.Fatalf("coefficient fields wrong: %+v", inb)
			}
		}
	}
	if !found {
		t.Fatalf("inbound %d missing from list", inA)
	}

	legacyRec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/tunnels", cookies, csrf, map[string]any{
		"name": "legacy-api", "iran_node_id": iranID, "foreign_node_id": foreignID,
		"inbound_id": inB, "mode": "tcp", "protocol": "tcp",
		"listen_port": 31010, "target_port": 51820,
	})
	if legacyRec.Code != http.StatusCreated {
		t.Fatalf("legacy create failed (%d): %s", legacyRec.Code, legacyRec.Body.String())
	}
	var legacyResp struct {
		Tunnel models.Tunnel `json:"tunnel"`
	}
	_ = json.Unmarshal(legacyRec.Body.Bytes(), &legacyResp)
	if len(legacyResp.Tunnel.Inbounds) != 1 || legacyResp.Tunnel.Inbounds[0].InboundID != inB {
		t.Fatalf("legacy links = %+v", legacyResp.Tunnel.Inbounds)
	}

	badCases := []struct {
		name    string
		payload map[string]any
	}{
		{"duplicate inbound", map[string]any{
			"name": "bad-dup", "iran_node_id": iranID, "foreign_node_id": foreignID, "mode": "tcp", "protocol": "tcp",
			"inbounds": []map[string]any{{"inbound_id": inA, "listen_port": 31101}, {"inbound_id": inA, "listen_port": 31102}},
		}},
		{"duplicate listen within tunnel", map[string]any{
			"name": "bad-listen", "iran_node_id": iranID, "foreign_node_id": foreignID, "mode": "tcp", "protocol": "tcp",
			"inbounds": []map[string]any{{"inbound_id": inA, "listen_port": 31103}, {"inbound_id": inB, "listen_port": 31103}},
		}},
		{"collide other tunnel link", map[string]any{
			"name": "bad-collide", "iran_node_id": iranID, "foreign_node_id": foreignID, "mode": "tcp", "protocol": "tcp",
			"inbounds": []map[string]any{{"inbound_id": inA, "listen_port": 31001}},
		}},
		{"wrong foreign node", map[string]any{
			"name": "bad-node", "iran_node_id": iranID, "foreign_node_id": foreignID, "mode": "tcp", "protocol": "tcp",
			"inbounds": []map[string]any{{"inbound_id": inWrong, "listen_port": 31104}},
		}},
		{"invalid domain", map[string]any{
			"name": "bad-domain", "iran_node_id": iranID, "foreign_node_id": foreignID, "mode": "tcp", "protocol": "tcp",
			"inbounds": []map[string]any{{"inbound_id": inA, "domain": "not a host!", "listen_port": 31105}},
		}},
	}
	for _, tc := range badCases {
		rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/tunnels", cookies, csrf, tc.payload)
		if rec.Code < 400 || rec.Code >= 500 {
			t.Fatalf("%s: expected 4xx, got %d: %s", tc.name, rec.Code, rec.Body.String())
		}
	}

	updateRec := doAuthedJSON(handler, http.MethodPut, fmt.Sprintf("%s/api/tunnels/%d", superPath, tun.ID), cookies, csrf, map[string]any{
		"name": "multi-api", "iran_node_id": iranID, "foreign_node_id": foreignID,
		"mode": "udp", "protocol": "udp", "gaming_stability": false,
		"inbounds": []map[string]any{{"inbound_id": inB, "listen_port": 31002, "target_port": 51820}},
	})
	if updateRec.Code != http.StatusOK {
		t.Fatalf("update failed (%d): %s", updateRec.Code, updateRec.Body.String())
	}
	var updateResp struct {
		Tunnel models.Tunnel `json:"tunnel"`
	}
	_ = json.Unmarshal(updateRec.Body.Bytes(), &updateResp)
	if len(updateResp.Tunnel.Inbounds) != 1 || updateResp.Tunnel.Inbounds[0].InboundID != inB {
		t.Fatalf("updated links = %+v", updateResp.Tunnel.Inbounds)
	}
	inb, err := store.GetInboundByID(context.Background(), inA)
	if err != nil {
		t.Fatalf("get inbound: %v", err)
	}
	if err := store.PopulateInboundCoefficient(context.Background(), inb); err != nil {
		t.Fatalf("populate coefficient: %v", err)
	}
	if inb.EffectiveCoefficient != 1.5 || inb.CoefficientSource != "" {
		t.Fatalf("after unlink effective=%v source=%q", inb.EffectiveCoefficient, inb.CoefficientSource)
	}
}

func TestInboundTrafficCoefficientAPIValidation(t *testing.T) {
	_, store, handler, superPath, _ := setupPhase2Server(t)
	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")
	foreignID, _ := seedAutoConfigNodes(t, store)
	for _, coeff := range []float64{0, -1, 10.5} {
		rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/inbounds", cookies, csrf, map[string]any{
			"node_id": foreignID, "tag": fmt.Sprintf("bad-coeff-%v", coeff), "protocol": "vless",
			"listen_port": 12000, "settings": map[string]any{}, "enabled": true,
			"traffic_coefficient": coeff,
		})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("coeff %v: expected 400, got %d: %s", coeff, rec.Code, rec.Body.String())
		}
	}
	rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/inbounds", cookies, csrf, map[string]any{
		"node_id": foreignID, "tag": "good-coeff", "protocol": "vless",
		"listen_port": 12001, "settings": map[string]any{}, "enabled": true,
		"traffic_coefficient": 2.5,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create inbound coeff failed (%d): %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Inbound models.Inbound `json:"inbound"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.Inbound.TrafficCoefficient != 2.5 || resp.Inbound.EffectiveCoefficient != 2.5 || resp.Inbound.CoefficientSource != "" {
		t.Fatalf("coefficient response wrong: %+v", resp.Inbound)
	}
}
