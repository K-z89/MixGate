package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"mixgate/internal/models"
)

func udp2rawUIPayload(name string, iranID, foreignID int64, links []map[string]any, listenPort, targetPort int) map[string]any {
	var inboundID any
	if len(links) > 0 {
		inboundID = links[0]["inbound_id"]
	}
	if links == nil {
		links = []map[string]any{}
	}
	return map[string]any{
		"name": name, "iran_node_id": iranID, "foreign_node_id": foreignID,
		"inbound_id": inboundID, "inbounds": links,
		"engine": "udp2raw", "mode": "faketcp",
		"carry_tcp": false, "carry_udp": true, "preset": "balanced",
		"listen_port": listenPort, "target_port": targetPort, "transport_port": 0,
		"mtu": 1280, "heartbeat_sec": 20, "mux_conns": 2, "connection_pool": 4,
		"channel_size": 256, "nodelay": true, "ws_path": "",
		"traffic_limit_bytes": 0, "fallback_mode": "", "sni": "",
		"gaming_stability": false, "gaming_dup_factor": 0,
		"send_proxy_protocol": false, "proxy_protocol_version": 2,
		"sync_inbound_proxy_protocol": false, "auto_create_host": true,
	}
}

func TestUDP2RawCreateAsUIDoes(t *testing.T) {
	_, store, handler, superPath, _ := setupPhase2Server(t)
	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")
	foreignID, iranID := seedAutoConfigNodes(t, store)
	wgID := seedAPITestInbound(t, store, foreignID, "wg-ui", "wireguard", 51820, 1)
	wg2ID := seedAPITestInbound(t, store, foreignID, "wg-ui-2", "amneziawg", 51821, 1)
	vlessID := seedAPITestInbound(t, store, foreignID, "vless-ui", "vless", 443, 1)

	create := func(payload map[string]any) (int, models.Tunnel, string) {
		rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/tunnels", cookies, csrf, payload)
		var resp struct {
			Tunnel models.Tunnel `json:"tunnel"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		return rec.Code, resp.Tunnel, rec.Body.String()
	}

	code, tun, body := create(udp2rawUIPayload("udp2raw-no-inbound", iranID, foreignID, nil, 26704, 51820))
	if code != http.StatusCreated || tun.Engine != "udp2raw" || tun.Mode != "faketcp" || tun.Protocol != "udp" || tun.TransportPort == 0 || tun.TransportPort == tun.ListenPort {
		t.Fatalf("no-inbound create: %d %+v %s", code, tun, body)
	}
	if strings.Contains(body, "psk") && !strings.Contains(body, `"psk":""`) {
		t.Fatalf("create response must not leak psk: %s", body)
	}

	gaming := udp2rawUIPayload("udp2raw-wg-gaming", iranID, foreignID, []map[string]any{
		{"inbound_id": wgID, "domain": "", "listen_port": 26705, "target_port": 51820},
		{"inbound_id": wg2ID, "domain": "", "listen_port": 26707, "target_port": 51821},
	}, 26705, 51820)
	gaming["gaming_stability"] = true
	gaming["gaming_dup_factor"] = 2
	code, tun, body = create(gaming)
	if code != http.StatusCreated || len(tun.Inbounds) != 2 || !tun.Config.GamingStability || tun.Config.GamingDupFactor != 2 || tun.Config.CarryTCP || !tun.Config.CarryUDP {
		t.Fatalf("multi wg gaming create: %d %+v %s", code, tun, body)
	}

	edit := udp2rawUIPayload("udp2raw-wg-edited", iranID, foreignID, []map[string]any{
		{"inbound_id": wgID, "domain": "", "listen_port": 26705, "target_port": 51820},
	}, 26705, 51820)
	edit["transport_port"] = tun.TransportPort
	rec := doAuthedJSON(handler, http.MethodPatch, fmt.Sprintf("%s/api/tunnels/%d", superPath, tun.ID), cookies, csrf, edit)
	if rec.Code != http.StatusOK {
		t.Fatalf("edit: %d %s", rec.Code, rec.Body.String())
	}

	rec = doAuthedJSON(handler, http.MethodPost, fmt.Sprintf("%s/api/tunnels/%d/test", superPath, tun.ID), cookies, csrf, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "/UDP (Iran Forward)") || !strings.Contains(rec.Body.String(), "FakeTCP") {
		t.Fatalf("test-link: %d %s", rec.Code, rec.Body.String())
	}

	rec = doAuthedJSON(handler, http.MethodDelete, fmt.Sprintf("%s/api/tunnels/%d", superPath, tun.ID), cookies, csrf, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body.String())
	}

	code, _, body = create(udp2rawUIPayload("udp2raw-vless", iranID, foreignID, []map[string]any{
		{"inbound_id": vlessID, "domain": "", "listen_port": 26706, "target_port": 443},
	}, 26706, 443))
	if code != http.StatusBadRequest || !strings.Contains(body, "WireGuard, AmneziaWG, or Hysteria2") {
		t.Fatalf("tcp inbound must fail actionably: %d %s", code, body)
	}
}

func TestInstallNodeEngineEndpoint(t *testing.T) {
	_, store, handler, superPath, resPath := setupPhase2Server(t)
	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")
	foreignID, iranID := seedAutoConfigNodes(t, store)

	for _, eng := range []string{"backhaul", "rathole", "gost", "udp2raw"} {
		for _, nodeID := range []int64{foreignID, iranID} {
			rec := doAuthedJSON(handler, http.MethodPost, fmt.Sprintf("%s/api/nodes/%d/engines/install", superPath, nodeID), cookies, csrf, map[string]any{"engine": eng, "version": "latest"})
			if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "offline") || !strings.Contains(rec.Body.String(), eng) {
				t.Fatalf("offline install %s on %d: %d %s", eng, nodeID, rec.Code, rec.Body.String())
			}
		}
	}

	rec := doAuthedJSON(handler, http.MethodPost, fmt.Sprintf("%s/api/nodes/%d/engines/install", superPath, foreignID), cookies, csrf, map[string]any{"engine": "native", "version": "latest"})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"installed":true`) || !strings.Contains(rec.Body.String(), "built-in") {
		t.Fatalf("native install: %d %s", rec.Code, rec.Body.String())
	}

	rec = doAuthedJSON(handler, http.MethodPost, superPath+"/api/nodes/999999/engines/install", cookies, csrf, map[string]any{"engine": "udp2raw", "version": "latest"})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown node install: %d %s", rec.Code, rec.Body.String())
	}

	rec = doAuthedJSON(handler, http.MethodPost, fmt.Sprintf("%s/api/nodes/%d/engines/install", superPath, foreignID), cookies, csrf, map[string]any{"engine": "bogus", "version": "latest"})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "udp2raw") {
		t.Fatalf("bad engine install: %d %s", rec.Code, rec.Body.String())
	}

	resCookies, resCSRF := loginSession(t, handler, resPath, "reseller", "ResellerPass123!")
	rec = doAuthedJSON(handler, http.MethodPost, fmt.Sprintf("%s/api/nodes/%d/engines/install", resPath, foreignID), resCookies, resCSRF, map[string]any{"engine": "udp2raw", "version": "latest"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("reseller without can_manage_nodes install: %d %s", rec.Code, rec.Body.String())
	}
}
