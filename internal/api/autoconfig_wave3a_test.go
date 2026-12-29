package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"mixgate/internal/database"
	"mixgate/internal/models"
)

func seedAutoConfigNodes(t *testing.T, store *database.Store) (int64, int64) {
	t.Helper()
	foreignID, err := store.CreateNode(context.Background(), &models.Node{
		NodeUUID:        "autoconfig-foreign-uuid",
		Name:            "de-autoconfig-01",
		Host:            "198.51.100.55",
		NodeRole:        models.NodeRoleMix,
		AgentVersion:    "0.4.0",
		CertFingerprint: "fp-autoconfig-foreign",
		Status:          "online",
	})
	if err != nil {
		t.Fatalf("create foreign node: %v", err)
	}
	iranID, err := store.CreateNode(context.Background(), &models.Node{
		NodeUUID:        "autoconfig-iran-uuid",
		Name:            "ir-autoconfig-01",
		Host:            "185.10.20.30",
		NodeRole:        models.NodeRoleMixel,
		AgentVersion:    "0.4.0-mixel",
		CertFingerprint: "fp-autoconfig-iran",
		Status:          "online",
	})
	if err != nil {
		t.Fatalf("create iran node: %v", err)
	}
	return foreignID, iranID
}

func autoConfigCounts(t *testing.T, store *database.Store) (int, int, int) {
	t.Helper()
	var inbounds, hosts, tunnels int
	if err := store.DB().QueryRowContext(context.Background(), "SELECT COUNT(1) FROM inbounds").Scan(&inbounds); err != nil {
		t.Fatalf("count inbounds: %v", err)
	}
	if err := store.DB().QueryRowContext(context.Background(), "SELECT COUNT(1) FROM inbound_hosts").Scan(&hosts); err != nil {
		t.Fatalf("count hosts: %v", err)
	}
	if err := store.DB().QueryRowContext(context.Background(), "SELECT COUNT(1) FROM tunnels").Scan(&tunnels); err != nil {
		t.Fatalf("count tunnels: %v", err)
	}
	return inbounds, hosts, tunnels
}

func requireAutoConfigCounts(t *testing.T, store *database.Store, wantInbounds, wantHosts, wantTunnels int) {
	t.Helper()
	inbounds, hosts, tunnels := autoConfigCounts(t, store)
	if inbounds != wantInbounds || hosts != wantHosts || tunnels != wantTunnels {
		t.Fatalf("expected inbounds=%d hosts=%d tunnels=%d, got inbounds=%d hosts=%d tunnels=%d",
			wantInbounds, wantHosts, wantTunnels, inbounds, hosts, tunnels)
	}
}

func installAutoConfigTrigger(t *testing.T, store *database.Store, ddl string) {
	t.Helper()
	if _, err := store.DB().ExecContext(context.Background(), ddl); err != nil {
		t.Fatalf("install trigger: %v", err)
	}
}

func TestAutoConfigWave3ACustomPortValidationBounds(t *testing.T) {
	for _, port := range []int{1, 443, 51820, 65535} {
		p := port
		if err := validateAutoConfigCustomPort("primary_port", &p); err != nil {
			t.Fatalf("port %d should be valid: %v", port, err)
		}
	}
	for _, port := range []int{0, -1, -65535, 65536, 100000} {
		p := port
		if err := validateAutoConfigCustomPort("primary_port", &p); err == nil {
			t.Fatalf("port %d should be rejected", port)
		}
	}
	if err := validateAutoConfigCustomPort("primary_port", nil); err != nil {
		t.Fatalf("absent port should be valid: %v", err)
	}

	_, store, handler, superPath, _ := setupPhase2Server(t)
	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")
	foreignID, iranID := seedAutoConfigNodes(t, store)

	invalid := []map[string]any{
		{"foreign_node_id": foreignID, "desired_profile": "amneziawg", "primary_port": 0},
		{"foreign_node_id": foreignID, "desired_profile": "amneziawg", "primary_port": -1},
		{"foreign_node_id": foreignID, "desired_profile": "amneziawg", "primary_port": 65536},
		{"foreign_node_id": foreignID, "desired_profile": "hybrid_wg_reality", "primary_port": 24001, "secondary_port": 0},
		{"foreign_node_id": foreignID, "desired_profile": "hybrid_wg_reality", "primary_port": 24001, "secondary_port": 65536},
		{"foreign_node_id": foreignID, "iran_node_id": iranID, "desired_profile": "amneziawg", "tunnel_listen_port": 0},
		{"foreign_node_id": foreignID, "iran_node_id": iranID, "desired_profile": "amneziawg", "tunnel_listen_port": 70000},
		{"foreign_node_id": foreignID, "desired_profile": "amneziawg", "secondary_port": 24002},
		{"foreign_node_id": foreignID, "desired_profile": "amneziawg", "tunnel_listen_port": 24003},
	}
	for idx, payload := range invalid {
		rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/autoconfig/apply", cookies, csrf, payload)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid case %d expected 400, got %d: %s", idx, rec.Code, rec.Body.String())
		}
	}
	requireAutoConfigCounts(t, store, 0, 0, 0)

	rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/autoconfig/apply", cookies, csrf, map[string]any{
		"foreign_node_id": foreignID,
		"desired_profile": "amneziawg",
		"primary_port":    65535,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("boundary port 65535 apply failed (%d): %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Inbounds []models.Inbound     `json:"inbounds"`
		Hosts    []models.InboundHost `json:"hosts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode apply response: %v", err)
	}
	if len(resp.Inbounds) != 1 || resp.Inbounds[0].ListenPort != 65535 {
		t.Fatalf("expected inbound on port 65535, got %+v", resp.Inbounds)
	}
	if len(resp.Hosts) != 1 || resp.Hosts[0].Port != 65535 {
		t.Fatalf("expected direct host on port 65535, got %+v", resp.Hosts)
	}
}

func TestAutoConfigWave3APortCollisionsRejected(t *testing.T) {
	_, store, handler, superPath, _ := setupPhase2Server(t)
	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")
	foreignID, iranID := seedAutoConfigNodes(t, store)

	if _, err := store.CreateInbound(context.Background(), &models.Inbound{
		NodeID:       foreignID,
		Tag:          "existing-wg",
		Protocol:     "wireguard",
		Engine:       "kernel_wg",
		ListenPort:   23456,
		SettingsJSON: "{}",
		Enabled:      true,
	}); err != nil {
		t.Fatalf("seed existing inbound: %v", err)
	}
	if _, err := store.CreateTunnel(context.Background(), &models.Tunnel{
		Name:          "existing-tunnel",
		IranNodeID:    iranID,
		ForeignNodeID: foreignID,
		Engine:        "native",
		Mode:          "tcpmux",
		Protocol:      "tcp",
		ListenPort:    23457,
		TargetPort:    23456,
		TransportPort: 23458,
		Enabled:       true,
		Status:        "pending",
	}); err != nil {
		t.Fatalf("seed existing tunnel: %v", err)
	}

	colliding := []map[string]any{
		{"foreign_node_id": foreignID, "desired_profile": "amneziawg", "primary_port": 23456},
		{"foreign_node_id": foreignID, "desired_profile": "amneziawg", "primary_port": 23458},
		{"foreign_node_id": foreignID, "desired_profile": "hybrid_wg_reality", "primary_port": 24500, "secondary_port": 24500},
		{"foreign_node_id": foreignID, "desired_profile": "hybrid_wg_reality", "primary_port": 24501, "secondary_port": 23456},
		{"foreign_node_id": foreignID, "iran_node_id": iranID, "desired_profile": "amneziawg", "tunnel_listen_port": 23457},
		{"foreign_node_id": foreignID, "iran_node_id": iranID, "desired_profile": "amneziawg", "tunnel_listen_port": 23458},
	}
	for idx, payload := range colliding {
		rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/autoconfig/apply", cookies, csrf, payload)
		if rec.Code != http.StatusConflict {
			t.Fatalf("collision case %d expected 409, got %d: %s", idx, rec.Code, rec.Body.String())
		}
	}
	requireAutoConfigCounts(t, store, 1, 0, 1)
}

func TestAutoConfigWave3ARollbackOnInboundCreationFailure(t *testing.T) {
	_, store, handler, superPath, _ := setupPhase2Server(t)
	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")
	foreignID, _ := seedAutoConfigNodes(t, store)
	installAutoConfigTrigger(t, store, "CREATE TRIGGER fail_second_inbound BEFORE INSERT ON inbounds WHEN NEW.tag LIKE 'auto-vless%' BEGIN SELECT RAISE(ABORT, 'injected inbound failure'); END")

	rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/autoconfig/apply", cookies, csrf, map[string]any{
		"foreign_node_id": foreignID,
		"desired_profile": "hybrid_wg_reality",
	})
	if rec.Code == http.StatusCreated {
		t.Fatalf("expected apply to fail, got 201: %s", rec.Body.String())
	}
	requireAutoConfigCounts(t, store, 0, 0, 0)
}

func TestAutoConfigWave3ARollbackOnInboundReloadFailure(t *testing.T) {
	_, store, handler, superPath, _ := setupPhase2Server(t)
	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")
	foreignID, _ := seedAutoConfigNodes(t, store)
	installAutoConfigTrigger(t, store, "CREATE TRIGGER corrupt_inbound_settings AFTER INSERT ON inbounds BEGIN UPDATE inbounds SET settings_enc = 'corrupted-ciphertext' WHERE id = NEW.id; END")

	rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/autoconfig/apply", cookies, csrf, map[string]any{
		"foreign_node_id": foreignID,
		"desired_profile": "amneziawg",
	})
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on reload failure, got %d: %s", rec.Code, rec.Body.String())
	}
	requireAutoConfigCounts(t, store, 0, 0, 0)
}

func TestAutoConfigWave3APSKFailureLeavesNoRecords(t *testing.T) {
	_, store, handler, superPath, _ := setupPhase2Server(t)
	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")
	foreignID, iranID := seedAutoConfigNodes(t, store)

	original := autoConfigGeneratePSK
	autoConfigGeneratePSK = func(int) (string, error) {
		return "", errors.New("injected psk failure")
	}
	defer func() { autoConfigGeneratePSK = original }()

	rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/autoconfig/apply", cookies, csrf, map[string]any{
		"foreign_node_id": foreignID,
		"iran_node_id":    iranID,
		"desired_profile": "amneziawg",
	})
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on psk failure, got %d: %s", rec.Code, rec.Body.String())
	}
	requireAutoConfigCounts(t, store, 0, 0, 0)
}

func TestAutoConfigWave3ARollbackOnManagedHostFailure(t *testing.T) {
	_, store, handler, superPath, _ := setupPhase2Server(t)
	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")
	foreignID, iranID := seedAutoConfigNodes(t, store)
	installAutoConfigTrigger(t, store, "CREATE TRIGGER fail_host_insert BEFORE INSERT ON inbound_hosts BEGIN SELECT RAISE(ABORT, 'injected host failure'); END")

	rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/autoconfig/apply", cookies, csrf, map[string]any{
		"foreign_node_id": foreignID,
		"iran_node_id":    iranID,
		"desired_profile": "amneziawg",
	})
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on managed host failure, got %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "managed host") {
		t.Fatalf("expected managed host error to propagate, got: %s", rec.Body.String())
	}
	requireAutoConfigCounts(t, store, 0, 0, 0)
}

func TestAutoConfigWave3ARollbackOnDirectHostFailure(t *testing.T) {
	_, store, handler, superPath, _ := setupPhase2Server(t)
	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")
	foreignID, _ := seedAutoConfigNodes(t, store)
	installAutoConfigTrigger(t, store, "CREATE TRIGGER fail_second_host BEFORE INSERT ON inbound_hosts WHEN NEW.port = 24602 BEGIN SELECT RAISE(ABORT, 'injected direct host failure'); END")

	rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/autoconfig/apply", cookies, csrf, map[string]any{
		"foreign_node_id": foreignID,
		"desired_profile": "hybrid_wg_reality",
		"primary_port":    24601,
		"secondary_port":  24602,
	})
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on direct host failure, got %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "direct host") {
		t.Fatalf("expected direct host error to propagate, got: %s", rec.Body.String())
	}
	requireAutoConfigCounts(t, store, 0, 0, 0)
}

func TestAutoConfigWave3ARollbackOnTunnelCreationFailure(t *testing.T) {
	_, store, handler, superPath, _ := setupPhase2Server(t)
	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")
	foreignID, iranID := seedAutoConfigNodes(t, store)
	installAutoConfigTrigger(t, store, "CREATE TRIGGER fail_tunnel_insert BEFORE INSERT ON tunnels BEGIN SELECT RAISE(ABORT, 'injected tunnel failure'); END")

	rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/autoconfig/apply", cookies, csrf, map[string]any{
		"foreign_node_id": foreignID,
		"iran_node_id":    iranID,
		"desired_profile": "hybrid_wg_reality",
	})
	if rec.Code == http.StatusCreated {
		t.Fatalf("expected apply to fail, got 201: %s", rec.Body.String())
	}
	requireAutoConfigCounts(t, store, 0, 0, 0)
}

func TestAutoConfigWave3ATransportPortAllocationErrorPropagates(t *testing.T) {
	_, store, handler, superPath, _ := setupPhase2Server(t)
	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")
	foreignID, iranID := seedAutoConfigNodes(t, store)

	tx, err := store.DB().BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatalf("begin fill tx: %v", err)
	}
	_, err = tx.ExecContext(context.Background(), `
		WITH RECURSIVE seq(n) AS (
			SELECT 30000
			UNION ALL
			SELECT n + 1 FROM seq WHERE n < 54999
		)
		INSERT INTO tunnels (name, iran_node_id, foreign_node_id, mode, listen_port, target_port, transport_port)
		SELECT 'fill-' || n, ?, ?, 'tcpmux', 1, 443, n FROM seq
	`, iranID, foreignID)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("fill transport ports: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit fill tx: %v", err)
	}

	rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/autoconfig/apply", cookies, csrf, map[string]any{
		"foreign_node_id": foreignID,
		"iran_node_id":    iranID,
		"desired_profile": "amneziawg",
	})
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on transport allocation failure, got %d: %s", rec.Code, rec.Body.String())
	}
	requireAutoConfigCounts(t, store, 0, 0, 25000)
}

func TestAutoConfigWave3AProbeSourceHonestWhenNodeDisconnected(t *testing.T) {
	_, store, handler, superPath, _ := setupPhase2Server(t)
	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")
	foreignID, iranID := seedAutoConfigNodes(t, store)

	rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/autoconfig/analyze", cookies, csrf, map[string]any{
		"foreign_node_id": foreignID,
		"iran_node_id":    iranID,
		"desired_profile": "hybrid_wg_reality",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("analyze failed (%d): %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Plan autoConfigPlan `json:"plan"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode analyze response: %v", err)
	}
	plan := resp.Plan
	if plan.ProbeSource != "unavailable" {
		t.Fatalf("expected probe_source=unavailable for disconnected node, got %q", plan.ProbeSource)
	}
	if len(plan.DNSProbes) != 0 {
		t.Fatalf("expected no master-side DNS probes, got %+v", plan.DNSProbes)
	}
	if len(plan.RecommendedInbounds) != 2 {
		t.Fatalf("expected 2 recommended inbounds, got %+v", plan.RecommendedInbounds)
	}
	primary := plan.RecommendedInbounds[0].ListenPort
	secondary := plan.RecommendedInbounds[1].ListenPort
	if primary == secondary || !autoConfigPortInRange(primary) || !autoConfigPortInRange(secondary) {
		t.Fatalf("expected distinct in-range inbound ports, got %d and %d", primary, secondary)
	}
	if plan.RecommendedTunnel == nil {
		t.Fatalf("expected recommended tunnel")
	}
	tun := plan.RecommendedTunnel
	if tun.TransportPort == primary || tun.TransportPort == secondary || tun.TransportPort == tun.ListenPort {
		t.Fatalf("transport port %d conflicts with primary=%d secondary=%d listen=%d", tun.TransportPort, primary, secondary, tun.ListenPort)
	}
	if !strings.Contains(plan.Explanations["probe"], "not connected") {
		t.Fatalf("expected honest probe explanation, got %q", plan.Explanations["probe"])
	}
}

func TestAutoConfigWave3AApplyHybridWithTunnelPortsDistinct(t *testing.T) {
	_, store, handler, superPath, _ := setupPhase2Server(t)
	cookies, csrf := loginSession(t, handler, superPath, "super", "SuperPass123!")
	foreignID, iranID := seedAutoConfigNodes(t, store)

	rec := doAuthedJSON(handler, http.MethodPost, superPath+"/api/autoconfig/apply", cookies, csrf, map[string]any{
		"foreign_node_id":    foreignID,
		"iran_node_id":       iranID,
		"desired_profile":    "hybrid_wg_reality",
		"primary_port":       24701,
		"secondary_port":     24702,
		"tunnel_listen_port": 24703,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("apply failed (%d): %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Inbounds []models.Inbound     `json:"inbounds"`
		Tunnel   *models.Tunnel       `json:"tunnel"`
		Hosts    []models.InboundHost `json:"hosts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode apply response: %v", err)
	}
	if len(resp.Inbounds) != 2 || resp.Inbounds[0].ListenPort != 24701 || resp.Inbounds[1].ListenPort != 24702 {
		t.Fatalf("unexpected created inbounds: %+v", resp.Inbounds)
	}
	if resp.Tunnel == nil || resp.Tunnel.ListenPort != 24703 || resp.Tunnel.TargetPort != 24701 {
		t.Fatalf("unexpected created tunnel: %+v", resp.Tunnel)
	}
	if resp.Tunnel.TransportPort == 24701 || resp.Tunnel.TransportPort == 24702 || resp.Tunnel.TransportPort == 24703 || !autoConfigPortInRange(resp.Tunnel.TransportPort) {
		t.Fatalf("transport port conflicts or out of range: %d", resp.Tunnel.TransportPort)
	}
	if len(resp.Hosts) != 1 || resp.Hosts[0].Port != 24703 || resp.Hosts[0].Address != "185.10.20.30" {
		t.Fatalf("unexpected managed host: %+v", resp.Hosts)
	}
	requireAutoConfigCounts(t, store, 2, 1, 1)
}

func TestAutoConfigWave3APortHelpers(t *testing.T) {
	usedForeign := map[int]bool{25001: true}
	usedIran := map[int]bool{25002: true}
	if err := validateAutoConfigSelectedPorts([]int{25003, 25003}, 0, false, usedForeign, usedIran); err == nil {
		t.Fatalf("duplicate generated ports should be rejected")
	}
	if err := validateAutoConfigSelectedPorts([]int{25001}, 0, false, usedForeign, usedIran); err == nil {
		t.Fatalf("occupied foreign port should be rejected")
	}
	if err := validateAutoConfigSelectedPorts([]int{25003}, 25002, true, usedForeign, usedIran); err == nil {
		t.Fatalf("occupied iran tunnel port should be rejected")
	}
	if err := validateAutoConfigSelectedPorts([]int{0}, 0, false, usedForeign, usedIran); err == nil {
		t.Fatalf("out-of-range generated port should be rejected")
	}
	if err := validateAutoConfigTransportPort(25003, 25003, []int{25004}, usedForeign, usedIran); err == nil {
		t.Fatalf("transport equal to tunnel listen should be rejected")
	}
	if err := validateAutoConfigTransportPort(25004, 25003, []int{25004}, usedForeign, usedIran); err == nil {
		t.Fatalf("transport equal to inbound port should be rejected")
	}
	if err := validateAutoConfigTransportPort(25001, 25003, []int{25004}, usedForeign, usedIran); err == nil {
		t.Fatalf("transport occupied on foreign node should be rejected")
	}

	exhausted := map[int]bool{}
	for p := 30000; p < 55000; p++ {
		exhausted[p] = true
	}
	if _, err := pickAutoConfigTransportPort(exhausted, nil, nil); err == nil {
		t.Fatalf("exhausted transport range should return an error")
	}
	almostExhausted := map[int]bool{}
	for p := 30000; p < 55000; p++ {
		almostExhausted[p] = true
	}
	delete(almostExhausted, 54999)
	picked, err := pickAutoConfigTransportPort(almostExhausted, nil, map[int]bool{30000: true})
	if err != nil {
		t.Fatalf("pick transport port: %v", err)
	}
	if picked != 54999 {
		t.Fatalf("expected the only free transport port 54999, got %d", picked)
	}
}
