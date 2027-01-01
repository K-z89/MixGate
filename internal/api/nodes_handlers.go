package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"mixgate/internal/agenthub"
	"mixgate/internal/auth"
	"mixgate/internal/crypto"
	"mixgate/internal/database"
	"mixgate/internal/middleware"
	"mixgate/internal/models"
	"mixgate/internal/nodeagent/xray"
	"mixgate/internal/pki"
	"mixgate/internal/version"
)

type createEnrollTokenRequest struct {
	NodeName   string `json:"node_name"`
	TargetType string `json:"target_type"`
}

type enrollAgentRequest struct {
	Token        string `json:"token"`
	CSRPEM       string `json:"csr_pem"`
	Host         string `json:"host"`
	AgentVersion string `json:"agent_version"`
}

func (s *Server) handleListNodes(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	nodes, err := s.store.ListNodes(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load nodes")
		return
	}

	if admin.Role != models.RoleSuperAdmin {
		nodes = filterNodesForReseller(admin, nodes)
	}
	if s.hub != nil {
		s.hub.EnrichNodesWithUpdateState(nodes)
		s.hub.EnrichNodesWithOnlineState(nodes)
	}
	page, ok := paginateList(w, r, nodes)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"nodes":          page,
		"master_version": version.Version,
	})
}

func (s *Server) handleUpdateNode(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	if !canAccessNode(admin, id) {
		writeError(w, http.StatusForbidden, "node is outside your allowed scope")
		return
	}
	if s.hub == nil {
		writeError(w, http.StatusServiceUnavailable, "control plane hub unavailable")
		return
	}
	var req struct {
		Force bool `json:"force"`
	}
	_ = decodeJSON(r, &req)
	if err := s.hub.TriggerNodeUpdate(r.Context(), id, true); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "dispatched",
		"node_id":        id,
		"target_version": version.Version,
	})
}

func (s *Server) handleUpdateAllNodes(w http.ResponseWriter, r *http.Request) {
	if s.hub == nil {
		writeError(w, http.StatusServiceUnavailable, "control plane hub unavailable")
		return
	}
	triggered, skipped, errs := s.hub.TriggerUpdateAll(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"target_version": version.Version,
		"triggered":      triggered,
		"skipped":        skipped,
		"errors":         errs,
	})
}

func (s *Server) handleRestartNodeEngine(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	if !canAccessNode(admin, id) {
		writeError(w, http.StatusForbidden, "node is outside your allowed scope")
		return
	}
	var req struct {
		Engine string `json:"engine"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid restart engine payload")
		return
	}
	if strings.TrimSpace(req.Engine) == "" {
		writeError(w, http.StatusBadRequest, "engine must be all, xray, tunnels, or agent")
		return
	}
	engine, engineErr := validateRestartEngine(req.Engine)
	if engineErr != nil {
		writeError(w, http.StatusBadRequest, engineErr.Error())
		return
	}
	if s.hub == nil {
		writeError(w, http.StatusServiceUnavailable, "control plane hub unavailable")
		return
	}
	if err := s.hub.RestartNodeEngine(r.Context(), id, engine); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "restarting",
		"node_id": id,
	})
}

func (s *Server) handleInstallNodeEngine(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	if !canAccessNode(admin, id) {
		writeError(w, http.StatusForbidden, "node is outside your allowed scope")
		return
	}
	node, nodeErr := s.store.GetNodeByID(r.Context(), id)
	if nodeErr != nil {
		if errors.Is(nodeErr, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load node")
		return
	}
	var req struct {
		Engine  string `json:"engine"`
		Version string `json:"version"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid engine install payload")
		return
	}
	eng := strings.ToLower(strings.TrimSpace(req.Engine))
	if eng == "native" {
		writeJSON(w, http.StatusOK, map[string]any{
			"engine":    "native",
			"installed": true,
			"version":   node.AgentVersion,
			"path":      "built-in",
		})
		return
	}
	if eng != "backhaul" && eng != "rathole" && eng != "gost" && eng != "udp2raw" {
		writeError(w, http.StatusBadRequest, "engine must be native, backhaul, rathole, gost, or udp2raw")
		return
	}
	if err := validateEngineVersion(req.Version); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.hub == nil {
		writeError(w, http.StatusServiceUnavailable, "control plane hub unavailable; retry once the panel control plane is up")
		return
	}
	if !s.hub.IsNodeConnected(id) {
		writeError(w, http.StatusConflict, fmt.Sprintf("node %q is offline (agent not connected); bring the agent online, then retry installing %s", node.Name, eng))
		return
	}
	resp, err := s.hub.InstallEngineOnNode(r.Context(), id, eng, strings.TrimSpace(req.Version))
	if err != nil {
		if strings.Contains(err.Error(), "not connected") {
			writeError(w, http.StatusConflict, fmt.Sprintf("node %q went offline during install; bring the agent online, then retry installing %s", node.Name, eng))
			return
		}
		writeError(w, http.StatusBadGateway, fmt.Sprintf("failed to install %s on node %q: %s", eng, node.Name, err.Error()))
		return
	}
	if resp.Error != "" {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"engine":    resp.Engine,
			"installed": resp.Installed,
			"version":   resp.Version,
			"path":      resp.Path,
			"error":     resp.Error,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"engine":    resp.Engine,
		"installed": resp.Installed,
		"version":   resp.Version,
		"path":      resp.Path,
	})
}

func (s *Server) handleCreateEnrollToken(w http.ResponseWriter, r *http.Request) {
	var req createEnrollTokenRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	nodeName := strings.TrimSpace(req.NodeName)
	if err := validateNodeName(nodeName); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	targetType := strings.TrimSpace(req.TargetType)
	if targetType == "" {
		targetType = "node_mix"
	}
	if targetType != "node_mix" && targetType != "mixel" {
		writeError(w, http.StatusBadRequest, "invalid target_type")
		return
	}

	plan, planErr := s.resolveBootstrapPlan(r)
	if planErr != nil {
		writeError(w, http.StatusServiceUnavailable, planErr.Error())
		return
	}

	rawToken, err := crypto.RandomTokenHex(24)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate enrollment token")
		return
	}
	expiresAt := time.Now().UTC().Add(10 * time.Minute)
	tokenHash := pki.HashToken(rawToken)
	if _, err := s.store.CreateEnrollmentToken(r.Context(), tokenHash, targetType, nodeName, expiresAt); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to store enrollment token")
		return
	}

	bootstrapKind := "node"
	if targetType == models.NodeRoleMixel {
		bootstrapKind = "mixel"
	}
	curlPin := plan.curlPin
	if plan.viaControl {
		curlPin = s.ControlPinnedPubkey()
	}
	curlArgs := "-fsSL"
	if curlPin != "" {
		curlArgs += " --pinnedpubkey " + shellSingleQuote(curlPin)
	}
	cmd := "bash <(curl " + curlArgs + " " + shellSingleQuote(plan.masterURL+"/api/bootstrap/"+bootstrapKind+"/"+rawToken) + ")"

	writeJSON(w, http.StatusCreated, map[string]any{
		"token":       rawToken,
		"node_name":   nodeName,
		"target_type": targetType,
		"expires_at":  expiresAt.Format(time.RFC3339),
		"command":     cmd,
	})
}

func (s *Server) handleEnrollAgent(w http.ResponseWriter, r *http.Request) {
	if s.ca == nil {
		writeError(w, http.StatusServiceUnavailable, "master CA not initialized")
		return
	}

	var req enrollAgentRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid enrollment payload")
		return
	}
	if strings.TrimSpace(req.Token) == "" || strings.TrimSpace(req.CSRPEM) == "" {
		writeError(w, http.StatusBadRequest, "token and csr_pem are required")
		return
	}

	tok, err := s.store.ConsumeEnrollmentToken(r.Context(), pki.HashToken(strings.TrimSpace(req.Token)))
	if err != nil {
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}

	nodeUUID := uuid.NewString()
	role := tok.TargetType
	if role != models.NodeRoleMixel {
		role = models.NodeRoleMix
	}
	clientCertPEM, fingerprint, err := s.ca.SignAgentCSRWithRole([]byte(req.CSRPEM), nodeUUID, role, 365*24*time.Hour)
	if err != nil {
		writeError(w, http.StatusBadRequest, "failed to sign CSR: "+err.Error())
		return
	}

	host := strings.TrimSpace(req.Host)
	if host == "" {
		host = r.RemoteAddr
	}
	validatedHost, hostErr := validateHostOrIP(host)
	if hostErr != nil {
		writeError(w, http.StatusBadRequest, hostErr.Error())
		return
	}
	host = validatedHost
	if err := validateAgentVersion(req.AgentVersion); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	node := &models.Node{
		NodeUUID:        nodeUUID,
		Name:            tok.NodeName,
		Host:            host,
		NodeRole:        role,
		AgentVersion:    strings.TrimSpace(req.AgentVersion),
		CertFingerprint: fingerprint,
		Status:          "offline",
		ErrorLogs:       []string{},
	}
	nodeID, err := s.store.CreateNode(r.Context(), node)
	if err != nil {
		writeError(w, http.StatusConflict, "failed to register node (duplicate name?): "+err.Error())
		return
	}

	_ = s.store.InsertAuditLog(r.Context(), nil, "node.enroll", "node", fmt.Sprintf("%d", nodeID), r.RemoteAddr, map[string]any{
		"node_name":   tok.NodeName,
		"node_uuid":   nodeUUID,
		"target_type": tok.TargetType,
	})

	writeJSON(w, http.StatusCreated, map[string]any{
		"node_id":         nodeID,
		"node_uuid":       nodeUUID,
		"client_cert_pem": string(clientCertPEM),
		"ca_cert_pem":     string(s.ca.CertPEM),
		"control_port":    s.cfg.ControlPort,
		"master_version":  version.Version,
	})
}

func (s *Server) handleDeleteNode(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	if !canAccessNode(admin, id) {
		writeError(w, http.StatusForbidden, "node is outside your allowed scope")
		return
	}

	if s.hub != nil {
		s.hub.DisconnectNode(id)
	}
	if err := s.store.DeleteNode(r.Context(), id); err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete node")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "revoked_and_deleted"})
}

func (s *Server) handleDashboardInfo(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	var scopeAdminID int64
	if admin.Role != models.RoleSuperAdmin {
		scopeAdminID = admin.ID
	}

	totalUsers, onlineUsers, deletedClients, totalTraffic, err := s.store.GetDashboardTotals(r.Context(), scopeAdminID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to compute dashboard totals")
		return
	}

	nodes, err := s.store.ListNodes(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load nodes")
		return
	}
	if admin.Role != models.RoleSuperAdmin {
		nodes = filterNodesForReseller(admin, nodes)
	}
	if s.hub != nil {
		s.hub.EnrichNodesWithUpdateState(nodes)
		s.hub.EnrichNodesWithOnlineState(nodes)
		if admin.Role == models.RoleSuperAdmin {
			if hubOnline := int64(s.hub.TotalOnlineClients()); hubOnline > 0 {
				onlineUsers = hubOnline
			}
		}
	}

	onlineNodes := 0
	for _, n := range nodes {
		if n.Status == "online" {
			onlineNodes++
		}
	}

	timeline, err := s.store.ListTrafficTimeline(r.Context(), 30)
	if err != nil {
		timeline = []models.TrafficPoint{}
	}

	tunnels, err := s.store.ListTunnels(r.Context(), 0)
	if err != nil {
		tunnels = []models.Tunnel{}
	}
	if admin.Role != models.RoleSuperAdmin {
		tunnels = filterTunnelsForAdmin(admin, tunnels)
	}
	for i := range tunnels {
		normalizeLoadedTunnelConfig(&tunnels[i])
	}

	nodePanels := []models.NodePanel{}
	if admin.Role == models.RoleSuperAdmin {
		if loadedPanels, pErr := s.store.ListNodePanels(r.Context()); pErr == nil {
			nodePanels = loadedPanels
		}
		for _, np := range nodePanels {
			if np.Enabled && np.Status == models.PanelStatusOnline {
				onlineUsers += int64(np.OnlineClients)
			}
		}
	}

	uptimeSec := int64(0)
	if !s.startedAt.IsZero() {
		uptimeSec = int64(time.Since(s.startedAt).Seconds())
		if uptimeSec < 1 {
			uptimeSec = 1
		}
	}
	panelRAMBytes := readProcessRSSBytes()
	panelGoroutines := runtime.NumGoroutine()

	autoUpdate := !strings.EqualFold(s.store.GetSettingOrDefault(r.Context(), "auto_update_agents", "true"), "false")

	normWindow, windowDur, windowBucketSec := agenthub.NormalizeTelemetryWindow(r.URL.Query().Get("window"))

	tcpConns, udpConns := 0, 0
	liveMetrics := []models.TrafficPoint{}
	if admin.Role == models.RoleSuperAdmin {
		if s.hub != nil {
			tcpConns, udpConns = s.hub.ClusterConnections()
			liveMetrics = s.hub.MetricsTimelineWindow(r.Context(), normWindow)
		} else {
			sinceUnix := time.Now().UTC().Add(-windowDur).Unix()
			if snaps, sErr := s.store.ListTelemetrySnapshotsWindow(r.Context(), sinceUnix, windowBucketSec); sErr == nil {
				liveMetrics = snaps
			}
		}
	}
	if len(liveMetrics) == 0 && len(timeline) > 0 && admin.Role == models.RoleSuperAdmin {
		liveMetrics = timeline
	}
	if admin.Role != models.RoleSuperAdmin {
		timeline = []models.TrafficPoint{}
	}

	topClients, err := s.store.ListTopTrafficClients(r.Context(), scopeAdminID, 5)
	if err != nil {
		topClients = []models.TopTrafficClient{}
	}

	writeJSON(w, http.StatusOK, models.DashboardInfo{
		MasterVersion:    version.Version,
		DBEngine:         s.store.Engine(),
		XrayVersion:      s.detectActiveXrayVersion(r.Context()),
		PanelUptimeSec:   uptimeSec,
		PanelRAMBytes:    panelRAMBytes,
		PanelGoroutines:  panelGoroutines,
		Window:           normWindow,
		AutoUpdateAgents: autoUpdate,
		TotalUsers:       totalUsers,
		OnlineUsers:      onlineUsers,
		DeletedClients:   deletedClients,
		TotalTraffic:     totalTraffic,
		OnlineNodes:      onlineNodes,
		TotalNodes:       len(nodes),
		TCPConnections:   tcpConns,
		UDPConnections:   udpConns,
		Nodes:            nodes,
		NodePanels:       nodePanels,
		Tunnels:          tunnels,
		TopClients:       topClients,
		TrafficTimeline:  timeline,
		LiveMetrics:      liveMetrics,
	})
}

func (s *Server) buildNodeSyncStateFallback(ctx context.Context, nodeID int64) (*agenthub.SyncStatePayload, error) {
	if s.hub != nil {
		return s.hub.BuildSyncState(ctx, nodeID)
	}
	now := time.Now().UTC()
	inbounds, err := s.store.ListInbounds(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	syncInbounds := make([]agenthub.SyncInbound, 0, len(inbounds))
	for _, inb := range inbounds {
		if !inb.Enabled {
			continue
		}
		var syncClients []agenthub.SyncClient
		if inb.QuotaActive(now) {
			clients, cErr := s.store.ListActiveClientsByInbound(ctx, inb.ID)
			if cErr == nil {
				syncClients = make([]agenthub.SyncClient, 0, len(clients))
				for _, cl := range clients {
					cfgRaw := json.RawMessage(cl.ConfigJSON)
					if len(cfgRaw) == 0 {
						cfgRaw = json.RawMessage("{}")
					}
					syncClients = append(syncClients, agenthub.SyncClient{
						ClientID:    cl.ID,
						AdminID:     cl.AdminID,
						EmailOrName: cl.EmailOrName,
						Enabled:     cl.Enabled,
						MaxDevices:  cl.MaxDevices,
						Config:      cfgRaw,
					})
				}
			}
		}
		settingsRaw := json.RawMessage(inb.SettingsJSON)
		if len(settingsRaw) == 0 {
			settingsRaw = json.RawMessage("{}")
		}
		syncInbounds = append(syncInbounds, agenthub.SyncInbound{
			InboundID:           inb.ID,
			Tag:                 inb.Tag,
			Protocol:            inb.Protocol,
			Engine:              inb.Engine,
			ListenPort:          inb.ListenPort,
			AcceptProxyProtocol: inb.AcceptProxyProtocol,
			Enabled:             inb.Enabled,
			Settings:            settingsRaw,
			Clients:             syncClients,
		})
	}
	outbounds, _ := s.store.ListOutbounds(ctx, nodeID, "")
	syncOutbounds := make([]agenthub.SyncOutbound, 0, len(outbounds))
	for _, ob := range outbounds {
		if !ob.Enabled {
			continue
		}
		settingsRaw := json.RawMessage(ob.SettingsJSON)
		if len(settingsRaw) == 0 {
			settingsRaw = json.RawMessage("{}")
		}
		syncOutbounds = append(syncOutbounds, agenthub.SyncOutbound{
			OutboundID: ob.ID,
			Tag:        ob.Tag,
			Protocol:   ob.Protocol,
			Enabled:    ob.Enabled,
			Settings:   settingsRaw,
		})
	}
	rules, _ := s.store.ListRoutingRules(ctx, nodeID, 0)
	syncRules := make([]agenthub.SyncRoutingRule, 0, len(rules))
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		syncRules = append(syncRules, agenthub.SyncRoutingRule{
			RuleID:          r.ID,
			InboundID:       r.InboundID,
			InboundTag:      r.InboundTag,
			InboundEngine:   r.InboundEngine,
			OutboundID:      r.OutboundID,
			UseWARP:         r.UseWARP,
			WARPOutboundID:  r.WARPOutboundID,
			WARPMode:        r.WARPMode,
			WARPDomains:     r.WARPDomains,
			IPBlacklist:     r.IPBlacklist,
			IPWhitelist:     r.IPWhitelist,
			WhitelistMode:   r.WhitelistMode,
			BlockPrivateIPs: r.BlockPrivateIPs,
			Enabled:         r.Enabled,
		})
	}
	antiBan := &agenthub.AntiBanPolicy{
		BlockPrivate:    !strings.EqualFold(s.store.GetSettingOrDefault(ctx, "antiban_block_private", "true"), "false"),
		BlockBitTorrent: !strings.EqualFold(s.store.GetSettingOrDefault(ctx, "antiban_block_bittorrent", "true"), "false"),
		BlockAbusePorts: !strings.EqualFold(s.store.GetSettingOrDefault(ctx, "antiban_block_abuse_ports", "true"), "false"),
	}
	return &agenthub.SyncStatePayload{
		NodeID:       nodeID,
		Version:      now.UnixNano(),
		AntiBan:      antiBan,
		Inbounds:     syncInbounds,
		Outbounds:    syncOutbounds,
		RoutingRules: syncRules,
	}, nil
}

func (s *Server) handleGetNodeXrayConfig(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	if !canAccessNode(admin, id) {
		writeError(w, http.StatusForbidden, "node is outside your allowed scope")
		return
	}
	node, err := s.store.GetNodeByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load node")
		return
	}
	if node.NodeRole == models.NodeRoleMixel {
		writeError(w, http.StatusBadRequest, "iran relay nodes do not run Xray")
		return
	}

	var rawConfig []byte
	source := "rendered"
	xrayRunning := node.EngineStatus.XrayRunning
	xrayVersion := node.EngineStatus.XrayVersion

	if s.hub != nil && s.hub.IsNodeConnected(id) {
		if resp, qErr := s.hub.QueryXrayConfigOnNode(r.Context(), id); qErr == nil && strings.TrimSpace(resp.ConfigJSON) != "" {
			rawConfig = []byte(resp.ConfigJSON)
			source = "agent"
			xrayRunning = resp.XrayRunning
			if resp.XrayVersion != "" {
				xrayVersion = resp.XrayVersion
			}
		}
	}

	if len(rawConfig) == 0 {
		state, sErr := s.buildNodeSyncStateFallback(r.Context(), id)
		if sErr != nil {
			writeError(w, http.StatusInternalServerError, "failed to build node state")
			return
		}
		rendered, _, bErr := xray.BuildFullConfigWithPolicy(state.Inbounds, state.Outbounds, state.RoutingRules, 10085, state.AntiBan)
		if bErr != nil {
			writeError(w, http.StatusInternalServerError, "failed to render xray config")
			return
		}
		rawConfig = rendered
	}

	sanitized, err := xray.RedactConfigJSON(rawConfig)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to sanitize xray config")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"node_id":      node.ID,
		"node_name":    node.Name,
		"xray_running": xrayRunning,
		"xray_version": xrayVersion,
		"redacted":     true,
		"source":       source,
		"config_json":  string(sanitized),
	})
}

func (s *Server) handleGetNodeXrayMetrics(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid node id")
		return
	}
	if !canAccessNode(admin, id) {
		writeError(w, http.StatusForbidden, "node is outside your allowed scope")
		return
	}
	node, err := s.store.GetNodeByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load node")
		return
	}
	if node.NodeRole == models.NodeRoleMixel {
		writeError(w, http.StatusBadRequest, "iran relay nodes do not run Xray")
		return
	}

	dbInbounds, _ := s.store.ListInbounds(r.Context(), id)
	if s.hub != nil {
		s.hub.EnrichInboundsWithLiveMetrics(dbInbounds)
	}
	inbByTag := make(map[string]models.Inbound, len(dbInbounds))
	for _, inb := range dbInbounds {
		inbByTag[inb.Tag] = inb
	}

	if s.hub != nil {
		if snap, qErr := s.hub.QueryXrayMetricsOnNode(r.Context(), id); qErr == nil {
			snap.NodeID = node.ID
			snap.NodeName = node.Name
			seenTags := make(map[string]bool, len(snap.Inbounds))
			for i := range snap.Inbounds {
				seenTags[snap.Inbounds[i].Tag] = true
				if meta, exists := inbByTag[snap.Inbounds[i].Tag]; exists {
					if snap.Inbounds[i].Protocol == "" {
						snap.Inbounds[i].Protocol = meta.Protocol
					}
					if snap.Inbounds[i].Port == 0 {
						snap.Inbounds[i].Port = meta.ListenPort
					}
				}
			}
			for _, inb := range dbInbounds {
				if inb.Engine == "xray" && inb.Enabled && !seenTags[inb.Tag] {
					snap.Inbounds = append(snap.Inbounds, models.XrayTrafficCounter{
						Tag:           inb.Tag,
						Protocol:      inb.Protocol,
						Port:          inb.ListenPort,
						DownlinkBytes: inb.UsedBytes,
						RxRate:        inb.RxRate,
						TxRate:        inb.TxRate,
					})
				}
			}
			writeJSON(w, http.StatusOK, snap)
			return
		}
	}

	fallbackInbounds := make([]models.XrayTrafficCounter, 0, len(dbInbounds))
	for _, inb := range dbInbounds {
		if inb.Engine != "xray" {
			continue
		}
		fallbackInbounds = append(fallbackInbounds, models.XrayTrafficCounter{
			Tag:           inb.Tag,
			Protocol:      inb.Protocol,
			Port:          inb.ListenPort,
			UplinkBytes:   0,
			DownlinkBytes: inb.UsedBytes,
			TxRate:        inb.TxRate,
			RxRate:        inb.RxRate,
		})
	}

	dbOutbounds, _ := s.store.ListOutbounds(r.Context(), id, "")
	fallbackOutbounds := []models.XrayTrafficCounter{
		{Tag: "direct", Protocol: "freedom"},
		{Tag: "block", Protocol: "blackhole"},
	}
	for _, ob := range dbOutbounds {
		if ob.Enabled {
			fallbackOutbounds = append(fallbackOutbounds, models.XrayTrafficCounter{
				Tag:      ob.Tag,
				Protocol: ob.Protocol,
			})
		}
	}

	writeJSON(w, http.StatusOK, models.XrayMetricsSnapshot{
		NodeID:   node.ID,
		NodeName: node.Name,
		Source:   "summary",
		Core: models.XrayCoreStats{
			Running:   node.EngineStatus.XrayRunning,
			Version:   node.EngineStatus.XrayVersion,
			UptimeSec: node.EngineStatus.XrayUptimeSec,
		},
		Inbounds:    fallbackInbounds,
		Outbounds:   fallbackOutbounds,
		CollectedAt: time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *Server) resolveMasterEnrollURL(r *http.Request) string {
	panelDomain := strings.TrimSpace(s.store.GetSettingOrDefault(r.Context(), "panel_domain", s.cfg.PanelDomain))
	forwardedHTTPS := auth.IsTrustedProxyRequest(r) && strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
	scheme := "http"
	if r.TLS != nil || forwardedHTTPS {
		scheme = "https"
	}
	if panelDomain != "" {
		if validated, err := validateHostOrIP(panelDomain); err == nil {
			return fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(validated, strconv.Itoa(s.cfg.PanelPort)))
		}
	}
	if r.Host != "" {
		if validated, err := validateNodeHostPort(r.Host); err == nil {
			return fmt.Sprintf("%s://%s", scheme, validated)
		}
	}
	host := s.cfg.PublicIP
	if validated, err := validateHostOrIP(host); err == nil {
		host = validated
	} else {
		host = "127.0.0.1"
	}
	return fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, strconv.Itoa(s.cfg.PanelPort)))
}

func filterNodesForReseller(admin *models.Admin, nodes []models.Node) []models.Node {
	out := make([]models.Node, 0, len(nodes))
	for _, n := range nodes {
		if canAccessNode(admin, n.ID) {
			out = append(out, n)
		}
	}
	return out
}
