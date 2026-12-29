package api

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"time"

	"mixgate/internal/crypto"
	"mixgate/internal/database"
	"mixgate/internal/middleware"
	"mixgate/internal/models"
	"mixgate/internal/netprobe"
	"mixgate/internal/nodeagent/xray"
)

type autoConfigAnalyzeRequest struct {
	ForeignNodeID  flexInt64  `json:"foreign_node_id"`
	IranNodeID     *flexInt64 `json:"iran_node_id"`
	DesiredProfile string     `json:"desired_profile"`
}

type autoConfigRecommendedInbound struct {
	Tag        string         `json:"tag"`
	Protocol   string         `json:"protocol"`
	ListenPort int            `json:"listen_port"`
	MTU        int            `json:"mtu,omitempty"`
	DNS        string         `json:"dns,omitempty"`
	RealitySNI string         `json:"reality_sni,omitempty"`
	RealityRTT int            `json:"reality_rtt_ms,omitempty"`
	Settings   map[string]any `json:"settings,omitempty"`
}

type autoConfigRecommendedTunnel struct {
	Name          string  `json:"name"`
	IranNodeID    int64   `json:"iran_node_id"`
	IranNodeName  string  `json:"iran_node_name"`
	Mode          string  `json:"mode"`
	ListenPort    int     `json:"listen_port"`
	TargetPort    int     `json:"target_port"`
	TransportPort int     `json:"transport_port"`
	MTU           int     `json:"mtu"`
	KeepaliveSec  int     `json:"keepalive_sec"`
	MuxConns      int     `json:"mux_conns"`
	ObfsTLS       bool    `json:"obfs_tls"`
	MeasuredRTTMs float64 `json:"measured_rtt_ms"`
}

type autoConfigPlan struct {
	DesiredProfile      string                         `json:"desired_profile"`
	ForeignNodeID       int64                          `json:"foreign_node_id"`
	ForeignNodeName     string                         `json:"foreign_node_name"`
	ForeignNodeHost     string                         `json:"foreign_node_host"`
	IranNodeID          *int64                         `json:"iran_node_id"`
	IranNodeName        string                         `json:"iran_node_name,omitempty"`
	OptimalMTU          int                            `json:"optimal_mtu"`
	FastestDNS          []string                       `json:"fastest_dns"`
	DNSProbes           []netprobe.DNSProbeResult      `json:"dns_probes"`
	ProbeSource         string                         `json:"probe_source"`
	RecommendedInbounds []autoConfigRecommendedInbound `json:"recommended_inbounds"`
	RecommendedTunnel   *autoConfigRecommendedTunnel   `json:"recommended_tunnel,omitempty"`
	Explanations        map[string]string              `json:"explanations"`
}

type autoConfigApplyRequest struct {
	ForeignNodeID    flexInt64  `json:"foreign_node_id"`
	IranNodeID       *flexInt64 `json:"iran_node_id"`
	DesiredProfile   string     `json:"desired_profile"`
	PrimaryPort      *int       `json:"primary_port"`
	SecondaryPort    *int       `json:"secondary_port"`
	TunnelListenPort *int       `json:"tunnel_listen_port"`
	TunnelMode       string     `json:"tunnel_mode"`
	MTU              int        `json:"mtu"`
	DNS              string     `json:"dns"`
	RealitySNI       string     `json:"reality_sni"`
	AutoCreateHost   *bool      `json:"auto_create_host"`
}

var autoConfigGeneratePSK = crypto.RandomTokenHex

func (s *Server) handleAutoConfigAnalyze(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var req autoConfigAnalyzeRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid auto-config request")
		return
	}

	profile := normalizeAutoConfigProfile(req.DesiredProfile)
	if profile == "" {
		writeError(w, http.StatusBadRequest, "desired_profile must be kernel_wireguard, amneziawg, vless_reality, or hybrid_wg_reality")
		return
	}

	foreignNode, err := s.store.GetNodeByID(r.Context(), int64(req.ForeignNodeID))
	if err != nil {
		writeError(w, http.StatusNotFound, "foreign node not found")
		return
	}
	if !canAccessNode(admin, foreignNode.ID) {
		writeError(w, http.StatusForbidden, "foreign node is outside your allowed scope")
		return
	}
	if foreignNode.NodeRole == models.NodeRoleMixel {
		writeError(w, http.StatusBadRequest, "foreign_node_id must be a node_mix VPN server")
		return
	}

	var iranNode *models.Node
	if req.IranNodeID != nil && int64(*req.IranNodeID) > 0 {
		n, err := s.store.GetNodeByID(r.Context(), int64(*req.IranNodeID))
		if err != nil {
			writeError(w, http.StatusNotFound, "iran relay server not found")
			return
		}
		if !canAccessNode(admin, n.ID) {
			writeError(w, http.StatusForbidden, "iran node is outside your allowed scope")
			return
		}
		if n.NodeRole != models.NodeRoleMixel {
			writeError(w, http.StatusBadRequest, "iran_node_id must be a mixel Iran relay server")
			return
		}
		iranNode = n
	}

	plan, err := s.buildAutoConfigPlan(r.Context(), foreignNode, iranNode, profile)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to analyze configuration: "+err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"plan": plan})
}

func (s *Server) handleAutoConfigApply(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if admin.Role != models.RoleSuperAdmin && len(admin.Permissions.AllowedInbounds) > 0 {
		writeError(w, http.StatusForbidden, "cannot auto-create inbounds when restricted to specific allowed_inbounds")
		return
	}
	var req autoConfigApplyRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid auto-config apply request")
		return
	}

	profile := normalizeAutoConfigProfile(req.DesiredProfile)
	if profile == "" {
		writeError(w, http.StatusBadRequest, "desired_profile must be kernel_wireguard, amneziawg, vless_reality, or hybrid_wg_reality")
		return
	}
	for _, custom := range []struct {
		name string
		port *int
	}{
		{"primary_port", req.PrimaryPort},
		{"secondary_port", req.SecondaryPort},
		{"tunnel_listen_port", req.TunnelListenPort},
	} {
		if err := validateAutoConfigCustomPort(custom.name, custom.port); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if req.SecondaryPort != nil && profile != "hybrid_wg_reality" {
		writeError(w, http.StatusBadRequest, "secondary_port is only valid for the hybrid_wg_reality profile")
		return
	}
	if req.TunnelListenPort != nil && (req.IranNodeID == nil || int64(*req.IranNodeID) <= 0) {
		writeError(w, http.StatusBadRequest, "tunnel_listen_port requires iran_node_id")
		return
	}

	foreignNode, err := s.store.GetNodeByID(r.Context(), int64(req.ForeignNodeID))
	if err != nil {
		writeError(w, http.StatusNotFound, "foreign node not found")
		return
	}
	if !canAccessNode(admin, foreignNode.ID) {
		writeError(w, http.StatusForbidden, "foreign node is outside your allowed scope")
		return
	}
	if foreignNode.NodeRole == models.NodeRoleMixel {
		writeError(w, http.StatusBadRequest, "foreign_node_id must be a node_mix VPN server")
		return
	}

	var iranNode *models.Node
	if req.IranNodeID != nil && int64(*req.IranNodeID) > 0 {
		n, err := s.store.GetNodeByID(r.Context(), int64(*req.IranNodeID))
		if err != nil {
			writeError(w, http.StatusNotFound, "iran relay server not found")
			return
		}
		if !canAccessNode(admin, n.ID) {
			writeError(w, http.StatusForbidden, "iran node is outside your allowed scope")
			return
		}
		if n.NodeRole != models.NodeRoleMixel {
			writeError(w, http.StatusBadRequest, "iran_node_id must be a mixel Iran relay server")
			return
		}
		iranNode = n
	}

	plan, err := s.buildAutoConfigPlan(r.Context(), foreignNode, iranNode, profile)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to build auto-config plan: "+err.Error())
		return
	}
	if len(plan.RecommendedInbounds) == 0 {
		writeError(w, http.StatusInternalServerError, "auto-config plan produced no inbounds")
		return
	}
	if req.SecondaryPort != nil && len(plan.RecommendedInbounds) < 2 {
		writeError(w, http.StatusBadRequest, "secondary_port requires a profile with two inbounds")
		return
	}

	if req.MTU >= 576 && req.MTU <= 1500 {
		plan.OptimalMTU = req.MTU
	}
	dnsStr := strings.TrimSpace(req.DNS)
	if dnsStr == "" {
		dnsStr = strings.Join(plan.FastestDNS, ", ")
	}
	if req.PrimaryPort != nil {
		plan.RecommendedInbounds[0].ListenPort = *req.PrimaryPort
	}
	if req.SecondaryPort != nil {
		plan.RecommendedInbounds[1].ListenPort = *req.SecondaryPort
	}
	if req.RealitySNI != "" {
		for idx := range plan.RecommendedInbounds {
			if plan.RecommendedInbounds[idx].Protocol == "vless" {
				plan.RecommendedInbounds[idx].RealitySNI = strings.TrimSpace(req.RealitySNI)
			}
		}
	}

	hasTunnel := iranNode != nil && plan.RecommendedTunnel != nil
	tunnelListenPort := 0
	transportPort := 0
	if hasTunnel {
		tunnelListenPort = plan.RecommendedTunnel.ListenPort
		if req.TunnelListenPort != nil {
			tunnelListenPort = *req.TunnelListenPort
		}
		transportPort = plan.RecommendedTunnel.TransportPort
	}

	usedForeign, err := s.store.UsedPortsOnNode(r.Context(), foreignNode.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to check ports in use on foreign node: "+err.Error())
		return
	}
	usedIran := map[int]bool{}
	if iranNode != nil {
		usedIran, err = s.store.UsedPortsOnNode(r.Context(), iranNode.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to check ports in use on iran node: "+err.Error())
			return
		}
	}

	inboundPorts := make([]int, 0, len(plan.RecommendedInbounds))
	for _, rec := range plan.RecommendedInbounds {
		inboundPorts = append(inboundPorts, rec.ListenPort)
	}
	if err := validateAutoConfigSelectedPorts(inboundPorts, tunnelListenPort, hasTunnel, usedForeign, usedIran); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if hasTunnel {
		excluded := map[int]bool{tunnelListenPort: true}
		for _, p := range inboundPorts {
			excluded[p] = true
		}
		if !autoConfigPortInRange(transportPort) || usedForeign[transportPort] || usedIran[transportPort] || excluded[transportPort] {
			transportPort, err = pickAutoConfigTransportPort(usedIran, usedForeign, excluded)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "failed to allocate transport port: "+err.Error())
				return
			}
		}
		if err := validateAutoConfigTransportPort(transportPort, tunnelListenPort, inboundPorts, usedForeign, usedIran); err != nil {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		plan.RecommendedTunnel.ListenPort = tunnelListenPort
		plan.RecommendedTunnel.TargetPort = plan.RecommendedInbounds[0].ListenPort
		plan.RecommendedTunnel.TransportPort = transportPort
	}

	type preparedInbound struct {
		rec      autoConfigRecommendedInbound
		engine   string
		tag      string
		settings string
	}
	prepared := make([]preparedInbound, 0, len(plan.RecommendedInbounds))
	batchTags := map[string]bool{}
	for _, rec := range plan.RecommendedInbounds {
		settingsObj, err := buildAutoInboundSettings(rec, plan.OptimalMTU, dnsStr)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to generate inbound settings: "+err.Error())
			return
		}
		rawSettings, err := json.Marshal(settingsObj)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to encode inbound settings: "+err.Error())
			return
		}
		normalized, err := normalizeAndValidateInboundSettings(rec.Protocol, rawSettings)
		if err != nil {
			writeError(w, http.StatusBadRequest, "auto-generated settings invalid: "+err.Error())
			return
		}
		engine, err := database.EngineForProtocol(rec.Protocol)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		uniqueTag, err := s.uniqueAutoTag(r.Context(), foreignNode.ID, rec.Tag, batchTags)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to allocate inbound tag: "+err.Error())
			return
		}
		batchTags[uniqueTag] = true
		prepared = append(prepared, preparedInbound{rec: rec, engine: engine, tag: uniqueTag, settings: normalized})
	}

	autoHost := true
	if req.AutoCreateHost != nil {
		autoHost = *req.AutoCreateHost
	}

	var preparedTunnel *models.Tunnel
	if hasTunnel {
		mode := plan.RecommendedTunnel.Mode
		if norm := normalizeTunnelMode(req.TunnelMode); norm != "" {
			mode = norm
		}
		psk, err := autoConfigGeneratePSK(32)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to generate tunnel psk")
			return
		}
		primary := prepared[0]
		carryTCP := true
		carryUDP := isUDPInboundProto(primary.rec.Protocol)
		proto := "tcp"
		if carryUDP {
			proto = "both"
		}
		preset := "balanced"
		poolSize, chanSize, muxConns, noDelay, hbSec := defaultsForTunnelPreset(preset)
		tunName, err := s.uniqueAutoTunnelName(r.Context(), fmt.Sprintf("%s-%s", iranNode.Name, primary.tag))
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to allocate tunnel name: "+err.Error())
			return
		}
		preparedTunnel = &models.Tunnel{
			Name:          tunName,
			IranNodeID:    iranNode.ID,
			ForeignNodeID: foreignNode.ID,
			Engine:        "native",
			Mode:          mode,
			Protocol:      proto,
			ListenPort:    tunnelListenPort,
			TargetPort:    primary.rec.ListenPort,
			TransportPort: transportPort,
			MTU:           plan.OptimalMTU,
			KeepaliveSec:  25,
			PSK:           psk,
			Config: models.TunnelConfig{
				MuxConns:       muxConns,
				ObfsTLS:        mode == "wss" || mode == "wssmux" || mode == "stealth",
				CarryTCP:       carryTCP,
				CarryUDP:       carryUDP,
				Preset:         preset,
				ConnectionPool: poolSize,
				ChannelSize:    chanSize,
				NoDelay:        noDelay,
				HeartbeatSec:   hbSec,
				TargetHost:     resolveInboundTargetHost(primary.settings),
			},
			Enabled: true,
			Status:  "pending",
		}
	}

	rollback := &autoConfigRollback{}
	fail := func(status int, msg string) {
		if rbErr := s.rollbackAutoConfig(rollback); rbErr != nil {
			msg += "; rollback incomplete: " + rbErr.Error()
		}
		writeError(w, status, msg)
	}

	createdInbounds := make([]models.Inbound, 0, len(prepared))
	for _, prep := range prepared {
		inb := &models.Inbound{
			NodeID:       foreignNode.ID,
			Tag:          prep.tag,
			Protocol:     prep.rec.Protocol,
			Engine:       prep.engine,
			ListenPort:   prep.rec.ListenPort,
			SettingsJSON: prep.settings,
			Enabled:      true,
		}
		inbID, err := s.store.CreateInbound(r.Context(), inb)
		if err != nil {
			fail(http.StatusConflict, "failed to create inbound: "+err.Error())
			return
		}
		rollback.inboundIDs = append(rollback.inboundIDs, inbID)
		savedInb, err := s.store.GetInboundByID(r.Context(), inbID)
		if err != nil {
			fail(http.StatusInternalServerError, "failed to reload created inbound")
			return
		}
		createdInbounds = append(createdInbounds, *savedInb)
	}

	createdHosts := make([]models.InboundHost, 0, len(createdInbounds))
	var createdTunnel *models.Tunnel
	if preparedTunnel != nil {
		primaryInb := createdInbounds[0]
		preparedTunnel.InboundID = &primaryInb.ID
		if autoHost {
			h, hErr := s.store.CreateInboundHost(r.Context(), &models.InboundHost{
				InboundID: primaryInb.ID,
				Remark:    fmt.Sprintf("%s (%s Tunnel)", primaryInb.Tag, iranNode.Name),
				Address:   iranNode.Host,
				Port:      tunnelListenPort,
				Security:  "same",
				Enabled:   true,
			})
			if hErr != nil {
				fail(http.StatusInternalServerError, "failed to create managed host: "+hErr.Error())
				return
			}
			if h == nil {
				fail(http.StatusInternalServerError, "failed to create managed host: empty result")
				return
			}
			rollback.hostIDs = append(rollback.hostIDs, h.ID)
			preparedTunnel.Config.AutoHostID = h.ID
			createdHosts = append(createdHosts, *h)
		}
		savedTun, err := s.store.CreateTunnel(r.Context(), preparedTunnel)
		if err != nil {
			fail(http.StatusConflict, "failed to create tunnel: "+err.Error())
			return
		}
		if savedTun == nil {
			fail(http.StatusInternalServerError, "failed to create tunnel: empty result")
			return
		}
		rollback.tunnelID = savedTun.ID
		createdTunnel = savedTun
	} else if autoHost {
		for _, inb := range createdInbounds {
			h, hErr := s.store.CreateInboundHost(r.Context(), &models.InboundHost{
				InboundID: inb.ID,
				Remark:    fmt.Sprintf("%s (%s Direct)", inb.Tag, foreignNode.Name),
				Address:   foreignNode.Host,
				Port:      inb.ListenPort,
				Security:  "same",
				Enabled:   true,
			})
			if hErr != nil {
				fail(http.StatusInternalServerError, "failed to create direct host: "+hErr.Error())
				return
			}
			if h == nil {
				fail(http.StatusInternalServerError, "failed to create direct host: empty result")
				return
			}
			rollback.hostIDs = append(rollback.hostIDs, h.ID)
			createdHosts = append(createdHosts, *h)
		}
	}

	if createdTunnel != nil {
		s.pushTunnelSync(r.Context(), iranNode.ID, foreignNode.ID)
	}
	s.pushNodeSync(r.Context(), foreignNode.ID)

	if admin.Role != models.RoleSuperAdmin {
		for i := range createdInbounds {
			redactInboundSecrets(&createdInbounds[i])
		}
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"inbounds": createdInbounds,
		"tunnel":   createdTunnel,
		"hosts":    createdHosts,
		"plan":     plan,
	})
}

func (s *Server) buildAutoConfigPlan(ctx context.Context, foreignNode, iranNode *models.Node, profile string) (*autoConfigPlan, error) {
	usedForeign, err := s.store.UsedPortsOnNode(ctx, foreignNode.ID)
	if err != nil {
		return nil, err
	}
	candidatePorts := generateCandidatePorts(usedForeign, 6)
	if len(candidatePorts) < 2 {
		return nil, fmt.Errorf("no free candidate ports available on foreign node")
	}

	probeReq := netprobe.NetworkProbeRequest{
		CandidatePorts: candidatePorts,
		DNSServers:     []string{"1.1.1.1", "8.8.8.8", "9.9.9.9"},
		TimeoutMs:      1500,
	}
	if iranNode != nil {
		probeReq.PeerHost = iranNode.Host
	}

	probeSource := "unavailable"
	probeNote := "Target node agent is not connected, so no reachability probe was run; ports were validated against panel records only."
	var netRes netprobe.NetworkProbeResult
	if s.hub != nil && s.hub.IsNodeConnected(foreignNode.ID) {
		if res, err := s.hub.ProbeNetworkOnNode(ctx, foreignNode.ID, probeReq); err == nil {
			netRes = res
			probeSource = "node"
			probeNote = "Reachability, DNS, and free-port probes ran on the target node agent."
		} else {
			probeNote = "Node-side probe failed (" + err.Error() + "); ports were validated against panel records only."
		}
	}

	var iranNetRes netprobe.NetworkProbeResult
	if iranNode != nil && s.hub != nil && s.hub.IsNodeConnected(iranNode.ID) {
		iranReq := netprobe.NetworkProbeRequest{
			PeerHost:   foreignNode.Host,
			PeerPort:   443,
			DNSServers: []string{"1.1.1.1", "8.8.8.8"},
			TimeoutMs:  1500,
		}
		if res, err := s.hub.ProbeNetworkOnNode(ctx, iranNode.ID, iranReq); err == nil {
			iranNetRes = res
		}
	}

	fastestDNS := make([]string, 0, 2)
	for _, d := range netRes.DNSResults {
		if d.Reachable && len(fastestDNS) < 2 {
			fastestDNS = append(fastestDNS, d.Server)
		}
	}
	if len(fastestDNS) == 0 {
		fastestDNS = []string{"1.1.1.1", "8.8.8.8"}
	}

	selectedPorts := make([]int, 0, 2)
	seenPorts := map[int]bool{}
	for _, p := range netRes.FreePorts {
		if len(selectedPorts) >= 2 {
			break
		}
		if !autoConfigPortInRange(p) || usedForeign[p] || seenPorts[p] {
			continue
		}
		seenPorts[p] = true
		selectedPorts = append(selectedPorts, p)
	}
	for _, p := range candidatePorts {
		if len(selectedPorts) >= 2 {
			break
		}
		if usedForeign[p] || seenPorts[p] {
			continue
		}
		seenPorts[p] = true
		selectedPorts = append(selectedPorts, p)
	}
	if len(selectedPorts) < 2 {
		return nil, fmt.Errorf("no free candidate ports available on foreign node")
	}
	primaryPort := selectedPorts[0]
	secondaryPort := selectedPorts[1]

	tunnelMode := ""
	if iranNode != nil {
		tunnelMode = "tcpmux"
	}

	optimalMTU := computeOptimalMTU(profile, tunnelMode)

	realitySNI := "www.microsoft.com"
	realityRTT := 0
	realityProbed := false
	if profile == "vless_reality" || profile == "hybrid_wg_reality" {
		targets := []string{"www.microsoft.com:443", "www.apple.com:443", "www.cloudflare.com:443", "www.google.com:443"}
		var rResults []netprobe.RealityProbeResult
		if s.hub != nil && s.hub.IsNodeConnected(foreignNode.ID) {
			if res, err := s.hub.ProbeRealityOnNode(ctx, foreignNode.ID, targets, 0, 2000); err == nil {
				rResults = res
			}
		}
		for _, r := range rResults {
			if r.Reachable && r.TLS13 && r.H2 {
				realitySNI = r.Domain
				realityRTT = int(r.PingMs)
				realityProbed = true
				break
			}
		}
	}

	inbounds := make([]autoConfigRecommendedInbound, 0, 2)
	switch profile {
	case "kernel_wireguard":
		inbounds = append(inbounds, autoConfigRecommendedInbound{
			Tag:        "auto-wg",
			Protocol:   "wireguard",
			ListenPort: primaryPort,
			MTU:        optimalMTU,
			DNS:        strings.Join(fastestDNS, ", "),
		})
	case "amneziawg":
		inbounds = append(inbounds, autoConfigRecommendedInbound{
			Tag:        "auto-awg",
			Protocol:   "amneziawg",
			ListenPort: primaryPort,
			MTU:        optimalMTU,
			DNS:        strings.Join(fastestDNS, ", "),
		})
	case "vless_reality":
		inbounds = append(inbounds, autoConfigRecommendedInbound{
			Tag:        "auto-vless-reality",
			Protocol:   "vless",
			ListenPort: primaryPort,
			RealitySNI: realitySNI,
			RealityRTT: realityRTT,
		})
	case "hybrid_wg_reality":
		inbounds = append(inbounds,
			autoConfigRecommendedInbound{
				Tag:        "auto-awg-hybrid",
				Protocol:   "amneziawg",
				ListenPort: primaryPort,
				MTU:        optimalMTU,
				DNS:        strings.Join(fastestDNS, ", "),
			},
			autoConfigRecommendedInbound{
				Tag:        "auto-vless-reality",
				Protocol:   "vless",
				ListenPort: secondaryPort,
				RealitySNI: realitySNI,
				RealityRTT: realityRTT,
			},
		)
	}

	portExplanation := fmt.Sprintf("Selected port %d after checking existing inbounds and tunnels recorded for the node.", primaryPort)
	if probeSource == "node" {
		portExplanation = fmt.Sprintf("Selected clean non-conflicting port %d verified on the target node and against existing node inbounds and tunnels.", primaryPort)
	}
	dnsExplanation := fmt.Sprintf("Using default DNS resolvers (%s); no node-side DNS probe result was available.", strings.Join(fastestDNS, ", "))
	if probeSource == "node" && len(netRes.DNSResults) > 0 {
		dnsExplanation = fmt.Sprintf("Selected fastest responsive DNS resolvers (%s) based on node-side latency probes.", strings.Join(fastestDNS, ", "))
	}
	explanations := map[string]string{
		"port":  portExplanation,
		"mtu":   fmt.Sprintf("Set optimal MTU to %d bytes for %s to prevent fragmentation.", optimalMTU, profile),
		"dns":   dnsExplanation,
		"probe": probeNote,
	}

	var recTunnel *autoConfigRecommendedTunnel
	var iranIDPtr *int64
	iranName := ""
	if iranNode != nil {
		id := iranNode.ID
		iranIDPtr = &id
		iranName = iranNode.Name
		usedIran, err := s.store.UsedPortsOnNode(ctx, iranNode.ID)
		if err != nil {
			return nil, fmt.Errorf("check ports in use on iran node: %w", err)
		}
		iranPort := primaryPort
		if usedIran[iranPort] {
			cands := generateCandidatePorts(usedIran, 2)
			if len(cands) == 0 {
				return nil, fmt.Errorf("no free tunnel listen port available on iran node")
			}
			iranPort = cands[0]
		}
		excluded := map[int]bool{iranPort: true, primaryPort: true, secondaryPort: true}
		tp, err := pickAutoConfigTransportPort(usedIran, usedForeign, excluded)
		if err != nil {
			return nil, fmt.Errorf("allocate transport port: %w", err)
		}
		recTunnel = &autoConfigRecommendedTunnel{
			Name:          fmt.Sprintf("%s-to-%s", iranNode.Name, foreignNode.Name),
			IranNodeID:    iranNode.ID,
			IranNodeName:  iranNode.Name,
			Mode:          tunnelMode,
			ListenPort:    iranPort,
			TargetPort:    primaryPort,
			TransportPort: tp,
			MTU:           optimalMTU,
			KeepaliveSec:  25,
			MuxConns:      4,
			ObfsTLS:       tunnelMode == "tcp_mux",
			MeasuredRTTMs: iranNetRes.PeerRTTMs,
		}
		explanations["tunnel"] = fmt.Sprintf("Recommended %s tunnel from %s to %s with MTU %d and automatic Managed Host creation.", tunnelMode, iranNode.Name, foreignNode.Name, optimalMTU)
	}
	if profile == "vless_reality" || profile == "hybrid_wg_reality" {
		if realityProbed {
			explanations["reality"] = fmt.Sprintf("Selected %s as TLS 1.3 + HTTP/2 Reality camouflage target based on node-side probe (ping %dms).", realitySNI, realityRTT)
		} else {
			explanations["reality"] = fmt.Sprintf("Using default Reality camouflage target %s; no node-side Reality probe result was available.", realitySNI)
		}
	}

	dnsProbes := netRes.DNSResults
	if dnsProbes == nil {
		dnsProbes = []netprobe.DNSProbeResult{}
	}
	return &autoConfigPlan{
		DesiredProfile:      profile,
		ForeignNodeID:       foreignNode.ID,
		ForeignNodeName:     foreignNode.Name,
		ForeignNodeHost:     foreignNode.Host,
		IranNodeID:          iranIDPtr,
		IranNodeName:        iranName,
		OptimalMTU:          optimalMTU,
		FastestDNS:          fastestDNS,
		DNSProbes:           dnsProbes,
		ProbeSource:         probeSource,
		RecommendedInbounds: inbounds,
		RecommendedTunnel:   recTunnel,
		Explanations:        explanations,
	}, nil
}

func normalizeAutoConfigProfile(raw string) string {
	switch strings.TrimSpace(strings.ToLower(raw)) {
	case "kernel_wireguard", "amneziawg", "vless_reality", "hybrid_wg_reality":
		return strings.TrimSpace(strings.ToLower(raw))
	default:
		return ""
	}
}

func computeOptimalMTU(profile, tunnelMode string) int {
	switch tunnelMode {
	case "tcpmux", "tcp_mux", "tcp", "ws", "wss", "wsmux", "wssmux", "stealth", "faketcp":
		return 1280
	case "udp_kcp", "udp_reverse", "udp_direct", "direct":
		return 1340
	}
	switch profile {
	case "amneziawg", "hybrid_wg_reality":
		return 1380
	default:
		return 1420
	}
}

func generateCandidatePorts(used map[int]bool, count int) []int {
	out := make([]int, 0, count)
	seen := make(map[int]bool)
	for attempts := 0; attempts < 200 && len(out) < count; attempts++ {
		n, err := rand.Int(rand.Reader, big.NewInt(35000))
		if err != nil {
			continue
		}
		p := int(n.Int64()) + 15000
		if used[p] || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	for p := 51820; len(out) < count && p < 60000; p++ {
		if !used[p] && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func buildAutoInboundSettings(rec autoConfigRecommendedInbound, mtu int, dns string) (any, error) {
	switch rec.Protocol {
	case "wireguard":
		priv, pub, _, err := generateWireGuardKeypair()
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"interface_name": fmt.Sprintf("wg%d", rec.ListenPort%900+10),
			"address_cidr":   fmt.Sprintf("10.%d.0.1/24", (rec.ListenPort%200)+20),
			"private_key":    priv,
			"public_key":     pub,
			"mtu":            mtu,
			"dns":            dns,
		}, nil
	case "amneziawg":
		priv, pub, _, err := generateWireGuardKeypair()
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"interface_name": fmt.Sprintf("awg%d", rec.ListenPort%900+10),
			"address_cidr":   fmt.Sprintf("10.%d.0.1/24", (rec.ListenPort%200)+20),
			"private_key":    priv,
			"public_key":     pub,
			"mtu":            mtu,
			"dns":            dns,
			"amnezia": map[string]any{
				"jc":   4,
				"jmin": 40,
				"jmax": 70,
				"s1":   32,
				"s2":   64,
				"h1":   100101,
				"h2":   200202,
				"h3":   300303,
				"h4":   400404,
			},
		}, nil
	case "vless":
		priv, pub, shortID, err := generateRealityKeypair()
		if err != nil {
			return nil, err
		}
		sni := strings.TrimSpace(rec.RealitySNI)
		if sni == "" {
			sni = "www.microsoft.com"
		}
		return xray.InboundSettings{
			Decryption: "none",
			Flow:       "xtls-rprx-vision",
			Stream: xray.StreamSettings{
				Network:  "raw",
				Security: "reality",
				Reality: xray.RealitySettings{
					Show:        false,
					Dest:        sni + ":443",
					Xver:        0,
					ServerNames: []string{sni},
					PrivateKey:  priv,
					PublicKey:   pub,
					ShortIds:    []string{shortID},
					SpiderX:     "/",
					Fingerprint: "chrome",
				},
			},
			Sniffing: xray.SniffingSettings{
				Enabled:      true,
				DestOverride: []string{"http", "tls", "quic"},
			},
		}, nil
	default:
		return map[string]any{}, nil
	}
}

func autoConfigPortInRange(port int) bool {
	return port >= 1 && port <= 65535
}

func validateAutoConfigCustomPort(name string, port *int) error {
	if port == nil {
		return nil
	}
	if !autoConfigPortInRange(*port) {
		return fmt.Errorf("%s must be between 1 and 65535", name)
	}
	return nil
}

func validateAutoConfigSelectedPorts(inboundPorts []int, tunnelListenPort int, hasTunnel bool, usedForeign, usedIran map[int]bool) error {
	seen := map[int]bool{}
	for _, p := range inboundPorts {
		if !autoConfigPortInRange(p) {
			return fmt.Errorf("inbound listen port %d must be between 1 and 65535", p)
		}
		if seen[p] {
			return fmt.Errorf("generated inbounds must not share listen port %d", p)
		}
		seen[p] = true
		if usedForeign[p] {
			return fmt.Errorf("port %d is already in use on the foreign node", p)
		}
	}
	if hasTunnel {
		if !autoConfigPortInRange(tunnelListenPort) {
			return fmt.Errorf("tunnel listen port %d must be between 1 and 65535", tunnelListenPort)
		}
		if usedIran[tunnelListenPort] {
			return fmt.Errorf("port %d is already in use on the iran node", tunnelListenPort)
		}
	}
	return nil
}

func validateAutoConfigTransportPort(transportPort, tunnelListenPort int, inboundPorts []int, usedForeign, usedIran map[int]bool) error {
	if !autoConfigPortInRange(transportPort) {
		return fmt.Errorf("transport port %d must be between 1 and 65535", transportPort)
	}
	if transportPort == tunnelListenPort {
		return fmt.Errorf("transport port %d conflicts with the tunnel listen port", transportPort)
	}
	for _, p := range inboundPorts {
		if transportPort == p {
			return fmt.Errorf("transport port %d conflicts with a generated inbound port", transportPort)
		}
	}
	if usedForeign[transportPort] {
		return fmt.Errorf("transport port %d is already in use on the foreign node", transportPort)
	}
	if usedIran[transportPort] {
		return fmt.Errorf("transport port %d is already in use on the iran node", transportPort)
	}
	return nil
}

func pickAutoConfigTransportPort(usedIran, usedForeign, excluded map[int]bool) (int, error) {
	for i := 0; i < 64; i++ {
		n, err := rand.Int(rand.Reader, big.NewInt(25000))
		if err != nil {
			return 0, err
		}
		p := int(n.Int64()) + 30000
		if usedIran[p] || usedForeign[p] || excluded[p] {
			continue
		}
		return p, nil
	}
	for p := 30000; p < 55000; p++ {
		if usedIran[p] || usedForeign[p] || excluded[p] {
			continue
		}
		return p, nil
	}
	return 0, errors.New("no free transport port found")
}

type autoConfigRollback struct {
	inboundIDs []int64
	hostIDs    []string
	tunnelID   int64
}

func (s *Server) rollbackAutoConfig(rb *autoConfigRollback) error {
	if rb == nil || (rb.tunnelID == 0 && len(rb.hostIDs) == 0 && len(rb.inboundIDs) == 0) {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var errs []string
	if rb.tunnelID > 0 {
		if err := s.store.DeleteTunnel(ctx, rb.tunnelID); err != nil && !errors.Is(err, database.ErrNotFound) {
			errs = append(errs, fmt.Sprintf("delete tunnel %d: %v", rb.tunnelID, err))
		}
	}
	for i := len(rb.hostIDs) - 1; i >= 0; i-- {
		if err := s.store.DeleteInboundHost(ctx, rb.hostIDs[i]); err != nil && !errors.Is(err, database.ErrNotFound) {
			errs = append(errs, fmt.Sprintf("delete host %s: %v", rb.hostIDs[i], err))
		}
	}
	for i := len(rb.inboundIDs) - 1; i >= 0; i-- {
		if err := s.store.DeleteInbound(ctx, rb.inboundIDs[i]); err != nil && !errors.Is(err, database.ErrNotFound) {
			errs = append(errs, fmt.Sprintf("delete inbound %d: %v", rb.inboundIDs[i], err))
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func (s *Server) uniqueAutoTag(ctx context.Context, nodeID int64, base string, batchTaken map[string]bool) (string, error) {
	existing, err := s.store.ListInbounds(ctx, nodeID)
	if err != nil {
		return "", err
	}
	taken := make(map[string]bool, len(existing)+len(batchTaken))
	for _, inb := range existing {
		taken[inb.Tag] = true
	}
	for tag := range batchTaken {
		taken[tag] = true
	}
	if !taken[base] {
		return base, nil
	}
	for i := 2; i < 100; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if !taken[cand] {
			return cand, nil
		}
	}
	return "", fmt.Errorf("no free inbound tag derived from %s", base)
}

func (s *Server) uniqueAutoTunnelName(ctx context.Context, base string) (string, error) {
	existing, err := s.store.ListTunnels(ctx, 0)
	if err != nil {
		return "", err
	}
	taken := make(map[string]bool, len(existing))
	for _, t := range existing {
		taken[t.Name] = true
	}
	if !taken[base] {
		return base, nil
	}
	for i := 2; i < 100; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if !taken[cand] {
			return cand, nil
		}
	}
	return "", fmt.Errorf("no free tunnel name derived from %s", base)
}
