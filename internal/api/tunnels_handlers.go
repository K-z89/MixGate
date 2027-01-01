package api

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strconv"
	"strings"

	"mixgate/internal/agenthub"
	"mixgate/internal/crypto"
	"mixgate/internal/database"
	"mixgate/internal/middleware"
	"mixgate/internal/models"
	"mixgate/internal/tunnelengine"
	"mixgate/internal/tunnelengine/external"
)

type tunnelInboundPayload struct {
	InboundID  flexInt64 `json:"inbound_id"`
	Domain     string    `json:"domain"`
	ListenPort int       `json:"listen_port"`
	TargetPort int       `json:"target_port"`
}

type tunnelPayload struct {
	Name                     string                  `json:"name"`
	IranNodeID               flexInt64               `json:"iran_node_id"`
	ForeignNodeID            flexInt64               `json:"foreign_node_id"`
	InboundID                *flexInt64              `json:"inbound_id"`
	Inbounds                 *[]tunnelInboundPayload `json:"inbounds"`
	Engine                   string                  `json:"engine"`
	Mode                     string                  `json:"mode"`
	Protocol                 string                  `json:"protocol"`
	CarryTCP                 *bool                   `json:"carry_tcp"`
	CarryUDP                 *bool                   `json:"carry_udp"`
	Preset                   string                  `json:"preset"`
	ListenPort               int                     `json:"listen_port"`
	TargetHost               string                  `json:"target_host"`
	TargetPort               int                     `json:"target_port"`
	TransportPort            int                     `json:"transport_port"`
	MTU                      int                     `json:"mtu"`
	KeepaliveSec             int                     `json:"keepalive_sec"`
	HeartbeatSec             int                     `json:"heartbeat_sec"`
	MuxConns                 int                     `json:"mux_conns"`
	ConnectionPool           int                     `json:"connection_pool"`
	ChannelSize              int                     `json:"channel_size"`
	NoDelay                  *bool                   `json:"nodelay"`
	ObfsTLS                  *bool                   `json:"obfs_tls"`
	WSPath                   string                  `json:"ws_path"`
	TrafficLimitBytes        *int64                  `json:"traffic_limit_bytes"`
	FallbackMode             string                  `json:"fallback_mode"`
	NoisePrivateKey          string                  `json:"noise_private_key"`
	NoisePublicKey           string                  `json:"noise_public_key"`
	TLSCertPath              string                  `json:"tls_cert_path"`
	TLSKeyPath               string                  `json:"tls_key_path"`
	SNI                      string                  `json:"sni"`
	AggressivePool           *bool                   `json:"aggressive_pool"`
	MuxVersion               int                     `json:"mux_version"`
	MuxFrameSize             int                     `json:"mux_framesize"`
	MuxReceiveBuffer         int                     `json:"mux_recievebuffer"`
	MuxStreamBuffer          int                     `json:"mux_streambuffer"`
	MSS                      int                     `json:"mss"`
	SoRcvBuf                 int                     `json:"so_rcvbuf"`
	SoSndBuf                 int                     `json:"so_sndbuf"`
	DialTimeout              int                     `json:"dial_timeout"`
	RetryInterval            int                     `json:"retry_interval"`
	GamingStability          *bool                   `json:"gaming_stability"`
	GamingDupFactor          int                     `json:"gaming_dup_factor"`
	SendProxyProtocol        *bool                   `json:"send_proxy_protocol"`
	ProxyProtocolVersion     int                     `json:"proxy_protocol_version"`
	SyncInboundProxyProtocol bool                    `json:"sync_inbound_proxy_protocol"`
	Enabled                  *bool                   `json:"enabled"`
	AutoCreateHost           bool                    `json:"auto_create_host"`
}

func (s *Server) handleListTunnels(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	var nodeID int64
	if raw := strings.TrimSpace(r.URL.Query().Get("node_id")); raw != "" {
		if parsed, err := strconv.ParseInt(raw, 10, 64); err == nil && parsed > 0 {
			nodeID = parsed
		}
	}
	if nodeID > 0 && !canAccessNode(admin, nodeID) {
		writeError(w, http.StatusForbidden, "node is outside your allowed scope")
		return
	}

	tunnels, err := s.store.ListTunnels(r.Context(), nodeID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load tunnels")
		return
	}
	if admin.Role != models.RoleSuperAdmin {
		tunnels = filterTunnelsForAdmin(admin, tunnels)
	}
	for i := range tunnels {
		normalizeLoadedTunnelConfig(&tunnels[i])
	}
	page, ok := paginateList(w, r, tunnels)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tunnels": page})
}

func canAccessTunnelLinks(admin *models.Admin, tun *models.Tunnel) bool {
	if tun == nil {
		return false
	}
	for _, link := range tun.Inbounds {
		if !canAccessInboundID(admin, link.InboundID, tun.ForeignNodeID) {
			return false
		}
	}
	return true
}

func validTunnelDomain(raw string) bool {
	d := strings.TrimSpace(strings.ToLower(raw))
	if d == "" {
		return true
	}
	d = strings.TrimPrefix(d, "*.")
	if len(d) > 253 || !strings.Contains(d, ".") || strings.HasPrefix(d, ".") || strings.HasSuffix(d, ".") {
		return false
	}
	for _, label := range strings.Split(d, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

func normalizeLoadedTunnelConfig(t *models.Tunnel) {
	if strings.TrimSpace(t.Engine) == "" {
		t.Engine = "native"
	}
	if !t.Config.CarryTCP && !t.Config.CarryUDP {
		switch t.Protocol {
		case "udp":
			t.Config.CarryUDP = true
		case "both":
			t.Config.CarryTCP = true
			t.Config.CarryUDP = true
		default:
			t.Config.CarryTCP = true
		}
	}
	if t.Config.Preset == "" {
		t.Config.Preset = "balanced"
	}
	if t.Config.GamingStability && t.Config.GamingDupFactor != 2 && t.Config.GamingDupFactor != 3 {
		t.Config.GamingDupFactor = 2
	}
	if !t.Config.GamingStability {
		t.Config.GamingDupFactor = 0
	}
}

func tunnelLinkHostAddress(link models.TunnelInboundLink, iranNode *models.Node) string {
	if strings.TrimSpace(link.Domain) != "" {
		return strings.TrimSpace(link.Domain)
	}
	return iranNode.Host
}

func (s *Server) ensureTunnelLinkHosts(ctx context.Context, tun *models.Tunnel, iranNode *models.Node) *models.InboundHost {
	var firstHost *models.InboundHost
	for i, link := range tun.Inbounds {
		address := tunnelLinkHostAddress(link, iranNode)
		remark := fmt.Sprintf("%s (%s Tunnel)", link.InboundTag, iranNode.Name)
		if i == 0 && tun.Config.AutoHostID != "" {
			if host, hErr := s.store.GetInboundHostByID(ctx, tun.Config.AutoHostID); hErr == nil && host != nil {
				host.InboundID = link.InboundID
				host.Remark = remark
				host.Address = address
				host.Port = link.ListenPort
				host.Enabled = tun.Enabled
				_ = s.store.UpdateInboundHost(ctx, host)
				firstHost = host
				continue
			}
		}
		existingHosts, _ := s.store.ListInboundHosts(ctx, link.InboundID)
		found := false
		for _, h := range existingHosts {
			if h.Port == link.ListenPort && h.Address == address && h.Remark == remark {
				found = true
				if i == 0 {
					hCopy := h
					firstHost = &hCopy
					tun.Config.AutoHostID = h.ID
				}
				break
			}
		}
		if found {
			continue
		}
		host, hErr := s.store.CreateInboundHost(ctx, &models.InboundHost{
			InboundID: link.InboundID,
			Remark:    remark,
			Address:   address,
			Port:      link.ListenPort,
			Security:  "same",
			Enabled:   tun.Enabled,
		})
		if hErr == nil && host != nil && i == 0 {
			firstHost = host
			tun.Config.AutoHostID = host.ID
		}
	}
	return firstHost
}

func (s *Server) syncTunnelLinksProxyProtocol(ctx context.Context, tun *models.Tunnel) {
	for _, link := range tun.Inbounds {
		inb, err := s.store.GetInboundByID(ctx, link.InboundID)
		if err != nil || inb == nil || inb.Engine != "xray" {
			continue
		}
		if inb.AcceptProxyProtocol != tun.SendProxyProtocol {
			inb.AcceptProxyProtocol = tun.SendProxyProtocol
			if uErr := s.store.UpdateInbound(ctx, inb); uErr == nil && s.hub != nil {
				_ = s.hub.PushSyncState(ctx, inb.NodeID)
			}
		}
	}
}

func (s *Server) handleCreateTunnel(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var req tunnelPayload
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid tunnel payload")
		return
	}

	tun, iranNode, inb, statusCode, errMsg := s.validateAndBuildTunnel(r.Context(), nil, req)
	if errMsg != "" {
		writeError(w, statusCode, errMsg)
		return
	}
	if !canAccessTunnel(admin, tun) || !canAccessTunnelLinks(admin, tun) || (inb != nil && !canAccessInbound(admin, inb)) {
		writeError(w, http.StatusForbidden, "tunnel nodes or inbound are outside your allowed scope")
		return
	}

	psk, err := crypto.RandomTokenHex(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate tunnel psk")
		return
	}
	tun.PSK = psk

	var createdHost *models.InboundHost
	if req.AutoCreateHost && len(tun.Inbounds) > 0 {
		createdHost = s.ensureTunnelLinkHosts(r.Context(), tun, iranNode)
	}

	saved, err := s.store.CreateTunnel(r.Context(), tun)
	if err != nil {
		if createdHost != nil {
			_ = s.store.DeleteInboundHost(r.Context(), createdHost.ID)
		}
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			writeError(w, http.StatusConflict, "tunnel name already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to create tunnel: "+err.Error())
		return
	}

	if req.SyncInboundProxyProtocol {
		s.syncTunnelLinksProxyProtocol(r.Context(), saved)
	}

	syncResult := s.pushTunnelSync(r.Context(), saved.IranNodeID, saved.ForeignNodeID)
	normalizeLoadedTunnelConfig(saved)
	writeJSON(w, http.StatusCreated, map[string]any{
		"tunnel":    saved,
		"auto_host": createdHost,
		"sync":      syncResult,
	})
}

func (s *Server) handleUpdateTunnel(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid tunnel id")
		return
	}

	existing, err := s.store.GetTunnelByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "tunnel not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load tunnel")
		return
	}
	if !canAccessTunnel(admin, existing) {
		writeError(w, http.StatusForbidden, "tunnel is outside your allowed scope")
		return
	}

	var req tunnelPayload
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid tunnel payload")
		return
	}

	tun, iranNode, inb, statusCode, errMsg := s.validateAndBuildTunnel(r.Context(), existing, req)
	if errMsg != "" {
		writeError(w, statusCode, errMsg)
		return
	}
	if !canAccessTunnel(admin, tun) || !canAccessTunnelLinks(admin, tun) || (inb != nil && !canAccessInbound(admin, inb)) {
		writeError(w, http.StatusForbidden, "tunnel nodes or inbound are outside your allowed scope")
		return
	}
	tun.ID = existing.ID
	tun.PSKEnc = existing.PSKEnc
	tun.PSK = ""
	tun.Config.AutoHostID = existing.Config.AutoHostID

	if req.AutoCreateHost && len(tun.Inbounds) > 0 {
		s.ensureTunnelLinkHosts(r.Context(), tun, iranNode)
	}

	saved, err := s.store.UpdateTunnel(r.Context(), tun)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			writeError(w, http.StatusConflict, "tunnel name already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to update tunnel")
		return
	}

	if req.SyncInboundProxyProtocol {
		s.syncTunnelLinksProxyProtocol(r.Context(), saved)
	}

	syncResult := s.pushTunnelSync(r.Context(), saved.IranNodeID, saved.ForeignNodeID)
	if existing.IranNodeID != saved.IranNodeID || existing.ForeignNodeID != saved.ForeignNodeID {
		s.pushTunnelSync(r.Context(), existing.IranNodeID, existing.ForeignNodeID)
	}
	normalizeLoadedTunnelConfig(saved)
	writeJSON(w, http.StatusOK, map[string]any{"tunnel": saved, "sync": syncResult})
}

func (s *Server) handleToggleTunnel(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid tunnel id")
		return
	}
	existing, err := s.store.GetTunnelByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "tunnel not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load tunnel")
		return
	}
	if !canAccessTunnel(admin, existing) {
		writeError(w, http.StatusForbidden, "tunnel is outside your allowed scope")
		return
	}

	nextEnabled := !existing.Enabled
	if err := s.store.SetTunnelEnabled(r.Context(), id, nextEnabled); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to toggle tunnel")
		return
	}
	if existing.Config.AutoHostID != "" {
		if host, hErr := s.store.GetInboundHostByID(r.Context(), existing.Config.AutoHostID); hErr == nil {
			host.Enabled = nextEnabled
			_ = s.store.UpdateInboundHost(r.Context(), host)
		}
	}

	s.pushTunnelSync(r.Context(), existing.IranNodeID, existing.ForeignNodeID)
	writeJSON(w, http.StatusOK, map[string]any{"enabled": nextEnabled})
}

func (s *Server) handleTestTunnel(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid tunnel id")
		return
	}
	tun, err := s.store.GetTunnelByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "tunnel not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load tunnel")
		return
	}
	if !canAccessTunnel(admin, tun) {
		writeError(w, http.StatusForbidden, "tunnel is outside your allowed scope")
		return
	}
	normalizeLoadedTunnelConfig(tun)

	reqPorts := tunnelengine.RequiredIranPorts(agenthub.SyncTunnelItem{
		Engine:        tun.Engine,
		Mode:          tun.Mode,
		Protocol:      tun.Protocol,
		CarryTCP:      tun.Config.CarryTCP,
		CarryUDP:      tun.Config.CarryUDP,
		ListenPort:    tun.ListenPort,
		TransportPort: tun.TransportPort,
	})

	if s.hub == nil || !s.hub.IsNodeConnected(tun.IranNodeID) {
		writeJSON(w, http.StatusOK, map[string]any{
			"reachable":        false,
			"target_port_open": false,
			"latency_ms":       0,
			"jitter_ms":        0,
			"packet_loss":      100,
			"error":            "Iran relay (mixel) is offline",
			"detail":           "Iran relay (mixel) is currently offline and cannot probe this tunnel.",
			"iran_error":       "Iran relay (mixel) is offline",
			"foreign_error":    tun.ForeignError,
			"required_ports":   reqPorts,
			"tunnel":           tun,
		})
		return
	}

	res, testErr := s.hub.TestTunnelOnNode(r.Context(), tun.IranNodeID, tun.ID, 5000)
	if testErr != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"reachable":        false,
			"target_port_open": false,
			"latency_ms":       0,
			"jitter_ms":        0,
			"packet_loss":      100,
			"error":            testErr.Error(),
			"detail":           testErr.Error(),
			"iran_error":       testErr.Error(),
			"foreign_error":    tun.ForeignError,
			"required_ports":   reqPorts,
			"tunnel":           tun,
		})
		return
	}

	status := tunnelengine.ClassifyHealth(res.PacketLoss, res.Reachable)
	errText := res.Error
	if res.Reachable && res.TargetPortOpen && status == "up" {
		errText = ""
	} else if res.Reachable && !res.TargetPortOpen && errText == "" {
		errText = fmt.Sprintf("target port %d is not open on Kharej", tun.TargetPort)
	}
	_ = s.store.UpdateTunnelRoleTelemetry(r.Context(), tun.ID, "iran", status, res.LatencyMs, res.PacketLoss, tun.RxBytes, tun.TxBytes, tun.ActiveConns, errText)
	updated, _ := s.store.GetTunnelByID(r.Context(), tun.ID)
	if updated != nil {
		normalizeLoadedTunnelConfig(updated)
	}

	foreignErr := tun.ForeignError
	if status == "up" && errText == "" {
		foreignErr = ""
	}

	portsOut := res.RequiredPorts
	if len(portsOut) == 0 {
		portsOut = reqPorts
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"reachable":        res.Reachable,
		"target_port_open": res.TargetPortOpen,
		"latency_ms":       res.LatencyMs,
		"jitter_ms":        res.JitterMs,
		"packet_loss":      res.PacketLoss,
		"error":            errText,
		"detail":           res.Detail,
		"iran_error":       errText,
		"foreign_error":    foreignErr,
		"required_ports":   portsOut,
		"tunnel":           updated,
	})
}

func (s *Server) handleDeleteTunnel(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid tunnel id")
		return
	}
	existing, err := s.store.GetTunnelByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "tunnel not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load tunnel")
		return
	}
	if !canAccessTunnel(admin, existing) {
		writeError(w, http.StatusForbidden, "tunnel is outside your allowed scope")
		return
	}

	if existing.Config.AutoHostID != "" {
		_ = s.store.DeleteInboundHost(r.Context(), existing.Config.AutoHostID)
	}
	if err := s.store.DeleteTunnel(r.Context(), id); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete tunnel")
		return
	}

	s.pushTunnelSync(r.Context(), existing.IranNodeID, existing.ForeignNodeID)
	writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
}

func normalizeTunnelEngine(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "native":
		return "native"
	case "backhaul":
		return "backhaul"
	case "rathole":
		return "rathole"
	case "gost", "gost3", "gostv3":
		return "gost"
	case "udp2raw", "faketcp":
		return "udp2raw"
	default:
		return ""
	}
}

func normalizeTunnelModeForEngine(engine, raw string) string {
	m := strings.TrimSpace(strings.ToLower(raw))
	switch engine {
	case "backhaul":
		switch m {
		case "", "tcpmux", "tcp_mux":
			return "tcpmux"
		case "tcp", "udp", "ws", "wsmux", "wss", "wssmux":
			return m
		default:
			return ""
		}
	case "rathole":
		switch m {
		case "", "noise":
			return "noise"
		case "tcp", "tls", "websocket":
			return m
		case "ws":
			return "websocket"
		default:
			return ""
		}
	case "udp2raw":
		switch m {
		case "", "faketcp":
			return "faketcp"
		default:
			return ""
		}
	case "gost":
		switch m {
		case "", "relay+mwss":
			return "relay+mwss"
		case "relay+tcp", "relay+tls", "relay+ws", "relay+wss", "relay+kcp", "relay+quic", "relay+grpc", "relay+h2", "direct":
			return m
		default:
			return ""
		}
	default:
		return normalizeTunnelMode(m)
	}
}

func normalizeTunnelMode(raw string) string {
	switch strings.TrimSpace(strings.ToLower(raw)) {
	case "tcp":
		return "tcp"
	case "tcpmux", "tcp_mux", "faketcp":
		return "tcpmux"
	case "ws":
		return "ws"
	case "wss":
		return "wss"
	case "wsmux":
		return "wsmux"
	case "wssmux":
		return "wssmux"
	case "stealth":
		return "stealth"
	case "udp":
		return "udp"
	case "udp_kcp", "kcp", "udp_reverse":
		return "udp_kcp"
	case "udp_quic", "quic":
		return "udp_quic"
	case "icmp":
		return "icmp"
	case "direct", "udp_direct":
		return "direct"
	default:
		return ""
	}
}

func isUDPInboundProto(proto string) bool {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "wireguard", "amneziawg", "hysteria2":
		return true
	default:
		return false
	}
}

func normalizeTunnelPreset(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "turbo", "aggressive", "throughput", "balanced":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "balanced"
	}
}

func defaultsForTunnelPreset(preset string) (poolSize, chanSize, muxConns int, noDelay bool, heartbeatSec int) {
	switch normalizeTunnelPreset(preset) {
	case "turbo":
		return 8, 512, 4, true, 10
	case "aggressive":
		return 16, 1024, 6, true, 8
	case "throughput":
		return 8, 1024, 4, false, 25
	default:
		return 4, 256, 2, true, 20
	}
}

func resolveInboundTargetHost(settingsJSON string) string {
	if strings.TrimSpace(settingsJSON) == "" {
		return "127.0.0.1"
	}
	var obj struct {
		ListenIP string `json:"listen_ip"`
	}
	if err := json.Unmarshal([]byte(settingsJSON), &obj); err == nil {
		ip := strings.TrimSpace(obj.ListenIP)
		if ip != "" && ip != "0.0.0.0" && ip != "::" {
			return ip
		}
	}
	return "127.0.0.1"
}

func (s *Server) validateAndBuildTunnel(
	ctx context.Context,
	existing *models.Tunnel,
	req tunnelPayload,
) (*models.Tunnel, *models.Node, *models.Inbound, int, string) {
	name := strings.TrimSpace(req.Name)
	if name == "" && existing != nil {
		name = existing.Name
	}
	if name == "" || len(name) > 80 {
		return nil, nil, nil, http.StatusBadRequest, "tunnel name is required (max 80 chars)"
	}

	iranNodeID := int64(req.IranNodeID)
	if iranNodeID <= 0 && existing != nil {
		iranNodeID = existing.IranNodeID
	}
	foreignNodeID := int64(req.ForeignNodeID)
	if foreignNodeID <= 0 && existing != nil {
		foreignNodeID = existing.ForeignNodeID
	}
	if iranNodeID <= 0 || foreignNodeID <= 0 {
		return nil, nil, nil, http.StatusBadRequest, "iran_node_id and foreign_node_id are required"
	}
	if iranNodeID == foreignNodeID {
		return nil, nil, nil, http.StatusBadRequest, "iran_node_id and foreign_node_id must be different servers"
	}

	iranNode, err := s.store.GetNodeByID(ctx, iranNodeID)
	if err != nil {
		return nil, nil, nil, http.StatusNotFound, "iran relay server not found"
	}
	if iranNode.NodeRole != models.NodeRoleMixel {
		return nil, nil, nil, http.StatusBadRequest, "iran_node_id must be a mixel Iran relay server"
	}

	foreignNode, err := s.store.GetNodeByID(ctx, foreignNodeID)
	if err != nil {
		return nil, nil, nil, http.StatusNotFound, "foreign node server not found"
	}
	if foreignNode.NodeRole != models.NodeRoleMix {
		return nil, nil, nil, http.StatusBadRequest, "foreign_node_id must be a node_mix VPN node server"
	}

	engine := normalizeTunnelEngine(req.Engine)
	if strings.TrimSpace(req.Engine) == "" && existing != nil && existing.Engine != "" {
		engine = normalizeTunnelEngine(existing.Engine)
	}
	if engine == "" {
		return nil, nil, nil, http.StatusBadRequest, "engine must be native, backhaul, rathole, gost, or udp2raw"
	}

	rawMode := strings.TrimSpace(req.Mode)
	if rawMode == "" {
		if existing != nil && existing.Engine == engine {
			rawMode = existing.Mode
		} else {
			switch engine {
			case "backhaul":
				rawMode = "tcpmux"
			case "rathole":
				rawMode = "noise"
			case "gost":
				rawMode = "relay+mwss"
			case "udp2raw":
				rawMode = "faketcp"
			default:
				rawMode = "tcpmux"
			}
		}
	}
	mode := normalizeTunnelModeForEngine(engine, rawMode)
	if mode == "" {
		return nil, nil, nil, http.StatusBadRequest, fmt.Sprintf("mode %q is not valid for engine %q", rawMode, engine)
	}

	type linkReq struct {
		inboundID  int64
		domain     string
		listenPort int
		targetPort int
	}
	linkReqs := make([]linkReq, 0)
	if req.Inbounds != nil {
		for _, item := range *req.Inbounds {
			linkReqs = append(linkReqs, linkReq{inboundID: int64(item.InboundID), domain: strings.TrimSpace(strings.ToLower(item.Domain)), listenPort: item.ListenPort, targetPort: item.TargetPort})
		}
	} else if req.InboundID != nil {
		if int64(*req.InboundID) > 0 {
			linkReqs = append(linkReqs, linkReq{inboundID: int64(*req.InboundID), listenPort: req.ListenPort, targetPort: req.TargetPort})
		}
	} else if existing != nil {
		for _, link := range existing.Inbounds {
			linkReqs = append(linkReqs, linkReq{inboundID: link.InboundID, domain: link.Domain, listenPort: link.ListenPort, targetPort: link.TargetPort})
		}
		if len(linkReqs) == 0 && existing.InboundID != nil && *existing.InboundID > 0 {
			linkReqs = append(linkReqs, linkReq{inboundID: *existing.InboundID, listenPort: existing.ListenPort, targetPort: existing.TargetPort})
		}
		if len(linkReqs) > 0 {
			if req.ListenPort > 0 {
				linkReqs[0].listenPort = req.ListenPort
			}
			if req.TargetPort > 0 {
				linkReqs[0].targetPort = req.TargetPort
			}
		}
	}
	if req.Inbounds != nil && req.InboundID != nil && int64(*req.InboundID) > 0 {
		found := false
		for _, lr := range linkReqs {
			if lr.inboundID == int64(*req.InboundID) {
				found = true
			}
		}
		if !found {
			linkReqs = append([]linkReq{{inboundID: int64(*req.InboundID), listenPort: req.ListenPort, targetPort: req.TargetPort}}, linkReqs...)
		}
	}
	linkedInbounds := make([]*models.Inbound, 0, len(linkReqs))
	seenInbound := make(map[int64]bool, len(linkReqs))
	for _, lr := range linkReqs {
		if lr.inboundID <= 0 {
			return nil, nil, nil, http.StatusBadRequest, "inbounds[].inbound_id must be positive"
		}
		if seenInbound[lr.inboundID] {
			return nil, nil, nil, http.StatusBadRequest, "inbounds must not contain duplicate inbound_id values"
		}
		seenInbound[lr.inboundID] = true
		if !validTunnelDomain(lr.domain) {
			return nil, nil, nil, http.StatusBadRequest, "inbounds[].domain must be a valid hostname"
		}
		if lr.listenPort < 0 || lr.listenPort > 65535 || lr.targetPort < 0 || lr.targetPort > 65535 {
			return nil, nil, nil, http.StatusBadRequest, "inbounds[].listen_port and target_port must be between 1 and 65535"
		}
		inb, iErr := s.store.GetInboundByID(ctx, lr.inboundID)
		if iErr != nil {
			return nil, nil, nil, http.StatusNotFound, "linked inbound not found"
		}
		if inb.NodeID != foreignNodeID {
			return nil, nil, nil, http.StatusBadRequest, "linked inbound must belong to the selected foreign node"
		}
		linkedInbounds = append(linkedInbounds, inb)
	}
	var inboundID *int64
	var linkedInbound *models.Inbound
	if len(linkedInbounds) > 0 {
		linkedInbound = linkedInbounds[0]
		v := linkedInbound.ID
		inboundID = &v
	}

	carryTCP := true
	carryUDP := false
	if existing != nil {
		normalizeLoadedTunnelConfig(existing)
		carryTCP = existing.Config.CarryTCP
		carryUDP = existing.Config.CarryUDP
	} else if len(linkedInbounds) > 0 {
		carryTCP = false
		carryUDP = false
		for _, inb := range linkedInbounds {
			if isUDPInboundProto(inb.Protocol) {
				carryUDP = true
			} else {
				carryTCP = true
			}
		}
	}

	rawProto := strings.TrimSpace(strings.ToLower(req.Protocol))
	if rawProto != "" {
		switch rawProto {
		case "tcp":
			carryTCP = true
			carryUDP = false
		case "udp":
			carryTCP = false
			carryUDP = true
		case "both":
			carryTCP = true
			carryUDP = true
		default:
			return nil, nil, nil, http.StatusBadRequest, "protocol must be tcp, udp, or both"
		}
	}
	if req.CarryTCP != nil {
		carryTCP = *req.CarryTCP
	}
	if req.CarryUDP != nil {
		carryUDP = *req.CarryUDP
	}
	if engine == "udp2raw" {
		if req.CarryTCP != nil && *req.CarryTCP {
			return nil, nil, nil, http.StatusBadRequest, "udp2raw FakeTCP carries UDP only (WireGuard/AmneziaWG/Hysteria2); carry_tcp must be false"
		}
		for _, inb := range linkedInbounds {
			if !isUDPInboundProto(inb.Protocol) {
				return nil, nil, nil, http.StatusBadRequest, "udp2raw FakeTCP carries UDP only; link a WireGuard, AmneziaWG, or Hysteria2 inbound or choose another engine"
			}
		}
		carryTCP = false
		carryUDP = true
	}
	if !carryTCP && !carryUDP {
		carryTCP = true
	}

	gamingStability := false
	gamingDupFactor := 0
	if existing != nil {
		gamingStability = existing.Config.GamingStability
		gamingDupFactor = existing.Config.GamingDupFactor
	}
	if req.GamingStability != nil {
		gamingStability = *req.GamingStability
	}
	if req.GamingDupFactor != 0 {
		gamingDupFactor = req.GamingDupFactor
	}
	if gamingDupFactor != 0 && gamingDupFactor != 2 && gamingDupFactor != 3 {
		return nil, nil, nil, http.StatusBadRequest, "gaming_dup_factor must be 2 or 3"
	}
	if gamingStability {
		if engine != "udp2raw" && !(engine == "native" && mode == "udp") {
			return nil, nil, nil, http.StatusBadRequest, "gaming stability (packet duplication) is available on udp2raw FakeTCP and native raw UDP tunnels only"
		}
		if !carryUDP {
			return nil, nil, nil, http.StatusBadRequest, "gaming stability requires carry_udp"
		}
		if gamingDupFactor == 0 {
			gamingDupFactor = 2
		}
	} else {
		gamingDupFactor = 0
	}

	protocol := "tcp"
	if carryTCP && carryUDP {
		protocol = "both"
	} else if carryUDP {
		protocol = "udp"
	}

	excludeID := int64(0)
	if existing != nil {
		excludeID = existing.ID
	}
	usedIranPorts, usedErr := s.store.UsedPortsOnNode(ctx, iranNodeID)
	if usedErr != nil {
		return nil, nil, nil, http.StatusInternalServerError, "failed to check iran port conflict"
	}
	if existing != nil {
		for _, link := range existing.Inbounds {
			delete(usedIranPorts, link.ListenPort)
		}
		delete(usedIranPorts, existing.ListenPort)
		delete(usedIranPorts, existing.TransportPort)
	}
	reservedPorts := make(map[int]bool)
	if req.TransportPort > 0 {
		reservedPorts[req.TransportPort] = true
	}
	links := make([]models.TunnelInboundLink, 0, len(linkReqs))
	seenListen := make(map[int]bool, len(linkReqs))
	for i, lr := range linkReqs {
		listenPort := lr.listenPort
		if listenPort == 0 && i == 0 {
			listenPort = req.ListenPort
		}
		if listenPort == 0 && existing != nil && i == 0 {
			listenPort = existing.ListenPort
		}
		if listenPort == 0 {
			p, pErr := s.allocateFreeIranPort(ctx, iranNodeID, foreignNodeID, usedIranPorts, reservedPorts)
			if pErr != nil {
				return nil, nil, nil, http.StatusInternalServerError, "failed to allocate listen_port for linked inbound"
			}
			listenPort = p
		}
		if listenPort < 1 || listenPort > 65535 {
			return nil, nil, nil, http.StatusBadRequest, "listen_port must be between 1 and 65535"
		}
		if seenListen[listenPort] {
			return nil, nil, nil, http.StatusConflict, fmt.Sprintf("listen_port %d is used by more than one linked inbound in this tunnel", listenPort)
		}
		seenListen[listenPort] = true
		reservedPorts[listenPort] = true
		targetPort := lr.targetPort
		if targetPort == 0 {
			targetPort = linkedInbounds[i].ListenPort
		}
		if targetPort < 1 || targetPort > 65535 {
			return nil, nil, nil, http.StatusBadRequest, "target_port must be between 1 and 65535"
		}
		if conflict, cErr := s.store.HasTunnelPortConflict(ctx, iranNodeID, listenPort, excludeID); cErr != nil {
			return nil, nil, nil, http.StatusInternalServerError, "failed to check iran port conflict"
		} else if conflict {
			return nil, nil, nil, http.StatusConflict, fmt.Sprintf("listen_port %d is already in use on Iran relay server", listenPort)
		}
		links = append(links, models.TunnelInboundLink{
			InboundID:       lr.inboundID,
			InboundTag:      linkedInbounds[i].Tag,
			InboundProtocol: linkedInbounds[i].Protocol,
			Domain:          lr.domain,
			ListenPort:      listenPort,
			TargetPort:      targetPort,
		})
	}
	listenPort := req.ListenPort
	if len(links) > 0 {
		listenPort = links[0].ListenPort
	} else if listenPort == 0 && existing != nil {
		listenPort = existing.ListenPort
	}
	if listenPort == 0 {
		p, pErr := s.allocateFreeIranPort(ctx, iranNodeID, foreignNodeID, usedIranPorts, reservedPorts)
		if pErr != nil {
			return nil, nil, nil, http.StatusInternalServerError, "failed to allocate listen_port"
		}
		listenPort = p
		reservedPorts[listenPort] = true
	}
	if listenPort < 1 || listenPort > 65535 {
		return nil, nil, nil, http.StatusBadRequest, "listen_port must be between 1 and 65535"
	}
	targetPort := req.TargetPort
	if len(links) > 0 {
		targetPort = links[0].TargetPort
	} else if targetPort == 0 && existing != nil {
		targetPort = existing.TargetPort
	}
	if targetPort < 1 || targetPort > 65535 {
		return nil, nil, nil, http.StatusBadRequest, "target_port must be between 1 and 65535"
	}
	if len(links) == 0 {
		if conflict, cErr := s.store.HasTunnelPortConflict(ctx, iranNodeID, listenPort, excludeID); cErr != nil {
			return nil, nil, nil, http.StatusInternalServerError, "failed to check iran port conflict"
		} else if conflict {
			return nil, nil, nil, http.StatusConflict, fmt.Sprintf("listen_port %d is already in use on Iran relay server", listenPort)
		}
	}

	transportPort := req.TransportPort
	if transportPort == 0 && existing != nil {
		transportPort = existing.TransportPort
	}
	if transportPort == 0 {
		p, pErr := s.allocateFreeIranPort(ctx, iranNodeID, foreignNodeID, usedIranPorts, reservedPorts)
		if pErr != nil {
			return nil, nil, nil, http.StatusInternalServerError, "failed to allocate transport_port"
		}
		transportPort = p
	}
	if transportPort < 1 || transportPort > 65535 {
		return nil, nil, nil, http.StatusBadRequest, "transport_port must be between 1 and 65535"
	}
	if transportPort == listenPort {
		return nil, nil, nil, http.StatusBadRequest, "transport_port must differ from listen_port"
	}
	for _, link := range links {
		if transportPort == link.ListenPort {
			return nil, nil, nil, http.StatusBadRequest, "transport_port must differ from every linked listen_port"
		}
	}
	if conflict, cErr := s.store.HasTunnelPortConflict(ctx, iranNodeID, transportPort, excludeID); cErr == nil && conflict {
		return nil, nil, nil, http.StatusConflict, fmt.Sprintf("transport_port %d is already in use on Iran relay server", transportPort)
	}
	if existing == nil || transportPort != existing.TransportPort {
		if conflict, cErr := s.store.HasTunnelPortConflict(ctx, foreignNodeID, transportPort, excludeID); cErr == nil && conflict {
			return nil, nil, nil, http.StatusConflict, fmt.Sprintf("transport_port %d is already in use on foreign server", transportPort)
		}
	}

	preset := normalizeTunnelPreset(req.Preset)
	if strings.TrimSpace(req.Preset) == "" && existing != nil && existing.Config.Preset != "" {
		preset = normalizeTunnelPreset(existing.Config.Preset)
	}
	defPool, defChan, defMux, defNoDelay, defHB := defaultsForTunnelPreset(preset)

	mtu := req.MTU
	if mtu <= 0 {
		if existing != nil {
			mtu = existing.MTU
		} else {
			mtu = defaultMTUForTunnelMode(mode)
		}
	}
	if mtu < 576 || mtu > 1500 {
		return nil, nil, nil, http.StatusBadRequest, "mtu must be between 576 and 1500"
	}
	if engine == "udp2raw" && mtu > 1400 {
		return nil, nil, nil, http.StatusBadRequest, "udp2raw FakeTCP mtu must be at most 1400 to avoid fragmentation; 1280 is recommended for WireGuard gaming configs"
	}

	keepalive := req.KeepaliveSec
	if keepalive <= 0 {
		if existing != nil {
			keepalive = existing.KeepaliveSec
		} else {
			keepalive = 25
		}
	}
	if keepalive < 5 || keepalive > 300 {
		return nil, nil, nil, http.StatusBadRequest, "keepalive_sec must be between 5 and 300"
	}

	heartbeatSec := req.HeartbeatSec
	if heartbeatSec <= 0 {
		if existing != nil && existing.Config.HeartbeatSec > 0 {
			heartbeatSec = existing.Config.HeartbeatSec
		} else {
			heartbeatSec = defHB
		}
	}

	muxConns := req.MuxConns
	if muxConns <= 0 {
		if existing != nil && existing.Config.MuxConns > 0 {
			muxConns = existing.Config.MuxConns
		} else {
			muxConns = defMux
		}
	}
	if muxConns > 16 {
		muxConns = 16
	}

	connPool := req.ConnectionPool
	if connPool <= 0 {
		if existing != nil && existing.Config.ConnectionPool > 0 {
			connPool = existing.Config.ConnectionPool
		} else {
			connPool = defPool
		}
	}
	if connPool > 64 {
		connPool = 64
	}

	chanSize := req.ChannelSize
	if chanSize <= 0 {
		if existing != nil && existing.Config.ChannelSize > 0 {
			chanSize = existing.Config.ChannelSize
		} else {
			chanSize = defChan
		}
	}
	if chanSize > 4096 {
		chanSize = 4096
	}

	noDelay := defNoDelay
	if req.NoDelay != nil {
		noDelay = *req.NoDelay
	} else if existing != nil && existing.Config.Preset != "" {
		noDelay = existing.Config.NoDelay
	}

	obfsTLS := mode == "wss" || mode == "wssmux" || mode == "stealth"
	if req.ObfsTLS != nil {
		obfsTLS = *req.ObfsTLS
	} else if existing != nil {
		obfsTLS = existing.Config.ObfsTLS
	}

	wsPath := strings.TrimSpace(req.WSPath)
	if wsPath == "" && existing != nil {
		wsPath = existing.Config.WSPath
	}

	targetHost := strings.TrimSpace(req.TargetHost)
	if targetHost == "" {
		if linkedInbound != nil {
			targetHost = resolveInboundTargetHost(linkedInbound.SettingsJSON)
		} else if existing != nil && existing.Config.TargetHost != "" {
			targetHost = existing.Config.TargetHost
		} else {
			targetHost = "127.0.0.1"
		}
	}

	trafficLimit := int64(0)
	if req.TrafficLimitBytes != nil {
		if *req.TrafficLimitBytes >= 0 {
			trafficLimit = *req.TrafficLimitBytes
		}
	} else if existing != nil {
		trafficLimit = existing.TrafficLimitBytes
	}

	fallbackMode := strings.TrimSpace(strings.ToLower(req.FallbackMode))
	if fallbackMode == "" && existing != nil {
		fallbackMode = existing.Config.FallbackMode
	}
	if fallbackMode != "" && engine == "native" {
		fallbackMode = normalizeTunnelMode(fallbackMode)
	}

	noisePriv := strings.TrimSpace(req.NoisePrivateKey)
	noisePub := strings.TrimSpace(req.NoisePublicKey)
	if noisePriv == "" && existing != nil {
		noisePriv = existing.Config.NoisePrivateKey
	}
	if noisePub == "" && existing != nil {
		noisePub = existing.Config.NoisePublicKey
	}
	if engine == "rathole" && mode == "noise" {
		if noisePriv == "" {
			if p, pub, gErr := external.GenerateNoiseKeypair(); gErr == nil {
				noisePriv = p
				noisePub = pub
			}
		} else if noisePub == "" {
			if pub, dErr := external.DeriveNoisePublicKey(noisePriv); dErr == nil {
				noisePub = pub
			}
		}
	}

	sni := strings.TrimSpace(req.SNI)
	if sni == "" && existing != nil {
		sni = existing.Config.SNI
	}
	tlsCert := strings.TrimSpace(req.TLSCertPath)
	if tlsCert == "" && existing != nil {
		tlsCert = existing.Config.TLSCertPath
	}
	tlsKey := strings.TrimSpace(req.TLSKeyPath)
	if tlsKey == "" && existing != nil {
		tlsKey = existing.Config.TLSKeyPath
	}
	aggPool := preset == "aggressive"
	if req.AggressivePool != nil {
		aggPool = *req.AggressivePool
	} else if existing != nil {
		aggPool = existing.Config.AggressivePool
	}

	sendProxy := false
	if engine == "udp2raw" {
		sendProxy = false
	} else if req.SendProxyProtocol != nil {
		sendProxy = *req.SendProxyProtocol
	} else if existing != nil {
		sendProxy = existing.SendProxyProtocol
	}
	ppVer := req.ProxyProtocolVersion
	if ppVer != 1 && ppVer != 2 {
		if existing != nil && (existing.ProxyProtocolVersion == 1 || existing.ProxyProtocolVersion == 2) {
			ppVer = existing.ProxyProtocolVersion
		} else {
			ppVer = 2
		}
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	} else if existing != nil {
		enabled = existing.Enabled
	}

	tlsCertPEM := ""
	tlsKeyPEM := ""
	tlsCertFingerprint := ""
	if existing != nil {
		tlsCertPEM = existing.Config.TLSCertPEM
		tlsKeyPEM = existing.Config.TLSKeyPEM
		tlsCertFingerprint = existing.Config.TLSCertFingerprint
	}

	tun := &models.Tunnel{
		Name:                 name,
		IranNodeID:           iranNodeID,
		ForeignNodeID:        foreignNodeID,
		InboundID:            inboundID,
		Inbounds:             links,
		Engine:               engine,
		Mode:                 mode,
		Protocol:             protocol,
		ListenPort:           listenPort,
		TargetPort:           targetPort,
		TransportPort:        transportPort,
		MTU:                  mtu,
		KeepaliveSec:         keepalive,
		TrafficLimitBytes:    trafficLimit,
		SendProxyProtocol:    sendProxy,
		ProxyProtocolVersion: ppVer,
		Config: models.TunnelConfig{
			MuxConns:           muxConns,
			ObfsTLS:            obfsTLS,
			CarryTCP:           carryTCP,
			CarryUDP:           carryUDP,
			Preset:             preset,
			ConnectionPool:     connPool,
			ChannelSize:        chanSize,
			NoDelay:            noDelay,
			HeartbeatSec:       heartbeatSec,
			WSPath:             wsPath,
			TargetHost:         targetHost,
			FallbackMode:       fallbackMode,
			NoisePrivateKey:    noisePriv,
			NoisePublicKey:     noisePub,
			TLSCertPath:        tlsCert,
			TLSKeyPath:         tlsKey,
			TLSCertPEM:         tlsCertPEM,
			TLSKeyPEM:          tlsKeyPEM,
			TLSCertFingerprint: tlsCertFingerprint,
			SNI:                sni,
			AggressivePool:     aggPool,
			MuxVersion:         req.MuxVersion,
			MuxFrameSize:       req.MuxFrameSize,
			MuxReceiveBuffer:   req.MuxReceiveBuffer,
			MuxStreamBuffer:    req.MuxStreamBuffer,
			MSS:                req.MSS,
			SoRcvBuf:           req.SoRcvBuf,
			SoSndBuf:           req.SoSndBuf,
			DialTimeout:        req.DialTimeout,
			RetryInterval:      req.RetryInterval,
			GamingStability:    gamingStability,
			GamingDupFactor:    gamingDupFactor,
		},
		Enabled: enabled,
		Status:  "pending",
	}
	return tun, iranNode, linkedInbound, 0, ""
}

func defaultMTUForTunnelMode(mode string) int {
	if strings.EqualFold(strings.TrimSpace(mode), "faketcp") {
		return 1280
	}
	switch normalizeTunnelMode(mode) {
	case "direct":
		return 1420
	case "udp_kcp", "udp_quic", "udp":
		return 1340
	default:
		return 1280
	}
}

func (s *Server) allocateFreeIranPort(ctx context.Context, iranNodeID, foreignNodeID int64, usedIran, reserved map[int]bool) (int, error) {
	usedForeign, err := s.store.UsedPortsOnNode(ctx, foreignNodeID)
	if err != nil {
		return 0, err
	}
	for i := 0; i < 128; i++ {
		n, err := rand.Int(rand.Reader, big.NewInt(25000))
		if err != nil {
			return 0, err
		}
		p := int(n.Int64()) + 30000
		if reserved[p] || usedIran[p] || usedForeign[p] {
			continue
		}
		reserved[p] = true
		return p, nil
	}
	for p := 20000; p <= 65535; p++ {
		if !reserved[p] && !usedIran[p] && !usedForeign[p] {
			reserved[p] = true
			return p, nil
		}
	}
	return 0, errors.New("no free port found")
}

func (s *Server) pickFreeTransportPort(ctx context.Context, iranNodeID, foreignNodeID int64, excludePort int) (int, error) {
	usedIran, err := s.store.UsedPortsOnNode(ctx, iranNodeID)
	if err != nil {
		return 0, err
	}
	usedForeign, err := s.store.UsedPortsOnNode(ctx, foreignNodeID)
	if err != nil {
		return 0, err
	}
	for i := 0; i < 64; i++ {
		n, err := rand.Int(rand.Reader, big.NewInt(25000))
		if err != nil {
			return 0, err
		}
		p := int(n.Int64()) + 30000
		if p == excludePort || usedIran[p] || usedForeign[p] {
			continue
		}
		return p, nil
	}
	return 0, errors.New("no free transport port found")
}

func (s *Server) pushTunnelSync(ctx context.Context, nodeIDs ...int64) map[string]string {
	result := make(map[string]string, len(nodeIDs))
	seen := make(map[int64]bool)
	for _, id := range nodeIDs {
		if id <= 0 || seen[id] {
			continue
		}
		seen[id] = true
		key := strconv.FormatInt(id, 10)
		if s.hub == nil {
			result[key] = "pending: agent hub unavailable; sync will be pushed on reconnect"
			continue
		}
		if err := s.hub.PushSyncTunnels(ctx, id); err != nil {
			result[key] = "pending: " + err.Error()
		} else {
			result[key] = "sent"
		}
	}
	return result
}
