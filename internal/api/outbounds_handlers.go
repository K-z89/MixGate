package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/curve25519"

	"mixgate/internal/agenthub"
	"mixgate/internal/database"
	"mixgate/internal/middleware"
	"mixgate/internal/models"
	"mixgate/internal/netprobe"
	"mixgate/internal/netsec"
	"mixgate/internal/torexit"
	"mixgate/internal/vpnproviders"
)

const (
	defaultWARPPublicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
	defaultWARPEndpoint  = "engage.cloudflareclient.com:2408"
)

type outboundMetadata struct {
	Provider    string `json:"provider,omitempty"`
	CountryCode string `json:"countryCode,omitempty"`
	CountryName string `json:"countryName,omitempty"`
	City        string `json:"city,omitempty"`
	Source      string `json:"source,omitempty"`
}

func validateOutboundTag(tag string) error {
	if tag == "" || len(tag) > 128 {
		return errors.New("tag must be 1 to 128 characters")
	}
	for _, r := range tag {
		if r < 33 || r == 127 {
			return errors.New("tag must not contain whitespace or control characters")
		}
	}
	return nil
}

func validateOutboundTextField(name string, value string, max int) error {
	if len(value) > max {
		return fmt.Errorf("%s is too long", name)
	}
	for _, r := range value {
		if r < 32 || r == 127 {
			return fmt.Errorf("%s contains invalid characters", name)
		}
	}
	return nil
}

func validateOutboundALPN(values []string) error {
	if len(values) > 16 {
		return errors.New("alpn must contain at most 16 values")
	}
	for _, value := range values {
		if value == "" || len(value) > 32 || strings.ContainsAny(value, " \t\r\n,") {
			return errors.New("alpn values must be 1 to 32 characters without spaces or commas")
		}
	}
	return nil
}

func (m *outboundMetadata) validate() error {
	m.normalize()
	for _, field := range []struct {
		name  string
		value string
		max   int
	}{
		{"provider", m.Provider, 64},
		{"countryCode", m.CountryCode, 2},
		{"countryName", m.CountryName, 128},
		{"city", m.City, 128},
		{"source", m.Source, 64},
	} {
		if err := validateOutboundTextField(field.name, field.value, field.max); err != nil {
			return err
		}
	}
	if m.CountryCode != "" && len(m.CountryCode) != 2 {
		return errors.New("countryCode must be a 2-letter code")
	}
	return nil
}

func (m *outboundMetadata) normalize() {
	m.Provider = strings.TrimSpace(m.Provider)
	m.CountryCode = strings.ToUpper(strings.TrimSpace(m.CountryCode))
	m.CountryName = strings.TrimSpace(m.CountryName)
	m.City = strings.TrimSpace(m.City)
	m.Source = strings.TrimSpace(m.Source)
}

type WireGuardOutboundSettings struct {
	outboundMetadata
	SecretKey      string   `json:"secretKey"`
	PublicKey      string   `json:"publicKey"`
	PresharedKey   string   `json:"presharedKey,omitempty"`
	Endpoint       string   `json:"endpoint"`
	LocalAddresses []string `json:"localAddresses"`
	MTU            int      `json:"mtu"`
	Reserved       []int    `json:"reserved,omitempty"`
	Workers        int      `json:"workers,omitempty"`
}

type WARPOutboundSettings struct {
	outboundMetadata
	SecretKey      string   `json:"secretKey"`
	PublicKey      string   `json:"publicKey"`
	Endpoint       string   `json:"endpoint"`
	LocalAddresses []string `json:"localAddresses"`
	Reserved       []int    `json:"reserved"`
	MTU            int      `json:"mtu"`
	LicenseKey     string   `json:"licenseKey,omitempty"`
}

type VLESSOutboundSettings struct {
	Address       string   `json:"address"`
	Port          int      `json:"port"`
	UUID          string   `json:"uuid"`
	Flow          string   `json:"flow,omitempty"`
	Encryption    string   `json:"encryption"`
	Transport     string   `json:"transport"`
	Path          string   `json:"path,omitempty"`
	Host          string   `json:"host,omitempty"`
	ServiceName   string   `json:"serviceName,omitempty"`
	Mode          string   `json:"mode,omitempty"`
	Security      string   `json:"security"`
	SNI           string   `json:"sni,omitempty"`
	Fingerprint   string   `json:"fingerprint,omitempty"`
	ALPN          []string `json:"alpn,omitempty"`
	PublicKey     string   `json:"publicKey,omitempty"`
	ShortID       string   `json:"shortId,omitempty"`
	SpiderX       string   `json:"spiderX,omitempty"`
	AllowInsecure bool     `json:"allowInsecure,omitempty"`
}

type VMessOutboundSettings struct {
	Address       string   `json:"address"`
	Port          int      `json:"port"`
	UUID          string   `json:"uuid"`
	AlterID       int      `json:"alterId"`
	Security      string   `json:"security"`
	Transport     string   `json:"transport"`
	Path          string   `json:"path,omitempty"`
	Host          string   `json:"host,omitempty"`
	ServiceName   string   `json:"serviceName,omitempty"`
	TLS           bool     `json:"tls"`
	SNI           string   `json:"sni,omitempty"`
	ALPN          []string `json:"alpn,omitempty"`
	Fingerprint   string   `json:"fingerprint,omitempty"`
	AllowInsecure bool     `json:"allowInsecure,omitempty"`
}

type FreedomOutboundSettings struct {
	DomainStrategy string `json:"domainStrategy,omitempty"`
}

type BlackholeOutboundSettings struct {
	outboundMetadata
}

type ProxyOutboundSettings struct {
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	UDP      bool   `json:"udp,omitempty"`
}

type stringOrList []string

func (v *stringOrList) UnmarshalJSON(raw []byte) error {
	var list []string
	if err := json.Unmarshal(raw, &list); err == nil {
		*v = list
		return nil
	}
	var single string
	if err := json.Unmarshal(raw, &single); err != nil {
		return err
	}
	*v = nil
	for _, part := range strings.Split(single, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			*v = append(*v, trimmed)
		}
	}
	return nil
}

type TrojanOutboundSettings struct {
	Address       string       `json:"address"`
	Port          int          `json:"port"`
	Password      string       `json:"password"`
	Transport     string       `json:"transport,omitempty"`
	Security      string       `json:"security,omitempty"`
	SNI           string       `json:"sni,omitempty"`
	Path          string       `json:"path,omitempty"`
	Host          string       `json:"host,omitempty"`
	ServiceName   string       `json:"serviceName,omitempty"`
	ALPN          stringOrList `json:"alpn,omitempty"`
	Fingerprint   string       `json:"fingerprint,omitempty"`
	AllowInsecure bool         `json:"allowInsecure,omitempty"`
}

type ShadowsocksOutboundSettings struct {
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Method   string `json:"method"`
	Password string `json:"password"`
	UDP      bool   `json:"udp,omitempty"`
}

type TorOutboundSettings struct {
	SocksPort   int    `json:"socksPort,omitempty"`
	Provider    string `json:"provider,omitempty"`
	ExitCountry string `json:"exitCountry,omitempty"`
}

func redactOutbound(ob models.Outbound) models.Outbound {
	ob.SettingsJSON = RedactOutboundSettingsJSON(ob.SettingsJSON)
	return ob
}

func redactOutbounds(list []models.Outbound) []models.Outbound {
	out := make([]models.Outbound, 0, len(list))
	for _, ob := range list {
		out = append(out, redactOutbound(ob))
	}
	return out
}

type outboundPayload struct {
	NodeID       flexInt64       `json:"node_id"`
	Tag          string          `json:"tag"`
	Protocol     string          `json:"protocol"`
	SettingsJSON json.RawMessage `json:"settings"`
	Enabled      *bool           `json:"enabled"`
}

type parseOutboundURIRequest struct {
	Raw string `json:"raw"`
}

type ParsedOutboundResult struct {
	Protocol string `json:"protocol"`
	Tag      string `json:"tag"`
	Settings any    `json:"settings"`
}

type warpRegisterRequest struct {
	LicenseKey string `json:"licenseKey,omitempty"`
}

func (s *Server) handleListOutbounds(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	var nodeID int64
	if raw := strings.TrimSpace(r.URL.Query().Get("node_id")); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed <= 0 {
			writeError(w, http.StatusBadRequest, "node_id must be a positive integer")
			return
		}
		nodeID = parsed
	}
	protocol := strings.TrimSpace(strings.ToLower(r.URL.Query().Get("protocol")))
	if len(protocol) > 32 {
		writeError(w, http.StatusBadRequest, "protocol is too long")
		return
	}

	list, err := s.store.ListOutbounds(r.Context(), nodeID, protocol)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load outbounds")
		return
	}
	if admin.Role != models.RoleSuperAdmin {
		list = filterOutboundsForReseller(admin, list)
	}
	page, ok := paginateList(w, r, list)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"outbounds": redactOutbounds(page)})
}

func (s *Server) handleCreateOutbound(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	var req outboundPayload
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid outbound payload")
		return
	}

	nodeID := int64(req.NodeID)
	tag := strings.TrimSpace(req.Tag)
	protocol := strings.TrimSpace(strings.ToLower(req.Protocol))
	if nodeID <= 0 || tag == "" {
		writeError(w, http.StatusBadRequest, "node_id and tag are required")
		return
	}
	if err := validateOutboundTag(tag); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(req.SettingsJSON) > 262144 {
		writeError(w, http.StatusBadRequest, "settings is too large")
		return
	}

	node, err := s.store.GetNodeByID(r.Context(), nodeID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "target node not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to verify target node")
		return
	}
	if node.NodeRole == models.NodeRoleMixel {
		writeError(w, http.StatusBadRequest, "iran tunnel relay (mixel) servers cannot host outbounds")
		return
	}
	if admin.Role != models.RoleSuperAdmin && !resellerCanAccessNode(admin, nodeID) {
		writeError(w, http.StatusForbidden, "permission denied for target node")
		return
	}

	normalizedJSON, err := validateAndNormalizeOutboundSettings(protocol, req.SettingsJSON)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if protocol == "tor" {
		if err := s.validateTorOutboundPlacement(r.Context(), nodeID, 0, normalizedJSON); err != nil {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	created, err := s.store.CreateOutbound(r.Context(), &models.Outbound{
		NodeID:       nodeID,
		Tag:          tag,
		Protocol:     protocol,
		SettingsJSON: normalizedJSON,
		Enabled:      enabled,
	})
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			writeError(w, http.StatusConflict, "outbound tag already exists on this node")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to create outbound")
		return
	}

	s.pushNodeSync(r.Context(), created.NodeID)
	writeJSON(w, http.StatusCreated, map[string]any{"outbound": redactOutbound(*created)})
}

func (s *Server) handleUpdateOutbound(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid outbound id")
		return
	}

	existing, err := s.store.GetOutboundByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "outbound not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load outbound")
		return
	}

	if admin.Role != models.RoleSuperAdmin && !resellerCanAccessNode(admin, existing.NodeID) {
		writeError(w, http.StatusForbidden, "permission denied for target node")
		return
	}

	var req outboundPayload
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid outbound payload")
		return
	}

	tag := strings.TrimSpace(req.Tag)
	if tag == "" {
		tag = existing.Tag
	}
	if err := validateOutboundTag(tag); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(req.SettingsJSON) > 262144 {
		writeError(w, http.StatusBadRequest, "settings is too large")
		return
	}
	protocol := strings.TrimSpace(strings.ToLower(req.Protocol))
	if protocol == "" {
		protocol = existing.Protocol
	}

	settingsRaw := req.SettingsJSON
	if len(bytes.TrimSpace(settingsRaw)) == 0 {
		settingsRaw = json.RawMessage(existing.SettingsJSON)
	} else if protocol == existing.Protocol {
		settingsRaw = json.RawMessage(MergeRedactedOutboundSettings(existing.SettingsJSON, string(settingsRaw)))
	}
	normalizedJSON, err := validateAndNormalizeOutboundSettings(protocol, settingsRaw)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if protocol == "tor" {
		if err := s.validateTorOutboundPlacement(r.Context(), existing.NodeID, existing.ID, normalizedJSON); err != nil {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
	}

	enabled := existing.Enabled
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	updated, err := s.store.UpdateOutbound(r.Context(), &models.Outbound{
		ID:           existing.ID,
		NodeID:       existing.NodeID,
		Tag:          tag,
		Protocol:     protocol,
		SettingsJSON: normalizedJSON,
		Enabled:      enabled,
	})
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			writeError(w, http.StatusConflict, "outbound tag already exists on this node")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to update outbound")
		return
	}

	s.pushNodeSync(r.Context(), updated.NodeID)
	writeJSON(w, http.StatusOK, map[string]any{"outbound": redactOutbound(*updated)})
}

func (s *Server) handleDeleteOutbound(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid outbound id")
		return
	}

	existing, err := s.store.GetOutboundByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "outbound not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load outbound")
		return
	}

	if admin.Role != models.RoleSuperAdmin && !resellerCanAccessNode(admin, existing.NodeID) {
		writeError(w, http.StatusForbidden, "permission denied for target node")
		return
	}

	if err := s.store.DeleteOutbound(r.Context(), id); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete outbound")
		return
	}

	s.pushNodeSync(r.Context(), existing.NodeID)
	writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
}

func (s *Server) validateTorOutboundPlacement(ctx context.Context, nodeID int64, selfID int64, settingsJSON string) error {
	var cfg TorOutboundSettings
	if err := json.Unmarshal([]byte(settingsJSON), &cfg); err != nil {
		return errors.New("invalid tor outbound settings")
	}
	effectivePort := cfg.SocksPort
	if effectivePort == 0 && selfID > 0 {
		effectivePort = agenthub.TorSocksPort(selfID, 0)
	}
	outbounds, err := s.store.ListOutbounds(ctx, nodeID, "")
	if err != nil {
		return errors.New("failed to verify tor outbound placement")
	}
	for _, outbound := range outbounds {
		if outbound.ID == selfID || !strings.EqualFold(outbound.Protocol, "tor") {
			continue
		}
		var other TorOutboundSettings
		_ = json.Unmarshal([]byte(outbound.SettingsJSON), &other)
		if cfg.ExitCountry != "" && strings.EqualFold(other.ExitCountry, cfg.ExitCountry) {
			return fmt.Errorf("a tor outbound for exit country %s already exists on this node", cfg.ExitCountry)
		}
		if effectivePort > 0 && agenthub.TorSocksPort(outbound.ID, other.SocksPort) == effectivePort {
			return fmt.Errorf("tor socksPort %d is already in use on this node", effectivePort)
		}
	}
	if effectivePort > 0 {
		inbounds, err := s.store.ListInbounds(ctx, nodeID)
		if err != nil {
			return errors.New("failed to verify tor outbound placement")
		}
		for _, inbound := range inbounds {
			if inbound.ListenPort == effectivePort {
				return fmt.Errorf("tor socksPort %d conflicts with an inbound listen port on this node", effectivePort)
			}
		}
		tunnels, err := s.store.ListTunnels(ctx, nodeID)
		if err != nil {
			return errors.New("failed to verify tor outbound placement")
		}
		for _, tunnel := range tunnels {
			if tunnel.IranNodeID == nodeID && (tunnel.ListenPort == effectivePort || tunnel.TransportPort == effectivePort) {
				return fmt.Errorf("tor socksPort %d conflicts with a tunnel port on this node", effectivePort)
			}
			if tunnel.ForeignNodeID == nodeID && tunnel.TransportPort == effectivePort {
				return fmt.Errorf("tor socksPort %d conflicts with a tunnel port on this node", effectivePort)
			}
		}
	}
	return nil
}

func (s *Server) handleParseOutboundURI(w http.ResponseWriter, r *http.Request) {
	var req parseOutboundURIRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid parse request")
		return
	}
	if len(req.Raw) > 262144 {
		writeError(w, http.StatusBadRequest, "input is too large")
		return
	}
	parsed, err := ParseOutboundURI(req.Raw)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, parsed)
}

func (s *Server) handleRegisterWARP(w http.ResponseWriter, r *http.Request) {
	var req warpRegisterRequest
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeJSON(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid WARP registration payload")
			return
		}
	}
	if strings.TrimSpace(req.LicenseKey) != "" {
		writeError(w, http.StatusBadRequest, "licenseKey cannot be applied during WARP registration; register without it or import an existing WARP configuration")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()

	settings, err := registerCloudflareWARP(ctx, strings.TrimSpace(req.LicenseKey))
	if err != nil {
		writeError(w, http.StatusBadGateway, "WARP registration failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": settings})
}

func (s *Server) handleTestOutbound(w http.ResponseWriter, r *http.Request) {
	admin, ok := middleware.AuthAdminFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid outbound id")
		return
	}

	ob, err := s.store.GetOutboundByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "outbound not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load outbound")
		return
	}

	if admin.Role != models.RoleSuperAdmin && !resellerCanAccessNode(admin, ob.NodeID) {
		writeError(w, http.StatusForbidden, "permission denied for target node")
		return
	}

	endpoint, err := extractOutboundEndpoint(ob.ID, ob.Protocol, ob.SettingsJSON)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	source := "node"
	var result netprobe.OutboundProbeResult
	if s.hub != nil && s.hub.IsNodeConnected(ob.NodeID) {
		res, rpcErr := s.hub.TestOutboundOnNode(r.Context(), ob.NodeID, ob.ID, ob.Protocol, endpoint, ob.Tag, json.RawMessage(ob.SettingsJSON), 15000)
		if rpcErr == nil {
			result = res
		} else {
			result = netprobe.OutboundProbeResult{Status: "error", Error: "outbound test failed on the target node"}
		}
	} else {
		result = netprobe.OutboundProbeResult{Status: "error", Error: "node offline: outbound test must run on the target node"}
	}
	if result.Status == "" {
		if result.Reachable {
			result.Status = "ok"
		} else {
			result.Status = "error"
		}
	}
	if result.LatencyMs == 0 {
		result.LatencyMs = result.PingMs
	}
	if result.PingMs == 0 {
		result.PingMs = result.LatencyMs
	}

	var pingPtr *int
	if result.Reachable {
		p := result.PingMs
		pingPtr = &p
	}
	_ = s.store.UpdateOutboundPing(r.Context(), ob.ID, pingPtr, time.Now().UTC())
	refreshed, refreshErr := s.store.GetOutboundByID(r.Context(), ob.ID)
	if refreshErr != nil || refreshed == nil {
		refreshed = ob
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":       result.Status,
		"latency_ms":   result.LatencyMs,
		"exit_ip":      result.ExitIP,
		"country_code": result.CountryCode,
		"reachable":    result.Reachable,
		"confirmed":    result.Confirmed,
		"ping_ms":      result.PingMs,
		"error":        result.Error,
		"source":       source,
		"outbound":     redactOutbound(*refreshed),
	})
}

func validateAndNormalizeOutboundSettings(protocol string, raw json.RawMessage) (string, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		switch protocol {
		case "freedom", "blackhole", "tor":
			raw = json.RawMessage("{}")
		default:
			return "", errors.New("outbound settings are required")
		}
	}

	switch protocol {
	case "wireguard":
		var cfg WireGuardOutboundSettings
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return "", errors.New("invalid wireguard outbound settings")
		}
		if err := cfg.validate(); err != nil {
			return "", err
		}
		cfg.SecretKey = strings.TrimSpace(cfg.SecretKey)
		cfg.PublicKey = strings.TrimSpace(cfg.PublicKey)
		cfg.PresharedKey = strings.TrimSpace(cfg.PresharedKey)
		cfg.Endpoint = strings.TrimSpace(cfg.Endpoint)
		cfg.LocalAddresses = cleanStringList(cfg.LocalAddresses)
		if cfg.SecretKey == "" || cfg.PublicKey == "" {
			return "", errors.New("wireguard secretKey and publicKey are required")
		}
		if err := vpnproviders.ValidateWireGuardKey(cfg.SecretKey); err != nil {
			return "", fmt.Errorf("wireguard secretKey: %w", err)
		}
		if err := vpnproviders.ValidateWireGuardKey(cfg.PublicKey); err != nil {
			return "", fmt.Errorf("wireguard publicKey: %w", err)
		}
		if cfg.PresharedKey != "" {
			if err := vpnproviders.ValidateWireGuardKey(cfg.PresharedKey); err != nil {
				return "", fmt.Errorf("wireguard presharedKey: %w", err)
			}
		}
		if len(cfg.LocalAddresses) > 16 {
			return "", errors.New("wireguard localAddresses must contain at most 16 addresses")
		}
		if err := validateHostPort(cfg.Endpoint); err != nil {
			return "", fmt.Errorf("wireguard endpoint: %w", err)
		}
		if len(cfg.LocalAddresses) == 0 {
			return "", errors.New("wireguard localAddresses must contain at least one IP/CIDR")
		}
		for _, addr := range cfg.LocalAddresses {
			if err := validateIPOrCIDR(addr); err != nil {
				return "", fmt.Errorf("wireguard localAddress %q: %w", addr, err)
			}
		}
		if cfg.MTU <= 0 {
			cfg.MTU = 1280
		}
		if cfg.MTU < 576 || cfg.MTU > 9000 {
			return "", errors.New("wireguard mtu must be between 576 and 9000")
		}
		if len(cfg.Reserved) > 0 {
			if err := validateReservedBytes(cfg.Reserved); err != nil {
				return "", err
			}
		}
		if cfg.Workers < 0 || cfg.Workers > 64 {
			return "", errors.New("wireguard workers must be between 0 and 64")
		}
		b, err := json.Marshal(cfg)
		return string(b), err

	case "warp":
		var cfg WARPOutboundSettings
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return "", errors.New("invalid warp outbound settings")
		}
		if err := cfg.validate(); err != nil {
			return "", err
		}
		cfg.SecretKey = strings.TrimSpace(cfg.SecretKey)
		cfg.PublicKey = strings.TrimSpace(cfg.PublicKey)
		if cfg.PublicKey == "" {
			cfg.PublicKey = defaultWARPPublicKey
		}
		cfg.Endpoint = strings.TrimSpace(cfg.Endpoint)
		if cfg.Endpoint == "" {
			cfg.Endpoint = defaultWARPEndpoint
		}
		cfg.LicenseKey = strings.TrimSpace(cfg.LicenseKey)
		cfg.LocalAddresses = cleanStringList(cfg.LocalAddresses)
		if cfg.SecretKey == "" {
			return "", errors.New("warp secretKey is required")
		}
		if err := vpnproviders.ValidateWireGuardKey(cfg.SecretKey); err != nil {
			return "", fmt.Errorf("warp secretKey: %w", err)
		}
		if err := vpnproviders.ValidateWireGuardKey(cfg.PublicKey); err != nil {
			return "", fmt.Errorf("warp publicKey: %w", err)
		}
		if len(cfg.LicenseKey) > 128 {
			return "", errors.New("warp licenseKey is too long")
		}
		if len(cfg.LocalAddresses) > 16 {
			return "", errors.New("warp localAddresses must contain at most 16 addresses")
		}
		if err := validateHostPort(cfg.Endpoint); err != nil {
			return "", fmt.Errorf("warp endpoint: %w", err)
		}
		if len(cfg.LocalAddresses) == 0 {
			cfg.LocalAddresses = []string{"172.16.0.2/32"}
		}
		for _, addr := range cfg.LocalAddresses {
			if err := validateIPOrCIDR(addr); err != nil {
				return "", fmt.Errorf("warp localAddress %q: %w", addr, err)
			}
		}
		if len(cfg.Reserved) == 0 {
			cfg.Reserved = []int{0, 0, 0}
		}
		if err := validateReservedBytes(cfg.Reserved); err != nil {
			return "", err
		}
		if cfg.MTU <= 0 {
			cfg.MTU = 1280
		}
		if cfg.MTU < 576 || cfg.MTU > 9000 {
			return "", errors.New("warp mtu must be between 576 and 9000")
		}
		b, err := json.Marshal(cfg)
		return string(b), err

	case "vless":
		var cfg VLESSOutboundSettings
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return "", errors.New("invalid vless outbound settings")
		}
		cfg.Address = strings.TrimSpace(cfg.Address)
		cfg.UUID = strings.TrimSpace(cfg.UUID)
		cfg.Flow = strings.TrimSpace(cfg.Flow)
		cfg.Encryption = strings.TrimSpace(cfg.Encryption)
		if cfg.Encryption == "" {
			cfg.Encryption = "none"
		}
		cfg.Transport = strings.ToLower(strings.TrimSpace(cfg.Transport))
		if cfg.Transport == "" || cfg.Transport == "tcp" {
			cfg.Transport = "raw"
		}
		switch cfg.Transport {
		case "raw", "xhttp", "ws", "grpc", "httpupgrade":
		default:
			return "", errors.New("vless transport must be raw, xhttp, ws, grpc, or httpupgrade")
		}
		cfg.Security = strings.ToLower(strings.TrimSpace(cfg.Security))
		if cfg.Security == "" {
			cfg.Security = "none"
		}
		switch cfg.Security {
		case "none", "tls", "reality":
		default:
			return "", errors.New("vless security must be none, tls, or reality")
		}
		if err := validateOutboundAddress(protocol, cfg.Address); err != nil {
			return "", err
		}
		if cfg.Port < 1 || cfg.Port > 65535 {
			return "", errors.New("vless port must be between 1 and 65535")
		}
		if _, err := uuid.Parse(cfg.UUID); err != nil {
			return "", errors.New("vless uuid must be a valid UUID")
		}
		switch cfg.Flow {
		case "", "xtls-rprx-vision", "xtls-rprx-vision-udp443":
		default:
			return "", errors.New("vless flow is not supported")
		}
		if cfg.Encryption != "none" {
			return "", errors.New("vless encryption must be none")
		}
		if cfg.Security == "reality" && strings.TrimSpace(cfg.PublicKey) == "" {
			return "", errors.New("vless reality publicKey is required")
		}
		cfg.Path = strings.TrimSpace(cfg.Path)
		cfg.Host = strings.TrimSpace(cfg.Host)
		cfg.ServiceName = strings.TrimSpace(cfg.ServiceName)
		cfg.Mode = strings.TrimSpace(cfg.Mode)
		cfg.SNI = strings.TrimSpace(cfg.SNI)
		cfg.Fingerprint = strings.TrimSpace(cfg.Fingerprint)
		cfg.ALPN = cleanStringList(cfg.ALPN)
		cfg.PublicKey = strings.TrimSpace(cfg.PublicKey)
		cfg.ShortID = strings.TrimSpace(cfg.ShortID)
		cfg.SpiderX = strings.TrimSpace(cfg.SpiderX)
		for _, field := range []struct {
			name  string
			value string
			max   int
		}{{"path", cfg.Path, 2048}, {"host", cfg.Host, 253}, {"serviceName", cfg.ServiceName, 256}, {"mode", cfg.Mode, 64}, {"sni", cfg.SNI, 253}, {"fingerprint", cfg.Fingerprint, 64}, {"publicKey", cfg.PublicKey, 128}, {"shortId", cfg.ShortID, 16}, {"spiderX", cfg.SpiderX, 2048}} {
			if err := validateOutboundTextField(field.name, field.value, field.max); err != nil {
				return "", err
			}
		}
		if err := validateOutboundALPN(cfg.ALPN); err != nil {
			return "", err
		}
		if cfg.Security == "reality" {
			decoded, err := base64.RawURLEncoding.DecodeString(cfg.PublicKey)
			if err != nil || len(decoded) != 32 {
				return "", errors.New("vless reality publicKey must be a base64url 32-byte key")
			}
			if len(cfg.ShortID)%2 != 0 {
				return "", errors.New("vless reality shortId must be even-length hex")
			}
			for _, r := range cfg.ShortID {
				if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
					return "", errors.New("vless reality shortId must be hex")
				}
			}
		}
		b, err := json.Marshal(cfg)
		return string(b), err

	case "vmess":
		var cfg VMessOutboundSettings
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return "", errors.New("invalid vmess outbound settings")
		}
		cfg.Address = strings.TrimSpace(cfg.Address)
		cfg.UUID = strings.TrimSpace(cfg.UUID)
		if err := validateOutboundAddress(protocol, cfg.Address); err != nil {
			return "", err
		}
		if cfg.Port < 1 || cfg.Port > 65535 {
			return "", errors.New("vmess port must be between 1 and 65535")
		}
		if _, err := uuid.Parse(cfg.UUID); err != nil {
			return "", errors.New("vmess uuid must be a valid UUID")
		}
		if cfg.AlterID < 0 || cfg.AlterID > 65535 {
			return "", errors.New("vmess alterId must be between 0 and 65535")
		}
		cfg.Security = strings.ToLower(strings.TrimSpace(cfg.Security))
		if cfg.Security == "" {
			cfg.Security = "auto"
		}
		switch cfg.Security {
		case "auto", "aes-128-gcm", "chacha20-poly1305", "none":
		default:
			return "", errors.New("vmess security must be auto, aes-128-gcm, chacha20-poly1305, or none")
		}
		cfg.Transport = strings.ToLower(strings.TrimSpace(cfg.Transport))
		if cfg.Transport == "" || cfg.Transport == "tcp" {
			cfg.Transport = "raw"
		}
		switch cfg.Transport {
		case "raw", "ws", "grpc", "httpupgrade":
		default:
			return "", errors.New("vmess transport must be raw, ws, grpc, or httpupgrade")
		}
		cfg.Path = strings.TrimSpace(cfg.Path)
		cfg.Host = strings.TrimSpace(cfg.Host)
		cfg.ServiceName = strings.TrimSpace(cfg.ServiceName)
		cfg.SNI = strings.TrimSpace(cfg.SNI)
		cfg.ALPN = cleanStringList(cfg.ALPN)
		cfg.Fingerprint = strings.TrimSpace(cfg.Fingerprint)
		for _, field := range []struct {
			name  string
			value string
			max   int
		}{{"path", cfg.Path, 2048}, {"host", cfg.Host, 253}, {"serviceName", cfg.ServiceName, 256}, {"sni", cfg.SNI, 253}, {"fingerprint", cfg.Fingerprint, 64}} {
			if err := validateOutboundTextField(field.name, field.value, field.max); err != nil {
				return "", err
			}
		}
		if err := validateOutboundALPN(cfg.ALPN); err != nil {
			return "", err
		}
		b, err := json.Marshal(cfg)
		return string(b), err

	case "freedom":
		var cfg FreedomOutboundSettings
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return "", errors.New("invalid freedom outbound settings")
		}
		switch strings.ToLower(strings.TrimSpace(cfg.DomainStrategy)) {
		case "":
			cfg.DomainStrategy = ""
		case "asis":
			cfg.DomainStrategy = "AsIs"
		case "ipifnonmatch":
			cfg.DomainStrategy = "IPIfNonMatch"
		case "ipondemand":
			cfg.DomainStrategy = "IPOnDemand"
		default:
			return "", errors.New("freedom domainStrategy must be AsIs, IPIfNonMatch, or IPOnDemand")
		}
		b, err := json.Marshal(cfg)
		return string(b), err

	case "blackhole":
		var cfg BlackholeOutboundSettings
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return "", errors.New("invalid blackhole outbound settings")
		}
		if err := cfg.validate(); err != nil {
			return "", err
		}
		b, err := json.Marshal(cfg)
		return string(b), err

	case "socks", "http":
		var cfg ProxyOutboundSettings
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return "", fmt.Errorf("invalid %s outbound settings", protocol)
		}
		cfg.Address = strings.TrimSpace(cfg.Address)
		cfg.Username = strings.TrimSpace(cfg.Username)
		if err := validateOutboundAddress(protocol, cfg.Address); err != nil {
			return "", err
		}
		if cfg.Port < 1 || cfg.Port > 65535 {
			return "", fmt.Errorf("%s port must be between 1 and 65535", protocol)
		}
		if cfg.Password != "" && cfg.Username == "" {
			return "", fmt.Errorf("%s username is required when password is set", protocol)
		}
		if err := validateOutboundTextField("username", cfg.Username, 256); err != nil {
			return "", err
		}
		if len(cfg.Password) > 1024 {
			return "", fmt.Errorf("%s password is too long", protocol)
		}
		b, err := json.Marshal(cfg)
		return string(b), err

	case "trojan":
		var cfg TrojanOutboundSettings
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return "", errors.New("invalid trojan outbound settings")
		}
		cfg.Address = strings.TrimSpace(cfg.Address)
		if err := validateOutboundAddress(protocol, cfg.Address); err != nil {
			return "", err
		}
		if cfg.Port < 1 || cfg.Port > 65535 {
			return "", errors.New("trojan port must be between 1 and 65535")
		}
		if cfg.Password == "" || len(cfg.Password) > 1024 {
			return "", errors.New("trojan password must be 1 to 1024 characters")
		}
		cfg.Transport = strings.ToLower(strings.TrimSpace(cfg.Transport))
		if cfg.Transport == "" || cfg.Transport == "tcp" {
			cfg.Transport = "raw"
		}
		switch cfg.Transport {
		case "raw", "xhttp", "ws", "grpc", "httpupgrade":
		default:
			return "", errors.New("trojan transport must be raw, xhttp, ws, grpc, or httpupgrade")
		}
		cfg.Security = strings.ToLower(strings.TrimSpace(cfg.Security))
		if cfg.Security == "" {
			cfg.Security = "tls"
		}
		switch cfg.Security {
		case "none", "tls":
		default:
			return "", errors.New("trojan security must be none or tls")
		}
		cfg.SNI = strings.TrimSpace(cfg.SNI)
		cfg.Path = strings.TrimSpace(cfg.Path)
		cfg.Host = strings.TrimSpace(cfg.Host)
		cfg.ServiceName = strings.TrimSpace(cfg.ServiceName)
		cfg.ALPN = stringOrList(cleanStringList([]string(cfg.ALPN)))
		cfg.Fingerprint = strings.TrimSpace(cfg.Fingerprint)
		for _, field := range []struct {
			name  string
			value string
			max   int
		}{{"sni", cfg.SNI, 253}, {"path", cfg.Path, 2048}, {"host", cfg.Host, 253}, {"serviceName", cfg.ServiceName, 256}, {"fingerprint", cfg.Fingerprint, 64}} {
			if err := validateOutboundTextField(field.name, field.value, field.max); err != nil {
				return "", err
			}
		}
		if err := validateOutboundALPN([]string(cfg.ALPN)); err != nil {
			return "", err
		}
		b, err := json.Marshal(cfg)
		return string(b), err

	case "shadowsocks":
		var cfg ShadowsocksOutboundSettings
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return "", errors.New("invalid shadowsocks outbound settings")
		}
		cfg.Address = strings.TrimSpace(cfg.Address)
		if err := validateOutboundAddress(protocol, cfg.Address); err != nil {
			return "", err
		}
		if cfg.Port < 1 || cfg.Port > 65535 {
			return "", errors.New("shadowsocks port must be between 1 and 65535")
		}
		cfg.Method = strings.ToLower(strings.TrimSpace(cfg.Method))
		switch cfg.Method {
		case "aes-128-gcm", "aes-256-gcm", "chacha20-poly1305", "xchacha20-poly1305",
			"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
			"none", "plain":
		default:
			return "", errors.New("shadowsocks method is not supported")
		}
		if cfg.Password == "" || len(cfg.Password) > 1024 {
			return "", errors.New("shadowsocks password must be 1 to 1024 characters")
		}
		b, err := json.Marshal(cfg)
		return string(b), err

	case "tor":
		var cfg TorOutboundSettings
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return "", errors.New("invalid tor outbound settings")
		}
		if cfg.SocksPort != 0 && (cfg.SocksPort < 1024 || cfg.SocksPort > 65535) {
			return "", errors.New("tor socksPort must be 0 or between 1024 and 65535")
		}
		cfg.Provider = strings.ToLower(strings.TrimSpace(cfg.Provider))
		if cfg.Provider == "" {
			cfg.Provider = "tor"
		}
		if cfg.Provider != "tor" {
			return "", errors.New("tor provider must be tor")
		}
		exitCountry, ok := torexit.Normalize(cfg.ExitCountry)
		if !ok {
			return "", errors.New("tor exitCountry must be empty (any country) or a valid ISO 3166-1 alpha-2 country code")
		}
		cfg.ExitCountry = exitCountry
		b, err := json.Marshal(cfg)
		return string(b), err

	default:
		return "", errors.New("protocol must be wireguard, warp, vless, vmess, freedom, blackhole, socks, http, trojan, shadowsocks, or tor")
	}
}

func validateOutboundAddress(protocol, address string) error {
	if address == "" || len(address) > 253 {
		return fmt.Errorf("%s address must be 1 to 253 characters", protocol)
	}
	if strings.Contains(address, "://") || strings.ContainsAny(address, " \t\r\n/@#?\\") {
		return fmt.Errorf("%s address must be a hostname or IP without scheme or path", protocol)
	}
	for _, r := range address {
		if r < 33 || r == 127 {
			return fmt.Errorf("%s address contains invalid characters", protocol)
		}
	}
	return nil
}

func validateHostPort(endpoint string) error {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(endpoint))
	if err != nil || strings.TrimSpace(host) == "" || len(host) > 253 || strings.ContainsAny(host, " \t\r\n/@#?\\") {
		return errors.New("must be in host:port format")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return errors.New("port must be between 1 and 65535")
	}
	return nil
}

func validateReservedBytes(reserved []int) error {
	if len(reserved) != 3 {
		return errors.New("reserved must contain exactly 3 byte integers (0-255)")
	}
	for _, b := range reserved {
		if b < 0 || b > 255 {
			return errors.New("reserved byte values must be between 0 and 255")
		}
	}
	return nil
}

func validateIPOrCIDR(val string) error {
	s := strings.TrimSpace(val)
	if s == "" {
		return errors.New("empty IP/CIDR")
	}
	if _, err := netip.ParsePrefix(s); err == nil {
		return nil
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return nil
	}
	return errors.New("invalid IP address or CIDR prefix")
}

func extractOutboundEndpoint(outboundID int64, protocol, settingsJSON string) (string, error) {
	switch protocol {
	case "wireguard":
		var cfg WireGuardOutboundSettings
		if err := json.Unmarshal([]byte(settingsJSON), &cfg); err != nil {
			return "", errors.New("invalid wireguard settings")
		}
		return cfg.Endpoint, nil
	case "warp":
		var cfg WARPOutboundSettings
		if err := json.Unmarshal([]byte(settingsJSON), &cfg); err != nil {
			return "", errors.New("invalid warp settings")
		}
		if cfg.Endpoint == "" {
			return defaultWARPEndpoint, nil
		}
		return cfg.Endpoint, nil
	case "vless":
		var cfg VLESSOutboundSettings
		if err := json.Unmarshal([]byte(settingsJSON), &cfg); err != nil {
			return "", errors.New("invalid vless settings")
		}
		return net.JoinHostPort(cfg.Address, strconv.Itoa(cfg.Port)), nil
	case "vmess":
		var cfg VMessOutboundSettings
		if err := json.Unmarshal([]byte(settingsJSON), &cfg); err != nil {
			return "", errors.New("invalid vmess settings")
		}
		return net.JoinHostPort(cfg.Address, strconv.Itoa(cfg.Port)), nil
	case "freedom", "blackhole":
		return "", nil
	case "socks", "http":
		var cfg ProxyOutboundSettings
		if err := json.Unmarshal([]byte(settingsJSON), &cfg); err != nil {
			return "", fmt.Errorf("invalid %s settings", protocol)
		}
		return net.JoinHostPort(cfg.Address, strconv.Itoa(cfg.Port)), nil
	case "trojan":
		var cfg TrojanOutboundSettings
		if err := json.Unmarshal([]byte(settingsJSON), &cfg); err != nil {
			return "", errors.New("invalid trojan settings")
		}
		return net.JoinHostPort(cfg.Address, strconv.Itoa(cfg.Port)), nil
	case "shadowsocks":
		var cfg ShadowsocksOutboundSettings
		if err := json.Unmarshal([]byte(settingsJSON), &cfg); err != nil {
			return "", errors.New("invalid shadowsocks settings")
		}
		return net.JoinHostPort(cfg.Address, strconv.Itoa(cfg.Port)), nil
	case "tor":
		var cfg TorOutboundSettings
		if strings.TrimSpace(settingsJSON) != "" {
			if err := json.Unmarshal([]byte(settingsJSON), &cfg); err != nil {
				return "", errors.New("invalid tor settings")
			}
		}
		return net.JoinHostPort("127.0.0.1", strconv.Itoa(agenthub.TorSocksPort(outboundID, cfg.SocksPort))), nil
	default:
		return "", errors.New("unsupported outbound protocol")
	}
}

func ParseOutboundURI(raw string) (*ParsedOutboundResult, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("input is empty")
	}

	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "vless://") {
		return parseVLESSURI(trimmed)
	}
	if strings.HasPrefix(lower, "vmess://") {
		return parseVMessURI(trimmed)
	}
	if strings.Contains(trimmed, "[Interface]") || strings.Contains(trimmed, "[Peer]") {
		return parseWireGuardConf(trimmed)
	}
	return nil, errors.New("unsupported format: provide a vless:// URI, vmess:// URI, or WireGuard .conf")
}

func parseVLESSURI(uriStr string) (*ParsedOutboundResult, error) {
	u, err := url.Parse(uriStr)
	if err != nil {
		return nil, fmt.Errorf("invalid vless URI: %w", err)
	}
	uuidVal := ""
	if u.User != nil {
		uuidVal = u.User.Username()
	}
	if uuidVal == "" {
		return nil, errors.New("vless URI missing UUID")
	}
	host := u.Hostname()
	portStr := u.Port()
	port, err := strconv.Atoi(portStr)
	if err != nil || host == "" || port < 1 || port > 65535 {
		return nil, errors.New("vless URI has invalid host or port")
	}

	q := u.Query()
	transport := strings.ToLower(strings.TrimSpace(q.Get("type")))
	if transport == "" || transport == "tcp" {
		transport = "raw"
	}
	security := strings.ToLower(strings.TrimSpace(q.Get("security")))
	if security == "" {
		security = "none"
	}
	encryption := strings.TrimSpace(q.Get("encryption"))
	if encryption == "" {
		encryption = "none"
	}

	var alpn []string
	if rawALPN := strings.TrimSpace(q.Get("alpn")); rawALPN != "" {
		for _, p := range strings.Split(rawALPN, ",") {
			if c := strings.TrimSpace(p); c != "" {
				alpn = append(alpn, c)
			}
		}
	}

	allowInsecure := q.Get("allowInsecure") == "1" || strings.EqualFold(q.Get("allowInsecure"), "true")

	cfg := VLESSOutboundSettings{
		Address:       host,
		Port:          port,
		UUID:          uuidVal,
		Flow:          strings.TrimSpace(q.Get("flow")),
		Encryption:    encryption,
		Transport:     transport,
		Path:          strings.TrimSpace(q.Get("path")),
		Host:          strings.TrimSpace(q.Get("host")),
		ServiceName:   strings.TrimSpace(q.Get("serviceName")),
		Mode:          strings.TrimSpace(q.Get("mode")),
		Security:      security,
		SNI:           strings.TrimSpace(q.Get("sni")),
		Fingerprint:   strings.TrimSpace(q.Get("fp")),
		ALPN:          alpn,
		PublicKey:     strings.TrimSpace(q.Get("pbk")),
		ShortID:       strings.TrimSpace(q.Get("sid")),
		SpiderX:       strings.TrimSpace(q.Get("spx")),
		AllowInsecure: allowInsecure,
	}
	if _, err := validateAndNormalizeOutboundSettings("vless", mustJSON(cfg)); err != nil {
		return nil, err
	}
	tag := strings.TrimSpace(u.Fragment)
	if tag == "" {
		tag = "vless-" + host
	}
	if err := validateOutboundTag(tag); err != nil {
		tag = "vless-" + host
	}
	return &ParsedOutboundResult{
		Protocol: "vless",
		Tag:      tag,
		Settings: cfg,
	}, nil
}

func parseVMessURI(uriStr string) (*ParsedOutboundResult, error) {
	encoded := strings.TrimSpace(uriStr[len("vmess://"):])
	if encoded == "" {
		return nil, errors.New("empty vmess payload")
	}

	var decoded []byte
	var err error
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		decoded, err = enc.DecodeString(encoded)
		if err == nil {
			break
		}
	}
	if err != nil {
		return nil, errors.New("invalid base64 in vmess URI")
	}

	var rawMap map[string]any
	if err := json.Unmarshal(decoded, &rawMap); err != nil {
		return nil, errors.New("invalid JSON in vmess URI")
	}

	getStr := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := rawMap[k]; ok && v != nil {
				switch t := v.(type) {
				case string:
					if strings.TrimSpace(t) != "" {
						return strings.TrimSpace(t)
					}
				case float64:
					return strconv.Itoa(int(t))
				}
			}
		}
		return ""
	}

	addr := getStr("add", "address")
	portStr := getStr("port")
	port, err := strconv.Atoi(portStr)
	if err != nil || addr == "" || port < 1 || port > 65535 {
		return nil, errors.New("vmess URI missing valid address or port")
	}
	uuidVal := getStr("id")
	if uuidVal == "" {
		return nil, errors.New("vmess URI missing id")
	}
	alterID := 0
	if rawAlterID := getStr("aid", "alterId"); rawAlterID != "" {
		parsedAlterID, alterErr := strconv.Atoi(rawAlterID)
		if alterErr != nil {
			return nil, errors.New("vmess URI has invalid alterId")
		}
		alterID = parsedAlterID
	}
	security := strings.ToLower(getStr("scy", "security"))
	if security == "" {
		security = "auto"
	}
	transport := strings.ToLower(getStr("net", "transport"))
	if transport == "" || transport == "tcp" {
		transport = "raw"
	}
	tlsFlag := strings.EqualFold(getStr("tls"), "tls") || strings.EqualFold(getStr("tls"), "true")

	var alpn []string
	if rawALPN := getStr("alpn"); rawALPN != "" {
		for _, p := range strings.Split(rawALPN, ",") {
			if c := strings.TrimSpace(p); c != "" {
				alpn = append(alpn, c)
			}
		}
	}

	serviceName := ""
	pathVal := getStr("path")
	if transport == "grpc" {
		serviceName = pathVal
		pathVal = ""
	}

	cfg := VMessOutboundSettings{
		Address:       addr,
		Port:          port,
		UUID:          uuidVal,
		AlterID:       alterID,
		Security:      security,
		Transport:     transport,
		Path:          pathVal,
		Host:          getStr("host"),
		ServiceName:   serviceName,
		TLS:           tlsFlag,
		SNI:           getStr("sni"),
		ALPN:          alpn,
		Fingerprint:   getStr("fp"),
		AllowInsecure: strings.EqualFold(getStr("allowInsecure", "skip-cert-verify"), "true") || getStr("allowInsecure") == "1",
	}

	if _, err := validateAndNormalizeOutboundSettings("vmess", mustJSON(cfg)); err != nil {
		return nil, err
	}
	tag := getStr("ps", "remark")
	if tag == "" {
		tag = "vmess-" + addr
	}
	if err := validateOutboundTag(tag); err != nil {
		tag = "vmess-" + addr
	}

	return &ParsedOutboundResult{
		Protocol: "vmess",
		Tag:      tag,
		Settings: cfg,
	}, nil
}

func mustJSON(value any) json.RawMessage {
	raw, _ := json.Marshal(value)
	return raw
}

func parseWireGuardConf(conf string) (*ParsedOutboundResult, error) {
	parsed, err := vpnproviders.ParseWireGuardConf([]byte(conf))
	if err != nil {
		return nil, err
	}
	cfg := WireGuardOutboundSettings{
		SecretKey:      parsed.SecretKey,
		PublicKey:      parsed.PublicKey,
		PresharedKey:   parsed.PresharedKey,
		Endpoint:       parsed.Endpoint,
		LocalAddresses: parsed.LocalAddresses,
		MTU:            parsed.MTU,
		Reserved:       parsed.Reserved,
	}
	if _, err := validateAndNormalizeOutboundSettings("wireguard", mustJSON(cfg)); err != nil {
		return nil, err
	}
	proto := "wireguard"
	tag := "wg-outbound"
	if strings.Contains(strings.ToLower(cfg.Endpoint), "cloudflareclient.com") || cfg.PublicKey == defaultWARPPublicKey {
		proto = "warp"
		tag = "warp-outbound"
		reserved := cfg.Reserved
		if len(reserved) != 3 {
			reserved = []int{0, 0, 0}
		}
		warpCfg := WARPOutboundSettings{
			SecretKey:      cfg.SecretKey,
			PublicKey:      cfg.PublicKey,
			Endpoint:       cfg.Endpoint,
			LocalAddresses: cfg.LocalAddresses,
			Reserved:       reserved,
			MTU:            cfg.MTU,
		}
		if _, err := validateAndNormalizeOutboundSettings("warp", mustJSON(warpCfg)); err != nil {
			return nil, err
		}
		return &ParsedOutboundResult{Protocol: proto, Tag: tag, Settings: warpCfg}, nil
	}
	return &ParsedOutboundResult{Protocol: proto, Tag: tag, Settings: cfg}, nil
}

func registerCloudflareWARP(ctx context.Context, licenseKey string) (*WARPOutboundSettings, error) {
	priv := make([]byte, 32)
	if _, err := rand.Read(priv); err != nil {
		return nil, err
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	privB64 := base64.StdEncoding.EncodeToString(priv)
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	if strings.TrimSpace(licenseKey) != "" {
		return nil, errors.New("licenseKey cannot be applied during WARP registration")
	}
	installID := make([]byte, 16)
	if _, err := rand.Read(installID); err != nil {
		return nil, err
	}

	bodyPayload := map[string]any{
		"key":           pubB64,
		"install_id":    base64.RawURLEncoding.EncodeToString(installID),
		"fcm_token":     "",
		"tos":           time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		"model":         "PC",
		"serial_number": base64.RawURLEncoding.EncodeToString(installID[:8]),
		"locale":        "en_US",
	}
	rawBody, err := json.Marshal(bodyPayload)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.cloudflareclient.com/v0a2158/reg", bytes.NewReader(rawBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	req.Header.Set("User-Agent", "okhttp/3.12.1")
	req.Header.Set("CF-Client-Version", "a-6.10-2158")

	client := netsec.NewSafeHTTPClient(netsec.Options{Timeout: 10 * time.Second, DisallowCrossHostRedirects: true})
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil {
		return nil, err
	}
	if len(respBytes) > 1<<20 {
		return nil, errors.New("cloudflare response exceeds maximum allowed size")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("cloudflare API returned status %d", resp.StatusCode)
	}

	var parsed struct {
		Config struct {
			ClientID  string `json:"client_id"`
			Interface struct {
				Addresses struct {
					V4 string `json:"v4"`
					V6 string `json:"v6"`
				} `json:"addresses"`
			} `json:"interface"`
			Peers []struct {
				PublicKey string `json:"public_key"`
				Endpoint  struct {
					Host string `json:"host"`
				} `json:"endpoint"`
			} `json:"peers"`
		} `json:"config"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return nil, fmt.Errorf("decode cloudflare response: %w", err)
	}

	reserved := []int{0, 0, 0}
	if parsed.Config.ClientID != "" {
		if cidBytes, decErr := base64.StdEncoding.DecodeString(parsed.Config.ClientID); decErr == nil && len(cidBytes) >= 3 {
			reserved = []int{int(cidBytes[0]), int(cidBytes[1]), int(cidBytes[2])}
		}
	}

	localAddrs := make([]string, 0, 2)
	if v4 := strings.TrimSpace(parsed.Config.Interface.Addresses.V4); v4 != "" {
		if !strings.Contains(v4, "/") {
			v4 += "/32"
		}
		localAddrs = append(localAddrs, v4)
	}
	if v6 := strings.TrimSpace(parsed.Config.Interface.Addresses.V6); v6 != "" {
		if !strings.Contains(v6, "/") {
			v6 += "/128"
		}
		localAddrs = append(localAddrs, v6)
	}
	if len(localAddrs) == 0 {
		localAddrs = []string{"172.16.0.2/32"}
	}

	peerPub := defaultWARPPublicKey
	endpoint := defaultWARPEndpoint
	if len(parsed.Config.Peers) > 0 {
		if strings.TrimSpace(parsed.Config.Peers[0].PublicKey) != "" {
			peerPub = strings.TrimSpace(parsed.Config.Peers[0].PublicKey)
		}
		if strings.TrimSpace(parsed.Config.Peers[0].Endpoint.Host) != "" {
			endpoint = strings.TrimSpace(parsed.Config.Peers[0].Endpoint.Host)
		}
	}

	return &WARPOutboundSettings{
		SecretKey:      privB64,
		PublicKey:      peerPub,
		Endpoint:       endpoint,
		LocalAddresses: localAddrs,
		Reserved:       reserved,
		MTU:            1280,
		LicenseKey:     licenseKey,
	}, nil
}

func resellerCanAccessNode(admin *models.Admin, nodeID int64) bool {
	return canAccessNode(admin, nodeID)
}

func filterOutboundsForReseller(admin *models.Admin, list []models.Outbound) []models.Outbound {
	out := make([]models.Outbound, 0, len(list))
	for _, ob := range list {
		if resellerCanAccessNode(admin, ob.NodeID) {
			out = append(out, ob)
		}
	}
	return out
}

func (s *Server) pushNodeSync(ctx context.Context, nodeID int64) {
	if s.hub != nil && nodeID > 0 {
		_ = s.hub.PushSyncState(ctx, nodeID)
	}
}
